#![forbid(unsafe_code)]

//! Mazurkiewicz trace-equivalence checker with explicit `happens_before` enforcement.
//!
//! Implements Track HH.2 (`bd-cixqu.34.2`) and Track HH.3 (`bd-cixqu.34.3`):
//! - Computes canonical Cartier-Foata normal forms in `O(n log n)` time for
//!   declaration-backed checkers (and `O((n + |E_dep|) log n)` when constructed
//!   directly from an existing [`TraceIndependenceRelation`]), never enumerating
//!   `O(n!)` permutations.
//! - Consults both the static independence relation (disjoint [`EffectSet`] and
//!   disjoint [`IfcLabelDependency`]) and the explicit `happens_before` partial
//!   order. Any permutation crossing a direct or transitive `happens_before`
//!   edge is refused fail-closed, naming the violated causal edge.
//! - Integrates with [`NondeterminismTrace`] and [`ReplayEngine`] so two
//!   Mazurkiewicz-equivalent finalized traces with matching payloads and
//!   witnesses canonicalize to byte-identical replay inputs and execute
//!   identically in [`ReplayMode::Strict`].

use crate::deterministic_replay::{
    DeterministicEventWitness, NondeterminismSource, NondeterminismTrace, ReplayEngine,
    ReplayError, ReplayMode, TraceEvent,
};
use crate::effect_set::EffectKind;
use crate::hash_tiers::ContentHash;
use crate::trace_independence::{
    IfcLabelDependency, TraceDependencyReason, TraceEventDeclaration, TraceEventId, TraceEventPair,
    TraceIndependenceError, TraceIndependenceRelation,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Stable schema identifier for serialized Foata normal forms.
pub const FOATA_NORMAL_FORM_SCHEMA_VERSION: &str =
    "frankenengine.mazurkiewicz-foata-normal-form.v1";

/// Stable schema identifier for serialized trace-equivalence reports.
pub const TRACE_EQUIVALENCE_REPORT_SCHEMA_VERSION: &str =
    "frankenengine.mazurkiewicz-equivalence-report.v1";

/// Stable schema identifier for serialized replay-equivalence reports.
pub const REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION: &str =
    "frankenengine.mazurkiewicz-replay-equivalence-report.v1";

fn append_u8(buf: &mut Vec<u8>, value: u8) {
    buf.push(value);
}

fn append_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    append_u64(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn append_string(buf: &mut Vec<u8>, value: &str) {
    append_len_prefixed(buf, value.as_bytes());
}

/// Directed causal edge `before -> after` in an explicit `happens_before`
/// partial order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HappensBeforeEdge {
    /// Event that must occur strictly before `after`.
    pub before: TraceEventId,
    /// Event that must occur strictly after `before`.
    pub after: TraceEventId,
}

impl HappensBeforeEdge {
    /// Construct a validated `happens_before` edge, rejecting self-loops fail-closed.
    pub fn new(
        before: TraceEventId,
        after: TraceEventId,
    ) -> Result<Self, MazurkiewiczEquivalenceError> {
        if before == after {
            return Err(MazurkiewiczEquivalenceError::HappensBeforeSelfLoop(before));
        }
        Ok(Self { before, after })
    }
}

impl fmt::Display for HappensBeforeEdge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} -> {}", self.before, self.after)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct HappensBeforeGraphWire {
    direct_edges: BTreeSet<HappensBeforeEdge>,
}

/// Validated acyclic `happens_before` partial order over declared trace events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "HappensBeforeGraphWire", into = "HappensBeforeGraphWire")]
pub struct HappensBeforeGraph {
    /// Explicit direct causal edges declared by the caller.
    pub direct_edges: BTreeSet<HappensBeforeEdge>,
    /// Direct outgoing adjacency `before -> {after}` for O(|V| + |E|) traversal.
    outgoing: BTreeMap<TraceEventId, BTreeSet<TraceEventId>>,
    /// Direct incoming adjacency `after -> {before}` for O(|V| + |E|) Foata propagation.
    incoming: BTreeMap<TraceEventId, BTreeSet<TraceEventId>>,
    /// Canonical topological order of nodes participating in `direct_edges`.
    topo_order: Vec<TraceEventId>,
}

impl From<HappensBeforeGraph> for HappensBeforeGraphWire {
    fn from(graph: HappensBeforeGraph) -> Self {
        Self {
            direct_edges: graph.direct_edges,
        }
    }
}

impl TryFrom<HappensBeforeGraphWire> for HappensBeforeGraph {
    type Error = MazurkiewiczEquivalenceError;

    fn try_from(wire: HappensBeforeGraphWire) -> Result<Self, Self::Error> {
        let mut declared = BTreeSet::new();
        for edge in &wire.direct_edges {
            declared.insert(edge.before.clone());
            declared.insert(edge.after.clone());
        }
        Self::new(&declared, wire.direct_edges)
    }
}

impl HappensBeforeGraph {
    /// Build and validate an acyclic `happens_before` graph over `declared_events`.
    pub fn new<I>(
        declared_events: &BTreeSet<TraceEventId>,
        edges: I,
    ) -> Result<Self, MazurkiewiczEquivalenceError>
    where
        I: IntoIterator<Item = HappensBeforeEdge>,
    {
        let mut direct_edges = BTreeSet::new();
        let mut outgoing: BTreeMap<TraceEventId, BTreeSet<TraceEventId>> = BTreeMap::new();
        let mut incoming: BTreeMap<TraceEventId, BTreeSet<TraceEventId>> = BTreeMap::new();
        let mut indegree: BTreeMap<TraceEventId, usize> = BTreeMap::new();

        for edge in edges {
            if edge.before == edge.after {
                return Err(MazurkiewiczEquivalenceError::HappensBeforeSelfLoop(
                    edge.before,
                ));
            }
            if !declared_events.contains(&edge.before) {
                return Err(MazurkiewiczEquivalenceError::UnknownHappensBeforeEvent(
                    edge.before,
                ));
            }
            if !declared_events.contains(&edge.after) {
                return Err(MazurkiewiczEquivalenceError::UnknownHappensBeforeEvent(
                    edge.after,
                ));
            }
            if direct_edges.insert(edge.clone()) {
                indegree.entry(edge.before.clone()).or_insert(0);
                *indegree.entry(edge.after.clone()).or_insert(0) += 1;
                outgoing
                    .entry(edge.before.clone())
                    .or_default()
                    .insert(edge.after.clone());
                incoming.entry(edge.after).or_default().insert(edge.before);
            }
        }

        // Kahn's topological pass guarantees acyclicity and computes canonical
        // topological order in O(|V_hb| log |V_hb| + |E|).
        let active_nodes = indegree.len();
        let mut ready: BTreeSet<TraceEventId> = indegree
            .iter()
            .filter_map(|(id, deg)| (*deg == 0).then_some(id.clone()))
            .collect();
        let mut topo_order = Vec::with_capacity(active_nodes);
        while let Some(node) = ready.pop_first() {
            topo_order.push(node.clone());
            if let Some(neighbors) = outgoing.get(&node) {
                for next in neighbors {
                    if let Some(deg) = indegree.get_mut(next) {
                        *deg -= 1;
                        if *deg == 0 {
                            ready.insert(next.clone());
                        }
                    }
                }
            }
        }
        if topo_order.len() != active_nodes {
            let cycle = Self::extract_cycle(&incoming, &indegree);
            return Err(MazurkiewiczEquivalenceError::HappensBeforeCycle { cycle });
        }

        Ok(Self {
            direct_edges,
            outgoing,
            incoming,
            topo_order,
        })
    }

    fn extract_cycle(
        incoming: &BTreeMap<TraceEventId, BTreeSet<TraceEventId>>,
        remaining_indegree: &BTreeMap<TraceEventId, usize>,
    ) -> Vec<TraceEventId> {
        let remaining: BTreeSet<TraceEventId> = remaining_indegree
            .iter()
            .filter_map(|(id, deg)| (*deg > 0).then_some(id.clone()))
            .collect();
        let Some(mut current) = remaining.first().cloned() else {
            return Vec::new();
        };
        // Every node remaining after Kahn's pass has remaining_indegree >= 1,
        // so walking `incoming` edges inside `remaining` can never hit a dead
        // end (even when sinks like `cycle_node -> a` sort before the cycle).
        let mut index_by_node: BTreeMap<TraceEventId, usize> = BTreeMap::new();
        let mut trail: Vec<TraceEventId> = Vec::new();
        loop {
            if let Some(&start_idx) = index_by_node.get(&current) {
                let mut cycle = trail[start_idx..].to_vec();
                cycle.push(current);
                cycle.reverse();
                return cycle;
            }
            index_by_node.insert(current.clone(), trail.len());
            trail.push(current.clone());
            let prev = incoming
                .get(&current)
                .and_then(|preds| preds.iter().find(|p| remaining.contains(*p)))
                .cloned();
            match prev {
                Some(prev_node) => current = prev_node,
                None => {
                    trail.reverse();
                    return trail;
                }
            }
        }
    }

    /// Return the shortest deterministic causal chain proving `before`
    /// happens-before `after`, if any, in O(|V| + |E|).
    pub fn causal_path(
        &self,
        before: &TraceEventId,
        after: &TraceEventId,
    ) -> Option<Vec<HappensBeforeEdge>> {
        if before == after || !self.outgoing.contains_key(before) {
            return None;
        }
        let mut queue: VecDeque<&TraceEventId> = VecDeque::new();
        let mut parent: BTreeMap<&TraceEventId, &TraceEventId> = BTreeMap::new();
        let mut seen: BTreeSet<&TraceEventId> = BTreeSet::new();
        seen.insert(before);
        queue.push_back(before);

        while let Some(current) = queue.pop_front() {
            let Some(neighbors) = self.outgoing.get(current) else {
                continue;
            };
            for next in neighbors {
                if !seen.insert(next) {
                    continue;
                }
                parent.insert(next, current);
                if next == after {
                    let mut chain = Vec::new();
                    let mut cursor = next;
                    while let Some(&prev) = parent.get(cursor) {
                        chain.push(HappensBeforeEdge {
                            before: prev.clone(),
                            after: cursor.clone(),
                        });
                        if prev == before {
                            break;
                        }
                        cursor = prev;
                    }
                    chain.reverse();
                    return Some(chain);
                }
                queue.push_back(next);
            }
        }
        None
    }

    /// Whether `before` causally precedes `after` (directly or transitively).
    pub fn orders(&self, before: &TraceEventId, after: &TraceEventId) -> bool {
        self.causal_path(before, after).is_some()
    }

    /// Canonical byte serialization of the explicit `happens_before` graph.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        append_u64(&mut buf, self.direct_edges.len() as u64);
        for edge in &self.direct_edges {
            append_string(&mut buf, edge.before.as_str());
            append_string(&mut buf, edge.after.as_str());
        }
        buf
    }

    /// Deterministic content hash of the explicit `happens_before` graph.
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::compute(&self.canonical_bytes())
    }
}

/// Comparison granularity supported by [`MazurkiewiczEquivalenceChecker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TraceComparisonGranularity {
    /// Each event identifier denotes a unique trace event instance. Duplicate
    /// occurrences within a single trace are rejected fail-closed.
    EventLevel,
    /// Event identifiers denote operation classes that may recur within a
    /// trace; repeated occurrences of the same identifier remain strictly
    /// ordered with respect to one another.
    OperationLevel,
}

impl TraceComparisonGranularity {
    fn discriminant(self) -> u8 {
        match self {
            Self::EventLevel => 0,
            Self::OperationLevel => 1,
        }
    }
}

/// Which trace side exhibited a refusal condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TraceSide {
    Left,
    Right,
}

impl TraceSide {
    fn discriminant(self) -> u8 {
        match self {
            Self::Left => 0,
            Self::Right => 1,
        }
    }
}

/// Canonical Cartier-Foata normal form of a Mazurkiewicz trace.
///
/// Each element of `steps` is a non-empty lexicographically ordered set of
/// pairwise-independent events that may execute concurrently at that causal
/// depth. Two traces over the same dependence relation are Mazurkiewicz-
/// equivalent if and only if their Foata normal forms are identical.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FoataNormalForm {
    /// Schema identifier for persisted normal-form artifacts.
    pub schema_version: String,
    /// Granularity used when normalizing the trace.
    pub granularity: TraceComparisonGranularity,
    /// Parallel steps in causal order; events within a step commute.
    pub steps: Vec<BTreeSet<TraceEventId>>,
    /// Total number of event occurrences represented.
    pub event_count: usize,
}

impl FoataNormalForm {
    /// Canonical byte representation for stable content hashing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        append_string(&mut buf, &self.schema_version);
        append_u8(&mut buf, self.granularity.discriminant());
        append_u64(&mut buf, self.event_count as u64);
        append_u64(&mut buf, self.steps.len() as u64);
        for step in &self.steps {
            append_u64(&mut buf, step.len() as u64);
            for event in step {
                append_string(&mut buf, event.as_str());
            }
        }
        buf
    }

    /// Deterministic content hash of this Foata normal form.
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::compute(&self.canonical_bytes())
    }

    /// Flatten steps in canonical lexicographical step order to obtain a valid
    /// linearization of the Mazurkiewicz trace.
    pub fn canonical_sequence(&self) -> Vec<TraceEventId> {
        let mut out = Vec::with_capacity(self.event_count);
        for step in &self.steps {
            for event in step {
                out.push(event.clone());
            }
        }
        out
    }
}

/// Concrete refusal record naming an explicit `happens_before` edge crossed by a
/// trace permutation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ViolatedHappensBefore {
    /// Which trace side violated the edge.
    pub side: TraceSide,
    /// The ordered causal pair `before -> after` violated in the trace.
    pub edge: HappensBeforeEdge,
    /// Direct `happens_before` edges forming the causal path (length 1 for a
    /// direct edge; length > 1 when a transitive edge is violated across an
    /// omitted intermediate event).
    pub causal_chain: Vec<HappensBeforeEdge>,
    /// Index of `edge.before` (last occurrence) in the offending trace.
    pub before_position: usize,
    /// Index of `edge.after` (first occurrence) in the offending trace.
    pub after_position: usize,
}

/// Concrete refusal record naming a statically dependent event pair whose
/// relative order flipped between the two traces.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DependentOrderConflict {
    /// Canonical unordered pair of dependent events.
    pub pair: TraceEventPair,
    /// Event appearing earlier in the conflicting projection of the left trace.
    pub left_first: TraceEventId,
    /// Event appearing earlier in the conflicting projection of the right trace.
    pub right_first: TraceEventId,
    /// Static dependency reasons (shared effects and/or shared IFC labels).
    pub reasons: BTreeSet<TraceDependencyReason>,
}

/// Machine-readable reason trace equivalence was refused.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EquivalenceRefusalReason {
    /// A trace reordered events across an explicit `happens_before` edge.
    HappensBeforeViolation(ViolatedHappensBefore),
    /// The two traces do not contain the same event multiset.
    EventMultisetMismatch {
        event_id: TraceEventId,
        left_count: usize,
        right_count: usize,
    },
    /// Two statically dependent events (shared effect or IFC label) appear in
    /// conflicting relative order between the traces.
    DependentOrderViolation(DependentOrderConflict),
}

/// Result of comparing two traces modulo Mazurkiewicz independence and explicit
/// `happens_before` edges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EquivalenceVerdict {
    /// Traces are Mazurkiewicz-equivalent and respect every `happens_before` edge.
    Equivalent {
        /// Deterministic hash of the shared Foata normal form.
        normal_form_hash: ContentHash,
        /// Number of causal Foata steps.
        step_count: usize,
    },
    /// Traces are NOT equivalent; at least one concrete refusal reason is named.
    NonEquivalent {
        /// Ordered, deduplicated refusal reasons.
        reasons: Vec<EquivalenceRefusalReason>,
        /// Foata normal-form hash of the left trace (present when left is valid).
        left_normal_form_hash: Option<ContentHash>,
        /// Foata normal-form hash of the right trace (present when right is valid).
        right_normal_form_hash: Option<ContentHash>,
    },
}

impl EquivalenceVerdict {
    /// Convenience predicate returning `true` only when traces are equivalent.
    pub fn is_equivalent(&self) -> bool {
        matches!(self, Self::Equivalent { .. })
    }
}

/// Structured deterministic audit event emitted during equivalence checking
/// (`events.jsonl`-compatible per `bd-cixqu.45`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEquivalenceAuditEvent {
    /// Machine-readable event classification (e.g. `happens_before_violation`,
    /// `dependent_order_violation`, `equivalent`).
    pub event_kind: String,
    /// Human- and log-aggregator-readable summary of the checked or violated constraint.
    pub detail: String,
    /// Specific `happens_before` edge crossed when `event_kind == "happens_before_violation"`.
    pub violated_edge: Option<HappensBeforeEdge>,
}

/// Complete, serializable equivalence-check diagnostic report with deterministic
/// content hashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceEquivalenceReport {
    /// Schema identifier.
    pub schema_version: String,
    /// Comparison granularity applied.
    pub granularity: TraceComparisonGranularity,
    /// Explicit `happens_before` edges consulted during verification.
    pub happens_before_edges: BTreeSet<HappensBeforeEdge>,
    /// Event count in the left trace.
    pub event_count_left: usize,
    /// Event count in the right trace.
    pub event_count_right: usize,
    /// Left Foata normal form (when left respected `happens_before`).
    pub left_foata: Option<FoataNormalForm>,
    /// Right Foata normal form (when right respected `happens_before`).
    pub right_foata: Option<FoataNormalForm>,
    /// Structured deterministic audit trail naming consulted and violated constraints.
    pub audit_events: Vec<TraceEquivalenceAuditEvent>,
    /// Final equivalence verdict.
    pub verdict: EquivalenceVerdict,
}

impl TraceEquivalenceReport {
    /// Canonical byte serialization for audit logs and content-hash assertions.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        append_string(&mut buf, &self.schema_version);
        append_u8(&mut buf, self.granularity.discriminant());
        append_u64(&mut buf, self.happens_before_edges.len() as u64);
        for edge in &self.happens_before_edges {
            append_string(&mut buf, edge.before.as_str());
            append_string(&mut buf, edge.after.as_str());
        }
        append_u64(&mut buf, self.event_count_left as u64);
        append_u64(&mut buf, self.event_count_right as u64);
        match &self.verdict {
            EquivalenceVerdict::Equivalent {
                normal_form_hash,
                step_count,
            } => {
                append_u8(&mut buf, 1);
                buf.extend_from_slice(normal_form_hash.as_bytes());
                append_u64(&mut buf, *step_count as u64);
            }
            EquivalenceVerdict::NonEquivalent {
                reasons,
                left_normal_form_hash,
                right_normal_form_hash,
            } => {
                append_u8(&mut buf, 0);
                append_u64(&mut buf, reasons.len() as u64);
                for reason in reasons {
                    match reason {
                        EquivalenceRefusalReason::HappensBeforeViolation(v) => {
                            append_u8(&mut buf, 1);
                            append_u8(&mut buf, v.side.discriminant());
                            append_string(&mut buf, v.edge.before.as_str());
                            append_string(&mut buf, v.edge.after.as_str());
                            append_u64(&mut buf, v.before_position as u64);
                            append_u64(&mut buf, v.after_position as u64);
                            append_u64(&mut buf, v.causal_chain.len() as u64);
                            for hop in &v.causal_chain {
                                append_string(&mut buf, hop.before.as_str());
                                append_string(&mut buf, hop.after.as_str());
                            }
                        }
                        EquivalenceRefusalReason::EventMultisetMismatch {
                            event_id,
                            left_count,
                            right_count,
                        } => {
                            append_u8(&mut buf, 2);
                            append_string(&mut buf, event_id.as_str());
                            append_u64(&mut buf, *left_count as u64);
                            append_u64(&mut buf, *right_count as u64);
                        }
                        EquivalenceRefusalReason::DependentOrderViolation(c) => {
                            append_u8(&mut buf, 3);
                            append_string(&mut buf, c.pair.first.as_str());
                            append_string(&mut buf, c.pair.second.as_str());
                            append_string(&mut buf, c.left_first.as_str());
                            append_string(&mut buf, c.right_first.as_str());
                            append_u64(&mut buf, c.reasons.len() as u64);
                            for dep in &c.reasons {
                                match dep {
                                    TraceDependencyReason::SharedEffect(effect) => {
                                        append_u8(&mut buf, 1);
                                        append_u8(&mut buf, effect.discriminant());
                                    }
                                    TraceDependencyReason::SharedIfcLabel(label) => {
                                        append_u8(&mut buf, 2);
                                        append_string(&mut buf, label.as_str());
                                    }
                                }
                            }
                        }
                    }
                }
                match left_normal_form_hash {
                    Some(hash) => {
                        append_u8(&mut buf, 1);
                        buf.extend_from_slice(hash.as_bytes());
                    }
                    None => append_u8(&mut buf, 0),
                }
                match right_normal_form_hash {
                    Some(hash) => {
                        append_u8(&mut buf, 1);
                        buf.extend_from_slice(hash.as_bytes());
                    }
                    None => append_u8(&mut buf, 0),
                }
            }
        }
        buf
    }

    /// Deterministic content hash of the full equivalence report.
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::compute(&self.canonical_bytes())
    }
}

/// Replay-level refusal reason when comparing two [`NondeterminismTrace`] runs
/// modulo Mazurkiewicz equivalence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplayEquivalenceRefusal {
    /// Event sequences were not Mazurkiewicz-equivalent (or violated `happens_before`).
    TraceNotEquivalent(Vec<EquivalenceRefusalReason>),
    /// The folded deterministic decision witnesses disagreed between the runs.
    DeterministicWitnessMismatch {
        left: DeterministicEventWitness,
        right: DeterministicEventWitness,
    },
    /// At canonical Foata position `canonical_index`, the two traces recorded
    /// differing event payloads (`source`, `value`, or `component`).
    CanonicalPayloadMismatch {
        canonical_index: usize,
        event_id: TraceEventId,
        left_source: NondeterminismSource,
        right_source: NondeterminismSource,
        left_component: String,
        right_component: String,
    },
    /// Strict replay verification surfaced an unexpected replay error.
    ReplayExecutionError(ReplayError),
}

/// Result of checking replay invariance across two finalized
/// [`NondeterminismTrace`] runs under Mazurkiewicz canonicalization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEquivalenceReport {
    /// Schema identifier.
    pub schema_version: String,
    /// Underlying Mazurkiewicz trace-equivalence report.
    pub trace_report: TraceEquivalenceReport,
    /// Whether both traces produce identical strict-replay outcomes.
    pub replay_equivalent: bool,
    /// Number of events verified through [`ReplayEngine`] in [`ReplayMode::Strict`].
    pub replayed_event_count: u64,
    /// Content hash of the canonicalized replay event stream when equivalent.
    pub canonical_replay_hash: Option<ContentHash>,
    /// Refusal detail when `replay_equivalent` is `false`.
    pub refusal: Option<ReplayEquivalenceRefusal>,
}

/// Fail-closed errors raised during checker setup or trace validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MazurkiewiczEquivalenceError {
    /// Duplicate event declaration supplied to [`MazurkiewiczEquivalenceChecker::from_declarations`].
    DuplicateEventDeclaration(TraceEventId),
    /// A `happens_before` edge had identical endpoints `event -> event`.
    HappensBeforeSelfLoop(TraceEventId),
    /// A `happens_before` edge referenced an event not declared in the relation.
    UnknownHappensBeforeEvent(TraceEventId),
    /// The `happens_before` edges contain a directed cycle.
    HappensBeforeCycle { cycle: Vec<TraceEventId> },
    /// A trace contained an event identifier not declared in the independence
    /// relation (fail-closed: unknown events cannot be assumed independent).
    UnknownTraceEvent {
        side: TraceSide,
        position: usize,
        event_id: TraceEventId,
    },
    /// Event-level comparison encountered the same event identifier more than
    /// once in a single trace.
    DuplicateEventInEventLevelTrace {
        side: TraceSide,
        event_id: TraceEventId,
        first_position: usize,
        duplicate_position: usize,
    },
    /// Direct normalization failed because the trace violated an explicit
    /// `happens_before` edge.
    TraceViolatesHappensBefore(ViolatedHappensBefore),
    /// Underlying [`NondeterminismTrace`] failed fail-closed replay validation.
    InvalidReplayTrace(ReplayError),
    /// Trace event vector length disagreed with supplied [`TraceEventId`] slice.
    TraceEventIdLengthMismatch {
        trace_events: usize,
        event_ids: usize,
    },
    /// Error propagated from [`TraceIndependenceError`].
    Independence(TraceIndependenceError),
}

impl From<TraceIndependenceError> for MazurkiewiczEquivalenceError {
    fn from(value: TraceIndependenceError) -> Self {
        Self::Independence(value)
    }
}

impl fmt::Display for MazurkiewiczEquivalenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateEventDeclaration(id) => {
                write!(f, "duplicate trace event declaration: {id}")
            }
            Self::HappensBeforeSelfLoop(id) => {
                write!(f, "happens_before self-loop is forbidden: {id} -> {id}")
            }
            Self::UnknownHappensBeforeEvent(id) => {
                write!(f, "happens_before references undeclared event: {id}")
            }
            Self::HappensBeforeCycle { cycle } => {
                let path: Vec<&str> = cycle.iter().map(TraceEventId::as_str).collect();
                write!(
                    f,
                    "happens_before graph contains cycle: {}",
                    path.join(" -> ")
                )
            }
            Self::UnknownTraceEvent {
                side,
                position,
                event_id,
            } => write!(
                f,
                "undeclared event `{event_id}` at position {position} in {side:?} trace"
            ),
            Self::DuplicateEventInEventLevelTrace {
                side,
                event_id,
                first_position,
                duplicate_position,
            } => write!(
                f,
                "duplicate event `{event_id}` in EventLevel {side:?} trace (positions {first_position} and {duplicate_position})"
            ),
            Self::TraceViolatesHappensBefore(v) => write!(
                f,
                "trace violates happens_before edge {} (before at {}, after at {})",
                v.edge, v.before_position, v.after_position
            ),
            Self::InvalidReplayTrace(err) => write!(f, "invalid replay trace: {err}"),
            Self::TraceEventIdLengthMismatch {
                trace_events,
                event_ids,
            } => write!(
                f,
                "replay trace has {trace_events} events but {event_ids} event ids were supplied"
            ),
            Self::Independence(err) => write!(f, "trace independence error: {err}"),
        }
    }
}

impl std::error::Error for MazurkiewiczEquivalenceError {}

#[derive(Debug, Clone)]
enum DependenceBacking {
    /// Declaration-backed O(n log n) bucketed dependence representation:
    /// avoids O(n^2) pairwise materialization even on dense conflict graphs.
    Declarations(BTreeMap<TraceEventId, TraceEventDeclaration>),
    /// Pairwise relation-backed representation directly consuming an HH.1
    /// [`TraceIndependenceRelation`].
    Relation {
        relation: TraceIndependenceRelation,
        dependent_neighbors: BTreeMap<TraceEventId, BTreeSet<TraceEventId>>,
    },
}

/// Deterministic Mazurkiewicz trace-equivalence checker combining HH.1 static
/// independence with explicit `happens_before` causal edges.
#[derive(Debug, Clone)]
pub struct MazurkiewiczEquivalenceChecker {
    events: BTreeSet<TraceEventId>,
    backing: DependenceBacking,
    happens_before: HappensBeforeGraph,
}

impl MazurkiewiczEquivalenceChecker {
    /// Construct a checker directly from an HH.1 [`TraceIndependenceRelation`]
    /// and explicit `happens_before` edges.
    pub fn from_relation<I>(
        relation: TraceIndependenceRelation,
        happens_before: I,
    ) -> Result<Self, MazurkiewiczEquivalenceError>
    where
        I: IntoIterator<Item = HappensBeforeEdge>,
    {
        let events = relation.events.clone();
        let happens_before = HappensBeforeGraph::new(&events, happens_before)?;

        let mut dependent_neighbors: BTreeMap<TraceEventId, BTreeSet<TraceEventId>> =
            BTreeMap::new();
        for pair in &relation.dependent_pairs {
            dependent_neighbors
                .entry(pair.first.clone())
                .or_default()
                .insert(pair.second.clone());
            dependent_neighbors
                .entry(pair.second.clone())
                .or_default()
                .insert(pair.first.clone());
        }

        Ok(Self {
            events,
            backing: DependenceBacking::Relation {
                relation,
                dependent_neighbors,
            },
            happens_before,
        })
    }

    /// Construct a checker from static [`TraceEventDeclaration`]s and explicit
    /// `happens_before` edges.
    ///
    /// Computing Foata normal forms through this representation runs in
    /// `O(n log n)` time even when many events share an [`EffectKind`] or
    /// [`IfcLabelDependency`], because step depths are tracked per effect kind
    /// and per IFC label rather than via a dense pairwise matrix.
    pub fn from_declarations<D, H>(
        declarations: D,
        happens_before: H,
    ) -> Result<Self, MazurkiewiczEquivalenceError>
    where
        D: IntoIterator<Item = TraceEventDeclaration>,
        H: IntoIterator<Item = HappensBeforeEdge>,
    {
        let mut map = BTreeMap::new();
        for decl in declarations {
            if map.insert(decl.event_id.clone(), decl.clone()).is_some() {
                return Err(MazurkiewiczEquivalenceError::DuplicateEventDeclaration(
                    decl.event_id,
                ));
            }
        }
        let events: BTreeSet<TraceEventId> = map.keys().cloned().collect();
        let happens_before = HappensBeforeGraph::new(&events, happens_before)?;

        Ok(Self {
            events,
            backing: DependenceBacking::Declarations(map),
            happens_before,
        })
    }

    /// Declared event alphabet accepted by this checker.
    pub fn declared_events(&self) -> &BTreeSet<TraceEventId> {
        &self.events
    }

    /// Validated `happens_before` partial order consulted by this checker.
    pub fn happens_before(&self) -> &HappensBeforeGraph {
        &self.happens_before
    }

    /// Whether two events commute under BOTH the static independence relation
    /// AND the explicit `happens_before` partial order.
    pub fn effective_commute(&self, left: &TraceEventId, right: &TraceEventId) -> bool {
        if left == right || !self.events.contains(left) || !self.events.contains(right) {
            return false;
        }
        if self.happens_before.orders(left, right) || self.happens_before.orders(right, left) {
            return false;
        }
        self.static_dependency_reasons(left, right).is_empty()
    }

    /// Static dependency reasons (shared effects / shared IFC labels) between
    /// two distinct declared events.
    pub fn static_dependency_reasons(
        &self,
        left: &TraceEventId,
        right: &TraceEventId,
    ) -> BTreeSet<TraceDependencyReason> {
        if left == right {
            return BTreeSet::new();
        }
        match &self.backing {
            DependenceBacking::Relation { relation, .. } => relation
                .decision(left, right)
                .map(|decision| decision.dependency_reasons.clone())
                .unwrap_or_default(),
            DependenceBacking::Declarations(decls) => {
                let (Some(left_decl), Some(right_decl)) = (decls.get(left), decls.get(right))
                else {
                    return BTreeSet::new();
                };
                let mut reasons = BTreeSet::new();
                for effect in left_decl
                    .effect_set
                    .intersection(&right_decl.effect_set)
                    .iter()
                {
                    reasons.insert(TraceDependencyReason::SharedEffect(effect));
                }
                for label in left_decl
                    .ifc_label_dependencies
                    .intersection(&right_decl.ifc_label_dependencies)
                {
                    reasons.insert(TraceDependencyReason::SharedIfcLabel(label.clone()));
                }
                reasons
            }
        }
    }

    fn validate_trace(
        &self,
        trace: &[TraceEventId],
        side: TraceSide,
        granularity: TraceComparisonGranularity,
    ) -> Result<(), MazurkiewiczEquivalenceError> {
        let mut seen_first: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        for (pos, event_id) in trace.iter().enumerate() {
            if !self.events.contains(event_id) {
                return Err(MazurkiewiczEquivalenceError::UnknownTraceEvent {
                    side,
                    position: pos,
                    event_id: event_id.clone(),
                });
            }
            if granularity == TraceComparisonGranularity::EventLevel
                && let Some(&first_position) = seen_first.get(event_id)
            {
                return Err(
                    MazurkiewiczEquivalenceError::DuplicateEventInEventLevelTrace {
                        side,
                        event_id: event_id.clone(),
                        first_position,
                        duplicate_position: pos,
                    },
                );
            }
            seen_first.entry(event_id).or_insert(pos);
        }
        Ok(())
    }

    /// Detect every direct and transitive `happens_before` edge crossed by `trace`
    /// in O((n + |V_hb| + |E_hb|) log n) time.
    fn find_happens_before_violations(
        &self,
        trace: &[TraceEventId],
        side: TraceSide,
    ) -> Vec<ViolatedHappensBefore> {
        let mut first_pos: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        let mut last_pos: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        for (idx, event_id) in trace.iter().enumerate() {
            first_pos.entry(event_id).or_insert(idx);
            last_pos.insert(event_id, idx);
        }

        let mut violations = Vec::new();

        for edge in &self.happens_before.direct_edges {
            if let (Some(&before_last), Some(&after_first)) =
                (last_pos.get(&edge.before), first_pos.get(&edge.after))
                && before_last > after_first
            {
                violations.push(ViolatedHappensBefore {
                    side,
                    edge: edge.clone(),
                    causal_chain: vec![edge.clone()],
                    before_position: before_last,
                    after_position: after_first,
                });
            }
        }

        // Only absent intermediate nodes can create a transitive violation
        // without already violating a direct edge between present nodes.
        let has_absent_hb_node = self
            .happens_before
            .topo_order
            .iter()
            .any(|node| !first_pos.contains_key(node));
        if has_absent_hb_node {
            // Reverse-topological DP over absent nodes: for each absent node `a`,
            // store `(min_first_pos, target_present_node, next_hop)` for the
            // earliest-occurring present descendant reachable via absent hops.
            let mut absent_earliest: BTreeMap<
                &TraceEventId,
                (usize, &TraceEventId, &TraceEventId),
            > = BTreeMap::new();
            for node in self.happens_before.topo_order.iter().rev() {
                if first_pos.contains_key(node) {
                    continue;
                }
                let Some(children) = self.happens_before.outgoing.get(node) else {
                    continue;
                };
                let mut best: Option<(usize, &TraceEventId, &TraceEventId)> = None;
                for child in children {
                    let candidate = if let Some(&pos) = first_pos.get(child) {
                        Some((pos, child, child))
                    } else {
                        absent_earliest
                            .get(child)
                            .map(|&(pos, target, _)| (pos, target, child))
                    };
                    if let Some(cand) = candidate
                        && best.is_none_or(|cur| (cand.0, cand.1) < (cur.0, cur.1))
                    {
                        best = Some(cand);
                    }
                }
                if let Some(best) = best {
                    absent_earliest.insert(node, best);
                }
            }

            let mut reported_pairs: BTreeSet<(&TraceEventId, &TraceEventId)> = BTreeSet::new();
            for (before_node, children) in &self.happens_before.outgoing {
                let Some(&before_last) = last_pos.get(before_node) else {
                    continue;
                };
                for absent_child in children {
                    if first_pos.contains_key(absent_child) {
                        continue;
                    }
                    let Some(&(after_first, target, _)) = absent_earliest.get(absent_child) else {
                        continue;
                    };
                    if before_last > after_first && reported_pairs.insert((before_node, target)) {
                        let mut chain = vec![HappensBeforeEdge {
                            before: before_node.clone(),
                            after: absent_child.clone(),
                        }];
                        let mut cursor = absent_child;
                        while cursor != target {
                            let &(_, _, next_hop) = absent_earliest
                                .get(cursor)
                                .expect("absent_earliest witness chain must reach target");
                            chain.push(HappensBeforeEdge {
                                before: cursor.clone(),
                                after: next_hop.clone(),
                            });
                            cursor = next_hop;
                        }
                        violations.push(ViolatedHappensBefore {
                            side,
                            edge: HappensBeforeEdge {
                                before: before_node.clone(),
                                after: target.clone(),
                            },
                            causal_chain: chain,
                            before_position: before_last,
                            after_position: after_first,
                        });
                    }
                }
            }
        }

        violations.sort();
        violations
    }

    /// Compute the Cartier-Foata normal form and per-occurrence step assignments
    /// for a validated trace (already verified to respect `happens_before`) in
    /// O((n + |E_hb|) log n) time for declaration-backed checkers.
    fn compute_foata_with_steps(
        &self,
        trace: &[TraceEventId],
        granularity: TraceComparisonGranularity,
    ) -> (FoataNormalForm, Vec<usize>) {
        let mut present_events: BTreeSet<&TraceEventId> = BTreeSet::new();
        for event_id in trace {
            present_events.insert(event_id);
        }

        let mut max_step_by_event: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        let mut max_step_by_effect: BTreeMap<EffectKind, usize> = BTreeMap::new();
        let mut max_step_by_label: BTreeMap<&IfcLabelDependency, usize> = BTreeMap::new();
        // Memoized max step of any present causal ancestor reachable through
        // absent intermediate `happens_before` nodes (valid because all present
        // ancestors of any event already finished before its first occurrence).
        let mut absent_ancestor_max_step: BTreeMap<&TraceEventId, Option<usize>> = BTreeMap::new();
        let mut steps: Vec<BTreeSet<TraceEventId>> = Vec::new();
        let mut occurrence_steps: Vec<usize> = Vec::with_capacity(trace.len());

        for event_id in trace {
            let mut next_step = 0usize;

            // Self-dependence: repeated occurrences of the same event ID never commute.
            if let Some(&prev) = max_step_by_event.get(event_id) {
                next_step = next_step.max(prev + 1);
            }

            // Explicit happens-before predecessors (direct and via absent intermediates).
            if let Some(preds) = self.happens_before.incoming.get(event_id) {
                for pred in preds {
                    if present_events.contains(pred) {
                        if let Some(&prev) = max_step_by_event.get(pred) {
                            next_step = next_step.max(prev + 1);
                        }
                    } else if let Some(prev) = Self::resolve_absent_ancestor_max_step(
                        pred,
                        &self.happens_before.incoming,
                        &present_events,
                        &max_step_by_event,
                        &mut absent_ancestor_max_step,
                    ) {
                        next_step = next_step.max(prev + 1);
                    }
                }
            }

            // Static dependence from EffectSet + IfcLabelDependency (or Relation).
            match &self.backing {
                DependenceBacking::Declarations(decls) => {
                    let decl = &decls[event_id];
                    for effect in decl.effect_set.iter() {
                        if let Some(&prev) = max_step_by_effect.get(&effect) {
                            next_step = next_step.max(prev + 1);
                        }
                    }
                    for label in &decl.ifc_label_dependencies {
                        if let Some(&prev) = max_step_by_label.get(label) {
                            next_step = next_step.max(prev + 1);
                        }
                    }
                    for effect in decl.effect_set.iter() {
                        max_step_by_effect
                            .entry(effect)
                            .and_modify(|s| *s = (*s).max(next_step))
                            .or_insert(next_step);
                    }
                    for label in &decl.ifc_label_dependencies {
                        max_step_by_label
                            .entry(label)
                            .and_modify(|s| *s = (*s).max(next_step))
                            .or_insert(next_step);
                    }
                }
                DependenceBacking::Relation {
                    dependent_neighbors,
                    ..
                } => {
                    if let Some(neighbors) = dependent_neighbors.get(event_id) {
                        for neighbor in neighbors {
                            if let Some(&prev) = max_step_by_event.get(neighbor) {
                                next_step = next_step.max(prev + 1);
                            }
                        }
                    }
                }
            }

            max_step_by_event.insert(event_id, next_step);
            if next_step == steps.len() {
                steps.push(BTreeSet::new());
            }
            let inserted = steps[next_step].insert(event_id.clone());
            debug_assert!(
                inserted,
                "Foata invariant violated: duplicate event placed in same step"
            );
            occurrence_steps.push(next_step);
        }

        let foata = FoataNormalForm {
            schema_version: FOATA_NORMAL_FORM_SCHEMA_VERSION.to_string(),
            granularity,
            steps,
            event_count: trace.len(),
        };
        (foata, occurrence_steps)
    }

    /// Iteratively resolve and memoize the maximum Foata step among all present
    /// causal ancestors of an absent `happens_before` node.
    fn resolve_absent_ancestor_max_step<'a>(
        start: &'a TraceEventId,
        incoming: &'a BTreeMap<TraceEventId, BTreeSet<TraceEventId>>,
        present_events: &BTreeSet<&'a TraceEventId>,
        max_step_by_event: &BTreeMap<&'a TraceEventId, usize>,
        memo: &mut BTreeMap<&'a TraceEventId, Option<usize>>,
    ) -> Option<usize> {
        if let Some(&cached) = memo.get(start) {
            return cached;
        }
        let mut stack: Vec<(&'a TraceEventId, bool)> = vec![(start, false)];
        while let Some((node, expanded)) = stack.pop() {
            if memo.contains_key(node) {
                continue;
            }
            if !expanded {
                stack.push((node, true));
                if let Some(preds) = incoming.get(node) {
                    for pred in preds {
                        if !present_events.contains(pred) && !memo.contains_key(pred) {
                            stack.push((pred, false));
                        }
                    }
                }
            } else {
                let mut best: Option<usize> = None;
                if let Some(preds) = incoming.get(node) {
                    for pred in preds {
                        let cand = if present_events.contains(pred) {
                            max_step_by_event.get(pred).copied()
                        } else {
                            memo.get(pred).copied().flatten()
                        };
                        if let Some(step) = cand {
                            best = Some(best.map_or(step, |cur| cur.max(step)));
                        }
                    }
                }
                memo.insert(node, best);
            }
        }
        memo.get(start).copied().flatten()
    }

    /// Normalize a single trace into its canonical Cartier-Foata normal form.
    ///
    /// Fails closed if the trace contains undeclared events, violates
    /// `EventLevel` uniqueness, or crosses any explicit `happens_before` edge.
    pub fn normalize(
        &self,
        trace: &[TraceEventId],
        granularity: TraceComparisonGranularity,
    ) -> Result<FoataNormalForm, MazurkiewiczEquivalenceError> {
        self.validate_trace(trace, TraceSide::Left, granularity)?;
        if let Some(violation) = self
            .find_happens_before_violations(trace, TraceSide::Left)
            .into_iter()
            .next()
        {
            return Err(MazurkiewiczEquivalenceError::TraceViolatesHappensBefore(
                violation,
            ));
        }
        let (foata, _) = self.compute_foata_with_steps(trace, granularity);
        Ok(foata)
    }

    /// Constructively locate a concrete dependent pair `(a, b)` whose relative
    /// order flipped between `left` and `right` when their Foata normal forms
    /// differ on the same event multiset.
    fn find_dependent_order_conflict(
        &self,
        left: &[TraceEventId],
        right: &[TraceEventId],
        left_foata: &FoataNormalForm,
        right_foata: &FoataNormalForm,
    ) -> Option<DependentOrderConflict> {
        // Locate the first Foata step where the two normal forms diverge.
        let max_steps = left_foata.steps.len().max(right_foata.steps.len());
        let empty_step = BTreeSet::new();
        let mut witness_event: Option<(TraceEventId, usize, bool)> = None;
        for step_idx in 0..max_steps {
            let l_step = left_foata.steps.get(step_idx).unwrap_or(&empty_step);
            let r_step = right_foata.steps.get(step_idx).unwrap_or(&empty_step);
            if l_step == r_step {
                continue;
            }
            // Pick the lexicographically smallest event present in one side's
            // step but delayed on the other side.
            let left_only = l_step.difference(r_step).next();
            let right_only = r_step.difference(l_step).next();
            match (left_only, right_only) {
                (Some(l), Some(r)) if l <= r => {
                    witness_event = Some((l.clone(), step_idx, true));
                }
                (Some(_), Some(r)) => {
                    witness_event = Some((r.clone(), step_idx, false));
                }
                (Some(l), None) => {
                    witness_event = Some((l.clone(), step_idx, true));
                }
                (None, Some(r)) => {
                    witness_event = Some((r.clone(), step_idx, false));
                }
                (None, None) => continue,
            }
            break;
        }
        let (anchor, divergent_step, anchor_earlier_in_left) = witness_event?;

        // Determine which occurrence index `k` of `anchor` sits at `divergent_step`.
        let earlier_foata = if anchor_earlier_in_left {
            left_foata
        } else {
            right_foata
        };
        let occurrence_rank = earlier_foata.steps[..divergent_step]
            .iter()
            .filter(|step| step.contains(&anchor))
            .count();

        fn counts_before<'a>(
            seq: &'a [TraceEventId],
            anchor: &TraceEventId,
            occurrence_rank: usize,
        ) -> BTreeMap<&'a TraceEventId, usize> {
            let mut counts: BTreeMap<&'a TraceEventId, usize> = BTreeMap::new();
            let mut seen_anchor = 0usize;
            for item in seq {
                if item == anchor {
                    if seen_anchor == occurrence_rank {
                        break;
                    }
                    seen_anchor += 1;
                }
                *counts.entry(item).or_insert(0) += 1;
            }
            counts
        }

        let left_before = counts_before(left, &anchor, occurrence_rank);
        let right_before = counts_before(right, &anchor, occurrence_rank);

        // Find the lexicographically smallest event `other` dependent on
        // `anchor` whose count prior to `anchor`'s occurrence differs.
        let mut candidates: BTreeSet<&TraceEventId> = BTreeSet::new();
        candidates.extend(left_before.keys().copied());
        candidates.extend(right_before.keys().copied());

        for other in candidates {
            if *other == anchor {
                continue;
            }
            let lc = left_before.get(other).copied().unwrap_or(0);
            let rc = right_before.get(other).copied().unwrap_or(0);
            if lc == rc {
                continue;
            }
            let reasons = self.static_dependency_reasons(&anchor, other);
            if reasons.is_empty() {
                continue;
            }
            let pair = TraceEventPair::new(anchor.clone(), other.clone())
                .expect("distinct events form a canonical pair");
            let (left_first, right_first) = if lc < rc {
                (anchor.clone(), other.clone())
            } else {
                (other.clone(), anchor.clone())
            };
            return Some(DependentOrderConflict {
                pair,
                left_first,
                right_first,
                reasons,
            });
        }

        None
    }

    /// Check whether `left` and `right` are Mazurkiewicz-equivalent while
    /// strictly enforcing every explicit `happens_before` edge.
    pub fn check_equivalence(
        &self,
        left: &[TraceEventId],
        right: &[TraceEventId],
        granularity: TraceComparisonGranularity,
    ) -> Result<TraceEquivalenceReport, MazurkiewiczEquivalenceError> {
        self.validate_trace(left, TraceSide::Left, granularity)?;
        self.validate_trace(right, TraceSide::Right, granularity)?;

        let mut reasons: Vec<EquivalenceRefusalReason> = Vec::new();
        let mut audit_events: Vec<TraceEquivalenceAuditEvent> = Vec::new();

        // 1. Always consult the explicit happens_before partial order first.
        let left_hb_violations = self.find_happens_before_violations(left, TraceSide::Left);
        let right_hb_violations = self.find_happens_before_violations(right, TraceSide::Right);
        for v in &left_hb_violations {
            audit_events.push(TraceEquivalenceAuditEvent {
                event_kind: "happens_before_violation".to_string(),
                detail: format!(
                    "refused Left trace: permutation crossed happens_before edge {} (before@{}, after@{}; total_hb_edges={})",
                    v.edge,
                    v.before_position,
                    v.after_position,
                    self.happens_before.direct_edges.len()
                ),
                violated_edge: Some(v.edge.clone()),
            });
            reasons.push(EquivalenceRefusalReason::HappensBeforeViolation(v.clone()));
        }
        for v in &right_hb_violations {
            audit_events.push(TraceEquivalenceAuditEvent {
                event_kind: "happens_before_violation".to_string(),
                detail: format!(
                    "refused Right trace: permutation crossed happens_before edge {} (before@{}, after@{}; total_hb_edges={})",
                    v.edge,
                    v.before_position,
                    v.after_position,
                    self.happens_before.direct_edges.len()
                ),
                violated_edge: Some(v.edge.clone()),
            });
            reasons.push(EquivalenceRefusalReason::HappensBeforeViolation(v.clone()));
        }

        // 2. Compare event multisets in O(n log n).
        let mut left_counts: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        for event_id in left {
            *left_counts.entry(event_id).or_insert(0) += 1;
        }
        let mut right_counts: BTreeMap<&TraceEventId, usize> = BTreeMap::new();
        for event_id in right {
            *right_counts.entry(event_id).or_insert(0) += 1;
        }
        let mut multiset_matches = true;
        if left_counts != right_counts {
            multiset_matches = false;
            let mut all_keys: BTreeSet<&TraceEventId> = BTreeSet::new();
            all_keys.extend(left_counts.keys().copied());
            all_keys.extend(right_counts.keys().copied());
            for key in all_keys {
                let lc = left_counts.get(key).copied().unwrap_or(0);
                let rc = right_counts.get(key).copied().unwrap_or(0);
                if lc != rc {
                    audit_events.push(TraceEquivalenceAuditEvent {
                        event_kind: "event_multiset_mismatch".to_string(),
                        detail: format!("event `{key}` count mismatch: left={lc}, right={rc}"),
                        violated_edge: None,
                    });
                    reasons.push(EquivalenceRefusalReason::EventMultisetMismatch {
                        event_id: key.clone(),
                        left_count: lc,
                        right_count: rc,
                    });
                }
            }
        }

        // 3. Compute Foata normal forms for valid sides.
        let left_foata = if left_hb_violations.is_empty() {
            Some(self.compute_foata_with_steps(left, granularity).0)
        } else {
            None
        };
        let right_foata = if right_hb_violations.is_empty() {
            Some(self.compute_foata_with_steps(right, granularity).0)
        } else {
            None
        };

        let left_hash = left_foata.as_ref().map(FoataNormalForm::content_hash);
        let right_hash = right_foata.as_ref().map(FoataNormalForm::content_hash);

        if reasons.is_empty() {
            let l_foata = left_foata
                .as_ref()
                .expect("valid left trace produced a Foata normal form");
            let r_foata = right_foata
                .as_ref()
                .expect("valid right trace produced a Foata normal form");
            let l_hash = left_hash.expect("left Foata hash");
            let r_hash = right_hash.expect("right Foata hash");
            if l_foata == r_foata && l_hash == r_hash {
                let step_count = l_foata.steps.len();
                audit_events.push(TraceEquivalenceAuditEvent {
                    event_kind: "equivalent".to_string(),
                    detail: format!(
                        "traces verified Mazurkiewicz-equivalent (foata_hash={}, steps={}, hb_edges={})",
                        l_hash.to_hex(),
                        step_count,
                        self.happens_before.direct_edges.len()
                    ),
                    violated_edge: None,
                });
                return Ok(TraceEquivalenceReport {
                    schema_version: TRACE_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                    granularity,
                    happens_before_edges: self.happens_before.direct_edges.clone(),
                    event_count_left: left.len(),
                    event_count_right: right.len(),
                    left_foata,
                    right_foata,
                    audit_events,
                    verdict: EquivalenceVerdict::Equivalent {
                        normal_form_hash: l_hash,
                        step_count,
                    },
                });
            }

            if multiset_matches
                && let Some(conflict) =
                    self.find_dependent_order_conflict(left, right, l_foata, r_foata)
            {
                audit_events.push(TraceEquivalenceAuditEvent {
                    event_kind: "dependent_order_violation".to_string(),
                    detail: format!(
                        "refused dependent pair ({}, {}): left_first={}, right_first={}",
                        conflict.pair.first,
                        conflict.pair.second,
                        conflict.left_first,
                        conflict.right_first
                    ),
                    violated_edge: None,
                });
                reasons.push(EquivalenceRefusalReason::DependentOrderViolation(conflict));
            }
        }

        reasons.sort();
        reasons.dedup();
        Ok(TraceEquivalenceReport {
            schema_version: TRACE_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
            granularity,
            happens_before_edges: self.happens_before.direct_edges.clone(),
            event_count_left: left.len(),
            event_count_right: right.len(),
            left_foata,
            right_foata,
            audit_events,
            verdict: EquivalenceVerdict::NonEquivalent {
                reasons,
                left_normal_form_hash: left_hash,
                right_normal_form_hash: right_hash,
            },
        })
    }

    /// Reorder a finalized [`NondeterminismTrace`] into canonical Foata normal-
    /// form order while preserving every event's `(source, value, component)`
    /// payload and `deterministic_witness`.
    pub fn canonicalize_nondeterminism_trace(
        &self,
        trace: &NondeterminismTrace,
        event_ids: &[TraceEventId],
        granularity: TraceComparisonGranularity,
    ) -> Result<NondeterminismTrace, MazurkiewiczEquivalenceError> {
        trace
            .validate_for_replay()
            .map_err(MazurkiewiczEquivalenceError::InvalidReplayTrace)?;
        if trace.events.len() != event_ids.len() {
            return Err(MazurkiewiczEquivalenceError::TraceEventIdLengthMismatch {
                trace_events: trace.events.len(),
                event_ids: event_ids.len(),
            });
        }
        self.validate_trace(event_ids, TraceSide::Left, granularity)?;
        if let Some(violation) = self
            .find_happens_before_violations(event_ids, TraceSide::Left)
            .into_iter()
            .next()
        {
            return Err(MazurkiewiczEquivalenceError::TraceViolatesHappensBefore(
                violation,
            ));
        }

        let (_, occurrence_steps) = self.compute_foata_with_steps(event_ids, granularity);
        let mut order: Vec<(usize, &TraceEventId, usize)> = occurrence_steps
            .into_iter()
            .enumerate()
            .map(|(idx, step)| (step, &event_ids[idx], idx))
            .collect();
        order.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        let mut canonical = NondeterminismTrace::new(trace.session_id.clone());
        canonical.capture_started_vts = trace.capture_started_vts;
        canonical.deterministic_witness = trace.deterministic_witness;

        for (new_seq, (_, _, orig_idx)) in order.into_iter().enumerate() {
            let orig = &trace.events[orig_idx];
            let vts = trace.capture_started_vts.saturating_add(new_seq as u64);
            canonical.capture(
                orig.source.clone(),
                orig.value.clone(),
                vts,
                orig.component.clone(),
            );
        }
        let end_vts = trace
            .capture_started_vts
            .saturating_add(canonical.events.len() as u64);
        canonical.finalise(end_vts);
        canonical
            .validate_for_replay()
            .map_err(MazurkiewiczEquivalenceError::InvalidReplayTrace)?;
        Ok(canonical)
    }

    /// Verify end-to-end replay invariance across two finalized
    /// [`NondeterminismTrace`] runs:
    /// 1. Both traces pass [`NondeterminismTrace::validate_for_replay`].
    /// 2. Their event-ID sequences are Mazurkiewicz-equivalent under the
    ///    independence relation and `happens_before` partial order.
    /// 3. Their canonicalized Foata streams carry identical `(source, value,
    ///    component)` payloads and `deterministic_witness`.
    /// 4. Feeding canonicalized right events into a [`ReplayMode::Strict`]
    ///    [`ReplayEngine`] initialized from canonicalized left completes with
    ///    zero divergences.
    pub fn verify_replay_equivalence(
        &self,
        left_trace: &NondeterminismTrace,
        left_ids: &[TraceEventId],
        right_trace: &NondeterminismTrace,
        right_ids: &[TraceEventId],
        granularity: TraceComparisonGranularity,
    ) -> Result<ReplayEquivalenceReport, MazurkiewiczEquivalenceError> {
        left_trace
            .validate_for_replay()
            .map_err(MazurkiewiczEquivalenceError::InvalidReplayTrace)?;
        right_trace
            .validate_for_replay()
            .map_err(MazurkiewiczEquivalenceError::InvalidReplayTrace)?;
        if left_trace.events.len() != left_ids.len() {
            return Err(MazurkiewiczEquivalenceError::TraceEventIdLengthMismatch {
                trace_events: left_trace.events.len(),
                event_ids: left_ids.len(),
            });
        }
        if right_trace.events.len() != right_ids.len() {
            return Err(MazurkiewiczEquivalenceError::TraceEventIdLengthMismatch {
                trace_events: right_trace.events.len(),
                event_ids: right_ids.len(),
            });
        }

        let trace_report = self.check_equivalence(left_ids, right_ids, granularity)?;
        if let EquivalenceVerdict::NonEquivalent { reasons, .. } = &trace_report.verdict {
            return Ok(ReplayEquivalenceReport {
                schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                refusal: Some(ReplayEquivalenceRefusal::TraceNotEquivalent(
                    reasons.clone(),
                )),
                trace_report,
                replay_equivalent: false,
                replayed_event_count: 0,
                canonical_replay_hash: None,
            });
        }

        if left_trace.deterministic_witness != right_trace.deterministic_witness {
            return Ok(ReplayEquivalenceReport {
                schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                trace_report,
                replay_equivalent: false,
                replayed_event_count: 0,
                canonical_replay_hash: None,
                refusal: Some(ReplayEquivalenceRefusal::DeterministicWitnessMismatch {
                    left: left_trace.deterministic_witness,
                    right: right_trace.deterministic_witness,
                }),
            });
        }

        let canonical_left =
            self.canonicalize_nondeterminism_trace(left_trace, left_ids, granularity)?;
        let canonical_right =
            self.canonicalize_nondeterminism_trace(right_trace, right_ids, granularity)?;
        let canonical_ids = trace_report
            .left_foata
            .as_ref()
            .expect("equivalent report includes left Foata normal form")
            .canonical_sequence();

        for (idx, (l_ev, r_ev)) in canonical_left
            .events
            .iter()
            .zip(canonical_right.events.iter())
            .enumerate()
        {
            if l_ev.source != r_ev.source
                || l_ev.value != r_ev.value
                || l_ev.component != r_ev.component
            {
                return Ok(ReplayEquivalenceReport {
                    schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                    trace_report,
                    replay_equivalent: false,
                    replayed_event_count: idx as u64,
                    canonical_replay_hash: None,
                    refusal: Some(ReplayEquivalenceRefusal::CanonicalPayloadMismatch {
                        canonical_index: idx,
                        event_id: canonical_ids[idx].clone(),
                        left_source: l_ev.source.clone(),
                        right_source: r_ev.source.clone(),
                        left_component: l_ev.component.clone(),
                        right_component: r_ev.component.clone(),
                    }),
                });
            }
        }

        let mut engine = ReplayEngine::new(canonical_left.clone(), ReplayMode::Strict);
        for event in &canonical_right.events {
            if let Err(err) = engine.replay_next(event.source.clone(), &event.value) {
                return Ok(ReplayEquivalenceReport {
                    schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                    trace_report,
                    replay_equivalent: false,
                    replayed_event_count: engine.replayed_events,
                    canonical_replay_hash: None,
                    refusal: Some(ReplayEquivalenceRefusal::ReplayExecutionError(err)),
                });
            }
        }
        if let Err(err) =
            engine.verify_deterministic_witness(&canonical_right.deterministic_witness)
        {
            return Ok(ReplayEquivalenceReport {
                schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
                trace_report,
                replay_equivalent: false,
                replayed_event_count: engine.replayed_events,
                canonical_replay_hash: None,
                refusal: Some(ReplayEquivalenceRefusal::ReplayExecutionError(err)),
            });
        }

        let replay_hash = canonical_replay_stream_hash(
            &canonical_left.events,
            &canonical_left.deterministic_witness,
        );
        Ok(ReplayEquivalenceReport {
            schema_version: REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION.to_string(),
            trace_report,
            replay_equivalent: engine.is_complete() && engine.divergences.is_empty(),
            replayed_event_count: engine.replayed_events,
            canonical_replay_hash: Some(replay_hash),
            refusal: None,
        })
    }
}

fn canonical_replay_stream_hash(
    events: &[TraceEvent],
    witness: &DeterministicEventWitness,
) -> ContentHash {
    let mut buf = Vec::new();
    append_string(&mut buf, REPLAY_EQUIVALENCE_REPORT_SCHEMA_VERSION);
    append_u64(&mut buf, witness.event_count);
    append_u64(&mut buf, witness.digest);
    append_u64(&mut buf, events.len() as u64);
    for event in events {
        append_u64(&mut buf, event.sequence);
        append_string(&mut buf, event.source.as_str());
        append_len_prefixed(&mut buf, &event.value);
        append_string(&mut buf, &event.component);
    }
    ContentHash::compute(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::effect_set::EffectSet;

    fn eid(name: &str) -> TraceEventId {
        TraceEventId::new(name).unwrap()
    }

    fn lbl(name: &str) -> IfcLabelDependency {
        IfcLabelDependency::new(name).unwrap()
    }

    fn decl(name: &str, effects: &[EffectKind], labels: &[&str]) -> TraceEventDeclaration {
        TraceEventDeclaration::new(
            eid(name),
            EffectSet::from_iter_of(effects.iter().copied()),
            labels.iter().map(|s| lbl(s)).collect(),
        )
    }

    fn hb(before: &str, after: &str) -> HappensBeforeEdge {
        HappensBeforeEdge::new(eid(before), eid(after)).unwrap()
    }

    fn ids(names: &[&str]) -> Vec<TraceEventId> {
        names.iter().map(|s| eid(s)).collect()
    }

    #[test]
    fn mazurkiewicz_checker_identical_traces_are_equivalent() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["alpha"]),
                decl("b", &[EffectKind::NetConnect], &["beta"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["a", "b"]),
                &ids(&["a", "b"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        assert!(report.verdict.is_equivalent());
        assert_eq!(report.left_foata, report.right_foata);
        assert_eq!(
            report.left_foata.as_ref().unwrap().content_hash(),
            report.right_foata.as_ref().unwrap().content_hash()
        );
    }

    #[test]
    fn mazurkiewicz_checker_empty_traces_are_equivalent() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [decl("a", &[EffectKind::FsRead], &["alpha"])],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(&[], &[], TraceComparisonGranularity::EventLevel)
            .unwrap();
        assert!(matches!(
            report.verdict,
            EquivalenceVerdict::Equivalent { step_count: 0, .. }
        ));
    }

    #[test]
    fn mazurkiewicz_checker_independent_swap_is_equivalent() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("read_cfg", &[EffectKind::FsRead], &["cfg"]),
                decl("open_sock", &[EffectKind::NetConnect], &["net"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["read_cfg", "open_sock"]),
                &ids(&["open_sock", "read_cfg"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        assert!(matches!(
            report.verdict,
            EquivalenceVerdict::Equivalent { step_count: 1, .. }
        ));
        assert_eq!(
            report.left_foata.as_ref().unwrap().canonical_sequence(),
            ids(&["open_sock", "read_cfg"])
        );
    }

    #[test]
    fn mazurkiewicz_checker_shared_effect_swap_is_refused() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("r1", &[EffectKind::FsRead], &["a"]),
                decl("r2", &[EffectKind::FsRead], &["b"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["r1", "r2"]),
                &ids(&["r2", "r1"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert_eq!(reasons.len(), 1);
                match &reasons[0] {
                    EquivalenceRefusalReason::DependentOrderViolation(conflict) => {
                        assert_eq!(
                            conflict.pair,
                            TraceEventPair::new(eid("r1"), eid("r2")).unwrap()
                        );
                        assert_eq!(conflict.left_first, eid("r1"));
                        assert_eq!(conflict.right_first, eid("r2"));
                        assert!(
                            conflict
                                .reasons
                                .contains(&TraceDependencyReason::SharedEffect(EffectKind::FsRead))
                        );
                    }
                    other => panic!("expected DependentOrderViolation, got {other:?}"),
                }
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_shared_ifc_label_swap_is_refused() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("policy", &[EffectKind::PolicyRequest], &["secret"]),
                decl("clock", &[EffectKind::ClockRead], &["secret"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["policy", "clock"]),
                &ids(&["clock", "policy"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert!(matches!(
                    &reasons[0],
                    EquivalenceRefusalReason::DependentOrderViolation(c)
                        if c.reasons.contains(&TraceDependencyReason::SharedIfcLabel(lbl("secret")))
                ));
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_happens_before_edge_blocks_otherwise_independent_swap() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["alpha"]),
                decl("b", &[EffectKind::NetConnect], &["beta"]),
            ],
            [hb("a", "b")],
        )
        .unwrap();
        assert!(!checker.effective_commute(&eid("a"), &eid("b")));
        let report = checker
            .check_equivalence(
                &ids(&["a", "b"]),
                &ids(&["b", "a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    EquivalenceRefusalReason::HappensBeforeViolation(v)
                        if v.side == TraceSide::Right
                            && v.edge == hb("a", "b")
                            && v.before_position == 1
                            && v.after_position == 0
                )));
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_transitive_happens_before_blocks_swap_when_middle_omitted() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::FsWrite], &["l2"]),
                decl("c", &[EffectKind::NetConnect], &["l3"]),
            ],
            [hb("a", "b"), hb("b", "c")],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["a", "c"]),
                &ids(&["c", "a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    EquivalenceRefusalReason::HappensBeforeViolation(v)
                        if v.edge == hb("a", "c")
                            && v.causal_chain == vec![hb("a", "b"), hb("b", "c")]
                )));
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_both_sides_violating_happens_before_are_still_refused() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::NetConnect], &["l2"]),
            ],
            [hb("a", "b")],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["b", "a"]),
                &ids(&["b", "a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert_eq!(reasons.len(), 2);
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    EquivalenceRefusalReason::HappensBeforeViolation(v) if v.side == TraceSide::Left
                )));
                assert!(reasons.iter().any(|r| matches!(
                    r,
                    EquivalenceRefusalReason::HappensBeforeViolation(v) if v.side == TraceSide::Right
                )));
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_rejects_happens_before_self_loop() {
        assert_eq!(
            HappensBeforeEdge::new(eid("a"), eid("a")).unwrap_err(),
            MazurkiewiczEquivalenceError::HappensBeforeSelfLoop(eid("a"))
        );
    }

    #[test]
    fn mazurkiewicz_checker_rejects_happens_before_cycle() {
        let err = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::FsWrite], &["l2"]),
                decl("c", &[EffectKind::NetConnect], &["l3"]),
            ],
            [hb("a", "b"), hb("b", "c"), hb("c", "a")],
        )
        .unwrap_err();
        match err {
            MazurkiewiczEquivalenceError::HappensBeforeCycle { cycle } => {
                assert_eq!(cycle.len(), 4);
                assert_eq!(cycle.first(), cycle.last());
                let edges: BTreeSet<HappensBeforeEdge> =
                    [hb("a", "b"), hb("b", "c"), hb("c", "a")].into();
                for pair in cycle.windows(2) {
                    assert!(edges.contains(&HappensBeforeEdge {
                        before: pair[0].clone(),
                        after: pair[1].clone(),
                    }));
                }
            }
            other => panic!("expected HappensBeforeCycle, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_extracts_true_cycle_even_with_lex_smaller_sink() {
        // Sink `a` sorts before cycle nodes `b -> c -> d -> b` and has
        // remaining_indegree == 1 after Kahn's pass; extract_cycle must still
        // recover the true forward cycle rather than terminating at sink `a`.
        let edges_vec = vec![hb("b", "c"), hb("c", "d"), hb("d", "b"), hb("b", "a")];
        let err = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::FsWrite], &["l2"]),
                decl("c", &[EffectKind::NetConnect], &["l3"]),
                decl("d", &[EffectKind::ClockRead], &["l4"]),
            ],
            edges_vec.clone(),
        )
        .unwrap_err();
        match err {
            MazurkiewiczEquivalenceError::HappensBeforeCycle { cycle } => {
                assert_eq!(cycle.len(), 4);
                assert_eq!(cycle.first(), cycle.last());
                assert!(!cycle.contains(&eid("a")));
                let edge_set: BTreeSet<HappensBeforeEdge> = edges_vec.into_iter().collect();
                for pair in cycle.windows(2) {
                    assert!(
                        edge_set.contains(&HappensBeforeEdge {
                            before: pair[0].clone(),
                            after: pair[1].clone(),
                        }),
                        "cycle step {} -> {} must be a real forward edge (cycle={cycle:?})",
                        pair[0],
                        pair[1]
                    );
                }
            }
            other => panic!("expected HappensBeforeCycle, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_rejects_unknown_happens_before_event() {
        let err = MazurkiewiczEquivalenceChecker::from_declarations(
            [decl("a", &[EffectKind::FsRead], &["l1"])],
            [hb("a", "ghost")],
        )
        .unwrap_err();
        assert_eq!(
            err,
            MazurkiewiczEquivalenceError::UnknownHappensBeforeEvent(eid("ghost"))
        );
    }

    #[test]
    fn mazurkiewicz_checker_rejects_unknown_trace_event_fail_closed() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [decl("a", &[EffectKind::FsRead], &["l1"])],
            [],
        )
        .unwrap();
        let err = checker
            .check_equivalence(
                &ids(&["a"]),
                &ids(&["unknown"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap_err();
        assert_eq!(
            err,
            MazurkiewiczEquivalenceError::UnknownTraceEvent {
                side: TraceSide::Right,
                position: 0,
                event_id: eid("unknown"),
            }
        );
    }

    #[test]
    fn mazurkiewicz_checker_rejects_duplicate_declaration() {
        let err = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("dup", &[EffectKind::FsRead], &[]),
                decl("dup", &[EffectKind::FsWrite], &[]),
            ],
            [],
        )
        .unwrap_err();
        assert_eq!(
            err,
            MazurkiewiczEquivalenceError::DuplicateEventDeclaration(eid("dup"))
        );
    }

    #[test]
    fn mazurkiewicz_checker_rejects_duplicate_event_in_event_level_mode() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [decl("a", &[EffectKind::FsRead], &["l1"])],
            [],
        )
        .unwrap();
        let err = checker
            .check_equivalence(
                &ids(&["a", "a"]),
                &ids(&["a", "a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap_err();
        assert_eq!(
            err,
            MazurkiewiczEquivalenceError::DuplicateEventInEventLevelTrace {
                side: TraceSide::Left,
                event_id: eid("a"),
                first_position: 0,
                duplicate_position: 1,
            }
        );
    }

    #[test]
    fn mazurkiewicz_checker_operation_level_allows_repeated_ops_and_preserves_order() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("op_fs", &[EffectKind::FsRead], &["fs"]),
                decl("op_net", &[EffectKind::NetConnect], &["net"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["op_fs", "op_net", "op_fs"]),
                &ids(&["op_net", "op_fs", "op_fs"]),
                TraceComparisonGranularity::OperationLevel,
            )
            .unwrap();
        assert!(matches!(
            report.verdict,
            EquivalenceVerdict::Equivalent { step_count: 2, .. }
        ));
    }

    #[test]
    fn mazurkiewicz_checker_multiset_mismatch_reports_exact_counts() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::NetConnect], &["l2"]),
            ],
            [],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["a", "b"]),
                &ids(&["a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::NonEquivalent { reasons, .. } => {
                assert_eq!(
                    reasons,
                    &vec![EquivalenceRefusalReason::EventMultisetMismatch {
                        event_id: eid("b"),
                        left_count: 1,
                        right_count: 0,
                    }]
                );
            }
            other => panic!("expected NonEquivalent, got {other:?}"),
        }
    }

    #[test]
    fn mazurkiewicz_checker_relation_and_declaration_backings_agree() {
        let declarations = [
            decl("a", &[EffectKind::FsRead], &["p"]),
            decl("b", &[EffectKind::NetConnect], &["q"]),
            decl("c", &[EffectKind::FsRead], &["r"]),
            decl("d", &[EffectKind::ClockRead], &["q"]),
        ];
        let relation = TraceIndependenceRelation::derive(declarations.clone()).unwrap();
        let edges = [hb("a", "d")];
        let from_decl =
            MazurkiewiczEquivalenceChecker::from_declarations(declarations, edges.clone()).unwrap();
        let from_rel = MazurkiewiczEquivalenceChecker::from_relation(relation, edges).unwrap();

        let left = ids(&["a", "b", "c", "d"]);
        let right = ids(&["b", "a", "d", "c"]);
        let r_decl = from_decl
            .check_equivalence(&left, &right, TraceComparisonGranularity::EventLevel)
            .unwrap();
        let r_rel = from_rel
            .check_equivalence(&left, &right, TraceComparisonGranularity::EventLevel)
            .unwrap();
        assert_eq!(r_decl, r_rel);
        assert_eq!(r_decl.content_hash(), r_rel.content_hash());
        assert!(r_decl.verdict.is_equivalent());
    }

    #[test]
    fn mazurkiewicz_checker_normalize_fails_closed_on_happens_before_violation() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::NetConnect], &["l2"]),
            ],
            [hb("a", "b")],
        )
        .unwrap();
        let err = checker
            .normalize(&ids(&["b", "a"]), TraceComparisonGranularity::EventLevel)
            .unwrap_err();
        assert!(matches!(
            err,
            MazurkiewiczEquivalenceError::TraceViolatesHappensBefore(v) if v.edge == hb("a", "b")
        ));
    }

    #[test]
    fn mazurkiewicz_checker_serde_roundtrip_and_content_hash_stability() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::FsRead], &["l1"]),
                decl("b", &[EffectKind::NetConnect], &["l2"]),
                decl("c", &[EffectKind::ClockRead], &["l3"]),
            ],
            [hb("a", "c")],
        )
        .unwrap();
        let report = checker
            .check_equivalence(
                &ids(&["a", "b", "c"]),
                &ids(&["b", "a", "c"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        let json = serde_json::to_string(&report).expect("serialize report");
        let restored: TraceEquivalenceReport =
            serde_json::from_str(&json).expect("deserialize report");
        assert_eq!(report, restored);
        assert_eq!(report.content_hash(), restored.content_hash());
    }

    #[test]
    fn mazurkiewicz_checker_replay_integration_produces_identical_strict_outcome() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("clock", &[EffectKind::ClockRead], &["clk"]),
                decl("net", &[EffectKind::NetConnect], &["net"]),
                decl("fs", &[EffectKind::FsRead], &["fs"]),
            ],
            [hb("clock", "fs")],
        )
        .unwrap();

        let mut left_trace = NondeterminismTrace::new("run-left");
        left_trace.capture(NondeterminismSource::TimerRead, vec![1, 2], 1, "timer");
        left_trace.capture(NondeterminismSource::ExternalApiResponse, vec![9], 2, "net");
        left_trace.capture(NondeterminismSource::ResourceCheck, vec![7], 3, "fs");
        left_trace.finalise(10);

        let mut right_trace = NondeterminismTrace::new("run-right");
        right_trace.capture(NondeterminismSource::ExternalApiResponse, vec![9], 1, "net");
        right_trace.capture(NondeterminismSource::TimerRead, vec![1, 2], 2, "timer");
        right_trace.capture(NondeterminismSource::ResourceCheck, vec![7], 3, "fs");
        right_trace.finalise(10);

        let replay = checker
            .verify_replay_equivalence(
                &left_trace,
                &ids(&["clock", "net", "fs"]),
                &right_trace,
                &ids(&["net", "clock", "fs"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        assert!(replay.replay_equivalent);
        assert_eq!(replay.replayed_event_count, 3);
        assert!(replay.canonical_replay_hash.is_some());
        assert!(replay.refusal.is_none());
    }

    #[test]
    fn mazurkiewicz_checker_replay_refuses_payload_mismatch_even_when_ids_equivalent() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [
                decl("a", &[EffectKind::ClockRead], &["l1"]),
                decl("b", &[EffectKind::NetConnect], &["l2"]),
            ],
            [],
        )
        .unwrap();

        let mut left_trace = NondeterminismTrace::new("run-left");
        left_trace.capture(NondeterminismSource::TimerRead, vec![1], 1, "timer");
        left_trace.capture(NondeterminismSource::ExternalApiResponse, vec![2], 2, "net");
        left_trace.finalise(5);

        let mut right_trace = NondeterminismTrace::new("run-right");
        right_trace.capture(NondeterminismSource::ExternalApiResponse, vec![2], 1, "net");
        right_trace.capture(NondeterminismSource::TimerRead, vec![99], 2, "timer");
        right_trace.finalise(5);

        let replay = checker
            .verify_replay_equivalence(
                &left_trace,
                &ids(&["a", "b"]),
                &right_trace,
                &ids(&["b", "a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        assert!(!replay.replay_equivalent);
        assert!(matches!(
            replay.refusal,
            Some(ReplayEquivalenceRefusal::CanonicalPayloadMismatch { .. })
        ));
    }

    #[test]
    fn mazurkiewicz_checker_replay_rejects_unfinalised_trace() {
        let checker = MazurkiewiczEquivalenceChecker::from_declarations(
            [decl("a", &[EffectKind::ClockRead], &["l1"])],
            [],
        )
        .unwrap();
        let mut unfinalised = NondeterminismTrace::new("open");
        unfinalised.capture(NondeterminismSource::TimerRead, vec![1], 1, "timer");
        let err = checker
            .canonicalize_nondeterminism_trace(
                &unfinalised,
                &ids(&["a"]),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap_err();
        assert_eq!(
            err,
            MazurkiewiczEquivalenceError::InvalidReplayTrace(ReplayError::TraceNotFinalised)
        );
    }

    #[test]
    fn mazurkiewicz_checker_happens_before_graph_serde_rebuilds_closure_and_rejects_cycles() {
        let declared = BTreeSet::from([eid("a"), eid("b"), eid("c")]);
        let graph = HappensBeforeGraph::new(&declared, [hb("a", "b"), hb("b", "c")]).unwrap();
        let json = serde_json::to_string(&graph).expect("serialize graph");
        let restored: HappensBeforeGraph =
            serde_json::from_str(&json).expect("deserialize valid graph");
        assert_eq!(graph, restored);
        assert!(restored.orders(&eid("a"), &eid("c")));
        assert_eq!(
            restored.causal_path(&eid("a"), &eid("c")),
            Some(vec![hb("a", "b"), hb("b", "c")])
        );
        assert_eq!(graph.content_hash(), restored.content_hash());

        let forged_cycle =
            r#"{"direct_edges":[{"before":"a","after":"b"},{"before":"b","after":"a"}]}"#;
        assert!(
            serde_json::from_str::<HappensBeforeGraph>(forged_cycle).is_err(),
            "forged cyclic happens_before graph must fail closed on deserialization"
        );
        let forged_self_loop = r#"{"direct_edges":[{"before":"a","after":"a"}]}"#;
        assert!(
            serde_json::from_str::<HappensBeforeGraph>(forged_self_loop).is_err(),
            "forged self-loop happens_before graph must fail closed on deserialization"
        );
    }
}
