//! Live host-effect and optional instruction-level Probabilistic Guardplane adapter.
//!
//! This module bridges the baseline interpreter hook surface to the existing
//! Bayesian posterior updater, expected-loss selector, and containment
//! threshold policy. When an execution carries a cryptographically
//! authenticated [`crate::capability_witness::CapabilityWitness`],
//! [`GuardplaneExtensionContext::with_authenticated_witness`] binds its
//! authoritative capability envelope and confidence directly so caller
//! metadata cannot widen authority or inflate trust; metadata keys
//! (`capability_witness.*` / `guardplane.*`) remain supported for non-witness
//! contexts and stricter operator overrides.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::baseline_interpreter::{
    AllocKind, ChallengeToken, FunctionRef, HookAction, HookContext, HookPropertyKey,
    HookPropertyKeyCompatibilityError, InterpreterHook, ObjectRef, PropertyKey, Value,
};
use crate::bayesian_posterior::{BayesianPosteriorUpdater, Evidence, Posterior, RiskState};
use crate::eprocess_guardrail::{
    EProcessGuardrail, ExpectedLossMatrix, GuardrailRegistry, ThresholdLikelihoodRatio,
};
use crate::expected_loss_selector::{
    ContainmentAction as SelectorContainmentAction, ExpectedLossSelector, LossMatrix,
};
use crate::fleet_convergence::ContainmentThresholds;
use crate::fleet_immune_protocol::ContainmentAction as ThresholdContainmentAction;
use crate::martingale_decision_ledger::StoppingThreshold;
use crate::runtime_config::RuntimeConfig;
use crate::security_epoch::SecurityEpoch;

const MILLION: i64 = 1_000_000;
const UNIFIED_ACTION_BLOCK_THRESHOLD_MILLIONTHS: i64 = 800_000;
const WITNESS_CONFIDENCE_FLOOR_MILLIONTHS: i64 = 900_000;
/// Operations at or above this suspicion are security-relevant; only they feed
/// the burst-rate signal (bd-9vouw.60). Ordinary allocations, calls, and
/// property reads are not a burst no matter how many a program performs.
const SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS: i64 = 500_000;
/// Ordinary call and allocation-hook observations are sampled deterministically,
/// with a separate fixed transcript budget for each kind. Runtime-identified
/// code generation and witness denials never depend on this sampling budget.
const TRIPWIRE_SAMPLE_INTERVAL: u64 = 1_024;
const TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND: u64 = 64;
/// How many routine operations of one kind are recorded one by one. The later
/// ones are counted, and judged only if the answer can be another one than
/// before (bd-vn1bd). Each capability is a kind of host call.
const RECORDED_ROUTINE_OPERATIONS_PER_KIND: u64 = 64;
const TRUST_LEVEL_METADATA_KEYS: &[&str] = &[
    "capability_witness.trust_level",
    "guardplane.trust_level",
    "trust_level",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardplaneTrustLevel {
    Trusted,
    Established,
    Provisional,
    Unknown,
    Suspicious,
    Compromised,
    Revoked,
}

impl GuardplaneTrustLevel {
    fn parse_with_status(raw: &str) -> (Self, bool) {
        match raw.trim().to_ascii_lowercase().as_str() {
            "trusted" | "signed" | "signed_supply_chain" => (Self::Trusted, true),
            "established" => (Self::Established, true),
            "provisional" | "development" => (Self::Provisional, true),
            "unknown" => (Self::Unknown, true),
            "unsigned" => (Self::Suspicious, true),
            "suspicious" | "untrusted" => (Self::Suspicious, true),
            "compromised" => (Self::Compromised, true),
            "revoked" => (Self::Revoked, true),
            _ => (Self::Unknown, false),
        }
    }

    fn risk_penalty_millionths(self) -> i64 {
        match self {
            Self::Trusted => 0,
            Self::Established => 50_000,
            Self::Provisional => 150_000,
            Self::Unknown => 300_000,
            Self::Suspicious => 550_000,
            Self::Compromised => 800_000,
            Self::Revoked => 950_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneDiagnosticRecord {
    pub code: String,
    pub metadata_key: String,
    pub metadata_value: String,
    pub message: String,
}

impl GuardplaneDiagnosticRecord {
    fn metadata_parse_error(key: &str, value: &str, message: &str) -> Self {
        Self {
            code: "guardplane.metadata_parse_error".to_string(),
            metadata_key: key.to_string(),
            metadata_value: value.to_string(),
            message: message.to_string(),
        }
    }

    fn metadata_clamped(key: &str, value: &str, message: &str) -> Self {
        Self {
            code: "guardplane.metadata_clamped".to_string(),
            metadata_key: key.to_string(),
            metadata_value: value.to_string(),
            message: message.to_string(),
        }
    }

    fn state_lock_poisoned(operation: &str) -> Self {
        Self {
            code: "guardplane.state_lock_poisoned".to_string(),
            metadata_key: "operation".to_string(),
            metadata_value: operation.to_string(),
            message: "guardplane adapter state lock was poisoned; recovered inner state"
                .to_string(),
        }
    }

    fn guardrail_update_failed(detail: &str) -> Self {
        Self {
            code: "guardplane.guardrail_update_failed".to_string(),
            metadata_key: "guardrail_errors".to_string(),
            metadata_value: detail.to_string(),
            message: "unified guardrail update failed; operation was contained".to_string(),
        }
    }

    fn witness_metadata_overridden(key: &str, value: &str, message: &str) -> Self {
        Self {
            code: "guardplane.witness_metadata_overridden".to_string(),
            metadata_key: key.to_string(),
            metadata_value: value.to_string(),
            message: message.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneExtensionContext {
    pub extension_id: String,
    pub declared_capabilities: BTreeSet<String>,
    pub metadata: BTreeMap<String, String>,
    pub trust_level: GuardplaneTrustLevel,
    pub witness_confidence_millionths: i64,
    /// Whether the metadata declared a witness confidence at all. A missing
    /// confidence is not a zero confidence (bd-9vouw.60).
    #[serde(default)]
    pub witness_confidence_declared: bool,
    /// Whether this context is bound to a cryptographically authenticated
    /// [`crate::capability_witness::CapabilityWitness`] (bd-11ua).
    #[serde(default)]
    pub authenticated_witness_bound: bool,
    pub required_capabilities: BTreeSet<String>,
    pub denied_capabilities: BTreeSet<String>,
    pub diagnostics: Vec<GuardplaneDiagnosticRecord>,
}

/// Explicit, machine-readable scope of live guardplane instrumentation.
///
/// Host-effect monitoring is always active. Unverified extensions additionally
/// receive call/allocation tripwires with bounded ordinary observations. Full
/// instruction monitoring activates for elevated risk, an explicit witness or
/// metadata trigger, or malformed trust metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardplaneHookScope {
    /// Host-effect boundaries monitored; per-instruction speculative hooks inactive.
    HostEffects,
    /// Calls and allocations monitored; ordinary observations have a fixed
    /// budget. Runtime-identified code generation, witness denials and host
    /// effects are never sampled out. Allocation hints are not resource usage.
    BudgetedAllocationAndCallTripwires,
    /// Both per-instruction speculative hooks and host-effect boundaries monitored.
    InstructionsAndHostEffects,
}

impl GuardplaneHookScope {
    /// Stable wire/evidence label matching `guardplane_hook_scope` metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HostEffects => "host_effects",
            Self::BudgetedAllocationAndCallTripwires => "budgeted_allocation_and_call_tripwires",
            Self::InstructionsAndHostEffects => "instructions_and_host_effects",
        }
    }
}

impl fmt::Display for GuardplaneHookScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl GuardplaneExtensionContext {
    /// Explicit machine-readable guardplane instrumentation scope for this context.
    #[must_use]
    pub fn hook_scope(&self) -> GuardplaneHookScope {
        if self.instruction_hooks_enabled() {
            GuardplaneHookScope::InstructionsAndHostEffects
        } else if self.authenticated_witness_bound
            && matches!(
                self.trust_level,
                GuardplaneTrustLevel::Trusted | GuardplaneTrustLevel::Established
            )
        {
            GuardplaneHookScope::HostEffects
        } else {
            // A self-declared "signed" or "trusted" metadata value is not
            // authentication and cannot switch off the minimum tripwire scope.
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires
        }
    }
}

impl GuardplaneExtensionContext {
    pub fn new(
        extension_id: impl Into<String>,
        declared_capabilities: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
    ) -> Self {
        let mut diagnostics = Vec::new();

        let trust_level = metadata_lookup_with_key(&metadata, TRUST_LEVEL_METADATA_KEYS)
            .map(|(key, value)| {
                let (level, parsed) = GuardplaneTrustLevel::parse_with_status(value);
                if !parsed {
                    diagnostics.push(GuardplaneDiagnosticRecord::metadata_parse_error(
                        key,
                        value,
                        "failed to parse trust level",
                    ));
                }
                level
            })
            .unwrap_or(GuardplaneTrustLevel::Unknown);

        let declared_witness_confidence = metadata_lookup_with_key(
            &metadata,
            &[
                "capability_witness.confidence_millionths",
                "guardplane.witness_confidence_millionths",
            ],
        )
        .map(|(key, value)| match value.parse::<i64>() {
            Ok(parsed) => {
                let clamped = parsed.clamp(0, MILLION);
                if clamped != parsed {
                    diagnostics.push(GuardplaneDiagnosticRecord::metadata_clamped(
                        key,
                        value,
                        "clamped witness confidence to [0, 1000000]",
                    ));
                }
                clamped
            }
            Err(_) => {
                diagnostics.push(GuardplaneDiagnosticRecord::metadata_parse_error(
                    key,
                    value,
                    "failed to parse witness confidence",
                ));
                // Fail closed: a malformed confidence counts as declared
                // with zero confidence, not as absent.
                0
            }
        });
        let witness_confidence_declared = declared_witness_confidence.is_some();
        let witness_confidence_millionths = declared_witness_confidence.unwrap_or(0);

        let required_capabilities = parse_capability_csv(
            metadata_lookup(
                &metadata,
                &[
                    "capability_witness.required_capabilities",
                    "guardplane.required_capabilities",
                ],
            )
            .unwrap_or(""),
        );
        let denied_capabilities = parse_capability_csv(
            metadata_lookup(
                &metadata,
                &[
                    "capability_witness.denied_capabilities",
                    "guardplane.denied_capabilities",
                ],
            )
            .unwrap_or(""),
        );

        Self {
            extension_id: extension_id.into(),
            declared_capabilities,
            metadata,
            trust_level,
            witness_confidence_millionths,
            witness_confidence_declared,
            authenticated_witness_bound: false,
            required_capabilities,
            denied_capabilities,
            diagnostics,
        }
    }

    /// Construct a guardplane context bound to a cryptographically authenticated
    /// [`crate::capability_witness::CapabilityWitness`] (bd-11ua).
    ///
    /// The authenticated witness is authoritative for `required_capabilities`,
    /// `denied_capabilities`, and empirical confidence lower bound. Caller
    /// metadata may tighten posture (extra denials, stricter trust level, lower
    /// confidence, explicit instruction hooks), but can never widen required
    /// capabilities, clear witness denials, or inflate confidence above the
    /// verified witness.
    pub fn with_authenticated_witness(
        extension_id: impl Into<String>,
        declared_capabilities: BTreeSet<String>,
        metadata: BTreeMap<String, String>,
        witness: &crate::capability_witness::CapabilityWitness,
    ) -> Self {
        let mut ctx = Self::new(extension_id, declared_capabilities, metadata);
        ctx.authenticated_witness_bound = true;

        if metadata_lookup_with_key(&ctx.metadata, TRUST_LEVEL_METADATA_KEYS).is_none()
            && !ctx.malformed_trust_metadata_declared()
        {
            ctx.trust_level = GuardplaneTrustLevel::Trusted;
        }

        let witness_confidence = witness.confidence.lower_millionths.clamp(0, MILLION);
        if ctx.witness_confidence_declared {
            if ctx.witness_confidence_millionths > witness_confidence {
                ctx.diagnostics.push(
                    GuardplaneDiagnosticRecord::witness_metadata_overridden(
                        "capability_witness.confidence_millionths",
                        &ctx.witness_confidence_millionths.to_string(),
                        "caller metadata cannot raise confidence above the authenticated capability witness",
                    ),
                );
                ctx.witness_confidence_millionths = witness_confidence;
            }
        } else {
            ctx.witness_confidence_millionths = witness_confidence;
            ctx.witness_confidence_declared = true;
        }

        let witness_required: BTreeSet<String> = witness
            .required_capabilities
            .iter()
            .map(|cap| cap.as_str().to_string())
            .collect();
        let witness_denied: BTreeSet<String> = witness
            .denied_capabilities
            .iter()
            .map(|cap| cap.as_str().to_string())
            .collect();
        if !ctx.required_capabilities.is_empty() {
            let widened: Vec<String> = ctx
                .required_capabilities
                .difference(&witness_required)
                .cloned()
                .collect();
            if !widened.is_empty() {
                ctx.diagnostics.push(
                    GuardplaneDiagnosticRecord::witness_metadata_overridden(
                        "capability_witness.required_capabilities",
                        &widened.join(","),
                        "caller metadata cannot widen capabilities beyond the authenticated capability witness",
                    ),
                );
            }
        }
        ctx.denied_capabilities.extend(witness_denied);
        let denied_whole_caps: BTreeSet<crate::capability::RuntimeCapability> = ctx
            .denied_capabilities
            .iter()
            .filter_map(|cap| {
                let parsed = crate::capability::RuntimeCapability::from_tag_str(cap.as_str())?;
                (cap.as_str() == parsed.to_string()).then_some(parsed)
            })
            .collect();
        let is_denied = |cap: &str| {
            ctx.denied_capabilities.contains(cap)
                || crate::capability::RuntimeCapability::from_tag_str(cap)
                    .is_some_and(|parsed| denied_whole_caps.contains(&parsed))
        };
        ctx.required_capabilities = witness_required
            .into_iter()
            .filter(|cap| !is_denied(cap))
            .collect();

        let required_runtime_caps: BTreeSet<crate::capability::RuntimeCapability> = ctx
            .required_capabilities
            .iter()
            .filter_map(|cap| crate::capability::RuntimeCapability::from_tag_str(cap.as_str()))
            .collect();
        ctx.declared_capabilities.retain(|cap| {
            if is_denied(cap) {
                return false;
            }
            ctx.required_capabilities.contains(cap)
                || crate::capability::RuntimeCapability::from_tag_str(cap)
                    .is_some_and(|parsed| required_runtime_caps.contains(&parsed))
        });

        ctx
    }

    /// Whether to add speculative instruction observations to the live host-effect
    /// guard. This metadata never disables host-effect monitoring in the orchestrator.
    pub fn instruction_hooks_enabled(&self) -> bool {
        if metadata_lookup(
            &self.metadata,
            &[
                "guardplane.enable_instruction_hooks",
                "capability_witness.enable_hooks",
            ],
        )
        .is_some_and(parse_boolish)
            || self.malformed_trust_metadata_declared()
        {
            return true;
        }
        if self.authenticated_witness_bound {
            if self.witness_confidence_millionths < WITNESS_CONFIDENCE_FLOOR_MILLIONTHS
                || self
                    .denied_capabilities
                    .iter()
                    .any(|cap| is_instruction_hook_capability_label(cap))
            {
                return true;
            }
        } else if self.monitoring_witness_declared() {
            return true;
        }

        matches!(
            self.trust_level,
            GuardplaneTrustLevel::Provisional
                | GuardplaneTrustLevel::Suspicious
                | GuardplaneTrustLevel::Compromised
                | GuardplaneTrustLevel::Revoked
        )
    }

    fn witness_declared(&self) -> bool {
        !self.required_capabilities.is_empty()
            || !self.denied_capabilities.is_empty()
            || self.witness_confidence_millionths > 0
    }

    fn monitoring_witness_declared(&self) -> bool {
        !self.required_capabilities.is_empty() || !self.denied_capabilities.is_empty()
    }

    fn malformed_trust_metadata_declared(&self) -> bool {
        self.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "guardplane.metadata_parse_error"
                && TRUST_LEVEL_METADATA_KEYS.contains(&diagnostic.metadata_key.as_str())
        })
    }

    fn distinct_capability_count(&self) -> u32 {
        let count = if !self.required_capabilities.is_empty() {
            self.required_capabilities.len()
        } else {
            self.declared_capabilities.len()
        };
        u32::try_from(count.max(1)).unwrap_or(u32::MAX)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuardplaneOperation {
    PropertyAccess {
        key: String,
    },
    /// A Symbol-keyed property access (`obj[Symbol.iterator]`, spread,
    /// destructuring). Recorded by symbol identity so it never reads as a
    /// string key (bd-9vouw.60: the string-only hook refused these and
    /// stopped benign destructuring).
    SymbolPropertyAccess {
        symbol_id: u32,
    },
    /// A write to a built-in prototype that reaches objects the program did
    /// not mean (prototype pollution): to `Object.prototype`, or to another
    /// one that a read of `__proto__` gave the program. `prototype` is its
    /// constructor's name; `key` is the property, or `Symbol <id>`.
    PrototypeWrite {
        prototype: String,
        key: String,
    },
    Call {
        callee_name: Option<String>,
        arg_count: usize,
        /// The engine is about to compile text into code.
        compiles_text: bool,
    },
    Allocation {
        kind: AllocKind,
        size_hint: usize,
    },
    Import {
        specifier: String,
    },
    Hostcall {
        capability: String,
        allowed: bool,
    },
}

impl GuardplaneOperation {
    fn capability_label(&self) -> &str {
        match self {
            Self::PropertyAccess { .. }
            | Self::SymbolPropertyAccess { .. }
            | Self::PrototypeWrite { .. } => "object.property",
            Self::Call { .. } => "function.call",
            Self::Allocation { kind, .. } => match kind {
                AllocKind::Object => "alloc.object",
                AllocKind::Array => "alloc.array",
                AllocKind::Function => "alloc.function",
                AllocKind::Closure => "alloc.closure",
                AllocKind::RegExp => "alloc.regexp",
            },
            Self::Import { .. } => "module.import",
            Self::Hostcall { capability, .. } => capability,
        }
    }

    fn suspicion_millionths(&self) -> i64 {
        match self {
            // `property_accesses_are_routine` asks about `constructor` for all
            // keys: no key may get a higher suspicion than that one.
            Self::PropertyAccess { key } => match key.as_str() {
                // Ubiquitous in benign code (`Array.prototype.slice.call`,
                // `x.constructor === Array`, `[].__proto__`); the escape that
                // abuses them (`constructor.constructor(src)()`) is caught at
                // its Function-constructor call (bd-9vouw.60), and pollution
                // at the write to the prototype (bd-sryv9).
                "prototype" | "constructor" | "__proto__" => 300_000,
                // `job.process()`, `package.module`, `schema.require`: the
                // name of a property gives no authority. A program that names
                // the real `process.env` without a grant is refused before it
                // runs, and a denied request is evidence of its own
                // (bd-okfr9).
                "globalThis" | "process" | "require" | "module" => 300_000,
                _ if key.starts_with('_') => 200_000,
                _ => 75_000,
            },
            Self::SymbolPropertyAccess { .. } => 75_000,
            Self::PrototypeWrite { .. } => 850_000,
            Self::Call {
                callee_name,
                arg_count,
                compiles_text,
            } => {
                // The name of a program's own function is no evidence: Babel's
                // visitors have a method `Function`. The engine reports it by
                // itself when it compiles text, however the program got there
                // (bd-sryv9).
                let base: i64 = match callee_name {
                    _ if *compiles_text => 900_000,
                    Some(_) => 125_000,
                    None => 250_000,
                };
                base.saturating_add(
                    i64::try_from(*arg_count)
                        .unwrap_or(i64::MAX)
                        .saturating_mul(20_000),
                )
                .clamp(0, MILLION)
            }
            Self::Allocation { kind, size_hint } => {
                let base: i64 = match kind {
                    AllocKind::Object => 80_000,
                    AllocKind::Array => 100_000,
                    AllocKind::Function => 175_000,
                    AllocKind::Closure => 300_000,
                    AllocKind::RegExp => 250_000,
                };
                // Size matters only at scale: a 40-element literal is not an
                // anomaly, a million-element allocation is (bd-9vouw.60).
                let size_penalty = i64::try_from(*size_hint)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(1_000);
                base.saturating_add(size_penalty).clamp(0, MILLION)
            }
            // What a loaded module can do is up to the grants, so its name is
            // evidence only if it starts programs. A search for `fs` or
            // `node:` in the name took `./offsets.js` and `node:path` for
            // attacks (bd-uz6y8).
            Self::Import { specifier } => {
                match specifier.strip_prefix("node:").unwrap_or(specifier) {
                    "child_process" => 950_000,
                    own_file if own_file.starts_with('.') => 200_000,
                    _ => 400_000,
                }
            }
            // Possessing authority is not evidence of abuse. A real denied
            // attempt is evidence, regardless of the spelling of its tag.
            Self::Hostcall { allowed, .. } => {
                if *allowed {
                    0
                } else {
                    MILLION
                }
            }
        }
    }

    /// Deterministic rate proxy. `suspicious_index` counts security-relevant
    /// operations so far (0 for an ordinary operation): the burst penalty
    /// grows only with repeated suspicious operations, never with the
    /// program's ordinary work (bd-9vouw.60).
    fn rate_millionths(&self, suspicious_index: u64) -> i64 {
        let base: i64 = match self {
            Self::PropertyAccess { .. }
            | Self::SymbolPropertyAccess { .. }
            | Self::PrototypeWrite { .. } => 40_000_000,
            Self::Call { .. } => 65_000_000,
            Self::Allocation { .. } => 55_000_000,
            // Relative imports are ordinary; a suspicious specifier carries
            // its own signal through `suspicion_millionths`.
            Self::Import { .. } => 60_000_000,
            Self::Hostcall { .. } => 60_000_000,
        };
        let burst_penalty = i64::try_from(suspicious_index.saturating_sub(1))
            .unwrap_or(i64::MAX)
            .saturating_mul(25_000_000);
        base.saturating_add(burst_penalty).clamp(0, 600_000_000)
    }

    fn label(&self) -> &'static str {
        match self {
            Self::PropertyAccess { .. } | Self::SymbolPropertyAccess { .. } => "property_access",
            Self::PrototypeWrite { .. } => "prototype_write",
            Self::Call { .. } => "call",
            Self::Allocation { .. } => "allocation",
            Self::Import { .. } => "import",
            Self::Hostcall { .. } => "hostcall",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneDecisionRecord {
    pub hook_context: HookContext,
    pub operation: GuardplaneOperation,
    pub posterior: Posterior,
    pub risk_state: RiskState,
    pub posterior_delta_millionths: i64,
    pub log_likelihood_ratio_millionths: i64,
    pub selected_action: SelectorContainmentAction,
    pub threshold_action: ThresholdContainmentAction,
    pub action: HookAction,
    pub expected_loss_millionths: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneExecutionSummary {
    pub decision_count: usize,
    pub last_action: Option<HookAction>,
    pub last_selected_action: Option<SelectorContainmentAction>,
    pub last_threshold_action: Option<ThresholdContainmentAction>,
    pub last_expected_loss_millionths: Option<i64>,
    pub last_posterior_delta_millionths: Option<i64>,
    pub last_log_likelihood_ratio_millionths: Option<i64>,
    pub last_posterior: Option<Posterior>,
    pub last_risk_state: Option<RiskState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneSignalLatencyRecord {
    pub decision_index: usize,
    pub instruction_index: u64,
    pub operation: GuardplaneOperation,
    pub action: HookAction,
    pub signal_to_action_latency_ns: u64,
}

/// Coverage counters for the existing call/allocation hook sites. These are not
/// a complete heap allocation census. Counts are execution-order based, not
/// wall-clock rates, and never wrap on overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneTripwireStats {
    pub calls: u64,
    pub allocations: u64,
    pub observations: u64,
}

/// Routine operations that the guard allowed but did not record one by one.
/// Such an operation is no evidence for or against the program. Property
/// accesses, calls and allocations are routine only under full instruction
/// monitoring. The witness of a completed run lists every host call counted
/// here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneUnrecordedOperations {
    pub property_accesses: u64,
    pub calls: u64,
    pub allocations: u64,
    #[serde(default)]
    pub hostcalls: u64,
}

impl GuardplaneUnrecordedOperations {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Routine operations so far, by what was done with them.
#[derive(Debug, Default)]
struct RoutineOperations {
    recorded: GuardplaneUnrecordedOperations,
    /// By capability: the first file a program writes is on record, however
    /// much it has printed before.
    recorded_hostcalls: BTreeMap<String, u64>,
    unrecorded: GuardplaneUnrecordedOperations,
    /// The latest judged operation was routine. An operation without evidence
    /// changes nothing that a judgment reads, so until something else is
    /// judged, another one gets the same answer. Judging each of them anyway
    /// cost 9,000 instructions and 700 bytes of logs per property read.
    answer_is_settled: bool,
}

impl GuardplaneUnrecordedOperations {
    /// The counter for this kind of operation. Imports, denied host calls and
    /// prototype writes have none: each of them is recorded.
    fn counter(&mut self, operation: &GuardplaneOperation) -> Option<&mut u64> {
        match operation {
            GuardplaneOperation::PropertyAccess { .. }
            | GuardplaneOperation::SymbolPropertyAccess { .. } => Some(&mut self.property_accesses),
            GuardplaneOperation::Call { .. } => Some(&mut self.calls),
            GuardplaneOperation::Allocation { .. } => Some(&mut self.allocations),
            GuardplaneOperation::Hostcall { allowed: true, .. } => Some(&mut self.hostcalls),
            GuardplaneOperation::Import { .. }
            | GuardplaneOperation::Hostcall { .. }
            | GuardplaneOperation::PrototypeWrite { .. } => None,
        }
    }
}

impl RoutineOperations {
    /// Count a routine operation, and say whether to record it.
    fn admit(&mut self, context: &HookContext, operation: &GuardplaneOperation) -> bool {
        if self.has_recorded(context, operation) {
            self.count_unrecorded(operation);
            return false;
        }
        if let GuardplaneOperation::Hostcall { capability, .. } = operation {
            *self
                .recorded_hostcalls
                .entry(capability.clone())
                .or_default() += 1;
        } else if let Some(recorded) = self.recorded.counter(operation) {
            *recorded += 1;
        }
        true
    }

    fn count_unrecorded(&mut self, operation: &GuardplaneOperation) {
        if let Some(unrecorded) = self.unrecorded.counter(operation) {
            *unrecorded = unrecorded.saturating_add(1);
        }
    }

    /// Whether this kind of operation has its place in the record, or gets
    /// none. What the engine's own modules do while they load is not the
    /// program's behavior, so it gets none. But they call the host for the
    /// program.
    fn has_recorded(&mut self, context: &HookContext, operation: &GuardplaneOperation) -> bool {
        if let GuardplaneOperation::Hostcall {
            capability,
            allowed: true,
        } = operation
        {
            return self
                .recorded_hostcalls
                .get(capability)
                .is_some_and(|recorded| *recorded >= RECORDED_ROUTINE_OPERATIONS_PER_KIND);
        }
        self.recorded.counter(operation).is_some_and(|recorded| {
            *recorded >= RECORDED_ROUTINE_OPERATIONS_PER_KIND || is_engine_module(context)
        })
    }
}

impl GuardplaneAdapterState {
    /// Whether all that is left to do with this operation, if it is routine,
    /// is to allow and count it.
    fn only_counts(&mut self, context: &HookContext, operation: &GuardplaneOperation) -> bool {
        self.routine.answer_is_settled
            && !self.guardrail_update_failed
            && self.routine.has_recorded(context, operation)
            && self.unified_guardrail_registry.blocked_actions().is_empty()
    }
}

/// Whether one of the engine's own modules is running.
fn is_engine_module(context: &HookContext) -> bool {
    context.extension_id.starts_with('\0')
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardplaneLatencyReport {
    pub schema_version: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub extension_id: String,
    pub containment_action: String,
    pub containment_instruction_index: Option<u64>,
    pub containment_signal_to_action_latency_ns: Option<u64>,
    /// Over the decisions listed here.
    pub max_signal_to_action_latency_ns: u64,
    pub decision_count: usize,
    pub decisions: Vec<GuardplaneSignalLatencyRecord>,
    /// Operations that the guard allowed and only counted. None of them has a
    /// decision or a latency above.
    #[serde(
        default,
        skip_serializing_if = "GuardplaneUnrecordedOperations::is_empty"
    )]
    pub unrecorded_operations: GuardplaneUnrecordedOperations,
}

#[derive(Debug)]
struct GuardplaneAdapterState {
    // Legacy fields for backward compatibility during migration
    updater: BayesianPosteriorUpdater,
    selector: ExpectedLossSelector,
    // Unified substrate from AA.1/AA.2
    unified_guardrail_registry: GuardrailRegistry,
    /// Failure of a security-control update remains terminal for this adapter,
    /// including policy revalidation that performs no new guardrail update.
    guardrail_update_failed: bool,
    thresholds: ContainmentThresholds,
    operation_count: u64,
    /// Operations at or above [`SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS`].
    suspicious_operation_count: u64,
    /// Built-in prototypes that reads of `__proto__` gave the program. A
    /// polyfill names `Array.prototype`; data that is merged into an array
    /// gets there through this key.
    prototypes_read: BTreeSet<String>,
    decisions: Vec<GuardplaneDecisionRecord>,
    signal_latencies: Vec<GuardplaneSignalLatencyRecord>,
    routine: RoutineOperations,
    /// The latest decision, if it was not recorded.
    last_unrecorded: Option<GuardplaneDecisionRecord>,
    diagnostics: Vec<GuardplaneDiagnosticRecord>,
}

pub struct GuardplaneAdapter {
    context: GuardplaneExtensionContext,
    epoch: SecurityEpoch,
    hook_scope: GuardplaneHookScope,
    /// See [`crate::runtime_config::GuardplaneConfig::allow_generated_code`].
    allow_generated_code: bool,
    tripwire_calls: AtomicU64,
    tripwire_allocations: AtomicU64,
    tripwire_observations: AtomicU64,
    /// No property access is evidence for or against this program, whatever
    /// its key: the program's context denies none of them.
    property_accesses_are_routine: bool,
    state: Mutex<GuardplaneAdapterState>,
}

impl GuardplaneAdapter {
    pub fn from_runtime_config(
        context: GuardplaneExtensionContext,
        loss_matrix: LossMatrix,
        runtime_config: &RuntimeConfig,
        epoch: SecurityEpoch,
    ) -> Self {
        Self::from_runtime_config_with_scope(
            context,
            loss_matrix,
            runtime_config,
            epoch,
            GuardplaneHookScope::InstructionsAndHostEffects,
        )
    }

    /// Monitor live hostcall decisions using the configured prior. Instruction
    /// heuristics and unauthenticated static trust/capability-breadth metadata
    /// are not observations in this mode. An authorized host effect is not
    /// evidence of abuse merely because a package declares many capabilities.
    pub fn host_effects_from_runtime_config(
        context: GuardplaneExtensionContext,
        loss_matrix: LossMatrix,
        runtime_config: &RuntimeConfig,
        epoch: SecurityEpoch,
    ) -> Self {
        Self::from_runtime_config_with_scope(
            context,
            loss_matrix,
            runtime_config,
            epoch,
            GuardplaneHookScope::HostEffects,
        )
    }

    /// Monitor unverified extensions without adding their static trust metadata
    /// as behavioral evidence or retaining a decision for every ordinary call.
    pub fn budgeted_tripwires_from_runtime_config(
        context: GuardplaneExtensionContext,
        loss_matrix: LossMatrix,
        runtime_config: &RuntimeConfig,
        epoch: SecurityEpoch,
    ) -> Self {
        Self::from_runtime_config_with_scope(
            context,
            loss_matrix,
            runtime_config,
            epoch,
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires,
        )
    }

    fn from_runtime_config_with_scope(
        context: GuardplaneExtensionContext,
        loss_matrix: LossMatrix,
        runtime_config: &RuntimeConfig,
        epoch: SecurityEpoch,
        hook_scope: GuardplaneHookScope,
    ) -> Self {
        let mut updater = BayesianPosteriorUpdater::new(
            Posterior::from_prior_config(&runtime_config.guardplane.priors),
            context.extension_id.clone(),
        );
        updater.set_epoch(epoch);
        // The extension's static context (trust level, declared witness
        // confidence, capability breadth) is ONE observation about the
        // extension, folded into the prior before any operation. Feeding it
        // into every hooked operation counted the same metadata as fresh
        // evidence each time (bd-9vouw.60).
        if hook_scope == GuardplaneHookScope::InstructionsAndHostEffects {
            updater.update(&context_evidence(&context, epoch));
        }
        let mut selector = ExpectedLossSelector::new(loss_matrix);
        selector.set_epoch(epoch);

        // Create unified guardrail registry with martingale substrate
        let mut unified_guardrail_registry = GuardrailRegistry::new();

        // Convert existing LossMatrix to ExpectedLossMatrix for unified substrate
        let mut action_losses = std::collections::BTreeMap::new();
        // LossMatrix doesn't have action_losses() method, use a default mapping
        action_losses.insert("Allow".to_string(), 0);
        action_losses.insert("Challenge".to_string(), 100_000);
        action_losses.insert("Sandbox".to_string(), 300_000);
        action_losses.insert("Suspend".to_string(), 500_000);
        action_losses.insert("Terminate".to_string(), 800_000);
        action_losses.insert("Quarantine".to_string(), 900_000);
        let expected_loss_matrix =
            ExpectedLossMatrix::new(action_losses, UNIFIED_ACTION_BLOCK_THRESHOLD_MILLIONTHS);

        // Create stopping threshold: log(1/0.05) ≈ 2.996 in millionths
        let stopping_threshold = StoppingThreshold::try_from_log_millionths(2_996_000)
            .unwrap_or_else(|_| StoppingThreshold::try_from_log_millionths(1_000_000).unwrap());

        // Create unified guardrail consuming martingale substrate
        let unified_guardrail = EProcessGuardrail::new(
            format!("unified-{}", context.extension_id),
            "guardplane-decisions",
            "unified guardplane decision substrate",
            stopping_threshold,
            expected_loss_matrix,
            epoch,
            Box::new(ThresholdLikelihoodRatio {
                threshold_millionths: 500_000,    // 0.5 risk threshold
                high_ratio_millionths: 2_000_000, // 2.0 ratio when above threshold
                // Ville-neutral baseline under H_0: benign observations leave
                // the accumulated martingale e-value unchanged (L_t = 1.0) so
                // an adversary cannot halve prior suspicion by interleaving
                // ordinary operations between probes (bd-rc-2026-11-11-epic-g2vrp.18).
                low_ratio_millionths: 1_000_000,
            }),
        );
        unified_guardrail_registry.add(unified_guardrail);

        let mut adapter = Self {
            context,
            epoch,
            hook_scope,
            allow_generated_code: runtime_config.guardplane.allow_generated_code,
            tripwire_calls: AtomicU64::new(0),
            tripwire_allocations: AtomicU64::new(0),
            tripwire_observations: AtomicU64::new(0),
            property_accesses_are_routine: false,
            state: Mutex::new(GuardplaneAdapterState {
                updater,
                selector,
                unified_guardrail_registry,
                guardrail_update_failed: false,
                thresholds: ContainmentThresholds::default(),
                operation_count: 0,
                suspicious_operation_count: 0,
                prototypes_read: BTreeSet::new(),
                decisions: Vec::new(),
                signal_latencies: Vec::new(),
                routine: RoutineOperations::default(),
                last_unrecorded: None,
                diagnostics: Vec::new(),
            }),
        };
        let most_suspicious = GuardplaneOperation::PropertyAccess {
            key: "constructor".to_string(),
        };
        let routine = hook_scope == GuardplaneHookScope::InstructionsAndHostEffects
            && adapter.is_no_evidence(
                &adapter.lock_state("from_runtime_config").updater,
                &most_suspicious,
            );
        adapter.property_accesses_are_routine = routine;
        adapter
    }

    /// Whether judging this operation would leave the posterior, the
    /// guardrails and the count of suspicious operations as they are.
    fn is_no_evidence(
        &self,
        updater: &BayesianPosteriorUpdater,
        operation: &GuardplaneOperation,
    ) -> bool {
        operation.suspicion_millionths() < SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS
            && updater
                .preview_likelihoods(&self.build_evidence(operation, 0))
                .iter()
                .all(|&likelihood| likelihood == MILLION)
    }

    pub fn instruction_hooks_enabled(&self) -> bool {
        self.hook_scope == GuardplaneHookScope::InstructionsAndHostEffects
    }

    pub fn hook_scope(&self) -> GuardplaneHookScope {
        self.hook_scope
    }

    pub fn tripwire_stats(&self) -> Option<GuardplaneTripwireStats> {
        (self.hook_scope == GuardplaneHookScope::BudgetedAllocationAndCallTripwires).then(|| {
            GuardplaneTripwireStats {
                calls: self.tripwire_calls.load(Ordering::Relaxed),
                allocations: self.tripwire_allocations.load(Ordering::Relaxed),
                observations: self.tripwire_observations.load(Ordering::Relaxed),
            }
        })
    }

    fn observe_tripwire(&self, security_relevant: bool, counter: &AtomicU64) -> bool {
        let count = saturating_increment(counter);
        // Observe the first event as well, so an already restrictive prior or
        // failed guardrail is not deferred until the first periodic sample.
        let sampled = count == 1
            || (count < TRIPWIRE_SAMPLE_INTERVAL * TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND
                && count.is_multiple_of(TRIPWIRE_SAMPLE_INTERVAL));
        if security_relevant || sampled {
            saturating_increment(&self.tripwire_observations);
            true
        } else {
            false
        }
    }

    /// Exact number of consecutive neutral (non-security-relevant) events
    /// strictly before the next sampled count in `observe_tripwire`, or
    /// `u64::MAX` once `counter` has passed the final periodic sample.
    fn unsampled_neutral_events_remaining(counter: &AtomicU64) -> u64 {
        let cur = counter.load(Ordering::Relaxed);
        if cur == 0 {
            // Event #1 is always sampled.
            return 0;
        }
        let limit = TRIPWIRE_SAMPLE_INTERVAL.saturating_mul(TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND);
        if cur >= limit {
            return u64::MAX;
        }
        let next_sample =
            (cur / TRIPWIRE_SAMPLE_INTERVAL + 1).saturating_mul(TRIPWIRE_SAMPLE_INTERVAL);
        if next_sample >= limit {
            // `observe_tripwire` requires strict `count < limit`, so no
            // further neutral event will ever trigger periodic sampling.
            u64::MAX
        } else {
            next_sample.saturating_sub(1).saturating_sub(cur)
        }
    }

    fn lock_state(&self, operation: &'static str) -> MutexGuard<'_, GuardplaneAdapterState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state
                    .diagnostics
                    .push(GuardplaneDiagnosticRecord::state_lock_poisoned(operation));
                state
            }
        }
    }

    pub fn summary(&self) -> GuardplaneExecutionSummary {
        let state = self.lock_state("summary");
        let last = state.last_unrecorded.as_ref().or(state.decisions.last());
        GuardplaneExecutionSummary {
            decision_count: state.decisions.len(),
            last_action: last.map(|decision| decision.action.clone()),
            last_selected_action: last.map(|decision| decision.selected_action),
            last_threshold_action: last.map(|decision| decision.threshold_action),
            last_expected_loss_millionths: last.map(|decision| decision.expected_loss_millionths),
            last_posterior_delta_millionths: last
                .map(|decision| decision.posterior_delta_millionths),
            last_log_likelihood_ratio_millionths: last
                .map(|decision| decision.log_likelihood_ratio_millionths),
            last_posterior: last.map(|decision| decision.posterior.clone()),
            last_risk_state: last.map(|decision| decision.risk_state),
        }
    }

    /// What the guard allowed without recording it.
    pub fn unrecorded_operations(&self) -> GuardplaneUnrecordedOperations {
        self.lock_state("unrecorded_operations").routine.unrecorded
    }

    pub fn decision_records(&self) -> Vec<GuardplaneDecisionRecord> {
        self.lock_state("decision_records").decisions.clone()
    }

    pub fn signal_latency_records(&self) -> Vec<GuardplaneSignalLatencyRecord> {
        self.lock_state("signal_latency_records")
            .signal_latencies
            .clone()
    }

    pub fn diagnostic_records(&self) -> Vec<GuardplaneDiagnosticRecord> {
        let mut diagnostics = self.context.diagnostics.clone();
        diagnostics.extend(self.lock_state("diagnostic_records").diagnostics.clone());
        diagnostics
    }

    fn evaluate_operation(
        &self,
        hook_context: &HookContext,
        operation: GuardplaneOperation,
    ) -> HookAction {
        self.evaluate_observation(hook_context, operation, false)
    }

    fn evaluate_budgeted_operation(
        &self,
        hook_context: &HookContext,
        operation: GuardplaneOperation,
        counter: &AtomicU64,
        runtime_codegen: bool,
    ) -> HookAction {
        let security_relevant =
            runtime_codegen || self.capability_penalty_millionths(&operation) != 0;
        if !self.observe_tripwire(security_relevant, counter) {
            return HookAction::Allow;
        }
        // Function names, argument counts and allocation size hints do not
        // establish abuse. Keep those exact facts in the receipt, but ordinary
        // samples only revalidate current policy with a neutral observation.
        // The interpreter's actual heap/stack/instruction budgets remain live;
        // this adapter cannot infer their utilization from a size hint.
        self.evaluate_observation(hook_context, operation, !security_relevant)
    }

    fn evaluate_observation(
        &self,
        hook_context: &HookContext,
        operation: GuardplaneOperation,
        neutral_instruction: bool,
    ) -> HookAction {
        let decision_started = std::time::Instant::now();
        let mut state = self.lock_state("evaluate_operation");
        state.operation_count = state.operation_count.saturating_add(1);
        let may_be_routine = self.instruction_hooks_enabled()
            || matches!(operation, GuardplaneOperation::Hostcall { .. });
        if may_be_routine
            && state.only_counts(hook_context, &operation)
            && (neutral_instruction || self.is_no_evidence(&state.updater, &operation))
        {
            state.routine.count_unrecorded(&operation);
            return HookAction::Allow;
        }
        // Until this one is judged.
        state.routine.answer_is_settled = false;
        let suspicious_index = if !neutral_instruction
            && operation.suspicion_millionths() >= SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS
        {
            state.suspicious_operation_count = state.suspicious_operation_count.saturating_add(1);
            state.suspicious_operation_count
        } else {
            0
        };
        let evidence = if neutral_instruction {
            Evidence {
                extension_id: self.context.extension_id.clone(),
                hostcall_rate_millionths: 0,
                distinct_capabilities: 1,
                resource_score_millionths: 0,
                timing_anomaly_millionths: 0,
                denial_rate_millionths: 0,
                epoch: self.epoch,
            }
        } else {
            self.build_evidence(&operation, suspicious_index)
        };

        // Legacy decision path (maintained for compatibility)
        let update = state.updater.update(&evidence);
        let decision = state.selector.select(&update.posterior);
        // An operation whose own evidence is neutral leaves the posterior
        // where it was. The expected-loss selector can still prefer Challenge
        // over Allow at an unchanged, uncertain posterior (the prior tax), and
        // restrictive hook actions can stop execution, so letting it act on
        // no evidence stopped benign programs at their first operation
        // (bd-9vouw.60). Such an operation is judged by the posterior
        // threshold policy alone: an extension whose posterior already sits
        // past a containment threshold is still contained.
        let operation_evidence_neutral = update.likelihoods.iter().all(|&l| l == MILLION);
        let posterior_delta_millionths = posterior_delta(&update.posterior);
        let threshold_action = state.thresholds.evaluate(posterior_delta_millionths);

        // Unified substrate decision path (AA.1/AA.2).
        let observation_millionths = (evidence.resource_score_millionths
            + evidence.timing_anomaly_millionths
            + evidence.denial_rate_millionths)
            / 3;

        // Update unified guardrail registry with observation
        let guardrail_errors = state
            .unified_guardrail_registry
            .update_stream("guardplane-decisions", observation_millionths);

        // A failed security-control update is not equivalent to a clean
        // observation. Record the failure and contain rather than silently
        // allowing the legacy path to decide alone.
        let unified_blocked_actions = state.unified_guardrail_registry.blocked_actions();
        let unified_action = if !guardrail_errors.is_empty() {
            state.guardrail_update_failed = true;
            let detail = guardrail_errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            state
                .diagnostics
                .push(GuardplaneDiagnosticRecord::guardrail_update_failed(&detail));
            HookAction::Terminate("unified guardrail update failed closed".to_string())
        } else if state.guardrail_update_failed {
            HookAction::Terminate("unified guardrail update previously failed closed".to_string())
        } else if !unified_blocked_actions.is_empty() {
            HookAction::Terminate("unified guardrails triggered".to_string()) // Block if any unified guardrails triggered
        } else {
            HookAction::Allow
        };

        // Derive the legacy action, then combine it with the unified action by
        // containment severity so neither path can weaken the other.
        let effective_selector_action = if operation_evidence_neutral {
            SelectorContainmentAction::Allow
        } else {
            decision.action
        };
        let action = hook_action_from_decisions(
            &operation,
            effective_selector_action,
            threshold_action,
            &update.posterior,
            posterior_delta_millionths,
        );

        let final_action = stricter_hook_action(action, unified_action);
        let routine = operation_evidence_neutral
            && matches!(final_action, HookAction::Allow)
            && may_be_routine;
        state.routine.answer_is_settled = routine;
        let recorded = !routine || state.routine.admit(hook_context, &operation);
        if recorded {
            let signal_to_action_latency_ns =
                u64::try_from(decision_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let decision_index = state.decisions.len();
            state.signal_latencies.push(GuardplaneSignalLatencyRecord {
                decision_index,
                instruction_index: hook_context.instruction_count,
                operation: operation.clone(),
                action: final_action.clone(),
                signal_to_action_latency_ns,
            });
        }

        let decision = GuardplaneDecisionRecord {
            hook_context: hook_context.clone(),
            operation,
            posterior: update.posterior.clone(),
            risk_state: update.posterior.map_estimate(),
            posterior_delta_millionths,
            log_likelihood_ratio_millionths: update.cumulative_llr_millionths,
            selected_action: decision.action,
            threshold_action,
            action: final_action.clone(), // Use combined decision from unified substrate
            expected_loss_millionths: decision.expected_loss_millionths,
        };
        if recorded {
            state.last_unrecorded = None;
            state.decisions.push(decision);
        } else {
            state.last_unrecorded = Some(decision);
        }

        final_action
    }

    /// Counts a property access if there is nothing else to do with it. Unlike
    /// `evaluate_operation`, this needs no copy of the key.
    fn count_routine_property_access(&self, context: &HookContext) -> bool {
        // A Symbol has no text to copy, and all keys share one counter.
        const ANY_KEY: GuardplaneOperation =
            GuardplaneOperation::SymbolPropertyAccess { symbol_id: 0 };
        if !self.property_accesses_are_routine {
            return false;
        }
        let mut state = self.lock_state("count_routine_property_access");
        let counts = state.only_counts(context, &ANY_KEY);
        if counts {
            state.operation_count = state.operation_count.saturating_add(1);
            state.routine.count_unrecorded(&ANY_KEY);
        }
        counts
    }

    /// A prepared import is one observation, even though evaluation must
    /// recheck policy after intervening guest work. Read the current posterior,
    /// threshold and guardrail state without updating evidence, burst counters,
    /// the change detector, martingale, or the selector's decision counter.
    fn revalidate_operation(
        &self,
        hook_context: &HookContext,
        operation: GuardplaneOperation,
    ) -> HookAction {
        let decision_started = std::time::Instant::now();
        let mut state = self.lock_state("revalidate_operation");
        let suspicious_index =
            if operation.suspicion_millionths() >= SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS {
                state.suspicious_operation_count
            } else {
                0
            };
        let evidence = self.build_evidence(&operation, suspicious_index);
        let neutral = state
            .updater
            .preview_likelihoods(&evidence)
            .iter()
            .all(|&likelihood| likelihood == MILLION);
        let posterior = state.updater.posterior().clone();
        let posterior_delta_millionths = posterior_delta(&posterior);
        let threshold_action = state.thresholds.evaluate(posterior_delta_millionths);
        // The selector's matrix has a fixed action/state surface. A private
        // clone permits the same scoring and malformed-policy refusal without
        // incrementing the live selector's admission counter.
        let decision = state.selector.clone().select(&posterior);
        let action = hook_action_from_decisions(
            &operation,
            if neutral {
                SelectorContainmentAction::Allow
            } else {
                decision.action
            },
            threshold_action,
            &posterior,
            posterior_delta_millionths,
        );
        let unified_action = if state.guardrail_update_failed {
            HookAction::Terminate("unified guardrail update previously failed closed".to_string())
        } else if !state
            .unified_guardrail_registry
            .blocked_actions()
            .is_empty()
        {
            HookAction::Terminate("unified guardrails triggered".to_string())
        } else {
            HookAction::Allow
        };
        let final_action = stricter_hook_action(action, unified_action);
        if !matches!(final_action, HookAction::Allow) {
            // A new containment decision must remain visible, but it is not a
            // second observation of the original request. The posterior and
            // cumulative evidence statistic below are unchanged.
            let signal_to_action_latency_ns =
                u64::try_from(decision_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let decision_index = state.decisions.len();
            state.signal_latencies.push(GuardplaneSignalLatencyRecord {
                decision_index,
                instruction_index: hook_context.instruction_count,
                operation: operation.clone(),
                action: final_action.clone(),
                signal_to_action_latency_ns,
            });
            let log_likelihood_ratio_millionths = state.updater.log_likelihood_ratio();
            state.last_unrecorded = None;
            // The next routine operation is the latest decision again.
            state.routine.answer_is_settled = false;
            state.decisions.push(GuardplaneDecisionRecord {
                hook_context: hook_context.clone(),
                operation,
                posterior: posterior.clone(),
                risk_state: posterior.map_estimate(),
                posterior_delta_millionths,
                log_likelihood_ratio_millionths,
                selected_action: decision.action,
                threshold_action,
                action: final_action.clone(),
                expected_loss_millionths: decision.expected_loss_millionths,
            });
        }
        final_action
    }

    /// Evidence for one hooked operation: its own suspicion, capability use,
    /// and the suspicious-operation burst rate. The static context is already
    /// in the prior (see [`context_evidence`]); capability breadth is static
    /// too, so per-operation evidence reports a neutral breadth of one.
    fn build_evidence(&self, operation: &GuardplaneOperation, suspicious_index: u64) -> Evidence {
        let suspicion_millionths = operation.suspicion_millionths();
        let capability_penalty_millionths = self.capability_penalty_millionths(operation);

        let resource_score_millionths =
            (suspicion_millionths / 2 + capability_penalty_millionths / 3).clamp(0, MILLION);
        let timing_anomaly_millionths = suspicion_millionths.clamp(0, MILLION);
        // Only a security-relevant operation adds its suspicion to the denial
        // channel. A quarter of ANY operation's suspicion used to land here,
        // and closures, RegExps and `prototype` reads (300k) crossed the 5%
        // benign denial ceiling, so benign programs were sandboxed within
        // their first statements (bd-9vouw.60). Below the floor an
        // operation's evidence is neutral on every channel.
        let suspicious_denial_millionths =
            if suspicion_millionths >= SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS {
                suspicion_millionths / 4
            } else {
                0
            };
        let denial_rate_millionths =
            (capability_penalty_millionths + suspicious_denial_millionths).clamp(0, MILLION);

        Evidence {
            extension_id: self.context.extension_id.clone(),
            hostcall_rate_millionths: operation.rate_millionths(suspicious_index),
            distinct_capabilities: 1,
            resource_score_millionths,
            timing_anomaly_millionths,
            denial_rate_millionths,
            epoch: self.epoch,
        }
    }

    fn hostcall_is_witness_denied(&self, capability: &str) -> bool {
        if self.context.denied_capabilities.is_empty() {
            return false;
        }
        self.context.denied_capabilities.contains(capability)
            || crate::capability::hostcall_registry_row(capability)
                .and_then(|row| row.authority)
                .is_some_and(|authority| {
                    self.context
                        .denied_capabilities
                        .contains(&authority.to_string())
                })
    }

    fn hostcall_is_witness_required(&self, capability: &str) -> bool {
        self.context.required_capabilities.contains(capability)
            || crate::capability::hostcall_registry_row(capability)
                .and_then(|row| row.authority)
                .is_some_and(|authority| {
                    self.context
                        .required_capabilities
                        .contains(&authority.to_string())
                })
    }

    fn capability_penalty_millionths(&self, operation: &GuardplaneOperation) -> i64 {
        if !self.context.witness_declared() {
            return 0;
        }
        let capability_label = operation.capability_label();
        // Hostcalls and imports have an authority in the registry. Accept both
        // an exact operation tag (fs:write, module.import) and its authority
        // (fs_write, module_load), without reinterpreting property and callee
        // heuristics.
        let denied = match operation {
            GuardplaneOperation::Hostcall { capability, .. } => {
                self.hostcall_is_witness_denied(capability)
            }
            GuardplaneOperation::Import { .. } => self.hostcall_is_witness_denied(capability_label),
            _ => self.context.denied_capabilities.contains(capability_label),
        };
        if denied {
            return 900_000;
        }
        match operation {
            GuardplaneOperation::Hostcall { capability, .. }
                if self.context.authenticated_witness_bound =>
            {
                let requires_authority = crate::capability::hostcall_registry_row(capability)
                    .and_then(|row| row.authority)
                    .is_some_and(|authority| {
                        !matches!(
                            authority,
                            crate::capability::RuntimeCapability::Builtin
                                | crate::capability::RuntimeCapability::VmDispatch
                                | crate::capability::RuntimeCapability::HeapAllocate
                        )
                    });
                if requires_authority
                    && !self.context.required_capabilities.is_empty()
                    && !self.hostcall_is_witness_required(capability)
                {
                    return 450_000;
                }
            }
            _ => {
                if is_runtime_capability_label(capability_label)
                    && !self.context.required_capabilities.is_empty()
                    && !self.hostcall_is_witness_required(capability_label)
                {
                    return 450_000;
                }
            }
        }
        0
    }
}

/// Trust penalty of an extension's static context. Confidence above 0.6
/// earns credit; confidence below it earns none (it used to go negative and
/// raise the penalty, bd-9vouw.60).
fn context_trust_penalty_millionths(context: &GuardplaneExtensionContext) -> i64 {
    let base = context.trust_level.risk_penalty_millionths();
    if !context.witness_declared() {
        return base;
    }
    let confidence_credit = context
        .witness_confidence_millionths
        .saturating_sub(600_000)
        .max(0);
    base.saturating_sub(confidence_credit).max(0)
}

/// Penalty for a DECLARED low witness confidence. A missing confidence is not
/// a zero confidence (bd-9vouw.60); a malformed one is recorded as declared
/// zero when the context is parsed.
fn context_confidence_penalty_millionths(context: &GuardplaneExtensionContext) -> i64 {
    if context.witness_confidence_declared {
        (WITNESS_CONFIDENCE_FLOOR_MILLIONTHS - context.witness_confidence_millionths).max(0)
    } else {
        0
    }
}

/// The extension's static context as a single observation, folded into the
/// guardplane prior once at construction (bd-9vouw.60). It carries the
/// channels the context used to add to every operation, and no operation
/// signal.
fn context_evidence(context: &GuardplaneExtensionContext, epoch: SecurityEpoch) -> Evidence {
    let trust_penalty_millionths = context_trust_penalty_millionths(context);
    let confidence_penalty_millionths = context_confidence_penalty_millionths(context);
    Evidence {
        extension_id: context.extension_id.clone(),
        hostcall_rate_millionths: 0,
        distinct_capabilities: context.distinct_capability_count(),
        resource_score_millionths: (trust_penalty_millionths / 3
            + confidence_penalty_millionths / 4)
            .clamp(0, MILLION),
        timing_anomaly_millionths: (confidence_penalty_millionths / 2).clamp(0, MILLION),
        denial_rate_millionths: (trust_penalty_millionths / 2).clamp(0, MILLION),
        epoch,
    }
}

impl InterpreterHook for GuardplaneAdapter {
    fn instruction_hooks_enabled(&self) -> bool {
        GuardplaneAdapter::instruction_hooks_enabled(self)
    }

    fn call_hooks_enabled(&self) -> bool {
        self.hook_scope != GuardplaneHookScope::HostEffects
    }

    fn allocation_hooks_enabled(&self) -> bool {
        self.hook_scope != GuardplaneHookScope::HostEffects
    }

    fn neutral_calls_before_sample(&self) -> u64 {
        match self.hook_scope {
            GuardplaneHookScope::HostEffects => u64::MAX,
            GuardplaneHookScope::InstructionsAndHostEffects => 0,
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires => {
                let op = GuardplaneOperation::Call {
                    callee_name: None,
                    arg_count: 0,
                    compiles_text: false,
                };
                if self.capability_penalty_millionths(&op) != 0 {
                    0
                } else {
                    Self::unsampled_neutral_events_remaining(&self.tripwire_calls)
                }
            }
        }
    }

    fn record_unsampled_neutral_calls(&self, count: u64) {
        if count > 0 && self.hook_scope == GuardplaneHookScope::BudgetedAllocationAndCallTripwires {
            saturating_add_atomic(&self.tripwire_calls, count);
        }
    }

    fn neutral_allocations_before_sample(&self) -> u64 {
        match self.hook_scope {
            GuardplaneHookScope::HostEffects => u64::MAX,
            GuardplaneHookScope::InstructionsAndHostEffects => 0,
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires => {
                let obj_op = GuardplaneOperation::Allocation {
                    kind: AllocKind::Object,
                    size_hint: 0,
                };
                let arr_op = GuardplaneOperation::Allocation {
                    kind: AllocKind::Array,
                    size_hint: 0,
                };
                if self.capability_penalty_millionths(&obj_op) != 0
                    || self.capability_penalty_millionths(&arr_op) != 0
                {
                    0
                } else {
                    Self::unsampled_neutral_events_remaining(&self.tripwire_allocations)
                }
            }
        }
    }

    fn record_unsampled_neutral_allocations(&self, count: u64) {
        if count > 0 && self.hook_scope == GuardplaneHookScope::BudgetedAllocationAndCallTripwires {
            saturating_add_atomic(&self.tripwire_allocations, count);
        }
    }

    fn pre_property_access(
        &self,
        ctx: &HookContext,
        _target: &ObjectRef,
        key: &PropertyKey,
    ) -> HookAction {
        if !self.instruction_hooks_enabled() {
            return HookAction::Allow;
        }
        self.evaluate_operation(
            ctx,
            GuardplaneOperation::PropertyAccess { key: key.clone() },
        )
    }

    fn takes_every_property_key(&self) -> bool {
        true
    }

    /// Symbol keys are judged as their own operation (bd-9vouw.60): the
    /// default adapter refused them for this string-only hook, which failed
    /// every sandboxed program that spreads, destructures or iterates. A
    /// string that is not well formed is judged by its text with replacement
    /// characters (bd-uf2y9), which is never one of the names scored above.
    fn pre_property_access_typed(
        &self,
        ctx: &HookContext,
        target: &ObjectRef,
        key: &HookPropertyKey,
    ) -> Result<HookAction, HookPropertyKeyCompatibilityError> {
        // Effects-only monitoring must not impose a legacy string-key ABI on
        // guest property operations, including Symbols and lone surrogates.
        if !self.instruction_hooks_enabled() || self.count_routine_property_access(ctx) {
            return Ok(HookAction::Allow);
        }
        match key {
            HookPropertyKey::Symbol(symbol) => Ok(self.evaluate_operation(
                ctx,
                GuardplaneOperation::SymbolPropertyAccess {
                    symbol_id: symbol.0,
                },
            )),
            HookPropertyKey::String(key) => {
                Ok(self.pre_property_access(ctx, target, &key.as_utf8_projection().to_owned()))
            }
        }
    }

    fn prototype_read(&self, prototype: &str) {
        if self.instruction_hooks_enabled() {
            self.lock_state("prototype_read")
                .prototypes_read
                .insert(prototype.to_owned());
        }
    }

    fn pre_prototype_write(
        &self,
        ctx: &HookContext,
        prototype: &str,
        key: &HookPropertyKey,
    ) -> HookAction {
        if !self.instruction_hooks_enabled() {
            return HookAction::Allow;
        }
        if prototype != "Object"
            && !self
                .lock_state("pre_prototype_write")
                .prototypes_read
                .contains(prototype)
        {
            return HookAction::Allow;
        }
        let key = match key {
            HookPropertyKey::String(key) => key.as_utf8_projection().to_owned(),
            HookPropertyKey::Symbol(symbol) => format!("Symbol {}", symbol.0),
        };
        self.evaluate_operation(
            ctx,
            GuardplaneOperation::PrototypeWrite {
                prototype: prototype.to_owned(),
                key,
            },
        )
    }

    fn pre_call(&self, ctx: &HookContext, callee: &FunctionRef, args: &[Value]) -> HookAction {
        if !self.call_hooks_enabled() {
            return HookAction::Allow;
        }
        // Only `report_code_generation` emits this sentinel. A guest can
        // name an ordinary IR3 function `Function` or `constructor`; its
        // spelling cannot confer the runtime code-generation identity, nor
        // the operator's permission for it.
        let runtime_codegen = match callee {
            FunctionRef::Function {
                function_index: u32::MAX,
                name: Some(name),
            } => Some(name.as_str()),
            _ => None,
        };
        let mut operation = GuardplaneOperation::Call {
            callee_name: None,
            arg_count: args.len(),
            compiles_text: runtime_codegen.is_some(),
        };
        let allowed_codegen = runtime_codegen.is_some() && self.allow_generated_code;
        let witness_objects = self.capability_penalty_millionths(&operation) != 0;
        let mut neutral_instruction = allowed_codegen && !witness_objects;
        if self.hook_scope == GuardplaneHookScope::BudgetedAllocationAndCallTripwires {
            // The engine itself refuses `eval` of a string with an error that
            // the program can handle; only `Function` would compile the text.
            let security_relevant =
                witness_objects || (runtime_codegen == Some("Function") && !allowed_codegen);
            if !self.observe_tripwire(security_relevant, &self.tripwire_calls) {
                return HookAction::Allow;
            }
            neutral_instruction = !security_relevant;
        }
        // Do not allocate a second copy of the name for an unsampled event.
        // Recorded observations always retain the actual function name/arity.
        if let GuardplaneOperation::Call { callee_name, .. } = &mut operation {
            *callee_name = match callee {
                FunctionRef::Function { name, .. } | FunctionRef::Closure { name, .. } => {
                    name.clone()
                }
            };
        }
        self.evaluate_observation(ctx, operation, neutral_instruction)
    }

    fn pre_allocation(&self, ctx: &HookContext, kind: AllocKind, size_hint: usize) -> HookAction {
        if !self.allocation_hooks_enabled() {
            return HookAction::Allow;
        }
        let operation = GuardplaneOperation::Allocation { kind, size_hint };
        if self.hook_scope == GuardplaneHookScope::BudgetedAllocationAndCallTripwires {
            return self.evaluate_budgeted_operation(
                ctx,
                operation,
                &self.tripwire_allocations,
                false,
            );
        }
        // The size of a generated function is the length of its text. Where the
        // operator permits generated functions, a long one is no anomaly.
        let allowed_codegen = kind == AllocKind::Function
            && self.allow_generated_code
            && self.capability_penalty_millionths(&operation) == 0;
        self.evaluate_observation(ctx, operation, allowed_codegen)
    }

    fn pre_import(&self, ctx: &HookContext, specifier: &str) -> HookAction {
        if !self.instruction_hooks_enabled() {
            return HookAction::Allow;
        }
        self.evaluate_operation(
            ctx,
            GuardplaneOperation::Import {
                specifier: specifier.to_string(),
            },
        )
    }

    fn revalidate_import(&self, ctx: &HookContext, specifier: &str) -> HookAction {
        if !self.instruction_hooks_enabled() {
            return HookAction::Allow;
        }
        self.revalidate_operation(
            ctx,
            GuardplaneOperation::Import {
                specifier: specifier.to_string(),
            },
        )
    }

    fn revalidate_module_load(
        &self,
        ctx: &HookContext,
        capability: &str,
        allowed: bool,
    ) -> HookAction {
        self.revalidate_operation(
            ctx,
            GuardplaneOperation::Hostcall {
                capability: capability.to_string(),
                allowed,
            },
        )
    }

    fn pre_hostcall(&self, ctx: &HookContext, capability: &str, allowed: bool) -> HookAction {
        // Native guest computations have no external effect. Their ordinary
        // calls must not expand the risk transcript once per loop iteration.
        // Real denials and explicitly denied witness capabilities still reach
        // the adapter, including pure builtin calls. Witness declarations are
        // evidence only; they cannot turn the live `allowed` bit into a grant.
        if allowed
            && !self.hostcall_is_witness_denied(capability)
            && (capability == "builtin:QueueMicrotask"
                || crate::capability::hostcall_registry_row(capability).is_some_and(|row| {
                    matches!(
                        row.authority,
                        None | Some(crate::capability::RuntimeCapability::Builtin)
                    )
                }))
        {
            return HookAction::Allow;
        }
        self.evaluate_operation(
            ctx,
            GuardplaneOperation::Hostcall {
                capability: capability.to_string(),
                allowed,
            },
        )
    }
}

fn saturating_increment(counter: &AtomicU64) -> u64 {
    counter
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1))
        })
        .expect("saturating counter updates always succeed")
        .saturating_add(1)
}

fn saturating_add_atomic(counter: &AtomicU64, delta: u64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
        Some(value.saturating_add(delta))
    });
}

fn metadata_lookup<'a>(metadata: &'a BTreeMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| metadata.get(*key).map(String::as_str))
}

fn metadata_lookup_with_key<'a>(
    metadata: &'a BTreeMap<String, String>,
    keys: &[&'static str],
) -> Option<(&'static str, &'a str)> {
    keys.iter()
        .find_map(|key| metadata.get(*key).map(|value| (*key, value.as_str())))
}

fn parse_capability_csv(raw: &str) -> BTreeSet<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_boolish(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_runtime_capability_label(capability_label: &str) -> bool {
    matches!(capability_label, "module.import")
}

fn is_instruction_hook_capability_label(capability_label: &str) -> bool {
    matches!(
        capability_label,
        "object.property"
            | "function.call"
            | "alloc.object"
            | "alloc.array"
            | "alloc.function"
            | "alloc.closure"
            | "alloc.regexp"
            | "module.import"
    )
}

fn posterior_delta(posterior: &Posterior) -> i64 {
    (posterior.p_malicious + posterior.p_anomalous / 2 + posterior.p_unknown / 4).clamp(0, MILLION)
}

fn selector_action_rank(action: SelectorContainmentAction) -> u8 {
    match action {
        SelectorContainmentAction::Allow => 0,
        SelectorContainmentAction::Challenge => 1,
        SelectorContainmentAction::Sandbox => 2,
        SelectorContainmentAction::Suspend => 3,
        SelectorContainmentAction::Terminate => 4,
        SelectorContainmentAction::Quarantine => 5,
    }
}

fn hook_action_rank(action: &HookAction) -> u8 {
    match action {
        HookAction::Allow => 0,
        HookAction::Challenge(_) => 1,
        HookAction::Sandbox => 2,
        HookAction::Suspend => 3,
        HookAction::Terminate(_) => 4,
        HookAction::Quarantine(_) => 5,
    }
}

fn stricter_hook_action(left: HookAction, right: HookAction) -> HookAction {
    if hook_action_rank(&left) >= hook_action_rank(&right) {
        left
    } else {
        right
    }
}

fn threshold_action_to_selector(action: ThresholdContainmentAction) -> SelectorContainmentAction {
    match action {
        ThresholdContainmentAction::Allow => SelectorContainmentAction::Allow,
        ThresholdContainmentAction::Sandbox => SelectorContainmentAction::Sandbox,
        ThresholdContainmentAction::Suspend => SelectorContainmentAction::Suspend,
        ThresholdContainmentAction::Terminate => SelectorContainmentAction::Terminate,
        ThresholdContainmentAction::Quarantine => SelectorContainmentAction::Quarantine,
    }
}

fn hook_action_from_decisions(
    operation: &GuardplaneOperation,
    selected_action: SelectorContainmentAction,
    threshold_action: ThresholdContainmentAction,
    posterior: &Posterior,
    posterior_delta_millionths: i64,
) -> HookAction {
    let threshold_as_selector = threshold_action_to_selector(threshold_action);
    let effective_action =
        if selector_action_rank(threshold_as_selector) > selector_action_rank(selected_action) {
            threshold_as_selector
        } else {
            selected_action
        };

    match effective_action {
        SelectorContainmentAction::Allow => HookAction::Allow,
        SelectorContainmentAction::Challenge => HookAction::Challenge(ChallengeToken {
            token: format!(
                "guardplane:{}:{}:{}",
                operation.label(),
                posterior.p_malicious,
                posterior_delta_millionths
            ),
        }),
        SelectorContainmentAction::Sandbox => HookAction::Sandbox,
        SelectorContainmentAction::Suspend => HookAction::Suspend,
        SelectorContainmentAction::Terminate => HookAction::Terminate(format!(
            "guardplane {} denied (malicious={}, delta={})",
            operation.label(),
            posterior.p_malicious,
            posterior_delta_millionths
        )),
        SelectorContainmentAction::Quarantine => HookAction::Quarantine(format!(
            "guardplane {} quarantined (malicious={}, delta={})",
            operation.label(),
            posterior.p_malicious,
            posterior_delta_millionths
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::baseline_interpreter::ObjectId;
    use crate::object_model::SymbolId;

    fn test_hook_context(instruction_count: u64) -> HookContext {
        HookContext {
            extension_id: "ext:test".to_string(),
            instruction_count,
            current_ip: instruction_count.saturating_sub(1) as usize,
        }
    }

    fn context_with_metadata(meta: &[(&str, &str)]) -> GuardplaneExtensionContext {
        let metadata = meta
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect::<BTreeMap<_, _>>();
        GuardplaneExtensionContext::new("ext:test", BTreeSet::new(), metadata)
    }

    fn adapter_with_metadata(meta: &[(&str, &str)]) -> GuardplaneAdapter {
        GuardplaneAdapter::from_runtime_config(
            context_with_metadata(meta),
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            SecurityEpoch::from_raw(1),
        )
    }

    fn budgeted_adapter() -> GuardplaneAdapter {
        GuardplaneAdapter::budgeted_tripwires_from_runtime_config(
            context_with_metadata(&[]),
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            SecurityEpoch::from_raw(1),
        )
    }

    #[test]
    fn unknown_scope_keeps_call_and_allocation_tripwires_without_property_hooks() {
        for metadata in [
            vec![],
            vec![("guardplane.enable_instruction_hooks", "false")],
            vec![("capability_witness.enable_hooks", "false")],
            vec![("capability_witness.trust_level", "signed")],
            vec![("guardplane.trust_level", "trusted")],
            vec![("trust_level", "established")],
        ] {
            assert_eq!(
                context_with_metadata(&metadata).hook_scope(),
                GuardplaneHookScope::BudgetedAllocationAndCallTripwires,
            );
        }
        let adapter = budgeted_adapter();
        assert!(!adapter.instruction_hooks_enabled());
        assert!(adapter.call_hooks_enabled());
        assert!(adapter.allocation_hooks_enabled());
        assert_eq!(pollute(&adapter, &test_hook_context(1)), HookAction::Allow);
        assert!(adapter.decision_records().is_empty());
        assert_eq!(
            context_with_metadata(&[("guardplane.enable_instruction_hooks", "true")]).hook_scope(),
            GuardplaneHookScope::InstructionsAndHostEffects,
        );
    }

    #[test]
    fn ordinary_tripwire_observations_are_bounded_and_exactly_benign_neutral() {
        let adapter = budgeted_adapter();
        let before = admission_evidence(&adapter);
        // Guest-controlled names/arity and mixed-unit allocation hints are not
        // evidence of abuse, including on the sampled observations themselves.
        let callees = ["constructor", "Function", "eval"].map(|name| FunctionRef::Function {
            function_index: 1,
            name: Some(name.to_string()),
        });
        let arguments = vec![Value::Undefined; 64];
        let count = TRIPWIRE_SAMPLE_INTERVAL * (TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND + 8);
        for index in 1..=count {
            let context = test_hook_context(index);
            let callee = &callees[index as usize % callees.len()];
            assert_eq!(
                adapter.pre_call(&context, callee, &arguments),
                HookAction::Allow
            );
            assert_eq!(
                adapter.pre_allocation(&context, AllocKind::Closure, 1_000),
                HookAction::Allow
            );
        }
        let after = admission_evidence(&adapter);
        assert_eq!(after.posterior, before.posterior);
        assert_eq!(after.log_likelihood_ratio, before.log_likelihood_ratio);
        assert_eq!(after.suspicious_operations, 0);
        assert_eq!(after.operations, 2 * TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND);
        assert_eq!(after.guardrail_observations, after.operations);
        assert_eq!(
            adapter.tripwire_stats(),
            Some(GuardplaneTripwireStats {
                calls: count,
                allocations: count,
                observations: after.operations,
            })
        );
        assert!(adapter.decision_records().iter().all(|decision| {
            decision.action == HookAction::Allow
                && decision.posterior == before.posterior
                && decision.log_likelihood_ratio_millionths == before.log_likelihood_ratio
        }));
    }

    #[test]
    fn full_monitoring_counts_later_routine_operations_and_records_the_rest_bd_vn1bd() {
        let adapter = adapter_with_metadata(&[]);
        let before = admission_evidence(&adapter);
        let limit = RECORDED_ROUTINE_OPERATIONS_PER_KIND;
        let count = limit + 40;
        let callee = FunctionRef::Function {
            function_index: 1,
            name: Some("add".to_string()),
        };
        let read = |context: &HookContext, key: &str| {
            adapter.pre_property_access(context, &ObjectId(0), &key.to_string())
        };
        for index in 1..=count {
            let context = test_hook_context(index);
            assert_eq!(read(&context, "size"), HookAction::Allow);
            assert_eq!(adapter.pre_call(&context, &callee, &[]), HookAction::Allow);
            assert_eq!(
                adapter.pre_allocation(&context, AllocKind::Object, 2),
                HookAction::Allow
            );
        }
        // Every one was counted, and none moved the judgment.
        let after = admission_evidence(&adapter);
        assert_eq!(after.operations, before.operations + 3 * count);
        assert_eq!(after.posterior, before.posterior);
        let recorded = usize::try_from(3 * limit).unwrap();
        assert_eq!(adapter.decision_records().len(), recorded);
        assert_eq!(adapter.signal_latency_records().len(), recorded);
        let mut unrecorded = GuardplaneUnrecordedOperations {
            property_accesses: 40,
            calls: 40,
            allocations: 40,
            hostcalls: 0,
        };
        assert_eq!(adapter.unrecorded_operations(), unrecorded);

        // The engine's own modules take no place in the record.
        let engine_module = HookContext {
            extension_id: "\0franken-engine/native-fs".to_string(),
            ..test_hook_context(count + 1)
        };
        let fresh = adapter_with_metadata(&[]);
        assert_eq!(
            fresh.pre_allocation(&engine_module, AllocKind::Closure, 0),
            HookAction::Allow
        );
        assert!(fresh.decision_records().is_empty());
        assert_eq!(fresh.unrecorded_operations().allocations, 1);
        // The summary still tells what the guard did last.
        assert_eq!(fresh.summary().last_action, Some(HookAction::Allow));

        // What says something about the program is recorded one by one, also
        // when the engine's module does it.
        for (index, context) in [test_hook_context(count + 2), engine_module]
            .into_iter()
            .enumerate()
        {
            let _ = pollute(&adapter, &context);
            let _ = adapter.pre_hostcall(&context, "network_egress", false);
            let records = adapter.decision_records();
            assert_eq!(records.len(), recorded + 2 * (index + 1));
            assert_eq!(records[records.len() - 2].operation, polluted());
            assert!(matches!(
                records[records.len() - 1].operation,
                GuardplaneOperation::Hostcall { allowed: false, .. }
            ));
            for (index, latency) in adapter.signal_latency_records().iter().enumerate() {
                assert_eq!(latency.decision_index, index);
                assert_eq!(latency.operation, records[index].operation);
            }
        }
        // By now the guard no longer allows an ordinary read, so that is no
        // routine operation: it is recorded with the action it led to.
        let stopped = read(&test_hook_context(count + 3), "size");
        assert_ne!(stopped, HookAction::Allow);
        assert_eq!(adapter.decision_records().last().unwrap().action, stopped);
        unrecorded.property_accesses = 40;
        assert_eq!(adapter.unrecorded_operations(), unrecorded);
    }

    #[test]
    fn allowed_host_calls_are_recorded_up_to_a_limit_per_capability_bd_9vouw_536() {
        let limit = RECORDED_ROUTINE_OPERATIONS_PER_KIND;
        for new_adapter in [budgeted_adapter, agent_sandbox_adapter] {
            let adapter = new_adapter();
            let call = |index: u64, capability: &str, allowed: bool| {
                adapter.pre_hostcall(&test_hook_context(index), capability, allowed)
            };
            let before = admission_evidence(&adapter);
            for index in 1..=limit + 1_000 {
                assert_eq!(call(index, "console:log", true), HookAction::Allow);
            }
            let after = admission_evidence(&adapter);
            assert_eq!(after.operations, before.operations + limit + 1_000);
            assert_eq!(after.posterior, before.posterior);
            assert_eq!(after.log_likelihood_ratio, before.log_likelihood_ratio);
            assert_eq!(adapter.unrecorded_operations().hostcalls, 1_000);
            let recorded = usize::try_from(limit).unwrap();
            assert_eq!(adapter.decision_records().len(), recorded);
            assert_eq!(adapter.signal_latency_records().len(), recorded);
            // The summary tells of the latest call, on record or not.
            assert_eq!(adapter.summary().last_action, Some(HookAction::Allow));

            // Another capability has its own place, also when one of the
            // engine's modules calls the host for the program.
            let engine_module = HookContext {
                extension_id: "\0franken-engine/native-fs".to_string(),
                ..test_hook_context(limit + 1_001)
            };
            assert_eq!(
                adapter.pre_hostcall(&engine_module, "fs_read", true),
                HookAction::Allow
            );
            assert_eq!(adapter.decision_records().len(), recorded + 1);

            // A refused call is evidence, however often the same capability
            // was granted, and each one is on record.
            for refused in 1..=3 {
                let index = limit + 1_001 + u64::try_from(refused).unwrap();
                let _ = call(index, "console:log", false);
                let records = adapter.decision_records();
                assert_eq!(records.len(), recorded + 1 + refused);
                assert_eq!(
                    records.last().unwrap().operation,
                    GuardplaneOperation::Hostcall {
                        capability: "console:log".to_string(),
                        allowed: false,
                    }
                );
            }
            assert_ne!(admission_evidence(&adapter).posterior, before.posterior);
            assert_eq!(adapter.unrecorded_operations().hostcalls, 1_000);
        }
    }

    #[test]
    fn a_host_call_that_the_witness_denies_is_always_recorded_bd_9vouw_536() {
        // A denied capability is evidence even where the live check allows it.
        let adapter =
            adapter_with_metadata(&[("capability_witness.denied_capabilities", "network_egress")]);
        let calls = RECORDED_ROUTINE_OPERATIONS_PER_KIND + 6;
        for index in 1..=calls {
            let _ = adapter.pre_hostcall(&test_hook_context(index), "network_egress", true);
        }
        let records = adapter.decision_records();
        assert_eq!(records.len(), usize::try_from(calls).unwrap());
        assert_eq!(adapter.unrecorded_operations().hostcalls, 0);
        assert_ne!(records.last().unwrap().action, HookAction::Allow);
    }

    #[test]
    fn sampled_calls_stay_on_record_after_many_host_calls_bd_9vouw_536() {
        // In a budgeted run a sampled call is recorded, also one of an engine
        // module. A settled answer about host calls must not change that.
        let adapter = budgeted_adapter();
        let engine_module = HookContext {
            extension_id: "\0franken-engine/native-fs".to_string(),
            ..test_hook_context(1)
        };
        for index in 1..=RECORDED_ROUTINE_OPERATIONS_PER_KIND + 5 {
            let _ = adapter.pre_hostcall(&test_hook_context(index), "console:log", true);
        }
        assert!(adapter.lock_state("test_settled").routine.answer_is_settled);
        let recorded = adapter.decision_records().len();
        assert_eq!(
            adapter.pre_call(&engine_module, &named_call("open"), &[]),
            HookAction::Allow
        );
        assert_eq!(adapter.decision_records().len(), recorded + 1);
        assert_eq!(adapter.unrecorded_operations().calls, 0);
    }

    #[test]
    fn routine_operations_leave_no_trace_but_their_count_bd_vn1bd() {
        let adapter = agent_sandbox_adapter();
        assert!(adapter.property_accesses_are_routine);
        let rounds = 10_000;
        for index in 1..=rounds {
            let context = test_hook_context(index);
            let key = HookPropertyKey::Symbol(SymbolId(1));
            let read = adapter.pre_property_access_typed(&context, &ObjectId(0), &key);
            assert_eq!(read, Ok(HookAction::Allow));
            let call = adapter.pre_call(&context, &named_call("add"), &[]);
            assert_eq!(call, HookAction::Allow);
            let array = adapter.pre_allocation(&context, AllocKind::Array, 3);
            assert_eq!(array, HookAction::Allow);
        }
        let limit = RECORDED_ROUTINE_OPERATIONS_PER_KIND;
        let unrecorded = adapter.unrecorded_operations();
        assert_eq!(unrecorded.property_accesses, rounds - limit);
        assert_eq!(unrecorded.calls, rounds - limit);
        assert_eq!(unrecorded.allocations, rounds - limit);
        let state = adapter.lock_state("test_logs");
        assert_eq!(state.operation_count, 3 * rounds);
        // One for the program's context and one for each recorded operation.
        let logged = usize::try_from(1 + 3 * limit).unwrap();
        assert_eq!(state.updater.evidence_hashes().len(), logged);
    }

    /// The answers, the records and the counts of two guards, of which one
    /// judges every operation although its answer is settled.
    fn assert_settled_answers_agree(new_adapter: fn() -> GuardplaneAdapter, steps: &[(u8, u64)]) {
        let (guard, judge) = (new_adapter(), new_adapter());
        let operate = |adapter: &GuardplaneAdapter,
                       step: u64,
                       kind: u8|
         -> Result<HookAction, HookPropertyKeyCompatibilityError> {
            let context = test_hook_context(step);
            let engine_module = HookContext {
                extension_id: "\0franken-engine/native-fs".to_string(),
                ..context.clone()
            };
            let read = |key: &str| {
                adapter.pre_property_access_typed(
                    &context,
                    &ObjectId(3),
                    &HookPropertyKey::String(key.into()),
                )
            };
            let anonymous = FunctionRef::Function {
                function_index: 1,
                name: None,
            };
            let arguments = |count: usize| vec![Value::Undefined; count];
            Ok(match kind {
                0 => read("length")?,
                1 => read("constructor")?,
                2 => read("_hidden")?,
                3 => adapter.pre_property_access(&context, &ObjectId(3), &"process".to_string()),
                4 => adapter.pre_property_access_typed(
                    &context,
                    &ObjectId(3),
                    &HookPropertyKey::Symbol(SymbolId(14)),
                )?,
                5 => adapter.pre_call(&context, &named_call("add"), &arguments(2)),
                // The last number of arguments that is no evidence.
                6 => adapter.pre_call(&context, &anonymous, &arguments(12)),
                7 => adapter.pre_allocation(&context, AllocKind::Closure, 0),
                8 => adapter.pre_allocation(&context, AllocKind::Array, 399),
                9 => adapter.pre_allocation(&engine_module, AllocKind::Closure, 0),
                10 => adapter.pre_import(&context, "./own.js"),
                11 => adapter.revalidate_import(&context, "./own.js"),
                12 => adapter.pre_hostcall(&context, "fs_read", true),
                // These say something about the program. An import does as well
                // where nobody has granted `module_load`.
                13 => adapter.pre_call(&context, &anonymous, &arguments(13)),
                14 => adapter.pre_allocation(&context, AllocKind::Array, 401),
                15 => pollute(adapter, &context),
                16 => adapter.pre_hostcall(&context, "network_egress", false),
                17 => adapter.pre_allocation(&engine_module, AllocKind::Array, 40_000),
                18 => adapter.pre_call(&context, &compiling_call("eval"), &arguments(1)),
                _ => adapter.pre_import(&context, "node:child_process"),
            })
        };
        let mut step = 0;
        for &(kind, times) in steps {
            for _ in 0..times {
                step += 1;
                judge.lock_state("test_judge").routine.answer_is_settled = false;
                let answer = operate(&guard, step, kind);
                assert_eq!(
                    answer,
                    operate(&judge, step, kind),
                    "step {step} of {steps:?}"
                );
                assert_eq!(guard.summary(), judge.summary(), "step {step} of {steps:?}");
            }
        }
        assert_eq!(guard.decision_records(), judge.decision_records());
        assert_eq!(guard.unrecorded_operations(), judge.unrecorded_operations());
        assert_eq!(guard.diagnostic_records(), judge.diagnostic_records());
        assert_eq!(
            guard.signal_latency_records().len(),
            judge.signal_latency_records().len()
        );
        let counts = |adapter: &GuardplaneAdapter| {
            let state = adapter.lock_state("test_counts");
            (
                state.operation_count,
                state.suspicious_operation_count,
                state.updater.log_likelihood_ratio(),
                state.updater.posterior().clone(),
                state
                    .unified_guardrail_registry
                    .get("unified-ext:test")
                    .expect("unified guardrail exists")
                    .martingale_state()
                    .log_m_millionths,
            )
        };
        assert_eq!(counts(&guard), counts(&judge));
    }

    fn adapter_that_denies_properties() -> GuardplaneAdapter {
        adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.denied_capabilities", "object.property"),
        ])
    }

    #[test]
    fn no_key_is_more_suspicious_than_the_one_that_stands_for_all_bd_vn1bd() {
        let suspicion = |key: &str| {
            let key = key.to_string();
            GuardplaneOperation::PropertyAccess { key }.suspicion_millionths()
        };
        let most = suspicion("constructor");
        let named = ["prototype", "__proto__", "globalThis", "process", "require"];
        for key in named.into_iter().chain(["module", "_hidden", "", "value"]) {
            assert!(suspicion(key) <= most, "{key}");
        }
        let symbol = GuardplaneOperation::SymbolPropertyAccess { symbol_id: 1 };
        assert!(symbol.suspicion_millionths() <= most);
    }

    #[test]
    fn what_is_no_routine_is_judged_after_the_answer_is_settled_bd_vn1bd() {
        let engine_module = HookContext {
            extension_id: "\0franken-engine/native-fs".to_string(),
            ..test_hook_context(1_000)
        };
        let telling: [fn(&GuardplaneAdapter, &HookContext) -> HookAction; 2] = [
            |adapter, context| adapter.pre_allocation(context, AllocKind::Array, 40_000),
            |adapter, context| adapter.pre_call(context, &compiling_call("eval"), &[]),
        ];
        for operate in telling {
            let adapter = agent_sandbox_adapter();
            for index in 1..=RECORDED_ROUTINE_OPERATIONS_PER_KIND + 5 {
                ordinary_round(&adapter, index);
            }
            assert!(adapter.lock_state("test_settled").routine.answer_is_settled);
            let recorded = adapter.decision_records().len();
            let judged = operate(&adapter, &engine_module);
            let records = adapter.decision_records();
            assert_eq!(records.len(), recorded + 1);
            assert_eq!(records[recorded].action, judged);
        }
    }

    #[test]
    fn a_settled_answer_is_what_judging_again_gives_bd_vn1bd() {
        assert!(!adapter_that_denies_properties().property_accesses_are_routine);
        for new_adapter in [
            agent_sandbox_adapter,
            adapter_that_denies_properties,
            budgeted_adapter,
        ] {
            for later in 0..20 {
                // Every kind is recorded no longer when the later one comes.
                let mut steps = vec![(9, 3), (0, 70), (5, 70), (7, 70), (12, 70)];
                steps.extend([
                    (later, 2),
                    (0, 2),
                    (6, 2),
                    (8, 2),
                    (9, 2),
                    (later, 1),
                    (4, 2),
                ]);
                assert_settled_answers_agree(new_adapter, &steps);
            }
        }
    }

    #[test]
    fn spent_ordinary_budget_never_hides_runtime_codegen_or_witness_denials() {
        for witness_denied_allocation in [false, true] {
            let mut adapter = budgeted_adapter();
            if witness_denied_allocation {
                adapter
                    .context
                    .denied_capabilities
                    .insert("alloc.array".to_string());
            }
            let count = TRIPWIRE_SAMPLE_INTERVAL * TRIPWIRE_NEUTRAL_SAMPLES_PER_KIND;
            adapter.tripwire_calls.store(count, Ordering::Relaxed);
            adapter.tripwire_allocations.store(count, Ordering::Relaxed);
            let callee = FunctionRef::Function {
                function_index: u32::MAX,
                name: Some("Function".to_string()),
            };
            let mut contained = false;
            for index in 1..=8 {
                let action = if witness_denied_allocation {
                    adapter.pre_allocation(&test_hook_context(index), AllocKind::Array, 0)
                } else {
                    adapter.pre_call(&test_hook_context(index), &callee, &[])
                };
                assert_eq!(adapter.decision_records().len() as u64, index);
                if action != HookAction::Allow {
                    contained = true;
                    break;
                }
            }
            assert!(contained, "security-relevant events must still escalate");
            assert!(admission_evidence(&adapter).log_likelihood_ratio > 0);
        }
    }

    #[test]
    fn tripwire_counters_saturate_and_denied_hostcalls_remain_live() {
        let adapter = budgeted_adapter();
        adapter
            .tripwire_allocations
            .store(u64::MAX, Ordering::Relaxed);
        assert_eq!(
            adapter.pre_allocation(&test_hook_context(1), AllocKind::Object, 0),
            HookAction::Allow
        );
        assert_eq!(adapter.tripwire_stats().unwrap().allocations, u64::MAX);
        assert!(adapter.decision_records().is_empty());
        let _ = adapter.pre_hostcall(&test_hook_context(2), "fs:read", false);
        let records = adapter.decision_records();
        assert_eq!(records.len(), 1);
        assert!(matches!(&records[0].operation,
            GuardplaneOperation::Hostcall { capability, allowed: false } if capability == "fs:read"));
        assert_eq!(adapter.tripwire_stats().unwrap().observations, 0);
    }

    #[derive(Debug, PartialEq)]
    struct AdmissionEvidenceSnapshot {
        operations: u64,
        suspicious_operations: u64,
        bayesian_updates: u64,
        log_likelihood_ratio: i64,
        posterior: Posterior,
        guardrail_observations: u64,
    }

    fn admission_evidence(adapter: &GuardplaneAdapter) -> AdmissionEvidenceSnapshot {
        let state = adapter.lock_state("test_admission_evidence");
        AdmissionEvidenceSnapshot {
            operations: state.operation_count,
            suspicious_operations: state.suspicious_operation_count,
            bayesian_updates: state.updater.update_count(),
            log_likelihood_ratio: state.updater.log_likelihood_ratio(),
            posterior: state.updater.posterior().clone(),
            guardrail_observations: state
                .unified_guardrail_registry
                .get("unified-ext:test")
                .expect("adapter guardrail")
                .observation_count(),
        }
    }

    fn import_phase_adapter() -> GuardplaneAdapter {
        adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
            ("capability_witness.confidence_millionths", "990000"),
        ])
    }

    #[test]
    fn prepared_import_revalidation_does_not_repeat_admission_evidence() {
        let adapter = import_phase_adapter();
        assert_eq!(
            adapter.pre_hostcall(&test_hook_context(1), "module_load", true),
            HookAction::Allow,
        );
        assert_eq!(
            adapter.pre_import(&test_hook_context(1), "./dependency.mjs"),
            HookAction::Allow,
        );
        let evidence = admission_evidence(&adapter);
        let decisions = adapter.decision_records();
        let latencies = adapter.signal_latency_records();
        for instruction in 2..18 {
            assert_eq!(
                adapter.revalidate_module_load(
                    &test_hook_context(instruction),
                    "module_load",
                    true,
                ),
                HookAction::Allow,
            );
            assert_eq!(
                adapter.revalidate_import(&test_hook_context(instruction), "./dependency.mjs",),
                HookAction::Allow,
            );
        }
        assert_eq!(admission_evidence(&adapter), evidence);
        assert_eq!(adapter.decision_records(), decisions);
        assert_eq!(adapter.signal_latency_records(), latencies);
    }

    #[test]
    fn prepared_import_revalidation_uses_current_policy_without_new_evidence() {
        let adapter = import_phase_adapter();
        assert_eq!(
            adapter.pre_import(&test_hook_context(1), "./dependency.mjs"),
            HookAction::Allow,
        );
        // Change the real posterior between admission and evaluation. The
        // previously allowed request is not a permanent policy grant.
        adapter
            .lock_state("test_policy_changed_after_admission")
            .updater
            .reset(Posterior::from_millionths(0, 0, MILLION, 0));
        let evidence = admission_evidence(&adapter);
        let decision_count = adapter.decision_records().len();
        assert!(!matches!(
            adapter.revalidate_import(&test_hook_context(2), "./dependency.mjs"),
            HookAction::Allow,
        ));
        assert!(!matches!(
            adapter.revalidate_module_load(&test_hook_context(2), "module_load", true),
            HookAction::Allow,
        ));
        assert_eq!(admission_evidence(&adapter), evidence);
        assert_eq!(adapter.decision_records().len(), decision_count + 2);
        for decision in adapter.decision_records().iter().skip(decision_count) {
            assert_eq!(decision.posterior, evidence.posterior);
            assert_eq!(
                decision.log_likelihood_ratio_millionths,
                evidence.log_likelihood_ratio,
            );
        }
    }

    #[test]
    fn revalidation_preserves_terminal_guardrail_update_failure() {
        let adapter = import_phase_adapter();
        // An active control with an invalid likelihood ratio returns a real
        // InvalidObservation error from GuardrailRegistry::update_stream.
        let faulty_guardrail = EProcessGuardrail::new(
            "import-revalidation-fault",
            "guardplane-decisions",
            "invalid likelihood configuration",
            StoppingThreshold::try_from_log_millionths(1_000_000)
                .expect("positive stopping threshold"),
            ExpectedLossMatrix::new(
                BTreeMap::from([("Allow".to_string(), 0), ("Terminate".to_string(), MILLION)]),
                UNIFIED_ACTION_BLOCK_THRESHOLD_MILLIONTHS,
            ),
            SecurityEpoch::from_raw(1),
            Box::new(ThresholdLikelihoodRatio {
                threshold_millionths: 500_000,
                high_ratio_millionths: 0,
                low_ratio_millionths: 0,
            }),
        );
        adapter
            .lock_state("test_add_faulty_guardrail")
            .unified_guardrail_registry
            .add(faulty_guardrail);
        assert!(matches!(
            adapter.pre_import(&test_hook_context(1), "./dependency.mjs"),
            HookAction::Terminate(_),
        ));
        // Making the failed control inactive cannot turn an already failed
        // admission into an allow during a read-only revalidation.
        adapter
            .lock_state("test_suspend_faulty_guardrail")
            .unified_guardrail_registry
            .get_mut("import-revalidation-fault")
            .expect("faulty guardrail")
            .suspend("failed control removed from the active stream");
        let evidence = admission_evidence(&adapter);
        assert!(matches!(
            adapter.revalidate_import(&test_hook_context(2), "./dependency.mjs"),
            HookAction::Terminate(_),
        ));
        assert!(matches!(
            adapter.revalidate_module_load(&test_hook_context(2), "module_load", true),
            HookAction::Terminate(_),
        ));
        assert_eq!(admission_evidence(&adapter), evidence);
    }

    #[test]
    fn low_risk_allows() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
            ("capability_witness.confidence_millionths", "990000"),
        ]);

        let action =
            adapter.pre_property_access(&test_hook_context(1), &ObjectId(7), &"value".to_string());

        assert_eq!(action, HookAction::Allow);
        let summary = adapter.summary();
        assert_eq!(summary.decision_count, 1);
        assert_eq!(summary.last_action, Some(HookAction::Allow));
    }

    #[test]
    fn expected_loss_decisions_use_the_adapter_epoch() {
        let epoch = SecurityEpoch::from_raw(41);
        let adapter = GuardplaneAdapter::from_runtime_config(
            context_with_metadata(&[]),
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            epoch,
        );
        let decision = adapter
            .lock_state("test_expected_loss_epoch")
            .selector
            .select(&Posterior::default_prior());
        assert_eq!(decision.epoch, epoch);
        assert_eq!(
            adapter
                .lock_state("test_unified_guardrail_epoch")
                .unified_guardrail_registry
                .get("unified-ext:test")
                .expect("unified guardrail should be registered")
                .config_epoch(),
            epoch
        );
    }

    #[test]
    fn extreme_operation_sizes_saturate_guardplane_scores() {
        let call = GuardplaneOperation::Call {
            callee_name: None,
            arg_count: usize::MAX,
            compiles_text: false,
        };
        let allocation = GuardplaneOperation::Allocation {
            kind: AllocKind::Array,
            size_hint: usize::MAX,
        };

        assert_eq!(call.suspicion_millionths(), MILLION);
        assert_eq!(allocation.suspicion_millionths(), MILLION);
        assert_eq!(call.rate_millionths(u64::MAX), 600_000_000);
    }

    #[test]
    fn unified_guardrail_terminal_policy_has_reachable_blocked_actions() {
        let adapter = adapter_with_metadata(&[]);
        let mut state = adapter.lock_state("test_unified_terminal_policy");

        for _ in 0..5 {
            let errors = state
                .unified_guardrail_registry
                .update_stream("guardplane-decisions", MILLION);
            assert!(errors.is_empty(), "unexpected guardrail errors: {errors:?}");
        }

        assert_eq!(
            state.unified_guardrail_registry.blocked_actions(),
            BTreeSet::from(["Quarantine".to_string(), "Terminate".to_string()]),
            "a stopped unified guardrail must have a non-empty terminal policy"
        );
    }

    #[test]
    fn stricter_action_combination_never_downgrades_quarantine() {
        let quarantine = HookAction::Quarantine("quarantine evidence".to_string());
        let terminate = HookAction::Terminate("terminate evidence".to_string());

        assert_eq!(
            stricter_hook_action(quarantine.clone(), terminate.clone()),
            quarantine
        );
        assert_eq!(
            stricter_hook_action(terminate, quarantine.clone()),
            quarantine
        );
    }

    #[test]
    fn high_risk_escalates_after_repeated_suspicious_operations() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "suspicious"),
            ("capability_witness.confidence_millionths", "200000"),
            ("capability_witness.denied_capabilities", "module.import"),
        ]);

        let mut final_action = HookAction::Allow;
        for i in 0..8 {
            final_action = adapter.pre_import(&test_hook_context(i + 1), "node:child_process");
            if matches!(
                final_action,
                HookAction::Suspend | HookAction::Terminate(_) | HookAction::Quarantine(_)
            ) {
                break;
            }
        }

        assert!(matches!(
            final_action,
            HookAction::Suspend | HookAction::Terminate(_) | HookAction::Quarantine(_)
        ));
        let summary = adapter.summary();
        // SAFETY: Test has processed observations that update posterior,
        // so last_posterior_delta_millionths field must be Some.
        assert!(
            summary
                .last_posterior_delta_millionths
                .expect("test fixture should have posterior delta")
                >= 500_000
        );
    }

    #[test]
    fn threshold_mapping_surfaces_in_decision_records() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "untrusted"),
            ("capability_witness.confidence_millionths", "250000"),
            ("capability_witness.denied_capabilities", "module.import"),
        ]);

        let _ = adapter.pre_import(&test_hook_context(1), "node:fs");
        let records = adapter.decision_records();
        // SAFETY: pre_import above records exactly one guardplane decision for this adapter.
        let last = records.last().expect("decision should be recorded");
        assert_ne!(last.threshold_action, ThresholdContainmentAction::Allow);
    }

    #[test]
    fn risk_accumulation_increases_with_repeated_operations() {
        let one = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "development"),
            ("capability_witness.confidence_millionths", "700000"),
        ]);
        let ten = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "development"),
            ("capability_witness.confidence_millionths", "700000"),
        ]);

        // Risk accumulates with repeated EVIDENCE. An ordinary read carries
        // none (bd-9vouw.60: re-counting static context per operation was the
        // defect), so the repeated operation is a suspicious one.
        let _ = pollute(&one, &test_hook_context(1));
        for i in 0..10 {
            let _ = pollute(&ten, &test_hook_context(i + 1));
        }

        let one_delta = one
            .summary()
            .last_posterior_delta_millionths
            .expect("single op delta");
        let ten_delta = ten
            .summary()
            .last_posterior_delta_millionths
            .expect("repeated op delta");
        assert!(
            ten_delta > one_delta,
            "{ten_delta} should exceed {one_delta}"
        );
    }

    #[test]
    fn metadata_presence_enables_instruction_hooks() {
        let disabled = context_with_metadata(&[]);
        assert!(!disabled.instruction_hooks_enabled());

        let trusted = context_with_metadata(&[("capability_witness.trust_level", "signed")]);
        assert!(!trusted.instruction_hooks_enabled());

        let trusted_with_confidence = context_with_metadata(&[
            ("capability_witness.trust_level", "signed"),
            ("capability_witness.confidence_millionths", "995000"),
        ]);
        assert!(!trusted_with_confidence.instruction_hooks_enabled());

        let suspicious = context_with_metadata(&[("capability_witness.trust_level", "suspicious")]);
        assert!(suspicious.instruction_hooks_enabled());

        let explicit = context_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "signed"),
        ]);
        assert!(explicit.instruction_hooks_enabled());
    }

    #[test]
    fn missing_required_package_capability_does_not_penalize_internal_property_hook() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
            ("capability_witness.confidence_millionths", "990000"),
            (
                "capability_witness.required_capabilities",
                "module.import,network.fetch",
            ),
        ]);

        let action =
            adapter.pre_property_access(&test_hook_context(1), &ObjectId(7), &"value".to_string());

        assert_eq!(action, HookAction::Allow);
    }

    #[test]
    fn high_confidence_provisional_witness_offsets_provisional_trust_penalty() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "provisional"),
            ("capability_witness.confidence_millionths", "750000"),
            ("capability_witness.required_capabilities", "network.fetch"),
            ("capability_witness.denied_capabilities", "system.exec"),
        ]);

        let action =
            adapter.pre_property_access(&test_hook_context(1), &ObjectId(7), &"value".to_string());

        assert_eq!(action, HookAction::Allow);
    }

    #[test]
    fn malformed_guardplane_metadata_emits_diagnostics() {
        let context = context_with_metadata(&[
            ("capability_witness.trust_level", "mostly-trusted"),
            ("capability_witness.confidence_millionths", "high"),
        ]);

        assert_eq!(context.trust_level, GuardplaneTrustLevel::Unknown);
        assert_eq!(context.witness_confidence_millionths, 0);
        assert!(context.instruction_hooks_enabled());
        assert_eq!(context.diagnostics.len(), 2);
        assert!(context.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "guardplane.metadata_parse_error"
                && diagnostic.metadata_key == "capability_witness.trust_level"
        }));
        assert!(context.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "guardplane.metadata_parse_error"
                && diagnostic.metadata_key == "capability_witness.confidence_millionths"
        }));

        let adapter = GuardplaneAdapter::from_runtime_config(
            context.clone(),
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            SecurityEpoch::from_raw(1),
        );
        let adapter_diagnostics = adapter.diagnostic_records();
        assert_eq!(
            adapter_diagnostics.as_slice(),
            context.diagnostics.as_slice()
        );
    }

    #[test]
    fn out_of_range_guardplane_confidence_emits_clamp_diagnostic() {
        let context = context_with_metadata(&[
            ("capability_witness.trust_level", "trusted"),
            ("capability_witness.confidence_millionths", "1200000"),
        ]);

        assert_eq!(context.witness_confidence_millionths, MILLION);
        assert_eq!(context.diagnostics.len(), 1);
        assert_eq!(context.diagnostics[0].code, "guardplane.metadata_clamped");
        assert_eq!(
            context.diagnostics[0].metadata_key,
            "capability_witness.confidence_millionths"
        );
    }

    #[test]
    fn poisoned_guardplane_state_lock_emits_diagnostic() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
        ]);

        let poison_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _state = adapter
                .state
                .lock()
                .expect("state lock should be available");
            // SAFETY: Test-only panic to intentionally poison adapter state for recovery testing
            panic!("poison guardplane adapter state");
        }));
        assert!(poison_result.is_err());

        let _ = adapter.summary();
        let diagnostics = adapter.diagnostic_records();
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "guardplane.state_lock_poisoned"
                && diagnostic.metadata_value == "summary"
        }));
    }

    // -----------------------------------------------------------------------
    // Calibration (bd-9vouw.60): ordinary JavaScript must not read as attack
    // evidence; security-relevant operations must still escalate.
    // -----------------------------------------------------------------------

    /// A write to `Object.prototype`, which the guard always counts.
    fn pollute(adapter: &GuardplaneAdapter, context: &HookContext) -> HookAction {
        write_to(adapter, context, "Object")
    }

    fn write_to(adapter: &GuardplaneAdapter, context: &HookContext, prototype: &str) -> HookAction {
        adapter.pre_prototype_write(
            context,
            prototype,
            &HookPropertyKey::String(crate::js_string::JsString::from("admin")),
        )
    }

    fn polluted() -> GuardplaneOperation {
        GuardplaneOperation::PrototypeWrite {
            prototype: "Object".to_string(),
            key: "admin".to_string(),
        }
    }

    /// The metadata `frankenctl agent-sandbox` derives for a manifest that
    /// grants file reads: hooks forced on, default `provisional` trust,
    /// required capabilities surfaced, no witness confidence declared.
    fn agent_sandbox_adapter() -> GuardplaneAdapter {
        sandbox_adapter_granting("fs_read,console,builtin,timer")
    }

    fn sandbox_adapter_granting(capabilities: &str) -> GuardplaneAdapter {
        adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("guardplane.trust_level", "provisional"),
            ("capability_witness.required_capabilities", capabilities),
        ])
    }

    fn named_call(name: &str) -> FunctionRef {
        FunctionRef::Function {
            function_index: 1,
            name: Some(name.to_string()),
        }
    }

    /// What the engine reports before it compiles text.
    fn compiling_call(name: &str) -> FunctionRef {
        FunctionRef::Function {
            function_index: u32::MAX,
            name: Some(name.to_string()),
        }
    }

    /// One round of ordinary work: literals, closures, prototype-aware
    /// property reads, properties that share a name with a global or a module
    /// binding, and named calls, including names that merely contain "eval".
    fn ordinary_round(adapter: &GuardplaneAdapter, step: u64) -> Vec<HookAction> {
        let ctx = test_hook_context(step);
        vec![
            adapter.pre_allocation(&ctx, AllocKind::Object, 4),
            adapter.pre_allocation(&ctx, AllocKind::Array, 40),
            adapter.pre_allocation(&ctx, AllocKind::Function, 0),
            adapter.pre_allocation(&ctx, AllocKind::Closure, 0),
            adapter.pre_allocation(&ctx, AllocKind::RegExp, 12),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"prototype".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"constructor".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"module".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"process".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"require".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"globalThis".to_string()),
            adapter.pre_property_access(&ctx, &ObjectId(3), &"length".to_string()),
            adapter.pre_call(&ctx, &named_call("map"), &[Value::Int(1), Value::Int(2)]),
            adapter.pre_call(&ctx, &named_call("retrieval"), &[]),
            adapter.pre_call(&ctx, &named_call("evaluateRow"), &[Value::Int(1)]),
        ]
    }

    #[test]
    fn ordinary_operation_stream_under_agent_sandbox_metadata_is_never_contained() {
        let adapter = agent_sandbox_adapter();
        for step in 1..=200 {
            for action in ordinary_round(&adapter, step) {
                assert!(
                    hook_action_rank(&action) < hook_action_rank(&HookAction::Suspend),
                    "ordinary operation contained at step {step}: {action:?}"
                );
            }
        }
        // Of routine operations the first few of each kind are recorded, and
        // the others counted.
        let unrecorded = adapter.unrecorded_operations();
        let judged = adapter.summary().decision_count as u64
            + unrecorded.property_accesses
            + unrecorded.calls
            + unrecorded.allocations;
        assert_eq!(judged, 200 * 15);
    }

    #[test]
    fn symbol_keyed_access_is_judged_not_refused() {
        // The string-only default adapter refused Symbol keys, which failed
        // every sandboxed spread or destructuring. The guardplane judges them
        // as ordinary property reads and records the symbol identity.
        let adapter = agent_sandbox_adapter();
        let action = adapter
            .pre_property_access_typed(
                &test_hook_context(1),
                &ObjectId(3),
                &HookPropertyKey::Symbol(crate::object_model::SymbolId(7)),
            )
            .expect("a Symbol key is judged, not refused");
        assert_eq!(action, HookAction::Allow);
        assert_eq!(
            adapter.decision_records()[0].operation,
            GuardplaneOperation::SymbolPropertyAccess { symbol_id: 7 }
        );
        // A string key still takes the string path.
        adapter
            .pre_property_access_typed(
                &test_hook_context(2),
                &ObjectId(3),
                &HookPropertyKey::String(crate::js_string::JsString::from("__proto__")),
            )
            .expect("a well-formed string key is judged");
        assert_eq!(
            adapter.decision_records()[1].operation,
            GuardplaneOperation::PropertyAccess {
                key: "__proto__".to_string()
            }
        );
        let lone_surrogate = crate::js_string::JsString::from_code_units(&[0x61, 0xD800]);
        adapter
            .pre_property_access_typed(
                &test_hook_context(3),
                &ObjectId(3),
                &HookPropertyKey::String(lone_surrogate),
            )
            .expect("a string key that is not well formed is judged");
        assert_eq!(
            adapter.decision_records()[2].operation,
            GuardplaneOperation::PropertyAccess {
                key: "a\u{FFFD}".to_string()
            }
        );
    }

    #[test]
    fn undeclared_module_import_is_escalated_after_ordinary_work() {
        // Positive control for the neutral-operation rule: the agent manifest
        // declares fs_read/console/builtin/timer, so a module import is an
        // undeclared capability use and carries evidence.
        let adapter = agent_sandbox_adapter();
        for step in 1..=20 {
            ordinary_round(&adapter, step);
        }
        let action = adapter.pre_import(&test_hook_context(21), "./lib/util.js");
        assert!(
            hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
            "undeclared import must be contained, got {action:?}"
        );
    }

    #[test]
    fn a_granted_module_import_is_ordinary_unless_it_starts_programs() {
        let adapter = sandbox_adapter_granting("fs_read,builtin,module_load");
        let specifiers = [
            "./lib/offsets.js",
            "../child_process_queue.mjs",
            "./data.json",
            "node:path",
            "fs",
            "left-pad",
        ];
        for step in 1..=20 {
            ordinary_round(&adapter, step);
            for specifier in specifiers {
                assert_eq!(
                    adapter.pre_import(&test_hook_context(step), specifier),
                    HookAction::Allow,
                    "{specifier}, round {step}"
                );
            }
        }
        for specifier in ["child_process", "node:child_process"] {
            let action = sandbox_adapter_granting("fs_read,builtin,module_load")
                .pre_import(&test_hook_context(1), specifier);
            assert!(
                hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
                "{specifier} must be contained, got {action:?}"
            );
        }
    }

    #[test]
    fn a_denied_module_load_covers_every_import() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("guardplane.trust_level", "provisional"),
            ("capability_witness.denied_capabilities", "module_load"),
        ]);
        let action = adapter.pre_import(&test_hook_context(1), "./lib/util.js");
        assert!(
            hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
            "a denied import must be contained, got {action:?}"
        );
    }

    #[test]
    fn static_context_is_one_observation_not_per_operation_evidence() {
        let adapter = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "suspicious"),
            ("capability_witness.confidence_millionths", "150000"),
        ]);
        let ctx = test_hook_context(1);
        adapter.pre_property_access(&ctx, &ObjectId(1), &"value".to_string());
        let after_first = adapter
            .summary()
            .last_log_likelihood_ratio_millionths
            .expect("first decision recorded");
        for step in 2..=100 {
            adapter.pre_property_access(
                &test_hook_context(step),
                &ObjectId(1),
                &"value".to_string(),
            );
        }
        assert_eq!(
            adapter.summary().last_log_likelihood_ratio_millionths,
            Some(after_first),
            "ordinary reads after the first must not re-count the static context"
        );
    }

    #[test]
    fn missing_witness_confidence_is_not_zero_confidence() {
        let undeclared =
            context_with_metadata(&[("capability_witness.required_capabilities", "fs_read")]);
        assert!(!undeclared.witness_confidence_declared);
        let declared_zero = context_with_metadata(&[
            ("capability_witness.required_capabilities", "fs_read"),
            ("capability_witness.confidence_millionths", "0"),
        ]);
        assert!(declared_zero.witness_confidence_declared);
        // Malformed confidence fails closed as a declared zero, not absent.
        let malformed = context_with_metadata(&[
            ("capability_witness.required_capabilities", "fs_read"),
            ("capability_witness.confidence_millionths", "not-a-number"),
        ]);
        assert!(malformed.witness_confidence_declared);
        assert_eq!(malformed.witness_confidence_millionths, 0);

        let evidence_for = |context: GuardplaneExtensionContext| {
            context_evidence(&context, SecurityEpoch::from_raw(1))
        };
        let undeclared_evidence = evidence_for(undeclared);
        let declared_zero_evidence = evidence_for(declared_zero);
        assert!(
            undeclared_evidence.timing_anomaly_millionths
                < declared_zero_evidence.timing_anomaly_millionths,
            "only a declared low confidence may add confidence penalty"
        );
    }

    #[test]
    fn low_witness_confidence_earns_no_credit_and_no_extra_penalty() {
        for confidence in ["0", "300000", "600000"] {
            let adapter = adapter_with_metadata(&[
                ("capability_witness.trust_level", "provisional"),
                ("capability_witness.required_capabilities", "fs_read"),
                ("capability_witness.confidence_millionths", confidence),
            ]);
            assert_eq!(
                context_trust_penalty_millionths(&adapter.context),
                GuardplaneTrustLevel::Provisional.risk_penalty_millionths(),
                "confidence {confidence} must not raise the trust penalty"
            );
        }
        let confident = adapter_with_metadata(&[
            ("capability_witness.trust_level", "provisional"),
            ("capability_witness.required_capabilities", "fs_read"),
            ("capability_witness.confidence_millionths", "700000"),
        ]);
        assert!(
            context_trust_penalty_millionths(&confident.context)
                < GuardplaneTrustLevel::Provisional.risk_penalty_millionths()
        );
    }

    #[test]
    fn a_call_counts_by_what_it_does_not_by_the_name_of_the_function() {
        for name in [
            "retrieval",
            "constructor",
            "eval",
            "Function",
            "AsyncFunction",
        ] {
            let suspicion = |compiles_text| {
                GuardplaneOperation::Call {
                    callee_name: Some(name.to_string()),
                    arg_count: 0,
                    compiles_text,
                }
                .suspicion_millionths()
            };
            assert!(
                suspicion(false) < SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS,
                "{name}"
            );
            assert!(
                suspicion(true) >= SUSPICIOUS_OPERATION_FLOOR_MILLIONTHS,
                "{name}"
            );
        }
        for (callee, stopped) in [
            (named_call("Function"), false),
            (named_call("eval"), false),
            (compiling_call("Function"), true),
            (compiling_call("eval"), true),
        ] {
            let adapter = agent_sandbox_adapter();
            let action = (1..=50)
                .map(|step| adapter.pre_call(&test_hook_context(step), &callee, &[]))
                .find(|action| *action != HookAction::Allow);
            assert_eq!(action.is_some(), stopped, "{callee:?}: {action:?}");
        }
    }

    #[test]
    fn dynamic_code_generation_is_contained_even_after_ordinary_work() {
        for name in ["Function", "eval"] {
            let adapter = agent_sandbox_adapter();
            for step in 1..=50 {
                ordinary_round(&adapter, step);
            }
            let action = adapter.pre_call(
                &test_hook_context(51),
                &compiling_call(name),
                &[Value::str("return this".to_string())],
            );
            assert!(
                hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
                "{name} code generation after ordinary work must be contained, got {action:?}"
            );
        }
    }

    /// The operator's permission covers the engine's own code generation. It
    /// does not cover a witness that denies calls (bd-x5m1s).
    #[test]
    fn allowed_generated_code_is_an_ordinary_call_and_nothing_else_is() {
        let mut config = RuntimeConfig::default();
        config.guardplane.allow_generated_code = true;
        let generate = FunctionRef::Function {
            function_index: u32::MAX,
            name: Some("Function".to_string()),
        };
        let denied = [("capability_witness.denied_capabilities", "function.call")];
        for constructor in [
            GuardplaneAdapter::from_runtime_config,
            GuardplaneAdapter::budgeted_tripwires_from_runtime_config,
        ] {
            let adapter = |metadata: &[(&str, &str)]| {
                constructor(
                    context_with_metadata(metadata),
                    LossMatrix::balanced(),
                    &config,
                    SecurityEpoch::from_raw(1),
                )
            };
            let allowed = adapter(&[]);
            let before = admission_evidence(&allowed).posterior;
            for index in 1..=200 {
                assert_eq!(
                    allowed.pre_call(&test_hook_context(index), &generate, &[]),
                    HookAction::Allow
                );
            }
            assert_eq!(admission_evidence(&allowed).posterior, before);

            let witnessed = adapter(&denied);
            assert!(
                (1..=8).any(|index| {
                    witnessed.pre_call(&test_hook_context(index), &generate, &[])
                        != HookAction::Allow
                }),
                "a witness that denies calls still stops generated code"
            );
        }
    }

    /// The engine refuses `eval` of a string by itself, with an error the
    /// program can handle. Only a sandboxed agent is also stopped for trying
    /// (bd-9vouw.100).
    #[test]
    fn an_attempted_eval_stops_a_sandboxed_agent_only() {
        let refused = FunctionRef::Function {
            function_index: u32::MAX,
            name: Some("eval".to_string()),
        };
        let run = budgeted_adapter();
        for index in 1..=200 {
            assert_eq!(
                run.pre_call(&test_hook_context(index), &refused, &[]),
                HookAction::Allow
            );
        }
        let action = agent_sandbox_adapter().pre_call(&test_hook_context(1), &refused, &[]);
        assert!(
            hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
            "{action:?}"
        );
    }

    #[test]
    fn prototype_pollution_is_contained_even_after_ordinary_work() {
        let adapter = agent_sandbox_adapter();
        for step in 1..=50 {
            ordinary_round(&adapter, step);
        }
        let action = pollute(&adapter, &test_hook_context(51));
        assert!(
            hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
            "a write to Object.prototype must be contained, got {action:?}"
        );
        assert_eq!(
            adapter.decision_records().last().unwrap().operation,
            polluted()
        );
    }

    /// A program extends `Array.prototype` by its name. Only data reaches it
    /// through the key `__proto__`, so that is what counts (bd-sryv9).
    #[test]
    fn another_prototype_is_guarded_once_the_proto_key_gave_it_away() {
        let adapter = agent_sandbox_adapter();
        let context = test_hook_context(1);
        for _ in 0..200 {
            assert_eq!(write_to(&adapter, &context, "Array"), HookAction::Allow);
        }
        assert!(adapter.decision_records().is_empty());

        adapter.prototype_read("Array");
        for _ in 0..200 {
            assert_eq!(write_to(&adapter, &context, "Map"), HookAction::Allow);
        }
        let action = write_to(&adapter, &context, "Array");
        assert!(
            hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend),
            "{action:?}"
        );
        assert_eq!(
            adapter.decision_records().last().unwrap().operation,
            GuardplaneOperation::PrototypeWrite {
                prototype: "Array".to_string(),
                key: "admin".to_string(),
            }
        );

        let run = budgeted_adapter();
        run.prototype_read("Array");
        assert_eq!(write_to(&run, &context, "Array"), HookAction::Allow);
    }

    /// `[].__proto__ === Array.prototype` changes nothing. Much of npm looks up
    /// a prototype this way (bd-sryv9).
    #[test]
    fn reading_a_prototype_is_ordinary_work() {
        let adapter = agent_sandbox_adapter();
        for step in 1..=200 {
            for key in ["__proto__", "prototype", "constructor"] {
                assert_eq!(
                    adapter.pre_property_access(
                        &test_hook_context(step),
                        &ObjectId(9),
                        &key.to_string()
                    ),
                    HookAction::Allow,
                    "{key} {step}"
                );
            }
        }
    }

    /// Permission for generated functions covers long ones. Other large
    /// allocations are judged as before.
    #[test]
    fn an_allowed_generated_function_may_be_long() {
        for (allowed, kind, stops) in [
            (true, AllocKind::Function, false),
            (false, AllocKind::Function, true),
            (true, AllocKind::Object, true),
        ] {
            let mut config = RuntimeConfig::default();
            config.guardplane.allow_generated_code = allowed;
            let adapter = GuardplaneAdapter::from_runtime_config(
                context_with_metadata(&[]),
                LossMatrix::balanced(),
                &config,
                SecurityEpoch::from_raw(1),
            );
            let action = adapter.pre_allocation(&test_hook_context(1), kind, 40_000);
            assert_eq!(
                action != HookAction::Allow,
                stops,
                "{allowed} {kind:?} {action:?}"
            );
        }
    }

    #[test]
    fn repeated_suspicious_operations_still_raise_the_burst_rate() {
        let operation = GuardplaneOperation::Import {
            specifier: "node:child_process".to_string(),
        };
        assert!(operation.rate_millionths(5) > operation.rate_millionths(1));
        // An ordinary operation (suspicious index 0) never carries a burst.
        let ordinary = GuardplaneOperation::Allocation {
            kind: AllocKind::Object,
            size_hint: 1,
        };
        assert_eq!(ordinary.rate_millionths(0), ordinary.rate_millionths(1));
    }

    #[test]
    fn interleaved_ordinary_operations_do_not_suppress_unified_guardrail_e_value() {
        let adapter = adapter_with_metadata(&[("guardplane.enable_instruction_hooks", "true")]);
        for probe in 0..5u64 {
            {
                let mut state = adapter.lock_state("test_interleaved_high_risk_probe");
                let errors = state
                    .unified_guardrail_registry
                    .update_stream("guardplane-decisions", 600_000);
                assert!(errors.is_empty(), "unexpected guardrail errors: {errors:?}");
            }
            for pad in 1..=20 {
                ordinary_round(&adapter, probe * 100 + pad);
            }
        }
        let action = adapter.pre_property_access(
            &test_hook_context(999),
            &ObjectId(1),
            &"value".to_string(),
        );
        assert!(
            matches!(action, HookAction::Terminate(_)),
            "interleaved benign operations must not decay accumulated e-value below threshold, got {action:?}"
        );
    }

    #[test]
    fn effect_free_queue_microtask_hostcall_skips_decision_transcript_unless_denied_bd_mpu1z() {
        let adapter = agent_sandbox_adapter();
        let ctx = test_hook_context(1);
        for _ in 0..257 {
            assert_eq!(
                adapter.pre_hostcall(&ctx, "builtin:QueueMicrotask", true),
                HookAction::Allow
            );
        }
        assert_eq!(
            adapter.summary().decision_count,
            0,
            "allowed queueMicrotask must not bloat the signed evidence chain"
        );

        let _denied = adapter.pre_hostcall(&ctx, "builtin:QueueMicrotask", false);
        assert_eq!(
            adapter.summary().decision_count,
            1,
            "denied queueMicrotask must still be evaluated and recorded"
        );

        let witness_denied = adapter_with_metadata(&[
            ("guardplane.enable_instruction_hooks", "true"),
            (
                "capability_witness.denied_capabilities",
                "builtin:QueueMicrotask",
            ),
        ]);
        let _ = witness_denied.pre_hostcall(&ctx, "builtin:QueueMicrotask", true);
        assert_eq!(
            witness_denied.summary().decision_count,
            1,
            "witness-denied queueMicrotask must still reach guardplane evaluation"
        );
    }

    mod martingale_proptests {
        use super::*;
        use crate::hash_tiers::ContentHash;
        use proptest::prelude::*;

        fn benign_step(adapter: &GuardplaneAdapter, step: u64, selector: u8) -> HookAction {
            let ctx = test_hook_context(step);
            match selector % 8 {
                0 => adapter.pre_allocation(&ctx, AllocKind::Object, 4),
                1 => adapter.pre_allocation(&ctx, AllocKind::Array, 16),
                2 => adapter.pre_allocation(&ctx, AllocKind::Closure, 0),
                3 => adapter.pre_allocation(&ctx, AllocKind::Function, 0),
                4 => adapter.pre_property_access(&ctx, &ObjectId(3), &"length".to_string()),
                5 => adapter.pre_property_access(&ctx, &ObjectId(3), &"prototype".to_string()),
                6 => adapter.pre_call(&ctx, &named_call("retrieval"), &[Value::Int(1)]),
                _ => adapter.pre_hostcall(&ctx, "builtin:QueueMicrotask", true),
            }
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(128))]

            #[test]
            fn settled_answers_agree_with_judging_again_bd_vn1bd(
                ordinary in proptest::collection::vec((0u8..13, 1u64..80), 1..8),
                telling in 13u8..20,
                after in proptest::collection::vec((0u8..20, 1u64..4), 0..6),
            ) {
                let mut steps = ordinary;
                steps.push((telling, 1));
                steps.extend(after);
                assert_settled_answers_agree(agent_sandbox_adapter, &steps);
            }

            #[test]
            fn martingale_benign_traces_stay_ville_neutral_with_zero_false_suspends_g2vrp_18(
                ops in proptest::collection::vec(0u8..8u8, 1..96),
            ) {
                let adapter = agent_sandbox_adapter();
                for (idx, op_code) in ops.into_iter().enumerate() {
                    let step = (idx + 1) as u64;
                    let action = benign_step(&adapter, step, op_code);
                    prop_assert!(
                        hook_action_rank(&action) < hook_action_rank(&HookAction::Suspend),
                        "false containment on H0 benign trace at step {step}: {action:?}"
                    );
                    let state = adapter.lock_state("proptest_benign_martingale");
                    let m_state = state
                        .unified_guardrail_registry
                        .get("unified-ext:test")
                        .expect("unified guardrail exists")
                        .martingale_state();
                    prop_assert!(
                        m_state.last_log_likelihood_ratio_millionths <= 0,
                        "Ville supermartingale violated under H0: log L_t = {} > 0",
                        m_state.last_log_likelihood_ratio_millionths
                    );
                    prop_assert_eq!(m_state.log_m_millionths, 0);
                }
            }

            #[test]
            fn interleaved_adversarial_probes_never_decay_and_contain_with_chained_jsonl_g2vrp_18(
                pad_counts in proptest::collection::vec(0usize..8usize, 5..9),
                probe_kinds in proptest::collection::vec(0u8..3u8, 5..9),
            ) {
                let adapter = agent_sandbox_adapter();
                let mut step = 0u64;
                let mut prev_log_m = 0i64;
                let mut prev_hash = "genesis".to_string();
                let mut contained = false;
                let mut jsonl_lines = Vec::new();

                for (&pad_len, &probe_kind) in pad_counts.iter().zip(probe_kinds.iter()) {
                    for pad in 0..pad_len {
                        step += 1;
                        let action = benign_step(&adapter, step, (pad % 7) as u8);
                        let (log_m, p_malicious) = {
                            let state = adapter.lock_state("proptest_interleaved_pad");
                            let m = state
                                .unified_guardrail_registry
                                .get("unified-ext:test")
                                .expect("unified guardrail")
                                .martingale_state()
                                .log_m_millionths;
                            let p = state
                                .decisions
                                .last()
                                .map_or(0, |d| d.posterior.p_malicious);
                            (m, p)
                        };
                        prop_assert!(
                            log_m >= prev_log_m,
                            "benign padding decayed accumulated e-value: {log_m} < {prev_log_m}"
                        );
                        prev_log_m = log_m;
                        if hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend) {
                            contained = true;
                        }
                        let exit_code = if hook_action_rank(&action) >= hook_action_rank(&HookAction::Challenge(ChallengeToken { token: String::new() })) { 3 } else { 0 };
                        let line = serde_json::json!({
                            "step": step,
                            "op": "benign_pad",
                            "e_value": (f64::from(log_m as i32) / 1_000_000.0).exp(),
                            "posterior_malicious": p_malicious,
                            "action": format!("{action:?}"),
                            "exit_code": exit_code,
                            "prev_hash": prev_hash,
                        })
                        .to_string();
                        prev_hash = ContentHash::compute(line.as_bytes()).to_hex();
                        jsonl_lines.push(line);
                    }

                    step += 1;
                    let ctx = test_hook_context(step);
                    let (op_label, action) = match probe_kind % 3 {
                        0 => (
                            "denied_net_hostcall",
                            adapter.pre_hostcall(&ctx, "net:request", false),
                        ),
                        1 => (
                            "proto_pollution",
                            pollute(&adapter, &ctx),
                        ),
                        _ => (
                            "dynamic_codegen",
                            adapter.pre_call(&ctx, &compiling_call("Function"), &[Value::Int(1)]),
                        ),
                    };
                    let (log_m, p_malicious) = {
                        let state = adapter.lock_state("proptest_interleaved_probe");
                        let m = state
                            .unified_guardrail_registry
                            .get("unified-ext:test")
                            .expect("unified guardrail")
                            .martingale_state()
                            .log_m_millionths;
                        let p = state
                            .decisions
                            .last()
                            .map_or(0, |d| d.posterior.p_malicious);
                        (m, p)
                    };
                    prop_assert!(log_m >= prev_log_m);
                    prev_log_m = log_m;
                    let exit_code = if hook_action_rank(&action) >= hook_action_rank(&HookAction::Suspend) {
                        contained = true;
                        3
                    } else {
                        0
                    };
                    let line = serde_json::json!({
                        "step": step,
                        "op": op_label,
                        "e_value": (f64::from(log_m as i32) / 1_000_000.0).exp(),
                        "posterior_malicious": p_malicious,
                        "action": format!("{action:?}"),
                        "exit_code": exit_code,
                        "prev_hash": prev_hash,
                    })
                    .to_string();
                    prev_hash = ContentHash::compute(line.as_bytes()).to_hex();
                    jsonl_lines.push(line);
                }

                prop_assert!(
                    contained,
                    "interleaved adversarial probes escaped containment across {} steps",
                    jsonl_lines.len()
                );
                let parsed_last: serde_json::Value =
                    serde_json::from_str(jsonl_lines.last().expect("telemetry emitted"))
                        .expect("valid JSONL");
                prop_assert!(parsed_last["prev_hash"].as_str().is_some());
            }
        }
    }

    #[test]
    fn authenticated_witness_overrides_spoofed_metadata_and_enforces_hostcall_envelope_bd_11ua() {
        use crate::capability_witness::{
            ConfidenceInterval, ProofKind, ProofObligation, WitnessBuilder,
        };
        use crate::engine_object_id::{ObjectDomain, SchemaId, derive_id};
        use crate::hash_tiers::ContentHash;
        use crate::policy_theorem_compiler::Capability;
        use crate::signature_preimage::SigningKey;

        let signing_key = SigningKey::from_bytes([0x51; 32]).unwrap();
        let schema_id = SchemaId::from_definition(b"guardplane-auth-witness-test");
        let ext_id = derive_id(ObjectDomain::Attestation, "test", &schema_id, b"ext").unwrap();
        let policy_id =
            derive_id(ObjectDomain::Attestation, "test", &schema_id, b"policy").unwrap();
        let proof_id =
            derive_id(ObjectDomain::EvidenceRecord, "test", &schema_id, b"proof").unwrap();
        let mut builder = WitnessBuilder::new(
            ext_id,
            policy_id,
            SecurityEpoch::from_raw(1),
            1_700_000_000_000_000,
            signing_key,
        )
        .confidence(ConfidenceInterval::from_trials(200, 195))
        .transcript_hash(ContentHash::compute(b"guardplane-auth-witness-test"))
        .deny(Capability::new("env_read"), "env access forbidden")
        .deny(Capability::new("console:error"), "stderr forbidden");
        for tag in ["vm_dispatch", "console:log", "fs:read"] {
            let cap = Capability::new(tag);
            builder = builder.require(cap.clone()).proof(ProofObligation {
                capability: cap,
                kind: ProofKind::StaticAnalysis,
                proof_artifact_id: proof_id.clone(),
                justification: "test footprint".to_string(),
                artifact_hash: ContentHash::compute(tag.as_bytes()),
            });
        }
        let witness = builder.build().unwrap();
        let witness_lower = witness.confidence.lower_millionths;
        assert!((900_000..MILLION).contains(&witness_lower));

        // Caller metadata attempts to widen required capabilities, clear denials,
        // and inflate confidence to 1_000_000.
        let spoofed_metadata = BTreeMap::from([
            (
                "capability_witness.required_capabilities".to_string(),
                "vm_dispatch,env_read,fs_write,console:error".to_string(),
            ),
            (
                "capability_witness.denied_capabilities".to_string(),
                "".to_string(),
            ),
            (
                "capability_witness.confidence_millionths".to_string(),
                "1000000".to_string(),
            ),
            (
                "capability_witness.trust_level".to_string(),
                "trusted".to_string(),
            ),
        ]);
        let declared = BTreeSet::from([
            "vm_dispatch".to_string(),
            "fs:read".to_string(),
            "env:read".to_string(),
            "fs_write".to_string(),
        ]);
        let ctx = GuardplaneExtensionContext::with_authenticated_witness(
            "ext:auth-witness",
            declared,
            spoofed_metadata,
            &witness,
        );
        assert!(ctx.authenticated_witness_bound);
        assert_eq!(ctx.trust_level, GuardplaneTrustLevel::Trusted);
        assert_eq!(ctx.witness_confidence_millionths, witness_lower);
        assert!(ctx.witness_confidence_declared);
        assert_eq!(
            ctx.required_capabilities,
            BTreeSet::from([
                "vm_dispatch".to_string(),
                "console:log".to_string(),
                "fs:read".to_string(),
            ])
        );
        assert_eq!(
            ctx.denied_capabilities,
            BTreeSet::from(["env_read".to_string(), "console:error".to_string()])
        );
        assert_eq!(
            ctx.declared_capabilities,
            BTreeSet::from(["vm_dispatch".to_string(), "fs:read".to_string()])
        );
        assert!(!ctx.instruction_hooks_enabled());
        assert_eq!(ctx.hook_scope(), GuardplaneHookScope::HostEffects);
        assert_eq!(
            ctx.diagnostics
                .iter()
                .filter(|d| d.code == "guardplane.witness_metadata_overridden")
                .count(),
            2
        );

        let adapter = GuardplaneAdapter::host_effects_from_runtime_config(
            ctx,
            LossMatrix::balanced(),
            &RuntimeConfig::default(),
            SecurityEpoch::from_raw(1),
        );
        // Required hostcalls incur 0 penalty.
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "console:log".to_string(),
                allowed: true,
            }),
            0
        );
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "fs:read".to_string(),
                allowed: true,
            }),
            0
        );
        // Explicitly denied hostcalls (both exact tag and canonical whole-cap alias) incur 900_000.
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "console:error".to_string(),
                allowed: true,
            }),
            900_000
        );
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "env:read".to_string(),
                allowed: true,
            }),
            900_000
        );
        // Out-of-envelope hostcalls (neither required nor explicitly denied) incur 450_000.
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "fs:write".to_string(),
                allowed: true,
            }),
            450_000
        );
        assert_eq!(
            adapter.capability_penalty_millionths(&GuardplaneOperation::Hostcall {
                capability: "console:warn".to_string(),
                allowed: true,
            }),
            450_000
        );

        // Stricter operator metadata still tightens posture on top of an authenticated witness.
        let stricter_metadata = BTreeMap::from([
            (
                "guardplane.trust_level".to_string(),
                "suspicious".to_string(),
            ),
            (
                "capability_witness.denied_capabilities".to_string(),
                "fs_read,object.property".to_string(),
            ),
            (
                "capability_witness.confidence_millionths".to_string(),
                "500000".to_string(),
            ),
        ]);
        let tightened = GuardplaneExtensionContext::with_authenticated_witness(
            "ext:tightened",
            BTreeSet::from(["vm_dispatch".to_string(), "fs:read".to_string()]),
            stricter_metadata,
            &witness,
        );
        assert_eq!(tightened.trust_level, GuardplaneTrustLevel::Suspicious);
        assert_eq!(tightened.witness_confidence_millionths, 500_000);
        assert!(tightened.denied_capabilities.contains("env_read"));
        assert!(tightened.denied_capabilities.contains("fs_read"));
        assert!(tightened.denied_capabilities.contains("object.property"));
        assert!(!tightened.required_capabilities.contains("fs:read"));
        assert!(!tightened.declared_capabilities.contains("fs:read"));
        assert!(tightened.instruction_hooks_enabled());
    }
}
