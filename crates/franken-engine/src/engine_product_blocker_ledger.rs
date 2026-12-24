//! Engine-product blocker ledger and cohort readiness rollups.
//!
//! Aggregates readiness signals from compatibility, parity, and module
//! system work into a blocker ledger that shows exactly what still
//! prevents engine-level closure from becoming product-level closure
//! in `franken_node`.
//!
//! ## Design
//!
//! - **Blocker taxonomy**: classify each gap by surface (parser, runtime,
//!   module, React, stdlib, etc.) and severity (blocking, degraded,
//!   cosmetic).
//! - **Cohort rollups**: aggregate per-cohort readiness from npm
//!   compatibility, React parity, module resolution, and native addon
//!   matrices.
//! - **Evidence linkage**: every blocker carries its source bead, parity
//!   evidence hash, and remediation owner.
//! - **Gate verdict**: structured pass/fail with residual-blocker catalog
//!   and handoff bundle readiness.
//!
//! `BTreeMap`/`BTreeSet` for deterministic ordering.
//! `#![forbid(unsafe_code)]` — no unsafe anywhere.
//!
//! Plan reference: Section 10.5, bd-1lsy.5.10.2 (RGC-408B).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::deterministic_serde::{CanonicalValue, encode_value};
use crate::hash_tiers::ContentHash;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const COMPONENT: &str = "engine_product_blocker_ledger";
pub const SCHEMA_VERSION: &str = "franken-engine.engine-product-blocker-ledger.v1";
pub const BEAD_ID: &str = "bd-1lsy.5.10.2";
pub const MAX_BLOCKERS: usize = 5000;
pub const MAX_COHORTS: usize = 100;

// ---------------------------------------------------------------------------
// Blocker surface
// ---------------------------------------------------------------------------

/// Engine surface where a blocker lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerSurface {
    Parser,
    IrLowering,
    Runtime,
    ModuleSystem,
    Stdlib,
    ReactLane,
    TypeScriptLane,
    NativeAddon,
    Hostcall,
    Scheduler,
    Gc,
    SecurityPolicy,
    Replay,
    Cli,
    Observability,
}

impl BlockerSurface {
    pub const ALL: &'static [Self] = &[
        Self::Parser,
        Self::IrLowering,
        Self::Runtime,
        Self::ModuleSystem,
        Self::Stdlib,
        Self::ReactLane,
        Self::TypeScriptLane,
        Self::NativeAddon,
        Self::Hostcall,
        Self::Scheduler,
        Self::Gc,
        Self::SecurityPolicy,
        Self::Replay,
        Self::Cli,
        Self::Observability,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parser => "parser",
            Self::IrLowering => "ir_lowering",
            Self::Runtime => "runtime",
            Self::ModuleSystem => "module_system",
            Self::Stdlib => "stdlib",
            Self::ReactLane => "react_lane",
            Self::TypeScriptLane => "typescript_lane",
            Self::NativeAddon => "native_addon",
            Self::Hostcall => "hostcall",
            Self::Scheduler => "scheduler",
            Self::Gc => "gc",
            Self::SecurityPolicy => "security_policy",
            Self::Replay => "replay",
            Self::Cli => "cli",
            Self::Observability => "observability",
        }
    }
}

impl fmt::Display for BlockerSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Blocker severity
// ---------------------------------------------------------------------------

/// Severity of a blocker for product readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerSeverity {
    /// Blocks product release entirely.
    Blocking,
    /// Causes degraded behavior but product can ship with advisory.
    Degraded,
    /// Cosmetic or non-user-visible issue.
    Cosmetic,
    /// Informational — tracked for completeness, not a real blocker.
    Informational,
}

impl BlockerSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocking => "blocking",
            Self::Degraded => "degraded",
            Self::Cosmetic => "cosmetic",
            Self::Informational => "informational",
        }
    }

    /// Weight for aggregate scoring (millionths).
    pub const fn weight_millionths(self) -> u64 {
        match self {
            Self::Blocking => 1_000_000,
            Self::Degraded => 300_000,
            Self::Cosmetic => 50_000,
            Self::Informational => 0,
        }
    }

    /// Whether this severity prevents product release.
    pub const fn is_release_blocking(self) -> bool {
        matches!(self, Self::Blocking)
    }
}

impl fmt::Display for BlockerSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Remediation status
// ---------------------------------------------------------------------------

/// Current remediation status of a blocker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemediationStatus {
    /// Blocker identified but no owner assigned.
    Unowned,
    /// Owner assigned and investigating.
    Investigating,
    /// Fix in progress.
    InProgress,
    /// Fix landed but not verified.
    FixLanded,
    /// Fix verified and closed.
    Verified,
    /// Will not fix — accepted risk with advisory.
    WontFix,
}

impl RemediationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unowned => "unowned",
            Self::Investigating => "investigating",
            Self::InProgress => "in_progress",
            Self::FixLanded => "fix_landed",
            Self::Verified => "verified",
            Self::WontFix => "wont_fix",
        }
    }

    /// Whether this status means the blocker is resolved.
    pub const fn is_resolved(self) -> bool {
        matches!(self, Self::Verified | Self::WontFix)
    }
}

impl fmt::Display for RemediationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---------------------------------------------------------------------------
// Blocker entry
// ---------------------------------------------------------------------------

/// A single blocker in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlockerEntry {
    /// Unique blocker ID.
    pub id: String,
    /// Short description of the gap.
    pub title: String,
    /// Engine surface where the blocker lives.
    pub surface: BlockerSurface,
    /// Severity.
    pub severity: BlockerSeverity,
    /// Current remediation status.
    pub remediation: RemediationStatus,
    /// Tracking bead ID.
    pub tracking_bead: Option<String>,
    /// Evidence hash linking to parity/compatibility artifacts.
    pub evidence_hash: Option<ContentHash>,
    /// Remediation owner (agent or person).
    pub owner: Option<String>,
    /// User-visible impact description.
    pub user_impact: String,
    /// Tags for filtering.
    pub tags: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// Cohort readiness
// ---------------------------------------------------------------------------

/// Readiness status for a package or workload cohort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortReadiness {
    /// All gates pass — cohort is ready for product inclusion.
    Ready,
    /// Most gates pass but with known advisories.
    ReadyWithAdvisories,
    /// Some gates fail — cohort is partially blocked.
    PartiallyBlocked,
    /// Critical gates fail — cohort is fully blocked.
    Blocked,
    /// Not yet evaluated.
    NotEvaluated,
}

impl CohortReadiness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::ReadyWithAdvisories => "ready_with_advisories",
            Self::PartiallyBlocked => "partially_blocked",
            Self::Blocked => "blocked",
            Self::NotEvaluated => "not_evaluated",
        }
    }

    pub const fn permits_release(self) -> bool {
        matches!(self, Self::Ready | Self::ReadyWithAdvisories)
    }
}

impl fmt::Display for CohortReadiness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Rollup for a single cohort.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CohortRollup {
    /// Cohort name (e.g., "tier_1_critical", "react_ecosystem").
    pub cohort_name: String,
    /// Overall readiness.
    pub readiness: CohortReadiness,
    /// Number of blockers in this cohort.
    pub blocker_count: usize,
    /// Number of blocking-severity entries.
    pub blocking_count: usize,
    /// Number of degraded-severity entries.
    pub degraded_count: usize,
    /// Resolved blocker count.
    pub resolved_count: usize,
    /// Readiness rate (millionths): resolved / total.
    pub readiness_rate_millionths: u64,
    /// Blocker IDs in this cohort.
    pub blocker_ids: Vec<String>,
}

// ---------------------------------------------------------------------------
// Blocker ledger
// ---------------------------------------------------------------------------

/// Provenance metadata linking a derived blocker ledger to the exact
/// `franken_node` compatibility-corpus artifact that produced it (bd-9vouw.22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusProvenance {
    pub corpus_version: String,
    pub corpus_generated_at_utc: String,
    pub corpus_artifact_sha256: ContentHash,
    pub corpus_result_digest: Option<String>,
    pub franken_node_git_sha: String,
    pub franken_node_binary_sha256: Option<String>,
    pub engine_commit_timestamp_utc: Option<String>,
    pub total_test_cases: usize,
    pub passed_test_cases: usize,
    pub failed_test_cases: usize,
    pub failure_clusters: BTreeMap<String, usize>,
}

/// The engine-product blocker ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockerLedger {
    pub version: String,
    pub blockers: Vec<BlockerEntry>,
    pub cohort_rollups: Vec<CohortRollup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corpus_provenance: Option<CorpusProvenance>,
}

impl BlockerLedger {
    pub fn new() -> Self {
        Self {
            version: SCHEMA_VERSION.to_string(),
            blockers: Vec::new(),
            cohort_rollups: Vec::new(),
            corpus_provenance: None,
        }
    }

    pub fn add_blocker(&mut self, entry: BlockerEntry) -> Result<(), LedgerError> {
        if self.blockers.len() >= MAX_BLOCKERS {
            return Err(LedgerError::LedgerOverflow {
                max: MAX_BLOCKERS,
                attempted: self.blockers.len() + 1,
            });
        }
        if self.blockers.iter().any(|b| b.id == entry.id) {
            return Err(LedgerError::DuplicateBlocker {
                id: entry.id.clone(),
            });
        }
        self.blockers.push(entry);
        Ok(())
    }

    pub fn add_cohort_rollup(&mut self, rollup: CohortRollup) -> Result<(), LedgerError> {
        if self.cohort_rollups.len() >= MAX_COHORTS {
            return Err(LedgerError::CohortOverflow {
                max: MAX_COHORTS,
                attempted: self.cohort_rollups.len() + 1,
            });
        }
        self.cohort_rollups.push(rollup);
        Ok(())
    }

    pub fn blocker_count(&self) -> usize {
        self.blockers.len()
    }

    pub fn release_blockers(&self) -> Vec<&BlockerEntry> {
        self.blockers
            .iter()
            .filter(|b| b.severity.is_release_blocking() && !b.remediation.is_resolved())
            .collect()
    }

    pub fn unresolved_blockers(&self) -> Vec<&BlockerEntry> {
        self.blockers
            .iter()
            .filter(|b| !b.remediation.is_resolved())
            .collect()
    }

    pub fn blockers_by_surface(&self) -> BTreeMap<BlockerSurface, usize> {
        let mut counts = BTreeMap::new();
        for b in &self.blockers {
            *counts.entry(b.surface).or_insert(0) += 1;
        }
        counts
    }

    pub fn blockers_by_severity(&self) -> BTreeMap<BlockerSeverity, usize> {
        let mut counts = BTreeMap::new();
        for b in &self.blockers {
            *counts.entry(b.severity).or_insert(0) += 1;
        }
        counts
    }

    pub fn content_hash(&self) -> ContentHash {
        let mut blockers: Vec<_> = self.blockers.iter().collect();
        blockers.sort_by(|left, right| left.id.cmp(&right.id));
        let blockers = blockers
            .into_iter()
            .map(|blocker| {
                let tags = blocker
                    .tags
                    .iter()
                    .map(|tag| CanonicalValue::String(tag.clone()))
                    .collect();
                CanonicalValue::Map(BTreeMap::from([
                    ("id".to_string(), CanonicalValue::String(blocker.id.clone())),
                    (
                        "title".to_string(),
                        CanonicalValue::String(blocker.title.clone()),
                    ),
                    (
                        "surface".to_string(),
                        CanonicalValue::String(blocker.surface.as_str().to_string()),
                    ),
                    (
                        "severity".to_string(),
                        CanonicalValue::String(blocker.severity.as_str().to_string()),
                    ),
                    (
                        "remediation".to_string(),
                        CanonicalValue::String(blocker.remediation.as_str().to_string()),
                    ),
                    (
                        "tracking_bead".to_string(),
                        blocker
                            .tracking_bead
                            .as_ref()
                            .map_or(CanonicalValue::Null, |bead| {
                                CanonicalValue::String(bead.clone())
                            }),
                    ),
                    (
                        "evidence_hash".to_string(),
                        blocker
                            .evidence_hash
                            .as_ref()
                            .map_or(CanonicalValue::Null, |hash| {
                                CanonicalValue::Bytes(hash.as_bytes().to_vec())
                            }),
                    ),
                    (
                        "owner".to_string(),
                        blocker
                            .owner
                            .as_ref()
                            .map_or(CanonicalValue::Null, |owner| {
                                CanonicalValue::String(owner.clone())
                            }),
                    ),
                    (
                        "user_impact".to_string(),
                        CanonicalValue::String(blocker.user_impact.clone()),
                    ),
                    ("tags".to_string(), CanonicalValue::Array(tags)),
                ]))
            })
            .collect();
        let mut cohort_rollups: Vec<_> = self.cohort_rollups.iter().collect();
        cohort_rollups.sort_by(|left, right| left.cohort_name.cmp(&right.cohort_name));
        let cohort_rollups = cohort_rollups
            .into_iter()
            .map(|rollup| {
                let mut blocker_ids: Vec<_> = rollup.blocker_ids.to_vec();
                blocker_ids.sort();
                let blocker_ids = blocker_ids
                    .into_iter()
                    .map(|id| CanonicalValue::String(id.clone()))
                    .collect();
                CanonicalValue::Map(BTreeMap::from([
                    (
                        "cohort_name".to_string(),
                        CanonicalValue::String(rollup.cohort_name.clone()),
                    ),
                    (
                        "readiness".to_string(),
                        CanonicalValue::String(rollup.readiness.as_str().to_string()),
                    ),
                    (
                        "blocker_count".to_string(),
                        CanonicalValue::U64(rollup.blocker_count as u64),
                    ),
                    (
                        "blocking_count".to_string(),
                        CanonicalValue::U64(rollup.blocking_count as u64),
                    ),
                    (
                        "degraded_count".to_string(),
                        CanonicalValue::U64(rollup.degraded_count as u64),
                    ),
                    (
                        "resolved_count".to_string(),
                        CanonicalValue::U64(rollup.resolved_count as u64),
                    ),
                    (
                        "readiness_rate_millionths".to_string(),
                        CanonicalValue::U64(rollup.readiness_rate_millionths),
                    ),
                    (
                        "blocker_ids".to_string(),
                        CanonicalValue::Array(blocker_ids),
                    ),
                ]))
            })
            .collect();
        let mut root = BTreeMap::from([
            (
                "version".to_string(),
                CanonicalValue::String(self.version.clone()),
            ),
            ("blockers".to_string(), CanonicalValue::Array(blockers)),
            (
                "cohort_rollups".to_string(),
                CanonicalValue::Array(cohort_rollups),
            ),
        ]);
        if let Some(provenance) = &self.corpus_provenance {
            let clusters = provenance
                .failure_clusters
                .iter()
                .map(|(cluster, count)| (cluster.clone(), CanonicalValue::U64(*count as u64)))
                .collect::<BTreeMap<_, _>>();
            root.insert(
                "corpus_provenance".to_string(),
                CanonicalValue::Map(BTreeMap::from([
                    (
                        "corpus_version".to_string(),
                        CanonicalValue::String(provenance.corpus_version.clone()),
                    ),
                    (
                        "corpus_generated_at_utc".to_string(),
                        CanonicalValue::String(provenance.corpus_generated_at_utc.clone()),
                    ),
                    (
                        "corpus_artifact_sha256".to_string(),
                        CanonicalValue::Bytes(
                            provenance.corpus_artifact_sha256.as_bytes().to_vec(),
                        ),
                    ),
                    (
                        "corpus_result_digest".to_string(),
                        provenance
                            .corpus_result_digest
                            .as_ref()
                            .map_or(CanonicalValue::Null, |digest| {
                                CanonicalValue::String(digest.clone())
                            }),
                    ),
                    (
                        "franken_node_git_sha".to_string(),
                        CanonicalValue::String(provenance.franken_node_git_sha.clone()),
                    ),
                    (
                        "franken_node_binary_sha256".to_string(),
                        provenance
                            .franken_node_binary_sha256
                            .as_ref()
                            .map_or(CanonicalValue::Null, |sha| {
                                CanonicalValue::String(sha.clone())
                            }),
                    ),
                    (
                        "engine_commit_timestamp_utc".to_string(),
                        provenance
                            .engine_commit_timestamp_utc
                            .as_ref()
                            .map_or(CanonicalValue::Null, |ts| {
                                CanonicalValue::String(ts.clone())
                            }),
                    ),
                    (
                        "total_test_cases".to_string(),
                        CanonicalValue::U64(provenance.total_test_cases as u64),
                    ),
                    (
                        "passed_test_cases".to_string(),
                        CanonicalValue::U64(provenance.passed_test_cases as u64),
                    ),
                    (
                        "failed_test_cases".to_string(),
                        CanonicalValue::U64(provenance.failed_test_cases as u64),
                    ),
                    (
                        "failure_clusters".to_string(),
                        CanonicalValue::Map(clusters),
                    ),
                ])),
            );
        }
        let canonical = CanonicalValue::Map(root);
        let bytes = encode_value(&canonical);
        ContentHash::compute(&bytes)
    }
}

impl Default for BlockerLedger {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Gate configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateConfig {
    /// Whether any release-blocking entries cause a hard fail.
    pub fail_on_release_blockers: bool,
    /// Maximum unresolved degraded entries.
    pub max_unresolved_degraded: usize,
    /// Minimum cohort readiness rate (millionths).
    pub min_cohort_readiness_rate: u64,
    /// Required cohorts that must be Ready or ReadyWithAdvisories.
    pub required_ready_cohorts: BTreeSet<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            fail_on_release_blockers: true,
            max_unresolved_degraded: 10,
            min_cohort_readiness_rate: 800_000,
            required_ready_cohorts: BTreeSet::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Gate verdict
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    EmptyLedger,
    ReleaseBlockersPresent {
        count: usize,
        ids: Vec<String>,
    },
    ExcessiveDegraded {
        count: usize,
        max: usize,
    },
    CohortNotReady {
        cohort: String,
        readiness: CohortReadiness,
    },
    LowCohortReadinessRate {
        rate_millionths: u64,
        threshold: u64,
    },
}

impl fmt::Display for RejectionReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyLedger => write!(f, "ledger is empty"),
            Self::ReleaseBlockersPresent { count, .. } => {
                write!(f, "{count} release blockers present")
            }
            Self::ExcessiveDegraded { count, max } => {
                write!(f, "{count} unresolved degraded > max {max}")
            }
            Self::CohortNotReady { cohort, readiness } => {
                write!(f, "cohort {cohort} not ready: {readiness}")
            }
            Self::LowCohortReadinessRate {
                rate_millionths,
                threshold,
            } => {
                write!(f, "cohort readiness {rate_millionths}/1M < {threshold}/1M")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateVerdict {
    Pass,
    Fail { reasons: Vec<RejectionReason> },
}

impl GateVerdict {
    pub fn is_pass(&self) -> bool {
        matches!(self, Self::Pass)
    }
}

impl fmt::Display for GateVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "PASS"),
            Self::Fail { reasons } => write!(f, "FAIL ({} reasons)", reasons.len()),
        }
    }
}

// ---------------------------------------------------------------------------
// Gate report
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub schema_version: String,
    pub bead_id: String,
    pub component: String,
    pub verdict: GateVerdict,
    pub ledger_hash: ContentHash,
    pub total_blockers: usize,
    pub release_blocker_count: usize,
    pub unresolved_count: usize,
    pub resolved_count: usize,
    pub surface_distribution: BTreeMap<BlockerSurface, usize>,
    pub severity_distribution: BTreeMap<BlockerSeverity, usize>,
    pub cohort_count: usize,
    pub ready_cohort_count: usize,
}

// ---------------------------------------------------------------------------
// Gate evaluator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct BlockerLedgerGate {
    config: GateConfig,
}

impl BlockerLedgerGate {
    pub fn new(config: GateConfig) -> Self {
        Self { config }
    }

    pub fn with_defaults() -> Self {
        Self::new(GateConfig::default())
    }

    pub fn evaluate(&self, ledger: &BlockerLedger) -> GateReport {
        let mut reasons = Vec::new();

        if ledger.blockers.is_empty() && ledger.cohort_rollups.is_empty() {
            return GateReport {
                schema_version: SCHEMA_VERSION.to_string(),
                bead_id: BEAD_ID.to_string(),
                component: COMPONENT.to_string(),
                verdict: GateVerdict::Fail {
                    reasons: vec![RejectionReason::EmptyLedger],
                },
                ledger_hash: ledger.content_hash(),
                total_blockers: 0,
                release_blocker_count: 0,
                unresolved_count: 0,
                resolved_count: 0,
                surface_distribution: BTreeMap::new(),
                severity_distribution: BTreeMap::new(),
                cohort_count: 0,
                ready_cohort_count: 0,
            };
        }

        // Release blockers check
        let release_blockers = ledger.release_blockers();
        if self.config.fail_on_release_blockers && !release_blockers.is_empty() {
            reasons.push(RejectionReason::ReleaseBlockersPresent {
                count: release_blockers.len(),
                ids: release_blockers.iter().map(|b| b.id.clone()).collect(),
            });
        }

        // Degraded entries check
        let unresolved_degraded = ledger
            .blockers
            .iter()
            .filter(|b| b.severity == BlockerSeverity::Degraded && !b.remediation.is_resolved())
            .count();
        if unresolved_degraded > self.config.max_unresolved_degraded {
            reasons.push(RejectionReason::ExcessiveDegraded {
                count: unresolved_degraded,
                max: self.config.max_unresolved_degraded,
            });
        }

        // Cohort readiness checks
        for cohort_name in &self.config.required_ready_cohorts {
            if let Some(rollup) = ledger
                .cohort_rollups
                .iter()
                .find(|r| &r.cohort_name == cohort_name)
                && !rollup.readiness.permits_release()
            {
                reasons.push(RejectionReason::CohortNotReady {
                    cohort: cohort_name.clone(),
                    readiness: rollup.readiness,
                });
            }
        }

        // Aggregate cohort readiness rate
        if !ledger.cohort_rollups.is_empty() {
            let ready_count = ledger
                .cohort_rollups
                .iter()
                .filter(|r| r.readiness.permits_release())
                .count();
            let rate = (ready_count as u64)
                .saturating_mul(1_000_000)
                .checked_div(ledger.cohort_rollups.len() as u64)
                .unwrap_or(0);
            if rate < self.config.min_cohort_readiness_rate {
                reasons.push(RejectionReason::LowCohortReadinessRate {
                    rate_millionths: rate,
                    threshold: self.config.min_cohort_readiness_rate,
                });
            }
        }

        let unresolved = ledger.unresolved_blockers().len();
        let resolved = ledger.blocker_count() - unresolved;
        let ready_cohorts = ledger
            .cohort_rollups
            .iter()
            .filter(|r| r.readiness.permits_release())
            .count();

        let verdict = if reasons.is_empty() {
            GateVerdict::Pass
        } else {
            GateVerdict::Fail { reasons }
        };

        GateReport {
            schema_version: SCHEMA_VERSION.to_string(),
            bead_id: BEAD_ID.to_string(),
            component: COMPONENT.to_string(),
            verdict,
            ledger_hash: ledger.content_hash(),
            total_blockers: ledger.blocker_count(),
            release_blocker_count: ledger.release_blockers().len(),
            unresolved_count: unresolved,
            resolved_count: resolved,
            surface_distribution: ledger.blockers_by_surface(),
            severity_distribution: ledger.blockers_by_severity(),
            cohort_count: ledger.cohort_rollups.len(),
            ready_cohort_count: ready_cohorts,
        }
    }
}

// ---------------------------------------------------------------------------
// Compatibility-corpus derivation (bd-9vouw.22)
// ---------------------------------------------------------------------------

/// Metadata block inside `franken_node/artifacts/13/compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatCorpusMetadata {
    pub corpus_version: String,
    pub generated_at_utc: String,
    #[serde(default)]
    pub result_digest: Option<String>,
}

/// Build/run provenance block inside `compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatRunProvenance {
    pub franken_node_build_git_sha: String,
    #[serde(default)]
    pub binary_sha256: Option<String>,
}

/// Corpus-wide integer totals block inside `compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatCorpusTotals {
    pub total_test_cases: usize,
    pub passed_test_cases: usize,
    pub failed_test_cases: usize,
    #[serde(default)]
    pub errored_test_cases: usize,
}

/// Band-level rollup inside `compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatBandSummary {
    pub band: String,
    pub total: usize,
    pub passed: usize,
}

/// Per-case metadata inside `compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatPerTestResult {
    pub test_id: String,
    pub api_family: String,
    pub band: String,
    #[serde(default)]
    pub risk_band: String,
    pub status: String,
}

/// Tracked failing case inside `compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatFailingTestTracking {
    pub test_id: String,
    pub api_family: String,
    pub failure_class: String,
    pub reason: String,
    #[serde(default)]
    pub investigation_bead_id: Option<String>,
    #[serde(default)]
    pub investigation_status: Option<String>,
}

/// Deserialized representation of `franken_node/artifacts/13/compatibility_corpus_results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CompatCorpusResults {
    pub corpus: CompatCorpusMetadata,
    pub run_provenance: CompatRunProvenance,
    pub totals: CompatCorpusTotals,
    pub bands: Vec<CompatBandSummary>,
    #[serde(default)]
    pub per_test_results: Vec<CompatPerTestResult>,
    #[serde(default)]
    pub failing_tests_tracking: Vec<CompatFailingTestTracking>,
}

/// Deterministic classification of a single corpus failure into an engine
/// surface, failure cluster, severity, and owning `franken_engine` bead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorpusFailureClassification {
    pub failure_cluster: &'static str,
    pub surface: BlockerSurface,
    pub severity: BlockerSeverity,
    pub owning_engine_bead: &'static str,
}

/// Parse an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`)
/// into UTC Unix epoch seconds without external crate dependencies.
pub fn parse_rfc3339_utc_seconds(timestamp: &str) -> Result<i64, String> {
    let trimmed = timestamp.trim();
    if !trimmed.is_ascii() {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': must contain only ASCII characters"
        ));
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() < 20 {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': too short"
        ));
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': malformed date/time separators"
        ));
    }

    let year = parse_ascii_u32(&trimmed[0..4], "year", timestamp)? as i32;
    let month = parse_ascii_u32(&trimmed[5..7], "month", timestamp)?;
    let day = parse_ascii_u32(&trimmed[8..10], "day", timestamp)?;
    let hour = parse_ascii_u32(&trimmed[11..13], "hour", timestamp)?;
    let minute = parse_ascii_u32(&trimmed[14..16], "minute", timestamp)?;
    let second = parse_ascii_u32(&trimmed[17..19], "second", timestamp)?;

    if !(1970..=9999).contains(&year) {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': year {year} out of range 1970..=9999"
        ));
    }
    if !(1..=12).contains(&month) {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': month {month} out of range 1..=12"
        ));
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': day {day} out of range 1..={max_day}"
        ));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': time {hour:02}:{minute:02}:{second:02} out of range"
        ));
    }

    let mut rest = &trimmed[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if frac_len == 0 {
            return Err(format!(
                "invalid RFC3339 timestamp '{timestamp}': empty fractional seconds"
            ));
        }
        rest = &after_dot[frac_len..];
    }

    let tz_offset_seconds: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let tz_hour = parse_ascii_u32(&rest[1..3], "tz_hour", timestamp)?;
        let tz_minute = parse_ascii_u32(&rest[4..6], "tz_minute", timestamp)?;
        if tz_hour > 23 || tz_minute > 59 {
            return Err(format!(
                "invalid RFC3339 timestamp '{timestamp}': timezone offset out of range"
            ));
        }
        sign * ((tz_hour as i64) * 3600 + (tz_minute as i64) * 60)
    } else {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': missing or invalid timezone designator"
        ));
    };

    let days = days_from_civil(year, month, day);
    let local_seconds =
        days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64);
    Ok(local_seconds - tz_offset_seconds)
}

fn parse_ascii_u32(slice: &str, field: &str, timestamp: &str) -> Result<u32, String> {
    if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "invalid RFC3339 timestamp '{timestamp}': non-digit {field}"
        ));
    }
    slice
        .parse::<u32>()
        .map_err(|_| format!("invalid RFC3339 timestamp '{timestamp}': invalid {field}"))
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let adjusted_year = i64::from(year) - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let yoe = adjusted_year - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn surface_for_api_family(api_family: &str) -> BlockerSurface {
    match api_family {
        "child_process" | "fs" | "http" | "net" | "tls" | "os" => BlockerSurface::Hostcall,
        "cluster" | "crypto" | "events" | "buffer" | "path" | "querystring" | "stream"
        | "timers" | "url" | "zlib" => BlockerSurface::Stdlib,
        _ => BlockerSurface::Runtime,
    }
}

fn default_engine_bead_for_api_family(api_family: &str) -> &'static str {
    match api_family {
        "cluster" => "bd-dspwz",
        "child_process" => "bd-x85a7",
        "crypto" => "bd-53l89",
        "stream" => "bd-305gi.2",
        "net" | "tls" => "bd-305gi",
        "url" => "bd-4awsz",
        _ => "bd-9vouw.3",
    }
}

/// Classify a failing compatibility-corpus case into a failure cluster,
/// engine surface, severity, and owning `franken_engine` bead.
pub fn classify_corpus_failure(
    api_family: &str,
    failure_class: &str,
    reason: &str,
    band: &str,
    risk_band: &str,
) -> CorpusFailureClassification {
    let reason_lower = reason.to_ascii_lowercase();
    let is_high_impact = band == "core" || risk_band == "critical" || risk_band == "high";
    let release_severity = if is_high_impact {
        BlockerSeverity::Blocking
    } else {
        BlockerSeverity::Degraded
    };

    if failure_class == "reference_disagree" {
        return CorpusFailureClassification {
            failure_cluster: "reference_disagree",
            surface: surface_for_api_family(api_family),
            severity: BlockerSeverity::Informational,
            owning_engine_bead: default_engine_bead_for_api_family(api_family),
        };
    }

    let is_ifc_refusal = reason_lower.contains("console:log:confidentiality")
        || reason_lower.contains("unauthorizedflow")
        || reason_lower.contains("unauthorized flow")
        || reason_lower.contains("information flow")
        || reason_lower.contains("label ceiling")
        || reason_lower.contains("ifc ")
        || reason_lower.contains(" ifc")
        || (reason_lower.contains("confidentiality")
            && (reason_lower.contains("capability denied") || reason_lower.contains("lowering")));

    if is_ifc_refusal {
        let is_lowering = reason_lower.contains("lowering:");
        return CorpusFailureClassification {
            failure_cluster: "ifc_refusal",
            surface: if is_lowering {
                BlockerSurface::IrLowering
            } else {
                BlockerSurface::SecurityPolicy
            },
            severity: release_severity,
            owning_engine_bead: if is_lowering {
                "bd-cx8gb"
            } else if api_family == "crypto" {
                "bd-9vouw.198"
            } else {
                "bd-9vouw.8"
            },
        };
    }

    if reason_lower.contains("ambient authority") {
        return CorpusFailureClassification {
            failure_cluster: "ambient_authority_lowering",
            surface: BlockerSurface::IrLowering,
            severity: release_severity,
            owning_engine_bead: if api_family == "cluster" {
                "bd-dspwz"
            } else {
                "bd-9vouw.100"
            },
        };
    }

    if reason_lower.contains("process_spawn") || api_family == "child_process" {
        return CorpusFailureClassification {
            failure_cluster: "capability_denied_process_spawn",
            surface: BlockerSurface::Hostcall,
            severity: release_severity,
            owning_engine_bead: "bd-x85a7",
        };
    }

    if failure_class == "output_mismatch" {
        return CorpusFailureClassification {
            failure_cluster: "output_mismatch",
            surface: surface_for_api_family(api_family),
            severity: release_severity,
            owning_engine_bead: default_engine_bead_for_api_family(api_family),
        };
    }

    let failure_cluster =
        if reason_lower.contains("type error") || reason_lower.contains("typeerror") {
            "runtime_type_error"
        } else if failure_class == "engine_crash" {
            "engine_crash"
        } else {
            "compat_divergence"
        };

    CorpusFailureClassification {
        failure_cluster,
        surface: surface_for_api_family(api_family),
        severity: release_severity,
        owning_engine_bead: default_engine_bead_for_api_family(api_family),
    }
}

/// Derive a deterministic `BlockerLedger` directly from the raw bytes of
/// `franken_node/artifacts/13/compatibility_corpus_results.json`.
///
/// Fails closed if:
/// - the JSON is malformed or missing provenance (`corpus_version`,
///   `generated_at_utc`, `franken_node_build_git_sha`),
/// - `totals.total_test_cases == 0` or `bands` is empty,
/// - `failing_tests_tracking.len() != totals.failed_test_cases + totals.errored_test_cases`,
/// - or `engine_commit_timestamp_utc` is supplied and the corpus timestamp is
///   older than the engine commit under test.
pub fn derive_ledger_from_compat_corpus_bytes(
    corpus_bytes: &[u8],
    engine_commit_timestamp_utc: Option<&str>,
) -> Result<BlockerLedger, String> {
    let corpus_artifact_sha256 = ContentHash::compute(corpus_bytes);
    let parsed: CompatCorpusResults = serde_json::from_slice(corpus_bytes)
        .map_err(|error| format!("failed to parse compatibility corpus results JSON: {error}"))?;
    derive_ledger_from_compat_corpus(&parsed, corpus_artifact_sha256, engine_commit_timestamp_utc)
}

/// Derive a deterministic `BlockerLedger` from a parsed `CompatCorpusResults`
/// value and its precomputed SHA-256 `ContentHash`.
pub fn derive_ledger_from_compat_corpus(
    results: &CompatCorpusResults,
    corpus_artifact_sha256: ContentHash,
    engine_commit_timestamp_utc: Option<&str>,
) -> Result<BlockerLedger, String> {
    if results.corpus.corpus_version.trim().is_empty() {
        return Err("compatibility corpus missing non-empty corpus.corpus_version".to_string());
    }
    if results
        .run_provenance
        .franken_node_build_git_sha
        .trim()
        .is_empty()
    {
        return Err(
            "compatibility corpus missing non-empty run_provenance.franken_node_build_git_sha"
                .to_string(),
        );
    }
    let corpus_ts = parse_rfc3339_utc_seconds(&results.corpus.generated_at_utc)?;
    if let Some(engine_ts_str) = engine_commit_timestamp_utc {
        let engine_ts = parse_rfc3339_utc_seconds(engine_ts_str)?;
        if corpus_ts < engine_ts {
            return Err(format!(
                "compatibility corpus artifact is older than engine commit under test (corpus generated_at_utc={}, engine_commit_timestamp_utc={engine_ts_str})",
                results.corpus.generated_at_utc
            ));
        }
    }
    if results.totals.total_test_cases == 0 {
        return Err("compatibility corpus reports zero total_test_cases".to_string());
    }
    if results.bands.is_empty() {
        return Err("compatibility corpus exposes zero bands".to_string());
    }
    let expected_failures = results
        .totals
        .failed_test_cases
        .saturating_add(results.totals.errored_test_cases);
    if results
        .totals
        .passed_test_cases
        .saturating_add(expected_failures)
        > results.totals.total_test_cases
    {
        return Err(format!(
            "compatibility corpus totals inconsistent: passed ({}) + failed+errored ({expected_failures}) > total ({})",
            results.totals.passed_test_cases, results.totals.total_test_cases
        ));
    }
    if results.failing_tests_tracking.len() != expected_failures {
        return Err(format!(
            "compatibility corpus failure count mismatch: totals report {expected_failures} failed+errored cases, but failing_tests_tracking has {} entries",
            results.failing_tests_tracking.len()
        ));
    }

    let per_test_index: BTreeMap<&str, &CompatPerTestResult> = results
        .per_test_results
        .iter()
        .map(|entry| (entry.test_id.as_str(), entry))
        .collect();

    let mut tracked_failures: Vec<&CompatFailingTestTracking> =
        results.failing_tests_tracking.iter().collect();
    tracked_failures.sort_by(|left, right| left.test_id.cmp(&right.test_id));

    let mut classified_rows = Vec::with_capacity(tracked_failures.len());
    let mut failure_clusters: BTreeMap<String, usize> = BTreeMap::new();
    for failure in tracked_failures {
        if failure.test_id.trim().is_empty() {
            return Err(
                "compatibility corpus contains failing_tests_tracking entry with empty test_id"
                    .to_string(),
            );
        }
        let per_test = per_test_index.get(failure.test_id.as_str()).copied();
        let band = per_test.map_or("unknown", |entry| entry.band.as_str());
        let risk_band = per_test
            .map(|entry| entry.risk_band.as_str())
            .filter(|value| !value.is_empty())
            .unwrap_or("medium");
        let classification = classify_corpus_failure(
            &failure.api_family,
            &failure.failure_class,
            &failure.reason,
            band,
            risk_band,
        );
        *failure_clusters
            .entry(classification.failure_cluster.to_string())
            .or_insert(0) += 1;
        classified_rows.push((failure, band, risk_band, classification));
    }

    let mut ledger = BlockerLedger::new();
    let mut blockers_by_band: BTreeMap<String, Vec<(String, BlockerSeverity)>> = BTreeMap::new();
    let mut blockers_by_cluster: BTreeMap<String, Vec<(String, BlockerSeverity)>> = BTreeMap::new();

    for (failure, band, risk_band, classification) in classified_rows {
        let cluster_count = failure_clusters
            .get(classification.failure_cluster)
            .copied()
            .unwrap_or(1);
        let mut tags = BTreeSet::from([
            format!("api_family:{}", failure.api_family),
            format!("band:{band}"),
            format!("risk_band:{risk_band}"),
            format!("failure_class:{}", failure.failure_class),
            format!("failure_cluster:{}", classification.failure_cluster),
            format!("cluster_case_count:{cluster_count}"),
            format!("corpus_case:{}", failure.test_id),
            format!(
                "franken_node_commit:{}",
                results.run_provenance.franken_node_build_git_sha
            ),
        ]);
        if let Some(downstream_bead) = failure
            .investigation_bead_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            tags.insert(format!("downstream_bead:{downstream_bead}"));
        }

        let entry = BlockerEntry {
            id: failure.test_id.clone(),
            title: format!(
                "[{}] {} ({}): {}",
                classification.failure_cluster,
                failure.api_family,
                failure.failure_class,
                failure.test_id
            ),
            surface: classification.surface,
            severity: classification.severity,
            remediation: RemediationStatus::Investigating,
            tracking_bead: Some(classification.owning_engine_bead.to_string()),
            evidence_hash: Some(corpus_artifact_sha256),
            owner: None,
            user_impact: format!(
                "franken_node commit {} band={band} risk={risk_band}: {}",
                results.run_provenance.franken_node_build_git_sha, failure.reason
            ),
            tags,
        };
        ledger.add_blocker(entry).map_err(|error| {
            format!("failed to add derived blocker {}: {error}", failure.test_id)
        })?;
        blockers_by_band
            .entry(band.to_string())
            .or_default()
            .push((failure.test_id.clone(), classification.severity));
        blockers_by_cluster
            .entry(classification.failure_cluster.to_string())
            .or_default()
            .push((failure.test_id.clone(), classification.severity));
    }

    let mut bands_sorted: Vec<&CompatBandSummary> = results.bands.iter().collect();
    bands_sorted.sort_by(|left, right| left.band.cmp(&right.band));
    let mut seen_bands = BTreeSet::new();
    for band_summary in bands_sorted {
        if band_summary.band.trim().is_empty() {
            return Err("compatibility corpus contains band with empty name".to_string());
        }
        if !seen_bands.insert(band_summary.band.as_str()) {
            return Err(format!(
                "compatibility corpus contains duplicate band '{}'",
                band_summary.band
            ));
        }
        if band_summary.passed > band_summary.total {
            return Err(format!(
                "compatibility corpus band '{}' has passed ({}) > total ({})",
                band_summary.band, band_summary.passed, band_summary.total
            ));
        }
        let band_blockers = blockers_by_band
            .get(&band_summary.band)
            .cloned()
            .unwrap_or_default();
        let blocking_count = band_blockers
            .iter()
            .filter(|(_, severity)| *severity == BlockerSeverity::Blocking)
            .count();
        let degraded_count = band_blockers
            .iter()
            .filter(|(_, severity)| *severity == BlockerSeverity::Degraded)
            .count();
        let mut blocker_ids = band_blockers
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        blocker_ids.sort();

        let readiness_rate_millionths = (band_summary.passed as u64)
            .saturating_mul(1_000_000)
            .checked_div(band_summary.total as u64)
            .unwrap_or(0);
        let readiness = if band_summary.total == 0 {
            CohortReadiness::NotEvaluated
        } else if blocker_ids.is_empty() && band_summary.passed >= band_summary.total {
            CohortReadiness::Ready
        } else if blocking_count > 0
            || (band_summary.band == "core" && readiness_rate_millionths < 990_000)
        {
            CohortReadiness::Blocked
        } else if degraded_count > 0
            || (blocker_ids.is_empty() && band_summary.passed < band_summary.total)
        {
            CohortReadiness::PartiallyBlocked
        } else {
            CohortReadiness::ReadyWithAdvisories
        };

        ledger
            .add_cohort_rollup(CohortRollup {
                cohort_name: format!("band:{}", band_summary.band),
                readiness,
                blocker_count: blocker_ids.len(),
                blocking_count,
                degraded_count,
                resolved_count: band_summary.passed,
                readiness_rate_millionths,
                blocker_ids,
            })
            .map_err(|error| {
                format!(
                    "failed to add band cohort rollup {}: {error}",
                    band_summary.band
                )
            })?;
    }

    for (cluster_name, cluster_blockers) in blockers_by_cluster {
        let blocking_count = cluster_blockers
            .iter()
            .filter(|(_, severity)| *severity == BlockerSeverity::Blocking)
            .count();
        let degraded_count = cluster_blockers
            .iter()
            .filter(|(_, severity)| *severity == BlockerSeverity::Degraded)
            .count();
        let mut blocker_ids = cluster_blockers
            .into_iter()
            .map(|(id, _)| id)
            .collect::<Vec<_>>();
        blocker_ids.sort();
        let readiness = if blocking_count > 0 {
            CohortReadiness::Blocked
        } else if degraded_count > 0 {
            CohortReadiness::PartiallyBlocked
        } else {
            CohortReadiness::ReadyWithAdvisories
        };

        ledger
            .add_cohort_rollup(CohortRollup {
                cohort_name: format!("cluster:{cluster_name}"),
                readiness,
                blocker_count: blocker_ids.len(),
                blocking_count,
                degraded_count,
                resolved_count: 0,
                readiness_rate_millionths: 0,
                blocker_ids,
            })
            .map_err(|error| {
                format!("failed to add cluster cohort rollup {cluster_name}: {error}")
            })?;
    }

    ledger.corpus_provenance = Some(CorpusProvenance {
        corpus_version: results.corpus.corpus_version.clone(),
        corpus_generated_at_utc: results.corpus.generated_at_utc.clone(),
        corpus_artifact_sha256,
        corpus_result_digest: results.corpus.result_digest.clone(),
        franken_node_git_sha: results.run_provenance.franken_node_build_git_sha.clone(),
        franken_node_binary_sha256: results.run_provenance.binary_sha256.clone(),
        engine_commit_timestamp_utc: engine_commit_timestamp_utc.map(ToString::to_string),
        total_test_cases: results.totals.total_test_cases,
        passed_test_cases: results.totals.passed_test_cases,
        failed_test_cases: expected_failures,
        failure_clusters,
    });

    Ok(ledger)
}

// ---------------------------------------------------------------------------
// Synthetic unit-test fixture builder (never used by the production emitter;
// see bd-9vouw.22)
// ---------------------------------------------------------------------------

pub fn build_seed_ledger() -> BlockerLedger {
    let mut ledger = BlockerLedger::new();

    // Sample blockers across surfaces
    let entries = [
        (
            "blk_cjs_interop",
            "CJS require() not yet wired to runtime dispatch",
            BlockerSurface::ModuleSystem,
            BlockerSeverity::Blocking,
            RemediationStatus::InProgress,
            Some("bd-1lsy.5.2"),
        ),
        (
            "blk_react_ssr",
            "SSR client-entry module graph not verified",
            BlockerSurface::ReactLane,
            BlockerSeverity::Blocking,
            RemediationStatus::Investigating,
            Some("bd-1lsy.5.7.2"),
        ),
        (
            "blk_native_addon",
            "N-API membrane not yet implemented",
            BlockerSurface::NativeAddon,
            BlockerSeverity::Degraded,
            RemediationStatus::InProgress,
            Some("bd-1lsy.5.9.2"),
        ),
        (
            "blk_regex_unicode",
            "RegExp Unicode property escapes incomplete",
            BlockerSurface::Runtime,
            BlockerSeverity::Degraded,
            RemediationStatus::Investigating,
            Some("bd-1lsy.4.12.2"),
        ),
        (
            "blk_cli_help",
            "CLI help surface minor syntax drift from README",
            BlockerSurface::Cli,
            BlockerSeverity::Cosmetic,
            RemediationStatus::Verified,
            None,
        ),
        (
            "blk_obs_mode",
            "Observability mode labels not in operator docs",
            BlockerSurface::Observability,
            BlockerSeverity::Informational,
            RemediationStatus::Unowned,
            None,
        ),
    ];

    for (id, title, surface, severity, remediation, bead) in &entries {
        let _ = ledger.add_blocker(BlockerEntry {
            id: id.to_string(),
            title: title.to_string(),
            surface: *surface,
            severity: *severity,
            remediation: *remediation,
            tracking_bead: bead.map(|s| s.to_string()),
            evidence_hash: Some(ContentHash::compute(id.as_bytes())),
            owner: None,
            user_impact: format!("Users affected by: {title}"),
            tags: BTreeSet::new(),
        });
    }

    // Sample cohort rollups
    let _ = ledger.add_cohort_rollup(CohortRollup {
        cohort_name: "tier_1_critical".to_string(),
        readiness: CohortReadiness::PartiallyBlocked,
        blocker_count: 2,
        blocking_count: 1,
        degraded_count: 1,
        resolved_count: 0,
        readiness_rate_millionths: 0,
        blocker_ids: vec![
            "blk_cjs_interop".to_string(),
            "blk_native_addon".to_string(),
        ],
    });
    let _ = ledger.add_cohort_rollup(CohortRollup {
        cohort_name: "react_ecosystem".to_string(),
        readiness: CohortReadiness::Blocked,
        blocker_count: 1,
        blocking_count: 1,
        degraded_count: 0,
        resolved_count: 0,
        readiness_rate_millionths: 0,
        blocker_ids: vec!["blk_react_ssr".to_string()],
    });
    let _ = ledger.add_cohort_rollup(CohortRollup {
        cohort_name: "cli_surface".to_string(),
        readiness: CohortReadiness::Ready,
        blocker_count: 1,
        blocking_count: 0,
        degraded_count: 0,
        resolved_count: 1,
        readiness_rate_millionths: 1_000_000,
        blocker_ids: vec!["blk_cli_help".to_string()],
    });

    ledger
}

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerError {
    LedgerOverflow { max: usize, attempted: usize },
    DuplicateBlocker { id: String },
    CohortOverflow { max: usize, attempted: usize },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LedgerOverflow { max, attempted } => {
                write!(f, "ledger overflow: {attempted} > {max}")
            }
            Self::DuplicateBlocker { id } => write!(f, "duplicate blocker: {id}"),
            Self::CohortOverflow { max, attempted } => {
                write!(f, "cohort overflow: {attempted} > {max}")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_blocker(id: &str, surface: BlockerSurface, severity: BlockerSeverity) -> BlockerEntry {
        BlockerEntry {
            id: id.to_string(),
            title: format!("Test blocker {id}"),
            surface,
            severity,
            remediation: RemediationStatus::Unowned,
            tracking_bead: None,
            evidence_hash: Some(ContentHash::compute(id.as_bytes())),
            owner: None,
            user_impact: "test impact".to_string(),
            tags: BTreeSet::new(),
        }
    }

    // --- BlockerSurface ---
    #[test]
    fn surface_all_count() {
        assert_eq!(BlockerSurface::ALL.len(), 15);
    }

    #[test]
    fn surface_serde_roundtrip() {
        for s in BlockerSurface::ALL {
            // SAFETY: BlockerSurface derives Serialize and has no non-serializable fields.
            // to_string on derived Serialize types only fails on writer errors (impossible with String).
            let json = serde_json::to_string(s).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by to_string of a valid BlockerSurface,
            // so from_str back to BlockerSurface cannot fail (valid format + matching schema).
            let back: BlockerSurface =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*s, back);
        }
    }

    // --- BlockerSeverity ---
    #[test]
    fn severity_release_blocking() {
        assert!(BlockerSeverity::Blocking.is_release_blocking());
        assert!(!BlockerSeverity::Degraded.is_release_blocking());
        assert!(!BlockerSeverity::Cosmetic.is_release_blocking());
        assert!(!BlockerSeverity::Informational.is_release_blocking());
    }

    #[test]
    fn severity_weight_ordering() {
        assert!(
            BlockerSeverity::Degraded.weight_millionths()
                < BlockerSeverity::Blocking.weight_millionths()
        );
        assert!(
            BlockerSeverity::Cosmetic.weight_millionths()
                < BlockerSeverity::Degraded.weight_millionths()
        );
    }

    #[test]
    fn severity_serde_roundtrip() {
        let s = BlockerSeverity::Degraded;
        // SAFETY: BlockerSeverity derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&s).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid BlockerSeverity,
        // so from_str back to BlockerSeverity cannot fail (valid format + matching schema).
        let back: BlockerSeverity =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(s, back);
    }

    // --- RemediationStatus ---
    #[test]
    fn remediation_resolved() {
        assert!(RemediationStatus::Verified.is_resolved());
        assert!(RemediationStatus::WontFix.is_resolved());
        assert!(!RemediationStatus::Unowned.is_resolved());
        assert!(!RemediationStatus::InProgress.is_resolved());
    }

    #[test]
    fn remediation_serde_roundtrip() {
        let r = RemediationStatus::FixLanded;
        // SAFETY: RemediationStatus derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&r).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid RemediationStatus,
        // so from_str back to RemediationStatus cannot fail (valid format + matching schema).
        let back: RemediationStatus =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(r, back);
    }

    // --- CohortReadiness ---
    #[test]
    fn readiness_permits_release() {
        assert!(CohortReadiness::Ready.permits_release());
        assert!(CohortReadiness::ReadyWithAdvisories.permits_release());
        assert!(!CohortReadiness::PartiallyBlocked.permits_release());
        assert!(!CohortReadiness::Blocked.permits_release());
        assert!(!CohortReadiness::NotEvaluated.permits_release());
    }

    // --- BlockerLedger ---
    #[test]
    fn empty_ledger() {
        let ledger = BlockerLedger::new();
        assert_eq!(ledger.blocker_count(), 0);
        assert!(ledger.release_blockers().is_empty());
    }

    #[test]
    fn add_blocker() {
        let mut ledger = BlockerLedger::new();
        // SAFETY: Test adding unique blocker to empty ledger should succeed
        ledger
            .add_blocker(make_blocker(
                "b1",
                BlockerSurface::Parser,
                BlockerSeverity::Blocking,
            ))
            .expect("operation should succeed for valid inputs");
        assert_eq!(ledger.blocker_count(), 1);
    }

    #[test]
    fn duplicate_blocker_rejected() {
        let mut ledger = BlockerLedger::new();
        // SAFETY: Test adding first unique blocker to empty ledger should succeed
        ledger
            .add_blocker(make_blocker(
                "b1",
                BlockerSurface::Parser,
                BlockerSeverity::Blocking,
            ))
            .expect("operation should succeed for valid inputs");
        let err = ledger
            .add_blocker(make_blocker(
                "b1",
                BlockerSurface::Runtime,
                BlockerSeverity::Cosmetic,
            ))
            .unwrap_err();
        assert!(matches!(err, LedgerError::DuplicateBlocker { .. }));
    }

    #[test]
    fn release_blockers_filtered() {
        let mut ledger = BlockerLedger::new();
        // SAFETY: Test adding unique blocker b1 to empty ledger should succeed
        ledger
            .add_blocker(make_blocker(
                "b1",
                BlockerSurface::Parser,
                BlockerSeverity::Blocking,
            ))
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test adding unique blocker b2 to ledger should succeed
        ledger
            .add_blocker(make_blocker(
                "b2",
                BlockerSurface::Runtime,
                BlockerSeverity::Cosmetic,
            ))
            .expect("operation should succeed for valid inputs");
        assert_eq!(ledger.release_blockers().len(), 1);
    }

    #[test]
    fn resolved_not_in_release_blockers() {
        let mut ledger = BlockerLedger::new();
        let mut b = make_blocker("b1", BlockerSurface::Parser, BlockerSeverity::Blocking);
        b.remediation = RemediationStatus::Verified;
        // SAFETY: Test adding unique resolved blocker to empty ledger should succeed
        ledger
            .add_blocker(b)
            .expect("operation should succeed for valid inputs");
        assert!(ledger.release_blockers().is_empty());
    }

    #[test]
    fn blockers_by_surface() {
        let mut ledger = BlockerLedger::new();
        ledger
            .add_blocker(make_blocker(
                "b1",
                BlockerSurface::Parser,
                BlockerSeverity::Blocking,
            ))
            .expect("operation should succeed for valid inputs");
        ledger
            .add_blocker(make_blocker(
                "b2",
                BlockerSurface::Parser,
                BlockerSeverity::Degraded,
            ))
            .expect("operation should succeed for valid inputs");
        ledger
            .add_blocker(make_blocker(
                "b3",
                BlockerSurface::Runtime,
                BlockerSeverity::Cosmetic,
            ))
            .expect("operation should succeed for valid inputs");
        let dist = ledger.blockers_by_surface();
        assert_eq!(
            *dist
                .get(&BlockerSurface::Parser)
                .expect("operation should succeed for valid inputs"),
            2
        );
        assert_eq!(
            *dist
                .get(&BlockerSurface::Runtime)
                .expect("operation should succeed for valid inputs"),
            1
        );
    }

    #[test]
    fn content_hash_deterministic() {
        let l1 = build_seed_ledger();
        let l2 = build_seed_ledger();
        assert_eq!(l1.content_hash(), l2.content_hash());
    }

    #[test]
    fn content_hash_changes() {
        let l1 = build_seed_ledger();
        let mut l2 = build_seed_ledger();
        l2.add_blocker(make_blocker(
            "extra",
            BlockerSurface::Gc,
            BlockerSeverity::Cosmetic,
        ))
        .expect("operation should succeed for valid inputs");
        assert_ne!(l1.content_hash(), l2.content_hash());
    }

    #[test]
    fn content_hash_changes_when_blocker_payload_changes() {
        let l1 = build_seed_ledger();
        let mut l2 = build_seed_ledger();
        l2.blockers[0].title = "Different blocker title".to_string();
        assert_ne!(l1.content_hash(), l2.content_hash());
    }

    #[test]
    fn content_hash_changes_when_cohort_rollup_changes() {
        let l1 = build_seed_ledger();
        let mut l2 = build_seed_ledger();
        l2.cohort_rollups[0].readiness = CohortReadiness::ReadyWithAdvisories;
        assert_ne!(l1.content_hash(), l2.content_hash());
    }

    #[test]
    fn content_hash_is_invariant_to_blocker_and_cohort_order() {
        let l1 = build_seed_ledger();
        let mut l2 = build_seed_ledger();
        l2.blockers.reverse();
        l2.cohort_rollups.reverse();
        l2.cohort_rollups[0].blocker_ids.reverse();
        assert_eq!(l1.content_hash(), l2.content_hash());
    }

    #[test]
    fn ledger_serde_roundtrip() {
        let ledger = build_seed_ledger();
        let json = serde_json::to_string(&ledger).expect("serialize derived Serialize");
        let back: BlockerLedger =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ledger.blocker_count(), back.blocker_count());
        assert_eq!(ledger.content_hash(), back.content_hash());
    }

    #[test]
    fn default_ledger_empty() {
        let ledger = BlockerLedger::default();
        assert_eq!(ledger.blocker_count(), 0);
    }

    // --- Seed ledger ---
    #[test]
    fn seed_ledger_has_entries() {
        let ledger = build_seed_ledger();
        assert_eq!(ledger.blocker_count(), 6);
        assert_eq!(ledger.cohort_rollups.len(), 3);
    }

    #[test]
    fn seed_ledger_has_release_blockers() {
        let ledger = build_seed_ledger();
        assert_eq!(ledger.release_blockers().len(), 2);
    }

    // --- Gate ---
    #[test]
    fn empty_ledger_fails() {
        let gate = BlockerLedgerGate::with_defaults();
        let ledger = BlockerLedger::new();
        let report = gate.evaluate(&ledger);
        assert!(!report.verdict.is_pass());
    }

    #[test]
    fn seed_ledger_fails_due_to_blockers() {
        let gate = BlockerLedgerGate::with_defaults();
        let ledger = build_seed_ledger();
        let report = gate.evaluate(&ledger);
        assert!(!report.verdict.is_pass()); // has release blockers
        assert!(report.release_blocker_count > 0);
    }

    #[test]
    fn all_resolved_passes() {
        let mut ledger = BlockerLedger::new();
        let mut b = make_blocker("b1", BlockerSurface::Parser, BlockerSeverity::Blocking);
        b.remediation = RemediationStatus::Verified;
        ledger
            .add_blocker(b)
            .expect("operation should succeed for valid inputs");
        let _ = ledger.add_cohort_rollup(CohortRollup {
            cohort_name: "test".to_string(),
            readiness: CohortReadiness::Ready,
            blocker_count: 0,
            blocking_count: 0,
            degraded_count: 0,
            resolved_count: 1,
            readiness_rate_millionths: 1_000_000,
            blocker_ids: Vec::new(),
        });
        let gate = BlockerLedgerGate::with_defaults();
        let report = gate.evaluate(&ledger);
        assert!(report.verdict.is_pass());
    }

    #[test]
    fn report_serde_roundtrip() {
        let gate = BlockerLedgerGate::with_defaults();
        let ledger = build_seed_ledger();
        let report = gate.evaluate(&ledger);
        let json = serde_json::to_string(&report).expect("serialize derived Serialize");
        let back: GateReport = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(report.total_blockers, back.total_blockers);
    }

    #[test]
    fn config_serde_roundtrip() {
        let config = GateConfig::default();
        let json = serde_json::to_string(&config).expect("serialize derived Serialize");
        let back: GateConfig = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(config, back);
    }

    #[test]
    fn verdict_display() {
        assert_eq!(format!("{}", GateVerdict::Pass), "PASS");
    }

    #[test]
    fn error_display() {
        let e = LedgerError::DuplicateBlocker {
            id: "foo".to_string(),
        };
        assert!(format!("{e}").contains("foo"));
    }

    #[test]
    fn constants() {
        assert_eq!(COMPONENT, "engine_product_blocker_ledger");
        assert_eq!(BEAD_ID, "bd-1lsy.5.10.2");
    }

    // --- Compatibility-corpus derivation (bd-9vouw.22) ---

    #[test]
    fn parse_rfc3339_utc_seconds_handles_z_fractions_offsets_and_rejects_invalid() {
        assert_eq!(
            parse_rfc3339_utc_seconds("1970-01-01T00:00:00Z").expect("epoch"),
            0
        );
        assert_eq!(
            parse_rfc3339_utc_seconds("2024-02-29T12:30:45.123456Z").expect("leap day"),
            parse_rfc3339_utc_seconds("2024-02-29T07:30:45-05:00").expect("negative offset")
        );
        assert_eq!(
            parse_rfc3339_utc_seconds("2026-11-18T17:10:22.324477969+00:00")
                .expect("corpus timestamp"),
            parse_rfc3339_utc_seconds("2026-11-18T19:10:22+02:00").expect("positive offset")
        );
        assert!(parse_rfc3339_utc_seconds("2023-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc_seconds("2026-11-18T17:10:22").is_err());
        assert!(parse_rfc3339_utc_seconds("not-a-timestamp").is_err());
        assert!(parse_rfc3339_utc_seconds("🔥2026-11-18T17:10:22Z").is_err());
    }

    #[test]
    fn derive_ledger_from_compat_corpus_captures_ifc_cluster_provenance_and_rollups() {
        let corpus_bytes = serde_json::to_vec_pretty(&serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-v2-7b86e9d21758c6d06b8ae0cbc4d79c1b",
                "generated_at_utc": "2026-11-18T17:10:22.324477969+00:00",
                "result_digest": "sha256:13d09f2a"
            },
            "run_provenance": {
                "franken_node_build_git_sha": "7d507dbeb71e",
                "binary_sha256": "sha256:84381b79"
            },
            "totals": {
                "total_test_cases": 560,
                "passed_test_cases": 555,
                "failed_test_cases": 5,
                "errored_test_cases": 0
            },
            "bands": [
                { "band": "core", "total": 254, "passed": 251 },
                { "band": "edge", "total": 56, "passed": 56 },
                { "band": "high-value", "total": 250, "passed": 248 }
            ],
            "per_test_results": [
                { "test_id": "tc::crypto::0022", "api_family": "crypto", "band": "core", "risk_band": "critical", "status": "fail" },
                { "test_id": "tc::stream::0099", "api_family": "stream", "band": "core", "risk_band": "high", "status": "fail" },
                { "test_id": "tc::cluster::0012", "api_family": "cluster", "band": "core", "risk_band": "medium", "status": "fail" },
                { "test_id": "tc::cluster::0015", "api_family": "cluster", "band": "high-value", "risk_band": "critical", "status": "fail" },
                { "test_id": "tc::url::0024", "api_family": "url", "band": "high-value", "risk_band": "medium", "status": "fail" }
            ],
            "failing_tests_tracking": [
                {
                    "test_id": "tc::url::0024",
                    "api_family": "url",
                    "failure_class": "reference_disagree",
                    "reason": "node and bun reference legs disagree",
                    "investigation_bead_id": "bd-4awsz"
                },
                {
                    "test_id": "tc::crypto::0022",
                    "api_family": "crypto",
                    "failure_class": "engine_crash",
                    "reason": "interpreter: capability denied: console:log:confidentiality",
                    "investigation_bead_id": "bd-y4t2i"
                },
                {
                    "test_id": "tc::stream::0099",
                    "api_family": "stream",
                    "failure_class": "engine_crash",
                    "reason": "lowering: UnauthorizedFlow information flow label ceiling exceeded",
                    "investigation_bead_id": "bd-kx70h"
                },
                {
                    "test_id": "tc::cluster::0012",
                    "api_family": "cluster",
                    "failure_class": "engine_crash",
                    "reason": "lowering: ambient authority violation: access to 'cluster instanceof unauthenticated constructor'",
                    "investigation_bead_id": "bd-zyp0c"
                },
                {
                    "test_id": "tc::cluster::0015",
                    "api_family": "cluster",
                    "failure_class": "engine_crash",
                    "reason": "interpreter: capability denied: process_spawn",
                    "investigation_bead_id": "bd-zyp0c"
                }
            ]
        }))
        .expect("serialize test corpus");

        let ledger =
            derive_ledger_from_compat_corpus_bytes(&corpus_bytes, Some("2026-11-18T17:00:00Z"))
                .expect("valid fresh corpus must derive ledger");

        assert_eq!(ledger.blocker_count(), 5);
        let provenance = ledger
            .corpus_provenance
            .as_ref()
            .expect("corpus_provenance must be recorded");
        assert_eq!(provenance.franken_node_git_sha, "7d507dbeb71e");
        assert_eq!(
            provenance.corpus_artifact_sha256,
            ContentHash::compute(&corpus_bytes)
        );
        assert_eq!(provenance.failure_clusters.get("ifc_refusal"), Some(&2));
        assert_eq!(
            provenance
                .failure_clusters
                .get("ambient_authority_lowering"),
            Some(&1)
        );
        assert_eq!(
            provenance
                .failure_clusters
                .get("capability_denied_process_spawn"),
            Some(&1)
        );
        assert_eq!(
            provenance.failure_clusters.get("reference_disagree"),
            Some(&1)
        );

        let ifc_rollup = ledger
            .cohort_rollups
            .iter()
            .find(|rollup| rollup.cohort_name == "cluster:ifc_refusal")
            .expect("cluster:ifc_refusal rollup must exist");
        assert_eq!(ifc_rollup.blocker_count, 2);
        assert_eq!(ifc_rollup.blocking_count, 2);
        assert_eq!(
            ifc_rollup.blocker_ids,
            vec!["tc::crypto::0022", "tc::stream::0099"]
        );

        let lowering_ifc = ledger
            .blockers
            .iter()
            .find(|entry| entry.id == "tc::stream::0099")
            .expect("lowering ifc entry");
        assert_eq!(lowering_ifc.surface, BlockerSurface::IrLowering);
        assert_eq!(lowering_ifc.tracking_bead.as_deref(), Some("bd-cx8gb"));
        assert!(lowering_ifc.tags.contains("failure_cluster:ifc_refusal"));
        assert!(lowering_ifc.tags.contains("cluster_case_count:2"));
        assert!(lowering_ifc.tags.contains("downstream_bead:bd-kx70h"));

        let runtime_ifc = ledger
            .blockers
            .iter()
            .find(|entry| entry.id == "tc::crypto::0022")
            .expect("runtime crypto ifc entry");
        assert_eq!(runtime_ifc.surface, BlockerSurface::SecurityPolicy);
        assert_eq!(runtime_ifc.tracking_bead.as_deref(), Some("bd-9vouw.198"));

        let url_ref = ledger
            .blockers
            .iter()
            .find(|entry| entry.id == "tc::url::0024")
            .expect("reference_disagree entry");
        assert_eq!(url_ref.severity, BlockerSeverity::Informational);

        let edge_band = ledger
            .cohort_rollups
            .iter()
            .find(|rollup| rollup.cohort_name == "band:edge")
            .expect("band:edge rollup");
        assert_eq!(edge_band.readiness, CohortReadiness::Ready);
        assert_eq!(edge_band.readiness_rate_millionths, 1_000_000);
    }

    #[test]
    fn derive_ledger_fails_closed_when_corpus_older_than_engine_commit() {
        let corpus_bytes = serde_json::to_vec(&serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-v2-test",
                "generated_at_utc": "2026-11-18T17:10:22Z"
            },
            "run_provenance": {
                "franken_node_build_git_sha": "7d507dbeb71e"
            },
            "totals": {
                "total_test_cases": 10,
                "passed_test_cases": 10,
                "failed_test_cases": 0,
                "errored_test_cases": 0
            },
            "bands": [
                { "band": "core", "total": 10, "passed": 10 }
            ]
        }))
        .expect("serialize corpus");

        let err = derive_ledger_from_compat_corpus_bytes(
            &corpus_bytes,
            Some("2026-11-23T18:05:31-05:00"),
        )
        .expect_err("stale corpus must fail closed");
        assert!(err.contains("older than engine commit under test"));
    }

    #[test]
    fn derive_ledger_zero_failures_passes_gate() {
        let corpus_bytes = serde_json::to_vec(&serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-v2-green",
                "generated_at_utc": "2026-11-24T00:00:00Z"
            },
            "run_provenance": {
                "franken_node_build_git_sha": "abc123def456"
            },
            "totals": {
                "total_test_cases": 100,
                "passed_test_cases": 100,
                "failed_test_cases": 0,
                "errored_test_cases": 0
            },
            "bands": [
                { "band": "core", "total": 50, "passed": 50 },
                { "band": "edge", "total": 20, "passed": 20 },
                { "band": "high-value", "total": 30, "passed": 30 }
            ]
        }))
        .expect("serialize corpus");

        let ledger =
            derive_ledger_from_compat_corpus_bytes(&corpus_bytes, Some("2026-11-23T23:59:59Z"))
                .expect("green corpus should succeed");
        assert_eq!(ledger.blocker_count(), 0);
        let report = BlockerLedgerGate::with_defaults().evaluate(&ledger);
        assert!(report.verdict.is_pass());
        assert_eq!(report.ready_cohort_count, 3);
    }

    #[test]
    fn derive_ledger_fails_closed_on_failure_count_mismatch() {
        let corpus_bytes = serde_json::to_vec(&serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-v2-corrupt",
                "generated_at_utc": "2026-11-24T00:00:00Z"
            },
            "run_provenance": {
                "franken_node_build_git_sha": "abc123def456"
            },
            "totals": {
                "total_test_cases": 100,
                "passed_test_cases": 95,
                "failed_test_cases": 5,
                "errored_test_cases": 0
            },
            "bands": [
                { "band": "core", "total": 100, "passed": 95 }
            ],
            "failing_tests_tracking": []
        }))
        .expect("serialize corpus");

        let err = derive_ledger_from_compat_corpus_bytes(&corpus_bytes, None)
            .expect_err("truncated failing_tests_tracking must fail closed");
        assert!(err.contains("failure count mismatch"));
    }
}
