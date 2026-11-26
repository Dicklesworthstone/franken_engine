#![forbid(unsafe_code)]

//! Conformal calibration drift operator surface (Track GG.5 — `bd-cixqu.33.5`).
//!
//! Unifies the three Track GG calibration safety gates into a single
//! deterministic, fail-closed operator assessment surface that running code
//! (`frankenctl runtime conformal-drift`) and guardplane operators branch on:
//!
//! 1. **Split-independence gate** (`conformal_split_independence`, GG.4):
//!    refuses any claim where calibration and test observations share a
//!    `ContentHash` digest (`FE-GG-DRIFT-0001` → `QuarantineSplitLeakage`).
//! 2. **Freshness & sample-adequacy gate** (`conformal_calibration`, GG.1/GG.2):
//!    refuses stale calibration windows (`FE-GG-DRIFT-0002` → `RetrainCalibration`)
//!    and warm-up / saturated samples (`FE-GG-DRIFT-0006` → `HoldWarmupSafeMode`).
//! 3. **Anytime-valid sequential coverage & Ville e-process monitor**
//!    (`runtime_decision_theory::ConformalCalibrator`, GG.3 / CEI-E.1):
//!    tracks running empirical coverage against `1 - α`, consecutive violation
//!    streaks, and the anytime-valid e-value against Ville's level-`α` stopping
//!    threshold `ceil(1 / α)` (`FE-GG-DRIFT-0003`, `FE-GG-DRIFT-0004`,
//!    `FE-GG-DRIFT-0005` → `RetrainCalibration`).
//!
//! All arithmetic is exact fixed-point integer math in millionths (`1_000_000 = 1.0`)
//! with `BTreeMap`/`BTreeSet` ordering and zero floating-point operations so every
//! assessment and `report_hash` is bit-for-bit reproducible across platforms.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::conformal_calibration::{
    Alpha, CalibratedRegretBound, CalibrationFreshnessPolicy, CalibrationGateVerdict,
    CalibrationSet, ConformalCalibrator, ConformalError,
};
use crate::conformal_split_independence::{
    ConformalPublishVerdict, SplitIndependenceVerdict, SplitProvenance, gate_publish,
    verify_split_independence,
};
use crate::hash_tiers::ContentHash;
use crate::runtime_decision_theory::{
    CalibrationStatus, ConformalCalibrator as SequentialConformalCalibrator, ConformalConfig,
};
use crate::security_epoch::SecurityEpoch;

/// Schema version for conformal calibration drift operator reports.
pub const CONFORMAL_DRIFT_SCHEMA_VERSION: &str = "franken-engine.conformal-calibration-drift.v1";
/// Component name recorded in structured audit events.
pub const CONFORMAL_DRIFT_COMPONENT: &str = "conformal_calibration_operator";
/// Policy identifier anchoring this surface to Track GG.5.
pub const CONFORMAL_DRIFT_POLICY_ID: &str = "GG-5";

/// Fixed-point 1.0 in millionths.
const MILLION_I64: i64 = 1_000_000;
/// Fixed-point 1.0 in millionths (`u128` for overflow-free exact division).
const MILLION_U128: u128 = 1_000_000;
/// Upper cap matching `runtime_decision_theory::ConformalCalibrator`.
const MAX_E_VALUE_MILLIONTHS: i64 = 1_000_000_000_000;

/// Stable warning code: calibration and test splits share one or more digests.
pub const WARN_SPLIT_LEAKAGE: &str = "FE-GG-DRIFT-0001";
/// Stable warning code: calibration freshness window expired (`lag > max_staleness_epochs`).
pub const WARN_STALE_CALIBRATION: &str = "FE-GG-DRIFT-0002";
/// Stable warning code: anytime-valid e-value crossed Ville stopping threshold.
pub const WARN_VILLE_E_VALUE_CROSSED: &str = "FE-GG-DRIFT-0003";
/// Stable warning code: consecutive miscoverage violation limit reached.
pub const WARN_CONSECUTIVE_VIOLATIONS: &str = "FE-GG-DRIFT-0004";
/// Stable warning code: measured empirical coverage fell below `1 - α`.
pub const WARN_COVERAGE_BELOW_TARGET: &str = "FE-GG-DRIFT-0005";
/// Stable warning code: insufficient calibration/sequential samples or saturated bound.
pub const WARN_WARMUP_OR_SATURATED: &str = "FE-GG-DRIFT-0006";
/// Stable warning code: approaching staleness or Ville e-value advisory watermark.
pub const WARN_APPROACHING_DRIFT_WATERMARK: &str = "FE-GG-DRIFT-0007";

/// Compute the exact minimum held-out calibration sample size `n` required so
/// that the split-conformal quantile rank `ceil((n + 1)(1 - α)) <= n` does not
/// saturate: `n_min = ceil((1 - α) / α)`.
pub fn min_certifiable_sample_size(alpha: Alpha) -> u64 {
    let a = alpha.millionths() as u128;
    let one_minus_a = alpha.coverage_millionths() as u128;
    one_minus_a.div_ceil(a) as u64
}

/// Compute Ville's inequality level-`α` anytime-valid stopping threshold
/// `ceil(1 / α)` in millionths (capped at `MAX_E_VALUE_MILLIONTHS`).
///
/// For `α = 0.05` (`50_000`), this yields `20_000_000` (20.0×); for `α = 0.10`
/// (`100_000`), this yields `10_000_000` (10.0×).
pub fn default_ville_threshold_millionths(alpha: Alpha) -> i64 {
    let a = alpha.millionths() as u128;
    let scaled_one = MILLION_U128 * MILLION_U128; // 1.0 in millionths * 1e6
    let threshold = scaled_one.div_ceil(a);
    threshold.min(MAX_E_VALUE_MILLIONTHS as u128) as i64
}

/// Errors produced when validating a [`ConformalDriftSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConformalDriftError {
    /// Invalid `alpha_millionths` (must lie strictly in `(0, 1_000_000)`).
    InvalidAlpha { millionths: u32 },
    /// Custom Ville e-value threshold must be strictly greater than `1_000_000` (1.0).
    InvalidVilleThreshold { threshold_millionths: i64 },
    /// Advisory watermark percentage must lie in `1..=100`.
    InvalidAdvisoryPercentage { field: String, value: u64 },
    /// `max_consecutive_violations` must be at least 1.
    InvalidMaxConsecutiveViolations { value: u64 },
    /// Underlying conformal substrate error.
    Substrate(ConformalError),
}

impl fmt::Display for ConformalDriftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAlpha { millionths } => {
                write!(
                    f,
                    "invalid alpha_millionths {millionths}: must be in (0, 1_000_000)"
                )
            }
            Self::InvalidVilleThreshold {
                threshold_millionths,
            } => write!(
                f,
                "invalid ville_e_value_threshold_millionths {threshold_millionths}: must exceed 1_000_000"
            ),
            Self::InvalidAdvisoryPercentage { field, value } => {
                write!(f, "invalid {field} percentage {value}: must lie in 1..=100")
            }
            Self::InvalidMaxConsecutiveViolations { value } => {
                write!(
                    f,
                    "invalid max_consecutive_violations {value}: must be at least 1"
                )
            }
            Self::Substrate(err) => write!(f, "conformal substrate error: {err}"),
        }
    }
}

impl std::error::Error for ConformalDriftError {}

impl From<ConformalError> for ConformalDriftError {
    fn from(value: ConformalError) -> Self {
        Self::Substrate(value)
    }
}

/// One online sequential coverage outcome recorded by the guardplane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequentialObservation {
    /// Security epoch of this online decision.
    pub epoch: u64,
    /// Whether the realized nonconformity score fell within the conformal bound.
    pub covered: bool,
}

/// Operator policy thresholds controlling drift warnings and retraining triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftThresholds {
    /// Custom Ville e-value threshold in millionths. When `None`, defaults to
    /// exact `ceil(1 / α)` via [`default_ville_threshold_millionths`].
    pub ville_e_value_threshold_millionths: Option<i64>,
    /// Maximum consecutive coverage violations before flagging drift.
    pub max_consecutive_violations: u64,
    /// Minimum sequential observations before empirical coverage is considered
    /// measurable. When `None`, defaults to `snapshot.min_calibration_size`
    /// (fail-closed per CEI-E.1). Pass `Some(0)` explicitly for a static
    /// split-only audit without a sequential stream.
    pub min_sequential_observations: Option<u64>,
    /// Proactive advisory watermark as a percentage (`1..=100`) of
    /// `max_staleness_epochs` (default `75`).
    pub staleness_advisory_pct: u64,
    /// Proactive advisory watermark as a percentage (`1..=100`) of the Ville
    /// e-value stopping threshold (default `50`).
    pub e_value_advisory_pct: u64,
}

impl Default for ConformalDriftThresholds {
    fn default() -> Self {
        Self {
            ville_e_value_threshold_millionths: None,
            max_consecutive_violations: 5,
            min_sequential_observations: None,
            staleness_advisory_pct: 75,
            e_value_advisory_pct: 50,
        }
    }
}

/// Full input snapshot consumed by [`assess_conformal_drift`] and
/// `frankenctl runtime conformal-drift --input <file>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftSnapshot {
    /// Correlation trace identifier.
    pub trace_id: String,
    /// Decision identifier being audited or gated.
    pub decision_id: String,
    /// Significance level `α` in millionths (`50_000` = 5% miscoverage / 95% target).
    pub alpha_millionths: u32,
    /// Security epoch at which the calibration sample was collected.
    pub calibration_epoch: u64,
    /// Security epoch of the decision being certified.
    pub decision_epoch: u64,
    /// Maximum tolerated epoch lag before calibration is stale.
    pub max_staleness_epochs: u64,
    /// Policy minimum calibration sample size.
    pub min_calibration_size: u64,
    /// Held-out calibration nonconformity scores (millionths).
    pub calibration_scores_millionths: Vec<i64>,
    /// Content digests of calibration observations (GG.4 provenance).
    pub calibration_digests: Vec<ContentHash>,
    /// Content digests of test observations being certified (GG.4 provenance).
    pub test_digests: Vec<ContentHash>,
    /// Ordered online coverage observations fed to the sequential e-process.
    #[serde(default)]
    pub sequential_observations: Vec<SequentialObservation>,
    /// Operator drift thresholds and advisory watermarks.
    #[serde(default)]
    pub thresholds: ConformalDriftThresholds,
}

/// Fail-closed operator action that running code and `frankenctl` branch on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformalOperatorAction {
    /// All Track GG gates pass: publish the certified `1 - α` regret bound.
    ContinueCertified,
    /// Calibration is fresh and independent, but sample count is still in warm-up
    /// or saturated: hold safe-mode evidence-only and accumulate more held-out
    /// samples without discarding the window.
    HoldWarmupSafeMode,
    /// Calibration drift or staleness detected: hold safe-mode evidence-only and
    /// retrain/refresh the held-out calibration window at the current epoch.
    RetrainCalibration,
    /// Split leakage detected (shared digest between calibration and test sets):
    /// halt all confidence-bounded claims immediately, quarantine/purge the
    /// contaminated calibration window, and audit the causal split boundary.
    QuarantineSplitLeakage,
}

impl ConformalOperatorAction {
    /// Stable uppercase status label for operator summaries and frankentui badges.
    pub fn as_badge(self) -> &'static str {
        match self {
            Self::ContinueCertified => "CONTINUE_CERTIFIED",
            Self::HoldWarmupSafeMode => "HOLD_WARMUP_SAFE_MODE",
            Self::RetrainCalibration => "RETRAIN_CALIBRATION",
            Self::QuarantineSplitLeakage => "QUARANTINE_SPLIT_LEAKAGE",
        }
    }

    /// Whether the guardplane is authorized to publish a confidence-bounded claim.
    pub fn allows_certified_publish(self) -> bool {
        matches!(self, Self::ContinueCertified)
    }

    /// Deterministic process exit code for `frankenctl runtime conformal-drift`:
    /// `0` iff certified, `2` (fail-closed refusal/action required) otherwise.
    pub fn exit_code(self) -> i32 {
        if self.allows_certified_publish() {
            0
        } else {
            2
        }
    }
}

impl fmt::Display for ConformalOperatorAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_badge())
    }
}

/// Severity of an operator drift warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformalDriftWarningSeverity {
    /// Proactive advisory while certification still holds.
    Info,
    /// Safe-mode hold required (e.g. warm-up / insufficient sample).
    Warning,
    /// Immediate drift refusal, retraining, or split-leakage quarantine required.
    Critical,
}

/// One structured, actionable calibration-drift warning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationDriftWarning {
    /// Stable diagnostic code (`FE-GG-DRIFT-0001`..`FE-GG-DRIFT-0007`).
    pub code: String,
    /// Warning severity.
    pub severity: ConformalDriftWarningSeverity,
    /// Concise explanation of what triggered the warning.
    pub summary: String,
    /// Observed quantitative metric string.
    pub observed: String,
    /// Governing policy or mathematical threshold string.
    pub threshold: String,
    /// Exact operator remediation step.
    pub operator_action: String,
}

/// Urgency level for calibration retraining.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetrainUrgency {
    /// No retraining needed.
    None,
    /// Still certified, but approaching staleness or e-value watermark; schedule
    /// proactive held-out recalibration.
    Scheduled,
    /// Drift/staleness gate refused certification; retrain immediately while
    /// guardplane holds safe-mode evidence-only output.
    Immediate,
    /// Split contamination detected; purge existing calibration sample and audit
    /// split causality before collecting a new held-out window.
    EmergencyPurgeAndAudit,
}

/// Explicit retraining decision telling operators whether, why, and how to retrain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetrainDecision {
    /// Whether retraining is currently required before certified bounds resume.
    pub required: bool,
    /// Retraining urgency classification.
    pub urgency: RetrainUrgency,
    /// Deterministic list of reasons driving this decision.
    pub reasons: Vec<String>,
    /// Minimum held-out calibration samples required for non-saturated `1 - α`
    /// certification (`max(policy.min_calibration_size, ceil((1 - α) / α))`).
    pub min_held_out_samples_required: u64,
    /// Additional held-out samples needed beyond the current calibration window
    /// (zero if already large enough, or full `min_held_out_samples_required`
    /// when retraining/purging replaces the old window).
    pub additional_samples_needed: u64,
    /// Target security epoch for the refreshed calibration window.
    pub target_calibration_epoch: u64,
    /// True iff existing calibration observations must be purged (stale, drifted,
    /// or split-leaked) rather than incrementally appended to.
    pub must_purge_existing_calibration: bool,
}

/// Single key/value metric row for frankentui / terminal display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftMetricRow {
    pub label: String,
    pub value: String,
    pub status: String,
}

/// Structured frankentui-compatible panel view for the conformal drift surface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftPanelView {
    pub title: String,
    pub status_badge: String,
    pub safe_mode_banner: String,
    pub metrics: Vec<ConformalDriftMetricRow>,
    pub warnings: Vec<CalibrationDriftWarning>,
    pub remediation_steps: Vec<String>,
}

/// Structured JSONL audit event per `bd-cixqu.45` logging discipline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftAuditEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
}

/// Complete, replay-deterministic Track GG.5 operator assessment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformalDriftAssessment {
    pub schema_version: String,
    pub component: String,
    pub policy_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub action: ConformalOperatorAction,
    pub safe_mode_required: bool,
    pub freshness_verdict: CalibrationGateVerdict,
    pub independence_verdict: SplitIndependenceVerdict,
    pub publish_verdict: ConformalPublishVerdict,
    pub sequential_status: CalibrationStatus,
    pub certified_bound: Option<CalibratedRegretBound>,
    pub alpha_millionths: u32,
    pub epoch_lag: u64,
    pub max_staleness_epochs: u64,
    pub calibration_size: u64,
    pub min_certifiable_size: u64,
    pub recommended_calibration_size: u64,
    pub target_coverage_millionths: i64,
    pub empirical_coverage_millionths: i64,
    pub coverage_shortfall_millionths: i64,
    pub e_value_millionths: i64,
    pub ville_threshold_millionths: i64,
    pub violation_flagged: bool,
    pub total_sequential_predictions: u64,
    pub covered_sequential_predictions: u64,
    pub retrain_decision: RetrainDecision,
    pub warnings: Vec<CalibrationDriftWarning>,
    pub panel: ConformalDriftPanelView,
    pub audit_events: Vec<ConformalDriftAuditEvent>,
    pub report_hash: ContentHash,
}

impl ConformalDriftAssessment {
    /// Render a deterministic plain-English operator summary suitable for terminal
    /// triage and `frankenctl runtime conformal-drift --summary`.
    pub fn render_summary(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "Conformal Calibration Drift Assessment [{}]",
            self.action.as_badge()
        ));
        lines.push(format!(
            "trace_id={} decision_id={} policy_id={} report_hash={}",
            self.trace_id,
            self.decision_id,
            self.policy_id,
            self.report_hash.to_hex()
        ));
        lines.push(format!("posture: {}", self.panel.safe_mode_banner));
        if let Some(bound) = self.certified_bound {
            lines.push(format!("certified_bound: {bound}"));
        } else {
            lines.push("certified_bound: NONE (safe-mode evidence-only)".to_string());
        }
        for row in &self.panel.metrics {
            lines.push(format!("  - {}: {} [{}]", row.label, row.value, row.status));
        }
        if !self.warnings.is_empty() {
            lines.push(format!("warnings ({}):", self.warnings.len()));
            for w in &self.warnings {
                lines.push(format!(
                    "  * [{}][{:?}] {} (observed={}, threshold={}) -> {}",
                    w.code, w.severity, w.summary, w.observed, w.threshold, w.operator_action
                ));
            }
        }
        lines.push(format!(
            "retrain: required={} urgency={:?} purge_existing={} min_held_out={} additional_needed={} target_epoch={}",
            self.retrain_decision.required,
            self.retrain_decision.urgency,
            self.retrain_decision.must_purge_existing_calibration,
            self.retrain_decision.min_held_out_samples_required,
            self.retrain_decision.additional_samples_needed,
            self.retrain_decision.target_calibration_epoch
        ));
        if !self.panel.remediation_steps.is_empty() {
            lines.push("remediation:".to_string());
            for (idx, step) in self.panel.remediation_steps.iter().enumerate() {
                lines.push(format!("  {}. {}", idx + 1, step));
            }
        }
        lines.join("\n")
    }
}

/// Evaluate a [`ConformalDriftSnapshot`] through all Track GG safety gates and
/// produce a fail-closed, replay-deterministic [`ConformalDriftAssessment`].
pub fn assess_conformal_drift(
    snapshot: &ConformalDriftSnapshot,
) -> Result<ConformalDriftAssessment, ConformalDriftError> {
    let alpha = Alpha::from_millionths(snapshot.alpha_millionths).map_err(|_| {
        ConformalDriftError::InvalidAlpha {
            millionths: snapshot.alpha_millionths,
        }
    })?;

    if snapshot.thresholds.max_consecutive_violations == 0 {
        return Err(ConformalDriftError::InvalidMaxConsecutiveViolations { value: 0 });
    }
    if !(1..=100).contains(&snapshot.thresholds.staleness_advisory_pct) {
        return Err(ConformalDriftError::InvalidAdvisoryPercentage {
            field: "staleness_advisory_pct".to_string(),
            value: snapshot.thresholds.staleness_advisory_pct,
        });
    }
    if !(1..=100).contains(&snapshot.thresholds.e_value_advisory_pct) {
        return Err(ConformalDriftError::InvalidAdvisoryPercentage {
            field: "e_value_advisory_pct".to_string(),
            value: snapshot.thresholds.e_value_advisory_pct,
        });
    }

    let ville_threshold_millionths = match snapshot.thresholds.ville_e_value_threshold_millionths {
        Some(custom) => {
            if custom <= MILLION_I64 {
                return Err(ConformalDriftError::InvalidVilleThreshold {
                    threshold_millionths: custom,
                });
            }
            custom
        }
        None => default_ville_threshold_millionths(alpha),
    };

    // 1. Track GG.1/GG.2 split-conformal freshness & adequacy gate.
    let calibration_set =
        CalibrationSet::from_scores(snapshot.calibration_scores_millionths.iter().copied());
    let calibrator = ConformalCalibrator::new(calibration_set, alpha);
    let freshness_policy = CalibrationFreshnessPolicy::new(
        snapshot.max_staleness_epochs,
        snapshot.min_calibration_size,
    );
    let freshness_verdict = calibrator.gate(
        SecurityEpoch::from_raw(snapshot.calibration_epoch),
        SecurityEpoch::from_raw(snapshot.decision_epoch),
        &freshness_policy,
    );

    // 2. Track GG.4 split-independence gate.
    let provenance = SplitProvenance::from_digests(
        snapshot.calibration_digests.iter().copied(),
        snapshot.test_digests.iter().copied(),
    );
    let independence_verdict = verify_split_independence(&provenance);
    let publish_verdict = gate_publish(&calibrator, &provenance);

    // 3. Track GG.3 / CEI-E.1 anytime-valid sequential coverage & Ville e-process.
    let min_seq_obs = snapshot
        .thresholds
        .min_sequential_observations
        .unwrap_or(snapshot.min_calibration_size);
    let seq_config = ConformalConfig {
        alpha_millionths: alpha.millionths() as i64,
        min_calibration_observations: min_seq_obs,
        max_consecutive_violations: snapshot.thresholds.max_consecutive_violations,
    };
    let mut seq_calibrator = SequentialConformalCalibrator::new(seq_config);
    for obs in &snapshot.sequential_observations {
        seq_calibrator.record(SecurityEpoch::from_raw(obs.epoch), obs.covered);
    }
    let sequential_status = seq_calibrator.calibration_status();
    let empirical_coverage_millionths = seq_calibrator.coverage_millionths();
    let target_coverage_millionths = alpha.coverage_millionths() as i64;
    let coverage_shortfall_millionths =
        (target_coverage_millionths - empirical_coverage_millionths).max(0);
    let e_value_millionths = seq_calibrator.e_value_millionths();
    let violation_flagged = seq_calibrator.violation_flagged();
    let total_sequential_predictions = seq_calibrator.total_predictions();
    let covered_sequential_predictions = seq_calibrator.covered_predictions();

    let epoch_lag = snapshot
        .decision_epoch
        .saturating_sub(snapshot.calibration_epoch);
    let calibration_size = calibrator.calibration().len() as u64;
    let min_certifiable_size = min_certifiable_sample_size(alpha);
    let recommended_calibration_size = snapshot.min_calibration_size.max(min_certifiable_size);

    let mut warnings = Vec::new();
    let mut audit_events = Vec::new();
    let mut retrain_reasons = Vec::new();
    let mut remediation_steps = Vec::new();

    let mut has_split_leakage = false;
    let mut has_drift_or_stale = false;
    let mut has_warmup_or_insufficient = false;

    // Evaluate GG.4 split independence first (highest severity).
    match &independence_verdict {
        SplitIndependenceVerdict::RefusedDependentSplit {
            overlap,
            calibration_size: cal_n,
            test_size: test_n,
            ..
        } => {
            has_split_leakage = true;
            retrain_reasons.push(format!(
                "split_leakage: {overlap} digest(s) overlap between calibration (n={cal_n}) and test (n={test_n})"
            ));
            warnings.push(CalibrationDriftWarning {
                code: WARN_SPLIT_LEAKAGE.to_string(),
                severity: ConformalDriftWarningSeverity::Critical,
                summary: "Calibration and test splits share identical observation digests (data leakage invalidates 1-alpha coverage)".to_string(),
                observed: format!("overlap={overlap} (cal_n={cal_n}, test_n={test_n})"),
                threshold: "overlap=0 (strictly disjoint held-out split)".to_string(),
                operator_action: "Halt certified bounds immediately, purge the contaminated calibration window, fix the causal split boundary, and collect a disjoint held-out sample.".to_string(),
            });
            remediation_steps.push(format!(
                "Audit split provenance and remove {overlap} leaking digest(s) from the calibration set."
            ));
            remediation_steps.push(format!(
                "Purge contaminated calibration scores and collect >= {recommended_calibration_size} strictly held-out observations at epoch {}.",
                snapshot.decision_epoch
            ));
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "split_independence_gate".to_string(),
                outcome: "refused_dependent_split".to_string(),
                error_code: Some(WARN_SPLIT_LEAKAGE.to_string()),
            });
        }
        SplitIndependenceVerdict::RefusedEmptyCalibration => {
            has_warmup_or_insufficient = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_WARMUP_OR_SATURATED.to_string(),
                severity: ConformalDriftWarningSeverity::Warning,
                summary: "Calibration digest provenance is empty; cannot verify held-out split independence".to_string(),
                observed: "calibration_digests=0".to_string(),
                threshold: format!("calibration_digests>={recommended_calibration_size}"),
                operator_action: "Keep guardplane in safe-mode evidence-only until held-out calibration digests are recorded.".to_string(),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "split_independence_gate".to_string(),
                outcome: "refused_empty_calibration".to_string(),
                error_code: Some(WARN_WARMUP_OR_SATURATED.to_string()),
            });
        }
        SplitIndependenceVerdict::RefusedEmptyTest => {
            has_warmup_or_insufficient = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_WARMUP_OR_SATURATED.to_string(),
                severity: ConformalDriftWarningSeverity::Warning,
                summary: "Test digest provenance is empty; no held-out decision digest to certify".to_string(),
                observed: "test_digests=0".to_string(),
                threshold: "test_digests>=1".to_string(),
                operator_action: "Attach the held-out test decision digest(s) before publishing a conformal claim.".to_string(),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "split_independence_gate".to_string(),
                outcome: "refused_empty_test".to_string(),
                error_code: Some(WARN_WARMUP_OR_SATURATED.to_string()),
            });
        }
        SplitIndependenceVerdict::IndependentHeldOut { .. } => {
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "split_independence_gate".to_string(),
                outcome: "independent_held_out".to_string(),
                error_code: None,
            });
        }
    }

    // Evaluate GG.2 freshness & adequacy gate.
    match freshness_verdict {
        CalibrationGateVerdict::RefusedStale {
            calibration_epoch,
            decision_epoch,
            lag,
            max_staleness_epochs,
        } => {
            has_drift_or_stale = true;
            retrain_reasons.push(format!(
                "stale_calibration: epoch_lag={lag} > max_staleness_epochs={max_staleness_epochs} (cal={calibration_epoch}, dec={decision_epoch})"
            ));
            warnings.push(CalibrationDriftWarning {
                code: WARN_STALE_CALIBRATION.to_string(),
                severity: ConformalDriftWarningSeverity::Critical,
                summary: "Calibration freshness window expired; exchangeability across epochs can no longer be assumed".to_string(),
                observed: format!("lag={lag} epochs (cal={calibration_epoch}, dec={decision_epoch})"),
                threshold: format!("lag<={max_staleness_epochs} epochs"),
                operator_action: format!(
                    "Hold safe-mode evidence-only and retrain on >= {recommended_calibration_size} fresh held-out observations at epoch {decision_epoch}."
                ),
            });
            remediation_steps.push(format!(
                "Discard stale calibration window from epoch {calibration_epoch} and collect >= {recommended_calibration_size} fresh held-out observations at epoch {decision_epoch}."
            ));
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "freshness_gate".to_string(),
                outcome: "refused_stale".to_string(),
                error_code: Some(WARN_STALE_CALIBRATION.to_string()),
            });
        }
        CalibrationGateVerdict::RefusedInsufficientSample {
            calibration_size: n,
            min_required,
        } => {
            has_warmup_or_insufficient = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_WARMUP_OR_SATURATED.to_string(),
                severity: ConformalDriftWarningSeverity::Warning,
                summary: "Calibration sample below policy minimum; warm-up still in progress"
                    .to_string(),
                observed: format!("n={n}"),
                threshold: format!("n>={min_required} (non-saturated min={min_certifiable_size})"),
                operator_action: format!(
                    "Do not discard warm-up data; hold safe-mode and accumulate {} more held-out calibration observation(s).",
                    recommended_calibration_size.saturating_sub(n)
                ),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "freshness_gate".to_string(),
                outcome: "refused_insufficient_sample".to_string(),
                error_code: Some(WARN_WARMUP_OR_SATURATED.to_string()),
            });
        }
        CalibrationGateVerdict::RefusedUncertifiable {
            calibration_size: n,
            quantile_rank,
        } => {
            has_warmup_or_insufficient = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_WARMUP_OR_SATURATED.to_string(),
                severity: ConformalDriftWarningSeverity::Warning,
                summary: "Split-conformal order-statistic bound is saturated (k > n); sample cannot certify 1-alpha coverage".to_string(),
                observed: format!("n={n}, quantile_rank={quantile_rank}"),
                threshold: format!("n>={min_certifiable_size} for alpha={}/1e6", alpha.millionths()),
                operator_action: format!(
                    "Hold safe-mode evidence-only and accumulate {} more held-out calibration observation(s) so ceil((n+1)(1-alpha)) <= n.",
                    min_certifiable_size.saturating_sub(n)
                ),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "freshness_gate".to_string(),
                outcome: "refused_uncertifiable".to_string(),
                error_code: Some(WARN_WARMUP_OR_SATURATED.to_string()),
            });
        }
        CalibrationGateVerdict::Certified { .. } => {
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "freshness_gate".to_string(),
                outcome: "certified".to_string(),
                error_code: None,
            });
        }
    }

    // Evaluate GG.3 / CEI-E.1 anytime-valid Ville e-value, consecutive streak, and empirical coverage.
    let ville_crossed = e_value_millionths >= ville_threshold_millionths;
    if ville_crossed {
        has_drift_or_stale = true;
        retrain_reasons.push(format!(
            "ville_e_value_crossed: e_value={e_value_millionths}/1e6 >= threshold={ville_threshold_millionths}/1e6"
        ));
        warnings.push(CalibrationDriftWarning {
            code: WARN_VILLE_E_VALUE_CROSSED.to_string(),
            severity: ConformalDriftWarningSeverity::Critical,
            summary: "Anytime-valid e-process crossed Ville stopping threshold, rejecting the exchangeability/coverage null hypothesis".to_string(),
            observed: format!("e_value={e_value_millionths}/1e6"),
            threshold: format!("e_value<{ville_threshold_millionths}/1e6 (1/alpha)"),
            operator_action: "Hold safe-mode evidence-only, reset the sequential e-process, and retrain calibration on fresh post-shift held-out data.".to_string(),
        });
        remediation_steps.push(format!(
            "Distribution shift detected by Ville e-process ({e_value_millionths}/1e6 >= {ville_threshold_millionths}/1e6): reset calibrator and retrain on fresh post-shift held-out data."
        ));
    }

    if violation_flagged {
        has_drift_or_stale = true;
        retrain_reasons.push(format!(
            "consecutive_violations: reached max_consecutive_violations={}",
            snapshot.thresholds.max_consecutive_violations
        ));
        warnings.push(CalibrationDriftWarning {
            code: WARN_CONSECUTIVE_VIOLATIONS.to_string(),
            severity: ConformalDriftWarningSeverity::Critical,
            summary: "Consecutive miscoverage streak reached configured violation limit".to_string(),
            observed: format!(
                "violation_flagged=true (total={}, covered={})",
                total_sequential_predictions, covered_sequential_predictions
            ),
            threshold: format!(
                "consecutive_violations<{}",
                snapshot.thresholds.max_consecutive_violations
            ),
            operator_action: "Inspect recent workload/regime shift, keep safe-mode active, and retrain calibration window.".to_string(),
        });
    }

    match sequential_status {
        CalibrationStatus::OutOfTolerance => {
            has_drift_or_stale = true;
            retrain_reasons.push(format!(
                "coverage_below_target: empirical={empirical_coverage_millionths}/1e6 < target={target_coverage_millionths}/1e6 (shortfall={coverage_shortfall_millionths}/1e6)"
            ));
            warnings.push(CalibrationDriftWarning {
                code: WARN_COVERAGE_BELOW_TARGET.to_string(),
                severity: ConformalDriftWarningSeverity::Critical,
                summary: "Measured online empirical coverage fell below the promised 1-alpha target".to_string(),
                observed: format!(
                    "coverage={empirical_coverage_millionths}/1e6 ({covered_sequential_predictions}/{total_sequential_predictions})"
                ),
                threshold: format!("coverage>={target_coverage_millionths}/1e6"),
                operator_action: "Keep guardplane in safe-mode evidence-only and retrain the calibration window with fresh held-out observations.".to_string(),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "sequential_coverage_monitor".to_string(),
                outcome: "out_of_tolerance".to_string(),
                error_code: Some(WARN_COVERAGE_BELOW_TARGET.to_string()),
            });
        }
        CalibrationStatus::InsufficientData => {
            has_warmup_or_insufficient = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_WARMUP_OR_SATURATED.to_string(),
                severity: ConformalDriftWarningSeverity::Warning,
                summary: "Sequential coverage monitor is still in warm-up (CEI-E.1 fail-closed)"
                    .to_string(),
                observed: format!("sequential_predictions={total_sequential_predictions}"),
                threshold: format!("sequential_predictions>={min_seq_obs}"),
                operator_action: format!(
                    "Hold safe-mode evidence-only until {} more online coverage observation(s) are recorded (or pass min_sequential_observations=0 for static split-only audit).",
                    min_seq_obs.saturating_sub(total_sequential_predictions)
                ),
            });
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "sequential_coverage_monitor".to_string(),
                outcome: "insufficient_data".to_string(),
                error_code: Some(WARN_WARMUP_OR_SATURATED.to_string()),
            });
        }
        CalibrationStatus::Calibrated => {
            audit_events.push(ConformalDriftAuditEvent {
                trace_id: snapshot.trace_id.clone(),
                decision_id: snapshot.decision_id.clone(),
                policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
                component: CONFORMAL_DRIFT_COMPONENT.to_string(),
                event: "sequential_coverage_monitor".to_string(),
                outcome: if ville_crossed || violation_flagged {
                    "drift_flagged".to_string()
                } else {
                    "calibrated".to_string()
                },
                error_code: if ville_crossed {
                    Some(WARN_VILLE_E_VALUE_CROSSED.to_string())
                } else if violation_flagged {
                    Some(WARN_CONSECUTIVE_VIOLATIONS.to_string())
                } else {
                    None
                },
            });
        }
    }

    // Determine fail-closed operator action using strict priority order.
    let action = if has_split_leakage {
        ConformalOperatorAction::QuarantineSplitLeakage
    } else if has_drift_or_stale {
        ConformalOperatorAction::RetrainCalibration
    } else if has_warmup_or_insufficient
        || freshness_verdict.is_refused()
        || publish_verdict.is_refused()
    {
        ConformalOperatorAction::HoldWarmupSafeMode
    } else {
        ConformalOperatorAction::ContinueCertified
    };

    // Proactive advisory watermarks when still certified.
    let mut proactive_scheduled = false;
    if action == ConformalOperatorAction::ContinueCertified {
        if snapshot.max_staleness_epochs > 0
            && (epoch_lag as u128) * 100
                >= (snapshot.thresholds.staleness_advisory_pct as u128)
                    * (snapshot.max_staleness_epochs as u128)
        {
            proactive_scheduled = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_APPROACHING_DRIFT_WATERMARK.to_string(),
                severity: ConformalDriftWarningSeverity::Info,
                summary: "Calibration freshness window is approaching expiration watermark"
                    .to_string(),
                observed: format!("lag={epoch_lag}/{} epochs", snapshot.max_staleness_epochs),
                threshold: format!(
                    "advisory>={}% of max_staleness_epochs",
                    snapshot.thresholds.staleness_advisory_pct
                ),
                operator_action: format!(
                    "Schedule proactive held-out recalibration (>= {recommended_calibration_size} observations) before epoch {}.",
                    snapshot
                        .calibration_epoch
                        .saturating_add(snapshot.max_staleness_epochs)
                ),
            });
            remediation_steps.push(format!(
                "Schedule proactive recalibration before epoch {} ({} epoch(s) remaining).",
                snapshot
                    .calibration_epoch
                    .saturating_add(snapshot.max_staleness_epochs),
                snapshot.max_staleness_epochs.saturating_sub(epoch_lag)
            ));
        }

        if e_value_millionths > MILLION_I64
            && (e_value_millionths as i128) * 100
                >= (snapshot.thresholds.e_value_advisory_pct as i128)
                    * (ville_threshold_millionths as i128)
        {
            proactive_scheduled = true;
            warnings.push(CalibrationDriftWarning {
                code: WARN_APPROACHING_DRIFT_WATERMARK.to_string(),
                severity: ConformalDriftWarningSeverity::Info,
                summary: "Anytime-valid e-value crossed proactive advisory watermark".to_string(),
                observed: format!("e_value={e_value_millionths}/1e6"),
                threshold: format!(
                    "advisory>={}% of ville_threshold={ville_threshold_millionths}/1e6",
                    snapshot.thresholds.e_value_advisory_pct
                ),
                operator_action: "Monitor upcoming decisions closely and stage a fresh held-out calibration sample in case shift accelerates.".to_string(),
            });
            remediation_steps.push(
                "Stage a fresh held-out calibration window while coverage still meets target."
                    .to_string(),
            );
        }
    }

    let safe_mode_required = !action.allows_certified_publish();
    let certified_bound = if action.allows_certified_publish() {
        publish_verdict
            .bound()
            .or_else(|| freshness_verdict.bound())
    } else {
        None
    };

    let retrain_decision = match action {
        ConformalOperatorAction::QuarantineSplitLeakage => RetrainDecision {
            required: true,
            urgency: RetrainUrgency::EmergencyPurgeAndAudit,
            reasons: retrain_reasons,
            min_held_out_samples_required: recommended_calibration_size,
            additional_samples_needed: recommended_calibration_size,
            target_calibration_epoch: snapshot.decision_epoch,
            must_purge_existing_calibration: true,
        },
        ConformalOperatorAction::RetrainCalibration => RetrainDecision {
            required: true,
            urgency: RetrainUrgency::Immediate,
            reasons: retrain_reasons,
            min_held_out_samples_required: recommended_calibration_size,
            additional_samples_needed: recommended_calibration_size,
            target_calibration_epoch: snapshot.decision_epoch,
            must_purge_existing_calibration: true,
        },
        ConformalOperatorAction::HoldWarmupSafeMode => {
            let needed = recommended_calibration_size.saturating_sub(calibration_size);
            if needed > 0 {
                remediation_steps.push(format!(
                    "Keep safe-mode evidence-only active and accumulate {needed} additional held-out calibration sample(s) (do not purge valid warm-up observations)."
                ));
            } else {
                remediation_steps.push(
                    "Keep safe-mode evidence-only active until missing provenance or sequential warm-up observations are recorded."
                        .to_string(),
                );
            }
            RetrainDecision {
                required: false,
                urgency: RetrainUrgency::None,
                reasons: vec!["warmup_or_missing_provenance: accumulate held-out observations without purging".to_string()],
                min_held_out_samples_required: recommended_calibration_size,
                additional_samples_needed: needed,
                target_calibration_epoch: snapshot.calibration_epoch,
                must_purge_existing_calibration: false,
            }
        }
        ConformalOperatorAction::ContinueCertified => RetrainDecision {
            required: false,
            urgency: if proactive_scheduled {
                RetrainUrgency::Scheduled
            } else {
                RetrainUrgency::None
            },
            reasons: if proactive_scheduled {
                vec!["approaching_watermark: schedule proactive held-out refresh".to_string()]
            } else {
                Vec::new()
            },
            min_held_out_samples_required: recommended_calibration_size,
            additional_samples_needed: 0,
            target_calibration_epoch: snapshot.decision_epoch,
            must_purge_existing_calibration: false,
        },
    };

    if remediation_steps.is_empty() {
        remediation_steps.push(
            "All Track GG gates certified; continue publishing calibrated regret bounds."
                .to_string(),
        );
    }

    let safe_mode_banner = if safe_mode_required {
        format!(
            "SAFE-MODE EVIDENCE-ONLY REQUIRED ({}) — do not publish confidence-bounded claim",
            action.as_badge()
        )
    } else {
        "CERTIFIED — confidence-bounded conformal claim authorized".to_string()
    };

    let metrics = vec![
        ConformalDriftMetricRow {
            label: "Freshness Lag".to_string(),
            value: format!(
                "{epoch_lag} / {} epochs (cal={}, dec={})",
                snapshot.max_staleness_epochs, snapshot.calibration_epoch, snapshot.decision_epoch
            ),
            status: if freshness_verdict.is_certified() {
                "OK".to_string()
            } else {
                "REFUSED".to_string()
            },
        },
        ConformalDriftMetricRow {
            label: "Split Independence".to_string(),
            value: format!("{independence_verdict}"),
            status: if independence_verdict.is_independent() {
                "DISJOINT".to_string()
            } else {
                "REFUSED".to_string()
            },
        },
        ConformalDriftMetricRow {
            label: "Calibration Sample".to_string(),
            value: format!(
                "n={calibration_size} (policy_min={}, certifiable_min={min_certifiable_size})",
                snapshot.min_calibration_size
            ),
            status: if calibration_size >= recommended_calibration_size {
                "ADEQUATE".to_string()
            } else {
                "WARMUP".to_string()
            },
        },
        ConformalDriftMetricRow {
            label: "Empirical Coverage".to_string(),
            value: format!(
                "{empirical_coverage_millionths}/1e6 vs target {target_coverage_millionths}/1e6 ({covered_sequential_predictions}/{total_sequential_predictions})"
            ),
            status: match sequential_status {
                CalibrationStatus::Calibrated => "CALIBRATED".to_string(),
                CalibrationStatus::InsufficientData => "WARMUP".to_string(),
                CalibrationStatus::OutOfTolerance => "DRIFT".to_string(),
            },
        },
        ConformalDriftMetricRow {
            label: "Ville E-Value".to_string(),
            value: format!(
                "{e_value_millionths}/1e6 vs threshold {ville_threshold_millionths}/1e6"
            ),
            status: if ville_crossed {
                "STOPPED".to_string()
            } else {
                "WITHIN_BUDGET".to_string()
            },
        },
    ];

    let panel = ConformalDriftPanelView {
        title: "Track GG Conformal Calibration Drift Monitor".to_string(),
        status_badge: action.as_badge().to_string(),
        safe_mode_banner,
        metrics,
        warnings: warnings.clone(),
        remediation_steps,
    };

    audit_events.push(ConformalDriftAuditEvent {
        trace_id: snapshot.trace_id.clone(),
        decision_id: snapshot.decision_id.clone(),
        policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
        component: CONFORMAL_DRIFT_COMPONENT.to_string(),
        event: "operator_assessment_completed".to_string(),
        outcome: action.as_badge().to_ascii_lowercase(),
        error_code: warnings.first().map(|w| w.code.clone()),
    });

    let mut assessment = ConformalDriftAssessment {
        schema_version: CONFORMAL_DRIFT_SCHEMA_VERSION.to_string(),
        component: CONFORMAL_DRIFT_COMPONENT.to_string(),
        policy_id: CONFORMAL_DRIFT_POLICY_ID.to_string(),
        trace_id: snapshot.trace_id.clone(),
        decision_id: snapshot.decision_id.clone(),
        action,
        safe_mode_required,
        freshness_verdict,
        independence_verdict,
        publish_verdict,
        sequential_status,
        certified_bound,
        alpha_millionths: alpha.millionths(),
        epoch_lag,
        max_staleness_epochs: snapshot.max_staleness_epochs,
        calibration_size,
        min_certifiable_size,
        recommended_calibration_size,
        target_coverage_millionths,
        empirical_coverage_millionths,
        coverage_shortfall_millionths,
        e_value_millionths,
        ville_threshold_millionths,
        violation_flagged,
        total_sequential_predictions,
        covered_sequential_predictions,
        retrain_decision,
        warnings,
        panel,
        audit_events,
        report_hash: ContentHash::from_bytes([0u8; 32]),
    };

    let canonical_bytes = serde_json::to_vec(&assessment)
        .expect("conformal drift assessment serialization is infallible");
    assessment.report_hash = ContentHash::compute(&canonical_bytes);
    Ok(assessment)
}

/// Input bundle for [`verify_track_gg_invariants`], shared between the
/// libFuzzer target (`bd-cixqu.33.3`) and the crate's regression test suite.
#[derive(Debug, Clone, Copy)]
pub struct TrackGgInvariantInput<'a> {
    pub alpha_millionths: u32,
    pub calibration_scores: &'a [i64],
    pub probe_scores: &'a [i64],
    pub calibration_epoch: u64,
    pub decision_epoch: u64,
    pub max_staleness_epochs: u64,
    pub min_calibration_size: u64,
    pub cal_digest_seeds: &'a [u8],
    pub test_digest_seeds: &'a [u8],
    pub sequential_events: &'a [bool],
}

/// Deterministic Track GG invariant verifier shared between the libFuzzer target
/// (`crates/franken-engine/fuzz/fuzz_targets/conformal_calibration.rs`, GG.3)
/// and the crate's regression test suite.
///
/// Exercises:
/// - `conformal_calibration::{Alpha, CalibrationSet, ConformalCalibrator, CalibrationFreshnessPolicy}`
/// - `conformal_split_independence::{SplitProvenance, verify_split_independence, gate_publish}`
/// - `conformal_calibration_operator::assess_conformal_drift`
///
/// Asserts exact order-statistic bounds, p-value monotonicity and exactness,
/// saturation threshold equivalence with [`min_certifiable_sample_size`],
/// staleness/independence refusal dominance, fail-closed safe-mode invariants,
/// and bit-exact determinism across repeated calls and serde round-trips.
pub fn verify_track_gg_invariants(input: &TrackGgInvariantInput<'_>) {
    let TrackGgInvariantInput {
        alpha_millionths,
        calibration_scores,
        probe_scores,
        calibration_epoch,
        decision_epoch,
        max_staleness_epochs,
        min_calibration_size,
        cal_digest_seeds,
        test_digest_seeds,
        sequential_events,
    } = *input;
    let alpha = Alpha::from_millionths(alpha_millionths)
        .expect("caller must normalize alpha into (0, 1_000_000)");

    // 1. CalibrationSet sorted invariant + incremental observe equivalence.
    let from_batch = CalibrationSet::from_scores(calibration_scores.iter().copied());
    let mut incremental = CalibrationSet::new();
    for &score in calibration_scores {
        incremental.observe(score);
    }
    assert_eq!(from_batch, incremental);
    assert!(from_batch.scores().windows(2).all(|w| w[0] <= w[1]));

    // 2. Regret bound saturation matches exact min_certifiable_sample_size formula.
    let calibrator = ConformalCalibrator::new(from_batch, alpha);
    let bound = calibrator.regret_bound();
    let min_n = min_certifiable_sample_size(alpha);
    let n = calibration_scores.len() as u64;
    assert_eq!(bound.calibration_size, n);
    assert_eq!(bound.coverage_millionths, alpha.coverage_millionths());
    assert_eq!(bound.saturated, n < min_n);
    if bound.saturated {
        assert_eq!(bound.bound_millionths, i64::MAX);
    } else {
        assert!(bound.quantile_rank >= 1 && bound.quantile_rank <= n);
        assert_eq!(
            bound.bound_millionths,
            calibrator.calibration().scores()[(bound.quantile_rank - 1) as usize]
        );
    }

    // 3. Conformal p-value monotonicity and prediction-set equivalence.
    if calibration_scores.is_empty() {
        assert_eq!(calibrator.p_value(0), Err(ConformalError::EmptyCalibration));
        assert!(!calibrator.in_prediction_set(0));
    } else {
        let mut sorted_probes: Vec<i64> = probe_scores.to_vec();
        sorted_probes.sort_unstable();
        let mut prev_num: Option<u64> = None;
        for score in sorted_probes {
            let p = calibrator.p_value(score).expect("non-empty calibration");
            assert_eq!(p.denominator(), n + 1);
            assert!(p.numerator() >= 1 && p.numerator() <= n + 1);
            assert!(p.as_millionths() <= 1_000_000);
            assert_eq!(calibrator.in_prediction_set(score), !p.le_alpha(alpha));
            if let Some(prev) = prev_num {
                // Larger nonconformity score => fewer or equal calibration scores >= score => p non-increasing.
                assert!(p.numerator() <= prev);
            }
            prev_num = Some(p.numerator());
        }
    }

    // 4. Freshness gate dominance & exactness.
    let policy = CalibrationFreshnessPolicy::new(max_staleness_epochs, min_calibration_size);
    let freshness = calibrator.gate(
        SecurityEpoch::from_raw(calibration_epoch),
        SecurityEpoch::from_raw(decision_epoch),
        &policy,
    );
    let lag = decision_epoch.saturating_sub(calibration_epoch);
    if lag > max_staleness_epochs {
        assert!(matches!(
            freshness,
            CalibrationGateVerdict::RefusedStale { .. }
        ));
    } else if n < min_calibration_size {
        assert!(matches!(
            freshness,
            CalibrationGateVerdict::RefusedInsufficientSample { .. }
        ));
    } else if bound.saturated {
        assert!(matches!(
            freshness,
            CalibrationGateVerdict::RefusedUncertifiable { .. }
        ));
    } else {
        assert_eq!(freshness, CalibrationGateVerdict::Certified { bound });
    }

    // 5. Split-independence gate soundness (GG.4).
    let cal_digests: Vec<ContentHash> = cal_digest_seeds
        .iter()
        .map(|&b| ContentHash::from_bytes([b; 32]))
        .collect();
    let test_digests: Vec<ContentHash> = test_digest_seeds
        .iter()
        .map(|&b| ContentHash::from_bytes([b; 32]))
        .collect();
    let provenance =
        SplitProvenance::from_digests(cal_digests.iter().copied(), test_digests.iter().copied());
    let ind = verify_split_independence(&provenance);
    let pub_verdict = gate_publish(&calibrator, &provenance);
    let cal_set: BTreeSet<u8> = cal_digest_seeds.iter().copied().collect();
    let test_set: BTreeSet<u8> = test_digest_seeds.iter().copied().collect();
    let expected_overlap = cal_set.intersection(&test_set).count() as u64;
    if cal_set.is_empty() {
        assert_eq!(ind, SplitIndependenceVerdict::RefusedEmptyCalibration);
        assert!(pub_verdict.is_refused());
    } else if test_set.is_empty() {
        assert_eq!(ind, SplitIndependenceVerdict::RefusedEmptyTest);
        assert!(pub_verdict.is_refused());
    } else if expected_overlap > 0 {
        assert_eq!(ind.overlap(), expected_overlap);
        assert!(pub_verdict.is_refused());
    } else {
        assert!(ind.is_independent());
        assert_eq!(pub_verdict.is_published(), !bound.saturated);
    }

    // 6. Operator surface (GG.5) fail-closed soundness + replay determinism + serde roundtrip.
    let snapshot = ConformalDriftSnapshot {
        trace_id: "fuzz-trace".to_string(),
        decision_id: "fuzz-decision".to_string(),
        alpha_millionths,
        calibration_epoch,
        decision_epoch,
        max_staleness_epochs,
        min_calibration_size,
        calibration_scores_millionths: calibration_scores.to_vec(),
        calibration_digests: cal_digests,
        test_digests,
        sequential_observations: sequential_events
            .iter()
            .enumerate()
            .map(|(i, &covered)| SequentialObservation {
                epoch: calibration_epoch.saturating_add(i as u64),
                covered,
            })
            .collect(),
        thresholds: ConformalDriftThresholds::default(),
    };

    let assessment = assess_conformal_drift(&snapshot).expect("normalized snapshot is valid");
    let assessment_replay =
        assess_conformal_drift(&snapshot).expect("deterministic replay must succeed");
    assert_eq!(assessment, assessment_replay);
    assert_eq!(assessment.report_hash, assessment_replay.report_hash);

    // Fail-closed core invariants:
    assert_eq!(
        assessment.safe_mode_required,
        !assessment.action.allows_certified_publish()
    );
    assert_eq!(
        assessment.certified_bound.is_some(),
        assessment.action.allows_certified_publish()
    );
    if expected_overlap > 0 && !cal_set.is_empty() && !test_set.is_empty() {
        assert_eq!(
            assessment.action,
            ConformalOperatorAction::QuarantineSplitLeakage
        );
        assert!(assessment.retrain_decision.must_purge_existing_calibration);
    } else if lag > max_staleness_epochs {
        assert_eq!(
            assessment.action,
            ConformalOperatorAction::RetrainCalibration
        );
        assert!(assessment.retrain_decision.required);
    }
    if assessment.action == ConformalOperatorAction::ContinueCertified {
        assert!(assessment.freshness_verdict.is_certified());
        assert!(assessment.independence_verdict.is_independent());
        assert!(assessment.publish_verdict.is_published());
        assert_eq!(assessment.sequential_status, CalibrationStatus::Calibrated);
        assert!(assessment.e_value_millionths < assessment.ville_threshold_millionths);
        assert!(!assessment.violation_flagged);
        assert_eq!(assessment.action.exit_code(), 0);
    } else {
        assert_eq!(assessment.action.exit_code(), 2);
    }

    // Serde JSON round-trip preserves exact equality.
    let encoded = serde_json::to_vec(&assessment).expect("assessment serializes");
    let decoded: ConformalDriftAssessment =
        serde_json::from_slice(&encoded).expect("assessment deserializes");
    assert_eq!(decoded, assessment);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(seed: u8) -> ContentHash {
        ContentHash::from_bytes([seed; 32])
    }

    fn healthy_snapshot() -> ConformalDriftSnapshot {
        // n=25 scores, alpha=0.05 (min certifiable n=19), fresh lag=2 <= 10,
        // strictly disjoint digests, 25/25 covered sequential observations.
        ConformalDriftSnapshot {
            trace_id: "trace-gg5-healthy".to_string(),
            decision_id: "dec-gg5-healthy".to_string(),
            alpha_millionths: 50_000,
            calibration_epoch: 10,
            decision_epoch: 12,
            max_staleness_epochs: 10,
            min_calibration_size: 20,
            calibration_scores_millionths: (1..=25).map(|x| x * 10_000).collect(),
            calibration_digests: (1..=25).map(digest).collect(),
            test_digests: vec![digest(200)],
            sequential_observations: (0..25)
                .map(|i| SequentialObservation {
                    epoch: 10 + (i % 3),
                    covered: true,
                })
                .collect(),
            thresholds: ConformalDriftThresholds::default(),
        }
    }

    #[test]
    fn min_certifiable_sample_size_matches_exact_quantile_boundary() {
        for (alpha_m, expected_min) in [
            (50_000, 19),
            (100_000, 9),
            (10_000, 99),
            (500_000, 1),
            (999_999, 1),
        ] {
            let alpha = Alpha::from_millionths(alpha_m).unwrap();
            assert_eq!(min_certifiable_sample_size(alpha), expected_min);
            // n = expected_min is NOT saturated; n = expected_min - 1 IS saturated.
            let ok_cal = ConformalCalibrator::from_scores(0..expected_min as i64, alpha);
            assert!(!ok_cal.regret_bound().saturated);
            let sat_cal =
                ConformalCalibrator::from_scores(0..(expected_min.saturating_sub(1)) as i64, alpha);
            assert!(sat_cal.regret_bound().saturated);
        }
    }

    #[test]
    fn default_ville_threshold_matches_exact_inverse_alpha() {
        assert_eq!(
            default_ville_threshold_millionths(Alpha::FIVE_PERCENT),
            20_000_000
        );
        assert_eq!(
            default_ville_threshold_millionths(Alpha::TEN_PERCENT),
            10_000_000
        );
        // Very small alpha caps cleanly at MAX_E_VALUE_MILLIONTHS without overflow.
        let tiny = Alpha::from_millionths(1).unwrap();
        assert_eq!(
            default_ville_threshold_millionths(tiny),
            MAX_E_VALUE_MILLIONTHS
        );
    }

    #[test]
    fn healthy_snapshot_certifies_and_allows_publish() {
        let snap = healthy_snapshot();
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(report.action, ConformalOperatorAction::ContinueCertified);
        assert_eq!(report.action.exit_code(), 0);
        assert!(!report.safe_mode_required);
        assert!(report.certified_bound.is_some());
        assert!(!report.retrain_decision.required);
        assert_eq!(report.retrain_decision.urgency, RetrainUrgency::None);
        assert!(report.warnings.is_empty());
        assert!(report.render_summary().contains("CONTINUE_CERTIFIED"));
    }

    #[test]
    fn stale_calibration_triggers_retrain_and_safe_mode() {
        let mut snap = healthy_snapshot();
        snap.decision_epoch = 25; // lag=15 > max_staleness=10
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(report.action, ConformalOperatorAction::RetrainCalibration);
        assert_eq!(report.action.exit_code(), 2);
        assert!(report.safe_mode_required);
        assert!(report.certified_bound.is_none());
        assert!(report.retrain_decision.required);
        assert_eq!(report.retrain_decision.urgency, RetrainUrgency::Immediate);
        assert!(report.retrain_decision.must_purge_existing_calibration);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code == WARN_STALE_CALIBRATION)
        );
    }

    #[test]
    fn split_leakage_dominates_stale_and_triggers_quarantine() {
        let mut snap = healthy_snapshot();
        snap.decision_epoch = 50; // also stale
        snap.test_digests = vec![digest(7)]; // overlaps calibration digest(7)
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(
            report.action,
            ConformalOperatorAction::QuarantineSplitLeakage
        );
        assert_eq!(
            report.retrain_decision.urgency,
            RetrainUrgency::EmergencyPurgeAndAudit
        );
        assert!(report.retrain_decision.must_purge_existing_calibration);
        assert!(report.warnings.iter().any(|w| w.code == WARN_SPLIT_LEAKAGE));
        assert!(report.certified_bound.is_none());
    }

    #[test]
    fn ville_e_value_crossing_triggers_retrain_even_when_fresh() {
        let mut snap = healthy_snapshot();
        // At alpha=0.05, each miscoverage multiplies e-value by (0.95/0.05) = 19.0.
        // Two misses give e-value = 361.0 >= 20.0 (Ville threshold).
        // Keep 23/25 = 92% < 95% -> triggers BOTH Ville crossing & OutOfTolerance.
        snap.sequential_observations[23].covered = false;
        snap.sequential_observations[24].covered = false;
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(report.action, ConformalOperatorAction::RetrainCalibration);
        assert!(report.e_value_millionths >= report.ville_threshold_millionths);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code == WARN_VILLE_E_VALUE_CROSSED)
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code == WARN_COVERAGE_BELOW_TARGET)
        );
        assert!(report.retrain_decision.required);
    }

    #[test]
    fn warmup_holds_safe_mode_without_forcing_retrain_purge() {
        let mut snap = healthy_snapshot();
        snap.calibration_scores_millionths.truncate(10);
        snap.calibration_digests.truncate(10);
        snap.sequential_observations.truncate(10);
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(report.action, ConformalOperatorAction::HoldWarmupSafeMode);
        assert_eq!(report.action.exit_code(), 2);
        assert!(report.safe_mode_required);
        assert!(!report.retrain_decision.required);
        assert!(!report.retrain_decision.must_purge_existing_calibration);
        assert_eq!(report.retrain_decision.additional_samples_needed, 10);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code == WARN_WARMUP_OR_SATURATED)
        );
    }

    #[test]
    fn approaching_staleness_emits_proactive_info_advisory_while_certified() {
        let mut snap = healthy_snapshot();
        snap.decision_epoch = 18; // lag=8 of 10 (80% >= 75% advisory)
        let report = assess_conformal_drift(&snap).unwrap();
        assert_eq!(report.action, ConformalOperatorAction::ContinueCertified);
        assert_eq!(report.retrain_decision.urgency, RetrainUrgency::Scheduled);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code == WARN_APPROACHING_DRIFT_WATERMARK
                    && w.severity == ConformalDriftWarningSeverity::Info)
        );
    }

    #[test]
    fn empty_sequential_stream_fails_closed_unless_explicitly_disabled() {
        let mut snap = healthy_snapshot();
        snap.sequential_observations.clear();
        let held = assess_conformal_drift(&snap).unwrap();
        assert_eq!(held.action, ConformalOperatorAction::HoldWarmupSafeMode);
        assert_eq!(held.sequential_status, CalibrationStatus::InsufficientData);

        snap.thresholds.min_sequential_observations = Some(0);
        let certified = assess_conformal_drift(&snap).unwrap();
        assert_eq!(certified.action, ConformalOperatorAction::ContinueCertified);
    }

    #[test]
    fn invalid_inputs_fail_closed_with_typed_errors() {
        let mut snap = healthy_snapshot();
        snap.alpha_millionths = 0;
        assert!(matches!(
            assess_conformal_drift(&snap),
            Err(ConformalDriftError::InvalidAlpha { millionths: 0 })
        ));

        let mut snap2 = healthy_snapshot();
        snap2.thresholds.ville_e_value_threshold_millionths = Some(1_000_000);
        assert!(matches!(
            assess_conformal_drift(&snap2),
            Err(ConformalDriftError::InvalidVilleThreshold { .. })
        ));

        let mut snap3 = healthy_snapshot();
        snap3.thresholds.max_consecutive_violations = 0;
        assert!(matches!(
            assess_conformal_drift(&snap3),
            Err(ConformalDriftError::InvalidMaxConsecutiveViolations { value: 0 })
        ));
    }

    #[test]
    fn verify_track_gg_invariants_handles_extreme_boundaries() {
        verify_track_gg_invariants(&TrackGgInvariantInput {
            alpha_millionths: 50_000,
            calibration_scores: &[i64::MIN, -1, 0, 0, i64::MAX],
            probe_scores: &[i64::MIN, -5, 0, 5, i64::MAX],
            calibration_epoch: 100,
            decision_epoch: 50, // clock skew: decision_epoch < calibration_epoch => lag 0
            max_staleness_epochs: 0,
            min_calibration_size: 1,
            cal_digest_seeds: &[1, 2, 3],
            test_digest_seeds: &[4, 5],
            sequential_events: &[true, false, true],
        });
    }
}
