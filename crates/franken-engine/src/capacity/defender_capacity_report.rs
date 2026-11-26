#![forbid(unsafe_code)]

//! Per-defender KL-capacity report — Track KK.3 (`bd-cixqu.37.3`).
//!
//! Quantifies current defender hardness as a measurable KL-divergence bound
//! achieved against the attack corpus, validates the achieved bound against
//! Sion (1958) minimax capacity limits and Veeravalli & Mei (2014) quickest
//! change-detection delay bounds, integrates with KK.2 capacity-saturation
//! receipts to emit saturation notifications, and renders a plain-English
//! operator hardness summary.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::capacity::saturation_detector::{
    SaturationDetector, SaturationReason, SignedCapacitySaturationReceipt, append_bool, append_str,
    append_u64,
};
use crate::capacity::{
    KlMathError, MICROLN_UNIT, PROB_MILLIONTHS, discrete_kl_divergence_microln, ln_ratio_microln,
    total_variation_millionths,
};
use crate::hash_tiers::ContentHash;
use crate::kl_rate_limited_adversary::AttackClass;
use crate::signature_preimage::VerificationKey;

pub const DEFENDER_CAPACITY_REPORT_SCHEMA_VERSION: &str =
    "franken-engine.defender-capacity-report.v1";
pub const DEFENDER_CAPACITY_LOG_SCHEMA_VERSION: &str = "franken-engine.defender-capacity-log.v1";
pub const KK3_BEAD_ID: &str = "bd-cixqu.37.3";
pub const DEFENDER_CAPACITY_COMPONENT: &str = "defender_capacity_report";

/// Overall saturation status of a defender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SaturationStatus {
    Unsaturated,
    Saturated,
    SaturatedOperatorOverridden,
}

impl SaturationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unsaturated => "unsaturated",
            Self::Saturated => "saturated",
            Self::SaturatedOperatorOverridden => "saturated_operator_overridden",
        }
    }
}

/// Operator-facing hardness classification derived from capacity utilization
/// and saturation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardnessLevel {
    /// `< 25%` of KL capacity explored; insufficient evidence of hardening.
    EarlyExploration,
    /// `25%..80%` capacity utilized; active attack discovery still underway.
    HardeningInProgress,
    /// `>= 80%` capacity utilized but not yet saturated.
    NearSaturation,
    /// Capacity saturated with verified KK.2 receipt: provably hardened within
    /// the configured KL-rate adversary model.
    InformationTheoreticallyHardened,
    /// Saturation reached but operator escape-hatch override is active.
    OperatorOverridden,
}

impl HardnessLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EarlyExploration => "early_exploration",
            Self::HardeningInProgress => "hardening_in_progress",
            Self::NearSaturation => "near_saturation",
            Self::InformationTheoreticallyHardened => "information_theoretically_hardened",
            Self::OperatorOverridden => "operator_overridden",
        }
    }
}

/// Per-attack-class KL allocation and spend breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackClassCapacityEntry {
    pub attack_class: AttackClass,
    pub allocated_microln: u64,
    pub spent_microln: u64,
    pub remaining_microln: u64,
    pub utilization_millionths: u64,
    pub class_exhausted: bool,
}

/// Theoretical validation against Sion (1958) minimax capacity bounds and
/// Veeravalli & Mei (2014) sequential quickest-change detection bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimaxBoundValidation {
    /// Sion (1958) minimax capacity ceiling (`minimax_kl_ceiling_microln`).
    pub sion_minimax_ceiling_microln: u64,
    /// True iff `0 <= achieved_kl <= sion_minimax_ceiling_microln`.
    pub achieved_within_minimax_ceiling: bool,
    /// False-alarm significance level `alpha` in millionths (`1..1_000_000`).
    pub detection_alpha_millionths: u64,
    /// `|ln(alpha)|` in microln.
    pub abs_ln_alpha_microln: u64,
    /// Veeravalli & Mei (2014) asymptotic minimum Average Detection Delay
    /// lower bound `ADD_min = floor(|ln(alpha)| / D_KL)` in samples (`None`
    /// when `D_KL == 0`, meaning indistinguishable / infinite delay).
    pub veeravalli_mei_min_add_samples: Option<u64>,
    /// Optional Pinsker inequality check (`2 * TV^2 <= KL`) when discrete
    /// attack/benign distributions were supplied.
    pub pinsker_check_passed: Option<bool>,
    pub observed_total_variation_millionths: Option<u64>,
}

/// Notification attached when KK.2 capacity saturation has been triggered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaturationNotification {
    pub receipt_id: String,
    pub receipt_content_hash: String,
    pub saturation_reason: SaturationReason,
    pub fleet_signature_verified: bool,
    pub timestamp_ns: u64,
}

/// Structured KK.3 per-defender KL-capacity report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderCapacityReport {
    pub schema_version: String,
    pub bead_id: String,
    pub defender_id: String,
    pub timestamp_ns: u64,
    pub attack_corpus_hash: String,
    pub kl_divergence_achieved_microln: u64,
    pub kl_capacity_ceiling_microln: u64,
    pub remaining_distinguishability_budget_microln: u64,
    pub saturation_threshold_microln: u64,
    /// Capacity utilization in millionths (`0..=1_000_000`).
    pub capacity_utilization_millionths: u64,
    /// Capacity utilization percentage scaled by 100 (`0..=10_000`, e.g. `8750` = `87.50%`).
    pub capacity_utilization_basis_points: u64,
    pub saturation_status: SaturationStatus,
    pub hardness_level: HardnessLevel,
    pub total_rounds_observed: u64,
    pub per_attack_class: BTreeMap<AttackClass, AttackClassCapacityEntry>,
    pub minimax_validation: MinimaxBoundValidation,
    pub saturation_notification: Option<SaturationNotification>,
    pub operator_summary: String,
    pub content_hash: String,
}

/// Structured log event emitted for every report per `bd-cixqu.45`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefenderCapacityLogEvent {
    pub schema_version: String,
    pub bead_id: String,
    pub component: String,
    pub defender_id: String,
    pub kl_divergence_achieved_microln: u64,
    pub remaining_distinguishability_budget_microln: u64,
    pub capacity_utilization_millionths: u64,
    pub saturation_status: String,
    pub hardness_level: String,
    pub minimax_valid: bool,
    pub report_content_hash: String,
}

/// Errors emitted while constructing or validating a [`DefenderCapacityReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefenderCapacityError {
    InvalidAlpha { alpha_millionths: u64 },
    ReceiptDefenderMismatch { expected: String, got: String },
    KlMath(KlMathError),
}

impl fmt::Display for DefenderCapacityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAlpha { alpha_millionths } => write!(
                f,
                "detection alpha_millionths must be in 1..1_000_000, got {alpha_millionths}"
            ),
            Self::ReceiptDefenderMismatch { expected, got } => write!(
                f,
                "signed saturation receipt defender_id `{got}` does not match detector `{expected}`"
            ),
            Self::KlMath(err) => write!(f, "KL math validation error: {err}"),
        }
    }
}

impl std::error::Error for DefenderCapacityError {}

impl From<KlMathError> for DefenderCapacityError {
    fn from(value: KlMathError) -> Self {
        Self::KlMath(value)
    }
}

impl DefenderCapacityReport {
    pub fn expected_content_hash(&self) -> String {
        let mut buf = Vec::new();
        append_str(&mut buf, &self.schema_version);
        append_str(&mut buf, &self.bead_id);
        append_str(&mut buf, &self.defender_id);
        append_u64(&mut buf, self.timestamp_ns);
        append_str(&mut buf, &self.attack_corpus_hash);
        append_u64(&mut buf, self.kl_divergence_achieved_microln);
        append_u64(&mut buf, self.kl_capacity_ceiling_microln);
        append_u64(&mut buf, self.remaining_distinguishability_budget_microln);
        append_u64(&mut buf, self.saturation_threshold_microln);
        append_u64(&mut buf, self.capacity_utilization_millionths);
        append_u64(&mut buf, self.capacity_utilization_basis_points);
        append_str(&mut buf, self.saturation_status.as_str());
        append_str(&mut buf, self.hardness_level.as_str());
        append_u64(&mut buf, self.total_rounds_observed);
        append_u64(&mut buf, self.per_attack_class.len() as u64);
        for (class, entry) in &self.per_attack_class {
            append_str(&mut buf, class.as_str());
            append_u64(&mut buf, entry.allocated_microln);
            append_u64(&mut buf, entry.spent_microln);
            append_u64(&mut buf, entry.remaining_microln);
            append_u64(&mut buf, entry.utilization_millionths);
            append_bool(&mut buf, entry.class_exhausted);
        }
        append_u64(
            &mut buf,
            self.minimax_validation.sion_minimax_ceiling_microln,
        );
        append_bool(
            &mut buf,
            self.minimax_validation.achieved_within_minimax_ceiling,
        );
        append_u64(&mut buf, self.minimax_validation.detection_alpha_millionths);
        append_u64(&mut buf, self.minimax_validation.abs_ln_alpha_microln);
        match self.minimax_validation.veeravalli_mei_min_add_samples {
            Some(samples) => {
                append_bool(&mut buf, true);
                append_u64(&mut buf, samples);
            }
            None => append_bool(&mut buf, false),
        }
        match self.minimax_validation.pinsker_check_passed {
            Some(passed) => {
                append_bool(&mut buf, true);
                append_bool(&mut buf, passed);
            }
            None => append_bool(&mut buf, false),
        }
        match self.minimax_validation.observed_total_variation_millionths {
            Some(tv) => {
                append_bool(&mut buf, true);
                append_u64(&mut buf, tv);
            }
            None => append_bool(&mut buf, false),
        }
        if let Some(notif) = &self.saturation_notification {
            append_bool(&mut buf, true);
            append_str(&mut buf, &notif.receipt_id);
            append_str(&mut buf, &notif.receipt_content_hash);
            append_str(&mut buf, notif.saturation_reason.as_code());
            append_bool(&mut buf, notif.fleet_signature_verified);
            append_u64(&mut buf, notif.timestamp_ns);
        } else {
            append_bool(&mut buf, false);
        }
        append_str(&mut buf, &self.operator_summary);
        ContentHash::compute(&buf).to_hex()
    }

    pub fn has_valid_content_hash(&self) -> bool {
        self.content_hash == self.expected_content_hash()
    }

    /// Validate empirical discrete attack/benign distributions against this
    /// report's theoretical Sion (1958) minimax ceiling and Pinsker bound.
    pub fn validate_empirical_distributions(
        &mut self,
        attack_dist_millionths: &[u64],
        benign_dist_millionths: &[u64],
    ) -> Result<u64, DefenderCapacityError> {
        let empirical_kl =
            discrete_kl_divergence_microln(attack_dist_millionths, benign_dist_millionths)?;
        let tv = total_variation_millionths(attack_dist_millionths, benign_dist_millionths)?;
        let pinsker_rhs =
            (2u128 * u128::from(tv) * u128::from(tv) / u128::from(PROB_MILLIONTHS)) as u64;
        self.minimax_validation.observed_total_variation_millionths = Some(tv);
        self.minimax_validation.pinsker_check_passed = Some(pinsker_rhs <= empirical_kl);
        self.content_hash = self.expected_content_hash();
        Ok(empirical_kl)
    }

    /// Emit a structured `bd-cixqu.45` log event for this report.
    pub fn structured_log_event(&self) -> DefenderCapacityLogEvent {
        DefenderCapacityLogEvent {
            schema_version: DEFENDER_CAPACITY_LOG_SCHEMA_VERSION.to_string(),
            bead_id: KK3_BEAD_ID.to_string(),
            component: DEFENDER_CAPACITY_COMPONENT.to_string(),
            defender_id: self.defender_id.clone(),
            kl_divergence_achieved_microln: self.kl_divergence_achieved_microln,
            remaining_distinguishability_budget_microln: self
                .remaining_distinguishability_budget_microln,
            capacity_utilization_millionths: self.capacity_utilization_millionths,
            saturation_status: self.saturation_status.as_str().to_string(),
            hardness_level: self.hardness_level.as_str().to_string(),
            minimax_valid: self.minimax_validation.achieved_within_minimax_ceiling,
            report_content_hash: self.content_hash.clone(),
        }
    }
}

/// Compute Veeravalli & Mei (2014) quickest-change minimum Average Detection
/// Delay lower bound: `ADD_min = floor(|ln(alpha)| / D_KL)`.
pub fn compute_veeravalli_mei_minimax_validation(
    achieved_kl_microln: u64,
    minimax_ceiling_microln: u64,
    detection_alpha_millionths: u64,
) -> Result<MinimaxBoundValidation, DefenderCapacityError> {
    if detection_alpha_millionths == 0 || detection_alpha_millionths >= PROB_MILLIONTHS {
        return Err(DefenderCapacityError::InvalidAlpha {
            alpha_millionths: detection_alpha_millionths,
        });
    }
    // |ln(alpha)| = ln(1 / alpha) = ln(1_000_000 / alpha_millionths) > 0
    let abs_ln_alpha_microln =
        ln_ratio_microln(PROB_MILLIONTHS, detection_alpha_millionths)? as u64;
    let veeravalli_mei_min_add_samples = abs_ln_alpha_microln.checked_div(achieved_kl_microln);
    Ok(MinimaxBoundValidation {
        sion_minimax_ceiling_microln: minimax_ceiling_microln,
        achieved_within_minimax_ceiling: achieved_kl_microln <= minimax_ceiling_microln,
        detection_alpha_millionths,
        abs_ln_alpha_microln,
        veeravalli_mei_min_add_samples,
        pinsker_check_passed: None,
        observed_total_variation_millionths: None,
    })
}

/// Build a structured [`DefenderCapacityReport`] directly from a KK.2
/// [`SaturationDetector`] and optional fleet-attested
/// [`SignedCapacitySaturationReceipt`].
pub fn build_defender_capacity_report(
    detector: &SaturationDetector,
    signed_receipt: Option<&SignedCapacitySaturationReceipt>,
    expected_fleet_key: &VerificationKey,
    detection_alpha_millionths: u64,
) -> Result<DefenderCapacityReport, DefenderCapacityError> {
    let budget = detector.budget();
    let defender_id = detector.config().defender_id.clone();

    if let Some(sr) = signed_receipt
        && sr.receipt.defender_id != defender_id
    {
        return Err(DefenderCapacityError::ReceiptDefenderMismatch {
            expected: defender_id,
            got: sr.receipt.defender_id.clone(),
        });
    }

    let initial = budget.initial_budget_microln;
    let remaining = budget.remaining_budget_microln;
    let spent = initial.saturating_sub(remaining);
    let capacity_utilization_millionths = (u128::from(spent)
        .saturating_mul(u128::from(MICROLN_UNIT))
        / u128::from(initial.max(1))) as u64;
    let capacity_utilization_basis_points = capacity_utilization_millionths / 100;

    let mut per_attack_class = BTreeMap::new();
    for &class in AttackClass::ALL {
        let allocated = budget.allocations_microln.get(&class).copied().unwrap_or(0);
        let class_spent = budget.spent_for(class);
        let class_rem = budget.class_remaining_microln(class);
        let class_util = if allocated == 0 {
            0
        } else {
            (u128::from(class_spent).saturating_mul(u128::from(MICROLN_UNIT))
                / u128::from(allocated)) as u64
        };
        per_attack_class.insert(
            class,
            AttackClassCapacityEntry {
                attack_class: class,
                allocated_microln: allocated,
                spent_microln: class_spent,
                remaining_microln: class_rem,
                utilization_millionths: class_util,
                class_exhausted: allocated > 0 && class_rem == 0,
            },
        );
    }

    let saturation_status = if !detector.is_saturated() {
        SaturationStatus::Unsaturated
    } else if detector.override_active() {
        SaturationStatus::SaturatedOperatorOverridden
    } else {
        SaturationStatus::Saturated
    };

    let saturation_notification = match (detector.saturation_reason(), signed_receipt) {
        (Some(reason), Some(sr)) => Some(SaturationNotification {
            receipt_id: sr.receipt.receipt_id.clone(),
            receipt_content_hash: sr.receipt.content_hash.clone(),
            saturation_reason: reason.clone(),
            fleet_signature_verified: sr.verify(expected_fleet_key),
            timestamp_ns: sr.receipt.timestamp_ns,
        }),
        _ => None,
    };

    let hardness_level = match saturation_status {
        SaturationStatus::SaturatedOperatorOverridden => HardnessLevel::OperatorOverridden,
        SaturationStatus::Saturated => {
            if saturation_notification
                .as_ref()
                .is_some_and(|n| n.fleet_signature_verified)
            {
                HardnessLevel::InformationTheoreticallyHardened
            } else {
                HardnessLevel::NearSaturation
            }
        }
        SaturationStatus::Unsaturated => {
            if capacity_utilization_millionths >= 800_000 {
                HardnessLevel::NearSaturation
            } else if capacity_utilization_millionths >= 250_000 {
                HardnessLevel::HardeningInProgress
            } else {
                HardnessLevel::EarlyExploration
            }
        }
    };

    let achieved_kl = detector.best_observed_kl_microln();
    let minimax_validation = compute_veeravalli_mei_minimax_validation(
        achieved_kl,
        initial,
        detection_alpha_millionths,
    )?;

    let operator_summary = render_operator_summary(&OperatorSummaryInput {
        defender_id: &defender_id,
        achieved_kl_microln: achieved_kl,
        ceiling_microln: initial,
        remaining_microln: remaining,
        utilization_bp: capacity_utilization_basis_points,
        status: saturation_status,
        hardness: hardness_level,
        minimax: &minimax_validation,
        notification: saturation_notification.as_ref(),
    });

    let mut report = DefenderCapacityReport {
        schema_version: DEFENDER_CAPACITY_REPORT_SCHEMA_VERSION.to_string(),
        bead_id: KK3_BEAD_ID.to_string(),
        defender_id,
        timestamp_ns: detector.last_timestamp_ns(),
        attack_corpus_hash: detector.last_corpus_hash().to_string(),
        kl_divergence_achieved_microln: achieved_kl,
        kl_capacity_ceiling_microln: initial,
        remaining_distinguishability_budget_microln: remaining,
        saturation_threshold_microln: budget.saturation_threshold_microln,
        capacity_utilization_millionths,
        capacity_utilization_basis_points,
        saturation_status,
        hardness_level,
        total_rounds_observed: detector.total_rounds_observed(),
        per_attack_class,
        minimax_validation,
        saturation_notification,
        operator_summary,
        content_hash: String::new(),
    };
    report.content_hash = report.expected_content_hash();
    Ok(report)
}

struct OperatorSummaryInput<'a> {
    defender_id: &'a str,
    achieved_kl_microln: u64,
    ceiling_microln: u64,
    remaining_microln: u64,
    utilization_bp: u64,
    status: SaturationStatus,
    hardness: HardnessLevel,
    minimax: &'a MinimaxBoundValidation,
    notification: Option<&'a SaturationNotification>,
}

fn render_operator_summary(input: &OperatorSummaryInput<'_>) -> String {
    let util_whole = input.utilization_bp / 100;
    let util_frac = input.utilization_bp % 100;
    let add_text = match input.minimax.veeravalli_mei_min_add_samples {
        Some(samples) => format!(
            "Veeravalli-Mei minimum detection delay lower bound is {samples} samples at alpha={}e-6.",
            input.minimax.detection_alpha_millionths
        ),
        None => "Observed KL divergence is 0 microln (attack and benign traces are currently indistinguishable).".to_string(),
    };
    let sat_text = match input.status {
        SaturationStatus::Unsaturated => format!(
            "Capacity is NOT YET saturated: {} microln of distinguishability budget remain out of {} microln.",
            input.remaining_microln, input.ceiling_microln
        ),
        SaturationStatus::Saturated => {
            if let Some(n) = input.notification {
                format!(
                    "CAPACITY SATURATED (receipt={}, fleet_signature_verified={}): no further measurable KL-divergence gain is achievable under the configured rate-limited adversary model.",
                    n.receipt_id, n.fleet_signature_verified
                )
            } else {
                "CAPACITY SATURATED (awaiting signed fleet attestation receipt).".to_string()
            }
        }
        SaturationStatus::SaturatedOperatorOverridden => format!(
            "CAPACITY SATURATION OVERRIDDEN BY OPERATOR: {} microln remain; audit trail recorded.",
            input.remaining_microln
        ),
    };

    format!(
        "Defender `{}` hardness level is `{}` ({util_whole}.{util_frac:02}% KL budget utilized; achieved KL bound = {} microln vs Sion minimax ceiling = {} microln). {sat_text} {add_text}",
        input.defender_id,
        input.hardness.as_str(),
        input.achieved_kl_microln,
        input.ceiling_microln
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capacity::saturation_detector::{AttackRoundObservation, SaturationDetectorConfig};
    use crate::kl_rate_limited_adversary::KLBudgetParameterization;
    use crate::signature_preimage::generate_keypair_from_seed;

    fn corpus_hash(label: &str) -> String {
        ContentHash::compute(label.as_bytes()).to_hex()
    }

    #[test]
    fn veeravalli_mei_bound_matches_theoretical_formula() {
        // alpha = 0.01 (10_000 millionths) => |ln(0.01)| = ln(100) = 4_605_170 microln
        // D_KL = 500_000 microln (0.5 nats) => ADD_min = floor(4_605_170 / 500_000) = 9 samples
        let v = compute_veeravalli_mei_minimax_validation(500_000, 1_000_000, 10_000).unwrap();
        assert!(v.achieved_within_minimax_ceiling);
        assert!((v.abs_ln_alpha_microln as i64 - 4_605_170).abs() <= 4);
        assert_eq!(v.veeravalli_mei_min_add_samples, Some(9));
    }

    #[test]
    fn veeravalli_mei_zero_kl_reports_none_indistinguishable() {
        let v = compute_veeravalli_mei_minimax_validation(0, 1_000_000, 50_000).unwrap();
        assert!(v.achieved_within_minimax_ceiling);
        assert_eq!(v.veeravalli_mei_min_add_samples, None);
    }

    #[test]
    fn invalid_alpha_fails_closed() {
        assert_eq!(
            compute_veeravalli_mei_minimax_validation(100, 1_000, 0).unwrap_err(),
            DefenderCapacityError::InvalidAlpha {
                alpha_millionths: 0
            }
        );
        assert_eq!(
            compute_veeravalli_mei_minimax_validation(100, 1_000, PROB_MILLIONTHS).unwrap_err(),
            DefenderCapacityError::InvalidAlpha {
                alpha_millionths: PROB_MILLIONTHS
            }
        );
    }

    #[test]
    fn report_reflects_unsaturated_then_hardened_state() {
        let cfg = SaturationDetectorConfig::try_new("def-prod", 2, 6, 500, 0).unwrap();
        let budget = KLBudgetParameterization::default_v1()
            .allocate_all("b-prod")
            .unwrap();
        let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
        let (sk, vk) = generate_keypair_from_seed(&[11; 32]);

        // Round 1: active exploration
        det.observe_round(&AttackRoundObservation {
            round_index: 1,
            attack_class: AttackClass::SupplyChainBackdoor,
            observed_kl_microln: 120_000,
            budget_depletion_microln: 100_000,
            attack_corpus_hash: corpus_hash("c1"),
            candidates_explored: 12,
            candidates_promoted: 2,
            timestamp_ns: 1_000,
        })
        .unwrap();
        let r1 = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        assert_eq!(r1.saturation_status, SaturationStatus::Unsaturated);
        assert_eq!(r1.hardness_level, HardnessLevel::EarlyExploration);
        assert_eq!(r1.capacity_utilization_basis_points, 1_000); // 10.00%
        assert!(r1.has_valid_content_hash());
        assert!(r1.operator_summary.contains("NOT YET saturated"));

        // Rounds 2 & 3: flat KL -> saturation
        for idx in 2..=3 {
            det.observe_round(&AttackRoundObservation {
                round_index: idx,
                attack_class: AttackClass::SupplyChainBackdoor,
                observed_kl_microln: 120_000,
                budget_depletion_microln: 50_000,
                attack_corpus_hash: corpus_hash(&format!("c{idx}")),
                candidates_explored: 12,
                candidates_promoted: 0,
                timestamp_ns: idx * 1_000,
            })
            .unwrap();
        }
        let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
        let r2 = build_defender_capacity_report(&det, Some(&signed), &vk, 50_000).unwrap();
        assert_eq!(r2.saturation_status, SaturationStatus::Saturated);
        assert_eq!(
            r2.hardness_level,
            HardnessLevel::InformationTheoreticallyHardened
        );
        assert!(
            r2.saturation_notification
                .as_ref()
                .unwrap()
                .fleet_signature_verified
        );
        assert!(r2.operator_summary.contains("CAPACITY SATURATED"));
        assert!(r2.has_valid_content_hash());
    }

    #[test]
    fn report_rejects_receipt_for_different_defender() {
        let cfg_a = SaturationDetectorConfig::try_new("def-a", 1, 6, 500, 0).unwrap();
        let cfg_b = SaturationDetectorConfig::try_new("def-b", 1, 6, 500, 0).unwrap();
        let mut det_a = SaturationDetector::try_new(
            cfg_a,
            KLBudgetParameterization::default_v1()
                .allocate_all("ba")
                .unwrap(),
        )
        .unwrap();
        let det_b = SaturationDetector::try_new(
            cfg_b,
            KLBudgetParameterization::default_v1()
                .allocate_all("bb")
                .unwrap(),
        )
        .unwrap();
        det_a
            .observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 100,
                budget_depletion_microln: 100,
                attack_corpus_hash: corpus_hash("mismatch"),
                candidates_explored: 1,
                candidates_promoted: 0,
                timestamp_ns: 1,
            })
            .unwrap();
        let (sk, vk) = generate_keypair_from_seed(&[22; 32]);
        let receipt_a = det_a.emit_signed_saturation_receipt(&sk).unwrap();
        let err =
            build_defender_capacity_report(&det_b, Some(&receipt_a), &vk, 50_000).unwrap_err();
        assert_eq!(
            err,
            DefenderCapacityError::ReceiptDefenderMismatch {
                expected: "def-b".to_string(),
                got: "def-a".to_string(),
            }
        );
    }

    #[test]
    fn report_validates_empirical_distributions_against_pinsker() {
        let cfg = SaturationDetectorConfig::try_new("def-pinsker", 2, 6, 500, 0).unwrap();
        let det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bp")
                .unwrap(),
        )
        .unwrap();
        let (_, vk) = generate_keypair_from_seed(&[33; 32]);
        let mut report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        let kl = report
            .validate_empirical_distributions(&[800_000, 200_000], &[500_000, 500_000])
            .unwrap();
        assert!(kl > 190_000);
        assert_eq!(report.minimax_validation.pinsker_check_passed, Some(true));
        assert_eq!(
            report
                .minimax_validation
                .observed_total_variation_millionths,
            Some(300_000)
        );
        assert!(report.has_valid_content_hash());
    }

    #[test]
    fn report_detects_tampering_across_minimax_summary_and_notification_fields() {
        let cfg = SaturationDetectorConfig::try_new("def-tamper", 1, 6, 500, 0).unwrap();
        let mut det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bt")
                .unwrap(),
        )
        .unwrap();
        det.observe_round(&AttackRoundObservation {
            round_index: 1,
            attack_class: AttackClass::PromptInjection,
            observed_kl_microln: 1_000,
            budget_depletion_microln: 5_000,
            attack_corpus_hash: corpus_hash("tamper"),
            candidates_explored: 5,
            candidates_promoted: 0,
            timestamp_ns: 1_234,
        })
        .unwrap();
        let (sk, vk) = generate_keypair_from_seed(&[34; 32]);
        let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
        let mut report = build_defender_capacity_report(&det, Some(&signed), &vk, 50_000).unwrap();
        report
            .validate_empirical_distributions(&[700_000, 300_000], &[500_000, 500_000])
            .unwrap();
        assert!(report.has_valid_content_hash());

        let mut t1 = report.clone();
        t1.operator_summary.push('!');
        assert!(!t1.has_valid_content_hash());

        let mut t2 = report.clone();
        t2.minimax_validation.pinsker_check_passed = Some(false);
        assert!(!t2.has_valid_content_hash());

        let mut t3 = report.clone();
        t3.minimax_validation.veeravalli_mei_min_add_samples = Some(999_999);
        assert!(!t3.has_valid_content_hash());

        let mut t4 = report.clone();
        t4.saturation_notification.as_mut().unwrap().timestamp_ns += 1;
        assert!(!t4.has_valid_content_hash());
    }

    #[test]
    fn hardness_tier_exact_boundary_25_percent() {
        let (_, vk) = generate_keypair_from_seed(&[35; 32]);
        for (spent, expected) in [
            (249_999u64, HardnessLevel::EarlyExploration),
            (250_000u64, HardnessLevel::HardeningInProgress),
        ] {
            let cfg = SaturationDetectorConfig::try_new("def-b25", 5, 6, 500, 0).unwrap();
            let mut budget =
                crate::kl_rate_limited_adversary::KLBudget::try_new("b25", 1_000_000, 50_000)
                    .unwrap();
            budget
                .allocate(AttackClass::PromptInjection, 500_000)
                .unwrap();
            let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
            det.observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 100_000,
                budget_depletion_microln: spent,
                attack_corpus_hash: corpus_hash("b25"),
                candidates_explored: 5,
                candidates_promoted: 1,
                timestamp_ns: 100,
            })
            .unwrap();
            let r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
            assert_eq!(r.hardness_level, expected);
        }
    }

    #[test]
    fn hardness_tier_exact_boundary_80_percent() {
        let (_, vk) = generate_keypair_from_seed(&[36; 32]);
        for (spent, expected) in [
            (799_999u64, HardnessLevel::HardeningInProgress),
            (800_000u64, HardnessLevel::NearSaturation),
        ] {
            let cfg = SaturationDetectorConfig::try_new("def-b80", 5, 6, 500, 0).unwrap();
            let mut budget =
                crate::kl_rate_limited_adversary::KLBudget::try_new("b80", 1_000_000, 50_000)
                    .unwrap();
            budget
                .allocate(AttackClass::PromptInjection, 900_000)
                .unwrap();
            let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
            det.observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 200_000,
                budget_depletion_microln: spent,
                attack_corpus_hash: corpus_hash("b80"),
                candidates_explored: 5,
                candidates_promoted: 1,
                timestamp_ns: 200,
            })
            .unwrap();
            let r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
            assert_eq!(r.hardness_level, expected);
        }
    }

    #[test]
    fn full_capacity_exhaustion_reports_100_percent_utilization() {
        let cfg = SaturationDetectorConfig::try_new("def-100", 5, 6, 500, 0).unwrap();
        let mut budget =
            crate::kl_rate_limited_adversary::KLBudget::try_new("b100", 200_000, 10_000).unwrap();
        budget
            .allocate(AttackClass::AmbientAuthority, 200_000)
            .unwrap();
        let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
        det.observe_round(&AttackRoundObservation {
            round_index: 1,
            attack_class: AttackClass::AmbientAuthority,
            observed_kl_microln: 200_000,
            budget_depletion_microln: 200_000,
            attack_corpus_hash: corpus_hash("full"),
            candidates_explored: 20,
            candidates_promoted: 4,
            timestamp_ns: 500,
        })
        .unwrap();
        let (sk, vk) = generate_keypair_from_seed(&[37; 32]);
        let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
        let r = build_defender_capacity_report(&det, Some(&signed), &vk, 10_000).unwrap();
        assert_eq!(r.capacity_utilization_millionths, 1_000_000);
        assert_eq!(r.capacity_utilization_basis_points, 10_000);
        assert_eq!(r.remaining_distinguishability_budget_microln, 0);
        assert!(r.operator_summary.contains("100.00%"));
        assert_eq!(
            r.hardness_level,
            HardnessLevel::InformationTheoreticallyHardened
        );
    }

    #[test]
    fn saturated_without_receipt_stays_near_saturation_conservatively() {
        let cfg = SaturationDetectorConfig::try_new("def-noreceipt", 1, 6, 500, 0).unwrap();
        let mut det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bnr")
                .unwrap(),
        )
        .unwrap();
        det.observe_round(&AttackRoundObservation {
            round_index: 1,
            attack_class: AttackClass::PromptInjection,
            observed_kl_microln: 500,
            budget_depletion_microln: 1_000,
            attack_corpus_hash: corpus_hash("nr"),
            candidates_explored: 1,
            candidates_promoted: 0,
            timestamp_ns: 1,
        })
        .unwrap();
        let (_, vk) = generate_keypair_from_seed(&[38; 32]);
        let r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        assert_eq!(r.saturation_status, SaturationStatus::Saturated);
        assert_eq!(r.hardness_level, HardnessLevel::NearSaturation);
        assert!(r.saturation_notification.is_none());
        assert!(
            r.operator_summary
                .contains("awaiting signed fleet attestation receipt")
        );
    }

    #[test]
    fn unallocated_attack_class_has_zero_utilization_and_not_exhausted() {
        let cfg = SaturationDetectorConfig::try_new("def-sparse", 2, 6, 500, 0).unwrap();
        let mut budget =
            crate::kl_rate_limited_adversary::KLBudget::try_new("bsp", 100_000, 10_000).unwrap();
        budget
            .allocate(AttackClass::PromptInjection, 50_000)
            .unwrap();
        let det = SaturationDetector::try_new(cfg, budget).unwrap();
        let (_, vk) = generate_keypair_from_seed(&[39; 32]);
        let r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        let entry = &r.per_attack_class[&AttackClass::SupplyChainBackdoor];
        assert_eq!(entry.allocated_microln, 0);
        assert_eq!(entry.utilization_millionths, 0);
        assert!(!entry.class_exhausted);
    }

    #[test]
    fn validate_empirical_distributions_propagates_kl_math_errors() {
        let cfg = SaturationDetectorConfig::try_new("def-err", 2, 6, 500, 0).unwrap();
        let det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("berr")
                .unwrap(),
        )
        .unwrap();
        let (_, vk) = generate_keypair_from_seed(&[40; 32]);
        let mut r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        let err = r
            .validate_empirical_distributions(&[500_000, 500_000], &[1_000_000, 0])
            .unwrap_err();
        assert!(matches!(
            err,
            DefenderCapacityError::KlMath(KlMathError::UnsupportedZeroReferenceMass {
                index: 1,
                ..
            })
        ));
    }

    #[test]
    fn status_and_hardness_string_representations_are_stable() {
        assert_eq!(SaturationStatus::Unsaturated.as_str(), "unsaturated");
        assert_eq!(SaturationStatus::Saturated.as_str(), "saturated");
        assert_eq!(
            SaturationStatus::SaturatedOperatorOverridden.as_str(),
            "saturated_operator_overridden"
        );
        assert_eq!(
            HardnessLevel::EarlyExploration.as_str(),
            "early_exploration"
        );
        assert_eq!(
            HardnessLevel::HardeningInProgress.as_str(),
            "hardening_in_progress"
        );
        assert_eq!(HardnessLevel::NearSaturation.as_str(), "near_saturation");
        assert_eq!(
            HardnessLevel::InformationTheoreticallyHardened.as_str(),
            "information_theoretically_hardened"
        );
        assert_eq!(
            HardnessLevel::OperatorOverridden.as_str(),
            "operator_overridden"
        );
    }

    #[test]
    fn error_display_formatting_is_informative() {
        let e1 = DefenderCapacityError::InvalidAlpha {
            alpha_millionths: 0,
        };
        assert!(e1.to_string().contains("alpha_millionths"));
        let e2 = DefenderCapacityError::ReceiptDefenderMismatch {
            expected: "a".to_string(),
            got: "b".to_string(),
        };
        assert!(e2.to_string().contains("does not match"));
        let e3 = DefenderCapacityError::KlMath(KlMathError::EmptyDistribution);
        assert!(e3.to_string().contains("KL math"));
    }

    #[test]
    fn veeravalli_mei_add_decreases_monotonically_with_higher_kl() {
        let low = compute_veeravalli_mei_minimax_validation(100_000, 1_000_000, 10_000).unwrap();
        let high = compute_veeravalli_mei_minimax_validation(500_000, 1_000_000, 10_000).unwrap();
        assert!(
            low.veeravalli_mei_min_add_samples.unwrap()
                > high.veeravalli_mei_min_add_samples.unwrap()
        );
    }

    #[test]
    fn veeravalli_mei_add_increases_monotonically_with_stricter_alpha() {
        let loose = compute_veeravalli_mei_minimax_validation(200_000, 1_000_000, 100_000).unwrap();
        let strict = compute_veeravalli_mei_minimax_validation(200_000, 1_000_000, 1_000).unwrap();
        assert!(
            strict.veeravalli_mei_min_add_samples.unwrap()
                > loose.veeravalli_mei_min_add_samples.unwrap()
        );
    }

    #[test]
    fn sion_minimax_ceiling_boundary_equality_is_valid() {
        let exact =
            compute_veeravalli_mei_minimax_validation(1_000_000, 1_000_000, 50_000).unwrap();
        assert!(exact.achieved_within_minimax_ceiling);
        let over = compute_veeravalli_mei_minimax_validation(1_000_001, 1_000_000, 50_000).unwrap();
        assert!(!over.achieved_within_minimax_ceiling);
    }

    #[test]
    fn structured_log_event_tracks_all_fields() {
        let cfg = SaturationDetectorConfig::try_new("def-log", 2, 6, 500, 0).unwrap();
        let det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bl")
                .unwrap(),
        )
        .unwrap();
        let (_, vk) = generate_keypair_from_seed(&[41; 32]);
        let r = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        let ev = r.structured_log_event();
        assert_eq!(ev.schema_version, DEFENDER_CAPACITY_LOG_SCHEMA_VERSION);
        assert_eq!(ev.component, DEFENDER_CAPACITY_COMPONENT);
        assert_eq!(ev.defender_id, "def-log");
        assert_eq!(ev.saturation_status, "unsaturated");
        assert_eq!(ev.hardness_level, "early_exploration");
        assert_eq!(ev.report_content_hash, r.content_hash);
    }

    #[test]
    fn report_generation_is_deterministic_across_invocations() {
        let cfg = SaturationDetectorConfig::try_new("def-det", 2, 6, 500, 0).unwrap();
        let det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bd")
                .unwrap(),
        )
        .unwrap();
        let (_, vk) = generate_keypair_from_seed(&[42; 32]);
        let r1 = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        let r2 = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
        assert_eq!(r1, r2);
    }

    #[test]
    fn operator_override_sets_overridden_status_and_summary() {
        let cfg = SaturationDetectorConfig::try_new("def-ov", 1, 6, 500, 0).unwrap();
        let mut det = SaturationDetector::try_new(
            cfg,
            KLBudgetParameterization::default_v1()
                .allocate_all("bov")
                .unwrap(),
        )
        .unwrap();
        det.observe_round(&AttackRoundObservation {
            round_index: 1,
            attack_class: AttackClass::PromptInjection,
            observed_kl_microln: 500,
            budget_depletion_microln: 1_000,
            attack_corpus_hash: corpus_hash("ov"),
            candidates_explored: 2,
            candidates_promoted: 0,
            timestamp_ns: 10,
        })
        .unwrap();
        det.override_saturation("op", "suspect bound", &corpus_hash("ticket"), 20)
            .unwrap();
        let (sk, vk) = generate_keypair_from_seed(&[43; 32]);
        let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
        let r = build_defender_capacity_report(&det, Some(&signed), &vk, 50_000).unwrap();
        assert_eq!(
            r.saturation_status,
            SaturationStatus::SaturatedOperatorOverridden
        );
        assert_eq!(r.hardness_level, HardnessLevel::OperatorOverridden);
        assert!(r.operator_summary.contains("OVERRIDDEN BY OPERATOR"));
        assert!(r.has_valid_content_hash());
    }
}
