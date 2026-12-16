//! M4 Split-Conformal + deterministic integer Beta-Binomial BOCPD Shadow Daemon
//! burn-in and graduation controller (`bd-rc-2026-12-14-bridge-kbhh6.11` & `.12`).
//!
//! Replaces uncalibrated ad-hoc burn-in thresholds with two mathematically
//! grounded, zero-float, bit-deterministic online statistical monitors:
//!
//! 1. **Split-Conformal Nonconformity Calibration (Vovk et al.):**
//!    Given calibration residuals $s_1, \dots, s_m$ from real shadow-vs-baseline
//!    executions, computes the exact finite-sample quantile
//!    $\hat{q}_{1-\alpha} = s_{(\lceil (m+1)(1-\alpha) \rceil)}$ in pure integer
//!    arithmetic (`alpha_ppm` in parts-per-million), providing the finite-sample
//!    coverage guarantee $\Pr(s_{\text{new}} \le \hat{q}_{1-\alpha}) \ge 1 - \alpha$
//!    under exchangeability. Any semantic output divergence or guardplane action
//!    mismatch incurs a hard penalty (`SEMANTIC_DIVERGENCE_PENALTY = 1_000_000_000`)
//!    so semantic regressions are unconditionally rejected.
//!
//! 2. **Deterministic Integer Beta-Binomial BOCPD (Adams & MacKay 2007):**
//!    Maintains a discrete fixed-point (`PPM = 1_000_000`) run-length posterior
//!    $P(r_t \mid x_{1:t})$ over binary anomaly events $x_t \in \{0, 1\}$ with
//!    conjugate $\text{Beta}(\alpha_0, \beta_0)$ predictive likelihoods and
//!    constant hazard rate $H = h_{\text{ppm}} / 10^6$. When short-run-length
//!    changepoint posterior mass $P(r_t \le W \mid x_{1:t})$ exceeds the
//!    configured threshold (or a semantic divergence occurs), the controller
//!    halts promotion immediately and emits a cryptographic
//!    [`SignedRollbackReceipt`].
//!
//! Integrates directly with [`crate::shadow_adoption_gates::ShadowAdoptionGates`]:
//! the `no_mock_drill` adoption gate transitions from `Red` to `Green` ONLY on
//! a verified, non-mock [`BurnInGraduationCertificate`] backed by a real
//! SHA-256 evidence chain.

#![forbid(unsafe_code)]

use std::num::NonZeroU128;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::hash_tiers::ContentHash;
use crate::security_epoch::SecurityEpoch;
use crate::shadow_adoption_gates::{GateStatus, ShadowAdoptionGates};

/// Fixed-point denominator (parts per million).
pub const SHADOW_PPM: u64 = 1_000_000;

/// Schema version for M4 shadow burn-in graduation & rollback receipts.
pub const SHADOW_PROMOTION_SCHEMA_V1: &str = "franken-engine.shadow-promotion-m4.v1";

/// Hard nonconformity penalty assigned to any semantic output mismatch or
/// guardplane escalation divergence so conformal calibration can never mask a
/// behavioral bug.
pub const SEMANTIC_DIVERGENCE_PENALTY: u64 = 1_000_000_000;

/// Configuration for M4 Split-Conformal + integer Beta-Binomial BOCPD burn-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowBurnInConfig {
    /// Target conformal miscoverage rate $\alpha$ in PPM (e.g. `100_000` = 10%).
    pub alpha_ppm: u64,
    /// Maximum tolerated realized miscoverage rate over the burn-in evaluation
    /// window in PPM (defaults to `alpha_ppm`, preventing over-miscoverage).
    pub max_empirical_miscoverage_ppm: u64,
    /// Minimum real calibration traces required before burn-in opens.
    pub min_calibration_observations: usize,
    /// Minimum real burn-in evaluation traces required before graduation.
    pub min_burn_in_observations: usize,
    /// BOCPD constant hazard rate $H$ in PPM (e.g. `25_000` = 2.5% per step).
    pub bocpd_hazard_ppm: u64,
    /// BOCPD conjugate Beta prior $\alpha_0$ (anomaly pseudo-count).
    pub bocpd_prior_alpha: u64,
    /// BOCPD conjugate Beta prior $\beta_0$ (clean-step pseudo-count).
    pub bocpd_prior_beta: u64,
    /// Short run-length window $W$ for changepoint posterior mass aggregation.
    pub bocpd_recent_window: usize,
    /// Maximum truncated run-length tracked by the BOCPD posterior table.
    pub bocpd_max_run_length: usize,
    /// Changepoint posterior threshold in PPM triggering automatic rollback.
    pub bocpd_changepoint_threshold_ppm: u64,
    /// Maximum allowed latency overhead ratio over baseline in PPM
    /// (e.g. `250_000` = +25% latency overhead above baseline).
    pub max_latency_overhead_ppm: u64,
    /// Whether synthetic/mock observations are permitted (MUST be `false` for
    /// `no_mock_drill` adoption gate graduation).
    pub allow_mock_observations: bool,
}

impl Default for ShadowBurnInConfig {
    fn default() -> Self {
        Self {
            alpha_ppm: 100_000,
            max_empirical_miscoverage_ppm: 100_000,
            min_calibration_observations: 19,
            min_burn_in_observations: 20,
            bocpd_hazard_ppm: 25_000,
            bocpd_prior_alpha: 1,
            bocpd_prior_beta: 1,
            bocpd_recent_window: 3,
            bocpd_max_run_length: 128,
            bocpd_changepoint_threshold_ppm: 500_000,
            max_latency_overhead_ppm: 250_000,
            allow_mock_observations: false,
        }
    }
}

/// A single paired shadow-vs-baseline execution observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowObservation {
    pub sequence: u64,
    pub trace_id: String,
    pub baseline_output_sha256: String,
    pub shadow_output_sha256: String,
    pub baseline_guardplane_action: String,
    pub shadow_guardplane_action: String,
    pub baseline_duration_us: u64,
    pub shadow_duration_us: u64,
    /// `true` ONLY when backed by a real interpreter/guardplane run (no mock).
    pub real_execution: bool,
}

impl ShadowObservation {
    /// Returns `true` iff shadow output digest and guardplane escalation action
    /// both exactly match baseline.
    #[must_use]
    pub fn semantically_equivalent(&self) -> bool {
        self.baseline_output_sha256 == self.shadow_output_sha256
            && self.baseline_guardplane_action == self.shadow_guardplane_action
    }

    /// Deterministic integer nonconformity score in PPM-equivalent units.
    ///
    /// Semantic or guardplane divergences always score at least
    /// [`SEMANTIC_DIVERGENCE_PENALTY`]; semantically equivalent traces score
    /// their non-negative latency overhead ratio in PPM:
    /// $\max(0, \lfloor (\text{shadow\_us} - \text{baseline\_us}) \cdot 10^6 / \max(1, \text{baseline\_us}) \rfloor)$.
    #[must_use]
    pub fn nonconformity_score(&self) -> u64 {
        let latency_overhead_ppm = if self.shadow_duration_us > self.baseline_duration_us {
            let delta = u128::from(self.shadow_duration_us - self.baseline_duration_us);
            let denom = u128::from(self.baseline_duration_us.max(1));
            u64::try_from((delta * u128::from(SHADOW_PPM)) / denom).unwrap_or(u64::MAX / 2)
        } else {
            0
        };
        if !self.semantically_equivalent() {
            SEMANTIC_DIVERGENCE_PENALTY.saturating_add(latency_overhead_ppm)
        } else {
            latency_overhead_ppm
        }
    }

    /// Length-prefixed canonical SHA-256 digest of this observation for the
    /// tamper-evident burn-in evidence chain.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        let mut hasher = Sha256::new();
        hasher.update(b"franken-shadow-obs-v1\0");
        hasher.update(self.sequence.to_le_bytes());
        for s in [
            self.trace_id.as_str(),
            self.baseline_output_sha256.as_str(),
            self.shadow_output_sha256.as_str(),
            self.baseline_guardplane_action.as_str(),
            self.shadow_guardplane_action.as_str(),
        ] {
            hasher.update((s.len() as u64).to_le_bytes());
            hasher.update(s.as_bytes());
        }
        hasher.update(self.baseline_duration_us.to_le_bytes());
        hasher.update(self.shadow_duration_us.to_le_bytes());
        hasher.update([u8::from(self.real_execution)]);
        ContentHash::compute(&hasher.finalize())
    }
}

/// Finite-sample Split-Conformal calibrator using exact integer order statistics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitConformalCalibrator {
    alpha_ppm: u64,
    sorted_scores: Vec<u64>,
}

impl SplitConformalCalibrator {
    /// Create a new calibrator for miscoverage rate `alpha_ppm` in `(0, SHADOW_PPM)`.
    pub fn new(alpha_ppm: u64) -> Result<Self, String> {
        if alpha_ppm == 0 || alpha_ppm >= SHADOW_PPM {
            return Err(format!(
                "alpha_ppm must be strictly between 0 and {SHADOW_PPM}, got {alpha_ppm}"
            ));
        }
        Ok(Self {
            alpha_ppm,
            sorted_scores: Vec::new(),
        })
    }

    pub fn observe_score(&mut self, score: u64) {
        let idx = self.sorted_scores.partition_point(|&v| v < score);
        self.sorted_scores.insert(idx, score);
    }

    #[must_use]
    pub fn calibration_count(&self) -> usize {
        self.sorted_scores.len()
    }

    /// Exact finite-sample split-conformal quantile $\hat{q}_{1-\alpha}$.
    ///
    /// Let $m = |D_{\text{cal}}|$. The 1-indexed rank is
    /// $k = \lceil (m + 1) \cdot (10^6 - \alpha_{\text{ppm}}) / 10^6 \rceil$.
    /// If $k > m$, returns `None` (conservative $+\infty$ threshold — not enough
    /// calibration points to establish a finite quantile at level $1-\alpha$).
    #[must_use]
    pub fn quantile_threshold(&self) -> Option<u64> {
        let m = self.sorted_scores.len();
        if m == 0 {
            return None;
        }
        let num = (m as u128 + 1) * u128::from(SHADOW_PPM - self.alpha_ppm);
        let rank_1_indexed = num.div_ceil(u128::from(SHADOW_PPM)) as usize;
        if rank_1_indexed == 0 {
            return Some(self.sorted_scores[0]);
        }
        if rank_1_indexed > m {
            return None;
        }
        Some(self.sorted_scores[rank_1_indexed - 1])
    }

    /// Returns `true` iff `score` lies within the conformal prediction set.
    #[must_use]
    pub fn is_conforming(&self, score: u64, hard_cap: u64) -> bool {
        if score >= SEMANTIC_DIVERGENCE_PENALTY || score > hard_cap {
            return false;
        }
        match self.quantile_threshold() {
            Some(q) => score <= q.min(hard_cap),
            None => false,
        }
    }
}

/// Per-run-length sufficient statistics for the conjugate Beta-Binomial model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BocpdRunSlot {
    /// Posterior probability mass $P(r_t = r \mid x_{1:t})$ scaled to `SHADOW_PPM`.
    mass_ppm: u64,
    /// Beta $\alpha_r = \alpha_0 + \text{anomalies in run } r$.
    alpha: u64,
    /// Beta $\beta_r = \beta_0 + \text{clean observations in run } r$.
    beta: u64,
}

/// Deterministic integer fixed-point Bayesian Online Changepoint Detector
/// (Adams & MacKay 2007) over binary anomaly indicators (`false` = clean, `true` = anomaly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeterministicBocpdDetector {
    hazard_ppm: u64,
    prior_alpha: u64,
    prior_beta: u64,
    recent_window: usize,
    max_run_length: usize,
    steps_observed: u64,
    /// `slots[r]` holds the posterior mass & conjugate Beta parameters for run length `r`.
    slots: Vec<BocpdRunSlot>,
    /// Cumulative anomaly count for diagnostics.
    total_anomalies: u64,
}

impl DeterministicBocpdDetector {
    pub fn new(
        hazard_ppm: u64,
        prior_alpha: u64,
        prior_beta: u64,
        recent_window: usize,
        max_run_length: usize,
    ) -> Result<Self, String> {
        if hazard_ppm == 0 || hazard_ppm >= SHADOW_PPM {
            return Err(format!(
                "bocpd_hazard_ppm must be in (0, {SHADOW_PPM}), got {hazard_ppm}"
            ));
        }
        if prior_alpha == 0 || prior_beta == 0 {
            return Err("bocpd Beta prior parameters must be positive".to_string());
        }
        if max_run_length < 2 {
            return Err("bocpd_max_run_length must be >= 2".to_string());
        }
        Ok(Self {
            hazard_ppm,
            prior_alpha,
            prior_beta,
            recent_window,
            max_run_length,
            steps_observed: 0,
            slots: vec![BocpdRunSlot {
                mass_ppm: SHADOW_PPM,
                alpha: prior_alpha,
                beta: prior_beta,
            }],
            total_anomalies: 0,
        })
    }

    /// Observe one binary outcome (`is_anomaly == true` indicates an anomaly/miscoverage)
    /// and return the updated recent-changepoint posterior mass $P(r_t \le W \mid x_{1:t})$
    /// in parts-per-million.
    pub fn observe(&mut self, is_anomaly: bool) -> u64 {
        self.steps_observed = self.steps_observed.saturating_add(1);
        if is_anomaly {
            self.total_anomalies = self.total_anomalies.saturating_add(1);
        }

        let hazard = u128::from(self.hazard_ppm);
        let retain = u128::from(SHADOW_PPM - self.hazard_ppm);

        // Adams & MacKay (2007) Eq. (5): changepoint weight at r_t = 0 uses
        // the prior predictive likelihood pi^(0)(x_t), while growth weights
        // r_t = r_{t-1} + 1 use each existing run's conjugate posterior predictive.
        let mut raw_weights: Vec<(u128, u64, u64)> =
            Vec::with_capacity((self.slots.len() + 1).min(self.max_run_length + 1));
        let prior_denom = u128::from(self.prior_alpha.saturating_add(self.prior_beta).max(1));
        let prior_numer = if is_anomaly {
            u128::from(self.prior_alpha)
        } else {
            u128::from(self.prior_beta)
        };
        let prior_pred_ppm = ((prior_numer * u128::from(SHADOW_PPM)) / prior_denom).max(1);
        let mut cp_mass_sum: u128 = 0;
        for slot in &self.slots {
            if slot.mass_ppm == 0 {
                continue;
            }
            cp_mass_sum = cp_mass_sum
                .saturating_add((u128::from(slot.mass_ppm) * hazard) / u128::from(SHADOW_PPM));
        }
        let cp_weight = cp_mass_sum * prior_pred_ppm;

        // r = 0 starts fresh from prior updated with current observation.
        raw_weights.push((
            cp_weight,
            self.prior_alpha.saturating_add(u64::from(is_anomaly)),
            self.prior_beta.saturating_add(u64::from(!is_anomaly)),
        ));

        // r -> r + 1 growth probabilities.
        for (idx, slot) in self.slots.iter().enumerate() {
            let next_r = idx + 1;
            if next_r > self.max_run_length {
                break;
            }
            let denom = u128::from(slot.alpha.saturating_add(slot.beta).max(1));
            let numer = if is_anomaly {
                u128::from(slot.alpha)
            } else {
                u128::from(slot.beta)
            };
            let pred_ppm = (numer * u128::from(SHADOW_PPM)) / denom;
            let joint_base = u128::from(slot.mass_ppm) * pred_ppm.max(1);
            let growth_weight = (joint_base * retain) / u128::from(SHADOW_PPM);
            raw_weights.push((
                growth_weight,
                slot.alpha.saturating_add(u64::from(is_anomaly)),
                slot.beta.saturating_add(u64::from(!is_anomaly)),
            ));
        }

        let total_weight: u128 = raw_weights.iter().map(|(w, _, _)| *w).sum();
        let mut next_slots = Vec::with_capacity(raw_weights.len());
        if let Some(total_weight) = NonZeroU128::new(total_weight) {
            let mut allocated: u64 = 0;
            let mut max_idx = 0usize;
            let mut max_val = 0u64;
            for (i, (weight, alpha, beta)) in raw_weights.into_iter().enumerate() {
                let mass =
                    u64::try_from((weight * u128::from(SHADOW_PPM)) / total_weight).unwrap_or(0);
                allocated = allocated.saturating_add(mass);
                if mass >= max_val {
                    max_val = mass;
                    max_idx = i;
                }
                next_slots.push(BocpdRunSlot {
                    mass_ppm: mass,
                    alpha,
                    beta,
                });
            }
            // Deterministic rounding residual goes to the MAP slot so total mass == SHADOW_PPM.
            if let Some(deficit) = SHADOW_PPM.checked_sub(allocated)
                && let Some(slot) = next_slots.get_mut(max_idx)
            {
                slot.mass_ppm = slot.mass_ppm.saturating_add(deficit);
            }
        } else {
            next_slots.push(BocpdRunSlot {
                mass_ppm: SHADOW_PPM,
                alpha: self.prior_alpha,
                beta: self.prior_beta,
            });
        }

        self.slots = next_slots;
        self.recent_changepoint_mass_ppm()
    }

    /// Posterior mass $P(r_t \le W \mid x_{1:t})$ in PPM (only meaningful once
    /// `steps_observed > recent_window`, otherwise returns `0` during initial
    /// warmup so the initial $r_0 = 0$ prior does not false-alarm).
    #[must_use]
    pub fn recent_changepoint_mass_ppm(&self) -> u64 {
        if self.steps_observed <= self.recent_window as u64 {
            return 0;
        }
        self.slots
            .iter()
            .take(self.recent_window.saturating_add(1))
            .map(|slot| slot.mass_ppm)
            .sum::<u64>()
            .min(SHADOW_PPM)
    }

    /// Maximum a posteriori run length $r_t^* = \arg\max_r P(r_t = r \mid x_{1:t})$.
    #[must_use]
    pub fn map_run_length(&self) -> usize {
        self.slots
            .iter()
            .enumerate()
            .max_by_key(|&(_, slot)| slot.mass_ppm)
            .map_or(0, |(idx, _)| idx)
    }

    #[must_use]
    pub fn steps_observed(&self) -> u64 {
        self.steps_observed
    }

    #[must_use]
    pub fn total_anomalies(&self) -> u64 {
        self.total_anomalies
    }
}

/// Lifecycle state of the M4 shadow promotion controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowLifecycleState {
    Calibrating,
    BurnInActive,
    Promoted,
    RolledBack,
}

/// Deterministic reason for an automatic shadow rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShadowRollbackReason {
    MockObservationRejected {
        sequence: u64,
        trace_id: String,
    },
    SemanticOrGuardplaneDivergence {
        sequence: u64,
        trace_id: String,
        baseline_output_sha256: String,
        shadow_output_sha256: String,
        baseline_guardplane_action: String,
        shadow_guardplane_action: String,
    },
    BocpdChangepointDetected {
        sequence: u64,
        trace_id: String,
        changepoint_mass_ppm: u64,
        threshold_ppm: u64,
        map_run_length: usize,
    },
    ConformalMiscoverageExceeded {
        sequence: u64,
        empirical_miscoverage_ppm: u64,
        max_allowed_ppm: u64,
        conformal_quantile: u64,
    },
}

/// Cryptographically chained rollback receipt emitted whenever burn-in halts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRollbackReceipt {
    pub schema_version: String,
    pub epoch: SecurityEpoch,
    pub triggering_sequence: u64,
    pub reason: ShadowRollbackReason,
    pub evidence_chain_head: ContentHash,
    pub receipt_sha256: ContentHash,
    pub signing_preimage_sha256: ContentHash,
}

/// Verified graduation certificate emitted ONLY when M4 Split-Conformal +
/// BOCPD burn-in succeeds with zero semantic divergences and zero mocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnInGraduationCertificate {
    pub schema_version: String,
    pub epoch: SecurityEpoch,
    pub uses_mocks: bool,
    pub calibration_observations: usize,
    pub burn_in_observations: usize,
    pub conformal_quantile_ppm: u64,
    pub empirical_miscoverage_ppm: u64,
    pub final_bocpd_changepoint_mass_ppm: u64,
    pub semantic_divergences: u64,
    pub evidence_chain_head: ContentHash,
    pub certificate_sha256: ContentHash,
}

/// Per-observation step outcome from [`ShadowPromotionController::observe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShadowStepOutcome {
    CalibrationRecorded {
        calibration_count: usize,
        required: usize,
    },
    BurnInConforming {
        burn_in_count: usize,
        score: u64,
        conformal_quantile_ppm: u64,
        bocpd_changepoint_mass_ppm: u64,
    },
    BurnInNonconformingWarning {
        burn_in_count: usize,
        score: u64,
        conformal_quantile_ppm: u64,
        empirical_miscoverage_ppm: u64,
        bocpd_changepoint_mass_ppm: u64,
    },
    /// Every subsequent observation returns the original, immutable receipt.
    RolledBack(Arc<SignedRollbackReceipt>),
}

/// End-to-end M4 Shadow Daemon burn-in, BOCPD monitoring, graduation, and
/// cryptographic rollback controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowPromotionController {
    config: ShadowBurnInConfig,
    epoch: SecurityEpoch,
    state: ShadowLifecycleState,
    calibrator: SplitConformalCalibrator,
    bocpd: DeterministicBocpdDetector,
    burn_in_observations: usize,
    burn_in_nonconforming: usize,
    semantic_divergences: u64,
    saw_mock_observation: bool,
    evidence_chain_head: ContentHash,
    rollback_receipt: Option<Arc<SignedRollbackReceipt>>,
    graduation_certificate: Option<BurnInGraduationCertificate>,
}

impl ShadowPromotionController {
    pub fn new(config: ShadowBurnInConfig, epoch: SecurityEpoch) -> Result<Self, String> {
        if config.min_calibration_observations == 0 || config.min_burn_in_observations == 0 {
            return Err(
                "min_calibration_observations and min_burn_in_observations must be > 0".to_string(),
            );
        }
        let calibrator = SplitConformalCalibrator::new(config.alpha_ppm)?;
        let bocpd = DeterministicBocpdDetector::new(
            config.bocpd_hazard_ppm,
            config.bocpd_prior_alpha,
            config.bocpd_prior_beta,
            config.bocpd_recent_window,
            config.bocpd_max_run_length,
        )?;
        Ok(Self {
            config,
            epoch,
            state: ShadowLifecycleState::Calibrating,
            calibrator,
            bocpd,
            burn_in_observations: 0,
            burn_in_nonconforming: 0,
            semantic_divergences: 0,
            saw_mock_observation: false,
            evidence_chain_head: ContentHash::compute(b"franken-shadow-chain-genesis-v1"),
            rollback_receipt: None,
            graduation_certificate: None,
        })
    }

    #[must_use]
    pub fn state(&self) -> ShadowLifecycleState {
        self.state
    }

    #[must_use]
    pub fn rollback_receipt(&self) -> Option<&SignedRollbackReceipt> {
        self.rollback_receipt.as_deref()
    }

    #[must_use]
    pub fn graduation_certificate(&self) -> Option<&BurnInGraduationCertificate> {
        self.graduation_certificate.as_ref()
    }

    #[must_use]
    pub fn evidence_chain_head(&self) -> ContentHash {
        self.evidence_chain_head
    }

    fn extend_chain(&mut self, obs: &ShadowObservation) {
        let obs_hash = obs.content_hash();
        let mut hasher = Sha256::new();
        hasher.update(b"franken-shadow-chain-step-v1\0");
        hasher.update(self.evidence_chain_head.as_bytes());
        hasher.update(obs_hash.as_bytes());
        self.evidence_chain_head = ContentHash::compute(&hasher.finalize());
    }

    fn trigger_rollback(
        &mut self,
        sequence: u64,
        reason: ShadowRollbackReason,
    ) -> Arc<SignedRollbackReceipt> {
        self.state = ShadowLifecycleState::RolledBack;
        let reason_json = serde_json::to_string(&reason).unwrap_or_default();
        let mut preimage = Sha256::new();
        preimage.update(b"franken-shadow-rollback-preimage-v1\0");
        preimage.update(self.epoch.as_u64().to_le_bytes());
        preimage.update(sequence.to_le_bytes());
        preimage.update(self.evidence_chain_head.as_bytes());
        preimage.update((reason_json.len() as u64).to_le_bytes());
        preimage.update(reason_json.as_bytes());
        let signing_preimage_sha256 = ContentHash::compute(&preimage.finalize());

        let mut receipt_hasher = Sha256::new();
        receipt_hasher.update(SHADOW_PROMOTION_SCHEMA_V1.as_bytes());
        receipt_hasher.update(signing_preimage_sha256.as_bytes());
        let receipt_sha256 = ContentHash::compute(&receipt_hasher.finalize());

        let receipt = Arc::new(SignedRollbackReceipt {
            schema_version: SHADOW_PROMOTION_SCHEMA_V1.to_string(),
            epoch: self.epoch,
            triggering_sequence: sequence,
            reason,
            evidence_chain_head: self.evidence_chain_head,
            receipt_sha256,
            signing_preimage_sha256,
        });
        self.rollback_receipt = Some(Arc::clone(&receipt));
        receipt
    }

    /// Ingest one paired shadow-vs-baseline execution observation.
    pub fn observe(&mut self, obs: &ShadowObservation) -> ShadowStepOutcome {
        if let Some(existing) = self.rollback_receipt.clone() {
            return ShadowStepOutcome::RolledBack(existing);
        }

        self.extend_chain(obs);

        if !obs.real_execution {
            self.saw_mock_observation = true;
            if !self.config.allow_mock_observations {
                let receipt = self.trigger_rollback(
                    obs.sequence,
                    ShadowRollbackReason::MockObservationRejected {
                        sequence: obs.sequence,
                        trace_id: obs.trace_id.clone(),
                    },
                );
                return ShadowStepOutcome::RolledBack(receipt);
            }
        }

        if !obs.semantically_equivalent() {
            self.semantic_divergences = self.semantic_divergences.saturating_add(1);
            let _ = self.bocpd.observe(true);
            let receipt = self.trigger_rollback(
                obs.sequence,
                ShadowRollbackReason::SemanticOrGuardplaneDivergence {
                    sequence: obs.sequence,
                    trace_id: obs.trace_id.clone(),
                    baseline_output_sha256: obs.baseline_output_sha256.clone(),
                    shadow_output_sha256: obs.shadow_output_sha256.clone(),
                    baseline_guardplane_action: obs.baseline_guardplane_action.clone(),
                    shadow_guardplane_action: obs.shadow_guardplane_action.clone(),
                },
            );
            return ShadowStepOutcome::RolledBack(receipt);
        }

        let score = obs.nonconformity_score();

        if self.state == ShadowLifecycleState::Calibrating {
            self.calibrator.observe_score(score);
            let count = self.calibrator.calibration_count();
            if count >= self.config.min_calibration_observations
                && self.calibrator.quantile_threshold().is_some()
            {
                self.state = ShadowLifecycleState::BurnInActive;
            }
            return ShadowStepOutcome::CalibrationRecorded {
                calibration_count: count,
                required: self.config.min_calibration_observations,
            };
        }

        // BurnInActive (or Promoted continuous monitoring).
        self.burn_in_observations = self.burn_in_observations.saturating_add(1);
        let q = self
            .calibrator
            .quantile_threshold()
            .unwrap_or(self.config.max_latency_overhead_ppm);
        let conforming = self
            .calibrator
            .is_conforming(score, self.config.max_latency_overhead_ppm);
        if !conforming {
            self.burn_in_nonconforming = self.burn_in_nonconforming.saturating_add(1);
        }
        let cp_mass = self.bocpd.observe(!conforming);

        if cp_mass >= self.config.bocpd_changepoint_threshold_ppm {
            let receipt = self.trigger_rollback(
                obs.sequence,
                ShadowRollbackReason::BocpdChangepointDetected {
                    sequence: obs.sequence,
                    trace_id: obs.trace_id.clone(),
                    changepoint_mass_ppm: cp_mass,
                    threshold_ppm: self.config.bocpd_changepoint_threshold_ppm,
                    map_run_length: self.bocpd.map_run_length(),
                },
            );
            return ShadowStepOutcome::RolledBack(receipt);
        }

        let empirical_miscoverage_ppm = u64::try_from(
            (self.burn_in_nonconforming as u128 * u128::from(SHADOW_PPM))
                / (self.burn_in_observations.max(1) as u128),
        )
        .unwrap_or(SHADOW_PPM);

        if self.burn_in_observations >= self.config.min_burn_in_observations
            && empirical_miscoverage_ppm > self.config.max_empirical_miscoverage_ppm
        {
            let receipt = self.trigger_rollback(
                obs.sequence,
                ShadowRollbackReason::ConformalMiscoverageExceeded {
                    sequence: obs.sequence,
                    empirical_miscoverage_ppm,
                    max_allowed_ppm: self.config.max_empirical_miscoverage_ppm,
                    conformal_quantile: q,
                },
            );
            return ShadowStepOutcome::RolledBack(receipt);
        }

        if conforming {
            ShadowStepOutcome::BurnInConforming {
                burn_in_count: self.burn_in_observations,
                score,
                conformal_quantile_ppm: q,
                bocpd_changepoint_mass_ppm: cp_mass,
            }
        } else {
            ShadowStepOutcome::BurnInNonconformingWarning {
                burn_in_count: self.burn_in_observations,
                score,
                conformal_quantile_ppm: q,
                empirical_miscoverage_ppm,
                bocpd_changepoint_mass_ppm: cp_mass,
            }
        }
    }

    /// Attempt to graduate from `BurnInActive` to `Promoted`, emitting a
    /// verified [`BurnInGraduationCertificate`]. Fails closed if any precondition
    /// is unmet.
    pub fn evaluate_graduation(&mut self) -> Result<BurnInGraduationCertificate, String> {
        if self.state == ShadowLifecycleState::RolledBack {
            return Err("cannot graduate: shadow controller is rolled back".to_string());
        }
        if self.saw_mock_observation {
            return Err("cannot graduate: mock observations detected".to_string());
        }
        if self.semantic_divergences > 0 {
            return Err(format!(
                "cannot graduate: {} semantic/guardplane divergences observed",
                self.semantic_divergences
            ));
        }
        if self.calibrator.calibration_count() < self.config.min_calibration_observations {
            return Err(format!(
                "cannot graduate: calibration count {} < required {}",
                self.calibrator.calibration_count(),
                self.config.min_calibration_observations
            ));
        }
        let Some(quantile) = self.calibrator.quantile_threshold() else {
            return Err(
                "cannot graduate: calibration set too small for finite conformal quantile"
                    .to_string(),
            );
        };
        if self.burn_in_observations < self.config.min_burn_in_observations {
            return Err(format!(
                "cannot graduate: burn-in count {} < required {}",
                self.burn_in_observations, self.config.min_burn_in_observations
            ));
        }
        let empirical_miscoverage_ppm = u64::try_from(
            (self.burn_in_nonconforming as u128 * u128::from(SHADOW_PPM))
                / (self.burn_in_observations.max(1) as u128),
        )
        .unwrap_or(SHADOW_PPM);
        if empirical_miscoverage_ppm > self.config.max_empirical_miscoverage_ppm {
            return Err(format!(
                "cannot graduate: empirical miscoverage {empirical_miscoverage_ppm}ppm > allowed {}ppm",
                self.config.max_empirical_miscoverage_ppm
            ));
        }
        let final_cp_mass = self.bocpd.recent_changepoint_mass_ppm();
        if final_cp_mass >= self.config.bocpd_changepoint_threshold_ppm {
            return Err(format!(
                "cannot graduate: BOCPD changepoint mass {final_cp_mass}ppm >= threshold {}ppm",
                self.config.bocpd_changepoint_threshold_ppm
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(SHADOW_PROMOTION_SCHEMA_V1.as_bytes());
        hasher.update(self.epoch.as_u64().to_le_bytes());
        hasher.update((self.calibrator.calibration_count() as u64).to_le_bytes());
        hasher.update((self.burn_in_observations as u64).to_le_bytes());
        hasher.update(quantile.to_le_bytes());
        hasher.update(empirical_miscoverage_ppm.to_le_bytes());
        hasher.update(final_cp_mass.to_le_bytes());
        hasher.update(self.evidence_chain_head.as_bytes());
        let certificate_sha256 = ContentHash::compute(&hasher.finalize());

        let cert = BurnInGraduationCertificate {
            schema_version: SHADOW_PROMOTION_SCHEMA_V1.to_string(),
            epoch: self.epoch,
            uses_mocks: false,
            calibration_observations: self.calibrator.calibration_count(),
            burn_in_observations: self.burn_in_observations,
            conformal_quantile_ppm: quantile,
            empirical_miscoverage_ppm,
            final_bocpd_changepoint_mass_ppm: final_cp_mass,
            semantic_divergences: 0,
            evidence_chain_head: self.evidence_chain_head,
            certificate_sha256,
        };
        self.state = ShadowLifecycleState::Promoted;
        self.graduation_certificate = Some(cert.clone());
        Ok(cert)
    }

    /// Apply this controller's live state to [`ShadowAdoptionGates`], transitioning
    /// `no_mock_drill` to `Green` ONLY when a verified non-mock
    /// [`BurnInGraduationCertificate`] has been issued.
    pub fn apply_to_adoption_gates(&self, gates: &mut ShadowAdoptionGates) {
        if let Some(gate) = gates
            .gates
            .iter_mut()
            .find(|gate| gate.gate_id == "no_mock_drill")
        {
            match &self.graduation_certificate {
                Some(cert)
                    if !cert.uses_mocks
                        && cert.semantic_divergences == 0
                        && cert.burn_in_observations >= self.config.min_burn_in_observations
                        && self.state == ShadowLifecycleState::Promoted =>
                {
                    gate.status = GateStatus::Green;
                    gate.last_check = Some(cert.epoch);
                    gate.failure_reason = None;
                }
                _ => {
                    gate.status = GateStatus::Red;
                    gate.last_check = Some(self.epoch);
                    gate.failure_reason = self
                        .rollback_receipt
                        .as_ref()
                        .map(|r| {
                            format!(
                                "rolled back at seq {}: {:?}",
                                r.triggering_sequence, r.reason
                            )
                        })
                        .or_else(|| {
                            Some(format!(
                                "burn-in not yet graduated (state={:?})",
                                self.state
                            ))
                        });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_obs(seq: u64, baseline_us: u64, shadow_us: u64) -> ShadowObservation {
        ShadowObservation {
            sequence: seq,
            trace_id: format!("trace-{seq}"),
            baseline_output_sha256: "aaaa".to_string(),
            shadow_output_sha256: "aaaa".to_string(),
            baseline_guardplane_action: "allow".to_string(),
            shadow_guardplane_action: "allow".to_string(),
            baseline_duration_us: baseline_us,
            shadow_duration_us: shadow_us,
            real_execution: true,
        }
    }

    #[test]
    fn split_conformal_exact_finite_sample_quantile() {
        let mut cal = SplitConformalCalibrator::new(100_000).expect("valid alpha=0.10");
        // For m = 9, ceil(10 * 0.9) = 9 -> 9th order statistic.
        for v in 1..=9 {
            cal.observe_score(v * 10);
        }
        assert_eq!(cal.quantile_threshold(), Some(90));
        // For m = 8, ceil(9 * 0.9) = ceil(8.1) = 9 > 8 -> conservative None.
        let mut small = SplitConformalCalibrator::new(100_000).expect("valid alpha");
        for v in 1..=8 {
            small.observe_score(v * 10);
        }
        assert_eq!(small.quantile_threshold(), None);
    }

    #[test]
    fn bocpd_stays_calm_on_clean_stream_and_fires_on_burst_changepoint() {
        let mut bocpd = DeterministicBocpdDetector::new(25_000, 1, 1, 3, 64).expect("valid bocpd");
        for _ in 0..30 {
            let cp = bocpd.observe(false);
            assert!(
                cp < 300_000,
                "clean stream must not trigger false changepoint alarm: {cp}"
            );
        }
        assert!(bocpd.map_run_length() >= 25);

        // Inject sudden regime shift: consecutive anomalies.
        let mut peak_cp = 0u64;
        for _ in 0..6 {
            peak_cp = peak_cp.max(bocpd.observe(true));
        }
        assert!(
            peak_cp >= 500_000,
            "sudden anomaly burst must drive BOCPD changepoint posterior >= 0.50, got {peak_cp}"
        );
    }

    #[test]
    fn clean_no_mock_burn_in_graduates_and_turns_adoption_gate_green() {
        let cfg = ShadowBurnInConfig::default();
        let mut ctrl = ShadowPromotionController::new(cfg, SecurityEpoch::from_raw(7))
            .expect("init controller");
        for seq in 1..=19 {
            let out = ctrl.observe(&clean_obs(seq, 1000, 1020 + (seq % 30)));
            assert!(matches!(out, ShadowStepOutcome::CalibrationRecorded { .. }));
        }
        assert_eq!(ctrl.state(), ShadowLifecycleState::BurnInActive);

        for seq in 20..=39 {
            let out = ctrl.observe(&clean_obs(seq, 1000, 1015 + (seq % 20)));
            assert!(matches!(out, ShadowStepOutcome::BurnInConforming { .. }));
        }

        let cert = ctrl.evaluate_graduation().expect("must graduate");
        assert!(!cert.uses_mocks);
        assert_eq!(cert.semantic_divergences, 0);
        assert_eq!(cert.burn_in_observations, 20);
        assert_eq!(ctrl.state(), ShadowLifecycleState::Promoted);

        let mut gates = ShadowAdoptionGates::with_default_gates();
        assert_eq!(
            gates.get_gate_status("no_mock_drill"),
            Some(&GateStatus::Red)
        );
        ctrl.apply_to_adoption_gates(&mut gates);
        assert_eq!(
            gates.get_gate_status("no_mock_drill"),
            Some(&GateStatus::Green)
        );
    }

    #[test]
    fn semantic_divergence_and_mock_observations_trigger_signed_rollback() {
        let mut ctrl = ShadowPromotionController::new(
            ShadowBurnInConfig::default(),
            SecurityEpoch::from_raw(3),
        )
        .expect("init");
        let mut mock_obs = clean_obs(1, 1000, 1000);
        mock_obs.real_execution = false;
        let out = ctrl.observe(&mock_obs);
        assert!(matches!(out, ShadowStepOutcome::RolledBack(_)));
        assert_eq!(ctrl.state(), ShadowLifecycleState::RolledBack);
        assert!(ctrl.evaluate_graduation().is_err());

        // Semantic divergence during burn-in triggers immediate signed rollback.
        let mut ctrl2 = ShadowPromotionController::new(
            ShadowBurnInConfig::default(),
            SecurityEpoch::from_raw(4),
        )
        .expect("init");
        for seq in 1..=19 {
            ctrl2.observe(&clean_obs(seq, 1000, 1010));
        }
        let mut bad = clean_obs(20, 1000, 1010);
        bad.shadow_output_sha256 = "bbbb".to_string();
        let outcome = ctrl2.observe(&bad);
        let ShadowStepOutcome::RolledBack(first) = &outcome else {
            panic!("semantic divergence must roll back");
        };
        assert!(matches!(
            first.reason,
            ShadowRollbackReason::SemanticOrGuardplaneDivergence { .. }
        ));
        let ShadowStepOutcome::RolledBack(later) = ctrl2.observe(&clean_obs(21, 1000, 1000)) else {
            panic!("clean observation after rollback must retain the receipt");
        };
        assert!(Arc::ptr_eq(first, &later));
        assert_eq!(first.triggering_sequence, 20);
        assert_eq!(ctrl2.rollback_receipt(), Some(first.as_ref()));
        let wire = serde_json::json!({"RolledBack": first.as_ref()});
        assert_eq!(serde_json::to_value(&outcome).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<ShadowStepOutcome>(wire).unwrap(),
            outcome
        );
        let mut gates = ShadowAdoptionGates::with_default_gates();
        ctrl2.apply_to_adoption_gates(&mut gates);
        assert_eq!(
            gates.get_gate_status("no_mock_drill"),
            Some(&GateStatus::Red)
        );
    }
}
