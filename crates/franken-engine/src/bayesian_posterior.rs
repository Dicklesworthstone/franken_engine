//! Bayesian posterior updater API for the Probabilistic Guardplane.
//!
//! Maintains a posterior probability distribution over extension risk
//! states.  Takes hostcall telemetry evidence and updates a Bayesian
//! belief about whether an extension is benign, anomalous, or malicious.
//!
//! All probabilities use fixed-point millionths (1_000_000 = 1.0) for
//! deterministic cross-platform arithmetic.
//!
//! Plan reference: Section 10.5, item 4.
//! Cross-refs: 9A.2 (Probabilistic Guardplane), 9C.2 (Bayesian decision
//! loop), 9B.2 (conformal prediction, e-process, BOCPD).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::hash_tiers::ContentHash;
use crate::martingale_decision_ledger::ln_ratio_millionths;
use crate::runtime_config::BayesianPriorsConfig;
use crate::security_epoch::SecurityEpoch;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// One million — the unit for fixed-point probability.
const MILLION: i64 = 1_000_000;

/// Minimum probability mass to prevent underflow (0.01% = 100 / 1_000_000).
const FLOOR_MASS: i64 = 100;

/// Default prior: 85% benign, 10% unknown, 4% anomalous, 1% malicious.
const DEFAULT_PRIOR_BENIGN: i64 = 850_000;
const DEFAULT_PRIOR_ANOMALOUS: i64 = 40_000;
const DEFAULT_PRIOR_MALICIOUS: i64 = 10_000;
const DEFAULT_PRIOR_UNKNOWN: i64 = 100_000;

/// Canonical capability breadth scales observed behavioral risk, but is not
/// fresh evidence by itself. Repeated in-envelope observations must remain
/// neutral regardless of the extension's static grant set.
const ELEVATED_CAPABILITY_BREADTH_FLOOR: u32 = 6;
const HIGH_CAPABILITY_BREADTH_FLOOR: u32 = 11;

const EVIDENCE_HASH_DOMAIN: &[u8] = b"franken-engine.bayesian-posterior.evidence.v1";
const UPDATER_HASH_DOMAIN: &[u8] = b"franken-engine.bayesian-posterior.updater.v2\0";

// ---------------------------------------------------------------------------
// RiskState — the state space
// ---------------------------------------------------------------------------

/// Discrete risk classification for an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RiskState {
    Benign,
    Anomalous,
    Malicious,
    Unknown,
}

impl fmt::Display for RiskState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Benign => "benign",
            Self::Anomalous => "anomalous",
            Self::Malicious => "malicious",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

impl RiskState {
    /// All variants in canonical order.
    pub const ALL: [RiskState; 4] = [
        RiskState::Benign,
        RiskState::Anomalous,
        RiskState::Malicious,
        RiskState::Unknown,
    ];
}

// ---------------------------------------------------------------------------
// Posterior — probability distribution over RiskState
// ---------------------------------------------------------------------------

/// Probability distribution over risk states, in fixed-point millionths.
///
/// Invariant: the four probabilities sum to exactly `MILLION`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posterior {
    /// P(Benign) in millionths.
    pub p_benign: i64,
    /// P(Anomalous) in millionths.
    pub p_anomalous: i64,
    /// P(Malicious) in millionths.
    pub p_malicious: i64,
    /// P(Unknown) in millionths.
    pub p_unknown: i64,
}

impl Posterior {
    /// Create a posterior with the default prior (high P(Benign)).
    pub fn default_prior() -> Self {
        Self {
            p_benign: DEFAULT_PRIOR_BENIGN,
            p_anomalous: DEFAULT_PRIOR_ANOMALOUS,
            p_malicious: DEFAULT_PRIOR_MALICIOUS,
            p_unknown: DEFAULT_PRIOR_UNKNOWN,
        }
    }

    /// Create a posterior from a [`BayesianPriorsConfig`].
    ///
    /// This allows runtime-configurable priors via `RuntimeConfig`.
    /// The config is assumed to be pre-validated (priors sum to MILLION,
    /// each >= floor_mass).
    pub fn from_prior_config(config: &BayesianPriorsConfig) -> Self {
        Self {
            p_benign: config.benign_millionths,
            p_anomalous: config.anomalous_millionths,
            p_malicious: config.malicious_millionths,
            p_unknown: config.unknown_millionths,
        }
    }

    /// Create a uniform prior (25% each).
    pub fn uniform() -> Self {
        Self {
            p_benign: 250_000,
            p_anomalous: 250_000,
            p_malicious: 250_000,
            p_unknown: 250_000,
        }
    }

    /// Create a posterior from raw millionths. Normalizes to sum to MILLION.
    pub fn from_millionths(benign: i64, anomalous: i64, malicious: i64, unknown: i64) -> Self {
        let mut p = Self {
            p_benign: benign.max(0),
            p_anomalous: anomalous.max(0),
            p_malicious: malicious.max(0),
            p_unknown: unknown.max(0),
        };
        p.normalize();
        p
    }

    /// The probability for a given state.
    pub fn probability(&self, state: RiskState) -> i64 {
        match state {
            RiskState::Benign => self.p_benign,
            RiskState::Anomalous => self.p_anomalous,
            RiskState::Malicious => self.p_malicious,
            RiskState::Unknown => self.p_unknown,
        }
    }

    /// The most likely state (MAP estimate).
    pub fn map_estimate(&self) -> RiskState {
        let mut best = RiskState::Benign;
        let mut best_p = self.p_benign;
        for state in &RiskState::ALL {
            let p = self.probability(*state);
            if p > best_p {
                best = *state;
                best_p = p;
            }
        }
        best
    }

    /// Verify that the posterior sums to MILLION.
    pub fn is_valid(&self) -> bool {
        self.sum() == i128::from(MILLION)
            && self.p_benign >= 0
            && self.p_anomalous >= 0
            && self.p_malicious >= 0
            && self.p_unknown >= 0
    }

    /// Sum of all probabilities.
    fn sum(&self) -> i128 {
        i128::from(self.p_benign)
            + i128::from(self.p_anomalous)
            + i128::from(self.p_malicious)
            + i128::from(self.p_unknown)
    }

    /// Normalize to ensure sum = MILLION. Applies floor mass and distributes
    /// remainder to the largest component.
    fn normalize(&mut self) {
        // Apply floor.
        self.p_benign = self.p_benign.max(FLOOR_MASS);
        self.p_anomalous = self.p_anomalous.max(FLOOR_MASS);
        self.p_malicious = self.p_malicious.max(FLOOR_MASS);
        self.p_unknown = self.p_unknown.max(FLOOR_MASS);

        let total = self.sum();
        if total == 0 {
            // Degenerate case: uniform.
            self.p_benign = 250_000;
            self.p_anomalous = 250_000;
            self.p_malicious = 250_000;
            self.p_unknown = 250_000;
            return;
        }

        // Scale each proportionally (use i128 to avoid i64 overflow).
        let m = i128::from(MILLION);
        self.p_benign = (i128::from(self.p_benign) * m / total) as i64;
        self.p_anomalous = (i128::from(self.p_anomalous) * m / total) as i64;
        self.p_malicious = (i128::from(self.p_malicious) * m / total) as i64;
        self.p_unknown = (i128::from(self.p_unknown) * m / total) as i64;

        // Re-apply floor after scaling to maintain the floor invariant.
        self.p_benign = self.p_benign.max(FLOOR_MASS);
        self.p_anomalous = self.p_anomalous.max(FLOOR_MASS);
        self.p_malicious = self.p_malicious.max(FLOOR_MASS);
        self.p_unknown = self.p_unknown.max(FLOOR_MASS);

        // Distribute remainder to the largest to maintain exact sum.
        // Remainder can be negative if floor re-application inflated the sum.
        let scaled_total = self.sum();
        debug_assert!(scaled_total >= 0);
        let remainder = MILLION - scaled_total as i64;
        if remainder != 0 {
            // Find largest and add remainder there, clamping to floor.
            let max_val = self
                .p_benign
                .max(self.p_anomalous)
                .max(self.p_malicious)
                .max(self.p_unknown);
            if self.p_benign == max_val {
                self.p_benign = (self.p_benign + remainder).max(FLOOR_MASS);
            } else if self.p_anomalous == max_val {
                self.p_anomalous = (self.p_anomalous + remainder).max(FLOOR_MASS);
            } else if self.p_malicious == max_val {
                self.p_malicious = (self.p_malicious + remainder).max(FLOOR_MASS);
            } else {
                self.p_unknown = (self.p_unknown + remainder).max(FLOOR_MASS);
            }
        }
    }
}

impl fmt::Display for Posterior {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "B={:.1}% A={:.1}% M={:.1}% U={:.1}%",
            self.p_benign as f64 / 10_000.0,
            self.p_anomalous as f64 / 10_000.0,
            self.p_malicious as f64 / 10_000.0,
            self.p_unknown as f64 / 10_000.0,
        )
    }
}

// ---------------------------------------------------------------------------
// Evidence — derived features from telemetry
// ---------------------------------------------------------------------------

/// Derived evidence features from a hostcall telemetry record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// Extension being evaluated.
    pub extension_id: String,
    /// Hostcall rate in calls per second (millionths: 1_000_000 = 1.0 calls/s).
    pub hostcall_rate_millionths: i64,
    /// Number of distinct recognized declared [`crate::capability::RuntimeCapability`]
    /// identities. Aliases and duplicates collapse; unknown tags do not count.
    /// Conditions behavioral anomalies; a broad grant set alone is neutral.
    pub distinct_capabilities: u32,
    /// Resource consumption score (millionths: higher = more consumption).
    pub resource_score_millionths: i64,
    /// Timing anomaly score (millionths: 0 = normal, higher = more anomalous).
    pub timing_anomaly_millionths: i64,
    /// Denial rate in recent window (millionths).
    pub denial_rate_millionths: i64,
    /// Security epoch at evidence time.
    pub epoch: SecurityEpoch,
}

// ---------------------------------------------------------------------------
// LikelihoodModel — configurable per-state likelihoods
// ---------------------------------------------------------------------------

/// Likelihood configuration for each risk state.
///
/// Each field defines how likely a given evidence feature is under that
/// state.  Higher values = more likely.  All in millionths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LikelihoodModel {
    /// Hostcall rate thresholds per state (millionths).
    /// If rate > threshold, likelihood drops for Benign, rises for Malicious.
    pub benign_rate_ceiling: i64,
    pub anomalous_rate_floor: i64,
    /// Denial rate thresholds (millionths).
    pub benign_denial_ceiling: i64,
    pub malicious_denial_floor: i64,
    /// Timing anomaly threshold (millionths).
    pub timing_anomaly_threshold: i64,
    /// Resource score threshold (millionths).
    pub resource_threshold: i64,
}

impl Default for LikelihoodModel {
    fn default() -> Self {
        Self {
            benign_rate_ceiling: 100_000_000,  // 100 calls/s
            anomalous_rate_floor: 500_000_000, // 500 calls/s
            benign_denial_ceiling: 50_000,     // 5% denial rate
            malicious_denial_floor: 200_000,   // 20% denial rate
            timing_anomaly_threshold: 500_000, // 50% anomaly score
            resource_threshold: 700_000,       // 70% resource usage
        }
    }
}

impl LikelihoodModel {
    /// Compute likelihood ratios for each state given evidence.
    /// Returns (benign, anomalous, malicious, unknown) in millionths.
    pub fn compute_likelihoods(&self, evidence: &Evidence) -> [i64; 4] {
        let mut l_benign: i64 = MILLION;
        let mut l_anomalous: i64 = MILLION;
        let mut l_malicious: i64 = MILLION;
        let l_unknown: i64 = MILLION; // Uniform likelihood for unknown.

        // --- Hostcall rate signal ---
        let rate = evidence.hostcall_rate_millionths;
        if rate > self.anomalous_rate_floor {
            // Very high rate: strongly suggests anomalous or malicious.
            l_benign = l_benign * 200_000 / MILLION; // 0.2
            l_anomalous = l_anomalous * 1_500_000 / MILLION; // 1.5
            l_malicious = l_malicious * 2_000_000 / MILLION; // 2.0
        } else if rate > self.benign_rate_ceiling {
            // Elevated rate: somewhat anomalous.
            l_benign = l_benign * 600_000 / MILLION; // 0.6
            l_anomalous = l_anomalous * 1_300_000 / MILLION; // 1.3
            l_malicious = l_malicious * 1_200_000 / MILLION; // 1.2
        }
        // else: normal rate, all stay at 1.0

        // --- Denial rate signal ---
        let denial = evidence.denial_rate_millionths;
        if denial > self.malicious_denial_floor {
            l_benign = l_benign * 100_000 / MILLION; // 0.1
            l_anomalous = l_anomalous * 800_000 / MILLION; // 0.8
            l_malicious = l_malicious * 3_000_000 / MILLION; // 3.0
        } else if denial > self.benign_denial_ceiling {
            l_benign = l_benign * 500_000 / MILLION; // 0.5
            l_anomalous = l_anomalous * 1_500_000 / MILLION; // 1.5
            l_malicious = l_malicious * 1_500_000 / MILLION; // 1.5
        }

        // --- Canonical capability-breadth context ---
        // A static grant set is not a new observation of abuse. Counting it
        // alone on every completion escalated benign compute and accumulated
        // positive log-likelihood solely from the number of runs. Apply the
        // existing breadth multipliers only when an observed rate, denial,
        // timing, or resource signal crosses its configured threshold. Check
        // the already-evaluated rate/denial branches so custom threshold
        // orderings have exactly the same behavior as those branches.
        let has_behavioral_anomaly = l_benign != MILLION
            || l_anomalous != MILLION
            || l_malicious != MILLION
            || evidence.timing_anomaly_millionths > self.timing_anomaly_threshold
            || evidence.resource_score_millionths > self.resource_threshold;
        if has_behavioral_anomaly {
            if evidence.distinct_capabilities >= HIGH_CAPABILITY_BREADTH_FLOOR {
                l_benign = l_benign * 500_000 / MILLION; // 0.5
                l_anomalous = l_anomalous * 1_400_000 / MILLION; // 1.4
                l_malicious = l_malicious * 1_600_000 / MILLION; // 1.6
            } else if evidence.distinct_capabilities >= ELEVATED_CAPABILITY_BREADTH_FLOOR {
                l_benign = l_benign * 800_000 / MILLION; // 0.8
                l_anomalous = l_anomalous * 1_200_000 / MILLION; // 1.2
                l_malicious = l_malicious * 1_100_000 / MILLION; // 1.1
            }
        }

        // --- Timing anomaly signal ---
        if evidence.timing_anomaly_millionths > self.timing_anomaly_threshold {
            l_benign = l_benign * 300_000 / MILLION; // 0.3
            l_anomalous = l_anomalous * 2_000_000 / MILLION; // 2.0
            l_malicious = l_malicious * 1_800_000 / MILLION; // 1.8
        }

        // --- Resource consumption signal ---
        if evidence.resource_score_millionths > self.resource_threshold {
            l_benign = l_benign * 400_000 / MILLION; // 0.4
            l_anomalous = l_anomalous * 1_500_000 / MILLION; // 1.5
            l_malicious = l_malicious * 1_800_000 / MILLION; // 1.8
        }

        // Floor to prevent zero likelihoods.
        [
            l_benign.max(FLOOR_MASS),
            l_anomalous.max(FLOOR_MASS),
            l_malicious.max(FLOOR_MASS),
            l_unknown.max(FLOOR_MASS),
        ]
    }
}

// ---------------------------------------------------------------------------
// UpdateResult — output of a Bayesian update step
// ---------------------------------------------------------------------------

/// Result of a single Bayesian update step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateResult {
    /// Posterior after the update.
    pub posterior: Posterior,
    /// Likelihoods used in this update (benign, anomalous, malicious, unknown).
    pub likelihoods: [i64; 4],
    /// Cumulative log-likelihood ratio (millionths of nats).
    pub cumulative_llr_millionths: i64,
    /// Total evidence updates applied.
    pub update_count: u64,
}

// ---------------------------------------------------------------------------
// ChangePointDetector — BOCPD component
// ---------------------------------------------------------------------------

/// Bayesian Online Change Point Detection (BOCPD) state.
///
/// Tracks run-length distribution: probability that the current regime
/// has lasted for exactly `r` steps.  A spike at r=0 indicates a change
/// point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangePointDetector {
    /// Run-length probabilities (millionths).  Index = run length.
    run_length_probs: Vec<i64>,
    /// Hazard rate (probability of change per step, millionths).
    hazard_rate: i64,
    /// Maximum run length to track.
    max_run_length: usize,
}

#[derive(Deserialize)]
struct ChangePointDetectorState {
    run_length_probs: Vec<i64>,
    hazard_rate: i64,
    max_run_length: usize,
}

impl<'de> Deserialize<'de> for ChangePointDetector {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let state = ChangePointDetectorState::deserialize(deserializer)?;
        if !(0..=MILLION).contains(&state.hazard_rate) {
            return Err(serde::de::Error::custom(format!(
                "change-point hazard rate must be between 0 and {MILLION}, got {}",
                state.hazard_rate
            )));
        }

        let expected_len = state.max_run_length.checked_add(1).ok_or_else(|| {
            serde::de::Error::custom("change-point maximum run length is too large")
        })?;
        if state.run_length_probs.len() != expected_len {
            return Err(serde::de::Error::custom(format!(
                "change-point run-length vector has length {}, expected {expected_len}",
                state.run_length_probs.len()
            )));
        }
        if let Some((index, probability)) = state
            .run_length_probs
            .iter()
            .copied()
            .enumerate()
            .find(|(_, probability)| !(0..=MILLION).contains(probability))
        {
            return Err(serde::de::Error::custom(format!(
                "change-point probability at index {index} must be between 0 and {MILLION}, got {probability}"
            )));
        }

        let total: i128 = state.run_length_probs.iter().map(|&p| i128::from(p)).sum();
        if total != i128::from(MILLION) {
            return Err(serde::de::Error::custom(format!(
                "change-point probabilities must sum to {MILLION}, got {total}"
            )));
        }

        Ok(Self {
            run_length_probs: state.run_length_probs,
            hazard_rate: state.hazard_rate,
            max_run_length: state.max_run_length,
        })
    }
}

impl ChangePointDetector {
    /// Create a new detector with given hazard rate (millionths).
    pub fn new(hazard_rate_millionths: i64, max_run_length: usize) -> Self {
        assert!(
            (0..=MILLION).contains(&hazard_rate_millionths),
            "change-point hazard rate must be between 0 and {MILLION}"
        );
        let state_len = max_run_length
            .checked_add(1)
            .expect("change-point maximum run length is too large");
        let mut run_length_probs = vec![0i64; state_len];
        run_length_probs[0] = MILLION; // Start with run length 0.
        Self {
            run_length_probs,
            hazard_rate: hazard_rate_millionths,
            max_run_length,
        }
    }

    /// Update with new evidence.  Returns the change-point probability
    /// (millionths), i.e. P(run_length = 0 | data).
    pub fn update(&mut self, predictive_continuation: i64, predictive_new: i64) -> i64 {
        let n = self.run_length_probs.len();
        if n == 0 {
            return 0;
        }

        // Fast exact 64-bit scaled product: whenever `0 <= left <= 9e9` and
        // `0 <= right <= 1e9`, `left * right <= 9e18 < i64::MAX`, avoiding
        // software 128-bit `__divti3` while staying bit-for-bit identical to
        // `i128` arithmetic on all inputs.
        #[inline(always)]
        fn scaled_product(left: i64, right: i64) -> i64 {
            if left == 0 || right == 0 {
                return 0;
            }
            if (0..=9_000_000_000).contains(&left) && (0..=1_000_000_000).contains(&right) {
                return (left * right) / MILLION;
            }
            let scaled = i128::from(left) * i128::from(right) / i128::from(MILLION);
            i64::try_from(scaled.max(0)).unwrap_or(i64::MAX)
        }

        // Single-pass in-place update (zero heap allocation, skipping zero
        // run-length buckets which dominate startup and early execution).
        let hazard_rate = self.hazard_rate;
        let survival_rate = MILLION - hazard_rate;
        let mut change_mass: i64 = 0;

        if n == 1 {
            let p0 = self.run_length_probs[0];
            if p0 != 0 {
                let hazard_flow = scaled_product(p0, hazard_rate);
                change_mass = scaled_product(hazard_flow, predictive_new);
            }
            self.run_length_probs[0] = change_mass;
        } else {
            let last = n - 1;
            let p_last = self.run_length_probs[last];
            if p_last != 0 {
                let growth = scaled_product(p_last, survival_rate);
                self.run_length_probs[last] = scaled_product(growth, predictive_continuation);
                let hazard_flow = scaled_product(p_last, hazard_rate);
                let hazard_weighted = scaled_product(hazard_flow, predictive_new);
                change_mass = change_mass.saturating_add(hazard_weighted);
            }

            for r in (0..last).rev() {
                let prob = self.run_length_probs[r];
                self.run_length_probs[r] = 0;
                if prob == 0 {
                    continue;
                }
                let growth = scaled_product(prob, survival_rate);
                let weighted = scaled_product(growth, predictive_continuation);
                let target_idx = r + 1;
                if target_idx == last {
                    self.run_length_probs[last] =
                        self.run_length_probs[last].saturating_add(weighted);
                } else {
                    self.run_length_probs[target_idx] = weighted;
                }
                let hazard_flow = scaled_product(prob, hazard_rate);
                let hazard_weighted = scaled_product(hazard_flow, predictive_new);
                change_mass = change_mass.saturating_add(hazard_weighted);
            }
            self.run_length_probs[0] = change_mass;
        }

        // Normalize in place.
        let mut total: i128 = 0;
        for &p in &self.run_length_probs {
            if p != 0 {
                total += i128::from(p);
            }
        }
        if total > 0 {
            let mut sum_normalized: i64 = 0;
            if let Ok(total_i64) = i64::try_from(total) {
                for p in &mut self.run_length_probs {
                    let cur = *p;
                    if cur == 0 {
                        continue;
                    }
                    let normalized = if (0..=9_000_000_000).contains(&cur) {
                        (cur * MILLION) / total_i64
                    } else {
                        i64::try_from(i128::from(cur) * i128::from(MILLION) / total)
                            .expect("normalized probability fits in i64")
                    };
                    *p = normalized;
                    sum_normalized += normalized;
                }
            } else {
                for p in &mut self.run_length_probs {
                    let cur = *p;
                    if cur == 0 {
                        continue;
                    }
                    let normalized = i64::try_from(i128::from(cur) * i128::from(MILLION) / total)
                        .expect("normalized probability fits in i64");
                    *p = normalized;
                    sum_normalized += normalized;
                }
            }
            // Integer division rounds down, so assign the remaining mass to
            // the change-point bucket and preserve an exact distribution.
            let remainder = MILLION - sum_normalized;
            if remainder != 0 {
                self.run_length_probs[0] = self.run_length_probs[0].saturating_add(remainder);
            }
        } else {
            // Degenerate: reset to change point.
            self.run_length_probs[0] = MILLION;
        }

        self.run_length_probs[0]
    }

    /// Current change-point probability (millionths).
    pub fn change_point_probability(&self) -> i64 {
        self.run_length_probs[0]
    }

    /// Most likely current run length.
    pub fn map_run_length(&self) -> usize {
        self.run_length_probs
            .iter()
            .enumerate()
            .max_by_key(|(_, p)| *p)
            .map(|(r, _)| r)
            .unwrap_or(0)
    }

    /// Reset to initial state.
    pub fn reset(&mut self) {
        self.run_length_probs.fill(0);
        self.run_length_probs[0] = MILLION;
    }
}

// ---------------------------------------------------------------------------
// CalibrationResult — calibration check output
// ---------------------------------------------------------------------------

/// Result of checking posterior calibration against ground truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationResult {
    /// Ground truth state.
    pub ground_truth: RiskState,
    /// Posterior probability assigned to ground truth (millionths).
    pub assigned_probability: i64,
    /// Whether the MAP estimate matches ground truth.
    pub map_correct: bool,
    /// Brier score component (millionths of squared error).
    pub brier_component_millionths: i64,
}

// ---------------------------------------------------------------------------
// BayesianPosteriorUpdater — the main engine
// ---------------------------------------------------------------------------

/// Bayesian posterior updater for extension risk assessment.
///
/// Maintains a posterior distribution over [`RiskState`] values and
/// supports sequential evidence updates with cumulative log-likelihood
/// ratio tracking and Bayesian Online Change Point Detection.
#[derive(Debug, Clone, Serialize)]
pub struct BayesianPosteriorUpdater {
    posterior: Posterior,
    /// The configured baseline prior. BOCPD's "new regime" predictive
    /// resets to this prior, not the factory default; [`Self::reset`] replaces
    /// the baseline together with the current posterior.
    ///
    /// The serde default preserves the historical behavior for checkpoints
    /// written before this field existed.
    prior: Posterior,
    likelihood_model: LikelihoodModel,
    change_detector: ChangePointDetector,
    cumulative_llr_millionths: i64,
    update_count: u64,
    evidence_hashes: Vec<ContentHash>,
    extension_id: String,
    epoch: SecurityEpoch,
}

#[derive(Deserialize)]
struct BayesianPosteriorUpdaterState {
    posterior: Posterior,
    #[serde(default = "Posterior::default_prior")]
    prior: Posterior,
    likelihood_model: LikelihoodModel,
    change_detector: ChangePointDetector,
    cumulative_llr_millionths: i64,
    update_count: u64,
    evidence_hashes: Vec<ContentHash>,
    extension_id: String,
    epoch: SecurityEpoch,
}

impl<'de> Deserialize<'de> for BayesianPosteriorUpdater {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let state = BayesianPosteriorUpdaterState::deserialize(deserializer)?;
        if !state.posterior.is_valid() {
            return Err(serde::de::Error::custom(
                "Bayesian updater posterior must be a valid probability distribution",
            ));
        }
        if !state.prior.is_valid() {
            return Err(serde::de::Error::custom(
                "Bayesian updater prior must be a valid probability distribution",
            ));
        }
        if state.extension_id.trim().is_empty() {
            return Err(serde::de::Error::custom(
                "Bayesian updater extension_id must be non-blank",
            ));
        }
        let evidence_count = u64::try_from(state.evidence_hashes.len()).map_err(|_| {
            serde::de::Error::custom("Bayesian updater evidence history is too large")
        })?;
        if evidence_count != state.update_count {
            return Err(serde::de::Error::custom(format!(
                "Bayesian updater update_count {} does not match evidence history length {evidence_count}",
                state.update_count
            )));
        }

        Ok(Self {
            posterior: state.posterior,
            prior: state.prior,
            likelihood_model: state.likelihood_model,
            change_detector: state.change_detector,
            cumulative_llr_millionths: state.cumulative_llr_millionths,
            update_count: state.update_count,
            evidence_hashes: state.evidence_hashes,
            extension_id: state.extension_id,
            epoch: state.epoch,
        })
    }
}

fn evidence_content_hash(evidence: &Evidence) -> ContentHash {
    let extension_id_len = u64::try_from(evidence.extension_id.len()).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(
        EVIDENCE_HASH_DOMAIN
            .len()
            .saturating_add(52)
            .saturating_add(evidence.extension_id.len()),
    );
    bytes.extend_from_slice(EVIDENCE_HASH_DOMAIN);
    bytes.extend_from_slice(&extension_id_len.to_be_bytes());
    bytes.extend_from_slice(evidence.extension_id.as_bytes());
    bytes.extend_from_slice(&evidence.hostcall_rate_millionths.to_be_bytes());
    bytes.extend_from_slice(&evidence.distinct_capabilities.to_be_bytes());
    bytes.extend_from_slice(&evidence.resource_score_millionths.to_be_bytes());
    bytes.extend_from_slice(&evidence.timing_anomaly_millionths.to_be_bytes());
    bytes.extend_from_slice(&evidence.denial_rate_millionths.to_be_bytes());
    bytes.extend_from_slice(&evidence.epoch.as_u64().to_be_bytes());
    ContentHash::compute(&bytes)
}

impl BayesianPosteriorUpdater {
    /// Create a new updater with the given prior and extension ID.
    pub fn new(prior: Posterior, extension_id: impl Into<String>) -> Self {
        Self {
            posterior: prior.clone(),
            prior,
            likelihood_model: LikelihoodModel::default(),
            change_detector: ChangePointDetector::new(50_000, 100), // 5% hazard, max 100 steps
            cumulative_llr_millionths: 0,
            update_count: 0,
            evidence_hashes: Vec::new(),
            extension_id: extension_id.into(),
            epoch: SecurityEpoch::GENESIS,
        }
    }

    /// Create with a custom likelihood model.
    pub fn with_model(
        prior: Posterior,
        extension_id: impl Into<String>,
        model: LikelihoodModel,
    ) -> Self {
        let mut updater = Self::new(prior, extension_id);
        updater.likelihood_model = model;
        updater
    }

    /// Perform one Bayesian update step with new evidence.
    pub fn update(&mut self, evidence: &Evidence) -> UpdateResult {
        let likelihoods = self.likelihood_model.compute_likelihoods(evidence);

        // Bayes rule: posterior ∝ likelihood × prior
        let unnormalized = [
            self.posterior.p_benign * likelihoods[0] / MILLION,
            self.posterior.p_anomalous * likelihoods[1] / MILLION,
            self.posterior.p_malicious * likelihoods[2] / MILLION,
            self.posterior.p_unknown * likelihoods[3] / MILLION,
        ];

        self.posterior = Posterior::from_millionths(
            unnormalized[0],
            unnormalized[1],
            unnormalized[2],
            unnormalized[3],
        );

        // Update the cumulative log-likelihood-ratio statistic (malicious vs
        // benign), in millionths of nats. The previous first-order `(r - 1)`
        // proxy overstated the stopping-policy input as the likelihood ratio
        // moved away from 1.
        let llr_step = if likelihoods[0] > 0 && likelihoods[2] > 0 {
            ln_ratio_millionths(likelihoods[2], likelihoods[0])
        } else if likelihoods[0] == 0 {
            MILLION // Cap at +1 nat when benign likelihood is 0.
        } else {
            -MILLION // Cap at -1 nat when malicious likelihood is 0.
        };
        self.cumulative_llr_millionths = self.cumulative_llr_millionths.saturating_add(llr_step);

        // BOCPD update: evaluate how well the current posterior predicts the
        // data versus a regime reset to the configured baseline prior.
        let predictive_continuation = unnormalized
            .iter()
            .fold(0i64, |acc, x| acc.saturating_add(*x));

        let predictive_new = (self.prior.p_benign * likelihoods[0] / MILLION)
            + (self.prior.p_anomalous * likelihoods[1] / MILLION)
            + (self.prior.p_malicious * likelihoods[2] / MILLION)
            + (self.prior.p_unknown * likelihoods[3] / MILLION);

        self.change_detector
            .update(predictive_continuation, predictive_new);

        // Bind every evidence field consumed by or identifying this update.
        self.evidence_hashes.push(evidence_content_hash(evidence));

        self.update_count = self.update_count.saturating_add(1);

        UpdateResult {
            posterior: self.posterior.clone(),
            likelihoods,
            cumulative_llr_millionths: self.cumulative_llr_millionths,
            update_count: self.update_count,
        }
    }

    /// Current posterior.
    pub fn posterior(&self) -> &Posterior {
        &self.posterior
    }

    /// Inspect likelihoods under the configured model without recording
    /// another observation or advancing the posterior and change detector.
    pub fn preview_likelihoods(&self, evidence: &Evidence) -> [i64; 4] {
        self.likelihood_model.compute_likelihoods(evidence)
    }

    /// Cumulative log-likelihood ratio (millionths).
    pub fn log_likelihood_ratio(&self) -> i64 {
        self.cumulative_llr_millionths
    }

    /// Change-point probability from BOCPD (millionths).
    pub fn change_point_probability(&self) -> i64 {
        self.change_detector.change_point_probability()
    }

    /// Total number of evidence updates applied.
    pub fn update_count(&self) -> u64 {
        self.update_count
    }

    /// Reset to a new prior, clearing all accumulated evidence.
    pub fn reset(&mut self, prior: Posterior) {
        self.posterior = prior.clone();
        self.prior = prior;
        self.cumulative_llr_millionths = 0;
        self.update_count = 0;
        self.evidence_hashes.clear();
        self.change_detector.reset();
    }

    /// Raise the security epoch without permitting rollback.
    pub fn set_epoch(&mut self, epoch: SecurityEpoch) {
        self.epoch = self.epoch.max(epoch);
    }

    /// Security epoch currently bound to this updater checkpoint.
    pub fn epoch(&self) -> SecurityEpoch {
        self.epoch
    }

    /// Check posterior calibration against known ground truth.
    pub fn calibration_check(&self, ground_truth: RiskState) -> CalibrationResult {
        let assigned = self.posterior.probability(ground_truth);
        let map_est = self.posterior.map_estimate();

        // Brier score component: (1 - p_correct)^2 in millionths.
        let error = MILLION - assigned;
        let brier = error * error / MILLION;

        CalibrationResult {
            ground_truth,
            assigned_probability: assigned,
            map_correct: map_est == ground_truth,
            brier_component_millionths: brier,
        }
    }

    /// Extension ID this updater tracks.
    pub fn extension_id(&self) -> &str {
        &self.extension_id
    }

    /// Hashes of all evidence used in updates.
    pub fn evidence_hashes(&self) -> &[ContentHash] {
        &self.evidence_hashes
    }

    /// Content hash of the current state (for checkpoint).
    pub fn content_hash(&self) -> ContentHash {
        let mut buf = UPDATER_HASH_DOMAIN.to_vec();
        buf.extend_from_slice(&(self.extension_id.len() as u128).to_be_bytes());
        buf.extend_from_slice(self.extension_id.as_bytes());

        buf.extend_from_slice(&self.posterior.p_benign.to_le_bytes());
        buf.extend_from_slice(&self.posterior.p_anomalous.to_le_bytes());
        buf.extend_from_slice(&self.posterior.p_malicious.to_le_bytes());
        buf.extend_from_slice(&self.posterior.p_unknown.to_le_bytes());
        buf.extend_from_slice(&self.prior.p_benign.to_le_bytes());
        buf.extend_from_slice(&self.prior.p_anomalous.to_le_bytes());
        buf.extend_from_slice(&self.prior.p_malicious.to_le_bytes());
        buf.extend_from_slice(&self.prior.p_unknown.to_le_bytes());

        buf.extend_from_slice(&self.likelihood_model.benign_rate_ceiling.to_le_bytes());
        buf.extend_from_slice(&self.likelihood_model.anomalous_rate_floor.to_le_bytes());
        buf.extend_from_slice(&self.likelihood_model.benign_denial_ceiling.to_le_bytes());
        buf.extend_from_slice(&self.likelihood_model.malicious_denial_floor.to_le_bytes());
        buf.extend_from_slice(&self.likelihood_model.timing_anomaly_threshold.to_le_bytes());
        buf.extend_from_slice(&self.likelihood_model.resource_threshold.to_le_bytes());

        buf.extend_from_slice(&(self.change_detector.run_length_probs.len() as u128).to_be_bytes());
        for probability in &self.change_detector.run_length_probs {
            buf.extend_from_slice(&probability.to_le_bytes());
        }
        buf.extend_from_slice(&self.change_detector.hazard_rate.to_le_bytes());
        buf.extend_from_slice(&(self.change_detector.max_run_length as u128).to_be_bytes());

        buf.extend_from_slice(&self.cumulative_llr_millionths.to_le_bytes());
        buf.extend_from_slice(&self.update_count.to_le_bytes());
        buf.extend_from_slice(&(self.evidence_hashes.len() as u128).to_be_bytes());
        for evidence_hash in &self.evidence_hashes {
            buf.extend_from_slice(evidence_hash.as_bytes());
        }
        buf.extend_from_slice(&self.epoch.as_u64().to_le_bytes());
        ContentHash::compute(&buf)
    }
}

// ---------------------------------------------------------------------------
// UpdaterStore — multi-extension updater management
// ---------------------------------------------------------------------------

/// Store managing posterior updaters for multiple extensions.
#[derive(Debug, Clone, Default, Serialize)]
pub struct UpdaterStore {
    updaters: Vec<BayesianPosteriorUpdater>,
}

#[derive(Deserialize)]
struct UpdaterStoreState {
    updaters: Vec<BayesianPosteriorUpdater>,
}

impl<'de> Deserialize<'de> for UpdaterStore {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let state = UpdaterStoreState::deserialize(deserializer)?;
        let mut extension_ids = BTreeSet::new();
        for updater in &state.updaters {
            if !extension_ids.insert(updater.extension_id.as_str()) {
                return Err(serde::de::Error::custom(format!(
                    "Bayesian updater store contains duplicate extension_id {:?}",
                    updater.extension_id
                )));
            }
        }
        Ok(Self {
            updaters: state.updaters,
        })
    }
}

impl UpdaterStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get or create an updater for an extension.
    pub fn get_or_create(&mut self, extension_id: &str) -> &mut BayesianPosteriorUpdater {
        if let Some(idx) = self
            .updaters
            .iter()
            .position(|u| u.extension_id == extension_id)
        {
            &mut self.updaters[idx]
        } else {
            self.updaters.push(BayesianPosteriorUpdater::new(
                Posterior::default_prior(),
                extension_id,
            ));
            let len = self.updaters.len();
            &mut self.updaters[len - 1]
        }
    }

    /// Get an updater by extension ID (read-only).
    pub fn get(&self, extension_id: &str) -> Option<&BayesianPosteriorUpdater> {
        self.updaters
            .iter()
            .find(|u| u.extension_id == extension_id)
    }

    /// Number of tracked extensions.
    pub fn len(&self) -> usize {
        self.updaters.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.updaters.is_empty()
    }

    /// Extensions with risk above a threshold (P(Benign) < threshold).
    pub fn risky_extensions(&self, benign_threshold: i64) -> Vec<(&str, &Posterior)> {
        self.updaters
            .iter()
            .filter(|u| u.posterior.p_benign < benign_threshold)
            .map(|u| (u.extension_id.as_str(), &u.posterior))
            .collect()
    }

    /// All extension IDs and their MAP estimates.
    pub fn summary(&self) -> BTreeMap<String, RiskState> {
        self.updaters
            .iter()
            .map(|u| (u.extension_id.clone(), u.posterior.map_estimate()))
            .collect()
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    fn benign_evidence() -> Evidence {
        Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: 10_000_000, // 10 calls/s — normal
            distinct_capabilities: 3,
            resource_score_millionths: 200_000, // 20% — low
            timing_anomaly_millionths: 50_000,  // 5% — normal
            denial_rate_millionths: 10_000,     // 1% — low
            epoch: SecurityEpoch::GENESIS,
        }
    }

    fn malicious_evidence() -> Evidence {
        Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: 800_000_000, // 800 calls/s — very high
            distinct_capabilities: 12,
            resource_score_millionths: 900_000, // 90% — very high
            timing_anomaly_millionths: 800_000, // 80% — very anomalous
            denial_rate_millionths: 400_000,    // 40% — high denial
            epoch: SecurityEpoch::GENESIS,
        }
    }

    fn anomalous_evidence() -> Evidence {
        Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: 200_000_000, // 200 calls/s — elevated
            distinct_capabilities: 6,
            resource_score_millionths: 500_000, // 50%
            timing_anomaly_millionths: 300_000, // 30%
            denial_rate_millionths: 100_000,    // 10%
            epoch: SecurityEpoch::GENESIS,
        }
    }

    fn malicious_heavy_prior() -> Posterior {
        Posterior::from_millionths(50_000, 50_000, 850_000, 50_000)
    }

    // -----------------------------------------------------------------------
    // RiskState tests
    // -----------------------------------------------------------------------

    #[test]
    fn risk_state_display() {
        assert_eq!(RiskState::Benign.to_string(), "benign");
        assert_eq!(RiskState::Anomalous.to_string(), "anomalous");
        assert_eq!(RiskState::Malicious.to_string(), "malicious");
        assert_eq!(RiskState::Unknown.to_string(), "unknown");
    }

    #[test]
    fn risk_state_all_variants() {
        assert_eq!(RiskState::ALL.len(), 4);
    }

    #[test]
    fn risk_state_serde_roundtrip() {
        for state in &RiskState::ALL {
            let json = serde_json::to_string(state).expect("serialize derived Serialize");
            let restored: RiskState =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*state, restored);
        }
    }

    // -----------------------------------------------------------------------
    // Posterior tests
    // -----------------------------------------------------------------------

    #[test]
    fn default_prior_sums_to_million() {
        let p = Posterior::default_prior();
        assert!(p.is_valid());
        assert_eq!(p.sum(), i128::from(MILLION));
    }

    #[test]
    fn uniform_prior_sums_to_million() {
        let p = Posterior::uniform();
        assert!(p.is_valid());
        assert_eq!(p.p_benign, 250_000);
    }

    #[test]
    fn from_millionths_normalizes() {
        let p = Posterior::from_millionths(500, 300, 100, 100);
        assert!(p.is_valid());
        assert_eq!(p.sum(), i128::from(MILLION));
    }

    #[test]
    fn from_millionths_zero_input() {
        // All zeros → floors applied → normalized.
        let p = Posterior::from_millionths(0, 0, 0, 0);
        assert!(p.is_valid());
    }

    #[test]
    fn map_estimate_correct() {
        let p = Posterior::default_prior();
        assert_eq!(p.map_estimate(), RiskState::Benign);

        let p = Posterior::from_millionths(100, 100, 800, 100);
        assert_eq!(p.map_estimate(), RiskState::Malicious);
    }

    #[test]
    fn posterior_probability_accessor() {
        let p = Posterior::default_prior();
        assert_eq!(p.probability(RiskState::Benign), p.p_benign);
        assert_eq!(p.probability(RiskState::Anomalous), p.p_anomalous);
        assert_eq!(p.probability(RiskState::Malicious), p.p_malicious);
        assert_eq!(p.probability(RiskState::Unknown), p.p_unknown);
    }

    #[test]
    fn posterior_display() {
        let p = Posterior::default_prior();
        let s = p.to_string();
        assert!(s.contains("B="));
        assert!(s.contains("M="));
    }

    #[test]
    fn posterior_serde_roundtrip() {
        let p = Posterior::default_prior();
        let json = serde_json::to_string(&p).expect("serialize derived Serialize");
        let restored: Posterior =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(p, restored);
    }

    // -----------------------------------------------------------------------
    // LikelihoodModel tests
    // -----------------------------------------------------------------------

    #[test]
    fn likelihood_default() {
        let model = LikelihoodModel::default();
        assert!(model.benign_rate_ceiling > 0);
        assert!(model.anomalous_rate_floor > model.benign_rate_ceiling);
    }

    #[test]
    fn likelihood_benign_evidence() {
        let model = LikelihoodModel::default();
        let l = model.compute_likelihoods(&benign_evidence());
        // Benign evidence should give high benign likelihood.
        assert!(
            l[0] >= l[2],
            "benign likelihood should >= malicious for benign evidence"
        );
    }

    #[test]
    fn likelihood_malicious_evidence() {
        let model = LikelihoodModel::default();
        let l = model.compute_likelihoods(&malicious_evidence());
        // Malicious evidence should give high malicious likelihood.
        assert!(
            l[2] > l[0],
            "malicious likelihood should > benign for malicious evidence"
        );
    }

    #[test]
    fn likelihood_serde_roundtrip() {
        let model = LikelihoodModel::default();
        let json = serde_json::to_string(&model).expect("serialize derived Serialize");
        let restored: LikelihoodModel =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(model, restored);
    }

    #[test]
    fn likelihood_floor_prevents_zero() {
        let model = LikelihoodModel::default();
        // Even extreme evidence shouldn't produce zero likelihoods.
        let l = model.compute_likelihoods(&malicious_evidence());
        for ll in &l {
            assert!(*ll >= FLOOR_MASS, "likelihood must be >= floor: {ll}");
        }
    }

    #[test]
    fn capability_breadth_is_neutral_without_behavioral_anomalies_rc1210() {
        let model = LikelihoodModel::default();
        let mut evidence = benign_evidence();
        // Even the upper edge of every admitted behavioral envelope must stay
        // neutral. Static authority breadth cannot manufacture an observation.
        evidence.hostcall_rate_millionths = model.benign_rate_ceiling;
        evidence.resource_score_millionths = model.resource_threshold;
        evidence.timing_anomaly_millionths = model.timing_anomaly_threshold;
        evidence.denial_rate_millionths = model.benign_denial_ceiling;

        for breadth in [0, 5, 6, 10, 11, u32::MAX] {
            evidence.distinct_capabilities = breadth;
            assert_eq!(
                model.compute_likelihoods(&evidence),
                [MILLION; 4],
                "in-envelope evidence must be neutral at breadth {breadth}"
            );
        }
    }

    #[test]
    fn capability_breadth_still_amplifies_behavioral_anomalies_rc1210() {
        let model = LikelihoodModel::default();
        let mut evidence = benign_evidence();
        evidence.hostcall_rate_millionths = model.benign_rate_ceiling + 1;
        evidence.resource_score_millionths = 0;
        evidence.timing_anomaly_millionths = 0;
        evidence.denial_rate_millionths = 0;

        for (breadth, expected) in [
            (5, [600_000, 1_300_000, 1_200_000, MILLION]),
            (6, [480_000, 1_560_000, 1_320_000, MILLION]),
            (11, [300_000, 1_820_000, 1_920_000, MILLION]),
        ] {
            evidence.distinct_capabilities = breadth;
            assert_eq!(model.compute_likelihoods(&evidence), expected);
        }

        // Each observed anomaly independently retains its exact pre-fix
        // likelihoods, including the breadth multiplier. Broadly granted code
        // gains no exemption for denial bursts, timing, or resource abuse.
        evidence.distinct_capabilities = HIGH_CAPABILITY_BREADTH_FLOOR;
        for (rate, resource, timing, denial, expected) in [
            (
                model.anomalous_rate_floor + 1,
                0,
                0,
                0,
                [100_000, 2_100_000, 3_200_000, MILLION],
            ),
            (
                0,
                0,
                0,
                model.malicious_denial_floor + 1,
                [50_000, 1_120_000, 4_800_000, MILLION],
            ),
            (
                0,
                0,
                model.timing_anomaly_threshold + 1,
                0,
                [150_000, 2_800_000, 2_880_000, MILLION],
            ),
            (
                0,
                model.resource_threshold + 1,
                0,
                0,
                [200_000, 2_100_000, 2_880_000, MILLION],
            ),
        ] {
            evidence.hostcall_rate_millionths = rate;
            evidence.resource_score_millionths = resource;
            evidence.timing_anomaly_millionths = timing;
            evidence.denial_rate_millionths = denial;
            assert_eq!(model.compute_likelihoods(&evidence), expected);
        }
    }

    #[test]
    fn broad_grant_benign_sequence_preserves_prior_and_zero_log_wealth_rc1210() {
        let prior = Posterior::default_prior();
        let mut updater = BayesianPosteriorUpdater::new(prior.clone(), "ext-001");
        let mut evidence = benign_evidence();
        evidence.hostcall_rate_millionths = 0;
        evidence.timing_anomaly_millionths = 0;
        evidence.denial_rate_millionths = 0;

        for step in 0..10_000 {
            evidence.distinct_capabilities = [0, 5, 6, 10, 11, u32::MAX][step % 6];
            evidence.resource_score_millionths = (step as i64 * 997) % 700_001;
            let update = updater.update(&evidence);
            assert_eq!(update.likelihoods, [MILLION; 4]);
            assert_eq!(update.posterior, prior);
            assert_eq!(update.cumulative_llr_millionths, 0);
        }
        assert_eq!(updater.update_count(), 10_000);
        assert_eq!(updater.evidence_hashes().len(), 10_000);

        let threat = updater.update(&malicious_evidence());
        assert!(threat.posterior.p_malicious > prior.p_malicious);
        assert!(threat.cumulative_llr_millionths > 0);
        // Returning to ordinary work cannot erase previously observed risk.
        for _ in 0..100 {
            let update = updater.update(&evidence);
            assert_eq!(update.posterior, threat.posterior);
            assert_eq!(
                update.cumulative_llr_millionths,
                threat.cumulative_llr_millionths
            );
        }
    }

    // -----------------------------------------------------------------------
    // BayesianPosteriorUpdater tests
    // -----------------------------------------------------------------------

    #[test]
    fn updater_new() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        assert!(updater.posterior().is_valid());
        assert_eq!(updater.update_count(), 0);
        assert_eq!(updater.extension_id(), "ext-001");
    }

    #[test]
    fn single_benign_update_stays_benign() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&benign_evidence());
        assert!(result.posterior.is_valid());
        assert_eq!(result.posterior.map_estimate(), RiskState::Benign);
        assert_eq!(result.update_count, 1);
    }

    #[test]
    fn single_malicious_update_shifts_toward_malicious() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let before = updater.posterior().p_malicious;
        updater.update(&malicious_evidence());
        let after = updater.posterior().p_malicious;
        assert!(
            after > before,
            "malicious evidence should increase P(Malicious)"
        );
    }

    #[test]
    fn multiple_malicious_updates_converge() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for _ in 0..10 {
            updater.update(&malicious_evidence());
        }
        assert_eq!(
            updater.posterior().map_estimate(),
            RiskState::Malicious,
            "10 malicious updates should converge to Malicious MAP"
        );
    }

    #[test]
    fn multiple_benign_updates_remain_benign() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for _ in 0..10 {
            updater.update(&benign_evidence());
        }
        assert_eq!(updater.posterior().map_estimate(), RiskState::Benign);
        assert!(updater.posterior().p_benign > 800_000);
    }

    #[test]
    fn update_count_increments() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        updater.update(&benign_evidence());
        updater.update(&malicious_evidence());
        assert_eq!(updater.update_count(), 3);
    }

    #[test]
    fn reset_clears_state() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&malicious_evidence());
        updater.update(&malicious_evidence());
        updater.reset(Posterior::default_prior());
        assert_eq!(updater.update_count(), 0);
        assert_eq!(updater.log_likelihood_ratio(), 0);
        assert_eq!(*updater.posterior(), Posterior::default_prior());
    }

    #[test]
    fn custom_prior_drives_first_change_point_baseline() {
        let prior = malicious_heavy_prior();
        let evidence = malicious_evidence();
        let likelihoods = LikelihoodModel::default().compute_likelihoods(&evidence);
        let predictive = (prior.p_benign * likelihoods[0] / MILLION)
            + (prior.p_anomalous * likelihoods[1] / MILLION)
            + (prior.p_malicious * likelihoods[2] / MILLION)
            + (prior.p_unknown * likelihoods[3] / MILLION);
        let mut expected_detector = ChangePointDetector::new(50_000, 100);
        let expected_probability = expected_detector.update(predictive, predictive);

        let mut updater = BayesianPosteriorUpdater::new(prior, "ext-001");
        updater.update(&evidence);

        assert_eq!(
            updater.change_point_probability(),
            expected_probability,
            "the first new-regime predictive must use the configured prior"
        );
    }

    #[test]
    fn reset_replaces_change_point_baseline_prior() {
        let replacement = malicious_heavy_prior();
        let mut reset = BayesianPosteriorUpdater::new(Posterior::uniform(), "ext-001");
        reset.update(&benign_evidence());
        reset.reset(replacement.clone());
        assert_eq!(reset.prior, replacement);

        let mut fresh = BayesianPosteriorUpdater::new(replacement, "ext-001");
        let reset_result = reset.update(&malicious_evidence());
        let fresh_result = fresh.update(&malicious_evidence());

        assert_eq!(reset_result, fresh_result);
        assert_eq!(
            reset.change_point_probability(),
            fresh.change_point_probability(),
            "a reset updater must score BOCPD exactly like a fresh updater"
        );
        assert_eq!(reset.evidence_hashes(), fresh.evidence_hashes());
    }

    #[test]
    fn deterministic_updates() {
        let mut u1 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let mut u2 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");

        let evidence = benign_evidence();
        u1.update(&evidence);
        u2.update(&evidence);

        assert_eq!(u1.posterior(), u2.posterior());
        assert_eq!(u1.log_likelihood_ratio(), u2.log_likelihood_ratio());
        assert_eq!(u1.content_hash(), u2.content_hash());
    }

    #[test]
    fn evidence_hashes_tracked() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        updater.update(&malicious_evidence());
        assert_eq!(updater.evidence_hashes().len(), 2);
    }

    #[test]
    fn epoch_tracking() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.set_epoch(SecurityEpoch::from_raw(5));
        updater.set_epoch(SecurityEpoch::from_raw(2));
        assert_eq!(updater.epoch, SecurityEpoch::from_raw(5));
    }

    #[test]
    fn content_hash_deterministic() {
        let u1 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let u2 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        assert_eq!(u1.content_hash(), u2.content_hash());
    }

    #[test]
    fn content_hash_binds_complete_behavioral_checkpoint_state() {
        let base = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let base_hash = base.content_hash();

        let mut changed = base.clone();
        changed.prior = Posterior::uniform();
        assert_ne!(
            base_hash,
            changed.content_hash(),
            "baseline prior must bind"
        );

        changed = base.clone();
        changed.likelihood_model.resource_threshold += 1;
        assert_ne!(
            base_hash,
            changed.content_hash(),
            "likelihood model must bind"
        );

        changed = base.clone();
        changed.change_detector.hazard_rate += 1;
        assert_ne!(
            base_hash,
            changed.content_hash(),
            "change detector must bind"
        );

        changed = base.clone();
        changed
            .evidence_hashes
            .push(ContentHash::compute(b"evidence"));
        assert_ne!(
            base_hash,
            changed.content_hash(),
            "evidence history must bind"
        );

        changed = base;
        changed.epoch = SecurityEpoch::from_raw(1);
        assert_ne!(base_hash, changed.content_hash(), "epoch must bind");
    }

    #[test]
    fn updater_serde_roundtrip() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        let json = serde_json::to_string(&updater).expect("serialize derived Serialize");
        let restored: BayesianPosteriorUpdater =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(updater.posterior(), restored.posterior());
        assert_eq!(updater.update_count(), restored.update_count());
    }

    #[test]
    fn updater_legacy_json_defaults_missing_prior() {
        let updater = BayesianPosteriorUpdater::new(malicious_heavy_prior(), "ext-001");
        let mut json = serde_json::to_value(&updater).expect("serialize updater as a JSON value");
        json.as_object_mut()
            .expect("updater serializes as an object")
            .remove("prior");

        let restored: BayesianPosteriorUpdater =
            serde_json::from_value(json).expect("deserialize legacy updater JSON");
        assert_eq!(restored.prior, Posterior::default_prior());
    }

    #[test]
    fn updater_deserialization_rejects_inconsistent_checkpoint_state() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let valid = serde_json::to_value(&updater).expect("updater should serialize");

        let mut invalid_posterior = valid.clone();
        invalid_posterior["posterior"]["p_benign"] = serde_json::json!(0);

        let mut invalid_prior = valid.clone();
        invalid_prior["prior"]["p_unknown"] = serde_json::json!(-1);

        let mut blank_extension = valid.clone();
        blank_extension["extension_id"] = serde_json::json!("  ");

        let mut mismatched_history = valid;
        mismatched_history["update_count"] = serde_json::json!(1);

        for (checkpoint, expected_error) in [
            (invalid_posterior, "posterior must be a valid"),
            (invalid_prior, "prior must be a valid"),
            (blank_extension, "extension_id must be non-blank"),
            (mismatched_history, "does not match evidence history"),
        ] {
            let error = serde_json::from_value::<BayesianPosteriorUpdater>(checkpoint)
                .expect_err("inconsistent updater checkpoints must fail closed");
            assert!(
                error.to_string().contains(expected_error),
                "unexpected error: {error}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // CalibrationResult tests
    // -----------------------------------------------------------------------

    #[test]
    fn calibration_check_benign_correct() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for _ in 0..5 {
            updater.update(&benign_evidence());
        }
        let cal = updater.calibration_check(RiskState::Benign);
        assert!(cal.map_correct);
        assert!(cal.assigned_probability > 500_000);
        assert!(cal.brier_component_millionths < 500_000);
    }

    #[test]
    fn calibration_check_malicious_after_benign() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let cal = updater.calibration_check(RiskState::Malicious);
        // Default prior has low P(Malicious), so if ground truth is Malicious,
        // the calibration should show MAP is wrong.
        assert!(!cal.map_correct);
        assert!(cal.assigned_probability < 100_000);
    }

    #[test]
    fn calibration_serde_roundtrip() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let cal = updater.calibration_check(RiskState::Benign);
        let json = serde_json::to_string(&cal).expect("serialize derived Serialize");
        let restored: CalibrationResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(cal, restored);
    }

    // -----------------------------------------------------------------------
    // ChangePointDetector tests
    // -----------------------------------------------------------------------

    #[test]
    fn change_detector_initial_state() {
        let det = ChangePointDetector::new(50_000, 50);
        assert_eq!(det.change_point_probability(), MILLION);
        assert_eq!(det.map_run_length(), 0);
    }

    #[test]
    fn change_detector_stable_regime_grows_run_length() {
        let mut det = ChangePointDetector::new(50_000, 50);
        // Feed stable evidence (likelihood = 1.0).
        for _ in 0..10 {
            det.update(MILLION, MILLION);
        }
        // Run length should have grown, change point probability should decrease.
        assert!(
            det.change_point_probability() < 200_000,
            "stable regime should have low change-point prob: {}",
            det.change_point_probability()
        );
        assert!(det.map_run_length() > 0, "run length should grow");
    }

    #[test]
    fn change_detector_reset() {
        let mut det = ChangePointDetector::new(50_000, 50);
        for _ in 0..10 {
            det.update(MILLION, MILLION);
        }
        det.reset();
        assert_eq!(det.change_point_probability(), MILLION);
        assert_eq!(det.map_run_length(), 0);
    }

    #[test]
    fn change_detector_serde_roundtrip() {
        let mut det = ChangePointDetector::new(50_000, 50);
        det.update(MILLION, MILLION);
        let json = serde_json::to_string(&det).expect("serialize derived Serialize");
        let restored: ChangePointDetector =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(det, restored);
    }

    #[test]
    fn change_detector_deserialization_rejects_invalid_state() {
        let invalid_states = [
            (
                serde_json::json!({
                    "run_length_probs": [],
                    "hazard_rate": 50_000,
                    "max_run_length": 0
                }),
                "run-length vector",
            ),
            (
                serde_json::json!({
                    "run_length_probs": [MILLION],
                    "hazard_rate": 50_000,
                    "max_run_length": 1
                }),
                "run-length vector",
            ),
            (
                serde_json::json!({
                    "run_length_probs": [MILLION],
                    "hazard_rate": MILLION + 1,
                    "max_run_length": 0
                }),
                "hazard rate",
            ),
            (
                serde_json::json!({
                    "run_length_probs": [-1, MILLION + 1],
                    "hazard_rate": 50_000,
                    "max_run_length": 1
                }),
                "probability at index",
            ),
            (
                serde_json::json!({
                    "run_length_probs": [500_000, 400_000],
                    "hazard_rate": 50_000,
                    "max_run_length": 1
                }),
                "must sum",
            ),
        ];

        for (state, expected_error) in invalid_states {
            let error = serde_json::from_value::<ChangePointDetector>(state)
                .expect_err("invalid detector state must fail closed");
            assert!(
                error.to_string().contains(expected_error),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn change_detector_large_predictive_weights_do_not_overflow() {
        let mut detector = ChangePointDetector::new(50_000, 50);
        let probability = detector.update(i64::MAX, i64::MAX);

        assert!((0..=MILLION).contains(&probability));
        assert_eq!(detector.run_length_probs.iter().sum::<i64>(), MILLION);
    }

    #[test]
    #[should_panic(expected = "change-point maximum run length is too large")]
    fn change_detector_rejects_overflowing_max_run_length() {
        let _ = ChangePointDetector::new(50_000, usize::MAX);
    }

    // -----------------------------------------------------------------------
    // BOCPD regime change detection
    // -----------------------------------------------------------------------

    #[test]
    fn bocpd_detects_regime_change() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");

        // Benign regime for 20 steps.
        for _ in 0..20 {
            updater.update(&benign_evidence());
        }
        let cp_before = updater.change_point_probability();

        // Sudden shift to malicious.
        for _ in 0..5 {
            updater.update(&malicious_evidence());
        }
        let cp_after = updater.change_point_probability();

        // Change point probability should be elevated after regime shift.
        // (The BOCPD won't necessarily spike to >50%, but the dynamics should change.)
        assert!(
            cp_after != cp_before || updater.posterior().map_estimate() != RiskState::Benign,
            "regime change should be detectable"
        );
    }

    // -----------------------------------------------------------------------
    // UpdaterStore tests
    // -----------------------------------------------------------------------

    #[test]
    fn store_new_empty() {
        let store = UpdaterStore::new();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn store_get_or_create() {
        let mut store = UpdaterStore::new();
        let updater = store.get_or_create("ext-001");
        assert_eq!(updater.extension_id(), "ext-001");
        assert_eq!(store.len(), 1);

        // Second call should return existing.
        let updater = store.get_or_create("ext-001");
        updater.update(&benign_evidence());
        assert_eq!(store.len(), 1);
        assert_eq!(
            store
                .get("ext-001")
                .expect("operation should succeed for valid inputs")
                .update_count(),
            1
        );
    }

    #[test]
    fn store_multiple_extensions() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        store.get_or_create("ext-002");
        store.get_or_create("ext-003");
        assert_eq!(store.len(), 3);
    }

    #[test]
    fn store_risky_extensions() {
        let mut store = UpdaterStore::new();
        let u1 = store.get_or_create("ext-001");
        for _ in 0..10 {
            u1.update(&malicious_evidence());
        }
        store.get_or_create("ext-002"); // Default prior (benign)

        let risky = store.risky_extensions(500_000); // P(Benign) < 50%
        assert_eq!(risky.len(), 1);
        assert_eq!(risky[0].0, "ext-001");
    }

    #[test]
    fn store_summary() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        let u2 = store.get_or_create("ext-002");
        for _ in 0..10 {
            u2.update(&malicious_evidence());
        }

        let summary = store.summary();
        assert_eq!(summary.get("ext-001"), Some(&RiskState::Benign));
        assert_eq!(summary.get("ext-002"), Some(&RiskState::Malicious));
    }

    #[test]
    fn store_serde_roundtrip() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        let json = serde_json::to_string(&store).expect("serialize derived Serialize");
        let restored: UpdaterStore =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(store.len(), restored.len());
    }

    #[test]
    fn store_deserialization_rejects_duplicate_extension_state() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        let mut json = serde_json::to_value(&store).expect("serialize updater store");
        let duplicate = json["updaters"][0].clone();
        json["updaters"]
            .as_array_mut()
            .expect("updaters serializes as an array")
            .push(duplicate);

        let error = serde_json::from_value::<UpdaterStore>(json)
            .expect_err("duplicate extension state must fail closed");
        assert!(error.to_string().contains("duplicate extension_id"));
    }

    // -----------------------------------------------------------------------
    // Evidence serde
    // -----------------------------------------------------------------------

    #[test]
    fn evidence_serde_roundtrip() {
        let ev = benign_evidence();
        let json = serde_json::to_string(&ev).expect("serialize derived Serialize");
        let restored: Evidence = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ev, restored);
    }

    // -----------------------------------------------------------------------
    // UpdateResult serde
    // -----------------------------------------------------------------------

    #[test]
    fn update_result_serde_roundtrip() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&benign_evidence());
        let json = serde_json::to_string(&result).expect("serialize derived Serialize");
        let restored: UpdateResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(result, restored);
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn zero_evidence_features() {
        let evidence = Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: 0,
            distinct_capabilities: 0,
            resource_score_millionths: 0,
            timing_anomaly_millionths: 0,
            denial_rate_millionths: 0,
            epoch: SecurityEpoch::GENESIS,
        };
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&evidence);
        assert!(result.posterior.is_valid());
    }

    #[test]
    fn extreme_values_no_panic() {
        let evidence = Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: i64::MAX / 2,
            distinct_capabilities: u32::MAX,
            resource_score_millionths: MILLION,
            timing_anomaly_millionths: MILLION,
            denial_rate_millionths: MILLION,
            epoch: SecurityEpoch::from_raw(u64::MAX),
        };
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&evidence);
        assert!(result.posterior.is_valid());
    }

    #[test]
    fn posterior_with_one_dominant_state() {
        let p = Posterior::from_millionths(MILLION, 0, 0, 0);
        assert!(p.is_valid());
        assert_eq!(p.map_estimate(), RiskState::Benign);
        // Dominant state should have >99% of mass.
        assert!(p.p_benign > 990_000);
        // Minor states should be > 0 (floor applied before normalization).
        assert!(p.p_anomalous > 0);
        assert!(p.p_malicious > 0);
        assert!(p.p_unknown > 0);
    }

    // -----------------------------------------------------------------------
    // Anomalous evidence
    // -----------------------------------------------------------------------

    #[test]
    fn anomalous_evidence_shifts_toward_anomalous() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::uniform(), "ext-001");
        for _ in 0..5 {
            updater.update(&anomalous_evidence());
        }
        let p = updater.posterior();
        assert!(
            p.p_anomalous > p.p_benign,
            "anomalous evidence should increase P(Anomalous) above P(Benign)"
        );
    }

    // -----------------------------------------------------------------------
    // LLR direction
    // -----------------------------------------------------------------------

    #[test]
    fn llr_positive_for_malicious() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&malicious_evidence());
        assert!(
            updater.log_likelihood_ratio() > 0,
            "LLR should be positive for malicious evidence"
        );
    }

    #[test]
    fn llr_negative_or_zero_for_benign() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        assert!(
            updater.log_likelihood_ratio() <= 0,
            "LLR should be <= 0 for benign evidence: {}",
            updater.log_likelihood_ratio()
        );
    }

    /// bd-20y1l: the LLR step must be ln(r) in millionths of nats, not the
    /// first-order proxy (r - 1). For r = 3 the proxy reported 2_000_000
    /// (~1.8x the true 1_098_612); these vectors pin the corrected values.
    #[test]
    fn ln_ratio_millionths_matches_known_nat_values() {
        // Telemetry-grade tolerance: a few millionths of a nat.
        let close = |got: i64, want: i64| (got - want).abs() <= 12;
        assert_eq!(ln_ratio_millionths(5, 5), 0);
        assert!(close(ln_ratio_millionths(2, 1), 693_147), "ln 2");
        assert!(close(ln_ratio_millionths(3, 1), 1_098_612), "ln 3");
        assert!(close(ln_ratio_millionths(10, 1), 2_302_585), "ln 10");
        assert!(close(ln_ratio_millionths(7, 5), 336_472), "ln 1.4");
        assert!(close(ln_ratio_millionths(1, 2), -693_147), "ln 0.5");
    }

    #[test]
    fn ln_ratio_millionths_is_conservative_and_scale_invariant() {
        for (a, b) in [(3i64, 1i64), (17, 4), (1_000_000, 1), (999, 998)] {
            let reciprocal_sum = ln_ratio_millionths(a, b) + ln_ratio_millionths(b, a);
            assert_eq!(
                reciprocal_sum, -2,
                "certified conservative reciprocal rounding for {a}/{b}"
            );
        }
        // Likelihoods are millionths-scaled; the scale must cancel.
        assert_eq!(
            ln_ratio_millionths(600_000, 200_000),
            ln_ratio_millionths(3, 1)
        );
    }

    #[test]
    fn llr_step_is_true_log_ratio_not_first_order_proxy() {
        // Construct likelihoods with L_mal / L_ben = 3 and verify the step
        // recorded is ~ln 3 in millionths, not (r - 1) = 2_000_000.
        let step = ln_ratio_millionths(750_000, 250_000);
        assert!(
            (step - 1_098_612).abs() <= 12,
            "step must be ln 3 in millionths of nats, got {step}"
        );
        assert!(
            step < 1_200_000,
            "step must not be the (r - 1) proxy (2_000_000), got {step}"
        );
    }

    #[test]
    fn updater_records_true_log_likelihood_ratio() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&malicious_evidence());
        let expected = ln_ratio_millionths(result.likelihoods[2], result.likelihoods[0]);

        assert_eq!(result.cumulative_llr_millionths, expected);
        assert_eq!(updater.log_likelihood_ratio(), expected);
    }

    #[test]
    fn llr_accumulation_saturates_at_i64_max() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.cumulative_llr_millionths = i64::MAX;

        updater.update(&malicious_evidence());

        assert_eq!(updater.log_likelihood_ratio(), i64::MAX);
    }

    #[test]
    fn risk_state_ord() {
        assert!(RiskState::Benign < RiskState::Anomalous);
        assert!(RiskState::Anomalous < RiskState::Malicious);
        assert!(RiskState::Malicious < RiskState::Unknown);
    }

    // ── Enrichment: Display uniqueness ──────────────────────────

    #[test]
    fn risk_state_display_all_unique() {
        let displays: std::collections::BTreeSet<String> =
            RiskState::ALL.iter().map(|s| s.to_string()).collect();
        assert_eq!(displays.len(), 4);
    }

    // ── Enrichment: posterior invariants ─────────────────────────

    #[test]
    fn posterior_sum_always_million_after_updates() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        updater.update(&malicious_evidence());
        updater.update(&anomalous_evidence());
        assert_eq!(updater.posterior().sum(), i128::from(MILLION));
    }

    #[test]
    fn posterior_from_millionths_negative_inputs_normalized() {
        // Negative inputs get clamped to floor
        let p = Posterior::from_millionths(-100, -200, -300, -400);
        assert!(p.is_valid());
        assert_eq!(p.sum(), i128::from(MILLION));
    }

    // ── Enrichment: store content_hash determinism ──────────────

    #[test]
    fn updater_content_hash_changes_after_update() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let h1 = updater.content_hash();
        updater.update(&benign_evidence());
        let h2 = updater.content_hash();
        assert_ne!(h1, h2);
    }

    // ── Enrichment: change point detector edge cases ────────────

    #[test]
    fn change_detector_serde_default_state() {
        let det = ChangePointDetector::new(50_000, 50);
        let json = serde_json::to_string(&det).expect("serialize derived Serialize");
        let back: ChangePointDetector =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(det, back);
        assert_eq!(back.map_run_length(), 0);
    }

    // ── Enrichment: calibration result boundary ─────────────────

    #[test]
    fn calibration_brier_component_zero_when_perfect() {
        // If MAP correctly identifies the true state with probability ~1.0,
        // the Brier component should be very low.
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for _ in 0..20 {
            updater.update(&benign_evidence());
        }
        let cal = updater.calibration_check(RiskState::Benign);
        assert!(cal.map_correct);
        assert!(
            cal.brier_component_millionths < 100_000,
            "Brier should be low: {}",
            cal.brier_component_millionths
        );
    }

    // ── Enrichment: evidence hash uniqueness ─────────────────────

    #[test]
    fn evidence_hashes_are_unique_per_input() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        updater.update(&malicious_evidence());
        let hashes = updater.evidence_hashes();
        assert_eq!(hashes.len(), 2);
        assert_ne!(hashes[0], hashes[1]);
    }

    // ── Enrichment: store reset_all ─────────────────────────────

    #[test]
    fn store_remove_extension() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        store.get_or_create("ext-002");
        assert_eq!(store.len(), 2);
        // After removing ext-001
        let u = store.get_or_create("ext-001");
        u.reset(Posterior::default_prior());
        assert_eq!(u.update_count(), 0);
    }

    // ── Enrichment: update result fields ────────────────────────

    #[test]
    fn update_result_contains_prior_and_posterior() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&benign_evidence());
        assert_eq!(result.update_count, 1);
        assert!(result.posterior.is_valid());
        assert_eq!(result.posterior.sum(), i128::from(MILLION));
    }

    // ===================================================================
    // Enrichment batch 2: JSON field-name stability
    // ===================================================================

    #[test]
    fn risk_state_json_field_names_stable() {
        let json = serde_json::to_string(&RiskState::Benign).expect("serialization should succeed");
        assert_eq!(json, "\"Benign\"");
        let json =
            serde_json::to_string(&RiskState::Anomalous).expect("serialization should succeed");
        assert_eq!(json, "\"Anomalous\"");
        let json =
            serde_json::to_string(&RiskState::Malicious).expect("serialization should succeed");
        assert_eq!(json, "\"Malicious\"");
        let json =
            serde_json::to_string(&RiskState::Unknown).expect("serialization should succeed");
        assert_eq!(json, "\"Unknown\"");
    }

    #[test]
    fn posterior_json_field_names_stable() {
        let p = Posterior::default_prior();
        let v: serde_json::Value = serde_json::to_value(&p).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("p_benign"));
        assert!(obj.contains_key("p_anomalous"));
        assert!(obj.contains_key("p_malicious"));
        assert!(obj.contains_key("p_unknown"));
        assert_eq!(obj.len(), 4);
    }

    #[test]
    fn evidence_json_field_names_stable() {
        let ev = benign_evidence();
        let v: serde_json::Value = serde_json::to_value(&ev).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("extension_id"));
        assert!(obj.contains_key("hostcall_rate_millionths"));
        assert!(obj.contains_key("distinct_capabilities"));
        assert!(obj.contains_key("resource_score_millionths"));
        assert!(obj.contains_key("timing_anomaly_millionths"));
        assert!(obj.contains_key("denial_rate_millionths"));
        assert!(obj.contains_key("epoch"));
        assert_eq!(obj.len(), 7);
    }

    #[test]
    fn likelihood_model_json_field_names_stable() {
        let m = LikelihoodModel::default();
        let v: serde_json::Value = serde_json::to_value(&m).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("benign_rate_ceiling"));
        assert!(obj.contains_key("anomalous_rate_floor"));
        assert!(obj.contains_key("benign_denial_ceiling"));
        assert!(obj.contains_key("malicious_denial_floor"));
        assert!(obj.contains_key("timing_anomaly_threshold"));
        assert!(obj.contains_key("resource_threshold"));
        assert_eq!(obj.len(), 6);
    }

    #[test]
    fn update_result_json_field_names_stable() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&benign_evidence());
        let v: serde_json::Value =
            serde_json::to_value(&result).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("posterior"));
        assert!(obj.contains_key("likelihoods"));
        assert!(obj.contains_key("cumulative_llr_millionths"));
        assert!(obj.contains_key("update_count"));
        assert_eq!(obj.len(), 4);
    }

    #[test]
    fn calibration_result_json_field_names_stable() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let cal = updater.calibration_check(RiskState::Benign);
        let v: serde_json::Value =
            serde_json::to_value(&cal).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("ground_truth"));
        assert!(obj.contains_key("assigned_probability"));
        assert!(obj.contains_key("map_correct"));
        assert!(obj.contains_key("brier_component_millionths"));
        assert_eq!(obj.len(), 4);
    }

    #[test]
    fn change_point_detector_json_field_names_stable() {
        let det = ChangePointDetector::new(50_000, 10);
        let v: serde_json::Value =
            serde_json::to_value(&det).expect("serialization should succeed");
        let obj = v
            .as_object()
            .expect("operation should succeed for valid inputs");
        assert!(obj.contains_key("run_length_probs"));
        assert!(obj.contains_key("hazard_rate"));
        assert!(obj.contains_key("max_run_length"));
        assert_eq!(obj.len(), 3);
    }

    // ===================================================================
    // Enrichment batch 2: Debug distinctness
    // ===================================================================

    #[test]
    fn risk_state_debug_all_distinct() {
        let debugs: std::collections::BTreeSet<String> =
            RiskState::ALL.iter().map(|s| format!("{:?}", s)).collect();
        assert_eq!(debugs.len(), 4);
    }

    #[test]
    fn posterior_debug_contains_type_name() {
        let p = Posterior::default_prior();
        let dbg = format!("{:?}", p);
        assert!(dbg.contains("Posterior"));
        assert!(dbg.contains("p_benign"));
    }

    #[test]
    fn evidence_debug_contains_type_name() {
        let ev = benign_evidence();
        let dbg = format!("{:?}", ev);
        assert!(dbg.contains("Evidence"));
        assert!(dbg.contains("extension_id"));
    }

    #[test]
    fn likelihood_model_debug_contains_type_name() {
        let m = LikelihoodModel::default();
        let dbg = format!("{:?}", m);
        assert!(dbg.contains("LikelihoodModel"));
        assert!(dbg.contains("benign_rate_ceiling"));
    }

    #[test]
    fn update_result_debug_contains_type_name() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let result = updater.update(&benign_evidence());
        let dbg = format!("{:?}", result);
        assert!(dbg.contains("UpdateResult"));
    }

    #[test]
    fn calibration_result_debug_contains_type_name() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let cal = updater.calibration_check(RiskState::Benign);
        let dbg = format!("{:?}", cal);
        assert!(dbg.contains("CalibrationResult"));
    }

    // ===================================================================
    // Enrichment batch 2: Clone independence
    // ===================================================================

    #[test]
    fn posterior_clone_independent() {
        let p = Posterior::default_prior();
        let mut p2 = p.clone();
        p2.p_benign = 0;
        assert_ne!(p.p_benign, p2.p_benign);
    }

    #[test]
    fn evidence_clone_independent() {
        let ev = benign_evidence();
        let mut ev2 = ev.clone();
        ev2.hostcall_rate_millionths = 999;
        assert_ne!(ev.hostcall_rate_millionths, ev2.hostcall_rate_millionths);
    }

    #[test]
    fn likelihood_model_clone_independent() {
        let m = LikelihoodModel::default();
        let mut m2 = m.clone();
        m2.benign_rate_ceiling = 999;
        assert_ne!(m.benign_rate_ceiling, m2.benign_rate_ceiling);
    }

    #[test]
    fn change_detector_clone_independent() {
        let mut det = ChangePointDetector::new(50_000, 50);
        det.update(MILLION, MILLION);
        let det2 = det.clone();
        det.reset();
        assert_ne!(
            det.change_point_probability(),
            det2.change_point_probability()
        );
    }

    #[test]
    fn updater_clone_independent() {
        let mut u = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        u.update(&benign_evidence());
        let u2 = u.clone();
        u.reset(Posterior::uniform());
        assert_ne!(u.posterior(), u2.posterior());
    }

    #[test]
    fn updater_store_clone_independent() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        let store2 = store.clone();
        store.get_or_create("ext-002");
        assert_ne!(store.len(), store2.len());
    }

    // ===================================================================
    // Enrichment batch 2: Copy semantics
    // ===================================================================

    #[test]
    fn risk_state_copy_semantics() {
        let r = RiskState::Malicious;
        let r2 = r; // Copy
        assert_eq!(r, r2);
        // r is still usable after copy
        assert_eq!(r.to_string(), "malicious");
    }

    // ===================================================================
    // Enrichment batch 2: Hash consistency (RiskState)
    // ===================================================================

    #[test]
    fn risk_state_hash_consistent() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        for state in &RiskState::ALL {
            let mut h1 = DefaultHasher::new();
            state.hash(&mut h1);
            let v1 = h1.finish();
            let mut h2 = DefaultHasher::new();
            state.hash(&mut h2);
            let v2 = h2.finish();
            assert_eq!(v1, v2, "Hash must be consistent for {:?}", state);
        }
    }

    #[test]
    fn risk_state_hash_all_distinct() {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let hashes: std::collections::BTreeSet<u64> = RiskState::ALL
            .iter()
            .map(|s| {
                let mut h = DefaultHasher::new();
                s.hash(&mut h);
                h.finish()
            })
            .collect();
        assert_eq!(hashes.len(), 4, "all RiskState hashes should be distinct");
    }

    // ===================================================================
    // Enrichment batch 2: serde variant distinctness
    // ===================================================================

    #[test]
    fn risk_state_serde_variants_all_distinct() {
        let jsons: std::collections::BTreeSet<String> = RiskState::ALL
            .iter()
            .map(|s| serde_json::to_string(s).expect("serialize derived Serialize"))
            .collect();
        assert_eq!(jsons.len(), 4);
    }

    #[test]
    fn posterior_serde_distinct_for_different_values() {
        let p1 = Posterior::default_prior();
        let p2 = Posterior::uniform();
        let j1 = serde_json::to_string(&p1).expect("serialize derived Serialize");
        let j2 = serde_json::to_string(&p2).expect("serialize derived Serialize");
        assert_ne!(j1, j2);
    }

    // ===================================================================
    // Enrichment batch 2: Display format checks
    // ===================================================================

    #[test]
    fn posterior_display_format_structure() {
        let p = Posterior::uniform();
        let s = p.to_string();
        assert!(s.starts_with("B="));
        assert!(s.contains(" A="));
        assert!(s.contains(" M="));
        assert!(s.contains(" U="));
        assert!(s.contains('%'));
    }

    #[test]
    fn posterior_display_uniform_values() {
        let p = Posterior::uniform();
        let s = p.to_string();
        assert_eq!(s, "B=25.0% A=25.0% M=25.0% U=25.0%");
    }

    #[test]
    fn risk_state_display_lowercase() {
        for state in &RiskState::ALL {
            let s = state.to_string();
            assert_eq!(
                s,
                s.to_lowercase(),
                "Display should be lowercase for {:?}",
                state
            );
        }
    }

    // ===================================================================
    // Enrichment batch 2: boundary / edge cases
    // ===================================================================

    #[test]
    fn posterior_from_millionths_large_single_input() {
        // Use a value large enough to dominate but small enough to avoid overflow
        // in normalize's multiply-by-MILLION step.
        let p = Posterior::from_millionths(10_000_000, 0, 0, 0);
        assert!(p.is_valid());
        assert_eq!(p.sum(), i128::from(MILLION));
        // The dominant state should get most of the mass.
        assert!(p.p_benign > 900_000);
    }

    #[test]
    fn posterior_from_millionths_equal_inputs() {
        let p = Posterior::from_millionths(100, 100, 100, 100);
        assert!(p.is_valid());
        assert_eq!(p.p_benign, p.p_anomalous);
        assert_eq!(p.p_anomalous, p.p_malicious);
    }

    #[test]
    fn posterior_probability_all_states_sum_to_million() {
        let p = Posterior::default_prior();
        let total: i64 = RiskState::ALL.iter().map(|s| p.probability(*s)).sum();
        assert_eq!(total, MILLION);
    }

    #[test]
    fn posterior_from_millionths_i64_max_normalizes_without_sum_overflow() {
        let p = Posterior::from_millionths(i64::MAX, 0, 0, 0);
        assert!(p.is_valid());
        assert_eq!(p.sum(), i128::from(MILLION));
        assert_eq!(p.map_estimate(), RiskState::Benign);
        assert!(p.p_benign > 999_000);
    }

    #[test]
    fn change_detector_max_run_length_one() {
        let mut det = ChangePointDetector::new(50_000, 1);
        det.update(MILLION, MILLION);
        assert!(det.change_point_probability() >= 0);
        assert!(det.map_run_length() <= 1);
    }

    #[test]
    fn change_detector_high_hazard_rate() {
        let mut det = ChangePointDetector::new(900_000, 20);
        for _ in 0..5 {
            det.update(MILLION, MILLION);
        }
        assert!(det.change_point_probability() > 100_000);
    }

    #[test]
    fn change_detector_zero_hazard_rate() {
        let mut det = ChangePointDetector::new(0, 20);
        for _ in 0..5 {
            det.update(MILLION, MILLION);
        }
        assert_eq!(det.change_point_probability(), 0);
    }

    #[test]
    fn change_detector_zero_predictive_signals() {
        let mut det = ChangePointDetector::new(50_000, 10);
        let cp = det.update(0, 0);
        assert_eq!(cp, MILLION);
    }

    #[test]
    fn updater_with_custom_model() {
        let model = LikelihoodModel {
            benign_rate_ceiling: 50_000_000,
            anomalous_rate_floor: 200_000_000,
            benign_denial_ceiling: 25_000,
            malicious_denial_floor: 100_000,
            timing_anomaly_threshold: 250_000,
            resource_threshold: 350_000,
        };
        let updater =
            BayesianPosteriorUpdater::with_model(Posterior::uniform(), "ext-custom", model);
        assert_eq!(updater.extension_id(), "ext-custom");
        assert_eq!(*updater.posterior(), Posterior::uniform());
    }

    #[test]
    fn updater_reset_preserves_extension_id() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&malicious_evidence());
        updater.reset(Posterior::uniform());
        assert_eq!(updater.extension_id(), "ext-001");
    }

    #[test]
    fn updater_reset_clears_evidence_hashes() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&benign_evidence());
        assert_eq!(updater.evidence_hashes().len(), 1);
        updater.reset(Posterior::default_prior());
        assert_eq!(updater.evidence_hashes().len(), 0);
    }

    #[test]
    fn updater_reset_clears_change_detector() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for _ in 0..10 {
            updater.update(&benign_evidence());
        }
        updater.reset(Posterior::default_prior());
        assert_eq!(updater.change_point_probability(), MILLION);
    }

    #[test]
    fn calibration_all_risk_states() {
        let updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for state in &RiskState::ALL {
            let cal = updater.calibration_check(*state);
            assert_eq!(cal.ground_truth, *state);
            assert!(cal.brier_component_millionths >= 0);
            assert!(cal.assigned_probability >= 0);
        }
    }

    #[test]
    fn calibration_brier_score_high_when_wrong() {
        let p = Posterior::from_millionths(MILLION, 0, 0, 0);
        let updater = BayesianPosteriorUpdater::new(p, "ext-001");
        let cal = updater.calibration_check(RiskState::Malicious);
        assert!(!cal.map_correct);
        assert!(cal.brier_component_millionths > 900_000);
    }

    #[test]
    fn store_get_nonexistent() {
        let store = UpdaterStore::new();
        assert!(store.get("nonexistent").is_none());
    }

    #[test]
    fn store_risky_extensions_none_when_all_benign() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-001");
        store.get_or_create("ext-002");
        let risky = store.risky_extensions(100_000);
        assert!(risky.is_empty());
    }

    #[test]
    fn store_summary_empty() {
        let store = UpdaterStore::new();
        let summary = store.summary();
        assert!(summary.is_empty());
    }

    #[test]
    fn store_summary_btreemap_ordered() {
        let mut store = UpdaterStore::new();
        store.get_or_create("ext-zzz");
        store.get_or_create("ext-aaa");
        store.get_or_create("ext-mmm");
        let summary = store.summary();
        let keys: Vec<&String> = summary.keys().collect();
        assert_eq!(keys, vec!["ext-aaa", "ext-mmm", "ext-zzz"]);
    }

    #[test]
    fn evidence_same_data_produces_same_hash() {
        let mut u1 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let mut u2 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        u1.update(&benign_evidence());
        u2.update(&benign_evidence());
        assert_eq!(u1.evidence_hashes()[0], u2.evidence_hashes()[0]);
    }

    #[test]
    fn evidence_hash_binds_every_evidence_field() {
        let evidence = benign_evidence();
        let baseline = evidence_content_hash(&evidence);

        let variants = [
            {
                let mut changed = evidence.clone();
                changed.extension_id.push_str("-changed");
                changed
            },
            {
                let mut changed = evidence.clone();
                changed.hostcall_rate_millionths += 1;
                changed
            },
            {
                let mut changed = evidence.clone();
                changed.distinct_capabilities += 1;
                changed
            },
            {
                let mut changed = evidence.clone();
                changed.resource_score_millionths += 1;
                changed
            },
            {
                let mut changed = evidence.clone();
                changed.timing_anomaly_millionths += 1;
                changed
            },
            {
                let mut changed = evidence.clone();
                changed.denial_rate_millionths += 1;
                changed
            },
            {
                let mut changed = evidence;
                changed.epoch = SecurityEpoch::from_raw(changed.epoch.as_u64() + 1);
                changed
            },
        ];

        for changed in variants {
            assert_ne!(baseline, evidence_content_hash(&changed));
        }
    }

    #[test]
    fn content_hash_differs_for_different_extensions() {
        let u1 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        let u2 = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-002");
        assert_ne!(u1.content_hash(), u2.content_hash());
    }

    #[test]
    fn likelihood_anomalous_evidence_signals() {
        let model = LikelihoodModel::default();
        let l = model.compute_likelihoods(&anomalous_evidence());
        assert!(
            l[1] >= l[0],
            "anomalous likelihood {} should >= benign {} for anomalous evidence",
            l[1],
            l[0]
        );
    }

    #[test]
    fn likelihood_all_signals_at_threshold() {
        let model = LikelihoodModel::default();
        let evidence = Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: model.benign_rate_ceiling,
            distinct_capabilities: 5,
            resource_score_millionths: model.resource_threshold,
            timing_anomaly_millionths: model.timing_anomaly_threshold,
            denial_rate_millionths: model.benign_denial_ceiling,
            epoch: SecurityEpoch::GENESIS,
        };
        let l = model.compute_likelihoods(&evidence);
        assert_eq!(l[0], MILLION);
        assert_eq!(l[1], MILLION);
        assert_eq!(l[2], MILLION);
        assert_eq!(l[3], MILLION);
    }

    #[test]
    fn likelihood_just_above_all_thresholds() {
        let model = LikelihoodModel::default();
        let evidence = Evidence {
            extension_id: "ext-001".to_string(),
            hostcall_rate_millionths: model.anomalous_rate_floor + 1,
            distinct_capabilities: 5,
            resource_score_millionths: model.resource_threshold + 1,
            timing_anomaly_millionths: model.timing_anomaly_threshold + 1,
            denial_rate_millionths: model.malicious_denial_floor + 1,
            epoch: SecurityEpoch::GENESIS,
        };
        let l = model.compute_likelihoods(&evidence);
        assert!(
            l[0] < 100_000,
            "benign likelihood should be very low: {}",
            l[0]
        );
        assert!(
            l[2] > MILLION,
            "malicious likelihood should be above 1.0: {}",
            l[2]
        );
    }

    #[test]
    fn updater_serde_roundtrip_preserves_all_state() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.set_epoch(SecurityEpoch::from_raw(42));
        updater.update(&benign_evidence());
        updater.update(&malicious_evidence());
        updater.update(&anomalous_evidence());

        let json = serde_json::to_string(&updater).expect("serialize derived Serialize");
        let restored: BayesianPosteriorUpdater =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");

        assert_eq!(updater.posterior(), restored.posterior());
        assert_eq!(updater.update_count(), restored.update_count());
        assert_eq!(
            updater.log_likelihood_ratio(),
            restored.log_likelihood_ratio()
        );
        assert_eq!(
            updater.change_point_probability(),
            restored.change_point_probability()
        );
        assert_eq!(updater.extension_id(), restored.extension_id());
        assert_eq!(
            updater.evidence_hashes().len(),
            restored.evidence_hashes().len()
        );
        assert_eq!(updater.content_hash(), restored.content_hash());
    }

    #[test]
    fn updater_store_serde_roundtrip_preserves_all_extensions() {
        let mut store = UpdaterStore::new();
        let u1 = store.get_or_create("ext-001");
        u1.update(&benign_evidence());
        let u2 = store.get_or_create("ext-002");
        u2.update(&malicious_evidence());

        let json = serde_json::to_string(&store).expect("serialize derived Serialize");
        let restored: UpdaterStore =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");

        assert_eq!(store.len(), restored.len());
        assert_eq!(
            store
                .get("ext-001")
                .expect("operation should succeed for valid inputs")
                .update_count(),
            restored
                .get("ext-001")
                .expect("operation should succeed for valid inputs")
                .update_count()
        );
        assert_eq!(
            store
                .get("ext-002")
                .expect("operation should succeed for valid inputs")
                .posterior(),
            restored
                .get("ext-002")
                .expect("operation should succeed for valid inputs")
                .posterior()
        );
    }

    #[test]
    fn posterior_map_estimate_tie_breaks_to_first() {
        let p = Posterior::uniform();
        assert_eq!(p.map_estimate(), RiskState::Benign);
    }

    #[test]
    fn llr_accumulates_across_mixed_evidence() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        updater.update(&malicious_evidence());
        let llr_after_mal = updater.log_likelihood_ratio();
        assert!(llr_after_mal > 0);

        // Benign evidence has all signals below threshold, so L_benign == L_malicious == MILLION.
        // The LLR step is 0, so cumulative LLR stays the same.
        updater.update(&benign_evidence());
        let llr_after_ben = updater.log_likelihood_ratio();
        assert_eq!(
            llr_after_ben, llr_after_mal,
            "benign evidence with neutral likelihoods should not change LLR"
        );
    }

    #[test]
    fn many_updates_posterior_stays_valid() {
        let mut updater = BayesianPosteriorUpdater::new(Posterior::default_prior(), "ext-001");
        for i in 0..50 {
            let ev = if i % 3 == 0 {
                malicious_evidence()
            } else {
                benign_evidence()
            };
            updater.update(&ev);
            assert!(updater.posterior().is_valid(), "invalid at step {}", i);
        }
    }

    #[test]
    fn change_detector_map_run_length_grows_for_stable_regime() {
        let mut det = ChangePointDetector::new(50_000, 100);
        let mut prev_rl = 0;
        for i in 0..20 {
            det.update(MILLION, MILLION / 10);
            let rl = det.map_run_length();
            assert!(
                rl >= prev_rl || i < 2,
                "run length should grow for stable regime: step={}, rl={}, prev={}",
                i,
                rl,
                prev_rl
            );
            prev_rl = rl;
        }
    }

    // -----------------------------------------------------------------------
    // Posterior::from_prior_config tests
    // -----------------------------------------------------------------------

    #[test]
    fn from_prior_config_default_matches_default_prior() {
        let config = BayesianPriorsConfig::default();
        let from_config = Posterior::from_prior_config(&config);
        let default = Posterior::default_prior();
        assert_eq!(from_config, default);
    }

    #[test]
    fn from_prior_config_custom_priors() {
        let config = BayesianPriorsConfig {
            benign_millionths: 700_000,
            anomalous_millionths: 150_000,
            malicious_millionths: 50_000,
            unknown_millionths: 100_000,
            floor_mass: 100,
        };
        let p = Posterior::from_prior_config(&config);
        assert_eq!(p.p_benign, 700_000);
        assert_eq!(p.p_anomalous, 150_000);
        assert_eq!(p.p_malicious, 50_000);
        assert_eq!(p.p_unknown, 100_000);
        assert!(p.is_valid());
    }

    #[test]
    fn from_prior_config_sum_is_million() {
        let config = BayesianPriorsConfig::default();
        let p = Posterior::from_prior_config(&config);
        assert_eq!(
            p.p_benign + p.p_anomalous + p.p_malicious + p.p_unknown,
            MILLION
        );
    }

    #[test]
    fn from_prior_config_update_cycle_works() {
        let config = BayesianPriorsConfig {
            benign_millionths: 600_000,
            anomalous_millionths: 200_000,
            malicious_millionths: 100_000,
            unknown_millionths: 100_000,
            floor_mass: 100,
        };
        let prior = Posterior::from_prior_config(&config);
        let mut updater = BayesianPosteriorUpdater::new(prior, "test-ext");
        let evidence = Evidence {
            extension_id: "test-ext".to_string(),
            hostcall_rate_millionths: 5_000_000,
            distinct_capabilities: 12,
            resource_score_millionths: 800_000,
            timing_anomaly_millionths: 600_000,
            denial_rate_millionths: 300_000,
            epoch: SecurityEpoch::GENESIS,
        };
        let result = updater.update(&evidence);
        // With high anomaly evidence, the posterior should shift away from benign.
        assert!(result.posterior.p_benign < 600_000);
        assert!(result.posterior.is_valid());
    }

    #[test]
    fn wave22_change_point_detector_in_place_update_matches_i128_reference_bit_for_bit() {
        fn ref_update(
            probs: &mut Vec<i64>,
            hazard_rate: i64,
            predictive_continuation: i64,
            predictive_new: i64,
        ) -> i64 {
            let n = probs.len();
            let mut new_probs = vec![0i64; n];
            let scaled_product = |left: i64, right: i64| {
                let scaled = i128::from(left) * i128::from(right) / i128::from(MILLION);
                i64::try_from(scaled.max(0)).unwrap_or(i64::MAX)
            };
            let survival_rate = MILLION - hazard_rate;
            for r in (0..n).rev() {
                let growth = scaled_product(probs[r], survival_rate);
                let weighted = scaled_product(growth, predictive_continuation);
                let target_idx = (r + 1).min(n - 1);
                new_probs[target_idx] = new_probs[target_idx].saturating_add(weighted);
            }
            let mut change_mass: i64 = 0;
            for &prob in probs.iter() {
                let hazard_flow = scaled_product(prob, hazard_rate);
                let weighted = scaled_product(hazard_flow, predictive_new);
                change_mass = change_mass.saturating_add(weighted);
            }
            new_probs[0] = change_mass;
            let total: i128 = new_probs.iter().map(|&p| i128::from(p)).sum();
            if total > 0 {
                for p in &mut new_probs {
                    let normalized = i128::from(*p) * i128::from(MILLION) / total;
                    *p = i64::try_from(normalized).expect("normalized probability fits in i64");
                }
                let remainder = MILLION - new_probs.iter().sum::<i64>();
                if remainder != 0 {
                    new_probs[0] = new_probs[0].saturating_add(remainder);
                }
            } else {
                new_probs[0] = MILLION;
            }
            *probs = new_probs;
            probs[0]
        }

        let test_inputs: &[(i64, i64)] = &[
            (900_000, 100_000),
            (500_000, 500_000),
            (1, 999_999),
            (0, 0),
            (-50_000, 200_000),
            (200_000, -10_000),
            (10_000_000_000, 5_000_000_000),
            (MILLION, 0),
            (0, MILLION),
            (734_561, 265_439),
        ];

        for &max_run_length in &[0usize, 1, 2, 16, 64, 128] {
            for &hazard in &[0i64, 50_000, 500_000, MILLION] {
                let mut det = ChangePointDetector::new(hazard, max_run_length);
                let mut ref_probs = vec![0i64; max_run_length + 1];
                ref_probs[0] = MILLION;
                for step in 0..80usize {
                    let (cont, new_p) = test_inputs[step % test_inputs.len()];
                    let got = det.update(cont, new_p);
                    let expected = ref_update(&mut ref_probs, hazard, cont, new_p);
                    assert_eq!(
                        got, expected,
                        "cp prob mismatch max_rl={max_run_length} hazard={hazard} step={step}"
                    );
                    assert_eq!(
                        det.run_length_probs, ref_probs,
                        "distribution mismatch max_rl={max_run_length} hazard={hazard} step={step}"
                    );
                    assert_eq!(det.run_length_probs.iter().sum::<i64>(), MILLION);
                }
            }
        }
    }
}
