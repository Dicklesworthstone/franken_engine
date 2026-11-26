#![forbid(unsafe_code)]

//! Capacity-saturating red-team termination and per-defender KL reporting
//! (Track KK.2 `bd-cixqu.37.2` and Track KK.3 `bd-cixqu.37.3`).
//!
//! Builds directly on [`crate::kl_rate_limited_adversary`] (Track KK.1) and
//! integrates with [`crate::compounding_red_team_campaign`] (Track U) using
//! deterministic integer fixed-point information-theoretic arithmetic
//! (microln = `10^-6` nats, millionths = `10^-6` probability mass).

pub mod defender_capacity_report;
pub mod saturation_detector;

pub use defender_capacity_report::{
    AttackClassCapacityEntry, DEFENDER_CAPACITY_REPORT_SCHEMA_VERSION, DefenderCapacityError,
    DefenderCapacityLogEvent, DefenderCapacityReport, HardnessLevel, KK3_BEAD_ID,
    MinimaxBoundValidation, SaturationNotification, SaturationStatus,
    build_defender_capacity_report,
};
pub use saturation_detector::{
    AttackRoundObservation, CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION,
    CapacityBoundedCampaignConfig, CapacityBoundedCampaignOutcome, CapacitySaturationLogEvent,
    CapacitySaturationReceipt, KK2_BEAD_ID, MathematicalProofAttestation, OperatorOverrideRecord,
    RoundDecision, SATURATION_DETECTOR_COMPONENT, SaturationDetector, SaturationDetectorConfig,
    SaturationDetectorError, SaturationReason, SignedCapacitySaturationReceipt,
    derive_rate_distortion_noise_threshold_microln, run_capacity_bounded_campaign,
};

/// One nat in microln fixed-point units (`1.0 nat = 1_000_000 microln`).
pub const MICROLN_UNIT: u64 = 1_000_000;

/// One unit of probability mass in millionths (`1.0 = 1_000_000`).
pub const PROB_MILLIONTHS: u64 = 1_000_000;

/// `ln(2)` in picoln (`10^-12` nats): `0.6931471805599453 * 10^12`.
const LN2_PICOLN: i128 = 693_147_180_560;

/// Internal fixed-point scale for the `atanh` series (`10^12`).
const PICOLN_SCALE: u128 = 1_000_000_000_000;

/// `sqrt(2)` scaled by `1_000_000` (`1.41421356...`).
const SQRT2_MILLIONTHS: u128 = 1_414_214;

/// Errors returned by deterministic fixed-point KL-divergence calculations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KlMathError {
    ZeroDenominator,
    ZeroNumerator,
    EmptyDistribution,
    DistributionLengthMismatch {
        p_len: usize,
        q_len: usize,
    },
    InvalidProbabilitySum {
        label: &'static str,
        sum_millionths: u64,
    },
    UnsupportedZeroReferenceMass {
        index: usize,
        p_mass_millionths: u64,
    },
}

impl std::fmt::Display for KlMathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroDenominator => f.write_str("logarithm ratio denominator must be non-zero"),
            Self::ZeroNumerator => f.write_str("logarithm ratio numerator must be non-zero"),
            Self::EmptyDistribution => f.write_str("probability distribution must not be empty"),
            Self::DistributionLengthMismatch { p_len, q_len } => write!(
                f,
                "distribution length mismatch: P has {p_len} bins, Q has {q_len} bins"
            ),
            Self::InvalidProbabilitySum {
                label,
                sum_millionths,
            } => write!(
                f,
                "distribution {label} must sum to {PROB_MILLIONTHS} millionths, got {sum_millionths}"
            ),
            Self::UnsupportedZeroReferenceMass {
                index,
                p_mass_millionths,
            } => write!(
                f,
                "absolute continuity violated at bin {index}: P={p_mass_millionths} > 0 while Q=0 (KL is infinite)"
            ),
        }
    }
}

impl std::error::Error for KlMathError {}

/// Compute `round(1_000_000 * ln(num / den))` deterministically using pure
/// integer range reduction + the rapidly-converging `atanh` Taylor series.
///
/// Accurate to within `<= 2 microln` across the full `u64` positive range with
/// zero floating-point operations.
pub fn ln_ratio_microln(num: u64, den: u64) -> Result<i64, KlMathError> {
    if num == 0 {
        return Err(KlMathError::ZeroNumerator);
    }
    if den == 0 {
        return Err(KlMathError::ZeroDenominator);
    }
    if num == den {
        return Ok(0);
    }
    if num < den {
        return Ok(-ln_ratio_microln(den, num)?);
    }

    // Reduce a / b into [1 / sqrt(2), sqrt(2)] by multiplying b by 2^k.
    // Since num > den >= 1, num / den <= u64::MAX < 2^64, so k <= 64 and
    // shifting den up to 64 bits fits cleanly inside u128!
    let a = u128::from(num);
    let mut b = u128::from(den);
    let mut k: i128 = 0;

    while a.saturating_mul(PROB_MILLIONTHS as u128) >= b.saturating_mul(SQRT2_MILLIONTHS) {
        b <<= 1;
        k += 1;
        if k >= 64 {
            break;
        }
    }

    // Now r = a / b is close to 1 (within [0.707, 1.415]), so
    // |t| = |a - b| / (a + b) <= 0.172.
    let (neg, diff) = if a >= b {
        (false, a - b)
    } else {
        (true, b - a)
    };
    let sum = a + b;
    // t_scaled = floor(diff * 10^12 / sum)
    let t = (diff.saturating_mul(PICOLN_SCALE) + (sum / 2)) / sum;
    let t2 = (t.saturating_mul(t) + (PICOLN_SCALE / 2)) / PICOLN_SCALE;

    // Evaluate 2 * (t + t^3/3 + t^5/5 + t^7/7 + t^9/9 + t^11/11).
    let mut power = t;
    let mut series: u128 = t;
    for denom in [3u128, 5, 7, 9, 11] {
        power = (power.saturating_mul(t2) + (PICOLN_SCALE / 2)) / PICOLN_SCALE;
        if power == 0 {
            break;
        }
        series = series.saturating_add((power + (denom / 2)) / denom);
    }
    let ln_r_picoln = (series.saturating_mul(2)) as i128;
    let signed_ln_r = if neg { -ln_r_picoln } else { ln_r_picoln };
    let total_picoln = k * LN2_PICOLN + signed_ln_r;

    // Round picoln -> microln (divide by 10^6 with half-away-from-zero).
    let rounded = if total_picoln >= 0 {
        (total_picoln + 500_000) / 1_000_000
    } else {
        (total_picoln - 500_000) / 1_000_000
    };
    Ok(rounded as i64)
}

/// Exact integer fixed-point discrete KL divergence `D_KL(P || Q)` in microln
/// (`10^-6` nats), where `p_millionths` and `q_millionths` are probability
/// distributions summing to `1_000_000` millionths.
///
/// Fails closed if distributions are empty, mismatched in length, do not sum
/// to `1_000_000`, or violate absolute continuity (`P[i] > 0 && Q[i] == 0`).
pub fn discrete_kl_divergence_microln(
    p_millionths: &[u64],
    q_millionths: &[u64],
) -> Result<u64, KlMathError> {
    if p_millionths.is_empty() {
        return Err(KlMathError::EmptyDistribution);
    }
    if p_millionths.len() != q_millionths.len() {
        return Err(KlMathError::DistributionLengthMismatch {
            p_len: p_millionths.len(),
            q_len: q_millionths.len(),
        });
    }
    let p_sum: u64 = p_millionths.iter().copied().fold(0u64, u64::saturating_add);
    if p_sum != PROB_MILLIONTHS {
        return Err(KlMathError::InvalidProbabilitySum {
            label: "P",
            sum_millionths: p_sum,
        });
    }
    let q_sum: u64 = q_millionths.iter().copied().fold(0u64, u64::saturating_add);
    if q_sum != PROB_MILLIONTHS {
        return Err(KlMathError::InvalidProbabilitySum {
            label: "Q",
            sum_millionths: q_sum,
        });
    }

    // Accumulate sum_i P_i * ln(P_i / Q_i) at 10^-12 nat precision, then round.
    let mut acc_picoln: i128 = 0;
    for (index, (&p_i, &q_i)) in p_millionths.iter().zip(q_millionths.iter()).enumerate() {
        if p_i == 0 {
            continue;
        }
        if q_i == 0 {
            return Err(KlMathError::UnsupportedZeroReferenceMass {
                index,
                p_mass_millionths: p_i,
            });
        }
        let log_ratio = i128::from(ln_ratio_microln(p_i, q_i)?);
        acc_picoln += i128::from(p_i) * log_ratio;
    }

    if acc_picoln <= 0 {
        // Gibbs' inequality guarantees D_KL >= 0; clamp any sub-microln
        // rounding residual at zero.
        Ok(0)
    } else {
        Ok(((acc_picoln + 500_000) / 1_000_000) as u64)
    }
}

/// Compute Total Variation distance `TV(P, Q) = 0.5 * sum_i |P_i - Q_i|` in
/// millionths (`0..=1_000_000`).
pub fn total_variation_millionths(
    p_millionths: &[u64],
    q_millionths: &[u64],
) -> Result<u64, KlMathError> {
    if p_millionths.is_empty() {
        return Err(KlMathError::EmptyDistribution);
    }
    if p_millionths.len() != q_millionths.len() {
        return Err(KlMathError::DistributionLengthMismatch {
            p_len: p_millionths.len(),
            q_len: q_millionths.len(),
        });
    }
    let l1: u64 = p_millionths
        .iter()
        .zip(q_millionths.iter())
        .map(|(&p, &q)| p.abs_diff(q))
        .fold(0u64, u64::saturating_add);
    Ok(l1 / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ln_ratio_matches_known_mathematical_constants() {
        assert_eq!(ln_ratio_microln(1, 1).unwrap(), 0);
        assert_eq!(ln_ratio_microln(42, 42).unwrap(), 0);
        // ln(2) = 0.693147...
        assert!((ln_ratio_microln(2, 1).unwrap() - 693_147).abs() <= 1);
        assert!((ln_ratio_microln(1, 2).unwrap() + 693_147).abs() <= 1);
        // ln(10) = 2.302585...
        assert!((ln_ratio_microln(10, 1).unwrap() - 2_302_585).abs() <= 2);
        // ln(e) = 1.000000
        assert!((ln_ratio_microln(2_718_282, 1_000_000).unwrap() - 1_000_000).abs() <= 2);
    }

    #[test]
    fn discrete_kl_satisfies_gibbs_and_bernoulli_identities() {
        // Identical distributions => KL = 0
        assert_eq!(
            discrete_kl_divergence_microln(&[500_000, 500_000], &[500_000, 500_000]).unwrap(),
            0
        );
        // Point mass vs uniform Bernoulli => KL = ln(2) = 693_147 microln
        let kl_point =
            discrete_kl_divergence_microln(&[1_000_000, 0], &[500_000, 500_000]).unwrap();
        assert!((kl_point as i64 - 693_147).abs() <= 2);
        // Bernoulli(0.75) || Bernoulli(0.5) => 130_812 microln
        let kl_75_50 =
            discrete_kl_divergence_microln(&[750_000, 250_000], &[500_000, 500_000]).unwrap();
        assert!((kl_75_50 as i64 - 130_812).abs() <= 3);
    }

    #[test]
    fn discrete_kl_satisfies_pinsker_inequality() {
        let p = [700_000, 200_000, 100_000];
        let q = [333_334, 333_333, 333_333];
        let kl = discrete_kl_divergence_microln(&p, &q).unwrap();
        let tv = total_variation_millionths(&p, &q).unwrap();
        // Pinsker: 2 * TV^2 <= D_KL (in microln: 2 * tv^2 / 10^6 <= kl)
        let pinsker_rhs = (2u128 * u128::from(tv) * u128::from(tv) / 1_000_000) as u64;
        assert!(pinsker_rhs <= kl, "2*TV^2={pinsker_rhs} must be <= KL={kl}");
    }

    #[test]
    fn discrete_kl_rejects_invalid_distributions_fail_closed() {
        assert_eq!(
            discrete_kl_divergence_microln(&[], &[]).unwrap_err(),
            KlMathError::EmptyDistribution
        );
        assert!(matches!(
            discrete_kl_divergence_microln(&[500_000, 500_000], &[1_000_000]),
            Err(KlMathError::DistributionLengthMismatch { .. })
        ));
        assert!(matches!(
            discrete_kl_divergence_microln(&[500_000, 400_000], &[500_000, 500_000]),
            Err(KlMathError::InvalidProbabilitySum { label: "P", .. })
        ));
        assert!(matches!(
            discrete_kl_divergence_microln(&[500_000, 500_000], &[1_000_000, 0]),
            Err(KlMathError::UnsupportedZeroReferenceMass { index: 1, .. })
        ));
    }
}
