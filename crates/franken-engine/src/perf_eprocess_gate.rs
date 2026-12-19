//! Sequential evidence for paired benchmark timings (kbhh6.54).
//!
//! A block is one complete, matched timing pair for a fixed workload, peer and
//! lifecycle. In collection order let R = ln(incumbent_ns / engine_ns).
//! Test E[R - ln(target) | past] <= 0 for improvement and E[-R | past] <= 0
//! for regression. The past includes both arms of *all* earlier blocks. A
//! marginal mean over dependent runs alone does not satisfy this contract.
//!
//! Allocate alpha across comparisons before sampling. Here each direction
//! gets half the supplied budget. Ville's bound and a union bound then cover
//! either false crossing at any look, without independence between directions.
//! Only the prespecified final look also checks the paired 95% BCa interval.
//! Its usual interpretation needs independent, exchangeable blocks. It gives
//! no optional-stopping guarantee. Incomplete or censored series are invalid.
//!
//! This calculator cannot establish provenance, independence or completeness
//! from timings. Even a strong signal requires separate verification of the
//! original ordered observations and live peer before release credit.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// V1 used clipped increments and could give unauthenticated release credit.
pub const PERF_EPROCESS_GATE_SCHEMA_VERSION: &str = "franken-engine.perf-eprocess-gate.v2";

/// Caller-declared comparison class. This is not a provenance check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfComparisonClass {
    /// Same-invocation comparison against a live incumbent runtime (Node or Bun).
    LiveIncumbent,
    /// Same-binary internal comparison (e.g., Tier-I vs Tier-R) — maintenance only, not a win.
    MaintenanceSelfSpeedup,
}

/// Paired wall-clock timing sample in nanoseconds (strictly positive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedTimingSample {
    pub incumbent_ns: u64,
    pub engine_ns: u64,
}

/// Decision produced by the paired e-process and BCa gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfEprocessDecision {
    /// Statistical criteria met. No proof of a live comparison or release credit.
    WinPendingVerification,
    /// Internal Tier-I vs Tier-R uplift confirmed (maintenance; does NOT count as incumbent win).
    MaintenanceUpliftVerified,
    /// Reverse e-process detected a statistically significant regression below `1.0x`.
    RegressionBlocked,
    /// Evidence is inconclusive at the current sample size (no false win claimed).
    InconclusiveContinue,
    /// Invalid or empty sample inputs (fail closed).
    InvalidInput,
}

/// Complete paired e-process and BCa evaluation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfEprocessReport {
    pub schema_version: String,
    pub case_id: String,
    pub comparison_class: PerfComparisonClass,
    pub sample_count: usize,
    pub planned_pairs: usize,
    pub target_speedup: f64,
    pub alpha: f64,
    /// Display values for the threshold and both e-values saturate at f64::MAX.
    /// The log values are authoritative even for subnormal alpha.
    pub rejection_threshold_e: f64,
    pub log_rejection_threshold_e: f64,
    pub geometric_mean_speedup: f64,
    pub bca_ci95_lower: f64,
    pub bca_ci95_upper: f64,
    pub win_e_value: f64,
    pub win_log_e_value: f64,
    pub regression_e_value: f64,
    pub regression_log_e_value: f64,
    pub decision: PerfEprocessDecision,
}

/// Deterministic SplitMix64 PRNG (zero OS entropy, bit-identical across runs).
#[derive(Debug, Clone)]
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn from_seed_material(label: &str, sample_count: usize) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"franken-engine.perf-eprocess-bca.v1");
        hasher.update((label.len() as u64).to_le_bytes());
        hasher.update(label.as_bytes());
        hasher.update((sample_count as u64).to_le_bytes());
        let digest = hasher.finalize();
        let mut seed_bytes = [0u8; 8];
        seed_bytes.copy_from_slice(&digest[..8]);
        let seed = u64::from_le_bytes(seed_bytes);
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

// Positive u64 durations imply |R| <= 64 ln(2), even after u64::MAX
// rounds to 2^64. Fix this support before the first observation. Clipping a
// rare loss instead would change the null, even for independent pairs.
const LOG_RATIO_BOUND: f64 = 64.0 * std::f64::consts::LN_2;

#[derive(Default)]
struct PredictableBet {
    count: usize,
    sum: f64,
    sum_sq: f64,
    log_wealth: f64,
}

impl PredictableBet {
    // For z = (R - shift) / (64 ln(2) + |shift|), |z| <= 1. The bet b is
    // measurable before z arrives. Therefore 1 + b*z >= 1/4, and under
    // the conditional null E[1 + b*z | past] <= 1. Multiplying these
    // factors from wealth 1 gives a nonnegative supermartingale.
    fn observe(&mut self, z: f64) {
        if !(-1.0..=1.0).contains(&z) {
            // Ruin is absorbing, including for nonfinite input.
            self.log_wealth = f64::NEG_INFINITY;
            return;
        }
        let fraction = if self.count < 2 {
            0.05
        } else {
            let denominator = self.sum_sq.max(1e-4 * self.count as f64);
            (self.sum / denominator).clamp(0.0, 0.75)
        };
        self.log_wealth += (fraction * z).ln_1p();
        self.sum += z;
        self.sum_sq += z * z;
        self.count += 1;
    }
}

/// Log wealth for raw log ratios against parity. Values outside the
/// positive u64 timing support, including nonfinite inputs, forfeit the bet.
/// For a shifted target use [`evaluate_perf_eprocess_gate`] instead.
#[must_use]
pub fn compute_predictable_gro_log_e_value(increments: &[f64]) -> f64 {
    let mut bet = PredictableBet::default();
    for &increment in increments {
        bet.observe(increment / LOG_RATIO_BOUND);
    }
    bet.log_wealth
}

/// Rational approximation to the standard normal inverse CDF $\Phi^{-1}(p)$
/// (Acklam's minimax rational approximation, accuracy $< 1.15 \times 10^{-9}$).
fn normal_inv_cdf(p: f64) -> f64 {
    let p = p.clamp(1e-12, 1.0 - 1e-12);
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239e0,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838e0,
        -2.549_732_539_343_734e0,
        4.374_664_141_464_968e0,
        2.938_163_982_698_783e0,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996e0,
        3.754_408_661_907_416e0,
    ];
    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    if p < P_LOW {
        let q = (-2.0 * p.ln()).sqrt();
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = (-2.0 * (1.0 - p).ln()).sqrt();
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    }
}

/// Standard normal CDF $\Phi(z)$ using Abramowitz & Stegun 7.1.26 erf approximation.
fn normal_cdf(z: f64) -> f64 {
    let sign = if z < 0.0 { -1.0 } else { 1.0 };
    let x = z.abs() / std::f64::consts::SQRT_2;
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-x * x).exp();
    0.5 * (1.0 + sign * y)
}

/// Compute a deterministic paired BCa 95% confidence interval over geometric-mean speedup
/// (`exp(mean(log_ratios))`).
#[must_use]
pub fn compute_paired_bca_ci95(
    log_ratios: &[f64],
    seed_label: &str,
    bootstrap_replicates: usize,
) -> (f64, f64, f64) {
    let n = log_ratios.len();
    if n == 0 {
        return (0.0, 0.0, 0.0);
    }
    if log_ratios.iter().all(|&x| x == log_ratios[0]) {
        let point = log_ratios[0].exp();
        return (point, point, point);
    }
    let observed_mean = log_ratios.iter().sum::<f64>() / (n as f64);
    let observed_geomean = observed_mean.exp();
    if n == 1 || bootstrap_replicates == 0 {
        return (observed_geomean, observed_geomean, observed_geomean);
    }

    let mut rng = SplitMix64::from_seed_material(seed_label, n);
    let mut boot_means = Vec::with_capacity(bootstrap_replicates);
    for _ in 0..bootstrap_replicates {
        let mut acc = 0.0;
        for _ in 0..n {
            acc += log_ratios[rng.next_usize(n)];
        }
        boot_means.push(acc / (n as f64));
    }
    boot_means.sort_by(f64::total_cmp);

    // Bias-correction z0.
    let less_count = boot_means.iter().filter(|&&m| m < observed_mean).count();
    let prop = (less_count as f64 / bootstrap_replicates as f64).clamp(1e-6, 1.0 - 1e-6);
    let z0 = normal_inv_cdf(prop);

    // Jackknife acceleration `a`.
    let total_sum: f64 = log_ratios.iter().sum();
    let mut jack_means = Vec::with_capacity(n);
    for &x in log_ratios {
        jack_means.push((total_sum - x) / ((n - 1) as f64));
    }
    let jack_bar = jack_means.iter().sum::<f64>() / (n as f64);
    let mut num = 0.0;
    let mut den = 0.0;
    for &jm in &jack_means {
        let d = jack_bar - jm;
        num += d * d * d;
        den += d * d;
    }
    let accel = if den > 1e-18 {
        num / (6.0 * den.powf(1.5))
    } else {
        0.0
    };

    let bca_quantile = |z_alpha: f64| -> f64 {
        let numer = z0 + z_alpha;
        let denom = 1.0 - accel * numer;
        let adjusted = if denom.abs() > 1e-9 {
            normal_cdf(z0 + numer / denom)
        } else {
            normal_cdf(z_alpha)
        };
        let q = adjusted.clamp(0.0, 1.0);
        let idx = ((q * ((bootstrap_replicates - 1) as f64)).round() as usize)
            .min(bootstrap_replicates - 1);
        boot_means[idx].exp()
    };

    let lo = bca_quantile(-1.959_963_984_540_054);
    let hi = bca_quantile(1.959_963_984_540_054);
    (observed_geomean, lo.min(hi), lo.max(hi))
}

/// Evaluate the fixed endpoint. Declare `planned_pairs`, target and joint
/// alpha before collecting data. Count every scheduled block, including
/// timeouts. A zero timing denotes a missing or censored observation.
#[must_use]
pub fn evaluate_perf_eprocess_gate(
    case_id: &str,
    comparison_class: PerfComparisonClass,
    samples: &[PairedTimingSample],
    planned_pairs: usize,
    target_speedup: f64,
    alpha: f64,
) -> PerfEprocessReport {
    let log_threshold = std::f64::consts::LN_2 - alpha.ln();
    let threshold = (2.0 / alpha).min(f64::MAX);
    if samples.is_empty()
        || samples.len() != planned_pairs
        || !target_speedup.is_finite()
        || target_speedup <= 0.0
        || !alpha.is_finite()
        || alpha <= 0.0
        || alpha >= 1.0
        || samples
            .iter()
            .any(|s| s.incumbent_ns == 0 || s.engine_ns == 0)
    {
        return PerfEprocessReport {
            schema_version: PERF_EPROCESS_GATE_SCHEMA_VERSION.to_string(),
            case_id: case_id.to_string(),
            comparison_class,
            sample_count: samples.len(),
            planned_pairs,
            target_speedup,
            alpha,
            rejection_threshold_e: threshold,
            log_rejection_threshold_e: log_threshold,
            geometric_mean_speedup: 0.0,
            bca_ci95_lower: 0.0,
            bca_ci95_upper: 0.0,
            win_e_value: 1.0,
            win_log_e_value: 0.0,
            regression_e_value: 1.0,
            regression_log_e_value: 0.0,
            decision: PerfEprocessDecision::InvalidInput,
        };
    }

    let log_target = target_speedup.ln();
    let win_bound = LOG_RATIO_BOUND + log_target.abs();
    let mut win = PredictableBet::default();
    let mut regression = PredictableBet::default();
    let mut log_ratios = Vec::with_capacity(samples.len());
    for pair in samples {
        let ratio = (pair.incumbent_ns as f64 / pair.engine_ns as f64).ln();
        log_ratios.push(ratio);
        win.observe((ratio - log_target) / win_bound);
        // A missed target alone is not a regression. Bet against parity.
        regression.observe(-ratio / LOG_RATIO_BOUND);
    }

    let (geomean, bca_lo, bca_hi) = compute_paired_bca_ci95(&log_ratios, case_id, 2_000);

    // A point mass has no jackknife variation to estimate acceleration.
    let decision = if bca_lo == bca_hi {
        PerfEprocessDecision::InconclusiveContinue
    } else if regression.log_wealth >= log_threshold && bca_hi < 1.0 {
        PerfEprocessDecision::RegressionBlocked
    } else if win.log_wealth >= log_threshold && bca_lo >= target_speedup {
        match comparison_class {
            PerfComparisonClass::LiveIncumbent => PerfEprocessDecision::WinPendingVerification,
            PerfComparisonClass::MaintenanceSelfSpeedup => {
                PerfEprocessDecision::MaintenanceUpliftVerified
            }
        }
    } else {
        PerfEprocessDecision::InconclusiveContinue
    };

    PerfEprocessReport {
        schema_version: PERF_EPROCESS_GATE_SCHEMA_VERSION.to_string(),
        case_id: case_id.to_string(),
        comparison_class,
        sample_count: samples.len(),
        planned_pairs,
        target_speedup,
        alpha,
        rejection_threshold_e: threshold,
        log_rejection_threshold_e: log_threshold,
        geometric_mean_speedup: geomean,
        bca_ci95_lower: bca_lo,
        bca_ci95_upper: bca_hi,
        win_e_value: win.log_wealth.exp().min(f64::MAX),
        win_log_e_value: win.log_wealth,
        regression_e_value: regression.log_wealth.exp().min(f64::MAX),
        regression_log_e_value: regression.log_wealth,
        decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skewed_null_common_prefix_cannot_certify_either_direction() {
        // With probabilities 19/20 and 1/20 the tested increments are
        // ln(2) and -19 ln(2). The all-common prefix alone has mass 0.2146.
        assert!(0.95_f64.powi(30) > 0.21);
        for (common, rare, target, reverse) in [
            ((6_000_000, 1_000_000), (3_000, 524_288_000), 3.0_f64, false),
            ((1_000_000, 2_000_000), (524_288_000, 1_000), 1.0, true),
        ] {
            let shift = |(a, b): (u64, u64)| {
                let r = (a as f64 / b as f64).ln();
                if reverse { -r } else { r - target.ln() }
            };
            assert!((19.0 * shift(common) + shift(rare)).abs() < 1e-13);
            let sample = PairedTimingSample {
                incumbent_ns: common.0,
                engine_ns: common.1,
            };
            let report = evaluate_perf_eprocess_gate(
                "skewed-null",
                PerfComparisonClass::LiveIncumbent,
                &[sample; 30],
                30,
                target,
                0.01,
            );
            assert_eq!(
                report.decision,
                PerfEprocessDecision::InconclusiveContinue,
                "{report:?}"
            );
            assert!(report.win_e_value < 100.0 && report.regression_e_value < 100.0);
            assert_eq!(report.rejection_threshold_e, 200.0);
            // Independent 60-digit Decimal reference. Multiply (1+b*z)
            // in ordinary space, then take one logarithm at the end.
            let (observed, expected) = if reverse {
                (report.regression_log_e_value, 0.327_779_172_125_450_5)
            } else {
                (report.win_log_e_value, 0.319_902_542_704_173_6)
            };
            assert!((observed - expected).abs() < 1e-14);
            let mut with_tail = [sample; 20];
            with_tail[19] = PairedTimingSample {
                incumbent_ns: rare.0,
                engine_ns: rare.1,
            };
            let complete = evaluate_perf_eprocess_gate(
                "skewed-null",
                PerfComparisonClass::LiveIncumbent,
                &with_tail,
                20,
                target,
                0.01,
            );
            assert!((complete.geometric_mean_speedup - target).abs() < 1e-13);
            if reverse {
                assert!(complete.regression_e_value < 1.0);
            } else {
                assert!((complete.win_log_e_value + 0.050_149_068_757_085_406).abs() < 1e-14);
            }
        }
    }

    #[test]
    fn extreme_pairs_reversal_and_predictability() {
        let pairs = [(u64::MAX, 1), (1, u64::MAX), (4, 1), (9, 2), (5, 1)];
        let samples = pairs.map(|(incumbent_ns, engine_ns)| PairedTimingSample {
            incumbent_ns,
            engine_ns,
        });
        let evaluate = |samples: &[PairedTimingSample], target| {
            evaluate_perf_eprocess_gate(
                "extremes",
                PerfComparisonClass::LiveIncumbent,
                samples,
                pairs.len(),
                target,
                0.05,
            )
        };
        let original = evaluate(&samples, 3.0);
        assert!((original.win_log_e_value + 0.004_807_359_433_887_431).abs() < 1e-14);
        let swapped = samples.map(|s| PairedTimingSample {
            incumbent_ns: s.engine_ns,
            engine_ns: s.incumbent_ns,
        });
        let parity = evaluate(&swapped, 1.0);
        assert!((original.regression_log_e_value - parity.win_log_e_value).abs() < 1e-14);
        let reciprocal = evaluate(&swapped, 1.0 / 3.0);
        assert!(
            (reciprocal.geometric_mean_speedup * original.geometric_mean_speedup - 1.0).abs()
                < 1e-14
        );
        let mut reordered = samples;
        reordered.reverse();
        let replay = evaluate(&reordered, 3.0);
        assert_ne!(original.win_log_e_value, replay.win_log_e_value);
        // The small bets here are below the cap and depend on past
        // increments. A constant-fraction implementation would disagree.
        let near = [
            1.000_001_f64.ln(),
            1.000_001_f64.ln(),
            1.000_001_f64.ln(),
            0.999_999_f64.ln(),
        ];
        assert!(
            (compute_predictable_gro_log_e_value(&near) - 2.254_209_867_932_4e-9).abs() < 1e-17
        );
    }

    #[test]
    fn incomplete_censored_or_degenerate_inputs_cannot_qualify() {
        let pair = PairedTimingSample {
            incumbent_ns: 10,
            engine_ns: 1,
        };
        let evaluate = |samples: &[PairedTimingSample], planned, target, alpha| {
            evaluate_perf_eprocess_gate(
                "input-controls",
                PerfComparisonClass::LiveIncumbent,
                samples,
                planned,
                target,
                alpha,
            )
        };
        for missing in [
            PairedTimingSample {
                incumbent_ns: 0,
                ..pair
            },
            PairedTimingSample {
                engine_ns: 0,
                ..pair
            },
        ] {
            assert_eq!(
                evaluate(&[pair, missing], 2, 1.0, 0.01).decision,
                PerfEprocessDecision::InvalidInput
            );
        }
        for planned in [1, 3] {
            assert_eq!(
                evaluate(&[pair, pair], planned, 1.0, 0.01).decision,
                PerfEprocessDecision::InvalidInput
            );
        }
        for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                evaluate(&[pair], 1, invalid, 0.01).decision,
                PerfEprocessDecision::InvalidInput
            );
            assert_eq!(
                evaluate(&[pair], 1, 1.0, invalid).decision,
                PerfEprocessDecision::InvalidInput
            );
        }
        for invalid in [45.0, -45.0, f64::INFINITY, f64::NAN] {
            assert_eq!(
                compute_predictable_gro_log_e_value(&[invalid, 1.0]),
                f64::NEG_INFINITY
            );
        }
        let flat = evaluate(&[pair; 300], 300, 1.0, 0.01);
        assert!(flat.win_e_value > flat.rejection_threshold_e);
        assert_eq!(flat.bca_ci95_lower, flat.bca_ci95_upper);
        assert_eq!(flat.decision, PerfEprocessDecision::InconclusiveContinue);
    }

    #[test]
    fn subnormal_alpha_compares_log_wealth_even_when_both_displays_saturate() {
        let samples: Vec<_> = (0..1_500)
            .map(|i| PairedTimingSample {
                incumbent_ns: u64::MAX,
                engine_ns: 1 + i % 2,
            })
            .collect();
        let alpha = f64::from_bits(1);
        for (n, expected) in [
            (1_300, PerfEprocessDecision::InconclusiveContinue),
            (1_500, PerfEprocessDecision::WinPendingVerification),
        ] {
            let report = evaluate_perf_eprocess_gate(
                "tiny-alpha",
                PerfComparisonClass::LiveIncumbent,
                &samples[..n],
                n,
                1.0,
                alpha,
            );
            assert_eq!(report.win_e_value, f64::MAX);
            assert_eq!(report.rejection_threshold_e, f64::MAX);
            assert!(report.log_rejection_threshold_e > 745.0);
            assert_eq!(report.decision, expected);
        }
    }

    #[test]
    fn gro_eprocess_controls_false_positives_under_null_optional_stopping() {
        let mut false_positives = 0usize;
        let trials = 200usize;
        let alpha = 0.05;
        let threshold = 1.0 / alpha;

        for trial in 0..trials {
            let mut rng = SplitMix64::from_seed_material("null_calibration", trial);
            let mut increments = Vec::with_capacity(60);
            let mut ever_rejected = false;
            for _ in 0..60 {
                // Zero-mean symmetric Rademacher noise (+/- 0.25 log-speedup).
                let x = if rng.next_u64() & 1 == 0 { 0.25 } else { -0.25 };
                increments.push(x);
                let e = compute_predictable_gro_log_e_value(&increments).exp();
                if e >= threshold {
                    ever_rejected = true;
                    break;
                }
            }
            if ever_rejected {
                false_positives += 1;
            }
        }
        assert!(
            false_positives <= 10,
            "anytime-valid false-positive rate exceeded alpha=0.05 bound: {false_positives}/{trials}"
        );
    }

    #[test]
    fn repeated_looks_and_endpoint_power_against_parity() {
        // Simulate the e-process alone at every prefix. The additional
        // fixed-horizon BCa check is exercised on the paired controls below.
        use std::f64::consts::{LN_2, TAU};
        const TRIALS: usize = 500;
        const BLOCKS: usize = 2_400;
        let threshold = 40.0_f64.ln(); // joint alpha 0.05
        for (name, direction) in [
            ("gaussian", 0),
            ("skew", 0),
            ("reverse-skew", 0),
            ("dependent", 0),
            ("gain", 1),
            ("loss", -1),
        ] {
            let mut first = Vec::new();
            let mut endpoint = 0;
            let mut wrong_way = 0;
            for trial in 0..TRIALS {
                let mut rng = SplitMix64::from_seed_material(name, trial);
                let mut forward = PredictableBet::default();
                let mut reverse = PredictableBet::default();
                let mut previous = 0.0;
                let mut crossed = false;
                let mut opposite = false;
                for block in 1..=BLOCKS {
                    let sign = if rng.next_u64() & 1 == 0 { 1.0 } else { -1.0 };
                    let x = match name {
                        "gaussian" => {
                            // Box-Muller at sigma=3. With 53-bit uniforms
                            // even the largest radius stays in u64 support.
                            let mut uniform =
                                || ((rng.next_u64() >> 11) + 1) as f64 / (1_u64 << 53) as f64;
                            3.0 * (-2.0 * uniform().ln()).sqrt() * (TAU * uniform()).cos()
                        }
                        "skew" | "reverse-skew" => {
                            let x = if rng.next_usize(20) == 0 {
                                -19.0 * LN_2
                            } else {
                                LN_2
                            };
                            if name == "skew" { x } else { -x }
                        }
                        // Predictable volatility with fresh independent signs.
                        "dependent" => sign * if previous > 0.0 { 32.0 } else { 4.0 },
                        _ => f64::from(direction) * LN_2 + sign * 0.25,
                    };
                    previous = x;
                    forward.observe(x / LOG_RATIO_BOUND);
                    reverse.observe(-x / LOG_RATIO_BOUND);
                    let up = forward.log_wealth >= threshold;
                    let down = reverse.log_wealth >= threshold;
                    let hit = match direction {
                        1 => up,
                        -1 => down,
                        _ => up || down,
                    };
                    opposite |= (direction == 1 && down) || (direction == -1 && up);
                    if hit && !crossed {
                        first.push(block);
                        crossed = true;
                    }
                    if block == BLOCKS && hit {
                        endpoint += 1;
                    }
                }
                wrong_way += usize::from(opposite);
            }
            first.sort_unstable();
            eprintln!(
                "{name}: any={}/{TRIALS}, endpoint={endpoint}, opposite={wrong_way}, median first={:?}",
                first.len(),
                first.get(first.len() / 2)
            );
            if direction == 0 {
                assert!(first.len() <= 25, "{name}");
            } else {
                assert_eq!(wrong_way, 0, "{name}");
                assert_eq!(endpoint, TRIALS, "{name}");
                assert!(first[TRIALS / 2] < 400, "{name}");
            }
        }
    }

    #[test]
    fn gro_eprocess_checks_3_5x_signal_and_blocks_regression() {
        let win_sample = |i: u64| PairedTimingSample {
            incumbent_ns: 3_500_000 + (i % 5) * 10_000,
            engine_ns: 1_000_000 + (i % 3) * 5_000,
        };
        let reg_sample = |i: u64| PairedTimingSample {
            incumbent_ns: 750_000 + (i % 4) * 5_000,
            engine_ns: 1_000_000 + (i % 3) * 5_000,
        };
        let short_win: Vec<_> = (0..40).map(win_sample).collect();
        let short_reg: Vec<_> = (0..40).map(reg_sample).collect();

        // v1 gro_eprocess_verifies_3_5x_live_win_and_blocks_regression expected
        // assert_eq!(report.decision, PerfEprocessDecision::DisruptiveWinVerified);
        // assert!(report.win_e_value >= 20.0);
        // It actually gave E=14.849536733. Each exact short path occurs
        // with probability > alpha under a strict null: independently use
        // the ordinary pair 94% of the time and a rare loss otherwise.
        // Swap the rare pair too when testing the reverse direction.
        assert!(0.94_f64.powi(40) > 0.05);
        let rare = (1_000.0_f64 / 131_072_000.0).ln();
        for (win, reg) in short_win.iter().zip(&short_reg) {
            let forward = (win.incumbent_ns as f64 / win.engine_ns as f64).ln();
            let reverse = (reg.engine_ns as f64 / reg.incumbent_ns as f64).ln();
            assert!(0.94 * forward + 0.06 * rare < 3.0_f64.ln());
            assert!(0.94 * reverse + 0.06 * rare < 0.0);
        }
        for class in [
            PerfComparisonClass::LiveIncumbent,
            PerfComparisonClass::MaintenanceSelfSpeedup,
        ] {
            let short =
                evaluate_perf_eprocess_gate("micro-arithmetic", class, &short_win, 40, 3.0, 0.05);
            assert_eq!(short.decision, PerfEprocessDecision::InconclusiveContinue);
            assert!((short.win_log_e_value - 0.097_439_516_108_638_25).abs() < 1e-14);
            assert!(short.bca_ci95_lower >= 3.0);
        }
        let short = evaluate_perf_eprocess_gate(
            "regressed-case",
            PerfComparisonClass::LiveIncumbent,
            &short_reg,
            40,
            1.0,
            0.05,
        );
        assert_eq!(short.decision, PerfEprocessDecision::InconclusiveContinue);
        assert!((short.regression_log_e_value - 0.181_636_328_750_784_12).abs() < 1e-14);
        assert!(short.bca_ci95_upper < 1.0);

        // Separate synthetic power controls, predeclared in kbhh6.54.
        let win_samples: Vec<_> = (0..2_400).map(win_sample).collect();
        let report = evaluate_perf_eprocess_gate(
            "micro-arithmetic",
            PerfComparisonClass::LiveIncumbent,
            &win_samples,
            2_400,
            3.0,
            0.05,
        );
        assert_eq!(
            report.decision,
            PerfEprocessDecision::WinPendingVerification
        );
        assert_eq!(report.rejection_threshold_e, 40.0);
        assert!(report.win_e_value >= 40.0);
        assert!((report.win_log_e_value - 6.119_230_534_981_209_5).abs() < 1e-12);
        assert!(report.bca_ci95_lower >= 3.0);

        let self_report = evaluate_perf_eprocess_gate(
            "tier1-vs-tierr",
            PerfComparisonClass::MaintenanceSelfSpeedup,
            &win_samples,
            2_400,
            3.0,
            0.05,
        );
        assert_eq!(
            self_report.decision,
            PerfEprocessDecision::MaintenanceUpliftVerified
        );

        let reg_samples: Vec<_> = (0..2_400).map(reg_sample).collect();
        let reg_report = evaluate_perf_eprocess_gate(
            "regressed-case",
            PerfComparisonClass::LiveIncumbent,
            &reg_samples,
            2_400,
            1.0,
            0.05,
        );
        assert_eq!(reg_report.decision, PerfEprocessDecision::RegressionBlocked);
        assert!(reg_report.regression_e_value >= 40.0);
        assert!((reg_report.regression_log_e_value - 11.435_944_533_684_538).abs() < 1e-12);
        assert!(reg_report.bca_ci95_upper < 1.0);
    }

    #[test]
    fn bca_ci_is_bit_deterministic_and_invalid_inputs_fail_closed() {
        let samples: Vec<PairedTimingSample> = (0..25)
            .map(|i| PairedTimingSample {
                incumbent_ns: 2_000_000 + i * 10_000,
                engine_ns: 1_000_000,
            })
            .collect();
        let a = evaluate_perf_eprocess_gate(
            "det-case",
            PerfComparisonClass::LiveIncumbent,
            &samples,
            25,
            1.5,
            0.05,
        );
        let b = evaluate_perf_eprocess_gate(
            "det-case",
            PerfComparisonClass::LiveIncumbent,
            &samples,
            25,
            1.5,
            0.05,
        );
        assert_eq!(a, b);

        let empty = evaluate_perf_eprocess_gate(
            "empty",
            PerfComparisonClass::LiveIncumbent,
            &[],
            0,
            3.0,
            0.05,
        );
        assert_eq!(empty.decision, PerfEprocessDecision::InvalidInput);
    }
}
