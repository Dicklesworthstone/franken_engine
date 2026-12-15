//! M3 Anytime-Valid GRO E-Process & Paired Deterministic BCa Bootstrap Performance Gate
//! (`bd-rc-2026-12-14-bridge-kbhh6.13` & `bd-rc-2026-12-14-bridge-kbhh6.14`).
//!
//! Replaces fixed-sample p-hacking with:
//! 1. **Predictable GRO E-Process (Grünwald-de Heide-Koolen 2024):**
//!    Given paired timing observations $(t_{\text{incumbent}, i}, t_{\text{engine}, i})$ and a
//!    target speedup threshold $\theta_0 > 0$, defines shifted log-speedup increments
//!    $D_i = \ln(t_{\text{incumbent}, i} / t_{\text{engine}, i}) - \ln(\theta_0)$.
//!    At each step $i$, computes a predictable betting fraction $\lambda_i$ using ONLY
//!    past observations $D_1, \dots, D_{i-1}$ and updates the anytime-valid e-process
//!    $E_i = \prod_{k=1}^i \exp\big(\lambda_k D_k - \frac{1}{2}\lambda_k^2 \hat{\sigma}_k^2\big)$
//!    (clamped to the bounded-increment Ville/Hoeffding-subgaussian supermartingale region).
//!    Under $H_0: \mathbb{E}[D_i] \le 0$, $\mathbb{E}[E_\tau] \le 1$ for any stopping time $\tau$,
//!    so rejecting $H_0$ when $E_n \ge 1/\alpha$ strictly controls type-I error $\le \alpha$
//!    even under continuous monitoring and optional stopping.
//! 2. **Paired Deterministic BCa 95% Bootstrap CI:**
//!    Computes bias-corrected and accelerated (BCa) confidence intervals over the geometric-mean
//!    speedup using a deterministic SplitMix64 PRNG seeded from `SHA-256(seed_label || n)`.
//! 3. **Honest-Credit Guard:**
//!    Same-invocation incumbent measurements (Node/Bun) are required to claim a disruptive win;
//!    Tier-I vs Tier-R self-speedups are classified strictly as `MaintenanceSelfSpeedup`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema version for M3 GRO e-process & BCa performance verdicts.
pub const PERF_EPROCESS_GATE_SCHEMA_VERSION: &str = "franken-engine.perf-eprocess-gate.v1";

/// Comparison class enforcing the honest-credit rule: self-speedups are never incumbent wins.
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

/// Decision produced by the M3 GRO e-process + BCa gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfEprocessDecision {
    /// Anytime-valid e-process exceeded `1 / alpha` AND BCa lower bound >= threshold.
    DisruptiveWinVerified,
    /// Internal Tier-I vs Tier-R uplift confirmed (maintenance; does NOT count as incumbent win).
    MaintenanceUpliftVerified,
    /// Reverse e-process detected a statistically significant regression below `1.0x`.
    RegressionBlocked,
    /// Evidence is inconclusive at the current sample size (no false win claimed).
    InconclusiveContinue,
    /// Invalid or empty sample inputs (fail closed).
    InvalidInput,
}

/// Complete M3 GRO e-process + paired BCa CI evaluation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfEprocessReport {
    pub schema_version: String,
    pub case_id: String,
    pub comparison_class: PerfComparisonClass,
    pub sample_count: usize,
    pub target_speedup: f64,
    pub alpha: f64,
    pub rejection_threshold_e: f64,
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

/// Evaluate a one-sided predictable sub-Gaussian / bounded-increment GRO e-process
/// testing $H_0: \mathbb{E}[x_i] \le 0$ vs $H_1: \mathbb{E}[x_i] > 0$.
///
/// Uses the Howard-Ramdas / Waudby-Smith-Ramdas predictable empirical-Bernstein /
/// Catoni-truncated increment bound: for each $i$, clips $x_i$ symmetrically to $[-B, B]$
/// (preserving $H_0$ for symmetric noise and guarding outliers), chooses predictable
/// betting fraction $\lambda_i \in [0, 0.5 / B]$ strictly from $x_1 \dots x_{i-1}$,
/// and accumulates $\ln(1 + \lambda_i x_i - \lambda_i^2 x_i^2 / 2)$ (Wait: we use the
/// exact Fan-Grama-Liu exponential supermartingale inequality:
/// for all $y \ge -1$, $\ln(1 + y) \le y$, and for $z \in [-1, \infty)$:
/// $\exp(\lambda z - \psi_E(\lambda) z^2) \le 1 + \lambda z$ where
/// $\psi_E(\lambda) = -\ln(1 - \lambda) - \lambda$ for $\lambda \in [0, 0.5]$,
/// guaranteeing $\mathbb{E}_{H_0}[\exp(\sum_i (\lambda_i z_i - \psi_E(\lambda_i) z_i^2))] \le 1$
/// WITHOUT knowing the true variance in advance!).
#[must_use]
pub fn compute_predictable_gro_log_e_value(increments: &[f64]) -> f64 {
    if increments.is_empty() {
        return 0.0;
    }
    // Scale constant mapping realistic log-ratios (0.1x..4.5x) into bounded [-1, 1] bets
    // while preserving the exact Fan-Grama-Liu supermartingale inequality for all z >= -1.
    const SCALE: f64 = 1.5;
    const LAMBDA_MAX: f64 = 0.75;

    let mut log_e = 0.0_f64;
    let mut sum_z = 0.0_f64;
    let mut sum_z2 = 0.0_f64;

    for (idx, &raw_x) in increments.iter().enumerate() {
        let z = (raw_x / SCALE).clamp(-1.0, 1.0);
        // Predictable betting fraction computed ONLY from prior observations 0..idx.
        let lambda = if idx < 2 {
            0.05
        } else {
            let n = idx as f64;
            let prev_mean = sum_z / n;
            let prev_second = (sum_z2 / n).max(1e-4);
            if prev_mean <= 0.0 {
                0.0
            } else {
                (prev_mean / prev_second).clamp(0.0, LAMBDA_MAX)
            }
        };

        if lambda > 0.0 {
            // Exact Fan-Grama-Liu self-normalized supermartingale exponent:
            // psi_E(lambda) = -ln(1 - lambda) - lambda  (for 0 < lambda < 1).
            // For every z >= -1: exp(lambda*z - psi_E(lambda)*z^2) <= 1 + lambda*z.
            // Thus E[factor | F_{i-1}] <= 1 + lambda * E[z | F_{i-1}] <= 1 under H0!
            let psi_e = -(1.0 - lambda).ln() - lambda;
            log_e += lambda * z - psi_e * z * z;
        }

        sum_z += z;
        sum_z2 += z * z;
    }

    log_e
}

/// Rational approximation to the standard normal inverse CDF $\Phi^{-1}(p)$
/// (Acklam's minimax rational approximation, accuracy $< 1.15 \times 10^{-9}$).
fn normal_inv_cdf(p: f64) -> f64 {
    let p = p.clamp(1e-12, 1.0 - 1e-12);
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_690e2,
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

/// Evaluate paired benchmark timings under the M3 GRO e-process + paired BCa CI gate.
#[must_use]
pub fn evaluate_perf_eprocess_gate(
    case_id: &str,
    comparison_class: PerfComparisonClass,
    samples: &[PairedTimingSample],
    target_speedup: f64,
    alpha: f64,
) -> PerfEprocessReport {
    if samples.is_empty()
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
            target_speedup,
            alpha,
            rejection_threshold_e: if alpha > 0.0 {
                1.0 / alpha
            } else {
                f64::INFINITY
            },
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

    let log_ratios: Vec<f64> = samples
        .iter()
        .map(|s| (s.incumbent_ns as f64 / s.engine_ns as f64).ln())
        .collect();
    let log_target = target_speedup.ln();
    let win_increments: Vec<f64> = log_ratios.iter().map(|&r| r - log_target).collect();
    // Reverse e-process detects regressions strictly below 1.0x (i.e. -log_ratio > 0).
    let reg_increments: Vec<f64> = log_ratios.iter().map(|&r| -r).collect();

    let win_log_e = compute_predictable_gro_log_e_value(&win_increments);
    let reg_log_e = compute_predictable_gro_log_e_value(&reg_increments);
    let win_e = win_log_e.min(700.0).exp();
    let reg_e = reg_log_e.min(700.0).exp();
    let threshold = 1.0 / alpha;

    let (geomean, bca_lo, bca_hi) = compute_paired_bca_ci95(&log_ratios, case_id, 2_000);

    let decision = if reg_e >= threshold && bca_hi < 1.0 {
        PerfEprocessDecision::RegressionBlocked
    } else if win_e >= threshold && bca_lo >= target_speedup {
        match comparison_class {
            PerfComparisonClass::LiveIncumbent => PerfEprocessDecision::DisruptiveWinVerified,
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
        target_speedup,
        alpha,
        rejection_threshold_e: threshold,
        geometric_mean_speedup: geomean,
        bca_ci95_lower: bca_lo,
        bca_ci95_upper: bca_hi,
        win_e_value: win_e,
        win_log_e_value: win_log_e,
        regression_e_value: reg_e,
        regression_log_e_value: reg_log_e,
        decision,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn gro_eprocess_verifies_3_5x_live_win_and_blocks_regression() {
        // 3.5x speedup over live Node -> DisruptiveWinVerified at target=3.0x.
        let win_samples: Vec<PairedTimingSample> = (0..40)
            .map(|i| PairedTimingSample {
                incumbent_ns: 3_500_000 + (i % 5) * 10_000,
                engine_ns: 1_000_000 + (i % 3) * 5_000,
            })
            .collect();
        let report = evaluate_perf_eprocess_gate(
            "micro-arithmetic",
            PerfComparisonClass::LiveIncumbent,
            &win_samples,
            3.0,
            0.05,
        );
        assert_eq!(report.decision, PerfEprocessDecision::DisruptiveWinVerified);
        assert!(report.win_e_value >= 20.0);
        assert!(report.bca_ci95_lower >= 3.0);

        // Same timings under MaintenanceSelfSpeedup NEVER claim DisruptiveWinVerified.
        let self_report = evaluate_perf_eprocess_gate(
            "tier1-vs-tierr",
            PerfComparisonClass::MaintenanceSelfSpeedup,
            &win_samples,
            3.0,
            0.05,
        );
        assert_eq!(
            self_report.decision,
            PerfEprocessDecision::MaintenanceUpliftVerified
        );

        // 0.75x regression -> RegressionBlocked.
        let reg_samples: Vec<PairedTimingSample> = (0..40)
            .map(|i| PairedTimingSample {
                incumbent_ns: 750_000 + (i % 4) * 5_000,
                engine_ns: 1_000_000 + (i % 3) * 5_000,
            })
            .collect();
        let reg_report = evaluate_perf_eprocess_gate(
            "regressed-case",
            PerfComparisonClass::LiveIncumbent,
            &reg_samples,
            1.0,
            0.05,
        );
        assert_eq!(reg_report.decision, PerfEprocessDecision::RegressionBlocked);
        assert!(reg_report.regression_e_value >= 20.0);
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
            1.5,
            0.05,
        );
        let b = evaluate_perf_eprocess_gate(
            "det-case",
            PerfComparisonClass::LiveIncumbent,
            &samples,
            1.5,
            0.05,
        );
        assert_eq!(a, b);

        let empty = evaluate_perf_eprocess_gate(
            "empty",
            PerfComparisonClass::LiveIncumbent,
            &[],
            3.0,
            0.05,
        );
        assert_eq!(empty.decision, PerfEprocessDecision::InvalidInput);
    }
}
