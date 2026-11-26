//! PAC-Bayes upper bounds for optimization-promotion candidates.
//!
//! Implements a deterministic fixed-point Catoni-style upper bound:
//!
//! `R(Q) <= (1 - exp(-lambda * r_hat(Q) - (KL(Q||P) + ln(1/delta)) / n))
//!          / (1 - exp(-lambda))`
//!
//! Inputs and outputs use millionths (`1_000_000 = 1.0`) and deterministic
//! integer approximations for `ln` and `exp`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema version for serialized PAC-Bayes bound records.
pub const PAC_BAYES_SCHEMA_VERSION: &str = "franken-engine.pac-bayes-bound.v1";

/// Schema version for checked-in Catoni 2007 parameter declarations (`docs/pac_bayes_parameters_v1.json`).
pub const PAC_BAYES_PARAMETERS_SCHEMA_VERSION: &str = "franken-engine.pac-bayes-parameters.v1";

/// Schema version for composed PAC-Bayes promotion eligibility decisions (`bd-cixqu.44.2`).
pub const PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION: &str =
    "franken-engine.pac-bayes-promotion-decision.v1";

/// Schema version for structured `bd-cixqu.45` PAC-Bayes eligibility log events.
pub const PAC_BAYES_PROMOTION_EVENT_SCHEMA_VERSION: &str =
    "franken-engine.pac-bayes-promotion-event.v1";

/// Component name for logs and evidence records.
pub const PAC_BAYES_COMPONENT: &str = "pac_bayes_bound";

/// Bead that introduced this module.
pub const PAC_BAYES_BEAD_ID: &str = "bd-cixqu.44.1";

/// Bead that wired PAC-Bayes into the `bd-4j2ck` promotion-eligibility composer.
pub const PAC_BAYES_PROMOTION_BEAD_ID: &str = "bd-cixqu.44.2";

/// Required bound form identifier (Catoni 2007; never relax beyond Catoni).
pub const PAC_BAYES_FORM_CATONI_2007: &str = "catoni_2007";

/// Fixed-point unit (`1.0`).
pub const MILLION: u64 = 1_000_000;

const MILLION_I64: i64 = 1_000_000;
const LN_2_MILLIONTHS: i64 = 693_147;
const MAX_CATONI_LAMBDA_MILLIONTHS: u64 = 10 * MILLION;

/// Conservative default Catoni lambda (`0.1`; Catoni 2007 Theorem 1.2.6).
pub const DEFAULT_CATONI_LAMBDA_MILLIONTHS: u64 = 100_000;

/// Default failure probability `delta = 0.05` (95% confidence; Catoni 2007 / McAllester 1999).
pub const DEFAULT_PROMOTION_DELTA_MILLIONTHS: u64 = 50_000;

/// Default strict excess margin `epsilon = 0.01` over baseline performance.
pub const DEFAULT_PROMOTION_EPSILON_MILLIONTHS: u64 = 10_000;

/// Default complexity penalty weight (`1.0x` Catoni sample complexity; values `< 1.0` forbidden).
pub const DEFAULT_COMPLEXITY_PENALTY_WEIGHT_MILLIONTHS: u64 = MILLION;

/// Minimum validation sample count required before PAC-Bayes promotion is eligible.
pub const DEFAULT_MIN_PROMOTION_SAMPLE_SIZE: u64 = 100;

/// Fail-closed reason code when `certified_performance <= baseline + epsilon`.
pub const FAIL_CLOSED_PAC_BAYES_INSUFFICIENT: &str = "FE-OPT-PROMO-PAC-BAYES-INSUFFICIENT";

/// Fail-closed reason code when PAC-Bayes parameters or candidate evidence are malformed.
pub const FAIL_CLOSED_PAC_BAYES_INVALID_INPUT: &str = "FE-OPT-PROMO-PAC-BAYES-INVALID-INPUT";

/// Fail-closed reason code when validation sample count is below `min_sample_size`.
pub const FAIL_CLOSED_PAC_BAYES_SAMPLE_TOO_SMALL: &str = "FE-OPT-PROMO-PAC-BAYES-SAMPLE-TOO-SMALL";

/// A deterministic distribution over candidate hypotheses.
pub type HypothesisDistribution = BTreeMap<String, u64>;

/// Input for PAC-Bayes bound computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesInput {
    /// Empirical posterior risk `r_hat(Q)` in millionths.
    pub empirical_error_millionths: u64,
    /// Prior distribution `P` over candidate hypotheses; masses sum to `MILLION`.
    pub prior: HypothesisDistribution,
    /// Posterior distribution `Q` over candidate hypotheses; masses sum to `MILLION`.
    pub posterior: HypothesisDistribution,
    /// Number of validation samples.
    pub sample_size: u64,
    /// Failure probability `delta` in millionths.
    pub delta_millionths: u64,
    /// Catoni lambda in millionths.
    pub catoni_lambda_millionths: u64,
}

impl PacBayesInput {
    /// Build input using the module default Catoni lambda.
    pub fn new(
        empirical_error_millionths: u64,
        prior: HypothesisDistribution,
        posterior: HypothesisDistribution,
        sample_size: u64,
        delta_millionths: u64,
    ) -> Self {
        Self {
            empirical_error_millionths,
            prior,
            posterior,
            sample_size,
            delta_millionths,
            catoni_lambda_millionths: DEFAULT_CATONI_LAMBDA_MILLIONTHS,
        }
    }

    /// Override Catoni lambda for tight-grid evaluation.
    pub fn with_catoni_lambda(mut self, catoni_lambda_millionths: u64) -> Self {
        self.catoni_lambda_millionths = catoni_lambda_millionths;
        self
    }
}

/// Computed Catoni PAC-Bayes upper bound and its typed components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesUpperBound {
    /// Schema version.
    pub schema_version: String,
    /// Empirical posterior risk used as input.
    pub empirical_error_millionths: u64,
    /// `KL(Q||P)` in millionths.
    pub kl_divergence_millionths: u64,
    /// `(KL(Q||P) + ln(1/delta)) / n` in millionths.
    pub sample_complexity_millionths: u64,
    /// Catoni upper bound on true risk in millionths.
    pub bound_millionths: u64,
    /// Validation sample count.
    pub sample_size: u64,
    /// Failure probability used for the confidence guarantee.
    pub delta_millionths: u64,
    /// Catoni lambda used for the transform.
    pub catoni_lambda_millionths: u64,
    /// Positive posterior support size.
    pub hypothesis_count: usize,
}

impl PacBayesUpperBound {
    /// Compute the Catoni PAC-Bayes upper bound for the supplied posterior.
    pub fn compute(input: &PacBayesInput) -> Result<Self, PacBayesError> {
        validate_input(input)?;

        let kl_divergence_millionths = kl_divergence_millionths(&input.prior, &input.posterior)?;
        let confidence_millionths = confidence_penalty_millionths(input.delta_millionths);
        let numerator =
            u128::from(kl_divergence_millionths).saturating_add(u128::from(confidence_millionths));
        let sample_complexity_millionths = div_ceil_u128(numerator, input.sample_size);
        let bound_millionths = catoni_upper_bound_millionths(
            input.empirical_error_millionths,
            sample_complexity_millionths,
            input.catoni_lambda_millionths,
        )?;
        let hypothesis_count = input.posterior.values().filter(|mass| **mass > 0).count();

        Ok(Self {
            schema_version: PAC_BAYES_SCHEMA_VERSION.to_string(),
            empirical_error_millionths: input.empirical_error_millionths,
            kl_divergence_millionths,
            sample_complexity_millionths,
            bound_millionths,
            sample_size: input.sample_size,
            delta_millionths: input.delta_millionths,
            catoni_lambda_millionths: input.catoni_lambda_millionths,
            hypothesis_count,
        })
    }
}

/// Errors raised by fail-closed PAC-Bayes input validation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PacBayesError {
    /// A probability-like field exceeded `1_000_000`.
    MillionthsOutOfRange { field: String, value: u64 },
    /// A distribution had no entries.
    EmptyDistribution { distribution: String },
    /// A distribution did not sum exactly to `1_000_000`.
    DistributionMassInvalid {
        distribution: String,
        total_millionths: u64,
    },
    /// A positive posterior mass has no positive prior support.
    PriorSupportMissing {
        hypothesis_id: String,
        posterior_mass_millionths: u64,
    },
    /// Sample size was zero.
    ZeroSampleSize,
    /// Delta was outside `(0, 1]`.
    InvalidDelta { delta_millionths: u64 },
    /// Catoni lambda was outside the supported positive range.
    InvalidCatoniLambda { catoni_lambda_millionths: u64 },
    /// Catoni transform denominator collapsed to zero.
    DegenerateCatoniDenominator { catoni_lambda_millionths: u64 },
}

impl fmt::Display for PacBayesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MillionthsOutOfRange { field, value } => {
                write!(f, "{field}={value} is outside fixed-point millionths")
            }
            Self::EmptyDistribution { distribution } => {
                write!(f, "{distribution} distribution is empty")
            }
            Self::DistributionMassInvalid {
                distribution,
                total_millionths,
            } => write!(
                f,
                "{distribution} distribution mass {total_millionths} != {MILLION}"
            ),
            Self::PriorSupportMissing {
                hypothesis_id,
                posterior_mass_millionths,
            } => write!(
                f,
                "posterior mass {posterior_mass_millionths} for {hypothesis_id} has no prior support"
            ),
            Self::ZeroSampleSize => write!(f, "sample_size must be positive"),
            Self::InvalidDelta { delta_millionths } => {
                write!(
                    f,
                    "delta_millionths={delta_millionths} is outside (0, {MILLION}]"
                )
            }
            Self::InvalidCatoniLambda {
                catoni_lambda_millionths,
            } => write!(
                f,
                "catoni_lambda_millionths={catoni_lambda_millionths} is outside supported range"
            ),
            Self::DegenerateCatoniDenominator {
                catoni_lambda_millionths,
            } => write!(
                f,
                "Catoni denominator collapsed for lambda {catoni_lambda_millionths}"
            ),
        }
    }
}

impl std::error::Error for PacBayesError {}

/// Build a distribution from fixed-point masses.
pub fn distribution(entries: &[(&str, u64)]) -> HypothesisDistribution {
    entries
        .iter()
        .map(|(hypothesis_id, mass)| ((*hypothesis_id).to_string(), *mass))
        .collect()
}

/// Compute `KL(Q||P)` in fixed-point millionths.
pub fn kl_divergence_millionths(
    prior: &HypothesisDistribution,
    posterior: &HypothesisDistribution,
) -> Result<u64, PacBayesError> {
    validate_distribution("prior", prior)?;
    validate_distribution("posterior", posterior)?;

    let mut kl_sum: i128 = 0;
    for (hypothesis_id, posterior_mass) in posterior {
        if *posterior_mass == 0 {
            continue;
        }
        let prior_mass = prior.get(hypothesis_id).copied().ok_or_else(|| {
            PacBayesError::PriorSupportMissing {
                hypothesis_id: hypothesis_id.clone(),
                posterior_mass_millionths: *posterior_mass,
            }
        })?;
        if prior_mass == 0 {
            return Err(PacBayesError::PriorSupportMissing {
                hypothesis_id: hypothesis_id.clone(),
                posterior_mass_millionths: *posterior_mass,
            });
        }

        let ratio_millionths =
            (u128::from(*posterior_mass) * u128::from(MILLION) / u128::from(prior_mass)) as u64;
        let ln_ratio_millionths = fixed_point_ln_millionths(ratio_millionths);
        let term =
            i128::from(*posterior_mass) * i128::from(ln_ratio_millionths) / i128::from(MILLION);
        kl_sum = kl_sum.saturating_add(term);
    }

    Ok(kl_sum.max(0).min(i128::from(u64::MAX)) as u64)
}

fn validate_input(input: &PacBayesInput) -> Result<(), PacBayesError> {
    if input.empirical_error_millionths > MILLION {
        return Err(PacBayesError::MillionthsOutOfRange {
            field: "empirical_error_millionths".to_string(),
            value: input.empirical_error_millionths,
        });
    }
    if input.sample_size == 0 {
        return Err(PacBayesError::ZeroSampleSize);
    }
    if input.delta_millionths == 0 || input.delta_millionths > MILLION {
        return Err(PacBayesError::InvalidDelta {
            delta_millionths: input.delta_millionths,
        });
    }
    if input.catoni_lambda_millionths == 0
        || input.catoni_lambda_millionths > MAX_CATONI_LAMBDA_MILLIONTHS
    {
        return Err(PacBayesError::InvalidCatoniLambda {
            catoni_lambda_millionths: input.catoni_lambda_millionths,
        });
    }
    validate_distribution("prior", &input.prior)?;
    validate_distribution("posterior", &input.posterior)?;
    validate_prior_support(&input.prior, &input.posterior)
}

fn validate_distribution(
    distribution_name: &str,
    distribution: &HypothesisDistribution,
) -> Result<(), PacBayesError> {
    if distribution.is_empty() {
        return Err(PacBayesError::EmptyDistribution {
            distribution: distribution_name.to_string(),
        });
    }

    let mut total = 0u64;
    for (hypothesis_id, mass) in distribution {
        if hypothesis_id.is_empty() || *mass > MILLION {
            return Err(PacBayesError::MillionthsOutOfRange {
                field: format!("{distribution_name}.{hypothesis_id}"),
                value: *mass,
            });
        }
        total = total.saturating_add(*mass);
    }

    if total != MILLION {
        return Err(PacBayesError::DistributionMassInvalid {
            distribution: distribution_name.to_string(),
            total_millionths: total,
        });
    }

    Ok(())
}

fn validate_prior_support(
    prior: &HypothesisDistribution,
    posterior: &HypothesisDistribution,
) -> Result<(), PacBayesError> {
    for (hypothesis_id, posterior_mass) in posterior {
        if *posterior_mass == 0 {
            continue;
        }
        if prior.get(hypothesis_id).copied().unwrap_or(0) == 0 {
            return Err(PacBayesError::PriorSupportMissing {
                hypothesis_id: hypothesis_id.clone(),
                posterior_mass_millionths: *posterior_mass,
            });
        }
    }
    Ok(())
}

fn confidence_penalty_millionths(delta_millionths: u64) -> u64 {
    let inverse_delta_millionths =
        (u128::from(MILLION) * u128::from(MILLION) / u128::from(delta_millionths)) as u64;
    fixed_point_ln_millionths(inverse_delta_millionths).max(0) as u64
}

fn catoni_upper_bound_millionths(
    empirical_error_millionths: u64,
    sample_complexity_millionths: u64,
    catoni_lambda_millionths: u64,
) -> Result<u64, PacBayesError> {
    let lambda_empirical = u128::from(catoni_lambda_millionths)
        .saturating_mul(u128::from(empirical_error_millionths))
        / u128::from(MILLION);
    let exponent_millionths =
        lambda_empirical.saturating_add(u128::from(sample_complexity_millionths));
    let exp_numerator =
        exp_neg_millionths(exponent_millionths.min(i128::from(i64::MAX) as u128) as u64);
    let exp_denominator = exp_neg_millionths(catoni_lambda_millionths);

    let numerator = MILLION.saturating_sub(exp_numerator.min(MILLION));
    let denominator = MILLION.saturating_sub(exp_denominator.min(MILLION));
    if denominator == 0 {
        return Err(PacBayesError::DegenerateCatoniDenominator {
            catoni_lambda_millionths,
        });
    }

    let bound = div_ceil_u128(
        u128::from(numerator).saturating_mul(u128::from(MILLION)),
        denominator,
    );
    Ok(bound.min(MILLION))
}

fn exp_neg_millionths(exponent_millionths: u64) -> u64 {
    let clamped = exponent_millionths.min(40 * MILLION) as i64;
    fixed_point_exp_millionths(-clamped)
}

fn div_ceil_u128(numerator: u128, denominator: u64) -> u64 {
    if numerator == 0 {
        return 0;
    }
    let denominator = u128::from(denominator);
    ((numerator.saturating_add(denominator - 1)) / denominator).min(u128::from(u64::MAX)) as u64
}

fn fixed_point_ln_millionths(x_millionths: u64) -> i64 {
    if x_millionths == 0 {
        return -100 * MILLION_I64;
    }
    if x_millionths == MILLION {
        return 0;
    }

    let mut x = i128::from(x_millionths);
    let million = i128::from(MILLION);
    let mut shifts = 0i64;
    while x > 2 * million {
        x /= 2;
        shifts += 1;
    }
    while x < million / 2 {
        x *= 2;
        shifts -= 1;
    }

    let z = (x - million) * million / (x + million);
    let z2 = z * z / million;
    let mut term = z;
    let mut sum = term;
    for denominator in [3i128, 5, 7, 9, 11] {
        term = term * z2 / million;
        sum += term / denominator;
    }

    let ln_reduced = 2 * sum;
    (ln_reduced + i128::from(shifts) * i128::from(LN_2_MILLIONTHS))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn fixed_point_exp_millionths(x_millionths: i64) -> u64 {
    let x = i128::from(x_millionths.clamp(-40 * MILLION_I64, 40 * MILLION_I64));
    let ln2 = i128::from(LN_2_MILLIONTHS);
    let half_ln2 = ln2 / 2;

    let mut k = x.div_euclid(ln2);
    let mut r = x - k * ln2;
    if r > half_ln2 {
        r -= ln2;
        k += 1;
    }

    let million = i128::from(MILLION);
    let mut sum = million;
    let mut term = million;
    for n in 1..=12i128 {
        term = term.saturating_mul(r) / million;
        term /= n;
        sum = sum.saturating_add(term);
        if term == 0 {
            break;
        }
    }
    if sum <= 0 {
        return 1;
    }

    let scaled = if k >= 0 {
        let shift = u32::try_from(k).unwrap_or(u32::MAX).min(60);
        sum.checked_shl(shift).unwrap_or(i128::MAX)
    } else {
        let shift = u32::try_from(-k).unwrap_or(u32::MAX).min(120);
        sum >> shift
    };
    scaled.clamp(1, i128::from(u64::MAX)) as u64
}

// ---------------------------------------------------------------------------
// RR.2 / RR.3: PAC-Bayes Promotion Eligibility Composer (`bd-cixqu.44.2`, `bd-cixqu.44.3`)
// ---------------------------------------------------------------------------

/// Audited Catoni (2007) PAC-Bayes policy parameters, matching `docs/pac_bayes_parameters_v1.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesParameters {
    pub schema_version: String,
    pub form: String,
    pub delta_millionths: u64,
    pub epsilon_millionths: u64,
    pub catoni_lambda_millionths: u64,
    pub complexity_penalty_weight_millionths: u64,
    pub min_sample_size: u64,
    pub strict_inequality_required: bool,
}

impl Default for PacBayesParameters {
    fn default() -> Self {
        Self {
            schema_version: PAC_BAYES_PARAMETERS_SCHEMA_VERSION.to_string(),
            form: PAC_BAYES_FORM_CATONI_2007.to_string(),
            delta_millionths: DEFAULT_PROMOTION_DELTA_MILLIONTHS,
            epsilon_millionths: DEFAULT_PROMOTION_EPSILON_MILLIONTHS,
            catoni_lambda_millionths: DEFAULT_CATONI_LAMBDA_MILLIONTHS,
            complexity_penalty_weight_millionths: DEFAULT_COMPLEXITY_PENALTY_WEIGHT_MILLIONTHS,
            min_sample_size: DEFAULT_MIN_PROMOTION_SAMPLE_SIZE,
            strict_inequality_required: true,
        }
    }
}

impl PacBayesParameters {
    /// Fail-closed validation of audited Catoni 2007 promotion parameters.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != PAC_BAYES_PARAMETERS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version '{}' (expected '{}')",
                self.schema_version, PAC_BAYES_PARAMETERS_SCHEMA_VERSION
            ));
        }
        if self.form != PAC_BAYES_FORM_CATONI_2007 {
            return Err(format!(
                "unsupported PAC-Bayes form '{}' (must be '{}')",
                self.form, PAC_BAYES_FORM_CATONI_2007
            ));
        }
        if self.delta_millionths == 0 || self.delta_millionths > MILLION {
            return Err(format!(
                "delta_millionths={} is outside (0, {MILLION}]",
                self.delta_millionths
            ));
        }
        if self.epsilon_millionths > MILLION {
            return Err(format!(
                "epsilon_millionths={} exceeds {MILLION}",
                self.epsilon_millionths
            ));
        }
        if self.catoni_lambda_millionths == 0
            || self.catoni_lambda_millionths > MAX_CATONI_LAMBDA_MILLIONTHS
        {
            return Err(format!(
                "catoni_lambda_millionths={} is outside (0, {MAX_CATONI_LAMBDA_MILLIONTHS}]",
                self.catoni_lambda_millionths
            ));
        }
        if self.complexity_penalty_weight_millionths < MILLION {
            return Err(format!(
                "complexity_penalty_weight_millionths={} must be >= {MILLION} (cannot under-weight complexity penalty)",
                self.complexity_penalty_weight_millionths
            ));
        }
        if self.min_sample_size == 0 {
            return Err("min_sample_size must be >= 1".to_string());
        }
        if !self.strict_inequality_required {
            return Err(
                "strict_inequality_required must be true (equality at baseline must be hard-refused)"
                    .to_string(),
            );
        }
        Ok(())
    }
}

/// All existing `bd-4j2ck` eligibility side conditions that compose with PAC-Bayes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilitySideConditions {
    pub contract_report_passed: bool,
    pub source_revision_aligned: bool,
    pub real_hot_path_evidence_fresh: bool,
    pub proof_inputs_current: bool,
    pub semantic_parity_matched: bool,
    pub tail_budget_ok: bool,
    pub rollback_ready: bool,
    pub safe_mode_ready: bool,
    pub support_surface_aligned: bool,
    pub no_synthetic_contamination: bool,
}

impl EligibilitySideConditions {
    /// Convenience constructor where all `bd-4j2ck` side conditions hold.
    pub const fn all_met() -> Self {
        Self {
            contract_report_passed: true,
            source_revision_aligned: true,
            real_hot_path_evidence_fresh: true,
            proof_inputs_current: true,
            semantic_parity_matched: true,
            tail_budget_ok: true,
            rollback_ready: true,
            safe_mode_ready: true,
            support_surface_aligned: true,
            no_synthetic_contamination: true,
        }
    }

    /// Collect deterministic `bd-4j2ck` fail-closed reason codes for any unmet side condition.
    pub fn failed_reason_codes(&self) -> Vec<String> {
        let mut codes = Vec::new();
        if !self.contract_report_passed {
            codes.push("FE-OPT-PROMO-CONTRACT-FAILED".to_string());
        }
        if !self.source_revision_aligned {
            codes.push("FE-OPT-PROMO-SOURCE-REVISION-MISMATCH".to_string());
        }
        if !self.real_hot_path_evidence_fresh || !self.proof_inputs_current {
            codes.push("FE-OPT-PROMO-STALE-EVIDENCE".to_string());
        }
        if !self.semantic_parity_matched {
            codes.push("FE-OPT-PROMO-SEMANTIC-DIVERGENCE".to_string());
        }
        if !self.tail_budget_ok {
            codes.push("FE-OPT-PROMO-TAIL-REGRESSION".to_string());
        }
        if !self.rollback_ready || !self.safe_mode_ready {
            codes.push("FE-OPT-PROMO-ROLLBACK-UNREADY".to_string());
        }
        if !self.support_surface_aligned {
            codes.push("FE-OPT-PROMO-SUPPORT-TRUTH-DRIFT".to_string());
        }
        if !self.no_synthetic_contamination {
            codes.push("FE-OPT-PROMO-SYNTHETIC-CONTAMINATION".to_string());
        }
        codes
    }
}

/// Requested promotion target state in `bd-4j2ck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionRequestedState {
    Observe,
    Promote,
    Pin,
}

/// Composed promotion eligibility verdict (`bd-4j2ck` + RR.2 PAC-Bayes criterion).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionVerdict {
    Observe,
    Promote,
    Pin,
    FailClosed,
}

impl PromotionVerdict {
    /// Returns `true` iff the candidate is eligible to promote or pin.
    #[must_use]
    pub const fn allows_promotion(self) -> bool {
        matches!(self, Self::Promote | Self::Pin)
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Promote => "promote",
            Self::Pin => "pin",
            Self::FailClosed => "fail_closed",
        }
    }
}

/// Deterministic input to the PAC-Bayes promotion-eligibility composer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesPromotionRequest {
    pub candidate_id: String,
    pub requested_state: PromotionRequestedState,
    /// Baseline performance score in millionths `[0, 1_000_000]`.
    pub baseline_performance_millionths: u64,
    /// Candidate empirical performance score in millionths `[0, 1_000_000]`.
    /// Mapped to Catoni empirical risk `r_hat(Q) = 1_000_000 - empirical_performance_millionths`.
    pub empirical_performance_millionths: u64,
    /// Additional explicit structural/model complexity penalty in millionths subtracted
    /// from the Catoni certified performance lower bound `1 - R_catoni(Q)`.
    pub additional_complexity_penalty_millionths: u64,
    pub prior: HypothesisDistribution,
    pub posterior: HypothesisDistribution,
    pub sample_size: u64,
    pub throughput_delta_millionths: i64,
    pub high_transfer_confidence: bool,
    pub low_transfer_confidence: bool,
    pub side_conditions: EligibilitySideConditions,
}

/// Deterministic composed promotion decision with Catoni 2007 PAC-Bayes breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesPromotionDecision {
    pub schema_version: String,
    pub bead_id: String,
    pub candidate_id: String,
    pub verdict: PromotionVerdict,
    pub eligible: bool,
    pub pac_criterion_passed: bool,
    pub pac_bound: Option<PacBayesUpperBound>,
    pub empirical_performance_millionths: u64,
    /// Catoni 2007 certified performance lower bound `1 - R_catoni(Q)` in millionths.
    pub pac_lower_bound_performance_millionths: u64,
    /// Generalization gap `R_catoni(Q) - r_hat(Q)` in millionths.
    pub catoni_generalization_gap_millionths: u64,
    /// Explicit plus weighted sample complexity penalty subtracted from the Catoni bound.
    pub complexity_penalty_millionths: u64,
    /// Combined penalty `catoni_generalization_gap + complexity_penalty`.
    pub total_pac_penalty_millionths: u64,
    /// Certified net performance `pac_lower_bound_performance - complexity_penalty`.
    pub certified_performance_millionths: u64,
    pub baseline_performance_millionths: u64,
    pub epsilon_millionths: u64,
    /// Required strict lower threshold `baseline + epsilon` (must be strictly exceeded).
    pub required_threshold_millionths: u64,
    /// Signed margin `certified_performance - baseline` in millionths.
    pub margin_above_baseline_millionths: i64,
    /// Signed margin `certified_performance - (baseline + epsilon)` in millionths (`> 0` required).
    pub margin_above_threshold_millionths: i64,
    pub fail_closed_reason_codes: Vec<String>,
    pub diagnostic: Option<String>,
    /// Canonical lowercase SHA-256 hex digest committing all inputs, bound, penalty, and verdict.
    pub decision_hash: String,
}

/// Structured `bd-cixqu.45` telemetry record for PAC-Bayes promotion decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBayesPromotionLogEvent {
    pub schema_version: String,
    pub component: String,
    pub candidate_id: String,
    pub pac_bound_risk_millionths: Option<u64>,
    pub pac_lower_bound_performance_millionths: u64,
    pub complexity_penalty_millionths: u64,
    pub total_pac_penalty_millionths: u64,
    pub certified_performance_millionths: u64,
    pub baseline_performance_millionths: u64,
    pub epsilon_millionths: u64,
    pub delta_millionths: u64,
    pub margin_above_baseline_millionths: i64,
    pub verdict: PromotionVerdict,
    pub eligible: bool,
    pub fail_closed_reason_codes: Vec<String>,
    pub decision_hash: String,
}

impl PacBayesPromotionDecision {
    /// Emit a structured `bd-cixqu.45` audit log record for this decision.
    pub fn to_log_event(&self, params: &PacBayesParameters) -> PacBayesPromotionLogEvent {
        PacBayesPromotionLogEvent {
            schema_version: PAC_BAYES_PROMOTION_EVENT_SCHEMA_VERSION.to_string(),
            component: PAC_BAYES_COMPONENT.to_string(),
            candidate_id: self.candidate_id.clone(),
            pac_bound_risk_millionths: self.pac_bound.as_ref().map(|b| b.bound_millionths),
            pac_lower_bound_performance_millionths: self.pac_lower_bound_performance_millionths,
            complexity_penalty_millionths: self.complexity_penalty_millionths,
            total_pac_penalty_millionths: self.total_pac_penalty_millionths,
            certified_performance_millionths: self.certified_performance_millionths,
            baseline_performance_millionths: self.baseline_performance_millionths,
            epsilon_millionths: self.epsilon_millionths,
            delta_millionths: params.delta_millionths,
            margin_above_baseline_millionths: self.margin_above_baseline_millionths,
            verdict: self.verdict,
            eligible: self.eligible,
            fail_closed_reason_codes: self.fail_closed_reason_codes.clone(),
            decision_hash: self.decision_hash.clone(),
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn compute_promotion_decision_hash(
    request: &PacBayesPromotionRequest,
    params: &PacBayesParameters,
    verdict: PromotionVerdict,
    pac_lower_bound_performance_millionths: u64,
    complexity_penalty_millionths: u64,
    certified_performance_millionths: u64,
    fail_closed_reason_codes: &[String],
) -> String {
    let mut buf = Vec::new();
    for s in [
        PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION,
        PAC_BAYES_PROMOTION_BEAD_ID,
        params.form.as_str(),
        request.candidate_id.as_str(),
        verdict.as_str(),
    ] {
        buf.extend_from_slice(&(s.len() as u64).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
    }
    for n in [
        request.baseline_performance_millionths,
        request.empirical_performance_millionths,
        request.additional_complexity_penalty_millionths,
        request.sample_size,
        params.delta_millionths,
        params.epsilon_millionths,
        params.catoni_lambda_millionths,
        params.complexity_penalty_weight_millionths,
        params.min_sample_size,
        pac_lower_bound_performance_millionths,
        complexity_penalty_millionths,
        certified_performance_millionths,
    ] {
        buf.extend_from_slice(&n.to_be_bytes());
    }
    buf.extend_from_slice(&request.throughput_delta_millionths.to_be_bytes());
    buf.push(match request.requested_state {
        PromotionRequestedState::Observe => 0,
        PromotionRequestedState::Promote => 1,
        PromotionRequestedState::Pin => 2,
    });
    buf.push(u8::from(request.high_transfer_confidence));
    buf.push(u8::from(request.low_transfer_confidence));
    for flag in [
        request.side_conditions.contract_report_passed,
        request.side_conditions.source_revision_aligned,
        request.side_conditions.real_hot_path_evidence_fresh,
        request.side_conditions.proof_inputs_current,
        request.side_conditions.semantic_parity_matched,
        request.side_conditions.tail_budget_ok,
        request.side_conditions.rollback_ready,
        request.side_conditions.safe_mode_ready,
        request.side_conditions.support_surface_aligned,
        request.side_conditions.no_synthetic_contamination,
    ] {
        buf.push(u8::from(flag));
    }
    for (k, v) in &request.prior {
        buf.extend_from_slice(&(k.len() as u64).to_be_bytes());
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.push(0xff);
    for (k, v) in &request.posterior {
        buf.extend_from_slice(&(k.len() as u64).to_be_bytes());
        buf.extend_from_slice(k.as_bytes());
        buf.extend_from_slice(&v.to_be_bytes());
    }
    buf.push(0xfe);
    for code in fail_closed_reason_codes {
        buf.extend_from_slice(&(code.len() as u64).to_be_bytes());
        buf.extend_from_slice(code.as_bytes());
    }
    sha256_hex(&buf)
}

/// Evaluate optimization promotion eligibility by composing the Catoni (2007)
/// PAC-Bayes generalization criterion with all `bd-4j2ck` side conditions.
///
/// Hard fail-closed criterion (`bd-cixqu.44.2`, `bd-cixqu.44.3`):
/// `certified_performance = (1 - R_catoni(Q)) - complexity_penalty > baseline + epsilon`.
/// Equality (`==`) or shortfall (`<`) is always hard-refused (`PromotionVerdict::FailClosed`).
pub fn evaluate_promotion_eligibility(
    request: &PacBayesPromotionRequest,
    params: &PacBayesParameters,
) -> PacBayesPromotionDecision {
    let mut fail_closed_reason_codes = request.side_conditions.failed_reason_codes();
    let required_threshold_millionths = request
        .baseline_performance_millionths
        .saturating_add(params.epsilon_millionths);

    let mut invalid_reason: Option<String> = None;
    if let Err(err) = params.validate() {
        invalid_reason = Some(err);
    } else if request.candidate_id.trim().is_empty() {
        invalid_reason = Some("candidate_id must be non-empty".to_string());
    } else if request.baseline_performance_millionths > MILLION {
        invalid_reason = Some(format!(
            "baseline_performance_millionths={} exceeds {MILLION}",
            request.baseline_performance_millionths
        ));
    } else if request.empirical_performance_millionths > MILLION {
        invalid_reason = Some(format!(
            "empirical_performance_millionths={} exceeds {MILLION}",
            request.empirical_performance_millionths
        ));
    } else if request.sample_size == 0 {
        invalid_reason = Some("sample_size must be positive".to_string());
    }

    if let Some(reason) = invalid_reason {
        fail_closed_reason_codes.push(FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string());
        let margin_above_baseline = i128::from(0u64)
            .saturating_sub(i128::from(request.baseline_performance_millionths))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
            as i64;
        let margin_above_threshold = i128::from(0u64)
            .saturating_sub(i128::from(required_threshold_millionths))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
            as i64;
        let decision_hash = compute_promotion_decision_hash(
            request,
            params,
            PromotionVerdict::FailClosed,
            0,
            request.additional_complexity_penalty_millionths,
            0,
            &fail_closed_reason_codes,
        );
        return PacBayesPromotionDecision {
            schema_version: PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION.to_string(),
            bead_id: PAC_BAYES_PROMOTION_BEAD_ID.to_string(),
            candidate_id: request.candidate_id.clone(),
            verdict: PromotionVerdict::FailClosed,
            eligible: false,
            pac_criterion_passed: false,
            pac_bound: None,
            empirical_performance_millionths: request.empirical_performance_millionths,
            pac_lower_bound_performance_millionths: 0,
            catoni_generalization_gap_millionths: 0,
            complexity_penalty_millionths: request.additional_complexity_penalty_millionths,
            total_pac_penalty_millionths: request.additional_complexity_penalty_millionths,
            certified_performance_millionths: 0,
            baseline_performance_millionths: request.baseline_performance_millionths,
            epsilon_millionths: params.epsilon_millionths,
            required_threshold_millionths,
            margin_above_baseline_millionths: margin_above_baseline,
            margin_above_threshold_millionths: margin_above_threshold,
            fail_closed_reason_codes,
            diagnostic: Some(reason),
            decision_hash,
        };
    }

    if request.sample_size < params.min_sample_size {
        fail_closed_reason_codes.push(FAIL_CLOSED_PAC_BAYES_SAMPLE_TOO_SMALL.to_string());
    }

    let empirical_error_millionths = MILLION - request.empirical_performance_millionths;
    let pac_input = PacBayesInput {
        empirical_error_millionths,
        prior: request.prior.clone(),
        posterior: request.posterior.clone(),
        sample_size: request.sample_size,
        delta_millionths: params.delta_millionths,
        catoni_lambda_millionths: params.catoni_lambda_millionths,
    };

    let bound = match PacBayesUpperBound::compute(&pac_input) {
        Ok(b) => b,
        Err(err) => {
            fail_closed_reason_codes.push(FAIL_CLOSED_PAC_BAYES_INVALID_INPUT.to_string());
            let margin_above_baseline = i128::from(0u64)
                .saturating_sub(i128::from(request.baseline_performance_millionths))
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                as i64;
            let margin_above_threshold = i128::from(0u64)
                .saturating_sub(i128::from(required_threshold_millionths))
                .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                as i64;
            let decision_hash = compute_promotion_decision_hash(
                request,
                params,
                PromotionVerdict::FailClosed,
                0,
                request.additional_complexity_penalty_millionths,
                0,
                &fail_closed_reason_codes,
            );
            return PacBayesPromotionDecision {
                schema_version: PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION.to_string(),
                bead_id: PAC_BAYES_PROMOTION_BEAD_ID.to_string(),
                candidate_id: request.candidate_id.clone(),
                verdict: PromotionVerdict::FailClosed,
                eligible: false,
                pac_criterion_passed: false,
                pac_bound: None,
                empirical_performance_millionths: request.empirical_performance_millionths,
                pac_lower_bound_performance_millionths: 0,
                catoni_generalization_gap_millionths: 0,
                complexity_penalty_millionths: request.additional_complexity_penalty_millionths,
                total_pac_penalty_millionths: request.additional_complexity_penalty_millionths,
                certified_performance_millionths: 0,
                baseline_performance_millionths: request.baseline_performance_millionths,
                epsilon_millionths: params.epsilon_millionths,
                required_threshold_millionths,
                margin_above_baseline_millionths: margin_above_baseline,
                margin_above_threshold_millionths: margin_above_threshold,
                fail_closed_reason_codes,
                diagnostic: Some(err.to_string()),
                decision_hash,
            };
        }
    };

    let pac_lower_bound_performance_millionths = MILLION.saturating_sub(bound.bound_millionths);
    let catoni_generalization_gap_millionths = bound
        .bound_millionths
        .saturating_sub(bound.empirical_error_millionths);
    let excess_weight = params
        .complexity_penalty_weight_millionths
        .saturating_sub(MILLION);
    let weighted_sample_penalty_millionths = if excess_weight == 0 {
        0
    } else {
        div_ceil_u128(
            u128::from(bound.sample_complexity_millionths)
                .saturating_mul(u128::from(excess_weight)),
            MILLION,
        )
    };
    let complexity_penalty_millionths = request
        .additional_complexity_penalty_millionths
        .saturating_add(weighted_sample_penalty_millionths);
    let total_pac_penalty_millionths =
        catoni_generalization_gap_millionths.saturating_add(complexity_penalty_millionths);
    let certified_performance_millionths =
        pac_lower_bound_performance_millionths.saturating_sub(complexity_penalty_millionths);

    // Strict inequality required: certified_performance MUST strictly exceed baseline + epsilon.
    let pac_criterion_passed = certified_performance_millionths > required_threshold_millionths;
    if !pac_criterion_passed {
        fail_closed_reason_codes.push(FAIL_CLOSED_PAC_BAYES_INSUFFICIENT.to_string());
    }

    let margin_above_baseline_millionths = i128::from(certified_performance_millionths)
        .saturating_sub(i128::from(request.baseline_performance_millionths))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
        as i64;
    let margin_above_threshold_millionths = i128::from(certified_performance_millionths)
        .saturating_sub(i128::from(required_threshold_millionths))
        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
        as i64;

    let verdict = if !fail_closed_reason_codes.is_empty() {
        PromotionVerdict::FailClosed
    } else if request.requested_state == PromotionRequestedState::Pin
        && request.throughput_delta_millionths >= 250_000
        && request.high_transfer_confidence
    {
        PromotionVerdict::Pin
    } else if request.requested_state != PromotionRequestedState::Observe
        && request.throughput_delta_millionths >= 100_000
        && !request.low_transfer_confidence
    {
        PromotionVerdict::Promote
    } else {
        PromotionVerdict::Observe
    };

    let eligible = verdict.allows_promotion();
    let diagnostic = if pac_criterion_passed {
        None
    } else {
        Some(format!(
            "PAC-Bayes certified performance ({certified_performance_millionths}) <= required threshold ({required_threshold_millionths} = baseline {} + epsilon {})",
            request.baseline_performance_millionths, params.epsilon_millionths
        ))
    };

    let decision_hash = compute_promotion_decision_hash(
        request,
        params,
        verdict,
        pac_lower_bound_performance_millionths,
        complexity_penalty_millionths,
        certified_performance_millionths,
        &fail_closed_reason_codes,
    );

    PacBayesPromotionDecision {
        schema_version: PAC_BAYES_PROMOTION_DECISION_SCHEMA_VERSION.to_string(),
        bead_id: PAC_BAYES_PROMOTION_BEAD_ID.to_string(),
        candidate_id: request.candidate_id.clone(),
        verdict,
        eligible,
        pac_criterion_passed,
        pac_bound: Some(bound),
        empirical_performance_millionths: request.empirical_performance_millionths,
        pac_lower_bound_performance_millionths,
        catoni_generalization_gap_millionths,
        complexity_penalty_millionths,
        total_pac_penalty_millionths,
        certified_performance_millionths,
        baseline_performance_millionths: request.baseline_performance_millionths,
        epsilon_millionths: params.epsilon_millionths,
        required_threshold_millionths,
        margin_above_baseline_millionths,
        margin_above_threshold_millionths,
        fail_closed_reason_codes,
        diagnostic,
        decision_hash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uniform2() -> HypothesisDistribution {
        distribution(&[
            ("hostcall_elision", 500_000),
            ("typed_slot_fastpath", 500_000),
        ])
    }

    fn mild_posterior() -> HypothesisDistribution {
        distribution(&[
            ("hostcall_elision", 600_000),
            ("typed_slot_fastpath", 400_000),
        ])
    }

    fn skewed_posterior() -> HypothesisDistribution {
        distribution(&[
            ("hostcall_elision", 900_000),
            ("typed_slot_fastpath", 100_000),
        ])
    }

    fn base_input() -> PacBayesInput {
        PacBayesInput::new(120_000, uniform2(), mild_posterior(), 10_000, 50_000)
    }

    fn compute(input: PacBayesInput) -> PacBayesUpperBound {
        PacBayesUpperBound::compute(&input).expect("valid PAC-Bayes input")
    }

    #[test]
    fn constants_are_persistable_contracts() {
        assert_eq!(PAC_BAYES_COMPONENT, "pac_bayes_bound");
        assert!(PAC_BAYES_SCHEMA_VERSION.starts_with("franken-engine."));
        assert!(PAC_BAYES_BEAD_ID.starts_with("bd-"));
    }

    #[test]
    fn matching_prior_and_posterior_have_zero_kl() {
        let kl = kl_divergence_millionths(&uniform2(), &uniform2()).unwrap();
        assert_eq!(kl, 0);
    }

    #[test]
    fn skewed_posterior_has_positive_kl() {
        let kl = kl_divergence_millionths(&uniform2(), &skewed_posterior()).unwrap();
        assert!(kl > 0);
    }

    #[test]
    fn kl_increases_with_more_skew() {
        let mild = kl_divergence_millionths(&uniform2(), &mild_posterior()).unwrap();
        let skewed = kl_divergence_millionths(&uniform2(), &skewed_posterior()).unwrap();
        assert!(skewed > mild);
    }

    #[test]
    fn zero_posterior_mass_is_ignored_for_support() {
        let prior = distribution(&[("a", 1_000_000)]);
        let posterior = distribution(&[("a", 1_000_000), ("b", 0)]);
        assert_eq!(kl_divergence_millionths(&prior, &posterior).unwrap(), 0);
    }

    #[test]
    fn positive_posterior_without_prior_support_fails() {
        let prior = distribution(&[("a", 1_000_000)]);
        let posterior = distribution(&[("a", 900_000), ("b", 100_000)]);
        assert!(matches!(
            kl_divergence_millionths(&prior, &posterior),
            Err(PacBayesError::PriorSupportMissing { .. })
        ));
    }

    #[test]
    fn empty_prior_fails_closed() {
        let mut input = base_input();
        input.prior.clear();
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::EmptyDistribution { .. })
        ));
    }

    #[test]
    fn empty_posterior_fails_closed() {
        let mut input = base_input();
        input.posterior.clear();
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::EmptyDistribution { .. })
        ));
    }

    #[test]
    fn invalid_prior_mass_fails_closed() {
        let mut input = base_input();
        input.prior.insert("extra".to_string(), 1);
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::DistributionMassInvalid { .. })
        ));
    }

    #[test]
    fn invalid_posterior_mass_fails_closed() {
        let mut input = base_input();
        input
            .posterior
            .insert("typed_slot_fastpath".to_string(), 399_999);
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::DistributionMassInvalid { .. })
        ));
    }

    #[test]
    fn zero_sample_size_fails_closed() {
        let mut input = base_input();
        input.sample_size = 0;
        assert_eq!(
            PacBayesUpperBound::compute(&input).unwrap_err(),
            PacBayesError::ZeroSampleSize
        );
    }

    #[test]
    fn empirical_error_above_one_fails_closed() {
        let mut input = base_input();
        input.empirical_error_millionths = MILLION + 1;
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::MillionthsOutOfRange { .. })
        ));
    }

    #[test]
    fn zero_delta_fails_closed() {
        let mut input = base_input();
        input.delta_millionths = 0;
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::InvalidDelta { .. })
        ));
    }

    #[test]
    fn delta_above_one_fails_closed() {
        let mut input = base_input();
        input.delta_millionths = MILLION + 1;
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::InvalidDelta { .. })
        ));
    }

    #[test]
    fn zero_catoni_lambda_fails_closed() {
        let input = base_input().with_catoni_lambda(0);
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::InvalidCatoniLambda { .. })
        ));
    }

    #[test]
    fn huge_catoni_lambda_fails_closed() {
        let input = base_input().with_catoni_lambda(10 * MILLION + 1);
        assert!(matches!(
            PacBayesUpperBound::compute(&input),
            Err(PacBayesError::InvalidCatoniLambda { .. })
        ));
    }

    #[test]
    fn computed_bound_carries_components() {
        let bound = compute(base_input());
        assert_eq!(bound.schema_version, PAC_BAYES_SCHEMA_VERSION);
        assert_eq!(bound.empirical_error_millionths, 120_000);
        assert!(bound.kl_divergence_millionths > 0);
        assert!(bound.sample_complexity_millionths > 0);
        assert_eq!(bound.hypothesis_count, 2);
    }

    #[test]
    fn bound_is_at_least_empirical_error() {
        let bound = compute(base_input());
        assert!(bound.bound_millionths >= bound.empirical_error_millionths);
    }

    #[test]
    fn bound_is_monotone_in_kl() {
        let mild = compute(PacBayesInput::new(
            100_000,
            uniform2(),
            mild_posterior(),
            10_000,
            50_000,
        ));
        let skewed = compute(PacBayesInput::new(
            100_000,
            uniform2(),
            skewed_posterior(),
            10_000,
            50_000,
        ));
        assert!(skewed.kl_divergence_millionths > mild.kl_divergence_millionths);
        assert!(skewed.bound_millionths >= mild.bound_millionths);
    }

    #[test]
    fn sample_complexity_decreases_with_sample_size() {
        let small = compute(base_input());
        let mut large_input = base_input();
        large_input.sample_size = 1_000_000;
        let large = compute(large_input);
        assert!(large.sample_complexity_millionths < small.sample_complexity_millionths);
    }

    #[test]
    fn bound_decreases_with_sample_size() {
        let small = compute(base_input());
        let mut large_input = base_input();
        large_input.sample_size = 1_000_000;
        let large = compute(large_input);
        assert!(large.bound_millionths <= small.bound_millionths);
    }

    #[test]
    fn bound_increases_with_empirical_error() {
        let low = compute(PacBayesInput::new(
            50_000,
            uniform2(),
            mild_posterior(),
            10_000,
            50_000,
        ));
        let high = compute(PacBayesInput::new(
            200_000,
            uniform2(),
            mild_posterior(),
            10_000,
            50_000,
        ));
        assert!(high.bound_millionths > low.bound_millionths);
    }

    #[test]
    fn smaller_delta_increases_bound() {
        let loose = compute(PacBayesInput::new(
            100_000,
            uniform2(),
            mild_posterior(),
            10_000,
            100_000,
        ));
        let tight = compute(PacBayesInput::new(
            100_000,
            uniform2(),
            mild_posterior(),
            10_000,
            10_000,
        ));
        assert!(tight.bound_millionths >= loose.bound_millionths);
    }

    #[test]
    fn bound_clamps_at_one() {
        let bound = compute(PacBayesInput::new(
            1_000_000,
            uniform2(),
            skewed_posterior(),
            1,
            1,
        ));
        assert_eq!(bound.bound_millionths, MILLION);
    }

    #[test]
    fn large_n_low_kl_approaches_empirical_error_with_small_lambda() {
        let bound = compute(
            PacBayesInput::new(250_000, uniform2(), uniform2(), 1_000_000_000, MILLION)
                .with_catoni_lambda(10_000),
        );
        assert!(bound.bound_millionths <= 252_000);
    }

    #[test]
    fn input_serde_roundtrip() {
        let input = base_input();
        let json = serde_json::to_string(&input).unwrap();
        let back: PacBayesInput = serde_json::from_str(&json).unwrap();
        assert_eq!(input, back);
    }

    #[test]
    fn output_serde_roundtrip() {
        let bound = compute(base_input());
        let json = serde_json::to_string(&bound).unwrap();
        let back: PacBayesUpperBound = serde_json::from_str(&json).unwrap();
        assert_eq!(bound, back);
    }

    #[test]
    fn output_is_deterministic() {
        let first = compute(base_input());
        let second = compute(base_input());
        assert_eq!(first, second);
    }

    #[test]
    fn btree_order_keeps_kl_deterministic() {
        let prior_a = distribution(&[("a", 500_000), ("b", 500_000)]);
        let prior_b = distribution(&[("b", 500_000), ("a", 500_000)]);
        let posterior_a = distribution(&[("a", 650_000), ("b", 350_000)]);
        let posterior_b = distribution(&[("b", 350_000), ("a", 650_000)]);
        assert_eq!(
            kl_divergence_millionths(&prior_a, &posterior_a).unwrap(),
            kl_divergence_millionths(&prior_b, &posterior_b).unwrap()
        );
    }
}
