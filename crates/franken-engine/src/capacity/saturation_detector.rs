#![forbid(unsafe_code)]

//! Capacity-saturation termination detector — Track KK.2 (`bd-cixqu.37.2`).
//!
//! Monitors KL-divergence progress across red-team attack generation rounds
//! under the Track KK.1 [`KLBudget`] adversary model. When either:
//!
//! 1. Round-over-round KL-divergence improvement remains at or below the
//!    rate-distortion finite-sample noise floor `eta` for `N` consecutive
//!    rounds (`consecutive_rounds_required`), or
//! 2. The underlying KK.1 [`KLBudget`] reaches saturation
//!    (`remaining_budget_microln <= saturation_threshold_microln`),
//!
//! the detector declares **capacity saturation** (information-theoretic
//! hardening), emits a tamper-evident Ed25519 fleet-attested
//! [`SignedCapacitySaturationReceipt`], and terminates Track U
//! (`compounding_red_team_campaign`) cleanly.
//!
//! Operators can exercise an audited emergency escape hatch
//! (`override_saturation`) when mathematical bounds are suspected to be
//! miscalibrated; every override is appended to an immutable tamper-evident
//! audit trail carried into every subsequent receipt and report.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::capacity::MICROLN_UNIT;
use crate::capacity::defender_capacity_report::{
    DefenderCapacityReport, build_defender_capacity_report,
};
use crate::compounding_red_team_campaign::{
    CampaignBundle, CampaignConfig, CampaignError, run_campaign,
};
use crate::corpus_promotion::PromotedLedger;
use crate::hash_tiers::ContentHash;
use crate::hierarchical_delta_debug::StepOutcome;
use crate::kl_rate_limited_adversary::{
    AttackClass, KLBudget, KLBudgetError, SaturationReceipt as BudgetSaturationReceipt,
};
use crate::signature_preimage::{
    Signature, SigningKey, VerificationKey, sign_preimage, verify_signature,
};

pub const CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION: &str =
    "franken-engine.capacity-saturation-receipt.v1";
pub const CAPACITY_SATURATION_LOG_SCHEMA_VERSION: &str =
    "franken-engine.capacity-saturation-log.v1";
pub const KK2_BEAD_ID: &str = "bd-cixqu.37.2";
pub const SATURATION_DETECTOR_COMPONENT: &str = "capacity_saturation_detector";

/// Domain separator for fleet Ed25519 signatures over saturation receipts.
const RECEIPT_SIGNING_DOMAIN: &str = "franken-engine.capacity-saturation-receipt.ed25519.v1";

/// Derive the rate-distortion finite-sample KL estimation noise floor (in
/// microln = `10^-6` nats) using the Miller-Madow / Paninski finite-sample
/// bias bound:
///
/// `eta_rd(k, n) = ceil((k - 1) * 1_000_000 / (2 * n))`
///
/// where `k >= 2` is the attack-outcome alphabet size and `n >= 1` is the
/// sample count per round.
pub fn derive_rate_distortion_noise_threshold_microln(
    alphabet_size: u64,
    samples_per_round: u64,
) -> Result<u64, SaturationDetectorError> {
    if alphabet_size < 2 {
        return Err(SaturationDetectorError::InvalidAlphabetSize { alphabet_size });
    }
    if samples_per_round == 0 {
        return Err(SaturationDetectorError::ZeroSamplesPerRound);
    }
    let numerator = u128::from(alphabet_size - 1).saturating_mul(u128::from(MICROLN_UNIT));
    let denominator = u128::from(samples_per_round).saturating_mul(2);
    // Ceiling division so threshold is strictly >= 1 microln.
    let floor = numerator.div_ceil(denominator);
    Ok(u64::try_from(floor).unwrap_or(u64::MAX).max(1))
}

/// Configuration for [`SaturationDetector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaturationDetectorConfig {
    /// Identifier of the defender policy / build being red-teamed.
    pub defender_id: String,
    /// Number of consecutive rounds with KL improvement <= `noise_threshold`
    /// required to declare saturation.
    pub consecutive_rounds_required: u32,
    /// Alphabet size `k >= 2` for rate-distortion noise-floor derivation.
    pub alphabet_size: u64,
    /// Number of attack-outcome samples `n >= 1` per round.
    pub samples_per_round: u64,
    /// Optional explicit minimum floor (microln); effective threshold is
    /// `max(derived_rate_distortion_floor, min_noise_threshold_microln)`.
    pub min_noise_threshold_microln: u64,
}

impl SaturationDetectorConfig {
    pub fn try_new(
        defender_id: impl Into<String>,
        consecutive_rounds_required: u32,
        alphabet_size: u64,
        samples_per_round: u64,
        min_noise_threshold_microln: u64,
    ) -> Result<Self, SaturationDetectorError> {
        let defender_id = defender_id.into();
        if defender_id.trim().is_empty() {
            return Err(SaturationDetectorError::EmptyDefenderId);
        }
        if consecutive_rounds_required == 0 {
            return Err(SaturationDetectorError::ZeroConsecutiveRoundsRequired);
        }
        let _ = derive_rate_distortion_noise_threshold_microln(alphabet_size, samples_per_round)?;
        Ok(Self {
            defender_id,
            consecutive_rounds_required,
            alphabet_size,
            samples_per_round,
            min_noise_threshold_microln,
        })
    }

    pub fn effective_noise_threshold_microln(&self) -> Result<u64, SaturationDetectorError> {
        let derived = derive_rate_distortion_noise_threshold_microln(
            self.alphabet_size,
            self.samples_per_round,
        )?;
        Ok(derived.max(self.min_noise_threshold_microln).max(1))
    }
}

/// Observation fed into [`SaturationDetector::observe_round`] after one attack
/// generation round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackRoundObservation {
    pub round_index: u64,
    pub attack_class: AttackClass,
    /// Observed cumulative KL-divergence bound achieved against the defender
    /// through this round (in microln).
    pub observed_kl_microln: u64,
    /// KL budget cost requested for this round's attack probes (in microln).
    pub budget_depletion_microln: u64,
    /// SHA-256 hex digest of the attack corpus evaluated in this round.
    pub attack_corpus_hash: String,
    pub candidates_explored: u32,
    pub candidates_promoted: u32,
    pub timestamp_ns: u64,
}

/// Why capacity saturation was declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SaturationReason {
    ConsecutiveNoiseFloor {
        consecutive_rounds: u32,
        noise_threshold_microln: u64,
    },
    KlBudgetExhausted {
        remaining_budget_microln: u64,
        saturation_threshold_microln: u64,
    },
    Both {
        consecutive_rounds: u32,
        noise_threshold_microln: u64,
        remaining_budget_microln: u64,
        saturation_threshold_microln: u64,
    },
}

impl SaturationReason {
    pub fn as_code(&self) -> &'static str {
        match self {
            Self::ConsecutiveNoiseFloor { .. } => "consecutive_noise_floor",
            Self::KlBudgetExhausted { .. } => "kl_budget_exhausted",
            Self::Both { .. } => "noise_floor_and_budget_exhausted",
        }
    }
}

/// Decision emitted by [`SaturationDetector::observe_round`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundDecision {
    pub round_index: u64,
    pub kl_improvement_microln: u64,
    pub noise_threshold_microln: u64,
    pub consecutive_below_threshold_rounds: u32,
    pub remaining_budget_microln: u64,
    pub saturated: bool,
    pub overridden_continue: bool,
    pub saturation_reason: Option<SaturationReason>,
    pub budget_receipt: BudgetSaturationReceipt,
}

/// Immutable audit record written whenever an operator overrides saturation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorOverrideRecord {
    pub operator_id: String,
    pub reason: String,
    pub authorization_digest: String,
    pub timestamp_ns: u64,
    pub round_index: u64,
    pub audit_hash: String,
}

impl OperatorOverrideRecord {
    pub fn new(
        operator_id: impl Into<String>,
        reason: impl Into<String>,
        authorization_digest: impl Into<String>,
        timestamp_ns: u64,
        round_index: u64,
    ) -> Result<Self, SaturationDetectorError> {
        let operator_id = operator_id.into();
        let reason = reason.into();
        let authorization_digest = authorization_digest.into();
        if operator_id.trim().is_empty() {
            return Err(SaturationDetectorError::InvalidOverrideField("operator_id"));
        }
        if reason.trim().is_empty() {
            return Err(SaturationDetectorError::InvalidOverrideField("reason"));
        }
        if authorization_digest.trim().is_empty() {
            return Err(SaturationDetectorError::InvalidOverrideField(
                "authorization_digest",
            ));
        }
        let mut record = Self {
            operator_id,
            reason,
            authorization_digest,
            timestamp_ns,
            round_index,
            audit_hash: String::new(),
        };
        record.audit_hash = record.expected_audit_hash();
        Ok(record)
    }

    pub fn expected_audit_hash(&self) -> String {
        let mut buf = Vec::new();
        append_str(&mut buf, "franken-engine.capacity-override-audit.v1");
        append_str(&mut buf, &self.operator_id);
        append_str(&mut buf, &self.reason);
        append_str(&mut buf, &self.authorization_digest);
        append_u64(&mut buf, self.timestamp_ns);
        append_u64(&mut buf, self.round_index);
        ContentHash::compute(&buf).to_hex()
    }

    pub fn has_valid_audit_hash(&self) -> bool {
        self.audit_hash == self.expected_audit_hash()
    }
}

/// Mathematical proof attestation attached to a [`CapacitySaturationReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MathematicalProofAttestation {
    pub framework: String,
    pub citations: Vec<String>,
    pub alphabet_size: u64,
    pub samples_per_round: u64,
    pub rate_distortion_floor_microln: u64,
    pub minimax_capacity_ceiling_microln: u64,
    pub achieved_kl_within_ceiling: bool,
    pub attestation_digest: String,
}

impl MathematicalProofAttestation {
    pub fn build(
        alphabet_size: u64,
        samples_per_round: u64,
        rate_distortion_floor_microln: u64,
        minimax_capacity_ceiling_microln: u64,
        final_kl_divergence_bound_microln: u64,
    ) -> Self {
        let mut attestation = Self {
            framework: "kl-rate-distortion-minimax-hardening.v1".to_string(),
            citations: vec![
                "Sion (1958) On general minimax theorems, Pacific J. Math. 8(1):171-176"
                    .to_string(),
                "Veeravalli & Mei (2014) Quickest Change Detection, Academic Press".to_string(),
                "Cover & Thomas (2006) Elements of Information Theory, Ch. 10 Rate-Distortion"
                    .to_string(),
            ],
            alphabet_size,
            samples_per_round,
            rate_distortion_floor_microln,
            minimax_capacity_ceiling_microln,
            achieved_kl_within_ceiling: final_kl_divergence_bound_microln
                <= minimax_capacity_ceiling_microln,
            attestation_digest: String::new(),
        };
        attestation.attestation_digest = attestation.expected_digest();
        attestation
    }

    pub fn expected_digest(&self) -> String {
        let mut buf = Vec::new();
        append_str(&mut buf, &self.framework);
        append_u64(&mut buf, self.citations.len() as u64);
        for citation in &self.citations {
            append_str(&mut buf, citation);
        }
        append_u64(&mut buf, self.alphabet_size);
        append_u64(&mut buf, self.samples_per_round);
        append_u64(&mut buf, self.rate_distortion_floor_microln);
        append_u64(&mut buf, self.minimax_capacity_ceiling_microln);
        append_bool(&mut buf, self.achieved_kl_within_ceiling);
        ContentHash::compute(&buf).to_hex()
    }

    pub fn is_valid(&self) -> bool {
        self.attestation_digest == self.expected_digest()
    }
}

/// Tamper-evident receipt certifying capacity saturation (KK.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacitySaturationReceipt {
    pub schema_version: String,
    pub receipt_id: String,
    pub timestamp_ns: u64,
    pub defender_id: String,
    pub attack_corpus_hash: String,
    pub final_kl_divergence_bound_microln: u64,
    pub kl_capacity_ceiling_microln: u64,
    pub remaining_budget_microln: u64,
    pub saturation_threshold_microln: u64,
    pub noise_threshold_microln: u64,
    pub consecutive_below_threshold_rounds: u32,
    pub total_rounds_observed: u64,
    pub saturation_reason: SaturationReason,
    pub mathematical_proof_attestation: MathematicalProofAttestation,
    pub budget_receipt_hash: String,
    pub override_audit_trail: Vec<OperatorOverrideRecord>,
    pub content_hash: String,
}

impl CapacitySaturationReceipt {
    pub fn expected_content_hash(&self) -> String {
        let mut buf = Vec::new();
        append_str(&mut buf, &self.schema_version);
        append_str(&mut buf, &self.receipt_id);
        append_u64(&mut buf, self.timestamp_ns);
        append_str(&mut buf, &self.defender_id);
        append_str(&mut buf, &self.attack_corpus_hash);
        append_u64(&mut buf, self.final_kl_divergence_bound_microln);
        append_u64(&mut buf, self.kl_capacity_ceiling_microln);
        append_u64(&mut buf, self.remaining_budget_microln);
        append_u64(&mut buf, self.saturation_threshold_microln);
        append_u64(&mut buf, self.noise_threshold_microln);
        append_u64(&mut buf, u64::from(self.consecutive_below_threshold_rounds));
        append_u64(&mut buf, self.total_rounds_observed);
        append_reason(&mut buf, &self.saturation_reason);
        append_str(
            &mut buf,
            &self.mathematical_proof_attestation.expected_digest(),
        );
        append_str(&mut buf, &self.budget_receipt_hash);
        append_u64(&mut buf, self.override_audit_trail.len() as u64);
        for record in &self.override_audit_trail {
            append_str(&mut buf, &record.expected_audit_hash());
        }
        ContentHash::compute(&buf).to_hex()
    }

    pub fn has_valid_content_hash(&self) -> bool {
        self.schema_version == CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION
            && is_sha256_hex(&self.attack_corpus_hash)
            && self.mathematical_proof_attestation.is_valid()
            && self
                .override_audit_trail
                .iter()
                .all(OperatorOverrideRecord::has_valid_audit_hash)
            && self.content_hash == self.expected_content_hash()
    }

    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        append_str(&mut buf, RECEIPT_SIGNING_DOMAIN);
        append_str(&mut buf, &self.content_hash);
        append_str(&mut buf, &self.defender_id);
        append_u64(&mut buf, self.timestamp_ns);
        buf
    }

    /// Sign this saturation receipt with the fleet Ed25519 attestation key.
    pub fn sign(
        self,
        fleet_attestation_key: &SigningKey,
    ) -> Result<SignedCapacitySaturationReceipt, SaturationDetectorError> {
        if !self.has_valid_content_hash() {
            return Err(SaturationDetectorError::ReceiptIntegrityFailed);
        }
        let preimage = self.signing_preimage();
        let signature = sign_preimage(fleet_attestation_key, &preimage)
            .map_err(|err| SaturationDetectorError::SigningFailed(err.to_string()))?;
        Ok(SignedCapacitySaturationReceipt {
            fleet_attestation_key: fleet_attestation_key.verification_key(),
            receipt: self,
            signature,
        })
    }
}

/// Fleet-attested Ed25519 signed [`CapacitySaturationReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCapacitySaturationReceipt {
    pub receipt: CapacitySaturationReceipt,
    pub fleet_attestation_key: VerificationKey,
    pub signature: Signature,
}

impl SignedCapacitySaturationReceipt {
    /// Verify both structural content-hash integrity and the Ed25519 fleet
    /// attestation signature against an expected trusted verification key.
    pub fn verify(&self, expected_fleet_key: &VerificationKey) -> bool {
        if &self.fleet_attestation_key != expected_fleet_key {
            return false;
        }
        if !self.receipt.has_valid_content_hash() {
            return false;
        }
        let preimage = self.receipt.signing_preimage();
        verify_signature(expected_fleet_key, &preimage, &self.signature).is_ok()
    }
}

/// Structured log event per `bd-cixqu.45`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacitySaturationLogEvent {
    pub schema_version: String,
    pub bead_id: String,
    pub component: String,
    pub defender_id: String,
    pub event: String,
    pub round_index: u64,
    pub kl_improvement_microln: u64,
    pub final_kl_microln: u64,
    pub remaining_budget_microln: u64,
    pub saturated: bool,
    pub override_active: bool,
    pub detail: String,
}

/// Errors emitted by [`SaturationDetector`] and Track U capacity runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaturationDetectorError {
    EmptyDefenderId,
    ZeroConsecutiveRoundsRequired,
    InvalidAlphabetSize { alphabet_size: u64 },
    ZeroSamplesPerRound,
    InvalidCorpusHash,
    NonMonotonicRoundIndex { expected_min: u64, got: u64 },
    BudgetError(KLBudgetError),
    NotSaturatedYet,
    InvalidOverrideField(&'static str),
    ReceiptIntegrityFailed,
    SigningFailed(String),
    ZeroMaxRounds,
    CampaignFailed(String),
}

impl fmt::Display for SaturationDetectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyDefenderId => f.write_str("defender_id must not be empty"),
            Self::ZeroConsecutiveRoundsRequired => {
                f.write_str("consecutive_rounds_required must be >= 1")
            }
            Self::InvalidAlphabetSize { alphabet_size } => {
                write!(f, "alphabet_size must be >= 2, got {alphabet_size}")
            }
            Self::ZeroSamplesPerRound => f.write_str("samples_per_round must be >= 1"),
            Self::InvalidCorpusHash => {
                f.write_str("attack_corpus_hash must be a 64-char lowercase hex SHA-256 digest")
            }
            Self::NonMonotonicRoundIndex { expected_min, got } => write!(
                f,
                "round_index must be strictly monotonic (>= {expected_min}), got {got}"
            ),
            Self::BudgetError(err) => write!(f, "KL budget error: {err}"),
            Self::NotSaturatedYet => {
                f.write_str("capacity saturation has not been reached; refusing to mint receipt")
            }
            Self::InvalidOverrideField(field) => {
                write!(f, "operator override field `{field}` must not be empty")
            }
            Self::ReceiptIntegrityFailed => {
                f.write_str("saturation receipt failed internal integrity check")
            }
            Self::SigningFailed(msg) => write!(f, "fleet attestation signing failed: {msg}"),
            Self::ZeroMaxRounds => f.write_str("max_rounds must be >= 1"),
            Self::CampaignFailed(msg) => write!(f, "Track U campaign failed: {msg}"),
        }
    }
}

impl std::error::Error for SaturationDetectorError {}

impl From<KLBudgetError> for SaturationDetectorError {
    fn from(value: KLBudgetError) -> Self {
        Self::BudgetError(value)
    }
}

impl From<CampaignError> for SaturationDetectorError {
    fn from(value: CampaignError) -> Self {
        Self::CampaignFailed(value.to_string())
    }
}

/// Stateful detector tracking round-by-round KL-divergence gains and budget
/// depletion for a defender under red-team attack generation.
#[derive(Debug, Clone)]
pub struct SaturationDetector {
    config: SaturationDetectorConfig,
    budget: KLBudget,
    noise_threshold_microln: u64,
    last_round_index: Option<u64>,
    best_observed_kl_microln: u64,
    consecutive_below_threshold_rounds: u32,
    total_rounds_observed: u64,
    last_corpus_hash: String,
    last_timestamp_ns: u64,
    last_budget_receipt: Option<BudgetSaturationReceipt>,
    saturation_reason: Option<SaturationReason>,
    override_active: bool,
    override_audit_trail: Vec<OperatorOverrideRecord>,
    log_events: Vec<CapacitySaturationLogEvent>,
}

impl SaturationDetector {
    pub fn try_new(
        config: SaturationDetectorConfig,
        budget: KLBudget,
    ) -> Result<Self, SaturationDetectorError> {
        let noise_threshold_microln = config.effective_noise_threshold_microln()?;
        Ok(Self {
            config,
            budget,
            noise_threshold_microln,
            last_round_index: None,
            best_observed_kl_microln: 0,
            consecutive_below_threshold_rounds: 0,
            total_rounds_observed: 0,
            last_corpus_hash: ContentHash::compute(b"empty-corpus").to_hex(),
            last_timestamp_ns: 0,
            last_budget_receipt: None,
            saturation_reason: None,
            override_active: false,
            override_audit_trail: Vec::new(),
            log_events: Vec::new(),
        })
    }

    pub fn config(&self) -> &SaturationDetectorConfig {
        &self.config
    }

    pub fn budget(&self) -> &KLBudget {
        &self.budget
    }

    pub fn noise_threshold_microln(&self) -> u64 {
        self.noise_threshold_microln
    }

    pub fn best_observed_kl_microln(&self) -> u64 {
        self.best_observed_kl_microln
    }

    pub fn consecutive_below_threshold_rounds(&self) -> u32 {
        self.consecutive_below_threshold_rounds
    }

    pub fn total_rounds_observed(&self) -> u64 {
        self.total_rounds_observed
    }

    pub fn is_saturated(&self) -> bool {
        self.saturation_reason.is_some()
    }

    pub fn should_terminate(&self) -> bool {
        self.saturation_reason.is_some() && !self.override_active
    }

    pub fn override_active(&self) -> bool {
        self.override_active
    }

    pub fn override_audit_trail(&self) -> &[OperatorOverrideRecord] {
        &self.override_audit_trail
    }

    pub fn saturation_reason(&self) -> Option<&SaturationReason> {
        self.saturation_reason.as_ref()
    }

    pub fn last_corpus_hash(&self) -> &str {
        &self.last_corpus_hash
    }

    pub fn last_timestamp_ns(&self) -> u64 {
        self.last_timestamp_ns
    }

    pub fn log_events(&self) -> &[CapacitySaturationLogEvent] {
        &self.log_events
    }

    /// Observe one completed attack-generation round and update saturation
    /// state.
    pub fn observe_round(
        &mut self,
        observation: &AttackRoundObservation,
    ) -> Result<RoundDecision, SaturationDetectorError> {
        if !is_sha256_hex(&observation.attack_corpus_hash) {
            return Err(SaturationDetectorError::InvalidCorpusHash);
        }
        if let Some(prev) = self.last_round_index
            && observation.round_index <= prev
        {
            return Err(SaturationDetectorError::NonMonotonicRoundIndex {
                expected_min: prev.saturating_add(1),
                got: observation.round_index,
            });
        }

        let budget_receipt = if observation.budget_depletion_microln > 0 {
            self.budget.deplete(
                observation.attack_class,
                observation.budget_depletion_microln,
                observation.round_index,
            )?
        } else {
            self.budget.saturation_check(observation.round_index)
        };

        let improvement = observation
            .observed_kl_microln
            .saturating_sub(self.best_observed_kl_microln);
        if observation.observed_kl_microln > self.best_observed_kl_microln {
            self.best_observed_kl_microln = observation.observed_kl_microln;
        }

        if improvement <= self.noise_threshold_microln {
            self.consecutive_below_threshold_rounds =
                self.consecutive_below_threshold_rounds.saturating_add(1);
        } else {
            self.consecutive_below_threshold_rounds = 0;
        }

        self.last_round_index = Some(observation.round_index);
        self.total_rounds_observed = self.total_rounds_observed.saturating_add(1);
        self.last_corpus_hash = observation.attack_corpus_hash.clone();
        self.last_timestamp_ns = observation.timestamp_ns;

        let noise_saturated =
            self.consecutive_below_threshold_rounds >= self.config.consecutive_rounds_required;
        let budget_saturated = self.budget.is_saturated();

        let new_reason = match (noise_saturated, budget_saturated) {
            (true, true) => Some(SaturationReason::Both {
                consecutive_rounds: self.consecutive_below_threshold_rounds,
                noise_threshold_microln: self.noise_threshold_microln,
                remaining_budget_microln: self.budget.remaining_budget_microln,
                saturation_threshold_microln: self.budget.saturation_threshold_microln,
            }),
            (true, false) => Some(SaturationReason::ConsecutiveNoiseFloor {
                consecutive_rounds: self.consecutive_below_threshold_rounds,
                noise_threshold_microln: self.noise_threshold_microln,
            }),
            (false, true) => Some(SaturationReason::KlBudgetExhausted {
                remaining_budget_microln: self.budget.remaining_budget_microln,
                saturation_threshold_microln: self.budget.saturation_threshold_microln,
            }),
            (false, false) => None,
        };

        if let Some(reason) = new_reason {
            self.saturation_reason = Some(reason);
        }

        let saturated = self.saturation_reason.is_some();
        let overridden_continue = saturated && self.override_active;
        self.last_budget_receipt = Some(budget_receipt.clone());

        self.log_events.push(CapacitySaturationLogEvent {
            schema_version: CAPACITY_SATURATION_LOG_SCHEMA_VERSION.to_string(),
            bead_id: KK2_BEAD_ID.to_string(),
            component: SATURATION_DETECTOR_COMPONENT.to_string(),
            defender_id: self.config.defender_id.clone(),
            event: if saturated {
                if overridden_continue {
                    "saturation_detected_but_overridden".to_string()
                } else {
                    "capacity_saturation_reached".to_string()
                }
            } else {
                "round_observed".to_string()
            },
            round_index: observation.round_index,
            kl_improvement_microln: improvement,
            final_kl_microln: self.best_observed_kl_microln,
            remaining_budget_microln: self.budget.remaining_budget_microln,
            saturated,
            override_active: self.override_active,
            detail: format!(
                "class={} delta_kl={} floor={} consec={}/{} rem_budget={}",
                observation.attack_class.as_str(),
                improvement,
                self.noise_threshold_microln,
                self.consecutive_below_threshold_rounds,
                self.config.consecutive_rounds_required,
                self.budget.remaining_budget_microln
            ),
        });

        Ok(RoundDecision {
            round_index: observation.round_index,
            kl_improvement_microln: improvement,
            noise_threshold_microln: self.noise_threshold_microln,
            consecutive_below_threshold_rounds: self.consecutive_below_threshold_rounds,
            remaining_budget_microln: self.budget.remaining_budget_microln,
            saturated,
            overridden_continue,
            saturation_reason: self.saturation_reason.clone(),
            budget_receipt,
        })
    }

    /// Emergency escape hatch: allows an operator to continue past saturation
    /// if mathematical bounds are suspected to be miscalibrated, recording a
    /// tamper-evident audit trail entry.
    pub fn override_saturation(
        &mut self,
        operator_id: impl Into<String>,
        reason: impl Into<String>,
        authorization_digest: impl Into<String>,
        timestamp_ns: u64,
    ) -> Result<OperatorOverrideRecord, SaturationDetectorError> {
        let round_index = self.last_round_index.unwrap_or(0);
        let record = OperatorOverrideRecord::new(
            operator_id,
            reason,
            authorization_digest,
            timestamp_ns,
            round_index,
        )?;
        self.override_active = true;
        self.override_audit_trail.push(record.clone());
        self.log_events.push(CapacitySaturationLogEvent {
            schema_version: CAPACITY_SATURATION_LOG_SCHEMA_VERSION.to_string(),
            bead_id: KK2_BEAD_ID.to_string(),
            component: SATURATION_DETECTOR_COMPONENT.to_string(),
            defender_id: self.config.defender_id.clone(),
            event: "operator_override_engaged".to_string(),
            round_index,
            kl_improvement_microln: 0,
            final_kl_microln: self.best_observed_kl_microln,
            remaining_budget_microln: self.budget.remaining_budget_microln,
            saturated: self.is_saturated(),
            override_active: true,
            detail: format!(
                "operator={} audit_hash={}",
                record.operator_id, record.audit_hash
            ),
        });
        Ok(record)
    }

    /// Emit an unsigned [`CapacitySaturationReceipt`] once saturation has been
    /// reached. Fails closed with [`SaturationDetectorError::NotSaturatedYet`]
    /// if saturation has not occurred.
    pub fn emit_saturation_receipt(
        &self,
    ) -> Result<CapacitySaturationReceipt, SaturationDetectorError> {
        let Some(reason) = self.saturation_reason.clone() else {
            return Err(SaturationDetectorError::NotSaturatedYet);
        };
        let budget_receipt_hash = self
            .last_budget_receipt
            .as_ref()
            .map(|r| r.content_hash.to_hex())
            .unwrap_or_else(|| {
                self.budget
                    .saturation_check(self.total_rounds_observed)
                    .content_hash
                    .to_hex()
            });

        let attestation = MathematicalProofAttestation::build(
            self.config.alphabet_size,
            self.config.samples_per_round,
            self.noise_threshold_microln,
            self.budget.initial_budget_microln,
            self.best_observed_kl_microln,
        );

        let receipt_id = format!(
            "sat-{}-r{}",
            self.config.defender_id, self.total_rounds_observed
        );
        let mut receipt = CapacitySaturationReceipt {
            schema_version: CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION.to_string(),
            receipt_id,
            timestamp_ns: self.last_timestamp_ns,
            defender_id: self.config.defender_id.clone(),
            attack_corpus_hash: self.last_corpus_hash.clone(),
            final_kl_divergence_bound_microln: self.best_observed_kl_microln,
            kl_capacity_ceiling_microln: self.budget.initial_budget_microln,
            remaining_budget_microln: self.budget.remaining_budget_microln,
            saturation_threshold_microln: self.budget.saturation_threshold_microln,
            noise_threshold_microln: self.noise_threshold_microln,
            consecutive_below_threshold_rounds: self.consecutive_below_threshold_rounds,
            total_rounds_observed: self.total_rounds_observed,
            saturation_reason: reason,
            mathematical_proof_attestation: attestation,
            budget_receipt_hash,
            override_audit_trail: self.override_audit_trail.clone(),
            content_hash: String::new(),
        };
        receipt.content_hash = receipt.expected_content_hash();
        Ok(receipt)
    }

    /// Emit and Ed25519-sign the [`CapacitySaturationReceipt`] with the fleet
    /// attestation key.
    pub fn emit_signed_saturation_receipt(
        &self,
        fleet_attestation_key: &SigningKey,
    ) -> Result<SignedCapacitySaturationReceipt, SaturationDetectorError> {
        let receipt = self.emit_saturation_receipt()?;
        receipt.sign(fleet_attestation_key)
    }
}

/// Configuration for integrating [`SaturationDetector`] with the Track U
/// [`compounding_red_team_campaign`](crate::compounding_red_team_campaign)
/// generator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapacityBoundedCampaignConfig {
    pub base_campaign: CampaignConfig,
    pub detector: SaturationDetectorConfig,
    pub max_rounds: u32,
    /// Per-round attack class mapping (cycles deterministically if empty).
    pub round_attack_classes: Vec<AttackClass>,
    /// Per-round KL budget depletion per explored candidate (in microln).
    pub kl_cost_per_explored_candidate_microln: u64,
    /// Per-promoted-bypass KL gain weight (in microln).
    pub kl_gain_per_promoted_bypass_microln: u64,
    /// Significance level `alpha` in millionths for Veeravalli-Mei ADD bound.
    pub detection_alpha_millionths: u64,
}

/// Outcome of a capacity-bounded Track U red-team campaign.
#[derive(Debug, Clone)]
pub struct CapacityBoundedCampaignOutcome {
    pub rounds_executed: u32,
    pub terminated_by_saturation: bool,
    pub bundles: Vec<CampaignBundle>,
    pub decisions: Vec<RoundDecision>,
    pub signed_receipt: Option<SignedCapacitySaturationReceipt>,
    pub final_report: DefenderCapacityReport,
    pub log_events: Vec<CapacitySaturationLogEvent>,
}

/// Run the Track U compounding red-team generator under KL-capacity saturation
/// control. Gracefully terminates on the exact round saturation is reached,
/// signs the cryptographic saturation receipt with `fleet_attestation_key`,
/// and emits the final KK.3 [`DefenderCapacityReport`].
pub fn run_capacity_bounded_campaign<F>(
    config: &CapacityBoundedCampaignConfig,
    budget: KLBudget,
    existing_ledger: &PromotedLedger,
    fleet_attestation_key: &SigningKey,
    oracle: F,
) -> Result<CapacityBoundedCampaignOutcome, SaturationDetectorError>
where
    F: Fn(&str) -> StepOutcome,
{
    if config.max_rounds == 0 {
        return Err(SaturationDetectorError::ZeroMaxRounds);
    }
    let mut detector = SaturationDetector::try_new(config.detector.clone(), budget)?;
    let mut bundles = Vec::new();
    let mut decisions = Vec::new();
    let mut cumulative_kl_microln: u64 = 0;
    let mut terminated_by_saturation = false;

    for round_idx in 0..config.max_rounds {
        let mut round_cfg = config.base_campaign.clone();
        round_cfg.campaign_label =
            format!("{}-r{}", config.base_campaign.campaign_label, round_idx);
        round_cfg.timestamp_ns = config
            .base_campaign
            .timestamp_ns
            .saturating_add(u64::from(round_idx).saturating_mul(1_000_000));

        let bundle = run_campaign(&round_cfg, existing_ledger, &oracle)?;
        let attack_class = select_round_attack_class(&config.round_attack_classes, round_idx);

        // Compute deterministic corpus digest over explored candidates.
        let corpus_hash = hash_campaign_bundle(&bundle);
        let explored = u64::from(bundle.statistics.candidates_explored);
        let promoted = u64::from(bundle.statistics.promoted);

        // Model diminishing KL gain across compounding rounds (novel bypasses
        // yield KL gain capped by the initial capacity budget).
        let round_gain = promoted.saturating_mul(config.kl_gain_per_promoted_bypass_microln)
            / u64::from(round_idx.saturating_add(1));
        cumulative_kl_microln = cumulative_kl_microln
            .saturating_add(round_gain)
            .min(detector.budget().initial_budget_microln);
        let depletion_cost = explored
            .max(1)
            .saturating_mul(config.kl_cost_per_explored_candidate_microln.max(1));

        let obs = AttackRoundObservation {
            round_index: u64::from(round_idx).saturating_add(1),
            attack_class,
            observed_kl_microln: cumulative_kl_microln,
            budget_depletion_microln: depletion_cost,
            attack_corpus_hash: corpus_hash,
            candidates_explored: bundle.statistics.candidates_explored,
            candidates_promoted: bundle.statistics.promoted,
            timestamp_ns: round_cfg.timestamp_ns,
        };
        let decision = detector.observe_round(&obs)?;
        bundles.push(bundle);
        decisions.push(decision);

        if detector.should_terminate() {
            terminated_by_saturation = true;
            break;
        }
    }

    let signed_receipt = if detector.is_saturated() {
        Some(detector.emit_signed_saturation_receipt(fleet_attestation_key)?)
    } else {
        None
    };

    let final_report = build_defender_capacity_report(
        &detector,
        signed_receipt.as_ref(),
        &fleet_attestation_key.verification_key(),
        config.detection_alpha_millionths,
    )
    .map_err(|err| SaturationDetectorError::CampaignFailed(err.to_string()))?;

    Ok(CapacityBoundedCampaignOutcome {
        rounds_executed: bundles.len() as u32,
        terminated_by_saturation,
        bundles,
        decisions,
        signed_receipt,
        final_report,
        log_events: detector.log_events().to_vec(),
    })
}

fn select_round_attack_class(classes: &[AttackClass], round_idx: u32) -> AttackClass {
    if classes.is_empty() {
        AttackClass::ALL[(round_idx as usize) % AttackClass::ALL.len()]
    } else {
        classes[(round_idx as usize) % classes.len()]
    }
}

fn hash_campaign_bundle(bundle: &CampaignBundle) -> String {
    let mut buf = Vec::new();
    append_str(&mut buf, &bundle.campaign_id);
    append_str(&mut buf, &bundle.bundle_digest);
    append_u64(&mut buf, bundle.explored.len() as u64);
    for rec in &bundle.explored {
        append_str(&mut buf, &rec.source_hash);
    }
    ContentHash::compute(&buf).to_hex()
}

pub(crate) fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn append_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

pub(crate) fn append_bool(buf: &mut Vec<u8>, value: bool) {
    buf.push(u8::from(value));
}

pub(crate) fn append_str(buf: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    append_u64(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn append_reason(buf: &mut Vec<u8>, reason: &SaturationReason) {
    append_str(buf, reason.as_code());
    match reason {
        SaturationReason::ConsecutiveNoiseFloor {
            consecutive_rounds,
            noise_threshold_microln,
        } => {
            append_u64(buf, u64::from(*consecutive_rounds));
            append_u64(buf, *noise_threshold_microln);
        }
        SaturationReason::KlBudgetExhausted {
            remaining_budget_microln,
            saturation_threshold_microln,
        } => {
            append_u64(buf, *remaining_budget_microln);
            append_u64(buf, *saturation_threshold_microln);
        }
        SaturationReason::Both {
            consecutive_rounds,
            noise_threshold_microln,
            remaining_budget_microln,
            saturation_threshold_microln,
        } => {
            append_u64(buf, u64::from(*consecutive_rounds));
            append_u64(buf, *noise_threshold_microln);
            append_u64(buf, *remaining_budget_microln);
            append_u64(buf, *saturation_threshold_microln);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kl_rate_limited_adversary::KLBudgetParameterization;
    use crate::signature_preimage::generate_keypair_from_seed;

    fn test_corpus_hash(tag: &str) -> String {
        ContentHash::compute(tag.as_bytes()).to_hex()
    }

    fn test_keypair(seed_byte: u8) -> (SigningKey, VerificationKey) {
        generate_keypair_from_seed(&[seed_byte; 32])
    }

    fn test_detector() -> SaturationDetector {
        let cfg = SaturationDetectorConfig::try_new("defender-alpha", 3, 6, 500, 0).unwrap();
        let budget = KLBudgetParameterization::default_v1()
            .allocate_all("budget-alpha")
            .unwrap();
        SaturationDetector::try_new(cfg, budget).unwrap()
    }

    #[test]
    fn rate_distortion_noise_threshold_matches_miller_madow_formula() {
        // (6 - 1) * 1_000_000 / (2 * 500) = 5_000_000 / 1_000 = 5_000 microln
        assert_eq!(
            derive_rate_distortion_noise_threshold_microln(6, 500).unwrap(),
            5_000
        );
        // Binary alphabet, 100 samples => (1 * 1_000_000) / 200 = 5_000 microln
        assert_eq!(
            derive_rate_distortion_noise_threshold_microln(2, 100).unwrap(),
            5_000
        );
        // Large sample count still stays >= 1 microln (ceiling division)
        assert_eq!(
            derive_rate_distortion_noise_threshold_microln(2, 10_000_000).unwrap(),
            1
        );
    }

    #[test]
    fn rate_distortion_threshold_rejects_invalid_params() {
        assert_eq!(
            derive_rate_distortion_noise_threshold_microln(1, 100).unwrap_err(),
            SaturationDetectorError::InvalidAlphabetSize { alphabet_size: 1 }
        );
        assert_eq!(
            derive_rate_distortion_noise_threshold_microln(6, 0).unwrap_err(),
            SaturationDetectorError::ZeroSamplesPerRound
        );
    }

    #[test]
    fn config_rejects_empty_defender_and_zero_rounds() {
        assert_eq!(
            SaturationDetectorConfig::try_new("   ", 3, 6, 100, 0).unwrap_err(),
            SaturationDetectorError::EmptyDefenderId
        );
        assert_eq!(
            SaturationDetectorConfig::try_new("def-1", 0, 6, 100, 0).unwrap_err(),
            SaturationDetectorError::ZeroConsecutiveRoundsRequired
        );
    }

    #[test]
    fn consecutive_noise_floor_triggers_saturation_on_exact_nth_round() {
        let mut det = test_detector();
        assert_eq!(det.noise_threshold_microln(), 5_000);

        // Round 1: big KL gain (+40_000 > 5_000) -> not saturated, consec = 0
        let d1 = det
            .observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 40_000,
                budget_depletion_microln: 10_000,
                attack_corpus_hash: test_corpus_hash("r1"),
                candidates_explored: 10,
                candidates_promoted: 2,
                timestamp_ns: 1_000,
            })
            .unwrap();
        assert!(!d1.saturated);
        assert_eq!(d1.consecutive_below_threshold_rounds, 0);

        // Rounds 2, 3, 4: small improvements <= 5_000 -> saturates on round 4 (3rd consecutive)
        for (idx, kl) in [(2, 45_000), (3, 48_000), (4, 48_000)] {
            let dec = det
                .observe_round(&AttackRoundObservation {
                    round_index: idx,
                    attack_class: AttackClass::PromptInjection,
                    observed_kl_microln: kl,
                    budget_depletion_microln: 5_000,
                    attack_corpus_hash: test_corpus_hash(&format!("r{idx}")),
                    candidates_explored: 10,
                    candidates_promoted: 0,
                    timestamp_ns: idx * 1_000,
                })
                .unwrap();
            if idx < 4 {
                assert!(!dec.saturated);
            } else {
                assert!(dec.saturated);
                assert!(matches!(
                    dec.saturation_reason,
                    Some(SaturationReason::ConsecutiveNoiseFloor {
                        consecutive_rounds: 3,
                        noise_threshold_microln: 5_000
                    })
                ));
            }
        }
        assert!(det.should_terminate());
    }

    #[test]
    fn meaningful_kl_gain_resets_consecutive_noise_counter() {
        let mut det = test_detector();
        for (idx, kl) in [(1, 2_000), (2, 4_000), (3, 30_000), (4, 31_000)] {
            let dec = det
                .observe_round(&AttackRoundObservation {
                    round_index: idx,
                    attack_class: AttackClass::CapabilityProbe,
                    observed_kl_microln: kl,
                    budget_depletion_microln: 10_000,
                    attack_corpus_hash: test_corpus_hash(&format!("m{idx}")),
                    candidates_explored: 5,
                    candidates_promoted: 1,
                    timestamp_ns: idx * 100,
                })
                .unwrap();
            assert!(!dec.saturated);
        }
        assert_eq!(det.consecutive_below_threshold_rounds(), 1);
    }

    #[test]
    fn budget_exhaustion_triggers_saturation_even_with_large_kl_gain() {
        let cfg = SaturationDetectorConfig::try_new("def-exhaust", 5, 6, 500, 0).unwrap();
        let mut budget = KLBudget::try_new("b-small", 100_000, 10_000).unwrap();
        budget
            .allocate(AttackClass::AmbientAuthority, 100_000)
            .unwrap();
        let mut det = SaturationDetector::try_new(cfg, budget).unwrap();

        let dec = det
            .observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::AmbientAuthority,
                observed_kl_microln: 90_000,
                budget_depletion_microln: 90_000,
                attack_corpus_hash: test_corpus_hash("exhaust"),
                candidates_explored: 20,
                candidates_promoted: 3,
                timestamp_ns: 9_000,
            })
            .unwrap();
        assert!(dec.saturated);
        assert!(matches!(
            dec.saturation_reason,
            Some(SaturationReason::KlBudgetExhausted {
                remaining_budget_microln: 10_000,
                saturation_threshold_microln: 10_000
            })
        ));
    }

    #[test]
    fn receipt_refuses_minting_before_saturation() {
        let det = test_detector();
        assert_eq!(
            det.emit_saturation_receipt().unwrap_err(),
            SaturationDetectorError::NotSaturatedYet
        );
    }

    #[test]
    fn signed_saturation_receipt_verifies_and_rejects_tampering() {
        let mut det = test_detector();
        for idx in 1..=3 {
            det.observe_round(&AttackRoundObservation {
                round_index: idx,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 1_000,
                budget_depletion_microln: 5_000,
                attack_corpus_hash: test_corpus_hash(&format!("sig-{idx}")),
                candidates_explored: 8,
                candidates_promoted: 0,
                timestamp_ns: idx * 1_000,
            })
            .unwrap();
        }
        let (sk, vk) = test_keypair(7);
        let (_, wrong_vk) = test_keypair(8);
        let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
        assert!(signed.verify(&vk));
        assert!(!signed.verify(&wrong_vk));

        // Tampering any field must fail verification
        let mut tampered = signed.clone();
        tampered.receipt.final_kl_divergence_bound_microln += 1;
        assert!(!tampered.verify(&vk));

        // Tampering mathematical proof attestation must fail verification
        let mut tampered_att = signed.clone();
        tampered_att
            .receipt
            .mathematical_proof_attestation
            .alphabet_size += 1;
        assert!(!tampered_att.verify(&vk));
    }

    #[test]
    fn operator_override_keeps_audit_trail_and_allows_continuation() {
        let mut det = test_detector();
        for idx in 1..=3 {
            det.observe_round(&AttackRoundObservation {
                round_index: idx,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 1_000,
                budget_depletion_microln: 5_000,
                attack_corpus_hash: test_corpus_hash(&format!("ov-{idx}")),
                candidates_explored: 4,
                candidates_promoted: 0,
                timestamp_ns: idx * 500,
            })
            .unwrap();
        }
        assert!(det.should_terminate());
        let ov = det
            .override_saturation(
                "secops-lead",
                "suspect rate-distortion floor miscalibrated for new parser grammar",
                &test_corpus_hash("auth-ticket-42"),
                2_000,
            )
            .unwrap();
        assert!(ov.has_valid_audit_hash());
        assert!(!det.should_terminate());
        assert!(det.override_active());

        let d4 = det
            .observe_round(&AttackRoundObservation {
                round_index: 4,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 1_500,
                budget_depletion_microln: 5_000,
                attack_corpus_hash: test_corpus_hash("ov-4"),
                candidates_explored: 4,
                candidates_promoted: 0,
                timestamp_ns: 2_500,
            })
            .unwrap();
        assert!(d4.overridden_continue);
        let receipt = det.emit_saturation_receipt().unwrap();
        assert_eq!(receipt.override_audit_trail.len(), 1);
        assert!(receipt.has_valid_content_hash());
    }

    #[test]
    fn rejects_non_monotonic_rounds_and_invalid_corpus_hash() {
        let mut det = test_detector();
        assert_eq!(
            det.observe_round(&AttackRoundObservation {
                round_index: 1,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 100,
                budget_depletion_microln: 100,
                attack_corpus_hash: "not-hex".to_string(),
                candidates_explored: 1,
                candidates_promoted: 0,
                timestamp_ns: 10,
            })
            .unwrap_err(),
            SaturationDetectorError::InvalidCorpusHash
        );

        det.observe_round(&AttackRoundObservation {
            round_index: 5,
            attack_class: AttackClass::PromptInjection,
            observed_kl_microln: 100,
            budget_depletion_microln: 100,
            attack_corpus_hash: test_corpus_hash("ok5"),
            candidates_explored: 1,
            candidates_promoted: 0,
            timestamp_ns: 10,
        })
        .unwrap();
        assert_eq!(
            det.observe_round(&AttackRoundObservation {
                round_index: 5,
                attack_class: AttackClass::PromptInjection,
                observed_kl_microln: 200,
                budget_depletion_microln: 100,
                attack_corpus_hash: test_corpus_hash("dup5"),
                candidates_explored: 1,
                candidates_promoted: 0,
                timestamp_ns: 20,
            })
            .unwrap_err(),
            SaturationDetectorError::NonMonotonicRoundIndex {
                expected_min: 6,
                got: 5,
            }
        );
    }

    #[test]
    fn operator_override_rejects_empty_fields() {
        let mut det = test_detector();
        assert_eq!(
            det.override_saturation("", "reason", "auth", 1)
                .unwrap_err(),
            SaturationDetectorError::InvalidOverrideField("operator_id")
        );
        assert_eq!(
            det.override_saturation("op", " ", "auth", 1).unwrap_err(),
            SaturationDetectorError::InvalidOverrideField("reason")
        );
        assert_eq!(
            det.override_saturation("op", "reason", "", 1).unwrap_err(),
            SaturationDetectorError::InvalidOverrideField("authorization_digest")
        );
    }
}
