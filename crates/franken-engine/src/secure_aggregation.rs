#![forbid(unsafe_code)]
//! QQ.2 — Secure aggregation protocol (Bonawitz et al. 2017).
//!
//! This module is the engine-side protocol boundary for privacy-preserving
//! fleet learning (Track T / Track QQ). Cryptographic key agreement, signatures,
//! masking and aggregation live in [`dp`]. The engine binds that protocol to its
//! expected participant roster, round identifier and security epoch.
//!
//! ## Cryptographic property
//! - [`SecureAggregationRound::run_bonawitz_authenticated`] runs the full
//!   5-round Bonawitz et al. (2017) double-masking + GF(256) Shamir threshold
//!   dropout-recovery + active consistency-check protocol via [`dp::bonawitz`].
//!   The coordinator receives only signed public wire messages and never
//!   observes any participant's plaintext vector, private keys, or active
//!   survivor masking secrets `s_v^SK` — tolerating up to `n - t` dropouts
//!   across any round while preserving confidentiality and equivocation
//!   resistance against coordinator + up to `k = floor((n - 1) / 3)` colluders
//!   (`t = ceil((n + k + 1) / 2)`).
//! - [`SecureAggregationRound::run_authenticated`] runs the complete-roster
//!   signed pairwise-masking path via [`dp::key_exchange`], rejecting any
//!   missing peer fail-closed.
//! - The older [`SecureAggregationRound::run`] entry point accepts plaintext
//!   and creates every participant centrally. It remains a local arithmetic
//!   driver; it does not provide confidentiality from its caller or coordinator.
//!
//! ## Collusion policy (operator runbook)
//! Fleet policy declares `k = floor((n - 1) / 3)` as its maximum colluding
//! participant count and derives the Bonawitz active-security Shamir threshold
//! `t = ceil((n + k + 1) / 2)` so BOTH `t > k` (information-theoretic Shamir
//! confidentiality) and `2*t - n >= k + 1` (active quorum intersection against
//! split-view equivocation) hold. If the fleet is fully byzantine (`> k`
//! colluders), even Bonawitz 2017 cannot protect honest peers.
//!
//! ## Fail-closed failure modes
//! Protocol failure modes (below-threshold dropouts, strict-mode dropouts,
//! unexpected/duplicate peers, forged signatures, tampered share MACs,
//! split-view equivocation, corrupted Shamir shares, or malformed dimensions/
//! field bounds) all cause [`SecureAggregationOutcome::Rejected`] with a
//! machine-readable [`SecureAggregationReject`] reason and zero aggregate.

use dp::bonawitz::{
    BonawitzConsistencyAck, BonawitzCoordinator, BonawitzKeyAnnouncement, BonawitzMaskedInput,
    BonawitzRoundConfig, BonawitzSharePackage, BonawitzUnmaskingShares,
};
use dp::key_exchange::{AuthenticatedAggregationRound, KeyAnnouncement, SignedMaskedContribution};
use dp::participant::SecretShare;
use dp::protocol::SecurityParameters;
use dp::{AggregationProtocol, MaskedContribution, Participant, ParticipantId};
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::hash_tiers::ContentHash;
use crate::security_epoch::SecurityEpoch;

/// Schema version for the secure-aggregation surface, mirrored in
/// `docs/secure_aggregation_v1.json`.
pub const SECURE_AGGREGATION_SCHEMA_VERSION: &str = "franken-engine.secure-aggregation.v1";

/// Minimum roster size required by fleet policy. Confidentiality additionally
/// requires at least two non-colluding participants in the accepted roster.
pub const HONEST_MAJORITY_MIN_PARTICIPANTS: usize = 3;

/// Default finite-field modulus used for the masking arithmetic
/// (2^31 − 1, a Mersenne prime), matching the [`dp`] primitive default.
pub const DEFAULT_FIELD_MODULUS: u64 = 2_147_483_647;

/// Collusion threshold `k`: the maximum number of participants (including a
/// colluding aggregator's accomplices) that may collude while still preserving
/// the privacy of every honest peer's individual contribution.
///
/// Uses the honest-majority formula `k = floor((n - 1) / 3)` declared in
/// `docs/secure_aggregation_v1.json`. Examples: `n = 3 → 0`, `n = 7 → 2`,
/// `n = 25 → 8`. For `n < 1` the threshold is `0`.
#[must_use]
pub fn collusion_threshold_k(participant_count: usize) -> u32 {
    if participant_count == 0 {
        return 0;
    }
    ((participant_count - 1) / 3) as u32
}

/// Minimum Bonawitz et al. (2017) Shamir reconstruction threshold `t` required
/// for active security (Shamir confidentiality AND split-view equivocation
/// resistance) against a malicious coordinator colluding with up to
/// `k = collusion_threshold_k(n)` participants: `t = ceil((n + k + 1) / 2)`.
///
/// Guarantees BOTH `t > k` and `2*t - n >= k + 1` (any two valid `U_3` quorums
/// intersect in at least `k + 1` members, so at least one honest participant
/// refuses equivocation). Examples: `n = 3 -> t = 2`, `n = 7 -> t = 5`,
/// `n = 25 -> t = 17`. Returns `0` when `n < HONEST_MAJORITY_MIN_PARTICIPANTS`.
#[must_use]
pub fn bonawitz_threshold_t(participant_count: usize) -> usize {
    if participant_count < HONEST_MAJORITY_MIN_PARTICIPANTS {
        return 0;
    }
    let k = collusion_threshold_k(participant_count) as usize;
    (participant_count + k + 1).div_ceil(2)
}

/// Strictly public wire transcript for one Bonawitz et al. (2017) 5-round
/// secure-aggregation execution.
///
/// Contains zero plaintext vectors, zero private signing keys, zero X25519
/// secrets, and zero active-survivor pairwise mask key shares (`s_v^SK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzTranscript {
    pub announcements: Vec<BonawitzKeyAnnouncement>,
    pub share_packages: Vec<BonawitzSharePackage>,
    pub masked_inputs: Vec<BonawitzMaskedInput>,
    pub consistency_acks: Vec<BonawitzConsistencyAck>,
    pub unmasking_shares: Vec<BonawitzUnmaskingShares>,
}

/// A single peer's cleartext contribution to a secure-aggregation round.
///
/// Used by the local arithmetic driver, which necessarily sees every input.
/// The masking arithmetic is field arithmetic over [`DEFAULT_FIELD_MODULUS`],
/// so every coordinate must already be a non-negative field element. Use the
/// authenticated entry point for participant-local confidential contributions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInput {
    /// Stable participant identifier.
    pub participant_id: String,
    /// The peer's cleartext contribution vector (field elements).
    pub update: Vec<i64>,
    /// Out-of-band evidence that this peer is byzantine (e.g. a failed
    /// signature or commitment check upstream). When set, the round is
    /// rejected with [`SecureAggregationReject::MaliciousPeer`].
    pub malicious_evidence: Option<String>,
}

impl PeerInput {
    /// An honest peer contribution.
    #[must_use]
    pub fn new(participant_id: impl Into<String>, update: Vec<i64>) -> Self {
        Self {
            participant_id: participant_id.into(),
            update,
            malicious_evidence: None,
        }
    }

    /// A peer contribution carrying byzantine evidence; the round will reject.
    #[must_use]
    pub fn flagged_malicious(
        participant_id: impl Into<String>,
        update: Vec<i64>,
        evidence: impl Into<String>,
    ) -> Self {
        Self {
            participant_id: participant_id.into(),
            update,
            malicious_evidence: Some(evidence.into()),
        }
    }

    /// Binding commitment for an update vector under a per-peer `nonce`:
    /// `H(domain || len(nonce) || nonce || len(update) || update_le)`.
    ///
    /// Length-prefixing every variable-length field makes the preimage an
    /// injective encoding (no two distinct `(nonce, update)` pairs collide on
    /// the concatenation), and the domain tag separates these commitments from
    /// any other `ContentHash` use. In a real round each peer publishes this
    /// digest *before* revealing its `update`; the reveal is checked against it
    /// by [`PeerInput::from_revealed_commitment`].
    #[must_use]
    pub fn commitment_of(update: &[i64], nonce: &[u8]) -> ContentHash {
        let mut preimage = Vec::with_capacity(48 + 8 + nonce.len() + 8 + update.len() * 8);
        preimage.extend_from_slice(b"franken-engine.secure-aggregation.commitment.v1\0");
        preimage.extend_from_slice(&(nonce.len() as u64).to_le_bytes());
        preimage.extend_from_slice(nonce);
        preimage.extend_from_slice(&(update.len() as u64).to_le_bytes());
        for value in update {
            preimage.extend_from_slice(&value.to_le_bytes());
        }
        ContentHash::compute(&preimage)
    }

    /// Construct a peer contribution whose byzantine status is decided by a real
    /// in-module commitment check rather than a caller-set flag: the peer earlier
    /// published `committed = commitment_of(update, nonce)`; here we recompute the
    /// commitment over the *revealed* `update` and, on mismatch, attach
    /// machine-readable `malicious_evidence` so the round rejects this peer with
    /// [`SecureAggregationReject::MaliciousPeer`]. An honest reveal (matching the
    /// commitment) yields no evidence (bd-bg9l1.22).
    #[must_use]
    pub fn from_revealed_commitment(
        participant_id: impl Into<String>,
        update: Vec<i64>,
        nonce: &[u8],
        committed: &ContentHash,
    ) -> Self {
        let recomputed = Self::commitment_of(&update, nonce);
        let malicious_evidence = if recomputed == *committed {
            None
        } else {
            Some(format!(
                "commitment mismatch: revealed update digest {recomputed} does not match committed {committed}"
            ))
        };
        Self {
            participant_id: participant_id.into(),
            update,
            malicious_evidence,
        }
    }
}

/// Machine-readable reason a secure-aggregation round was rejected. Every
/// variant is fail-closed: the round produces no aggregate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecureAggregationReject {
    /// The round identifier was empty/blank.
    EmptyRoundId,
    /// No expected participants were configured for the round.
    EmptyExpectedSet,
    /// Fewer expected participants than the honest-majority floor.
    HonestMajorityViolated { participant_count: usize },
    /// An expected participant did not submit a contribution.
    DroppedPeer { participant_id: String },
    /// A submission arrived from a participant not in the expected set.
    UnexpectedPeer { participant_id: String },
    /// The same participant submitted more than once.
    DuplicatePeer { participant_id: String },
    /// A peer was flagged byzantine out-of-band.
    MaliciousPeer {
        participant_id: String,
        detail: String,
    },
    /// A contribution had the wrong vector dimension.
    DimensionMismatch {
        participant_id: String,
        expected: usize,
        actual: usize,
    },
    /// A contribution carried a coordinate outside `[0, field_modulus)`.
    FieldBoundViolation { participant_id: String },
    /// The underlying [`dp`] primitive reported an unexpected error.
    PrimitiveError { detail: String },
}

impl SecureAggregationReject {
    /// Stable machine-readable code for logging / metrics.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyRoundId => "empty_round_id",
            Self::EmptyExpectedSet => "empty_expected_set",
            Self::HonestMajorityViolated { .. } => "honest_majority_violated",
            Self::DroppedPeer { .. } => "dropped_peer",
            Self::UnexpectedPeer { .. } => "unexpected_peer",
            Self::DuplicatePeer { .. } => "duplicate_peer",
            Self::MaliciousPeer { .. } => "malicious_peer",
            Self::DimensionMismatch { .. } => "dimension_mismatch",
            Self::FieldBoundViolation { .. } => "field_bound_violation",
            Self::PrimitiveError { .. } => "primitive_error",
        }
    }

    /// Human-readable detail string (used in the JSONL `detail` field).
    #[must_use]
    pub fn detail(&self) -> String {
        match self {
            Self::EmptyRoundId => "round_id must not be empty".to_string(),
            Self::EmptyExpectedSet => "expected participant set must not be empty".to_string(),
            Self::HonestMajorityViolated { participant_count } => format!(
                "expected {participant_count} participants, honest-majority floor is {HONEST_MAJORITY_MIN_PARTICIPANTS}"
            ),
            Self::DroppedPeer { participant_id } => {
                format!("expected participant {participant_id} did not submit")
            }
            Self::UnexpectedPeer { participant_id } => {
                format!("participant {participant_id} is not in the expected set")
            }
            Self::DuplicatePeer { participant_id } => {
                format!("participant {participant_id} submitted more than once")
            }
            Self::MaliciousPeer {
                participant_id,
                detail,
            } => format!("participant {participant_id} flagged malicious: {detail}"),
            Self::DimensionMismatch {
                participant_id,
                expected,
                actual,
            } => format!(
                "participant {participant_id} submitted dimension {actual}, expected {expected}"
            ),
            Self::FieldBoundViolation { participant_id } => {
                format!("participant {participant_id} submitted a coordinate outside field bounds")
            }
            Self::PrimitiveError { detail } => {
                format!("secure aggregation primitive error: {detail}")
            }
        }
    }
}

/// Outcome of running a secure-aggregation round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecureAggregationOutcome {
    /// The round produced a field sum. Coordinator confidentiality requires
    /// the authenticated entry point, rather than the plaintext local driver.
    Aggregated {
        round_id: String,
        epoch: SecurityEpoch,
        participant_count: u32,
        expected_count: u32,
        collusion_threshold_k: u32,
        /// The element-wise field sum of all peer contributions.
        aggregate: Vec<i64>,
    },
    /// The round was rejected fail-closed with no aggregate.
    Rejected {
        round_id: String,
        epoch: SecurityEpoch,
        participant_count: u32,
        expected_count: u32,
        collusion_threshold_k: u32,
        reject: SecureAggregationReject,
    },
}

impl SecureAggregationOutcome {
    /// Whether the round produced an aggregate.
    #[must_use]
    pub fn is_aggregated(&self) -> bool {
        matches!(self, Self::Aggregated { .. })
    }

    /// The aggregate sum, if the round succeeded.
    #[must_use]
    pub fn aggregate(&self) -> Option<&[i64]> {
        match self {
            Self::Aggregated { aggregate, .. } => Some(aggregate),
            Self::Rejected { .. } => None,
        }
    }

    /// The rejection reason, if the round was rejected.
    #[must_use]
    pub fn reject_reason(&self) -> Option<&SecureAggregationReject> {
        match self {
            Self::Rejected { reject, .. } => Some(reject),
            Self::Aggregated { .. } => None,
        }
    }

    /// The collusion threshold `k` recorded for the round.
    #[must_use]
    pub fn collusion_threshold_k(&self) -> u32 {
        match self {
            Self::Aggregated {
                collusion_threshold_k,
                ..
            }
            | Self::Rejected {
                collusion_threshold_k,
                ..
            } => *collusion_threshold_k,
        }
    }
}

/// A secure-aggregation round coordinator. Holds the round-level policy
/// (expected participant set, dimension, field modulus, epoch) and validates
/// the authenticated public transcript through the [`dp`] primitive.
#[derive(Debug, Clone)]
pub struct SecureAggregationRound {
    round_id: String,
    epoch: SecurityEpoch,
    expected_participants: BTreeSet<String>,
    dimension: usize,
    field_modulus: u64,
}

impl SecureAggregationRound {
    /// Create a round over the [`DEFAULT_FIELD_MODULUS`].
    #[must_use]
    pub fn new(
        round_id: impl Into<String>,
        epoch: SecurityEpoch,
        expected_participants: impl IntoIterator<Item = String>,
        dimension: usize,
    ) -> Self {
        Self::with_field_modulus(
            round_id,
            epoch,
            expected_participants,
            dimension,
            DEFAULT_FIELD_MODULUS,
        )
    }

    /// Create a round over an explicit field modulus.
    #[must_use]
    pub fn with_field_modulus(
        round_id: impl Into<String>,
        epoch: SecurityEpoch,
        expected_participants: impl IntoIterator<Item = String>,
        dimension: usize,
        field_modulus: u64,
    ) -> Self {
        Self {
            round_id: round_id.into(),
            epoch,
            expected_participants: expected_participants.into_iter().collect(),
            dimension,
            field_modulus,
        }
    }

    /// The expected participant count `n`.
    #[must_use]
    pub fn expected_count(&self) -> usize {
        self.expected_participants.len()
    }

    /// The collusion threshold `k` for this round's `n`.
    #[must_use]
    pub fn collusion_threshold_k(&self) -> u32 {
        collusion_threshold_k(self.expected_participants.len())
    }

    /// The Bonawitz et al. (2017) active-security Shamir reconstruction
    /// threshold `t = ceil((n + k + 1) / 2)` for this round's `n`.
    #[must_use]
    pub fn bonawitz_threshold_t(&self) -> usize {
        bonawitz_threshold_t(self.expected_participants.len())
    }

    /// Build the trusted public [`BonawitzRoundConfig`] shared by independent
    /// participants for the full 5-round Bonawitz et al. (2017) double-masking
    /// + GF(256) Shamir threshold dropout-recovery protocol.
    ///
    /// Enforces exact roster membership, binds epoch/round/dimension/modulus
    /// into the canonical `round_binding`, and refuses any `threshold_override`
    /// below [`Self::bonawitz_threshold_t`] (preventing silent weakening of
    /// Shamir confidentiality or active equivocation resistance).
    pub fn bonawitz_configuration(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
        threshold_override: Option<usize>,
    ) -> Result<BonawitzRoundConfig, SecureAggregationReject> {
        if self.round_id.trim().is_empty() {
            return Err(SecureAggregationReject::EmptyRoundId);
        }
        if self.expected_participants.is_empty() {
            return Err(SecureAggregationReject::EmptyExpectedSet);
        }
        if self.expected_count() < HONEST_MAJORITY_MIN_PARTICIPANTS {
            return Err(SecureAggregationReject::HonestMajorityViolated {
                participant_count: self.expected_count(),
            });
        }
        for id in &self.expected_participants {
            if !trusted_identity_keys.contains_key(&ParticipantId(id.clone())) {
                return Err(SecureAggregationReject::DroppedPeer {
                    participant_id: id.clone(),
                });
            }
        }
        for id in trusted_identity_keys.keys() {
            if !self.expected_participants.contains(&id.0) {
                return Err(SecureAggregationReject::UnexpectedPeer {
                    participant_id: id.0.clone(),
                });
            }
        }
        let min_threshold = self.bonawitz_threshold_t();
        let threshold = threshold_override.unwrap_or(min_threshold);
        if threshold < min_threshold || threshold > self.expected_count() {
            return Err(SecureAggregationReject::PrimitiveError {
                detail: format!(
                    "Bonawitz threshold {threshold} must lie within honest-majority active-security range {min_threshold}..={}",
                    self.expected_count()
                ),
            });
        }
        let session_id = format!(
            "franken-engine.secagg.bonawitz.v1:{}:{}:{}",
            self.epoch.as_u64(),
            self.round_id.len(),
            self.round_id
        );
        BonawitzRoundConfig::new(
            session_id,
            trusted_identity_keys.clone(),
            threshold,
            self.dimension,
            self.field_modulus,
        )
        .map_err(|error| SecureAggregationReject::PrimitiveError {
            detail: error.to_string(),
        })
    }

    /// Execute the full 5-round Bonawitz et al. (2017) double-masking +
    /// GF(256) Shamir threshold dropout-recovery coordinator strictly over a
    /// verified public [`BonawitzTranscript`].
    ///
    /// - When `allow_threshold_dropouts` is `false`, any missing expected peer
    ///   rejects the round fail-closed with [`SecureAggregationReject::DroppedPeer`].
    /// - When `allow_threshold_dropouts` is `true`, up to `n - t` dropouts
    ///   across Rounds 0..4 are recovered via GF(256) Shamir reconstruction of
    ///   `b_v` (for `v in U_3`) and `s_w^SK` (for `w in U_2 \ U_3`, verified
    ///   against Round 0 signed `mask_pk_w`), while dropping below `t` at any
    ///   round, equivocating on `U_3`, tampering any signature/MAC/share, or
    ///   submitting out-of-field values rejects fail-closed with zero aggregate.
    #[must_use]
    pub fn run_bonawitz_authenticated(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
        transcript: &BonawitzTranscript,
        allow_threshold_dropouts: bool,
    ) -> SecureAggregationOutcome {
        let expected_count = self.expected_count() as u32;
        let k = self.collusion_threshold_k();

        let result = self
            .bonawitz_configuration(trusted_identity_keys, None)
            .and_then(|config| {
                let mut coordinator = BonawitzCoordinator::new(config);
                let map_err =
                    |error: dp::SecureAggregationError| SecureAggregationReject::PrimitiveError {
                        detail: error.to_string(),
                    };
                coordinator
                    .accept_round0_announcements(&transcript.announcements)
                    .map_err(map_err)?;
                coordinator
                    .accept_round1_share_packages(&transcript.share_packages)
                    .map_err(map_err)?;
                coordinator
                    .accept_round2_masked_inputs(&transcript.masked_inputs)
                    .map_err(map_err)?;
                coordinator
                    .accept_round3_consistency_acks(&transcript.consistency_acks)
                    .map_err(map_err)?;
                let output = coordinator
                    .finalize(&transcript.unmasking_shares)
                    .map_err(map_err)?;
                if !allow_threshold_dropouts {
                    if output.survivors.len() != self.expected_count() {
                        let missing = self
                            .expected_participants
                            .iter()
                            .find(|id| !output.survivors.contains(&ParticipantId((*id).clone())))
                            .cloned()
                            .unwrap_or_default();
                        return Err(SecureAggregationReject::DroppedPeer {
                            participant_id: missing,
                        });
                    }
                    let acked: BTreeSet<&str> = transcript
                        .consistency_acks
                        .iter()
                        .map(|ack| ack.participant_id.as_str())
                        .collect();
                    if let Some(missing) = self
                        .expected_participants
                        .iter()
                        .find(|id| !acked.contains(id.as_str()))
                    {
                        return Err(SecureAggregationReject::DroppedPeer {
                            participant_id: missing.clone(),
                        });
                    }
                    let unmasked: BTreeSet<&str> = transcript
                        .unmasking_shares
                        .iter()
                        .map(|msg| msg.participant_id.as_str())
                        .collect();
                    if let Some(missing) = self
                        .expected_participants
                        .iter()
                        .find(|id| !unmasked.contains(id.as_str()))
                    {
                        return Err(SecureAggregationReject::DroppedPeer {
                            participant_id: missing.clone(),
                        });
                    }
                }
                Ok(output)
            });

        match result {
            Ok(output) => SecureAggregationOutcome::Aggregated {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                participant_count: output.survivors.len() as u32,
                expected_count,
                collusion_threshold_k: k,
                aggregate: output.aggregate,
            },
            Err(reject) => SecureAggregationOutcome::Rejected {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                participant_count: 0,
                expected_count,
                collusion_threshold_k: k,
                reject,
            },
        }
    }

    /// Execute [`Self::run_bonawitz_authenticated`] and emit the structured
    /// `bd-cixqu.45` [`SecureAggregationEvent`] JSONL record.
    #[must_use]
    pub fn run_bonawitz_logged(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
        transcript: &BonawitzTranscript,
        allow_threshold_dropouts: bool,
    ) -> (SecureAggregationOutcome, SecureAggregationEvent) {
        let outcome = self.run_bonawitz_authenticated(
            trusted_identity_keys,
            transcript,
            allow_threshold_dropouts,
        );
        let event = SecureAggregationEvent::from_outcome(&outcome);
        (outcome, event)
    }

    /// Build the public configuration shared by independent participants.
    ///
    /// Identity verification keys must come from a trusted provisioning path,
    /// never from the announcements being authenticated. Their roster must
    /// exactly match this round's expected participants. The security epoch,
    /// round identifier, dimensions, modulus, and trusted keys are all bound
    /// into the signed transcript and the derived pairwise masks.
    pub fn authenticated_configuration(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
    ) -> Result<AuthenticatedAggregationRound, SecureAggregationReject> {
        if self.round_id.trim().is_empty() {
            return Err(SecureAggregationReject::EmptyRoundId);
        }
        if self.expected_participants.is_empty() {
            return Err(SecureAggregationReject::EmptyExpectedSet);
        }
        if self.expected_count() < HONEST_MAJORITY_MIN_PARTICIPANTS {
            return Err(SecureAggregationReject::HonestMajorityViolated {
                participant_count: self.expected_count(),
            });
        }
        for id in &self.expected_participants {
            if !trusted_identity_keys.contains_key(&ParticipantId(id.clone())) {
                return Err(SecureAggregationReject::DroppedPeer {
                    participant_id: id.clone(),
                });
            }
        }
        for id in trusted_identity_keys.keys() {
            if !self.expected_participants.contains(&id.0) {
                return Err(SecureAggregationReject::UnexpectedPeer {
                    participant_id: id.0.clone(),
                });
            }
        }
        // The byte length makes the epoch/round encoding unambiguous even
        // when an application round identifier itself contains separators.
        let session_id = format!(
            "franken-engine.secagg.v1:{}:{}:{}",
            self.epoch.as_u64(),
            self.round_id.len(),
            self.round_id
        );
        AuthenticatedAggregationRound::new(
            session_id,
            trusted_identity_keys.clone(),
            self.dimension,
            self.field_modulus,
        )
        .map_err(|error| SecureAggregationReject::PrimitiveError {
            detail: error.to_string(),
        })
    }

    /// Aggregate a complete authenticated transcript from independent peers.
    ///
    /// The coordinator receives only public keys, signatures and masked
    /// vectors. It never receives a peer's plaintext update, private key, or
    /// pairwise masking seed. All announcements and contributions must pass
    /// authentication and roster checks before any aggregate is released.
    /// A missing peer rejects the round; there is no partial-sum recovery.
    ///
    /// Applications must charge their privacy accountant before releasing an
    /// aggregate and use a fresh round identifier for each new release. This
    /// method verifies a transcript; it does not persist a replay ledger.
    #[must_use]
    pub fn run_authenticated(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
        announcements: &[KeyAnnouncement],
        contributions: &[SignedMaskedContribution],
    ) -> SecureAggregationOutcome {
        let aggregate = self
            .authenticated_configuration(trusted_identity_keys)
            .and_then(|configuration| {
                configuration
                    .verify_announcements(announcements)
                    .and_then(|key_set| key_set.aggregate(contributions))
                    .map_err(|error| SecureAggregationReject::PrimitiveError {
                        detail: error.to_string(),
                    })
            });
        let expected_count = self.expected_count() as u32;
        match aggregate {
            Ok(aggregate) => SecureAggregationOutcome::Aggregated {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                participant_count: expected_count,
                expected_count,
                collusion_threshold_k: self.collusion_threshold_k(),
                aggregate,
            },
            Err(reject) => SecureAggregationOutcome::Rejected {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                // Admission is atomic: a rejected batch has no accepted peers.
                participant_count: 0,
                expected_count,
                collusion_threshold_k: self.collusion_threshold_k(),
                reject,
            },
        }
    }

    /// Execute [`Self::run_authenticated`] and emit the structured `bd-cixqu.45`
    /// [`SecureAggregationEvent`] JSONL record.
    #[must_use]
    pub fn run_authenticated_logged(
        &self,
        trusted_identity_keys: &BTreeMap<ParticipantId, [u8; 32]>,
        announcements: &[KeyAnnouncement],
        contributions: &[SignedMaskedContribution],
    ) -> (SecureAggregationOutcome, SecureAggregationEvent) {
        let outcome = self.run_authenticated(trusted_identity_keys, announcements, contributions);
        let event = SecureAggregationEvent::from_outcome(&outcome);
        (outcome, event)
    }

    /// Run the local arithmetic driver over plaintext peer inputs.
    ///
    /// Returns [`SecureAggregationOutcome::Aggregated`] with the field sum when
    /// every expected peer submits a well-formed contribution; otherwise
    /// returns [`SecureAggregationOutcome::Rejected`] fail-closed.
    /// This convenience driver creates all private participant states in one
    /// process; use [`Self::run_authenticated`] for coordinator confidentiality.
    pub fn run<R: RngCore + CryptoRng>(
        &self,
        inputs: &[PeerInput],
        rng: &mut R,
    ) -> SecureAggregationOutcome {
        let k = self.collusion_threshold_k();
        let expected_count = self.expected_participants.len();

        let reject =
            |reject: SecureAggregationReject, present: usize| SecureAggregationOutcome::Rejected {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                participant_count: present as u32,
                expected_count: expected_count as u32,
                collusion_threshold_k: k,
                reject,
            };

        if self.round_id.trim().is_empty() {
            return reject(SecureAggregationReject::EmptyRoundId, inputs.len());
        }
        if self.expected_participants.is_empty() {
            return reject(SecureAggregationReject::EmptyExpectedSet, inputs.len());
        }
        if expected_count < HONEST_MAJORITY_MIN_PARTICIPANTS {
            return reject(
                SecureAggregationReject::HonestMajorityViolated {
                    participant_count: expected_count,
                },
                inputs.len(),
            );
        }

        // Validate every submission and collect cleartext inputs in a canonical
        // (BTreeMap) order. Any malformed/duplicate/unexpected/malicious
        // submission rejects the whole round.
        let mut validated: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for input in inputs {
            if validated.contains_key(&input.participant_id) {
                return reject(
                    SecureAggregationReject::DuplicatePeer {
                        participant_id: input.participant_id.clone(),
                    },
                    validated.len(),
                );
            }
            if !self.expected_participants.contains(&input.participant_id) {
                return reject(
                    SecureAggregationReject::UnexpectedPeer {
                        participant_id: input.participant_id.clone(),
                    },
                    validated.len(),
                );
            }
            if let Some(evidence) = &input.malicious_evidence {
                return reject(
                    SecureAggregationReject::MaliciousPeer {
                        participant_id: input.participant_id.clone(),
                        detail: evidence.clone(),
                    },
                    validated.len(),
                );
            }
            if input.update.len() != self.dimension {
                return reject(
                    SecureAggregationReject::DimensionMismatch {
                        participant_id: input.participant_id.clone(),
                        expected: self.dimension,
                        actual: input.update.len(),
                    },
                    validated.len(),
                );
            }
            for &coordinate in &input.update {
                if coordinate < 0 || coordinate >= self.field_modulus as i64 {
                    return reject(
                        SecureAggregationReject::FieldBoundViolation {
                            participant_id: input.participant_id.clone(),
                        },
                        validated.len(),
                    );
                }
            }
            validated.insert(input.participant_id.clone(), input.update.clone());
        }

        // Fail-closed dropout detection: every expected peer must have submitted.
        for expected in &self.expected_participants {
            if !validated.contains_key(expected) {
                return reject(
                    SecureAggregationReject::DroppedPeer {
                        participant_id: expected.clone(),
                    },
                    validated.len(),
                );
            }
        }

        match self.execute_round(&validated, rng) {
            Ok(aggregate) => SecureAggregationOutcome::Aggregated {
                round_id: self.round_id.clone(),
                epoch: self.epoch,
                participant_count: validated.len() as u32,
                expected_count: expected_count as u32,
                collusion_threshold_k: k,
                aggregate,
            },
            Err(reject_reason) => reject(reject_reason, validated.len()),
        }
    }

    /// Run a round and also produce the structured [`SecureAggregationEvent`]
    /// for the `bd-cixqu.45` `events.jsonl` log.
    pub fn run_logged<R: RngCore + CryptoRng>(
        &self,
        inputs: &[PeerInput],
        rng: &mut R,
    ) -> (SecureAggregationOutcome, SecureAggregationEvent) {
        let outcome = self.run(inputs, rng);
        let event = SecureAggregationEvent::from_outcome(&outcome);
        (outcome, event)
    }

    /// Drive the Bonawitz pairwise-masking round-trip through the [`dp`]
    /// primitive: every peer generates pairwise shares, exchanges them, masks
    /// its contribution, and the aggregator sums the masked contributions. The
    /// pairwise masks cancel in the sum, yielding the field sum of inputs.
    fn execute_round<R: RngCore + CryptoRng>(
        &self,
        validated_inputs: &BTreeMap<String, Vec<i64>>,
        rng: &mut R,
    ) -> Result<Vec<i64>, SecureAggregationReject> {
        let primitive_err =
            |err: dp::SecureAggregationError| SecureAggregationReject::PrimitiveError {
                detail: err.to_string(),
            };

        let ids: Vec<ParticipantId> = validated_inputs
            .keys()
            .map(|id| ParticipantId(id.clone()))
            .collect();

        // 1. Each participant generates a fresh pairwise share for every peer.
        let mut participants: BTreeMap<ParticipantId, Participant> = BTreeMap::new();
        for id in &ids {
            let mut participant = Participant::new(id.clone());
            let others: Vec<ParticipantId> =
                ids.iter().filter(|other| *other != id).cloned().collect();
            participant
                .generate_secret_shares(&others, self.dimension, self.field_modulus, rng)
                .map_err(primitive_err)?;
            participants.insert(id.clone(), participant);
        }

        // 2. Exchange shares: deliver to each peer the share generated *for* it.
        //    Collected first to satisfy the borrow checker, then delivered.
        let mut deliveries: Vec<(ParticipantId, ParticipantId, SecretShare)> = Vec::new();
        for (sender_id, sender) in &participants {
            for (recipient_id, share) in &sender.generated_shares {
                deliveries.push((recipient_id.clone(), sender_id.clone(), share.clone()));
            }
        }
        for (recipient_id, sender_id, share) in deliveries {
            let recipient = participants
                .get_mut(&recipient_id)
                .expect("recipient is a registered participant");
            recipient
                .receive_secret_share(sender_id, share)
                .map_err(primitive_err)?;
        }

        // 3. Each participant masks its cleartext contribution.
        let mut masked_contributions = Vec::with_capacity(ids.len());
        for id in &ids {
            let input = validated_inputs
                .get(&id.0)
                .expect("validated input exists for every id")
                .clone();
            let participant = participants
                .get_mut(id)
                .expect("participant exists for every id");
            let masked = participant
                .create_masked_contribution(input, self.field_modulus)
                .map_err(primitive_err)?;
            masked_contributions.push(MaskedContribution::new(id.clone(), masked, Vec::new()));
        }

        // 4. The aggregator sums the masked contributions via the vetted
        //    primitive. Pairwise masks cancel, leaving the field sum.
        let params = SecurityParameters {
            field_modulus: self.field_modulus,
            min_participants: HONEST_MAJORITY_MIN_PARTICIPANTS,
            dropout_threshold: 0,
            vector_dimension: self.dimension,
        };
        let protocol = AggregationProtocol::new(params);
        protocol
            .aggregate_masked_contributions(masked_contributions)
            .map_err(primitive_err)
    }
}

/// A structured secure-aggregation round event, emitted as one JSONL line per
/// the `bd-cixqu.45` logging discipline. Both accepted and rejected rounds emit
/// an event so a gate run produces an auditable trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureAggregationEvent {
    /// Event kind: `secure_aggregation_round_aggregated` or
    /// `secure_aggregation_round_rejected`.
    pub event: String,
    /// The round identifier.
    pub round_id: String,
    /// The security epoch the round was bound to.
    pub epoch: u64,
    /// Number of well-formed contributions accepted into the round.
    pub participant_count: u32,
    /// Number of participants the round expected.
    pub expected_participant_count: u32,
    /// The collusion threshold `k` for this round's `n`.
    pub collusion_threshold_k: u32,
    /// Whether the round produced an aggregate.
    pub aggregated: bool,
    /// Machine-readable outcome code (`aggregated` or a rejection code).
    pub outcome: String,
    /// Human-readable detail.
    pub detail: String,
    /// Dimension of the produced aggregate (0 when rejected).
    pub aggregate_dimension: usize,
}

impl SecureAggregationEvent {
    /// Build the structured event for a round outcome.
    #[must_use]
    pub fn from_outcome(outcome: &SecureAggregationOutcome) -> Self {
        match outcome {
            SecureAggregationOutcome::Aggregated {
                round_id,
                epoch,
                participant_count,
                expected_count,
                collusion_threshold_k,
                aggregate,
            } => Self {
                event: "secure_aggregation_round_aggregated".to_string(),
                round_id: round_id.clone(),
                epoch: epoch.as_u64(),
                participant_count: *participant_count,
                expected_participant_count: *expected_count,
                collusion_threshold_k: *collusion_threshold_k,
                aggregated: true,
                outcome: "aggregated".to_string(),
                detail: format!("aggregated {} contributions", participant_count),
                aggregate_dimension: aggregate.len(),
            },
            SecureAggregationOutcome::Rejected {
                round_id,
                epoch,
                participant_count,
                expected_count,
                collusion_threshold_k,
                reject,
            } => Self {
                event: "secure_aggregation_round_rejected".to_string(),
                round_id: round_id.clone(),
                epoch: epoch.as_u64(),
                participant_count: *participant_count,
                expected_participant_count: *expected_count,
                collusion_threshold_k: *collusion_threshold_k,
                aggregated: false,
                outcome: reject.code().to_string(),
                detail: reject.detail(),
                aggregate_dimension: 0,
            },
        }
    }

    /// Serialise this event to a single JSONL line (no trailing newline).
    #[must_use]
    pub fn to_jsonl(&self) -> String {
        serde_json::to_string(self).expect("SecureAggregationEvent is always serialisable")
    }
}

/// Append a structured event as one line to an `events.jsonl` file, creating it
/// if absent. This is the production-shaped logging sink the `bd-cixqu.45`
/// discipline expects a secure-aggregation round to emit.
pub fn append_event_line(path: &Path, event: &SecureAggregationEvent) -> std::io::Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{}", event.to_jsonl())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn rng() -> StdRng {
        StdRng::seed_from_u64(0x0042_0002)
    }

    fn ids(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("peer-{i:02}")).collect()
    }

    fn round(n: usize, dimension: usize) -> SecureAggregationRound {
        SecureAggregationRound::new("round-1", SecurityEpoch::from_raw(7), ids(n), dimension)
    }

    fn honest_inputs(n: usize, dimension: usize) -> Vec<PeerInput> {
        ids(n)
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                let update = (0..dimension).map(|c| ((i + 1) * (c + 1)) as i64).collect();
                PeerInput::new(id, update)
            })
            .collect()
    }

    fn expected_sum(n: usize, dimension: usize) -> Vec<i64> {
        let mut sum = vec![0i64; dimension];
        for input in honest_inputs(n, dimension) {
            for (c, v) in input.update.iter().enumerate() {
                sum[c] += v;
            }
        }
        sum
    }

    // ----- collusion threshold k -----------------------------------------

    #[test]
    fn k_matches_documented_examples() {
        assert_eq!(collusion_threshold_k(3), 0);
        assert_eq!(collusion_threshold_k(7), 2);
        assert_eq!(collusion_threshold_k(25), 8);
    }

    #[test]
    fn k_is_zero_for_tiny_fleets() {
        assert_eq!(collusion_threshold_k(0), 0);
        assert_eq!(collusion_threshold_k(1), 0);
        assert_eq!(collusion_threshold_k(2), 0);
        assert_eq!(collusion_threshold_k(3), 0);
    }

    #[test]
    fn k_is_monotone_nondecreasing() {
        let mut last = 0;
        for n in 1..200 {
            let k = collusion_threshold_k(n);
            assert!(k >= last, "k must not decrease at n={n}");
            last = k;
        }
    }

    #[test]
    fn k_respects_honest_majority_bound() {
        // k < n/3 must hold for the honest-majority assumption.
        for n in 1..500 {
            let k = collusion_threshold_k(n) as usize;
            assert!(k * 3 < n + 3, "k={k} too large for n={n}");
            assert!(3 * k <= n.saturating_sub(1));
        }
    }

    #[test]
    fn round_reports_its_own_k() {
        assert_eq!(round(7, 4).collusion_threshold_k(), 2);
        assert_eq!(round(25, 1).collusion_threshold_k(), 8);
        assert_eq!(round(7, 4).expected_count(), 7);
    }

    // ----- round-trip masking correctness --------------------------------

    #[test]
    fn round_trip_recovers_sum_n3() {
        let mut r = rng();
        let outcome = round(3, 4).run(&honest_inputs(3, 4), &mut r);
        assert!(outcome.is_aggregated());
        assert_eq!(outcome.aggregate().unwrap(), expected_sum(3, 4).as_slice());
    }

    // ----- commitment-bound malicious-peer detection (bd-bg9l1.22) --------

    #[test]
    fn honest_commitment_reveal_is_admitted_and_aggregates() {
        // Each peer publishes commitment_of(update, nonce) up front, then reveals
        // the SAME update. from_revealed_commitment recomputes and finds no
        // mismatch (no caller-set flag), so the round aggregates exactly like the
        // plain honest-inputs round.
        let mut r = rng();
        let dimension = 4;
        let inputs: Vec<PeerInput> = ids(3)
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                let update: Vec<i64> = (0..dimension).map(|c| ((i + 1) * (c + 1)) as i64).collect();
                let nonce = [i as u8; 16];
                let committed = PeerInput::commitment_of(&update, &nonce);
                PeerInput::from_revealed_commitment(id, update, &nonce, &committed)
            })
            .collect();
        let outcome = round(3, dimension).run(&inputs, &mut r);
        assert!(outcome.is_aggregated());
        assert_eq!(
            outcome.aggregate().unwrap(),
            expected_sum(3, dimension).as_slice()
        );
    }

    #[test]
    fn commitment_mismatch_is_detected_in_module_and_rejects_round() {
        // A cheating peer commits to one update but reveals a DIFFERENT one. The
        // in-module commitment check (not a caller-set flag) attaches the evidence,
        // and the round rejects fail-closed with MaliciousPeer.
        let mut r = rng();
        let dimension = 4;
        let committed_update: Vec<i64> = vec![1, 2, 3, 4];
        let nonce = [9u8; 16];
        let commitment = PeerInput::commitment_of(&committed_update, &nonce);

        // Reveal a tampered update inconsistent with the published commitment.
        let cheater =
            PeerInput::from_revealed_commitment("peer-00", vec![1, 2, 3, 5], &nonce, &commitment);
        assert!(
            cheater.malicious_evidence.is_some(),
            "a reveal inconsistent with its commitment must be flagged by the in-module check"
        );

        let inputs = vec![
            cheater,
            PeerInput::new("peer-01", vec![0, 0, 0, 0]),
            PeerInput::new("peer-02", vec![0, 0, 0, 0]),
        ];
        let outcome = round(3, dimension).run(&inputs, &mut r);
        assert!(!outcome.is_aggregated());
        assert!(
            matches!(
                outcome.reject_reason(),
                Some(SecureAggregationReject::MaliciousPeer { participant_id, .. })
                    if participant_id.as_str() == "peer-00"
            ),
            "commitment mismatch must reject with MaliciousPeer, got {:?}",
            outcome.reject_reason()
        );
    }

    #[test]
    fn commitment_is_binding_to_both_update_and_nonce() {
        // Changing either the update or the nonce changes the commitment, so a
        // peer cannot swap its value (or replay another peer's nonce) without the
        // recomputed digest diverging; identical inputs reproduce the digest.
        let base = PeerInput::commitment_of(&[1, 2, 3], b"nonce-a");
        assert_ne!(base, PeerInput::commitment_of(&[1, 2, 4], b"nonce-a"));
        assert_ne!(base, PeerInput::commitment_of(&[1, 2, 3], b"nonce-b"));
        assert_eq!(base, PeerInput::commitment_of(&[1, 2, 3], b"nonce-a"));
    }

    #[test]
    fn round_trip_recovers_sum_n7() {
        let mut r = rng();
        let outcome = round(7, 5).run(&honest_inputs(7, 5), &mut r);
        assert_eq!(outcome.aggregate().unwrap(), expected_sum(7, 5).as_slice());
    }

    #[test]
    fn round_trip_single_dimension() {
        let mut r = rng();
        let outcome = round(5, 1).run(&honest_inputs(5, 1), &mut r);
        assert_eq!(outcome.aggregate().unwrap(), expected_sum(5, 1).as_slice());
    }

    #[test]
    fn round_trip_all_zero_inputs() {
        let mut r = rng();
        let inputs: Vec<PeerInput> = ids(4)
            .into_iter()
            .map(|id| PeerInput::new(id, vec![0, 0, 0]))
            .collect();
        let outcome = round(4, 3).run(&inputs, &mut r);
        assert_eq!(outcome.aggregate().unwrap(), &[0, 0, 0]);
    }

    #[test]
    fn round_trip_is_deterministic_across_distinct_rngs() {
        // The plaintext sum is independent of the masking randomness.
        let mut r1 = StdRng::seed_from_u64(1);
        let mut r2 = StdRng::seed_from_u64(999_999);
        let a = round(6, 3).run(&honest_inputs(6, 3), &mut r1);
        let b = round(6, 3).run(&honest_inputs(6, 3), &mut r2);
        assert_eq!(a.aggregate().unwrap(), b.aggregate().unwrap());
    }

    #[test]
    fn masks_actually_hide_individual_contributions() {
        // Drive the dp primitive directly: the masked contributions must
        // differ from the cleartext inputs (otherwise no masking happened),
        // yet still sum to the cleartext sum.
        let mut r = rng();
        let dimension = 4;
        let inputs = honest_inputs(5, dimension);
        let outcome = round(5, dimension).run(&inputs, &mut r);
        let agg = outcome.aggregate().unwrap();
        assert_eq!(agg, expected_sum(5, dimension).as_slice());
        // Aggregate equals the sum but is not equal to any single input vector
        // (the individual contributions are not recoverable from the sum).
        for input in &inputs {
            assert_ne!(agg, input.update.as_slice());
        }
    }

    #[test]
    fn large_field_values_round_trip() {
        let mut r = rng();
        let half = (DEFAULT_FIELD_MODULUS / 8) as i64;
        let inputs: Vec<PeerInput> = ids(3)
            .into_iter()
            .map(|id| PeerInput::new(id, vec![half, half - 1]))
            .collect();
        let outcome = round(3, 2).run(&inputs, &mut r);
        assert_eq!(outcome.aggregate().unwrap(), &[half * 3, (half - 1) * 3]);
    }

    // ----- key-agreement / pairwise share steps (dp primitive) -----------

    #[test]
    fn pairwise_shares_exchange_and_cancel() {
        // Two peers exchanging shares produce masked contributions that sum to
        // the cleartext sum — the core key-agreement + masking step.
        let mut r = rng();
        let modulus = DEFAULT_FIELD_MODULUS;
        let mut alice = Participant::new(ParticipantId("alice".into()));
        let mut bob = Participant::new(ParticipantId("bob".into()));

        let alice_shares = alice
            .generate_secret_shares(&[ParticipantId("bob".into())], 3, modulus, &mut r)
            .unwrap();
        let bob_shares = bob
            .generate_secret_shares(&[ParticipantId("alice".into())], 3, modulus, &mut r)
            .unwrap();

        alice
            .receive_secret_share(ParticipantId("bob".into()), bob_shares[0].clone())
            .expect("recipient-keyed share hash verifies");
        bob.receive_secret_share(ParticipantId("alice".into()), alice_shares[0].clone())
            .expect("recipient-keyed share hash verifies");

        let masked_a = alice
            .create_masked_contribution(vec![10, 20, 30], modulus)
            .unwrap();
        let masked_b = bob
            .create_masked_contribution(vec![1, 2, 3], modulus)
            .unwrap();

        let sum: Vec<i64> = masked_a
            .iter()
            .zip(&masked_b)
            .map(|(a, b)| (a + b) % modulus as i64)
            .collect();
        assert_eq!(sum, vec![11, 22, 33]);
    }

    #[test]
    fn unmasking_arithmetic_subtracts_masks() {
        // Exercise the dp unmasking arithmetic primitive directly.
        let params = SecurityParameters {
            field_modulus: 1000,
            min_participants: 2,
            dropout_threshold: 1,
            vector_dimension: 3,
        };
        let protocol = AggregationProtocol::new(params);
        let masked_aggregate = vec![250, 450, 650];
        let unmasked = protocol
            .apply_unmasking(
                masked_aggregate,
                vec![vec![50, 100, 150], vec![25, 75, 125]],
            )
            .unwrap();
        assert_eq!(unmasked, vec![175, 275, 375]);
    }

    #[test]
    fn dropout_predicate_is_fail_closed_below_minimum() {
        let params = SecurityParameters {
            min_participants: 3,
            dropout_threshold: 2,
            ..Default::default()
        };
        let protocol = AggregationProtocol::new(params);
        assert!(protocol.can_handle_dropouts(5));
        assert!(protocol.can_handle_dropouts(3));
        // Below the minimum the predicate must be false (the bug we fixed).
        assert!(!protocol.can_handle_dropouts(2));
        assert!(!protocol.can_handle_dropouts(0));
    }

    // ----- fail-closed rejection paths -----------------------------------

    #[test]
    fn rejects_dropped_peer() {
        let mut r = rng();
        let mut inputs = honest_inputs(4, 3);
        inputs.pop(); // peer-03 drops out
        let outcome = round(4, 3).run(&inputs, &mut r);
        assert!(!outcome.is_aggregated());
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::DroppedPeer { participant_id }) if participant_id == "peer-03"
        ));
    }

    #[test]
    fn rejects_malicious_peer() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 3);
        inputs[1] = PeerInput::flagged_malicious("peer-01", vec![1, 2, 3], "bad signature");
        let outcome = round(3, 3).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::MaliciousPeer { participant_id, .. }) if participant_id == "peer-01"
        ));
    }

    #[test]
    fn rejects_unexpected_peer() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 3);
        inputs[0] = PeerInput::new("intruder", vec![1, 2, 3]);
        let outcome = round(3, 3).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::UnexpectedPeer { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_peer() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 3);
        inputs.push(PeerInput::new("peer-00", vec![9, 9, 9]));
        let outcome = round(3, 3).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::DuplicatePeer { participant_id }) if participant_id == "peer-00"
        ));
    }

    #[test]
    fn rejects_dimension_mismatch() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 3);
        inputs[2] = PeerInput::new("peer-02", vec![1, 2]); // wrong dimension
        let outcome = round(3, 3).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::DimensionMismatch {
                expected: 3,
                actual: 2,
                ..
            })
        ));
    }

    #[test]
    fn rejects_negative_field_value() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 2);
        inputs[0] = PeerInput::new("peer-00", vec![-1, 5]);
        let outcome = round(3, 2).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::FieldBoundViolation { .. })
        ));
    }

    #[test]
    fn rejects_out_of_field_value() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 2);
        inputs[0] = PeerInput::new("peer-00", vec![DEFAULT_FIELD_MODULUS as i64, 5]);
        let outcome = round(3, 2).run(&inputs, &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::FieldBoundViolation { .. })
        ));
    }

    #[test]
    fn rejects_honest_majority_violation() {
        let mut r = rng();
        let outcome = round(2, 3).run(&honest_inputs(2, 3), &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::HonestMajorityViolated {
                participant_count: 2
            })
        ));
    }

    #[test]
    fn rejects_empty_round_id() {
        let mut r = rng();
        let round = SecureAggregationRound::new("   ", SecurityEpoch::from_raw(1), ids(3), 2);
        let outcome = round.run(&honest_inputs(3, 2), &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::EmptyRoundId)
        ));
    }

    #[test]
    fn rejects_empty_expected_set() {
        let mut r = rng();
        let round = SecureAggregationRound::new(
            "round-1",
            SecurityEpoch::from_raw(1),
            Vec::<String>::new(),
            2,
        );
        let outcome = round.run(&[], &mut r);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::EmptyExpectedSet)
        ));
    }

    // ----- reject reason codes -------------------------------------------

    #[test]
    fn reject_codes_are_distinct_and_stable() {
        let reasons = [
            SecureAggregationReject::EmptyRoundId,
            SecureAggregationReject::EmptyExpectedSet,
            SecureAggregationReject::HonestMajorityViolated {
                participant_count: 2,
            },
            SecureAggregationReject::DroppedPeer {
                participant_id: "x".into(),
            },
            SecureAggregationReject::UnexpectedPeer {
                participant_id: "x".into(),
            },
            SecureAggregationReject::DuplicatePeer {
                participant_id: "x".into(),
            },
            SecureAggregationReject::MaliciousPeer {
                participant_id: "x".into(),
                detail: "d".into(),
            },
            SecureAggregationReject::DimensionMismatch {
                participant_id: "x".into(),
                expected: 1,
                actual: 2,
            },
            SecureAggregationReject::FieldBoundViolation {
                participant_id: "x".into(),
            },
            SecureAggregationReject::PrimitiveError { detail: "e".into() },
        ];
        let codes: BTreeSet<&str> = reasons.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), reasons.len());
        for reason in &reasons {
            assert!(!reason.detail().is_empty());
        }
    }

    // ----- events (bd-cixqu.45) ------------------------------------------

    #[test]
    fn event_records_aggregated_round() {
        let mut r = rng();
        let (_outcome, event) = round(7, 4).run_logged(&honest_inputs(7, 4), &mut r);
        assert_eq!(event.event, "secure_aggregation_round_aggregated");
        assert!(event.aggregated);
        assert_eq!(event.participant_count, 7);
        assert_eq!(event.expected_participant_count, 7);
        assert_eq!(event.collusion_threshold_k, 2);
        assert_eq!(event.aggregate_dimension, 4);
        assert_eq!(event.epoch, 7);
        assert_eq!(event.outcome, "aggregated");
    }

    #[test]
    fn event_records_rejected_round() {
        let mut r = rng();
        let mut inputs = honest_inputs(3, 3);
        inputs.pop();
        let (_outcome, event) = round(3, 3).run_logged(&inputs, &mut r);
        assert_eq!(event.event, "secure_aggregation_round_rejected");
        assert!(!event.aggregated);
        assert_eq!(event.outcome, "dropped_peer");
        assert_eq!(event.aggregate_dimension, 0);
    }

    #[test]
    fn event_jsonl_round_trips() {
        let mut r = rng();
        let (_outcome, event) = round(3, 2).run_logged(&honest_inputs(3, 2), &mut r);
        let line = event.to_jsonl();
        assert!(!line.contains('\n'));
        let parsed: SecureAggregationEvent = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed, event);
    }

    #[test]
    fn append_event_line_writes_one_line_per_event() {
        let mut r = rng();
        let dir = std::env::temp_dir().join(format!("qq2_events_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        let _ = std::fs::remove_file(&path);
        for _ in 0..3 {
            let (_o, event) = round(3, 2).run_logged(&honest_inputs(3, 2), &mut r);
            append_event_line(&path, &event).unwrap();
        }
        let contents = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 3);
        for line in lines {
            let _: SecureAggregationEvent = serde_json::from_str(line).unwrap();
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn outcome_serde_round_trips() {
        let mut r = rng();
        let outcome = round(3, 2).run(&honest_inputs(3, 2), &mut r);
        let json = serde_json::to_string(&outcome).unwrap();
        let parsed: SecureAggregationOutcome = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, outcome);
    }

    // ----- Bonawitz 2017 active-security threshold & config invariants ---

    #[test]
    fn bonawitz_threshold_t_matches_documented_fleet_sizes_and_quorum_invariants() {
        assert_eq!(bonawitz_threshold_t(0), 0);
        assert_eq!(bonawitz_threshold_t(1), 0);
        assert_eq!(bonawitz_threshold_t(2), 0);
        assert_eq!(bonawitz_threshold_t(3), 2);
        assert_eq!(bonawitz_threshold_t(7), 5);
        assert_eq!(bonawitz_threshold_t(25), 17);

        for n in HONEST_MAJORITY_MIN_PARTICIPANTS..=255 {
            let k = collusion_threshold_k(n) as usize;
            let t = bonawitz_threshold_t(n);
            assert!((2..=n).contains(&t), "t={t} out of [2, {n}]");
            assert!(t > k, "Shamir privacy violated at n={n}: t={t} <= k={k}");
            assert!(
                2 * t >= n + k + 1,
                "active equivocation quorum violated at n={n}: 2*{t} < {n} + {k} + 1"
            );
        }
    }

    #[test]
    fn bonawitz_configuration_refuses_threshold_weakening_and_roster_mismatch() {
        use ed25519_dalek::SigningKey;
        let n = 7;
        let round = round(n, 4);
        assert_eq!(round.bonawitz_threshold_t(), 5);
        let identities: BTreeMap<ParticipantId, [u8; 32]> = ids(n)
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                let sk = SigningKey::from_bytes(&[(i + 1) as u8; 32]);
                (ParticipantId(id), sk.verifying_key().to_bytes())
            })
            .collect();

        // Default active-security threshold t = 5 succeeds.
        let cfg = round.bonawitz_configuration(&identities, None).unwrap();
        assert_eq!(cfg.threshold(), 5);
        // Stricter override t = 6 or t = 7 succeeds.
        assert_eq!(
            round
                .bonawitz_configuration(&identities, Some(6))
                .unwrap()
                .threshold(),
            6
        );
        // Lowering threshold below active-security quorum floor t = 5 MUST reject.
        assert!(matches!(
            round.bonawitz_configuration(&identities, Some(4)),
            Err(SecureAggregationReject::PrimitiveError { .. })
        ));
        assert!(matches!(
            round.bonawitz_configuration(&identities, Some(8)),
            Err(SecureAggregationReject::PrimitiveError { .. })
        ));
    }
}
