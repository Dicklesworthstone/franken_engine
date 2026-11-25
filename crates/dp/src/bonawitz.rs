#![forbid(unsafe_code)]

//! Complete Bonawitz et al. (2017) Double-Masking Secure Aggregation Protocol
//! with Authenticated Key Agreement, Threshold Shamir Dropout Recovery, and
//! Active Consistency Check.
//!
//! Implements the 5-round active-security protocol (Bonawitz et al., CCS 2017,
//! Section 4 / Figure 1):
//! - **Round 0 (Advertise Keys)**: Each participant generates fresh X25519
//!   masking keys `(s_u^PK, s_u^SK)` and peer-channel keys `(c_u^PK, c_u^SK)`
//!   and signs them with its trusted Ed25519 identity key.
//! - **Round 1 (Share Keys)**: Each participant samples a fresh 32-byte
//!   self-mask seed `b_u`, secret-shares BOTH `b_u` and `s_u^SK` using
//!   `t`-of-`|U_1|` Shamir secret sharing over GF(256), and sends each peer
//!   its share encrypted and MAC-authenticated under the pairwise X25519
//!   channel key derived via HKDF-SHA256.
//! - **Round 2 (Masked Input Collection)**: Each surviving participant `u in U_2`
//!   masks its private vector `x_u` with BOTH its self-mask `PRG(b_u)` AND
//!   pairwise masks `+/- PRG(s_{u,v})` for all `v in U_2 \ {u}`, signs the
//!   masked vector bound to `U_1` and `U_2`, and immediately zeroizes `b_u`,
//!   `s_u^SK`, and `c_u^SK`.
//! - **Round 3 (Consistency Check)**: The coordinator publishes the surviving
//!   contributor set `U_3 <= U_2` (`|U_3| >= t`). Each participant in `U_3`
//!   locks and signs `U_3` exactly once, preventing split-view equivocation.
//! - **Round 4 (Unmasking)**: ONLY after verifying at least `t` distinct valid
//!   signatures on the exact same `U_3`, each participant releases:
//!   - its Shamir share of `b_v` for every **surviving** `v in U_3` (NEVER
//!     `s_v^SK`), and
//!   - its Shamir share of `s_w^SK` for every **dropped** `w in U_2 \ U_3`
//!     (NEVER `b_w`).
//! - **Finalize**: From `>= t` unmasking packages, the coordinator reconstructs
//!   `b_v` for `v in U_3` and `s_w^SK` for `w in U_2 \ U_3` (verifying every
//!   reconstructed `s_w^SK` derives `mask_pk_w` and every extra Shamir share
//!   lies on the degree-`(t-1)` polynomial), strips self-masks and orphaned
//!   dropout pairwise masks, and recovers the exact sum `sum_{v in U_3} x_v mod R`.
//!
//! Security properties:
//! - Coordinator never receives any active participant's plaintext vector,
//!   masking secret `s_v^SK`, or survivor-to-survivor pairwise mask seed.
//! - Up to `n - t` dropouts are tolerated across ANY combination of rounds
//!   (Round 0, Round 1, Round 2, and Round 4).
//! - Any collusion of the coordinator with `< t` peers learns zero bits of
//!   honest active participants' inputs beyond their aggregate sum.
//! - Secret-bearing participant states are non-clonable, non-serializable,
//!   one-shot across round transitions, and zeroize key material on drop.

pub mod shamir;

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

use crate::participant::ParticipantId;
use crate::{Result, SecureAggregationError};
use shamir::{ShamirShare, reconstruct_secret, split_secret};

const SHARE_PAYLOAD_BYTES: usize = 64;

/// Trusted public configuration for one Bonawitz 2017 threshold aggregation round.
///
/// Intentionally NOT `Deserialize`: untrusted wire data must never forge a
/// trusted identity roster or lower the privacy threshold.
#[derive(Debug, Clone)]
pub struct BonawitzRoundConfig {
    session_id: String,
    identities: BTreeMap<ParticipantId, VerifyingKey>,
    threshold: usize,
    dimension: usize,
    field_modulus: u64,
    binding: [u8; 32],
}

impl BonawitzRoundConfig {
    /// Construct and validate a trusted Bonawitz round configuration.
    ///
    /// Requires `3 <= identities.len() <= 255`, `2 <= threshold <= identities.len()`,
    /// `dimension >= 1`, `2 <= field_modulus <= i64::MAX`, and distinct non-weak
    /// Ed25519 verifying keys.
    pub fn new(
        session_id: String,
        identities: BTreeMap<ParticipantId, [u8; 32]>,
        threshold: usize,
        dimension: usize,
        field_modulus: u64,
    ) -> Result<Self> {
        if session_id.trim().is_empty() {
            return Err(protocol_error("Session identifier must not be empty"));
        }
        if identities.len() < 3 {
            return Err(SecureAggregationError::InsufficientParticipants);
        }
        if identities.len() > 255 {
            return Err(SecureAggregationError::TooManyParticipants);
        }
        if threshold < 2 || threshold > identities.len() {
            return Err(protocol_error(
                "Bonawitz threshold must satisfy 2 <= threshold <= participant_count",
            ));
        }
        if dimension == 0 {
            return Err(SecureAggregationError::InvalidDimension);
        }
        if !(2..=i64::MAX as u64).contains(&field_modulus) {
            return Err(protocol_error("Field modulus must be in 2..=i64::MAX"));
        }

        let mut keys = BTreeMap::new();
        let mut distinct_keys = BTreeSet::new();
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round-config.v1\0");
        hash_bytes(&mut digest, session_id.as_bytes());
        digest.update((threshold as u64).to_le_bytes());
        digest.update((dimension as u64).to_le_bytes());
        digest.update(field_modulus.to_le_bytes());
        digest.update((identities.len() as u64).to_le_bytes());

        for (id, bytes) in identities {
            if id.as_str().trim().is_empty() || !distinct_keys.insert(bytes) {
                return Err(protocol_error(
                    "Roster identities and signing keys must be distinct",
                ));
            }
            let key = VerifyingKey::from_bytes(&bytes)
                .map_err(|_| crypto_error("Invalid Ed25519 identity verification key"))?;
            if key.is_weak() {
                return Err(crypto_error("Weak Ed25519 identity verification key"));
            }
            hash_bytes(&mut digest, id.as_str().as_bytes());
            digest.update(bytes);
            keys.insert(id, key);
        }

        Ok(Self {
            session_id,
            identities: keys,
            threshold,
            dimension,
            field_modulus,
            binding: digest.finalize().into(),
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn dimension(&self) -> usize {
        self.dimension
    }

    pub fn field_modulus(&self) -> u64 {
        self.field_modulus
    }

    pub fn binding(&self) -> [u8; 32] {
        self.binding
    }

    pub fn roster_len(&self) -> usize {
        self.identities.len()
    }

    fn verify_roster_member(&self, id: &ParticipantId) -> Result<&VerifyingKey> {
        self.identities
            .get(id)
            .ok_or(SecureAggregationError::ParticipantNotFound)
    }
}

/// Round 0 public signed key advertisement sent from participant to coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzKeyAnnouncement {
    pub participant_id: ParticipantId,
    pub round_binding: [u8; 32],
    /// Public X25519 key for pairwise masking (`s_u^PK`).
    pub mask_pk: [u8; 32],
    /// Public X25519 key for encrypted peer share exchange (`c_u^PK`).
    pub channel_pk: [u8; 32],
    /// Ed25519 signature over `(round_binding, participant_id, mask_pk, channel_pk)`.
    pub signature: Vec<u8>,
}

impl BonawitzKeyAnnouncement {
    fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round0-announcement.v1\0");
        digest.update(self.round_binding);
        hash_bytes(&mut digest, self.participant_id.as_str().as_bytes());
        digest.update(self.mask_pk);
        digest.update(self.channel_pk);
        digest.finalize().into()
    }
}

/// Verified Round 0 -> Round 1 public roster `U_1` broadcast by the coordinator.
///
/// Serializable wire artifact: every participant independently re-verifies all
/// Ed25519 signatures and transcript binding against its own trusted
/// [`BonawitzRoundConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round1Roster {
    pub round_binding: [u8; 32],
    pub announcements: BTreeMap<ParticipantId, BonawitzKeyAnnouncement>,
    pub u1_binding: [u8; 32],
}

impl Round1Roster {
    /// Independently verify every announcement against trusted `config` and
    /// recompute `u1_binding` from scratch.
    pub fn verify(&self, config: &BonawitzRoundConfig) -> Result<()> {
        if self.round_binding != config.binding {
            return Err(protocol_error("Round1Roster belongs to a different round"));
        }
        if self.announcements.len() < config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.u1-roster.v1\0");
        digest.update(config.binding);
        digest.update((self.announcements.len() as u64).to_le_bytes());

        for (map_id, ann) in &self.announcements {
            if map_id != &ann.participant_id {
                return Err(protocol_error("Round1Roster key/participant mismatch"));
            }
            if ann.round_binding != config.binding {
                return Err(protocol_error("Announcement round binding mismatch"));
            }
            let key = config.verify_roster_member(map_id)?;
            verify_signature(key, &ann.digest(), &ann.signature)?;
            digest.update(ann.digest());
        }

        let expected: [u8; 32] = digest.finalize().into();
        if !ct_eq_32(&expected, &self.u1_binding) {
            return Err(protocol_error("Round1Roster transcript binding mismatch"));
        }
        Ok(())
    }

    /// Canonical GF(256) Shamir evaluation point (`1..=|U_1|`) for `id in U_1`.
    fn share_index(&self, id: &ParticipantId) -> Result<u8> {
        self.announcements
            .keys()
            .position(|candidate| candidate == id)
            .map(|pos| (pos + 1) as u8)
            .ok_or(SecureAggregationError::ParticipantNotFound)
    }
}

/// Encrypted and MAC-authenticated Shamir share envelope for one recipient peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedPeerShare {
    /// Shamir evaluation point `x` assigned to the recipient in `U_1`.
    pub share_x: u8,
    /// 64-byte encrypted payload: `self_mask_share[32] || mask_key_share[32]`.
    pub ciphertext: Vec<u8>,
    /// 32-byte HMAC-SHA256 authentication tag over AAD + ciphertext.
    pub mac_tag: [u8; 32],
}

/// Round 1 signed package of encrypted shares sent by one participant `u in U_1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzSharePackage {
    pub participant_id: ParticipantId,
    pub u1_binding: [u8; 32],
    /// Encrypted shares addressed to every other peer `v in U_1 \ {u}`.
    pub encrypted_shares: BTreeMap<ParticipantId, EncryptedPeerShare>,
    /// Ed25519 signature over `(u1_binding, participant_id, encrypted_shares)`.
    pub signature: Vec<u8>,
}

impl BonawitzSharePackage {
    fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round1-share-package.v1\0");
        digest.update(self.u1_binding);
        hash_bytes(&mut digest, self.participant_id.as_str().as_bytes());
        digest.update((self.encrypted_shares.len() as u64).to_le_bytes());
        for (recipient, enc) in &self.encrypted_shares {
            hash_bytes(&mut digest, recipient.as_str().as_bytes());
            digest.update([enc.share_x]);
            hash_bytes(&mut digest, &enc.ciphertext);
            digest.update(enc.mac_tag);
        }
        digest.finalize().into()
    }
}

/// Round 2 signed double-masked contribution submitted by `u in U_2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzMaskedInput {
    pub participant_id: ParticipantId,
    pub u1_binding: [u8; 32],
    /// Canonical SHA-256 commitment to the `U_2` set used for pairwise masks.
    pub u2_binding: [u8; 32],
    /// Double-masked vector `x_u + PRG(b_u) + sum_{v in U_2} (+/- PRG(s_{u,v})) mod R`.
    pub masked_values: Vec<i64>,
    pub signature: Vec<u8>,
}

impl BonawitzMaskedInput {
    fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round2-masked-input.v1\0");
        digest.update(self.u1_binding);
        digest.update(self.u2_binding);
        hash_bytes(&mut digest, self.participant_id.as_str().as_bytes());
        digest.update((self.masked_values.len() as u64).to_le_bytes());
        for &val in &self.masked_values {
            digest.update(val.to_le_bytes());
        }
        digest.finalize().into()
    }
}

/// Round 3 signed active-consistency acknowledgment binding `U_3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzConsistencyAck {
    pub participant_id: ParticipantId,
    pub u1_binding: [u8; 32],
    pub u2_binding: [u8; 32],
    pub u3_survivors: BTreeSet<ParticipantId>,
    pub signature: Vec<u8>,
}

impl BonawitzConsistencyAck {
    fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round3-consistency-ack.v1\0");
        digest.update(self.u1_binding);
        digest.update(self.u2_binding);
        hash_bytes(&mut digest, self.participant_id.as_str().as_bytes());
        digest.update((self.u3_survivors.len() as u64).to_le_bytes());
        for id in &self.u3_survivors {
            hash_bytes(&mut digest, id.as_str().as_bytes());
        }
        digest.finalize().into()
    }
}

/// Round 4 signed unmasking share package emitted by one surviving peer `u in U_3`.
///
/// Strictly separates surviving peers (only `b_v` shares) from dropped peers
/// (only `s_w^SK` shares).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzUnmaskingShares {
    pub participant_id: ParticipantId,
    pub u1_binding: [u8; 32],
    pub u2_binding: [u8; 32],
    pub u3_binding: [u8; 32],
    /// Shamir share of `b_v` (self-mask seed) for each surviving `v in U_3`.
    pub survivor_self_mask_shares: BTreeMap<ParticipantId, ShamirShare>,
    /// Shamir share of `s_w^SK` (pairwise mask secret) for each dropped `w in U_2 \ U_3`.
    pub dropout_mask_key_shares: BTreeMap<ParticipantId, ShamirShare>,
    pub signature: Vec<u8>,
}

impl BonawitzUnmaskingShares {
    fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.round4-unmasking.v1\0");
        digest.update(self.u1_binding);
        digest.update(self.u2_binding);
        digest.update(self.u3_binding);
        hash_bytes(&mut digest, self.participant_id.as_str().as_bytes());
        digest.update((self.survivor_self_mask_shares.len() as u64).to_le_bytes());
        for (owner, share) in &self.survivor_self_mask_shares {
            hash_bytes(&mut digest, owner.as_str().as_bytes());
            digest.update([share.x]);
            hash_bytes(&mut digest, &share.y);
        }
        digest.update((self.dropout_mask_key_shares.len() as u64).to_le_bytes());
        for (owner, share) in &self.dropout_mask_key_shares {
            hash_bytes(&mut digest, owner.as_str().as_bytes());
            digest.update([share.x]);
            hash_bytes(&mut digest, &share.y);
        }
        digest.finalize().into()
    }
}

/// Final verified aggregation output returned by [`BonawitzCoordinator::finalize`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BonawitzAggregationOutput {
    pub session_id: String,
    pub threshold: usize,
    pub u1_count: usize,
    pub u2_count: usize,
    pub survivors: BTreeSet<ParticipantId>,
    pub dropped_after_round1: BTreeSet<ParticipantId>,
    pub unmasking_contributors: BTreeSet<ParticipantId>,
    /// Exact aggregate sum `sum_{v in survivors} x_v mod field_modulus`.
    pub aggregate: Vec<i64>,
    /// Deterministic commitment over the completed protocol transcript.
    pub transcript_digest: [u8; 32],
}

/// Decrypted Shamir shares held privately by a participant for one peer `owner`.
struct DecryptedPeerShares {
    share_x: u8,
    self_mask_share: Zeroizing<[u8; 32]>,
    mask_key_share: Zeroizing<[u8; 32]>,
}

// ============================================================================
// Participant State Machine (Non-clonable, Non-serializable, Zeroized on drop)
// ============================================================================

/// Round 0 secret participant state.
///
/// Consumed by [`Self::advance_to_round1`] so keys cannot be reused across
/// conflicting rosters.
pub struct BonawitzRound0Participant {
    config: BonawitzRoundConfig,
    id: ParticipantId,
    signing_key: SigningKey,
    mask_secret: Zeroizing<[u8; 32]>,
    channel_secret: Zeroizing<[u8; 32]>,
    announcement: BonawitzKeyAnnouncement,
}

impl BonawitzRound0Participant {
    /// Generate fresh masking and channel X25519 keypairs and sign the Round 0
    /// key advertisement.
    pub fn new<R: RngCore + CryptoRng>(
        config: &BonawitzRoundConfig,
        id: ParticipantId,
        signing_key: SigningKey,
        rng: &mut R,
    ) -> Result<Self> {
        if config.identities.get(&id) != Some(&signing_key.verifying_key()) {
            return Err(crypto_error(
                "Signing key does not match the trusted participant identity",
            ));
        }

        let mask_secret = generate_x25519_secret(&mut *rng);
        let channel_secret = generate_x25519_secret(&mut *rng);
        let mask_pk = derive_x25519_public_key(&mask_secret);
        let channel_pk = derive_x25519_public_key(&channel_secret);

        let mut announcement = BonawitzKeyAnnouncement {
            participant_id: id.clone(),
            round_binding: config.binding,
            mask_pk,
            channel_pk,
            signature: Vec::new(),
        };
        announcement.signature = signing_key.sign(&announcement.digest()).to_bytes().to_vec();

        Ok(Self {
            config: config.clone(),
            id,
            signing_key,
            mask_secret,
            channel_secret,
            announcement,
        })
    }

    pub fn announcement(&self) -> &BonawitzKeyAnnouncement {
        &self.announcement
    }

    /// Verify `roster` (`U_1`), sample fresh self-mask seed `b_u`, secret-share
    /// both `b_u` and `s_u^SK` at threshold `t`, and encrypt each peer's shares
    /// under its authenticated X25519 channel key.
    pub fn advance_to_round1<R: RngCore + CryptoRng>(
        self,
        roster: &Round1Roster,
        rng: &mut R,
    ) -> Result<(BonawitzRound1Participant, BonawitzSharePackage)> {
        roster.verify(&self.config)?;
        if roster.announcements.get(&self.id) != Some(&self.announcement) {
            return Err(protocol_error(
                "Round1Roster does not contain this participant's exact announcement",
            ));
        }

        let u1_len = roster.announcements.len();
        let mut self_mask_seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(self_mask_seed.as_mut());

        let b_shares = split_secret(
            self_mask_seed.as_slice(),
            self.config.threshold,
            u1_len,
            rng,
        )?;
        let s_shares = split_secret(
            self.mask_secret.as_slice(),
            self.config.threshold,
            u1_len,
            rng,
        )?;

        let mut encrypted_shares = BTreeMap::new();
        let mut own_shares: Option<DecryptedPeerShares> = None;

        for (idx, (peer_id, peer_ann)) in roster.announcements.iter().enumerate() {
            let share_x = (idx + 1) as u8;
            let b_share = &b_shares[idx];
            let s_share = &s_shares[idx];
            debug_assert_eq!(b_share.x, share_x);
            debug_assert_eq!(s_share.x, share_x);

            if peer_id == &self.id {
                let mut b_arr = Zeroizing::new([0u8; 32]);
                let mut s_arr = Zeroizing::new([0u8; 32]);
                b_arr.copy_from_slice(&b_share.y);
                s_arr.copy_from_slice(&s_share.y);
                own_shares = Some(DecryptedPeerShares {
                    share_x,
                    self_mask_share: b_arr,
                    mask_key_share: s_arr,
                });
                continue;
            }

            let mut plaintext = Zeroizing::new([0u8; SHARE_PAYLOAD_BYTES]);
            plaintext[..32].copy_from_slice(&b_share.y);
            plaintext[32..].copy_from_slice(&s_share.y);

            let encrypted = seal_peer_share(
                &self.channel_secret,
                &peer_ann.channel_pk,
                &roster.u1_binding,
                &self.id,
                peer_id,
                share_x,
                &plaintext,
            )?;
            encrypted_shares.insert(peer_id.clone(), encrypted);
        }

        let own_shares = own_shares.ok_or_else(|| {
            protocol_error("Participant missing from its own verified Round1Roster")
        })?;

        let mut package = BonawitzSharePackage {
            participant_id: self.id.clone(),
            u1_binding: roster.u1_binding,
            encrypted_shares,
            signature: Vec::new(),
        };
        let own_package_digest = package.digest();
        package.signature = self
            .signing_key
            .sign(&own_package_digest)
            .to_bytes()
            .to_vec();

        let next = BonawitzRound1Participant {
            config: self.config,
            id: self.id,
            signing_key: self.signing_key,
            roster: roster.clone(),
            mask_secret: self.mask_secret,
            channel_secret: self.channel_secret,
            self_mask_seed,
            own_shares,
            own_package_digest,
        };
        Ok((next, package))
    }
}

/// Round 1 secret participant state awaiting peer share packages (`U_2`).
pub struct BonawitzRound1Participant {
    config: BonawitzRoundConfig,
    id: ParticipantId,
    signing_key: SigningKey,
    roster: Round1Roster,
    mask_secret: Zeroizing<[u8; 32]>,
    channel_secret: Zeroizing<[u8; 32]>,
    self_mask_seed: Zeroizing<[u8; 32]>,
    own_shares: DecryptedPeerShares,
    own_package_digest: [u8; 32],
}

impl BonawitzRound1Participant {
    /// Verify Round 1 share packages (`U_2`), decrypt this participant's shares,
    /// double-mask `input`, sign the masked vector, and immediately drop
    /// `mask_secret`, `channel_secret`, and `self_mask_seed` (zeroized).
    pub fn submit_masked_input(
        self,
        packages: &[BonawitzSharePackage],
        input: &[i64],
    ) -> Result<(BonawitzRound2Participant, BonawitzMaskedInput)> {
        if input.len() != self.config.dimension {
            return Err(SecureAggregationError::InvalidDimension);
        }
        if packages.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }

        let my_x = self.roster.share_index(&self.id)?;
        let mut u2_members = BTreeSet::new();
        let mut peer_shares: BTreeMap<ParticipantId, DecryptedPeerShares> = BTreeMap::new();

        for pkg in packages {
            if !self.roster.announcements.contains_key(&pkg.participant_id) {
                return Err(SecureAggregationError::ParticipantNotFound);
            }
            if pkg.u1_binding != self.roster.u1_binding {
                return Err(protocol_error(
                    "Share package belongs to a different U1 transcript",
                ));
            }
            if !u2_members.insert(pkg.participant_id.clone()) {
                return Err(protocol_error("Duplicate Round 1 share package"));
            }
            let verify_key = self.config.verify_roster_member(&pkg.participant_id)?;
            verify_signature(verify_key, &pkg.digest(), &pkg.signature)?;
            verify_share_package_recipients(pkg, &self.roster)?;

            if pkg.participant_id == self.id {
                if !ct_eq_32(&pkg.digest(), &self.own_package_digest) {
                    return Err(protocol_error(
                        "U2 share package set altered this participant's own share package",
                    ));
                }
                continue;
            }
            let enc = pkg
                .encrypted_shares
                .get(&self.id)
                .ok_or(SecureAggregationError::InvalidShare)?;
            if enc.share_x != my_x {
                return Err(SecureAggregationError::InvalidShare);
            }
            let sender_channel_pk = self.roster.announcements[&pkg.participant_id].channel_pk;
            let decrypted = open_peer_share(
                &self.channel_secret,
                &sender_channel_pk,
                &self.roster.u1_binding,
                &pkg.participant_id,
                &self.id,
                enc,
            )?;
            let mut b_arr = Zeroizing::new([0u8; 32]);
            let mut s_arr = Zeroizing::new([0u8; 32]);
            b_arr.copy_from_slice(&decrypted[..32]);
            s_arr.copy_from_slice(&decrypted[32..]);
            peer_shares.insert(
                pkg.participant_id.clone(),
                DecryptedPeerShares {
                    share_x: my_x,
                    self_mask_share: b_arr,
                    mask_key_share: s_arr,
                },
            );
        }

        if !u2_members.contains(&self.id) {
            return Err(protocol_error(
                "U2 share package set does not include this participant",
            ));
        }

        // Insert own shares so Round 4 treats self symmetrically with peers.
        peer_shares.insert(self.id.clone(), self.own_shares);

        let u2_binding = compute_set_binding(
            b"franken-dp.bonawitz.u2-set.v1\0",
            &self.roster.u1_binding,
            &u2_members,
        );

        let modulus = i128::from(self.config.field_modulus);
        let mut masked: Vec<i64> = input
            .iter()
            .map(|&v| i128::from(v).rem_euclid(modulus) as i64)
            .collect();

        // 1. Add self-mask PRG(b_u).
        let self_mask = expand_self_mask(
            &self.roster.u1_binding,
            &self.id,
            &self.self_mask_seed,
            self.config.dimension,
            self.config.field_modulus,
        )?;
        for (slot, &m) in masked.iter_mut().zip(self_mask.iter()) {
            *slot = (i128::from(*slot) + i128::from(m)).rem_euclid(modulus) as i64;
        }

        // 2. Add/subtract pairwise masks for every peer v in U_2 \ {self}.
        let my_mask_pk = self.roster.announcements[&self.id].mask_pk;
        for peer_id in &u2_members {
            if peer_id == &self.id {
                continue;
            }
            let peer_mask_pk = self.roster.announcements[peer_id].mask_pk;
            let pairwise_seed = derive_pairwise_mask_seed(
                &self.mask_secret,
                &my_mask_pk,
                &self.id,
                &peer_mask_pk,
                peer_id,
                &self.roster.u1_binding,
            )?;
            let pair_mask = expand_pairwise_mask_bonawitz(
                &self.roster.u1_binding,
                &self.id,
                peer_id,
                &pairwise_seed,
                self.config.dimension,
                self.config.field_modulus,
            )?;
            let sign: i128 = if &self.id < peer_id { 1 } else { -1 };
            for (slot, &m) in masked.iter_mut().zip(pair_mask.iter()) {
                *slot = (i128::from(*slot) + sign * i128::from(m)).rem_euclid(modulus) as i64;
            }
        }

        let mut msg = BonawitzMaskedInput {
            participant_id: self.id.clone(),
            u1_binding: self.roster.u1_binding,
            u2_binding,
            masked_values: masked,
            signature: Vec::new(),
        };
        msg.signature = self.signing_key.sign(&msg.digest()).to_bytes().to_vec();

        // `mask_secret`, `channel_secret`, and `self_mask_seed` drop and zeroize
        // here when `self` ends.
        let next = BonawitzRound2Participant {
            config: self.config,
            id: self.id,
            signing_key: self.signing_key,
            u1_binding: self.roster.u1_binding,
            u2_members,
            u2_binding,
            peer_shares,
        };
        Ok((next, msg))
    }
}

/// Round 2 secret participant state awaiting coordinator's `U_3` survivor set.
///
/// Holds ZERO plaintext inputs, ZERO `mask_secret`, and ZERO `self_mask_seed` —
/// only the decrypted Shamir shares needed for Round 4.
pub struct BonawitzRound2Participant {
    config: BonawitzRoundConfig,
    id: ParticipantId,
    signing_key: SigningKey,
    u1_binding: [u8; 32],
    u2_members: BTreeSet<ParticipantId>,
    u2_binding: [u8; 32],
    peer_shares: BTreeMap<ParticipantId, DecryptedPeerShares>,
}

impl BonawitzRound2Participant {
    /// Round 3 consistency check: verify `u3_survivors <= U_2`, `|U_3| >= t`,
    /// and `self in U_3`, then sign `U_3` exactly once (locking the survivor set
    /// so a malicious coordinator cannot equivocate).
    pub fn sign_survivor_set(
        self,
        u3_survivors: &BTreeSet<ParticipantId>,
    ) -> Result<(BonawitzRound3Participant, BonawitzConsistencyAck)> {
        if u3_survivors.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }
        if !u3_survivors.contains(&self.id) {
            return Err(protocol_error(
                "Participant excluded from U3 cannot sign consistency acknowledgment",
            ));
        }
        if !u3_survivors.is_subset(&self.u2_members) {
            return Err(protocol_error("U3 survivor set must be a subset of U2"));
        }

        let mut ack = BonawitzConsistencyAck {
            participant_id: self.id.clone(),
            u1_binding: self.u1_binding,
            u2_binding: self.u2_binding,
            u3_survivors: u3_survivors.clone(),
            signature: Vec::new(),
        };
        ack.signature = self.signing_key.sign(&ack.digest()).to_bytes().to_vec();

        let next = BonawitzRound3Participant {
            config: self.config,
            id: self.id,
            signing_key: self.signing_key,
            u1_binding: self.u1_binding,
            u2_members: self.u2_members,
            u2_binding: self.u2_binding,
            u3_survivors: u3_survivors.clone(),
            peer_shares: self.peer_shares,
        };
        Ok((next, ack))
    }
}

/// Round 3 secret participant state locked to one verified `U_3` set.
pub struct BonawitzRound3Participant {
    config: BonawitzRoundConfig,
    id: ParticipantId,
    signing_key: SigningKey,
    u1_binding: [u8; 32],
    u2_members: BTreeSet<ParticipantId>,
    u2_binding: [u8; 32],
    u3_survivors: BTreeSet<ParticipantId>,
    peer_shares: BTreeMap<ParticipantId, DecryptedPeerShares>,
}

impl BonawitzRound3Participant {
    /// Round 4 unmasking: verify at least `t` distinct valid Ed25519 consistency
    /// acknowledgments from peers in `U_3` signing this EXACT `U_3`, then emit:
    /// - `b_v` shares ONLY for `v in U_3`, and
    /// - `s_w^SK` shares ONLY for `w in U_2 \ U_3`.
    ///
    /// Consumes `self` (strictly one-shot) and zeroizes all held shares on drop.
    pub fn produce_unmasking_shares(
        self,
        consistency_acks: &[BonawitzConsistencyAck],
    ) -> Result<BonawitzUnmaskingShares> {
        let mut verified_signers = BTreeSet::new();
        for ack in consistency_acks {
            if ack.u1_binding != self.u1_binding || ack.u2_binding != self.u2_binding {
                return Err(protocol_error(
                    "Consistency ack belongs to a different round transcript",
                ));
            }
            if !self.u3_survivors.contains(&ack.participant_id) {
                return Err(protocol_error(
                    "Consistency ack signer is not a member of U3",
                ));
            }
            if ack.u3_survivors != self.u3_survivors {
                return Err(protocol_error(
                    "Split-view equivocation detected: conflicting U3 survivor set",
                ));
            }
            if !verified_signers.insert(ack.participant_id.clone()) {
                return Err(protocol_error("Duplicate consistency acknowledgment"));
            }
            let key = self.config.verify_roster_member(&ack.participant_id)?;
            verify_signature(key, &ack.digest(), &ack.signature)?;
        }

        if verified_signers.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }

        let u3_binding = compute_set_binding(
            b"franken-dp.bonawitz.u3-set.v1\0",
            &self.u2_binding,
            &self.u3_survivors,
        );

        let mut survivor_self_mask_shares = BTreeMap::new();
        let mut dropout_mask_key_shares = BTreeMap::new();

        for peer_id in &self.u2_members {
            let held = self
                .peer_shares
                .get(peer_id)
                .ok_or(SecureAggregationError::InvalidShare)?;
            if self.u3_survivors.contains(peer_id) {
                // Active survivor: disclose ONLY self-mask share b_v (NEVER s_v^SK).
                survivor_self_mask_shares.insert(
                    peer_id.clone(),
                    ShamirShare {
                        x: held.share_x,
                        y: held.self_mask_share.as_slice().to_vec(),
                    },
                );
            } else {
                // Dropped after Round 1: disclose ONLY pairwise mask key share s_w^SK (NEVER b_w).
                dropout_mask_key_shares.insert(
                    peer_id.clone(),
                    ShamirShare {
                        x: held.share_x,
                        y: held.mask_key_share.as_slice().to_vec(),
                    },
                );
            }
        }

        let mut msg = BonawitzUnmaskingShares {
            participant_id: self.id.clone(),
            u1_binding: self.u1_binding,
            u2_binding: self.u2_binding,
            u3_binding,
            survivor_self_mask_shares,
            dropout_mask_key_shares,
            signature: Vec::new(),
        };
        msg.signature = self.signing_key.sign(&msg.digest()).to_bytes().to_vec();
        Ok(msg)
    }
}

// ============================================================================
// Public Coordinator (Zero private keys, Zero plaintext, Zero active s_sk)
// ============================================================================

/// Public Bonawitz 2017 coordinator state.
///
/// Owns ONLY verified public messages and trusted configuration. Never holds
/// participant signing keys, channel secrets, active-peer `s_v^SK`, or
/// individual plaintext contributions.
#[derive(Debug, Clone)]
pub struct BonawitzCoordinator {
    config: BonawitzRoundConfig,
    round1_roster: Option<Round1Roster>,
    u2_members: Option<BTreeSet<ParticipantId>>,
    u2_binding: Option<[u8; 32]>,
    u3_masked_inputs: Option<BTreeMap<ParticipantId, BonawitzMaskedInput>>,
    u3_binding: Option<[u8; 32]>,
    consistency_verified: bool,
    completed: bool,
}

impl BonawitzCoordinator {
    pub fn new(config: BonawitzRoundConfig) -> Self {
        Self {
            config,
            round1_roster: None,
            u2_members: None,
            u2_binding: None,
            u3_masked_inputs: None,
            u3_binding: None,
            consistency_verified: false,
            completed: false,
        }
    }

    pub fn config(&self) -> &BonawitzRoundConfig {
        &self.config
    }

    /// Round 0 -> Round 1: authenticate `>= threshold` key advertisements and
    /// produce the canonical [`Round1Roster`] (`U_1`).
    pub fn accept_round0_announcements(
        &mut self,
        announcements: &[BonawitzKeyAnnouncement],
    ) -> Result<Round1Roster> {
        if self.round1_roster.is_some() {
            return Err(SecureAggregationError::InvalidRound);
        }
        if announcements.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }

        let mut verified = BTreeMap::new();
        for ann in announcements {
            if ann.round_binding != self.config.binding {
                return Err(protocol_error(
                    "Key announcement belongs to a different round",
                ));
            }
            let key = self.config.verify_roster_member(&ann.participant_id)?;
            verify_signature(key, &ann.digest(), &ann.signature)?;
            if verified
                .insert(ann.participant_id.clone(), ann.clone())
                .is_some()
            {
                return Err(protocol_error("Duplicate Round 0 key announcement"));
            }
        }

        let mut digest = Sha256::new();
        digest.update(b"franken-dp.bonawitz.u1-roster.v1\0");
        digest.update(self.config.binding);
        digest.update((verified.len() as u64).to_le_bytes());
        for ann in verified.values() {
            digest.update(ann.digest());
        }

        let roster = Round1Roster {
            round_binding: self.config.binding,
            announcements: verified,
            u1_binding: digest.finalize().into(),
        };
        roster.verify(&self.config)?;
        self.round1_roster = Some(roster.clone());
        Ok(roster)
    }

    /// Round 1 -> Round 2: authenticate `>= threshold` encrypted share packages
    /// from `U_2 <= U_1` and return them for forwarding to `U_2`.
    pub fn accept_round1_share_packages(
        &mut self,
        packages: &[BonawitzSharePackage],
    ) -> Result<Vec<BonawitzSharePackage>> {
        if self.u2_members.is_some() {
            return Err(SecureAggregationError::InvalidRound);
        }
        let roster = self
            .round1_roster
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        if packages.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }

        let mut u2_members = BTreeSet::new();
        let mut accepted = BTreeMap::new();
        for pkg in packages {
            if !roster.announcements.contains_key(&pkg.participant_id) {
                return Err(SecureAggregationError::ParticipantNotFound);
            }
            if pkg.u1_binding != roster.u1_binding {
                return Err(protocol_error("Share package U1 binding mismatch"));
            }
            if !u2_members.insert(pkg.participant_id.clone()) {
                return Err(protocol_error("Duplicate Round 1 share package"));
            }
            let key = self.config.verify_roster_member(&pkg.participant_id)?;
            verify_signature(key, &pkg.digest(), &pkg.signature)?;
            verify_share_package_recipients(pkg, roster)?;
            accepted.insert(pkg.participant_id.clone(), pkg.clone());
        }

        let u2_binding = compute_set_binding(
            b"franken-dp.bonawitz.u2-set.v1\0",
            &roster.u1_binding,
            &u2_members,
        );
        self.u2_members = Some(u2_members);
        self.u2_binding = Some(u2_binding);
        Ok(accepted.into_values().collect())
    }

    /// Round 2 -> Round 3: authenticate `>= threshold` signed masked inputs
    /// from `U_3 <= U_2`, validate field bounds and vector dimension, and return
    /// the surviving contributor set `U_3`.
    pub fn accept_round2_masked_inputs(
        &mut self,
        inputs: &[BonawitzMaskedInput],
    ) -> Result<BTreeSet<ParticipantId>> {
        if self.u3_masked_inputs.is_some() {
            return Err(SecureAggregationError::InvalidRound);
        }
        let roster = self
            .round1_roster
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u2_members = self
            .u2_members
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u2_binding = self
            .u2_binding
            .ok_or(SecureAggregationError::InvalidRound)?;

        if inputs.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientContributions);
        }

        let mut verified = BTreeMap::new();
        for msg in inputs {
            if !u2_members.contains(&msg.participant_id) {
                return Err(SecureAggregationError::ParticipantNotFound);
            }
            if msg.u1_binding != roster.u1_binding || msg.u2_binding != u2_binding {
                return Err(protocol_error(
                    "Masked input belongs to a different round or U2 transcript",
                ));
            }
            if msg.masked_values.len() != self.config.dimension {
                return Err(SecureAggregationError::InvalidDimension);
            }
            for &val in &msg.masked_values {
                if val < 0 || val >= self.config.field_modulus as i64 {
                    return Err(protocol_error(
                        "Masked contribution value outside field bounds",
                    ));
                }
            }
            let key = self.config.verify_roster_member(&msg.participant_id)?;
            verify_signature(key, &msg.digest(), &msg.signature)?;
            if verified
                .insert(msg.participant_id.clone(), msg.clone())
                .is_some()
            {
                return Err(protocol_error("Duplicate Round 2 masked contribution"));
            }
        }

        let u3_set: BTreeSet<ParticipantId> = verified.keys().cloned().collect();
        let u3_binding =
            compute_set_binding(b"franken-dp.bonawitz.u3-set.v1\0", &u2_binding, &u3_set);
        self.u3_masked_inputs = Some(verified);
        self.u3_binding = Some(u3_binding);
        Ok(u3_set)
    }

    /// Round 3 -> Round 4: verify `>= threshold` consistency acknowledgments
    /// signing the exact `U_3` survivor set and return the canonical batch to
    /// broadcast to `U_3`.
    pub fn accept_round3_consistency_acks(
        &mut self,
        acks: &[BonawitzConsistencyAck],
    ) -> Result<Vec<BonawitzConsistencyAck>> {
        if self.consistency_verified {
            return Err(SecureAggregationError::InvalidRound);
        }
        let roster = self
            .round1_roster
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u2_binding = self
            .u2_binding
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u3_inputs = self
            .u3_masked_inputs
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;

        if acks.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientParticipants);
        }

        let expected_u3: BTreeSet<ParticipantId> = u3_inputs.keys().cloned().collect();
        let mut verified = BTreeMap::new();
        for ack in acks {
            if ack.u1_binding != roster.u1_binding || ack.u2_binding != u2_binding {
                return Err(protocol_error(
                    "Consistency ack transcript binding mismatch",
                ));
            }
            if !expected_u3.contains(&ack.participant_id) {
                return Err(protocol_error("Consistency ack signer not in U3"));
            }
            if ack.u3_survivors != expected_u3 {
                return Err(protocol_error(
                    "Consistency ack survivor set disagrees with coordinator U3",
                ));
            }
            let key = self.config.verify_roster_member(&ack.participant_id)?;
            verify_signature(key, &ack.digest(), &ack.signature)?;
            if verified
                .insert(ack.participant_id.clone(), ack.clone())
                .is_some()
            {
                return Err(protocol_error("Duplicate consistency acknowledgment"));
            }
        }

        self.consistency_verified = true;
        Ok(verified.into_values().collect())
    }

    /// Round 4 -> Finalize: authenticate `>= threshold` unmasking packages,
    /// reconstruct ONLY `b_v` for active `v in U_3` and ONLY `s_w^SK` for
    /// dropped `w in U_2 \ U_3`, verify public-key consistency for every
    /// reconstructed dropout secret, and return the exact aggregate sum.
    pub fn finalize(
        &mut self,
        unmasking_packages: &[BonawitzUnmaskingShares],
    ) -> Result<BonawitzAggregationOutput> {
        if self.completed || !self.consistency_verified {
            return Err(SecureAggregationError::InvalidRound);
        }
        let roster = self
            .round1_roster
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u2_members = self
            .u2_members
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u2_binding = self
            .u2_binding
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u3_inputs = self
            .u3_masked_inputs
            .as_ref()
            .ok_or(SecureAggregationError::InvalidRound)?;
        let u3_binding = self
            .u3_binding
            .ok_or(SecureAggregationError::InvalidRound)?;

        if unmasking_packages.len() < self.config.threshold {
            return Err(SecureAggregationError::InsufficientContributions);
        }

        let survivors: BTreeSet<ParticipantId> = u3_inputs.keys().cloned().collect();
        let dropped_after_round1: BTreeSet<ParticipantId> =
            u2_members.difference(&survivors).cloned().collect();

        let mut unmasking_contributors = BTreeSet::new();
        let mut b_shares_by_owner: BTreeMap<ParticipantId, Vec<ShamirShare>> = BTreeMap::new();
        let mut s_shares_by_owner: BTreeMap<ParticipantId, Vec<ShamirShare>> = BTreeMap::new();

        for pkg in unmasking_packages {
            if !survivors.contains(&pkg.participant_id) {
                return Err(protocol_error("Unmasking sender is not a member of U3"));
            }
            if pkg.u1_binding != roster.u1_binding
                || pkg.u2_binding != u2_binding
                || pkg.u3_binding != u3_binding
            {
                return Err(protocol_error("Unmasking package transcript mismatch"));
            }
            if !unmasking_contributors.insert(pkg.participant_id.clone()) {
                return Err(protocol_error("Duplicate Round 4 unmasking package"));
            }
            let key = self.config.verify_roster_member(&pkg.participant_id)?;
            verify_signature(key, &pkg.digest(), &pkg.signature)?;

            // Defense in depth: active survivors may ONLY have b_v shares;
            // dropped peers may ONLY have s_w^SK shares.
            if !pkg.survivor_self_mask_shares.keys().eq(survivors.iter()) {
                return Err(protocol_error(
                    "Unmasking survivor_self_mask_shares must match U3 exactly",
                ));
            }
            if !pkg
                .dropout_mask_key_shares
                .keys()
                .eq(dropped_after_round1.iter())
            {
                return Err(protocol_error(
                    "Unmasking dropout_mask_key_shares must match U2\\U3 exactly",
                ));
            }

            let expected_x = roster.share_index(&pkg.participant_id)?;
            for (owner, share) in &pkg.survivor_self_mask_shares {
                if share.x != expected_x || share.y.len() != 32 {
                    return Err(SecureAggregationError::InvalidShare);
                }
                b_shares_by_owner
                    .entry(owner.clone())
                    .or_default()
                    .push(share.clone());
            }
            for (owner, share) in &pkg.dropout_mask_key_shares {
                if share.x != expected_x || share.y.len() != 32 {
                    return Err(SecureAggregationError::InvalidShare);
                }
                s_shares_by_owner
                    .entry(owner.clone())
                    .or_default()
                    .push(share.clone());
            }
        }

        let modulus = i128::from(self.config.field_modulus);
        let mut aggregate = vec![0i128; self.config.dimension];

        // 1. Sum all surviving masked inputs y_v for v in U_3.
        for msg in u3_inputs.values() {
            for (slot, &val) in aggregate.iter_mut().zip(msg.masked_values.iter()) {
                *slot = (*slot + i128::from(val)).rem_euclid(modulus);
            }
        }

        // 2. Reconstruct and subtract each survivor's self-mask PRG(b_v).
        for survivor in &survivors {
            let shares = b_shares_by_owner
                .get(survivor)
                .ok_or(SecureAggregationError::InsufficientContributions)?;
            let recovered = reconstruct_secret(shares, self.config.threshold)?;
            let mut b_seed = Zeroizing::new([0u8; 32]);
            b_seed.copy_from_slice(&recovered);
            let self_mask = expand_self_mask(
                &roster.u1_binding,
                survivor,
                &b_seed,
                self.config.dimension,
                self.config.field_modulus,
            )?;
            for (slot, &m) in aggregate.iter_mut().zip(self_mask.iter()) {
                *slot = (*slot - i128::from(m)).rem_euclid(modulus);
            }
        }

        // 3. Reconstruct each dropped peer w's s_w^SK, verify canonical X25519
        //    scalar clamping and Round 0 signed mask_pk_w consistency, and remove
        //    orphaned pairwise masks between w and every surviving v in U_3.
        for dropped in &dropped_after_round1 {
            let shares = s_shares_by_owner
                .get(dropped)
                .ok_or(SecureAggregationError::InsufficientContributions)?;
            let recovered = reconstruct_secret(shares, self.config.threshold)?;
            let mut s_bytes = Zeroizing::new([0u8; 32]);
            s_bytes.copy_from_slice(&recovered);
            let derived_pk = derive_x25519_public_key(&s_bytes);
            let announced_pk = roster.announcements[dropped].mask_pk;
            if !is_canonical_x25519_scalar(&s_bytes) || !ct_eq_32(&derived_pk, &announced_pk) {
                return Err(crypto_error(
                    "Reconstructed dropout mask secret does not match Round 0 public key",
                ));
            }

            for survivor in &survivors {
                let survivor_pk = roster.announcements[survivor].mask_pk;
                let pairwise_seed = derive_pairwise_mask_seed(
                    &s_bytes,
                    &announced_pk,
                    dropped,
                    &survivor_pk,
                    survivor,
                    &roster.u1_binding,
                )?;
                let pair_mask = expand_pairwise_mask_bonawitz(
                    &roster.u1_binding,
                    survivor,
                    dropped,
                    &pairwise_seed,
                    self.config.dimension,
                    self.config.field_modulus,
                )?;
                // Survivor `v` added `+pair_mask` if `v < w`, or `-pair_mask` if `v > w`.
                // Subtract that exact contribution from the aggregate.
                let survivor_sign: i128 = if survivor < dropped { 1 } else { -1 };
                for (slot, &m) in aggregate.iter_mut().zip(pair_mask.iter()) {
                    *slot = (*slot - survivor_sign * i128::from(m)).rem_euclid(modulus);
                }
            }
        }

        let final_aggregate: Vec<i64> = aggregate.into_iter().map(|v| v as i64).collect();
        let mut transcript = Sha256::new();
        transcript.update(b"franken-dp.bonawitz.transcript.v1\0");
        transcript.update(roster.u1_binding);
        transcript.update(u2_binding);
        transcript.update(u3_binding);
        transcript.update((unmasking_contributors.len() as u64).to_le_bytes());
        for id in &unmasking_contributors {
            hash_bytes(&mut transcript, id.as_str().as_bytes());
        }
        for &val in &final_aggregate {
            transcript.update(val.to_le_bytes());
        }

        self.completed = true;
        Ok(BonawitzAggregationOutput {
            session_id: self.config.session_id.clone(),
            threshold: self.config.threshold,
            u1_count: roster.announcements.len(),
            u2_count: u2_members.len(),
            survivors,
            dropped_after_round1,
            unmasking_contributors,
            aggregate: final_aggregate,
            transcript_digest: transcript.finalize().into(),
        })
    }
}

// ============================================================================
// Cryptographic Primitives (HKDF, X25519, HMAC-SHA256 AEAD, Unbiased PRG)
// ============================================================================

fn verify_share_package_recipients(
    pkg: &BonawitzSharePackage,
    roster: &Round1Roster,
) -> Result<()> {
    let expected_len = roster.announcements.len().saturating_sub(1);
    if pkg.encrypted_shares.len() != expected_len {
        return Err(protocol_error(
            "Share package must encrypt shares for every other U1 peer",
        ));
    }
    for (recipient, enc) in &pkg.encrypted_shares {
        if recipient == &pkg.participant_id || !roster.announcements.contains_key(recipient) {
            return Err(protocol_error("Share package contains invalid recipient"));
        }
        if enc.ciphertext.len() != SHARE_PAYLOAD_BYTES {
            return Err(SecureAggregationError::InvalidShare);
        }
        let expected_x = roster.share_index(recipient)?;
        if enc.share_x != expected_x {
            return Err(SecureAggregationError::InvalidShare);
        }
    }
    Ok(())
}

fn clamp_x25519_scalar(bytes: &mut [u8; 32]) {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
}

fn is_canonical_x25519_scalar(bytes: &[u8; 32]) -> bool {
    (bytes[0] & 0x07) == 0 && (bytes[31] & 0xC0) == 0x40
}

fn generate_x25519_secret<R: RngCore + CryptoRng>(rng: &mut R) -> Zeroizing<[u8; 32]> {
    let mut secret = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(secret.as_mut());
    clamp_x25519_scalar(secret.as_mut());
    secret
}

fn derive_x25519_public_key(secret: &[u8; 32]) -> [u8; 32] {
    x25519(*secret, X25519_BASEPOINT_BYTES)
}

fn x25519_dh(secret: &[u8; 32], peer_pk: &[u8; 32], err_msg: &str) -> Result<Zeroizing<[u8; 32]>> {
    let shared = Zeroizing::new(x25519(*secret, *peer_pk));
    if ct_eq_32(&shared, &[0u8; 32]) {
        return Err(crypto_error(err_msg));
    }
    Ok(shared)
}

fn derive_channel_aead_keys(
    my_channel_secret: &[u8; 32],
    peer_channel_pk: &[u8; 32],
    u1_binding: &[u8; 32],
    sender_id: &ParticipantId,
    recipient_id: &ParticipantId,
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>)> {
    let shared = x25519_dh(
        my_channel_secret,
        peer_channel_pk,
        "Non-contributory X25519 channel key",
    )?;
    let mut info = Vec::new();
    info.extend_from_slice(b"franken-dp.bonawitz.share-aead.v1\0");
    info.extend_from_slice(&(sender_id.as_str().len() as u64).to_le_bytes());
    info.extend_from_slice(sender_id.as_str().as_bytes());
    info.extend_from_slice(&(recipient_id.as_str().len() as u64).to_le_bytes());
    info.extend_from_slice(recipient_id.as_str().as_bytes());

    let mut okm = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(Some(u1_binding), shared.as_slice())
        .expand(&info, okm.as_mut())
        .map_err(|_| crypto_error("Share channel HKDF expansion failed"))?;

    let mut enc_key = Zeroizing::new([0u8; 32]);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&okm[..32]);
    mac_key.copy_from_slice(&okm[32..]);
    Ok((enc_key, mac_key))
}

fn sha256_ctr_xor(enc_key: &[u8; 32], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut block_idx = 0u32;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut h = Sha256::new();
        h.update(b"franken-dp.bonawitz.ctr.v1\0");
        h.update(enc_key);
        h.update(block_idx.to_le_bytes());
        let ks = Zeroizing::new(<[u8; 32]>::from(h.finalize()));
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ ks[i];
        }
        offset += take;
        block_idx += 1;
    }
    out
}

/// RFC 2104 HMAC-SHA256 over `aad` and `ciphertext`.
fn hmac_sha256(key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 32] {
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..32 {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    inner.update(aad);
    inner.update(ciphertext);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad.as_slice());
    outer.update(inner_hash);
    outer.finalize().into()
}

fn share_aad(
    u1_binding: &[u8; 32],
    sender_id: &ParticipantId,
    recipient_id: &ParticipantId,
    share_x: u8,
) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"franken-dp.bonawitz.share-aad.v1\0");
    aad.extend_from_slice(u1_binding);
    aad.extend_from_slice(&(sender_id.as_str().len() as u64).to_le_bytes());
    aad.extend_from_slice(sender_id.as_str().as_bytes());
    aad.extend_from_slice(&(recipient_id.as_str().len() as u64).to_le_bytes());
    aad.extend_from_slice(recipient_id.as_str().as_bytes());
    aad.push(share_x);
    aad
}

fn seal_peer_share(
    sender_channel_secret: &[u8; 32],
    recipient_channel_pk: &[u8; 32],
    u1_binding: &[u8; 32],
    sender_id: &ParticipantId,
    recipient_id: &ParticipantId,
    share_x: u8,
    plaintext: &[u8; SHARE_PAYLOAD_BYTES],
) -> Result<EncryptedPeerShare> {
    let (enc_key, mac_key) = derive_channel_aead_keys(
        sender_channel_secret,
        recipient_channel_pk,
        u1_binding,
        sender_id,
        recipient_id,
    )?;
    let ciphertext = sha256_ctr_xor(&enc_key, plaintext);
    let aad = share_aad(u1_binding, sender_id, recipient_id, share_x);
    let mac_tag = hmac_sha256(&mac_key, &aad, &ciphertext);
    Ok(EncryptedPeerShare {
        share_x,
        ciphertext,
        mac_tag,
    })
}

fn open_peer_share(
    recipient_channel_secret: &[u8; 32],
    sender_channel_pk: &[u8; 32],
    u1_binding: &[u8; 32],
    sender_id: &ParticipantId,
    recipient_id: &ParticipantId,
    enc: &EncryptedPeerShare,
) -> Result<Zeroizing<[u8; SHARE_PAYLOAD_BYTES]>> {
    if enc.ciphertext.len() != SHARE_PAYLOAD_BYTES {
        return Err(SecureAggregationError::InvalidShare);
    }
    let (enc_key, mac_key) = derive_channel_aead_keys(
        recipient_channel_secret,
        sender_channel_pk,
        u1_binding,
        sender_id,
        recipient_id,
    )?;
    let aad = share_aad(u1_binding, sender_id, recipient_id, enc.share_x);
    let expected_mac = hmac_sha256(&mac_key, &aad, &enc.ciphertext);
    if !ct_eq_32(&expected_mac, &enc.mac_tag) {
        return Err(crypto_error("Encrypted peer share MAC verification failed"));
    }
    let mut raw = sha256_ctr_xor(&enc_key, &enc.ciphertext);
    let mut out = Zeroizing::new([0u8; SHARE_PAYLOAD_BYTES]);
    out.copy_from_slice(&raw);
    raw.zeroize();
    Ok(out)
}

fn derive_pairwise_mask_seed(
    my_mask_secret: &[u8; 32],
    my_mask_pk: &[u8; 32],
    my_id: &ParticipantId,
    peer_mask_pk: &[u8; 32],
    peer_id: &ParticipantId,
    u1_binding: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let shared = x25519_dh(
        my_mask_secret,
        peer_mask_pk,
        "Non-contributory X25519 masking key",
    )?;
    let (low_id, high_id, low_pk, high_pk) = if my_id < peer_id {
        (my_id, peer_id, my_mask_pk, peer_mask_pk)
    } else {
        (peer_id, my_id, peer_mask_pk, my_mask_pk)
    };
    let mut ctx = Sha256::new();
    ctx.update(b"franken-dp.bonawitz.pairwise-seed.v1\0");
    ctx.update(u1_binding);
    hash_bytes(&mut ctx, low_id.as_str().as_bytes());
    hash_bytes(&mut ctx, high_id.as_str().as_bytes());
    ctx.update(low_pk);
    ctx.update(high_pk);

    let mut seed = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(u1_binding), shared.as_slice())
        .expand(&ctx.finalize(), seed.as_mut())
        .map_err(|_| crypto_error("Pairwise mask seed HKDF failed"))?;
    Ok(seed)
}

/// Uniformly expand a 32-byte seed into `dimension` elements of `[0, field_modulus)`
/// using rejection sampling to eliminate modulo bias.
fn expand_uniform_field_vector(
    domain: &[u8],
    u1_binding: &[u8; 32],
    context_tag: &[u8],
    seed: &[u8; 32],
    dimension: usize,
    field_modulus: u64,
) -> Result<Vec<i64>> {
    if !(2..=i64::MAX as u64).contains(&field_modulus) {
        return Err(protocol_error("Field modulus must be in 2..=i64::MAX"));
    }
    // Largest multiple of `field_modulus` <= u64::MAX so `[0, reject_above)`
    // contains an exact integer multiple of `field_modulus` values (zero bias).
    let reject_above = u64::MAX - (u64::MAX % field_modulus);
    let mut out = Vec::with_capacity(dimension);

    for coord in 0..dimension {
        let mut attempt = 0u64;
        loop {
            let mut h = Sha256::new();
            h.update(domain);
            h.update(u1_binding);
            h.update(context_tag);
            h.update(seed);
            h.update((coord as u64).to_le_bytes());
            h.update(attempt.to_le_bytes());
            let block = h.finalize();
            let mut accepted = None;
            for chunk in block.chunks_exact(8) {
                let candidate = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                if candidate < reject_above {
                    accepted = Some((candidate % field_modulus) as i64);
                    break;
                }
            }
            if let Some(value) = accepted {
                out.push(value);
                break;
            }
            attempt = attempt.wrapping_add(1);
        }
    }
    Ok(out)
}

fn expand_self_mask(
    u1_binding: &[u8; 32],
    participant_id: &ParticipantId,
    seed: &[u8; 32],
    dimension: usize,
    field_modulus: u64,
) -> Result<Vec<i64>> {
    let mut tag = Vec::new();
    tag.extend_from_slice(&(participant_id.as_str().len() as u64).to_le_bytes());
    tag.extend_from_slice(participant_id.as_str().as_bytes());
    expand_uniform_field_vector(
        b"franken-dp.bonawitz.self-mask.v1\0",
        u1_binding,
        &tag,
        seed,
        dimension,
        field_modulus,
    )
}

fn expand_pairwise_mask_bonawitz(
    u1_binding: &[u8; 32],
    a: &ParticipantId,
    b: &ParticipantId,
    seed: &[u8; 32],
    dimension: usize,
    field_modulus: u64,
) -> Result<Vec<i64>> {
    let (low, high) = if a < b { (a, b) } else { (b, a) };
    let mut tag = Vec::new();
    tag.extend_from_slice(&(low.as_str().len() as u64).to_le_bytes());
    tag.extend_from_slice(low.as_str().as_bytes());
    tag.extend_from_slice(&(high.as_str().len() as u64).to_le_bytes());
    tag.extend_from_slice(high.as_str().as_bytes());
    expand_uniform_field_vector(
        b"franken-dp.bonawitz.pairwise-mask.v1\0",
        u1_binding,
        &tag,
        seed,
        dimension,
        field_modulus,
    )
}

fn compute_set_binding(
    domain: &[u8],
    parent_binding: &[u8; 32],
    members: &BTreeSet<ParticipantId>,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(parent_binding);
    digest.update((members.len() as u64).to_le_bytes());
    for id in members {
        hash_bytes(&mut digest, id.as_str().as_bytes());
    }
    digest.finalize().into()
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hash_bytes(digest: &mut Sha256, bytes: &[u8]) {
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
}

fn verify_signature(key: &VerifyingKey, message: &[u8], bytes: &[u8]) -> Result<()> {
    let signature = Signature::from_slice(bytes)
        .map_err(|_| crypto_error("Invalid Ed25519 signature encoding"))?;
    key.verify_strict(message, &signature)
        .map_err(|_| crypto_error("Ed25519 signature verification failed"))
}

fn protocol_error(message: &str) -> SecureAggregationError {
    SecureAggregationError::ProtocolViolation(message.into())
}

fn crypto_error(message: &str) -> SecureAggregationError {
    SecureAggregationError::CryptographicError(message.into())
}

#[cfg(test)]
mod tests;
