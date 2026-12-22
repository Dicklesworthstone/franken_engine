//! Mandatory evidence-ledger schema for controller and security decisions.
//!
//! Every high-impact decision (allow, challenge, sandbox, suspend, terminate,
//! quarantine, policy update, revocation, epoch transition) produces a
//! structured [`EvidenceEntry`] containing the candidates considered,
//! constraints applied, chosen action, and witnesses.
//!
//! Plan references: Section 10.11 item 11, 9G.5 (policy controller with
//! expected-loss actions), Top-10 #2 (guardplane), #3 (deterministic
//! evidence graph and replay).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::hash_tiers::ContentHash;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::evidence_ordering::{sort_candidates, sort_constraints, sort_witnesses};
use crate::hindsight_boundary_capture::{
    BoundaryCaptureRecord, BoundaryCaptureSession, BoundaryContext,
};
use crate::security_epoch::SecurityEpoch;
use crate::signature_preimage::{
    PreparedSigningKey, PreparedVerificationKey, SIGNATURE_SENTINEL, Signature, SigningKey,
    VerificationKey,
};

pub use crate::control_plane::SchemaVersion;

pub trait SchemaVersionExt {
    fn is_compatible_with(&self, reader_version: &SchemaVersion) -> bool;
    fn major_val(&self) -> u32;
    fn minor_val(&self) -> u32;
}

// Extension trait for SchemaVersion compatibility checking.
// Assumes SchemaVersion has public major and minor fields.
impl SchemaVersionExt for SchemaVersion {
    fn is_compatible_with(&self, reader_version: &SchemaVersion) -> bool {
        // Major versions must match; minor versions can be backward compatible.
        self.major == reader_version.major && self.minor <= reader_version.minor
    }
    fn major_val(&self) -> u32 {
        self.major
    }
    fn minor_val(&self) -> u32 {
        self.minor
    }
}

/// Version 2.1 added the decision types for runs that end without a security
/// decision, and the [`TERMINAL_RECORD`] mark. A 2.0 record files every such
/// ending as a `SecurityAction` with action `terminate`.
pub fn current_schema_version() -> SchemaVersion {
    SchemaVersion::new(2, 1, 0)
}

/// Metadata key, inside the signed content, of the one record that says how a
/// run ended.
pub const TERMINAL_RECORD: &str = "terminal_record";

const DETACHED_EVIDENCE_SIGNATURE_DOMAIN: &str = "franken-engine.detached-evidence-signature.v1";
const EVIDENCE_CHAIN_LINK_DOMAIN: &str = "franken-engine.evidence-chain-link.v1";
const EVIDENCE_CHAIN_RECEIPT_SIGNATURE_DOMAIN: &str =
    "franken-engine.evidence-chain-receipt-signature.v1";
const ORCHESTRATOR_EVIDENCE_LEDGER_ID_DOMAIN: &str =
    "franken-engine.execution-orchestrator.evidence-ledger-id.v2";

/// Schema for the signed receipt that seals an exact ordered evidence batch.
pub const EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION: &str = "franken-engine.evidence-chain-receipt.v1";

const TEST_EVIDENCE_PRODUCER_ID: &str = "franken-engine.evidence-ledger.builder";
const TEST_EVIDENCE_FIXTURE_ID: &str = "default-evidence-entry-fixture-v2";

static DEFAULT_EVIDENCE_SIGNING_KEY: std::sync::LazyLock<LabEvidenceAuthority> =
    std::sync::LazyLock::new(|| {
        LabEvidenceAuthority::deterministic_fixture(
            TEST_EVIDENCE_PRODUCER_ID,
            TEST_EVIDENCE_FIXTURE_ID,
            SecurityEpoch::GENESIS,
        )
        .expect("built-in lab evidence identity must be valid")
    });

// ---------------------------------------------------------------------------
// DecisionType — categorizes the decision
// ---------------------------------------------------------------------------

/// Category of the decision that produced this evidence entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DecisionType {
    /// Security action (sandbox, suspend, terminate, quarantine).
    SecurityAction,
    /// Policy update or rotation.
    PolicyUpdate,
    /// Security epoch transition.
    EpochTransition,
    /// Revocation of a credential, key, or capability.
    Revocation,
    /// Extension lifecycle decision (load, start, stop).
    ExtensionLifecycle,
    /// Capability grant or denial.
    CapabilityDecision,
    /// Evidence-contract evaluation.
    ContractEvaluation,
    /// Remote operation authorization.
    RemoteAuthorization,
    /// The program failed on its own, for example with an uncaught exception.
    GuestFailure,
    /// The program was refused before it ran: it does not parse, or asks for
    /// something its profile does not allow.
    ProgramRejected,
    /// An instruction, memory, stack or work limit ended or refused the run.
    ResourceLimit,
}

impl fmt::Display for DecisionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::SecurityAction => "security_action",
            Self::PolicyUpdate => "policy_update",
            Self::EpochTransition => "epoch_transition",
            Self::Revocation => "revocation",
            Self::ExtensionLifecycle => "extension_lifecycle",
            Self::CapabilityDecision => "capability_decision",
            Self::ContractEvaluation => "contract_evaluation",
            Self::RemoteAuthorization => "remote_authorization",
            Self::GuestFailure => "guest_failure",
            Self::ProgramRejected => "program_rejected",
            Self::ResourceLimit => "resource_limit",
        };
        f.write_str(name)
    }
}

// ---------------------------------------------------------------------------
// CandidateAction — an action considered during decision-making
// ---------------------------------------------------------------------------

/// A candidate action considered during decision-making, with its
/// expected-loss score.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandidateAction {
    /// Human-readable action name.
    pub action_name: String,
    /// Expected loss score (lower is better).
    /// Stored as fixed-point (millionths) for deterministic serialization.
    pub expected_loss_millionths: i64,
    /// Whether this candidate was filtered out by a constraint.
    pub filtered: bool,
    /// Reason for filtering (if filtered).
    pub filter_reason: Option<String>,
}

impl CandidateAction {
    /// Create an unfiltered candidate.
    pub fn new(action_name: impl Into<String>, expected_loss_millionths: i64) -> Self {
        Self {
            action_name: action_name.into(),
            expected_loss_millionths,
            filtered: false,
            filter_reason: None,
        }
    }

    /// Create a filtered-out candidate.
    pub fn filtered(
        action_name: impl Into<String>,
        expected_loss_millionths: i64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            action_name: action_name.into(),
            expected_loss_millionths,
            filtered: true,
            filter_reason: Some(reason.into()),
        }
    }
}

// ---------------------------------------------------------------------------
// Constraint — an active guardrail or policy constraint
// ---------------------------------------------------------------------------

/// An active constraint or guardrail that influenced the decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    /// Constraint identifier (e.g., policy rule name).
    pub constraint_id: String,
    /// Human-readable description.
    pub description: String,
    /// Whether this constraint actively blocked or filtered a candidate.
    pub active: bool,
}

// ---------------------------------------------------------------------------
// Witness — an evidence atom informing the decision
// ---------------------------------------------------------------------------

/// An evidence atom (observation, sensor reading, posterior value) that
/// informed the decision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Witness {
    /// Unique witness identifier.
    pub witness_id: String,
    /// Type of witness data.
    pub witness_type: String,
    /// Value as a deterministic string representation.
    pub value: String,
}

// ---------------------------------------------------------------------------
// EvidenceSignatureEnvelope — producer authentication
// ---------------------------------------------------------------------------

const EVIDENCE_KEY_ID_DOMAIN: &[u8] = b"franken-engine.evidence-signing-key.v1";
const LAB_EVIDENCE_KEY_DOMAIN: &[u8] = b"franken-engine.lab-evidence-key.v1";
const EVIDENCE_TRUST_SNAPSHOT_DIGEST_DOMAIN: &[u8] = b"franken-engine.evidence-trust-snapshot.v1";

/// Current external trust-snapshot schema.
pub const EVIDENCE_TRUST_SNAPSHOT_FORMAT_VERSION: u32 = 1;

fn evidence_key_id_digest(verification_key: &VerificationKey) -> ContentHash {
    let mut preimage = [0u8; EVIDENCE_KEY_ID_DOMAIN.len() + 32];
    preimage[..EVIDENCE_KEY_ID_DOMAIN.len()].copy_from_slice(EVIDENCE_KEY_ID_DOMAIN);
    preimage[EVIDENCE_KEY_ID_DOMAIN.len()..].copy_from_slice(verification_key.as_bytes());
    ContentHash::compute(&preimage)
}

fn evidence_key_id(verification_key: &VerificationKey) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let digest = evidence_key_id_digest(verification_key);
    let mut out = String::with_capacity(8 + 64);
    out.push_str("ed25519:");
    for &byte in digest.as_bytes() {
        out.push(HEX_LOWER[(byte >> 4) as usize] as char);
        out.push(HEX_LOWER[(byte & 0x0f) as usize] as char);
    }
    out
}

fn matches_evidence_key_id(key_id: &str, verification_key: &VerificationKey) -> bool {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let Some(hex_part) = key_id.strip_prefix("ed25519:") else {
        return false;
    };
    let hex_bytes = hex_part.as_bytes();
    if hex_bytes.len() != 64 {
        return false;
    }
    let digest = evidence_key_id_digest(verification_key);
    for (idx, &byte) in digest.as_bytes().iter().enumerate() {
        if hex_bytes[idx * 2] != HEX_LOWER[(byte >> 4) as usize]
            || hex_bytes[idx * 2 + 1] != HEX_LOWER[(byte & 0x0f) as usize]
        {
            return false;
        }
    }
    true
}

/// Public, signature-bound lifecycle coordinates for an evidence signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceAuthorityClass {
    /// Runtime-owned authority supplied by a product composition root.
    Runtime,
    /// Source-reproducible authority for explicitly marked test/lab artifacts.
    LabFixture,
}

/// Public, signature-bound lifecycle coordinates for an evidence signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceKeyProvenance {
    /// Whether the key represents runtime authority or a reproducible lab
    /// fixture. This value is covered by every evidence signature.
    pub authority_class: EvidenceAuthorityClass,
    /// Domain-separated identity derived from the verification key.
    pub key_id: String,
    /// First security epoch in which this key may sign evidence.
    pub activation_epoch: SecurityEpoch,
    /// Monotonic position in this producer's key-rotation lineage.
    pub rotation_sequence: u64,
    /// Immediate predecessor key for every rotation after sequence one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_key_id: Option<String>,
}

impl EvidenceKeyProvenance {
    fn validate(&self, verification_key: &VerificationKey) -> Result<(), LedgerError> {
        if !matches_evidence_key_id(&self.key_id, verification_key) {
            let expected_key_id = evidence_key_id(verification_key);
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence key id mismatch: expected {expected_key_id}, actual {}",
                    self.key_id
                ),
            });
        }
        if self.rotation_sequence == 0 {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence key rotation sequence must be non-zero".to_string(),
            });
        }
        match (self.rotation_sequence, self.previous_key_id.as_deref()) {
            (1, None) => {}
            (1, Some(_)) => {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "initial evidence key must not name a predecessor".to_string(),
                });
            }
            (_, Some(previous)) if !previous.trim().is_empty() && previous != self.key_id => {}
            (_, Some(_)) => {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "rotated evidence key predecessor must be non-empty and distinct"
                        .to_string(),
                });
            }
            (_, None) => {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: "rotated evidence key must name its immediate predecessor".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Private signing identity plus its public rotation provenance.
///
/// Debug output remains safe because [`PreparedSigningKey`] redacts its bytes.
#[derive(Debug)]
struct EvidenceSigningIdentityInner {
    producer_id: String,
    key_provenance: EvidenceKeyProvenance,
    signing_key: SigningKey,
    prepared_signing_key: Arc<PreparedSigningKey>,
    prepared_verification_key: Arc<PreparedVerificationKey>,
}

#[derive(Debug, Clone)]
struct EvidenceSigningIdentity(Arc<EvidenceSigningIdentityInner>);

impl std::ops::Deref for EvidenceSigningIdentity {
    type Target = EvidenceSigningIdentityInner;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl PartialEq for EvidenceSigningIdentity {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
            || self.verification_identity() == other.verification_identity()
    }
}

impl Eq for EvidenceSigningIdentity {}

impl EvidenceSigningIdentity {
    fn from_signing_key(
        producer_id: impl Into<String>,
        signing_key: SigningKey,
        activation_epoch: SecurityEpoch,
        rotation_sequence: u64,
        previous_key_id: Option<String>,
    ) -> Result<Self, LedgerError> {
        Self::from_signing_key_with_authority_class(
            producer_id,
            signing_key,
            activation_epoch,
            rotation_sequence,
            previous_key_id,
            EvidenceAuthorityClass::Runtime,
        )
    }

    fn from_signing_key_with_authority_class(
        producer_id: impl Into<String>,
        signing_key: SigningKey,
        activation_epoch: SecurityEpoch,
        rotation_sequence: u64,
        previous_key_id: Option<String>,
        authority_class: EvidenceAuthorityClass,
    ) -> Result<Self, LedgerError> {
        let producer_id = producer_id.into();
        if producer_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence producer id must not be empty".to_string(),
            });
        }
        let prepared_signing_key = PreparedSigningKey::prepare(&signing_key).map_err(|error| {
            LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence signing key preparation failed for {producer_id}: {error}"
                ),
            }
        })?;
        let verification_key = prepared_signing_key.verification_key();
        let key_provenance = EvidenceKeyProvenance {
            authority_class,
            key_id: evidence_key_id(&verification_key),
            activation_epoch,
            rotation_sequence,
            previous_key_id,
        };
        key_provenance.validate(&verification_key)?;
        let prepared_verification_key = Arc::new(prepared_signing_key.prepared_verification_key());
        Ok(Self(Arc::new(EvidenceSigningIdentityInner {
            producer_id,
            key_provenance,
            signing_key,
            prepared_signing_key: Arc::new(prepared_signing_key),
            prepared_verification_key,
        })))
    }

    /// Construct a deterministic, source-reproducible identity for a named
    /// test or lab fixture.
    ///
    /// The resulting public provenance is permanently marked
    /// [`EvidenceAuthorityClass::LabFixture`]. Runtime ledgers and production
    /// composition roots reject that authority class.
    fn deterministic_lab_fixture(
        producer_id: impl Into<String>,
        fixture_id: &str,
        activation_epoch: SecurityEpoch,
    ) -> Result<Self, LedgerError> {
        let producer_id = producer_id.into();
        if fixture_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "lab evidence fixture id must not be empty".to_string(),
            });
        }
        let mut seed_preimage = Vec::with_capacity(
            LAB_EVIDENCE_KEY_DOMAIN.len() + producer_id.len() + fixture_id.len() + 16,
        );
        seed_preimage.extend_from_slice(LAB_EVIDENCE_KEY_DOMAIN);
        seed_preimage.extend_from_slice(&(producer_id.len() as u64).to_be_bytes());
        seed_preimage.extend_from_slice(producer_id.as_bytes());
        seed_preimage.extend_from_slice(&(fixture_id.len() as u64).to_be_bytes());
        seed_preimage.extend_from_slice(fixture_id.as_bytes());
        let signing_key = SigningKey::from_bytes(*ContentHash::compute(&seed_preimage).as_bytes())
            .map_err(|error| LedgerError::SchemaValidationFailed {
                reason: format!("derived lab evidence signing key is invalid: {error}"),
            })?;
        Self::from_signing_key_with_authority_class(
            producer_id,
            signing_key,
            activation_epoch,
            1,
            None,
            EvidenceAuthorityClass::LabFixture,
        )
    }

    /// Generate a fresh, non-exported identity from the operating-system CSPRNG.
    fn generate_runtime_owned(
        producer_id: impl Into<String>,
        activation_epoch: SecurityEpoch,
        rotation_sequence: u64,
        previous_key_id: Option<String>,
    ) -> Result<Self, LedgerError> {
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|error| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "operating-system CSPRNG unavailable for evidence signing: {error}"
                ),
            })?;
        let signing_key =
            SigningKey::from_bytes(bytes).map_err(|error| LedgerError::SchemaValidationFailed {
                reason: format!("CSPRNG generated an invalid evidence signing key: {error}"),
            })?;
        Self::from_signing_key(
            producer_id,
            signing_key,
            activation_epoch,
            rotation_sequence,
            previous_key_id,
        )
    }

    fn validate(&self) -> Result<(), LedgerError> {
        let _ = &self.signing_key;
        // Invariants (non-empty producer_id, valid key_provenance against
        // verification_key) are checked at construction in
        // `from_signing_key_with_authority_class` and `EvidenceSigningIdentityInner`
        // is immutable.
        Ok(())
    }

    fn validate_for_entry_epoch(&self, entry_epoch: SecurityEpoch) -> Result<(), LedgerError> {
        self.validate()?;
        if self.key_provenance.activation_epoch.as_u64() > entry_epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence key {} activates at epoch {}, after entry epoch {}",
                    self.key_provenance.key_id,
                    self.key_provenance.activation_epoch.as_u64(),
                    entry_epoch.as_u64()
                ),
            });
        }
        Ok(())
    }

    fn validate_runtime_authority(&self) -> Result<(), LedgerError> {
        self.validate()?;
        if self.key_provenance.authority_class != EvidenceAuthorityClass::Runtime {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "lab evidence identity cannot authorize a production runtime".to_string(),
            });
        }
        Ok(())
    }

    pub fn producer_id(&self) -> &str {
        &self.producer_id
    }

    pub fn key_provenance(&self) -> &EvidenceKeyProvenance {
        &self.key_provenance
    }

    pub fn verification_key(&self) -> VerificationKey {
        self.prepared_signing_key.verification_key()
    }

    /// Public identity that verifiers must obtain from a trusted runtime
    /// registry or recorded run input, never from the claimant's envelope.
    pub fn verification_identity(&self) -> EvidenceVerificationIdentity {
        EvidenceVerificationIdentity {
            producer_id: self.producer_id.clone(),
            key_provenance: self.key_provenance.clone(),
            verification_key: self.verification_key(),
        }
    }

    fn sign_preimage(&self, preimage: &[u8]) -> Signature {
        self.prepared_signing_key.sign(preimage)
    }

    /// Sign a payload outside the ledger while binding this producer's public
    /// identity, key lineage, and security epoch into the detached signature.
    pub fn sign_detached(
        &self,
        payload: &[u8],
        signed_epoch: SecurityEpoch,
    ) -> Result<EvidenceSignatureEnvelope, LedgerError> {
        self.validate_for_entry_epoch(signed_epoch)?;
        let mut envelope = EvidenceSignatureEnvelope::unsigned_for(self, signed_epoch);
        let preimage = envelope.detached_signature_preimage(payload)?;
        envelope.signature = self.sign_preimage(&preimage);
        Ok(envelope)
    }
}

/// Runtime signing capability supplied by a product composition root.
///
/// The private key never appears in serialized artifacts. Runtime APIs accept
/// this type rather than a generic signer so a lab fixture cannot be passed
/// accidentally or enabled through Cargo feature unification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEvidenceAuthority(EvidenceSigningIdentity);

impl RuntimeEvidenceAuthority {
    /// Construct a runtime authority from key material owned by the caller's
    /// key backend.
    pub fn from_signing_key(
        producer_id: impl Into<String>,
        signing_key: SigningKey,
        activation_epoch: SecurityEpoch,
        rotation_sequence: u64,
        previous_key_id: Option<String>,
    ) -> Result<Self, LedgerError> {
        let identity = EvidenceSigningIdentity::from_signing_key(
            producer_id,
            signing_key,
            activation_epoch,
            rotation_sequence,
            previous_key_id,
        )?;
        identity.validate_runtime_authority()?;
        Ok(Self(identity))
    }

    /// Reattach a privately provisioned key to its externally trusted public
    /// identity. The caller must authenticate the snapshot independently; a
    /// claimant's embedded identity is not an enrollment source. The complete
    /// registry enforces activation and retirement at the snapshot's epoch.
    pub fn from_trusted_snapshot(
        producer_id: &str,
        signing_key: SigningKey,
        snapshot: &EvidenceTrustSnapshot,
    ) -> Result<Self, LedgerError> {
        let registry = snapshot.to_runtime_registry()?;
        let verification_key = signing_key.verification_key();
        let identity = snapshot
            .identities
            .iter()
            .find(|identity| {
                identity.producer_id == producer_id && identity.verification_key == verification_key
            })
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "configured signing key is not registered for runtime producer `{producer_id}`"
                ),
            })?;
        let provenance = &identity.key_provenance;
        let authority = Self::from_signing_key(
            producer_id,
            signing_key,
            provenance.activation_epoch,
            provenance.rotation_sequence,
            provenance.previous_key_id.clone(),
        )?;
        // This checks admission of a private signing capability, not a claimed
        // artifact. Reuse the registry's exact public-provenance and lifecycle
        // checks without inventing a second key-retirement policy.
        let coordinates = EvidenceSignatureEnvelope::unsigned_for(
            authority.signing_identity(),
            snapshot.current_epoch,
        );
        registry
            .registry
            .authorized_producer_for_envelope(&coordinates)?;
        Ok(authority)
    }

    /// Generate a fresh runtime authority from the operating-system CSPRNG.
    pub fn generate_runtime_owned(
        producer_id: impl Into<String>,
        activation_epoch: SecurityEpoch,
        rotation_sequence: u64,
        previous_key_id: Option<String>,
    ) -> Result<Self, LedgerError> {
        let identity = EvidenceSigningIdentity::generate_runtime_owned(
            producer_id,
            activation_epoch,
            rotation_sequence,
            previous_key_id,
        )?;
        identity.validate_runtime_authority()?;
        Ok(Self(identity))
    }

    pub fn producer_id(&self) -> &str {
        self.0.producer_id()
    }

    pub fn key_provenance(&self) -> &EvidenceKeyProvenance {
        self.0.key_provenance()
    }

    pub fn verification_key(&self) -> VerificationKey {
        self.0.verification_key()
    }

    pub fn verification_identity(&self) -> EvidenceVerificationIdentity {
        self.0.verification_identity()
    }

    /// The pre-parsed verification key matching [`Self::verification_identity`].
    pub fn prepared_verification_key(&self) -> PreparedVerificationKey {
        (*self.0.prepared_verification_key).clone()
    }

    pub fn sign_detached(
        &self,
        payload: &[u8],
        signed_epoch: SecurityEpoch,
    ) -> Result<EvidenceSignatureEnvelope, LedgerError> {
        self.0.sign_detached(payload, signed_epoch)
    }

    fn signing_identity(&self) -> &EvidenceSigningIdentity {
        &self.0
    }
}

/// Deterministic signing capability for explicitly labelled lab artifacts.
///
/// Lab signatures are useful for reproducible fixtures and benchmarks, but
/// their signed provenance is permanently marked `lab_fixture`; runtime
/// ledgers reject them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LabEvidenceAuthority(EvidenceSigningIdentity);

impl LabEvidenceAuthority {
    /// Derive a deterministic lab authority from a domain-separated fixture
    /// identifier. This is intentionally available without a Cargo feature:
    /// callers must opt in through an explicitly lab-named API.
    pub fn deterministic_fixture(
        producer_id: impl Into<String>,
        fixture_id: &str,
        activation_epoch: SecurityEpoch,
    ) -> Result<Self, LedgerError> {
        Ok(Self(EvidenceSigningIdentity::deterministic_lab_fixture(
            producer_id,
            fixture_id,
            activation_epoch,
        )?))
    }

    pub fn producer_id(&self) -> &str {
        self.0.producer_id()
    }

    pub fn key_provenance(&self) -> &EvidenceKeyProvenance {
        self.0.key_provenance()
    }

    pub fn verification_key(&self) -> VerificationKey {
        self.0.verification_key()
    }

    pub fn verification_identity(&self) -> EvidenceVerificationIdentity {
        self.0.verification_identity()
    }

    /// The pre-parsed verification key matching [`Self::verification_identity`].
    pub fn prepared_verification_key(&self) -> PreparedVerificationKey {
        (*self.0.prepared_verification_key).clone()
    }

    pub fn sign_detached(
        &self,
        payload: &[u8],
        signed_epoch: SecurityEpoch,
    ) -> Result<EvidenceSignatureEnvelope, LedgerError> {
        self.0.sign_detached(payload, signed_epoch)
    }

    fn signing_identity(&self) -> &EvidenceSigningIdentity {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EvidenceSigningAuthority {
    Runtime(RuntimeEvidenceAuthority),
    Lab(LabEvidenceAuthority),
}

impl EvidenceSigningAuthority {
    fn signing_identity(&self) -> &EvidenceSigningIdentity {
        match self {
            Self::Runtime(authority) => authority.signing_identity(),
            Self::Lab(authority) => authority.signing_identity(),
        }
    }

    pub(crate) fn verification_identity(&self) -> EvidenceVerificationIdentity {
        self.signing_identity().verification_identity()
    }

    pub(crate) fn prepared_verification_key(&self) -> PreparedVerificationKey {
        (*self.signing_identity().prepared_verification_key).clone()
    }

    pub(crate) fn producer_id(&self) -> &str {
        self.signing_identity().producer_id()
    }

    pub(crate) fn sign_detached(
        &self,
        payload: &[u8],
        signed_epoch: SecurityEpoch,
    ) -> Result<EvidenceSignatureEnvelope, LedgerError> {
        self.signing_identity().sign_detached(payload, signed_epoch)
    }

    pub(crate) fn is_lab(&self) -> bool {
        matches!(self, Self::Lab(_))
    }
}

/// Trusted public coordinates for one runtime evidence-signing identity.
///
/// A verifier must obtain this value from a trusted registry or an
/// authenticated recorded run input. Constructing it from the untrusted
/// [`EvidenceSignatureEnvelope`] being checked would provide integrity only,
/// not runtime-origin authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceVerificationIdentity {
    pub producer_id: String,
    pub key_provenance: EvidenceKeyProvenance,
    pub verification_key: VerificationKey,
}

/// Derive the orchestrator's ledger identity from its exact public coordinates.
/// This preserves the existing v2 ledger commitment and lets replay verify it
/// without constructing an execution runtime. The identity must be resolved
/// through an independently trusted registry; this function does not enroll it.
pub fn derive_runtime_evidence_ledger_id(
    policy_id: &str,
    epoch: SecurityEpoch,
    trace_id_prefix: &str,
    identity: &EvidenceVerificationIdentity,
    chain_instance_id: &str,
) -> Result<String, LedgerError> {
    if chain_instance_id.trim().is_empty() {
        return Err(LedgerError::SchemaValidationFailed {
            reason: "orchestrator evidence chain instance id must not be empty".to_string(),
        });
    }
    let payload = serde_json::to_vec(&(
        ORCHESTRATOR_EVIDENCE_LEDGER_ID_DOMAIN,
        policy_id,
        epoch.as_u64(),
        trace_id_prefix,
        identity,
        chain_instance_id,
    ))
    .map_err(|error| LedgerError::SchemaValidationFailed {
        reason: format!("orchestrator evidence ledger id serialization failed: {error}"),
    })?;
    Ok(format!(
        "evidence-ledger-{}",
        ContentHash::compute(&payload).to_hex()
    ))
}

impl EvidenceVerificationIdentity {
    fn matches_envelope(&self, claimed: &EvidenceSignatureEnvelope) -> bool {
        use subtle::ConstantTimeEq;

        self.producer_id == claimed.producer_id
            && self.key_provenance == claimed.key_provenance
            && bool::from(
                self.verification_key
                    .as_bytes()
                    .ct_eq(claimed.verification_key.as_bytes()),
            )
    }

    fn validate(&self) -> Result<(), LedgerError> {
        if self.producer_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "trusted evidence producer id must not be empty".to_string(),
            });
        }
        self.key_provenance.validate(&self.verification_key)
    }

    fn validate_runtime_authority(&self) -> Result<(), LedgerError> {
        self.validate()?;
        if self.key_provenance.authority_class != EvidenceAuthorityClass::Runtime {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "lab evidence identity cannot authorize a production runtime".to_string(),
            });
        }
        Ok(())
    }

    fn validate_lab_authority(&self) -> Result<(), LedgerError> {
        self.validate()?;
        if self.key_provenance.authority_class != EvidenceAuthorityClass::LabFixture {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "lab evidence surface requires a lab-fixture identity".to_string(),
            });
        }
        Ok(())
    }
}

/// Externally authenticated, complete runtime evidence trust snapshot.
///
/// The snapshot contains public verification material only. Its digest is
/// intended to be pinned through an auditor-controlled channel separate from
/// the claimant artifact. `producer_lineage_tips` makes the completeness
/// assertion explicit: omitting a known successor changes both the declared
/// tip and the canonical digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceTrustSnapshot {
    pub format_version: u32,
    pub current_epoch: SecurityEpoch,
    pub identities: Vec<EvidenceVerificationIdentity>,
    pub producer_lineage_tips: BTreeMap<String, String>,
}

impl EvidenceTrustSnapshot {
    /// Construct a canonical runtime snapshot from externally trusted public
    /// identities.
    pub fn from_runtime_identities(
        current_epoch: SecurityEpoch,
        identities: impl IntoIterator<Item = EvidenceVerificationIdentity>,
    ) -> Result<Self, LedgerError> {
        let mut identities: Vec<_> = identities.into_iter().collect();
        sort_verification_identities(&mut identities);
        let producer_lineage_tips = derive_producer_lineage_tips(&identities)?;
        let snapshot = Self {
            format_version: EVIDENCE_TRUST_SNAPSHOT_FORMAT_VERSION,
            current_epoch,
            identities,
            producer_lineage_tips,
        };
        snapshot.validate_runtime()?;
        Ok(snapshot)
    }

    /// Validate schema, runtime authority class, complete lineages, and each
    /// externally asserted producer tip.
    pub fn validate_runtime(&self) -> Result<(), LedgerError> {
        if self.format_version != EVIDENCE_TRUST_SNAPSHOT_FORMAT_VERSION {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "unsupported evidence trust snapshot format version {}; expected {}",
                    self.format_version, EVIDENCE_TRUST_SNAPSHOT_FORMAT_VERSION
                ),
            });
        }
        if self.identities.is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "runtime evidence trust snapshot must contain at least one identity"
                    .to_string(),
            });
        }

        let mut canonical_identities = self.identities.clone();
        sort_verification_identities(&mut canonical_identities);
        let mut seen_keys = BTreeSet::new();
        for identity in &canonical_identities {
            identity.validate_runtime_authority()?;
            let coordinate = (
                identity.producer_id.clone(),
                identity.key_provenance.key_id.clone(),
            );
            if !seen_keys.insert(coordinate) {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "duplicate runtime evidence identity in trust snapshot: {}/{}",
                        identity.producer_id, identity.key_provenance.key_id
                    ),
                });
            }
        }

        // Registration replays the complete predecessor/sequence/activation
        // invariants over the canonical order.
        EvidenceTrustRegistry::from_runtime_identities(
            self.current_epoch,
            canonical_identities.clone(),
        )?;

        let expected_tips = derive_producer_lineage_tips(&canonical_identities)?;
        if self.producer_lineage_tips != expected_tips {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "runtime evidence trust snapshot lineage tips are incomplete or inconsistent: \
                     declared {:?}, derived {:?}",
                    self.producer_lineage_tips, expected_tips
                ),
            });
        }
        Ok(())
    }

    /// Deterministic SHA-256 digest over the validated semantic snapshot.
    pub fn canonical_digest(&self) -> Result<ContentHash, LedgerError> {
        self.validate_runtime()?;
        let mut canonical = self.clone();
        sort_verification_identities(&mut canonical.identities);
        let encoded = serde_json::to_vec(&canonical).map_err(|error| {
            LedgerError::SchemaValidationFailed {
                reason: format!("evidence trust snapshot serialization failed: {error}"),
            }
        })?;
        let mut preimage =
            Vec::with_capacity(EVIDENCE_TRUST_SNAPSHOT_DIGEST_DOMAIN.len() + 8 + encoded.len());
        preimage.extend_from_slice(EVIDENCE_TRUST_SNAPSHOT_DIGEST_DOMAIN);
        preimage.extend_from_slice(&(encoded.len() as u64).to_be_bytes());
        preimage.extend_from_slice(&encoded);
        Ok(ContentHash::compute(&preimage))
    }

    /// Materialize the public-key registry used by runtime replay.
    pub fn to_runtime_registry(&self) -> Result<EvidenceTrustRegistry, LedgerError> {
        self.validate_runtime()?;
        EvidenceTrustRegistry::from_runtime_identities(self.current_epoch, self.identities.clone())
    }

    /// Stable public lineage coordinates for verification reports.
    pub fn lineage_coordinates(&self) -> Vec<String> {
        let mut identities = self.identities.clone();
        sort_verification_identities(&mut identities);
        identities
            .into_iter()
            .map(|identity| {
                let provenance = identity.key_provenance;
                let previous = provenance.previous_key_id.as_deref().unwrap_or("<root>");
                let is_tip = self
                    .producer_lineage_tips
                    .get(&identity.producer_id)
                    .is_some_and(|tip| tip == &provenance.key_id);
                format!(
                    "{}/{}@rotation:{}@activation:{}@previous:{}@tip:{}",
                    identity.producer_id,
                    provenance.key_id,
                    provenance.rotation_sequence,
                    provenance.activation_epoch.as_u64(),
                    previous,
                    is_tip
                )
            })
            .collect()
    }
}

fn sort_verification_identities(identities: &mut [EvidenceVerificationIdentity]) {
    identities.sort_by(|left, right| {
        left.producer_id
            .cmp(&right.producer_id)
            .then_with(|| {
                left.key_provenance
                    .rotation_sequence
                    .cmp(&right.key_provenance.rotation_sequence)
            })
            .then_with(|| left.key_provenance.key_id.cmp(&right.key_provenance.key_id))
    });
}

fn derive_producer_lineage_tips(
    identities: &[EvidenceVerificationIdentity],
) -> Result<BTreeMap<String, String>, LedgerError> {
    let mut tips: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for identity in identities {
        let candidate = (
            identity.key_provenance.rotation_sequence,
            identity.key_provenance.key_id.clone(),
        );
        match tips.get(&identity.producer_id) {
            Some((sequence, key_id)) if *sequence == candidate.0 && key_id != &candidate.1 => {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "runtime evidence producer {} has multiple keys at rotation sequence {}",
                        identity.producer_id, sequence
                    ),
                });
            }
            Some((sequence, _)) if *sequence > candidate.0 => {}
            _ => {
                tips.insert(identity.producer_id.clone(), candidate);
            }
        }
    }
    Ok(tips
        .into_iter()
        .map(|(producer_id, (_, key_id))| (producer_id, key_id))
        .collect())
}

/// Signature proving which registered producer emitted an evidence entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSignatureEnvelope {
    /// Registered producer identity.
    pub producer_id: String,
    /// Exact verification-key lineage registered for the producer.
    pub key_provenance: EvidenceKeyProvenance,
    /// Entry epoch explicitly bound into the signature envelope.
    pub signed_epoch: SecurityEpoch,
    /// Public verification key for the producer.
    pub verification_key: VerificationKey,
    /// Signature over the unsigned canonical entry.
    pub signature: Signature,
}

impl EvidenceSignatureEnvelope {
    fn unsigned_for(
        identity: &EvidenceSigningIdentity,
        signed_epoch: SecurityEpoch,
    ) -> EvidenceSignatureEnvelope {
        EvidenceSignatureEnvelope {
            producer_id: identity.producer_id.clone(),
            key_provenance: identity.key_provenance.clone(),
            signed_epoch,
            verification_key: identity.verification_key(),
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        }
    }

    fn validate_public_provenance(&self) -> Result<(), LedgerError> {
        if self.producer_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence signature producer id must not be empty".to_string(),
            });
        }
        self.key_provenance.validate(&self.verification_key)?;
        if self.key_provenance.activation_epoch.as_u64() > self.signed_epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence key {} activates at epoch {}, after signed epoch {}",
                    self.key_provenance.key_id,
                    self.key_provenance.activation_epoch.as_u64(),
                    self.signed_epoch.as_u64()
                ),
            });
        }
        Ok(())
    }

    fn detached_signature_preimage(&self, payload: &[u8]) -> Result<Vec<u8>, LedgerError> {
        let unsigned_envelope = EvidenceSignatureEnvelopeBorrow {
            producer_id: &self.producer_id,
            key_provenance: &self.key_provenance,
            signed_epoch: self.signed_epoch,
            verification_key: &self.verification_key,
            signature: &SENTINEL_SIGNATURE,
        };
        let mut buf = Vec::with_capacity(
            DETACHED_EVIDENCE_SIGNATURE_DOMAIN.len() + payload.len().saturating_mul(4) + 512,
        );
        buf.extend_from_slice(b"[\"");
        buf.extend_from_slice(DETACHED_EVIDENCE_SIGNATURE_DOMAIN.as_bytes());
        buf.extend_from_slice(b"\",[");
        append_json_byte_list(&mut buf, payload);
        buf.extend_from_slice(b"],");
        serde_json::to_writer(&mut buf, &unsigned_envelope).map_err(|error| {
            LedgerError::SchemaValidationFailed {
                reason: format!("detached evidence signature serialization failed: {error}"),
            }
        })?;
        buf.push(b']');
        Ok(buf)
    }

    /// Verify a detached payload against a trusted runtime identity.
    ///
    /// The trusted identity must come from an authenticated registry or
    /// recorded run input. The verification key embedded in this claimant's
    /// envelope is never accepted as its own trust anchor.
    pub fn verify_detached(
        &self,
        payload: &[u8],
        trusted_identity: &EvidenceVerificationIdentity,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        let prepared_key =
            PreparedVerificationKey::prepare(trusted_identity.verification_key.clone());
        self.verify_detached_with_prepared_key(payload, trusted_identity, &prepared_key)
    }

    pub(crate) fn verify_detached_with_prepared_key(
        &self,
        payload: &[u8],
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
    ) -> Result<(), LedgerError> {
        self.verify_detached_preimage(trusted_identity, prepared_key, || {
            self.detached_signature_preimage(payload)
        })
    }

    fn verify_detached_preimage(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
        encode: impl FnOnce() -> Result<Vec<u8>, LedgerError>,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        if prepared_key.raw() != &trusted_identity.verification_key {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "prepared verification key does not match trusted runtime identity"
                    .to_string(),
            });
        }
        self.validate_public_provenance()?;
        if !trusted_identity.matches_envelope(self) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "detached evidence signer is not the trusted runtime identity: claimed {}/{}, \
                     trusted {}/{}",
                    self.producer_id,
                    self.key_provenance.key_id,
                    trusted_identity.producer_id,
                    trusted_identity.key_provenance.key_id
                ),
            });
        }
        prepared_key
            .verify(&encode()?, &self.signature)
            .map_err(|_| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "invalid detached evidence signature from producer: {}",
                    self.producer_id
                ),
            })
    }
}

// ---------------------------------------------------------------------------
// ChosenAction — the selected action
// ---------------------------------------------------------------------------

/// The action selected by the decision process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChosenAction {
    /// Name of the chosen action.
    pub action_name: String,
    /// Expected-loss score of the chosen action (millionths).
    pub expected_loss_millionths: i64,
    /// Rationale for selection.
    pub rationale: String,
}

// ---------------------------------------------------------------------------
// EvidenceEntry — the core ledger entry
// ---------------------------------------------------------------------------

/// A structured evidence entry for a high-impact decision.
///
/// Every mandatory field is present; the schema is versioned for
/// forward compatibility.  Uses `BTreeMap` for deterministic ordering
/// of metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceEntry {
    /// Schema version of this entry.
    pub schema_version: SchemaVersion,
    /// Deterministic, content-addressed entry identifier.
    pub entry_id: String,
    /// Correlation trace identifier.
    pub trace_id: String,
    /// Unique decision instance identifier.
    pub decision_id: String,
    /// Active policy identifier at decision time.
    pub policy_id: String,
    /// Security epoch in which the decision was made.
    pub epoch_id: SecurityEpoch,
    /// Virtual or wall-clock timestamp (nanoseconds since epoch).
    pub timestamp_ns: u64,
    /// Category of decision.
    pub decision_type: DecisionType,
    /// Ordered list of candidate actions considered.
    pub candidates: Vec<CandidateAction>,
    /// Active constraints and guardrails.
    pub constraints: Vec<Constraint>,
    /// The selected action.
    pub chosen_action: ChosenAction,
    /// Evidence atoms informing the decision.
    pub witnesses: Vec<Witness>,
    /// Content hash of this entry for integrity chain linking.
    pub evidence_hash: String,
    /// Producer signature envelope verified by the ledger before storage.
    ///
    /// Authentication is mandatory in schema v2 and private so callers cannot
    /// deserialize/build an unsigned entry or replace its signer after content
    /// identifiers have been computed.
    signed_envelope: EvidenceSignatureEnvelope,
    /// Additional structured metadata (deterministic via BTreeMap).
    pub metadata: BTreeMap<String, String>,
}

/// Append the contents of a compact JSON byte array. A detached chain
/// receipt can contain megabytes of UTF-8 which must each appear as decimal
/// bytes in the signed preimage. Emit one fixed-width store per byte, then
/// move the end of the vector back over the unused padding.
fn append_json_byte_list(buf: &mut Vec<u8>, payload: &[u8]) {
    const TOKENS: [([u8; 4], u8); 256] = {
        let mut table = [([0; 4], 0); 256];
        let mut i = 0;
        while i < table.len() {
            let byte = i as u8;
            let units = b'0' + byte % 10;
            let tens = b'0' + byte / 10 % 10;
            table[i] = match byte {
                0..=9 => ([units, b',', 0, 0], 2),
                10..=99 => ([tens, units, b',', 0], 3),
                _ => ([b'0' + byte / 100, tens, units, b','], 4),
            };
            i += 1;
        }
        table
    };
    for &byte in payload {
        let (token, len) = TOKENS[usize::from(byte)];
        let end = buf.len() + usize::from(len);
        buf.extend_from_slice(&token);
        buf.truncate(end);
    }
    if !payload.is_empty() {
        buf.pop();
    }
}

#[derive(Serialize)]
struct EvidenceSignatureEnvelopeBorrow<'a> {
    producer_id: &'a str,
    key_provenance: &'a EvidenceKeyProvenance,
    signed_epoch: SecurityEpoch,
    verification_key: &'a VerificationKey,
    signature: &'a Signature,
}

#[cfg(test)]
#[derive(Serialize)]
struct EvidenceEntryBorrow<'a> {
    schema_version: SchemaVersion,
    entry_id: &'a str,
    trace_id: &'a str,
    decision_id: &'a str,
    policy_id: &'a str,
    epoch_id: SecurityEpoch,
    timestamp_ns: u64,
    decision_type: DecisionType,
    candidates: &'a [CandidateAction],
    constraints: &'a [Constraint],
    chosen_action: &'a ChosenAction,
    witnesses: &'a [Witness],
    evidence_hash: &'a str,
    signed_envelope: EvidenceSignatureEnvelopeBorrow<'a>,
    metadata: &'a BTreeMap<String, String>,
}

const SENTINEL_SIGNATURE: Signature = Signature {
    lower: [0u8; 32],
    upper: [0u8; 32],
};

/// The content digest covers the JSON with both identifier strings empty.
/// The signature covers that same JSON with their ASCII contents filled in.
/// Record the offsets during encoding so metadata can never impersonate a slot.
struct EntrySignaturePreimage {
    json: Vec<u8>,
    entry_id_at: usize,
    hash_at: usize,
}

impl EntrySignaturePreimage {
    const PREFIX: &[u8] = b"ev-";
    const HASH_LEN: usize = 64;
    const ID_DIGITS: usize = 32;
    const ID_LEN: usize = Self::PREFIX.len() + Self::ID_DIGITS;

    fn content_parts(&self) -> [&[u8]; 3] {
        [
            &self.json[..self.entry_id_at],
            &self.json[self.entry_id_at + Self::ID_LEN..self.hash_at],
            &self.json[self.hash_at + Self::HASH_LEN..],
        ]
    }

    fn fill_identifiers(&mut self) {
        let digest = ContentHash::compute_parts(self.content_parts());
        let hash = &mut self.json[self.hash_at..self.hash_at + Self::HASH_LEN];
        hex::encode_to_slice(digest.as_bytes(), hash).expect("64 hex digits for a SHA-256 digest");
        let digits_at = self.entry_id_at + Self::PREFIX.len();
        self.json[self.entry_id_at..digits_at].copy_from_slice(Self::PREFIX);
        self.json
            .copy_within(self.hash_at..self.hash_at + Self::ID_DIGITS, digits_at);
    }

    fn entry_id(&self) -> &str {
        std::str::from_utf8(&self.json[self.entry_id_at..self.entry_id_at + Self::ID_LEN])
            .expect("generated entry identifier is ASCII")
    }

    fn evidence_hash(&self) -> &str {
        std::str::from_utf8(&self.json[self.hash_at..self.hash_at + Self::HASH_LEN])
            .expect("generated evidence hash is ASCII")
    }
}

impl EvidenceEntry {
    #[cfg(test)]
    fn unsigned_signature_view(&self) -> Self {
        let mut unsigned = self.clone();
        unsigned.signed_envelope.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
        unsigned
    }

    #[cfg(test)]
    fn write_unsigned_borrow_json(
        &self,
        entry_id: &str,
        evidence_hash: &str,
        err_context: &'static str,
    ) -> Result<Vec<u8>, LedgerError> {
        let view = EvidenceEntryBorrow {
            schema_version: self.schema_version,
            entry_id,
            trace_id: &self.trace_id,
            decision_id: &self.decision_id,
            policy_id: &self.policy_id,
            epoch_id: self.epoch_id,
            timestamp_ns: self.timestamp_ns,
            decision_type: self.decision_type,
            candidates: &self.candidates,
            constraints: &self.constraints,
            chosen_action: &self.chosen_action,
            witnesses: &self.witnesses,
            evidence_hash,
            signed_envelope: EvidenceSignatureEnvelopeBorrow {
                producer_id: &self.signed_envelope.producer_id,
                key_provenance: &self.signed_envelope.key_provenance,
                signed_epoch: self.signed_envelope.signed_epoch,
                verification_key: &self.signed_envelope.verification_key,
                signature: &SENTINEL_SIGNATURE,
            },
            metadata: &self.metadata,
        };
        let mut buf = Vec::with_capacity(1280);
        serde_json::to_writer(&mut buf, &view).map_err(|e| {
            LedgerError::SchemaValidationFailed {
                reason: format!("{err_context}: {e}"),
            }
        })?;
        Ok(buf)
    }

    #[cfg(test)]
    fn unsigned_signature_preimage(&self) -> Result<Vec<u8>, LedgerError> {
        self.write_unsigned_borrow_json(
            &self.entry_id,
            &self.evidence_hash,
            "evidence entry signature preimage serialization failed",
        )
    }

    /// Encode the unsigned entry once. Both fixed-width slots come from
    /// the digest even when verifying an untrusted, malformed entry.
    fn signature_preimage(&self) -> Result<EntrySignaturePreimage, LedgerError> {
        let err = |e: serde_json::Error| LedgerError::SchemaValidationFailed {
            reason: format!("evidence entry serialization failed: {e}"),
        };
        // A runtime guardplane row with producer provenance is about 2.7 KiB.
        let mut buf = Vec::with_capacity(3072);
        buf.extend_from_slice(br#"{"schema_version":"#);
        serde_json::to_writer(&mut buf, &self.schema_version).map_err(err)?;
        buf.extend_from_slice(br#","entry_id":""#);
        let entry_id_at = buf.len();
        buf.extend_from_slice(&[0; EntrySignaturePreimage::ID_LEN]);
        buf.extend_from_slice(br#"","trace_id":"#);
        serde_json::to_writer(&mut buf, &self.trace_id).map_err(err)?;
        buf.extend_from_slice(br#","decision_id":"#);
        serde_json::to_writer(&mut buf, &self.decision_id).map_err(err)?;
        buf.extend_from_slice(br#","policy_id":"#);
        serde_json::to_writer(&mut buf, &self.policy_id).map_err(err)?;
        buf.extend_from_slice(br#","epoch_id":"#);
        serde_json::to_writer(&mut buf, &self.epoch_id).map_err(err)?;
        buf.extend_from_slice(br#","timestamp_ns":"#);
        serde_json::to_writer(&mut buf, &self.timestamp_ns).map_err(err)?;
        buf.extend_from_slice(br#","decision_type":"#);
        serde_json::to_writer(&mut buf, &self.decision_type).map_err(err)?;
        buf.extend_from_slice(br#","candidates":"#);
        serde_json::to_writer(&mut buf, &self.candidates).map_err(err)?;
        buf.extend_from_slice(br#","constraints":"#);
        serde_json::to_writer(&mut buf, &self.constraints).map_err(err)?;
        buf.extend_from_slice(br#","chosen_action":"#);
        serde_json::to_writer(&mut buf, &self.chosen_action).map_err(err)?;
        buf.extend_from_slice(br#","witnesses":"#);
        serde_json::to_writer(&mut buf, &self.witnesses).map_err(err)?;
        buf.extend_from_slice(br#","evidence_hash":""#);
        let hash_at = buf.len();
        buf.extend_from_slice(&[0; EntrySignaturePreimage::HASH_LEN]);
        buf.extend_from_slice(br#"","signed_envelope":"#);
        let signed_envelope = EvidenceSignatureEnvelopeBorrow {
            producer_id: &self.signed_envelope.producer_id,
            key_provenance: &self.signed_envelope.key_provenance,
            signed_epoch: self.signed_envelope.signed_epoch,
            verification_key: &self.signed_envelope.verification_key,
            signature: &SENTINEL_SIGNATURE,
        };
        serde_json::to_writer(&mut buf, &signed_envelope).map_err(err)?;
        buf.extend_from_slice(br#","metadata":"#);
        serde_json::to_writer(&mut buf, &self.metadata).map_err(err)?;
        buf.push(b'}');
        let mut preimage = EntrySignaturePreimage {
            json: buf,
            entry_id_at,
            hash_at,
        };
        preimage.fill_identifiers();
        Ok(preimage)
    }

    fn checked_signature_preimage(&self) -> Result<Vec<u8>, LedgerError> {
        self.check_identifiers(self.signature_preimage()?)
    }

    fn check_identifiers(&self, preimage: EntrySignaturePreimage) -> Result<Vec<u8>, LedgerError> {
        use subtle::ConstantTimeEq;

        let hash_matches = self
            .evidence_hash
            .as_bytes()
            .ct_eq(preimage.evidence_hash().as_bytes());
        let id_matches = self
            .entry_id
            .as_bytes()
            .ct_eq(preimage.entry_id().as_bytes());
        if !bool::from(hash_matches) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!("evidence hash mismatch for entry {}", self.entry_id),
            });
        }
        if !bool::from(id_matches) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "entry id mismatch: expected {}, actual {}",
                    preimage.entry_id(),
                    self.entry_id
                ),
            });
        }
        Ok(preimage.json)
    }

    /// Read the mandatory producer authentication envelope.
    pub fn signed_envelope(&self) -> &EvidenceSignatureEnvelope {
        &self.signed_envelope
    }

    /// Whether this entry carries a computed identity and a non-sentinel
    /// signature (bd-ui8di).
    ///
    /// A freshly built entry is sealed; a builder-internal or explicitly
    /// unsealed entry is not. Post-seal normalization consults this to decide
    /// whether a content change would invalidate an existing seal.
    pub fn is_sealed(&self) -> bool {
        !self.entry_id.is_empty()
            && !self.evidence_hash.is_empty()
            && self.signed_envelope.signature != Signature::from_bytes(SIGNATURE_SENTINEL)
    }

    /// Clear the sealed identity so a mutated entry fails closed at admission
    /// until it is re-sealed by an authorized signer (bd-ui8di).
    ///
    /// Content-derived identifiers and the producer signature are reset to
    /// their pre-seal (empty / sentinel) state. The remaining envelope
    /// provenance identifies the original producer for a subsequent rebuild.
    /// Admission rejects the sentinel signature on an unsealed entry.
    pub fn unseal(&mut self) {
        self.entry_id.clear();
        self.evidence_hash.clear();
        self.signed_envelope.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
    }

    /// Canonical ordering fingerprint of the content lists, used to detect
    /// whether an in-place normalization actually changed the entry (bd-ui8di).
    pub(crate) fn canonical_content_fingerprint(&self) -> Vec<u8> {
        let mut fingerprint = Vec::new();
        for candidate in &self.candidates {
            fingerprint.extend_from_slice(candidate.action_name.as_bytes());
            fingerprint.push(0);
            fingerprint.extend_from_slice(&candidate.expected_loss_millionths.to_le_bytes());
            fingerprint.push(0);
        }
        fingerprint.push(1);
        for constraint in &self.constraints {
            fingerprint.extend_from_slice(constraint.constraint_id.as_bytes());
            fingerprint.push(0);
        }
        fingerprint.push(1);
        for witness in &self.witnesses {
            fingerprint.extend_from_slice(witness.witness_id.as_bytes());
            fingerprint.push(0);
        }
        fingerprint
    }

    /// Verify this entry against an externally trusted producer identity.
    ///
    /// The identity must come from an authenticated registry or recorded-run
    /// trust input. The claimant-controlled envelope embedded in this entry is
    /// never accepted as its own trust anchor.
    pub fn verify_with_trusted_identity(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        let prepared_key =
            PreparedVerificationKey::prepare(trusted_identity.verification_key.clone());
        self.verify_with_prepared_key(trusted_identity, &prepared_key)
    }

    pub(crate) fn verify_with_prepared_key(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        if prepared_key.raw() != &trusted_identity.verification_key {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "prepared verification key does not match trusted runtime identity"
                    .to_string(),
            });
        }
        let reader_version = current_schema_version();
        if !self.schema_version.is_compatible_with(&reader_version) {
            return Err(LedgerError::IncompatibleSchema {
                entry_version: self.schema_version,
                reader_version,
            });
        }
        let preimage = self.checked_signature_preimage()?;

        let envelope = self.signed_envelope();
        envelope.validate_public_provenance()?;
        if envelope.signed_epoch != self.epoch_id {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence signature epoch mismatch: envelope {}, entry {}",
                    envelope.signed_epoch.as_u64(),
                    self.epoch_id.as_u64()
                ),
            });
        }
        self.verify_claimed_identity(trusted_identity)?;
        prepared_key
            .verify(&preimage, &envelope.signature)
            .map_err(|_| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "invalid evidence signature from producer: {}",
                    envelope.producer_id
                ),
            })
    }

    fn verify_claimed_identity(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
    ) -> Result<(), LedgerError> {
        let envelope = self.signed_envelope();
        if !trusted_identity.matches_envelope(envelope) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence signer is not the trusted runtime identity: claimed {}/{}, trusted \
                     {}/{}",
                    envelope.producer_id,
                    envelope.key_provenance.key_id,
                    trusted_identity.producer_id,
                    trusted_identity.key_provenance.key_id
                ),
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// EvidenceChainReceipt — authenticated, lossless batch sealing
// ---------------------------------------------------------------------------

/// One position in the authenticated evidence-entry chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceChainLink {
    /// Contiguous position in the ledger, starting at zero.
    pub sequence: u64,
    /// Chain hash immediately preceding this link, or `None` at genesis.
    pub previous_chain_hash: Option<String>,
    /// Exact content-addressed entry identifier at this position.
    pub entry_id: String,
    /// Exact evidence hash at this position.
    pub evidence_hash: String,
    /// Domain-separated hash of the ledger coordinates and exact entry.
    pub chain_hash: String,
}

struct ExactBatchExpectation<'a> {
    ledger_id: &'a str,
    run_id: &'a str,
    first_sequence: u64,
    previous_chain_hash: Option<&'a str>,
    entries_already_verified: bool,
}

// Limit speculative work on malformed batches and bound the number of threads
// even when several orchestrators share a process. The caller always works.
const EVIDENCE_WINDOW: usize = 512;
const MIN_PARALLEL_ROWS: usize = 128;
const MAX_EVIDENCE_HELPERS: usize = 3;
static ACTIVE_EVIDENCE_HELPERS: AtomicUsize = AtomicUsize::new(0);

struct EvidenceWorker<'a>(&'a AtomicUsize);

impl<'a> EvidenceWorker<'a> {
    fn try_acquire(active: &'a AtomicUsize) -> Option<Self> {
        active
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_EVIDENCE_HELPERS).then_some(n + 1)
            })
            .ok()
            .map(|_| Self(active))
    }
}

impl Drop for EvidenceWorker<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Prepare independent, side-effect-free rows. The caller still consumes each
/// result in order, interleaving it with duplicate, policy, and chain checks.
/// Row zero runs alone so an invalid first entry never fans out.
pub(crate) fn prepare_evidence_rows<'a, T: Sync, U: Send + 'a>(
    rows: &'a [T],
    prepare: impl Fn(usize, &T) -> U + Sync + 'a,
) -> impl ExactSizeIterator<Item = U> + 'a {
    let width = if rows.len() > MIN_PARALLEL_ROWS {
        std::thread::available_parallelism().map_or(1, usize::from)
    } else {
        1
    };
    prepare_evidence_rows_with_width(rows, prepare, width, &ACTIVE_EVIDENCE_HELPERS)
}

fn prepare_evidence_rows_with_width<'a, T: Sync, U: Send + 'a>(
    rows: &'a [T],
    prepare: impl Fn(usize, &T) -> U + Sync + 'a,
    width: usize,
    active: &'a AtomicUsize,
) -> impl ExactSizeIterator<Item = U> + 'a {
    let mut pending = Vec::new().into_iter();
    (0..rows.len()).map(move |index| {
        let count = (rows.len() - index).min(EVIDENCE_WINDOW);
        if width > 1 && index > 0 && pending.len() == 0 && count >= MIN_PARALLEL_ROWS {
            let workers = width.min(1 + MAX_EVIDENCE_HELPERS).min(count / 64);
            let grain = count.div_ceil(workers);
            let mut window = Vec::with_capacity(count);
            window.resize_with(count, || None);
            std::thread::scope(|scope| {
                let fill = |offset: usize, slots: &mut [Option<U>]| {
                    for (i, slot) in slots.iter_mut().enumerate() {
                        *slot = Some(prepare(offset + i, &rows[offset + i]));
                    }
                };
                let (lead, rest) = window.split_at_mut(grain);
                for (i, chunk) in rest.chunks_mut(grain).enumerate() {
                    let Some(permit) = EvidenceWorker::try_acquire(active) else {
                        break;
                    };
                    let offset = index + (i + 1) * grain;
                    let worker = std::thread::Builder::new().spawn_scoped(scope, move || {
                        let _permit = permit;
                        fill(offset, chunk);
                    });
                    if worker.is_err() {
                        break;
                    }
                }
                fill(index, lead);
            });
            pending = window.into_iter();
        }
        // A busy process or an OS spawn failure leaves unassigned slots.
        // Perform the same full operation inline for every such slot.
        pending
            .next()
            .flatten()
            .unwrap_or_else(|| prepare(index, &rows[index]))
    })
}

/// Immutable entries from one execution, in the order sealed by its receipt.
/// A snapshot can outlive the ledger. It contains no commit authority.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(transparent)]
pub struct EvidenceEntries(Arc<Vec<EvidenceEntry>>);

impl EvidenceEntries {
    /// Take ownership for an editable artifact, copying only if still shared.
    pub fn into_vec(self) -> Vec<EvidenceEntry> {
        Arc::unwrap_or_clone(self.0)
    }
}

impl std::ops::Deref for EvidenceEntries {
    type Target = [EvidenceEntry];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl<'a> IntoIterator for &'a EvidenceEntries {
    type Item = &'a EvidenceEntry;
    type IntoIter = std::slice::Iter<'a, EvidenceEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Newly signed rows, held privately under a read borrow of the exact verifier.
/// Only builders enter here. Imported entries always re-encode their contents.
/// Neither callers nor other rows can edit a row between signing and sealing.
pub(crate) struct FreshEvidenceBatch<'a> {
    ledger: &'a InMemoryLedger,
    entries: Vec<EvidenceEntry>,
    pending: Result<BTreeSet<String>, LedgerError>,
    build_error: Option<LedgerError>,
}

struct BuiltEvidenceEntry {
    entry: EvidenceEntry,
    checked: Result<(), LedgerError>,
}

impl<'a> FreshEvidenceBatch<'a> {
    pub(crate) fn new(ledger: &'a InMemoryLedger, capacity: usize) -> Self {
        Self {
            ledger,
            entries: Vec::with_capacity(capacity),
            pending: Ok(BTreeSet::new()),
            build_error: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn entries(&self) -> &[EvidenceEntry] {
        &self.entries
    }

    pub(crate) fn push(&mut self, builder: EvidenceEntryBuilder) -> Result<(), LedgerError> {
        if let Some(error) = &self.build_error {
            return Err(error.clone());
        }
        self.accept(self.ledger.build_and_check_entry(builder))
    }

    fn accept(
        &mut self,
        result: Result<BuiltEvidenceEntry, LedgerError>,
    ) -> Result<(), LedgerError> {
        // Builders used to finish before any ledger failure was surfaced.
        // Preserve that order, including a late failure after a duplicate.
        let BuiltEvidenceEntry { entry, checked } = result.inspect_err(|error| {
            self.build_error = Some(error.clone());
        })?;
        if let Ok(ids) = &mut self.pending
            && let Err(error) = self.ledger.reserve_entry_id(ids, &entry).and(checked)
        {
            self.pending = Err(error);
        }
        self.entries.push(entry);
        Ok(())
    }

    pub(crate) fn append<T: Sync>(
        &mut self,
        rows: &[T],
        build: impl Fn(usize, &T) -> Result<EvidenceEntryBuilder, LedgerError> + Sync,
    ) -> Result<(), LedgerError> {
        if let Some(error) = &self.build_error {
            return Err(error.clone());
        }
        let ledger = self.ledger;
        let prepared = prepare_evidence_rows(rows, |index, row| {
            ledger.build_and_check_entry(build(index, row)?)
        });
        for result in prepared {
            self.accept(result)?;
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        authority: &EvidenceSigningAuthority,
    ) -> Result<ValidatedChainedBatch, LedgerError> {
        if let Some(error) = self.build_error {
            return Err(error);
        }
        self.ledger
            .seal_pending_batch(self.entries, authority, self.pending)
    }
}

/// A signed, chained evidence batch pre-validated against an [`InMemoryLedger`]
/// tip so fallible post-validation lifecycle work can commit without redoing
/// per-entry Ed25519 verification when the ledger tip is unchanged.
pub(crate) struct ValidatedChainedBatch {
    entries: Arc<Vec<EvidenceEntry>>,
    receipt: EvidenceChainReceipt,
    pending_ids: BTreeSet<String>,
    next_sequence: u64,
    expected_ledger_token: Arc<u8>,
    expected_ledger_id: String,
    expected_first_sequence: u64,
    expected_previous_head: Option<String>,
    expected_current_epoch: Option<SecurityEpoch>,
    expected_registry_revision: u64,
}

impl ValidatedChainedBatch {
    pub(crate) fn into_parts(self) -> (Vec<EvidenceEntry>, EvidenceChainReceipt) {
        (Arc::unwrap_or_clone(self.entries), self.receipt)
    }

    pub(crate) fn entries(&self) -> EvidenceEntries {
        EvidenceEntries(Arc::clone(&self.entries))
    }

    pub(crate) fn receipt(&self) -> &EvidenceChainReceipt {
        &self.receipt
    }
}

/// Signed receipt sealing an exact, ordered evidence-entry batch.
///
/// The receipt is deliberately separate from [`EvidenceEntry`]: it preserves
/// the complete live entry schema while adding ledger identity, sequence, and
/// predecessor/head commitments without projecting into a second, lossy
/// evidence model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceChainReceipt {
    pub schema_version: String,
    pub ledger_id: String,
    /// Run identity shared by every exact entry in this batch.
    pub run_id: String,
    pub links: Vec<EvidenceChainLink>,
    pub head_chain_hash: String,
    signed_envelope: EvidenceSignatureEnvelope,
}

/// A preimage can be reused only while the freshly sealed receipt is
/// immutably borrowed. No cache reaches the mutable, portable receipt.
struct ReceiptVerification<'a> {
    receipt: &'a EvidenceChainReceipt,
    freshly_signed: Option<Vec<u8>>,
}

impl EvidenceChainReceipt {
    fn validate_ledger_id(ledger_id: &str) -> Result<(), LedgerError> {
        if ledger_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence chain ledger id must not be empty".to_string(),
            });
        }
        Ok(())
    }

    fn compute_link_hash(
        scratch: &mut Vec<u8>,
        ledger_id: &str,
        run_id: &str,
        sequence: u64,
        previous_chain_hash: Option<&str>,
        entry: &EvidenceEntry,
    ) -> Result<String, LedgerError> {
        scratch.clear();
        serde_json::to_writer(
            &mut *scratch,
            &(
                EVIDENCE_CHAIN_LINK_DOMAIN,
                EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION,
                ledger_id,
                run_id,
                sequence,
                previous_chain_hash,
                &entry.entry_id,
                &entry.evidence_hash,
            ),
        )
        .map_err(|error| LedgerError::SchemaValidationFailed {
            reason: format!("evidence chain link serialization failed: {error}"),
        })?;
        Ok(ContentHash::compute(scratch).to_hex())
    }

    fn signature_payload(&self) -> Result<Vec<u8>, LedgerError> {
        serde_json::to_vec(&(
            EVIDENCE_CHAIN_RECEIPT_SIGNATURE_DOMAIN,
            &self.schema_version,
            &self.ledger_id,
            &self.run_id,
            &self.links,
            &self.head_chain_hash,
        ))
        .map_err(|error| LedgerError::SchemaValidationFailed {
            reason: format!("evidence chain receipt serialization failed: {error}"),
        })
    }

    pub(crate) fn issue_with_authority(
        ledger_id: impl Into<String>,
        first_sequence: u64,
        previous_chain_hash: Option<&str>,
        entries: &[EvidenceEntry],
        authority: &EvidenceSigningAuthority,
    ) -> Result<Self, LedgerError> {
        let mut receipt = Self::assemble(
            ledger_id,
            first_sequence,
            previous_chain_hash,
            entries,
            authority,
            false,
        )?;
        receipt.seal(authority)?;
        Ok(receipt)
    }

    fn assemble(
        ledger_id: impl Into<String>,
        first_sequence: u64,
        previous_chain_hash: Option<&str>,
        entries: &[EvidenceEntry],
        authority: &EvidenceSigningAuthority,
        entries_already_verified: bool,
    ) -> Result<Self, LedgerError> {
        let ledger_id = ledger_id.into();
        Self::validate_ledger_id(&ledger_id)?;
        let first_entry = entries
            .first()
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: "evidence chain receipt cannot seal an empty batch".to_string(),
            })?;
        let trusted_identity = authority.verification_identity();
        trusted_identity.validate()?;
        let prepared_key = authority
            .signing_identity()
            .prepared_verification_key
            .as_ref();
        let signed_epoch = first_entry.epoch_id;
        let run_id = first_entry.trace_id.clone();
        if run_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence chain run id must not be empty".to_string(),
            });
        }
        let mut links = Vec::with_capacity(entries.len());
        let mut scratch = Vec::new();
        let mut entry_ids = BTreeSet::new();
        let mut sequence = first_sequence;
        let mut previous = previous_chain_hash.map(str::to_string);
        let mut checks = (!entries_already_verified).then(|| {
            prepare_evidence_rows(entries, |_, entry| {
                entry.verify_with_prepared_key(&trusted_identity, prepared_key)
            })
        });

        for entry in entries {
            if !entry_ids.insert(entry.entry_id.as_str()) {
                return Err(LedgerError::DuplicateEntryId {
                    entry_id: entry.entry_id.clone(),
                });
            }
            if entry.trace_id != run_id {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain batch crosses runs: expected {run_id}, actual {}",
                        entry.trace_id
                    ),
                });
            }
            if entry.epoch_id != signed_epoch {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain batch crosses epochs: expected {}, actual {}",
                        signed_epoch.as_u64(),
                        entry.epoch_id.as_u64()
                    ),
                });
            }
            if let Some(checks) = &mut checks {
                checks.next().expect("one verification per entry")?;
            } else {
                entry.verify_claimed_identity(&trusted_identity)?;
            }
            let chain_hash = Self::compute_link_hash(
                &mut scratch,
                &ledger_id,
                &run_id,
                sequence,
                previous.as_deref(),
                entry,
            )?;
            links.push(EvidenceChainLink {
                sequence,
                previous_chain_hash: previous,
                entry_id: entry.entry_id.clone(),
                evidence_hash: entry.evidence_hash.clone(),
                chain_hash: chain_hash.clone(),
            });
            previous = Some(chain_hash);
            sequence =
                sequence
                    .checked_add(1)
                    .ok_or_else(|| LedgerError::SchemaValidationFailed {
                        reason: "evidence chain sequence overflow".to_string(),
                    })?;
        }

        let head_chain_hash = previous.expect("non-empty batch always computes a chain head");
        Ok(Self {
            schema_version: EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION.to_string(),
            ledger_id,
            run_id,
            links,
            head_chain_hash,
            signed_envelope: EvidenceSignatureEnvelope::unsigned_for(
                authority.signing_identity(),
                signed_epoch,
            ),
        })
    }

    fn seal(
        &mut self,
        authority: &EvidenceSigningAuthority,
    ) -> Result<ReceiptVerification<'_>, LedgerError> {
        let signer = authority.signing_identity();
        signer.validate_for_entry_epoch(self.signed_envelope.signed_epoch)?;
        let bytes = self
            .signed_envelope
            .detached_signature_preimage(&self.signature_payload()?)?;
        self.signed_envelope.signature = signer.sign_preimage(&bytes);
        Ok(ReceiptVerification {
            receipt: self,
            freshly_signed: Some(bytes),
        })
    }

    fn for_verification(&self) -> ReceiptVerification<'_> {
        ReceiptVerification {
            receipt: self,
            freshly_signed: None,
        }
    }

    /// Verify this receipt against exact entries and externally supplied chain
    /// context.
    pub fn verify_exact_batch(
        &self,
        entries: &[EvidenceEntry],
        trusted_identity: &EvidenceVerificationIdentity,
        expected_ledger_id: &str,
        expected_run_id: &str,
        expected_first_sequence: u64,
        expected_previous_chain_hash: Option<&str>,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        let prepared_key =
            PreparedVerificationKey::prepare(trusted_identity.verification_key.clone());
        self.for_verification().verify_exact_batch(
            entries,
            trusted_identity,
            &prepared_key,
            ExactBatchExpectation {
                ledger_id: expected_ledger_id,
                run_id: expected_run_id,
                first_sequence: expected_first_sequence,
                previous_chain_hash: expected_previous_chain_hash,
                entries_already_verified: false,
            },
        )
    }
}

impl ReceiptVerification<'_> {
    fn verify_exact_batch(
        self,
        entries: &[EvidenceEntry],
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
        expected: ExactBatchExpectation<'_>,
    ) -> Result<(), LedgerError> {
        let Self {
            receipt,
            freshly_signed,
        } = self;
        let expected_ledger_id = expected.ledger_id;
        let expected_run_id = expected.run_id;
        let expected_first_sequence = expected.first_sequence;
        let expected_previous_chain_hash = expected.previous_chain_hash;
        let entries_already_verified = expected.entries_already_verified;
        trusted_identity.validate()?;
        EvidenceChainReceipt::validate_ledger_id(expected_ledger_id)?;
        if expected_run_id.trim().is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "expected evidence chain run id must not be empty".to_string(),
            });
        }
        if receipt.schema_version != EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "unsupported evidence chain receipt schema: {}",
                    receipt.schema_version
                ),
            });
        }
        if receipt.ledger_id != expected_ledger_id {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence chain ledger id mismatch: expected {expected_ledger_id}, actual {}",
                    receipt.ledger_id
                ),
            });
        }
        if receipt.run_id != expected_run_id {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence chain run id mismatch: expected {expected_run_id}, actual {}",
                    receipt.run_id
                ),
            });
        }
        if entries.is_empty() || receipt.links.is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence chain receipt cannot seal an empty batch".to_string(),
            });
        }
        if receipt.links.len() != entries.len() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence chain entry count mismatch: receipt {}, exact batch {}",
                    receipt.links.len(),
                    entries.len()
                ),
            });
        }

        let envelope = &receipt.signed_envelope;
        match freshly_signed {
            Some(bytes) => {
                envelope.verify_detached_preimage(trusted_identity, prepared_key, || Ok(bytes))?
            }
            None => envelope.verify_detached_with_prepared_key(
                &receipt.signature_payload()?,
                trusted_identity,
                prepared_key,
            )?,
        }
        let signed_epoch = envelope.signed_epoch;
        let mut entry_ids = BTreeSet::new();
        let mut scratch = Vec::new();
        let mut sequence = expected_first_sequence;
        let mut previous = expected_previous_chain_hash;
        let mut checks = (!entries_already_verified).then(|| {
            prepare_evidence_rows(entries, |_, entry| {
                entry.verify_with_prepared_key(trusted_identity, prepared_key)
            })
        });
        for (entry, link) in entries.iter().zip(&receipt.links) {
            if !entry_ids.insert(entry.entry_id.as_str()) {
                return Err(LedgerError::DuplicateEntryId {
                    entry_id: entry.entry_id.clone(),
                });
            }
            if let Some(checks) = &mut checks {
                checks.next().expect("one verification per entry")?;
            } else {
                // `InMemoryLedger::validate_chained_batch_inner` already verified
                // each entry's schema, content IDs, provenance, and Ed25519
                // signature; still enforce that every entry's signer matches
                // this receipt's exact trusted identity.
                entry.verify_claimed_identity(trusted_identity)?;
            }
            if entry.trace_id != receipt.run_id {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain exact entry belongs to run {}, not {}",
                        entry.trace_id, receipt.run_id
                    ),
                });
            }
            if entry.epoch_id != signed_epoch {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain receipt epoch mismatch: receipt {}, entry {}",
                        signed_epoch.as_u64(),
                        entry.epoch_id.as_u64()
                    ),
                });
            }
            if link.sequence != sequence {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain sequence mismatch: expected {sequence}, actual {}",
                        link.sequence
                    ),
                });
            }
            if link.previous_chain_hash.as_deref() != previous {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain predecessor mismatch at sequence {}",
                        link.sequence
                    ),
                });
            }
            if link.entry_id != entry.entry_id || link.evidence_hash != entry.evidence_hash {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence chain exact-entry binding mismatch at sequence {}",
                        link.sequence
                    ),
                });
            }
            let expected_hash = EvidenceChainReceipt::compute_link_hash(
                &mut scratch,
                &receipt.ledger_id,
                &receipt.run_id,
                sequence,
                previous,
                entry,
            )?;
            if link.chain_hash != expected_hash {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!("evidence chain hash mismatch at sequence {}", link.sequence),
                });
            }
            previous = Some(link.chain_hash.as_str());
            sequence =
                sequence
                    .checked_add(1)
                    .ok_or_else(|| LedgerError::SchemaValidationFailed {
                        reason: "evidence chain sequence overflow".to_string(),
                    })?;
        }
        if previous != Some(receipt.head_chain_hash.as_str()) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "evidence chain head does not match the final exact entry".to_string(),
            });
        }
        Ok(())
    }
}

impl EvidenceChainReceipt {
    pub fn signed_envelope(&self) -> &EvidenceSignatureEnvelope {
        &self.signed_envelope
    }

    pub fn first_sequence(&self) -> u64 {
        self.links.first().map_or(0, |link| link.sequence)
    }

    pub fn previous_chain_hash(&self) -> Option<&str> {
        self.links
            .first()
            .and_then(|link| link.previous_chain_hash.as_deref())
    }
}

/// Portable run artifact containing the exact entries and their signed chain
/// receipt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceChainArtifact {
    pub entries: Vec<EvidenceEntry>,
    pub receipt: EvidenceChainReceipt,
}

/// Borrow the exact signed batch for verification and serialization while
/// the execution result owns it. This has the same wire format as
/// [`EvidenceChainArtifact`], including every entry and the complete receipt.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename = "EvidenceChainArtifact")]
pub struct EvidenceChainArtifactRef<'a> {
    pub entries: &'a [EvidenceEntry],
    pub receipt: &'a EvidenceChainReceipt,
}

impl EvidenceChainArtifact {
    pub fn new(entries: Vec<EvidenceEntry>, receipt: EvidenceChainReceipt) -> Self {
        Self { entries, receipt }
    }

    /// Verify the artifact against an externally authenticated trust root and
    /// expected ledger position.
    pub fn verify_with_context(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        expected_ledger_id: &str,
        expected_run_id: &str,
        expected_first_sequence: u64,
        expected_previous_chain_hash: Option<&str>,
    ) -> Result<(), LedgerError> {
        self.receipt.verify_exact_batch(
            &self.entries,
            trusted_identity,
            expected_ledger_id,
            expected_run_id,
            expected_first_sequence,
            expected_previous_chain_hash,
        )
    }

    /// Verify a complete one-batch ledger beginning at genesis.
    pub fn verify_genesis(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        expected_ledger_id: &str,
        expected_run_id: &str,
    ) -> Result<(), LedgerError> {
        self.verify_with_context(
            trusted_identity,
            expected_ledger_id,
            expected_run_id,
            0,
            None,
        )
    }

    /// Verify a complete one-batch ledger beginning at genesis using a
    /// pre-parsed [`PreparedVerificationKey`] whose raw bytes must match
    /// `trusted_identity.verification_key`.
    pub fn verify_genesis_with_prepared_key(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
        expected_ledger_id: &str,
        expected_run_id: &str,
    ) -> Result<(), LedgerError> {
        EvidenceChainArtifactRef {
            entries: &self.entries,
            receipt: &self.receipt,
        }
        .verify_genesis_with_prepared_key(
            trusted_identity,
            prepared_key,
            expected_ledger_id,
            expected_run_id,
        )
    }
}

impl EvidenceChainArtifactRef<'_> {
    /// Verify the borrowed entries and genesis receipt against the supplied
    /// trust root, including the binding of the prepared key to that identity.
    pub fn verify_genesis_with_prepared_key(
        &self,
        trusted_identity: &EvidenceVerificationIdentity,
        prepared_key: &PreparedVerificationKey,
        expected_ledger_id: &str,
        expected_run_id: &str,
    ) -> Result<(), LedgerError> {
        trusted_identity.validate()?;
        if prepared_key.raw() != &trusted_identity.verification_key {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "prepared verification key does not match trusted evidence identity"
                    .to_string(),
            });
        }
        self.receipt.for_verification().verify_exact_batch(
            self.entries,
            trusted_identity,
            prepared_key,
            ExactBatchExpectation {
                ledger_id: expected_ledger_id,
                run_id: expected_run_id,
                first_sequence: 0,
                previous_chain_hash: None,
                entries_already_verified: false,
            },
        )
    }
}

// ---------------------------------------------------------------------------
// EvidenceEntryBuilder — ergonomic construction
// ---------------------------------------------------------------------------

/// Builder for constructing [`EvidenceEntry`] instances.
#[derive(Debug)]
pub struct EvidenceEntryBuilder {
    trace_id: String,
    decision_id: String,
    policy_id: String,
    epoch_id: SecurityEpoch,
    timestamp_ns: u64,
    decision_type: DecisionType,
    candidates: Vec<CandidateAction>,
    constraints: Vec<Constraint>,
    chosen_action: Option<ChosenAction>,
    witnesses: Vec<Witness>,
    metadata: BTreeMap<String, String>,
    signing_identity: EvidenceSigningIdentity,
}

impl EvidenceEntryBuilder {
    /// Start building an entry with an explicit runtime authority.
    pub fn new_with_runtime_authority(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
        authority: &RuntimeEvidenceAuthority,
    ) -> Self {
        Self::new_with_signing_identity(
            trace_id,
            decision_id,
            policy_id,
            epoch_id,
            decision_type,
            authority.signing_identity(),
        )
    }

    /// Start building an explicitly lab-scoped entry.
    pub fn new_with_lab_authority(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
        authority: &LabEvidenceAuthority,
    ) -> Self {
        Self::new_with_signing_identity(
            trace_id,
            decision_id,
            policy_id,
            epoch_id,
            decision_type,
            authority.signing_identity(),
        )
    }

    pub(crate) fn new_with_authority(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
        authority: &EvidenceSigningAuthority,
    ) -> Self {
        Self::new_with_signing_identity(
            trace_id,
            decision_id,
            policy_id,
            epoch_id,
            decision_type,
            authority.signing_identity(),
        )
    }

    fn new_with_signing_identity(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
        signing_identity: &EvidenceSigningIdentity,
    ) -> Self {
        Self {
            trace_id: trace_id.into(),
            decision_id: decision_id.into(),
            policy_id: policy_id.into(),
            epoch_id,
            timestamp_ns: 0,
            decision_type,
            // H6.1 audit: typical evidence entries have 2-3 candidates, 3-8 constraints, 2-3 witnesses
            candidates: Vec::with_capacity(4),
            constraints: Vec::with_capacity(8),
            chosen_action: None,
            witnesses: Vec::with_capacity(4),
            metadata: BTreeMap::new(),
            signing_identity: signing_identity.clone(),
        }
    }

    /// Start building a deterministic, explicitly labelled lab fixture.
    ///
    /// The resulting signature provenance is `lab_fixture` and cannot be
    /// admitted by a runtime ledger. Product code must call
    /// [`Self::new_with_runtime_authority`].
    pub fn new_lab_fixture(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
    ) -> Self {
        Self::new_with_lab_authority(
            trace_id,
            decision_id,
            policy_id,
            epoch_id,
            decision_type,
            &DEFAULT_EVIDENCE_SIGNING_KEY,
        )
    }

    #[cfg(test)]
    pub fn new(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
    ) -> Self {
        Self::new_lab_fixture(trace_id, decision_id, policy_id, epoch_id, decision_type)
    }

    /// Set the timestamp.
    pub fn timestamp_ns(mut self, ts: u64) -> Self {
        self.timestamp_ns = ts;
        self
    }

    /// Add a candidate action.
    pub fn candidate(mut self, candidate: CandidateAction) -> Self {
        self.candidates.push(candidate);
        self
    }

    /// Add a constraint.
    pub fn constraint(mut self, constraint: Constraint) -> Self {
        self.constraints.push(constraint);
        self
    }

    /// Set the chosen action.
    pub fn chosen(mut self, action: ChosenAction) -> Self {
        self.chosen_action = Some(action);
        self
    }

    /// Add a witness.
    pub fn witness(mut self, witness: Witness) -> Self {
        self.witnesses.push(witness);
        self
    }

    /// Add metadata.
    pub fn meta(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }

    #[cfg(test)]
    fn signed_by(mut self, producer_id: impl Into<String>, signing_key: SigningKey) -> Self {
        self.signing_identity = EvidenceSigningIdentity::from_signing_key(
            producer_id,
            signing_key,
            SecurityEpoch::GENESIS,
            1,
            None,
        )
        .expect("test signing identity must be valid");
        self
    }

    #[cfg(test)]
    fn signed_by_identity(mut self, signing_identity: EvidenceSigningIdentity) -> Self {
        self.signing_identity = signing_identity;
        self
    }

    /// Build the entry, computing entry_id and evidence_hash.
    ///
    /// Returns `Err` if `chosen_action` was not set.
    pub fn build(self) -> Result<EvidenceEntry, LedgerError> {
        self.seal().map(|(entry, _)| entry)
    }

    // A caller outside this module can only obtain the finished entry. The
    // ledger may use the just-signed bytes before the entry escapes to anyone
    // who could modify its public fields.
    fn seal(self) -> Result<(EvidenceEntry, EntrySignaturePreimage), LedgerError> {
        let signing_identity = self.signing_identity;
        let chosen_action = self.chosen_action.ok_or(LedgerError::MissingChosenAction)?;
        signing_identity.validate_for_entry_epoch(self.epoch_id)?;

        let mut temp_entry = EvidenceEntry {
            schema_version: current_schema_version(),
            entry_id: String::new(),
            trace_id: self.trace_id,
            decision_id: self.decision_id,
            policy_id: self.policy_id,
            epoch_id: self.epoch_id,
            timestamp_ns: self.timestamp_ns,
            decision_type: self.decision_type,
            // bd-ui8di: seal over the SINGLE canonical order that
            // `evidence_ordering` validates against. Sorting candidates by
            // `action_name` alone (the prior builder behavior) could seal an
            // entry that then failed `validate_entry_ordering`, whose key is
            // `(action_name, expected_loss_millionths)`. Normalizing with the
            // exact canonical comparator before content IDs and the signature
            // are derived keeps a freshly built entry both canonical and
            // correctly sealed.
            candidates: {
                let mut c = self.candidates;
                sort_candidates(&mut c);
                c
            },
            constraints: {
                let mut c = self.constraints;
                sort_constraints(&mut c);
                c
            },
            chosen_action,
            witnesses: {
                let mut w = self.witnesses;
                sort_witnesses(&mut w);
                w
            },
            evidence_hash: String::new(),
            signed_envelope: EvidenceSignatureEnvelope::unsigned_for(
                &signing_identity,
                self.epoch_id,
            ),
            metadata: self.metadata,
        };
        // Bind the original envelope, including its epoch and key provenance.
        // Only the sentinel signature is replaced after the IDs are computed.
        let preimage = temp_entry.signature_preimage()?;
        temp_entry.entry_id = preimage.entry_id().to_owned();
        temp_entry.evidence_hash = preimage.evidence_hash().to_owned();
        temp_entry.signed_envelope.signature = signing_identity.sign_preimage(&preimage.json);

        Ok((temp_entry, preimage))
    }
}

/// Deliberate opt-in for legacy-shaped integration fixtures.
///
/// Importing this lab-named trait is required before
/// `EvidenceEntryBuilder::new(...)` resolves outside this module's unit tests.
/// The resulting entry is permanently marked with lab authority and cannot be
/// admitted by a runtime ledger.
pub trait LabFixtureEvidenceEntryBuilderExt: Sized {
    fn new(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
    ) -> Self;
}

impl LabFixtureEvidenceEntryBuilderExt for EvidenceEntryBuilder {
    fn new(
        trace_id: impl Into<String>,
        decision_id: impl Into<String>,
        policy_id: impl Into<String>,
        epoch_id: SecurityEpoch,
        decision_type: DecisionType,
    ) -> Self {
        EvidenceEntryBuilder::new_lab_fixture(
            trace_id,
            decision_id,
            policy_id,
            epoch_id,
            decision_type,
        )
    }
}

/// Deterministic cryptographic hash for content addressing.
///
/// Uses SHA-256 for collision resistance and tamper detection.
fn deterministic_hash(input: &str) -> String {
    deterministic_hash_bytes(input.as_bytes())
}

fn deterministic_hash_bytes(input: &[u8]) -> String {
    ContentHash::compute(input).to_hex()
}

// ---------------------------------------------------------------------------
// LedgerError
// ---------------------------------------------------------------------------

/// Errors from evidence ledger operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LedgerError {
    /// Builder was missing the chosen action.
    MissingChosenAction,
    /// Entry failed schema validation.
    SchemaValidationFailed { reason: String },
    /// Schema version incompatible with reader.
    IncompatibleSchema {
        entry_version: SchemaVersion,
        reader_version: SchemaVersion,
    },
    /// Duplicate entry ID in the ledger.
    DuplicateEntryId { entry_id: String },
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingChosenAction => write!(f, "chosen action is required"),
            Self::SchemaValidationFailed { reason } => {
                write!(f, "schema validation failed: {reason}")
            }
            Self::IncompatibleSchema {
                entry_version,
                reader_version,
            } => write!(
                f,
                "incompatible schema: entry {entry_version}, reader {reader_version}"
            ),
            Self::DuplicateEntryId { entry_id } => {
                write!(f, "duplicate entry id: {entry_id}")
            }
        }
    }
}

impl std::error::Error for LedgerError {}

// ---------------------------------------------------------------------------
// EvidenceEmitter — trait for emitting evidence entries
// ---------------------------------------------------------------------------

/// Trait for components that emit evidence entries.
///
/// All components that produce evidence must use this shared interface,
/// preventing ad-hoc evidence formats.
pub trait EvidenceEmitter: fmt::Debug {
    /// Emit an evidence entry to the ledger.
    fn emit(&mut self, entry: EvidenceEntry) -> Result<(), LedgerError>;

    /// Atomically emit an ordered batch of evidence entries.
    ///
    /// Implementors that do not provide a transactional batch path fail
    /// closed before emitting any entry when the batch contains more than one
    /// item. This preserves source compatibility for single-entry emitters
    /// without pretending that repeated [`Self::emit`] calls are atomic.
    fn emit_batch(&mut self, entries: Vec<EvidenceEntry>) -> Result<(), LedgerError> {
        if entries.len() > 1 {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "atomic evidence batch emission is unsupported by this emitter".to_string(),
            });
        }
        for entry in entries {
            self.emit(entry)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// InMemoryLedger — simple in-memory implementation
// ---------------------------------------------------------------------------

/// In-memory evidence ledger for testing and lab mode.
///
/// Stores entries in insertion order, rejects duplicates by entry_id.
#[derive(Debug, Clone)]
struct AuthorizedEvidenceProducer {
    key_provenance: EvidenceKeyProvenance,
    verification_key: PreparedVerificationKey,
}

#[derive(Debug)]
pub struct InMemoryLedger {
    entries: Arc<Vec<EvidenceEntry>>,
    entry_ids: std::collections::BTreeSet<String>,
    current_epoch: Option<SecurityEpoch>,
    allow_lab_authority: bool,
    // Prepared form: the Ed25519 point is decompressed/validated once at
    // registration instead of on every emit-time signature verification.
    authorized_producers: BTreeMap<(String, String), AuthorizedEvidenceProducer>,
    authorized_policy_ids: BTreeSet<String>,
    evidence_chain_ledger_id: Option<String>,
    evidence_chain_next_sequence: u64,
    evidence_chain_head: Option<String>,
    registry_revision: u64,
    // Unique per-instance identity token so a pre-validated batch minted by one
    // ledger can never skip full validation against a different ledger instance
    // or a clone of this ledger.
    ledger_token: Arc<u8>,
}

impl Clone for InMemoryLedger {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            entry_ids: self.entry_ids.clone(),
            current_epoch: self.current_epoch,
            allow_lab_authority: self.allow_lab_authority,
            authorized_producers: self.authorized_producers.clone(),
            authorized_policy_ids: self.authorized_policy_ids.clone(),
            evidence_chain_ledger_id: self.evidence_chain_ledger_id.clone(),
            evidence_chain_next_sequence: self.evidence_chain_next_sequence,
            evidence_chain_head: self.evidence_chain_head.clone(),
            registry_revision: self.registry_revision,
            ledger_token: Arc::new(0),
        }
    }
}

/// Public-key trust registry for detached runtime evidence.
///
/// This is the authentication-only projection of [`InMemoryLedger`]. It
/// intentionally stores no private key material and no evidence entries. The
/// registry preserves the ledger's producer, key-lineage, activation-epoch,
/// and retirement checks so detached artifacts such as causal replay traces
/// cannot accidentally use a weaker trust model.
#[derive(Debug, Clone)]
pub struct EvidenceTrustRegistry {
    registry: InMemoryLedger,
}

#[cfg(test)]
impl Default for InMemoryLedger {
    fn default() -> Self {
        Self::new_lab()
    }
}

impl InMemoryLedger {
    fn empty_for_epoch(current_epoch: Option<SecurityEpoch>, allow_lab_authority: bool) -> Self {
        Self {
            entries: Arc::default(),
            entry_ids: BTreeSet::new(),
            current_epoch,
            allow_lab_authority,
            authorized_producers: BTreeMap::new(),
            authorized_policy_ids: BTreeSet::new(),
            evidence_chain_ledger_id: None,
            evidence_chain_next_sequence: 0,
            evidence_chain_head: None,
            registry_revision: 0,
            ledger_token: Arc::new(0),
        }
    }

    /// Explicitly lab-scoped ledger trusting the built-in deterministic
    /// fixture identity.
    pub fn new_lab() -> Self {
        let mut ledger =
            Self::for_lab_authority(SecurityEpoch::GENESIS, &DEFAULT_EVIDENCE_SIGNING_KEY)
                .expect("built-in lab evidence identity must remain valid");
        ledger.current_epoch = None;
        ledger
    }

    /// Epoch-bound lab ledger trusting the built-in deterministic fixture.
    pub fn for_lab_epoch(epoch: SecurityEpoch) -> Self {
        Self {
            current_epoch: Some(epoch),
            ..Self::new_lab()
        }
    }

    #[cfg(test)]
    pub fn new() -> Self {
        Self::new_lab()
    }

    #[cfg(test)]
    pub fn for_epoch(epoch: SecurityEpoch) -> Self {
        Self::for_lab_epoch(epoch)
    }

    /// Construct a ledger from an externally trusted public identity.
    pub fn for_verification_identity(
        epoch: SecurityEpoch,
        identity: &EvidenceVerificationIdentity,
    ) -> Result<Self, LedgerError> {
        identity.validate_runtime_authority()?;
        if identity.key_provenance.activation_epoch.as_u64() > epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence trust root activates at epoch {}, after ledger epoch {}",
                    identity.key_provenance.activation_epoch.as_u64(),
                    epoch.as_u64()
                ),
            });
        }
        let mut ledger = Self::empty_for_epoch(Some(epoch), false);
        ledger.authorize_verification_identity(identity)?;
        Ok(ledger)
    }

    /// Construct an explicitly lab-scoped ledger.
    ///
    /// Runtime verification code must use [`Self::for_verification_identity`].
    pub fn for_lab_verification_identity(
        epoch: SecurityEpoch,
        identity: &EvidenceVerificationIdentity,
    ) -> Result<Self, LedgerError> {
        identity.validate_lab_authority()?;
        if identity.key_provenance.activation_epoch.as_u64() > epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "lab evidence trust root activates at epoch {}, after ledger epoch {}",
                    identity.key_provenance.activation_epoch.as_u64(),
                    epoch.as_u64()
                ),
            });
        }
        let mut ledger = Self::empty_for_epoch(Some(epoch), true);
        ledger.authorize_verification_identity(identity)?;
        Ok(ledger)
    }

    /// Construct a runtime ledger from a runtime authority's public identity.
    pub fn for_runtime_authority(
        epoch: SecurityEpoch,
        authority: &RuntimeEvidenceAuthority,
    ) -> Result<Self, LedgerError> {
        let identity = authority.signing_identity();
        identity.validate_runtime_authority()?;
        if identity.key_provenance.activation_epoch.as_u64() > epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence trust root activates at epoch {}, after ledger epoch {}",
                    identity.key_provenance.activation_epoch.as_u64(),
                    epoch.as_u64()
                ),
            });
        }
        let mut ledger = Self::empty_for_epoch(Some(epoch), false);
        ledger.authorized_producers.insert(
            (
                identity.producer_id.clone(),
                identity.key_provenance.key_id.clone(),
            ),
            AuthorizedEvidenceProducer {
                key_provenance: identity.key_provenance.clone(),
                verification_key: (*identity.prepared_verification_key).clone(),
            },
        );
        Ok(ledger)
    }

    /// Construct a lab ledger from a lab authority's public identity.
    pub fn for_lab_authority(
        epoch: SecurityEpoch,
        authority: &LabEvidenceAuthority,
    ) -> Result<Self, LedgerError> {
        let identity = authority.signing_identity();
        identity.validate()?;
        if identity.key_provenance.authority_class != EvidenceAuthorityClass::LabFixture {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "runtime evidence identity cannot authorize a lab-only ledger".to_string(),
            });
        }
        if identity.key_provenance.activation_epoch.as_u64() > epoch.as_u64() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "lab evidence trust root activates at epoch {}, after ledger epoch {}",
                    identity.key_provenance.activation_epoch.as_u64(),
                    epoch.as_u64()
                ),
            });
        }
        let mut ledger = Self::empty_for_epoch(Some(epoch), true);
        ledger.authorized_producers.insert(
            (
                identity.producer_id.clone(),
                identity.key_provenance.key_id.clone(),
            ),
            AuthorizedEvidenceProducer {
                key_provenance: identity.key_provenance.clone(),
                verification_key: (*identity.prepared_verification_key).clone(),
            },
        );
        Ok(ledger)
    }

    #[cfg(test)]
    fn for_signing_identity(
        epoch: SecurityEpoch,
        identity: &EvidenceSigningIdentity,
    ) -> Result<Self, LedgerError> {
        match identity.key_provenance.authority_class {
            EvidenceAuthorityClass::Runtime => {
                Self::for_verification_identity(epoch, &identity.verification_identity())
            }
            EvidenceAuthorityClass::LabFixture => {
                Self::for_lab_verification_identity(epoch, &identity.verification_identity())
            }
        }
    }

    #[cfg(test)]
    fn authorize_producer(
        &mut self,
        producer_id: impl Into<String>,
        verification_key: VerificationKey,
    ) {
        let producer_id = producer_id.into();
        let identity = EvidenceVerificationIdentity {
            key_provenance: EvidenceKeyProvenance {
                authority_class: if self.allow_lab_authority {
                    EvidenceAuthorityClass::LabFixture
                } else {
                    EvidenceAuthorityClass::Runtime
                },
                key_id: evidence_key_id(&verification_key),
                activation_epoch: SecurityEpoch::GENESIS,
                rotation_sequence: 1,
                previous_key_id: None,
            },
            producer_id,
            verification_key,
        };
        let _ = self.authorize_verification_identity(&identity);
    }

    #[cfg(test)]
    fn authorize_signing_identity(
        &mut self,
        identity: &EvidenceSigningIdentity,
    ) -> Result<(), LedgerError> {
        self.authorize_verification_identity(&identity.verification_identity())
    }

    pub fn authorize_verification_identity(
        &mut self,
        identity: &EvidenceVerificationIdentity,
    ) -> Result<(), LedgerError> {
        if self.allow_lab_authority {
            identity.validate_lab_authority()?;
        } else {
            identity.validate_runtime_authority()?;
        }
        let verification_key = identity.verification_key.clone();
        let producer_id = identity.producer_id.clone();
        let provenance = &identity.key_provenance;
        let map_key = (producer_id.clone(), provenance.key_id.clone());

        if let Some(existing) = self.authorized_producers.get(&map_key) {
            if existing.verification_key.raw() != &verification_key {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence key id collision for producer/key: {}/{}",
                        producer_id, provenance.key_id
                    ),
                });
            }
            if &existing.key_provenance == provenance {
                return Ok(());
            }
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence key provenance redefinition for producer/key: {}/{}",
                    producer_id, provenance.key_id
                ),
            });
        }

        let producer_chain: Vec<&EvidenceKeyProvenance> = self
            .authorized_producers
            .iter()
            .filter_map(|((registered_producer, _), registered)| {
                (registered_producer == &producer_id).then_some(&registered.key_provenance)
            })
            .collect();

        if provenance.rotation_sequence == 1 {
            if producer_chain
                .iter()
                .any(|registered| registered.key_id != provenance.key_id)
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence producer {producer_id} already has a distinct rotation root"
                    ),
                });
            }
        } else {
            let previous_key_id = provenance
                .previous_key_id
                .as_ref()
                .expect("validated rotated provenance names a predecessor");
            let previous = self
                .authorized_producers
                .get(&(producer_id.clone(), previous_key_id.clone()))
                .map(|registered| &registered.key_provenance)
                .ok_or_else(|| LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence rotation predecessor is not registered for producer: \
                         {producer_id}/{previous_key_id}"
                    ),
                })?;
            let expected_sequence = previous.rotation_sequence.checked_add(1).ok_or_else(|| {
                LedgerError::SchemaValidationFailed {
                    reason: "evidence rotation sequence overflow".to_string(),
                }
            })?;
            if provenance.rotation_sequence != expected_sequence {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence rotation sequence must advance exactly once: predecessor {}, \
                         candidate {}",
                        previous.rotation_sequence, provenance.rotation_sequence
                    ),
                });
            }
            if provenance.activation_epoch.as_u64() < previous.activation_epoch.as_u64() {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence rotation activation epoch regressed: predecessor {}, candidate {}",
                        previous.activation_epoch.as_u64(),
                        provenance.activation_epoch.as_u64()
                    ),
                });
            }
            if let Some(latest_predecessor_epoch) = self
                .entries
                .iter()
                .map(EvidenceEntry::signed_envelope)
                .filter(|envelope| {
                    envelope.producer_id == producer_id
                        && envelope.key_provenance.key_id == *previous_key_id
                })
                .map(|envelope| envelope.signed_epoch)
                .max()
                && provenance.activation_epoch <= latest_predecessor_epoch
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence rotation activation epoch {} must follow latest accepted \
                         predecessor evidence epoch {}",
                        provenance.activation_epoch.as_u64(),
                        latest_predecessor_epoch.as_u64()
                    ),
                });
            }
            if let Some(highest_sequence) = producer_chain
                .iter()
                .map(|registered| registered.rotation_sequence)
                .max()
                && previous.rotation_sequence != highest_sequence
            {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence rotation must extend the current producer tip: predecessor {}, \
                         current tip {}",
                        previous.rotation_sequence, highest_sequence
                    ),
                });
            }
            if producer_chain.iter().any(|registered| {
                registered.rotation_sequence == provenance.rotation_sequence
                    && registered.key_id != provenance.key_id
            }) {
                return Err(LedgerError::SchemaValidationFailed {
                    reason: format!(
                        "evidence producer {producer_id} already has a key at rotation sequence {}",
                        provenance.rotation_sequence
                    ),
                });
            }
        }

        self.authorized_producers.insert(
            map_key,
            AuthorizedEvidenceProducer {
                key_provenance: provenance.clone(),
                verification_key: PreparedVerificationKey::prepare(verification_key),
            },
        );
        self.registry_revision = self.registry_revision.wrapping_add(1);
        Ok(())
    }

    pub fn authorize_policy(&mut self, policy_id: impl Into<String>) {
        self.authorized_policy_ids.insert(policy_id.into());
        self.registry_revision = self.registry_revision.wrapping_add(1);
    }

    /// Bind this ledger to one authenticated evidence chain before its first
    /// entry is emitted.
    pub fn bind_evidence_chain(&mut self, ledger_id: impl Into<String>) -> Result<(), LedgerError> {
        let ledger_id = ledger_id.into();
        EvidenceChainReceipt::validate_ledger_id(&ledger_id)?;
        if !self.entries.is_empty()
            || self.evidence_chain_next_sequence != 0
            || self.evidence_chain_head.is_some()
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "cannot bind an evidence chain after ledger emission has started"
                    .to_string(),
            });
        }
        if let Some(existing) = self.evidence_chain_ledger_id.as_deref() {
            if existing == ledger_id {
                return Ok(());
            }
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence ledger is already bound to chain {existing}, not {ledger_id}"
                ),
            });
        }
        self.evidence_chain_ledger_id = Some(ledger_id);
        Ok(())
    }

    pub fn evidence_chain_ledger_id(&self) -> Option<&str> {
        self.evidence_chain_ledger_id.as_deref()
    }

    pub fn evidence_chain_next_sequence(&self) -> u64 {
        self.evidence_chain_next_sequence
    }

    pub fn evidence_chain_head(&self) -> Option<&str> {
        self.evidence_chain_head.as_deref()
    }

    fn trusted_identity_for_envelope(
        &self,
        envelope: &EvidenceSignatureEnvelope,
    ) -> Result<EvidenceVerificationIdentity, LedgerError> {
        let registered = self.authorized_producer_for_envelope(envelope)?;
        Ok(EvidenceVerificationIdentity {
            producer_id: envelope.producer_id.clone(),
            key_provenance: registered.key_provenance.clone(),
            verification_key: registered.verification_key.raw().clone(),
        })
    }

    fn authorized_producer_for_envelope(
        &self,
        envelope: &EvidenceSignatureEnvelope,
    ) -> Result<&AuthorizedEvidenceProducer, LedgerError> {
        envelope.validate_public_provenance()?;
        self.authorized_producer_for_validated_envelope(envelope)
    }

    fn authorized_producer_for_validated_envelope(
        &self,
        envelope: &EvidenceSignatureEnvelope,
    ) -> Result<&AuthorizedEvidenceProducer, LedgerError> {
        let registered = self
            .authorized_producers
            .iter()
            .find_map(|((registered_producer, registered_key_id), producer)| {
                (registered_producer == &envelope.producer_id
                    && registered_key_id == &envelope.key_provenance.key_id)
                    .then_some(producer)
            })
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "unauthorized evidence producer/key: {}/{}",
                    envelope.producer_id, envelope.key_provenance.key_id
                ),
            })?;
        if registered.key_provenance != envelope.key_provenance {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "producer key provenance mismatch: {}/{}",
                    envelope.producer_id, envelope.key_provenance.key_id
                ),
            });
        }
        if let Some(current_epoch) = self.current_epoch
            && envelope.signed_epoch > current_epoch
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence signature epoch {} is after registry epoch {}",
                    envelope.signed_epoch.as_u64(),
                    current_epoch.as_u64()
                ),
            });
        }
        if let Some(successor) =
            self.authorized_producers
                .iter()
                .find_map(|((registered_producer, _), candidate)| {
                    (registered_producer == &envelope.producer_id
                        && candidate.key_provenance.previous_key_id.as_deref()
                            == Some(envelope.key_provenance.key_id.as_str()))
                    .then_some(&candidate.key_provenance)
                })
            && envelope.signed_epoch >= successor.activation_epoch
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence key {} retired at successor activation epoch {}",
                    envelope.key_provenance.key_id,
                    successor.activation_epoch.as_u64()
                ),
            });
        }
        if registered.verification_key.raw() != &envelope.verification_key {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "producer verification key mismatch: {}",
                    envelope.producer_id
                ),
            });
        }
        Ok(registered)
    }

    fn verify_registered_detached(
        &self,
        envelope: &EvidenceSignatureEnvelope,
        payload: &[u8],
        expected_signed_epoch: SecurityEpoch,
    ) -> Result<(), LedgerError> {
        if envelope.signed_epoch != expected_signed_epoch {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "detached evidence signature epoch mismatch: envelope {}, artifact {}",
                    envelope.signed_epoch.as_u64(),
                    expected_signed_epoch.as_u64()
                ),
            });
        }
        let registered = self.authorized_producer_for_envelope(envelope)?;
        let trusted_identity = EvidenceVerificationIdentity {
            producer_id: envelope.producer_id.clone(),
            key_provenance: registered.key_provenance.clone(),
            verification_key: registered.verification_key.raw().clone(),
        };
        envelope.verify_detached_with_prepared_key(
            payload,
            &trusted_identity,
            &registered.verification_key,
        )
    }

    fn reserve_entry_id(
        &self,
        pending: &mut BTreeSet<String>,
        entry: &EvidenceEntry,
    ) -> Result<(), LedgerError> {
        if self.entry_ids.contains(&entry.entry_id) || !pending.insert(entry.entry_id.clone()) {
            return Err(LedgerError::DuplicateEntryId {
                entry_id: entry.entry_id.clone(),
            });
        }
        Ok(())
    }

    // Keep ID admission ahead of validation for the same row, and after
    // validation of all earlier rows. Only the successful caller can commit.
    fn validate_pending_entry_ids(
        &self,
        entries: &[EvidenceEntry],
    ) -> Result<BTreeSet<String>, LedgerError> {
        let mut pending_ids = BTreeSet::new();
        let mut checks = prepare_evidence_rows(entries, |_, entry| self.validate_entry(entry));
        for entry in entries {
            self.reserve_entry_id(&mut pending_ids, entry)?;
            checks.next().expect("one validation per entry")?;
        }
        Ok(pending_ids)
    }

    /// Validate an exact batch whose signed chain receipt extends the
    /// currently bound ledger tip.
    fn validate_chained_batch_inner(
        &self,
        entries: &[EvidenceEntry],
        receipt: &EvidenceChainReceipt,
    ) -> Result<(BTreeSet<String>, u64), LedgerError> {
        let ledger_id = self.evidence_chain_ledger_id.as_deref().ok_or_else(|| {
            LedgerError::SchemaValidationFailed {
                reason: "evidence ledger must be bound before chained emission".to_string(),
            }
        })?;
        let expected_run_id = entries
            .first()
            .map(|entry| entry.trace_id.as_str())
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: "evidence chain receipt cannot seal an empty batch".to_string(),
            })?;
        let pending_ids = self.validate_pending_entry_ids(entries)?;
        let next_sequence = self.verify_receipt_at_tip(
            entries,
            receipt.for_verification(),
            ledger_id,
            expected_run_id,
        )?;
        Ok((pending_ids, next_sequence))
    }

    /// Both paths have validated every pending entry before reaching here.
    /// Verify the receipt against the registry even when we just signed it.
    fn verify_receipt_at_tip(
        &self,
        entries: &[EvidenceEntry],
        verification: ReceiptVerification<'_>,
        ledger_id: &str,
        expected_run_id: &str,
    ) -> Result<u64, LedgerError> {
        let envelope = verification.receipt.signed_envelope();
        let registered = self.authorized_producer_for_envelope(envelope)?;
        let trusted_identity = EvidenceVerificationIdentity {
            producer_id: envelope.producer_id.clone(),
            key_provenance: registered.key_provenance.clone(),
            verification_key: registered.verification_key.raw().clone(),
        };
        verification.verify_exact_batch(
            entries,
            &trusted_identity,
            &registered.verification_key,
            ExactBatchExpectation {
                ledger_id,
                run_id: expected_run_id,
                first_sequence: self.evidence_chain_next_sequence,
                previous_chain_hash: self.evidence_chain_head.as_deref(),
                entries_already_verified: true,
            },
        )?;
        let batch_len =
            u64::try_from(entries.len()).map_err(|_| LedgerError::SchemaValidationFailed {
                reason: "evidence chain batch length exceeds u64".to_string(),
            })?;
        self.evidence_chain_next_sequence
            .checked_add(batch_len)
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: "evidence chain sequence overflow".to_string(),
            })
    }

    /// Validate an exact signed batch against the current chain tip without
    /// mutating the ledger.
    ///
    /// The orchestrator uses this before fallible containment/cell-close work
    /// so a later lifecycle failure cannot consume sequence numbers while
    /// discarding the only portable receipt for that transition.
    pub fn validate_chained_batch(
        &self,
        entries: &[EvidenceEntry],
        receipt: &EvidenceChainReceipt,
    ) -> Result<(), LedgerError> {
        self.validate_chained_batch_inner(entries, receipt)
            .map(|_| ())
    }

    // Independent full re-encoding path for differential and mutation tests.
    // Imported input must never use the builder-only preimage.
    #[cfg(test)]
    fn issue_and_validate_chained_batch_for_commit(
        &self,
        entries: Vec<EvidenceEntry>,
        authority: &EvidenceSigningAuthority,
    ) -> Result<ValidatedChainedBatch, LedgerError> {
        let pending = self.validate_pending_entry_ids(&entries);
        self.seal_pending_batch(entries, authority, pending)
    }

    /// Seal exactly the rows checked under this ledger's immutable borrow.
    /// Binding and nonempty-batch errors precede ordered validation errors.
    fn seal_pending_batch(
        &self,
        entries: Vec<EvidenceEntry>,
        authority: &EvidenceSigningAuthority,
        pending: Result<BTreeSet<String>, LedgerError>,
    ) -> Result<ValidatedChainedBatch, LedgerError> {
        let ledger_id = self.evidence_chain_ledger_id.as_deref().ok_or_else(|| {
            LedgerError::SchemaValidationFailed {
                reason: "evidence ledger must be bound before chained emission".to_string(),
            }
        })?;
        let expected_run_id = entries
            .first()
            .map(|entry| entry.trace_id.as_str())
            .ok_or_else(|| LedgerError::SchemaValidationFailed {
                reason: "evidence chain receipt cannot seal an empty batch".to_string(),
            })?;
        let pending_ids = pending?;
        let mut receipt = EvidenceChainReceipt::assemble(
            ledger_id,
            self.evidence_chain_next_sequence,
            self.evidence_chain_head.as_deref(),
            &entries,
            authority,
            true,
        )?;
        let next_sequence = self.verify_receipt_at_tip(
            &entries,
            receipt.seal(authority)?,
            ledger_id,
            expected_run_id,
        )?;
        Ok(ValidatedChainedBatch {
            entries: Arc::new(entries),
            receipt,
            pending_ids,
            next_sequence,
            expected_ledger_token: Arc::clone(&self.ledger_token),
            expected_ledger_id: ledger_id.to_string(),
            expected_first_sequence: self.evidence_chain_next_sequence,
            expected_previous_head: self.evidence_chain_head.clone(),
            expected_current_epoch: self.current_epoch,
            expected_registry_revision: self.registry_revision,
        })
    }

    /// Commit a batch previously validated by
    /// [`FreshEvidenceBatch::finish`]. If the ledger
    /// instance, tip, trust registry, epoch, or entry set changed since
    /// validation, falls back fail-closed to full [`Self::emit_chained_batch`]
    /// validation.
    pub(crate) fn commit_validated_chained_batch(
        &mut self,
        batch: ValidatedChainedBatch,
    ) -> Result<(), LedgerError> {
        let tip_unchanged = Arc::ptr_eq(&self.ledger_token, &batch.expected_ledger_token)
            && self.evidence_chain_ledger_id.as_deref() == Some(batch.expected_ledger_id.as_str())
            && self.evidence_chain_next_sequence == batch.expected_first_sequence
            && self.evidence_chain_head == batch.expected_previous_head
            && self.current_epoch == batch.expected_current_epoch
            && self.registry_revision == batch.expected_registry_revision
            && batch
                .pending_ids
                .iter()
                .all(|entry_id| !self.entry_ids.contains(entry_id));
        if !tip_unchanged {
            let (entries, receipt) = batch.into_parts();
            return self.emit_chained_batch(entries, receipt);
        }
        self.entry_ids.extend(batch.pending_ids);
        // A fresh ledger can adopt the exact allocation already held by
        // the execution result. Later commits detach any retained snapshot
        // before extending the contiguous history in insertion order.
        if self.entries.is_empty() {
            self.entries = batch.entries;
        } else {
            let history = Arc::make_mut(&mut self.entries);
            match Arc::try_unwrap(batch.entries) {
                Ok(entries) => history.extend(entries),
                Err(shared) => history.extend_from_slice(&shared),
            }
        }
        self.evidence_chain_next_sequence = batch.next_sequence;
        self.evidence_chain_head = Some(batch.receipt.head_chain_hash);
        Ok(())
    }

    /// Atomically emit an exact batch whose signed chain receipt extends the
    /// currently bound ledger tip.
    pub fn emit_chained_batch(
        &mut self,
        entries: Vec<EvidenceEntry>,
        receipt: EvidenceChainReceipt,
    ) -> Result<(), LedgerError> {
        let (pending_ids, next_sequence) = self.validate_chained_batch_inner(&entries, &receipt)?;

        self.entry_ids.extend(pending_ids);
        Arc::make_mut(&mut self.entries).extend(entries);
        self.evidence_chain_next_sequence = next_sequence;
        self.evidence_chain_head = Some(receipt.head_chain_hash);
        Ok(())
    }

    /// Number of entries in the ledger.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// All entries in insertion order.
    pub fn entries(&self) -> &[EvidenceEntry] {
        &self.entries
    }

    /// Find entries by decision type.
    pub fn by_decision_type(&self, dt: DecisionType) -> Vec<&EvidenceEntry> {
        self.entries
            .iter()
            .filter(|e| e.decision_type == dt)
            .collect()
    }

    /// Find entries by epoch.
    pub fn by_epoch(&self, epoch: SecurityEpoch) -> Vec<&EvidenceEntry> {
        self.entries
            .iter()
            .filter(|e| e.epoch_id == epoch)
            .collect()
    }

    fn build_and_check_entry(
        &self,
        builder: EvidenceEntryBuilder,
    ) -> Result<BuiltEvidenceEntry, LedgerError> {
        let (entry, preimage) = builder.seal()?;
        let checked =
            self.validate_entry_with_preimage(&entry, || entry.check_identifiers(preimage));
        Ok(BuiltEvidenceEntry { entry, checked })
    }

    fn validate_entry(&self, entry: &EvidenceEntry) -> Result<(), LedgerError> {
        self.validate_entry_with_preimage(entry, || entry.checked_signature_preimage())
    }

    fn validate_entry_with_preimage(
        &self,
        entry: &EvidenceEntry,
        checked_bytes: impl FnOnce() -> Result<Vec<u8>, LedgerError>,
    ) -> Result<(), LedgerError> {
        let reader_version = current_schema_version();
        if !entry.schema_version.is_compatible_with(&reader_version) {
            return Err(LedgerError::IncompatibleSchema {
                entry_version: entry.schema_version,
                reader_version,
            });
        }
        let preimage = checked_bytes()?;

        if let Some(expected_epoch) = self.current_epoch
            && entry.epoch_id != expected_epoch
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence epoch mismatch: expected {}, actual {}",
                    expected_epoch.as_u64(),
                    entry.epoch_id.as_u64()
                ),
            });
        }

        if !self.authorized_policy_ids.is_empty()
            && !self.authorized_policy_ids.contains(&entry.policy_id)
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!("unauthorized policy id: {}", entry.policy_id),
            });
        }

        let envelope = entry.signed_envelope();
        envelope.validate_public_provenance()?;
        if envelope.signed_epoch != entry.epoch_id {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "evidence signature epoch mismatch: envelope {}, entry {}",
                    envelope.signed_epoch.as_u64(),
                    entry.epoch_id.as_u64()
                ),
            });
        }
        let registered = self.authorized_producer_for_validated_envelope(envelope)?;
        registered
            .verification_key
            .verify(&preimage, &envelope.signature)
            .map_err(|_| LedgerError::SchemaValidationFailed {
                reason: format!(
                    "invalid evidence signature from producer: {}",
                    envelope.producer_id
                ),
            })?;
        Ok(())
    }
}

impl EvidenceTrustRegistry {
    /// Create an empty runtime registry at the verifier's current epoch.
    ///
    /// An empty registry is useful for fail-closed parsing and reporting:
    /// verification attempts fail as unauthorized until identities are added.
    pub fn new_runtime(current_epoch: SecurityEpoch) -> Self {
        Self {
            registry: InMemoryLedger::empty_for_epoch(Some(current_epoch), false),
        }
    }

    /// Create an explicitly lab-scoped registry.
    pub fn new_lab(current_epoch: SecurityEpoch) -> Self {
        Self {
            registry: InMemoryLedger::empty_for_epoch(Some(current_epoch), true),
        }
    }

    pub(crate) fn ensure_runtime_scope(&self) -> Result<(), LedgerError> {
        if self.registry.allow_lab_authority {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "lab evidence trust registry cannot authorize a production runtime"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub(crate) fn ensure_lab_scope(&self) -> Result<(), LedgerError> {
        if !self.registry.allow_lab_authority {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "runtime evidence trust registry cannot be presented as a lab fixture"
                    .to_string(),
            });
        }
        Ok(())
    }

    /// Build a runtime registry from externally authenticated public
    /// identities. Identities are ordered by producer and rotation sequence
    /// before registration, so serialized registries need not preserve lineage
    /// insertion order.
    pub fn from_runtime_identities(
        current_epoch: SecurityEpoch,
        identities: impl IntoIterator<Item = EvidenceVerificationIdentity>,
    ) -> Result<Self, LedgerError> {
        let mut registry = Self::new_runtime(current_epoch);
        registry.authorize_identities(identities)?;
        Ok(registry)
    }

    /// Build an explicitly lab-scoped registry from public fixture identities.
    pub fn from_lab_identities(
        current_epoch: SecurityEpoch,
        identities: impl IntoIterator<Item = EvidenceVerificationIdentity>,
    ) -> Result<Self, LedgerError> {
        let mut registry = Self::new_lab(current_epoch);
        registry.authorize_identities(identities)?;
        Ok(registry)
    }

    fn authorize_identities(
        &mut self,
        identities: impl IntoIterator<Item = EvidenceVerificationIdentity>,
    ) -> Result<(), LedgerError> {
        let mut identities: Vec<_> = identities.into_iter().collect();
        sort_verification_identities(&mut identities);
        for identity in identities {
            self.authorize_verification_identity(&identity)?;
        }
        Ok(())
    }

    /// Add one externally authenticated public identity.
    pub fn authorize_verification_identity(
        &mut self,
        identity: &EvidenceVerificationIdentity,
    ) -> Result<(), LedgerError> {
        self.registry.authorize_verification_identity(identity)
    }

    /// Verify a detached artifact through the registered producer and key
    /// lifecycle, including activation, rotation, and retirement.
    pub fn verify_detached(
        &self,
        envelope: &EvidenceSignatureEnvelope,
        payload: &[u8],
        expected_signed_epoch: SecurityEpoch,
    ) -> Result<(), LedgerError> {
        self.registry
            .verify_registered_detached(envelope, payload, expected_signed_epoch)
    }

    /// Authenticate an exact runtime evidence batch at an externally supplied
    /// ledger position. The receipt's embedded key only selects a registered
    /// identity; activation, retirement, and provenance are checked against
    /// this registry before the complete batch is verified.
    pub fn verify_chain_artifact(
        &self,
        artifact: &EvidenceChainArtifact,
        expected_ledger_id: &str,
        expected_run_id: &str,
        expected_first_sequence: u64,
        expected_previous_chain_hash: Option<&str>,
    ) -> Result<(), LedgerError> {
        self.ensure_runtime_scope()?;
        let trusted_identity = self
            .registry
            .trusted_identity_for_envelope(artifact.receipt.signed_envelope())?;
        artifact.verify_with_context(
            &trusted_identity,
            expected_ledger_id,
            expected_run_id,
            expected_first_sequence,
            expected_previous_chain_hash,
        )
    }
}

impl EvidenceEmitter for InMemoryLedger {
    fn emit(&mut self, entry: EvidenceEntry) -> Result<(), LedgerError> {
        if self.evidence_chain_ledger_id.is_some() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "bound evidence ledger requires an authenticated chain receipt".to_string(),
            });
        }
        if self.entry_ids.contains(&entry.entry_id) {
            return Err(LedgerError::DuplicateEntryId {
                entry_id: entry.entry_id,
            });
        }
        self.validate_entry(&entry)?;
        self.entry_ids.insert(entry.entry_id.clone());
        Arc::make_mut(&mut self.entries).push(entry);
        Ok(())
    }

    fn emit_batch(&mut self, entries: Vec<EvidenceEntry>) -> Result<(), LedgerError> {
        if self.evidence_chain_ledger_id.is_some() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "bound evidence ledger requires an authenticated chain receipt".to_string(),
            });
        }
        let pending_ids = self.validate_pending_entry_ids(&entries)?;

        self.entry_ids.extend(pending_ids);
        if !entries.is_empty() {
            Arc::make_mut(&mut self.entries).extend(entries);
        }
        Ok(())
    }
}

/// Deliberate opt-in for lab ledgers in integration fixtures.
///
/// Runtime code should construct a ledger from an externally trusted
/// [`EvidenceVerificationIdentity`] or [`RuntimeEvidenceAuthority`].
pub trait LabFixtureInMemoryLedgerExt: Sized {
    fn new() -> Self;
    fn for_epoch(epoch: SecurityEpoch) -> InMemoryLedger;
}

impl LabFixtureInMemoryLedgerExt for InMemoryLedger {
    fn new() -> Self {
        InMemoryLedger::new_lab()
    }

    fn for_epoch(epoch: SecurityEpoch) -> InMemoryLedger {
        InMemoryLedger::for_lab_epoch(epoch)
    }
}

pub const EVIDENCE_LEDGER_STITCHING_BEAD_ID: &str = "bd-1lsy.9.11.2";
pub const EVIDENCE_LEDGER_STITCHING_COMPONENT: &str = "evidence_ledger_stitching";
pub const EVIDENCE_LEDGER_GRAPH_SCHEMA_VERSION: &str =
    "franken-engine.rgc-evidence-ledger-graph.v1";
pub const DECISION_SEMANTICS_LOG_SCHEMA_VERSION: &str =
    "franken-engine.rgc-decision-semantics-log.v1";
pub const ARTIFACT_LINEAGE_INDEX_SCHEMA_VERSION: &str =
    "franken-engine.rgc-artifact-lineage-index.v1";
pub const EVIDENCE_QUERY_SURFACE_SCHEMA_VERSION: &str =
    "franken-engine.rgc-evidence-query-surface.v1";
pub const EVIDENCE_LEDGER_STITCHING_BUNDLE_SCHEMA_VERSION: &str =
    "franken-engine.rgc-evidence-ledger-stitching-bundle.v1";
pub const EVIDENCE_LEDGER_STITCHING_TRACE_IDS_SCHEMA_VERSION: &str =
    "franken-engine.rgc-evidence-ledger-stitching-trace-ids.v1";
pub const EVIDENCE_LEDGER_STITCHING_RUN_MANIFEST_SCHEMA_VERSION: &str =
    "franken-engine.rgc-evidence-ledger-stitching-run-manifest.v1";

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DecisionSemanticsAnnotations {
    pub confidence_tier: Option<String>,
    pub fallback_reason: Option<String>,
    pub regret_summary: Option<String>,
    pub scope_limits: Vec<String>,
    pub assumptions: BTreeMap<String, String>,
    pub linked_boundary_correlation_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub artifact_id: String,
    pub artifact_kind: String,
    pub artifact_locator: String,
    pub artifact_hash: String,
    pub supporting_boundary_correlation_keys: Vec<String>,
}

impl ArtifactRecord {
    pub fn new(
        artifact_id: impl Into<String>,
        artifact_kind: impl Into<String>,
        artifact_locator: impl Into<String>,
        artifact_hash: impl Into<String>,
    ) -> Self {
        Self {
            artifact_id: artifact_id.into(),
            artifact_kind: artifact_kind.into(),
            artifact_locator: artifact_locator.into(),
            artifact_hash: artifact_hash.into(),
            supporting_boundary_correlation_keys: Vec::new(),
        }
    }

    pub fn supporting_boundary(mut self, correlation_key: impl Into<String>) -> Self {
        self.supporting_boundary_correlation_keys
            .push(correlation_key.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGraphNodeKind {
    BoundaryCapture,
    DecisionEntry,
    Artifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceGraphEdgeKind {
    BoundaryInformsDecision,
    DecisionProducesArtifact,
    BoundarySupportsArtifact,
}

impl EvidenceGraphEdgeKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::BoundaryInformsDecision => "boundary_informs_decision",
            Self::DecisionProducesArtifact => "decision_produces_artifact",
            Self::BoundarySupportsArtifact => "boundary_supports_artifact",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceGraphNode {
    pub node_id: String,
    pub node_kind: EvidenceGraphNodeKind,
    pub label: String,
    pub trace_id: String,
    pub decision_id: Option<String>,
    pub policy_id: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceGraphEdge {
    pub edge_id: String,
    pub edge_kind: EvidenceGraphEdgeKind,
    pub from_node_id: String,
    pub to_node_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLedgerGraph {
    pub schema_version: String,
    pub bead_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub nodes: Vec<EvidenceGraphNode>,
    pub edges: Vec<EvidenceGraphEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionSemanticsRecord {
    pub schema_version: String,
    pub bead_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub evidence_entry_id: String,
    pub evidence_hash: String,
    pub decision_type: DecisionType,
    pub chosen_action: String,
    pub expected_loss_millionths: i64,
    pub filtered_candidates: Vec<String>,
    pub active_constraints: Vec<String>,
    pub witness_ids: Vec<String>,
    pub boundary_correlation_keys: Vec<String>,
    pub confidence_tier: Option<String>,
    pub fallback_reason: Option<String>,
    pub regret_summary: Option<String>,
    pub scope_limits: Vec<String>,
    pub assumptions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactLineageRecord {
    pub schema_version: String,
    pub bead_id: String,
    pub artifact_id: String,
    pub artifact_kind: String,
    pub artifact_locator: String,
    pub artifact_hash: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub evidence_entry_id: String,
    pub boundary_correlation_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceQueryRecord {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub evidence_entry_id: String,
    pub chosen_action: String,
    pub boundary_correlation_keys: Vec<String>,
    pub artifact_ids: Vec<String>,
    pub witness_ids: Vec<String>,
    pub confidence_tier: Option<String>,
    pub fallback_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceQuerySurfaceSnapshot {
    pub schema_version: String,
    pub bead_id: String,
    pub decisions: Vec<EvidenceQueryRecord>,
}

impl EvidenceQuerySurfaceSnapshot {
    pub fn by_decision(&self, decision_id: &str) -> Option<&EvidenceQueryRecord> {
        self.decisions
            .iter()
            .find(|record| record.decision_id == decision_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLedgerStitchingBundle {
    pub schema_version: String,
    pub bead_id: String,
    pub evidence_ledger_graph: EvidenceLedgerGraph,
    pub decision_semantics_log: Vec<DecisionSemanticsRecord>,
    pub artifact_lineage_index: Vec<ArtifactLineageRecord>,
    pub evidence_query_surface_snapshot: EvidenceQuerySurfaceSnapshot,
}

impl EvidenceLedgerStitchingBundle {
    pub fn stitch(
        entry: &EvidenceEntry,
        boundary_records: &[BoundaryCaptureRecord],
        artifacts: &[ArtifactRecord],
        annotations: DecisionSemanticsAnnotations,
    ) -> Result<Self, LedgerError> {
        let sorted_boundaries = normalize_boundary_records(entry, boundary_records)?;
        let linked_boundary_correlation_keys = resolve_boundary_links(
            &sorted_boundaries,
            &annotations.linked_boundary_correlation_keys,
            "decision semantics",
        )?;
        let sorted_artifacts = normalize_artifacts(artifacts)?;
        let decision_node_id = build_decision_node_id(entry);

        let mut nodes = Vec::with_capacity(1 + sorted_boundaries.len() + sorted_artifacts.len());
        nodes.push(EvidenceGraphNode {
            node_id: decision_node_id.clone(),
            node_kind: EvidenceGraphNodeKind::DecisionEntry,
            label: entry.chosen_action.action_name.clone(),
            trace_id: entry.trace_id.clone(),
            decision_id: Some(entry.decision_id.clone()),
            policy_id: Some(entry.policy_id.clone()),
            metadata: decision_metadata(entry),
        });

        let mut edges = Vec::new();
        let mut boundary_node_ids = BTreeMap::new();
        for boundary in &sorted_boundaries {
            let node_id = build_boundary_node_id(boundary);
            boundary_node_ids.insert(boundary.correlation_key.clone(), node_id.clone());
            nodes.push(EvidenceGraphNode {
                node_id: node_id.clone(),
                node_kind: EvidenceGraphNodeKind::BoundaryCapture,
                label: boundary.nondeterminism_tag.clone(),
                trace_id: boundary.trace_id.clone(),
                decision_id: Some(boundary.decision_id.clone()),
                policy_id: Some(boundary.policy_id.clone()),
                metadata: boundary_metadata(boundary),
            });
            if linked_boundary_correlation_keys.contains(&boundary.correlation_key) {
                edges.push(build_edge(
                    EvidenceGraphEdgeKind::BoundaryInformsDecision,
                    node_id,
                    decision_node_id.clone(),
                ));
            }
        }

        let mut artifact_lineage_index = Vec::with_capacity(sorted_artifacts.len());
        let mut artifact_ids = Vec::with_capacity(sorted_artifacts.len());
        for artifact in &sorted_artifacts {
            let artifact_links = resolve_boundary_links(
                &sorted_boundaries,
                &artifact.supporting_boundary_correlation_keys,
                artifact.artifact_id.as_str(),
            )?;
            let artifact_node_id = build_artifact_node_id(entry, artifact);
            nodes.push(EvidenceGraphNode {
                node_id: artifact_node_id.clone(),
                node_kind: EvidenceGraphNodeKind::Artifact,
                label: artifact.artifact_kind.clone(),
                trace_id: entry.trace_id.clone(),
                decision_id: Some(entry.decision_id.clone()),
                policy_id: Some(entry.policy_id.clone()),
                metadata: artifact_metadata(artifact),
            });
            edges.push(build_edge(
                EvidenceGraphEdgeKind::DecisionProducesArtifact,
                decision_node_id.clone(),
                artifact_node_id.clone(),
            ));
            for correlation_key in &artifact_links {
                let boundary_node_id = boundary_node_ids.get(correlation_key).ok_or_else(|| {
                    LedgerError::SchemaValidationFailed {
                        reason: format!(
                            "artifact {} references missing boundary correlation key: {}",
                            artifact.artifact_id, correlation_key
                        ),
                    }
                })?;
                edges.push(build_edge(
                    EvidenceGraphEdgeKind::BoundarySupportsArtifact,
                    boundary_node_id.clone(),
                    artifact_node_id.clone(),
                ));
            }
            artifact_ids.push(artifact.artifact_id.clone());
            artifact_lineage_index.push(ArtifactLineageRecord {
                schema_version: ARTIFACT_LINEAGE_INDEX_SCHEMA_VERSION.to_string(),
                bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
                artifact_id: artifact.artifact_id.clone(),
                artifact_kind: artifact.artifact_kind.clone(),
                artifact_locator: artifact.artifact_locator.clone(),
                artifact_hash: artifact.artifact_hash.clone(),
                trace_id: entry.trace_id.clone(),
                decision_id: entry.decision_id.clone(),
                policy_id: entry.policy_id.clone(),
                evidence_entry_id: entry.entry_id.clone(),
                boundary_correlation_keys: artifact_links,
            });
        }

        let decision_semantics = DecisionSemanticsRecord {
            schema_version: DECISION_SEMANTICS_LOG_SCHEMA_VERSION.to_string(),
            bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
            trace_id: entry.trace_id.clone(),
            decision_id: entry.decision_id.clone(),
            policy_id: entry.policy_id.clone(),
            evidence_entry_id: entry.entry_id.clone(),
            evidence_hash: entry.evidence_hash.clone(),
            decision_type: entry.decision_type,
            chosen_action: entry.chosen_action.action_name.clone(),
            expected_loss_millionths: entry.chosen_action.expected_loss_millionths,
            filtered_candidates: entry
                .candidates
                .iter()
                .filter(|candidate| candidate.filtered)
                .map(|candidate| candidate.action_name.clone())
                .collect(),
            active_constraints: entry
                .constraints
                .iter()
                .filter(|constraint| constraint.active)
                .map(|constraint| constraint.constraint_id.clone())
                .collect(),
            witness_ids: entry
                .witnesses
                .iter()
                .map(|witness| witness.witness_id.clone())
                .collect(),
            boundary_correlation_keys: linked_boundary_correlation_keys.clone(),
            confidence_tier: annotations.confidence_tier.clone(),
            fallback_reason: annotations.fallback_reason.clone(),
            regret_summary: annotations.regret_summary.clone(),
            scope_limits: annotations.scope_limits.clone(),
            assumptions: annotations.assumptions.clone(),
        };

        let query_surface = EvidenceQuerySurfaceSnapshot {
            schema_version: EVIDENCE_QUERY_SURFACE_SCHEMA_VERSION.to_string(),
            bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
            decisions: vec![EvidenceQueryRecord {
                trace_id: entry.trace_id.clone(),
                decision_id: entry.decision_id.clone(),
                policy_id: entry.policy_id.clone(),
                evidence_entry_id: entry.entry_id.clone(),
                chosen_action: entry.chosen_action.action_name.clone(),
                boundary_correlation_keys: linked_boundary_correlation_keys,
                artifact_ids,
                witness_ids: entry
                    .witnesses
                    .iter()
                    .map(|witness| witness.witness_id.clone())
                    .collect(),
                confidence_tier: annotations.confidence_tier,
                fallback_reason: annotations.fallback_reason,
            }],
        };

        Ok(Self {
            schema_version: EVIDENCE_LEDGER_STITCHING_BUNDLE_SCHEMA_VERSION.to_string(),
            bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
            evidence_ledger_graph: EvidenceLedgerGraph {
                schema_version: EVIDENCE_LEDGER_GRAPH_SCHEMA_VERSION.to_string(),
                bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
                trace_id: entry.trace_id.clone(),
                decision_id: entry.decision_id.clone(),
                policy_id: entry.policy_id.clone(),
                nodes,
                edges,
            },
            decision_semantics_log: vec![decision_semantics],
            artifact_lineage_index,
            evidence_query_surface_snapshot: query_surface,
        })
    }
}

fn normalize_boundary_records(
    entry: &EvidenceEntry,
    boundary_records: &[BoundaryCaptureRecord],
) -> Result<Vec<BoundaryCaptureRecord>, LedgerError> {
    let mut sorted = boundary_records.to_vec();
    sorted.sort_by(|left, right| {
        left.sequence
            .cmp(&right.sequence)
            .then_with(|| left.correlation_key.cmp(&right.correlation_key))
    });
    for boundary in &sorted {
        if boundary.trace_id != entry.trace_id
            || boundary.decision_id != entry.decision_id
            || boundary.policy_id != entry.policy_id
        {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "boundary {} does not match decision identity ({}/{}/{})",
                    boundary.correlation_key, entry.trace_id, entry.decision_id, entry.policy_id
                ),
            });
        }
    }
    Ok(sorted)
}

fn normalize_artifacts(artifacts: &[ArtifactRecord]) -> Result<Vec<ArtifactRecord>, LedgerError> {
    let mut seen = BTreeSet::new();
    let mut sorted = artifacts.to_vec();
    sorted.sort_by(|left, right| {
        left.artifact_id
            .cmp(&right.artifact_id)
            .then_with(|| left.artifact_kind.cmp(&right.artifact_kind))
            .then_with(|| left.artifact_locator.cmp(&right.artifact_locator))
    });
    for artifact in &sorted {
        if artifact.artifact_id.is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: "artifact id must not be empty".to_string(),
            });
        }
        if artifact.artifact_kind.is_empty() {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!("artifact {} has empty artifact_kind", artifact.artifact_id),
            });
        }
        if !seen.insert(artifact.artifact_id.clone()) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!("duplicate artifact id: {}", artifact.artifact_id),
            });
        }
    }
    Ok(sorted)
}

fn resolve_boundary_links(
    boundary_records: &[BoundaryCaptureRecord],
    requested: &[String],
    label: &str,
) -> Result<Vec<String>, LedgerError> {
    if requested.is_empty() {
        return Ok(boundary_records
            .iter()
            .map(|boundary| boundary.correlation_key.clone())
            .collect());
    }

    let available = boundary_records
        .iter()
        .map(|boundary| boundary.correlation_key.as_str())
        .collect::<BTreeSet<_>>();
    let mut resolved = BTreeSet::new();
    for correlation_key in requested {
        if !available.contains(correlation_key.as_str()) {
            return Err(LedgerError::SchemaValidationFailed {
                reason: format!(
                    "{label} references missing boundary correlation key: {correlation_key}"
                ),
            });
        }
        resolved.insert(correlation_key.clone());
    }
    Ok(resolved.into_iter().collect())
}

fn decision_metadata(entry: &EvidenceEntry) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("decision_type".to_string(), entry.decision_type.to_string());
    metadata.insert(
        "chosen_action".to_string(),
        entry.chosen_action.action_name.clone(),
    );
    metadata.insert("evidence_entry_id".to_string(), entry.entry_id.clone());
    metadata.insert("evidence_hash".to_string(), entry.evidence_hash.clone());
    metadata
}

fn boundary_metadata(boundary: &BoundaryCaptureRecord) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "boundary_class".to_string(),
        boundary.boundary_class.to_string(),
    );
    metadata.insert(
        "correlation_key".to_string(),
        boundary.correlation_key.clone(),
    );
    metadata.insert("component".to_string(), boundary.component.clone());
    metadata.insert("sequence".to_string(), boundary.sequence.to_string());
    metadata
}

fn artifact_metadata(artifact: &ArtifactRecord) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert("artifact_id".to_string(), artifact.artifact_id.clone());
    metadata.insert("artifact_kind".to_string(), artifact.artifact_kind.clone());
    metadata.insert(
        "artifact_locator".to_string(),
        artifact.artifact_locator.clone(),
    );
    metadata.insert("artifact_hash".to_string(), artifact.artifact_hash.clone());
    metadata
}

fn build_decision_node_id(entry: &EvidenceEntry) -> String {
    format!("dnode-{}", deterministic_hash(entry.entry_id.as_str()))
}

fn build_boundary_node_id(boundary: &BoundaryCaptureRecord) -> String {
    format!(
        "bnode-{}",
        deterministic_hash(boundary.correlation_key.as_str())
    )
}

fn build_artifact_node_id(entry: &EvidenceEntry, artifact: &ArtifactRecord) -> String {
    // Length-prefix each field to prevent delimiter collisions when fields
    // contain the ':' separator character.
    let canonical = format!(
        "{}|{}:{}|{}:{}|{}:{}|{}",
        entry.entry_id.len(),
        entry.entry_id,
        artifact.artifact_id.len(),
        artifact.artifact_id,
        artifact.artifact_kind.len(),
        artifact.artifact_kind,
        artifact.artifact_hash.len(),
        artifact.artifact_hash
    );
    format!("anode-{}", deterministic_hash(&canonical))
}

fn build_edge(
    edge_kind: EvidenceGraphEdgeKind,
    from_node_id: String,
    to_node_id: String,
) -> EvidenceGraphEdge {
    let seed = format!("{}:{from_node_id}:{to_node_id}", edge_kind.as_str());
    EvidenceGraphEdge {
        edge_id: format!("edge-{}", deterministic_hash(seed.as_str())),
        edge_kind,
        from_node_id,
        to_node_id,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StitchingTraceIdsArtifact {
    pub schema_version: String,
    pub trace_ids: Vec<String>,
    pub decision_id: String,
    pub policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StitchingStructuredLogEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
    pub artifact_id: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StitchingArtifactContext {
    pub artifact_dir: PathBuf,
    pub run_id: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub generated_at_utc: String,
    pub source_commit: String,
    pub toolchain: String,
    pub command_invocation: String,
}

impl StitchingArtifactContext {
    /// Creates a new stitching context with deterministic defaults.
    /// For CLI usage with observational timestamps, use `with_timestamps()` instead.
    pub fn new(artifact_dir: impl Into<PathBuf>) -> Self {
        Self::with_timestamps(
            artifact_dir,
            None, // Use deterministic run_id
            None, // Use deterministic generated_at_utc
        )
    }

    /// Creates a new stitching context with explicit timestamps.
    /// Use this from CLI wrappers when wall-clock stamping is needed for observational purposes.
    /// For deterministic replay/evidence, use `new()` instead.
    pub fn with_timestamps(
        artifact_dir: impl Into<PathBuf>,
        run_id: Option<String>,
        generated_at_utc: Option<String>,
    ) -> Self {
        let artifact_path = artifact_dir.into();

        // Generate deterministic run_id if not provided
        let final_run_id = run_id.unwrap_or_else(|| {
            // Use artifact directory path for deterministic ID generation
            let path_hash = ContentHash::compute(artifact_path.as_os_str().as_encoded_bytes());
            let path_hash_hex = path_hash.to_hex();
            format!(
                "run-{}-deterministic-{}",
                EVIDENCE_LEDGER_STITCHING_COMPONENT,
                &path_hash_hex[..16] // First 16 hex chars (8 bytes) for shorter ID
            )
        });

        // Generate deterministic timestamp if not provided
        let final_generated_at_utc = generated_at_utc.unwrap_or_else(|| {
            // Use deterministic timestamp for SecurityEpoch::GENESIS
            "2024-01-01T00:00:00Z".to_string()
        });

        Self {
            artifact_dir: artifact_path,
            run_id: final_run_id,
            trace_id: "trace.rgc.811b".to_string(),
            decision_id: "decision.rgc.811b".to_string(),
            policy_id: "policy.rgc.811b".to_string(),
            generated_at_utc: final_generated_at_utc,
            source_commit: "unknown".to_string(),
            toolchain: std::env::var("RUSTUP_TOOLCHAIN").unwrap_or_else(|_| "nightly".to_string()),
            command_invocation: "cargo run -p frankenengine-engine --bin franken_evidence_ledger_stitching -- --artifact-dir <path>".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StitchingBundleWriteReport {
    pub artifact_dir: PathBuf,
    pub bundle: EvidenceLedgerStitchingBundle,
    pub trace_ids_path: PathBuf,
    pub written_files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestArtifactReference {
    path: String,
    sha256: String,
}

#[derive(Debug, Clone)]
struct EvaluatedStitchingArtifacts {
    bundle: EvidenceLedgerStitchingBundle,
    trace_ids: StitchingTraceIdsArtifact,
    logs: Vec<StitchingStructuredLogEvent>,
}

#[derive(Debug, Clone)]
struct BundleFileArtifact {
    path: String,
    contents: Vec<u8>,
}

#[derive(Debug)]
struct BundleWriteLock {
    path: PathBuf,
}

impl Drop for BundleWriteLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
const DOCS_CONTRACT_SCHEMA_VERSION: &str = "franken-engine.rgc-evidence-ledger-stitching-docs.v1";

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DocsContractFixture {
    schema_version: String,
    bead_id: String,
    required_artifacts: Vec<String>,
    required_query_fields: Vec<String>,
    artifact_kinds: Vec<String>,
    edge_kinds: Vec<String>,
}

pub fn render_stitching_summary(bundle: &EvidenceLedgerStitchingBundle) -> String {
    let Some(query) = bundle.evidence_query_surface_snapshot.decisions.first() else {
        return "# Evidence Ledger Stitching Summary\n\nNo decisions found.".to_string();
    };
    let Some(semantics) = bundle.decision_semantics_log.first() else {
        return "# Evidence Ledger Stitching Summary\n\nNo semantics log entries.".to_string();
    };
    let mut lines = vec![
        "# Evidence Ledger Stitching Summary".to_string(),
        String::new(),
        format!("- bead_id: `{}`", EVIDENCE_LEDGER_STITCHING_BEAD_ID),
        format!("- component: `{}`", EVIDENCE_LEDGER_STITCHING_COMPONENT),
        format!("- trace_id: `{}`", query.trace_id),
        format!("- decision_id: `{}`", query.decision_id),
        format!("- policy_id: `{}`", query.policy_id),
        format!(
            "- graph_nodes: `{}`",
            bundle.evidence_ledger_graph.nodes.len()
        ),
        format!(
            "- graph_edges: `{}`",
            bundle.evidence_ledger_graph.edges.len()
        ),
        format!(
            "- stitched_artifacts: `{}`",
            bundle.artifact_lineage_index.len()
        ),
        format!(
            "- linked_boundaries: `{}`",
            query.boundary_correlation_keys.len()
        ),
        String::new(),
        "## Query Surface".to_string(),
        format!("- chosen_action: `{}`", query.chosen_action),
        format!(
            "- confidence_tier: `{}`",
            semantics
                .confidence_tier
                .as_deref()
                .unwrap_or("unspecified")
        ),
        format!(
            "- fallback_reason: `{}`",
            semantics.fallback_reason.as_deref().unwrap_or("none")
        ),
        String::new(),
        "## Artifact Lineage".to_string(),
    ];

    for artifact in &bundle.artifact_lineage_index {
        lines.push(format!(
            "- `{}` kind=`{}` boundaries={} locator=`{}`",
            artifact.artifact_id,
            artifact.artifact_kind,
            artifact.boundary_correlation_keys.len(),
            artifact.artifact_locator,
        ));
    }

    lines
        .into_iter()
        .chain(std::iter::once(String::new()))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn emit_default_stitching_bundle(
    context: &StitchingArtifactContext,
) -> io::Result<StitchingBundleWriteReport> {
    let evaluated = evaluate_default_stitching_artifacts(context)?;
    write_stitching_bundle(context, &evaluated)
}

#[cfg(test)]
fn build_docs_contract_fixture() -> DocsContractFixture {
    let mut artifact_kinds = default_artifact_records(
        &default_boundary_records(&StitchingArtifactContext {
            artifact_dir: PathBuf::from("."),
            run_id: "docs".to_string(),
            trace_id: "trace-doc".to_string(),
            decision_id: "decision-doc".to_string(),
            policy_id: "policy-doc".to_string(),
            generated_at_utc: "2026-03-07T00:00:00Z".to_string(),
            source_commit: "deadbeef".to_string(),
            toolchain: "nightly".to_string(),
            command_invocation: "docs-fixture".to_string(),
        })
        .expect("docs boundaries"),
    )
    .into_iter()
    .map(|artifact| artifact.artifact_kind)
    .collect::<Vec<_>>();
    artifact_kinds.sort();

    DocsContractFixture {
        schema_version: DOCS_CONTRACT_SCHEMA_VERSION.to_string(),
        bead_id: EVIDENCE_LEDGER_STITCHING_BEAD_ID.to_string(),
        required_artifacts: required_artifact_names(),
        required_query_fields: vec![
            "trace_id".to_string(),
            "decision_id".to_string(),
            "policy_id".to_string(),
            "evidence_entry_id".to_string(),
            "chosen_action".to_string(),
            "boundary_correlation_keys".to_string(),
            "artifact_ids".to_string(),
            "witness_ids".to_string(),
            "confidence_tier".to_string(),
            "fallback_reason".to_string(),
        ],
        artifact_kinds,
        edge_kinds: vec![
            EvidenceGraphEdgeKind::BoundaryInformsDecision
                .as_str()
                .to_string(),
            EvidenceGraphEdgeKind::BoundarySupportsArtifact
                .as_str()
                .to_string(),
            EvidenceGraphEdgeKind::DecisionProducesArtifact
                .as_str()
                .to_string(),
        ],
    }
}

fn evaluate_default_stitching_artifacts(
    context: &StitchingArtifactContext,
) -> io::Result<EvaluatedStitchingArtifacts> {
    let entry = default_stitching_entry(context);
    let boundaries = default_boundary_records(context)?;
    let artifacts = default_artifact_records(&boundaries);
    let annotations = default_decision_annotations(&boundaries);
    let bundle =
        EvidenceLedgerStitchingBundle::stitch(&entry, &boundaries, &artifacts, annotations)
            .map_err(|error| io::Error::other(error.to_string()))?;

    let mut logs = boundaries
        .iter()
        .map(|boundary| StitchingStructuredLogEvent {
            trace_id: context.trace_id.clone(),
            decision_id: context.decision_id.clone(),
            policy_id: context.policy_id.clone(),
            component: EVIDENCE_LEDGER_STITCHING_COMPONENT.to_string(),
            event: "boundary_linked".to_string(),
            outcome: "pass".to_string(),
            error_code: None,
            artifact_id: None,
            detail: format!(
                "boundary_class={} correlation_key={}",
                boundary.boundary_class, boundary.correlation_key
            ),
        })
        .collect::<Vec<_>>();

    logs.extend(
        bundle
            .artifact_lineage_index
            .iter()
            .map(|artifact| StitchingStructuredLogEvent {
                trace_id: context.trace_id.clone(),
                decision_id: context.decision_id.clone(),
                policy_id: context.policy_id.clone(),
                component: EVIDENCE_LEDGER_STITCHING_COMPONENT.to_string(),
                event: "artifact_lineage_recorded".to_string(),
                outcome: "pass".to_string(),
                error_code: None,
                artifact_id: Some(artifact.artifact_id.clone()),
                detail: format!(
                    "artifact_kind={} linked_boundaries={}",
                    artifact.artifact_kind,
                    artifact.boundary_correlation_keys.len()
                ),
            }),
    );

    logs.push(StitchingStructuredLogEvent {
        trace_id: context.trace_id.clone(),
        decision_id: context.decision_id.clone(),
        policy_id: context.policy_id.clone(),
        component: EVIDENCE_LEDGER_STITCHING_COMPONENT.to_string(),
        event: "stitching_bundle_built".to_string(),
        outcome: "pass".to_string(),
        error_code: None,
        artifact_id: None,
        detail: format!(
            "nodes={} edges={} artifacts={}",
            bundle.evidence_ledger_graph.nodes.len(),
            bundle.evidence_ledger_graph.edges.len(),
            bundle.artifact_lineage_index.len()
        ),
    });

    logs.sort_by(|left, right| {
        left.event
            .cmp(&right.event)
            .then(left.artifact_id.cmp(&right.artifact_id))
            .then(left.detail.cmp(&right.detail))
    });

    Ok(EvaluatedStitchingArtifacts {
        bundle,
        trace_ids: StitchingTraceIdsArtifact {
            schema_version: EVIDENCE_LEDGER_STITCHING_TRACE_IDS_SCHEMA_VERSION.to_string(),
            trace_ids: vec![context.trace_id.clone()],
            decision_id: context.decision_id.clone(),
            policy_id: context.policy_id.clone(),
        },
        logs,
    })
}

fn write_stitching_bundle(
    context: &StitchingArtifactContext,
    evaluated: &EvaluatedStitchingArtifacts,
) -> io::Result<StitchingBundleWriteReport> {
    fs::create_dir_all(&context.artifact_dir)?;

    let summary_md = render_stitching_summary(&evaluated.bundle);
    let artifact_dir_display = context.artifact_dir.display().to_string();
    let commands = vec![
        context.command_invocation.clone(),
        format!(
            "jq '.decisions[0]' {}/evidence_query_surface_snapshot.json",
            artifact_dir_display
        ),
        format!(
            "jq '.edges | length' {}/evidence_ledger_graph.json",
            artifact_dir_display
        ),
        format!("cat {}/run_manifest.json", artifact_dir_display),
    ];

    let env_json = serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "franken-engine.env.v1",
        "captured_at_utc": &context.generated_at_utc,
        "project": {
            "name": "franken_engine",
            "repo_url": "https://github.com/Dicklesworthstone/franken_engine",
            "commit": &context.source_commit,
            "bead_id": EVIDENCE_LEDGER_STITCHING_BEAD_ID,
        },
        "host": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "toolchain": {
            "rustup_toolchain": &context.toolchain,
        },
        "runtime": {
            "component": EVIDENCE_LEDGER_STITCHING_COMPONENT,
            "trace_id": &context.trace_id,
        },
        "policy": {
            "policy_id": &context.policy_id,
        }
    }))
    .expect("serde serialization should succeed");

    let mut primary_files = vec![
        BundleFileArtifact::json("evidence_ledger_stitching_bundle.json", &evaluated.bundle),
        BundleFileArtifact::json(
            "evidence_ledger_graph.json",
            &evaluated.bundle.evidence_ledger_graph,
        ),
        BundleFileArtifact::jsonl(
            "decision_semantics_log.jsonl",
            &evaluated.bundle.decision_semantics_log,
        ),
        BundleFileArtifact::json(
            "artifact_lineage_index.json",
            &evaluated.bundle.artifact_lineage_index,
        ),
        BundleFileArtifact::json(
            "evidence_query_surface_snapshot.json",
            &evaluated.bundle.evidence_query_surface_snapshot,
        ),
        BundleFileArtifact::json("trace_ids.json", &evaluated.trace_ids),
        BundleFileArtifact::json(
            "run_manifest.json",
            &serde_json::json!({
                "schema_version": EVIDENCE_LEDGER_STITCHING_RUN_MANIFEST_SCHEMA_VERSION,
                "bead_id": EVIDENCE_LEDGER_STITCHING_BEAD_ID,
                "component": EVIDENCE_LEDGER_STITCHING_COMPONENT,
                "run_id": &context.run_id,
                "generated_at_utc": &context.generated_at_utc,
                "trace_id": &context.trace_id,
                "decision_id": &context.decision_id,
                "policy_id": &context.policy_id,
                "node_count": evaluated.bundle.evidence_ledger_graph.nodes.len(),
                "edge_count": evaluated.bundle.evidence_ledger_graph.edges.len(),
                "artifact_count": evaluated.bundle.artifact_lineage_index.len(),
                "boundary_count": evaluated.bundle.evidence_query_surface_snapshot.decisions.first().map_or(0, |d| d.boundary_correlation_keys.len()),
                "bundle_hash": digest_json(&serde_json::to_value(&evaluated.bundle).expect("serde serialization should succeed")),
                "graph_hash": digest_json(&serde_json::to_value(&evaluated.bundle.evidence_ledger_graph).expect("serde serialization should succeed")),
                "query_snapshot_hash": digest_json(&serde_json::to_value(&evaluated.bundle.evidence_query_surface_snapshot).expect("serde serialization should succeed")),
                "artifacts": required_artifact_names(),
                "operator_verification": commands.clone(),
            }),
        ),
        BundleFileArtifact::jsonl("events.jsonl", &evaluated.logs),
        BundleFileArtifact::text("commands.txt", &commands.join("\n")),
        BundleFileArtifact::text("summary.md", &summary_md),
        BundleFileArtifact::text("env.json", &env_json),
    ];
    primary_files.sort_by(|left, right| left.path.cmp(&right.path));

    let primary_hashes = primary_files
        .iter()
        .map(|artifact| {
            (
                artifact.path.clone(),
                format!("sha256:{}", sha256_hex(&artifact.contents)),
            )
        })
        .collect::<BTreeMap<_, _>>();

    let repro_lock = serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "franken-engine.repro-lock.v1",
        "generated_at_utc": &context.generated_at_utc,
        "lock_id": format!("{}-{}", EVIDENCE_LEDGER_STITCHING_COMPONENT, context.run_id),
        "source_commit": &context.source_commit,
        "determinism": {
            "allow_network": false,
            "allow_wall_clock": false,
            "allow_randomness": false,
        },
        "commands": commands.clone(),
        "expected_outputs": primary_hashes.iter().map(|(path, sha256)| {
            serde_json::json!({
                "path": path,
                "sha256": sha256,
            })
        }).collect::<Vec<_>>(),
        "replay": {
            "trace_id": &context.trace_id,
            "decision_id": &context.decision_id,
            "policy_id": &context.policy_id,
        }
    }))
    .expect("serde serialization should succeed");
    primary_files.push(BundleFileArtifact::text("repro.lock", &repro_lock));
    primary_files.sort_by(|left, right| left.path.cmp(&right.path));

    let manifest_artifacts = primary_files
        .iter()
        .map(|artifact| ManifestArtifactReference {
            path: artifact.path.clone(),
            sha256: format!("sha256:{}", sha256_hex(&artifact.contents)),
        })
        .collect::<Vec<_>>();

    let manifest_json = serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": "franken-engine.manifest.v1",
        "manifest_id": format!("{}-{}", EVIDENCE_LEDGER_STITCHING_COMPONENT, context.run_id),
        "generated_at_utc": &context.generated_at_utc,
        "claim": {
            "claim_id": EVIDENCE_LEDGER_STITCHING_BEAD_ID,
            "class": "implementation",
            "statement": "Extend decision logs into deterministic evidence-ledger, artifact-lineage, and query-surface bundles.",
            "status": "observed",
            "bundle_root": &artifact_dir_display,
        },
        "source_revision": {
            "repo": "franken_engine",
            "branch": "main",
            "commit": &context.source_commit,
        },
        "provenance": {
            "trace_id": &context.trace_id,
            "decision_id": &context.decision_id,
            "policy_id": &context.policy_id,
            "replay_pointer": format!("file://{artifact_dir_display}/commands.txt"),
            "evidence_pointer": format!("file://{artifact_dir_display}/evidence_ledger_stitching_bundle.json"),
        },
        "artifacts": &manifest_artifacts,
    }))
    .expect("serde serialization should succeed");
    let manifest_artifact = BundleFileArtifact::text("manifest.json", &manifest_json);

    let _bundle_lock = acquire_bundle_write_lock(&context.artifact_dir)?;
    remove_commit_marker(&context.artifact_dir.join(&manifest_artifact.path))?;
    let mut written_files = BTreeMap::new();
    for artifact in primary_files {
        let full_path = context.artifact_dir.join(&artifact.path);
        write_atomic(&full_path, &artifact.contents)?;
        written_files.insert(
            artifact.path,
            format!("sha256:{}", sha256_hex(&artifact.contents)),
        );
    }
    let manifest_path = context.artifact_dir.join(&manifest_artifact.path);
    write_atomic(&manifest_path, &manifest_artifact.contents)?;
    written_files.insert(
        manifest_artifact.path,
        format!("sha256:{}", sha256_hex(&manifest_artifact.contents)),
    );

    Ok(StitchingBundleWriteReport {
        artifact_dir: context.artifact_dir.clone(),
        bundle: evaluated.bundle.clone(),
        trace_ids_path: context.artifact_dir.join("trace_ids.json"),
        written_files,
    })
}

fn default_stitching_entry(context: &StitchingArtifactContext) -> EvidenceEntry {
    let authority = LabEvidenceAuthority::deterministic_fixture(
        "franken-engine.lab.evidence-ledger-stitching",
        EVIDENCE_LEDGER_STITCHING_BEAD_ID,
        SecurityEpoch::GENESIS,
    )
    .expect("stitching lab identity must be derivable");
    EvidenceEntryBuilder::new_with_lab_authority(
        context.trace_id.clone(),
        context.decision_id.clone(),
        context.policy_id.clone(),
        SecurityEpoch::from_raw(5),
        DecisionType::SecurityAction,
        &authority,
    )
    .timestamp_ns(1_000_000)
    .candidate(CandidateAction::new("sandbox", 100_000))
    .candidate(CandidateAction::new("terminate", 500_000))
    .candidate(CandidateAction::filtered(
        "ignore",
        900_000,
        "exceeds loss budget",
    ))
    .constraint(Constraint {
        constraint_id: "max-loss".to_string(),
        description: "maximum expected loss threshold".to_string(),
        active: true,
    })
    .chosen(ChosenAction {
        action_name: "sandbox".to_string(),
        expected_loss_millionths: 100_000,
        rationale: "lowest expected loss within constraints".to_string(),
    })
    .witness(Witness {
        witness_id: "obs-001".to_string(),
        witness_type: "posterior".to_string(),
        value: "0.85".to_string(),
    })
    .meta("extension_id", "ext-abc")
    .build()
    .expect("build default stitching entry")
}

fn default_boundary_records(
    context: &StitchingArtifactContext,
) -> io::Result<Vec<BoundaryCaptureRecord>> {
    let mut session = BoundaryCaptureSession::default_v1();
    let boundary_context = BoundaryContext::new(
        context.trace_id.as_str(),
        context.decision_id.as_str(),
        context.policy_id.as_str(),
        EVIDENCE_LEDGER_STITCHING_COMPONENT,
        128,
    );
    let scheduling = session
        .capture_scheduling_decision(
            &boundary_context,
            "hot-lane",
            "task-17",
            "digest-order",
            None,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    let override_record = session
        .capture_controller_override(
            &boundary_context,
            "safety-router",
            "force-sandbox",
            "digest-override",
            None,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    let policy = session
        .capture_external_policy_read(
            &boundary_context,
            "release_policy",
            "digest-policy",
            11,
            None,
        )
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(vec![scheduling, override_record, policy])
}

fn default_artifact_records(boundaries: &[BoundaryCaptureRecord]) -> Vec<ArtifactRecord> {
    vec![
        ArtifactRecord::new(
            "benchmark-snapshot",
            "benchmark_manifest",
            "artifacts/benchmark-snapshot.json",
            "hash-benchmark",
        )
        .supporting_boundary(boundaries[0].correlation_key.clone()),
        ArtifactRecord::new(
            "release-gate",
            "release_gate_report",
            "artifacts/release-gate.json",
            "hash-release",
        )
        .supporting_boundary(boundaries[2].correlation_key.clone()),
        ArtifactRecord::new(
            "support-export",
            "support_bundle",
            "artifacts/support-export.json",
            "hash-support",
        ),
    ]
}

fn default_decision_annotations(
    boundaries: &[BoundaryCaptureRecord],
) -> DecisionSemanticsAnnotations {
    DecisionSemanticsAnnotations {
        confidence_tier: Some("high".to_string()),
        fallback_reason: Some("safe_mode_guard".to_string()),
        regret_summary: Some("bounded_regret<=1000".to_string()),
        scope_limits: vec![
            "controller=safety-router".to_string(),
            "release=report-only".to_string(),
        ],
        assumptions: BTreeMap::from([
            ("policy_snapshot".to_string(), "signed".to_string()),
            ("support_visibility".to_string(), "operator".to_string()),
        ]),
        linked_boundary_correlation_keys: boundaries
            .iter()
            .map(|boundary| boundary.correlation_key.clone())
            .collect(),
    }
}

fn required_artifact_names() -> Vec<String> {
    vec![
        "artifact_lineage_index.json".to_string(),
        "commands.txt".to_string(),
        "decision_semantics_log.jsonl".to_string(),
        "env.json".to_string(),
        "evidence_ledger_graph.json".to_string(),
        "evidence_ledger_stitching_bundle.json".to_string(),
        "evidence_query_surface_snapshot.json".to_string(),
        "events.jsonl".to_string(),
        "manifest.json".to_string(),
        "repro.lock".to_string(),
        "run_manifest.json".to_string(),
        "summary.md".to_string(),
        "trace_ids.json".to_string(),
    ]
}

fn acquire_bundle_write_lock(artifact_dir: &Path) -> io::Result<BundleWriteLock> {
    let lock_path = artifact_dir.join(".evidence_ledger_stitching.lock");

    // Check for existing lock and validate if owner is still alive
    if lock_path.exists() {
        if let Ok(lock_content) = fs::read_to_string(&lock_path)
            && let Ok(lock_pid) = lock_content.trim().parse::<u32>()
        {
            // Check if the process is still running
            #[cfg(unix)]
            {
                use std::process::Command;
                let is_alive = Command::new("kill")
                    .arg("-0")
                    .arg(lock_pid.to_string())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if is_alive {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!(
                            "bundle already being written by PID {}: {}",
                            lock_pid,
                            lock_path.display()
                        ),
                    ));
                }
            }
            #[cfg(not(unix))]
            {
                // On non-Unix platforms, assume stale if older than 5 minutes
                if let Ok(metadata) = lock_path.metadata() {
                    if let Ok(modified) = metadata.modified() {
                        if modified.elapsed().unwrap_or(std::time::Duration::MAX)
                            < std::time::Duration::from_secs(300)
                        {
                            return Err(io::Error::new(
                                ErrorKind::AlreadyExists,
                                format!(
                                    "bundle recently locked by PID {}: {}",
                                    lock_pid,
                                    lock_path.display()
                                ),
                            ));
                        }
                    }
                }
            }
        }
        // Lock exists but is stale, remove it
        let _ = fs::remove_file(&lock_path);
    }

    // Write our PID to the lock file
    let current_pid = std::process::id();
    match fs::write(&lock_path, current_pid.to_string()) {
        Ok(()) => Ok(BundleWriteLock { path: lock_path }),
        Err(source) => Err(io::Error::new(
            source.kind(),
            format!(
                "failed to acquire bundle write lock {}: {source}",
                lock_path.display()
            ),
        )),
    }
}

fn remove_commit_marker(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(source),
    }
}

fn write_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp_path = unique_temp_path(path);
    fs::write(&temp_path, contents)?;
    if let Err(source) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(source);
    }
    Ok(())
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let sequence = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let mut temp_name = OsString::from(".");
    match path.file_name() {
        Some(file_name) => temp_name.push(file_name),
        None => temp_name.push("artifact"),
    }
    temp_name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
    path.parent()
        .unwrap_or_else(|| Path::new("."))
        .join(temp_name)
}

fn digest_json(value: &serde_json::Value) -> String {
    let bytes = serde_json::to_vec(value).expect("serde serialization should succeed");
    sha256_hex(&bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    ContentHash::compute(bytes).to_hex()
}

impl BundleFileArtifact {
    fn json<T: Serialize>(path: &str, value: &T) -> Self {
        Self {
            path: path.to_string(),
            contents: serde_json::to_vec_pretty(value).expect("serde serialization should succeed"),
        }
    }

    fn jsonl<T: Serialize>(path: &str, records: &[T]) -> Self {
        let mut contents = Vec::new();
        for record in records {
            let mut line = serde_json::to_vec(record).expect("serde serialization should succeed");
            line.push(b'\n');
            contents.extend_from_slice(&line);
        }
        Self {
            path: path.to_string(),
            contents,
        }
    }

    fn text(path: &str, contents: &str) -> Self {
        Self {
            path: path.to_string(),
            contents: contents.as_bytes().to_vec(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hindsight_boundary_capture::{BoundaryCaptureSession, BoundaryContext};
    use crate::signature_preimage::sign_preimage;

    fn sample_entry() -> EvidenceEntry {
        EvidenceEntryBuilder::new(
            "trace-001",
            "decision-001",
            "policy-v1",
            SecurityEpoch::from_raw(5),
            DecisionType::SecurityAction,
        )
        .timestamp_ns(1_000_000)
        .candidate(CandidateAction::new("sandbox", 100_000))
        .candidate(CandidateAction::new("terminate", 500_000))
        .candidate(CandidateAction::filtered(
            "ignore",
            900_000,
            "exceeds loss budget",
        ))
        .constraint(Constraint {
            constraint_id: "max-loss".to_string(),
            description: "maximum expected loss threshold".to_string(),
            active: true,
        })
        .chosen(ChosenAction {
            action_name: "sandbox".to_string(),
            expected_loss_millionths: 100_000,
            rationale: "lowest expected loss within constraints".to_string(),
        })
        .witness(Witness {
            witness_id: "obs-001".to_string(),
            witness_type: "posterior".to_string(),
            value: "0.85".to_string(),
        })
        .meta("extension_id", "ext-abc")
        .build()
        .expect("build sample entry")
    }

    fn batch_entry(decision_id: &str) -> EvidenceEntry {
        EvidenceEntryBuilder::new(
            format!("trace-{decision_id}"),
            decision_id,
            "policy-v1",
            SecurityEpoch::from_raw(5),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "sandbox".to_string(),
            expected_loss_millionths: 100_000,
            rationale: "atomic batch fixture".to_string(),
        })
        .build()
        .expect("build batch entry")
    }

    fn sample_boundary_records() -> Vec<BoundaryCaptureRecord> {
        let mut session = BoundaryCaptureSession::default_v1();
        let context =
            BoundaryContext::new("trace-001", "decision-001", "policy-v1", "orchestrator", 64);
        let controller_override = session
            .capture_controller_override(
                &context,
                "risk-controller",
                "forced-sandbox",
                "digest-override",
                None,
            )
            .expect("capture controller override");
        let external_policy = session
            .capture_external_policy_read(&context, "extension_policy", "digest-policy", 7, None)
            .expect("capture external policy read");
        vec![controller_override, external_policy]
    }

    // -- Schema version --

    #[test]
    fn schema_version_current() {
        assert_eq!(current_schema_version().major, 2);
        assert_eq!(current_schema_version().minor, 1);
    }

    #[test]
    fn schema_version_compatibility() {
        let v1_0 = SchemaVersion::new(1, 0, 0);
        let v1_1 = SchemaVersion::new(1, 1, 0);
        let v2_0 = SchemaVersion::new(2, 0, 0);

        // v1.0 entry compatible with v1.0 reader.
        assert!(v1_0.is_compatible_with(&v1_0));
        // v1.0 entry compatible with v1.1 reader (additive).
        assert!(v1_0.is_compatible_with(&v1_1));
        // v1.1 entry NOT compatible with v1.0 reader.
        assert!(!v1_1.is_compatible_with(&v1_0));
        // v1.0 entry NOT compatible with v2.0 reader.
        assert!(!v1_0.is_compatible_with(&v2_0));
    }

    #[test]
    fn schema_version_display() {
        assert_eq!(current_schema_version().to_string(), "2.1.0");
    }

    // -- Builder --

    #[test]
    fn builder_produces_valid_entry() {
        let entry = sample_entry();
        assert_eq!(entry.schema_version, current_schema_version());
        assert!(entry.entry_id.starts_with("ev-"));
        assert_eq!(entry.trace_id, "trace-001");
        assert_eq!(entry.decision_id, "decision-001");
        assert_eq!(entry.policy_id, "policy-v1");
        assert_eq!(entry.epoch_id, SecurityEpoch::from_raw(5));
        assert_eq!(entry.decision_type, DecisionType::SecurityAction);
        assert_eq!(entry.candidates.len(), 3);
        assert_eq!(entry.constraints.len(), 1);
        assert_eq!(entry.chosen_action.action_name, "sandbox");
        assert_eq!(entry.witnesses.len(), 1);
        assert!(!entry.evidence_hash.is_empty());
        assert_eq!(entry.metadata["extension_id"], "ext-abc");
    }

    #[test]
    fn builder_requires_chosen_action() {
        let err = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::GENESIS,
            DecisionType::PolicyUpdate,
        )
        .build()
        .unwrap_err();
        assert_eq!(err, LedgerError::MissingChosenAction);
    }

    // -- Deterministic hashing --

    #[test]
    fn deterministic_hash_is_stable() {
        let h1 = deterministic_hash("test input");
        let h2 = deterministic_hash("test input");
        assert_eq!(h1, h2);
    }

    #[test]
    fn different_inputs_produce_different_hashes() {
        let h1 = deterministic_hash("input A");
        let h2 = deterministic_hash("input B");
        assert_ne!(h1, h2);
    }

    #[test]
    fn entry_id_and_hash_are_deterministic() {
        let e1 = sample_entry();
        let e2 = sample_entry();
        assert_eq!(e1.entry_id, e2.entry_id);
        assert_eq!(e1.evidence_hash, e2.evidence_hash);
    }

    // -- CandidateAction --

    #[test]
    fn candidate_unfiltered() {
        let c = CandidateAction::new("allow", 50_000);
        assert!(!c.filtered);
        assert!(c.filter_reason.is_none());
    }

    #[test]
    fn candidate_filtered() {
        let c = CandidateAction::filtered("terminate", 999_000, "policy forbids");
        assert!(c.filtered);
        assert_eq!(c.filter_reason.as_deref(), Some("policy forbids"));
    }

    // -- Decision type display --

    #[test]
    fn decision_type_display() {
        assert_eq!(DecisionType::SecurityAction.to_string(), "security_action");
        assert_eq!(DecisionType::PolicyUpdate.to_string(), "policy_update");
        assert_eq!(
            DecisionType::EpochTransition.to_string(),
            "epoch_transition"
        );
        assert_eq!(DecisionType::Revocation.to_string(), "revocation");
    }

    // -- InMemoryLedger --

    #[test]
    fn ledger_stores_entries() {
        let mut ledger = InMemoryLedger::new();
        assert!(ledger.is_empty());

        ledger.emit(sample_entry()).expect("emit");
        assert_eq!(ledger.len(), 1);
    }

    // -- bd-ui8di: canonicalize + schema-check before sealing/admission --

    /// The builder must seal over the SAME canonical order the ordering
    /// validator enforces, even when two candidates share an action_name but
    /// differ in expected_loss. Sorting by action_name alone would seal an
    /// entry that then failed `validate_entry_ordering`.
    #[test]
    fn build_canonicalizes_equal_action_names_by_expected_loss_bd_ui8di() {
        let entry = EvidenceEntryBuilder::new(
            "trace-ui8di-order",
            "decision-ui8di-order",
            "policy-v1",
            SecurityEpoch::from_raw(5),
            DecisionType::SecurityAction,
        )
        // Same action_name, inserted high-loss first: the canonical key
        // (action_name, expected_loss) must reorder these ascending.
        .candidate(CandidateAction::new("sandbox", 900_000))
        .candidate(CandidateAction::new("sandbox", 100_000))
        .candidate(CandidateAction::new("allow", 500_000))
        .chosen(ChosenAction {
            action_name: "sandbox".to_string(),
            expected_loss_millionths: 100_000,
            rationale: "canonical ordering fixture".to_string(),
        })
        .build()
        .expect("build canonical entry");

        let losses: Vec<(&str, i64)> = entry
            .candidates
            .iter()
            .map(|c| (c.action_name.as_str(), c.expected_loss_millionths))
            .collect();
        assert_eq!(
            losses,
            vec![
                ("allow", 500_000),
                ("sandbox", 100_000),
                ("sandbox", 900_000)
            ],
            "candidates must be canonical by (action_name, expected_loss)"
        );

        // The sealed entry must satisfy the canonical ordering validator and
        // pass ledger admission unchanged.
        crate::evidence_ordering::validate_entry_ordering(
            &entry,
            &crate::evidence_ordering::SizeBounds::default(),
        )
        .expect("built entry must already be canonically ordered");
        let mut ledger = InMemoryLedger::new();
        ledger
            .emit(entry)
            .expect("canonical built entry must admit");
    }

    /// A freshly built entry is already normalized: re-normalizing it must be a
    /// no-op that leaves the seal (entry_id, hash, signature) intact and
    /// admissible — signature/hash stability after canonicalization.
    #[test]
    fn normalize_is_noop_on_freshly_built_entry_bd_ui8di() {
        let entry = sample_entry();
        let sealed_id = entry.entry_id.clone();
        let sealed_hash = entry.evidence_hash.clone();
        let sealed_sig = entry.signed_envelope().signature.clone();

        let mut normalized = entry.clone();
        let result = crate::evidence_ordering::normalize_entry(
            &mut normalized,
            &crate::evidence_ordering::SizeBounds::default(),
        );
        assert!(
            !result.resealing_required,
            "normalizing an already-canonical sealed entry must not unseal it"
        );
        assert_eq!(normalized.entry_id, sealed_id);
        assert_eq!(normalized.evidence_hash, sealed_hash);
        assert_eq!(normalized.signed_envelope().signature, sealed_sig);
        assert!(normalized.is_sealed());

        let mut ledger = InMemoryLedger::new();
        ledger
            .emit(normalized)
            .expect("re-normalized canonical entry must still admit");
    }

    /// Normalizing an entry whose sealed lists are NOT canonical mutates the
    /// content, which must unseal it (resealing_required) and cause admission
    /// to fail closed rather than accept a mutated body under a stale seal.
    #[test]
    fn normalize_unseals_mutated_sealed_entry_and_admission_fails_closed_bd_ui8di() {
        let mut entry = sample_entry();
        assert!(entry.is_sealed());
        // Force a non-canonical order on the already-sealed entry (the exact
        // post-build mutation the bd-26i contract forbids).
        entry.candidates.reverse();
        entry
            .candidates
            .push(CandidateAction::new("sandbox", 999_999));

        let mut ledger = InMemoryLedger::new();
        let stale_admit = ledger.emit(entry.clone());
        assert!(
            stale_admit.is_err(),
            "a mutated-but-still-sealed entry must never be admitted"
        );

        let result = crate::evidence_ordering::normalize_entry(
            &mut entry,
            &crate::evidence_ordering::SizeBounds::default(),
        );
        assert!(
            result.resealing_required,
            "normalizing a mutated sealed entry must report resealing_required"
        );
        assert!(!entry.is_sealed(), "the mutated entry must be unsealed");
        let mut ledger = InMemoryLedger::new();
        assert!(
            ledger.emit(entry).is_err(),
            "an unsealed entry must fail closed at admission until re-sealed"
        );
    }

    /// A future schema major/minor must be rejected at admission before any
    /// content or signature check. Schema compatibility is enforced, not just
    /// defined.
    #[test]
    fn incompatible_future_schema_rejected_at_admission_bd_ui8di() {
        for future in [SchemaVersion::new(3, 0, 0), SchemaVersion::new(2, 1, 0)] {
            let mut entry = sample_entry();
            entry.schema_version = future;
            let mut ledger = InMemoryLedger::new();
            assert!(
                matches!(
                    ledger.emit(entry),
                    Err(LedgerError::IncompatibleSchema { .. })
                ),
                "future schema {future} must be rejected at admission"
            );
        }
    }

    #[test]
    fn ledger_rejects_duplicate_entry_id() {
        let mut ledger = InMemoryLedger::new();
        let entry = sample_entry();
        ledger.emit(entry.clone()).expect("first emit");

        let err = ledger.emit(entry).unwrap_err();
        assert!(matches!(err, LedgerError::DuplicateEntryId { .. }));
    }

    #[test]
    fn cloned_ledger_detaches_only_after_accepting_a_write() {
        let mut original = InMemoryLedger::new();
        let first = batch_entry("first");
        original.emit(first.clone()).expect("first record");
        let mut single = original.clone();
        let mut batch = original.clone();
        assert!(single.emit(first.clone()).is_err());
        assert!(
            batch
                .emit_batch(vec![batch_entry("second"), first.clone()])
                .is_err()
        );
        batch.emit_batch(Vec::new()).expect("empty batch");
        assert!(Arc::ptr_eq(&original.entries, &single.entries));
        assert!(Arc::ptr_eq(&original.entries, &batch.entries));
        let second = batch_entry("second");
        let third = batch_entry("third");
        batch
            .emit_batch(vec![second.clone(), third.clone()])
            .expect("new batch");
        single.emit(third.clone()).expect("new single");
        assert_eq!(original.entries(), std::slice::from_ref(&first));
        assert_eq!(single.entries(), [first.clone(), third.clone()]);
        assert_eq!(batch.entries(), [first, second, third]);
    }

    #[test]
    fn bd_gjrlf_batch_preserves_order_and_rejects_late_duplicate_atomically() {
        let first = batch_entry("batch-first");
        let second = batch_entry("batch-second");
        let mut ledger = InMemoryLedger::new();

        ledger
            .emit_batch(vec![first.clone(), second.clone()])
            .expect("valid evidence batch must commit");
        assert_eq!(
            ledger
                .entries()
                .iter()
                .map(|entry| entry.entry_id.as_str())
                .collect::<Vec<_>>(),
            vec![first.entry_id.as_str(), second.entry_id.as_str()]
        );

        let before_ids = ledger
            .entries()
            .iter()
            .map(|entry| entry.entry_id.clone())
            .collect::<Vec<_>>();
        let late_new_entry = batch_entry("batch-late-new");
        let error = ledger
            .emit_batch(vec![late_new_entry, second])
            .expect_err("a duplicate later in the batch must reject the whole batch");

        assert!(matches!(error, LedgerError::DuplicateEntryId { .. }));
        assert_eq!(
            ledger
                .entries()
                .iter()
                .map(|entry| entry.entry_id.clone())
                .collect::<Vec<_>>(),
            before_ids,
            "no valid prefix may be committed before a later batch failure"
        );
    }

    #[test]
    fn schema_v2_rejects_deserialization_without_authentication() {
        let mut value = serde_json::to_value(sample_entry()).expect("serialize entry");
        value
            .as_object_mut()
            .expect("entry serializes as an object")
            .remove("signed_envelope");
        assert!(
            serde_json::from_value::<EvidenceEntry>(value).is_err(),
            "schema-v2 evidence cannot deserialize without authentication"
        );
    }

    #[test]
    fn ledger_rejects_unauthorized_producer() {
        let signing_key = SigningKey::from_bytes([0x33; 32]).expect("non-zero test signing key");
        let entry = EvidenceEntryBuilder::new(
            "trace-attacker",
            "decision-attacker",
            "policy-v1",
            SecurityEpoch::from_raw(5),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "forged".to_string(),
        })
        .signed_by("unregistered-producer", signing_key)
        .build()
        .expect("build signed forged entry");

        let mut ledger = InMemoryLedger::new();
        let err = ledger.emit(entry).unwrap_err();
        assert!(
            matches!(err, LedgerError::SchemaValidationFailed { reason } if reason.contains("unauthorized evidence producer"))
        );
    }

    #[test]
    fn bd_90u6o_source_known_seed_cannot_forge_runtime_identity() {
        let epoch = SecurityEpoch::from_raw(5);
        let runtime_identity = EvidenceSigningIdentity::generate_runtime_owned(
            "runtime-a",
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("OS-backed runtime identity");
        let mut ledger = InMemoryLedger::for_signing_identity(epoch, &runtime_identity)
            .expect("runtime identity registration");

        let public_old_seed =
            SigningKey::from_bytes([0x7B; 32]).expect("historical source-known seed is non-zero");
        let forged = EvidenceEntryBuilder::new(
            "trace-forged",
            "decision-forged",
            "policy-v1",
            epoch,
            DecisionType::SecurityAction,
        )
        .signed_by(runtime_identity.producer_id(), public_old_seed)
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "source-known forgery".to_string(),
        })
        .build()
        .expect("attacker can build a byte-valid envelope under its own key");

        let err = ledger.emit(forged).unwrap_err();
        assert!(
            matches!(err, LedgerError::SchemaValidationFailed { reason } if reason.contains("unauthorized evidence producer/key"))
        );
    }

    #[test]
    fn bd_90u6o_rotation_provenance_is_signature_bound() {
        let epoch = SecurityEpoch::from_raw(9);
        let root = EvidenceSigningIdentity::from_signing_key(
            "runtime-rotated",
            SigningKey::from_bytes([0x61; 32]).expect("non-zero root key"),
            SecurityEpoch::from_raw(7),
            1,
            None,
        )
        .expect("rotation root");
        let identity = EvidenceSigningIdentity::generate_runtime_owned(
            "runtime-rotated",
            SecurityEpoch::from_raw(8),
            2,
            Some(root.key_provenance().key_id.clone()),
        )
        .expect("rotated runtime identity");
        let mut entry = EvidenceEntryBuilder::new(
            "trace-rotated",
            "decision-rotated",
            "policy-v1",
            epoch,
            DecisionType::PolicyUpdate,
        )
        .signed_by_identity(identity.clone())
        .chosen(ChosenAction {
            action_name: "rotate".to_string(),
            expected_loss_millionths: 0,
            rationale: "authorized rotation".to_string(),
        })
        .build()
        .expect("rotated entry");
        entry.signed_envelope.key_provenance.previous_key_id = Some("ed25519:tampered".to_string());

        let mut ledger =
            InMemoryLedger::for_signing_identity(epoch, &root).expect("root registration");
        ledger
            .authorize_signing_identity(&identity)
            .expect("validated rotation registration");
        let err = ledger.emit(entry).unwrap_err();
        assert!(
            matches!(err, LedgerError::SchemaValidationFailed { reason } if reason.contains("evidence hash mismatch"))
        );
    }

    #[test]
    fn bd_90u6o_rotation_registry_rejects_gaps_forks_and_epoch_regression() {
        let epoch = SecurityEpoch::from_raw(12);
        let root = EvidenceSigningIdentity::from_signing_key(
            "runtime-lineage",
            SigningKey::from_bytes([0x62; 32]).expect("non-zero root key"),
            SecurityEpoch::from_raw(8),
            1,
            None,
        )
        .expect("rotation root");
        let root_key_id = root.key_provenance().key_id.clone();

        let skipped = EvidenceSigningIdentity::from_signing_key(
            "runtime-lineage",
            SigningKey::from_bytes([0x63; 32]).expect("non-zero skipped key"),
            SecurityEpoch::from_raw(9),
            3,
            Some(root_key_id.clone()),
        )
        .expect("syntactically valid skipped identity");
        let mut ledger =
            InMemoryLedger::for_signing_identity(epoch, &root).expect("root registration");
        assert!(
            matches!(
                ledger.authorize_signing_identity(&skipped),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("advance exactly once")
            ),
            "a rotation sequence gap must be rejected"
        );

        let regressed = EvidenceSigningIdentity::from_signing_key(
            "runtime-lineage",
            SigningKey::from_bytes([0x64; 32]).expect("non-zero regressed key"),
            SecurityEpoch::from_raw(7),
            2,
            Some(root_key_id.clone()),
        )
        .expect("syntactically valid regressed identity");
        assert!(
            matches!(
                ledger.authorize_signing_identity(&regressed),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("activation epoch regressed")
            ),
            "rotation activation epochs must be monotonic"
        );

        let second = EvidenceSigningIdentity::from_signing_key(
            "runtime-lineage",
            SigningKey::from_bytes([0x65; 32]).expect("non-zero second key"),
            SecurityEpoch::from_raw(9),
            2,
            Some(root_key_id.clone()),
        )
        .expect("second identity");
        ledger
            .authorize_signing_identity(&second)
            .expect("first child extends the root");
        let fork = EvidenceSigningIdentity::from_signing_key(
            "runtime-lineage",
            SigningKey::from_bytes([0x66; 32]).expect("non-zero fork key"),
            SecurityEpoch::from_raw(10),
            2,
            Some(root_key_id),
        )
        .expect("fork identity");
        assert!(
            matches!(
                ledger.authorize_signing_identity(&fork),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("current producer tip")
                        || reason.contains("already has a key at rotation sequence")
            ),
            "a second child of an old predecessor must be rejected"
        );
    }

    #[test]
    fn bd_90u6o_legacy_registration_cannot_downgrade_a_pinned_lineage() {
        let epoch = SecurityEpoch::from_raw(8);
        let root = EvidenceSigningIdentity::from_signing_key(
            "runtime-pinned",
            SigningKey::from_bytes([0x67; 32]).expect("non-zero root key"),
            SecurityEpoch::from_raw(4),
            1,
            None,
        )
        .expect("pinned root");
        let mut ledger =
            InMemoryLedger::for_signing_identity(epoch, &root).expect("root registration");

        ledger.authorize_producer(root.producer_id(), root.verification_key());
        let relabeled_root = EvidenceSigningIdentity::from_signing_key(
            "runtime-pinned",
            SigningKey::from_bytes([0x67; 32]).expect("same non-zero root key"),
            SecurityEpoch::from_raw(3),
            1,
            None,
        )
        .expect("structurally valid relabeled root");
        let relabeled_entry = EvidenceEntryBuilder::new(
            "trace-relabeled",
            "decision-relabeled",
            "policy-v1",
            epoch,
            DecisionType::SecurityAction,
        )
        .signed_by_identity(relabeled_root)
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "attempt legacy provenance downgrade".to_string(),
        })
        .build()
        .expect("byte-valid relabeled entry");
        assert!(
            matches!(
                ledger.emit(relabeled_entry),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("producer key provenance mismatch")
            ),
            "legacy registration must not erase pinned provenance"
        );

        let unrelated_key =
            SigningKey::from_bytes([0x68; 32]).expect("non-zero unrelated legacy key");
        ledger.authorize_producer("runtime-pinned", unrelated_key.verification_key());
        let unrelated_entry = EvidenceEntryBuilder::new(
            "trace-unrelated",
            "decision-unrelated",
            "policy-v1",
            epoch,
            DecisionType::SecurityAction,
        )
        .signed_by("runtime-pinned", unrelated_key)
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "attempt unrelated legacy root".to_string(),
        })
        .build()
        .expect("byte-valid unrelated entry");
        assert!(
            matches!(
                ledger.emit(unrelated_entry),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("unauthorized evidence producer/key")
            ),
            "legacy registration must not add another root to a pinned producer"
        );
    }

    #[test]
    fn bd_90u6o_predecessor_is_valid_only_before_successor_activation() {
        let root = EvidenceSigningIdentity::from_signing_key(
            "runtime-retirement",
            SigningKey::from_bytes([0x69; 32]).expect("non-zero root key"),
            SecurityEpoch::from_raw(2),
            1,
            None,
        )
        .expect("rotation root");
        let successor = EvidenceSigningIdentity::from_signing_key(
            "runtime-retirement",
            SigningKey::from_bytes([0x6A; 32]).expect("non-zero successor key"),
            SecurityEpoch::from_raw(10),
            2,
            Some(root.key_provenance().key_id.clone()),
        )
        .expect("rotation successor");

        // This test's identities are Runtime-class (rotation semantics under
        // test are the runtime trust chain). The test-only `new()` constructor
        // became lab-scoped in the schema-v2 authority split and rejects
        // runtime identities, so build an unpinned RUNTIME-surface ledger
        // directly (bd-vpxgj).
        let mut backdated_ledger = InMemoryLedger::empty_for_epoch(None, false);
        backdated_ledger
            .authorize_signing_identity(&root)
            .expect("backdated-test root registration");
        let already_accepted = EvidenceEntryBuilder::new(
            "trace-before-late-registration",
            "decision-before-late-registration",
            "policy-v1",
            SecurityEpoch::from_raw(11),
            DecisionType::SecurityAction,
        )
        .signed_by_identity(root.clone())
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "accepted before a backdated rotation attempt".to_string(),
        })
        .build()
        .expect("predecessor entry before rotation registration");
        backdated_ledger
            .emit(already_accepted)
            .expect("predecessor entry is initially valid");
        assert!(
            matches!(
                backdated_ledger.authorize_signing_identity(&successor),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains(
                        "activation epoch 10 must follow latest accepted predecessor evidence epoch 11"
                    )
            ),
            "a rotation must not retroactively invalidate accepted predecessor evidence"
        );

        let mut ledger = InMemoryLedger::empty_for_epoch(None, false);
        ledger
            .authorize_signing_identity(&root)
            .expect("root registration");
        ledger
            .authorize_signing_identity(&successor)
            .expect("successor registration");

        let before_activation = EvidenceEntryBuilder::new(
            "trace-before-rotation",
            "decision-before-rotation",
            "policy-v1",
            SecurityEpoch::from_raw(9),
            DecisionType::SecurityAction,
        )
        .signed_by_identity(root.clone())
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "historical predecessor evidence".to_string(),
        })
        .build()
        .expect("historical predecessor entry");
        ledger
            .emit(before_activation)
            .expect("predecessor remains valid before successor activation");

        for (epoch, suffix) in [(10, "at"), (11, "after")] {
            let retired_entry = EvidenceEntryBuilder::new(
                format!("trace-{suffix}-rotation"),
                format!("decision-{suffix}-rotation"),
                "policy-v1",
                SecurityEpoch::from_raw(epoch),
                DecisionType::SecurityAction,
            )
            .signed_by_identity(root.clone())
            .chosen(ChosenAction {
                action_name: "allow".to_string(),
                expected_loss_millionths: 0,
                rationale: "retired predecessor attempt".to_string(),
            })
            .build()
            .expect("byte-valid predecessor entry");
            assert!(
                matches!(
                    ledger.emit(retired_entry),
                    Err(LedgerError::SchemaValidationFailed { reason })
                        if reason.contains("retired at successor activation epoch 10")
                ),
                "predecessor must be rejected {suffix} successor activation"
            );
        }

        let successor_entry = EvidenceEntryBuilder::new(
            "trace-current-rotation",
            "decision-current-rotation",
            "policy-v1",
            SecurityEpoch::from_raw(10),
            DecisionType::SecurityAction,
        )
        .signed_by_identity(successor)
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "active successor evidence".to_string(),
        })
        .build()
        .expect("active successor entry");
        ledger
            .emit(successor_entry)
            .expect("successor is valid at its activation epoch");
    }

    #[test]
    fn bd_90u6o_independent_runtime_identities_do_not_reuse_keys() {
        let first = EvidenceSigningIdentity::generate_runtime_owned(
            "runtime-a",
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("first runtime identity");
        let second = EvidenceSigningIdentity::generate_runtime_owned(
            "runtime-b",
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("second runtime identity");
        assert_ne!(
            first.key_provenance().key_id,
            second.key_provenance().key_id
        );
    }

    #[test]
    fn ledger_rejects_mismatched_epoch() {
        let mut ledger = InMemoryLedger::for_epoch(SecurityEpoch::from_raw(6));
        let err = ledger.emit(sample_entry()).unwrap_err();
        assert!(
            matches!(err, LedgerError::SchemaValidationFailed { reason } if reason.contains("evidence epoch mismatch"))
        );
    }

    #[test]
    fn ledger_query_by_decision_type() {
        let mut ledger = InMemoryLedger::new();
        ledger.emit(sample_entry()).expect("emit");

        let entry2 = EvidenceEntryBuilder::new(
            "trace-002",
            "decision-002",
            "policy-v1",
            SecurityEpoch::from_raw(5),
            DecisionType::PolicyUpdate,
        )
        .chosen(ChosenAction {
            action_name: "rotate".to_string(),
            expected_loss_millionths: 0,
            rationale: "scheduled rotation".to_string(),
        })
        .build()
        .expect("build");
        ledger.emit(entry2).expect("emit");

        let security_entries = ledger.by_decision_type(DecisionType::SecurityAction);
        assert_eq!(security_entries.len(), 1);

        let policy_entries = ledger.by_decision_type(DecisionType::PolicyUpdate);
        assert_eq!(policy_entries.len(), 1);
    }

    #[test]
    fn ledger_query_by_epoch() {
        let mut ledger = InMemoryLedger::new();
        ledger.emit(sample_entry()).expect("emit");

        let entries_e5 = ledger.by_epoch(SecurityEpoch::from_raw(5));
        assert_eq!(entries_e5.len(), 1);

        let entries_e1 = ledger.by_epoch(SecurityEpoch::from_raw(1));
        assert!(entries_e1.is_empty());
    }

    // -- Error display --

    #[test]
    fn ledger_error_display() {
        assert_eq!(
            LedgerError::MissingChosenAction.to_string(),
            "chosen action is required"
        );
        assert_eq!(
            LedgerError::DuplicateEntryId {
                entry_id: "ev-123".to_string()
            }
            .to_string(),
            "duplicate entry id: ev-123"
        );
        let err = LedgerError::IncompatibleSchema {
            entry_version: SchemaVersion::new(3, 0, 0),
            reader_version: current_schema_version(),
        };
        assert_eq!(
            err.to_string(),
            "incompatible schema: entry 3.0.0, reader 2.0.0"
        );
    }

    // -- Serialization --

    #[test]
    fn evidence_entry_serialization_round_trip() {
        let entry = sample_entry();
        let json = serde_json::to_string(&entry).expect("serde serialization should succeed");
        let restored: EvidenceEntry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(entry, restored);
    }

    #[test]
    fn evidence_entry_deterministic_serialization() {
        let entry = sample_entry();
        let json1 = serde_json::to_string(&entry).expect("serde serialization should succeed");
        let json2 = serde_json::to_string(&entry).expect("serde serialization should succeed");
        assert_eq!(json1, json2);
    }

    #[test]
    fn all_error_variants_serialize() {
        let errors = vec![
            LedgerError::MissingChosenAction,
            LedgerError::SchemaValidationFailed {
                reason: "test".to_string(),
            },
            LedgerError::IncompatibleSchema {
                entry_version: SchemaVersion::new(2, 0, 0),
                reader_version: current_schema_version(),
            },
            LedgerError::DuplicateEntryId {
                entry_id: "ev-test".to_string(),
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serde serialization should succeed");
            let restored: LedgerError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, restored);
        }
    }

    #[test]
    fn candidate_action_serialization_round_trip() {
        let c = CandidateAction::filtered("sandbox", 100_000, "max-loss");
        let json = serde_json::to_string(&c).expect("serde serialization should succeed");
        let restored: CandidateAction =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(c, restored);
    }

    #[test]
    fn schema_version_serialization_round_trip() {
        let v = current_schema_version();
        let json = serde_json::to_string(&v).expect("serde serialization should succeed");
        let restored: SchemaVersion =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(v, restored);
    }

    // -- Enrichment: ordering --

    #[test]
    fn decision_type_ordering() {
        assert!(DecisionType::SecurityAction < DecisionType::PolicyUpdate);
        assert!(DecisionType::PolicyUpdate < DecisionType::EpochTransition);
        assert!(DecisionType::EpochTransition < DecisionType::Revocation);
        assert!(DecisionType::Revocation < DecisionType::ExtensionLifecycle);
        assert!(DecisionType::ExtensionLifecycle < DecisionType::CapabilityDecision);
        assert!(DecisionType::CapabilityDecision < DecisionType::ContractEvaluation);
        assert!(DecisionType::ContractEvaluation < DecisionType::RemoteAuthorization);
        assert!(DecisionType::RemoteAuthorization < DecisionType::GuestFailure);
        assert!(DecisionType::GuestFailure < DecisionType::ProgramRejected);
        assert!(DecisionType::ProgramRejected < DecisionType::ResourceLimit);
    }

    // -- Enrichment: error trait --

    #[test]
    fn ledger_error_is_std_error() {
        let errors: Vec<Box<dyn std::error::Error>> = vec![
            Box::new(LedgerError::MissingChosenAction),
            Box::new(LedgerError::SchemaValidationFailed {
                reason: "bad".to_string(),
            }),
            Box::new(LedgerError::DuplicateEntryId {
                entry_id: "e".to_string(),
            }),
        ];
        for e in &errors {
            assert!(!e.to_string().is_empty());
        }
    }

    // -- Enrichment: serde roundtrips --

    #[test]
    fn decision_type_serde_roundtrip() {
        for dt in [
            DecisionType::SecurityAction,
            DecisionType::PolicyUpdate,
            DecisionType::EpochTransition,
            DecisionType::Revocation,
            DecisionType::ExtensionLifecycle,
            DecisionType::CapabilityDecision,
            DecisionType::ContractEvaluation,
            DecisionType::RemoteAuthorization,
            DecisionType::GuestFailure,
            DecisionType::ProgramRejected,
            DecisionType::ResourceLimit,
        ] {
            let json = serde_json::to_string(&dt).expect("serde serialization should succeed");
            let restored: DecisionType =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(dt, restored);
        }
    }

    #[test]
    fn constraint_serde_roundtrip() {
        let c = Constraint {
            constraint_id: "c-1".to_string(),
            description: "rate limit".to_string(),
            active: true,
        };
        let json = serde_json::to_string(&c).expect("serde serialization should succeed");
        let restored: Constraint =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(c, restored);
    }

    #[test]
    fn witness_serde_roundtrip() {
        let w = Witness {
            witness_id: "w-1".to_string(),
            witness_type: "monotonicity".to_string(),
            value: "proof-hash".to_string(),
        };
        let json = serde_json::to_string(&w).expect("serde serialization should succeed");
        let restored: Witness = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(w, restored);
    }

    #[test]
    fn chosen_action_serde_roundtrip() {
        let ca = ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 100_000,
            rationale: "lowest loss".to_string(),
        };
        let json = serde_json::to_string(&ca).expect("serde serialization should succeed");
        let restored: ChosenAction =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ca, restored);
    }

    // -- Enrichment: default --

    #[test]
    fn in_memory_ledger_default_is_empty() {
        let ledger = InMemoryLedger::default();
        assert_eq!(ledger.len(), 0);
        assert!(ledger.is_empty());
    }

    // --- enrichment: builder edge cases ---

    #[test]
    fn builder_no_candidates_builds_ok() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "default".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert!(entry.candidates.is_empty());
        assert!(entry.constraints.is_empty());
        assert!(entry.witnesses.is_empty());
        assert!(entry.metadata.is_empty());
    }

    #[test]
    fn builder_timestamp_is_set() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::Revocation,
        )
        .timestamp_ns(42_000_000)
        .chosen(ChosenAction {
            action_name: "revoke".to_string(),
            expected_loss_millionths: 10_000,
            rationale: "expired".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.timestamp_ns, 42_000_000);
    }

    #[test]
    fn entry_id_format() {
        let entry = sample_entry();
        assert!(entry.entry_id.starts_with("ev-"));
        assert_eq!(entry.entry_id.len(), 3 + 32);
    }

    #[test]
    fn evidence_hash_is_sha256_hex() {
        let entry = sample_entry();
        // SHA-256 produces 64 hex characters.
        assert_eq!(entry.evidence_hash.len(), 64);
        assert!(entry.evidence_hash.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn schema_version_ext_accessors() {
        let v = SchemaVersion::new(3, 7, 0);
        assert_eq!(v.major_val(), 3);
        assert_eq!(v.minor_val(), 7);
    }

    #[test]
    fn ledger_entries_accessor() {
        let mut ledger = InMemoryLedger::new();
        ledger
            .emit(sample_entry())
            .expect("serde serialization should succeed");
        assert_eq!(ledger.entries().len(), 1);
        assert_eq!(ledger.entries()[0].trace_id, "trace-001");
    }

    #[test]
    fn decision_types_have_distinct_names() {
        let types = [
            DecisionType::SecurityAction,
            DecisionType::PolicyUpdate,
            DecisionType::EpochTransition,
            DecisionType::Revocation,
            DecisionType::ExtensionLifecycle,
            DecisionType::CapabilityDecision,
            DecisionType::ContractEvaluation,
            DecisionType::RemoteAuthorization,
            DecisionType::GuestFailure,
            DecisionType::ProgramRejected,
            DecisionType::ResourceLimit,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for dt in &types {
            let s = dt.to_string();
            assert!(!s.is_empty());
            seen.insert(s);
        }
        assert_eq!(seen.len(), types.len());
    }

    #[test]
    fn different_decision_types_produce_different_hashes() {
        let e1 = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        let e2 = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::PolicyUpdate,
        )
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        assert_ne!(e1.evidence_hash, e2.evidence_hash);
        assert_ne!(e1.entry_id, e2.entry_id);
    }

    // -- Enrichment batch 2: additional coverage --

    #[test]
    fn candidate_negative_expected_loss_round_trips() {
        let c = CandidateAction::new("action", -999_999);
        assert_eq!(c.expected_loss_millionths, -999_999);
        let json = serde_json::to_string(&c).expect("serde serialization should succeed");
        let restored: CandidateAction =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(c, restored);
    }

    #[test]
    fn ledger_error_schema_validation_display() {
        let err = LedgerError::SchemaValidationFailed {
            reason: "missing field xyz".to_string(),
        };
        let display = err.to_string();
        assert!(display.contains("schema validation failed"));
        assert!(display.contains("missing field xyz"));
    }

    #[test]
    fn ledger_error_display_uniqueness() {
        let errors = [
            LedgerError::MissingChosenAction,
            LedgerError::SchemaValidationFailed {
                reason: "bad".to_string(),
            },
            LedgerError::IncompatibleSchema {
                entry_version: SchemaVersion::new(2, 0, 0),
                reader_version: current_schema_version(),
            },
            LedgerError::DuplicateEntryId {
                entry_id: "ev-x".to_string(),
            },
        ];
        let mut displays = std::collections::BTreeSet::new();
        for e in &errors {
            displays.insert(e.to_string());
        }
        assert_eq!(
            displays.len(),
            4,
            "all 4 error variants have distinct display"
        );
    }

    #[test]
    fn deterministic_hash_empty_input() {
        let h1 = deterministic_hash("");
        let h2 = deterministic_hash("");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256
    }

    #[test]
    fn builder_multiple_metadata_keys_sorted() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .meta("z_key", "zval")
        .meta("a_key", "aval")
        .meta("m_key", "mval")
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        // BTreeMap keys should be in sorted order
        let keys: Vec<&String> = entry.metadata.keys().collect();
        assert_eq!(keys, vec!["a_key", "m_key", "z_key"]);
    }

    #[test]
    fn builder_multiple_witnesses_preserved_in_order() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .witness(Witness {
            witness_id: "w-2".to_string(),
            witness_type: "b".to_string(),
            value: "v2".to_string(),
        })
        .witness(Witness {
            witness_id: "w-1".to_string(),
            witness_type: "a".to_string(),
            value: "v1".to_string(),
        })
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.witnesses.len(), 2);
        // Builder sorts witnesses by witness_id for determinism.
        assert_eq!(entry.witnesses[0].witness_id, "w-1");
        assert_eq!(entry.witnesses[1].witness_id, "w-2");
    }

    #[test]
    fn ledger_multiple_epochs_filter() {
        let mut ledger = InMemoryLedger::new();
        for epoch_raw in [1u64, 2, 3] {
            let entry = EvidenceEntryBuilder::new(
                format!("t-{epoch_raw}"),
                format!("d-{epoch_raw}"),
                "p",
                SecurityEpoch::from_raw(epoch_raw),
                DecisionType::SecurityAction,
            )
            .chosen(ChosenAction {
                action_name: "allow".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed");
            ledger
                .emit(entry)
                .expect("serde serialization should succeed");
        }
        assert_eq!(ledger.len(), 3);
        assert_eq!(ledger.by_epoch(SecurityEpoch::from_raw(2)).len(), 1);
        assert_eq!(ledger.by_epoch(SecurityEpoch::from_raw(99)).len(), 0);
    }

    #[test]
    fn ledger_multiple_decision_types_filter() {
        let mut ledger = InMemoryLedger::new();
        for (i, dt) in [
            DecisionType::SecurityAction,
            DecisionType::PolicyUpdate,
            DecisionType::PolicyUpdate,
            DecisionType::EpochTransition,
        ]
        .iter()
        .enumerate()
        {
            let entry = EvidenceEntryBuilder::new(
                format!("t-{i}"),
                format!("d-{i}"),
                "p",
                SecurityEpoch::from_raw(1),
                *dt,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed");
            ledger
                .emit(entry)
                .expect("serde serialization should succeed");
        }
        assert_eq!(ledger.by_decision_type(DecisionType::PolicyUpdate).len(), 2);
        assert_eq!(
            ledger.by_decision_type(DecisionType::EpochTransition).len(),
            1
        );
        assert_eq!(ledger.by_decision_type(DecisionType::Revocation).len(), 0);
    }

    #[test]
    fn schema_version_compatibility_same_major_higher_minor() {
        let v1_5 = SchemaVersion::new(1, 5, 0);
        let v1_3 = SchemaVersion::new(1, 3, 0);
        // v1.3 is compatible with reader v1.5
        assert!(v1_3.is_compatible_with(&v1_5));
        // v1.5 is NOT compatible with reader v1.3
        assert!(!v1_5.is_compatible_with(&v1_3));
    }

    // -- Enrichment batch 3: hash sensitivity and edge cases --

    #[test]
    fn hash_sensitive_to_trace_id_change() {
        let base = |trace: &str| {
            EvidenceEntryBuilder::new(
                trace,
                "d",
                "p",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed")
        };
        let e1 = base("trace-A");
        let e2 = base("trace-B");
        assert_ne!(e1.evidence_hash, e2.evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_policy_id_change() {
        let base = |policy: &str| {
            EvidenceEntryBuilder::new(
                "t",
                "d",
                policy,
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed")
        };
        assert_ne!(
            base("policy-v1").evidence_hash,
            base("policy-v2").evidence_hash
        );
    }

    #[test]
    fn hash_sensitive_to_epoch_change() {
        let base = |epoch: u64| {
            EvidenceEntryBuilder::new(
                "t",
                "d",
                "p",
                SecurityEpoch::from_raw(epoch),
                DecisionType::SecurityAction,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed")
        };
        assert_ne!(base(1).evidence_hash, base(2).evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_timestamp_change() {
        let base = |ts: u64| {
            EvidenceEntryBuilder::new(
                "t",
                "d",
                "p",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            )
            .timestamp_ns(ts)
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed")
        };
        assert_ne!(base(1000).evidence_hash, base(2000).evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_metadata_change() {
        let base = |val: &str| {
            EvidenceEntryBuilder::new(
                "t",
                "d",
                "p",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            )
            .meta("key", val)
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed")
        };
        assert_ne!(base("alpha").evidence_hash, base("beta").evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_candidate_addition() {
        let without = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        let with = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .candidate(CandidateAction::new("extra", 50_000))
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        assert_ne!(without.evidence_hash, with.evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_witness_addition() {
        let without = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        let with = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .witness(Witness {
            witness_id: "w".to_string(),
            witness_type: "t".to_string(),
            value: "v".to_string(),
        })
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        assert_ne!(without.evidence_hash, with.evidence_hash);
    }

    #[test]
    fn hash_sensitive_to_constraint_addition() {
        let without = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        let with = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .constraint(Constraint {
            constraint_id: "c".to_string(),
            description: "d".to_string(),
            active: true,
        })
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");

        assert_ne!(without.evidence_hash, with.evidence_hash);
    }

    #[test]
    fn genesis_epoch_entry_builds_ok() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::GENESIS,
            DecisionType::EpochTransition,
        )
        .chosen(ChosenAction {
            action_name: "transition".to_string(),
            expected_loss_millionths: 0,
            rationale: "genesis".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.epoch_id, SecurityEpoch::GENESIS);
    }

    #[test]
    fn entry_clone_preserves_all_fields() {
        let entry = sample_entry();
        let cloned = entry.clone();
        assert_eq!(entry, cloned);
        assert_eq!(entry.entry_id, cloned.entry_id);
        assert_eq!(entry.evidence_hash, cloned.evidence_hash);
        assert_eq!(entry.metadata, cloned.metadata);
    }

    #[test]
    fn candidate_zero_expected_loss() {
        let c = CandidateAction::new("noop", 0);
        assert_eq!(c.expected_loss_millionths, 0);
        assert_eq!(c.action_name, "noop");
    }

    #[test]
    fn candidate_max_expected_loss() {
        let c = CandidateAction::new("extreme", i64::MAX);
        assert_eq!(c.expected_loss_millionths, i64::MAX);
    }

    #[test]
    fn witness_empty_value_round_trips() {
        let w = Witness {
            witness_id: "w-empty".to_string(),
            witness_type: "void".to_string(),
            value: String::new(),
        };
        let json = serde_json::to_string(&w).expect("serde serialization should succeed");
        let restored: Witness = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(w, restored);
        assert!(restored.value.is_empty());
    }

    #[test]
    fn constraint_inactive_round_trips() {
        let c = Constraint {
            constraint_id: "c-inactive".to_string(),
            description: "disabled rule".to_string(),
            active: false,
        };
        let json = serde_json::to_string(&c).expect("serde serialization should succeed");
        let restored: Constraint =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(c, restored);
        assert!(!restored.active);
    }

    #[test]
    fn multiple_filtered_candidates_different_reasons() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .candidate(CandidateAction::filtered("a", 100, "reason-1"))
        .candidate(CandidateAction::filtered("b", 200, "reason-2"))
        .candidate(CandidateAction::filtered("c", 300, "reason-3"))
        .chosen(ChosenAction {
            action_name: "d".to_string(),
            expected_loss_millionths: 0,
            rationale: "only option".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.candidates.len(), 3);
        assert!(entry.candidates.iter().all(|c| c.filtered));
        let reasons: Vec<_> = entry
            .candidates
            .iter()
            .map(|c| {
                c.filter_reason
                    .as_deref()
                    .expect("serde serialization should succeed")
            })
            .collect();
        assert_eq!(reasons, vec!["reason-1", "reason-2", "reason-3"]);
    }

    #[test]
    fn ledger_insertion_order_preserved() {
        let mut ledger = InMemoryLedger::new();
        let traces = ["trace-z", "trace-a", "trace-m"];
        for (i, trace) in traces.iter().enumerate() {
            let entry = EvidenceEntryBuilder::new(
                *trace,
                format!("d-{i}"),
                "p",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed");
            ledger
                .emit(entry)
                .expect("serde serialization should succeed");
        }
        let stored_traces: Vec<&str> = ledger
            .entries()
            .iter()
            .map(|e| e.trace_id.as_str())
            .collect();
        assert_eq!(stored_traces, vec!["trace-z", "trace-a", "trace-m"]);
    }

    #[test]
    fn ledger_by_epoch_returns_correct_references() {
        let mut ledger = InMemoryLedger::new();
        let entry = EvidenceEntryBuilder::new(
            "t-ref",
            "d-ref",
            "p",
            SecurityEpoch::from_raw(42),
            DecisionType::Revocation,
        )
        .chosen(ChosenAction {
            action_name: "revoke".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        let expected_id = entry.entry_id.clone();
        ledger
            .emit(entry)
            .expect("serde serialization should succeed");

        let results = ledger.by_epoch(SecurityEpoch::from_raw(42));
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].entry_id, expected_id);
        assert_eq!(results[0].trace_id, "t-ref");
    }

    #[test]
    fn empty_string_fields_produce_valid_entry() {
        let entry = EvidenceEntryBuilder::new(
            "",
            "",
            "",
            SecurityEpoch::from_raw(0),
            DecisionType::SecurityAction,
        )
        .chosen(ChosenAction {
            action_name: String::new(),
            expected_loss_millionths: 0,
            rationale: String::new(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert!(entry.entry_id.starts_with("ev-"));
        assert!(!entry.evidence_hash.is_empty());
    }

    #[test]
    fn large_metadata_map_deterministic() {
        let build = || {
            let mut builder = EvidenceEntryBuilder::new(
                "t",
                "d",
                "p",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
            );
            for i in 0..50 {
                builder = builder.meta(format!("key-{i:03}"), format!("val-{i}"));
            }
            builder
                .chosen(ChosenAction {
                    action_name: "a".to_string(),
                    expected_loss_millionths: 0,
                    rationale: "r".to_string(),
                })
                .build()
                .expect("serde serialization should succeed")
        };
        let e1 = build();
        let e2 = build();
        assert_eq!(e1.evidence_hash, e2.evidence_hash);
        assert_eq!(e1.metadata.len(), 50);
    }

    #[test]
    fn decision_type_copy_semantics() {
        let dt = DecisionType::SecurityAction;
        let dt2 = dt;
        assert_eq!(dt, dt2);
    }

    #[test]
    fn decision_type_hash_consistency() {
        use std::collections::BTreeSet;
        let mut set = BTreeSet::new();
        set.insert(DecisionType::SecurityAction);
        set.insert(DecisionType::SecurityAction);
        assert_eq!(set.len(), 1);
        set.insert(DecisionType::PolicyUpdate);
        assert_eq!(set.len(), 2);
    }

    #[test]
    fn ledger_many_entries_no_collisions() {
        let mut ledger = InMemoryLedger::new();
        for i in 0..100 {
            let entry = EvidenceEntryBuilder::new(
                format!("t-{i}"),
                format!("d-{i}"),
                "p",
                SecurityEpoch::from_raw(i),
                DecisionType::SecurityAction,
            )
            .timestamp_ns(i)
            .chosen(ChosenAction {
                action_name: format!("action-{i}"),
                expected_loss_millionths: i as i64,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed");
            ledger
                .emit(entry)
                .expect("serde serialization should succeed");
        }
        assert_eq!(ledger.len(), 100);
    }

    #[test]
    fn entry_json_contains_all_top_level_fields() {
        let entry = sample_entry();
        let json = serde_json::to_string(&entry).expect("serde serialization should succeed");
        for field in [
            "schema_version",
            "entry_id",
            "trace_id",
            "decision_id",
            "policy_id",
            "epoch_id",
            "timestamp_ns",
            "decision_type",
            "candidates",
            "constraints",
            "chosen_action",
            "witnesses",
            "evidence_hash",
            "metadata",
        ] {
            assert!(json.contains(field), "JSON missing field: {field}");
        }
    }

    #[test]
    fn chosen_action_negative_loss() {
        let ca = ChosenAction {
            action_name: "reward".to_string(),
            expected_loss_millionths: -500_000,
            rationale: "net gain".to_string(),
        };
        let json = serde_json::to_string(&ca).expect("serde serialization should succeed");
        let restored: ChosenAction =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ca, restored);
        assert_eq!(restored.expected_loss_millionths, -500_000);
    }

    #[test]
    fn schema_version_patch_ignored_in_compatibility() {
        let v1_0_0 = SchemaVersion::new(1, 0, 0);
        let v1_0_5 = SchemaVersion::new(1, 0, 5);
        // Compatibility only checks major and minor, patch is irrelevant
        assert!(v1_0_0.is_compatible_with(&v1_0_5));
        assert!(v1_0_5.is_compatible_with(&v1_0_0));
    }

    #[test]
    fn builder_overwrites_metadata_key() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .meta("key", "first")
        .meta("key", "second")
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.metadata.len(), 1);
        assert_eq!(entry.metadata["key"], "second");
    }

    #[test]
    fn all_decision_types_produce_valid_entries() {
        let types = [
            DecisionType::SecurityAction,
            DecisionType::PolicyUpdate,
            DecisionType::EpochTransition,
            DecisionType::Revocation,
            DecisionType::ExtensionLifecycle,
            DecisionType::CapabilityDecision,
            DecisionType::ContractEvaluation,
            DecisionType::RemoteAuthorization,
            DecisionType::GuestFailure,
            DecisionType::ProgramRejected,
            DecisionType::ResourceLimit,
        ];
        for (i, dt) in types.iter().enumerate() {
            let entry = EvidenceEntryBuilder::new(
                format!("t-{i}"),
                format!("d-{i}"),
                "p",
                SecurityEpoch::from_raw(1),
                *dt,
            )
            .chosen(ChosenAction {
                action_name: "a".to_string(),
                expected_loss_millionths: 0,
                rationale: "r".to_string(),
            })
            .build()
            .expect("serde serialization should succeed");
            assert!(entry.entry_id.starts_with("ev-"));
            assert_eq!(entry.decision_type, *dt);
        }
    }

    #[test]
    fn ledger_duplicate_error_contains_entry_id() {
        let mut ledger = InMemoryLedger::new();
        let entry = sample_entry();
        let entry_id = entry.entry_id.clone();
        ledger
            .emit(entry.clone())
            .expect("serde serialization should succeed");

        let err = ledger.emit(entry).unwrap_err();
        match err {
            LedgerError::DuplicateEntryId { entry_id: eid } => {
                assert_eq!(eid, entry_id);
            }
            other => panic!("expected DuplicateEntryId, got: {other:?}"),
        }
    }

    #[test]
    fn deterministic_hash_long_input() {
        let long_input: String = "x".repeat(10_000);
        let h1 = deterministic_hash(&long_input);
        let h2 = deterministic_hash(&long_input);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64); // SHA-256
    }

    #[test]
    fn deterministic_hash_single_byte_difference() {
        let h1 = deterministic_hash("abc");
        let h2 = deterministic_hash("abd");
        assert_ne!(h1, h2);
    }

    #[test]
    fn mixed_active_inactive_constraints() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .constraint(Constraint {
            constraint_id: "c-active".to_string(),
            description: "blocks action".to_string(),
            active: true,
        })
        .constraint(Constraint {
            constraint_id: "c-passive".to_string(),
            description: "monitored only".to_string(),
            active: false,
        })
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 0,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        assert_eq!(entry.constraints.len(), 2);
        assert!(entry.constraints[0].active);
        assert!(!entry.constraints[1].active);
    }

    #[test]
    fn candidate_order_preserved_in_entry() {
        let entry = EvidenceEntryBuilder::new(
            "t",
            "d",
            "p",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
        )
        .candidate(CandidateAction::new("c", 300))
        .candidate(CandidateAction::new("a", 100))
        .candidate(CandidateAction::new("b", 200))
        .chosen(ChosenAction {
            action_name: "a".to_string(),
            expected_loss_millionths: 100,
            rationale: "r".to_string(),
        })
        .build()
        .expect("serde serialization should succeed");
        let names: Vec<&str> = entry
            .candidates
            .iter()
            .map(|c| c.action_name.as_str())
            .collect();
        // Builder sorts candidates by action_name for determinism.
        assert_eq!(names, vec!["a", "b", "c"]);
    }

    #[test]
    fn ledger_by_decision_type_empty_result() {
        let ledger = InMemoryLedger::new();
        assert!(
            ledger
                .by_decision_type(DecisionType::SecurityAction)
                .is_empty()
        );
    }

    #[test]
    fn ledger_by_epoch_empty_result() {
        let ledger = InMemoryLedger::new();
        assert!(ledger.by_epoch(SecurityEpoch::from_raw(1)).is_empty());
    }

    #[test]
    fn stitching_bundle_links_boundaries_decision_and_artifacts() {
        let entry = sample_entry();
        let boundaries = sample_boundary_records();
        let artifacts = vec![
            ArtifactRecord::new(
                "release-gate",
                "release_gate_report",
                "artifacts/release-gate.json",
                "hash-release-gate",
            ),
            ArtifactRecord::new(
                "support-export",
                "support_bundle",
                "artifacts/support-export.json",
                "hash-support-export",
            )
            .supporting_boundary(boundaries[0].correlation_key.clone()),
        ];
        let annotations = DecisionSemanticsAnnotations {
            confidence_tier: Some("high".to_string()),
            fallback_reason: Some("safe_mode_guard".to_string()),
            regret_summary: Some("bounded_regret<=1000".to_string()),
            scope_limits: vec!["extension_id=ext-abc".to_string()],
            assumptions: BTreeMap::from([("policy_snapshot".to_string(), "signed".to_string())]),
            linked_boundary_correlation_keys: boundaries
                .iter()
                .map(|boundary| boundary.correlation_key.clone())
                .collect(),
        };

        let bundle =
            EvidenceLedgerStitchingBundle::stitch(&entry, &boundaries, &artifacts, annotations)
                .expect("stitching bundle");

        assert_eq!(bundle.evidence_ledger_graph.nodes.len(), 5);
        assert_eq!(
            bundle
                .evidence_ledger_graph
                .edges
                .iter()
                .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::BoundaryInformsDecision)
                .count(),
            2
        );
        assert_eq!(
            bundle
                .evidence_ledger_graph
                .edges
                .iter()
                .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::DecisionProducesArtifact)
                .count(),
            2
        );
        assert_eq!(
            bundle
                .evidence_ledger_graph
                .edges
                .iter()
                .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::BoundarySupportsArtifact)
                .count(),
            3
        );
        assert_eq!(bundle.decision_semantics_log.len(), 1);
        assert_eq!(
            bundle.decision_semantics_log[0].confidence_tier.as_deref(),
            Some("high")
        );
        assert_eq!(
            bundle.decision_semantics_log[0]
                .boundary_correlation_keys
                .len(),
            2
        );
        let query = bundle
            .evidence_query_surface_snapshot
            .by_decision("decision-001")
            .expect("decision query record");
        assert_eq!(query.artifact_ids, vec!["release-gate", "support-export"]);
        assert_eq!(query.boundary_correlation_keys.len(), 2);
        assert_eq!(query.fallback_reason.as_deref(), Some("safe_mode_guard"));
    }

    #[test]
    fn stitching_bundle_is_deterministic_for_same_inputs() {
        let entry = sample_entry();
        let boundaries = sample_boundary_records();
        let artifacts = vec![ArtifactRecord::new(
            "benchmark-proof",
            "benchmark_manifest",
            "artifacts/benchmark-proof.json",
            "hash-benchmark-proof",
        )];
        let annotations = DecisionSemanticsAnnotations {
            confidence_tier: Some("medium".to_string()),
            ..DecisionSemanticsAnnotations::default()
        };

        let left = EvidenceLedgerStitchingBundle::stitch(
            &entry,
            &boundaries,
            &artifacts,
            annotations.clone(),
        )
        .expect("left bundle");
        let right =
            EvidenceLedgerStitchingBundle::stitch(&entry, &boundaries, &artifacts, annotations)
                .expect("right bundle");

        assert_eq!(left, right);
    }

    #[test]
    fn stitching_bundle_rejects_missing_boundary_link() {
        let entry = sample_entry();
        let boundaries = sample_boundary_records();
        let err = EvidenceLedgerStitchingBundle::stitch(
            &entry,
            &boundaries,
            &[],
            DecisionSemanticsAnnotations {
                linked_boundary_correlation_keys: vec!["bcorr_missing".to_string()],
                ..DecisionSemanticsAnnotations::default()
            },
        )
        .unwrap_err();

        assert_eq!(
            err,
            LedgerError::SchemaValidationFailed {
                reason:
                    "decision semantics references missing boundary correlation key: bcorr_missing"
                        .to_string(),
            }
        );
    }

    #[test]
    fn stitching_bundle_rejects_boundary_from_other_decision() {
        let entry = sample_entry();
        let mut session = BoundaryCaptureSession::default_v1();
        let mismatched_context = BoundaryContext::new(
            "trace-other",
            "decision-other",
            "policy-v1",
            "orchestrator",
            10,
        );
        let mismatched = session
            .capture_clock_read(&mismatched_context, "mono", "monotonic", 99, None)
            .expect("capture clock read");

        let err = EvidenceLedgerStitchingBundle::stitch(
            &entry,
            &[mismatched],
            &[],
            DecisionSemanticsAnnotations::default(),
        )
        .unwrap_err();

        assert!(matches!(
            err,
            LedgerError::SchemaValidationFailed { reason }
            if reason.contains("does not match decision identity")
        ));
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time before epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "franken-engine-evidence-ledger-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        path
    }

    #[test]
    fn emit_default_stitching_bundle_writes_required_artifacts() {
        let artifact_dir = temp_dir("bundle");
        let mut context = StitchingArtifactContext::new(&artifact_dir);
        context.run_id = "run-rgc-811b-test".to_string();
        context.trace_id = "trace-rgc-811b-test".to_string();
        context.decision_id = "decision-rgc-811b-test".to_string();
        context.policy_id = "policy-rgc-811b-test".to_string();
        context.generated_at_utc = "2026-03-07T00:00:00Z".to_string();
        context.source_commit = "deadbeef".to_string();
        context.toolchain = "nightly".to_string();
        context.command_invocation = format!(
            "cargo run -p frankenengine-engine --bin franken_evidence_ledger_stitching -- --artifact-dir {}",
            artifact_dir.display()
        );

        let bundle = emit_default_stitching_bundle(&context).expect("bundle should write");

        for artifact in required_artifact_names() {
            assert!(
                artifact_dir.join(&artifact).exists(),
                "expected artifact `{artifact}` to exist",
            );
        }

        let run_manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(artifact_dir.join("run_manifest.json")).expect("read run manifest"),
        )
        .expect("parse run manifest");
        assert_eq!(
            run_manifest["schema_version"].as_str(),
            Some(EVIDENCE_LEDGER_STITCHING_RUN_MANIFEST_SCHEMA_VERSION)
        );
        assert_eq!(bundle.bundle.artifact_lineage_index.len(), 3);
        assert_eq!(
            bundle.bundle.evidence_query_surface_snapshot.decisions[0]
                .artifact_ids
                .len(),
            3
        );

        let _ = std::fs::remove_dir_all(&artifact_dir);
    }

    #[test]
    fn docs_contract_fixture_matches_checked_in_json() {
        let expected = build_docs_contract_fixture();
        let docs_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/rgc_evidence_ledger_stitching_v1.json");
        let actual: DocsContractFixture =
            serde_json::from_slice(&std::fs::read(&docs_path).expect("read docs fixture"))
                .expect("fixture should parse");

        assert_eq!(actual.schema_version, DOCS_CONTRACT_SCHEMA_VERSION);
        assert_eq!(actual, expected);
    }

    // PERF-H1.3 tests for an explicitly owned, prepared runtime authority.

    fn perf_runtime_authority() -> RuntimeEvidenceAuthority {
        RuntimeEvidenceAuthority::from_signing_key(
            "perf-h1-runtime",
            SigningKey::from_bytes([0x61; 32]).expect("non-zero perf key"),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("perf runtime authority")
    }

    #[test]
    fn runtime_ledger_derivation_preserves_orchestrator_v2_commitment() {
        // Independently encode the pre-refactor v2 tuple for the existing
        // public perf-key fixture, then SHA-256 it. This compatibility vector
        // pins the domain, field order, epoch representation, and public-key
        // wire shape instead of obtaining the expectation from this helper.
        let identity = perf_runtime_authority().verification_identity();
        assert_eq!(
            derive_runtime_evidence_ledger_id(
                "policy-v2",
                SecurityEpoch::from_raw(7),
                "frankenctl-run",
                &identity,
                "instance-v2",
            )
            .expect("v2 ledger identity"),
            "evidence-ledger-ef2767c5fb0784232352f63030c4854a185eebd43fe4b3fd8f7cb5972651fda6"
        );
        assert!(
            derive_runtime_evidence_ledger_id(
                "policy-v2",
                SecurityEpoch::from_raw(7),
                "frankenctl-run",
                &identity,
                "  ",
            )
            .is_err()
        );
    }

    #[test]
    fn configured_runtime_authorities_reopen_one_independently_trusted_identity() {
        let original = perf_runtime_authority();
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(1),
            [original.verification_identity()],
        )
        .expect("public registry");
        let first = RuntimeEvidenceAuthority::from_trusted_snapshot(
            original.producer_id(),
            original.0.signing_key.clone(),
            &snapshot,
        )
        .expect("first process authority");
        let second = RuntimeEvidenceAuthority::from_trusted_snapshot(
            original.producer_id(),
            original.0.signing_key.clone(),
            &snapshot,
        )
        .expect("second process authority");
        assert_eq!(
            first.verification_identity(),
            second.verification_identity()
        );
        let registry = snapshot.to_runtime_registry().expect("trusted registry");
        for (authority, payload) in [
            (&first, b"first execution".as_slice()),
            (&second, b"second execution".as_slice()),
        ] {
            let envelope = authority
                .sign_detached(payload, snapshot.current_epoch)
                .expect("sign");
            registry
                .verify_detached(&envelope, payload, snapshot.current_epoch)
                .expect("verify against stable trust");
        }
    }

    #[test]
    fn configured_runtime_identity_rejects_wrong_key_producer_and_invalid_snapshot() {
        let original = perf_runtime_authority();
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(1),
            [original.verification_identity()],
        )
        .expect("public registry");
        assert!(
            RuntimeEvidenceAuthority::from_trusted_snapshot(
                "other-producer",
                original.0.signing_key.clone(),
                &snapshot,
            )
            .is_err()
        );
        assert!(
            RuntimeEvidenceAuthority::from_trusted_snapshot(
                original.producer_id(),
                SigningKey::from_bytes([0x62; 32]).expect("different key"),
                &snapshot,
            )
            .is_err()
        );
        let mut invalid = snapshot.clone();
        invalid.producer_lineage_tips.clear();
        assert!(
            RuntimeEvidenceAuthority::from_trusted_snapshot(
                original.producer_id(),
                original.0.signing_key.clone(),
                &invalid,
            )
            .is_err()
        );
        let mut future = snapshot;
        future.current_epoch = SecurityEpoch::from_raw(0);
        let error = RuntimeEvidenceAuthority::from_trusted_snapshot(
            original.producer_id(),
            original.0.signing_key.clone(),
            &future,
        )
        .expect_err("key is not active at the supplied epoch");
        assert!(error.to_string().contains("after signed epoch"));
    }

    #[test]
    fn configured_runtime_identity_uses_the_current_complete_rotation_lineage() {
        let original = perf_runtime_authority();
        let successor = RuntimeEvidenceAuthority::from_signing_key(
            original.producer_id(),
            SigningKey::from_bytes([0x62; 32]).expect("successor key"),
            SecurityEpoch::from_raw(2),
            2,
            Some(original.key_provenance().key_id.clone()),
        )
        .expect("successor");
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(2),
            [
                original.verification_identity(),
                successor.verification_identity(),
            ],
        )
        .expect("complete rotation");
        let error = RuntimeEvidenceAuthority::from_trusted_snapshot(
            original.producer_id(),
            original.0.signing_key.clone(),
            &snapshot,
        )
        .expect_err("retired predecessor cannot sign new runs");
        assert!(
            error
                .to_string()
                .contains("retired at successor activation")
        );
        let reopened = RuntimeEvidenceAuthority::from_trusted_snapshot(
            successor.producer_id(),
            successor.0.signing_key.clone(),
            &snapshot,
        )
        .expect("active successor");
        assert_eq!(
            reopened.verification_identity(),
            successor.verification_identity()
        );
        assert_eq!(reopened.key_provenance().rotation_sequence, 2);
    }

    #[test]
    fn runtime_authority_clone_preserves_signing_key() {
        let authority = perf_runtime_authority();
        let cloned = authority.clone();
        let a = &authority.0.signing_key;
        let b = &cloned.0.signing_key;
        assert_eq!(
            a.as_bytes(),
            b.as_bytes(),
            "cloning one explicit runtime authority must retain its signing identity"
        );
    }

    #[test]
    fn cached_runtime_key_matches_explicit_expansion() {
        let authority = perf_runtime_authority();
        let cached = &authority.0.signing_key;
        let eager =
            SigningKey::from_bytes(*cached.as_bytes()).expect("runtime key bytes are non-zero");
        assert_eq!(
            cached.as_bytes(),
            eager.as_bytes(),
            "cached runtime key must survive explicit expansion"
        );
        assert_eq!(
            cached.verification_key().as_bytes(),
            eager.verification_key().as_bytes(),
            "derived VerifyingKey must also match"
        );
    }

    #[test]
    fn signature_byte_equal_with_cached_runtime_key() {
        let payload = b"frankenengine-h1-perf-pass-fixed-payload";
        let authority = perf_runtime_authority();
        let identity = authority.signing_identity();
        let cached_sig = identity.sign_preimage(payload);
        let eager_sig = sign_preimage(&identity.signing_key, payload).expect("sign must succeed");
        assert_eq!(
            cached_sig.to_bytes(),
            eager_sig.to_bytes(),
            "signatures must be byte-equal; Ed25519 is deterministic given same key and payload"
        );
    }

    #[test]
    fn prepared_runtime_authority_safe_under_concurrent_clones() {
        use std::sync::{Arc, Barrier};
        use std::thread;
        const N: usize = 32;
        let barrier = Arc::new(Barrier::new(N));
        let authority = perf_runtime_authority();
        let mut handles = Vec::with_capacity(N);
        for _ in 0..N {
            let b = barrier.clone();
            let thread_authority = authority.clone();
            handles.push(thread::spawn(move || {
                b.wait();
                *thread_authority.0.signing_key.as_bytes()
            }));
        }
        let mut bytes_set = std::collections::BTreeSet::new();
        for h in handles {
            bytes_set.insert(h.join().expect("thread must not panic"));
        }
        assert_eq!(
            bytes_set.len(),
            1,
            "all threads must observe the same SigningKey bytes"
        );
    }

    #[test]
    fn evidence_entry_uses_registered_runtime_provenance() {
        let authority = perf_runtime_authority();
        let entry = EvidenceEntryBuilder::new_with_runtime_authority(
            "trace-h1",
            "decision-h1",
            "policy-h1",
            SecurityEpoch::from_raw(1),
            DecisionType::ContractEvaluation,
            &authority,
        )
        .timestamp_ns(1_700_000_000_000_000_001)
        .candidate(CandidateAction::new("do-nothing", 0))
        .chosen(ChosenAction {
            action_name: "do-nothing".into(),
            expected_loss_millionths: 0,
            rationale: "h1 fixed entry".into(),
        })
        .build()
        .expect("entry must build");

        let envelope = entry.signed_envelope();
        assert_eq!(envelope.producer_id, authority.producer_id());
        assert_eq!(&envelope.key_provenance, authority.key_provenance());
        assert_eq!(envelope.signed_epoch, entry.epoch_id);

        let mut ledger =
            InMemoryLedger::for_runtime_authority(entry.epoch_id, &authority).expect("ledger");
        ledger.emit(entry).expect("runtime entry must verify");
    }

    #[test]
    fn bd_90u6o_detached_signature_binds_public_provenance() {
        let identity = EvidenceSigningIdentity::from_signing_key(
            "runtime-detached",
            SigningKey::from_bytes([0x31; 32]).expect("non-zero key"),
            SecurityEpoch::from_raw(4),
            2,
            Some("ed25519:predecessor".to_string()),
        )
        .expect("identity");
        let payload = b"detached evidence payload";
        let envelope = identity
            .sign_detached(payload, SecurityEpoch::from_raw(5))
            .expect("signature");
        let trusted_identity = identity.verification_identity();
        envelope
            .verify_detached(payload, &trusted_identity)
            .expect("valid signature");

        let mut producer_tamper = envelope.clone();
        producer_tamper.producer_id = "forged-runtime".to_string();
        assert!(
            producer_tamper
                .verify_detached(payload, &trusted_identity)
                .is_err(),
            "producer identity must be signature-bound"
        );

        let mut epoch_tamper = envelope.clone();
        epoch_tamper.signed_epoch = SecurityEpoch::from_raw(6);
        assert!(
            epoch_tamper
                .verify_detached(payload, &trusted_identity)
                .is_err(),
            "signed epoch must be signature-bound"
        );

        let source_known_identity = EvidenceSigningIdentity::from_signing_key(
            identity.producer_id(),
            SigningKey::from_bytes([0x7B; 32]).expect("historical source-known seed"),
            SecurityEpoch::from_raw(4),
            1,
            None,
        )
        .expect("attacker-controlled identity");
        let source_known_forgery = source_known_identity
            .sign_detached(payload, SecurityEpoch::from_raw(5))
            .expect("attacker can self-sign an internally valid envelope");
        assert!(
            source_known_forgery
                .verify_detached(payload, &trusted_identity)
                .is_err(),
            "a claimant-supplied source-known key must not authenticate as the trusted runtime"
        );
    }

    #[test]
    fn bd_mpu1z_runtime_trust_snapshot_binds_complete_rotation_lineage() {
        let first = RuntimeEvidenceAuthority::from_signing_key(
            "runtime-snapshot",
            SigningKey::from_bytes([0x41; 32]).expect("non-zero first key"),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("first runtime identity");
        let second = RuntimeEvidenceAuthority::from_signing_key(
            "runtime-snapshot",
            SigningKey::from_bytes([0x42; 32]).expect("non-zero second key"),
            SecurityEpoch::from_raw(10),
            2,
            Some(first.key_provenance().key_id.clone()),
        )
        .expect("rotated runtime identity");
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(20),
            [
                second.verification_identity(),
                first.verification_identity(),
            ],
        )
        .expect("complete runtime snapshot");
        let digest = snapshot.canonical_digest().expect("snapshot digest");

        let mut reordered = snapshot.clone();
        reordered.identities.reverse();
        assert_eq!(
            reordered.canonical_digest().expect("reordered digest"),
            digest,
            "semantic snapshot digest must not depend on JSON identity order"
        );

        let first_only = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(20),
            [first.verification_identity()],
        )
        .expect("independently asserted earlier snapshot");
        assert_ne!(
            first_only.canonical_digest().expect("earlier digest"),
            digest,
            "omitting the successor must change the externally pinned snapshot digest"
        );

        let mut false_tip = snapshot.clone();
        false_tip.producer_lineage_tips.insert(
            "runtime-snapshot".to_string(),
            first.key_provenance().key_id.clone(),
        );
        assert!(
            false_tip.validate_runtime().is_err(),
            "declared lineage tip must identify the complete registered lineage"
        );

        let payload = b"retired predecessor payload";
        let retired_envelope = first
            .sign_detached(payload, SecurityEpoch::from_raw(10))
            .expect("predecessor can produce a cryptographic signature");
        assert!(
            snapshot
                .to_runtime_registry()
                .expect("validated registry")
                .verify_detached(&retired_envelope, payload, SecurityEpoch::from_raw(10))
                .is_err(),
            "complete snapshot must retire the predecessor at successor activation"
        );
        assert_eq!(
            snapshot.lineage_coordinates(),
            vec![
                format!(
                    "runtime-snapshot/{}@rotation:1@activation:1@previous:<root>@tip:false",
                    first.key_provenance().key_id
                ),
                format!(
                    "runtime-snapshot/{}@rotation:2@activation:10@previous:{}@tip:true",
                    second.key_provenance().key_id,
                    first.key_provenance().key_id
                ),
            ]
        );
    }

    fn bd_8yhg4_chain_entry(
        authority: &RuntimeEvidenceAuthority,
        decision_id: &str,
        timestamp_ns: u64,
    ) -> EvidenceEntry {
        chain_entry_builder(authority, decision_id, timestamp_ns)
            .build()
            .expect("chain entry")
    }

    fn chain_entry_builder(
        authority: &RuntimeEvidenceAuthority,
        decision_id: &str,
        timestamp_ns: u64,
    ) -> EvidenceEntryBuilder {
        EvidenceEntryBuilder::new_with_runtime_authority(
            "trace-bd-8yhg4",
            decision_id,
            "policy-bd-8yhg4",
            SecurityEpoch::from_raw(1),
            DecisionType::ContractEvaluation,
            authority,
        )
        .timestamp_ns(timestamp_ns)
        .candidate(CandidateAction::new("record", 0))
        .chosen(ChosenAction {
            action_name: "record".to_string(),
            expected_loss_millionths: 0,
            rationale: "seal exact live evidence".to_string(),
        })
    }

    #[test]
    fn fresh_evidence_matches_reencoded_rows_and_independent_receipt() {
        let authority = perf_runtime_authority();
        let trusted = authority.verification_identity();
        let signing = EvidenceSigningAuthority::Runtime(authority.clone());
        let mut ledger =
            InMemoryLedger::for_verification_identity(SecurityEpoch::from_raw(1), &trusted)
                .expect("trusted producer");
        ledger.bind_evidence_chain("fresh-ledger").unwrap();
        let build = |index: usize| {
            chain_entry_builder(&authority, &format!("decision-{index}"), index as u64)
                .meta("input", format!("nested \"value\"\\\nλ/{index}"))
        };
        let rows: Vec<_> = (1..=MIN_PARALLEL_ROWS + 8).collect();
        let original: Vec<_> = (0..=rows.len())
            .map(|i| build(i).build().unwrap())
            .collect();
        let separate = EvidenceChainReceipt::issue_with_authority(
            "fresh-ledger",
            0,
            None,
            &original,
            &signing,
        )
        .expect("independent full signature checks");
        let mut fresh = FreshEvidenceBatch::new(&ledger, original.len());
        fresh.push(build(0)).unwrap();
        fresh.append(&rows, |_, &i| Ok(build(i))).unwrap();
        let batch = fresh.finish(&signing).expect("seal freshly signed rows");
        assert_eq!(batch.entries.as_slice(), original);
        assert_eq!(batch.receipt(), &separate);
        batch
            .receipt()
            .verify_exact_batch(
                &batch.entries,
                &trusted,
                "fresh-ledger",
                "trace-bd-8yhg4",
                0,
                None,
            )
            .expect("verify after full re-encoding");
        assert!(ledger.is_empty());
        ledger.commit_validated_chained_batch(batch).unwrap();
        assert_eq!(ledger.entries(), original);
        let mut duplicate = FreshEvidenceBatch::new(&ledger, 1);
        duplicate.push(build(0)).unwrap();
        assert_eq!(
            duplicate.finish(&signing).err(),
            Some(LedgerError::DuplicateEntryId {
                entry_id: original[0].entry_id.clone()
            })
        );
        assert_eq!(ledger.entries(), original);
    }

    #[test]
    fn fresh_evidence_rejects_unregistered_signers_and_orders_build_failures_before_checks() {
        let authority = perf_runtime_authority();
        let signing = EvidenceSigningAuthority::Runtime(authority.clone());
        let other = RuntimeEvidenceAuthority::from_signing_key(
            "other-runtime",
            SigningKey::from_bytes([0x62; 32]).unwrap(),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .unwrap();
        let mut ledger = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority.verification_identity(),
        )
        .unwrap();
        ledger.bind_evidence_chain("ordered-fresh").unwrap();
        let first = || chain_entry_builder(&authority, "ordinary", 0);
        let wrong = || chain_entry_builder(&other, "unregistered", 1);
        let rejected = ledger
            .validate_entry(&wrong().build().unwrap())
            .unwrap_err();
        let duplicate = LedgerError::DuplicateEntryId {
            entry_id: first().build().unwrap().entry_id,
        };
        for (invalid, expected) in [(0, rejected), (2, duplicate)] {
            let mut rows = FreshEvidenceBatch::new(&ledger, 3);
            rows.append(&[0, 1, 2], |index, _| {
                Ok(if index == invalid { wrong() } else { first() })
            })
            .unwrap();
            assert_eq!(rows.finish(&signing).err(), Some(expected));
        }
        let mut rows = FreshEvidenceBatch::new(&ledger, 3);
        rows.push(wrong()).unwrap();
        let mut incomplete = first();
        incomplete.chosen_action = None;
        assert_eq!(rows.push(incomplete), Err(LedgerError::MissingChosenAction));
        assert_eq!(rows.push(first()), Err(LedgerError::MissingChosenAction));
        assert_eq!(
            rows.finish(&signing).err(),
            Some(LedgerError::MissingChosenAction)
        );
        assert!(ledger.entry_ids.is_empty() && ledger.is_empty());
        assert_eq!(ledger.evidence_chain_next_sequence, 0);
    }

    #[test]
    fn ordered_evidence_rows_cover_windows_tails_and_busy_workers_exactly_once() {
        let rows: Vec<_> = (0..2 * EVIDENCE_WINDOW + 37).map(|i| i * 7).collect();
        for (width, busy) in [(1, 0), (4, 0), (3, 2), (64, MAX_EVIDENCE_HELPERS)] {
            let active = AtomicUsize::new(busy);
            let calls: Vec<_> = rows.iter().map(|_| AtomicUsize::new(0)).collect();
            let mut work = prepare_evidence_rows_with_width(
                &rows,
                |index, &value| {
                    calls[index].fetch_add(1, Ordering::Relaxed);
                    (index, value)
                },
                width,
                &active,
            );
            assert_eq!(work.len(), rows.len());
            assert_eq!(work.next(), Some((0, 0)));
            assert!(calls[1..].iter().all(|n| n.load(Ordering::Relaxed) == 0));
            assert_eq!(work.next(), Some((1, 7)));
            assert!(
                calls[EVIDENCE_WINDOW + 1..]
                    .iter()
                    .all(|n| n.load(Ordering::Relaxed) == 0)
            );
            assert!(work.eq(rows.iter().copied().enumerate().skip(2)));
            assert!(calls.iter().all(|n| n.load(Ordering::Relaxed) == 1));
            assert_eq!(active.load(Ordering::Relaxed), busy);
        }
    }

    #[test]
    fn ordered_evidence_checks_preserve_first_failure_and_atomic_commit() {
        let authority = perf_runtime_authority();
        let trusted = authority.verification_identity();
        let entries: Vec<_> = (0..=MIN_PARALLEL_ROWS + 8)
            .map(|i| bd_8yhg4_chain_entry(&authority, &format!("decision-{i}"), i as u64))
            .collect();
        let signing = EvidenceSigningAuthority::Runtime(authority);
        let receipt = EvidenceChainReceipt::issue_with_authority(
            "ordered-ledger",
            0,
            None,
            &entries,
            &signing,
        )
        .expect("seal exact signed entries");
        let verify = |rows: &[EvidenceEntry]| {
            receipt.verify_exact_batch(rows, &trusted, "ordered-ledger", "trace-bd-8yhg4", 0, None)
        };
        verify(&entries).expect("verify full batch");
        let mut ledger =
            InMemoryLedger::for_verification_identity(SecurityEpoch::from_raw(1), &trusted)
                .expect("ledger");

        // A genuine signature transplanted from another entry has the right
        // key and epoch. Checking the envelope's identity alone would pass it.
        let mut altered = entries.clone();
        let last = altered.len() - 1;
        altered[last].signed_envelope.signature = entries[0].signed_envelope.signature.clone();
        let bad_signature = LedgerError::SchemaValidationFailed {
            reason: "invalid evidence signature from producer: perf-h1-runtime".to_string(),
        };
        assert_eq!(verify(&altered), Err(bad_signature.clone()));
        assert_eq!(
            ledger.emit_batch(altered.clone()),
            Err(bad_signature.clone())
        );
        assert!(ledger.is_empty() && ledger.entry_ids.is_empty());

        ledger.bind_evidence_chain("ordered-ledger").expect("bind");
        let duplicate = LedgerError::DuplicateEntryId {
            entry_id: entries[1].entry_id.clone(),
        };
        altered[last].entry_id = entries[1].entry_id.clone();
        assert_eq!(verify(&altered), Err(duplicate.clone()));
        assert_eq!(
            ledger.emit_chained_batch(altered.clone(), receipt.clone()),
            Err(duplicate),
        );
        altered[4].signed_envelope.signature = entries[2].signed_envelope.signature.clone();
        assert_eq!(verify(&altered), Err(bad_signature.clone()));
        assert_eq!(
            ledger.emit_chained_batch(altered.clone(), receipt.clone()),
            Err(bad_signature.clone()),
        );
        assert_eq!(
            ledger
                .issue_and_validate_chained_batch_for_commit(altered, &signing)
                .err(),
            Some(bad_signature),
        );
        assert!(ledger.is_empty() && ledger.entry_ids.is_empty());
        assert_eq!(ledger.evidence_chain_next_sequence, 0);
        assert_eq!(ledger.evidence_chain_head, None);

        let batch = ledger
            .issue_and_validate_chained_batch_for_commit(entries.clone(), &signing)
            .expect("retry original batch");
        assert_eq!(batch.receipt(), &receipt);
        ledger
            .commit_validated_chained_batch(batch)
            .expect("commit");
        assert_eq!(ledger.entries(), entries);
        assert_eq!(ledger.evidence_chain_next_sequence, entries.len() as u64);
        assert_eq!(ledger.evidence_chain_head, Some(receipt.head_chain_hash));
    }

    #[test]
    fn fresh_receipt_matches_each_independent_link_and_full_detached_wire() {
        let runtime = perf_runtime_authority();
        let entries = [
            bd_8yhg4_chain_entry(&runtime, "first", 1),
            bd_8yhg4_chain_entry(&runtime, "second", 2),
            bd_8yhg4_chain_entry(&runtime, "third", 3),
        ];
        let authority = EvidenceSigningAuthority::Runtime(runtime);
        let identity = authority.verification_identity();
        let key = authority.prepared_verification_key();
        let ledger = "ledger/配送/\"\\\n\u{001b}";
        let predecessor = "d1".repeat(32);
        let run = "trace-bd-8yhg4";
        let mut receipt = EvidenceChainReceipt::assemble(
            ledger,
            99,
            Some(&predecessor),
            &entries,
            &authority,
            false,
        )
        .unwrap();
        let sealed = receipt.seal(&authority).unwrap();
        let mut previous = predecessor.clone();
        let mut links = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let sequence = 99 + index as u64;
            let link_bytes = serde_json::to_vec(&(
                "franken-engine.evidence-chain-link.v1",
                "franken-engine.evidence-chain-receipt.v1",
                ledger,
                run,
                sequence,
                &previous,
                &entry.entry_id,
                &entry.evidence_hash,
            ))
            .unwrap();
            let hash = ContentHash::compute(&link_bytes).to_hex();
            links.push(EvidenceChainLink {
                sequence,
                previous_chain_hash: Some(previous),
                entry_id: entry.entry_id.clone(),
                evidence_hash: entry.evidence_hash.clone(),
                chain_hash: hash.clone(),
            });
            previous = hash;
        }
        assert_eq!(sealed.receipt.links, links);
        let payload = serde_json::to_vec(&(
            "franken-engine.evidence-chain-receipt-signature.v1",
            "franken-engine.evidence-chain-receipt.v1",
            ledger,
            run,
            links,
            previous,
        ))
        .unwrap();
        let mut unsigned = sealed.receipt.signed_envelope.clone();
        unsigned.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
        let full = serde_json::to_vec(&(
            "franken-engine.detached-evidence-signature.v1",
            payload,
            unsigned,
        ))
        .unwrap();
        assert_eq!(sealed.freshly_signed.as_deref(), Some(full.as_slice()));
        key.verify(&full, &sealed.receipt.signed_envelope.signature)
            .unwrap();
        sealed
            .verify_exact_batch(
                &entries,
                &identity,
                &key,
                ExactBatchExpectation {
                    ledger_id: ledger,
                    run_id: run,
                    first_sequence: 99,
                    previous_chain_hash: Some(&predecessor),
                    entries_already_verified: false,
                },
            )
            .unwrap();
        let wire = serde_json::to_vec(&receipt).unwrap();
        let reopened: EvidenceChainReceipt = serde_json::from_slice(&wire).unwrap();
        assert!(reopened.for_verification().freshly_signed.is_none());
        reopened
            .verify_exact_batch(&entries, &identity, ledger, run, 99, Some(&predecessor))
            .unwrap();
    }

    #[test]
    fn fresh_receipt_verifies_the_signature_and_rechecks_every_link_at_commit() {
        let runtime = perf_runtime_authority();
        let entries = [
            bd_8yhg4_chain_entry(&runtime, "one", 1),
            bd_8yhg4_chain_entry(&runtime, "two", 2),
        ];
        let authority = EvidenceSigningAuthority::Runtime(runtime);
        let identity = authority.verification_identity();
        let key = authority.prepared_verification_key();
        let expected = || ExactBatchExpectation {
            ledger_id: "ledger-A",
            run_id: "trace-bd-8yhg4",
            first_sequence: 0,
            previous_chain_hash: None,
            entries_already_verified: true,
        };
        let mut receipt =
            EvidenceChainReceipt::issue_with_authority("ledger-A", 0, None, &entries, &authority)
                .unwrap();
        let mut corrupt = receipt.seal(&authority).unwrap();
        corrupt.freshly_signed.as_mut().unwrap()[0] ^= 1;
        assert!(matches!(
            corrupt.verify_exact_batch(&entries, &identity, &key, expected()),
            Err(LedgerError::SchemaValidationFailed { reason })
                if reason.contains("invalid detached evidence signature")
        ));
        let other_key = RuntimeEvidenceAuthority::from_signing_key(
            "other-key",
            SigningKey::from_bytes([0x45; 32]).unwrap(),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .unwrap()
        .prepared_verification_key();
        assert!(matches!(
            receipt.seal(&authority).unwrap().verify_exact_batch(&entries, &identity, &other_key, expected()),
            Err(LedgerError::SchemaValidationFailed { reason })
                if reason.contains("prepared verification key does not match")
        ));
        for fault in ["sequence", "predecessor", "exact-entry", "hash", "head"] {
            let mut changed = receipt.clone();
            match fault {
                "sequence" => changed.links[1].sequence += 1,
                "predecessor" => changed.links[1].previous_chain_hash = None,
                "exact-entry" => changed.links[1].entry_id = entries[0].entry_id.clone(),
                "hash" => changed.links[1].chain_hash.push('0'),
                _ => changed.head_chain_hash.push('0'),
            }
            // External mutations must be re-encoded, even on a previously verified receipt.
            assert!(matches!(
                changed.for_verification().verify_exact_batch(&entries, &identity, &key, expected()),
                Err(LedgerError::SchemaValidationFailed { reason })
                    if reason.contains("invalid detached evidence signature")
            ));
            // A valid new signature still cannot authorize a malformed chain.
            assert!(
                matches!(
                    changed.seal(&authority).unwrap().verify_exact_batch(&entries, &identity, &key, expected()),
                    Err(LedgerError::SchemaValidationFailed { reason }) if reason.contains(fault)
                ),
                "{fault}"
            );
        }
    }

    #[test]
    fn bd_8yhg4_signed_chain_rejects_missing_duplicate_reorder_tamper_and_splice() {
        let authority = perf_runtime_authority();
        let trusted_identity = authority.verification_identity();
        let entries = vec![
            bd_8yhg4_chain_entry(&authority, "decision-bd-8yhg4-1", 1),
            bd_8yhg4_chain_entry(&authority, "decision-bd-8yhg4-2", 2),
        ];
        let signing_authority = EvidenceSigningAuthority::Runtime(authority.clone());
        let receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-bd-8yhg4",
            0,
            None,
            &entries,
            &signing_authority,
        )
        .expect("chain receipt");
        let artifact = EvidenceChainArtifact::new(entries.clone(), receipt.clone());
        artifact
            .verify_genesis(&trusted_identity, "ledger-bd-8yhg4", "trace-bd-8yhg4")
            .expect("exact artifact");

        let duplicate_entries = vec![entries[0].clone(), entries[0].clone()];
        assert!(matches!(
            EvidenceChainReceipt::issue_with_authority(
                "ledger-bd-8yhg4",
                0,
                None,
                &duplicate_entries,
                &signing_authority,
            ),
            Err(LedgerError::DuplicateEntryId { .. })
        ));

        let mut missing = artifact.clone();
        missing.entries.pop();
        assert!(
            missing
                .verify_genesis(&trusted_identity, "ledger-bd-8yhg4", "trace-bd-8yhg4",)
                .is_err()
        );

        let mut duplicate = artifact.clone();
        duplicate.entries[1] = duplicate.entries[0].clone();
        assert!(
            duplicate
                .verify_genesis(&trusted_identity, "ledger-bd-8yhg4", "trace-bd-8yhg4",)
                .is_err()
        );

        let mut reordered = artifact.clone();
        reordered.entries.swap(0, 1);
        assert!(
            reordered
                .verify_genesis(&trusted_identity, "ledger-bd-8yhg4", "trace-bd-8yhg4",)
                .is_err()
        );

        let mut tampered = artifact.clone();
        tampered.receipt.links[0].sequence = 9;
        assert!(
            tampered
                .verify_genesis(&trusted_identity, "ledger-bd-8yhg4", "trace-bd-8yhg4",)
                .is_err()
        );

        assert!(
            artifact
                .verify_genesis(&trusted_identity, "other-ledger", "trace-bd-8yhg4")
                .is_err(),
            "a signed batch cannot be spliced into another ledger identity"
        );
    }

    #[test]
    fn bd_8yhg4_registry_authenticates_exact_chain_before_replay() {
        let authority = perf_runtime_authority();
        let entries = vec![
            bd_8yhg4_chain_entry(&authority, "registry-decision-1", 1),
            bd_8yhg4_chain_entry(&authority, "registry-decision-2", 2),
        ];
        let receipt = EvidenceChainReceipt::issue_with_authority(
            "registry-ledger",
            0,
            None,
            &entries,
            &EvidenceSigningAuthority::Runtime(authority.clone()),
        )
        .expect("signed chain");
        let artifact = EvidenceChainArtifact::new(entries, receipt);
        let registry = EvidenceTrustRegistry::from_runtime_identities(
            SecurityEpoch::from_raw(1),
            [authority.verification_identity()],
        )
        .expect("trusted registry");
        let verify = |candidate: &EvidenceChainArtifact| {
            registry.verify_chain_artifact(candidate, "registry-ledger", "trace-bd-8yhg4", 0, None)
        };
        verify(&artifact).expect("genuine exact artifact");

        let mut changed_entry_signature = artifact.clone();
        changed_entry_signature.entries[0]
            .signed_envelope
            .signature
            .lower[0] ^= 1;
        assert!(verify(&changed_entry_signature).is_err());
        let mut changed_receipt_signature = artifact.clone();
        changed_receipt_signature
            .receipt
            .signed_envelope
            .signature
            .upper[0] ^= 1;
        assert!(verify(&changed_receipt_signature).is_err());
        let mut missing = artifact.clone();
        missing.entries.pop();
        assert!(verify(&missing).is_err());
        let mut duplicate = artifact.clone();
        duplicate.entries[1] = duplicate.entries[0].clone();
        assert!(verify(&duplicate).is_err());
        let mut reordered = artifact.clone();
        reordered.entries.swap(0, 1);
        assert!(verify(&reordered).is_err());
        let mut changed_sequence = artifact.clone();
        changed_sequence.receipt.links[0].sequence = 1;
        assert!(verify(&changed_sequence).is_err());
        let mut changed_head = artifact.clone();
        changed_head.receipt.head_chain_hash = "00".repeat(32);
        assert!(verify(&changed_head).is_err());
        assert!(
            registry
                .verify_chain_artifact(&artifact, "other-ledger", "trace-bd-8yhg4", 0, None)
                .is_err()
        );

        let unregistered = EvidenceTrustRegistry::new_runtime(SecurityEpoch::from_raw(1));
        assert!(
            unregistered
                .verify_chain_artifact(&artifact, "registry-ledger", "trace-bd-8yhg4", 0, None)
                .is_err(),
            "the artifact's embedded verification key must not enroll itself"
        );
        let other_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
            authority.producer_id(),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("distinct runtime key");
        let wrong_key = EvidenceTrustRegistry::from_runtime_identities(
            SecurityEpoch::from_raw(1),
            [other_authority.verification_identity()],
        )
        .expect("other registry");
        assert!(
            wrong_key
                .verify_chain_artifact(&artifact, "registry-ledger", "trace-bd-8yhg4", 0, None)
                .is_err()
        );
    }

    #[test]
    fn bd_8yhg4_registry_chain_verification_preserves_key_lifecycle() {
        let authority = perf_runtime_authority();
        let entries = vec![bd_8yhg4_chain_entry(&authority, "rotation-decision", 1)];
        let receipt = EvidenceChainReceipt::issue_with_authority(
            "rotation-ledger",
            0,
            None,
            &entries,
            &EvidenceSigningAuthority::Runtime(authority.clone()),
        )
        .expect("signed chain");
        let artifact = EvidenceChainArtifact::new(entries, receipt);
        let verify = |registry: &EvidenceTrustRegistry| {
            registry.verify_chain_artifact(&artifact, "rotation-ledger", "trace-bd-8yhg4", 0, None)
        };
        let stale_registry = EvidenceTrustRegistry::from_runtime_identities(
            SecurityEpoch::GENESIS,
            [authority.verification_identity()],
        )
        .expect("structurally valid older registry");
        assert!(verify(&stale_registry).is_err());

        for (activation, should_verify) in [(1, false), (2, true)] {
            let successor = RuntimeEvidenceAuthority::generate_runtime_owned(
                authority.producer_id(),
                SecurityEpoch::from_raw(activation),
                2,
                Some(authority.key_provenance().key_id.clone()),
            )
            .expect("successor");
            let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
                SecurityEpoch::from_raw(2),
                [
                    successor.verification_identity(),
                    authority.verification_identity(),
                ],
            )
            .expect("complete lineage");
            assert_eq!(
                verify(&snapshot.to_runtime_registry().expect("registry")).is_ok(),
                should_verify,
                "historical signatures are valid only before successor activation"
            );
        }

        let lab = LabEvidenceAuthority::deterministic_fixture(
            "chain-replay-lab",
            "chain-replay-fixture",
            SecurityEpoch::from_raw(1),
        )
        .expect("explicit lab fixture");
        let lab_registry = EvidenceTrustRegistry::from_lab_identities(
            SecurityEpoch::from_raw(1),
            [lab.verification_identity()],
        )
        .expect("lab registry");
        let error = verify(&lab_registry).expect_err("runtime replay rejects lab registries");
        assert!(error.to_string().contains("lab evidence trust registry"));
    }

    #[test]
    fn bd_8yhg4_bound_ledger_requires_receipts_and_advances_atomically() {
        let authority = perf_runtime_authority();
        let signing_authority = EvidenceSigningAuthority::Runtime(authority.clone());
        let mut ledger =
            InMemoryLedger::for_runtime_authority(SecurityEpoch::from_raw(1), &authority)
                .expect("runtime ledger");
        ledger
            .bind_evidence_chain("ledger-bd-8yhg4")
            .expect("bind evidence chain");

        let first_entries = vec![bd_8yhg4_chain_entry(
            &authority,
            "decision-bd-8yhg4-first",
            1,
        )];
        assert!(
            ledger.emit(first_entries[0].clone()).is_err(),
            "a bound ledger must reject unreceipted evidence"
        );
        let first_receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-bd-8yhg4",
            ledger.evidence_chain_next_sequence(),
            ledger.evidence_chain_head(),
            &first_entries,
            &signing_authority,
        )
        .expect("first receipt");
        ledger
            .emit_chained_batch(first_entries, first_receipt.clone())
            .expect("first chained batch");
        assert_eq!(ledger.evidence_chain_next_sequence(), 1);
        assert_eq!(
            ledger.evidence_chain_head(),
            Some(first_receipt.head_chain_hash.as_str())
        );

        let second_entries = vec![bd_8yhg4_chain_entry(
            &authority,
            "decision-bd-8yhg4-second",
            2,
        )];
        let splice_receipt = EvidenceChainReceipt::issue_with_authority(
            "other-ledger",
            ledger.evidence_chain_next_sequence(),
            ledger.evidence_chain_head(),
            &second_entries,
            &signing_authority,
        )
        .expect("internally valid foreign receipt");
        let previous_len = ledger.len();
        let previous_head = ledger.evidence_chain_head().map(str::to_string);
        assert!(
            ledger
                .emit_chained_batch(second_entries.clone(), splice_receipt)
                .is_err()
        );
        assert_eq!(ledger.len(), previous_len);
        assert_eq!(ledger.evidence_chain_head(), previous_head.as_deref());

        let second_receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-bd-8yhg4",
            ledger.evidence_chain_next_sequence(),
            ledger.evidence_chain_head(),
            &second_entries,
            &signing_authority,
        )
        .expect("second receipt");
        assert_eq!(second_receipt.first_sequence(), 1);
        assert_eq!(
            second_receipt.previous_chain_hash(),
            Some(first_receipt.head_chain_hash.as_str())
        );
        ledger
            .emit_chained_batch(second_entries, second_receipt.clone())
            .expect("second chained batch");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger.evidence_chain_next_sequence(), 2);
        assert_eq!(
            ledger.evidence_chain_head(),
            Some(second_receipt.head_chain_hash.as_str())
        );
    }

    #[test]
    fn evidence_entry_borrow_serialization_matches_owned_view_byte_for_byte() {
        let entry = EvidenceEntryBuilder::new(
            "trace-borrow-parity",
            "decision-borrow-parity",
            "policy-borrow-parity",
            SecurityEpoch::from_raw(9),
            DecisionType::ContractEvaluation,
        )
        .timestamp_ns(1_700_000_000_000_000_001)
        .candidate(CandidateAction::new("allow", 10_000))
        .candidate(CandidateAction::filtered(
            "deny",
            900_000,
            "filtered-reason",
        ))
        .constraint(Constraint {
            constraint_id: "c1".to_string(),
            description: "desc".to_string(),
            active: true,
        })
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 10_000,
            rationale: "rationale".to_string(),
        })
        .witness(Witness {
            witness_id: "w1".to_string(),
            witness_type: "sensor".to_string(),
            value: "42".to_string(),
        })
        .meta("alpha", "1")
        .meta("beta", "2")
        .build()
        .expect("entry should build");

        let owned_preimage =
            serde_json::to_vec(&entry.unsigned_signature_view()).expect("owned preimage");
        let borrow_preimage = entry
            .unsigned_signature_preimage()
            .expect("borrow preimage");
        assert_eq!(borrow_preimage, owned_preimage);

        let mut owned_content = entry.unsigned_signature_view();
        owned_content.entry_id.clear();
        owned_content.evidence_hash.clear();
        let owned_content_bytes = serde_json::to_vec(&owned_content).expect("owned content json");
        let borrow_content_bytes = entry
            .write_unsigned_borrow_json("", "", "test")
            .expect("borrow content json");
        assert_eq!(borrow_content_bytes, owned_content_bytes);
    }

    #[test]
    fn validated_chained_batch_commits_cleanly_and_fails_closed_on_tip_policy_or_signer_drift() {
        let authority_a = EvidenceSigningAuthority::Runtime(
            RuntimeEvidenceAuthority::from_signing_key(
                "runtime-producer-a",
                SigningKey::from_bytes([0x41; 32]).expect("signing key a"),
                SecurityEpoch::from_raw(1),
                1,
                None,
            )
            .expect("runtime authority a"),
        );
        let authority_b = EvidenceSigningAuthority::Runtime(
            RuntimeEvidenceAuthority::from_signing_key(
                "runtime-producer-b",
                SigningKey::from_bytes([0x42; 32]).expect("signing key b"),
                SecurityEpoch::from_raw(1),
                1,
                None,
            )
            .expect("runtime authority b"),
        );

        let make_entry = |authority: &EvidenceSigningAuthority, decision_id: &str| {
            EvidenceEntryBuilder::new_with_authority(
                "trace-validated-batch",
                decision_id,
                "policy-allowed",
                SecurityEpoch::from_raw(1),
                DecisionType::SecurityAction,
                authority,
            )
            .timestamp_ns(100)
            .candidate(CandidateAction::new("allow", 0))
            .chosen(ChosenAction {
                action_name: "allow".to_string(),
                expected_loss_millionths: 0,
                rationale: "ok".to_string(),
            })
            .build()
            .expect("entry builds")
        };

        // 1. Clean prepare -> commit advances tip identically to emit_chained_batch.
        let mut ledger = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority_a.verification_identity(),
        )
        .expect("ledger");
        ledger
            .authorize_verification_identity(&authority_b.verification_identity())
            .expect("authorize b");
        ledger
            .bind_evidence_chain("ledger-validated-batch")
            .expect("bind");

        let batch1_entries = vec![
            make_entry(&authority_a, "dec-1"),
            make_entry(&authority_a, "dec-2"),
        ];
        let batch1_receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-validated-batch",
            0,
            None,
            &batch1_entries,
            &authority_a,
        )
        .expect("receipt 1");
        let validated1 = ledger
            .issue_and_validate_chained_batch_for_commit(batch1_entries.clone(), &authority_a)
            .expect("pre-validate batch 1");
        assert_eq!(validated1.entries().len(), 2);
        assert_eq!(validated1.receipt(), &batch1_receipt);
        ledger
            .commit_validated_chained_batch(validated1)
            .expect("commit batch 1");
        assert_eq!(ledger.len(), 2);
        assert_eq!(ledger.evidence_chain_next_sequence(), 2);
        assert_eq!(
            ledger.evidence_chain_head(),
            Some(batch1_receipt.head_chain_hash.as_str())
        );

        // 2. Stale tip: pre-validate two batches at sequence 2, commit one, then
        // verify the second fails closed instead of silently splicing.
        let batch2a_entries = vec![make_entry(&authority_a, "dec-2a")];
        let batch2b_entries = vec![make_entry(&authority_a, "dec-2b")];
        let validated2a = ledger
            .issue_and_validate_chained_batch_for_commit(batch2a_entries, &authority_a)
            .expect("validate 2a");
        let validated2b = ledger
            .issue_and_validate_chained_batch_for_commit(batch2b_entries, &authority_a)
            .expect("validate 2b");
        let snapshot = validated2b.entries();
        let before = ledger.clone();
        ledger
            .commit_validated_chained_batch(validated2a)
            .expect("commit 2a");
        assert!(
            ledger.commit_validated_chained_batch(validated2b).is_err(),
            "stale pre-validated batch must fail closed after tip advanced"
        );
        assert_eq!(ledger.len(), 3);
        assert_eq!(before.entries(), batch1_entries);
        assert_eq!(snapshot[0].decision_id, "dec-2b");
        assert_eq!(ledger.entries()[2].decision_id, "dec-2a");
        assert_eq!(ledger.evidence_chain_next_sequence(), 3);

        // 3. Mid-flight policy restriction invalidates registry_revision and fails closed.
        let batch3_entries = vec![make_entry(&authority_a, "dec-3")];
        let validated3 = ledger
            .issue_and_validate_chained_batch_for_commit(batch3_entries, &authority_a)
            .expect("validate 3");
        ledger.authorize_policy("policy-other-only");
        assert!(
            ledger.commit_validated_chained_batch(validated3).is_err(),
            "policy mutation between validate and commit must fail closed"
        );
        assert_eq!(ledger.len(), 3);

        // 4. Entry signed by another registered producer (authority_b) inside a
        // batch sealed by authority_a must still be rejected by validate_chained_batch.
        let mut ledger_mixed = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority_a.verification_identity(),
        )
        .expect("ledger mixed");
        ledger_mixed
            .authorize_verification_identity(&authority_b.verification_identity())
            .expect("authorize b");
        ledger_mixed
            .bind_evidence_chain("ledger-mixed")
            .expect("bind mixed");
        let entry_a = make_entry(&authority_a, "dec-mixed-a");
        let entry_b = make_entry(&authority_b, "dec-mixed-b");
        let receipt_a = EvidenceChainReceipt::issue_with_authority(
            "ledger-mixed",
            0,
            None,
            std::slice::from_ref(&entry_a),
            &authority_a,
        )
        .expect("receipt a");
        assert!(
            ledger_mixed
                .validate_chained_batch(&[entry_b], &receipt_a)
                .is_err(),
            "cross-producer entry must be rejected even when both producers are registered"
        );

        // 5. issue_and_validate_chained_batch_for_commit matches issue_with_authority
        // byte-for-byte and rejects tampered or cross-producer entries.
        let mut ledger_fused = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority_a.verification_identity(),
        )
        .expect("ledger fused");
        ledger_fused
            .authorize_verification_identity(&authority_b.verification_identity())
            .expect("authorize b");
        ledger_fused
            .bind_evidence_chain("ledger-fused")
            .expect("bind fused");
        let fused_entries = vec![
            make_entry(&authority_a, "dec-fused-1"),
            make_entry(&authority_a, "dec-fused-2"),
        ];
        let reference_receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-fused",
            0,
            None,
            &fused_entries,
            &authority_a,
        )
        .expect("reference receipt");
        let fused = ledger_fused
            .issue_and_validate_chained_batch_for_commit(fused_entries.clone(), &authority_a)
            .expect("fused issue+validate");
        assert_eq!(fused.receipt(), &reference_receipt);

        // Tampered entry must be rejected.
        let mut tampered_entries = fused_entries.clone();
        tampered_entries[1].decision_id = "tampered-id".to_string();
        assert!(
            ledger_fused
                .issue_and_validate_chained_batch_for_commit(tampered_entries, &authority_a)
                .is_err(),
            "tampered entry must be rejected by issue_and_validate_chained_batch_for_commit"
        );
        // Cross-producer entry must be rejected even though authority_b is registered.
        let mixed_entries = vec![
            make_entry(&authority_a, "dec-fused-ok"),
            make_entry(&authority_b, "dec-fused-other-signer"),
        ];
        assert!(
            ledger_fused
                .issue_and_validate_chained_batch_for_commit(mixed_entries, &authority_a)
                .is_err(),
            "cross-producer batch must be rejected by issue_and_validate_chained_batch_for_commit"
        );

        ledger_fused
            .commit_validated_chained_batch(fused)
            .expect("commit fused");
        assert_eq!(ledger_fused.len(), 2);
        assert_eq!(
            ledger_fused.evidence_chain_head(),
            Some(reference_receipt.head_chain_hash.as_str())
        );

        // 6. Cross-ledger isolation: a batch pre-validated on ledger_a must NOT
        // bypass full validation on a distinct ledger_b that happens to share the
        // same ledger_id, sequence, head, epoch, and registry_revision but trusts
        // only authority_b.
        let mut ledger_a = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority_a.verification_identity(),
        )
        .expect("ledger a");
        ledger_a
            .bind_evidence_chain("ledger-shared-id")
            .expect("bind a");
        let mut ledger_b = InMemoryLedger::for_verification_identity(
            SecurityEpoch::from_raw(1),
            &authority_b.verification_identity(),
        )
        .expect("ledger b");
        ledger_b
            .bind_evidence_chain("ledger-shared-id")
            .expect("bind b");
        let validated_on_a = ledger_a
            .issue_and_validate_chained_batch_for_commit(
                vec![make_entry(&authority_a, "dec-cross-ledger")],
                &authority_a,
            )
            .expect("validate on a");
        assert!(
            ledger_b
                .commit_validated_chained_batch(validated_on_a)
                .is_err(),
            "batch pre-validated on ledger_a must fail closed on distinct ledger_b"
        );
        assert!(ledger_b.is_empty());
    }

    #[test]
    fn wave18_verify_genesis_with_prepared_key_matches_and_rejects_mismatch() {
        let authority_a = RuntimeEvidenceAuthority::from_signing_key(
            "wave18.producer.a",
            SigningKey::from_bytes([0x61; 32]).expect("signing key a"),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("authority a");
        let authority_b = RuntimeEvidenceAuthority::from_signing_key(
            "wave18.producer.b",
            SigningKey::from_bytes([0x62; 32]).expect("signing key b"),
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("authority b");

        let signing_authority_a = EvidenceSigningAuthority::Runtime(authority_a.clone());
        let entry = EvidenceEntryBuilder::new_with_authority(
            "trace-wave18",
            "dec-wave18",
            "pol-wave18",
            SecurityEpoch::from_raw(1),
            DecisionType::SecurityAction,
            &signing_authority_a,
        )
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 0,
            rationale: "ok".to_string(),
        })
        .build()
        .expect("build entry");
        let receipt = EvidenceChainReceipt::issue_with_authority(
            "ledger-wave18",
            0,
            None,
            std::slice::from_ref(&entry),
            &signing_authority_a,
        )
        .expect("issue receipt");
        let artifact = EvidenceChainArtifact::new(vec![entry.clone()], receipt.clone());

        let id_a = authority_a.verification_identity();
        let prep_a = authority_a.prepared_verification_key();
        let prep_b = authority_b.prepared_verification_key();
        assert_eq!(prep_a.raw(), &id_a.verification_key);

        let borrowed = EvidenceChainArtifactRef {
            entries: std::slice::from_ref(&entry),
            receipt: &receipt,
        };
        assert_eq!(
            serde_json::to_vec_pretty(&borrowed).expect("borrowed CLI artifact"),
            serde_json::to_vec_pretty(&artifact).expect("owned CLI artifact"),
        );
        let encoded = serde_json::to_vec(&borrowed).expect("borrowed replay artifact");
        assert_eq!(
            encoded,
            serde_json::to_vec(&artifact).expect("owned replay artifact")
        );
        assert_eq!(
            serde_json::from_slice::<EvidenceChainArtifact>(&encoded).expect("read owned"),
            artifact,
        );
        assert!(
            borrowed
                .verify_genesis_with_prepared_key(&id_a, &prep_b, "ledger-wave18", "trace-wave18",)
                .is_err()
        );
        assert!(
            borrowed
                .verify_genesis_with_prepared_key(&id_a, &prep_a, "ledger-wave18", "different-run",)
                .is_err()
        );

        artifact
            .verify_genesis(&id_a, "ledger-wave18", "trace-wave18")
            .expect("verify_genesis succeeds");
        artifact
            .verify_genesis_with_prepared_key(&id_a, &prep_a, "ledger-wave18", "trace-wave18")
            .expect("verify_genesis_with_prepared_key succeeds");

        // Mismatched prepared key must fail closed.
        let mismatch_err = artifact
            .verify_genesis_with_prepared_key(&id_a, &prep_b, "ledger-wave18", "trace-wave18")
            .expect_err("mismatched prepared key must fail closed");
        assert!(matches!(
            mismatch_err,
            LedgerError::SchemaValidationFailed { .. }
        ));

        // Tampered entry must fail both paths.
        let mut tampered_entry = entry;
        tampered_entry.policy_id = "pol-tampered".to_string();
        let tampered = EvidenceChainArtifact::new(vec![tampered_entry], receipt);
        assert!(
            tampered
                .verify_genesis(&id_a, "ledger-wave18", "trace-wave18")
                .is_err()
        );
        assert!(
            tampered
                .verify_genesis_with_prepared_key(&id_a, &prep_a, "ledger-wave18", "trace-wave18")
                .is_err()
        );
    }

    #[test]
    fn detached_byte_list_preserves_prefix_and_every_adjacent_width() {
        let mut bytes = Vec::new();
        for left in 0..=u8::MAX {
            for right in 0..=u8::MAX {
                bytes.extend_from_slice(&[left, right]);
            }
        }
        for slice in [
            &bytes[..],
            &bytes[..0],
            &bytes[..1],
            &bytes[1..],
            &bytes[255..],
        ] {
            let mut output = b"[17,[".to_vec();
            append_json_byte_list(&mut output, slice);
            output.extend_from_slice(b"],23]");
            assert_eq!(output, serde_json::to_vec(&(17u8, slice, 23u8)).unwrap());
        }
    }

    #[test]
    fn signed_entry_slots_match_owned_serde_across_boundaries_and_use_the_same_buffer() {
        let authority = perf_runtime_authority();
        let verifier = authority.prepared_verification_key();
        let fragment = "€\0\n\t🦀\\\"entry_id\":\"\",\"evidence_hash\":\"\"";
        for repetitions in [0, 1, 31, 63, 64, 65, 4096] {
            let entry = bd_8yhg4_chain_entry(&authority, &fragment.repeat(repetitions), u64::MAX);
            let mut reference = entry.unsigned_signature_view();
            let signed_bytes = serde_json::to_vec(&reference).expect("canonical signed input");
            verifier
                .verify(&signed_bytes, &entry.signed_envelope.signature)
                .expect("signature covers the independently serialized bytes");
            reference.entry_id.clear();
            reference.evidence_hash.clear();
            let content = serde_json::to_vec(&reference).expect("empty-ID content");
            let hash = ContentHash::compute(&content).to_hex();
            assert_eq!(entry.evidence_hash, hash);
            assert_eq!(entry.entry_id, format!("ev-{}", &hash[..32]));

            let mut preimage = entry.signature_preimage().expect("preimage");
            assert_eq!(preimage.json, signed_bytes);
            let allocation = preimage.json.as_ptr();
            let capacity = preimage.json.capacity();
            preimage.json[preimage.entry_id_at..preimage.entry_id_at + 35].fill(0xff);
            preimage.json[preimage.hash_at..preimage.hash_at + 64].fill(0xff);
            assert_eq!(preimage.content_parts().concat(), content);
            preimage.fill_identifiers();
            assert_eq!(preimage.json.as_ptr(), allocation);
            assert_eq!(preimage.json.capacity(), capacity);
            assert_eq!(preimage.json, signed_bytes);
        }
    }

    #[test]
    fn signed_entry_checks_reject_malformed_or_swapped_ids_before_signature_admission() {
        let authority = perf_runtime_authority();
        let identity = authority.verification_identity();
        let original = bd_8yhg4_chain_entry(&authority, "original", 1);
        let other = bd_8yhg4_chain_entry(&authority, "other", 2);
        let mut ledger =
            InMemoryLedger::for_runtime_authority(SecurityEpoch::from_raw(1), &authority)
                .expect("runtime ledger");
        let cases: [(&str, &str, &str); 6] = [
            ("", original.evidence_hash.as_str(), "entry id mismatch"),
            ("ev-🦀", &original.evidence_hash, "entry id mismatch"),
            (
                &other.entry_id,
                &original.evidence_hash,
                "entry id mismatch",
            ),
            (&original.entry_id, "", "evidence hash mismatch"),
            (
                &original.entry_id,
                &other.evidence_hash,
                "evidence hash mismatch",
            ),
            ("bad id", "\0", "evidence hash mismatch"),
        ];
        for (id, hash, diagnostic) in cases {
            let mut altered = original.clone();
            altered.entry_id = id.to_owned();
            altered.evidence_hash = hash.to_owned();
            let external = altered.verify_with_trusted_identity(&identity);
            let local = ledger.emit(altered);
            for failure in [external, local] {
                assert!(matches!(
                    failure,
                    Err(LedgerError::SchemaValidationFailed { reason })
                        if reason.starts_with(diagnostic)
                ));
            }
        }
        let mut forged = original.clone();
        forged.signed_envelope.signature = other.signed_envelope.signature;
        assert!(forged.verify_with_trusted_identity(&identity).is_err());
        assert!(ledger.emit(forged).is_err());
        assert!(ledger.entries.is_empty());
        ledger.emit(original).expect("no poisoned admission state");
    }

    #[test]
    fn wave19_single_pass_entry_and_detached_preimages_match_serde_verbatim() {
        let authority = RuntimeEvidenceAuthority::from_signing_key(
            "wave19.producer",
            SigningKey::from_bytes([0x73; 32]).expect("signing key"),
            SecurityEpoch::from_raw(3),
            1,
            None,
        )
        .expect("authority");
        let signing_authority = EvidenceSigningAuthority::Runtime(authority.clone());

        // Embed adversarial decoy substrings matching the spliced JSON keys
        // inside user-controlled string fields to prove offsets are structural.
        let decoy = r#"decoy "entry_id":"" and "evidence_hash":"" inside field"#;
        let entry = EvidenceEntryBuilder::new_with_authority(
            decoy,
            "dec-wave19",
            "pol-wave19",
            SecurityEpoch::from_raw(3),
            DecisionType::SecurityAction,
            &signing_authority,
        )
        .candidate(CandidateAction::new("allow", 10))
        .chosen(ChosenAction {
            action_name: "allow".to_string(),
            expected_loss_millionths: 10,
            rationale: decoy.to_string(),
        })
        .witness(Witness {
            witness_id: "w-1".to_string(),
            witness_type: "decoy_check".to_string(),
            value: decoy.to_string(),
        })
        .meta("k_decoy", decoy)
        .build()
        .expect("entry builds");

        let preimage = entry.signature_preimage().expect("single-pass preimage");
        assert_eq!(preimage.entry_id(), entry.entry_id);
        assert_eq!(preimage.evidence_hash(), entry.evidence_hash);

        let borrow_empty = entry
            .write_unsigned_borrow_json("", "", "test-empty")
            .expect("borrow empty json");
        assert_eq!(preimage.content_parts().concat(), borrow_empty);
        assert_eq!(
            ContentHash::compute(&borrow_empty).to_hex(),
            entry.evidence_hash
        );

        let spliced_preimage = preimage.json;
        let borrow_preimage = entry
            .unsigned_signature_preimage()
            .expect("borrow preimage");
        let owned_preimage =
            serde_json::to_vec(&entry.unsigned_signature_view()).expect("owned preimage");
        assert_eq!(spliced_preimage, borrow_preimage);
        assert_eq!(spliced_preimage, owned_preimage);

        // Detached preimage must match serde_json byte-for-byte across empty,
        // single-byte, full 0..=255 alphabet, and multi-KiB payloads.
        let envelope = entry.signed_envelope();
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let large: Vec<u8> = (0..4096usize)
            .map(|i| ((i * 31 + 7) & 0xFF) as u8)
            .collect();
        for payload in [
            &[][..],
            &[0u8][..],
            &[9u8][..],
            &[10u8][..],
            &[99u8][..],
            &[100u8][..],
            &[255u8][..],
            &all_bytes[..],
            &large[..],
        ] {
            let fast = envelope
                .detached_signature_preimage(payload)
                .expect("fast detached preimage");
            let mut unsigned_owned = envelope.clone();
            unsigned_owned.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
            let reference =
                serde_json::to_vec(&(DETACHED_EVIDENCE_SIGNATURE_DOMAIN, payload, unsigned_owned))
                    .expect("reference detached preimage");
            assert_eq!(
                fast,
                reference,
                "detached preimage mismatch for len {}",
                payload.len()
            );
        }

        // Verify full ledger admission and prepared-key verification succeed
        // and fail closed on tampering.
        let id = authority.verification_identity();
        let prep = authority.prepared_verification_key();
        entry
            .verify_with_prepared_key(&id, &prep)
            .expect("verify_with_prepared_key succeeds");
        let mut ledger =
            InMemoryLedger::for_runtime_authority(SecurityEpoch::from_raw(3), &authority)
                .expect("runtime ledger");
        ledger.emit(entry.clone()).expect("ledger admits entry");

        let mut tampered = entry;
        tampered
            .metadata
            .insert("tamper".to_string(), "1".to_string());
        assert!(tampered.verify_with_prepared_key(&id, &prep).is_err());
        assert!(ledger.emit(tampered).is_err());
    }
}
