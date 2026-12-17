//! Attested execution-cell architecture and trust-root interface contract.
//!
//! Execution cells are isolated runtime compartments whose identity and code
//! measurement are cryptographically verifiable via hardware or software trust
//! roots.  This module defines:
//!
//! - **Cell registry**: maps `cell_id` to semantic contract, authority envelope,
//!   measurement, trust-root binding, and lifecycle status.
//! - **Trust-root interface**: `TrustRootBackend` trait abstracting measurement,
//!   attestation, and verification across backends (hardware TEE, software).
//! - **Lifecycle state machine**: provisioning → measured → attested → active →
//!   suspended → decommissioned, with signed receipts at each transition.
//! - **Fallback semantics**: attestation failure degrades high-impact actions to
//!   deterministic safe mode (challenge/sandbox-first).
//!
//! Fixed-point millionths (1_000_000 = 1.0) for all fractional values.
//!
//! All collections use `BTreeMap`/`BTreeSet` for deterministic iteration.
//!
//! Plan references: Section 10.12 item 9, 9H.4, 9I.1.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::engine_object_id::{self, EngineObjectId, ObjectDomain, SchemaId};
use crate::hash_tiers::ContentHash;
use crate::security_epoch::SecurityEpoch;

/// Domain-separation tag for SoftwareTrustRoot HMAC. Keeps SoftwareTrustRoot
/// signatures from colliding with any other HMAC-SHA256 tag in the system,
/// even if the same key bytes are reused.
const SOFTWARE_TRUST_ROOT_HMAC_DOMAIN: &[u8] = b"franken-engine.software-trust-root.hmac-sha256.v1";

// ---------------------------------------------------------------------------
// Schema constants
// ---------------------------------------------------------------------------

const CELL_SCHEMA_DEF: &[u8] = b"AttestedExecutionCell.v1";
const MEASUREMENT_SCHEMA_DEF: &[u8] = b"MeasurementDigest.v1";

fn cell_schema_id() -> SchemaId {
    SchemaId::from_definition(CELL_SCHEMA_DEF)
}

fn measurement_schema_id() -> SchemaId {
    SchemaId::from_definition(MEASUREMENT_SCHEMA_DEF)
}

// ---------------------------------------------------------------------------
// CellLifecycle — execution cell lifecycle states
// ---------------------------------------------------------------------------

/// Lifecycle state of an execution cell.
///
/// State progression: Provisioning → Measured → Attested → Active →
/// Suspended → Decommissioned.  Not all transitions are forward-only;
/// Suspended cells can be re-attested back to Active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CellLifecycle {
    /// Cell is being set up but not yet measured.
    Provisioning = 0,
    /// Cell code/config has been measured.
    Measured = 1,
    /// Cell has a valid attestation quote.
    Attested = 2,
    /// Cell is operational.
    Active = 3,
    /// Cell is paused (e.g., trust root revoked, awaiting re-attestation).
    Suspended = 4,
    /// Cell has been permanently retired.
    Decommissioned = 5,
}

impl CellLifecycle {
    /// Whether this state allows normal operation.
    pub fn is_operational(&self) -> bool {
        *self == Self::Active
    }

    /// Whether this state permits re-attestation.
    pub fn allows_reattestation(&self) -> bool {
        matches!(self, Self::Suspended | Self::Measured)
    }

    fn allows_transition(self, to: Self) -> bool {
        match to {
            Self::Provisioning => false,
            Self::Measured => matches!(self, Self::Provisioning | Self::Suspended),
            Self::Attested => self.allows_reattestation(),
            Self::Active => self == Self::Attested,
            Self::Suspended => self == Self::Active,
            Self::Decommissioned => matches!(self, Self::Active | Self::Suspended),
        }
    }
}

impl fmt::Display for CellLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provisioning => f.write_str("provisioning"),
            Self::Measured => f.write_str("measured"),
            Self::Attested => f.write_str("attested"),
            Self::Active => f.write_str("active"),
            Self::Suspended => f.write_str("suspended"),
            Self::Decommissioned => f.write_str("decommissioned"),
        }
    }
}

// ---------------------------------------------------------------------------
// TrustLevel — confidence in the attestation backend
// ---------------------------------------------------------------------------

/// Trust level of an attestation backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustLevel {
    /// Software-only attestation (development/testing).
    SoftwareOnly = 0,
    /// Software measurement with hardware key binding.
    Hybrid = 1,
    /// Full hardware TEE attestation.
    Hardware = 2,
}

impl fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SoftwareOnly => f.write_str("software-only"),
            Self::Hybrid => f.write_str("hybrid"),
            Self::Hardware => f.write_str("hardware"),
        }
    }
}

// ---------------------------------------------------------------------------
// PlatformKind — supported attestation platforms
// ---------------------------------------------------------------------------

/// Supported attestation platform types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PlatformKind {
    /// Intel SGX / TDX.
    IntelSgx,
    /// ARM Confidential Compute Architecture.
    ArmCca,
    /// AMD SEV-SNP.
    AmdSevSnp,
    /// Software-only (no hardware TEE).
    Software,
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IntelSgx => f.write_str("intel-sgx"),
            Self::ArmCca => f.write_str("arm-cca"),
            Self::AmdSevSnp => f.write_str("amd-sev-snp"),
            Self::Software => f.write_str("software"),
        }
    }
}

// ---------------------------------------------------------------------------
// MeasurementDigest — cryptographic identity of a cell's code + config
// ---------------------------------------------------------------------------

/// Cryptographic measurement of an execution cell's code and configuration.
///
/// Deterministic given identical inputs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct MeasurementDigest {
    /// Hash of the cell's executable code.
    pub code_hash: ContentHash,
    /// Hash of the cell's configuration.
    pub config_hash: ContentHash,
    /// Hash of the applicable policy.
    pub policy_hash: ContentHash,
    /// Hash of the evidence schema governing the cell's outputs.
    pub evidence_schema_hash: ContentHash,
    /// Runtime version string.
    pub runtime_version: String,
    /// Platform identifier.
    pub platform: PlatformKind,
}

impl MeasurementDigest {
    /// Derive a deterministic object ID for this measurement.
    pub fn derive_id(&self, zone: &str) -> Result<EngineObjectId, CellError> {
        let canonical = self.canonical_bytes();
        engine_object_id::derive_id(
            ObjectDomain::Attestation,
            zone,
            &measurement_schema_id(),
            &canonical,
        )
        .map_err(|e| CellError::IdDerivation(e.to_string()))
    }

    /// Canonical byte representation for hashing/signing.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(self.code_hash.as_bytes());
        buf.extend_from_slice(self.config_hash.as_bytes());
        buf.extend_from_slice(self.policy_hash.as_bytes());
        buf.extend_from_slice(self.evidence_schema_hash.as_bytes());
        append_len_prefixed_bytes(&mut buf, self.runtime_version.as_bytes());
        buf.extend_from_slice(&[self.platform as u8]);
        buf
    }

    /// Composite hash of the entire measurement.
    pub fn composite_hash(&self) -> ContentHash {
        ContentHash::compute(&self.canonical_bytes())
    }
}

// ---------------------------------------------------------------------------
// AttestationQuote — attestation evidence from a trust root
// ---------------------------------------------------------------------------

/// An attestation quote binding a measurement to a trust root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationQuote {
    /// The measurement this quote attests to.
    pub measurement: MeasurementDigest,
    /// Nonce challenge that was included in the quote.
    pub nonce: [u8; 32],
    /// Timestamp when the quote was issued (nanoseconds).
    pub issued_at_ns: u64,
    /// Validity window in nanoseconds from issuance.
    pub validity_window_ns: u64,
    /// Trust level of the backend that produced this quote.
    pub trust_level: TrustLevel,
    /// Platform that produced this quote.
    pub platform: PlatformKind,
    /// Signature bytes (opaque; format depends on backend).
    pub signature_bytes: Vec<u8>,
    /// Signer key identifier.
    pub signer_key_id: String,
}

impl AttestationQuote {
    /// Canonical bytes that must be integrity-bound by the trust-root signature.
    fn signature_payload(&self) -> Vec<u8> {
        let mut buf = self.measurement.canonical_bytes();
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&self.issued_at_ns.to_be_bytes());
        buf.extend_from_slice(&self.validity_window_ns.to_be_bytes());
        buf.push(self.trust_level as u8);
        buf.push(self.platform as u8);
        append_len_prefixed_bytes(&mut buf, self.signer_key_id.as_bytes());
        buf
    }

    /// Whether this quote is still fresh at the given timestamp.
    pub fn is_fresh_at(&self, current_ns: u64) -> bool {
        current_ns
            .checked_sub(self.issued_at_ns)
            .is_some_and(|age| age <= self.validity_window_ns)
    }

    /// Whether this timestamp lies outside the quote's validity interval.
    pub fn is_expired_at(&self, current_ns: u64) -> bool {
        !self.is_fresh_at(current_ns)
    }
}

fn append_len_prefixed_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

// ---------------------------------------------------------------------------
// VerificationResult — outcome of verifying an attestation quote
// ---------------------------------------------------------------------------

/// Outcome of verifying an attestation quote against expected measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerificationResult {
    /// Quote is valid: measurement matches, signature verifies, quote is fresh.
    Valid,
    /// Measurement does not match expected value.
    MeasurementMismatch {
        expected: ContentHash,
        actual: ContentHash,
    },
    /// Quote signature verification failed.
    SignatureInvalid,
    /// The signed validity interval has not begun.
    NotYetValid {
        issued_at_ns: u64,
        checked_at_ns: u64,
    },
    /// Quote has expired.
    Expired {
        issued_at_ns: u64,
        validity_window_ns: u64,
        checked_at_ns: u64,
    },
    /// Nonce does not match the expected challenge.
    NonceMismatch,
    /// Signer key is revoked.
    SignerRevoked { key_id: String },
}

impl VerificationResult {
    /// Whether verification succeeded.
    pub fn is_valid(&self) -> bool {
        *self == Self::Valid
    }
}

impl fmt::Display for VerificationResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid => f.write_str("valid"),
            Self::MeasurementMismatch { .. } => f.write_str("measurement-mismatch"),
            Self::SignatureInvalid => f.write_str("signature-invalid"),
            Self::NotYetValid { .. } => f.write_str("not-yet-valid"),
            Self::Expired { .. } => f.write_str("expired"),
            Self::NonceMismatch => f.write_str("nonce-mismatch"),
            Self::SignerRevoked { key_id } => write!(f, "signer-revoked({key_id})"),
        }
    }
}

// ---------------------------------------------------------------------------
// TrustRootBackend — trait for attestation backends
// ---------------------------------------------------------------------------

/// Trait abstracting the trust root for attestation operations.
///
/// Implementations:
/// - **SoftwareTrustRoot**: For development/CI. Software-only measurement
///   and signing. Explicitly marked as non-production trust level.
/// - Future: hardware TEE backends (Intel SGX, ARM CCA, AMD SEV-SNP).
pub trait TrustRootBackend: fmt::Debug {
    /// The trust level this backend provides.
    fn trust_level(&self) -> TrustLevel;

    /// The platform kind this backend targets.
    fn platform(&self) -> PlatformKind;

    /// Compute the measurement of a cell's code and configuration.
    fn measure(
        &self,
        code: &[u8],
        config: &[u8],
        policy: &[u8],
        evidence_schema: &[u8],
        runtime_version: &str,
    ) -> MeasurementDigest;

    /// Produce an attestation quote binding the measurement to this trust root.
    fn attest(
        &self,
        measurement: &MeasurementDigest,
        nonce: [u8; 32],
        validity_window_ns: u64,
        issued_at_ns: u64,
    ) -> AttestationQuote;

    /// Verify an attestation quote against expected measurement and nonce.
    fn verify(
        &self,
        quote: &AttestationQuote,
        expected_measurement: &MeasurementDigest,
        expected_nonce: &[u8; 32],
        current_ns: u64,
    ) -> VerificationResult;
}

// ---------------------------------------------------------------------------
// SoftwareTrustRoot — development/CI attestation backend
// ---------------------------------------------------------------------------

/// Software-only trust root for development and testing.
///
/// Produces deterministic measurements and self-signed quotes.
/// **Not for production use** — explicitly labeled `TrustLevel::SoftwareOnly`.
///
/// Cryptographic posture (bd-tq53j):
/// - Signing is `HMAC-SHA256(secret_key_bytes, SOFTWARE_TRUST_ROOT_HMAC_DOMAIN || data)`.
/// - Verification uses constant-time tag comparison via [`hmac::Mac::verify_slice`].
/// - The signing key is derived from a 64-bit `seed` argument via a public
///   formula (see [`SoftwareTrustRoot::new`]) — **the entropy ceiling is 64
///   bits, not 256**. A real trust root must source the key from a CSPRNG
///   (e.g., `OsRng::fill_bytes`) and persist it outside this struct. This
///   type exists only to satisfy the [`TrustRootBackend`] trait in tests and
///   developer-mode bootstraps; production callers must use a hardware-backed
///   `TrustRootBackend` implementation instead.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareTrustRoot {
    /// Key identifier for this software root.
    pub key_id: String,
    /// Secret key bytes for signing (deterministic, not secure).
    pub secret_key_bytes: [u8; 32],
    /// Set of revoked key IDs.
    pub revoked_keys: BTreeSet<String>,
}

impl SoftwareTrustRoot {
    /// Create a new software trust root with the given key ID and seed.
    ///
    /// The resulting `secret_key_bytes` has at most **64 bits of entropy**
    /// regardless of length (the lower 8 bytes are `seed.to_le_bytes()` and the
    /// upper 24 bytes are a public deterministic function of those 8 bytes).
    /// Suitable only for test fixtures and developer-mode bootstraps where the
    /// key is not protecting real secrets. See type-level docs for the
    /// production guidance.
    pub fn new(key_id: &str, seed: u64) -> Self {
        let mut key = [0u8; 32];
        let seed_bytes = seed.to_le_bytes();
        key[..8].copy_from_slice(&seed_bytes);
        // Fill remaining bytes deterministically.
        for i in 8..32 {
            key[i] = key[i - 8].wrapping_add(i as u8);
        }
        Self {
            key_id: key_id.to_string(),
            secret_key_bytes: key,
            revoked_keys: BTreeSet::new(),
        }
    }

    /// Revoke a signer key.
    pub fn revoke_key(&mut self, key_id: &str) {
        self.revoked_keys.insert(key_id.to_string());
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        // bd-tq53j: HMAC-SHA256 over (domain tag, data). The previous
        // implementation used SHA-256(secret || data), which is the textbook
        // length-extension-vulnerable prefix-MAC construction — knowing
        // H(secret||data) lets an attacker compute H(secret||data||pad||ext)
        // without knowing the secret. HMAC-SHA256 is the standard fix:
        // RFC 2104 / FIPS 198, secure under Merkle–Damgård length-extension.
        // Domain separation tag binds the tag to this trust-root's purpose so
        // a tag cannot be confused with any other HMAC-SHA256 output in the
        // system that happens to share the same key bytes.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret_key_bytes)
            .expect("HMAC-SHA256 accepts any byte slice as key");
        mac.update(SOFTWARE_TRUST_ROOT_HMAC_DOMAIN);
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    fn verify_signature(&self, data: &[u8], signature: &[u8]) -> bool {
        // bd-tq53j: constant-time tag verification via hmac::Mac::verify_slice.
        // The previous implementation recomputed sign() and used `Vec<u8> ==
        // &[u8]`, which is short-circuit byte-by-byte and leaks the matching
        // prefix length via timing. verify_slice rejects length mismatches and
        // performs the comparison in constant time over equal-length tags.
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.secret_key_bytes)
            .expect("HMAC-SHA256 accepts any byte slice as key");
        mac.update(SOFTWARE_TRUST_ROOT_HMAC_DOMAIN);
        mac.update(data);
        mac.verify_slice(signature).is_ok()
    }
}

impl TrustRootBackend for SoftwareTrustRoot {
    fn trust_level(&self) -> TrustLevel {
        TrustLevel::SoftwareOnly
    }

    fn platform(&self) -> PlatformKind {
        PlatformKind::Software
    }

    fn measure(
        &self,
        code: &[u8],
        config: &[u8],
        policy: &[u8],
        evidence_schema: &[u8],
        runtime_version: &str,
    ) -> MeasurementDigest {
        MeasurementDigest {
            code_hash: ContentHash::compute(code),
            config_hash: ContentHash::compute(config),
            policy_hash: ContentHash::compute(policy),
            evidence_schema_hash: ContentHash::compute(evidence_schema),
            runtime_version: runtime_version.to_string(),
            platform: PlatformKind::Software,
        }
    }

    fn attest(
        &self,
        measurement: &MeasurementDigest,
        nonce: [u8; 32],
        validity_window_ns: u64,
        issued_at_ns: u64,
    ) -> AttestationQuote {
        let mut quote = AttestationQuote {
            measurement: measurement.clone(),
            nonce,
            issued_at_ns,
            validity_window_ns,
            trust_level: TrustLevel::SoftwareOnly,
            platform: PlatformKind::Software,
            signature_bytes: Vec::new(),
            signer_key_id: self.key_id.clone(),
        };
        quote.signature_bytes = self.sign(&quote.signature_payload());
        quote
    }

    fn verify(
        &self,
        quote: &AttestationQuote,
        expected_measurement: &MeasurementDigest,
        expected_nonce: &[u8; 32],
        current_ns: u64,
    ) -> VerificationResult {
        if quote.signer_key_id != self.key_id {
            return VerificationResult::SignatureInvalid;
        }

        // Check revocation.
        if self.revoked_keys.contains(&quote.signer_key_id) {
            return VerificationResult::SignerRevoked {
                key_id: quote.signer_key_id.clone(),
            };
        }

        // Check signature before trusting mutable quote metadata.
        if !self.verify_signature(&quote.signature_payload(), &quote.signature_bytes) {
            return VerificationResult::SignatureInvalid;
        }

        // Check both ends of the signed interval after authentication.
        if current_ns < quote.issued_at_ns {
            return VerificationResult::NotYetValid {
                issued_at_ns: quote.issued_at_ns,
                checked_at_ns: current_ns,
            };
        }
        if quote.is_expired_at(current_ns) {
            return VerificationResult::Expired {
                issued_at_ns: quote.issued_at_ns,
                validity_window_ns: quote.validity_window_ns,
                checked_at_ns: current_ns,
            };
        }

        // Check nonce.
        if quote.nonce != *expected_nonce {
            return VerificationResult::NonceMismatch;
        }

        // The signed measurement contains every field. Avoid allocating
        // and hashing two identical encodings on the successful path.
        if expected_measurement != &quote.measurement {
            return VerificationResult::MeasurementMismatch {
                expected: expected_measurement.composite_hash(),
                actual: quote.measurement.composite_hash(),
            };
        }

        VerificationResult::Valid
    }
}

// ---------------------------------------------------------------------------
// CellFunction — what the cell does
// ---------------------------------------------------------------------------

/// The runtime function a cell performs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CellFunction {
    /// Decision receipt signing.
    DecisionReceiptSigner,
    /// Evidence accumulation and emission.
    EvidenceAccumulator,
    /// Policy evaluation.
    PolicyEvaluator,
    /// Optimizer proof validation.
    ProofValidator,
    /// General-purpose extension execution.
    ExtensionRuntime,
}

impl fmt::Display for CellFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DecisionReceiptSigner => f.write_str("decision-receipt-signer"),
            Self::EvidenceAccumulator => f.write_str("evidence-accumulator"),
            Self::PolicyEvaluator => f.write_str("policy-evaluator"),
            Self::ProofValidator => f.write_str("proof-validator"),
            Self::ExtensionRuntime => f.write_str("extension-runtime"),
        }
    }
}

// ---------------------------------------------------------------------------
// ExecutionCell — a single attested execution compartment
// ---------------------------------------------------------------------------

/// An attested execution cell with its full lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionCell {
    /// Deterministic cell identifier.
    pub cell_id: EngineObjectId,
    /// Human-readable label.
    pub label: String,
    /// What this cell does.
    pub function: CellFunction,
    /// Current lifecycle state.
    pub lifecycle: CellLifecycle,
    /// Security epoch of last state transition.
    pub epoch: SecurityEpoch,
    /// Zone this cell belongs to.
    pub zone: String,
    /// Measurement of the cell's current code/config.
    pub measurement: Option<MeasurementDigest>,
    /// Most recent attestation quote.
    pub attestation: Option<AttestationQuote>,
    /// Trust level of the attestation backend.
    pub trust_level: TrustLevel,
    /// Lifecycle transition receipts.
    pub transition_receipts: Vec<LifecycleReceipt>,
    /// Set of capabilities this cell is authorized to exercise.
    pub authority_envelope: BTreeSet<String>,
}

/// A signed receipt recording a lifecycle state transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleReceipt {
    /// Previous lifecycle state.
    pub from_state: CellLifecycle,
    /// New lifecycle state.
    pub to_state: CellLifecycle,
    /// Timestamp of the transition (nanoseconds).
    pub timestamp_ns: u64,
    /// Security epoch at transition.
    pub epoch: SecurityEpoch,
    /// Reason for the transition.
    pub reason: String,
    /// Signature over the transition (from the trust root).
    pub signature_bytes: Vec<u8>,
}

// ---------------------------------------------------------------------------
// CellError — errors from cell operations
// ---------------------------------------------------------------------------

/// Errors from execution cell operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellError {
    /// ID derivation failed.
    IdDerivation(String),
    /// Cell not found in registry.
    NotFound { cell_id: String },
    /// Duplicate cell in registry.
    Duplicate { cell_id: String },
    /// Invalid lifecycle transition.
    InvalidTransition {
        from: CellLifecycle,
        to: CellLifecycle,
    },
    /// Cell is not operational.
    NotOperational { lifecycle: CellLifecycle },
    /// Attestation verification failed.
    AttestationFailed { reason: String },
    /// Measurement not yet taken.
    NotMeasured,
    /// Trust root revoked.
    TrustRootRevoked { key_id: String },
    /// Label is empty.
    EmptyLabel,
    /// Zone is empty.
    EmptyZone,
    /// Authority envelope is empty.
    EmptyAuthority,
}

impl fmt::Display for CellError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdDerivation(msg) => write!(f, "id derivation failed: {msg}"),
            Self::NotFound { cell_id } => write!(f, "cell not found: {cell_id}"),
            Self::Duplicate { cell_id } => write!(f, "duplicate cell: {cell_id}"),
            Self::InvalidTransition { from, to } => {
                write!(f, "invalid transition: {from} -> {to}")
            }
            Self::NotOperational { lifecycle } => {
                write!(f, "cell not operational (state: {lifecycle})")
            }
            Self::AttestationFailed { reason } => {
                write!(f, "attestation failed: {reason}")
            }
            Self::NotMeasured => f.write_str("cell has not been measured"),
            Self::TrustRootRevoked { key_id } => {
                write!(f, "trust root revoked: {key_id}")
            }
            Self::EmptyLabel => f.write_str("cell label must not be empty"),
            Self::EmptyZone => f.write_str("cell zone must not be empty"),
            Self::EmptyAuthority => f.write_str("authority envelope must not be empty"),
        }
    }
}

impl std::error::Error for CellError {}

// ---------------------------------------------------------------------------
// CreateCellInput — input struct for cell creation
// ---------------------------------------------------------------------------

/// Input for creating a new execution cell.
#[derive(Debug, Clone)]
pub struct CreateCellInput {
    pub label: String,
    pub function: CellFunction,
    pub zone: String,
    pub epoch: SecurityEpoch,
    pub trust_level: TrustLevel,
    pub authority_envelope: BTreeSet<String>,
}

// ---------------------------------------------------------------------------
// CellRegistry — manages execution cells
// ---------------------------------------------------------------------------

/// Registry of attested execution cells.
///
/// Provides CRUD operations, lifecycle management, and lookup by
/// function type.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CellRegistry {
    /// All registered cells, keyed by cell_id display string.
    cells: BTreeMap<String, ExecutionCell>,
    /// Index: function → cell_ids.
    function_index: BTreeMap<CellFunction, BTreeSet<String>>,
    /// Index: zone → cell_ids.
    zone_index: BTreeMap<String, BTreeSet<String>>,
    /// Audit events.
    events: Vec<CellEvent>,
    /// Next event sequence number.
    next_seq: u64,
    /// A registry-wide revocation outlives suspension and a snapshot round trip.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    revoked_signers: BTreeSet<String>,
}

/// Audit event types for cell operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CellEventType {
    /// Cell was created.
    Created,
    /// Cell was measured.
    Measured,
    /// Cell was attested.
    Attested,
    /// Cell became active.
    Activated,
    /// Cell was suspended.
    Suspended { reason: String },
    /// Cell was decommissioned.
    Decommissioned { reason: String },
    /// Attestation fallback activated.
    FallbackActivated { reason: String },
    /// Re-attestation succeeded.
    ReattestationSucceeded,
}

/// A timestamped cell audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CellEvent {
    /// Monotonic sequence number.
    pub seq: u64,
    /// Timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Security epoch.
    pub epoch: SecurityEpoch,
    /// Cell identifier.
    pub cell_id: String,
    /// Event payload.
    pub event_type: CellEventType,
}

impl CellRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            cells: BTreeMap::new(),
            function_index: BTreeMap::new(),
            zone_index: BTreeMap::new(),
            events: Vec::new(),
            next_seq: 0,
            revoked_signers: BTreeSet::new(),
        }
    }

    /// Create and register a new cell in Provisioning state.
    pub fn create_cell(
        &mut self,
        input: CreateCellInput,
        timestamp_ns: u64,
    ) -> Result<EngineObjectId, CellError> {
        if input.label.trim().is_empty() {
            return Err(CellError::EmptyLabel);
        }
        if input.zone.trim().is_empty() {
            return Err(CellError::EmptyZone);
        }
        if input.authority_envelope.is_empty() {
            return Err(CellError::EmptyAuthority);
        }

        // Derive deterministic cell ID.
        let mut canonical = Vec::new();
        canonical.extend_from_slice(input.label.as_bytes());
        canonical.extend_from_slice(input.zone.as_bytes());
        canonical.extend_from_slice(&input.epoch.as_u64().to_be_bytes());
        canonical.push(input.function as u8);
        let cell_id = engine_object_id::derive_id(
            ObjectDomain::Attestation,
            &input.zone,
            &cell_schema_id(),
            &canonical,
        )
        .map_err(|e| CellError::IdDerivation(e.to_string()))?;

        let cell_id_str = format!("{cell_id}");
        if self.cells.contains_key(&cell_id_str) {
            return Err(CellError::Duplicate {
                cell_id: cell_id_str,
            });
        }

        let cell = ExecutionCell {
            cell_id: cell_id.clone(),
            label: input.label,
            function: input.function,
            lifecycle: CellLifecycle::Provisioning,
            epoch: input.epoch,
            zone: input.zone.clone(),
            measurement: None,
            attestation: None,
            trust_level: input.trust_level,
            transition_receipts: Vec::new(),
            authority_envelope: input.authority_envelope,
        };

        self.function_index
            .entry(input.function)
            .or_default()
            .insert(cell_id_str.clone());
        self.zone_index
            .entry(input.zone)
            .or_default()
            .insert(cell_id_str.clone());
        self.cells.insert(cell_id_str.clone(), cell);

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch: input.epoch,
            cell_id: cell_id_str,
            event_type: CellEventType::Created,
        });

        Ok(cell_id)
    }

    /// Measure a provisioned cell or replace a suspended cell's measurement.
    pub fn measure_cell(
        &mut self,
        cell_id: &str,
        measurement: MeasurementDigest,
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Result<(), CellError> {
        let cell = self
            .cells
            .get_mut(cell_id)
            .ok_or_else(|| CellError::NotFound {
                cell_id: cell_id.to_string(),
            })?;

        if !cell.lifecycle.allows_transition(CellLifecycle::Measured) {
            return Err(CellError::InvalidTransition {
                from: cell.lifecycle,
                to: CellLifecycle::Measured,
            });
        }

        cell.measurement = Some(measurement);
        cell.attestation = None;
        let receipt = LifecycleReceipt {
            from_state: cell.lifecycle,
            to_state: CellLifecycle::Measured,
            timestamp_ns,
            epoch,
            reason: "measurement recorded".to_string(),
            signature_bytes: Vec::new(),
        };
        cell.lifecycle = CellLifecycle::Measured;
        cell.epoch = epoch;
        cell.transition_receipts.push(receipt);

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch,
            cell_id: cell_id.to_string(),
            event_type: CellEventType::Measured,
        });

        Ok(())
    }

    fn verify_quote(
        cell: &ExecutionCell,
        quote: &AttestationQuote,
        backend: &dyn TrustRootBackend,
        expected_nonce: &[u8; 32],
        timestamp_ns: u64,
        revoked_signers: &BTreeSet<String>,
    ) -> Result<(), CellError> {
        let measurement = cell.measurement.as_ref().ok_or(CellError::NotMeasured)?;
        let verification = backend.verify(quote, measurement, expected_nonce, timestamp_ns);
        match verification {
            VerificationResult::Valid => {}
            VerificationResult::SignerRevoked { key_id } => {
                return Err(CellError::TrustRootRevoked { key_id });
            }
            other => {
                return Err(CellError::AttestationFailed {
                    reason: other.to_string(),
                });
            }
        }
        if revoked_signers.contains(&quote.signer_key_id) {
            return Err(CellError::TrustRootRevoked {
                key_id: quote.signer_key_id.clone(),
            });
        }
        if quote.platform != backend.platform()
            || measurement.platform != quote.platform
            || quote.trust_level != backend.trust_level()
            || quote.trust_level < cell.trust_level
        {
            return Err(CellError::AttestationFailed {
                reason: "incompatible attestation platform or trust level".into(),
            });
        }
        Ok(())
    }

    /// Authenticate a measured or suspended cell before publishing its quote.
    /// The caller supplies the trusted verifier and independently issued
    /// challenge. Neither may be selected from fields of the received quote.
    pub fn attest_cell(
        &mut self,
        cell_id: &str,
        quote: AttestationQuote,
        backend: &dyn TrustRootBackend,
        expected_nonce: &[u8; 32],
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Result<(), CellError> {
        let cell = self
            .cells
            .get_mut(cell_id)
            .ok_or_else(|| CellError::NotFound {
                cell_id: cell_id.to_string(),
            })?;

        if !cell.lifecycle.allows_transition(CellLifecycle::Attested) {
            return Err(CellError::InvalidTransition {
                from: cell.lifecycle,
                to: CellLifecycle::Attested,
            });
        }

        Self::verify_quote(
            cell,
            &quote,
            backend,
            expected_nonce,
            timestamp_ns,
            &self.revoked_signers,
        )?;
        let from_state = cell.lifecycle;
        cell.attestation = Some(quote);
        let receipt = LifecycleReceipt {
            from_state,
            to_state: CellLifecycle::Attested,
            timestamp_ns,
            epoch,
            reason: "attestation quote recorded".to_string(),
            signature_bytes: Vec::new(),
        };
        cell.lifecycle = CellLifecycle::Attested;
        cell.epoch = epoch;
        cell.transition_receipts.push(receipt);

        let event_type = if from_state == CellLifecycle::Suspended {
            CellEventType::ReattestationSucceeded
        } else {
            CellEventType::Attested
        };

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch,
            cell_id: cell_id.to_string(),
            event_type,
        });

        Ok(())
    }

    /// Check the original challenge again at activation. A recorded quote
    /// can expire or be revoked while the cell waits to become active.
    pub fn activate_cell(
        &mut self,
        cell_id: &str,
        backend: &dyn TrustRootBackend,
        expected_nonce: &[u8; 32],
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Result<(), CellError> {
        let cell = self
            .cells
            .get_mut(cell_id)
            .ok_or_else(|| CellError::NotFound {
                cell_id: cell_id.to_string(),
            })?;

        if !cell.lifecycle.allows_transition(CellLifecycle::Active) {
            return Err(CellError::InvalidTransition {
                from: cell.lifecycle,
                to: CellLifecycle::Active,
            });
        }

        let quote = cell
            .attestation
            .as_ref()
            .ok_or_else(|| CellError::AttestationFailed {
                reason: "missing attestation quote".into(),
            })?;
        Self::verify_quote(
            cell,
            quote,
            backend,
            expected_nonce,
            timestamp_ns,
            &self.revoked_signers,
        )?;
        let receipt = LifecycleReceipt {
            from_state: cell.lifecycle,
            to_state: CellLifecycle::Active,
            timestamp_ns,
            epoch,
            reason: "cell activated".to_string(),
            signature_bytes: Vec::new(),
        };
        cell.lifecycle = CellLifecycle::Active;
        cell.epoch = epoch;
        cell.transition_receipts.push(receipt);

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch,
            cell_id: cell_id.to_string(),
            event_type: CellEventType::Activated,
        });

        Ok(())
    }

    /// Suspend a cell (transitions Active → Suspended).
    pub fn suspend_cell(
        &mut self,
        cell_id: &str,
        reason: &str,
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Result<(), CellError> {
        let cell = self
            .cells
            .get_mut(cell_id)
            .ok_or_else(|| CellError::NotFound {
                cell_id: cell_id.to_string(),
            })?;

        if !cell.lifecycle.allows_transition(CellLifecycle::Suspended) {
            return Err(CellError::InvalidTransition {
                from: cell.lifecycle,
                to: CellLifecycle::Suspended,
            });
        }

        let receipt = LifecycleReceipt {
            from_state: cell.lifecycle,
            to_state: CellLifecycle::Suspended,
            timestamp_ns,
            epoch,
            reason: reason.to_string(),
            signature_bytes: Vec::new(),
        };
        cell.lifecycle = CellLifecycle::Suspended;
        cell.epoch = epoch;
        cell.transition_receipts.push(receipt);

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch,
            cell_id: cell_id.to_string(),
            event_type: CellEventType::Suspended {
                reason: reason.to_string(),
            },
        });

        Ok(())
    }

    /// Decommission a cell (final state, from Active or Suspended).
    pub fn decommission_cell(
        &mut self,
        cell_id: &str,
        reason: &str,
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Result<(), CellError> {
        let cell = self
            .cells
            .get_mut(cell_id)
            .ok_or_else(|| CellError::NotFound {
                cell_id: cell_id.to_string(),
            })?;

        if !cell
            .lifecycle
            .allows_transition(CellLifecycle::Decommissioned)
        {
            return Err(CellError::InvalidTransition {
                from: cell.lifecycle,
                to: CellLifecycle::Decommissioned,
            });
        }

        let receipt = LifecycleReceipt {
            from_state: cell.lifecycle,
            to_state: CellLifecycle::Decommissioned,
            timestamp_ns,
            epoch,
            reason: reason.to_string(),
            signature_bytes: Vec::new(),
        };
        cell.lifecycle = CellLifecycle::Decommissioned;
        cell.epoch = epoch;
        cell.transition_receipts.push(receipt);

        self.emit_event(CellEvent {
            seq: 0,
            timestamp_ns,
            epoch,
            cell_id: cell_id.to_string(),
            event_type: CellEventType::Decommissioned {
                reason: reason.to_string(),
            },
        });

        Ok(())
    }

    /// Remember a signer revocation and suspend its currently active cells.
    pub fn revoke_trust_root(
        &mut self,
        revoked_key_id: &str,
        timestamp_ns: u64,
        epoch: SecurityEpoch,
    ) -> Vec<String> {
        self.revoked_signers.insert(revoked_key_id.to_owned());
        let mut suspended: Vec<_> = self
            .cells
            .iter()
            .filter(|(_, cell)| {
                cell.lifecycle == CellLifecycle::Active
                    && cell
                        .attestation
                        .as_ref()
                        .is_some_and(|q| q.signer_key_id == revoked_key_id)
            })
            .map(|(id, _)| id.clone())
            .collect();
        let reason = format!("trust root revoked: {revoked_key_id}");
        suspended.retain(|id| self.suspend_cell(id, &reason, timestamp_ns, epoch).is_ok());
        suspended
    }

    /// Get a cell by ID.
    pub fn get(&self, cell_id: &str) -> Option<&ExecutionCell> {
        self.cells.get(cell_id)
    }

    /// Get all cells with a specific function.
    pub fn cells_by_function(&self, function: CellFunction) -> Vec<&ExecutionCell> {
        self.function_index
            .get(&function)
            .map(|ids| ids.iter().filter_map(|id| self.cells.get(id)).collect())
            .unwrap_or_default()
    }

    /// Get all active cells.
    pub fn active_cells(&self) -> Vec<&ExecutionCell> {
        self.cells
            .values()
            .filter(|c| c.lifecycle.is_operational())
            .collect()
    }

    /// Get all cells in a zone.
    pub fn cells_in_zone(&self, zone: &str) -> Vec<&ExecutionCell> {
        self.zone_index
            .get(zone)
            .map(|ids| ids.iter().filter_map(|id| self.cells.get(id)).collect())
            .unwrap_or_default()
    }

    /// Total cell count.
    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }

    /// All audit events.
    pub fn events(&self) -> &[CellEvent] {
        &self.events
    }

    fn emit_event(&mut self, mut event: CellEvent) {
        event.seq = self.next_seq;
        self.next_seq += 1;
        self.events.push(event);
    }
}

impl Default for CellRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// FallbackPolicy — degradation behavior on attestation failure
// ---------------------------------------------------------------------------

/// Policy governing degradation when attestation fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FallbackPolicy {
    /// Whether automatic fallback is enabled.
    pub auto_fallback: bool,
    /// High-impact actions that require attestation (degrade to safe mode
    /// when attestation is unavailable).
    pub high_impact_actions: BTreeSet<String>,
    /// Safe mode: challenge before allowing high-impact actions.
    pub challenge_on_fallback: bool,
    /// Safe mode: sandbox extensions on fallback.
    pub sandbox_on_fallback: bool,
}

impl Default for FallbackPolicy {
    fn default() -> Self {
        Self {
            auto_fallback: true,
            high_impact_actions: BTreeSet::new(),
            challenge_on_fallback: true,
            sandbox_on_fallback: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_epoch() -> SecurityEpoch {
        SecurityEpoch::from_raw(42)
    }

    fn test_trust_root() -> SoftwareTrustRoot {
        SoftwareTrustRoot::new("test-key-1", 12345)
    }

    fn default_cell_input() -> CreateCellInput {
        let mut auth = BTreeSet::new();
        auth.insert("sign_receipts".to_string());
        auth.insert("emit_evidence".to_string());
        CreateCellInput {
            label: "receipt-signer-1".to_string(),
            function: CellFunction::DecisionReceiptSigner,
            zone: "production".to_string(),
            epoch: test_epoch(),
            trust_level: TrustLevel::SoftwareOnly,
            authority_envelope: auth,
        }
    }

    fn test_measurement(root: &SoftwareTrustRoot) -> MeasurementDigest {
        root.measure(
            b"cell-code-v1",
            b"cell-config-v1",
            b"cell-policy-v1",
            b"evidence-schema-v1",
            "1.0.0",
        )
    }

    fn test_quote(
        root: &SoftwareTrustRoot,
        measurement: &MeasurementDigest,
        nonce: [u8; 32],
        issued_at_ns: u64,
        validity_window_ns: u64,
    ) -> AttestationQuote {
        root.attest(measurement, nonce, validity_window_ns, issued_at_ns)
    }

    // --- CellLifecycle ---

    #[test]
    fn lifecycle_display() {
        assert_eq!(CellLifecycle::Provisioning.to_string(), "provisioning");
        assert_eq!(CellLifecycle::Measured.to_string(), "measured");
        assert_eq!(CellLifecycle::Attested.to_string(), "attested");
        assert_eq!(CellLifecycle::Active.to_string(), "active");
        assert_eq!(CellLifecycle::Suspended.to_string(), "suspended");
        assert_eq!(CellLifecycle::Decommissioned.to_string(), "decommissioned");
    }

    #[test]
    fn lifecycle_operational() {
        assert!(!CellLifecycle::Provisioning.is_operational());
        assert!(!CellLifecycle::Measured.is_operational());
        assert!(!CellLifecycle::Attested.is_operational());
        assert!(CellLifecycle::Active.is_operational());
        assert!(!CellLifecycle::Suspended.is_operational());
        assert!(!CellLifecycle::Decommissioned.is_operational());
    }

    #[test]
    fn lifecycle_allows_reattestation() {
        assert!(!CellLifecycle::Provisioning.allows_reattestation());
        assert!(CellLifecycle::Measured.allows_reattestation());
        assert!(!CellLifecycle::Attested.allows_reattestation());
        assert!(!CellLifecycle::Active.allows_reattestation());
        assert!(CellLifecycle::Suspended.allows_reattestation());
        assert!(!CellLifecycle::Decommissioned.allows_reattestation());
    }

    // --- TrustLevel ---

    #[test]
    fn trust_level_ordering() {
        assert!(TrustLevel::SoftwareOnly < TrustLevel::Hybrid);
        assert!(TrustLevel::Hybrid < TrustLevel::Hardware);
    }

    #[test]
    fn trust_level_display() {
        assert_eq!(TrustLevel::SoftwareOnly.to_string(), "software-only");
        assert_eq!(TrustLevel::Hybrid.to_string(), "hybrid");
        assert_eq!(TrustLevel::Hardware.to_string(), "hardware");
    }

    // --- PlatformKind ---

    #[test]
    fn platform_display() {
        assert_eq!(PlatformKind::IntelSgx.to_string(), "intel-sgx");
        assert_eq!(PlatformKind::ArmCca.to_string(), "arm-cca");
        assert_eq!(PlatformKind::AmdSevSnp.to_string(), "amd-sev-snp");
        assert_eq!(PlatformKind::Software.to_string(), "software");
    }

    // --- MeasurementDigest ---

    #[test]
    fn measurement_deterministic() {
        let root = test_trust_root();
        let m1 = test_measurement(&root);
        let m2 = test_measurement(&root);
        assert_eq!(m1, m2);
        assert_eq!(m1.composite_hash(), m2.composite_hash());
    }

    #[test]
    fn measurement_different_inputs_differ() {
        let root = test_trust_root();
        let m1 = root.measure(b"code-a", b"config", b"policy", b"schema", "1.0");
        let m2 = root.measure(b"code-b", b"config", b"policy", b"schema", "1.0");
        assert_ne!(m1.composite_hash(), m2.composite_hash());
    }

    #[test]
    fn measurement_derive_id() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        // SAFETY: Test measurement with valid zone name should succeed
        let id = m
            .derive_id("production")
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test measurement with valid zone name should succeed
        let id2 = m
            .derive_id("production")
            .expect("operation should succeed for valid inputs");
        assert_eq!(id, id2); // Deterministic.
    }

    #[test]
    fn measurement_derive_id_different_zones() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        // SAFETY: Test measurement with valid zone names should succeed
        let id1 = m
            .derive_id("zone-a")
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test measurement with valid zone names should succeed
        let id2 = m
            .derive_id("zone-b")
            .expect("operation should succeed for valid inputs");
        assert_ne!(id1, id2);
    }

    #[test]
    fn measurement_serde_roundtrip() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        // SAFETY: MeasurementDigest derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&m).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid MeasurementDigest serialization
        let restored: MeasurementDigest =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(m, restored);
    }

    #[test]
    fn measurement_canonical_frames_runtime_version() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let canonical = m.canonical_bytes();
        let runtime_offset = 32 * 4;
        let runtime_len = "1.0.0".len() as u64;

        assert_eq!(
            &canonical[runtime_offset..runtime_offset + 8],
            &runtime_len.to_be_bytes()
        );
        assert_eq!(
            &canonical[runtime_offset + 8..runtime_offset + 13],
            b"1.0.0"
        );
        assert_eq!(canonical[runtime_offset + 13], PlatformKind::Software as u8);
        assert_eq!(canonical.len(), runtime_offset + 8 + "1.0.0".len() + 1);
    }

    // --- AttestationQuote ---

    #[test]
    fn quote_freshness() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let quote = test_quote(&root, &m, [1u8; 32], 100, 1_000_000_000);

        assert!(quote.is_fresh_at(100));
        assert!(quote.is_fresh_at(1_000_000_100));
        assert!(!quote.is_fresh_at(1_000_000_101));
    }

    #[test]
    fn quote_serde_roundtrip() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let quote = test_quote(&root, &m, [2u8; 32], 200, 5_000_000);
        // SAFETY: AttestationQuote derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&quote).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid AttestationQuote serialization
        let restored: AttestationQuote =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(quote, restored);
    }

    #[test]
    fn quote_signature_payload_frames_signer_key_id() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let quote = test_quote(&root, &m, [2u8; 32], 200, 5_000_000);
        let payload = quote.signature_payload();
        let signer = b"test-key-1";
        let signer_len = signer.len() as u64;
        let suffix_start = payload.len() - 8 - signer.len();

        assert_eq!(
            &payload[suffix_start..suffix_start + 8],
            &signer_len.to_be_bytes()
        );
        assert_eq!(&payload[suffix_start + 8..], signer);
    }

    // --- VerificationResult ---

    #[test]
    fn verification_result_display() {
        assert_eq!(VerificationResult::Valid.to_string(), "valid");
        assert_eq!(
            VerificationResult::SignatureInvalid.to_string(),
            "signature-invalid"
        );
        assert_eq!(
            VerificationResult::NonceMismatch.to_string(),
            "nonce-mismatch"
        );
    }

    #[test]
    fn verification_is_valid() {
        assert!(VerificationResult::Valid.is_valid());
        assert!(!VerificationResult::NonceMismatch.is_valid());
    }

    // --- SoftwareTrustRoot ---

    #[test]
    fn software_root_trust_level() {
        let root = test_trust_root();
        assert_eq!(root.trust_level(), TrustLevel::SoftwareOnly);
        assert_eq!(root.platform(), PlatformKind::Software);
    }

    #[test]
    fn software_root_measure_and_verify_happy_path() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [42u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 10_000_000);

        let result = root.verify(&quote, &m, &nonce, 5000);
        assert_eq!(result, VerificationResult::Valid);
    }

    #[test]
    fn software_root_verify_expired() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [1u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 100);

        let result = root.verify(&quote, &m, &nonce, 2000);
        assert!(matches!(result, VerificationResult::Expired { .. }));
    }

    #[test]
    fn software_root_verify_nonce_mismatch() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [1u8; 32];
        let wrong_nonce = [2u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 10_000);

        let result = root.verify(&quote, &m, &wrong_nonce, 1500);
        assert_eq!(result, VerificationResult::NonceMismatch);
    }

    #[test]
    fn software_root_verify_measurement_mismatch() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [1u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 10_000);

        let different_m = root.measure(b"other-code", b"config", b"policy", b"schema", "2.0");
        let result = root.verify(&quote, &different_m, &nonce, 1500);
        assert!(matches!(
            result,
            VerificationResult::MeasurementMismatch { .. }
        ));
    }

    #[test]
    fn software_root_verify_revoked_key() {
        let mut root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [1u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 10_000);

        root.revoke_key("test-key-1");
        let result = root.verify(&quote, &m, &nonce, 1500);
        assert!(matches!(result, VerificationResult::SignerRevoked { .. }));
    }

    #[test]
    fn software_root_verify_tampered_signature() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [1u8; 32];
        let mut quote = test_quote(&root, &m, nonce, 1000, 10_000);
        // Tamper with signature.
        if let Some(byte) = quote.signature_bytes.first_mut() {
            *byte ^= 0xFF;
        }

        let result = root.verify(&quote, &m, &nonce, 1500);
        assert_eq!(result, VerificationResult::SignatureInvalid);
    }

    #[test]
    fn software_root_verify_tampered_issued_at_rejected() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [3u8; 32];
        let mut quote = test_quote(&root, &m, nonce, 1000, 10_000);
        quote.issued_at_ns = 2500;

        let result = root.verify(&quote, &m, &nonce, 2600);
        assert_eq!(result, VerificationResult::SignatureInvalid);
    }

    #[test]
    fn software_root_verify_tampered_quote_metadata_rejected() {
        let root = test_trust_root();
        let m = test_measurement(&root);
        let nonce = [4u8; 32];
        let quote = test_quote(&root, &m, nonce, 1000, 10_000);

        let mut tampered_trust = quote.clone();
        tampered_trust.trust_level = TrustLevel::Hardware;
        assert_eq!(
            root.verify(&tampered_trust, &m, &nonce, 1500),
            VerificationResult::SignatureInvalid
        );

        let mut tampered_platform = quote.clone();
        tampered_platform.platform = PlatformKind::IntelSgx;
        assert_eq!(
            root.verify(&tampered_platform, &m, &nonce, 1500),
            VerificationResult::SignatureInvalid
        );

        let mut tampered_signer = quote;
        tampered_signer.signer_key_id = "other-key".to_string();
        assert_eq!(
            root.verify(&tampered_signer, &m, &nonce, 1500),
            VerificationResult::SignatureInvalid
        );
    }

    #[test]
    fn software_root_verify_wrong_root_key_rejected_even_with_same_secret() {
        let root = SoftwareTrustRoot::new("key-a", 77);
        let mismatched_root = SoftwareTrustRoot::new("key-b", 77);
        let m = test_measurement(&root);
        let nonce = [5u8; 32];
        let quote = root.attest(&m, nonce, 10_000, 1000);

        let result = mismatched_root.verify(&quote, &m, &nonce, 1500);
        assert_eq!(result, VerificationResult::SignatureInvalid);
    }

    // --- CellFunction ---

    #[test]
    fn cell_function_display() {
        assert_eq!(
            CellFunction::DecisionReceiptSigner.to_string(),
            "decision-receipt-signer"
        );
        assert_eq!(
            CellFunction::EvidenceAccumulator.to_string(),
            "evidence-accumulator"
        );
        assert_eq!(
            CellFunction::PolicyEvaluator.to_string(),
            "policy-evaluator"
        );
        assert_eq!(CellFunction::ProofValidator.to_string(), "proof-validator");
        assert_eq!(
            CellFunction::ExtensionRuntime.to_string(),
            "extension-runtime"
        );
    }

    // --- CellError ---

    #[test]
    fn cell_error_display_coverage() {
        let errors = [
            CellError::IdDerivation("test".to_string()),
            CellError::NotFound {
                cell_id: "abc".to_string(),
            },
            CellError::Duplicate {
                cell_id: "def".to_string(),
            },
            CellError::InvalidTransition {
                from: CellLifecycle::Active,
                to: CellLifecycle::Provisioning,
            },
            CellError::NotOperational {
                lifecycle: CellLifecycle::Suspended,
            },
            CellError::AttestationFailed {
                reason: "expired".to_string(),
            },
            CellError::NotMeasured,
            CellError::TrustRootRevoked {
                key_id: "key-1".to_string(),
            },
            CellError::EmptyLabel,
            CellError::EmptyZone,
            CellError::EmptyAuthority,
        ];
        for e in &errors {
            let s = e.to_string();
            assert!(!s.is_empty(), "error display should not be empty: {e:?}");
        }
    }

    // --- CellRegistry ---

    #[test]
    fn create_cell_happy_path() {
        let mut reg = CellRegistry::new();
        // SAFETY: Test setup ensures create_cell succeeds with valid inputs
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        assert_eq!(reg.cell_count(), 1);

        // SAFETY: Cell was just created successfully, so get() with its ID cannot fail
        let cell = reg
            .get(&format!("{cell_id}"))
            .expect("operation should succeed for valid inputs");
        assert_eq!(cell.lifecycle, CellLifecycle::Provisioning);
        assert_eq!(cell.function, CellFunction::DecisionReceiptSigner);
        assert_eq!(cell.zone, "production");
    }

    #[test]
    fn create_cell_rejects_empty_label() {
        let mut reg = CellRegistry::new();
        let mut input = default_cell_input();
        input.label = "  ".to_string();
        assert!(matches!(
            reg.create_cell(input, 1_000),
            Err(CellError::EmptyLabel)
        ));
    }

    #[test]
    fn create_cell_rejects_empty_zone() {
        let mut reg = CellRegistry::new();
        let mut input = default_cell_input();
        input.zone = String::new();
        assert!(matches!(
            reg.create_cell(input, 1_000),
            Err(CellError::EmptyZone)
        ));
    }

    #[test]
    fn create_cell_rejects_empty_authority() {
        let mut reg = CellRegistry::new();
        let mut input = default_cell_input();
        input.authority_envelope = BTreeSet::new();
        assert!(matches!(
            reg.create_cell(input, 1_000),
            Err(CellError::EmptyAuthority)
        ));
    }

    #[test]
    fn create_cell_rejects_duplicate() {
        let mut reg = CellRegistry::new();
        reg.create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        assert!(matches!(
            reg.create_cell(default_cell_input(), 2_000),
            Err(CellError::Duplicate { .. })
        ));
    }

    #[test]
    fn create_cell_deterministic_id() {
        let mut reg1 = CellRegistry::new();
        let mut reg2 = CellRegistry::new();
        let id1 = reg1
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let id2 = reg2
            .create_cell(default_cell_input(), 2_000)
            .expect("operation should succeed for valid inputs");
        assert_eq!(id1, id2);
    }

    // --- Lifecycle transitions ---

    #[test]
    fn full_lifecycle_happy_path() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();
        // SAFETY: Test setup ensures create_cell succeeds with valid inputs
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");

        // Measure.
        let measurement = test_measurement(&root);
        // SAFETY: Cell was just created, so measure_cell with valid inputs will succeed
        reg.measure_cell(&cid, measurement.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: Cell exists and measure_cell just succeeded, so get() cannot fail
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Measured
        );

        // Attest.
        let nonce = [7u8; 32];
        let quote = root.attest(&measurement, nonce, 10_000_000, 2_000);
        // SAFETY: attest_cell cannot fail with valid test inputs
        reg.attest_cell(&cid, quote, &root, &nonce, 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Attested
        );

        // Activate.
        // SAFETY: activate_cell cannot fail with valid test inputs
        reg.activate_cell(&cid, &root, &nonce, 4_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Active
        );
        // SAFETY: get cannot fail for existing cell ID
        assert!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle
                .is_operational()
        );

        // Decommission.
        // SAFETY: decommission_cell cannot fail with valid test inputs
        reg.decommission_cell(&cid, "end of life", 5_000, epoch)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            // SAFETY: get cannot fail for existing cell ID
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Decommissioned
        );
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .transition_receipts
                .len(),
            4
        );
    }

    #[test]
    fn suspend_and_reattest_flow() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();
        // SAFETY: create_cell cannot fail with valid test inputs
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");

        // Go to Active.
        let m = test_measurement(&root);
        // SAFETY: measure_cell cannot fail with valid test inputs
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        // SAFETY: attest_cell cannot fail with valid test inputs
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: activate_cell cannot fail with valid test inputs
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");

        // Suspend.
        // SAFETY: suspend_cell cannot fail with valid test inputs
        reg.suspend_cell(&cid, "trust root update", 5_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Suspended
        );

        // Re-attest from Suspended.
        let q2 = root.attest(&m, [2u8; 32], 10_000_000, 5_000);
        // SAFETY: attest_cell cannot fail with valid test inputs
        reg.attest_cell(&cid, q2, &root, &[2; 32], 6_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Attested
        );

        // Re-activate.
        // SAFETY: activate_cell cannot fail with valid test inputs
        reg.activate_cell(&cid, &root, &[2; 32], 7_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: get cannot fail for existing cell ID
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Active
        );
    }

    #[test]
    fn invalid_transition_provisioning_to_active() {
        let mut reg = CellRegistry::new();
        // SAFETY: create_cell cannot fail with valid test inputs
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        assert!(matches!(
            reg.activate_cell(&cid, &test_trust_root(), &[1; 32], 2_000, test_epoch()),
            Err(CellError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn invalid_transition_measured_to_active() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        reg.measure_cell(&cid, test_measurement(&root), 2_000, test_epoch())
            .expect("operation should succeed for valid inputs");
        assert!(matches!(
            reg.activate_cell(&cid, &root, &[1; 32], 3_000, test_epoch()),
            Err(CellError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn invalid_transition_suspend_from_provisioning() {
        let mut reg = CellRegistry::new();
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        assert!(matches!(
            reg.suspend_cell(&cid, "test", 2_000, test_epoch()),
            Err(CellError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn decommission_from_suspended() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();
        // SAFETY: Test-only unwrap with valid cell input
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");

        let m = test_measurement(&root);
        // SAFETY: Test-only unwrap with valid cell ID and measurement
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        // SAFETY: Test-only unwrap with valid cell ID and attestation
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid cell ID
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid cell ID
        reg.suspend_cell(&cid, "test", 5_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid cell ID
        reg.decommission_cell(&cid, "permanent removal", 6_000, epoch)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            // SAFETY: Test-only unwrap, cell was just created and decommissioned
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Decommissioned
        );
    }

    #[test]
    fn cell_not_found() {
        let mut reg = CellRegistry::new();
        assert!(matches!(
            reg.measure_cell(
                "nonexistent",
                test_measurement(&test_trust_root()),
                1_000,
                test_epoch()
            ),
            Err(CellError::NotFound { .. })
        ));
    }

    // --- Trust root revocation ---

    #[test]
    fn revoke_trust_root_suspends_active_cells() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        // Create and activate cell.
        // SAFETY: Test-only unwrap with valid cell input
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        // SAFETY: Test-only unwrap with valid cell ID and measurement
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        // SAFETY: Test-only unwrap with valid cell ID and attestation
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test-only unwrap with valid cell ID
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");

        // Revoke trust root.
        let suspended = reg.revoke_trust_root("test-key-1", 5_000, epoch);
        assert_eq!(suspended.len(), 1);
        // SAFETY: Test-only unwrap, cell was just created and suspended by trust root revocation
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Suspended
        );
    }

    #[test]
    fn revoke_trust_root_ignores_non_matching_cells() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");

        let suspended = reg.revoke_trust_root("other-key", 5_000, epoch);
        assert!(suspended.is_empty());
        assert_eq!(
            reg.get(&cid)
                .expect("operation should succeed for valid inputs")
                .lifecycle,
            CellLifecycle::Active
        );
    }

    // --- Registry lookups ---

    #[test]
    fn cells_by_function_lookup() {
        let mut reg = CellRegistry::new();
        reg.create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");

        let mut input2 = default_cell_input();
        input2.label = "evidence-accumulator-1".to_string();
        input2.function = CellFunction::EvidenceAccumulator;
        // SAFETY: create_cell cannot fail with valid test inputs
        reg.create_cell(input2, 2_000)
            .expect("operation should succeed for valid inputs");

        assert_eq!(
            reg.cells_by_function(CellFunction::DecisionReceiptSigner)
                .len(),
            1
        );
        assert_eq!(
            reg.cells_by_function(CellFunction::EvidenceAccumulator)
                .len(),
            1
        );
        assert_eq!(
            reg.cells_by_function(CellFunction::PolicyEvaluator).len(),
            0
        );
    }

    #[test]
    fn cells_in_zone_lookup() {
        let mut reg = CellRegistry::new();
        // SAFETY: create_cell cannot fail with valid test inputs
        reg.create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");

        let mut input2 = default_cell_input();
        input2.label = "staging-cell".to_string();
        input2.zone = "staging".to_string();
        // SAFETY: create_cell cannot fail with valid test inputs
        reg.create_cell(input2, 2_000)
            .expect("operation should succeed for valid inputs");

        assert_eq!(reg.cells_in_zone("production").len(), 1);
        assert_eq!(reg.cells_in_zone("staging").len(), 1);
        assert_eq!(reg.cells_in_zone("dev").len(), 0);
    }

    #[test]
    fn active_cells_filters_correctly() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        // SAFETY: create_cell cannot fail with valid test inputs
        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        // SAFETY: measure_cell cannot fail with valid test inputs
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        // SAFETY: attest_cell cannot fail with valid test inputs
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        // SAFETY: activate_cell cannot fail with valid test inputs
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");

        // Create a second cell that stays in Provisioning.
        let mut input2 = default_cell_input();
        input2.label = "other".to_string();
        // SAFETY: create_cell cannot fail with valid test inputs
        reg.create_cell(input2, 5_000)
            .expect("operation should succeed for valid inputs");

        assert_eq!(reg.active_cells().len(), 1);
    }

    // --- Events ---

    #[test]
    fn registry_emits_events_for_lifecycle() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");

        assert_eq!(reg.events().len(), 4);
        assert!(matches!(reg.events()[0].event_type, CellEventType::Created));
        assert!(matches!(
            reg.events()[1].event_type,
            CellEventType::Measured
        ));
        assert!(matches!(
            reg.events()[2].event_type,
            CellEventType::Attested
        ));
        assert!(matches!(
            reg.events()[3].event_type,
            CellEventType::Activated
        ));
    }

    #[test]
    fn reattestation_emits_correct_event() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");
        let q = root.attest(&m, [1u8; 32], 10_000_000, 2_000);
        reg.attest_cell(&cid, q, &root, &[1; 32], 3_000, epoch)
            .expect("operation should succeed for valid inputs");
        reg.activate_cell(&cid, &root, &[1; 32], 4_000, epoch)
            .expect("operation should succeed for valid inputs");
        reg.suspend_cell(&cid, "test", 5_000, epoch)
            .expect("operation should succeed for valid inputs");

        // Re-attest from suspended.
        let q2 = root.attest(&m, [2u8; 32], 10_000_000, 5_000);
        reg.attest_cell(&cid, q2, &root, &[2; 32], 6_000, epoch)
            .expect("operation should succeed for valid inputs");

        let events = reg.events();
        let last = &events[events.len() - 1];
        assert!(matches!(
            last.event_type,
            CellEventType::ReattestationSucceeded
        ));
    }

    // --- Serde round-trips ---

    #[test]
    fn cell_serde_roundtrip() {
        let mut reg = CellRegistry::new();
        let root = test_trust_root();
        let epoch = test_epoch();

        let cell_id = reg
            .create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        let cid = format!("{cell_id}");
        let m = test_measurement(&root);
        reg.measure_cell(&cid, m.clone(), 2_000, epoch)
            .expect("operation should succeed for valid inputs");

        // SAFETY: Test-only unwrap, cell was just created and measured
        let cell = reg
            .get(&cid)
            .expect("operation should succeed for valid inputs");
        // SAFETY: to_string cannot fail on derived Serialize struct
        let json = serde_json::to_string(cell).expect("serialize derived Serialize");
        // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
        let restored: ExecutionCell =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(*cell, restored);
    }

    #[test]
    fn registry_serde_roundtrip() {
        let mut reg = CellRegistry::new();
        // SAFETY: Test-only unwrap with valid cell input
        reg.create_cell(default_cell_input(), 1_000)
            .expect("operation should succeed for valid inputs");
        // SAFETY: to_string cannot fail on derived Serialize struct
        let json = serde_json::to_string(&reg).expect("serialize derived Serialize");
        // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
        let restored: CellRegistry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.cell_count(), 1);
    }

    #[test]
    fn software_trust_root_serde_roundtrip() {
        let root = test_trust_root();
        let json = serde_json::to_string(&root).expect("serialize derived Serialize");
        let restored: SoftwareTrustRoot =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(root.key_id, restored.key_id);
        assert_eq!(root.secret_key_bytes, restored.secret_key_bytes);
    }

    #[test]
    fn verification_result_serde_roundtrip() {
        let results = vec![
            VerificationResult::Valid,
            VerificationResult::SignatureInvalid,
            VerificationResult::NonceMismatch,
            VerificationResult::Expired {
                issued_at_ns: 100,
                validity_window_ns: 50,
                checked_at_ns: 200,
            },
            VerificationResult::SignerRevoked {
                key_id: "k1".to_string(),
            },
        ];
        for r in &results {
            let json = serde_json::to_string(r).expect("serialize derived Serialize");
            let restored: VerificationResult =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*r, restored);
        }
    }

    #[test]
    fn fallback_policy_defaults() {
        let fp = FallbackPolicy::default();
        assert!(fp.auto_fallback);
        assert!(fp.challenge_on_fallback);
        assert!(fp.sandbox_on_fallback);
        assert!(fp.high_impact_actions.is_empty());
    }

    #[test]
    fn fallback_policy_serde_roundtrip() {
        let mut fp = FallbackPolicy::default();
        fp.high_impact_actions.insert("deploy".to_string());
        let json = serde_json::to_string(&fp).expect("serialize derived Serialize");
        let restored: FallbackPolicy =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(fp, restored);
    }

    #[test]
    fn cell_event_serde_roundtrip() {
        let event = CellEvent {
            seq: 0,
            timestamp_ns: 1_000,
            epoch: test_epoch(),
            cell_id: "test-cell".to_string(),
            event_type: CellEventType::Suspended {
                reason: "revoked".to_string(),
            },
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        let restored: CellEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(event, restored);
    }

    // -- Enrichment: serde roundtrips --

    #[test]
    fn cell_lifecycle_serde_roundtrip() {
        for lc in [
            CellLifecycle::Provisioning,
            CellLifecycle::Measured,
            CellLifecycle::Attested,
            CellLifecycle::Active,
            CellLifecycle::Suspended,
            CellLifecycle::Decommissioned,
        ] {
            let json = serde_json::to_string(&lc).expect("serialize derived Serialize");
            let restored: CellLifecycle =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(lc, restored);
        }
    }

    #[test]
    fn cell_function_serde_roundtrip() {
        for cf in [
            CellFunction::DecisionReceiptSigner,
            CellFunction::EvidenceAccumulator,
            CellFunction::PolicyEvaluator,
            CellFunction::ProofValidator,
            CellFunction::ExtensionRuntime,
        ] {
            let json = serde_json::to_string(&cf).expect("serialize derived Serialize");
            let restored: CellFunction =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(cf, restored);
        }
    }

    #[test]
    fn platform_kind_serde_roundtrip() {
        for pk in [
            PlatformKind::IntelSgx,
            PlatformKind::ArmCca,
            PlatformKind::AmdSevSnp,
            PlatformKind::Software,
        ] {
            let json = serde_json::to_string(&pk).expect("serialize derived Serialize");
            let restored: PlatformKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(pk, restored);
        }
    }

    #[test]
    fn trust_level_serde_roundtrip() {
        for tl in [
            TrustLevel::SoftwareOnly,
            TrustLevel::Hybrid,
            TrustLevel::Hardware,
        ] {
            let json = serde_json::to_string(&tl).expect("serialize derived Serialize");
            let restored: TrustLevel =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(tl, restored);
        }
    }

    #[test]
    fn lifecycle_receipt_serde_roundtrip() {
        let receipt = LifecycleReceipt {
            from_state: CellLifecycle::Provisioning,
            to_state: CellLifecycle::Measured,
            timestamp_ns: 1_000,
            epoch: test_epoch(),
            reason: "initial measurement".to_string(),
            signature_bytes: vec![0u8; 64],
        };
        let json = serde_json::to_string(&receipt).expect("serialize derived Serialize");
        let restored: LifecycleReceipt =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(receipt, restored);
    }

    // -- Enrichment: ordering --

    #[test]
    fn cell_lifecycle_ordering() {
        assert!(CellLifecycle::Provisioning < CellLifecycle::Measured);
        assert!(CellLifecycle::Measured < CellLifecycle::Attested);
        assert!(CellLifecycle::Attested < CellLifecycle::Active);
        assert!(CellLifecycle::Active < CellLifecycle::Suspended);
        assert!(CellLifecycle::Suspended < CellLifecycle::Decommissioned);
    }

    #[test]
    fn cell_function_ordering() {
        assert!(CellFunction::DecisionReceiptSigner < CellFunction::EvidenceAccumulator);
        assert!(CellFunction::EvidenceAccumulator < CellFunction::PolicyEvaluator);
        assert!(CellFunction::PolicyEvaluator < CellFunction::ProofValidator);
        assert!(CellFunction::ProofValidator < CellFunction::ExtensionRuntime);
    }

    #[test]
    fn platform_kind_ordering() {
        assert!(PlatformKind::IntelSgx < PlatformKind::ArmCca);
        assert!(PlatformKind::ArmCca < PlatformKind::AmdSevSnp);
        assert!(PlatformKind::AmdSevSnp < PlatformKind::Software);
    }

    // -- Enrichment: error trait --

    #[test]
    fn cell_error_is_std_error() {
        let errors: Vec<Box<dyn std::error::Error>> = vec![
            Box::new(CellError::NotMeasured),
            Box::new(CellError::EmptyLabel),
            Box::new(CellError::EmptyZone),
            Box::new(CellError::EmptyAuthority),
            Box::new(CellError::NotFound {
                cell_id: "c".to_string(),
            }),
        ];
        for e in &errors {
            assert!(!e.to_string().is_empty());
        }
    }

    // -- Enrichment: cell event type serde --

    #[test]
    fn cell_event_type_serde_roundtrip() {
        let event_types = vec![
            CellEventType::Created,
            CellEventType::Measured,
            CellEventType::Attested,
            CellEventType::Activated,
            CellEventType::Suspended {
                reason: "revoked".to_string(),
            },
            CellEventType::Decommissioned {
                reason: "end of life".to_string(),
            },
            CellEventType::FallbackActivated {
                reason: "trust root expired".to_string(),
            },
            CellEventType::ReattestationSucceeded,
        ];
        for et in &event_types {
            let json = serde_json::to_string(et).expect("serialize derived Serialize");
            let restored: CellEventType =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*et, restored);
        }
    }

    #[test]
    fn cell_lifecycle_ord() {
        assert!(CellLifecycle::Provisioning < CellLifecycle::Measured);
        assert!(CellLifecycle::Measured < CellLifecycle::Attested);
        assert!(CellLifecycle::Attested < CellLifecycle::Active);
        assert!(CellLifecycle::Active < CellLifecycle::Suspended);
        assert!(CellLifecycle::Suspended < CellLifecycle::Decommissioned);
    }

    #[test]
    fn trust_level_ord() {
        assert!(TrustLevel::SoftwareOnly < TrustLevel::Hybrid);
        assert!(TrustLevel::Hybrid < TrustLevel::Hardware);
    }

    #[test]
    fn platform_kind_ord() {
        assert!(PlatformKind::IntelSgx < PlatformKind::ArmCca);
        assert!(PlatformKind::ArmCca < PlatformKind::AmdSevSnp);
        assert!(PlatformKind::AmdSevSnp < PlatformKind::Software);
    }

    #[test]
    fn cell_function_ord() {
        assert!(CellFunction::DecisionReceiptSigner < CellFunction::EvidenceAccumulator);
        assert!(CellFunction::EvidenceAccumulator < CellFunction::PolicyEvaluator);
        assert!(CellFunction::PolicyEvaluator < CellFunction::ProofValidator);
        assert!(CellFunction::ProofValidator < CellFunction::ExtensionRuntime);
    }

    // -- Enrichment: PearlTower 2026-03-02 --

    #[test]
    fn enrichment_cell_lifecycle_copy_semantics() {
        let a = CellLifecycle::Active;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn enrichment_trust_level_copy_semantics() {
        let a = TrustLevel::Hardware;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn enrichment_platform_kind_copy_semantics() {
        let a = PlatformKind::AmdSevSnp;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn enrichment_cell_function_copy_semantics() {
        let a = CellFunction::ProofValidator;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn enrichment_cell_lifecycle_hash_in_btreeset() {
        let mut set = std::collections::BTreeSet::new();
        for v in [
            CellLifecycle::Provisioning,
            CellLifecycle::Measured,
            CellLifecycle::Attested,
            CellLifecycle::Active,
            CellLifecycle::Suspended,
            CellLifecycle::Decommissioned,
        ] {
            set.insert(v);
        }
        set.insert(CellLifecycle::Active); // duplicate
        assert_eq!(set.len(), 6);
    }

    #[test]
    fn enrichment_cell_function_hash_in_btreeset() {
        let mut set = std::collections::BTreeSet::new();
        for v in [
            CellFunction::DecisionReceiptSigner,
            CellFunction::EvidenceAccumulator,
            CellFunction::PolicyEvaluator,
            CellFunction::ProofValidator,
            CellFunction::ExtensionRuntime,
        ] {
            set.insert(v);
        }
        set.insert(CellFunction::PolicyEvaluator); // duplicate
        assert_eq!(set.len(), 5);
    }

    #[test]
    fn enrichment_lifecycle_receipt_clone_eq() {
        let r = LifecycleReceipt {
            from_state: CellLifecycle::Provisioning,
            to_state: CellLifecycle::Measured,
            timestamp_ns: 1_000,
            epoch: SecurityEpoch::GENESIS,
            reason: "initial measure".to_string(),
            signature_bytes: vec![1, 2, 3],
        };
        let c = r.clone();
        assert_eq!(r, c);
    }

    #[test]
    fn enrichment_cell_event_clone_eq() {
        let e = CellEvent {
            seq: 1,
            timestamp_ns: 5_000,
            epoch: SecurityEpoch::from_raw(2),
            cell_id: "cell-1".to_string(),
            event_type: CellEventType::Activated,
        };
        let c = e.clone();
        assert_eq!(e, c);
    }

    #[test]
    fn enrichment_json_field_presence_measurement_digest() {
        let root = SoftwareTrustRoot::new("k1", 42);
        let m = root.measure(b"code", b"cfg", b"pol", b"evi", "v1.0");
        let j = serde_json::to_string(&m).expect("serialize derived Serialize");
        assert!(j.contains("\"code_hash\""));
        assert!(j.contains("\"config_hash\""));
        assert!(j.contains("\"policy_hash\""));
        assert!(j.contains("\"evidence_schema_hash\""));
        assert!(j.contains("\"runtime_version\""));
        assert!(j.contains("\"platform\""));
    }

    #[test]
    fn enrichment_json_field_presence_cell_event() {
        let e = CellEvent {
            seq: 0,
            timestamp_ns: 100,
            epoch: SecurityEpoch::GENESIS,
            cell_id: "c-json".to_string(),
            event_type: CellEventType::Created,
        };
        let j = serde_json::to_string(&e).expect("serialize derived Serialize");
        assert!(j.contains("\"seq\""));
        assert!(j.contains("\"timestamp_ns\""));
        assert!(j.contains("\"epoch\""));
        assert!(j.contains("\"cell_id\""));
        assert!(j.contains("\"event_type\""));
    }

    #[test]
    fn enrichment_cell_error_serde_all_variants() {
        let variants = vec![
            CellError::IdDerivation("bad".to_string()),
            CellError::NotFound {
                cell_id: "c1".to_string(),
            },
            CellError::Duplicate {
                cell_id: "c2".to_string(),
            },
            CellError::InvalidTransition {
                from: CellLifecycle::Provisioning,
                to: CellLifecycle::Active,
            },
            CellError::NotOperational {
                lifecycle: CellLifecycle::Suspended,
            },
            CellError::AttestationFailed {
                reason: "expired".to_string(),
            },
            CellError::NotMeasured,
            CellError::TrustRootRevoked {
                key_id: "k-rev".to_string(),
            },
            CellError::EmptyLabel,
            CellError::EmptyZone,
            CellError::EmptyAuthority,
        ];
        for v in &variants {
            let json = serde_json::to_string(v).expect("serialize derived Serialize");
            let back: CellError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*v, back);
        }
    }

    #[test]
    fn enrichment_cell_error_source_is_none() {
        use std::error::Error as _;
        let err = CellError::NotMeasured;
        assert!(err.source().is_none());
    }

    #[test]
    fn enrichment_measurement_composite_hash_deterministic() {
        let root = SoftwareTrustRoot::new("det", 99);
        let m1 = root.measure(b"code-x", b"cfg-x", b"pol-x", b"evi-x", "v2.0");
        let m2 = root.measure(b"code-x", b"cfg-x", b"pol-x", b"evi-x", "v2.0");
        assert_eq!(m1.composite_hash(), m2.composite_hash());
    }

    #[test]
    fn enrichment_registry_clone_preserves_state() {
        let mut reg = CellRegistry::new();
        let mut auth = BTreeSet::new();
        auth.insert("exec".to_string());
        reg.create_cell(
            CreateCellInput {
                label: "cell-clone".to_string(),
                function: CellFunction::PolicyEvaluator,
                zone: "zone-clone".to_string(),
                epoch: SecurityEpoch::GENESIS,
                trust_level: TrustLevel::SoftwareOnly,
                authority_envelope: auth,
            },
            1000,
        )
        .expect("operation should succeed for valid inputs");
        let cloned = reg.clone();
        assert_eq!(reg.cell_count(), cloned.cell_count());
        assert_eq!(reg.events().len(), cloned.events().len());
    }

    // --- Conformance Harness ---

    /// Comprehensive conformance harness for the trust-root lifecycle contract.
    ///
    /// Tests all documented invariants for TrustRootBackend implementations:
    /// - Deterministic measurement for identical inputs
    /// - Measurement uniqueness for different inputs
    /// - Quote freshness and expiration validation
    /// - Nonce and signature verification
    /// - Revocation and tampering detection
    /// - Lifecycle transition legality
    /// - Safe-mode fallback semantics
    fn assert_trust_root_backend_contract<T: TrustRootBackend>(backend: T) {
        // Test deterministic measurement
        assert_measurement_determinism(&backend);

        // Test measurement differentiation
        assert_measurement_differentiation(&backend);

        // Test attestation and verification round-trip
        assert_attest_verify_roundtrip(&backend);

        // Test quote freshness validation
        assert_quote_freshness_validation(&backend);

        // Test nonce validation
        assert_nonce_validation(&backend);

        // Test measurement mismatch detection
        assert_measurement_mismatch_detection(&backend);

        // Test signature tampering detection
        assert_signature_tampering_detection(&backend);

        // The registry must honor a revoked signer even if the backend
        // has not yet received that revocation.
        assert_revocation_enforcement(&backend);
    }

    fn assert_measurement_determinism<T: TrustRootBackend>(backend: &T) {
        let code = b"deterministic-code-v1";
        let config = b"deterministic-config-v1";
        let policy = b"deterministic-policy-v1";
        let schema = b"deterministic-schema-v1";
        let runtime = "1.2.3";

        let m1 = backend.measure(code, config, policy, schema, runtime);
        let m2 = backend.measure(code, config, policy, schema, runtime);

        assert_eq!(
            m1, m2,
            "identical inputs must produce identical measurements"
        );
        assert_eq!(
            m1.composite_hash(),
            m2.composite_hash(),
            "composite hashes must match"
        );
        assert_eq!(
            m1.canonical_bytes(),
            m2.canonical_bytes(),
            "canonical bytes must match"
        );

        // Object ID derivation must also be deterministic
        let id1 = m1
            .derive_id("test-zone")
            .expect("valid measurement should derive ID");
        let id2 = m2
            .derive_id("test-zone")
            .expect("valid measurement should derive ID");
        assert_eq!(id1, id2, "object IDs must be deterministic");
    }

    fn assert_measurement_differentiation<T: TrustRootBackend>(backend: &T) {
        let base_code = b"base-code";
        let base_config = b"base-config";
        let base_policy = b"base-policy";
        let base_schema = b"base-schema";
        let base_runtime = "1.0.0";

        let base_measurement = backend.measure(
            base_code,
            base_config,
            base_policy,
            base_schema,
            base_runtime,
        );

        // Different code should change measurement
        let diff_code = backend.measure(
            b"different-code",
            base_config,
            base_policy,
            base_schema,
            base_runtime,
        );
        assert_ne!(
            base_measurement.composite_hash(),
            diff_code.composite_hash(),
            "code changes must change measurement"
        );

        // Different config should change measurement
        let diff_config = backend.measure(
            base_code,
            b"different-config",
            base_policy,
            base_schema,
            base_runtime,
        );
        assert_ne!(
            base_measurement.composite_hash(),
            diff_config.composite_hash(),
            "config changes must change measurement"
        );

        // Different policy should change measurement
        let diff_policy = backend.measure(
            base_code,
            base_config,
            b"different-policy",
            base_schema,
            base_runtime,
        );
        assert_ne!(
            base_measurement.composite_hash(),
            diff_policy.composite_hash(),
            "policy changes must change measurement"
        );

        // Different schema should change measurement
        let diff_schema = backend.measure(
            base_code,
            base_config,
            base_policy,
            b"different-schema",
            base_runtime,
        );
        assert_ne!(
            base_measurement.composite_hash(),
            diff_schema.composite_hash(),
            "schema changes must change measurement"
        );

        // Different runtime should change measurement
        let diff_runtime =
            backend.measure(base_code, base_config, base_policy, base_schema, "2.0.0");
        assert_ne!(
            base_measurement.composite_hash(),
            diff_runtime.composite_hash(),
            "runtime changes must change measurement"
        );
    }

    fn assert_attest_verify_roundtrip<T: TrustRootBackend>(backend: &T) {
        let measurement = backend.measure(
            b"test-code",
            b"test-config",
            b"test-policy",
            b"test-schema",
            "1.0",
        );
        let nonce = [0x42u8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 3_600_000_000_000; // 1 hour in ns

        // Attestation must succeed
        let quote = backend.attest(&measurement, nonce, validity_window, issued_at);

        // Quote must contain expected fields
        assert_eq!(quote.measurement, measurement);
        assert_eq!(quote.nonce, nonce);
        assert_eq!(quote.issued_at_ns, issued_at);
        assert_eq!(quote.validity_window_ns, validity_window);
        assert_eq!(quote.trust_level, backend.trust_level());
        assert_eq!(quote.platform, backend.platform());

        // Verification must succeed
        let current_time = issued_at + validity_window / 2; // Halfway through validity window
        let result = backend.verify(&quote, &measurement, &nonce, current_time);
        assert_eq!(
            result,
            VerificationResult::Valid,
            "valid quote must verify successfully"
        );
    }

    fn assert_quote_freshness_validation<T: TrustRootBackend>(backend: &T) {
        let measurement = backend.measure(
            b"fresh-code",
            b"fresh-config",
            b"fresh-policy",
            b"fresh-schema",
            "1.0",
        );
        let nonce = [0x11u8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 1_000_000_000; // 1 second in ns

        let quote = backend.attest(&measurement, nonce, validity_window, issued_at);

        // Quote should be fresh within validity window
        let fresh_time = issued_at + validity_window / 2;
        assert!(
            quote.is_fresh_at(fresh_time),
            "quote should be fresh within validity window"
        );

        // Quote should be expired after validity window
        let expired_time = issued_at + validity_window + 1;
        assert!(
            quote.is_expired_at(expired_time),
            "quote should be expired after validity window"
        );

        // Verification should reject expired quote
        let result = backend.verify(&quote, &measurement, &nonce, expired_time);
        assert!(
            matches!(result, VerificationResult::Expired { .. }),
            "expired quote must be rejected"
        );
    }

    fn assert_nonce_validation<T: TrustRootBackend>(backend: &T) {
        let measurement = backend.measure(
            b"nonce-code",
            b"nonce-config",
            b"nonce-policy",
            b"nonce-schema",
            "1.0",
        );
        let correct_nonce = [0xAAu8; 32];
        let wrong_nonce = [0xBBu8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 3_600_000_000_000;

        let quote = backend.attest(&measurement, correct_nonce, validity_window, issued_at);

        // Correct nonce should verify
        let current_time = issued_at + 1_000_000;
        let result = backend.verify(&quote, &measurement, &correct_nonce, current_time);
        assert_eq!(
            result,
            VerificationResult::Valid,
            "correct nonce must verify"
        );

        // Wrong nonce should be rejected
        let result = backend.verify(&quote, &measurement, &wrong_nonce, current_time);
        assert_eq!(
            result,
            VerificationResult::NonceMismatch,
            "wrong nonce must be rejected"
        );
    }

    fn assert_measurement_mismatch_detection<T: TrustRootBackend>(backend: &T) {
        let actual_measurement =
            backend.measure(b"actual-code", b"config", b"policy", b"schema", "1.0");
        let expected_measurement =
            backend.measure(b"expected-code", b"config", b"policy", b"schema", "1.0");
        let nonce = [0x33u8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 3_600_000_000_000;

        let quote = backend.attest(&actual_measurement, nonce, validity_window, issued_at);

        // Mismatched measurement should be rejected
        let current_time = issued_at + 1_000_000;
        let result = backend.verify(&quote, &expected_measurement, &nonce, current_time);
        assert!(
            matches!(result, VerificationResult::MeasurementMismatch { .. }),
            "measurement mismatch must be detected and rejected"
        );
    }

    fn assert_signature_tampering_detection<T: TrustRootBackend>(backend: &T) {
        let measurement = backend.measure(
            b"sig-code",
            b"sig-config",
            b"sig-policy",
            b"sig-schema",
            "1.0",
        );
        let nonce = [0x44u8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 3_600_000_000_000;

        let mut quote = backend.attest(&measurement, nonce, validity_window, issued_at);

        // Tamper with signature
        if let Some(byte) = quote.signature_bytes.first_mut() {
            *byte ^= 0xFF;
        }

        // Tampered signature should be rejected
        let current_time = issued_at + 1_000_000;
        let result = backend.verify(&quote, &measurement, &nonce, current_time);
        assert_eq!(
            result,
            VerificationResult::SignatureInvalid,
            "tampered signature must be rejected"
        );
    }

    fn assert_revocation_enforcement<T: TrustRootBackend>(backend: &T) {
        let mut registry = CellRegistry::new();
        let epoch = test_epoch();
        let id = registry
            .create_cell(
                CreateCellInput {
                    trust_level: backend.trust_level(),
                    ..default_cell_input()
                },
                0,
            )
            .unwrap()
            .to_string();
        let measurement = backend.measure(b"code", b"config", b"policy", b"schema", "1.0");
        let nonce = [6; 32];
        let quote = backend.attest(&measurement, nonce, 100, 1);
        let key = quote.signer_key_id.clone();
        registry.measure_cell(&id, measurement, 1, epoch).unwrap();
        registry
            .attest_cell(&id, quote, backend, &nonce, 2, epoch)
            .unwrap();
        let mut permitted = registry.clone();
        permitted
            .activate_cell(&id, backend, &nonce, 3, epoch)
            .unwrap();
        // This cell is attested but not yet active. There is nothing to
        // suspend, yet the pending activation must observe the revocation.
        assert!(registry.revoke_trust_root(&key, 3, epoch).is_empty());
        let restored = serde_json::to_vec(&registry).unwrap();
        let mut registry: CellRegistry = serde_json::from_slice(&restored).unwrap();
        assert_eq!(
            registry.activate_cell(&id, backend, &nonce, 4, epoch),
            Err(CellError::TrustRootRevoked { key_id: key })
        );
        assert_eq!(serde_json::to_vec(&registry).unwrap(), restored);
        assert!(registry.active_cells().is_empty());
    }

    /// Test lifecycle state transition legality.
    fn assert_lifecycle_transition_contract() {
        let is_valid_transition = CellLifecycle::allows_transition;
        // Valid forward transitions
        assert!(is_valid_transition(
            CellLifecycle::Provisioning,
            CellLifecycle::Measured
        ));
        assert!(is_valid_transition(
            CellLifecycle::Measured,
            CellLifecycle::Attested
        ));
        assert!(is_valid_transition(
            CellLifecycle::Attested,
            CellLifecycle::Active
        ));
        assert!(is_valid_transition(
            CellLifecycle::Active,
            CellLifecycle::Suspended
        ));
        assert!(is_valid_transition(
            CellLifecycle::Suspended,
            CellLifecycle::Decommissioned
        ));

        // Valid re-attestation paths
        assert!(is_valid_transition(
            CellLifecycle::Suspended,
            CellLifecycle::Measured
        ));
        assert!(is_valid_transition(
            CellLifecycle::Suspended,
            CellLifecycle::Attested
        ));

        // Invalid backward transitions
        assert!(!is_valid_transition(
            CellLifecycle::Active,
            CellLifecycle::Provisioning
        ));
        assert!(!is_valid_transition(
            CellLifecycle::Attested,
            CellLifecycle::Measured
        ));
        assert!(!is_valid_transition(
            CellLifecycle::Decommissioned,
            CellLifecycle::Active
        ));

        // Invalid skips
        assert!(!is_valid_transition(
            CellLifecycle::Provisioning,
            CellLifecycle::Active
        ));
        assert!(!is_valid_transition(
            CellLifecycle::Measured,
            CellLifecycle::Active
        ));

        // Test operational state consistency
        assert!(CellLifecycle::Active.is_operational());
        assert!(!CellLifecycle::Provisioning.is_operational());
        assert!(!CellLifecycle::Suspended.is_operational());
        assert!(!CellLifecycle::Decommissioned.is_operational());

        // Test re-attestation allowance consistency
        assert!(CellLifecycle::Measured.allows_reattestation());
        assert!(CellLifecycle::Suspended.allows_reattestation());
        assert!(!CellLifecycle::Active.allows_reattestation());
        assert!(!CellLifecycle::Decommissioned.allows_reattestation());
    }

    #[test]
    fn software_trust_root_conforms_to_contract() {
        let backend = SoftwareTrustRoot::new("contract-test-key", 98765);
        assert_trust_root_backend_contract(backend);
    }

    #[test]
    fn lifecycle_transitions_conform_to_contract() {
        assert_lifecycle_transition_contract();
    }

    #[test]
    fn software_trust_root_revocation_contract() {
        let mut root = SoftwareTrustRoot::new("revocation-test-key", 12345);
        let measurement = root.measure(
            b"rev-code",
            b"rev-config",
            b"rev-policy",
            b"rev-schema",
            "1.0",
        );
        let nonce = [0x77u8; 32];
        let issued_at = 1_000_000_000;
        let validity_window = 3_600_000_000_000;

        // Create quote before revocation
        let quote = root.attest(&measurement, nonce, validity_window, issued_at);

        // Quote should verify before revocation
        let current_time = issued_at + 1_000_000;
        let result = root.verify(&quote, &measurement, &nonce, current_time);
        assert_eq!(
            result,
            VerificationResult::Valid,
            "quote should verify before revocation"
        );

        // Revoke the key
        root.revoke_key("revocation-test-key");

        // Same quote should now be rejected due to revocation
        let result = root.verify(&quote, &measurement, &nonce, current_time);
        assert!(
            matches!(result, VerificationResult::SignerRevoked { .. }),
            "revoked key quote must be rejected"
        );
    }

    #[test]
    fn measurement_object_id_derivation_contract() {
        let backend = SoftwareTrustRoot::new("id-test-key", 54321);
        let measurement =
            backend.measure(b"id-code", b"id-config", b"id-policy", b"id-schema", "2.0");

        // Same zone should produce same ID
        let id1 = measurement
            .derive_id("test-zone")
            .expect("valid zone should succeed");
        let id2 = measurement
            .derive_id("test-zone")
            .expect("valid zone should succeed");
        assert_eq!(id1, id2, "same zone must produce identical IDs");

        // Different zones should produce different IDs
        let id3 = measurement
            .derive_id("other-zone")
            .expect("valid zone should succeed");
        assert_ne!(id1, id3, "different zones must produce different IDs");

        // Different measurements should produce different IDs for same zone
        let other_measurement = backend.measure(
            b"other-code",
            b"id-config",
            b"id-policy",
            b"id-schema",
            "2.0",
        );
        let id4 = other_measurement
            .derive_id("test-zone")
            .expect("valid zone should succeed");
        assert_ne!(
            id1, id4,
            "different measurements must produce different IDs"
        );
    }

    // -----------------------------------------------------------------------
    // bd-tq53j: SoftwareTrustRoot signing crypto
    //
    // Direct unit tests on the sign/verify primitives. The
    // assert_attest_verify_roundtrip test above already covers the integration
    // path; these test the cryptographic properties (HMAC-SHA256, ct verify,
    // domain separation, tamper rejection) in isolation so a regression in
    // the primitive surfaces here before it can hide behind the integration
    // round-trip.
    // -----------------------------------------------------------------------

    #[test]
    fn sign_emits_hmac_sha256_sized_tag() {
        let root = SoftwareTrustRoot::new("test-key", 42);
        let tag = root.sign(b"hello");
        // HMAC-SHA256 always produces a 32-byte tag.
        assert_eq!(
            tag.len(),
            32,
            "HMAC-SHA256 tag length must be 32 bytes, got {}",
            tag.len()
        );
    }

    #[test]
    fn sign_verify_roundtrip_succeeds() {
        let root = SoftwareTrustRoot::new("test-key", 1234);
        let data = b"attestation payload";
        let tag = root.sign(data);
        assert!(
            root.verify_signature(data, &tag),
            "freshly signed payload must verify"
        );
    }

    #[test]
    fn sign_is_deterministic() {
        let root = SoftwareTrustRoot::new("test-key", 7);
        let data = b"deterministic payload";
        let tag1 = root.sign(data);
        let tag2 = root.sign(data);
        assert_eq!(
            tag1, tag2,
            "HMAC-SHA256 over the same (key, data) must be deterministic"
        );
    }

    #[test]
    fn verify_rejects_tampered_data() {
        let root = SoftwareTrustRoot::new("test-key", 99);
        let tag = root.sign(b"original payload");
        assert!(
            !root.verify_signature(b"modified payload", &tag),
            "verify must reject when the data has been tampered"
        );
    }

    #[test]
    fn verify_rejects_tampered_signature() {
        let root = SoftwareTrustRoot::new("test-key", 99);
        let data = b"payload";
        let mut tag = root.sign(data);
        tag[0] ^= 0x01;
        assert!(
            !root.verify_signature(data, &tag),
            "verify must reject when a tag bit has been flipped"
        );
    }

    #[test]
    fn verify_rejects_signature_with_wrong_length() {
        let root = SoftwareTrustRoot::new("test-key", 99);
        // hmac::Mac::verify_slice rejects length mismatches up-front (constant
        // time over equal-length tags, immediate reject otherwise).
        assert!(
            !root.verify_signature(b"payload", b"short"),
            "verify must reject a too-short signature"
        );
        assert!(
            !root.verify_signature(b"payload", &[0u8; 1024]),
            "verify must reject an oversized signature"
        );
    }

    #[test]
    fn verify_rejects_signature_from_different_key() {
        let root_a = SoftwareTrustRoot::new("key-a", 1);
        let root_b = SoftwareTrustRoot::new("key-b", 2);
        let data = b"shared data";
        let tag_a = root_a.sign(data);
        assert!(
            !root_b.verify_signature(data, &tag_a),
            "tag signed by key-a must NOT verify under key-b"
        );
    }

    #[test]
    fn domain_separation_tag_is_bound_into_the_mac() {
        // Regression guard: tag must depend on the SOFTWARE_TRUST_ROOT_HMAC_DOMAIN
        // tag, so a future refactor that drops the domain tag (and therefore
        // makes this trust root's tags collide with any other HMAC-SHA256
        // construction reusing the same key) fails this test.
        let root = SoftwareTrustRoot::new("test-key", 0);
        let data = b"some data";

        // Compute what the tag WOULD be without the domain prefix:
        let mut bare_mac = <Hmac<Sha256> as Mac>::new_from_slice(&root.secret_key_bytes)
            .expect("HMAC-SHA256 accepts any byte slice as key");
        bare_mac.update(data);
        let bare_tag = bare_mac.finalize().into_bytes().to_vec();

        let actual_tag = root.sign(data);
        assert_ne!(
            bare_tag, actual_tag,
            "sign() must HMAC the SOFTWARE_TRUST_ROOT_HMAC_DOMAIN prefix in addition to the data; \\
             otherwise this trust root's tags collide with any other HMAC-SHA256 user of the same key"
        );
    }

    #[test]
    fn legacy_sha256_prefix_construction_no_longer_verifies() {
        // Regression guard for bd-tq53j: the old implementation was
        // ContentHash::compute(secret || data). A test that produced a tag
        // via the old construction must now fail verification, otherwise the
        // fix has silently regressed.
        let root = SoftwareTrustRoot::new("test-key", 0);
        let data = b"data";
        let mut legacy_input = Vec::with_capacity(32 + data.len());
        legacy_input.extend_from_slice(&root.secret_key_bytes);
        legacy_input.extend_from_slice(data);
        let legacy_tag = ContentHash::compute(&legacy_input).as_bytes().to_vec();

        assert!(
            !root.verify_signature(data, &legacy_tag),
            "verify must reject the legacy SHA-256(secret || data) construction; \\
             accepting it would mean the bd-tq53j fix has been reverted"
        );
    }

    #[test]
    fn attest_then_verify_uses_the_new_construction_end_to_end() {
        // Integration smoke: AttestationQuote::signature_bytes must be a
        // 32-byte HMAC tag and roundtrip correctly through the trait surface.
        let root = SoftwareTrustRoot::new("e2e", 7);
        let measurement =
            TrustRootBackend::measure(&root, b"code", b"config", b"policy", b"schema", "1.0");
        let nonce = [0xAAu8; 32];
        let issued_at_ns = 1_000_000_000_u64;
        let validity_window_ns = 60_000_000_000_u64;
        let quote =
            TrustRootBackend::attest(&root, &measurement, nonce, validity_window_ns, issued_at_ns);
        assert_eq!(
            quote.signature_bytes.len(),
            32,
            "signature_bytes must be the HMAC-SHA256 tag length (32 bytes)"
        );
        let current_ns = issued_at_ns + validity_window_ns / 2;
        let result = TrustRootBackend::verify(&root, &quote, &measurement, &nonce, current_ns);
        assert_eq!(
            result,
            VerificationResult::Valid,
            "attest -> verify roundtrip must succeed under the HMAC-SHA256 construction"
        );
    }
}
