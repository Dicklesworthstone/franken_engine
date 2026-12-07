//! Signature preimage contract using unsigned-view encoding and
//! deterministic field ordering.
//!
//! Defines exactly which bytes are signed for any security-critical object.
//! The preimage is the canonical serialization of the object with all
//! signature fields set to a zero-length sentinel (not omitted), preserving
//! field count and ordering consistency.
//!
//! The preimage includes:
//! - Schema-hash prefix (from deterministic_serde, bd-2t3).
//! - Domain separation tag (from engine_object_id, bd-2y7).
//! - The unsigned-view canonical bytes.
//!
//! Signature algorithm: de novo deterministic signing using keyed hashing
//! (trait-abstracted for future Ed25519/BLAKE3 adoption).
//!
//! Plan references: Section 10.10 item 4, 9E.2 (deterministic serialization
//! and signature preimage contracts).

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use rand::Rng;
use serde::{Deserialize, Serialize};

mod serde_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        bytes.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let bytes: Vec<u8> = Vec::deserialize(deserializer)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom("expected 32 bytes"));
        }
        let mut array = [0u8; 32];
        array.copy_from_slice(&bytes);
        Ok(array)
    }
}

use crate::deterministic_serde::{self, CanonicalValue, SchemaHash};
use crate::engine_object_id::ObjectDomain;
use crate::epoch_barrier::{CriticalOpKind, EpochBarrier};
use crate::hash_tiers::ContentHash;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Length of a signing key in bytes (Ed25519 private key).
pub const SIGNING_KEY_LEN: usize = 32;

/// Length of a verification key in bytes (Ed25519 public key).
pub const VERIFICATION_KEY_LEN: usize = 32;

/// Length of a signature in bytes (Ed25519 signature).
pub const SIGNATURE_LEN: usize = 64;

/// Sentinel bytes used to fill signature fields in the unsigned view.
/// A 64-byte zero array that replaces the signature in preimage computation.
pub const SIGNATURE_SENTINEL: [u8; SIGNATURE_LEN] = [0u8; SIGNATURE_LEN];

// ---------------------------------------------------------------------------
// Key types
// ---------------------------------------------------------------------------

/// Constant-time all-zero check for secret key bytes.
fn is_all_zero_secret(bytes: &[u8; SIGNING_KEY_LEN]) -> bool {
    use subtle::ConstantTimeEq;
    bytes.ct_eq(&[0u8; SIGNING_KEY_LEN]).into()
}

/// A signing key (Ed25519 private key).
///
/// Debug output is redacted to prevent key material leakage in logs.
#[derive(Clone, Serialize, Deserialize)]
pub struct SigningKey {
    #[serde(with = "serde_bytes")]
    inner: [u8; SIGNING_KEY_LEN],
}

/// Equality on secret key material must be constant-time (project crypto
/// discipline; the derived `PartialEq` short-circuits on the first differing
/// byte, leaking match-prefix length through timing).
impl PartialEq for SigningKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.inner.ct_eq(&other.inner).into()
    }
}

impl Eq for SigningKey {}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("SigningKey").field(&"[REDACTED]").finish()
    }
}

impl zeroize::Zeroize for SigningKey {
    fn zeroize(&mut self) {
        // `[u8; N]: Zeroize` — the trait is in scope via this impl.
        self.inner.zeroize();
    }
}

/// Wipe the Ed25519 seed on drop (bd-acwe9). `RuntimeEvidenceAuthority` retains
/// a project-owned [`SigningKey`] for the whole session; ordinary drop would
/// leave the secret seed resident in the freed allocation. Every owner and
/// clone clears its own copy on the way out. `no-unsafe`: the wipe is the
/// audited `zeroize` crate's volatile write, not a hand-rolled `unsafe` one.
impl Drop for SigningKey {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.zeroize();
    }
}

/// A verification key (Ed25519 public key).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct VerificationKey {
    #[serde(with = "serde_bytes")]
    inner: [u8; VERIFICATION_KEY_LEN],
}

impl<'de> Deserialize<'de> for VerificationKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename = "VerificationKey")]
        struct WireVerificationKey {
            #[serde(with = "serde_bytes")]
            inner: [u8; VERIFICATION_KEY_LEN],
        }

        let wire = WireVerificationKey::deserialize(deserializer)?;
        Self::from_bytes(wire.inner).map_err(serde::de::Error::custom)
    }
}

impl SigningKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; SIGNING_KEY_LEN]) -> Result<Self, SignatureError> {
        // Ed25519 keys of all zeros are invalid. Constant-time comparison:
        // a short-circuiting `==` on secret bytes leaks the leading-zero
        // prefix length through timing.
        if is_all_zero_secret(&bytes) {
            return Err(SignatureError::InvalidSigningKey);
        }
        // Every non-zero 32-byte seed is a valid ed25519-dalek 2.x SigningKey
        // (`Ed25519SigningKey::from_bytes` is infallible); defer SHA-512 +
        // basepoint scalar multiplication until expansion/signing needs it.
        Ok(Self { inner: bytes })
    }

    /// Derive the corresponding verification key.
    pub fn verification_key(&self) -> VerificationKey {
        let ed25519_sk = Ed25519SigningKey::from_bytes(&self.inner);
        let ed25519_vk: Ed25519VerifyingKey = ed25519_sk.verifying_key();
        VerificationKey {
            inner: ed25519_vk.to_bytes(),
        }
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; SIGNING_KEY_LEN] {
        &self.inner
    }

    /// Create the internal Ed25519 signing key.
    fn to_ed25519(&self) -> Ed25519SigningKey {
        Ed25519SigningKey::from_bytes(&self.inner)
    }
}

impl VerificationKey {
    /// Create from raw bytes.
    pub fn from_bytes(bytes: [u8; VERIFICATION_KEY_LEN]) -> Result<Self, SignatureError> {
        // Ed25519 keys of all zeros are invalid
        if bytes == [0u8; VERIFICATION_KEY_LEN] {
            return Err(SignatureError::InvalidVerificationKey);
        }
        // Decompression-valid low-order points are still unsafe: one weak
        // public key can validate a signature for almost every message.
        // Reject them at the authority boundary, not only at call sites.
        let key = Ed25519VerifyingKey::from_bytes(&bytes)
            .map_err(|_| SignatureError::InvalidVerificationKey)?;
        if key.is_weak() {
            return Err(SignatureError::InvalidVerificationKey);
        }
        Ok(Self { inner: bytes })
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; VERIFICATION_KEY_LEN] {
        &self.inner
    }

    /// Hex-encoded representation.
    pub fn to_hex(&self) -> String {
        // Zero-allocation: use hex::encode with static LUT (same optimization as EngineObjectId)
        hex::encode(self.inner)
    }

    /// Create the internal Ed25519 verifying key.
    fn to_ed25519(&self) -> Result<Ed25519VerifyingKey, SignatureError> {
        let key = Ed25519VerifyingKey::from_bytes(&self.inner)
            .map_err(|_| SignatureError::InvalidVerificationKey)?;
        if key.is_weak() {
            return Err(SignatureError::InvalidVerificationKey);
        }
        Ok(key)
    }
}

impl fmt::Display for VerificationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

// ---------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------

/// A 64-byte signature produced by signing the preimage.
///
/// Stored as two 32-byte halves for serde compatibility (serde derives
/// support arrays up to 32 bytes).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Signature {
    /// Lower 32 bytes of the signature.
    pub lower: [u8; 32],
    /// Upper 32 bytes of the signature.
    pub upper: [u8; 32],
}

impl Signature {
    /// Create from a 64-byte array.
    pub fn from_bytes(bytes: [u8; SIGNATURE_LEN]) -> Self {
        let mut lower = [0u8; 32];
        let mut upper = [0u8; 32];
        lower.copy_from_slice(&bytes[..32]);
        upper.copy_from_slice(&bytes[32..]);
        Self { lower, upper }
    }

    /// Convert to a 64-byte array.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        let mut out = [0u8; SIGNATURE_LEN];
        out[..32].copy_from_slice(&self.lower);
        out[32..].copy_from_slice(&self.upper);
        out
    }

    /// Check if this is the zero sentinel.
    pub fn is_sentinel(&self) -> bool {
        self.lower == [0u8; 32] && self.upper == [0u8; 32]
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.lower[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "...")?;
        for byte in &self.upper[24..] {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Signature errors
// ---------------------------------------------------------------------------

/// Errors from signature operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureError {
    /// Signature verification failed.
    VerificationFailed {
        signer: VerificationKey,
        reason: String,
    },
    /// Object is not in canonical form; cannot compute preimage.
    NonCanonicalObject { detail: String },
    /// Preimage computation failed.
    PreimageError { detail: String },
    /// Signing key is all zeros (invalid).
    InvalidSigningKey,
    /// Verification key is malformed, all zeros, or weak.
    InvalidVerificationKey,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::VerificationFailed { signer, reason } => {
                write!(f, "verification failed for signer {signer}: {reason}")
            }
            Self::NonCanonicalObject { detail } => {
                write!(f, "non-canonical object: {detail}")
            }
            Self::PreimageError { detail } => {
                write!(f, "preimage error: {detail}")
            }
            Self::InvalidSigningKey => write!(f, "signing key is all zeros"),
            Self::InvalidVerificationKey => write!(f, "verification key is invalid or weak"),
        }
    }
}

impl std::error::Error for SignatureError {}

// ---------------------------------------------------------------------------
// SignaturePreimage trait
// ---------------------------------------------------------------------------

/// Trait that every signable security-critical object must implement.
///
/// The `preimage_bytes` method produces the canonical unsigned-view
/// serialization: the object serialized with signature fields set to
/// the zero sentinel, schema-hash prefixed, domain-separated.
pub trait SignaturePreimage {
    /// The domain of this signable object.
    fn signature_domain(&self) -> ObjectDomain;

    /// The schema hash for this object class.
    fn signature_schema(&self) -> &SchemaHash;

    /// Produce the unsigned-view canonical value.
    ///
    /// The implementation must return the object's canonical value with
    /// all signature fields set to `CanonicalValue::Bytes(SENTINEL)`.
    fn unsigned_view(&self) -> CanonicalValue;

    /// Compute the preimage bytes for signing.
    ///
    /// Layout:
    /// ```text
    /// domain_tag || schema_hash || canonical_unsigned_view_bytes
    /// ```
    fn preimage_bytes(&self) -> Vec<u8> {
        let domain_tag = self.signature_domain().tag();
        let schema = self.signature_schema();
        let unsigned = self.unsigned_view();
        let value_bytes = deterministic_serde::encode_value(&unsigned);

        let mut preimage = Vec::with_capacity(domain_tag.len() + 32 + value_bytes.len());
        preimage.extend_from_slice(domain_tag);
        preimage.extend_from_slice(schema.as_bytes());
        preimage.extend_from_slice(&value_bytes);
        preimage
    }
}

// ---------------------------------------------------------------------------
// Signing and verification
// ---------------------------------------------------------------------------

/// Sign a preimage with the given key.
///
/// The signature is computed using Ed25519 signing algorithm
/// producing a 64-byte deterministic signature.
pub fn sign_preimage(
    signing_key: &SigningKey,
    preimage: &[u8],
) -> Result<Signature, SignatureError> {
    if is_all_zero_secret(&signing_key.inner) {
        return Err(SignatureError::InvalidSigningKey);
    }

    let ed25519_sk = signing_key.to_ed25519();
    let ed25519_sig = ed25519_sk.sign(preimage);
    Ok(Signature::from_bytes(ed25519_sig.to_bytes()))
}

/// Sign an object that implements `SignaturePreimage`.
pub fn sign_object<T: SignaturePreimage>(
    object: &T,
    signing_key: &SigningKey,
) -> Result<Signature, SignatureError> {
    let preimage = object.preimage_bytes();
    sign_preimage(signing_key, &preimage)
}

/// Verify a signature against the preimage and verification key.
pub fn verify_signature(
    verification_key: &VerificationKey,
    preimage: &[u8],
    signature: &Signature,
) -> Result<(), SignatureError> {
    if verification_key.inner == [0u8; VERIFICATION_KEY_LEN] {
        return Err(SignatureError::InvalidVerificationKey);
    }

    let ed25519_vk = verification_key.to_ed25519()?;
    let sig_bytes = signature.to_bytes();
    let ed25519_sig = Ed25519Signature::from_bytes(&sig_bytes);

    ed25519_vk
        .verify_strict(preimage, &ed25519_sig)
        .map_err(|_| SignatureError::VerificationFailed {
            signer: verification_key.clone(),
            reason: "Ed25519 signature verification failed".to_string(),
        })
}

/// Verify a signature on an object that implements `SignaturePreimage`.
pub fn verify_object<T: SignaturePreimage>(
    object: &T,
    verification_key: &VerificationKey,
    signature: &Signature,
) -> Result<(), SignatureError> {
    let preimage = object.preimage_bytes();
    verify_signature(verification_key, &preimage, signature)
}

// ---------------------------------------------------------------------------
// Prepared keys — one-time Ed25519 expansion for hot sign/verify paths
// ---------------------------------------------------------------------------

/// A signing key whose Ed25519 expansion (seed hash, clamping, basepoint
/// multiplication, public-key compression) is performed once at
/// construction.
///
/// [`SigningKey`] stores raw seed bytes and re-expands on every
/// [`sign_preimage`] / [`SigningKey::verification_key`] call; on hot
/// evidence-emission paths that per-call expansion costs more than the
/// signing itself. Signatures are byte-identical to the unprepared path
/// because Ed25519 signing is deterministic in (key, message).
pub struct PreparedSigningKey {
    ed25519: Ed25519SigningKey,
    verification_key: VerificationKey,
}

impl std::fmt::Debug for PreparedSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PreparedSigningKey")
            .field(&"[REDACTED]")
            .finish()
    }
}

impl PreparedSigningKey {
    /// Expand a signing key once. Rejects the all-zero key exactly like
    /// [`sign_preimage`].
    pub fn prepare(key: &SigningKey) -> Result<Self, SignatureError> {
        if is_all_zero_secret(&key.inner) {
            return Err(SignatureError::InvalidSigningKey);
        }
        let ed25519 = key.to_ed25519();
        let verification_key = VerificationKey {
            inner: ed25519.verifying_key().to_bytes(),
        };
        Ok(Self {
            ed25519,
            verification_key,
        })
    }

    /// The cached verification key (no per-call basepoint multiplication).
    pub fn verification_key(&self) -> VerificationKey {
        self.verification_key.clone()
    }

    /// Build a [`PreparedVerificationKey`] reusing the already-derived
    /// Ed25519 public key point without re-running curve decompression.
    pub fn prepared_verification_key(&self) -> PreparedVerificationKey {
        let vk = self.ed25519.verifying_key();
        let parsed = if self.verification_key.inner == [0u8; VERIFICATION_KEY_LEN] || vk.is_weak() {
            None
        } else {
            Some(vk)
        };
        PreparedVerificationKey {
            raw: self.verification_key.clone(),
            parsed,
        }
    }

    /// Sign a preimage; byte-identical to [`sign_preimage`] with the same key.
    pub fn sign(&self, preimage: &[u8]) -> Signature {
        Signature::from_bytes(self.ed25519.sign(preimage).to_bytes())
    }
}

/// A verification key parsed to its Ed25519 point form once.
///
/// [`verify_signature`] re-parses (decompresses and validates) the public
/// key on every call; verifiers that check many signatures against a fixed
/// key registry can parse at registration time instead. Verification
/// semantics — including rejection of all-zero and non-canonical keys —
/// are identical to [`verify_signature`].
#[derive(Debug, Clone)]
pub struct PreparedVerificationKey {
    raw: VerificationKey,
    parsed: Option<Ed25519VerifyingKey>,
}

impl PreparedVerificationKey {
    /// Parse a verification key once. An invalid key still constructs
    /// (matching the lazy behavior of storing a raw [`VerificationKey`]);
    /// verification then fails exactly like [`verify_signature`] would.
    pub fn prepare(key: VerificationKey) -> Self {
        let parsed = if key.inner == [0u8; VERIFICATION_KEY_LEN] {
            None
        } else {
            key.to_ed25519().ok()
        };
        Self { raw: key, parsed }
    }

    /// The raw verification key.
    pub fn raw(&self) -> &VerificationKey {
        &self.raw
    }

    /// Verify a detached signature; semantics identical to
    /// [`verify_signature`] with the same key.
    pub fn verify(&self, preimage: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        let Some(parsed) = self.parsed.as_ref() else {
            return Err(SignatureError::InvalidVerificationKey);
        };
        let sig_bytes = signature.to_bytes();
        let ed25519_sig = Ed25519Signature::from_bytes(&sig_bytes);
        parsed.verify_strict(preimage, &ed25519_sig).map_err(|_| {
            SignatureError::VerificationFailed {
                signer: self.raw.clone(),
                reason: "Ed25519 signature verification failed".to_string(),
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Preimage construction helpers
// ---------------------------------------------------------------------------

/// Build a preimage from components (for objects that don't implement
/// the trait directly).
pub fn build_preimage(
    domain: ObjectDomain,
    schema: &SchemaHash,
    unsigned_view: &CanonicalValue,
) -> Vec<u8> {
    let domain_tag = domain.tag();
    let value_bytes = deterministic_serde::encode_value(unsigned_view);

    let mut preimage = Vec::with_capacity(domain_tag.len() + 32 + value_bytes.len());
    preimage.extend_from_slice(domain_tag);
    preimage.extend_from_slice(schema.as_bytes());
    preimage.extend_from_slice(&value_bytes);
    preimage
}

/// Compute the content hash of a preimage (for audit / evidence linking).
pub fn preimage_hash(preimage: &[u8]) -> ContentHash {
    ContentHash::compute(preimage)
}

// ---------------------------------------------------------------------------
// Canonicality check before signing
// ---------------------------------------------------------------------------

/// Verify that a canonical value is well-formed before computing a
/// preimage. This is a lightweight check that ensures the value can
/// be round-tripped without change.
pub fn check_canonical_for_signing(value: &CanonicalValue) -> Result<(), SignatureError> {
    let encoded = deterministic_serde::encode_value(value);
    match deterministic_serde::decode_value(&encoded) {
        Ok(decoded) => {
            if decoded != *value {
                return Err(SignatureError::NonCanonicalObject {
                    detail: "round-trip produced different value".to_string(),
                });
            }
            Ok(())
        }
        Err(e) => Err(SignatureError::NonCanonicalObject {
            detail: e.to_string(),
        }),
    }
}

// ---------------------------------------------------------------------------
// Keypair generation utilities
// ---------------------------------------------------------------------------

/// Generate a new Ed25519 keypair.
pub fn generate_keypair() -> (SigningKey, VerificationKey) {
    // Generate 32 random bytes for the signing key
    let mut rng = rand::thread_rng();
    let mut seed = [0u8; 32];
    for byte in &mut seed {
        *byte = rng.r#gen::<u8>();
    }
    generate_keypair_from_seed(&seed)
}

/// Generate a new Ed25519 keypair from a seed (for deterministic key generation).
pub fn generate_keypair_from_seed(seed: &[u8; 32]) -> (SigningKey, VerificationKey) {
    let ed25519_sk = Ed25519SigningKey::from_bytes(seed);
    let ed25519_vk = ed25519_sk.verifying_key();

    let signing_key = SigningKey {
        inner: ed25519_sk.to_bytes(),
    };
    let verification_key = VerificationKey {
        inner: ed25519_vk.to_bytes(),
    };

    (signing_key, verification_key)
}

// ---------------------------------------------------------------------------
// Audit events
// ---------------------------------------------------------------------------

/// Events emitted during signature operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureEvent {
    pub event_type: SignatureEventType,
    pub domain: ObjectDomain,
    pub trace_id: String,
}

/// Types of signature events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureEventType {
    /// Object was signed successfully.
    Signed { signer: VerificationKey },
    /// Signature was verified successfully.
    Verified { signer: VerificationKey },
    /// Signature verification failed.
    VerificationFailed {
        signer: VerificationKey,
        reason: String,
    },
    /// Canonicality check failed before signing.
    CanonicalityCheckFailed { detail: String },
}

impl fmt::Display for SignatureEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Signed { signer } => write!(f, "signed by {signer}"),
            Self::Verified { signer } => write!(f, "verified for {signer}"),
            Self::VerificationFailed { signer, reason } => {
                write!(f, "verification failed for {signer}: {reason}")
            }
            Self::CanonicalityCheckFailed { detail } => {
                write!(f, "canonicality check failed: {detail}")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SignatureContext — convenience wrapper with event tracking
// ---------------------------------------------------------------------------

/// Context for performing signature operations with audit event tracking.
#[derive(Debug)]
pub struct SignatureContext {
    events: Vec<SignatureEvent>,
    sign_count: u64,
    verify_count: u64,
    failure_count: u64,
}

impl SignatureContext {
    /// Create a new context.
    pub fn new() -> Self {
        Self {
            events: Vec::new(),
            sign_count: 0,
            verify_count: 0,
            failure_count: 0,
        }
    }

    /// Sign an object and track the event.
    pub fn sign<T: SignaturePreimage>(
        &mut self,
        object: &T,
        signing_key: &SigningKey,
        trace_id: &str,
    ) -> Result<Signature, SignatureError> {
        // Check canonicality first.
        let unsigned = object.unsigned_view();
        if let Err(e) = check_canonical_for_signing(&unsigned) {
            self.failure_count = self.failure_count.saturating_add(1);
            self.events.push(SignatureEvent {
                event_type: SignatureEventType::CanonicalityCheckFailed {
                    detail: e.to_string(),
                },
                domain: object.signature_domain(),
                trace_id: trace_id.to_string(),
            });
            return Err(e);
        }

        let vk = signing_key.verification_key();
        let signature = sign_object(object, signing_key)?;

        self.sign_count = self.sign_count.saturating_add(1);
        self.events.push(SignatureEvent {
            event_type: SignatureEventType::Signed { signer: vk },
            domain: object.signature_domain(),
            trace_id: trace_id.to_string(),
        });

        Ok(signature)
    }

    /// Sign an object under an epoch-transition read barrier.
    ///
    /// Signing emits new trust evidence. When an epoch transition is draining,
    /// this path fails closed before computing canonical preimages or producing
    /// a signature that could straddle epochs.
    pub fn sign_with_epoch_barrier<T: SignaturePreimage>(
        &mut self,
        barrier: &mut EpochBarrier,
        object: &T,
        signing_key: &SigningKey,
        trace_id: &str,
    ) -> Result<Signature, SignatureError> {
        let guard = barrier
            .enter_critical(CriticalOpKind::EvidenceEmission, trace_id)
            .map_err(|err| SignatureError::PreimageError {
                detail: format!("epoch barrier rejected signature emission: {err}"),
            })?;
        let result = self.sign(object, signing_key, trace_id);
        let _ = barrier.release_guard(&guard);
        result
    }

    /// Verify a signature and track the event.
    pub fn verify<T: SignaturePreimage>(
        &mut self,
        object: &T,
        verification_key: &VerificationKey,
        signature: &Signature,
        trace_id: &str,
    ) -> Result<(), SignatureError> {
        let result = verify_object(object, verification_key, signature);

        match &result {
            Ok(()) => {
                self.verify_count = self.verify_count.saturating_add(1);
                self.events.push(SignatureEvent {
                    event_type: SignatureEventType::Verified {
                        signer: verification_key.clone(),
                    },
                    domain: object.signature_domain(),
                    trace_id: trace_id.to_string(),
                });
            }
            Err(SignatureError::VerificationFailed { reason, .. }) => {
                self.failure_count = self.failure_count.saturating_add(1);
                self.events.push(SignatureEvent {
                    event_type: SignatureEventType::VerificationFailed {
                        signer: verification_key.clone(),
                        reason: reason.clone(),
                    },
                    domain: object.signature_domain(),
                    trace_id: trace_id.to_string(),
                });
            }
            Err(_) => {
                self.failure_count = self.failure_count.saturating_add(1);
            }
        }

        result
    }

    /// Verify a signature under an epoch-transition read barrier.
    ///
    /// Verification is a security decision over signed state. During a
    /// transition, validation fails closed instead of accepting data under a
    /// potentially mixed epoch configuration.
    pub fn verify_with_epoch_barrier<T: SignaturePreimage>(
        &mut self,
        barrier: &mut EpochBarrier,
        object: &T,
        verification_key: &VerificationKey,
        signature: &Signature,
        trace_id: &str,
    ) -> Result<(), SignatureError> {
        let guard = barrier
            .enter_critical(CriticalOpKind::DecisionEval, trace_id)
            .map_err(|err| SignatureError::PreimageError {
                detail: format!("epoch barrier rejected signature verification: {err}"),
            })?;
        let result = self.verify(object, verification_key, signature, trace_id);
        let _ = barrier.release_guard(&guard);
        result
    }

    /// Number of successful sign operations.
    pub fn sign_count(&self) -> u64 {
        self.sign_count
    }

    /// Number of successful verify operations.
    pub fn verify_count(&self) -> u64 {
        self.verify_count
    }

    /// Number of failed operations.
    pub fn failure_count(&self) -> u64 {
        self.failure_count
    }

    /// Drain accumulated events.
    pub fn drain_events(&mut self) -> Vec<SignatureEvent> {
        std::mem::take(&mut self.events)
    }

    /// Event counts by type.
    pub fn event_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for event in &self.events {
            let key = match &event.event_type {
                SignatureEventType::Signed { .. } => "signed",
                SignatureEventType::Verified { .. } => "verified",
                SignatureEventType::VerificationFailed { .. } => "verification_failed",
                SignatureEventType::CanonicalityCheckFailed { .. } => "canonicality_failed",
            };
            *counts.entry(key.to_string()).or_insert(0) += 1;
        }
        counts
    }
}

impl Default for SignatureContext {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deterministic_serde::SchemaHash;
    use crate::epoch_barrier::{BarrierConfig, EpochBarrier};
    use crate::security_epoch::{SecurityEpoch, TransitionReason};

    // curve25519-dalek::constants::EIGHT_TORSION[4], also used by
    // ed25519-dalek's strict-verification repudiation regression.
    const WEAK_PUBLIC_KEY: [u8; VERIFICATION_KEY_LEN] = [
        236, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ];

    // C2SP CCTV ed25519vectors case 304: the public key is strong, but the
    // signature has a low-order R. Permissive `verify` accepts this vector;
    // `verify_strict` rejects it.
    const CCTV_LOW_ORDER_R_PUBLIC_KEY: [u8; VERIFICATION_KEY_LEN] = [
        239, 117, 178, 14, 117, 64, 227, 223, 247, 116, 4, 25, 54, 82, 186, 43, 209, 61, 249, 156,
        21, 8, 238, 225, 81, 94, 39, 174, 37, 242, 128, 118,
    ];
    const CCTV_LOW_ORDER_R_SIGNATURE: [u8; SIGNATURE_LEN] = [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 51, 11, 48, 214, 193, 240, 117, 17, 226, 32, 141, 35, 59, 106, 52, 212, 237, 113, 9,
        218, 45, 234, 97, 91, 205, 151, 218, 238, 58, 132, 39, 4,
    ];

    // -- Test signable object --

    /// Test object implementing SignaturePreimage.
    struct TestObject {
        domain: ObjectDomain,
        schema: SchemaHash,
        data: CanonicalValue,
    }

    impl SignaturePreimage for TestObject {
        fn signature_domain(&self) -> ObjectDomain {
            self.domain
        }

        fn signature_schema(&self) -> &SchemaHash {
            &self.schema
        }

        fn unsigned_view(&self) -> CanonicalValue {
            // Return data with signature field zeroed.
            let mut map = BTreeMap::new();
            map.insert("data".to_string(), self.data.clone());
            map.insert(
                "signature".to_string(),
                CanonicalValue::Bytes(SIGNATURE_SENTINEL.to_vec()),
            );
            CanonicalValue::Map(map)
        }
    }

    fn test_schema() -> SchemaHash {
        SchemaHash::from_definition(b"test-signable-v1")
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes([
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C,
            0x1D, 0x1E, 0x1F, 0x20,
        ])
        .expect("operation should succeed for valid inputs")
    }

    fn test_verification_key_from_seed(seed_byte: u8) -> VerificationKey {
        let seed = [seed_byte; SIGNING_KEY_LEN];
        generate_keypair_from_seed(&seed).1
    }

    fn test_object() -> TestObject {
        TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(42),
        }
    }

    // -- Key derivation --

    #[test]
    fn verification_key_derivation_is_deterministic() {
        let sk = test_signing_key();
        let vk1 = sk.verification_key();
        let vk2 = sk.verification_key();
        assert_eq!(vk1, vk2);
    }

    #[test]
    fn signing_key_zeroize_wipes_secret_material_bd_acwe9() {
        use zeroize::Zeroize;
        let mut sk = SigningKey::from_bytes([7u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        assert_eq!(sk.as_bytes(), &[7u8; SIGNING_KEY_LEN]);
        // The same wipe the `Drop` impl performs — observable here without
        // reading freed memory (which would require the now-forbidden
        // `unsafe`). After it, no secret bytes remain resident.
        sk.zeroize();
        assert_eq!(
            sk.as_bytes(),
            &[0u8; SIGNING_KEY_LEN],
            "zeroize must clear the Ed25519 seed"
        );
    }

    #[test]
    fn different_signing_keys_produce_different_verification_keys() {
        let sk1 = SigningKey::from_bytes([1u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let sk2 = SigningKey::from_bytes([2u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        assert_ne!(sk1.verification_key(), sk2.verification_key());
    }

    #[test]
    fn verification_key_display_is_hex() {
        let vk = test_signing_key().verification_key();
        let display = vk.to_string();
        assert_eq!(display.len(), VERIFICATION_KEY_LEN * 2);
        assert!(display.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // -- Preimage --

    #[test]
    fn preimage_is_deterministic() {
        let obj = test_object();
        let p1 = obj.preimage_bytes();
        let p2 = obj.preimage_bytes();
        assert_eq!(p1, p2);
    }

    // -- Prepared-key equivalence: prepared paths must be byte/behavior
    //    identical to the raw sign_preimage / verify_signature paths. --

    #[test]
    fn prepared_signing_key_signature_matches_sign_preimage() {
        let key = SigningKey::from_bytes([0x42; SIGNING_KEY_LEN]).expect("non-zero key");
        let prepared = PreparedSigningKey::prepare(&key).expect("non-zero key prepares");
        let preimage = b"prepared-key-equivalence-preimage";
        let raw_sig = sign_preimage(&key, preimage).expect("raw signing succeeds");
        assert_eq!(
            prepared.sign(preimage).to_bytes(),
            raw_sig.to_bytes(),
            "prepared signature must be byte-identical to sign_preimage"
        );
    }

    #[test]
    fn prepared_signing_key_verification_key_matches_unprepared() {
        let key = SigningKey::from_bytes([0x42; SIGNING_KEY_LEN]).expect("non-zero key");
        let prepared = PreparedSigningKey::prepare(&key).expect("non-zero key prepares");
        assert_eq!(prepared.verification_key(), key.verification_key());
    }

    #[test]
    fn prepared_signing_key_rejects_zero_key_like_sign_preimage() {
        let zero = SigningKey {
            inner: [0u8; SIGNING_KEY_LEN],
        };
        assert_eq!(
            PreparedSigningKey::prepare(&zero).unwrap_err(),
            SignatureError::InvalidSigningKey
        );
    }

    #[test]
    fn prepared_verification_key_verify_matches_verify_signature() {
        let key = SigningKey::from_bytes([0x42; SIGNING_KEY_LEN]).expect("non-zero key");
        let vk = key.verification_key();
        let preimage = b"prepared-verify-equivalence-preimage";
        let sig = sign_preimage(&key, preimage).expect("signing succeeds");

        let prepared = PreparedVerificationKey::prepare(vk.clone());
        assert_eq!(prepared.raw(), &vk);
        assert!(prepared.verify(preimage, &sig).is_ok());
        assert!(verify_signature(&vk, preimage, &sig).is_ok());

        // Tampered preimage must fail through both paths.
        assert!(prepared.verify(b"tampered", &sig).is_err());
        assert!(verify_signature(&vk, b"tampered", &sig).is_err());

        // Wrong key must fail through both paths.
        let other = SigningKey::from_bytes([0x43; SIGNING_KEY_LEN]).expect("non-zero key");
        let other_prepared = PreparedVerificationKey::prepare(other.verification_key());
        assert!(other_prepared.verify(preimage, &sig).is_err());
        assert!(verify_signature(&other.verification_key(), preimage, &sig).is_err());
    }

    #[test]
    fn prepared_verification_key_rejects_zero_key_like_verify_signature() {
        let zero = VerificationKey {
            inner: [0u8; VERIFICATION_KEY_LEN],
        };
        let key = SigningKey::from_bytes([0x42; SIGNING_KEY_LEN]).expect("non-zero key");
        let preimage = b"zero-key-check";
        let sig = sign_preimage(&key, preimage).expect("signing succeeds");

        let prepared = PreparedVerificationKey::prepare(zero.clone());
        assert_eq!(
            prepared.verify(preimage, &sig).unwrap_err(),
            SignatureError::InvalidVerificationKey
        );
        assert_eq!(
            verify_signature(&zero, preimage, &sig).unwrap_err(),
            SignatureError::InvalidVerificationKey
        );
    }

    #[test]
    fn wave18_prepared_signing_key_reuses_verifying_point_and_from_bytes_matches() {
        assert_eq!(
            SigningKey::from_bytes([0u8; SIGNING_KEY_LEN]),
            Err(SignatureError::InvalidSigningKey)
        );
        let key = SigningKey::from_bytes([0x5A; SIGNING_KEY_LEN]).expect("non-zero seed");
        let prepared_sk = PreparedSigningKey::prepare(&key).expect("prepare signing key");
        let vk = key.verification_key();
        assert_eq!(prepared_sk.verification_key(), vk);

        let reused_vk = prepared_sk.prepared_verification_key();
        let decompressed_vk = PreparedVerificationKey::prepare(vk.clone());
        assert_eq!(reused_vk.raw(), decompressed_vk.raw());

        let preimage = b"wave18-prepared-verifying-point-reuse";
        let sig = prepared_sk.sign(preimage);
        assert_eq!(sig, sign_preimage(&key, preimage).expect("sign_preimage"));
        assert!(reused_vk.verify(preimage, &sig).is_ok());
        assert!(decompressed_vk.verify(preimage, &sig).is_ok());
        assert!(reused_vk.verify(b"tampered", &sig).is_err());

        let other = SigningKey::from_bytes([0x5B; SIGNING_KEY_LEN]).expect("other non-zero seed");
        let other_reused_vk = PreparedSigningKey::prepare(&other)
            .expect("prepare other key")
            .prepared_verification_key();
        assert!(other_reused_vk.verify(preimage, &sig).is_err());
    }

    #[test]
    fn preimage_includes_domain_tag() {
        let obj = test_object();
        let preimage = obj.preimage_bytes();
        let tag = ObjectDomain::PolicyObject.tag();
        assert!(preimage.windows(tag.len()).any(|w| w == tag));
    }

    #[test]
    fn preimage_includes_schema_hash() {
        let obj = test_object();
        let preimage = obj.preimage_bytes();
        let schema = test_schema();
        let schema_bytes = schema.as_bytes();
        assert!(preimage.windows(32).any(|w| w == schema_bytes));
    }

    #[test]
    fn preimage_includes_signature_sentinel() {
        let obj = test_object();
        let preimage = obj.preimage_bytes();
        // The sentinel should be embedded in the encoded unsigned view.
        assert!(
            preimage
                .windows(SIGNATURE_LEN)
                .any(|w| w == SIGNATURE_SENTINEL)
        );
    }

    #[test]
    fn different_data_produces_different_preimage() {
        let obj1 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(1),
        };
        let obj2 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(2),
        };
        assert_ne!(obj1.preimage_bytes(), obj2.preimage_bytes());
    }

    #[test]
    fn different_domains_produce_different_preimage() {
        let obj1 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(42),
        };
        let obj2 = TestObject {
            domain: ObjectDomain::EvidenceRecord,
            schema: test_schema(),
            data: CanonicalValue::U64(42),
        };
        assert_ne!(obj1.preimage_bytes(), obj2.preimage_bytes());
    }

    #[test]
    fn different_schemas_produce_different_preimage() {
        let obj1 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: SchemaHash::from_definition(b"schema-a"),
            data: CanonicalValue::U64(42),
        };
        let obj2 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: SchemaHash::from_definition(b"schema-b"),
            data: CanonicalValue::U64(42),
        };
        assert_ne!(obj1.preimage_bytes(), obj2.preimage_bytes());
    }

    // -- Sign and verify round-trip --

    #[test]
    fn sign_verify_round_trip() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj = test_object();

        let sig = ctx
            .sign(&obj, &sk, "t-001")
            .expect("operation should succeed for valid inputs");
        assert!(ctx.verify(&obj, &vk, &sig, "t-001").is_ok());
    }

    #[test]
    fn guarded_sign_rejects_during_epoch_transition() {
        let mut ctx = SignatureContext::new();
        let mut barrier =
            EpochBarrier::new(SecurityEpoch::from_raw(1), BarrierConfig::deterministic());
        barrier
            .begin_transition(
                SecurityEpoch::from_raw(2),
                TransitionReason::PolicyKeyRotation,
                "epoch-transition",
            )
            .expect("begin transition");

        let err = ctx
            .sign_with_epoch_barrier(&mut barrier, &test_object(), &test_signing_key(), "t-block")
            .unwrap_err();

        assert!(matches!(
            err,
            SignatureError::PreimageError { ref detail }
                if detail.contains("epoch barrier rejected signature emission")
        ));
        assert_eq!(ctx.sign_count(), 0);
        assert_eq!(barrier.in_flight(), 0);
    }

    #[test]
    fn guarded_verify_releases_epoch_guard_after_success() {
        let mut ctx = SignatureContext::new();
        let mut barrier =
            EpochBarrier::new(SecurityEpoch::from_raw(1), BarrierConfig::deterministic());
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj = test_object();
        let sig = ctx.sign(&obj, &sk, "t-sign").expect("sign");

        ctx.verify_with_epoch_barrier(&mut barrier, &obj, &vk, &sig, "t-verify")
            .expect("guarded verify");

        assert_eq!(ctx.verify_count(), 1);
        assert_eq!(barrier.in_flight(), 0);
    }

    #[test]
    fn sign_is_deterministic() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj = test_object();

        let sig1 = ctx
            .sign(&obj, &sk, "t-det-1")
            .expect("operation should succeed for valid inputs");
        let sig2 = ctx
            .sign(&obj, &sk, "t-det-2")
            .expect("operation should succeed for valid inputs");
        assert_eq!(sig1, sig2);
    }

    #[test]
    fn different_keys_produce_different_signatures() {
        let mut ctx = SignatureContext::new();
        let sk1 = SigningKey::from_bytes([1u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let sk2 = SigningKey::from_bytes([2u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let obj = test_object();

        let sig1 = ctx
            .sign(&obj, &sk1, "t-diff-1")
            .expect("operation should succeed for valid inputs");
        let sig2 = ctx
            .sign(&obj, &sk2, "t-diff-2")
            .expect("operation should succeed for valid inputs");
        assert_ne!(sig1, sig2);
    }

    #[test]
    fn different_data_produces_different_signatures() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj1 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(1),
        };
        let obj2 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(2),
        };

        let sig1 = ctx
            .sign(&obj1, &sk, "t-data-1")
            .expect("operation should succeed for valid inputs");
        let sig2 = ctx
            .sign(&obj2, &sk, "t-data-2")
            .expect("operation should succeed for valid inputs");
        assert_ne!(sig1, sig2);
    }

    // -- Verification failure cases --

    #[test]
    fn verify_fails_with_wrong_key() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let wrong_vk = test_verification_key_from_seed(0xFF);
        let obj = test_object();

        let sig = ctx
            .sign(&obj, &sk, "t-wrong-key")
            .expect("operation should succeed for valid inputs");
        let err = ctx
            .verify(&obj, &wrong_vk, &sig, "t-wrong-key")
            .unwrap_err();
        assert!(matches!(err, SignatureError::VerificationFailed { .. }));
    }

    #[test]
    fn verify_fails_with_tampered_signature() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj = test_object();

        let mut sig = ctx
            .sign(&obj, &sk, "t-tamper")
            .expect("operation should succeed for valid inputs");
        sig.lower[0] ^= 0xFF; // tamper
        let err = ctx.verify(&obj, &vk, &sig, "t-tamper").unwrap_err();
        assert!(matches!(err, SignatureError::VerificationFailed { .. }));
    }

    #[test]
    fn verify_fails_with_different_object() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj1 = test_object();
        let obj2 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(999),
        };

        let sig = ctx
            .sign(&obj1, &sk, "t-diff-obj")
            .expect("operation should succeed for valid inputs");
        let err = ctx.verify(&obj2, &vk, &sig, "t-diff-obj").unwrap_err();
        assert!(matches!(err, SignatureError::VerificationFailed { .. }));
    }

    // -- Multi-signature: all signers get the same preimage --

    #[test]
    fn multi_sig_same_preimage() {
        let sk1 = SigningKey::from_bytes([1u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let sk2 = SigningKey::from_bytes([2u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let sk3 = SigningKey::from_bytes([3u8; SIGNING_KEY_LEN])
            .expect("operation should succeed for valid inputs");
        let obj = test_object();

        let preimage = obj.preimage_bytes();

        // All signers compute preimage from the same unsigned view.
        let obj2 = test_object();
        let obj3 = test_object();
        assert_eq!(preimage, obj2.preimage_bytes());
        assert_eq!(preimage, obj3.preimage_bytes());

        // Each produces a different signature on the same preimage.
        let mut ctx = SignatureContext::new();
        let sig1 = ctx
            .sign(&obj, &sk1, "t-ms-1")
            .expect("operation should succeed for valid inputs");
        let sig2 = ctx
            .sign(&obj, &sk2, "t-ms-2")
            .expect("operation should succeed for valid inputs");
        let sig3 = ctx
            .sign(&obj, &sk3, "t-ms-3")
            .expect("operation should succeed for valid inputs");
        assert_ne!(sig1, sig2);
        assert_ne!(sig2, sig3);
        assert_ne!(sig1, sig3);

        // Each verifies against its own key.
        assert!(
            ctx.verify(&obj, &sk1.verification_key(), &sig1, "t-ms-v1")
                .is_ok()
        );
        assert!(
            ctx.verify(&obj, &sk2.verification_key(), &sig2, "t-ms-v2")
                .is_ok()
        );
        assert!(
            ctx.verify(&obj, &sk3.verification_key(), &sig3, "t-ms-v3")
                .is_ok()
        );

        // Cross-key verification fails.
        assert!(
            ctx.verify(&obj, &sk1.verification_key(), &sig2, "t-ms-x1")
                .is_err()
        );
    }

    // -- Invalid key rejection --

    #[test]
    fn zero_signing_key_rejected() {
        let err = SigningKey::from_bytes([0u8; SIGNING_KEY_LEN]).unwrap_err();
        assert_eq!(err, SignatureError::InvalidSigningKey);
    }

    // -- Ed25519 specific tests --

    #[test]
    fn ed25519_keypair_generation() {
        let (sk, vk) = generate_keypair();

        // Verify derived verification key matches generated one
        assert_eq!(sk.verification_key(), vk);

        // Basic sign/verify works with generated keys
        let mut ctx = SignatureContext::new();
        let obj = test_object();
        let sig = ctx
            .sign(&obj, &sk, "t-gen")
            .expect("operation should succeed for valid inputs");
        assert!(ctx.verify(&obj, &vk, &sig, "t-gen").is_ok());
    }

    #[test]
    fn ed25519_keypair_generation_from_seed() {
        let seed = [42u8; 32];
        let (sk1, vk1) = generate_keypair_from_seed(&seed);
        let (sk2, vk2) = generate_keypair_from_seed(&seed);

        // Same seed should produce same keys
        assert_eq!(sk1, sk2);
        assert_eq!(vk1, vk2);

        // Different seed should produce different keys
        let different_seed = [43u8; 32];
        let (sk3, vk3) = generate_keypair_from_seed(&different_seed);
        assert_ne!(sk1, sk3);
        assert_ne!(vk1, vk3);
    }

    #[test]
    fn ed25519_non_repudiation() {
        // Given only a public key, it should be impossible to forge signatures
        let (sk, vk) = generate_keypair();
        let obj = test_object();

        // Create a valid signature with the private key
        let mut ctx = SignatureContext::new();
        let valid_sig = ctx
            .sign(&obj, &sk, "t-nonrep")
            .expect("operation should succeed for valid inputs");

        // Verification with public key succeeds
        assert!(ctx.verify(&obj, &vk, &valid_sig, "t-nonrep").is_ok());

        // Attempting to "forge" by modifying signature fails
        let mut forged_sig = valid_sig;
        forged_sig.lower[0] ^= 1;
        assert!(ctx.verify(&obj, &vk, &forged_sig, "t-forge").is_err());

        // Attempting to sign with just public key is impossible
        // (This is enforced by the type system - VerificationKey doesn't have sign method)
        // The Ed25519 algorithm guarantees non-repudiation by design
    }

    #[test]
    fn ed25519_signature_tamper_detection() {
        let (sk, vk) = generate_keypair();
        let obj = test_object();
        let mut ctx = SignatureContext::new();

        let sig = ctx
            .sign(&obj, &sk, "t-tamper")
            .expect("operation should succeed for valid inputs");

        // Original signature verifies
        assert!(ctx.verify(&obj, &vk, &sig, "t-tamper").is_ok());

        // Tampering with any byte of signature causes verification to fail
        for i in 0..SIGNATURE_LEN {
            let mut tampered_sig = sig.clone();
            let sig_bytes = tampered_sig.to_bytes();
            let mut modified_bytes = sig_bytes;
            modified_bytes[i] ^= 0xFF;
            tampered_sig = Signature::from_bytes(modified_bytes);

            let result = ctx.verify(&obj, &vk, &tampered_sig, "t-tamper-byte");
            assert!(
                result.is_err(),
                "Tampering byte {} should cause verification failure",
                i
            );
        }
    }

    #[test]
    fn ed25519_wrong_public_key_fails() {
        let (sk1, _vk1) = generate_keypair();
        let (_sk2, vk2) = generate_keypair();
        let obj = test_object();
        let mut ctx = SignatureContext::new();

        // Sign with key 1
        let sig = ctx
            .sign(&obj, &sk1, "t-wrong-key")
            .expect("operation should succeed for valid inputs");

        // Verify with key 2 should fail
        let result = ctx.verify(&obj, &vk2, &sig, "t-wrong-key");
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            SignatureError::VerificationFailed { .. }
        ));
    }

    #[test]
    fn zero_verification_key_rejected() {
        let err = VerificationKey::from_bytes([0u8; VERIFICATION_KEY_LEN]).unwrap_err();
        assert_eq!(err, SignatureError::InvalidVerificationKey);
    }

    #[test]
    fn weak_verification_key_and_deserialization_are_rejected() {
        assert_eq!(
            VerificationKey::from_bytes(WEAK_PUBLIC_KEY),
            Err(SignatureError::InvalidVerificationKey)
        );

        // Preserve the legacy wire shape while validating on restoration.
        let serialized = serde_json::to_string(&VerificationKey {
            inner: WEAK_PUBLIC_KEY,
        })
        .expect("serialize weak-key regression fixture");
        assert!(serde_json::from_str::<VerificationKey>(&serialized).is_err());

        // Defense in depth: even a key constructed inside this module cannot
        // bypass validation at the verification call.
        let weak = VerificationKey {
            inner: WEAK_PUBLIC_KEY,
        };
        let signature = sign_preimage(&test_signing_key(), b"strict-message")
            .expect("sign strict-verification regression message");
        assert_eq!(
            verify_signature(&weak, b"strict-message", &signature),
            Err(SignatureError::InvalidVerificationKey)
        );
        let prepared = PreparedVerificationKey::prepare(weak);
        assert_eq!(
            prepared
                .verify(b"strict-message", &signature)
                .expect_err("prepared verifier must reject weak keys"),
            SignatureError::InvalidVerificationKey
        );
    }

    #[test]
    fn strict_verification_rejects_cctv_low_order_r_vector() {
        let key = VerificationKey::from_bytes(CCTV_LOW_ORDER_R_PUBLIC_KEY)
            .expect("CCTV case 304 uses a strong public key");
        let signature = Signature::from_bytes(CCTV_LOW_ORDER_R_SIGNATURE);
        assert!(matches!(
            verify_signature(&key, b"ed25519vectors 7", &signature),
            Err(SignatureError::VerificationFailed { .. })
        ));
        let prepared = PreparedVerificationKey::prepare(key);
        assert!(matches!(
            prepared.verify(b"ed25519vectors 7", &signature),
            Err(SignatureError::VerificationFailed { .. })
        ));
    }

    // -- Signature sentinel --

    #[test]
    fn sentinel_is_all_zeros() {
        assert!(SIGNATURE_SENTINEL.iter().all(|&b| b == 0));
        let sig = Signature::from_bytes(SIGNATURE_SENTINEL);
        assert!(sig.is_sentinel());
    }

    #[test]
    fn non_sentinel_signature() {
        let sig = Signature::from_bytes([1u8; SIGNATURE_LEN]);
        assert!(!sig.is_sentinel());
    }

    // -- Canonicality check before signing --

    #[test]
    fn canonical_check_passes_for_valid_value() {
        let value = CanonicalValue::U64(42);
        assert!(check_canonical_for_signing(&value).is_ok());
    }

    #[test]
    fn canonical_check_passes_for_complex_value() {
        let value = CanonicalValue::Map(BTreeMap::from([
            ("alpha".to_string(), CanonicalValue::U64(1)),
            (
                "beta".to_string(),
                CanonicalValue::Array(vec![CanonicalValue::Bool(true), CanonicalValue::Null]),
            ),
        ]));
        assert!(check_canonical_for_signing(&value).is_ok());
    }

    // -- Build preimage helper --

    #[test]
    fn build_preimage_matches_trait() {
        let obj = test_object();
        let trait_preimage = obj.preimage_bytes();
        let helper_preimage = build_preimage(
            obj.signature_domain(),
            obj.signature_schema(),
            &obj.unsigned_view(),
        );
        assert_eq!(trait_preimage, helper_preimage);
    }

    // -- Preimage hash --

    #[test]
    fn preimage_hash_is_deterministic() {
        let obj = test_object();
        let preimage = obj.preimage_bytes();
        let h1 = preimage_hash(&preimage);
        let h2 = preimage_hash(&preimage);
        assert_eq!(h1, h2);
    }

    // -- Event tracking --

    #[test]
    fn context_tracks_sign_events() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj = test_object();

        ctx.sign(&obj, &sk, "t-track")
            .expect("operation should succeed for valid inputs");
        assert_eq!(ctx.sign_count(), 1);
        assert_eq!(ctx.verify_count(), 0);
        assert_eq!(ctx.failure_count(), 0);

        let events = ctx.drain_events();
        assert_eq!(events.len(), 1);
        assert!(matches!(
            events[0].event_type,
            SignatureEventType::Signed { .. }
        ));
        assert_eq!(events[0].trace_id, "t-track");
    }

    #[test]
    fn context_tracks_verify_events() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj = test_object();

        let sig = ctx
            .sign(&obj, &sk, "t-v1")
            .expect("operation should succeed for valid inputs");
        ctx.verify(&obj, &vk, &sig, "t-v2")
            .expect("operation should succeed for valid inputs");
        assert_eq!(ctx.verify_count(), 1);
    }

    #[test]
    fn context_tracks_failure_events() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let wrong_vk = test_verification_key_from_seed(0xAA);
        let obj = test_object();

        let sig = ctx
            .sign(&obj, &sk, "t-fail")
            .expect("operation should succeed for valid inputs");
        ctx.verify(&obj, &wrong_vk, &sig, "t-fail").unwrap_err();
        assert_eq!(ctx.failure_count(), 1);

        let counts = ctx.event_counts();
        assert_eq!(counts.get("signed"), Some(&1));
        assert_eq!(counts.get("verification_failed"), Some(&1));
    }

    #[test]
    fn drain_events_clears() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj = test_object();
        ctx.sign(&obj, &sk, "t-drain")
            .expect("operation should succeed for valid inputs");
        assert_eq!(ctx.drain_events().len(), 1);
        assert_eq!(ctx.drain_events().len(), 0);
    }

    // -- Display --

    #[test]
    fn signature_display() {
        let sig = Signature::from_bytes([0xAB; SIGNATURE_LEN]);
        let display = sig.to_string();
        assert!(display.contains("abababab"));
        assert!(display.contains("..."));
    }

    #[test]
    fn signature_error_display() {
        let vk = test_verification_key_from_seed(1);
        let err = SignatureError::VerificationFailed {
            signer: vk,
            reason: "bad sig".to_string(),
        };
        assert!(err.to_string().contains("bad sig"));

        assert_eq!(
            SignatureError::InvalidSigningKey.to_string(),
            "signing key is all zeros"
        );
    }

    #[test]
    fn event_type_display() {
        let vk = test_verification_key_from_seed(1);
        let evt = SignatureEventType::Signed { signer: vk };
        assert!(evt.to_string().contains("signed by"));
    }

    // -- Serialization round-trips --

    #[test]
    fn signing_key_serialization_round_trip() {
        let sk = test_signing_key();
        let json = serde_json::to_string(&sk).expect("serialize derived Serialize");
        let restored: SigningKey =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(sk, restored);
    }

    #[test]
    fn verification_key_serialization_round_trip() {
        let vk = test_signing_key().verification_key();
        let json = serde_json::to_string(&vk).expect("serialize derived Serialize");
        let restored: VerificationKey =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(vk, restored);
    }

    #[test]
    fn signature_serialization_round_trip() {
        let mut ctx = SignatureContext::new();
        let sig = ctx
            .sign(&test_object(), &test_signing_key(), "t-ser")
            .expect("operation should succeed for valid inputs");
        let json = serde_json::to_string(&sig).expect("serialize derived Serialize");
        let restored: Signature =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(sig, restored);
    }

    #[test]
    fn signature_error_serialization_round_trip() {
        let errors = [
            SignatureError::InvalidSigningKey,
            SignatureError::InvalidVerificationKey,
            SignatureError::NonCanonicalObject {
                detail: "test".to_string(),
            },
            SignatureError::PreimageError {
                detail: "fail".to_string(),
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let restored: SignatureError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(*err, restored);
        }
    }

    #[test]
    fn signature_event_serialization_round_trip() {
        let event = SignatureEvent {
            event_type: SignatureEventType::Signed {
                signer: test_signing_key().verification_key(),
            },
            domain: ObjectDomain::PolicyObject,
            trace_id: "t-serde".to_string(),
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        let restored: SignatureEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(event, restored);
    }

    // -- Default --

    #[test]
    fn context_default_is_empty() {
        let ctx = SignatureContext::default();
        assert_eq!(ctx.sign_count(), 0);
        assert_eq!(ctx.verify_count(), 0);
        assert_eq!(ctx.failure_count(), 0);
    }

    // -- Constant-time comparison --

    // Removed: constant_time_eq_same() and constant_time_eq_different() tests
    // These tests were ignored due to API drift - the constant_time_eq_64 helper
    // was removed/renamed and these tests contained only unimplemented!() placeholders

    // -- Enrichment: std::error --

    #[test]
    fn signature_error_implements_std_error() {
        let variants: [Box<dyn std::error::Error>; 4] = [
            Box::new(SignatureError::NonCanonicalObject {
                detail: "bad order".into(),
            }),
            Box::new(SignatureError::PreimageError {
                detail: "hash fail".into(),
            }),
            Box::new(SignatureError::InvalidSigningKey),
            Box::new(SignatureError::InvalidVerificationKey),
        ];
        let mut displays = std::collections::BTreeSet::new();
        for v in &variants {
            let msg = format!("{v}");
            assert!(!msg.is_empty());
            displays.insert(msg);
        }
        assert_eq!(
            displays.len(),
            4,
            "all 4 tested variants produce distinct messages"
        );
    }

    // -- Enrichment: Display uniqueness, serde, boundary, determinism --

    #[test]
    fn signature_event_type_display_all_unique() {
        let vk1 = test_verification_key_from_seed(1);
        let types = [
            SignatureEventType::Signed {
                signer: vk1.clone(),
            },
            SignatureEventType::Verified {
                signer: vk1.clone(),
            },
            SignatureEventType::VerificationFailed {
                signer: vk1,
                reason: "bad".to_string(),
            },
        ];
        let displays: std::collections::BTreeSet<String> =
            types.iter().map(|t| t.to_string()).collect();
        assert_eq!(displays.len(), types.len());
    }

    #[test]
    fn object_domain_tag_is_deterministic() {
        let tag1 = ObjectDomain::PolicyObject.tag();
        let tag2 = ObjectDomain::PolicyObject.tag();
        assert_eq!(tag1, tag2);
    }

    #[test]
    fn signing_key_bytes_roundtrip() {
        let bytes = [42u8; SIGNING_KEY_LEN];
        let sk = SigningKey::from_bytes(bytes).expect("operation should succeed for valid inputs");
        assert_eq!(sk.as_bytes(), &bytes);
    }

    #[test]
    fn verification_key_bytes_roundtrip() {
        let vk = test_verification_key_from_seed(99);
        let bytes = *vk.as_bytes();
        let restored =
            VerificationKey::from_bytes(bytes).expect("operation should succeed for valid inputs");
        assert_eq!(restored.as_bytes(), &bytes);
    }

    #[test]
    fn signature_bytes_roundtrip() {
        let bytes = [0xCC; SIGNATURE_LEN];
        let sig = Signature::from_bytes(bytes);
        assert_eq!(sig.lower, bytes[..32]);
        assert_eq!(sig.upper, bytes[32..]);
    }

    #[test]
    fn context_event_counts_accumulate() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj = test_object();
        ctx.sign(&obj, &sk, "t-1")
            .expect("operation should succeed for valid inputs");
        ctx.sign(&obj, &sk, "t-2")
            .expect("operation should succeed for valid inputs");
        assert_eq!(ctx.sign_count(), 2);
        let counts = ctx.event_counts();
        assert_eq!(counts.get("signed"), Some(&2));
    }

    #[test]
    fn canonical_value_map_ordering_deterministic() {
        let map1 = CanonicalValue::Map(BTreeMap::from([
            ("z".to_string(), CanonicalValue::U64(1)),
            ("a".to_string(), CanonicalValue::U64(2)),
        ]));
        let map2 = CanonicalValue::Map(BTreeMap::from([
            ("a".to_string(), CanonicalValue::U64(2)),
            ("z".to_string(), CanonicalValue::U64(1)),
        ]));
        // BTreeMap ensures same canonical form regardless of insertion order
        let json1 = serde_json::to_string(&map1).expect("serialize derived Serialize");
        let json2 = serde_json::to_string(&map2).expect("serialize derived Serialize");
        assert_eq!(json1, json2);
    }

    #[test]
    fn preimage_hash_different_for_different_data() {
        let obj1 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(1),
        };
        let obj2 = TestObject {
            domain: ObjectDomain::PolicyObject,
            schema: test_schema(),
            data: CanonicalValue::U64(2),
        };
        let h1 = preimage_hash(&obj1.preimage_bytes());
        let h2 = preimage_hash(&obj2.preimage_bytes());
        assert_ne!(h1, h2);
    }

    // -----------------------------------------------------------------------
    // Enrichment tests
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_signing_key_clone_equality() {
        let sk = test_signing_key();
        let sk2 = sk.clone();
        assert_eq!(sk, sk2);
        assert_eq!(sk.as_bytes(), sk2.as_bytes());
    }

    #[test]
    fn enrichment_verification_key_clone_equality() {
        let vk = test_signing_key().verification_key();
        let vk2 = vk.clone();
        assert_eq!(vk, vk2);
        assert_eq!(vk.to_hex(), vk2.to_hex());
    }

    #[test]
    fn enrichment_signature_clone_equality() {
        let mut ctx = SignatureContext::new();
        let sig = ctx
            .sign(&test_object(), &test_signing_key(), "t-clone")
            .expect("operation should succeed for valid inputs");
        let sig2 = sig.clone();
        assert_eq!(sig, sig2);
        assert_eq!(sig.to_bytes(), sig2.to_bytes());
    }

    #[test]
    fn enrichment_signature_error_clone_equality() {
        let err = SignatureError::VerificationFailed {
            signer: test_verification_key_from_seed(0xAB),
            reason: "tampered".to_string(),
        };
        let err2 = err.clone();
        assert_eq!(err, err2);
    }

    #[test]
    fn enrichment_signature_event_clone_equality() {
        let event = SignatureEvent {
            event_type: SignatureEventType::CanonicalityCheckFailed {
                detail: "non-canonical".to_string(),
            },
            domain: ObjectDomain::Revocation,
            trace_id: "t-clone-event".to_string(),
        };
        let event2 = event.clone();
        assert_eq!(event, event2);
        assert_eq!(event.trace_id, event2.trace_id);
    }

    #[test]
    fn enrichment_signature_json_has_lower_upper_fields() {
        let sig = Signature::from_bytes([0xDD; SIGNATURE_LEN]);
        let json = serde_json::to_string(&sig).expect("serialize derived Serialize");
        assert!(
            json.contains("\"lower\""),
            "JSON must contain 'lower' field"
        );
        assert!(
            json.contains("\"upper\""),
            "JSON must contain 'upper' field"
        );
    }

    #[test]
    fn enrichment_signature_error_json_has_variant_tag() {
        let err = SignatureError::PreimageError {
            detail: "hash collision".to_string(),
        };
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        assert!(
            json.contains("PreimageError"),
            "JSON must contain variant tag 'PreimageError'"
        );
        assert!(
            json.contains("hash collision"),
            "JSON must contain detail text"
        );
    }

    #[test]
    fn enrichment_signature_event_json_has_all_fields() {
        let event = SignatureEvent {
            event_type: SignatureEventType::Verified {
                signer: test_verification_key_from_seed(0x11),
            },
            domain: ObjectDomain::SignedManifest,
            trace_id: "t-json-fields".to_string(),
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        assert!(json.contains("\"event_type\""));
        assert!(json.contains("\"domain\""));
        assert!(json.contains("\"trace_id\""));
    }

    #[test]
    fn enrichment_verification_key_serde_roundtrip_preserves_ordering() {
        let mut keys = [
            test_verification_key_from_seed(0x01),
            test_verification_key_from_seed(0x02),
        ];
        keys.sort();
        let [vk_a, vk_b] = keys;
        assert!(vk_a < vk_b, "Ord should order by bytes");

        let json_a = serde_json::to_string(&vk_a).expect("serialize derived Serialize");
        let json_b = serde_json::to_string(&vk_b).expect("serialize derived Serialize");
        let restored_a: VerificationKey =
            serde_json::from_str(&json_a).expect("deserialize known-valid JSON");
        let restored_b: VerificationKey =
            serde_json::from_str(&json_b).expect("deserialize known-valid JSON");
        assert!(
            restored_a < restored_b,
            "Ord must be preserved after serde roundtrip"
        );
    }

    #[test]
    fn enrichment_all_signature_error_displays_unique() {
        let vk = test_verification_key_from_seed(0x77);
        let variants = [
            SignatureError::VerificationFailed {
                signer: vk,
                reason: "mismatch".to_string(),
            },
            SignatureError::NonCanonicalObject {
                detail: "out of order".to_string(),
            },
            SignatureError::PreimageError {
                detail: "encoding failed".to_string(),
            },
            SignatureError::InvalidSigningKey,
            SignatureError::InvalidVerificationKey,
        ];
        let displays: std::collections::BTreeSet<String> =
            variants.iter().map(|e| e.to_string()).collect();
        assert_eq!(
            displays.len(),
            variants.len(),
            "all 5 error variants must produce distinct Display strings"
        );
    }

    #[test]
    fn enrichment_signature_from_bytes_boundary_split() {
        // Verify byte 31 goes to lower and byte 32 goes to upper
        let mut bytes = [0u8; SIGNATURE_LEN];
        bytes[31] = 0xFF; // last byte of lower half
        bytes[32] = 0xAA; // first byte of upper half
        let sig = Signature::from_bytes(bytes);
        assert_eq!(sig.lower[31], 0xFF);
        assert_eq!(sig.upper[0], 0xAA);
        // Roundtrip must preserve exact split
        let roundtripped = sig.to_bytes();
        assert_eq!(roundtripped, bytes);
    }

    #[test]
    fn enrichment_signature_ord_and_hash_consistency() {
        let sig_a = Signature::from_bytes([0x01; SIGNATURE_LEN]);
        let sig_b = Signature::from_bytes([0x02; SIGNATURE_LEN]);
        // Ord is derived, so lower bytes differ => sig_a < sig_b
        assert!(sig_a < sig_b);

        // BTreeSet uses Ord; ensure both are kept distinct
        let mut set = std::collections::BTreeSet::new();
        set.insert(sig_a.clone());
        set.insert(sig_b.clone());
        set.insert(sig_a.clone()); // duplicate
        assert_eq!(set.len(), 2);
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 6: sentinel, constants, build_preimage, Display
    // -----------------------------------------------------------------------

    #[test]
    fn enrichment_signature_sentinel_is_all_zeros() {
        assert!(SIGNATURE_SENTINEL.iter().all(|&b| b == 0));
        assert_eq!(SIGNATURE_SENTINEL.len(), SIGNATURE_LEN);
    }

    #[test]
    fn enrichment_signature_is_sentinel_true_for_zeros() {
        let sig = Signature::from_bytes([0u8; SIGNATURE_LEN]);
        assert!(sig.is_sentinel());
    }

    #[test]
    fn enrichment_signature_is_sentinel_false_for_nonzero() {
        let mut bytes = [0u8; SIGNATURE_LEN];
        bytes[0] = 1;
        let sig = Signature::from_bytes(bytes);
        assert!(!sig.is_sentinel());
    }

    #[test]
    fn enrichment_constants_expected_values() {
        assert_eq!(SIGNING_KEY_LEN, 32);
        assert_eq!(VERIFICATION_KEY_LEN, 32);
        assert_eq!(SIGNATURE_LEN, 64);
    }

    #[test]
    fn enrichment_build_preimage_matches_trait_method() {
        let obj = test_object();
        let trait_preimage = obj.preimage_bytes();
        let manual_preimage = build_preimage(
            obj.signature_domain(),
            obj.signature_schema(),
            &obj.unsigned_view(),
        );
        assert_eq!(trait_preimage, manual_preimage);
    }

    #[test]
    fn enrichment_preimage_hash_deterministic() {
        let obj = test_object();
        let preimage = obj.preimage_bytes();
        let h1 = preimage_hash(&preimage);
        let h2 = preimage_hash(&preimage);
        assert_eq!(h1, h2);
    }

    #[test]
    fn enrichment_signature_display_format() {
        let sig = Signature::from_bytes([0xAB; SIGNATURE_LEN]);
        let display = sig.to_string();
        // Display shows first 8 bytes of lower + "..." + last 8 bytes of upper
        assert!(display.contains("..."));
        assert!(display.starts_with("abababab"));
    }

    #[test]
    fn enrichment_verification_key_hex_is_lowercase() {
        let vk = test_verification_key_from_seed(0xAB);
        let hex = vk.to_hex();
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }

    #[test]
    fn enrichment_signing_key_serde_roundtrip() {
        let sk = test_signing_key();
        let json = serde_json::to_string(&sk).expect("serialize derived Serialize");
        let restored: SigningKey =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(sk, restored);
    }

    #[test]
    fn enrichment_sign_verify_roundtrip_via_context() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let vk = sk.verification_key();
        let obj = test_object();
        let sig = ctx
            .sign(&obj, &sk, "t-rv")
            .expect("operation should succeed for valid inputs");
        ctx.verify(&obj, &vk, &sig, "t-rv2")
            .expect("operation should succeed for valid inputs");
        assert_eq!(ctx.sign_count(), 1);
        assert_eq!(ctx.verify_count(), 1);
        assert_eq!(ctx.failure_count(), 0);
    }

    #[test]
    fn enrichment_drain_events_clears_and_returns() {
        let mut ctx = SignatureContext::new();
        ctx.sign(&test_object(), &test_signing_key(), "t-drain")
            .expect("operation should succeed for valid inputs");
        let events = ctx.drain_events();
        assert_eq!(events.len(), 1);
        // After drain, events list is empty.
        assert!(ctx.drain_events().is_empty());
    }

    #[test]
    fn enrichment_wrong_key_verification_fails() {
        let mut ctx = SignatureContext::new();
        let sk = test_signing_key();
        let obj = test_object();
        let sig = ctx
            .sign(&obj, &sk, "t-wrong")
            .expect("operation should succeed for valid inputs");
        let wrong_vk = test_verification_key_from_seed(0xBB);
        let err = ctx.verify(&obj, &wrong_vk, &sig, "t-wrong2").unwrap_err();
        assert!(matches!(err, SignatureError::VerificationFailed { .. }));
        assert_eq!(ctx.failure_count(), 1);
    }

    #[test]
    fn enrichment_sign_rejects_zero_signing_key() {
        let err = SigningKey::from_bytes([0u8; SIGNING_KEY_LEN]).unwrap_err();
        assert_eq!(err, SignatureError::InvalidSigningKey);
    }

    #[test]
    fn enrichment_verify_rejects_zero_verification_key() {
        let err = VerificationKey::from_bytes([0u8; VERIFICATION_KEY_LEN]).unwrap_err();
        assert_eq!(err, SignatureError::InvalidVerificationKey);
    }

    #[test]
    fn enrichment_check_canonical_for_signing_accepts_u64() {
        let val = CanonicalValue::U64(42);
        assert!(check_canonical_for_signing(&val).is_ok());
    }
}
