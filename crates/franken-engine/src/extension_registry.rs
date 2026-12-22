//! Signed extension registry with enforceable provenance and revocation.
//!
//! Provides the ecosystem trust foundation: every published extension carries
//! a signed manifest with content-addressed artifacts, publisher identity
//! attestation, and revocation support. The registry enforces provenance
//! verification on installation and propagates revocation events to runtimes.
//!
//! ## Package Format
//!
//! An extension package consists of:
//! - A signed manifest (publisher key, version, capabilities, content hashes)
//! - Content-addressed artifact blobs (code, assets)
//! - Provenance metadata (build descriptors, dependency hashes)
//!
//! ## Namespace Model
//!
//! Extensions use scoped namespaces (`@org/extension-name`) to prevent
//! squatting. Namespace claims require publisher identity verification.
//!
//! Plan references: Section 15 Pillar 1, 9A.10 (Provenance+Revocation),
//! 9F.9 (Revocation Mesh SLO), 9F.11 (Semantic Build Graph).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::engine_object_id::{self, EngineObjectId, ObjectDomain, SchemaId};
use crate::hash_tiers::ContentHash;
use crate::policy_checkpoint::DeterministicTimestamp;
use crate::signature_preimage::{Signature, VerificationKey, verify_signature};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const REGISTRY_ZONE: &str = "extension-registry";
const PACKAGE_SCHEMA_DEF: &[u8] = b"ExtensionPackage.v1";
const PUBLISHER_SCHEMA_DEF: &[u8] = b"ExtensionPublisher.v1";

/// Maximum number of capabilities an extension may declare.
const MAX_CAPABILITIES: usize = 256;

/// Maximum number of artifacts in a single package.
const MAX_ARTIFACTS: usize = 1024;

/// Maximum length of a scope name (bytes).
const MAX_SCOPE_LEN: usize = 128;

/// Maximum length of an extension name (bytes).
const MAX_NAME_LEN: usize = 128;

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn append_count(buf: &mut Vec<u8>, count: usize) {
    buf.extend_from_slice(&(count as u64).to_le_bytes());
}

// ---------------------------------------------------------------------------
// RegistryError
// ---------------------------------------------------------------------------

/// Errors produced by registry operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegistryError {
    /// Publisher not found in the registry.
    PublisherNotFound { publisher_id: EngineObjectId },
    /// Publisher with this identity already exists (prevents re-registration after revocation).
    PublisherAlreadyExists { publisher_id: EngineObjectId },
    /// Publisher key has been revoked.
    PublisherRevoked { publisher_id: EngineObjectId },
    /// Manifest-embedded publisher key does not match the registered publisher key.
    PublisherKeyMismatch { publisher_id: EngineObjectId },
    /// Package with this name and version already exists.
    PackageAlreadyExists {
        scope: String,
        name: String,
        version: PackageVersion,
    },
    /// Package not found.
    PackageNotFound {
        scope: String,
        name: String,
        version: PackageVersion,
    },
    /// Package has been revoked.
    PackageRevoked { package_id: EngineObjectId },
    /// Manifest signature verification failed.
    SignatureInvalid { reason: String },
    /// Content hash mismatch between manifest and artifact.
    ContentHashMismatch {
        artifact_name: String,
        expected: ContentHash,
        actual: ContentHash,
    },
    /// Namespace scope not owned by this publisher.
    ScopeNotOwned {
        scope: String,
        publisher_id: EngineObjectId,
    },
    /// Too many capabilities declared.
    TooManyCapabilities { count: usize, max: usize },
    /// Too many artifacts in package.
    TooManyArtifacts { count: usize, max: usize },
    /// Invalid scope name.
    InvalidScope { scope: String, reason: String },
    /// Invalid extension name.
    InvalidName { name: String, reason: String },
    /// Revocation event references unknown target.
    RevocationTargetUnknown { target_id: EngineObjectId },
    /// Build descriptor missing required fields.
    BuildDescriptorIncomplete { missing_field: String },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublisherNotFound { publisher_id } => {
                write!(f, "publisher not found: {publisher_id}")
            }
            Self::PublisherAlreadyExists { publisher_id } => {
                write!(f, "publisher already registered: {publisher_id}")
            }
            Self::PublisherRevoked { publisher_id } => {
                write!(f, "publisher revoked: {publisher_id}")
            }
            Self::PublisherKeyMismatch { publisher_id } => {
                write!(
                    f,
                    "manifest publisher key does not match registered publisher: {publisher_id}"
                )
            }
            Self::PackageAlreadyExists {
                scope,
                name,
                version,
            } => write!(f, "package already exists: @{scope}/{name}@{version}"),
            Self::PackageNotFound {
                scope,
                name,
                version,
            } => write!(f, "package not found: @{scope}/{name}@{version}"),
            Self::PackageRevoked { package_id } => {
                write!(f, "package revoked: {package_id}")
            }
            Self::SignatureInvalid { reason } => {
                write!(f, "signature invalid: {reason}")
            }
            Self::ContentHashMismatch {
                artifact_name,
                expected,
                actual,
            } => write!(
                f,
                "content hash mismatch for {artifact_name}: expected {expected}, got {actual}"
            ),
            Self::ScopeNotOwned {
                scope,
                publisher_id,
            } => write!(f, "scope @{scope} not owned by {publisher_id}"),
            Self::TooManyCapabilities { count, max } => {
                write!(f, "too many capabilities: {count} > {max}")
            }
            Self::TooManyArtifacts { count, max } => {
                write!(f, "too many artifacts: {count} > {max}")
            }
            Self::InvalidScope { scope, reason } => {
                write!(f, "invalid scope @{scope}: {reason}")
            }
            Self::InvalidName { name, reason } => {
                write!(f, "invalid name {name}: {reason}")
            }
            Self::RevocationTargetUnknown { target_id } => {
                write!(f, "revocation target unknown: {target_id}")
            }
            Self::BuildDescriptorIncomplete { missing_field } => {
                write!(f, "build descriptor incomplete: missing {missing_field}")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// PackageVersion — semantic versioning
// ---------------------------------------------------------------------------

/// Semantic version for extension packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl PackageVersion {
    pub fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl fmt::Display for PackageVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

// ---------------------------------------------------------------------------
// PublisherIdentity — cryptographic publisher registration
// ---------------------------------------------------------------------------

/// A registered publisher in the extension registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherIdentity {
    /// Deterministic ID derived from publisher verification key.
    pub id: EngineObjectId,
    /// Human-readable display name.
    pub display_name: String,
    /// The publisher's verification (public) key.
    pub verification_key: VerificationKey,
    /// Scopes this publisher owns.
    pub owned_scopes: BTreeSet<String>,
    /// When the publisher was registered.
    pub registered_at: DeterministicTimestamp,
    /// Whether this publisher identity has been revoked.
    pub revoked: bool,
    /// Revocation timestamp, if revoked.
    pub revoked_at: Option<DeterministicTimestamp>,
    /// Reason for revocation, if revoked.
    pub revocation_reason: Option<String>,
}

// ---------------------------------------------------------------------------
// BuildDescriptor — reproducible build metadata
// ---------------------------------------------------------------------------

/// The ID a registry gives the publisher with this key.
///
/// # Errors
/// If no ID can be derived from the key.
pub fn publisher_id(key: &VerificationKey) -> Result<EngineObjectId, RegistryError> {
    engine_object_id::derive_id(
        ObjectDomain::SignedManifest,
        REGISTRY_ZONE,
        &SchemaId::from_definition(PUBLISHER_SCHEMA_DEF),
        key.as_bytes(),
    )
    .map_err(|e| RegistryError::SignatureInvalid {
        reason: format!("failed to derive publisher ID: {e}"),
    })
}

/// Describes how an extension package was built for reproducibility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDescriptor {
    /// Content hash of the build tool (compiler/bundler) binary.
    pub toolchain_hash: ContentHash,
    /// Version string of the build tool.
    pub toolchain_version: String,
    /// Content hash of the source tree at build time.
    pub source_hash: ContentHash,
    /// Deterministic build flags used.
    pub build_flags: Vec<String>,
    /// Content hashes of all direct dependencies.
    pub dependency_hashes: BTreeMap<String, ContentHash>,
    /// Whether the build is reproducible (same inputs always yield same outputs).
    pub reproducible: bool,
}

impl BuildDescriptor {
    /// Validate that all required fields are present.
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.toolchain_version.is_empty() {
            return Err(RegistryError::BuildDescriptorIncomplete {
                missing_field: "toolchain_version".to_string(),
            });
        }
        Ok(())
    }

    /// Compute a canonical content hash of this descriptor.
    pub fn content_hash(&self) -> ContentHash {
        // Injective preimage: ContentHash fields are fixed-width, but the
        // free-form `toolchain_version` must be length-prefixed (it sits
        // between two fixed hashes), and the `build_flags` / `dependency_hashes`
        // collections must be count-prefixed with each variable field
        // length-prefixed, so e.g. build_flags ["ab","c"] cannot alias
        // ["a","bc"] and the two collections cannot blur across their boundary.
        let mut buf = Vec::new();
        buf.extend_from_slice(self.toolchain_hash.as_bytes());
        buf.extend_from_slice(&(self.toolchain_version.len() as u64).to_le_bytes());
        buf.extend_from_slice(self.toolchain_version.as_bytes());
        buf.extend_from_slice(self.source_hash.as_bytes());
        buf.extend_from_slice(&(self.build_flags.len() as u64).to_le_bytes());
        for flag in &self.build_flags {
            buf.extend_from_slice(&(flag.len() as u64).to_le_bytes());
            buf.extend_from_slice(flag.as_bytes());
        }
        buf.extend_from_slice(&(self.dependency_hashes.len() as u64).to_le_bytes());
        for (dep_name, dep_hash) in &self.dependency_hashes {
            buf.extend_from_slice(&(dep_name.len() as u64).to_le_bytes());
            buf.extend_from_slice(dep_name.as_bytes());
            buf.extend_from_slice(dep_hash.as_bytes());
        }
        buf.push(u8::from(self.reproducible));
        ContentHash::compute(&buf)
    }
}

// ---------------------------------------------------------------------------
// ArtifactEntry — content-addressed artifact
// ---------------------------------------------------------------------------

/// A single content-addressed artifact in a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactEntry {
    /// Relative path of the artifact within the package.
    pub path: String,
    /// Content hash of the artifact bytes.
    pub content_hash: ContentHash,
    /// Size in bytes.
    pub size_bytes: u64,
    /// MIME type hint (informational).
    pub mime_type: Option<String>,
}

// ---------------------------------------------------------------------------
// CapabilityDeclaration — requested capabilities
// ---------------------------------------------------------------------------

/// A capability requested by the extension.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CapabilityDeclaration {
    /// Capability name (e.g. "net:outbound", "fs:read:/tmp").
    pub name: String,
    /// Reason the extension needs this capability.
    pub justification: String,
    /// Whether the extension can function without this capability.
    pub optional: bool,
}

// ---------------------------------------------------------------------------
// ExtensionManifest — the signed manifest
// ---------------------------------------------------------------------------

/// The manifest included in every extension package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionManifest {
    /// Scoped namespace (e.g. "myorg").
    pub scope: String,
    /// Extension name (e.g. "weather-ext").
    pub name: String,
    /// Semantic version.
    pub version: PackageVersion,
    /// Publisher ID that signed this manifest.
    pub publisher_id: EngineObjectId,
    /// Publisher verification key (for offline verification).
    pub publisher_key: VerificationKey,
    /// Path of the artifact that runs.
    pub entry: String,
    /// Capability declarations.
    pub capabilities: Vec<CapabilityDeclaration>,
    /// Content-addressed artifact list.
    pub artifacts: Vec<ArtifactEntry>,
    /// Build provenance descriptor.
    pub build: BuildDescriptor,
    /// Content hash of all artifact entries (deterministic ordering).
    pub artifacts_root_hash: ContentHash,
    /// Human-readable description.
    pub description: String,
    /// Optional license identifier.
    pub license: Option<String>,
    /// Dependency declarations (scoped package references).
    pub dependencies: BTreeMap<String, PackageVersion>,
}

impl ExtensionManifest {
    /// Compute the canonical unsigned bytes for signing.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        // A publisher key may sign other kinds of object too.
        let mut buf = b"franken-engine.extension-manifest.v2".to_vec();
        append_len_prefixed(&mut buf, self.scope.as_bytes());
        append_len_prefixed(&mut buf, self.name.as_bytes());
        append_len_prefixed(&mut buf, self.entry.as_bytes());
        buf.extend_from_slice(&self.version.major.to_le_bytes());
        buf.extend_from_slice(&self.version.minor.to_le_bytes());
        buf.extend_from_slice(&self.version.patch.to_le_bytes());
        buf.extend_from_slice(&self.publisher_id.0);
        buf.extend_from_slice(self.publisher_key.as_bytes());
        // Sort capabilities by name for insertion-order independence.
        let mut sorted_caps: Vec<_> = self.capabilities.iter().collect();
        sorted_caps.sort_by(|a, b| a.name.cmp(&b.name));
        append_count(&mut buf, sorted_caps.len());
        for cap in &sorted_caps {
            append_len_prefixed(&mut buf, cap.name.as_bytes());
            append_len_prefixed(&mut buf, cap.justification.as_bytes());
            buf.push(u8::from(cap.optional));
        }
        buf.extend_from_slice(self.artifacts_root_hash.as_bytes());
        buf.extend_from_slice(self.build.content_hash().as_bytes());
        append_len_prefixed(&mut buf, self.description.as_bytes());
        match &self.license {
            Some(lic) => {
                buf.push(1); // present marker
                append_len_prefixed(&mut buf, lic.as_bytes());
            }
            None => {
                buf.push(0); // absent marker
            }
        }
        append_count(&mut buf, self.dependencies.len());
        for (dep_name, dep_ver) in &self.dependencies {
            append_len_prefixed(&mut buf, dep_name.as_bytes());
            buf.extend_from_slice(&dep_ver.major.to_le_bytes());
            buf.extend_from_slice(&dep_ver.minor.to_le_bytes());
            buf.extend_from_slice(&dep_ver.patch.to_le_bytes());
        }
        buf
    }

    /// Compute the content hash of all artifact entries (deterministic).
    /// Artifacts sorted by path for insertion-order independence.
    pub fn compute_artifacts_root(&self) -> ContentHash {
        let mut buf = Vec::new();
        let mut sorted_arts: Vec<_> = self.artifacts.iter().collect();
        sorted_arts.sort_by(|a, b| a.path.cmp(&b.path));
        for art in &sorted_arts {
            append_len_prefixed(&mut buf, art.path.as_bytes());
            buf.extend_from_slice(art.content_hash.as_bytes());
            buf.extend_from_slice(&art.size_bytes.to_le_bytes());
        }
        ContentHash::compute(&buf)
    }

    /// Validate manifest structure (not signature).
    pub fn validate_structure(&self) -> Result<(), RegistryError> {
        validate_scope(&self.scope)?;
        validate_name(&self.name)?;
        if self.capabilities.len() > MAX_CAPABILITIES {
            return Err(RegistryError::TooManyCapabilities {
                count: self.capabilities.len(),
                max: MAX_CAPABILITIES,
            });
        }
        if self.artifacts.len() > MAX_ARTIFACTS {
            return Err(RegistryError::TooManyArtifacts {
                count: self.artifacts.len(),
                max: MAX_ARTIFACTS,
            });
        }
        self.build.validate()?;
        // Verify artifacts root hash matches computed value.
        let computed = self.compute_artifacts_root();
        if computed != self.artifacts_root_hash {
            return Err(RegistryError::ContentHashMismatch {
                artifact_name: "<artifacts_root>".to_string(),
                expected: self.artifacts_root_hash,
                actual: computed,
            });
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SignedPackage — manifest + signature
// ---------------------------------------------------------------------------

/// A signed extension package ready for publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPackage {
    /// The extension manifest.
    pub manifest: ExtensionManifest,
    /// Signature over the manifest's unsigned bytes.
    pub signature: Signature,
    /// Deterministic package ID (derived from manifest content).
    pub package_id: EngineObjectId,
    /// When this package was published.
    pub published_at: DeterministicTimestamp,
    /// Whether this package has been revoked.
    pub revoked: bool,
    /// Revocation timestamp, if revoked.
    pub revoked_at: Option<DeterministicTimestamp>,
    /// Reason for revocation, if revoked.
    pub revocation_reason: Option<String>,
}

impl SignedPackage {
    /// Derive the package ID from manifest content.
    pub fn derive_package_id(
        manifest: &ExtensionManifest,
    ) -> Result<EngineObjectId, RegistryError> {
        let schema_id = SchemaId::from_definition(PACKAGE_SCHEMA_DEF);
        engine_object_id::derive_id(
            ObjectDomain::SignedManifest,
            REGISTRY_ZONE,
            &schema_id,
            &manifest.unsigned_bytes(),
        )
        .map_err(|e| RegistryError::SignatureInvalid {
            reason: format!("failed to derive package ID: {e}"),
        })
    }
}

// ---------------------------------------------------------------------------
// RegistryEvent — structured audit events
// ---------------------------------------------------------------------------

/// Structured event emitted by registry operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryEvent {
    /// Event type.
    pub event_type: RegistryEventType,
    /// Component that emitted the event.
    pub component: String,
    /// Outcome of the operation.
    pub outcome: EventOutcome,
    /// Associated publisher ID, if applicable.
    pub publisher_id: Option<EngineObjectId>,
    /// Associated package ID, if applicable.
    pub package_id: Option<EngineObjectId>,
    /// Scope, if applicable.
    pub scope: Option<String>,
    /// Extension name, if applicable.
    pub name: Option<String>,
    /// Version, if applicable.
    pub version: Option<PackageVersion>,
    /// Error code, if the operation failed.
    pub error_code: Option<String>,
    /// Timestamp of the event.
    pub timestamp: DeterministicTimestamp,
}

/// Type of registry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RegistryEventType {
    PublisherRegistered,
    PublisherRevoked,
    ScopeClaimed,
    PackagePublished,
    PackageQueried,
    PackageVerified,
    PackageRevoked,
    VerificationFailed,
    RevocationPropagated,
}

impl fmt::Display for RegistryEventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::PublisherRegistered => "publisher_registered",
            Self::PublisherRevoked => "publisher_revoked",
            Self::ScopeClaimed => "scope_claimed",
            Self::PackagePublished => "package_published",
            Self::PackageQueried => "package_queried",
            Self::PackageVerified => "package_verified",
            Self::PackageRevoked => "package_revoked",
            Self::VerificationFailed => "verification_failed",
            Self::RevocationPropagated => "revocation_propagated",
        };
        f.write_str(name)
    }
}

/// Outcome of a registry operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EventOutcome {
    Success,
    Denied,
    Error,
}

impl fmt::Display for EventOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Error => "error",
        };
        f.write_str(name)
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

fn validate_scope(scope: &str) -> Result<(), RegistryError> {
    if scope.is_empty() {
        return Err(RegistryError::InvalidScope {
            scope: scope.to_string(),
            reason: "scope cannot be empty".to_string(),
        });
    }
    if scope.len() > MAX_SCOPE_LEN {
        return Err(RegistryError::InvalidScope {
            scope: scope.to_string(),
            reason: format!("scope exceeds maximum length of {MAX_SCOPE_LEN}"),
        });
    }
    if !scope
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RegistryError::InvalidScope {
            scope: scope.to_string(),
            reason: "scope must contain only alphanumeric, hyphen, or underscore".to_string(),
        });
    }
    Ok(())
}

fn validate_name(name: &str) -> Result<(), RegistryError> {
    if name.is_empty() {
        return Err(RegistryError::InvalidName {
            name: name.to_string(),
            reason: "name cannot be empty".to_string(),
        });
    }
    if name.len() > MAX_NAME_LEN {
        return Err(RegistryError::InvalidName {
            name: name.to_string(),
            reason: format!("name exceeds maximum length of {MAX_NAME_LEN}"),
        });
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(RegistryError::InvalidName {
            name: name.to_string(),
            reason: "name must contain only alphanumeric, hyphen, or underscore".to_string(),
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// ExtensionRegistry — the registry itself
// ---------------------------------------------------------------------------

/// Package key for lookup (scope + name + version).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PackageKey {
    pub scope: String,
    pub name: String,
    pub version: PackageVersion,
}

impl fmt::Display for PackageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "@{}/{}@{}", self.scope, self.name, self.version)
    }
}

/// Query parameters for searching packages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageQuery {
    /// Filter by scope (exact match).
    pub scope: Option<String>,
    /// Filter by name (exact match).
    pub name: Option<String>,
    /// Filter by publisher.
    pub publisher_id: Option<EngineObjectId>,
    /// Include revoked packages in results.
    pub include_revoked: bool,
    /// Maximum number of results.
    pub limit: usize,
}

impl Default for PackageQuery {
    fn default() -> Self {
        Self {
            scope: None,
            name: None,
            publisher_id: None,
            include_revoked: false,
            limit: 100,
        }
    }
}

/// Verification result for a package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Whether the package passed verification.
    pub valid: bool,
    /// Package ID that was verified.
    pub package_id: EngineObjectId,
    /// Publisher key used for verification.
    pub publisher_key: VerificationKey,
    /// Whether the publisher is currently active (not revoked).
    pub publisher_active: bool,
    /// Whether the package is currently active (not revoked).
    pub package_active: bool,
    /// Manifest structure valid.
    pub structure_valid: bool,
    /// Signature valid.
    pub signature_valid: bool,
    /// Artifacts root hash matches.
    pub artifacts_root_valid: bool,
    /// Errors encountered during verification, if any.
    pub errors: Vec<String>,
}

/// Signed extension registry providing publish, query, verify, and revoke.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionRegistry {
    /// Registered publishers (each entry carries its own `id` field).
    publishers: Vec<PublisherIdentity>,
    /// Scope ownership: scope name -> publisher ID.
    scope_owners: BTreeMap<String, EngineObjectId>,
    /// Published packages (linear scan by key fields in manifest).
    packages: Vec<SignedPackage>,
    /// Package index by ID for revocation lookups: (package_id, PackageKey) pairs.
    package_index: Vec<(EngineObjectId, PackageKey)>,
    /// Audit event log.
    events: Vec<RegistryEvent>,
    /// Current logical timestamp.
    current_tick: DeterministicTimestamp,
}

impl ExtensionRegistry {
    /// Create a new empty registry.
    pub fn new(start_tick: DeterministicTimestamp) -> Self {
        Self {
            publishers: Vec::new(),
            scope_owners: BTreeMap::new(),
            packages: Vec::new(),
            package_index: Vec::new(),
            events: Vec::new(),
            current_tick: start_tick,
        }
    }

    /// Advance the logical clock. The tick must be monotonically non-decreasing
    /// to preserve audit log temporal integrity.
    pub fn advance_tick(&mut self, tick: DeterministicTimestamp) {
        if tick.0 >= self.current_tick.0 {
            self.current_tick = tick;
        }
        // Silently ignore backward ticks to preserve monotonicity.
    }

    /// Access the audit event log.
    pub fn events(&self) -> &[RegistryEvent] {
        &self.events
    }

    /// Count of published packages (including revoked).
    pub fn package_count(&self) -> usize {
        self.packages.len()
    }

    /// Count of registered publishers (including revoked).
    pub fn publisher_count(&self) -> usize {
        self.publishers.len()
    }

    // -----------------------------------------------------------------------
    // Publisher management
    // -----------------------------------------------------------------------

    /// Register a new publisher identity.
    pub fn register_publisher(
        &mut self,
        display_name: &str,
        verification_key: VerificationKey,
    ) -> Result<EngineObjectId, RegistryError> {
        let publisher_id = publisher_id(&verification_key)?;

        // Reject duplicate publisher registration to prevent re-registration
        // of revoked publishers (which would create a second active entry).
        if self.publishers.iter().any(|p| p.id == publisher_id) {
            return Err(RegistryError::PublisherAlreadyExists {
                publisher_id: publisher_id.clone(),
            });
        }

        let identity = PublisherIdentity {
            id: publisher_id.clone(),
            display_name: display_name.to_string(),
            verification_key,
            owned_scopes: BTreeSet::new(),
            registered_at: self.current_tick,
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        };

        self.publishers.push(identity);
        self.emit_event(
            RegistryEventType::PublisherRegistered,
            EventOutcome::Success,
            Some(publisher_id.clone()),
            None,
            None,
            None,
            None,
            None,
        );
        Ok(publisher_id)
    }

    /// Revoke a publisher identity. All packages from this publisher are
    /// transitively considered untrusted.
    pub fn revoke_publisher(
        &mut self,
        publisher_id: EngineObjectId,
        reason: &str,
    ) -> Result<(), RegistryError> {
        let publisher = self
            .publishers
            .iter_mut()
            .find(|p| p.id == publisher_id)
            .ok_or(RegistryError::PublisherNotFound {
                publisher_id: publisher_id.clone(),
            })?;

        publisher.revoked = true;
        publisher.revoked_at = Some(self.current_tick);
        publisher.revocation_reason = Some(reason.to_string());

        self.emit_event(
            RegistryEventType::PublisherRevoked,
            EventOutcome::Success,
            Some(publisher_id),
            None,
            None,
            None,
            None,
            None,
        );
        Ok(())
    }

    /// Look up a publisher by ID.
    pub fn get_publisher(&self, publisher_id: &EngineObjectId) -> Option<&PublisherIdentity> {
        self.publishers.iter().find(|p| &p.id == publisher_id)
    }

    /// Check if a publisher is active (registered and not revoked).
    pub fn is_publisher_active(&self, publisher_id: &EngineObjectId) -> bool {
        self.publishers
            .iter()
            .find(|p| &p.id == publisher_id)
            .is_some_and(|p| !p.revoked)
    }

    // -----------------------------------------------------------------------
    // Scope management
    // -----------------------------------------------------------------------

    /// Claim a namespace scope for a publisher.
    pub fn claim_scope(
        &mut self,
        publisher_id: EngineObjectId,
        scope: &str,
    ) -> Result<(), RegistryError> {
        validate_scope(scope)?;

        match self.publishers.iter().find(|p| p.id == publisher_id) {
            None => return Err(RegistryError::PublisherNotFound { publisher_id }),
            Some(p) if p.revoked => return Err(RegistryError::PublisherRevoked { publisher_id }),
            Some(_) => {}
        }

        // Check if scope is already owned by someone else.
        if let Some(existing_owner) = self.scope_owners.get(scope) {
            if *existing_owner != publisher_id {
                return Err(RegistryError::ScopeNotOwned {
                    scope: scope.to_string(),
                    publisher_id,
                });
            }
            // Already owned by this publisher — idempotent.
            return Ok(());
        }

        self.scope_owners
            .insert(scope.to_string(), publisher_id.clone());
        if let Some(pub_entry) = self.publishers.iter_mut().find(|p| p.id == publisher_id) {
            pub_entry.owned_scopes.insert(scope.to_string());
        }

        self.emit_event(
            RegistryEventType::ScopeClaimed,
            EventOutcome::Success,
            Some(publisher_id),
            None,
            Some(scope.to_string()),
            None,
            None,
            None,
        );
        Ok(())
    }

    /// Check if a publisher owns a scope.
    pub fn publisher_owns_scope(&self, publisher_id: &EngineObjectId, scope: &str) -> bool {
        self.scope_owners
            .get(scope)
            .is_some_and(|owner| owner == publisher_id)
    }

    /// Check if a publisher owns multiple scopes (batched for performance).
    ///
    /// Returns a vector of booleans in the same order as the input scopes.
    /// This is more efficient than calling `publisher_owns_scope` multiple times
    /// as it reduces BTreeMap traversal overhead from O(n log n) to O(n + m log m)
    /// where n is the number of scopes to check and m is the size of scope_owners.
    pub fn publisher_owns_scopes(
        &self,
        publisher_id: &EngineObjectId,
        scopes: &[&str],
    ) -> Vec<bool> {
        scopes
            .iter()
            .map(|scope| {
                self.scope_owners
                    .get(*scope)
                    .is_some_and(|owner| owner == publisher_id)
            })
            .collect()
    }

    /// Get scope owners for multiple scopes at once (batched for performance).
    ///
    /// Returns a vector of Option<EngineObjectId> in the same order as input scopes.
    /// This enables efficient bulk scope ownership queries without repeated BTreeMap traversals.
    pub fn get_scope_owners(&self, scopes: &[&str]) -> Vec<Option<&EngineObjectId>> {
        scopes
            .iter()
            .map(|scope| self.scope_owners.get(*scope))
            .collect()
    }

    // -----------------------------------------------------------------------
    // Publish
    // -----------------------------------------------------------------------

    /// Publish a signed extension package.
    ///
    /// Validates manifest structure, publisher ownership, scope ownership,
    /// and signature before accepting.
    pub fn publish(
        &mut self,
        manifest: ExtensionManifest,
        signature: Signature,
    ) -> Result<EngineObjectId, RegistryError> {
        // 1. Validate manifest structure.
        manifest.validate_structure()?;

        let pub_id = manifest.publisher_id.clone();

        // 2. Check publisher exists and is active.
        let publisher = self.publishers.iter().find(|p| p.id == pub_id).ok_or(
            RegistryError::PublisherNotFound {
                publisher_id: pub_id.clone(),
            },
        )?;

        if publisher.revoked {
            return Err(RegistryError::PublisherRevoked {
                publisher_id: pub_id,
            });
        }

        if manifest.publisher_key != publisher.verification_key {
            self.emit_event(
                RegistryEventType::VerificationFailed,
                EventOutcome::Denied,
                Some(pub_id.clone()),
                None,
                Some(manifest.scope.clone()),
                Some(manifest.name.clone()),
                Some(manifest.version),
                Some("publisher_key_mismatch".to_string()),
            );
            return Err(RegistryError::PublisherKeyMismatch {
                publisher_id: pub_id,
            });
        }

        // 3. Verify scope ownership.
        if !self.publisher_owns_scope(&pub_id, &manifest.scope) {
            return Err(RegistryError::ScopeNotOwned {
                scope: manifest.scope.clone(),
                publisher_id: pub_id,
            });
        }

        // 4. Check for duplicate.
        let key = PackageKey {
            scope: manifest.scope.clone(),
            name: manifest.name.clone(),
            version: manifest.version,
        };
        if self.packages.iter().any(|p| {
            p.manifest.scope == key.scope
                && p.manifest.name == key.name
                && p.manifest.version == key.version
        }) {
            return Err(RegistryError::PackageAlreadyExists {
                scope: manifest.scope.clone(),
                name: manifest.name.clone(),
                version: manifest.version,
            });
        }

        // 5. Verify signature.
        let unsigned = manifest.unsigned_bytes();
        if verify_signature(&publisher.verification_key, &unsigned, &signature).is_err() {
            self.emit_event(
                RegistryEventType::VerificationFailed,
                EventOutcome::Denied,
                Some(pub_id),
                None,
                Some(manifest.scope.clone()),
                Some(manifest.name.clone()),
                Some(manifest.version),
                Some("signature_invalid".to_string()),
            );
            return Err(RegistryError::SignatureInvalid {
                reason: "manifest signature does not verify against publisher key".to_string(),
            });
        }

        // 6. Derive package ID and store.
        let package_id = SignedPackage::derive_package_id(&manifest)?;

        let package = SignedPackage {
            manifest,
            signature,
            package_id: package_id.clone(),
            published_at: self.current_tick,
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        };

        let scope = package.manifest.scope.clone();
        let name = package.manifest.name.clone();
        let version = package.manifest.version;

        self.package_index.push((package_id.clone(), key.clone()));
        self.packages.push(package);

        self.emit_event(
            RegistryEventType::PackagePublished,
            EventOutcome::Success,
            None,
            Some(package_id.clone()),
            Some(scope),
            Some(name),
            Some(version),
            None,
        );

        Ok(package_id)
    }

    // -----------------------------------------------------------------------
    // Query
    // -----------------------------------------------------------------------

    /// Look up a specific package by scope, name, and version.
    pub fn get_package(
        &self,
        scope: &str,
        name: &str,
        version: PackageVersion,
    ) -> Option<&SignedPackage> {
        self.packages.iter().find(|p| {
            p.manifest.scope == scope && p.manifest.name == name && p.manifest.version == version
        })
    }

    /// Look up a package by its ID.
    pub fn get_package_by_id(&self, package_id: &EngineObjectId) -> Option<&SignedPackage> {
        self.package_index
            .iter()
            .find(|(id, _)| id == package_id)
            .and_then(|(_, key)| {
                self.packages.iter().find(|p| {
                    p.manifest.scope == key.scope
                        && p.manifest.name == key.name
                        && p.manifest.version == key.version
                })
            })
    }

    /// Search packages using a query.
    pub fn search(&self, query: &PackageQuery) -> Vec<&SignedPackage> {
        let mut results: Vec<&SignedPackage> = self
            .packages
            .iter()
            .filter(|pkg| {
                if !query.include_revoked
                    && (pkg.revoked || !self.is_publisher_active(&pkg.manifest.publisher_id))
                {
                    return false;
                }
                if let Some(ref scope) = query.scope
                    && pkg.manifest.scope != *scope
                {
                    return false;
                }
                if let Some(ref name) = query.name
                    && pkg.manifest.name != *name
                {
                    return false;
                }
                if let Some(ref pub_id) = query.publisher_id
                    && pkg.manifest.publisher_id != *pub_id
                {
                    return false;
                }
                true
            })
            .collect();
        results.sort_by(|a, b| {
            a.manifest
                .scope
                .cmp(&b.manifest.scope)
                .then(a.manifest.name.cmp(&b.manifest.name))
                .then(a.manifest.version.cmp(&b.manifest.version))
        });
        results.truncate(query.limit);
        results
    }

    /// List all versions of a named package.
    pub fn list_versions(&self, scope: &str, name: &str) -> Vec<PackageVersion> {
        self.packages
            .iter()
            .filter(|p| p.manifest.scope == scope && p.manifest.name == name)
            .map(|p| p.manifest.version)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Verify
    // -----------------------------------------------------------------------

    /// Verify a package's integrity: signature, structure, provenance, and
    /// revocation status.
    pub fn verify_package(
        &mut self,
        scope: &str,
        name: &str,
        version: PackageVersion,
    ) -> Result<VerificationResult, RegistryError> {
        let key = PackageKey {
            scope: scope.to_string(),
            name: name.to_string(),
            version,
        };
        let pkg = self
            .packages
            .iter()
            .find(|p| {
                p.manifest.scope == key.scope
                    && p.manifest.name == key.name
                    && p.manifest.version == key.version
            })
            .ok_or(RegistryError::PackageNotFound {
                scope: scope.to_string(),
                name: name.to_string(),
                version,
            })?;

        let mut errors = Vec::new();
        let structure_valid = pkg.manifest.validate_structure().is_ok();
        if !structure_valid {
            errors.push("manifest structure invalid".to_string());
        }

        let artifacts_root_valid =
            pkg.manifest.compute_artifacts_root() == pkg.manifest.artifacts_root_hash;
        if !artifacts_root_valid {
            errors.push("artifacts root hash mismatch".to_string());
        }

        let publisher_active = self.is_publisher_active(&pkg.manifest.publisher_id);
        if !publisher_active {
            errors.push("publisher revoked or not found".to_string());
        }

        let publisher = self.get_publisher(&pkg.manifest.publisher_id);
        let publisher_key_matches_registry = match publisher {
            Some(publisher) => publisher.verification_key == pkg.manifest.publisher_key,
            None => false,
        };
        if !publisher_key_matches_registry {
            errors.push(match publisher {
                Some(_) => "manifest publisher key does not match registered publisher key",
                None => "publisher not found; manifest publisher key cannot be verified against registry",
            }
            .to_string());
        }

        let package_active = !pkg.revoked;
        if !package_active {
            errors.push("package has been revoked".to_string());
        }

        // Verify signature only against a registered publisher key. The
        // manifest-embedded key is evidence, not an authority root.
        let unsigned = pkg.manifest.unsigned_bytes();
        let signature_valid = publisher.is_some_and(|publisher| {
            verify_signature(&publisher.verification_key, &unsigned, &pkg.signature).is_ok()
        });
        if !signature_valid {
            errors.push("signature verification failed".to_string());
        }

        let valid = structure_valid
            && artifacts_root_valid
            && publisher_active
            && publisher_key_matches_registry
            && package_active
            && signature_valid;

        // Extract values from pkg before releasing the immutable borrow on self.
        let pkg_publisher_id = pkg.manifest.publisher_id.clone();
        let pkg_package_id = pkg.package_id.clone();
        let pkg_publisher_key = pkg.manifest.publisher_key.clone();

        let outcome = if valid {
            EventOutcome::Success
        } else {
            EventOutcome::Denied
        };

        let error_detail = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };

        self.emit_event(
            if valid {
                RegistryEventType::PackageVerified
            } else {
                RegistryEventType::VerificationFailed
            },
            outcome,
            Some(pkg_publisher_id),
            Some(pkg_package_id.clone()),
            Some(scope.to_string()),
            Some(name.to_string()),
            Some(version),
            error_detail,
        );

        Ok(VerificationResult {
            valid,
            package_id: pkg_package_id,
            publisher_key: pkg_publisher_key,
            publisher_active,
            package_active,
            structure_valid,
            signature_valid,
            artifacts_root_valid,
            errors,
        })
    }

    // -----------------------------------------------------------------------
    // Revoke
    // -----------------------------------------------------------------------

    /// Revoke a specific package version.
    pub fn revoke_package(
        &mut self,
        scope: &str,
        name: &str,
        version: PackageVersion,
        reason: &str,
    ) -> Result<(), RegistryError> {
        let pkg = self
            .packages
            .iter_mut()
            .find(|p| {
                p.manifest.scope == scope
                    && p.manifest.name == name
                    && p.manifest.version == version
            })
            .ok_or(RegistryError::PackageNotFound {
                scope: scope.to_string(),
                name: name.to_string(),
                version,
            })?;

        pkg.revoked = true;
        pkg.revoked_at = Some(self.current_tick);
        pkg.revocation_reason = Some(reason.to_string());

        let package_id = pkg.package_id.clone();

        self.emit_event(
            RegistryEventType::PackageRevoked,
            EventOutcome::Success,
            None,
            Some(package_id),
            Some(scope.to_string()),
            Some(name.to_string()),
            Some(version),
            None,
        );

        Ok(())
    }

    /// Revoke a package by its ID.
    pub fn revoke_package_by_id(
        &mut self,
        package_id: EngineObjectId,
        reason: &str,
    ) -> Result<(), RegistryError> {
        let key = self
            .package_index
            .iter()
            .find(|(id, _)| id == &package_id)
            .map(|(_, k)| k.clone())
            .ok_or(RegistryError::RevocationTargetUnknown {
                target_id: package_id,
            })?;
        let scope = key.scope.clone();
        let name = key.name.clone();
        let version = key.version;
        self.revoke_package(&scope, &name, version, reason)
    }

    /// Check if a package is revoked (directly or transitively via publisher).
    ///
    /// Returns `true` (fail-closed) for packages not found in the registry,
    /// since an unknown package should not be treated as trusted.
    pub fn is_package_revoked(&self, scope: &str, name: &str, version: PackageVersion) -> bool {
        match self.packages.iter().find(|p| {
            p.manifest.scope == scope && p.manifest.name == name && p.manifest.version == version
        }) {
            None => true, // fail-closed: unknown packages are treated as revoked
            Some(pkg) => {
                // Direct package revocation.
                if pkg.revoked {
                    return true;
                }
                // Transitive: publisher revoked.
                !self.is_publisher_active(&pkg.manifest.publisher_id)
            }
        }
    }

    /// Collect all packages affected by a publisher revocation.
    pub fn packages_affected_by_publisher_revocation(
        &self,
        publisher_id: &EngineObjectId,
    ) -> Vec<&SignedPackage> {
        self.packages
            .iter()
            .filter(|pkg| pkg.manifest.publisher_id == *publisher_id)
            .collect()
    }

    // -----------------------------------------------------------------------
    // Audit helpers
    // -----------------------------------------------------------------------

    /// Export the audit log as a JSON-lines-compatible vector.
    pub fn export_audit_log(&self) -> &[RegistryEvent] {
        &self.events
    }

    /// Count of audit events.
    pub fn audit_event_count(&self) -> usize {
        self.events.len()
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn emit_event(
        &mut self,
        event_type: RegistryEventType,
        outcome: EventOutcome,
        publisher_id: Option<EngineObjectId>,
        package_id: Option<EngineObjectId>,
        scope: Option<String>,
        name: Option<String>,
        version: Option<PackageVersion>,
        error_code: Option<String>,
    ) {
        self.events.push(RegistryEvent {
            event_type,
            component: "extension_registry".to_string(),
            outcome,
            publisher_id,
            package_id,
            scope,
            name,
            version,
            error_code,
            timestamp: self.current_tick,
        });
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature_preimage::{SigningKey, sign_preimage};

    // -----------------------------------------------------------------------
    // Test helpers
    // -----------------------------------------------------------------------

    fn test_signing_key() -> SigningKey {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(7).wrapping_add(3);
        }
        // SAFETY: Test helper with fixed 32-byte array should produce valid SigningKey
        SigningKey::from_bytes(bytes).expect("operation should succeed for valid inputs")
    }

    fn test_verification_key_from(sk: &SigningKey) -> VerificationKey {
        sk.verification_key()
    }

    fn second_signing_key() -> SigningKey {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(17);
        }
        // SAFETY: Test helper with fixed 32-byte array should produce valid SigningKey
        SigningKey::from_bytes(bytes).expect("operation should succeed for valid inputs")
    }

    fn test_build_descriptor() -> BuildDescriptor {
        BuildDescriptor {
            toolchain_hash: ContentHash::compute(b"rustc-1.77"),
            toolchain_version: "1.77.0".to_string(),
            source_hash: ContentHash::compute(b"source-tree"),
            build_flags: vec!["--release".to_string()],
            dependency_hashes: {
                let mut m = BTreeMap::new();
                m.insert("serde".to_string(), ContentHash::compute(b"serde-1.0"));
                m
            },
            reproducible: true,
        }
    }

    fn test_artifact() -> ArtifactEntry {
        ArtifactEntry {
            path: "main.fir".to_string(),
            content_hash: ContentHash::compute(b"compiled-extension-code"),
            size_bytes: 4096,
            mime_type: Some("application/octet-stream".to_string()),
        }
    }

    fn test_capability() -> CapabilityDeclaration {
        CapabilityDeclaration {
            name: "net:outbound".to_string(),
            justification: "Needs to fetch weather data".to_string(),
            optional: false,
        }
    }

    fn build_manifest(
        scope: &str,
        name: &str,
        version: PackageVersion,
        publisher_id: &EngineObjectId,
        publisher_key: &VerificationKey,
    ) -> ExtensionManifest {
        let artifacts = vec![test_artifact()];
        let mut manifest = ExtensionManifest {
            scope: scope.to_string(),
            name: name.to_string(),
            version,
            publisher_id: publisher_id.clone(),
            publisher_key: publisher_key.clone(),
            entry: "main.fir".to_string(),
            capabilities: vec![test_capability()],
            artifacts,
            build: test_build_descriptor(),
            artifacts_root_hash: ContentHash::compute(b"placeholder"),
            description: "A test extension".to_string(),
            license: Some("MIT".to_string()),
            dependencies: BTreeMap::new(),
        };
        manifest.artifacts_root_hash = manifest.compute_artifacts_root();
        manifest
    }

    fn setup_registry_with_publisher() -> (
        ExtensionRegistry,
        EngineObjectId,
        SigningKey,
        VerificationKey,
    ) {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(100));
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        // SAFETY: Test setup with valid organization name and verification key should succeed
        let pub_id = reg
            .register_publisher("TestOrg", vk.clone())
            .expect("operation should succeed for valid inputs");
        // SAFETY: Test setup with valid publisher ID and scope should succeed
        reg.claim_scope(pub_id.clone(), "testorg")
            .expect("operation should succeed for valid inputs");
        (reg, pub_id, sk, vk)
    }

    fn sign_and_publish(
        reg: &mut ExtensionRegistry,
        manifest: &ExtensionManifest,
        sk: &SigningKey,
    ) -> Result<EngineObjectId, RegistryError> {
        let unsigned = manifest.unsigned_bytes();
        let sig = sign_preimage(sk, &unsigned).expect("test signing should not fail");
        reg.publish(manifest.clone(), sig)
    }

    // -----------------------------------------------------------------------
    // Publisher tests
    // -----------------------------------------------------------------------

    #[test]
    fn register_publisher_succeeds() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        let result = reg.register_publisher("MyPublisher", vk);
        assert!(result.is_ok());
        // SAFETY: Just verified result.is_ok() above
        let pub_id = result.expect("operation should succeed for valid inputs");
        assert!(reg.is_publisher_active(&pub_id));
        assert_eq!(reg.publisher_count(), 1);
    }

    #[test]
    fn revoke_publisher_marks_inactive() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        // SAFETY: Test setup with valid organization and verification key should succeed
        let pub_id = reg
            .register_publisher("Org", vk)
            .expect("operation should succeed for valid inputs");
        assert!(reg.is_publisher_active(&pub_id));

        reg.advance_tick(DeterministicTimestamp(10));
        // SAFETY: Test revocation of active publisher with valid reason should succeed
        reg.revoke_publisher(pub_id.clone(), "compromised key")
            .expect("operation should succeed for valid inputs");
        assert!(!reg.is_publisher_active(&pub_id));

        // SAFETY: Test retrieval of revoked publisher should succeed as publisher still exists
        let p = reg
            .get_publisher(&pub_id)
            .expect("operation should succeed for valid inputs");
        assert!(p.revoked);
        assert_eq!(p.revoked_at, Some(DeterministicTimestamp(10)));
        assert_eq!(p.revocation_reason.as_deref(), Some("compromised key"));
    }

    #[test]
    fn revoke_unknown_publisher_fails() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let fake_id = EngineObjectId([42; 32]);
        let result = reg.revoke_publisher(fake_id, "test");
        assert!(matches!(
            result,
            Err(RegistryError::PublisherNotFound { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Scope tests
    // -----------------------------------------------------------------------

    #[test]
    fn claim_scope_succeeds() {
        let (mut reg, pub_id, _, _) = setup_registry_with_publisher();
        // Already claimed "testorg" in setup — idempotent re-claim.
        assert!(reg.claim_scope(pub_id.clone(), "testorg").is_ok());
        assert!(reg.publisher_owns_scope(&pub_id, "testorg"));
    }

    #[test]
    fn claim_scope_by_different_publisher_fails() {
        let (mut reg, _pub_id, _, _) = setup_registry_with_publisher();
        let sk2 = second_signing_key();
        let vk2 = test_verification_key_from(&sk2);
        // SAFETY: Test setup with valid second organization and verification key should succeed
        let pub_id2 = reg
            .register_publisher("OtherOrg", vk2)
            .expect("operation should succeed for valid inputs");
        let result = reg.claim_scope(pub_id2, "testorg");
        assert!(matches!(result, Err(RegistryError::ScopeNotOwned { .. })));
    }

    #[test]
    fn claim_scope_invalid_name_fails() {
        let (mut reg, pub_id, _, _) = setup_registry_with_publisher();
        assert!(matches!(
            reg.claim_scope(pub_id.clone(), ""),
            Err(RegistryError::InvalidScope { .. })
        ));
        assert!(matches!(
            reg.claim_scope(pub_id, "has spaces"),
            Err(RegistryError::InvalidScope { .. })
        ));
    }

    #[test]
    fn claim_scope_revoked_publisher_fails() {
        let (mut reg, pub_id, _, _) = setup_registry_with_publisher();
        // SAFETY: Test revocation of active publisher with valid reason should succeed
        reg.revoke_publisher(pub_id.clone(), "test")
            .expect("operation should succeed for valid inputs");
        let result = reg.claim_scope(pub_id, "newscope");
        assert!(matches!(
            result,
            Err(RegistryError::PublisherRevoked { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Publish tests
    // -----------------------------------------------------------------------

    #[test]
    fn publish_valid_package_succeeds() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let version = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "weather-ext", version, &pub_id, &vk);
        let pkg_id = sign_and_publish(&mut reg, &manifest, &sk)
            .expect("operation should succeed for valid inputs");
        assert_eq!(reg.package_count(), 1);
        let pkg = reg
            .get_package("testorg", "weather-ext", version)
            .expect("operation should succeed for valid inputs");
        assert_eq!(pkg.package_id, pkg_id);
        assert!(!pkg.revoked);
    }

    #[test]
    fn publish_duplicate_fails() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let version = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "weather-ext", version, &pub_id, &vk);
        sign_and_publish(&mut reg, &manifest, &sk)
            .expect("operation should succeed for valid inputs");
        let result = sign_and_publish(&mut reg, &manifest, &sk);
        assert!(matches!(
            result,
            Err(RegistryError::PackageAlreadyExists { .. })
        ));
    }

    #[test]
    fn publish_wrong_scope_fails() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let version = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("otherscope", "ext", version, &pub_id, &vk);
        let result = sign_and_publish(&mut reg, &manifest, &sk);
        assert!(matches!(result, Err(RegistryError::ScopeNotOwned { .. })));
    }

    #[test]
    fn publish_revoked_publisher_fails() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        reg.revoke_publisher(pub_id.clone(), "compromised")
            .expect("operation should succeed for valid inputs");
        let version = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "ext", version, &pub_id, &vk);
        let result = sign_and_publish(&mut reg, &manifest, &sk);
        assert!(matches!(
            result,
            Err(RegistryError::PublisherRevoked { .. })
        ));
    }

    #[test]
    fn publish_invalid_signature_fails() {
        let (mut reg, pub_id, _sk, vk) = setup_registry_with_publisher();
        let bad_sk = second_signing_key();
        let version = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "ext", version, &pub_id, &vk);
        let result = sign_and_publish(&mut reg, &manifest, &bad_sk);
        assert!(matches!(
            result,
            Err(RegistryError::SignatureInvalid { .. })
        ));
    }

    #[test]
    fn publish_too_many_capabilities_fails() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let version = PackageVersion::new(1, 0, 0);
        let mut manifest = build_manifest("testorg", "ext", version, &pub_id, &vk);
        manifest.capabilities = (0..=MAX_CAPABILITIES)
            .map(|i| CapabilityDeclaration {
                name: format!("cap:{i}"),
                justification: "test".to_string(),
                optional: false,
            })
            .collect();
        let result = sign_and_publish(&mut reg, &manifest, &sk);
        assert!(matches!(
            result,
            Err(RegistryError::TooManyCapabilities { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Query tests
    // -----------------------------------------------------------------------

    #[test]
    fn get_package_returns_published() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v1 = PackageVersion::new(1, 0, 0);
        let v2 = PackageVersion::new(1, 1, 0);
        let m1 = build_manifest("testorg", "ext", v1, &pub_id, &vk);
        let m2 = build_manifest("testorg", "ext", v2, &pub_id, &vk);
        sign_and_publish(&mut reg, &m1, &sk).expect("operation should succeed for valid inputs");
        sign_and_publish(&mut reg, &m2, &sk).expect("operation should succeed for valid inputs");

        assert!(reg.get_package("testorg", "ext", v1).is_some());
        assert!(reg.get_package("testorg", "ext", v2).is_some());
        assert!(
            reg.get_package("testorg", "ext", PackageVersion::new(2, 0, 0))
                .is_none()
        );
    }

    #[test]
    fn search_filters_correctly() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v1 = PackageVersion::new(1, 0, 0);
        let m1 = build_manifest("testorg", "ext-a", v1, &pub_id, &vk);
        let m2 = build_manifest("testorg", "ext-b", v1, &pub_id, &vk);
        sign_and_publish(&mut reg, &m1, &sk).expect("operation should succeed for valid inputs");
        sign_and_publish(&mut reg, &m2, &sk).expect("operation should succeed for valid inputs");

        // Filter by scope.
        let results = reg.search(&PackageQuery {
            scope: Some("testorg".to_string()),
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 2);

        // Filter by name.
        let results = reg.search(&PackageQuery {
            name: Some("ext-a".to_string()),
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].manifest.name, "ext-a");

        // Filter by non-existent scope.
        let results = reg.search(&PackageQuery {
            scope: Some("nope".to_string()),
            ..PackageQuery::default()
        });
        assert!(results.is_empty());
    }

    #[test]
    fn search_excludes_revoked_by_default() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v1 = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v1, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        reg.revoke_package("testorg", "ext", v1, "bad")
            .expect("operation should succeed for valid inputs");

        let results = reg.search(&PackageQuery::default());
        assert!(results.is_empty());

        let results = reg.search(&PackageQuery {
            include_revoked: true,
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn list_versions_returns_all() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        for patch in 0..3 {
            let v = PackageVersion::new(1, 0, patch);
            let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
            sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        }
        let versions = reg.list_versions("testorg", "ext");
        assert_eq!(versions.len(), 3);
    }

    // -----------------------------------------------------------------------
    // Verify tests
    // -----------------------------------------------------------------------

    #[test]
    fn verify_valid_package_passes() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        let result = reg
            .verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(result.valid);
        assert!(result.signature_valid);
        assert!(result.structure_valid);
        assert!(result.artifacts_root_valid);
        assert!(result.publisher_active);
        assert!(result.package_active);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn verify_revoked_package_reports_inactive() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        reg.revoke_package("testorg", "ext", v, "vuln")
            .expect("operation should succeed for valid inputs");

        let result = reg
            .verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(!result.valid);
        assert!(!result.package_active);
        assert!(result.signature_valid); // Signature is still valid.
    }

    #[test]
    fn verify_publisher_revoked_reports_inactive() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        reg.revoke_publisher(pub_id.clone(), "compromised")
            .expect("operation should succeed for valid inputs");

        let result = reg
            .verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(!result.valid);
        assert!(!result.publisher_active);
    }

    #[test]
    fn verify_nonexistent_package_errors() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let v = PackageVersion::new(1, 0, 0);
        let result = reg.verify_package("x", "y", v);
        assert!(matches!(result, Err(RegistryError::PackageNotFound { .. })));
    }

    // -----------------------------------------------------------------------
    // Revoke tests
    // -----------------------------------------------------------------------

    #[test]
    fn revoke_package_marks_revoked() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        reg.advance_tick(DeterministicTimestamp(200));
        reg.revoke_package("testorg", "ext", v, "supply chain compromise")
            .expect("operation should succeed for valid inputs");

        assert!(reg.is_package_revoked("testorg", "ext", v));
        let pkg = reg
            .get_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(pkg.revoked);
        assert_eq!(pkg.revoked_at, Some(DeterministicTimestamp(200)));
    }

    #[test]
    fn revoke_nonexistent_package_fails() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let v = PackageVersion::new(1, 0, 0);
        let result = reg.revoke_package("x", "y", v, "test");
        assert!(matches!(result, Err(RegistryError::PackageNotFound { .. })));
    }

    #[test]
    fn revoke_package_by_id_works() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        let pkg_id =
            sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        reg.revoke_package_by_id(pkg_id, "bad")
            .expect("operation should succeed for valid inputs");
        assert!(reg.is_package_revoked("testorg", "ext", v));
    }

    #[test]
    fn revoke_unknown_id_fails() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let fake_id = EngineObjectId([99; 32]);
        let result = reg.revoke_package_by_id(fake_id, "test");
        assert!(matches!(
            result,
            Err(RegistryError::RevocationTargetUnknown { .. })
        ));
    }

    #[test]
    fn transitive_revocation_via_publisher() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        // Package not directly revoked, but publisher is revoked.
        assert!(!reg.is_package_revoked("testorg", "ext", v));
        reg.revoke_publisher(pub_id.clone(), "key compromise")
            .expect("operation should succeed for valid inputs");
        assert!(reg.is_package_revoked("testorg", "ext", v));
    }

    #[test]
    fn packages_affected_by_publisher_revocation_lists_all() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        for i in 0..3 {
            let v = PackageVersion::new(1, 0, i);
            let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
            sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        }
        let affected = reg.packages_affected_by_publisher_revocation(&pub_id);
        assert_eq!(affected.len(), 3);
    }

    // -----------------------------------------------------------------------
    // Audit event tests
    // -----------------------------------------------------------------------

    #[test]
    fn events_are_emitted_for_all_operations() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let initial_events = reg.audit_event_count();

        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        reg.verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        reg.revoke_package("testorg", "ext", v, "test")
            .expect("operation should succeed for valid inputs");

        // Should have events for: register_publisher, claim_scope, publish,
        // verify, revoke = at least 5.
        assert!(reg.audit_event_count() >= initial_events + 3);

        let events = reg.export_audit_log();
        let types: BTreeSet<RegistryEventType> = events.iter().map(|e| e.event_type).collect();
        assert!(types.contains(&RegistryEventType::PublisherRegistered));
        assert!(types.contains(&RegistryEventType::ScopeClaimed));
        assert!(types.contains(&RegistryEventType::PackagePublished));
        assert!(types.contains(&RegistryEventType::PackageVerified));
        assert!(types.contains(&RegistryEventType::PackageRevoked));
    }

    #[test]
    fn failed_publish_emits_verification_failed_event() {
        let (mut reg, pub_id, _sk, vk) = setup_registry_with_publisher();
        let bad_sk = second_signing_key();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        let _ = sign_and_publish(&mut reg, &m, &bad_sk);

        let events = reg.export_audit_log();
        let has_failed = events
            .iter()
            .any(|e| e.event_type == RegistryEventType::VerificationFailed);
        assert!(has_failed);
    }

    // -----------------------------------------------------------------------
    // Validation edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn validate_scope_rejects_empty() {
        assert!(matches!(
            validate_scope(""),
            Err(RegistryError::InvalidScope { .. })
        ));
    }

    #[test]
    fn validate_scope_rejects_special_chars() {
        assert!(matches!(
            validate_scope("my scope!"),
            Err(RegistryError::InvalidScope { .. })
        ));
    }

    #[test]
    fn validate_scope_accepts_valid() {
        assert!(validate_scope("my-org").is_ok());
        assert!(validate_scope("org_123").is_ok());
    }

    #[test]
    fn validate_name_rejects_empty() {
        assert!(matches!(
            validate_name(""),
            Err(RegistryError::InvalidName { .. })
        ));
    }

    #[test]
    fn validate_name_accepts_hyphen_underscore() {
        assert!(validate_name("my-ext").is_ok());
        assert!(validate_name("ext_v2").is_ok());
    }

    #[test]
    fn build_descriptor_validates_toolchain_version() {
        let mut bd = test_build_descriptor();
        bd.toolchain_version = String::new();
        assert!(matches!(
            bd.validate(),
            Err(RegistryError::BuildDescriptorIncomplete { .. })
        ));
    }

    #[test]
    fn manifest_artifacts_root_mismatch_caught() {
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let mut m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        // Corrupt the artifacts root hash.
        m.artifacts_root_hash = ContentHash::compute(b"wrong");
        let result = m.validate_structure();
        assert!(matches!(
            result,
            Err(RegistryError::ContentHashMismatch { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Serde round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn package_version_display() {
        let v = PackageVersion::new(2, 3, 1);
        assert_eq!(format!("{v}"), "2.3.1");
    }

    #[test]
    fn package_version_ordering() {
        let v1 = PackageVersion::new(1, 0, 0);
        let v2 = PackageVersion::new(1, 1, 0);
        let v3 = PackageVersion::new(2, 0, 0);
        assert!(v1 < v2);
        assert!(v2 < v3);
    }

    #[test]
    fn registry_serde_roundtrip() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        let json = serde_json::to_string(&reg).expect("serialize derived Serialize");
        let restored: ExtensionRegistry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.package_count(), 1);
        assert_eq!(restored.publisher_count(), 1);
    }

    #[test]
    fn signed_package_serde_roundtrip() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        let pkg = reg
            .get_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");

        let json = serde_json::to_string(pkg).expect("serialize derived Serialize");
        let restored: SignedPackage =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored.package_id, pkg.package_id);
    }

    // -----------------------------------------------------------------------
    // Display trait coverage
    // -----------------------------------------------------------------------

    #[test]
    fn error_display_coverage() {
        let errs: Vec<RegistryError> = vec![
            RegistryError::PublisherNotFound {
                publisher_id: EngineObjectId([0; 32]),
            },
            RegistryError::PublisherRevoked {
                publisher_id: EngineObjectId([0; 32]),
            },
            RegistryError::PublisherKeyMismatch {
                publisher_id: EngineObjectId([0; 32]),
            },
            RegistryError::PackageAlreadyExists {
                scope: "s".to_string(),
                name: "n".to_string(),
                version: PackageVersion::new(1, 0, 0),
            },
            RegistryError::PackageNotFound {
                scope: "s".to_string(),
                name: "n".to_string(),
                version: PackageVersion::new(1, 0, 0),
            },
            RegistryError::PackageRevoked {
                package_id: EngineObjectId([0; 32]),
            },
            RegistryError::SignatureInvalid {
                reason: "bad".to_string(),
            },
            RegistryError::ContentHashMismatch {
                artifact_name: "a".to_string(),
                expected: ContentHash::compute(b"x"),
                actual: ContentHash::compute(b"y"),
            },
            RegistryError::ScopeNotOwned {
                scope: "s".to_string(),
                publisher_id: EngineObjectId([0; 32]),
            },
            RegistryError::TooManyCapabilities {
                count: 300,
                max: 256,
            },
            RegistryError::TooManyArtifacts {
                count: 2000,
                max: 1024,
            },
            RegistryError::InvalidScope {
                scope: "".to_string(),
                reason: "empty".to_string(),
            },
            RegistryError::InvalidName {
                name: "".to_string(),
                reason: "empty".to_string(),
            },
            RegistryError::RevocationTargetUnknown {
                target_id: EngineObjectId([0; 32]),
            },
            RegistryError::BuildDescriptorIncomplete {
                missing_field: "version".to_string(),
            },
        ];
        for err in &errs {
            let s = format!("{err}");
            assert!(!s.is_empty());
        }
    }

    #[test]
    fn event_type_display_coverage() {
        let types = [
            RegistryEventType::PublisherRegistered,
            RegistryEventType::PublisherRevoked,
            RegistryEventType::ScopeClaimed,
            RegistryEventType::PackagePublished,
            RegistryEventType::PackageQueried,
            RegistryEventType::PackageVerified,
            RegistryEventType::PackageRevoked,
            RegistryEventType::VerificationFailed,
            RegistryEventType::RevocationPropagated,
        ];
        for t in &types {
            assert!(!format!("{t}").is_empty());
        }
    }

    #[test]
    fn event_outcome_display_coverage() {
        assert_eq!(format!("{}", EventOutcome::Success), "success");
        assert_eq!(format!("{}", EventOutcome::Denied), "denied");
        assert_eq!(format!("{}", EventOutcome::Error), "error");
    }

    #[test]
    fn package_key_display() {
        let k = PackageKey {
            scope: "org".to_string(),
            name: "ext".to_string(),
            version: PackageVersion::new(1, 2, 3),
        };
        assert_eq!(format!("{k}"), "@org/ext@1.2.3");
    }

    // -----------------------------------------------------------------------
    // Enrichment: serde round-trips for leaf types
    // -----------------------------------------------------------------------

    #[test]
    fn package_version_serde_roundtrip() {
        let v = PackageVersion::new(3, 14, 159);
        let json = serde_json::to_string(&v).expect("serialize derived Serialize");
        let restored: PackageVersion =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, v);
    }

    #[test]
    fn package_key_serde_roundtrip() {
        let k = PackageKey {
            scope: "acme".to_string(),
            name: "gadget".to_string(),
            version: PackageVersion::new(2, 0, 1),
        };
        let json = serde_json::to_string(&k).expect("serialize derived Serialize");
        let restored: PackageKey =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, k);
    }

    #[test]
    fn package_query_serde_roundtrip() {
        let q = PackageQuery {
            scope: Some("org".to_string()),
            name: Some("ext".to_string()),
            publisher_id: None,
            include_revoked: true,
            limit: 50,
        };
        let json = serde_json::to_string(&q).expect("serialize derived Serialize");
        let restored: PackageQuery =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, q);
    }

    #[test]
    fn build_descriptor_serde_roundtrip() {
        let bd = test_build_descriptor();
        let json = serde_json::to_string(&bd).expect("serialize derived Serialize");
        let restored: BuildDescriptor =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, bd);
    }

    #[test]
    fn artifact_entry_serde_roundtrip() {
        let a = test_artifact();
        let json = serde_json::to_string(&a).expect("serialize derived Serialize");
        let restored: ArtifactEntry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, a);
    }

    #[test]
    fn capability_declaration_serde_roundtrip() {
        let c = test_capability();
        let json = serde_json::to_string(&c).expect("serialize derived Serialize");
        let restored: CapabilityDeclaration =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, c);
    }

    #[test]
    fn registry_error_serde_roundtrip_all_variants() {
        let errors: Vec<RegistryError> = vec![
            RegistryError::PublisherNotFound {
                publisher_id: EngineObjectId([1; 32]),
            },
            RegistryError::PublisherRevoked {
                publisher_id: EngineObjectId([2; 32]),
            },
            RegistryError::PublisherKeyMismatch {
                publisher_id: EngineObjectId([9; 32]),
            },
            RegistryError::PackageAlreadyExists {
                scope: "sc".to_string(),
                name: "nm".to_string(),
                version: PackageVersion::new(1, 0, 0),
            },
            RegistryError::PackageNotFound {
                scope: "sc".to_string(),
                name: "nm".to_string(),
                version: PackageVersion::new(1, 0, 0),
            },
            RegistryError::PackageRevoked {
                package_id: EngineObjectId([3; 32]),
            },
            RegistryError::SignatureInvalid {
                reason: "hmac mismatch".to_string(),
            },
            RegistryError::ContentHashMismatch {
                artifact_name: "lib.wasm".to_string(),
                expected: ContentHash::compute(b"a"),
                actual: ContentHash::compute(b"b"),
            },
            RegistryError::ScopeNotOwned {
                scope: "other".to_string(),
                publisher_id: EngineObjectId([4; 32]),
            },
            RegistryError::TooManyCapabilities {
                count: 300,
                max: 256,
            },
            RegistryError::TooManyArtifacts {
                count: 2000,
                max: 1024,
            },
            RegistryError::InvalidScope {
                scope: "bad!".to_string(),
                reason: "special chars".to_string(),
            },
            RegistryError::InvalidName {
                name: "".to_string(),
                reason: "empty".to_string(),
            },
            RegistryError::RevocationTargetUnknown {
                target_id: EngineObjectId([5; 32]),
            },
            RegistryError::BuildDescriptorIncomplete {
                missing_field: "toolchain_version".to_string(),
            },
        ];
        for err in &errors {
            let json = serde_json::to_string(err).expect("serialize derived Serialize");
            let restored: RegistryError =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(&restored, err);
        }
    }

    #[test]
    fn registry_event_serde_roundtrip() {
        let evt = RegistryEvent {
            event_type: RegistryEventType::PackagePublished,
            component: "extension_registry".to_string(),
            outcome: EventOutcome::Success,
            publisher_id: Some(EngineObjectId([10; 32])),
            package_id: Some(EngineObjectId([11; 32])),
            scope: Some("org".to_string()),
            name: Some("ext".to_string()),
            version: Some(PackageVersion::new(1, 0, 0)),
            error_code: None,
            timestamp: DeterministicTimestamp(500),
        };
        let json = serde_json::to_string(&evt).expect("serialize derived Serialize");
        let restored: RegistryEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, evt);
    }

    #[test]
    fn verification_result_serde_roundtrip() {
        let publisher_key = test_signing_key().verification_key();
        let vr = VerificationResult {
            valid: false,
            package_id: EngineObjectId([20; 32]),
            publisher_key,
            publisher_active: true,
            package_active: false,
            structure_valid: true,
            signature_valid: true,
            artifacts_root_valid: true,
            errors: vec!["package has been revoked".to_string()],
        };
        // SAFETY: VerificationResult derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&vr).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid VerificationResult serialization
        let restored: VerificationResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(restored, vr);
    }

    #[test]
    fn registry_event_type_serde_roundtrip() {
        let types = [
            RegistryEventType::PublisherRegistered,
            RegistryEventType::PublisherRevoked,
            RegistryEventType::ScopeClaimed,
            RegistryEventType::PackagePublished,
            RegistryEventType::PackageQueried,
            RegistryEventType::PackageVerified,
            RegistryEventType::PackageRevoked,
            RegistryEventType::VerificationFailed,
            RegistryEventType::RevocationPropagated,
        ];
        for t in &types {
            // SAFETY: RegistryEventType derives Serialize and has no non-serializable fields
            let json = serde_json::to_string(t).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by valid RegistryEventType serialization
            let restored: RegistryEventType =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(&restored, t);
        }
    }

    #[test]
    fn event_outcome_serde_roundtrip() {
        for o in [
            EventOutcome::Success,
            EventOutcome::Denied,
            EventOutcome::Error,
        ] {
            // SAFETY: EventOutcome derives Serialize and has no non-serializable fields
            let json = serde_json::to_string(&o).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by valid EventOutcome serialization
            let restored: EventOutcome =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, o);
        }
    }

    // -----------------------------------------------------------------------
    // Enrichment: Display format verification
    // -----------------------------------------------------------------------

    #[test]
    fn error_display_format_verification() {
        let id = EngineObjectId([0; 32]);
        let err = RegistryError::PackageAlreadyExists {
            scope: "myorg".to_string(),
            name: "widget".to_string(),
            version: PackageVersion::new(2, 1, 0),
        };
        assert!(format!("{err}").contains("@myorg/widget@2.1.0"));

        let err = RegistryError::ScopeNotOwned {
            scope: "locked".to_string(),
            publisher_id: id.clone(),
        };
        assert!(format!("{err}").contains("@locked"));

        let err = RegistryError::TooManyCapabilities {
            count: 300,
            max: 256,
        };
        assert!(format!("{err}").contains("300") && format!("{err}").contains("256"));

        let err = RegistryError::ContentHashMismatch {
            artifact_name: "lib.wasm".to_string(),
            expected: ContentHash::compute(b"a"),
            actual: ContentHash::compute(b"b"),
        };
        assert!(format!("{err}").contains("lib.wasm"));

        let err = RegistryError::BuildDescriptorIncomplete {
            missing_field: "source_hash".to_string(),
        };
        assert!(format!("{err}").contains("source_hash"));
    }

    // -----------------------------------------------------------------------
    // Enrichment: validation edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn validate_scope_rejects_too_long() {
        let long_scope: String = "a".repeat(MAX_SCOPE_LEN + 1);
        let result = validate_scope(&long_scope);
        assert!(matches!(result, Err(RegistryError::InvalidScope { .. })));
    }

    #[test]
    fn validate_scope_accepts_max_length() {
        let max_scope: String = "a".repeat(MAX_SCOPE_LEN);
        assert!(validate_scope(&max_scope).is_ok());
    }

    #[test]
    fn validate_name_rejects_too_long() {
        let long_name: String = "b".repeat(MAX_NAME_LEN + 1);
        let result = validate_name(&long_name);
        assert!(matches!(result, Err(RegistryError::InvalidName { .. })));
    }

    #[test]
    fn validate_name_accepts_max_length() {
        let max_name: String = "b".repeat(MAX_NAME_LEN);
        assert!(validate_name(&max_name).is_ok());
    }

    #[test]
    fn publish_too_many_artifacts_fails() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let mut manifest = build_manifest("testorg", "ext", v, &pub_id, &vk);
        manifest.artifacts = (0..=MAX_ARTIFACTS)
            .map(|i| ArtifactEntry {
                path: format!("file_{i}.bin"),
                content_hash: ContentHash::compute(format!("content_{i}").as_bytes()),
                size_bytes: 100,
                mime_type: None,
            })
            .collect();
        // Recompute artifacts root.
        manifest.artifacts_root_hash = manifest.compute_artifacts_root();
        let result = sign_and_publish(&mut reg, &manifest, &sk);
        assert!(matches!(
            result,
            Err(RegistryError::TooManyArtifacts { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // Enrichment: search and query edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn search_by_publisher_id_filter() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        let results = reg.search(&PackageQuery {
            publisher_id: Some(pub_id),
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 1);

        let results = reg.search(&PackageQuery {
            publisher_id: Some(EngineObjectId([99; 32])),
            ..PackageQuery::default()
        });
        assert!(results.is_empty());
    }

    #[test]
    fn search_respects_limit() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        for i in 0..5 {
            let v = PackageVersion::new(1, 0, i);
            let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
            sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");
        }
        let results = reg.search(&PackageQuery {
            limit: 2,
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 2);
    }

    #[test]
    fn search_limit_applies_after_deterministic_sort() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);

        let later = build_manifest("testorg", "zz-top", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &later, &sk).expect("operation should succeed for valid inputs");

        let earlier = build_manifest("testorg", "aa-first", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &earlier, &sk)
            .expect("operation should succeed for valid inputs");

        let results = reg.search(&PackageQuery {
            limit: 1,
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].manifest.name, "aa-first");
    }

    #[test]
    fn verify_package_reports_manifest_publisher_key_mismatch() {
        let (mut reg, pub_id, sk, _) = setup_registry_with_publisher();
        let rogue_vk = test_verification_key_from(&second_signing_key());
        let v = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "ext", v, &pub_id, &rogue_vk);
        let package_id = SignedPackage::derive_package_id(&manifest)
            .expect("operation should succeed for valid inputs");
        let signature = sign_preimage(&sk, &manifest.unsigned_bytes())
            .expect("operation should succeed for valid inputs");

        reg.package_index.push((
            package_id.clone(),
            PackageKey {
                scope: "testorg".to_string(),
                name: "ext".to_string(),
                version: v,
            },
        ));
        reg.packages.push(SignedPackage {
            manifest,
            signature,
            package_id: package_id.clone(),
            published_at: reg.current_tick,
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        });

        let result = reg
            .verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(!result.valid);
        // Signature is verified against the REGISTRY key (not the manifest's rogue key),
        // so signature_valid is true because we signed with the matching sk.
        assert!(result.signature_valid);
        assert_eq!(result.publisher_key, rogue_vk);
        // The key mismatch should still be reported.
        assert!(
            result.errors.iter().any(
                |error| error.contains("publisher key does not match registered publisher key")
            )
        );
        let last_event = reg
            .export_audit_log()
            .last()
            .expect("operation should succeed for valid inputs");
        assert_eq!(last_event.event_type, RegistryEventType::VerificationFailed);
        assert_eq!(last_event.outcome, EventOutcome::Denied);
        assert_eq!(last_event.package_id, Some(package_id));
        assert_eq!(last_event.publisher_id, Some(pub_id));
        assert_eq!(last_event.version, Some(v));
    }

    #[test]
    fn verify_missing_publisher_fails_closed_without_trusting_manifest_key() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let fake_pub_id = EngineObjectId([42; 32]);
        let sk = second_signing_key();
        let vk = test_verification_key_from(&sk);
        let v = PackageVersion::new(1, 0, 0);
        let manifest = build_manifest("testorg", "ext", v, &fake_pub_id, &vk);
        let package_id = SignedPackage::derive_package_id(&manifest)
            .expect("operation should succeed for valid inputs");
        let signature = sign_preimage(&sk, &manifest.unsigned_bytes())
            .expect("operation should succeed for valid inputs");

        reg.package_index.push((
            package_id.clone(),
            PackageKey {
                scope: "testorg".to_string(),
                name: "ext".to_string(),
                version: v,
            },
        ));
        reg.packages.push(SignedPackage {
            manifest,
            signature,
            package_id,
            published_at: reg.current_tick,
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        });

        let result = reg
            .verify_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert!(!result.valid);
        assert!(!result.signature_valid);
        assert!(!result.publisher_active);
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("publisher revoked or not found"))
        );
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("manifest publisher key cannot be verified"))
        );
        assert!(
            result
                .errors
                .iter()
                .any(|error| error.contains("signature verification failed"))
        );

        let last_event = reg
            .export_audit_log()
            .last()
            .expect("operation should succeed for valid inputs");
        assert_eq!(last_event.event_type, RegistryEventType::VerificationFailed);
        assert_eq!(last_event.outcome, EventOutcome::Denied);
        assert_eq!(last_event.publisher_id, Some(fake_pub_id));
    }

    #[test]
    fn get_package_by_id_returns_correct() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        let pkg_id =
            sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        let pkg = reg
            .get_package_by_id(&pkg_id)
            .expect("operation should succeed for valid inputs");
        assert_eq!(pkg.manifest.name, "ext");

        assert!(reg.get_package_by_id(&EngineObjectId([77; 32])).is_none());
    }

    #[test]
    fn package_query_default_values() {
        let q = PackageQuery::default();
        assert_eq!(q.scope, None);
        assert_eq!(q.name, None);
        assert_eq!(q.publisher_id, None);
        assert!(!q.include_revoked);
        assert_eq!(q.limit, 100);
    }

    // -----------------------------------------------------------------------
    // Enrichment: determinism and state
    // -----------------------------------------------------------------------

    #[test]
    fn build_descriptor_content_hash_deterministic() {
        let bd1 = test_build_descriptor();
        let bd2 = test_build_descriptor();
        assert_eq!(bd1.content_hash(), bd2.content_hash());
    }

    #[test]
    fn build_descriptor_content_hash_changes_with_flags() {
        let mut bd1 = test_build_descriptor();
        let h1 = bd1.content_hash();
        bd1.build_flags.push("--debug".to_string());
        let h2 = bd1.content_hash();
        assert_ne!(h1, h2);
    }

    #[test]
    fn build_descriptor_content_hash_injective_over_flags_bd_2qma0() {
        // Regression (bd-2qma0): build_flags were concatenated into the
        // preimage with no count or length prefix, so a different split of the
        // same bytes collided — ["ab","c"] aliased ["a","bc"]. The count +
        // length prefixes must keep them distinct.
        let mut a = test_build_descriptor();
        a.build_flags = vec!["ab".to_string(), "c".to_string()];
        let mut b = test_build_descriptor();
        b.build_flags = vec!["a".to_string(), "bc".to_string()];
        assert_ne!(a.content_hash(), b.content_hash());

        // And a single flag "abc" must differ from two flags ["ab","c"]
        // (count prefix distinguishes arity).
        let mut one = test_build_descriptor();
        one.build_flags = vec!["abc".to_string()];
        assert_ne!(a.content_hash(), one.content_hash());
    }

    #[test]
    fn manifest_unsigned_bytes_injective_over_capability_boundaries_bd_fn47f() {
        // Regression (bd-fn47f): capability names and justifications are free-form
        // manifest fields. A 0x00-delimited preimage made these two distinct
        // capability declarations collide byte-for-byte:
        // name="a\0b", justification="" vs name="a", justification="b\0".
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let version = PackageVersion::new(1, 0, 0);
        let mut left = build_manifest("testorg", "ext", version, &pub_id, &vk);
        let mut right = build_manifest("testorg", "ext", version, &pub_id, &vk);
        left.capabilities = vec![CapabilityDeclaration {
            name: "a\0b".to_string(),
            justification: String::new(),
            optional: false,
        }];
        right.capabilities = vec![CapabilityDeclaration {
            name: "a".to_string(),
            justification: "b\0".to_string(),
            optional: false,
        }];

        assert_ne!(left.unsigned_bytes(), right.unsigned_bytes());
    }

    #[test]
    fn is_package_revoked_returns_true_for_unknown() {
        let reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        // Fail-closed: unknown packages are treated as revoked.
        assert!(reg.is_package_revoked("nope", "nope", PackageVersion::new(0, 0, 0)));
    }

    #[test]
    fn empty_registry_state() {
        let reg = ExtensionRegistry::new(DeterministicTimestamp(0));
        assert_eq!(reg.package_count(), 0);
        assert_eq!(reg.publisher_count(), 0);
        assert_eq!(reg.audit_event_count(), 0);
        assert!(reg.events().is_empty());
        assert!(reg.export_audit_log().is_empty());
    }

    #[test]
    fn unsigned_bytes_deterministic() {
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m1 = build_manifest("testorg", "ext", v, &pub_id, &vk);
        let m2 = build_manifest("testorg", "ext", v, &pub_id, &vk);
        assert_eq!(m1.unsigned_bytes(), m2.unsigned_bytes());
    }

    #[test]
    fn capability_declaration_ordering() {
        let c1 = CapabilityDeclaration {
            name: "a:read".to_string(),
            justification: "x".to_string(),
            optional: false,
        };
        let c2 = CapabilityDeclaration {
            name: "b:write".to_string(),
            justification: "y".to_string(),
            optional: true,
        };
        assert!(c1 < c2);
    }

    // -- Enrichment: serde roundtrips for untested types (PearlTower 2026-02-27) --

    #[test]
    fn publisher_identity_serde_roundtrip() {
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(100));
        let pub_id = reg
            .register_publisher("TestOrg", vk.clone())
            .expect("operation should succeed for valid inputs");
        let identity = PublisherIdentity {
            id: pub_id,
            display_name: "TestOrg".to_string(),
            verification_key: vk,
            owned_scopes: {
                let mut s = BTreeSet::new();
                s.insert("testorg".to_string());
                s
            },
            registered_at: DeterministicTimestamp(100),
            revoked: false,
            revoked_at: None,
            revocation_reason: None,
        };
        let json = serde_json::to_string(&identity).expect("serialize derived Serialize");
        let back: PublisherIdentity =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(identity, back);
    }

    #[test]
    fn publisher_identity_revoked_serde_roundtrip() {
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(100));
        let pub_id = reg
            .register_publisher("Revoked", vk.clone())
            .expect("operation should succeed for valid inputs");
        let identity = PublisherIdentity {
            id: pub_id,
            display_name: "Revoked".to_string(),
            verification_key: vk,
            owned_scopes: BTreeSet::new(),
            registered_at: DeterministicTimestamp(100),
            revoked: true,
            revoked_at: Some(DeterministicTimestamp(200)),
            revocation_reason: Some("policy violation".to_string()),
        };
        let json = serde_json::to_string(&identity).expect("serialize derived Serialize");
        let back: PublisherIdentity =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(identity, back);
        assert!(back.revoked);
    }

    #[test]
    fn extension_manifest_serde_roundtrip() {
        let sk = test_signing_key();
        let vk = test_verification_key_from(&sk);
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(100));
        let pub_id = reg
            .register_publisher("TestOrg", vk.clone())
            .expect("operation should succeed for valid inputs");
        let manifest = build_manifest(
            "testorg",
            "weather-ext",
            PackageVersion::new(1, 0, 0),
            &pub_id,
            &vk,
        );
        let json = serde_json::to_string(&manifest).expect("serialize derived Serialize");
        let back: ExtensionManifest =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(manifest, back);
    }

    // -- Enrichment: PearlTower 2026-02-26 session 7 --

    #[test]
    fn manifest_unsigned_bytes_sensitive_to_version() {
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let m1 = build_manifest("testorg", "ext", PackageVersion::new(1, 0, 0), &pub_id, &vk);
        let m2 = build_manifest("testorg", "ext", PackageVersion::new(1, 0, 1), &pub_id, &vk);
        assert_ne!(
            m1.unsigned_bytes(),
            m2.unsigned_bytes(),
            "different versions must produce different unsigned bytes"
        );
    }

    #[test]
    fn compute_artifacts_root_empty_artifacts() {
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let mut m = build_manifest("testorg", "ext", PackageVersion::new(1, 0, 0), &pub_id, &vk);
        m.artifacts.clear();
        let root = m.compute_artifacts_root();
        // Empty artifacts list should still produce a deterministic hash (hash of empty bytes).
        let root2 = m.compute_artifacts_root();
        assert_eq!(root, root2);
        // And it should be the hash of an empty byte sequence.
        assert_eq!(root, ContentHash::compute(b""));
    }

    #[test]
    fn derive_package_id_deterministic() {
        let (_, pub_id, _, vk) = setup_registry_with_publisher();
        let m = build_manifest("testorg", "ext", PackageVersion::new(1, 0, 0), &pub_id, &vk);
        let id1 = SignedPackage::derive_package_id(&m)
            .expect("operation should succeed for valid inputs");
        let id2 = SignedPackage::derive_package_id(&m)
            .expect("operation should succeed for valid inputs");
        assert_eq!(id1, id2, "same manifest must produce same package ID");
    }

    #[test]
    fn validate_name_rejects_special_chars() {
        let result = validate_name("my ext!");
        assert!(
            matches!(result, Err(RegistryError::InvalidName { .. })),
            "name with special chars should be rejected"
        );
    }

    #[test]
    fn claim_scope_unknown_publisher_fails() {
        let mut reg = ExtensionRegistry::new(DeterministicTimestamp(1));
        let unknown_id = EngineObjectId([0xFF; 32]);
        let result = reg.claim_scope(unknown_id, "newscope");
        assert!(matches!(
            result,
            Err(RegistryError::PublisherNotFound { .. })
        ));
    }

    #[test]
    fn search_combined_scope_and_name_filter() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m_a = build_manifest("testorg", "ext-a", v, &pub_id, &vk);
        let m_b = build_manifest("testorg", "ext-b", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m_a, &sk).expect("operation should succeed for valid inputs");
        sign_and_publish(&mut reg, &m_b, &sk).expect("operation should succeed for valid inputs");

        let results = reg.search(&PackageQuery {
            scope: Some("testorg".to_string()),
            name: Some("ext-a".to_string()),
            ..PackageQuery::default()
        });
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].manifest.name, "ext-a");
    }

    #[test]
    fn build_descriptor_content_hash_changes_with_reproducible_flag() {
        let mut bd = test_build_descriptor();
        assert!(bd.reproducible);
        let h_true = bd.content_hash();
        bd.reproducible = false;
        let h_false = bd.content_hash();
        assert_ne!(
            h_true, h_false,
            "reproducible flag change must alter content hash"
        );
    }

    #[test]
    fn revoke_package_stores_reason_string() {
        let (mut reg, pub_id, sk, vk) = setup_registry_with_publisher();
        let v = PackageVersion::new(1, 0, 0);
        let m = build_manifest("testorg", "ext", v, &pub_id, &vk);
        sign_and_publish(&mut reg, &m, &sk).expect("operation should succeed for valid inputs");

        reg.revoke_package("testorg", "ext", v, "critical vulnerability CVE-2026-0001")
            .expect("operation should succeed for valid inputs");
        let pkg = reg
            .get_package("testorg", "ext", v)
            .expect("operation should succeed for valid inputs");
        assert_eq!(
            pkg.revocation_reason.as_deref(),
            Some("critical vulnerability CVE-2026-0001")
        );
    }

    #[test]
    fn batched_scope_operations_consistent_with_individual() {
        let (mut reg, pub_id, _sk, _vk) = setup_registry_with_publisher();

        // Register publisher with multiple scopes
        reg.claim_scope(pub_id.clone(), "scope1")
            .expect("operation should succeed for valid inputs");
        reg.claim_scope(pub_id.clone(), "scope2")
            .expect("operation should succeed for valid inputs");
        reg.claim_scope(pub_id.clone(), "scope3")
            .expect("operation should succeed for valid inputs");

        let test_scopes = ["scope1", "scope2", "scope4", "scope5"];

        // Test publisher_owns_scopes matches individual calls
        let batched_results = reg.publisher_owns_scopes(&pub_id, &test_scopes);
        let individual_results: Vec<bool> = test_scopes
            .iter()
            .map(|scope| reg.publisher_owns_scope(&pub_id, scope))
            .collect();

        assert_eq!(
            batched_results, individual_results,
            "batched scope ownership check must match individual calls"
        );

        // Test get_scope_owners matches individual gets
        let batched_owners = reg.get_scope_owners(&test_scopes);
        let individual_owners: Vec<Option<&EngineObjectId>> = test_scopes
            .iter()
            .map(|scope| reg.scope_owners.get(*scope))
            .collect();

        // Convert to comparable format (both Option<&EngineObjectId>)
        let batched_comparable: Vec<Option<&EngineObjectId>> = batched_owners.into_iter().collect();

        assert_eq!(
            batched_comparable, individual_owners,
            "batched scope owner lookup must match individual lookups"
        );

        // Verify expected ownership pattern
        assert!(reg.publisher_owns_scope(&pub_id, "scope1"));
        assert!(reg.publisher_owns_scope(&pub_id, "scope2"));
        assert!(reg.publisher_owns_scope(&pub_id, "scope3"));
        assert!(!reg.publisher_owns_scope(&pub_id, "scope4"));
        assert!(!reg.publisher_owns_scope(&pub_id, "scope5"));
    }
}
