//! Admission of signed extension packages (kbhh6.58).
//!
//! A publisher signs a manifest that lists every file of a package with its
//! hash, the file that runs, and the capabilities it needs. An operator keeps
//! two files: which publishers to trust for which names, and a revocation list.
//! Before anything of the package is parsed, [`PackageAdmission::check`]
//! requires all of the following:
//!
//! - the revocation list is signed by the authority the operator pinned, and
//!   names neither the publisher, nor the package, nor any of its files;
//! - the publisher is trusted, unexpired, and owns the package's scope;
//! - the signature covers the manifest as it stands;
//! - every listed file has the listed size and hash.
//!
//! Files are read again when the program loads them. [`AdmittedPackage`]
//! carries the hashes, and the loader refuses a module that is not listed or
//! that changed in between.
//!
//! [`ExtensionRegistry`] makes the publisher, scope and signature decisions.
//! This module gives it the operator's files and the bytes on disk.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::{Component, Path};
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};

use crate::capability::RuntimeCapability;
use crate::deterministic_serde::{CanonicalValue, SchemaHash};
use crate::engine_object_id::ObjectDomain;
use crate::extension_registry::{
    ArtifactEntry, ExtensionManifest, ExtensionRegistry, RegistryError,
};
use crate::hash_tiers::ContentHash;
use crate::policy_checkpoint::DeterministicTimestamp;
use crate::signature_preimage::{
    SIGNATURE_SENTINEL, Signature, SignatureError, SignaturePreimage, SigningKey, VerificationKey,
    sign_object, sign_preimage, verify_object,
};

pub const SIGNED_EXTENSION_SCHEMA_VERSION: &str = "franken-engine.signed-extension.v1";
pub const PACKAGE_TRUST_SCHEMA_VERSION: &str = "franken-engine.package-trust.v1";
pub const REVOCATION_LIST_SCHEMA_VERSION: &str = "franken-engine.package-revocations.v1";

/// A manifest and its publisher's signature, as one file at the package root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedExtension {
    pub schema_version: String,
    pub manifest: ExtensionManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Signature>,
}

impl SignedExtension {
    /// # Errors
    /// If the manifest is malformed or the key is not the manifest's publisher.
    pub fn sign(
        manifest: ExtensionManifest,
        publisher_key: &SigningKey,
    ) -> Result<Self, PackageRefusal> {
        manifest
            .validate_structure()
            .map_err(PackageRefusal::Manifest)?;
        if manifest.publisher_key != publisher_key.verification_key() {
            return Err(PackageRefusal::Manifest(
                RegistryError::PublisherKeyMismatch {
                    publisher_id: manifest.publisher_id,
                },
            ));
        }
        let signature = sign_preimage(publisher_key, &manifest.unsigned_bytes())
            .map_err(PackageRefusal::Signing)?;
        Ok(Self {
            schema_version: SIGNED_EXTENSION_SCHEMA_VERSION.to_string(),
            manifest,
            signature: Some(signature),
        })
    }
}

/// A publisher the operator accepts packages from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedPublisher {
    pub name: String,
    /// Public key in hex.
    #[serde(with = "hex_key")]
    pub key: VerificationKey,
    /// The scopes this publisher may sign for: `acme` covers `@acme/anything`.
    pub scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after_ms: Option<u64>,
}

/// The operator's decision about whom to trust. A run is given its digest
/// separately, so replacing the file does not change who is trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageTrustRoot {
    pub schema_version: String,
    pub publishers: Vec<TrustedPublisher>,
    /// The key that signs revocation lists, in hex.
    #[serde(with = "hex_key")]
    pub revocation_authority: VerificationKey,
}

impl PackageTrustRoot {
    #[must_use]
    pub fn digest(&self) -> ContentHash {
        ContentHash::compute(&serde_json::to_vec(self).expect("a trust root serializes"))
    }

    /// # Errors
    /// If publishers or scopes are malformed or claimed twice.
    pub fn validate(&self) -> Result<(), PackageRefusal> {
        expect_schema(&self.schema_version, PACKAGE_TRUST_SCHEMA_VERSION)?;
        self.registry(&BTreeSet::new())
            .map(drop)
            .map_err(PackageRefusal::Trust)
    }

    /// The registry with these publishers and scopes, and `revoked` publishers
    /// marked so.
    fn registry(&self, revoked: &BTreeSet<String>) -> Result<ExtensionRegistry, RegistryError> {
        let mut registry = ExtensionRegistry::new(DeterministicTimestamp(0));
        for publisher in &self.publishers {
            let id = registry.register_publisher(&publisher.name, publisher.key.clone())?;
            for scope in &publisher.scopes {
                registry.claim_scope(id.clone(), scope)?;
            }
            if revoked.contains(&publisher.key.to_hex()) {
                registry.revoke_publisher(id, "listed in the revocation list")?;
            }
        }
        Ok(registry)
    }
}

/// What the revocation authority has withdrawn, all in hex. Each new list has
/// a higher sequence number and replaces the previous one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationList {
    pub schema_version: String,
    pub sequence: u64,
    /// Public keys of publishers.
    pub publishers: BTreeSet<String>,
    /// Package ids, as `frankenctl package sign` prints them.
    pub packages: BTreeSet<String>,
    /// Content hashes of files, whoever signed them.
    pub files: BTreeSet<String>,
    pub signature: Signature,
}

impl SignaturePreimage for RevocationList {
    fn signature_domain(&self) -> ObjectDomain {
        ObjectDomain::Revocation
    }

    fn signature_schema(&self) -> &SchemaHash {
        static HASH: LazyLock<SchemaHash> =
            LazyLock::new(|| SchemaHash::from_definition(b"franken_engine_package_revocations_v1"));
        &HASH
    }

    fn unsigned_view(&self) -> CanonicalValue {
        let mut copy = self.clone();
        copy.signature = Signature::from_bytes(SIGNATURE_SENTINEL);
        CanonicalValue::Bytes(serde_json::to_vec(&copy).expect("a revocation list serializes"))
    }
}

impl RevocationList {
    /// The first list, which revokes nothing. Change it and sign again.
    #[must_use]
    pub fn first() -> Self {
        Self {
            schema_version: REVOCATION_LIST_SCHEMA_VERSION.to_string(),
            sequence: 1,
            publishers: BTreeSet::new(),
            packages: BTreeSet::new(),
            files: BTreeSet::new(),
            signature: Signature::from_bytes(SIGNATURE_SENTINEL),
        }
    }

    /// # Errors
    /// If an entry could never match anything, or signing fails.
    pub fn sign(mut self, authority: &SigningKey) -> Result<Self, PackageRefusal> {
        self.check_shape()?;
        self.signature = sign_object(&self, authority).map_err(PackageRefusal::Signing)?;
        Ok(self)
    }

    /// # Errors
    /// If the list is malformed or `authority` did not sign it.
    pub fn verify(&self, authority: &VerificationKey) -> Result<(), PackageRefusal> {
        self.check_shape()?;
        verify_object(self, authority, &self.signature).map_err(PackageRefusal::RevocationSignature)
    }

    /// Hash of the whole list. Two lists with one sequence number must agree.
    #[must_use]
    pub fn digest(&self) -> ContentHash {
        ContentHash::compute(&serde_json::to_vec(self).expect("a revocation list serializes"))
    }

    /// A mistyped entry would revoke nothing without anyone noticing.
    fn check_shape(&self) -> Result<(), PackageRefusal> {
        expect_schema(&self.schema_version, REVOCATION_LIST_SCHEMA_VERSION)?;
        let hex_digit = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        for entry in self
            .publishers
            .iter()
            .chain(&self.packages)
            .chain(&self.files)
        {
            if entry.len() != 64 || !entry.bytes().all(hex_digit) {
                return Err(PackageRefusal::MalformedRevocation(entry.clone()));
            }
        }
        Ok(())
    }
}

/// Why a package was not admitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageRefusal {
    UnsupportedSchema {
        found: String,
        expected: &'static str,
    },
    MissingSignature,
    /// The trust file is contradictory.
    Trust(RegistryError),
    /// The manifest, its signature, its publisher or its scope.
    Manifest(RegistryError),
    PublisherExpired {
        name: String,
    },
    MalformedRevocation(String),
    RevocationSignature(SignatureError),
    /// An older list than this machine has already used.
    StaleRevocations {
        offered: u64,
        newest: u64,
    },
    /// Two different lists with one sequence number.
    ConflictingRevocations {
        sequence: u64,
    },
    /// Whether the list is the newest cannot be checked.
    RevocationHistory(String),
    PackageRevoked {
        package_id: String,
    },
    FileRevoked {
        path: String,
    },
    NotTheEntry {
        given: String,
        signed: String,
    },
    UnlistedEntry(String),
    /// A file that would change how the entry runs, and is not signed.
    UnlistedFile(String),
    UnsafePath(String),
    FileUnreadable {
        path: String,
        error: String,
    },
    FileChanged {
        path: String,
    },
    /// The run would grant what the publisher did not ask for.
    UndeclaredCapabilities(Vec<String>),
    /// This installation refuses programs without a signed package.
    Unsigned,
    Signing(SignatureError),
}

impl PackageRefusal {
    /// A fixed name for reports and evidence.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedSchema { .. } => "unsupported_schema",
            Self::MissingSignature => "missing_signature",
            Self::Trust(_) => "invalid_trust_root",
            Self::Manifest(RegistryError::PublisherNotFound { .. }) => "unknown_publisher",
            Self::Manifest(RegistryError::PublisherRevoked { .. }) => "publisher_revoked",
            Self::Manifest(RegistryError::ScopeNotOwned { .. }) => "scope_not_owned",
            Self::Manifest(
                RegistryError::SignatureInvalid { .. } | RegistryError::PublisherKeyMismatch { .. },
            ) => "invalid_signature",
            Self::Manifest(_) => "invalid_manifest",
            Self::PublisherExpired { .. } => "publisher_expired",
            Self::MalformedRevocation(_) => "malformed_revocation_list",
            Self::RevocationSignature(_) => "invalid_revocation_signature",
            Self::StaleRevocations { .. } => "stale_revocation_list",
            Self::ConflictingRevocations { .. } => "conflicting_revocation_list",
            Self::RevocationHistory(_) => "revocation_history_unavailable",
            Self::PackageRevoked { .. } => "package_revoked",
            Self::FileRevoked { .. } => "file_revoked",
            Self::NotTheEntry { .. } | Self::UnlistedEntry(_) => "wrong_entry",
            Self::UnlistedFile(_) => "unlisted_file",
            Self::UnsafePath(_) => "unsafe_path",
            Self::FileUnreadable { .. } => "file_unreadable",
            Self::FileChanged { .. } => "file_changed",
            Self::UndeclaredCapabilities(_) => "undeclared_capability",
            Self::Unsigned => "unsigned",
            Self::Signing(_) => "signing_failed",
        }
    }
}

impl fmt::Display for PackageRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchema { found, expected } => {
                write!(f, "schema version `{found}` is not `{expected}`")
            }
            Self::MissingSignature => f.write_str("the package is not signed"),
            Self::Trust(error) => write!(f, "the trust file is invalid: {error}"),
            Self::Manifest(error) => write!(f, "{error}"),
            Self::PublisherExpired { name } => {
                write!(f, "the trust in publisher `{name}` has expired")
            }
            Self::MalformedRevocation(entry) => {
                write!(
                    f,
                    "revocation entry `{entry}` is not 64 lower-case hex digits"
                )
            }
            Self::RevocationSignature(error) => {
                write!(f, "the revocation list's signature is invalid: {error}")
            }
            Self::StaleRevocations { offered, newest } => write!(
                f,
                "revocation list {offered} is older than list {newest}, which this machine has \
                 already used"
            ),
            Self::ConflictingRevocations { sequence } => write!(
                f,
                "this machine has used a different revocation list with sequence {sequence}"
            ),
            Self::RevocationHistory(error) => {
                write!(
                    f,
                    "cannot tell whether the revocation list is the newest: {error}"
                )
            }
            Self::PackageRevoked { package_id } => write!(f, "package {package_id} is revoked"),
            Self::FileRevoked { path } => write!(f, "the content of `{path}` is revoked"),
            Self::NotTheEntry { given, signed } => {
                write!(f, "the package runs `{signed}`, not `{given}`")
            }
            Self::UnlistedEntry(entry) => {
                write!(f, "the manifest does not list its entry `{entry}`")
            }
            Self::UnlistedFile(path) => write!(
                f,
                "`{path}` decides how the package runs, but the manifest does not list it"
            ),
            Self::UnsafePath(path) => write!(
                f,
                "`{path}` is not a plain path inside the package (links are not allowed)"
            ),
            Self::FileUnreadable { path, error } => write!(f, "cannot read `{path}`: {error}"),
            Self::FileChanged { path } => {
                write!(f, "`{path}` differs from the file the publisher signed")
            }
            Self::UndeclaredCapabilities(names) => write!(
                f,
                "the run grants {}, which the package does not declare",
                names.join(", ")
            ),
            Self::Unsigned => {
                f.write_str("this installation runs only signed packages, and none was given")
            }
            Self::Signing(error) => write!(f, "cannot sign: {error}"),
        }
    }
}

impl std::error::Error for PackageRefusal {}

/// Everything the decision depends on.
#[derive(Debug, Clone, Copy)]
pub struct PackageAdmission<'a> {
    pub package: &'a SignedExtension,
    /// The directory that holds the signed file. Listed paths start here.
    pub root: &'a Path,
    /// The program the run was given, and the text it will execute.
    pub entry: &'a Path,
    pub source: &'a str,
    pub trust: &'a PackageTrustRoot,
    pub revocations: &'a RevocationList,
    pub now_ms: u64,
}

/// A package that passed. Only [`PackageAdmission::check`] makes one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdmittedPackage {
    package_id: String,
    /// `@scope/name`
    name: String,
    version: String,
    publisher: String,
    publisher_name: String,
    revocation_sequence: u64,
    #[serde(skip)]
    revocation_digest: ContentHash,
    #[serde(skip)]
    revocation_authority: String,
    #[serde(skip)]
    capabilities: BTreeSet<String>,
    #[serde(skip)]
    entry: String,
    #[serde(skip)]
    files: BTreeMap<String, String>,
}

impl AdmittedPackage {
    #[must_use]
    pub fn package_id(&self) -> &str {
        &self.package_id
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub fn publisher(&self) -> &str {
        &self.publisher
    }

    pub(crate) fn revocations(&self) -> (&str, u64, ContentHash) {
        (
            &self.revocation_authority,
            self.revocation_sequence,
            self.revocation_digest,
        )
    }

    /// An orchestrator may be handed another program than the one that was
    /// admitted, or more authority than the publisher asked for.
    pub(crate) fn covers_run(
        &self,
        source: &str,
        capabilities: &[String],
    ) -> Result<(), PackageRefusal> {
        if self.files.get(&self.entry) != Some(&ContentHash::compute(source.as_bytes()).to_hex()) {
            return Err(PackageRefusal::FileChanged {
                path: self.entry.clone(),
            });
        }
        let undeclared: Vec<String> = capabilities
            .iter()
            .filter(|capability| !self.declares(capability))
            .cloned()
            .collect();
        if undeclared.is_empty() {
            Ok(())
        } else {
            Err(PackageRefusal::UndeclaredCapabilities(undeclared))
        }
    }

    /// Whether the publisher asked for this capability. Every program may
    /// compute, print, and load the files of its own package.
    #[must_use]
    pub fn declares(&self, capability: &str) -> bool {
        const EVERY_PROGRAM: [RuntimeCapability; 5] = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
            RuntimeCapability::ModuleLoad,
        ];
        self.capabilities.contains(capability)
            || EVERY_PROGRAM
                .iter()
                .any(|always| always.to_string() == capability)
    }

    /// Hashes of the files a program may load, by their path from the
    /// directory that module loads are confined to: the package root, or the
    /// directory of the entry. The module loader compares this form.
    pub(crate) fn loadable_files(&self, whole_package: bool) -> BTreeMap<String, String> {
        let directory = match self.entry.rsplit_once('/') {
            Some((directory, _)) if !whole_package => format!("{directory}/"),
            _ => String::new(),
        };
        self.files
            .iter()
            .filter_map(|(path, hash)| {
                Some((path.strip_prefix(&directory)?.to_string(), hash.clone()))
            })
            .collect()
    }
}

impl PackageAdmission<'_> {
    /// Decide, reading every listed file. Nothing of the package is parsed.
    ///
    /// # Errors
    /// The first reason to refuse, in the order of the module's list.
    pub fn check(&self) -> Result<AdmittedPackage, PackageRefusal> {
        expect_schema(&self.trust.schema_version, PACKAGE_TRUST_SCHEMA_VERSION)?;
        expect_schema(
            &self.package.schema_version,
            SIGNED_EXTENSION_SCHEMA_VERSION,
        )?;
        self.revocations.verify(&self.trust.revocation_authority)?;
        let signature = self
            .package
            .signature
            .clone()
            .ok_or(PackageRefusal::MissingSignature)?;
        let manifest = &self.package.manifest;
        let mut registry = self
            .trust
            .registry(&self.revocations.publishers)
            .map_err(PackageRefusal::Trust)?;
        let package_id = registry
            .publish(manifest.clone(), signature)
            .map_err(PackageRefusal::Manifest)?
            .to_string();
        let publisher = self
            .trust
            .publishers
            .iter()
            .find(|publisher| publisher.key == manifest.publisher_key)
            .expect("the registry holds only trusted publishers");
        if publisher
            .not_after_ms
            .is_some_and(|not_after| self.now_ms > not_after)
        {
            return Err(PackageRefusal::PublisherExpired {
                name: publisher.name.clone(),
            });
        }
        if self.revocations.packages.contains(&package_id) {
            return Err(PackageRefusal::PackageRevoked { package_id });
        }
        Ok(AdmittedPackage {
            files: self.check_files()?,
            entry: manifest.entry.clone(),
            package_id,
            name: format!("@{}/{}", manifest.scope, manifest.name),
            version: manifest.version.to_string(),
            publisher: publisher.key.to_hex(),
            publisher_name: publisher.name.clone(),
            revocation_sequence: self.revocations.sequence,
            revocation_digest: self.revocations.digest(),
            revocation_authority: self.trust.revocation_authority.to_hex(),
            capabilities: manifest
                .capabilities
                .iter()
                .map(|capability| capability.name.clone())
                .collect(),
        })
    }

    fn check_files(&self) -> Result<BTreeMap<String, String>, PackageRefusal> {
        let manifest = &self.package.manifest;
        let unreadable = |path: &Path, error: std::io::Error| PackageRefusal::FileUnreadable {
            path: path.display().to_string(),
            error: error.to_string(),
        };
        let root = self
            .root
            .canonicalize()
            .map_err(|error| unreadable(self.root, error))?;
        let given = self
            .entry
            .canonicalize()
            .map_err(|error| unreadable(self.entry, error))?;
        if given != root.join(&manifest.entry) {
            return Err(PackageRefusal::NotTheEntry {
                given: self.entry.display().to_string(),
                signed: manifest.entry.clone(),
            });
        }
        let mut files = BTreeMap::new();
        for artifact in &manifest.artifacts {
            let path = &artifact.path;
            // The run executes `source`, so that text is what must match. The
            // file could have changed since it was read.
            let hash = if *path == manifest.entry {
                ContentHash::compute(self.source.as_bytes())
            } else {
                hash_listed_file(&root, artifact)?
            };
            if hash != artifact.content_hash {
                return Err(PackageRefusal::FileChanged { path: path.clone() });
            }
            if self.revocations.files.contains(&hash.to_hex()) {
                return Err(PackageRefusal::FileRevoked { path: path.clone() });
            }
            files.insert(path.clone(), hash.to_hex());
        }
        if !files.contains_key(&manifest.entry) {
            return Err(PackageRefusal::UnlistedEntry(manifest.entry.clone()));
        }
        // A package.json between the entry and the root decides whether the
        // entry is a module or a script.
        for directory in Path::new(&manifest.entry).ancestors().skip(1) {
            let path = directory.join("package.json");
            if !path.to_str().is_some_and(|path| files.contains_key(path))
                && root.join(&path).symlink_metadata().is_ok()
            {
                return Err(PackageRefusal::UnlistedFile(path.display().to_string()));
            }
        }
        Ok(files)
    }
}

fn expect_schema(found: &str, expected: &'static str) -> Result<(), PackageRefusal> {
    if found == expected {
        return Ok(());
    }
    Err(PackageRefusal::UnsupportedSchema {
        found: found.to_string(),
        expected,
    })
}

/// Read one listed file and hash it. A link could point outside the package,
/// so the resolved path must be the listed one.
fn hash_listed_file(root: &Path, artifact: &ArtifactEntry) -> Result<ContentHash, PackageRefusal> {
    let relative = Path::new(&artifact.path);
    let plain = relative
        .components()
        .all(|component| matches!(component, Component::Normal(_)));
    let path = root.join(relative);
    let unreadable = |error: std::io::Error| PackageRefusal::FileUnreadable {
        path: artifact.path.clone(),
        error: error.to_string(),
    };
    if artifact.path.is_empty()
        || !plain
        || path.canonicalize().map_err(unreadable)? != path
        || !path.is_file()
    {
        return Err(PackageRefusal::UnsafePath(artifact.path.clone()));
    }
    // One byte past the signed size is enough to see that the file grew.
    let mut bytes = Vec::new();
    std::fs::File::open(&path)
        .map_err(unreadable)?
        .take(artifact.size_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if u64::try_from(bytes.len()) != Ok(artifact.size_bytes) {
        return Err(PackageRefusal::FileChanged {
            path: artifact.path.clone(),
        });
    }
    Ok(ContentHash::compute(&bytes))
}

mod hex_key {
    use super::VerificationKey;
    use crate::signature_preimage::VERIFICATION_KEY_LEN;
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(key: &VerificationKey, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&key.to_hex())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VerificationKey, D::Error> {
        let mut bytes = [0u8; VERIFICATION_KEY_LEN];
        hex::decode_to_slice(String::deserialize(d)?, &mut bytes).map_err(D::Error::custom)?;
        VerificationKey::from_bytes(bytes).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extension_registry::{
        BuildDescriptor, CapabilityDeclaration, PackageVersion, publisher_id,
    };

    const ENTRY: &str = "require('./lib/helper.js');";
    const HELPER: &str = "module.exports = 1;";

    /// A signed package on disk, an operator who trusts its publisher, and an
    /// empty revocation list. Each test breaks one thing.
    struct Case {
        directory: tempfile::TempDir,
        package: SignedExtension,
        trust: PackageTrustRoot,
        revocations: RevocationList,
        entry: &'static str,
        source: String,
        now_ms: u64,
    }

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes([seed; 32]).unwrap()
    }

    fn artifact(path: &str, text: &str) -> ArtifactEntry {
        ArtifactEntry {
            path: path.to_string(),
            content_hash: ContentHash::compute(text.as_bytes()),
            size_bytes: text.len() as u64,
            mime_type: None,
        }
    }

    fn manifest(publisher: &SigningKey) -> ExtensionManifest {
        let empty = ContentHash::compute(b"");
        let mut manifest = ExtensionManifest {
            scope: "acme".to_string(),
            name: "tool".to_string(),
            version: PackageVersion::new(1, 0, 0),
            publisher_id: publisher_id(&publisher.verification_key()).unwrap(),
            publisher_key: publisher.verification_key(),
            entry: "main.js".to_string(),
            capabilities: vec![CapabilityDeclaration {
                name: "fs_read".to_string(),
                justification: String::new(),
                optional: false,
            }],
            artifacts: vec![
                artifact("lib/helper.js", HELPER),
                artifact("main.js", ENTRY),
            ],
            build: BuildDescriptor {
                toolchain_hash: empty,
                toolchain_version: "none".to_string(),
                source_hash: empty,
                build_flags: Vec::new(),
                dependency_hashes: BTreeMap::new(),
                reproducible: false,
            },
            artifacts_root_hash: empty,
            description: String::new(),
            license: None,
            dependencies: BTreeMap::new(),
        };
        manifest.artifacts_root_hash = manifest.compute_artifacts_root();
        manifest
    }

    impl Case {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            std::fs::create_dir(directory.path().join("lib")).unwrap();
            std::fs::write(directory.path().join("main.js"), ENTRY).unwrap();
            std::fs::write(directory.path().join("lib/helper.js"), HELPER).unwrap();
            Self {
                package: SignedExtension::sign(manifest(&key(1)), &key(1)).unwrap(),
                trust: PackageTrustRoot {
                    schema_version: PACKAGE_TRUST_SCHEMA_VERSION.to_string(),
                    publishers: vec![TrustedPublisher {
                        name: "Acme".to_string(),
                        key: key(1).verification_key(),
                        scopes: BTreeSet::from(["acme".to_string()]),
                        not_after_ms: Some(1_000),
                    }],
                    revocation_authority: key(9).verification_key(),
                },
                revocations: RevocationList::first().sign(&key(9)).unwrap(),
                entry: "main.js",
                source: ENTRY.to_string(),
                now_ms: 1_000,
                directory,
            }
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.directory.path().join(name)
        }

        fn resign(&mut self, change: impl FnOnce(&mut ExtensionManifest)) {
            let mut manifest = manifest(&key(1));
            change(&mut manifest);
            manifest.artifacts_root_hash = manifest.compute_artifacts_root();
            self.package = SignedExtension::sign(manifest, &key(1)).unwrap();
        }

        fn revoke(&mut self, change: impl FnOnce(&mut RevocationList)) {
            let mut list = RevocationList::first();
            change(&mut list);
            self.revocations = list.sign(&key(9)).unwrap();
        }

        fn check(&self) -> Result<AdmittedPackage, PackageRefusal> {
            PackageAdmission {
                package: &self.package,
                root: self.directory.path(),
                entry: &self.path(self.entry),
                source: &self.source,
                trust: &self.trust,
                revocations: &self.revocations,
                now_ms: self.now_ms,
            }
            .check()
        }

        fn refused(&self) -> &'static str {
            self.check().unwrap_err().code()
        }
    }

    #[test]
    fn a_valid_package_is_admitted_with_what_its_publisher_declared() {
        let admitted = Case::new().check().unwrap();
        assert_eq!(admitted.name(), "@acme/tool");
        assert_eq!(admitted.publisher(), key(1).verification_key().to_hex());
        assert!(admitted.declares("fs_read") && admitted.declares("console"));
        assert!(!admitted.declares("network_egress"));
        assert_eq!(admitted.covers_run(ENTRY, &["fs_read".to_string()]), Ok(()));
        assert_eq!(
            admitted.covers_run(ENTRY, &["fs_write".to_string()]),
            Err(PackageRefusal::UndeclaredCapabilities(vec![
                "fs_write".to_string()
            ]))
        );
        assert_eq!(
            admitted.covers_run("other()", &[]).unwrap_err().code(),
            "file_changed"
        );
    }

    #[test]
    fn a_program_may_load_only_the_files_below_its_module_root() {
        let mut case = Case::new();
        case.resign(|manifest| manifest.entry = "lib/helper.js".to_string());
        case.entry = "lib/helper.js";
        case.source = HELPER.to_string();
        let admitted = case.check().unwrap();
        let names = |whole| -> Vec<String> { admitted.loadable_files(whole).into_keys().collect() };
        assert_eq!(names(true), ["lib/helper.js", "main.js"]);
        assert_eq!(names(false), ["helper.js"]);
    }

    #[test]
    fn publishers_that_are_not_trusted_are_refused() {
        let mut unknown = Case::new();
        unknown.package = SignedExtension::sign(manifest(&key(2)), &key(2)).unwrap();
        assert_eq!(unknown.refused(), "unknown_publisher");

        // Claims to be the trusted publisher, but another key signed it.
        let mut wrong_key = Case::new();
        let bytes = wrong_key.package.manifest.unsigned_bytes();
        wrong_key.package.signature = Some(sign_preimage(&key(2), &bytes).unwrap());
        assert_eq!(wrong_key.refused(), "invalid_signature");

        let mut expired = Case::new();
        expired.now_ms = 1_001;
        assert_eq!(expired.refused(), "publisher_expired");

        let mut scope = Case::new();
        scope.resign(|manifest| manifest.scope = "other".to_string());
        assert_eq!(scope.refused(), "scope_not_owned");
    }

    #[test]
    fn an_altered_or_unsigned_manifest_is_refused() {
        let mut missing = Case::new();
        missing.package.signature = None;
        assert_eq!(missing.refused(), "missing_signature");

        let changes: [fn(&mut ExtensionManifest); 4] = [
            |manifest| manifest.capabilities[0].name = "network_egress".to_string(),
            |manifest| manifest.entry = "lib/helper.js".to_string(),
            |manifest| manifest.version = PackageVersion::new(1, 0, 1),
            |manifest| {
                manifest.artifacts[1] = artifact("main.js", "evil()");
                manifest.artifacts_root_hash = manifest.compute_artifacts_root();
            },
        ];
        for change in changes {
            let mut altered = Case::new();
            change(&mut altered.package.manifest);
            assert_eq!(altered.refused(), "invalid_signature");
        }
    }

    #[test]
    fn altered_files_are_refused() {
        // The text that would run, even while the file on disk is still right.
        let mut entry = Case::new();
        entry.source = "evil();".to_string();
        assert_eq!(entry.refused(), "file_changed");

        for text in ["module.exports = 2;", "module.exports = 1;\n", ""] {
            let helper = Case::new();
            std::fs::write(helper.path("lib/helper.js"), text).unwrap();
            assert_eq!(helper.refused(), "file_changed", "{text:?}");
        }

        let gone = Case::new();
        std::fs::remove_file(gone.path("lib/helper.js")).unwrap();
        assert_eq!(gone.refused(), "file_unreadable");
    }

    #[test]
    fn a_package_cannot_name_files_outside_itself() {
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, HELPER).unwrap();
        for path in ["../secret.txt", "./lib/helper.js", secret.to_str().unwrap()] {
            let mut case = Case::new();
            // "../secret.txt" exists too, so only the path is at fault.
            let nested = case.path("nested");
            std::fs::create_dir(&nested).unwrap();
            std::fs::write(case.path("secret.txt"), HELPER).unwrap();
            for name in ["main.js", "lib"] {
                std::fs::rename(case.path(name), nested.join(name)).unwrap();
            }
            case.resign(|manifest| manifest.artifacts.push(artifact(path, HELPER)));
            let refused = PackageAdmission {
                package: &case.package,
                root: &nested,
                entry: &nested.join("main.js"),
                source: &case.source,
                trust: &case.trust,
                revocations: &case.revocations,
                now_ms: case.now_ms,
            }
            .check()
            .unwrap_err();
            assert_eq!(refused, PackageRefusal::UnsafePath(path.to_string()));
        }

        #[cfg(unix)]
        {
            let case = Case::new();
            std::fs::remove_file(case.path("lib/helper.js")).unwrap();
            std::os::unix::fs::symlink(&secret, case.path("lib/helper.js")).unwrap();
            assert_eq!(case.refused(), "unsafe_path", "the signed bytes, by a link");
        }
    }

    #[test]
    fn only_the_signed_entry_runs_and_only_as_it_was_signed_to_run() {
        let mut other = Case::new();
        other.entry = "lib/helper.js";
        other.source = HELPER.to_string();
        assert_eq!(other.refused(), "wrong_entry");

        let mut unlisted = Case::new();
        unlisted.resign(|manifest| manifest.artifacts.retain(|file| file.path != "main.js"));
        assert_eq!(unlisted.refused(), "wrong_entry");

        let added = Case::new();
        std::fs::write(added.path("package.json"), r#"{"type":"module"}"#).unwrap();
        assert_eq!(added.refused(), "unlisted_file");
    }

    #[test]
    fn revoked_publishers_packages_and_files_are_refused() {
        let package_id = Case::new().check().unwrap().package_id().to_string();
        let mut publisher = Case::new();
        publisher.revoke(|list| {
            list.publishers.insert(key(1).verification_key().to_hex());
        });
        assert_eq!(publisher.refused(), "publisher_revoked");

        let mut package = Case::new();
        package.revoke(|list| {
            list.packages.insert(package_id);
        });
        assert_eq!(package.refused(), "package_revoked");

        for text in [ENTRY, HELPER] {
            let mut file = Case::new();
            file.revoke(|list| {
                list.files
                    .insert(ContentHash::compute(text.as_bytes()).to_hex());
            });
            assert_eq!(file.refused(), "file_revoked");
        }

        // Withdrawing something else changes nothing.
        let mut unrelated = Case::new();
        unrelated.revoke(|list| {
            list.publishers.insert(key(2).verification_key().to_hex());
            list.packages.insert("0".repeat(64));
            list.files.insert("0".repeat(64));
        });
        assert!(unrelated.check().is_ok());
    }

    #[test]
    fn a_revocation_list_counts_only_as_its_authority_signed_it() {
        let mut forged = Case::new();
        forged.revocations = RevocationList::first().sign(&key(1)).unwrap();
        assert_eq!(forged.refused(), "invalid_revocation_signature");

        let mut emptied = Case::new();
        emptied.revoke(|list| {
            list.publishers.insert(key(1).verification_key().to_hex());
        });
        emptied.revocations.publishers.clear();
        assert_eq!(emptied.refused(), "invalid_revocation_signature");

        for entry in [
            String::new(),
            "ab".to_string(),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            let mut list = RevocationList::first();
            list.packages.insert(entry.clone());
            assert_eq!(
                list.sign(&key(9)),
                Err(PackageRefusal::MalformedRevocation(entry))
            );
        }
    }

    #[test]
    fn a_contradictory_trust_file_is_refused() {
        let mut twice = Case::new();
        let publisher = twice.trust.publishers[0].clone();
        twice.trust.publishers.push(publisher);
        assert_eq!(twice.refused(), "invalid_trust_root");
        assert_eq!(
            twice.trust.validate().unwrap_err().code(),
            "invalid_trust_root"
        );
    }

    #[test]
    fn the_operator_files_survive_json_and_reject_unknown_fields() {
        let case = Case::new();
        let trust = serde_json::to_string(&case.trust).unwrap();
        let read: PackageTrustRoot = serde_json::from_str(&trust).unwrap();
        assert_eq!(read.digest(), case.trust.digest());
        assert!(trust.contains(&key(1).verification_key().to_hex()));

        let mut list = serde_json::to_value(&case.revocations).unwrap();
        let read: RevocationList = serde_json::from_value(list.clone()).unwrap();
        assert_eq!(read.verify(&case.trust.revocation_authority), Ok(()));
        list["publisher"] = serde_json::json!([]);
        assert!(serde_json::from_value::<RevocationList>(list).is_err());
    }
}
