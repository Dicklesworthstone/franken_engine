//! Signed extension packages on the command line (kbhh6.58): the options that
//! `run` and `agent-sandbox` share, `frankenctl package`, and
//! `frankenctl quarantine`.

use super::*;

use frankenengine_engine::extension_registry::{
    ArtifactEntry, BuildDescriptor, CapabilityDeclaration, ExtensionManifest, PackageVersion,
    SignedPackage, publisher_id,
};
use frankenengine_engine::package_admission::{
    AdmittedPackage, PACKAGE_TRUST_SCHEMA_VERSION, PackageAdmission, PackageRefusal,
    PackageTrustRoot, RevocationList, SignedExtension, TrustedPublisher,
};

/// The signed manifest, at the root of its package.
const SIGNED_FILE: &str = "signed-extension.json";
/// Set to refuse every program that comes without a signed package.
const REQUIRE_SIGNED: &str = "FRANKENENGINE_REQUIRE_SIGNED_PACKAGES";

/// `run` and `agent-sandbox` options for a signed package. All are given, or
/// none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct PackageArgs {
    package: Option<PathBuf>,
    trust: Option<PathBuf>,
    trust_digest: Option<String>,
    revocations: Option<PathBuf>,
}

/// The decision about one run's program, made before it is parsed.
pub(super) struct PackageDecision {
    /// The name in the package's manifest, whether or not it was admitted.
    pub(super) name: Option<String>,
    pub(super) admission: Result<AdmittedPackage, PackageRefusal>,
}

/// What a report says about where the program came from.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum PackageStatus {
    Signed(Box<AdmittedPackage>),
    /// Local source that no publisher answers for.
    Unsigned,
}

impl PackageStatus {
    pub(super) fn of(decision: Option<&PackageDecision>) -> Self {
        match decision.and_then(|decision| decision.admission.as_ref().ok()) {
            Some(package) => Self::Signed(Box::new(package.clone())),
            None => Self::Unsigned,
        }
    }
}

impl PackageArgs {
    pub(super) fn parse_flag(
        &mut self,
        args: &[String],
        index: &mut usize,
    ) -> Result<bool, String> {
        let Some(flag) = args.get(*index).map(String::as_str) else {
            return Ok(false);
        };
        let slot = match flag {
            "--package" => &mut self.package,
            "--package-trust" => &mut self.trust,
            "--package-revocations" => &mut self.revocations,
            "--expected-package-trust-digest" => {
                if self.trust_digest.is_some() {
                    return Err(format!("{flag} may be specified only once"));
                }
                let digest = next_arg(args, index, flag)?;
                self.trust_digest = Some(
                    parse_hex_digest(&digest)
                        .ok_or_else(|| format!("{flag} requires exactly 64 hexadecimal digits"))?,
                );
                return Ok(true);
            }
            _ => return Ok(false),
        };
        if slot.is_some() {
            return Err(format!("{flag} may be specified only once"));
        }
        *slot = Some(next_arg(args, index, flag)?.into());
        Ok(true)
    }

    pub(super) fn finish(self) -> Result<Self, String> {
        let given = [
            self.package.is_some(),
            self.trust.is_some(),
            self.trust_digest.is_some(),
            self.revocations.is_some(),
        ];
        if given.iter().all(|flag| *flag == given[0]) {
            return Ok(self);
        }
        Err(
            "--package, --package-trust, --expected-package-trust-digest and \
             --package-revocations must be given together"
                .to_string(),
        )
    }

    pub(super) fn is_given(&self) -> bool {
        self.package.is_some()
    }

    /// The files the decision is made from.
    pub(super) fn files(&self) -> Vec<PathBuf> {
        [&self.package, &self.trust, &self.revocations]
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// The directory of the signed file, where the manifest's paths start.
    pub(super) fn root(&self) -> Result<Option<PathBuf>, String> {
        let Some(package) = &self.package else {
            return Ok(None);
        };
        let file = fs::canonicalize(package)
            .map_err(|error| format!("cannot open --package `{}`: {error}", package.display()))?;
        Ok(file.parent().map(Path::to_path_buf))
    }

    /// Decide whether `source`, read from `input`, may run. Nothing of the
    /// package has been parsed yet.
    ///
    /// # Errors
    /// If an operator file is unusable. A package that fails its checks is a
    /// decision, not an error.
    pub(super) fn decide(
        &self,
        input: &Path,
        source: &str,
    ) -> Result<Option<PackageDecision>, String> {
        let (Some(package), Some(root), Some(trust), Some(digest), Some(revocations)) = (
            &self.package,
            self.root()?,
            &self.trust,
            &self.trust_digest,
            &self.revocations,
        ) else {
            let required =
                env::var_os(REQUIRE_SIGNED).is_some_and(|value| !value.is_empty() && value != "0");
            return Ok(required.then_some(PackageDecision {
                name: None,
                admission: Err(PackageRefusal::Unsigned),
            }));
        };
        require_persistence("--package needs to remember the newest revocation list")?;
        let trust: PackageTrustRoot = load_json_file(trust)?;
        if trust.digest().to_hex() != *digest {
            return Err(
                "the --package-trust file does not match --expected-package-trust-digest"
                    .to_string(),
            );
        }
        let package: SignedExtension = load_json_file(package)?;
        let revocations: RevocationList = load_json_file(revocations)?;
        let admission = PackageAdmission {
            package: &package,
            root: &root,
            entry: input,
            source,
            trust: &trust,
            revocations: &revocations,
            now_ms: unix_time_ms()?,
        }
        .check();
        Ok(Some(PackageDecision {
            name: Some(format!(
                "@{}/{}",
                package.manifest.scope, package.manifest.name
            )),
            admission,
        }))
    }
}

fn parse_hex_digest(value: &str) -> Option<String> {
    (value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| value.to_ascii_lowercase())
}

/// A quarantine or revocation that is forgotten when the process ends would
/// protect nothing.
fn require_persistence(why: &str) -> Result<(), String> {
    if cfg!(feature = "sibling-persistence") {
        return Ok(());
    }
    Err(format!(
        "{why}, and this build has no `sibling-persistence` feature. The default build and \
         install.sh include it"
    ))
}

/// Where quarantines are kept when `--state-db` does not name a file.
pub(super) fn default_state_db() -> Option<PathBuf> {
    let set = |name: &str| {
        env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    set("FRANKENENGINE_STATE_DB").or_else(|| {
        set("XDG_STATE_HOME")
            .filter(|directory| directory.is_absolute())
            .or_else(|| set("HOME").map(|home| home.join(".local/state")))
            .map(|directory| directory.join("frankenengine/state.db"))
    })
}

/// Install what the run must respect: known quarantines, and the decision
/// about its package.
pub(super) fn install_admission(
    orchestrator: &mut ExecutionOrchestrator,
    state_db: Option<&Path>,
    decision: Option<&PackageDecision>,
    whole_package: bool,
) -> Result<(), String> {
    match (state_db, default_state_db()) {
        (Some(path), _) => orchestrator.open_state_db(path).map_err(|error| {
            format!(
                "failed to open durable control-plane database `{}`: {error}",
                path.display()
            )
        })?,
        (None, Some(path)) => orchestrator.set_default_state_db(path),
        (None, None) if decision.is_some_and(|decision| decision.admission.is_ok()) => {
            return Err(
                "a signed package needs a place to remember the newest revocation list: set \
                 FRANKENENGINE_STATE_DB or HOME"
                    .to_string(),
            );
        }
        (None, None) => {}
    }
    if let Some(decision) = decision {
        orchestrator.set_package_admission(decision.admission.clone(), whole_package);
    }
    Ok(())
}

/// A guest that can write the state database could lift its own quarantine.
pub(super) fn keep_state_from_guest(
    manifest: &AgentSandboxManifest,
    loads_modules: bool,
) -> Result<(), String> {
    let (Some(root), Some(state)) = (&manifest.host_io_root, default_state_db()) else {
        return Ok(());
    };
    let writes = manifest
        .effective_runtime_capabilities(loads_modules)
        .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))?
        .contains(&RuntimeCapability::FsWrite);
    if writes
        && resolved_path_within(
            &resolve_run_profile_path(&state, "state database")?,
            &resolve_run_profile_path(Path::new(root), "host_io_root")?,
        )?
    {
        return Err(format!(
            "the program may write inside host_io_root, and the state database `{}` is there. Set \
             FRANKENENGINE_STATE_DB to a file outside it",
            state.display()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct QuarantineArgs {
    input: PathBuf,
    extension_id: String,
    state_db: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum PackageCommand {
    Keygen {
        out: PathBuf,
    },
    Trust {
        add_to: Option<PathBuf>,
        publisher: String,
        publisher_key: VerificationKey,
        scopes: BTreeSet<String>,
        valid_for_days: Option<u64>,
        revocation_authority: Option<VerificationKey>,
        out: PathBuf,
    },
    Sign {
        root: PathBuf,
        entry: String,
        scope: String,
        name: String,
        version: PackageVersion,
        capabilities: BTreeSet<RuntimeCapability>,
        signing_key: PathBuf,
    },
    Revoke {
        add_to: Option<PathBuf>,
        publishers: BTreeSet<String>,
        packages: BTreeSet<String>,
        /// Hashes, or paths of files to hash.
        files: Vec<String>,
        signing_key: PathBuf,
        out: PathBuf,
    },
}

/// Flags with values. `repeatable` ones may be given more than once.
struct Flags<'a> {
    command: &'a str,
    values: BTreeMap<&'a str, Vec<String>>,
}

impl<'a> Flags<'a> {
    fn parse(
        command: &'a str,
        args: &'a [String],
        single: &[&str],
        repeatable: &[&str],
    ) -> Result<Self, String> {
        let mut values: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        let mut index = 0;
        while index < args.len() {
            let start = index;
            let flag = args[index].as_str();
            if !single.contains(&flag) && !repeatable.contains(&flag) {
                return Err(format!("unknown {command} flag `{flag}`"));
            }
            let value = next_arg(args, &mut index, flag)?;
            validate_execution_option(args, start, index)?;
            let given = values.entry(flag).or_default();
            if !given.is_empty() && single.contains(&flag) {
                return Err(format!("{flag} may be specified only once"));
            }
            given.push(value);
            index += 1;
        }
        Ok(Self { command, values })
    }

    fn all(&mut self, flag: &str) -> Vec<String> {
        self.values.remove(flag).unwrap_or_default()
    }

    fn optional(&mut self, flag: &str) -> Option<String> {
        self.all(flag).pop()
    }

    fn required(&mut self, flag: &str) -> Result<String, String> {
        self.optional(flag)
            .ok_or_else(|| format!("{} requires {flag}", self.command))
    }
}

fn parse_public_key(flag: &str, value: &str) -> Result<VerificationKey, String> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| format!("{flag} expects a public key of 64 hex digits"))?;
    VerificationKey::from_bytes(bytes).map_err(|error| format!("invalid {flag}: {error}"))
}

fn parse_package_version(value: &str) -> Result<PackageVersion, String> {
    let parts: Option<Vec<u32>> = value.split('.').map(|part| part.parse().ok()).collect();
    match parts.as_deref() {
        Some(&[major, minor, patch]) => Ok(PackageVersion::new(major, minor, patch)),
        _ => Err(format!(
            "--version expects <major>.<minor>.<patch>, got `{value}`"
        )),
    }
}

pub(super) fn parse_package_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Package));
    }
    let rest = &args[1..];
    let parsed = match args[0].as_str() {
        "keygen" => PackageCommand::Keygen {
            out: Flags::parse("package keygen", rest, &["--out"], &[])?
                .required("--out")?
                .into(),
        },
        "trust" => {
            let mut flags = Flags::parse(
                "package trust",
                rest,
                &[
                    "--add-to",
                    "--publisher",
                    "--publisher-key",
                    "--valid-for-days",
                    "--revocation-authority",
                    "--out",
                ],
                &["--scope"],
            )?;
            let add_to = flags.optional("--add-to").map(PathBuf::from);
            let revocation_authority = flags
                .optional("--revocation-authority")
                .map(|key| parse_public_key("--revocation-authority", &key))
                .transpose()?;
            if add_to.is_some() == revocation_authority.is_some() {
                return Err(
                    "package trust requires either --revocation-authority for a new file, or \
                     --add-to <trust.json> to extend one"
                        .to_string(),
                );
            }
            let scopes: BTreeSet<String> = flags.all("--scope").into_iter().collect();
            if scopes.is_empty() {
                return Err("package trust requires at least one --scope".to_string());
            }
            PackageCommand::Trust {
                add_to,
                publisher: flags.required("--publisher")?,
                publisher_key: parse_public_key(
                    "--publisher-key",
                    &flags.required("--publisher-key")?,
                )?,
                scopes,
                valid_for_days: flags
                    .optional("--valid-for-days")
                    .map(|days| parse_positive_u64(&days, "--valid-for-days"))
                    .transpose()?,
                revocation_authority,
                out: flags.required("--out")?.into(),
            }
        }
        "sign" => {
            let mut flags = Flags::parse(
                "package sign",
                rest,
                &["--root", "--entry", "--name", "--version", "--signing-key"],
                &["--capability"],
            )?;
            let full_name = flags.required("--name")?;
            let (scope, name) = full_name
                .strip_prefix('@')
                .and_then(|name| name.split_once('/'))
                .ok_or_else(|| format!("--name expects @scope/name, got `{full_name}`"))?;
            PackageCommand::Sign {
                root: flags.required("--root")?.into(),
                entry: flags.required("--entry")?,
                scope: scope.to_string(),
                name: name.to_string(),
                version: parse_package_version(&flags.required("--version")?)?,
                capabilities: flags
                    .all("--capability")
                    .iter()
                    .map(|tag| {
                        RuntimeCapability::from_tag_str(tag)
                            .ok_or_else(|| format!("unknown --capability `{tag}`"))
                    })
                    .collect::<Result<_, _>>()?,
                signing_key: flags.required("--signing-key")?.into(),
            }
        }
        "revoke" => {
            let mut flags = Flags::parse(
                "package revoke",
                rest,
                &["--add-to", "--signing-key", "--out"],
                &["--publisher-key", "--package-id", "--file"],
            )?;
            let hex = |flag: &str, values: Vec<String>| {
                values
                    .iter()
                    .map(|value| {
                        parse_hex_digest(value)
                            .ok_or_else(|| format!("{flag} expects 64 hex digits, got `{value}`"))
                    })
                    .collect::<Result<BTreeSet<_>, _>>()
            };
            PackageCommand::Revoke {
                add_to: flags.optional("--add-to").map(PathBuf::from),
                publishers: hex("--publisher-key", flags.all("--publisher-key"))?,
                packages: hex("--package-id", flags.all("--package-id"))?,
                files: flags.all("--file"),
                signing_key: flags.required("--signing-key")?.into(),
                out: flags.required("--out")?.into(),
            }
        }
        other => {
            return Err(format!(
                "unknown package subcommand `{other}` (expected keygen, trust, sign or revoke)"
            ));
        }
    };
    Ok(CommandSpec::Package(parsed))
}

pub(super) fn parse_quarantine_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Quarantine));
    }
    let mut flags = Flags::parse(
        "quarantine",
        args,
        &["--input", "--extension-id", "--state-db"],
        &[],
    )?;
    Ok(CommandSpec::Quarantine(QuarantineArgs {
        input: flags.required("--input")?.into(),
        extension_id: flags.required("--extension-id")?,
        state_db: flags.optional("--state-db").map(PathBuf::from),
    }))
}

pub(super) fn execute_package(command: PackageCommand) -> Result<i32, String> {
    match command {
        PackageCommand::Keygen { out } => {
            let mut seed = zeroize::Zeroizing::new([0u8; SIGNING_KEY_LEN]);
            rand::rngs::OsRng
                .try_fill_bytes(&mut *seed)
                .map_err(|_| "operating-system randomness is unavailable".to_string())?;
            let public_key = SigningKey::from_bytes(*seed)
                .map_err(|_| "generated signing key was invalid".to_string())?
                .verification_key();
            write_new_file(&out, true, &*seed)?;
            print_json(&serde_json::json!({
                "public_key": public_key.to_hex(),
                "signing_key_path": out,
            }))?;
        }
        PackageCommand::Trust {
            add_to,
            publisher,
            publisher_key,
            scopes,
            valid_for_days,
            revocation_authority,
            out,
        } => {
            let mut trust: PackageTrustRoot = match (add_to, revocation_authority) {
                (Some(path), _) => load_json_file(&path)?,
                (None, Some(revocation_authority)) => PackageTrustRoot {
                    schema_version: PACKAGE_TRUST_SCHEMA_VERSION.to_string(),
                    publishers: Vec::new(),
                    revocation_authority,
                },
                (None, None) => unreachable!("the parser requires one of them"),
            };
            trust.publishers.push(TrustedPublisher {
                name: publisher,
                key: publisher_key,
                scopes,
                not_after_ms: valid_for_days
                    .map(|days| {
                        let span = days.checked_mul(24 * 60 * 60 * 1000);
                        let now = unix_time_ms()?;
                        span.and_then(|span| now.checked_add(span))
                            .ok_or("--valid-for-days is too large".to_string())
                    })
                    .transpose()?,
            });
            trust
                .validate()
                .map_err(|error| format!("package trust: {error}"))?;
            write_new_file(&out, false, &encode_json_value(&trust, "package trust")?)?;
            print_json(&serde_json::json!({
                "trust_path": out,
                "expected_package_trust_digest": trust.digest().to_hex(),
                "publishers": trust.publishers.len(),
            }))?;
        }
        PackageCommand::Sign {
            root,
            entry,
            scope,
            name,
            version,
            capabilities,
            signing_key,
        } => {
            let root = fs::canonicalize(&root)
                .map_err(|error| format!("cannot open --root `{}`: {error}", root.display()))?;
            if resolve_run_profile_path(&signing_key, "--signing-key")?.starts_with(&root) {
                return Err("keep the signing key outside the package".to_string());
            }
            let key = read_private_evidence_signing_key(&signing_key)?;
            let artifacts = list_package_files(&root)?;
            if !artifacts.iter().any(|artifact| artifact.path == entry) {
                return Err(format!("--entry `{entry}` is not a file of the package"));
            }
            let publisher_key = key.verification_key();
            let mut manifest = ExtensionManifest {
                scope,
                name,
                version,
                publisher_id: publisher_id(&publisher_key).map_err(|error| error.to_string())?,
                publisher_key,
                entry,
                capabilities: capabilities
                    .iter()
                    .map(|capability| CapabilityDeclaration {
                        name: capability.to_string(),
                        justification: String::new(),
                        optional: false,
                    })
                    .collect(),
                artifacts,
                // Files are signed as they are; nothing builds them.
                build: BuildDescriptor {
                    toolchain_hash: ContentHash::compute(b""),
                    toolchain_version: "none".to_string(),
                    source_hash: ContentHash::compute(b""),
                    build_flags: Vec::new(),
                    dependency_hashes: BTreeMap::new(),
                    reproducible: false,
                },
                artifacts_root_hash: ContentHash::compute(b""),
                description: String::new(),
                license: None,
                dependencies: BTreeMap::new(),
            };
            manifest.artifacts_root_hash = manifest.compute_artifacts_root();
            manifest.build.source_hash = manifest.artifacts_root_hash;
            let signed = SignedExtension::sign(manifest, &key)
                .map_err(|error| format!("package sign: {error}"))?;
            let manifest = &signed.manifest;
            let package_id =
                SignedPackage::derive_package_id(manifest).map_err(|error| error.to_string())?;
            let out = root.join(SIGNED_FILE);
            write_new_file(&out, false, &encode_json_value(&signed, "signed package")?)?;
            print_json(&serde_json::json!({
                "package_path": out,
                "package_id": package_id.to_string(),
                "name": format!("@{}/{}", manifest.scope, manifest.name),
                "version": manifest.version.to_string(),
                "publisher_key": manifest.publisher_key.to_hex(),
                "capabilities": capabilities,
                "files": manifest.artifacts.iter().map(|file| (
                    file.path.clone(),
                    file.content_hash.to_hex(),
                )).collect::<BTreeMap<_, _>>(),
            }))?;
        }
        PackageCommand::Revoke {
            add_to,
            publishers,
            packages,
            files,
            signing_key,
            out,
        } => {
            let key = read_private_evidence_signing_key(&signing_key)?;
            let mut list = match add_to {
                None => RevocationList::first(),
                Some(path) => {
                    let mut list: RevocationList = load_json_file(&path)?;
                    list.verify(&key.verification_key())
                        .map_err(|error| format!("--add-to `{}`: {error}", path.display()))?;
                    list.sequence = list
                        .sequence
                        .checked_add(1)
                        .ok_or("the revocation list has no sequence numbers left")?;
                    list
                }
            };
            list.publishers.extend(publishers);
            list.packages.extend(packages);
            for file in files {
                let hash = match parse_hex_digest(&file) {
                    Some(hash) => hash,
                    None => {
                        let bytes = fs::read(&file)
                            .map_err(|error| format!("cannot read --file `{file}`: {error}"))?;
                        ContentHash::compute(&bytes).to_hex()
                    }
                };
                list.files.insert(hash);
            }
            let list = list
                .sign(&key)
                .map_err(|error| format!("package revoke: {error}"))?;
            write_new_file(&out, false, &encode_json_value(&list, "revocation list")?)?;
            print_json(&serde_json::json!({
                "revocations_path": out,
                "sequence": list.sequence,
                "authority_key": key.verification_key().to_hex(),
                "publishers": list.publishers.len(),
                "packages": list.packages.len(),
                "files": list.files.len(),
            }))?;
        }
    }
    Ok(0)
}

/// Every file below `root` except the signed manifest itself.
fn list_package_files(root: &Path) -> Result<Vec<ArtifactEntry>, String> {
    let failed =
        |path: &Path, error: io::Error| format!("cannot read `{}`: {error}", path.display());
    let mut files = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).map_err(|error| failed(&directory, error))? {
            let entry = entry.map_err(|error| failed(&directory, error))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| failed(&path, error))?;
            if kind.is_dir() {
                directories.push(path);
                continue;
            }
            if !kind.is_file() {
                return Err(format!(
                    "`{}` is a link or a special file; a package holds only plain files",
                    path.display()
                ));
            }
            let relative = path
                .strip_prefix(root)
                .expect("the walk stays below its root");
            if relative == Path::new(SIGNED_FILE) {
                continue;
            }
            let relative = relative
                .iter()
                .map(|part| part.to_str())
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| format!("`{}` is not valid UTF-8", path.display()))?
                .join("/");
            let bytes = fs::read(&path).map_err(|error| failed(&path, error))?;
            files.push(ArtifactEntry {
                path: relative,
                content_hash: ContentHash::compute(&bytes),
                size_bytes: bytes.len() as u64,
                mime_type: None,
            });
        }
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(files)
}

pub(super) fn execute_quarantine(args: QuarantineArgs) -> Result<i32, String> {
    require_persistence("a quarantine must outlive this command")?;
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let content_hash = ContentHash::compute(source.as_bytes());
    let state_db = args
        .state_db
        .clone()
        .or_else(default_state_db)
        .ok_or("quarantine needs --state-db, FRANKENENGINE_STATE_DB or HOME")?;
    let (mut orchestrator, _) = new_cli_orchestrator(
        OrchestratorConfig {
            trace_id_prefix: "frankenctl-quarantine".to_string(),
            ..OrchestratorConfig::default()
        },
        RuntimeConfig::default(),
        None,
        "frankenctl.quarantine",
        &content_hash,
        AmbientAuthorityGrant::DenyAll,
    )?;
    install_admission(&mut orchestrator, args.state_db.as_deref(), None, false)?;
    let package = ExtensionPackage {
        extension_id: args.extension_id,
        source,
        source_file: Some(args.input.display().to_string()),
        module_root: None,
        capabilities: Vec::new(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        metadata: BTreeMap::new(),
    };
    let (receipt, evidence) = orchestrator
        .quarantine_by_operator(&package)
        .map_err(|error| format!("not quarantined: {error}"))?;
    print_json(&serde_json::json!({
        "extension_id": package.extension_id,
        "content_hash": content_hash.to_hex(),
        "state_db": state_db,
        "receipt": receipt,
        "evidence_chain_artifact": evidence,
    }))?;
    Ok(0)
}

pub(super) fn package_usage() -> String {
    [
        "package usage:",
        "  frankenctl package keygen --out <private.seed>",
        "  frankenctl package trust --publisher <name> --publisher-key <hex> --scope <scope>...",
        "      [--valid-for-days <n>] (--revocation-authority <hex> | --add-to <trust.json>)",
        "      --out <trust.json>",
        "  frankenctl package sign --root <dir> --entry <main.js> --name @scope/name",
        "      --version <x.y.z> [--capability <tag>]... --signing-key <publisher.seed>",
        "  frankenctl package revoke [--add-to <list.json>] [--publisher-key <hex>]...",
        "      [--package-id <hex>]... [--file <path or content hash>]...",
        "      --signing-key <authority.seed> --out <new list.json>",
        "",
        "  A publisher signs a directory once: every file in it, the file that runs, and",
        "  the capabilities it needs. `sign` writes <root>/signed-extension.json.",
        "",
        "  An operator keeps two files. The trust file says which publishers may sign for",
        "  which scopes, and which key signs revocations. `trust` prints its digest, which",
        "  every run must be given. The revocation list names withdrawn publishers,",
        "  packages and file contents. The first list may be empty. A machine that has",
        "  used a list refuses every older one.",
        "",
        "  To run a signed package:",
        "    frankenctl run --input <root>/<main.js> --package <root>/signed-extension.json",
        "        --package-trust <trust.json> --expected-package-trust-digest <hex>",
        "        --package-revocations <list.json>",
        "",
        "  Existing files are never overwritten.",
    ]
    .join("\n")
}

pub(super) fn quarantine_usage() -> String {
    [
        "quarantine usage:",
        "  frankenctl quarantine --input <source.js> --extension-id <id> [--state-db <state.db>]",
        "",
        "  Later runs refuse this extension id with any program, and this program under",
        "  any extension id. A changed program under another id is not recognized.",
        "",
        "  The record is kept in --state-db, else $FRANKENENGINE_STATE_DB, else",
        "  $XDG_STATE_HOME/frankenengine/state.db, else",
        "  ~/.local/state/frankenengine/state.db. `run` and `agent-sandbox` look in the",
        "  same place. There is no command to lift a quarantine.",
    ]
    .join("\n")
}
