//! Runtime-portable workspace asset discovery and sibling-binary build-fingerprint verification.
//!
//! Eliminates compile-time `CARGO_MANIFEST_DIR` path coupling so binaries built via
//! remote compilation (`rch`), installed via `/dsr`, or relocated to arbitrary directories
//! resolve repository assets deterministically and fail closed when no workspace is available.
//!
//! Also provides build-fingerprint verification for sibling operator binaries delegated from
//! `frankenctl`, preventing silent version skew against stale binaries in `target/release/`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Environment variable overriding runtime workspace root discovery.
pub const WORKSPACE_ROOT_ENV_VAR: &str = "FRANKEN_ENGINE_WORKSPACE_ROOT";

/// Environment variable permitting explicit sibling-binary build-fingerprint skew override.
pub const ALLOW_SIBLING_SKEW_ENV_VAR: &str = "FRANKENCTL_ALLOW_SIBLING_SKEW";

/// Schema version for `--build-fingerprint` JSON payloads.
pub const BUILD_FINGERPRINT_SCHEMA_VERSION: &str = "franken-engine.build-fingerprint.v1";

/// Deterministic build fingerprint shared across all binaries built from the same
/// `frankenengine-engine` crate snapshot.
pub const BUILD_FINGERPRINT: &str = env!("FRANKENENGINE_BUILD_FINGERPRINT");

/// Sibling CLI ABI schema version shared across `frankenctl` and its delegated binaries.
pub const SIBLING_CLI_ABI_VERSION: &str = env!("FRANKENENGINE_SIBLING_CLI_ABI_VERSION");

/// Maximum upward directory traversal depth when walking ancestors from `current_dir()`.
pub const MAX_ANCESTOR_WALK_DEPTH: usize = 32;

const ENGINE_CRATE_REL_DIR: &str = "crates/franken-engine";
const ENGINE_CARGO_TOML_REL: &str = "crates/franken-engine/Cargo.toml";
const SIBLING_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How a workspace or packaged asset root was located at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRootSource {
    /// Explicitly supplied via `--workspace-root <PATH>`.
    CliFlag,
    /// Supplied via `FRANKEN_ENGINE_WORKSPACE_ROOT`.
    EnvVar,
    /// Packaged asset directory adjacent to the running executable
    /// (`<exe_dir>/../share/franken_engine` or `<exe_dir>/share/franken_engine`).
    PackagedShare,
    /// Located by walking upward from `std::env::current_dir()`.
    CwdAncestorWalk,
}

impl WorkspaceRootSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CliFlag => "cli_flag",
            Self::EnvVar => "env_var",
            Self::PackagedShare => "packaged_share",
            Self::CwdAncestorWalk => "cwd_ancestor_walk",
        }
    }
}

/// Verified runtime workspace root and engine crate directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceRootResolution {
    /// Canonicalized repository workspace root (or packaged share root).
    pub root: PathBuf,
    /// Canonicalized `crates/franken-engine` directory (or packaged share root when flat).
    pub crate_dir: PathBuf,
    /// Precedence source that produced this resolution.
    pub source: WorkspaceRootSource,
}

impl WorkspaceRootResolution {
    /// Structured JSONL diagnostic payload (`event="workspace_root_resolved"`).
    #[must_use]
    pub fn diagnostic_event(&self) -> serde_json::Value {
        serde_json::json!({
            "event": "workspace_root_resolved",
            "source": self.source.as_str(),
            "root_path": self.root.display().to_string(),
            "crate_dir": self.crate_dir.display().to_string(),
        })
    }
}

/// Fail-closed error returned when no valid FrankenEngine workspace root can be located.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceLocationError {
    ExplicitRootInvalid {
        path: PathBuf,
        reason: String,
    },
    EnvRootInvalid {
        path: PathBuf,
        reason: String,
    },
    NotFound {
        searched_locations: Vec<String>,
        remediation: String,
    },
}

impl fmt::Display for WorkspaceLocationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExplicitRootInvalid { path, reason } => write!(
                f,
                "invalid --workspace-root `{}`: {reason}. Pass a valid franken_engine checkout root containing `Cargo.toml` ([workspace]) and `{ENGINE_CARGO_TOML_REL}`.",
                path.display()
            ),
            Self::EnvRootInvalid { path, reason } => write!(
                f,
                "invalid {WORKSPACE_ROOT_ENV_VAR}=`{}`: {reason}. Point {WORKSPACE_ROOT_ENV_VAR} at a valid franken_engine checkout root or unset it.",
                path.display()
            ),
            Self::NotFound {
                searched_locations,
                remediation,
            } => write!(
                f,
                "unable to locate franken_engine workspace root (searched: [{}]). {remediation}",
                searched_locations.join(", ")
            ),
        }
    }
}

impl std::error::Error for WorkspaceLocationError {}

/// JSON payload emitted by `--build-fingerprint` across `frankenctl` and sibling binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildFingerprintPayload {
    pub schema_version: String,
    pub binary: String,
    pub version: String,
    pub build_fingerprint: String,
    pub abi_version: String,
}

/// Fail-closed error returned when a delegated sibling binary does not match the parent
/// binary's build fingerprint or CLI ABI version (or predates `--build-fingerprint`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiblingBinarySkewError {
    pub parent_binary: String,
    pub sibling_binary: String,
    pub sibling_path: PathBuf,
    pub parent_fingerprint: String,
    pub sibling_fingerprint: Option<String>,
    pub expected_abi_version: String,
    pub sibling_abi_version: Option<String>,
    pub reason: String,
    pub remediation: String,
}

impl SiblingBinarySkewError {
    /// Structured JSONL diagnostic payload (`event="sibling_binary_skew_rejected"`).
    #[must_use]
    pub fn diagnostic_event(&self) -> serde_json::Value {
        serde_json::json!({
            "event": "sibling_binary_skew_rejected",
            "parent_binary": self.parent_binary,
            "sibling": self.sibling_binary,
            "sibling_path": self.sibling_path.display().to_string(),
            "expected_fp": self.parent_fingerprint,
            "actual_fp": self.sibling_fingerprint,
            "expected_abi": self.expected_abi_version,
            "actual_abi": self.sibling_abi_version,
            "reason": self.reason,
            "remediation": self.remediation,
        })
    }
}

impl fmt::Display for SiblingBinarySkewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let actual_fp = self
            .sibling_fingerprint
            .as_deref()
            .unwrap_or("<unavailable>");
        write!(
            f,
            "SiblingBinarySkewError: `{}` refused to invoke skewed sibling `{}` ({}): {} (parent_fp={}, sibling_fp={}). Rebuild all workspace binaries together with `{}` (or pass `--allow-sibling-skew` / `{ALLOW_SIBLING_SKEW_ENV_VAR}=1` to override with warning).",
            self.parent_binary,
            self.sibling_binary,
            self.sibling_path.display(),
            self.reason,
            self.parent_fingerprint,
            actual_fp,
            self.remediation,
        )
    }
}

impl std::error::Error for SiblingBinarySkewError {}

/// Outcome of verifying a sibling operator binary's build fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingVerificationOutcome {
    pub verified: bool,
    pub skew_overridden: bool,
    pub payload: Option<BuildFingerprintPayload>,
    pub diagnostic_event: serde_json::Value,
}

/// Resolve the FrankenEngine workspace root using the canonical runtime precedence:
/// 1. Explicit CLI flag (`--workspace-root`)
/// 2. `FRANKEN_ENGINE_WORKSPACE_ROOT` environment variable
/// 3. Packaged share directory relative to `std::env::current_exe()`
///    (`<exe_dir>/../share/franken_engine` or `<exe_dir>/share/franken_engine`)
/// 4. Upward ancestor walk from `std::env::current_dir()` (max depth 32)
/// 5. Fail closed with `WorkspaceLocationError::NotFound`.
pub fn resolve_workspace_root(
    explicit_root: Option<&Path>,
) -> Result<WorkspaceRootResolution, WorkspaceLocationError> {
    let env_root = std::env::var_os(WORKSPACE_ROOT_ENV_VAR)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    let current_exe = std::env::current_exe().ok();
    let current_dir = std::env::current_dir().ok();
    resolve_workspace_root_with_context(
        explicit_root,
        env_root.as_deref(),
        current_exe.as_deref(),
        current_dir.as_deref(),
    )
}

/// Deterministic, side-effect-free core resolver accepting explicit environment inputs.
pub fn resolve_workspace_root_with_context(
    explicit_root: Option<&Path>,
    env_root: Option<&Path>,
    current_exe: Option<&Path>,
    current_dir: Option<&Path>,
) -> Result<WorkspaceRootResolution, WorkspaceLocationError> {
    if let Some(path) = explicit_root {
        return validate_explicit_or_env_root(path, WorkspaceRootSource::CliFlag);
    }

    if let Some(path) = env_root
        && !path.as_os_str().is_empty()
    {
        return validate_explicit_or_env_root(path, WorkspaceRootSource::EnvVar);
    }

    let mut searched = Vec::new();

    if let Some(exe_path) = current_exe
        && let Some(exe_dir) = exe_path.parent()
    {
        let share_candidates = [
            exe_dir.join("../share/franken_engine"),
            exe_dir.join("share/franken_engine"),
        ];
        for candidate in share_candidates {
            searched.push(format!("packaged_share:{}", candidate.display()));
            if let Some(resolution) = probe_packaged_share(&candidate) {
                return Ok(resolution);
            }
        }
    }

    if let Some(cwd) = current_dir {
        searched.push(format!("cwd_ancestors:{}", cwd.display()));
        if let Some(resolution) = walk_cwd_ancestors(cwd) {
            return Ok(resolution);
        }
    }

    Err(WorkspaceLocationError::NotFound {
        searched_locations: searched,
        remediation: format!(
            "Run from inside a franken_engine checkout, pass `--workspace-root <PATH>`, or set `{WORKSPACE_ROOT_ENV_VAR}=<PATH>`."
        ),
    })
}

/// Resolve an engine-relative asset path (e.g. `tests/test262_conformance_pins.toml` or `src`)
/// without relying on compile-time `CARGO_MANIFEST_DIR`.
pub fn resolve_engine_asset(
    explicit_root: Option<&Path>,
    relative_path: impl AsRef<Path>,
) -> Result<PathBuf, WorkspaceLocationError> {
    let resolution = resolve_workspace_root(explicit_root)?;
    Ok(resolve_asset_in_resolution(
        &resolution,
        relative_path.as_ref(),
    ))
}

/// Resolve an engine-relative asset path inside an already-resolved workspace.
#[must_use]
pub fn resolve_asset_in_resolution(
    resolution: &WorkspaceRootResolution,
    relative_path: &Path,
) -> PathBuf {
    let crate_candidate = resolution.crate_dir.join(relative_path);
    if crate_candidate.exists() {
        return crate_candidate;
    }
    let root_candidate = resolution.root.join(relative_path);
    if root_candidate.exists() {
        return root_candidate;
    }
    crate_candidate
}

/// Best-effort workspace root lookup for legacy infallible library helpers.
///
/// Uses runtime discovery (`FRANKEN_ENGINE_WORKSPACE_ROOT`, packaged share, cwd ancestor walk)
/// and falls back to `current_dir()` (or `.`), NEVER to compile-time manifest directories.
#[must_use]
pub fn discover_workspace_root_or_cwd() -> PathBuf {
    resolve_workspace_root(None)
        .map(|resolution| resolution.root)
        .unwrap_or_else(|_| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// Best-effort engine crate directory lookup for legacy infallible library helpers.
///
/// Uses runtime discovery and falls back to `<cwd>/crates/franken-engine` (or `.`), NEVER to
/// compile-time manifest directories.
#[must_use]
pub fn discover_engine_crate_dir_or_cwd() -> PathBuf {
    resolve_workspace_root(None)
        .map(|resolution| resolution.crate_dir)
        .unwrap_or_else(|_| {
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let nested = cwd.join(ENGINE_CRATE_REL_DIR);
            if nested.is_dir() { nested } else { cwd }
        })
}

/// What this binary was built from, for operators comparing two installs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildIdentity {
    pub version: String,
    /// Source commit, ending in `-dirty` when the checkout had changes. `None`
    /// when the build did not set `FRANKENENGINE_GIT_SHA`.
    pub revision: Option<String>,
    /// Enabled Cargo features, sorted.
    pub features: Vec<String>,
    pub build_fingerprint: String,
}

#[must_use]
pub fn build_identity() -> BuildIdentity {
    BuildIdentity {
        version: env!("CARGO_PKG_VERSION").to_string(),
        revision: Some(env!("FRANKENENGINE_BUILD_REVISION").to_string())
            .filter(|revision| !revision.is_empty()),
        features: env!("FRANKENENGINE_BUILD_FEATURES")
            .split(',')
            .filter(|feature| !feature.is_empty())
            .map(str::to_string)
            .collect(),
        build_fingerprint: BUILD_FINGERPRINT.to_string(),
    }
}

/// Build the canonical `--build-fingerprint` payload for `binary_name`.
#[must_use]
pub fn current_build_fingerprint(binary_name: &str) -> BuildFingerprintPayload {
    BuildFingerprintPayload {
        schema_version: BUILD_FINGERPRINT_SCHEMA_VERSION.to_string(),
        binary: binary_name.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        build_fingerprint: BUILD_FINGERPRINT.to_string(),
        abi_version: SIBLING_CLI_ABI_VERSION.to_string(),
    }
}

/// Render the canonical `--build-fingerprint` JSON line for `binary_name`.
#[must_use]
pub fn render_build_fingerprint_json(binary_name: &str) -> String {
    let payload = current_build_fingerprint(binary_name);
    serde_json::to_string(&payload).unwrap_or_else(|_| {
        format!(
            "{{\"schema_version\":\"{BUILD_FINGERPRINT_SCHEMA_VERSION}\",\"binary\":\"{binary_name}\",\"version\":\"{}\",\"build_fingerprint\":\"{BUILD_FINGERPRINT}\",\"abi_version\":\"{SIBLING_CLI_ABI_VERSION}\"}}",
            env!("CARGO_PKG_VERSION")
        )
    })
}

/// Check whether `args` (excluding `argv[0]`) is a `--build-fingerprint` probe.
/// If so, returns `Some(json)` for immediate printing and exit 0.
#[must_use]
pub fn maybe_handle_build_fingerprint_flag(binary_name: &str, args: &[String]) -> Option<String> {
    if args.len() == 1 && args[0] == "--build-fingerprint" {
        Some(render_build_fingerprint_json(binary_name))
    } else {
        None
    }
}

/// Check whether the process environment requests `--allow-sibling-skew` override.
#[must_use]
pub fn env_allows_sibling_skew() -> bool {
    std::env::var(ALLOW_SIBLING_SKEW_ENV_VAR)
        .map(|val| matches!(val.trim(), "1" | "true" | "TRUE" | "yes" | "YES"))
        .unwrap_or(false)
}

/// Verify that `sibling_path` reports the expected operator, schema, build fingerprint
/// and ABI via `<sibling> --build-fingerprint`. Different operators can share a build.
///
/// Reuse verified matches only while the same executable remains at the canonical path
/// and all four fields still match. Skew or missing support fails closed unless
/// `allow_skew` is `true`, in which case a structured warning event is returned.
pub fn verify_sibling_binary_fingerprint(
    parent_binary: &str,
    sibling_binary: &str,
    sibling_path: &Path,
    expected_fingerprint: &str,
    expected_abi_version: &str,
    allow_skew: bool,
) -> Result<SiblingVerificationOutcome, Box<SiblingBinarySkewError>> {
    let mismatch = |payload: &BuildFingerprintPayload| {
        if payload.schema_version != BUILD_FINGERPRINT_SCHEMA_VERSION {
            Some(format!(
                "fingerprint schema mismatch (expected `{BUILD_FINGERPRINT_SCHEMA_VERSION}`, got `{}`)",
                payload.schema_version
            ))
        } else if payload.binary != sibling_binary {
            Some(format!(
                "operator mismatch (expected `{sibling_binary}`, got `{}`)",
                payload.binary
            ))
        } else if payload.abi_version != expected_abi_version {
            Some(format!(
                "ABI version mismatch (expected `{expected_abi_version}`, got `{}`)",
                payload.abi_version
            ))
        } else if payload.build_fingerprint != expected_fingerprint {
            Some(
                "build fingerprint mismatch (stale or differently built sibling binary)"
                    .to_string(),
            )
        } else {
            None
        }
    };
    let identity = sibling_identity(sibling_path);
    if let Some((path, stamp)) = &identity
        && let Some(cached) = verified_sibling_cache().lock().ok().and_then(|cache| {
            let entry = cache.get(path)?;
            (entry.stamp == *stamp && mismatch(&entry.payload).is_none())
                .then(|| entry.payload.clone())
        })
    {
        return Ok(SiblingVerificationOutcome {
            verified: true,
            skew_overridden: false,
            diagnostic_event: serde_json::json!({
                "event": "sibling_binary_verified",
                "cached": true,
                "parent_binary": parent_binary,
                "sibling": sibling_binary,
                "sibling_path": sibling_path.display().to_string(),
                "expected_fp": expected_fingerprint,
                "actual_fp": cached.build_fingerprint,
                "abi_version": cached.abi_version,
            }),
            payload: Some(cached),
        });
    }

    let probe = run_sibling_fingerprint_probe(sibling_path, SIBLING_PROBE_TIMEOUT);
    let rejected = probe.as_ref().ok().and_then(mismatch);
    match (probe, rejected) {
        (Ok(payload), None) => {
            if identity.is_some()
                && identity == sibling_identity(sibling_path)
                && let Some((path, stamp)) = identity
                && let Ok(mut guard) = verified_sibling_cache().lock()
            {
                guard.insert(
                    path,
                    VerifiedSibling {
                        stamp,
                        payload: payload.clone(),
                    },
                );
            }
            Ok(SiblingVerificationOutcome {
                verified: true,
                skew_overridden: false,
                diagnostic_event: serde_json::json!({
                    "event": "sibling_binary_verified",
                    "cached": false,
                    "parent_binary": parent_binary,
                    "sibling": sibling_binary,
                    "sibling_path": sibling_path.display().to_string(),
                    "expected_fp": expected_fingerprint,
                    "actual_fp": payload.build_fingerprint,
                    "abi_version": payload.abi_version,
                }),
                payload: Some(payload),
            })
        }
        (Ok(payload), Some(reason)) => {
            let skew_err = SiblingBinarySkewError {
                parent_binary: parent_binary.to_string(),
                sibling_binary: sibling_binary.to_string(),
                sibling_path: sibling_path.to_path_buf(),
                parent_fingerprint: expected_fingerprint.to_string(),
                sibling_fingerprint: Some(payload.build_fingerprint.clone()),
                expected_abi_version: expected_abi_version.to_string(),
                sibling_abi_version: Some(payload.abi_version.clone()),
                reason,
                remediation: "cargo build --release --bins".to_string(),
            };
            if allow_skew {
                Ok(SiblingVerificationOutcome {
                    verified: false,
                    skew_overridden: true,
                    diagnostic_event: serde_json::json!({
                        "event": "sibling_binary_skew_overridden",
                        "parent_binary": parent_binary,
                        "sibling": sibling_binary,
                        "sibling_path": sibling_path.display().to_string(),
                        "expected_fp": expected_fingerprint,
                        "actual_fp": payload.build_fingerprint,
                        "expected_abi": expected_abi_version,
                        "actual_abi": payload.abi_version,
                        "reason": skew_err.reason,
                    }),
                    payload: Some(payload),
                })
            } else {
                Err(Box::new(skew_err))
            }
        }
        (Err(probe_reason), _) => {
            let skew_err = SiblingBinarySkewError {
                parent_binary: parent_binary.to_string(),
                sibling_binary: sibling_binary.to_string(),
                sibling_path: sibling_path.to_path_buf(),
                parent_fingerprint: expected_fingerprint.to_string(),
                sibling_fingerprint: None,
                expected_abi_version: expected_abi_version.to_string(),
                sibling_abi_version: None,
                reason: probe_reason,
                remediation: "cargo build --release --bins".to_string(),
            };
            if allow_skew {
                Ok(SiblingVerificationOutcome {
                    verified: false,
                    skew_overridden: true,
                    diagnostic_event: serde_json::json!({
                        "event": "sibling_binary_skew_overridden",
                        "parent_binary": parent_binary,
                        "sibling": sibling_binary,
                        "sibling_path": sibling_path.display().to_string(),
                        "expected_fp": expected_fingerprint,
                        "actual_fp": serde_json::Value::Null,
                        "expected_abi": expected_abi_version,
                        "actual_abi": serde_json::Value::Null,
                        "reason": skew_err.reason,
                    }),
                    payload: None,
                })
            } else {
                Err(Box::new(skew_err))
            }
        }
    }
}

#[derive(PartialEq, Eq)]
struct SiblingStamp {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

// A release can be replaced in place or by publishing another inode under the same name.
// On platforms without an identity and change stamp, re-run the probe.
#[cfg(unix)]
fn sibling_identity(path: &Path) -> Option<(PathBuf, SiblingStamp)> {
    use std::os::unix::fs::MetadataExt;
    let path = fs::canonicalize(path).ok()?;
    let meta = fs::metadata(&path).ok()?;
    meta.is_file().then(|| {
        (
            path,
            SiblingStamp {
                device: meta.dev(),
                inode: meta.ino(),
                size: meta.size(),
                changed: (meta.ctime(), meta.ctime_nsec()),
            },
        )
    })
}

#[cfg(not(unix))]
fn sibling_identity(_: &Path) -> Option<(PathBuf, SiblingStamp)> {
    None
}

struct VerifiedSibling {
    stamp: SiblingStamp,
    payload: BuildFingerprintPayload,
}

type SiblingCache = Mutex<BTreeMap<PathBuf, VerifiedSibling>>;

fn verified_sibling_cache() -> &'static SiblingCache {
    static CACHE: OnceLock<SiblingCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn run_sibling_fingerprint_probe(
    sibling_path: &Path,
    timeout: Duration,
) -> Result<BuildFingerprintPayload, String> {
    let mut child = Command::new(sibling_path)
        .arg("--build-fingerprint")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn `--build-fingerprint` probe: {err}"))?;

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "sibling `--build-fingerprint` probe timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "failed while waiting on `--build-fingerprint` probe: {err}"
                ));
            }
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to collect `--build-fingerprint` probe output: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let snippet = stderr.lines().next().unwrap_or("").trim();
        return Err(format!(
            "sibling rejected `--build-fingerprint` (exit {:?}; pre-guard stale binary or incompatible CLI){}",
            output.status.code(),
            if snippet.is_empty() {
                String::new()
            } else {
                format!(": {snippet}")
            }
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("sibling returned empty `--build-fingerprint` output".to_string());
    }
    serde_json::from_str::<BuildFingerprintPayload>(trimmed)
        .map_err(|err| format!("sibling returned invalid `--build-fingerprint` JSON: {err}"))
}

fn validate_explicit_or_env_root(
    path: &Path,
    source: WorkspaceRootSource,
) -> Result<WorkspaceRootResolution, WorkspaceLocationError> {
    if !path.is_dir() {
        let reason = "path does not exist or is not a directory".to_string();
        return Err(match source {
            WorkspaceRootSource::CliFlag => WorkspaceLocationError::ExplicitRootInvalid {
                path: path.to_path_buf(),
                reason,
            },
            _ => WorkspaceLocationError::EnvRootInvalid {
                path: path.to_path_buf(),
                reason,
            },
        });
    }

    if let Some((root, crate_dir)) = validate_workspace_root_dir(path) {
        return Ok(WorkspaceRootResolution {
            root,
            crate_dir,
            source,
        });
    }

    if let Some((root, crate_dir)) = validate_packaged_share_dir(path) {
        return Ok(WorkspaceRootResolution {
            root,
            crate_dir,
            source,
        });
    }

    let reason = format!(
        "directory lacks workspace `Cargo.toml` with `[workspace]` and `{ENGINE_CARGO_TOML_REL}` (or packaged share layout)"
    );
    Err(match source {
        WorkspaceRootSource::CliFlag => WorkspaceLocationError::ExplicitRootInvalid {
            path: path.to_path_buf(),
            reason,
        },
        _ => WorkspaceLocationError::EnvRootInvalid {
            path: path.to_path_buf(),
            reason,
        },
    })
}

fn probe_packaged_share(candidate: &Path) -> Option<WorkspaceRootResolution> {
    if !candidate.is_dir() {
        return None;
    }
    if let Some((root, crate_dir)) = validate_workspace_root_dir(candidate) {
        return Some(WorkspaceRootResolution {
            root,
            crate_dir,
            source: WorkspaceRootSource::PackagedShare,
        });
    }
    validate_packaged_share_dir(candidate).map(|(root, crate_dir)| WorkspaceRootResolution {
        root,
        crate_dir,
        source: WorkspaceRootSource::PackagedShare,
    })
}

fn walk_cwd_ancestors(start: &Path) -> Option<WorkspaceRootResolution> {
    let canonical_start = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let mut current: Option<&Path> = Some(canonical_start.as_path());
    for _depth in 0..=MAX_ANCESTOR_WALK_DEPTH {
        let dir = current?;
        if let Some((root, crate_dir)) = validate_workspace_root_dir(dir) {
            return Some(WorkspaceRootResolution {
                root,
                crate_dir,
                source: WorkspaceRootSource::CwdAncestorWalk,
            });
        }
        current = dir.parent();
    }
    None
}

fn validate_workspace_root_dir(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let root_cargo = dir.join("Cargo.toml");
    let engine_cargo = dir.join(ENGINE_CARGO_TOML_REL);
    if !root_cargo.is_file() || !engine_cargo.is_file() {
        return None;
    }
    let cargo_contents = fs::read_to_string(&root_cargo).ok()?;
    if !cargo_contents.contains("[workspace]") {
        return None;
    }
    let canonical_root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let crate_dir = canonical_root.join(ENGINE_CRATE_REL_DIR);
    Some((canonical_root, crate_dir))
}

fn validate_packaged_share_dir(dir: &Path) -> Option<(PathBuf, PathBuf)> {
    if !dir.is_dir() {
        return None;
    }
    let has_engine_crate = dir.join(ENGINE_CRATE_REL_DIR).is_dir();
    let has_packaged_tests = dir.join("tests").is_dir();
    let has_manifest_marker = dir.join("franken_engine_share_manifest.json").is_file();
    if !has_engine_crate && !has_packaged_tests && !has_manifest_marker {
        return None;
    }
    let canonical_root = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let crate_dir = if has_engine_crate {
        canonical_root.join(ENGINE_CRATE_REL_DIR)
    } else {
        canonical_root.clone()
    };
    Some((canonical_root, crate_dir))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn create_fake_workspace(root: &Path) {
        fs::create_dir_all(root.join("crates/franken-engine/tests")).expect("mkdir workspace");
        fs::write(
            root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/franken-engine\"]\n",
        )
        .expect("write root Cargo.toml");
        fs::write(
            root.join("crates/franken-engine/Cargo.toml"),
            "[package]\nname = \"frankenengine-engine\"\nversion = \"0.3.0\"\n",
        )
        .expect("write engine Cargo.toml");
        fs::write(
            root.join("crates/franken-engine/tests/test262_conformance_pins.toml"),
            "pin = \"test\"\n",
        )
        .expect("write test asset");
    }

    #[test]
    fn resolution_precedence_cli_over_env_over_packaged_over_cwd() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let cli_ws = tmp.path().join("cli_ws");
        let env_ws = tmp.path().join("env_ws");
        let pkg_bin = tmp.path().join("pkg/bin/frankenctl");
        let pkg_share = tmp.path().join("pkg/share/franken_engine");
        let cwd_ws = tmp.path().join("cwd_ws");
        let cwd_nested = cwd_ws.join("crates/franken-engine/src");

        create_fake_workspace(&cli_ws);
        create_fake_workspace(&env_ws);
        create_fake_workspace(&cwd_ws);
        fs::create_dir_all(&cwd_nested).expect("mkdir nested");
        fs::create_dir_all(pkg_bin.parent().unwrap()).expect("mkdir pkg/bin");
        fs::create_dir_all(pkg_share.join("tests")).expect("mkdir pkg/share/tests");

        // 1. CLI flag wins over all.
        let r1 = resolve_workspace_root_with_context(
            Some(&cli_ws),
            Some(&env_ws),
            Some(&pkg_bin),
            Some(&cwd_nested),
        )
        .expect("cli wins");
        assert_eq!(r1.source, WorkspaceRootSource::CliFlag);
        assert_eq!(r1.root, fs::canonicalize(&cli_ws).unwrap());

        // 2. Env var wins over packaged share and cwd.
        let r2 = resolve_workspace_root_with_context(
            None,
            Some(&env_ws),
            Some(&pkg_bin),
            Some(&cwd_nested),
        )
        .expect("env wins");
        assert_eq!(r2.source, WorkspaceRootSource::EnvVar);
        assert_eq!(r2.root, fs::canonicalize(&env_ws).unwrap());

        // 3. Packaged share wins over cwd.
        let r3 = resolve_workspace_root_with_context(None, None, Some(&pkg_bin), Some(&cwd_nested))
            .expect("packaged share wins");
        assert_eq!(r3.source, WorkspaceRootSource::PackagedShare);
        assert_eq!(r3.root, fs::canonicalize(&pkg_share).unwrap());

        // 4. CWD ancestor walk locates workspace from deeply nested directory.
        let non_packaged_exe = tmp.path().join("isolated/frankenctl");
        fs::create_dir_all(non_packaged_exe.parent().unwrap()).expect("mkdir isolated");
        let r4 = resolve_workspace_root_with_context(
            None,
            None,
            Some(&non_packaged_exe),
            Some(&cwd_nested),
        )
        .expect("cwd walk succeeds");
        assert_eq!(r4.source, WorkspaceRootSource::CwdAncestorWalk);
        assert_eq!(r4.root, fs::canonicalize(&cwd_ws).unwrap());
        assert_eq!(
            resolve_asset_in_resolution(&r4, Path::new("tests/test262_conformance_pins.toml")),
            r4.crate_dir.join("tests/test262_conformance_pins.toml")
        );
    }

    #[test]
    fn fail_closed_outside_workspace_never_leaks_rch_or_manifest_paths() {
        // Use `/tmp` explicitly because remote build harnesses (e.g. rch) may set
        // `TMPDIR` inside the synced repository checkout.
        let tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
        let isolated_exe = tmp.path().join("bin/frankenctl");
        let isolated_cwd = tmp.path().join("empty_cwd");
        fs::create_dir_all(isolated_exe.parent().unwrap()).expect("mkdir bin");
        fs::create_dir_all(&isolated_cwd).expect("mkdir empty_cwd");

        let err = resolve_workspace_root_with_context(
            None,
            None,
            Some(&isolated_exe),
            Some(&isolated_cwd),
        )
        .expect_err("must fail closed outside workspace");
        let rendered = err.to_string();
        assert!(
            matches!(err, WorkspaceLocationError::NotFound { .. }),
            "expected NotFound, got {err:?}"
        );
        assert!(rendered.contains("--workspace-root"));
        assert!(rendered.contains(WORKSPACE_ROOT_ENV_VAR));
        assert!(!rendered.contains("/data/tmp/rch"));
        assert!(!rendered.contains("CARGO_MANIFEST_DIR"));
    }

    #[test]
    fn invalid_explicit_workspace_root_fails_closed_without_cwd_fallback() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let valid_cwd = tmp.path().join("valid_ws");
        let bogus_cli = tmp.path().join("bogus_ws");
        create_fake_workspace(&valid_cwd);
        fs::create_dir_all(&bogus_cli).expect("mkdir bogus");

        let err =
            resolve_workspace_root_with_context(Some(&bogus_cli), None, None, Some(&valid_cwd))
                .expect_err("explicit invalid root must fail closed");
        assert!(matches!(
            err,
            WorkspaceLocationError::ExplicitRootInvalid { .. }
        ));
    }

    #[test]
    fn build_fingerprint_payload_is_valid_sha256_and_handles_flag() {
        assert_eq!(BUILD_FINGERPRINT.len(), 64);
        assert!(BUILD_FINGERPRINT.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(SIBLING_CLI_ABI_VERSION, "v1");

        let args = vec!["--build-fingerprint".to_string()];
        let json = maybe_handle_build_fingerprint_flag("frankenctl", &args)
            .expect("flag should trigger payload");
        let parsed: BuildFingerprintPayload =
            serde_json::from_str(&json).expect("payload must parse");
        assert_eq!(parsed.binary, "frankenctl");
        assert_eq!(parsed.build_fingerprint, BUILD_FINGERPRINT);
        assert_eq!(parsed.abi_version, SIBLING_CLI_ABI_VERSION);

        assert!(
            maybe_handle_build_fingerprint_flag("frankenctl", &["version".to_string()]).is_none()
        );
    }

    #[test]
    fn sibling_verification_matches_rejects_skew_and_pre_guard_binaries() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let make_script = |name: &str, body: &str| -> PathBuf {
            let path = tmp.path().join(name);
            fs::write(&path, body).expect("write fake sibling");
            let mut perms = fs::metadata(&path).expect("meta").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).expect("chmod +x");
            path
        };

        let matching_json = render_build_fingerprint_json("good_sibling");
        let good_script = make_script(
            "good_sibling",
            &format!("#!/usr/bin/env sh\nprintf '%s\\n' '{matching_json}'\n"),
        );
        let ok = verify_sibling_binary_fingerprint(
            "frankenctl",
            "good_sibling",
            &good_script,
            BUILD_FINGERPRINT,
            SIBLING_CLI_ABI_VERSION,
            false,
        )
        .expect("matching fingerprint must pass");
        assert!(ok.verified);
        assert!(!ok.skew_overridden);

        let verify_again = || {
            verify_sibling_binary_fingerprint(
                "frankenctl",
                "good_sibling",
                &good_script,
                BUILD_FINGERPRINT,
                SIBLING_CLI_ABI_VERSION,
                false,
            )
        };
        assert_eq!(verify_again().unwrap().diagnostic_event["cached"], true);
        let wrong_operator = verify_sibling_binary_fingerprint(
            "frankenctl",
            "different_sibling",
            &good_script,
            BUILD_FINGERPRINT,
            SIBLING_CLI_ABI_VERSION,
            false,
        )
        .expect_err("a cached match for another operator must not be reused");
        assert!(wrong_operator.reason.contains("operator mismatch"));
        assert!(wrong_operator.reason.contains("good_sibling"));
        assert!(wrong_operator.reason.contains("different_sibling"));
        assert_eq!(verify_again().unwrap().diagnostic_event["cached"], true);

        let wrong_schema = matching_json.replace(BUILD_FINGERPRINT_SCHEMA_VERSION, "unknown");
        let other_script = make_script(
            "unexpected_schema",
            &format!("#!/usr/bin/env sh\nprintf '%s\\n' '{wrong_schema}'\n"),
        );
        let check_schema = |allow_skew| {
            verify_sibling_binary_fingerprint(
                "frankenctl",
                "good_sibling",
                &other_script,
                BUILD_FINGERPRINT,
                SIBLING_CLI_ABI_VERSION,
                allow_skew,
            )
        };
        let schema_err = check_schema(false).expect_err("reject an unknown fingerprint protocol");
        assert!(schema_err.reason.contains("schema mismatch"));
        let overridden = check_schema(true).expect("explicit override must report the mismatch");
        assert!(overridden.skew_overridden && !overridden.verified);
        assert_eq!(overridden.diagnostic_event["reason"], schema_err.reason);
        assert_eq!(check_schema(false).unwrap_err(), schema_err);

        fs::rename(&good_script, good_script.with_extension("prior")).expect("move first build");
        let missing = verify_again().expect_err("a removed sibling must be probed again");
        assert_eq!(missing.sibling_path, good_script);
        let stale_json = matching_json.replace(BUILD_FINGERPRINT, &"1".repeat(64));
        make_script(
            "good_sibling",
            &format!("#!/usr/bin/env sh\nprintf '%s\\n' '{stale_json}'\n"),
        );
        let replaced = verify_again().expect_err("path reuse cannot carry over a verification");
        assert_eq!(
            replaced.sibling_fingerprint.as_deref(),
            Some("1".repeat(64).as_str())
        );
        assert_eq!(
            replaced.diagnostic_event()["event"],
            "sibling_binary_skew_rejected"
        );

        let skewed_script = make_script(
            "skewed_sibling",
            "#!/usr/bin/env sh\nprintf '%s\\n' '{\"schema_version\":\"franken-engine.build-fingerprint.v1\",\"binary\":\"skewed_sibling\",\"version\":\"0.3.0\",\"build_fingerprint\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"abi_version\":\"v1\"}'\n",
        );
        let err = verify_sibling_binary_fingerprint(
            "frankenctl",
            "skewed_sibling",
            &skewed_script,
            BUILD_FINGERPRINT,
            SIBLING_CLI_ABI_VERSION,
            false,
        )
        .expect_err("mismatched fingerprint must fail closed");
        assert_eq!(err.remediation, "cargo build --release --bins");
        assert!(err.to_string().contains("SiblingBinarySkewError"));

        // Explicit override succeeds with warning event.
        let overridden = verify_sibling_binary_fingerprint(
            "frankenctl",
            "skewed_sibling",
            &skewed_script,
            BUILD_FINGERPRINT,
            SIBLING_CLI_ABI_VERSION,
            true,
        )
        .expect("allow_skew must permit execution");
        assert!(!overridden.verified);
        assert!(overridden.skew_overridden);
        assert_eq!(
            overridden.diagnostic_event["event"],
            "sibling_binary_skew_overridden"
        );

        // Pre-guard Dec 6 binary rejecting `--build-fingerprint` fails closed cleanly.
        let legacy_script = make_script(
            "legacy_sibling",
            "#!/usr/bin/env sh\necho 'unknown argument: --build-fingerprint' >&2\nexit 2\n",
        );
        let legacy_err = verify_sibling_binary_fingerprint(
            "frankenctl",
            "legacy_sibling",
            &legacy_script,
            BUILD_FINGERPRINT,
            SIBLING_CLI_ABI_VERSION,
            false,
        )
        .expect_err("legacy binary lacking --build-fingerprint must fail closed");
        assert!(legacy_err.sibling_fingerprint.is_none());
        assert!(legacy_err.reason.contains("rejected `--build-fingerprint`"));
    }
}
