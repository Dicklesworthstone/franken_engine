#![forbid(unsafe_code)]

mod build_fingerprint;

use sha2::{Digest, Sha256};
use std::path::Path;

// Each worker has the same embedded native programs. Compute their cache
// identity once for the build. Watch the directory as well as file contents
// so the set cannot go stale after a source is added or renamed.
fn native_facade_digest(directory: &Path) -> std::io::Result<[u8; 32]> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        if entry.path().extension() != Some(std::ffi::OsStr::new("js")) {
            continue;
        }
        if !entry.file_type()?.is_file() {
            return Err(std::io::Error::other("expected a regular native facade"));
        }
        names.push(
            entry
                .file_name()
                .into_string()
                .map_err(|_| std::io::Error::other("expected a UTF-8 native facade name"))?,
        );
    }
    if names.is_empty() {
        return Err(std::io::Error::other("missing native facade sources"));
    }
    names.sort_unstable();
    let mut digest = Sha256::new();
    digest.update(b"franken-engine.native-facade-sources.v1");
    for name in names {
        let bytes = std::fs::read(directory.join(&name))?;
        digest.update((name.len() as u64).to_le_bytes());
        digest.update(name.as_bytes());
        digest.update((bytes.len() as u64).to_le_bytes());
        digest.update(&bytes);
    }
    Ok(digest.finalize().into())
}

fn is_cargo_unit_hash(value: &str) -> bool {
    value.len() == 16 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn profile_directory_from_out_dir(out_dir: &std::path::Path) -> Option<String> {
    if out_dir.file_name()?.to_str()? != "out" {
        return None;
    }

    let unit_dir = out_dir.parent()?;
    let unit_name = unit_dir.file_name()?.to_str()?;
    let unit_parent = unit_dir.parent()?;
    let unit_parent_name = unit_parent.file_name()?.to_str()?;

    let profile_dir = if unit_parent_name == "frankenengine-engine"
        && is_cargo_unit_hash(unit_name)
        && unit_parent.parent()?.file_name()?.to_str()? == "build"
    {
        // New layout: `<profile>/build/<package>/<unit-hash>/out`.
        unit_parent.parent()?.parent()?
    } else if unit_parent_name == "build"
        && unit_name
            .strip_prefix("frankenengine-engine-")
            .is_some_and(is_cargo_unit_hash)
    {
        // Legacy layout: `<profile>/build/<package>-<unit-hash>/out`.
        unit_parent.parent()?
    } else {
        return None;
    };
    profile_dir
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn compute_build_fingerprint(
    native_facade_digest: &[u8; 32],
    abi_version: &str,
) -> std::io::Result<String> {
    let mut digest = Sha256::new();
    digest.update(b"franken-engine.build-fingerprint.v1");
    let pkg_version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string());
    digest.update((pkg_version.len() as u64).to_le_bytes());
    digest.update(pkg_version.as_bytes());
    digest.update((abi_version.len() as u64).to_le_bytes());
    digest.update(abi_version.as_bytes());
    digest.update(native_facade_digest);

    // The CLI and facades can stay byte-identical across runtime and
    // operator changes. Bind their actual sources even without a Git SHA.
    build_fingerprint::update(&mut digest, Path::new("../.."), |path| {
        println!("cargo:rerun-if-changed={}", path.display());
    })?;
    let mut features: Vec<_> = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| name.starts_with("CARGO_FEATURE_"))
        .collect();
    features.sort_unstable();
    for feature in features {
        digest.update((feature.len() as u64).to_le_bytes());
        digest.update(feature.as_bytes());
    }

    println!("cargo:rerun-if-env-changed=FRANKENENGINE_GIT_SHA");
    if let Ok(git_sha) = std::env::var("FRANKENENGINE_GIT_SHA") {
        let trimmed = git_sha.trim();
        if !trimmed.is_empty() {
            digest.update(b"git-sha");
            digest.update((trimmed.len() as u64).to_le_bytes());
            digest.update(trimmed.as_bytes());
        }
    }

    let final_bytes: [u8; 32] = digest.finalize().into();
    Ok(hex_encode_lower(&final_bytes))
}

/// Enabled features under their manifest spelling, which the upper-case
/// `CARGO_FEATURE_*` variables lose. `default` only names other features.
fn enabled_features(manifest: &str) -> Vec<String> {
    let variable = |name: &str| format!("CARGO_FEATURE_{}", name.to_uppercase().replace('-', "_"));
    let mut names: Vec<String> = manifest
        .lines()
        .skip_while(|line| line.trim() != "[features]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .filter(|line| !line.starts_with(['#', ' ', '\t']))
        .filter_map(|line| line.split_once('=').map(|(name, _)| name.trim()))
        .filter(|name| *name != "default" && std::env::var_os(variable(name)).is_some())
        .map(str::to_string)
        .collect();
    names.sort_unstable();
    let enabled = std::env::vars_os()
        .filter_map(|(name, _)| name.into_string().ok())
        .filter(|name| name.starts_with("CARGO_FEATURE_") && name != "CARGO_FEATURE_DEFAULT")
        .count();
    assert_eq!(
        names.len(),
        enabled,
        "enabled features missing from Cargo.toml: {names:?}"
    );
    names
}

/// The commit a release build passes in, with `-dirty` appended when its
/// checkout had changes. Empty when the builder recorded none.
fn source_revision() -> String {
    let revision = std::env::var("FRANKENENGINE_GIT_SHA").unwrap_or_default();
    let revision = revision.trim();
    let commit = revision.strip_suffix("-dirty").unwrap_or(revision);
    assert!(
        revision.is_empty()
            || (matches!(commit.len(), 40 | 64) && commit.bytes().all(|b| b.is_ascii_hexdigit())),
        "FRANKENENGINE_GIT_SHA must be a full commit id, optionally followed by -dirty"
    );
    revision.to_string()
}

fn main() {
    // Keep test fixtures outside the build inputs.
    println!("cargo:rerun-if-changed=build.rs");
    let facades = Path::new("src/lowering_pipeline");
    println!("cargo:rerun-if-changed={}", facades.display());
    let digest = native_facade_digest(facades).expect("hash embedded native facade sources");
    let out = std::env::var_os("OUT_DIR").expect("Cargo build output directory");
    std::fs::write(Path::new(&out).join("native-facades.sha256"), digest)
        .expect("write native facade cache identity");

    let sibling_abi_version = "v1";
    let build_fingerprint = compute_build_fingerprint(&digest, sibling_abi_version)
        .expect("compute deterministic sibling build fingerprint");

    let profile_class = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());
    let opt_level = std::env::var("OPT_LEVEL").unwrap_or_else(|_| "unknown".to_string());
    let debug_info = std::env::var("DEBUG").unwrap_or_else(|_| "unknown".to_string());
    let profile_directory = std::env::var_os("OUT_DIR")
        .and_then(|out_dir| profile_directory_from_out_dir(std::path::Path::new(&out_dir)))
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=FRANKENENGINE_CARGO_PROFILE_CLASS={profile_class}");
    println!("cargo:rustc-env=FRANKENENGINE_CARGO_PROFILE_DIRECTORY={profile_directory}");
    println!("cargo:rustc-env=FRANKENENGINE_CARGO_OPT_LEVEL={opt_level}");
    println!("cargo:rustc-env=FRANKENENGINE_CARGO_DEBUG_INFO={debug_info}");
    println!("cargo:rustc-env=FRANKENENGINE_SIBLING_CLI_ABI_VERSION={sibling_abi_version}");
    println!("cargo:rustc-env=FRANKENENGINE_BUILD_FINGERPRINT={build_fingerprint}");
    let manifest = std::fs::read_to_string("Cargo.toml").expect("read the package manifest");
    println!(
        "cargo:rustc-env=FRANKENENGINE_BUILD_FEATURES={}",
        enabled_features(&manifest).join(",")
    );
    println!(
        "cargo:rustc-env=FRANKENENGINE_BUILD_REVISION={}",
        source_revision()
    );
}
