#![forbid(unsafe_code)]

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

fn main() {
    // Keep test fixtures outside the build inputs.
    println!("cargo:rerun-if-changed=build.rs");
    let facades = Path::new("src/lowering_pipeline");
    println!("cargo:rerun-if-changed={}", facades.display());
    let digest = native_facade_digest(facades).expect("hash embedded native facade sources");
    let out = std::env::var_os("OUT_DIR").expect("Cargo build output directory");
    std::fs::write(Path::new(&out).join("native-facades.sha256"), digest)
        .expect("write native facade cache identity");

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
}
