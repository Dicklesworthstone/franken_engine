//! Shared build-time input selection for the CLI and its sibling operators.
//! No checkout path, modification time or Git metadata enters the source digest.

use sha2::{Digest, Sha256};
use std::fs;
use std::io;
use std::path::Path;

// Local runtime dependencies, including the optional aggregation primitive.
// External dependencies are pinned by the workspace lockfile.
pub(super) const RUNTIME_CRATES: &[&str] = &[
    "dp",
    "franken-core",
    "franken-engine",
    "franken-engine-deterministic-derive",
    "franken-engine-deterministic-trait",
    "franken-engine-fixed-layout-derive",
    "franken-extension-host",
];

fn hash_file(digest: &mut Sha256, workspace: &Path, relative: &str) -> io::Result<()> {
    let bytes = fs::read(workspace.join(relative))?;
    digest.update((relative.len() as u64).to_le_bytes());
    digest.update(relative.as_bytes());
    digest.update((bytes.len() as u64).to_le_bytes());
    digest.update(bytes);
    Ok(())
}

fn hash_sources(digest: &mut Sha256, workspace: &Path, dir: &str) -> io::Result<()> {
    let mut entries = fs::read_dir(workspace.join(dir))?
        .map(|entry| {
            let entry = entry?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| io::Error::other("expected a UTF-8 source name"))?;
            Ok((name, entry.file_type()?))
        })
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    for (name, kind) in entries {
        let path = format!("{dir}/{name}");
        if kind.is_dir() {
            hash_sources(digest, workspace, &path)?;
        } else if kind.is_symlink() {
            return Err(io::Error::other(format!(
                "unexpected source symlink {path}"
            )));
        } else if matches!(
            Path::new(&name).extension().and_then(|ext| ext.to_str()),
            Some("rs" | "js" | "bin" | "rle" | "txt")
        ) {
            if !kind.is_file() {
                return Err(io::Error::other(format!(
                    "expected a regular source file {path}"
                )));
            }
            hash_file(digest, workspace, &path)?;
        }
    }
    Ok(())
}

pub(super) fn update(
    digest: &mut Sha256,
    workspace: &Path,
    mut watch: impl FnMut(&Path),
) -> io::Result<()> {
    digest.update(b"franken-engine.runtime-sources.v1");
    for relative in [
        "Cargo.toml",
        "crates/franken-engine/build.rs",
        "crates/franken-engine/build_fingerprint.rs",
    ] {
        watch(&workspace.join(relative));
        hash_file(digest, workspace, relative)?;
    }
    // A downstream Cargo workspace can supply its own dependency resolution.
    if workspace.join("Cargo.lock").try_exists()? {
        watch(&workspace.join("Cargo.lock"));
        hash_file(digest, workspace, "Cargo.lock")?;
    }
    for name in RUNTIME_CRATES {
        let manifest = format!("crates/{name}/Cargo.toml");
        let dir = format!("crates/{name}/src");
        watch(&workspace.join(&manifest));
        hash_file(digest, workspace, &manifest)?;
        // Watching the directory also covers newly added modules and renames.
        watch(&workspace.join(&dir));
        hash_sources(digest, workspace, &dir)?;
    }
    Ok(())
}
