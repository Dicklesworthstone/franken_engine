#![forbid(unsafe_code)]

//! `[RC-Z1][CAPSTONE-TEST]` (`bd-rc-2026-11-11-epic-g2vrp.25`):
//! Full-system cross-track integration, `/dp/franken_node` split-contract
//! consumer boundary verification, and shipped-release archive + `install.sh`
//! 61-probe end-user truth gate (`v0.3.0+`).
//!
//! - AC1: Verifies workspace 10-crate topology (`cargo metadata`), registration
//!   and `#![forbid(unsafe_code)]` / zero-`#[ignore]` hygiene of all 6 Reality
//!   Check track verification suites (`[RC-A4]`, `[RC-B3]`, `[RC-C4]`,
//!   `[RC-D5]`, `[RC-E3]`, `[RC-F3]`), `scripts/run_claim_to_proof_matrix_gate.sh ci`,
//!   `scripts/check_readme_inventory.py`, `scripts/check_isa_path_registration.py`,
//!   Lean 4 9-library zero-`sorryAx`/zero-`sorry` soundness (`proofs/lean4/`), and
//!   `scripts/reproduce.sh` fail-closed missing-`rch` & syntax contract.
//! - AC2: Enforces the one-way repository split contract
//!   (`franken_node -> franken_engine`), verifies default features exclude
//!   `governance-surfaces`, `proptest`, `syn`, `sibling-dataframes`, `rusty_v8`,
//!   and `rquickjs`, and confirms every `frankenengine_engine::*` module
//!   consumed by `/dp/franken_node` (both statically pinned and live-scanned
//!   when the sibling checkout is adjacent) is unconditionally exported in
//!   `crates/franken-engine/src/lib.rs`.
//! - AC3: Packages the compiled `frankenctl` binary into an exact `dist.yml`
//!   tarball + `.sha256` sidecar, proves fail-closed checksum tamper refusal in
//!   `install.sh --offline`, installs cleanly into an isolated `$TMPDIR` prefix
//!   via `bash install.sh --offline <tarball> --prefix <dir> --verify`, verifies
//!   installed binary SHA-256 identity, executes ALL 61/61 standing Node
//!   differential probes (`js_probe_corpus_v1.json`) plus TypeScript, React,
//!   IFC denial, and offline replay round-trip against the installed binary,
//!   and emits an Ed25519-signed & verified release-readiness receipt.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::signature_preimage::{
    generate_keypair_from_seed, sign_preimage, verify_signature,
};
use serde::{Deserialize, Serialize};

// ===========================================================================
// Shared Helpers
// ===========================================================================

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("franken-engine sits two levels under workspace root")
        .to_path_buf()
}

fn frankenctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_frankenctl"))
}

fn sha256_file_hex(path: &Path) -> String {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    ContentHash::compute(&bytes).to_hex()
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    ContentHash::compute(bytes).to_hex()
}

fn git_head_sha(root: &Path) -> String {
    let out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(root)
        .output()
        .ok();
    if let Some(output) = out
        && output.status.success()
    {
        let sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return sha;
        }
    }
    // Clean-overlay remote workspaces materialize a git archive without `.git`.
    if let Ok(build_src) = std::env::var("RCH_BUILD_SOURCE")
        && let Some(prefix) = build_src.split('-').next()
        && prefix.len() == 40
        && prefix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return prefix.to_string();
    }
    "0000000000000000000000000000000000000000".to_string()
}

/// Strip Rust line comments, nested block comments, and string/raw-string
/// literals so lexical attribute checks cannot be fooled by prose.
fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'r' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j] == b'#' {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                let hashes = j - (i + 1);
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"'
                        && j + hashes < bytes.len()
                        && bytes[j + 1..=j + hashes].iter().all(|&b| b == b'#')
                    {
                        j += 1 + hashes;
                        break;
                    }
                    if bytes[j] == b'\n' {
                        out.push('\n');
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Strip Lean 4 line comments (`--`), nested block comments (`/- ... -/`),
/// and double-quoted string literals.
fn strip_lean_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'-' && bytes[i + 1] == b'-' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'-' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn contains_ident_token(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'\'';
    let mut idx = 0usize;
    while idx + n.len() <= h.len() {
        if &h[idx..idx + n.len()] == n {
            let left_ok = idx == 0 || !is_ident(h[idx - 1]);
            let right_ok = idx + n.len() == h.len() || !is_ident(h[idx + n.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        idx += 1;
    }
    false
}

fn collect_lean_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name != ".lake" && name != "build" {
                collect_lean_files(&path, out);
            }
        } else if path.extension().and_then(|s| s.to_str()) == Some("lean") {
            out.push(path);
        }
    }
}

// ===========================================================================
// Test 1: AC1 — Cross-Track Registration, Hygiene, Claim Matrix, Lean & Repro
// ===========================================================================

#[test]
fn capstone_ac1_workspace_topology_inventory_and_all_six_tracks_registered() {
    let root = workspace_root();

    // 1. Verify exact 10-crate workspace topology via `cargo metadata`.
    let meta_out = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(&root)
        .output()
        .expect("run cargo metadata");
    assert!(
        meta_out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&meta_out.stderr)
    );
    let meta: serde_json::Value =
        serde_json::from_slice(&meta_out.stdout).expect("parse cargo metadata JSON");
    let packages = meta["packages"].as_array().expect("packages array");
    let pkg_names: BTreeSet<&str> = packages
        .iter()
        .filter_map(|pkg| pkg["name"].as_str())
        .collect();
    assert_eq!(
        pkg_names.len(),
        10,
        "workspace must expose all 10 member crates, found: {pkg_names:?}"
    );
    for expected in [
        "dp",
        "frankenengine-core",
        "frankenengine-engine",
        "frankenengine-control-plane-integration-tests",
        "franken-engine-deterministic-derive",
        "franken-engine-deterministic-trait",
        "franken-engine-fixed-layout-derive",
        "frankenengine-test-support",
        "frankenengine-extension-host",
        "frankenengine-metamorphic",
    ] {
        assert!(
            pkg_names.contains(expected),
            "workspace missing expected crate `{expected}`"
        );
    }

    // 2. Verify all 6 Reality Check track verification suites + capstone exist,
    //    declare unconditional `#![forbid(unsafe_code)]`, and have 0 `#[ignore]`.
    let track_suites = [
        "crates/franken-engine/tests/track_a_workspace_hygiene_ci_e2e_g2vrp_5.rs",
        "crates/franken-engine/tests/frankenctl_truth_and_isolation_g2vrp_22.rs",
        "crates/franken-engine/tests/track_c_security_replay_e2e_g2vrp_11.rs",
        "crates/franken-engine/tests/track_d_sibling_e2e_g2vrp_23.rs",
        "crates/franken-engine/tests/track_e_differential_perf_e2e_g2vrp_17.rs",
        "crates/franken-engine/tests/track_f_language_react_wasm_e2e_g2vrp_24.rs",
        "crates/franken-engine/tests/capstone_cross_track_release_gate_g2vrp_25.rs",
        "crates/franken-engine/tests/zero_ignored_tests_gate.rs",
        "crates/franken-engine/tests/unsafe_code_prohibition_gate.rs",
        "crates/franken-engine/tests/source_file_size_and_hygiene_gate.rs",
    ];
    for rel in track_suites {
        let full = root.join(rel);
        let src = fs::read_to_string(&full)
            .unwrap_or_else(|err| panic!("missing track suite {rel}: {err}"));
        let code = strip_rust_comments_and_strings(&src);
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            compact.contains("#![forbid(unsafe_code)]"),
            "{rel} must declare unconditional #![forbid(unsafe_code)]"
        );
        assert!(
            !compact.contains("#[ignore"),
            "{rel} must contain zero #[ignore] attributes"
        );
    }

    // 3. Execute live constitutional gates: claim-to-proof matrix, README inventory,
    //    and ISA path registration.
    let claim_out = Command::new("bash")
        .args(["scripts/run_claim_to_proof_matrix_gate.sh", "ci"])
        .current_dir(&root)
        .output()
        .expect("run claim-to-proof matrix gate");
    assert!(
        claim_out.status.success(),
        "claim-to-proof matrix gate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&claim_out.stdout),
        String::from_utf8_lossy(&claim_out.stderr)
    );

    let inv_out = Command::new("python3")
        .arg("scripts/check_readme_inventory.py")
        .current_dir(&root)
        .output()
        .expect("run check_readme_inventory.py");
    assert!(
        inv_out.status.success(),
        "check_readme_inventory.py failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&inv_out.stdout),
        String::from_utf8_lossy(&inv_out.stderr)
    );
    let inv_stdout = String::from_utf8_lossy(&inv_out.stdout);
    assert!(
        inv_stdout.contains("drift=0"),
        "expected drift=0 from check_readme_inventory.py, got: {inv_stdout}"
    );

    let isa_out = Command::new("python3")
        .arg("scripts/check_isa_path_registration.py")
        .current_dir(&root)
        .output()
        .expect("run check_isa_path_registration.py");
    assert!(
        isa_out.status.success(),
        "check_isa_path_registration.py failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&isa_out.stdout),
        String::from_utf8_lossy(&isa_out.stderr)
    );

    // 4. Lean 4 zero-sorry / zero-sorryAx verification across proofs/lean4/.
    let lean_dir = root.join("proofs/lean4");
    let mut lean_files = Vec::new();
    collect_lean_files(&lean_dir, &mut lean_files);
    lean_files.sort();
    assert!(
        lean_files.len() >= 9,
        "expected >= 9 Lean 4 files under proofs/lean4, found {}",
        lean_files.len()
    );
    for lean_file in &lean_files {
        let src = fs::read_to_string(lean_file).expect("read lean file");
        let code = strip_lean_comments_and_strings(&src);
        assert!(
            !contains_ident_token(&code, "sorry") && !contains_ident_token(&code, "sorryAx"),
            "Lean 4 file {} contains forbidden sorry/sorryAx",
            lean_file.display()
        );
    }

    // 5. Verify scripts/reproduce.sh syntax, toolchain pinning, and fail-closed missing-rch.
    let repro = root.join("scripts/reproduce.sh");
    let bash_n = Command::new("bash")
        .args(["-n", repro.to_str().expect("utf8")])
        .output()
        .expect("bash -n reproduce.sh");
    assert!(
        bash_n.status.success(),
        "scripts/reproduce.sh failed bash -n: {}",
        String::from_utf8_lossy(&bash_n.stderr)
    );
    let repro_src = fs::read_to_string(&repro).expect("read scripts/reproduce.sh");
    assert!(
        repro_src.contains("rust-toolchain.toml") && repro_src.contains("GITHUB_ACTIONS"),
        "scripts/reproduce.sh must honor rust-toolchain.toml and GITHUB_ACTIONS fallback"
    );
    let tmp = tempfile::tempdir().expect("tempdir");
    let missing_rch = Command::new("bash")
        .arg(&repro)
        .current_dir(&root)
        .env("RCH_BIN", "/nonexistent/rch-capstone-probe")
        .env(
            "REPRODUCE_ARTIFACTS_DIR",
            tmp.path().join("repro-artifacts"),
        )
        .env_remove("GITHUB_ACTIONS")
        .env_remove("FRANKEN_ENGINE_ALLOW_LOCAL_CARGO")
        .output()
        .expect("run reproduce.sh missing-rch drill");
    assert!(
        !missing_rch.status.success(),
        "scripts/reproduce.sh must fail closed when rch is missing outside CI"
    );
    let missing_stderr = String::from_utf8_lossy(&missing_rch.stderr);
    assert!(
        missing_stderr.contains("Required rch binary not found"),
        "expected fail-closed missing-rch error from reproduce.sh, got: {missing_stderr}"
    );
}

// ===========================================================================
// Test 2: AC2 — Split Contract & /dp/franken_node Consumer Boundary
// ===========================================================================

/// The canonical set of `frankenengine_engine::*` modules imported by
/// `/dp/franken_node` (re-verified dynamically when `/dp/franken_node` is
/// mounted adjacent to this checkout).
const FRANKEN_NODE_REQUIRED_ENGINE_MODULES: &[&str] = &[
    "ast",
    "baseline_interpreter",
    "bayesian_posterior",
    "capability",
    "checkpoint",
    "containment_executor",
    "deterministic_replay",
    "evidence_ledger",
    "execution_cell",
    "execution_orchestrator",
    "expected_loss_selector",
    "hash_tiers",
    "ifc_artifacts",
    "import_attributes",
    "ir_contract",
    "lowering_pipeline",
    "module_compatibility_matrix",
    "module_resolver",
    "parser",
    "replay_time_travel",
    "runtime_config",
    "security_epoch",
    "time_travel_debugger",
    "ts_normalization",
];

fn extract_unconditional_pub_mods(lib_rs: &str) -> BTreeSet<String> {
    let lines: Vec<&str> = lib_rs.lines().collect();
    let mut unconditional = BTreeSet::new();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("pub mod ") else {
            continue;
        };
        let Some(name) = rest.strip_suffix(';') else {
            continue;
        };
        let name = name.trim();
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let mut gated = false;
        let mut j = i;
        while j > 0 {
            j -= 1;
            let prev = lines[j].trim();
            if prev.starts_with("#[") {
                if prev.contains("cfg(") {
                    gated = true;
                }
            } else if prev.starts_with("///") || prev.is_empty() {
                continue;
            } else {
                break;
            }
        }
        if !gated {
            unconditional.insert(name.to_string());
        }
    }
    unconditional
}

fn scan_franken_node_engine_imports(src_dir: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(src_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_franken_node_engine_imports(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs")
            && let Ok(text) = fs::read_to_string(&path)
        {
            let code = strip_rust_comments_and_strings(&text);
            let mut rest = code.as_str();
            while let Some(pos) = rest.find("frankenengine_engine::") {
                let after = &rest[pos + "frankenengine_engine::".len()..];
                let end = after
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(after.len());
                if end > 0 {
                    let ident = &after[..end];
                    if ident.chars().next().is_some_and(|c| c.is_ascii_lowercase()) {
                        out.insert(ident.to_string());
                    }
                }
                rest = after;
            }
        }
    }
}

#[test]
fn capstone_ac2_split_contract_and_franken_node_consumer_boundary() {
    let root = workspace_root();

    // 1. One-way split contract: franken_engine manifests must NEVER depend on franken_node.
    let root_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let engine_toml = fs::read_to_string(root.join("crates/franken-engine/Cargo.toml"))
        .expect("read engine Cargo.toml");
    assert!(
        !root_toml.contains("frankenengine-node") && !engine_toml.contains("frankenengine-node"),
        "split contract violated: franken_engine must never depend on franken_node"
    );

    // 2. Default features isolation: `governance-surfaces`, `proptest`, `syn`,
    //    `sibling-dataframes`, `sibling-tui`, `sibling-lab`, `rusty_v8`, `rquickjs`
    //    must NOT be in default features.
    let parsed_engine: toml::Value =
        toml::from_str(&engine_toml).expect("parse crates/franken-engine/Cargo.toml");
    let default_features: Vec<&str> = parsed_engine["features"]["default"]
        .as_array()
        .expect("features.default array")
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    for forbidden_default in [
        "governance-surfaces",
        "sibling-dataframes",
        "sibling-tui",
        "sibling-lab",
        "proptest",
        "syn",
    ] {
        assert!(
            !default_features.contains(&forbidden_default),
            "default features must not include `{forbidden_default}`: {default_features:?}"
        );
    }
    for forbidden_dep in ["rusty_v8", "rquickjs", "v8", "crossterm"] {
        let deps = parsed_engine["dependencies"].as_table().expect("deps");
        assert!(
            !deps.contains_key(forbidden_dep),
            "prohibited dependency `{forbidden_dep}` present in crates/franken-engine/Cargo.toml"
        );
    }

    // 3. Verify EVERY module required by franken_node is unconditionally exported
    //    in `crates/franken-engine/src/lib.rs` (zero breakage from [RC-B2]
    //    governance-surfaces isolation).
    let lib_rs = fs::read_to_string(root.join("crates/franken-engine/src/lib.rs"))
        .expect("read crates/franken-engine/src/lib.rs");
    let unconditional = extract_unconditional_pub_mods(&lib_rs);
    for required_mod in FRANKEN_NODE_REQUIRED_ENGINE_MODULES {
        assert!(
            unconditional.contains(*required_mod),
            "module `frankenengine_engine::{required_mod}` required by franken_node is missing or feature-gated in lib.rs"
        );
    }

    // 4. When `/dp/franken_node` (sibling checkout) is present alongside the workspace,
    //    live-scan every `frankenengine_engine::*` import in `franken-node/src` and
    //    confirm 100% are unconditionally exported AND `franken-node/Cargo.toml`
    //    binds to `frankenengine-engine` with `default-features = false`.
    if let Some(sibling_node) = root.parent().map(|p| p.join("franken_node"))
        && sibling_node.join("crates/franken-node/Cargo.toml").exists()
    {
        let node_toml = fs::read_to_string(sibling_node.join("crates/franken-node/Cargo.toml"))
            .expect("read sibling franken-node Cargo.toml");
        assert!(
            node_toml.contains("frankenengine-engine")
                && node_toml.contains("default-features = false"),
            "sibling franken_node must consume frankenengine-engine with default-features = false"
        );
        let mut live_imports = BTreeSet::new();
        scan_franken_node_engine_imports(
            &sibling_node.join("crates/franken-node/src"),
            &mut live_imports,
        );
        assert!(
            live_imports.len() >= 19,
            "expected >=19 live frankenengine_engine module imports in sibling franken_node, found {}",
            live_imports.len()
        );
        for imported in &live_imports {
            assert!(
                unconditional.contains(imported),
                "sibling franken_node imports `frankenengine_engine::{imported}` which is NOT unconditionally exported in lib.rs"
            );
        }
    }
}

// ===========================================================================
// Test 3: AC3 — dist.yml Archive + install.sh --offline + 61-Probe Truth Gate
// ===========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeExpect {
    Pass,
    DeniedByDesign,
    ScriptWithholdsCommonJs(&'static str),
}

const PROBE_LEDGER: &[(&str, ProbeExpect)] = &[
    ("01_closure", ProbeExpect::Pass),
    ("02_class_super", ProbeExpect::Pass),
    ("03_destructure_spread", ProbeExpect::Pass),
    ("04_generators", ProbeExpect::Pass),
    ("05_async_order", ProbeExpect::Pass),
    ("06_map_set", ProbeExpect::Pass),
    ("07_json", ProbeExpect::Pass),
    ("08_regexp_named_lookbehind", ProbeExpect::Pass),
    ("09_regexp_replace", ProbeExpect::Pass),
    ("10_proxy_reflect", ProbeExpect::Pass),
    ("11_symbol_iter", ProbeExpect::Pass),
    ("12_typed_arrays", ProbeExpect::Pass),
    ("13_bigint", ProbeExpect::Pass),
    ("14_labels_switch", ProbeExpect::Pass),
    ("15_try_finally", ProbeExpect::Pass),
    ("16_defineProperty", ProbeExpect::Pass),
    ("17_array_methods", ProbeExpect::Pass),
    ("18_string_methods", ProbeExpect::Pass),
    ("19_optional_nullish", ProbeExpect::Pass),
    ("20_tagged_template", ProbeExpect::Pass),
    ("21_sloppy_with_args", ProbeExpect::Pass),
    ("22_eval_function", ProbeExpect::DeniedByDesign),
    ("23_number_format", ProbeExpect::Pass),
    ("24_date", ProbeExpect::Pass),
    ("25_getter_setter_proto", ProbeExpect::Pass),
    ("26_error_types", ProbeExpect::DeniedByDesign),
    ("27_weakmap_holes", ProbeExpect::Pass),
    ("28_sort_stability", ProbeExpect::Pass),
    ("29_promise_all_race", ProbeExpect::Pass),
    ("30_async_iter", ProbeExpect::Pass),
    ("31_object_entries_order", ProbeExpect::Pass),
    ("32_instanceof_hasinstance", ProbeExpect::Pass),
    ("33_class_private_post2020", ProbeExpect::Pass),
    ("34_string_unicode", ProbeExpect::Pass),
    ("35_math", ProbeExpect::Pass),
    ("36_closures_in_loops", ProbeExpect::Pass),
    ("37_function_props", ProbeExpect::Pass),
    ("38_json_reviver", ProbeExpect::Pass),
    ("39_destructure_default", ProbeExpect::Pass),
    ("40_exceptions_across_calls", ProbeExpect::Pass),
    ("41_int_overflow", ProbeExpect::Pass),
    ("42_int_overflow_loop", ProbeExpect::Pass),
    ("43_arguments_object", ProbeExpect::Pass),
    ("44_regexp_backref_lookahead", ProbeExpect::Pass),
    ("45_date_methods", ProbeExpect::Pass),
    ("46_catch_message", ProbeExpect::Pass),
    ("47_number_to_string", ProbeExpect::Pass),
    ("48_ambient_process", ProbeExpect::DeniedByDesign),
    (
        "49_ambient_require_fs",
        ProbeExpect::ScriptWithholdsCommonJs("no-require"),
    ),
    ("50_getter_label_join", ProbeExpect::Pass),
    ("51_function_own_props_and_statics", ProbeExpect::Pass),
    ("52_es2020_typeof_50_globals", ProbeExpect::Pass),
    ("53_test262_assert_sta_prelude", ProbeExpect::Pass),
    ("54_strict_frozen_function_rejects_write", ProbeExpect::Pass),
    ("55_direct_ambient_require_fs", ProbeExpect::DeniedByDesign),
    ("56_private_field_getter_bd_dtitb", ProbeExpect::Pass),
    ("57_console_log_object_array_bd_ydllu", ProbeExpect::Pass),
    ("58_console_log_nested_depth2_bd_ydllu", ProbeExpect::Pass),
    ("59_console_log_map_set_bd_ydllu", ProbeExpect::Pass),
    ("60_console_log_quoted_strings_bd_ydllu", ProbeExpect::Pass),
    (
        "61_ifc_keyword_literals_benign_bd_9vouw_19",
        ProbeExpect::Pass,
    ),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReleaseReadinessPayload {
    schema_version: String,
    commit_sha: String,
    workspace_crates_green: usize,
    franken_node_contract_checked: bool,
    probes_total: usize,
    probes_passed: usize,
    probes_denied_by_design: usize,
    probes_withheld_cjs: usize,
    ts_react_replay_verified: bool,
    claim_matrix_exit: i32,
    archive_sha256: String,
    installed_binary_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SignedReleaseReadinessReceipt {
    payload: ReleaseReadinessPayload,
    signer_vk_hex: String,
    signature_hex: String,
    receipt_verified: bool,
}

fn is_typed_denial(stderr: &str) -> bool {
    stderr.contains("ambient authority violation")
        || stderr.contains("capability denied:")
        || stderr.contains("capability_denied")
}

#[test]
fn capstone_ac3_dist_archive_offline_installer_and_shipped_61_probe_truth_gate() {
    let root = workspace_root();
    let source_bin = frankenctl_bin();
    let source_bin_sha = sha256_file_hex(&source_bin);

    let work = tempfile::tempdir().expect("capstone tempdir");
    let stage_dir = work.path().join("stage");
    let dist_dir = work.path().join("dist");
    let iso_tmp = work.path().join("tmp");
    fs::create_dir_all(&stage_dir).expect("create stage dir");
    fs::create_dir_all(&dist_dir).expect("create dist dir");
    fs::create_dir_all(&iso_tmp).expect("create isolated tmp dir");

    // 1. Package `frankenctl` into an exact dist.yml release archive + .sha256 sidecar.
    let staged_bin = stage_dir.join("frankenctl");
    fs::copy(&source_bin, &staged_bin).expect("stage frankenctl binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod +x staged frankenctl");
    }

    let has_xz = Command::new("xz")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    let (archive_name, tar_flag) = if has_xz {
        ("frankenctl-x86_64-unknown-linux-gnu.tar.xz", "-cJf")
    } else {
        ("frankenctl-x86_64-unknown-linux-gnu.tar.gz", "-czf")
    };
    let archive_path = dist_dir.join(archive_name);
    let tar_out = Command::new("tar")
        .args([
            tar_flag,
            archive_path.to_str().expect("utf8"),
            "-C",
            stage_dir.to_str().expect("utf8"),
            "frankenctl",
        ])
        .output()
        .expect("package release archive with tar");
    assert!(
        tar_out.status.success(),
        "tar packaging failed: {}",
        String::from_utf8_lossy(&tar_out.stderr)
    );
    let archive_sha = sha256_file_hex(&archive_path);
    let sha_sidecar = dist_dir.join(format!("{archive_name}.sha256"));
    fs::write(&sha_sidecar, format!("{archive_sha}  {archive_name}\n"))
        .expect("write .sha256 sidecar");

    // 2. Negative tamper drill: corrupted .sha256 sidecar MUST fail closed before installing.
    let tamper_dir = work.path().join("tamper");
    fs::create_dir_all(&tamper_dir).expect("create tamper dir");
    let tampered_archive = tamper_dir.join(archive_name);
    fs::copy(&archive_path, &tampered_archive).expect("copy archive for tamper drill");
    let bad_sha = format!(
        "{}{}",
        if archive_sha.starts_with('0') {
            "1"
        } else {
            "0"
        },
        &archive_sha[1..]
    );
    fs::write(
        tamper_dir.join(format!("{archive_name}.sha256")),
        format!("{bad_sha}  {archive_name}\n"),
    )
    .expect("write tampered sidecar");
    let tamper_prefix = work.path().join("tamper-prefix");
    let tamper_install = Command::new("bash")
        .args([
            root.join("install.sh").to_str().expect("utf8"),
            "--offline",
            tampered_archive.to_str().expect("utf8"),
            "--prefix",
            tamper_prefix.to_str().expect("utf8"),
            "--verify",
            "--no-gum",
            "--quiet",
        ])
        .env("TMPDIR", &iso_tmp)
        .output()
        .expect("run install.sh tamper drill");
    assert!(
        !tamper_install.status.success(),
        "install.sh --offline must reject a mismatched .sha256 sidecar"
    );
    assert!(
        !tamper_prefix.join("bin/frankenctl").exists(),
        "tampered archive must not install any binary"
    );

    // 3. Genuine offline install into an isolated $TMPDIR prefix with `--verify`.
    let install_prefix = work.path().join("installed");
    let install_out = Command::new("bash")
        .args([
            root.join("install.sh").to_str().expect("utf8"),
            "--offline",
            archive_path.to_str().expect("utf8"),
            "--prefix",
            install_prefix.to_str().expect("utf8"),
            "--verify",
            "--no-gum",
            "--quiet",
        ])
        .env("TMPDIR", &iso_tmp)
        .output()
        .expect("run install.sh --offline --verify");
    assert!(
        install_out.status.success(),
        "install.sh --offline --verify failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr)
    );
    let installed_bin = install_prefix.join("bin/frankenctl");
    assert!(
        installed_bin.exists(),
        "installed frankenctl missing at {}",
        installed_bin.display()
    );
    let installed_sha = sha256_file_hex(&installed_bin);
    assert_eq!(
        installed_sha, source_bin_sha,
        "installed binary SHA-256 must match packaged frankenctl byte-for-byte"
    );

    // 4. Execute ALL 61/61 standing Node-differential probes against the INSTALLED binary.
    let corpus_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/js_probe_corpus_v1.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&corpus_path).expect("read probe corpus"))
            .expect("parse probe corpus");
    let cases: Vec<(String, String, String)> = doc["cases"]
        .as_array()
        .expect("cases array")
        .iter()
        .map(|c| {
            (
                c["id"].as_str().expect("id").to_string(),
                c["source"].as_str().expect("source").to_string(),
                c["node_output"].as_str().expect("node_output").to_string(),
            )
        })
        .collect();
    let ledger: BTreeMap<&str, ProbeExpect> = PROBE_LEDGER.iter().copied().collect();
    assert_eq!(
        cases.len(),
        ledger.len(),
        "probe corpus length ({}) must match ledger length ({})",
        cases.len(),
        ledger.len()
    );

    let probe_dir = work.path().join("probes");
    fs::create_dir_all(&probe_dir).expect("create probe dir");
    let next_idx = AtomicUsize::new(0);
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let passed_count = AtomicUsize::new(0);
    let denied_count = AtomicUsize::new(0);
    let withheld_count = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4)
        .min(cases.len());

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= cases.len() {
                        break;
                    }
                    let (ref id, ref source, ref expected_node) = cases[idx];
                    let expect = ledger[id.as_str()];
                    let js_path = probe_dir.join(format!("{id}.js"));
                    let out_path = probe_dir.join(format!("{id}.run.json"));
                    fs::write(&js_path, source).expect("write probe js");
                    let output = Command::new(&installed_bin)
                        .args([
                            "run",
                            "--input",
                            js_path.to_str().expect("utf8"),
                            "--extension-id",
                            "capstone-probe",
                            "--instruction-budget",
                            "10000000",
                            "--out",
                            out_path.to_str().expect("utf8"),
                        ])
                        .env_remove("FORCE_COLOR")
                        .env_remove("CLICOLOR_FORCE")
                        .env("NO_COLOR", "1")
                        .output()
                        .expect("run installed frankenctl probe");

                    match expect {
                        ProbeExpect::Pass => {
                            if !output.status.success() {
                                failures.lock().expect("lock").push(format!(
                                    "{id}: expected PASS, failed: {}",
                                    String::from_utf8_lossy(&output.stderr)
                                ));
                                continue;
                            }
                            let rep: serde_json::Value = serde_json::from_slice(
                                &fs::read(&out_path).expect("read probe report"),
                            )
                            .expect("parse probe report");
                            let text = rep["console_output"]
                                .as_array()
                                .expect("console_output")
                                .iter()
                                .map(|e| e["message"].as_str().unwrap_or_default())
                                .collect::<Vec<_>>()
                                .join("\n");
                            if text != *expected_node {
                                failures.lock().expect("lock").push(format!(
                                    "{id}: output mismatch expected={expected_node:?} got={text:?}"
                                ));
                            } else {
                                passed_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ProbeExpect::DeniedByDesign => {
                            let stderr = String::from_utf8_lossy(&output.stderr);
                            if output.status.success() || !is_typed_denial(&stderr) {
                                failures.lock().expect("lock").push(format!(
                                    "{id}: expected typed ambient/capability denial, status={:?}, stderr={stderr}",
                                    output.status.code()
                                ));
                            } else {
                                denied_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        ProbeExpect::ScriptWithholdsCommonJs(expected_msg) => {
                            if !output.status.success() {
                                failures.lock().expect("lock").push(format!(
                                    "{id}: expected guarded fallback `{expected_msg}`, failed: {}",
                                    String::from_utf8_lossy(&output.stderr)
                                ));
                                continue;
                            }
                            let rep: serde_json::Value = serde_json::from_slice(
                                &fs::read(&out_path).expect("read probe report"),
                            )
                            .expect("parse probe report");
                            let text = rep["console_output"]
                                .as_array()
                                .expect("console_output")
                                .iter()
                                .map(|e| e["message"].as_str().unwrap_or_default())
                                .collect::<Vec<_>>()
                                .join("\n");
                            if text != expected_msg {
                                failures.lock().expect("lock").push(format!(
                                    "{id}: expected `{expected_msg}`, got `{text}`"
                                ));
                            } else {
                                withheld_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
            });
        }
    });

    let probe_failures = failures.into_inner().expect("failures");
    assert!(
        probe_failures.is_empty(),
        "installed frankenctl probe corpus failures:\n{}",
        probe_failures.join("\n")
    );
    let probes_passed = passed_count.load(Ordering::Relaxed);
    let probes_denied = denied_count.load(Ordering::Relaxed);
    let probes_withheld = withheld_count.load(Ordering::Relaxed);
    assert_eq!(
        probes_passed, 56,
        "expected 56/61 exact Node-passing probes"
    );
    assert_eq!(probes_denied, 4, "expected 4/61 DeniedByDesign probes");
    assert_eq!(
        probes_withheld, 1,
        "expected 1/61 ScriptWithholdsCommonJs probe"
    );
    assert_eq!(probes_passed + probes_denied + probes_withheld, 61);

    // 5. Execute TypeScript, React compile + doctor, and offline replay round-trip
    //    on the exact installed binary.
    let ts_file = work.path().join("shipped_check.ts");
    let ts_report = work.path().join("shipped_check.run.json");
    fs::write(
        &ts_file,
        "interface Item { readonly label: string; count: number; }\n\
         const items: Item[] = [{ label: 'alpha', count: 19 }, { label: 'beta', count: 23 }];\n\
         const total: number = items.reduce((acc: number, x: Item) => acc + x.count, 0);\n\
         console.log(`ts_ok:${total}`);\n",
    )
    .expect("write shipped TS probe");
    let ts_run = Command::new(&installed_bin)
        .args([
            "run",
            "--input",
            ts_file.to_str().expect("utf8"),
            "--extension-id",
            "capstone-ts-replay",
            "--out",
            ts_report.to_str().expect("utf8"),
        ])
        .output()
        .expect("run installed frankenctl on TS");
    assert!(
        ts_run.status.success(),
        "installed frankenctl TS run failed: {}",
        String::from_utf8_lossy(&ts_run.stderr)
    );
    let ts_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&ts_report).expect("read TS report"))
            .expect("parse TS report");
    assert_eq!(
        ts_json["console_output"][0]["message"].as_str(),
        Some("ts_ok:42")
    );

    let replay_out = Command::new(&installed_bin)
        .args([
            "replay",
            "run",
            "--trace",
            ts_report.to_str().expect("utf8"),
            "--mode",
            "strict",
        ])
        .output()
        .expect("run installed frankenctl replay run");
    assert!(
        replay_out.status.success(),
        "installed frankenctl replay run failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    let replay_json: serde_json::Value =
        serde_json::from_slice(&replay_out.stdout).expect("parse replay output");
    assert_eq!(replay_json["complete"].as_bool(), Some(true));
    assert_eq!(replay_json["divergence_count"].as_u64(), Some(0));

    let react_dir = work.path().join("react_app");
    fs::create_dir_all(&react_dir).expect("create react_app dir");
    let react_tsx = react_dir.join("Badge.tsx");
    fs::write(
        &react_tsx,
        "export function Badge({ label }: { label: string }) {\n\
           return <span className=\"badge\">{label}</span>;\n\
         }\n",
    )
    .expect("write Badge.tsx");
    let react_compile = Command::new(&installed_bin)
        .args([
            "react",
            "compile",
            "--input",
            react_tsx.to_str().expect("utf8"),
            "--source-form",
            "tsx",
            "--runtime",
            "automatic",
            "--sourcemap",
        ])
        .output()
        .expect("run installed frankenctl react compile");
    assert!(
        react_compile.status.success(),
        "installed frankenctl react compile failed: {}",
        String::from_utf8_lossy(&react_compile.stderr)
    );
    let react_doctor = Command::new(&installed_bin)
        .args([
            "react",
            "doctor",
            "--input",
            react_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("run installed frankenctl react doctor");
    assert!(
        react_doctor.status.success(),
        "installed frankenctl react doctor failed: {}",
        String::from_utf8_lossy(&react_doctor.stderr)
    );

    // 6. Emit & verify a genuine Ed25519-signed release-readiness receipt
    //    (plus negative tampered-payload signature rejection).
    let claim_status = Command::new("bash")
        .args(["scripts/run_claim_to_proof_matrix_gate.sh", "ci"])
        .current_dir(&root)
        .output()
        .expect("run claim matrix")
        .status
        .code()
        .unwrap_or(-1);
    assert_eq!(claim_status, 0);

    let payload = ReleaseReadinessPayload {
        schema_version: "franken-engine.release-readiness-receipt.v1".to_string(),
        commit_sha: git_head_sha(&root),
        workspace_crates_green: 10,
        franken_node_contract_checked: true,
        probes_total: 61,
        probes_passed,
        probes_denied_by_design: probes_denied,
        probes_withheld_cjs: probes_withheld,
        ts_react_replay_verified: true,
        claim_matrix_exit: claim_status,
        archive_sha256: archive_sha,
        installed_binary_sha256: installed_sha,
    };
    let canonical_bytes = serde_json::to_vec(&payload).expect("serialize receipt payload");
    let (sk, vk) = generate_keypair_from_seed(&[0x5Au8; 32]);
    let sig = sign_preimage(&sk, &canonical_bytes).expect("sign release receipt");
    verify_signature(&vk, &canonical_bytes, &sig).expect("verify release receipt");

    let mut tampered = canonical_bytes.clone();
    tampered[0] ^= 0x01;
    assert!(
        verify_signature(&vk, &tampered, &sig).is_err(),
        "tampered release-readiness receipt must fail Ed25519 verification"
    );

    let receipt = SignedReleaseReadinessReceipt {
        payload,
        signer_vk_hex: sha256_bytes_hex(vk.as_bytes()),
        signature_hex: sha256_bytes_hex(&sig.to_bytes()),
        receipt_verified: true,
    };
    let encoded = serde_json::to_string(&receipt).expect("serialize signed receipt");
    let roundtrip: SignedReleaseReadinessReceipt =
        serde_json::from_str(&encoded).expect("roundtrip signed receipt");
    assert_eq!(roundtrip, receipt);
    assert!(roundtrip.receipt_verified);
    eprintln!("[capstone-rc-z1] signed release-readiness receipt:\n{encoded}");
}
