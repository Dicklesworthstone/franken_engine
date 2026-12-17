//! Integration and static portability verification tests for Pillar 4
//! (`bd-rc-2026-12-14-bridge-kbhh6.1` & `bd-rc-2026-12-14-bridge-kbhh6.2`).
//!
//! Verifies:
//! 1. `workspace_locator` precedence (`CliFlag` > `EnvVar` > `PackagedShare` > `CwdAncestorWalk`).
//! 2. Fail-closed behavior outside any checkout (zero `/data/tmp/rch` or compile-time manifest leaks).
//! 3. Zero non-test production `env!("CARGO_MANIFEST_DIR")` / `option_env!("CARGO_MANIFEST_DIR")`
//!    remaining across every crate under `crates/*/src/`.
//! 4. `FE-PORTABILITY-0001` static scanner catches a synthetic production fixture while ignoring
//!    comments and `#[cfg(test)] mod tests { ... }` blocks.
//! 5. Sibling-binary `--build-fingerprint` verification: match succeeds, mismatch and legacy
//!    pre-guard binaries fail closed with `SiblingBinarySkewError`, and `allow_skew` logs override.

#![forbid(unsafe_code)]

#[path = "../build_fingerprint.rs"]
mod build_fingerprint;

use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use frankenengine_engine::workspace_locator::{
    BUILD_FINGERPRINT, BuildFingerprintPayload, SIBLING_CLI_ABI_VERSION, WORKSPACE_ROOT_ENV_VAR,
    WorkspaceLocationError, WorkspaceRootSource, render_build_fingerprint_json,
    resolve_asset_in_resolution, resolve_workspace_root, resolve_workspace_root_with_context,
    verify_sibling_binary_fingerprint,
};
use frankenengine_engine::zero_placeholder_scan::{
    PORTABILITY_MANIFEST_DIR_RULE_CODE, scan_production_source_placeholders,
};

#[test]
fn operator_identity_binds_runtime_and_helper_sources_across_relocation() {
    let runtime = "crates/franken-engine/src/baseline_interpreter.rs";
    let helper = "crates/franken-engine/src/bin/franken_lockstep_runner.rs";
    let core = "crates/franken-core/src/parser.rs";
    let make = |changed: &str, reverse: bool| {
        let tree = tempfile::tempdir().unwrap();
        let root = tree.path();
        for name in build_fingerprint::RUNTIME_CRATES {
            let dir = root.join("crates").join(name);
            fs::create_dir_all(dir.join("src")).unwrap();
            fs::write(dir.join("Cargo.toml"), name).unwrap();
        }
        fs::create_dir(root.join("crates/franken-engine/src/bin")).unwrap();
        let mut files = [
            "Cargo.toml",
            "Cargo.lock",
            "crates/franken-engine/build.rs",
            "crates/franken-engine/build_fingerprint.rs",
            "crates/franken-engine/src/bin/frankenctl.rs",
            runtime,
            helper,
            core,
        ];
        if reverse {
            files.reverse();
        }
        for file in files {
            fs::write(root.join(file), if file == changed { "new" } else { "old" }).unwrap();
        }
        let mut digest = Sha256::new();
        let mut watched = Vec::new();
        build_fingerprint::update(&mut digest, root, |input| {
            watched.push(input.to_owned());
        })
        .unwrap();
        for file in files {
            assert!(
                watched.iter().any(|path| root.join(file).starts_with(path)),
                "{file}"
            );
        }
        digest.finalize()
    };
    let original = make("", false);
    assert_eq!(original, make("", true));
    for changed in [runtime, helper, core, "Cargo.lock"] {
        assert_ne!(original, make(changed, true), "{changed}");
    }
}

fn create_synthetic_workspace(root: &Path) {
    fs::create_dir_all(root.join("crates/franken-engine/src")).expect("create src dir");
    fs::create_dir_all(root.join("crates/franken-engine/tests")).expect("create tests dir");
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/franken-engine\"]\n",
    )
    .expect("write Cargo.toml");
    fs::write(
        root.join("crates/franken-engine/Cargo.toml"),
        "[package]\nname = \"frankenengine-engine\"\nversion = \"0.3.0\"\n",
    )
    .expect("write crate Cargo.toml");
    fs::write(
        root.join("crates/franken-engine/tests/test262_conformance_pins.toml"),
        "commit = \"test\"\n",
    )
    .expect("write test fixture");
}

#[test]
fn workspace_locator_precedence_and_asset_resolution() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let cli_ws = tmp.path().join("cli_ws");
    let env_ws = tmp.path().join("env_ws");
    let cwd_ws = tmp.path().join("cwd_ws");
    let deep_cwd = cwd_ws.join("crates/franken-engine/src/bin");
    let packaged_bin = tmp.path().join("opt/franken/bin/frankenctl");
    let packaged_share = tmp.path().join("opt/franken/share/franken_engine");

    create_synthetic_workspace(&cli_ws);
    create_synthetic_workspace(&env_ws);
    create_synthetic_workspace(&cwd_ws);
    fs::create_dir_all(&deep_cwd).expect("mkdir deep cwd");
    fs::create_dir_all(packaged_bin.parent().unwrap()).expect("mkdir packaged bin");
    fs::create_dir_all(packaged_share.join("tests")).expect("mkdir packaged share");
    fs::write(
        packaged_share.join("tests/test262_conformance_pins.toml"),
        "packaged = true\n",
    )
    .expect("write packaged pins");

    // 1. --workspace-root takes top priority.
    let res_cli = resolve_workspace_root_with_context(
        Some(&cli_ws),
        Some(&env_ws),
        Some(&packaged_bin),
        Some(&deep_cwd),
    )
    .expect("cli flag resolution");
    assert_eq!(res_cli.source, WorkspaceRootSource::CliFlag);
    assert_eq!(res_cli.root, fs::canonicalize(&cli_ws).unwrap());
    assert_eq!(
        res_cli.diagnostic_event()["event"],
        "workspace_root_resolved"
    );
    assert_eq!(res_cli.diagnostic_event()["source"], "cli_flag");

    // 2. FRANKEN_ENGINE_WORKSPACE_ROOT overrides packaged share and cwd.
    let res_env = resolve_workspace_root_with_context(
        None,
        Some(&env_ws),
        Some(&packaged_bin),
        Some(&deep_cwd),
    )
    .expect("env var resolution");
    assert_eq!(res_env.source, WorkspaceRootSource::EnvVar);
    assert_eq!(res_env.root, fs::canonicalize(&env_ws).unwrap());

    // 3. Packaged <exe>/../share/franken_engine overrides cwd ancestor walk.
    let res_pkg =
        resolve_workspace_root_with_context(None, None, Some(&packaged_bin), Some(&deep_cwd))
            .expect("packaged share resolution");
    assert_eq!(res_pkg.source, WorkspaceRootSource::PackagedShare);
    assert_eq!(
        resolve_asset_in_resolution(&res_pkg, Path::new("tests/test262_conformance_pins.toml")),
        fs::canonicalize(&packaged_share)
            .unwrap()
            .join("tests/test262_conformance_pins.toml")
    );

    // 4. Cwd ancestor walk discovers workspace from deeply nested directory.
    let standalone_bin = tmp.path().join("standalone/frankenctl");
    fs::create_dir_all(standalone_bin.parent().unwrap()).expect("mkdir standalone");
    let res_cwd =
        resolve_workspace_root_with_context(None, None, Some(&standalone_bin), Some(&deep_cwd))
            .expect("cwd ancestor walk");
    assert_eq!(res_cwd.source, WorkspaceRootSource::CwdAncestorWalk);
    assert_eq!(res_cwd.root, fs::canonicalize(&cwd_ws).unwrap());
}

#[test]
fn workspace_locator_fails_closed_outside_checkout_with_remediation() {
    // Use `/tmp` explicitly because remote build harnesses (e.g. rch) may set
    // `TMPDIR` inside the synced repository checkout.
    let tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
    let exe = tmp.path().join("bin/frankenctl");
    let cwd = tmp.path().join("outside");
    fs::create_dir_all(exe.parent().unwrap()).expect("mkdir bin");
    fs::create_dir_all(&cwd).expect("mkdir outside");

    let err = resolve_workspace_root_with_context(None, None, Some(&exe), Some(&cwd))
        .expect_err("must fail closed outside any workspace");
    assert!(matches!(err, WorkspaceLocationError::NotFound { .. }));
    let msg = err.to_string();
    assert!(msg.contains("--workspace-root"));
    assert!(msg.contains(WORKSPACE_ROOT_ENV_VAR));
    assert!(!msg.contains("/data/tmp/rch"));
    assert!(!msg.contains("CARGO_MANIFEST_DIR"));
}

#[test]
fn static_workspace_audit_has_zero_non_test_cargo_manifest_dir_references() {
    let resolution = resolve_workspace_root(None)
        .expect("integration test must locate live franken_engine workspace via cwd");
    let crates_dir = resolution.root.join("crates");
    let mut portability_hits = Vec::new();

    for entry in fs::read_dir(&crates_dir).expect("read crates/") {
        let entry = entry.expect("dir entry");
        let src_dir = entry.path().join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let hits = scan_production_source_placeholders(&src_dir).expect("scan crate src");
        for hit in hits {
            if hit.pattern == PORTABILITY_MANIFEST_DIR_RULE_CODE {
                portability_hits.push(format!(
                    "{}/src/{}:{}",
                    entry.file_name().to_string_lossy(),
                    hit.relative_path,
                    hit.line
                ));
            }
        }
    }

    assert!(
        portability_hits.is_empty(),
        "Found banned non-test CARGO_MANIFEST_DIR references ({PORTABILITY_MANIFEST_DIR_RULE_CODE}): {portability_hits:#?}"
    );
}

#[test]
fn zero_placeholder_scan_detects_synthetic_manifest_dir_violation_and_ignores_tests_and_comments() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Clean fixture: only comments and #[cfg(test)] mod tests reference manifest dir.
    let clean_dir = tmp.path().join("clean");
    fs::create_dir_all(&clean_dir).expect("mkdir clean");
    fs::write(
        clean_dir.join("ok.rs"),
        concat!(
            "// Do not use env!(\"CARGO_MANIFEST_DIR\") in production code.\n",
            "pub fn ok() -> &'static str { \"ok\" }\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    #[test]\n",
            "    fn fixture() { let _ = env!(\"CARGO_MANIFEST_DIR\"); }\n",
            "}\n",
        ),
    )
    .expect("write ok.rs");
    let clean_hits = scan_production_source_placeholders(&clean_dir).expect("scan clean");
    assert!(
        clean_hits.is_empty(),
        "expected zero hits for comments + #[cfg(test)], got {clean_hits:?}"
    );

    // Violating fixture: production code invokes env!("CARGO_MANIFEST_DIR").
    let bad_dir = tmp.path().join("bad");
    fs::create_dir_all(&bad_dir).expect("mkdir bad");
    let violating_code = format!(
        "pub fn broken_root() -> &'static str {{ env!(\"{}\") }}\n",
        "CARGO_MANIFEST_DIR"
    );
    fs::write(bad_dir.join("broken.rs"), violating_code).expect("write broken.rs");
    let bad_hits = scan_production_source_placeholders(&bad_dir).expect("scan bad");
    assert_eq!(
        bad_hits.len(),
        1,
        "expected exactly 1 FE-PORTABILITY-0001 hit"
    );
    assert_eq!(bad_hits[0].relative_path, "broken.rs");
    assert_eq!(bad_hits[0].line, 1);
    assert_eq!(bad_hits[0].pattern, PORTABILITY_MANIFEST_DIR_RULE_CODE);
}

#[test]
fn sibling_build_fingerprint_verification_enforces_match_abi_and_legacy_rejection() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let make_exec = |name: &str, script: &str| -> PathBuf {
        let path = tmp.path().join(name);
        fs::write(&path, script).expect("write script");
        let mut perms = fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod +x");
        path
    };

    // 1. Exact matching fingerprint passes.
    let valid_json = render_build_fingerprint_json("franken_test262_runner");
    let parsed: BuildFingerprintPayload =
        serde_json::from_str(&valid_json).expect("valid fingerprint json");
    assert_eq!(parsed.build_fingerprint, BUILD_FINGERPRINT);
    assert_eq!(parsed.abi_version, SIBLING_CLI_ABI_VERSION);

    let good_bin = make_exec(
        "sibling_match",
        &format!("#!/usr/bin/env sh\nprintf '%s\\n' '{valid_json}'\n"),
    );
    let outcome = verify_sibling_binary_fingerprint(
        "frankenctl",
        "franken_test262_runner",
        &good_bin,
        BUILD_FINGERPRINT,
        SIBLING_CLI_ABI_VERSION,
        false,
    )
    .expect("matching sibling must verify");
    assert!(outcome.verified);
    assert!(!outcome.skew_overridden);
    assert_eq!(outcome.diagnostic_event["event"], "sibling_binary_verified");

    // 2. Mismatched commit/fingerprint fails closed.
    let bad_fp_bin = make_exec(
        "sibling_skewed_fp",
        "#!/usr/bin/env sh\nprintf '%s\\n' '{\"schema_version\":\"franken-engine.build-fingerprint.v1\",\"binary\":\"franken_test262_runner\",\"version\":\"0.3.0\",\"build_fingerprint\":\"deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\",\"abi_version\":\"v1\"}'\n",
    );
    let err = verify_sibling_binary_fingerprint(
        "frankenctl",
        "franken_test262_runner",
        &bad_fp_bin,
        BUILD_FINGERPRINT,
        SIBLING_CLI_ABI_VERSION,
        false,
    )
    .expect_err("skewed fingerprint must fail closed");
    assert_eq!(err.remediation, "cargo build --release --bins");
    assert_eq!(
        err.diagnostic_event()["event"],
        "sibling_binary_skew_rejected"
    );

    // 3. Mismatched ABI version fails closed even if fingerprint matches.
    let bad_abi_bin = make_exec(
        "sibling_skewed_abi",
        &format!(
            "#!/usr/bin/env sh\nprintf '%s\\n' '{{\"schema_version\":\"franken-engine.build-fingerprint.v1\",\"binary\":\"franken_test262_runner\",\"version\":\"0.3.0\",\"build_fingerprint\":\"{BUILD_FINGERPRINT}\",\"abi_version\":\"v99\"}}'\n"
        ),
    );
    let abi_err = verify_sibling_binary_fingerprint(
        "frankenctl",
        "franken_test262_runner",
        &bad_abi_bin,
        BUILD_FINGERPRINT,
        SIBLING_CLI_ABI_VERSION,
        false,
    )
    .expect_err("mismatched ABI version must fail closed");
    assert!(abi_err.reason.contains("ABI version mismatch"));

    // 4. Pre-guard stale binary rejecting --build-fingerprint fails closed.
    let stale_dec6_bin = make_exec(
        "sibling_pre_guard",
        "#!/usr/bin/env sh\necho 'unknown argument: --build-fingerprint' >&2\nexit 1\n",
    );
    let stale_err = verify_sibling_binary_fingerprint(
        "frankenctl",
        "franken_test262_runner",
        &stale_dec6_bin,
        BUILD_FINGERPRINT,
        SIBLING_CLI_ABI_VERSION,
        false,
    )
    .expect_err("stale pre-guard binary must fail closed");
    assert!(stale_err.sibling_fingerprint.is_none());

    // 5. Explicit allow_skew overrides with structured warning event.
    let override_out = verify_sibling_binary_fingerprint(
        "frankenctl",
        "franken_test262_runner",
        &bad_fp_bin,
        BUILD_FINGERPRINT,
        SIBLING_CLI_ABI_VERSION,
        true,
    )
    .expect("allow_skew must permit override");
    assert!(!override_out.verified);
    assert!(override_out.skew_overridden);
    assert_eq!(
        override_out.diagnostic_event["event"],
        "sibling_binary_skew_overridden"
    );
}
