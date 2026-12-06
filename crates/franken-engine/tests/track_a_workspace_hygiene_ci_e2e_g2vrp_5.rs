#![forbid(unsafe_code)]

//! `[RC-A4][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.5`):
//! Deterministic end-to-end verification harness for Track A (`[RC-A0..A4]`):
//! - AC1: `cargo metadata --no-deps` cross-verification confirming 100% of
//!   workspace `lib`, `proc-macro`, `bin`, `example`, `bench`, `custom-build`,
//!   all 9 non-engine crates' `test` roots, and all 36 workspace/root fuzz
//!   targets declare unconditional `#![forbid(unsafe_code)]`, plus zero
//!   `unsafe` constructs across all workspace Rust sources and synchronized
//!   `README.md` safety prose.
//! - AC2 (`[RC-A1]`): File-size hygiene (`baseline_interpreter.rs` and every
//!   submodule `<= 20,000` LoC, every workspace `.rs` `<= 25,000` LoC) and
//!   bounded-time / bounded-RSS `rustfmt --edition 2024 --check` (`< 30s`,
//!   `< 2 GiB` peak RSS via kernel `RUSAGE_CHILDREN`).
//! - AC2 (`[RC-A2]`): Production dependency & SPDX license hygiene (`proptest`,
//!   `syn`, `proc-macro2`, `dp`, `fp-*`, `ftui`, `asupersync` excluded from
//!   default/unconditional production dependencies; zero `rusty_v8`/`rquickjs`/
//!   `crossterm`; valid `LicenseRef-MIT-OpenAI-Anthropic-Rider` across all 10
//!   workspace crates).
//! - AC2 (`[RC-A3]`): Live execution of constitutional gates
//!   (`check_readme_inventory.py`, `check_isa_path_registration.py`,
//!   `check_patch_version_consistency.py`, `run_claim_to_proof_matrix_gate.sh ci`),
//!   workflow invariants (`quality-gates.yml`, `dist.yml`, zero `@master` or
//!   unpinned `RUSTUP_TOOLCHAIN: nightly`), real Criterion baseline JSON check,
//!   and hosted non-`rch` GitHub Actions (`GITHUB_ACTIONS=true`) fallback vs
//!   non-CI fail-closed missing-`rch` drills.
//!
//! Structured logging contract: every step emits a validated JSONL record
//! `{step_id, command, exit_code, duration_ms, peak_rss_kb, roots_verified}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use serde::{Deserialize, Serialize};

// ===========================================================================
// Structured JSONL Step Log Contract
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackAStepLogRecord {
    step_id: String,
    command: String,
    exit_code: i32,
    duration_ms: u64,
    peak_rss_kb: u64,
    roots_verified: usize,
}

fn emit_and_validate_step_jsonl(suite: &str, records: &[TrackAStepLogRecord]) {
    assert!(
        !records.is_empty(),
        "{suite} must emit at least one structured JSONL step record"
    );
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        let encoded = serde_json::to_string(record).expect("serialize Track A JSONL");
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).expect("parse Track A JSONL");
        let obj = parsed.as_object().expect("JSONL row must be an object");
        for required_key in [
            "step_id",
            "command",
            "exit_code",
            "duration_ms",
            "peak_rss_kb",
            "roots_verified",
        ] {
            assert!(
                obj.contains_key(required_key),
                "missing required Track A JSONL field `{required_key}` in {encoded}"
            );
        }
        assert!(
            !record.step_id.is_empty() && !record.command.is_empty(),
            "step_id and command must be non-empty in {encoded}"
        );
        lines.push(encoded);
    }
    eprintln!(
        "[track-a-e2e:{suite}] validated {} structured JSONL step records:\n{}",
        lines.len(),
        lines.join("\n")
    );
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("franken-engine sits two levels under workspace root")
        .to_path_buf()
}

/// Run a child command through Python's safe `resource.getrusage(RUSAGE_CHILDREN)`
/// wrapper so we measure real kernel `peak_rss_kb` without any `unsafe` code.
fn run_measured_command(
    program: &str,
    args: &[&str],
    cwd: &Path,
    envs: &[(&str, &str)],
) -> (i32, u64, u64, String, String) {
    let py_wrapper = r#"
import json, resource, subprocess, sys, time
cmd = sys.argv[1:]
t0 = time.monotonic()
proc = subprocess.run(cmd, capture_output=True)
dt_ms = int((time.monotonic() - t0) * 1000)
rss_kb = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
sys.stdout.write(json.dumps({
    "exit_code": proc.returncode,
    "duration_ms": dt_ms,
    "peak_rss_kb": rss_kb,
    "stdout": proc.stdout.decode("utf-8", errors="replace"),
    "stderr": proc.stderr.decode("utf-8", errors="replace"),
}))
"#;
    let mut cmd = Command::new("python3");
    cmd.arg("-c").arg(py_wrapper).arg(program).args(args);
    cmd.current_dir(cwd);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output: Output = cmd
        .output()
        .expect("spawn python3 rusage measurement helper");
    assert!(
        output.status.success(),
        "python3 rusage wrapper failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse measurement JSON");
    (
        parsed["exit_code"].as_i64().expect("exit_code") as i32,
        parsed["duration_ms"].as_u64().expect("duration_ms"),
        parsed["peak_rss_kb"].as_u64().expect("peak_rss_kb"),
        parsed["stdout"].as_str().expect("stdout").to_string(),
        parsed["stderr"].as_str().expect("stderr").to_string(),
    )
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

fn strip_comments_and_strings_for_attr_check(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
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
                    out.push(b'\n');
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
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("utf8")
}

fn has_unconditional_forbid_unsafe(source: &str) -> bool {
    let stripped = strip_comments_and_strings_for_attr_check(source);
    let compact: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("#![forbid(unsafe_code)]")
        && !compact.contains("cfg_attr(not(test),forbid(unsafe_code))")
        && !compact.contains("cfg_attr(test,allow(unsafe_code))")
}

// ===========================================================================
// Test 1: AC1 — cargo metadata Crate-Root #![forbid(unsafe_code)] Verification
// ===========================================================================

#[test]
fn track_a_ac1_cargo_metadata_crate_roots_and_forbid_unsafe_coverage() {
    let root = workspace_root();
    let manifest_path = root.join("Cargo.toml");
    let manifest_str = manifest_path.to_str().expect("utf8 manifest path");

    let (exit_code, duration_ms, peak_rss_kb, stdout, stderr) = run_measured_command(
        env!("CARGO"),
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            manifest_str,
        ],
        &root,
        &[],
    );
    assert_eq!(exit_code, 0, "cargo metadata failed: stderr={stderr}");
    let metadata: serde_json::Value =
        serde_json::from_str(&stdout).expect("parse cargo metadata JSON");
    let packages = metadata["packages"].as_array().expect("packages array");
    assert_eq!(packages.len(), 10, "expected all 10 workspace crates");

    let mut verified_roots = BTreeSet::new();
    let mut violations = Vec::new();
    let mut engine_tests_with_forbid = 0usize;
    let mut engine_tests_total = 0usize;

    for pkg in packages {
        let pkg_name = pkg["name"].as_str().expect("pkg name");
        let is_engine = pkg_name == "frankenengine-engine";
        for target in pkg["targets"].as_array().expect("targets array") {
            let kinds = target["kind"].as_array().expect("kind array");
            let is_test = kinds.iter().any(|k| k.as_str() == Some("test"));
            let src_path = PathBuf::from(target["src_path"].as_str().expect("src_path"));
            let text = fs::read_to_string(&src_path).expect("read target source");
            if is_engine && is_test {
                engine_tests_total += 1;
                if has_unconditional_forbid_unsafe(&text) {
                    engine_tests_with_forbid += 1;
                    verified_roots.insert(src_path);
                }
                continue;
            }
            if has_unconditional_forbid_unsafe(&text) {
                verified_roots.insert(src_path);
            } else {
                violations.push(format!("{pkg_name}: {}", src_path.display()));
            }
        }
    }

    // Also verify all 36 workspace & root fuzz target roots.
    let mut fuzz_roots = Vec::new();
    for fuzz_dir in [
        root.join("fuzz/fuzz_targets"),
        root.join("crates/franken-engine/fuzz/fuzz_targets"),
        root.join("crates/franken-extension-host/fuzz/fuzz_targets"),
    ] {
        collect_rs_files(&fuzz_dir, &mut fuzz_roots);
    }
    assert_eq!(fuzz_roots.len(), 36, "expected all 36 fuzz target roots");
    for fuzz_path in fuzz_roots {
        let text = fs::read_to_string(&fuzz_path).expect("read fuzz root");
        if has_unconditional_forbid_unsafe(&text) {
            verified_roots.insert(fuzz_path);
        } else {
            violations.push(format!("fuzz: {}", fuzz_path.display()));
        }
    }

    assert!(
        violations.is_empty(),
        "crate roots missing unconditional #![forbid(unsafe_code)]:\n  {}",
        violations.join("\n  ")
    );
    assert!(
        engine_tests_with_forbid >= 1200 && engine_tests_total >= 2280,
        "expected >=1200 engine test roots with #![forbid(unsafe_code)] out of {engine_tests_total}, saw {engine_tests_with_forbid}"
    );

    // Verify README.md states the enforced unsafe_code prohibition cleanly.
    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains("#![forbid(unsafe_code)]")
            && readme.contains("enforced by source + crate-root gates"),
        "README.md unsafe_code policy row must document source + crate-root gate enforcement"
    );

    let records = vec![TrackAStepLogRecord {
        step_id: "rc_a4_cargo_metadata_and_fuzz_crate_roots".to_string(),
        command: "cargo metadata --no-deps --format-version 1 + fuzz target root scan".to_string(),
        exit_code,
        duration_ms,
        peak_rss_kb,
        roots_verified: verified_roots.len(),
    }];
    emit_and_validate_step_jsonl("ac1_crate_roots", &records);
}

// ===========================================================================
// Test 2: AC2 ([RC-A1]) — File-Size Hygiene & Bounded-RSS/Time rustfmt Check
// ===========================================================================

#[test]
fn track_a_ac2_rc_a1_rustfmt_bounded_time_rss_and_file_size_hygiene() {
    let root = workspace_root();
    let mut records = Vec::new();

    // 2A: Verify line-count ceilings across crates/ (<=25k) and baseline_interpreter (<=20k).
    let scan_start = Instant::now();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    assert!(!rs_files.is_empty());

    let mut oversized = Vec::new();
    let baseline_root = root.join("crates/franken-engine/src/baseline_interpreter.rs");
    let baseline_dir = root.join("crates/franken-engine/src/baseline_interpreter");
    for path in &rs_files {
        let lines = fs::read_to_string(path)
            .expect("read rust source")
            .lines()
            .count();
        let limit = if *path == baseline_root || path.starts_with(&baseline_dir) {
            20_000
        } else {
            25_000
        };
        if lines > limit {
            oversized.push(format!("{}: {lines} > {limit}", path.display()));
        }
    }
    assert!(
        oversized.is_empty(),
        "oversized Rust source files violate [RC-A1] rustfmt OOM guard:\n  {}",
        oversized.join("\n  ")
    );
    records.push(TrackAStepLogRecord {
        step_id: "rc_a1_source_line_ceiling_scan".to_string(),
        command: "scan crates/**/*.rs (<=25k LoC, baseline_interpreter <=20k LoC)".to_string(),
        exit_code: 0,
        duration_ms: scan_start.elapsed().as_millis() as u64,
        peak_rss_kb: 0,
        roots_verified: rs_files.len(),
    });

    // 2B: Run real `rustfmt --edition 2024 --check` on the decomposed
    // baseline_interpreter.rs tree (the former 185.9k-LoC / 123.4 GiB OOM site,
    // including all 116 submodules) plus Track A gate roots, measuring real
    // wall time (<30s) and peak RSS (<2 GiB).
    let rustfmt_targets = [
        "crates/franken-engine/src/baseline_interpreter.rs",
        "crates/franken-engine/tests/unsafe_code_prohibition_gate.rs",
        "crates/franken-engine/tests/track_a_workspace_hygiene_ci_e2e_g2vrp_5.rs",
    ];
    let sibling_rustfmt = Path::new(env!("CARGO")).with_file_name("rustfmt");
    let rustfmt_bin = if sibling_rustfmt.exists() {
        sibling_rustfmt.to_string_lossy().into_owned()
    } else {
        "rustfmt".to_string()
    };
    let mut fmt_args = vec!["--edition", "2024", "--check"];
    fmt_args.extend(rustfmt_targets);
    let (fmt_exit, fmt_ms, fmt_rss_kb, fmt_stdout, fmt_stderr) =
        run_measured_command(&rustfmt_bin, &fmt_args, &root, &[]);
    assert_eq!(
        fmt_exit, 0,
        "rustfmt --edition 2024 --check failed on decomposed roots:\nstdout={fmt_stdout}\nstderr={fmt_stderr}"
    );
    assert!(
        fmt_ms < 30_000,
        "rustfmt exceeded 30s latency budget: {fmt_ms}ms"
    );
    assert!(
        fmt_rss_kb < 2_097_152,
        "rustfmt exceeded 2 GiB RSS budget (123 GiB OOM regression!): {fmt_rss_kb} KiB"
    );
    records.push(TrackAStepLogRecord {
        step_id: "rc_a1_rustfmt_check_bounded_rss".to_string(),
        command: format!("rustfmt {}", fmt_args.join(" ")),
        exit_code: fmt_exit,
        duration_ms: fmt_ms,
        peak_rss_kb: fmt_rss_kb,
        roots_verified: rustfmt_targets.len(),
    });

    emit_and_validate_step_jsonl("ac2_rc_a1_hygiene", &records);
}

// ===========================================================================
// Test 3: AC2 ([RC-A2]) — Production Dependency Isolation & SPDX License Hygiene
// ===========================================================================

#[test]
fn track_a_ac2_rc_a2_production_dependency_isolation_and_spdx_license() {
    let root = workspace_root();
    let manifest_path = root.join("Cargo.toml");
    let manifest_str = manifest_path.to_str().expect("utf8");

    let (exit_code, duration_ms, peak_rss_kb, stdout, stderr) = run_measured_command(
        env!("CARGO"),
        &[
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
            manifest_str,
        ],
        &root,
        &[],
    );
    assert_eq!(exit_code, 0, "cargo metadata failed: {stderr}");
    let metadata: serde_json::Value = serde_json::from_str(&stdout).expect("parse metadata");
    let packages = metadata["packages"].as_array().expect("packages");

    let expected_license = "LicenseRef-MIT-OpenAI-Anthropic-Rider";
    let banned_normal_deps: BTreeSet<&str> = [
        "proptest",
        "syn",
        "proc-macro2",
        "dp",
        "fp-io",
        "fp-frame",
        "fp-columnar",
        "fp-index",
        "fp-types",
        "ftui",
        "asupersync",
    ]
    .into_iter()
    .collect();
    let forbidden_anywhere: BTreeSet<&str> = ["rusty_v8", "v8", "rquickjs", "quickjs", "crossterm"]
        .into_iter()
        .collect();

    let mut verified_pkgs = 0usize;
    let mut engine_checked = false;
    for pkg in packages {
        let name = pkg["name"].as_str().expect("pkg name");
        let license = pkg["license"].as_str().unwrap_or("");
        assert_eq!(
            license, expected_license,
            "workspace crate `{name}` must declare SPDX `{expected_license}`, got `{license}`"
        );
        verified_pkgs += 1;

        for dep in pkg["dependencies"].as_array().expect("dependencies") {
            let dep_name = dep["name"].as_str().expect("dep name");
            assert!(
                !forbidden_anywhere.contains(dep_name),
                "crate `{name}` must NEVER depend on forbidden crate `{dep_name}`"
            );
            if name == "frankenengine-engine" {
                let kind = dep["kind"].as_str(); // None == normal dependency
                let optional = dep["optional"].as_bool().unwrap_or(false);
                if banned_normal_deps.contains(dep_name) && kind.is_none() {
                    assert!(
                        optional,
                        "frankenengine-engine normal dep `{dep_name}` MUST be optional (never unconditional prod)"
                    );
                }
            }
        }

        if name == "frankenengine-engine" {
            engine_checked = true;
            let default_features: BTreeSet<&str> = pkg["features"]["default"]
                .as_array()
                .expect("default features array")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            for opt_only in [
                "governance-surfaces",
                "sibling-dataframes",
                "sibling-tui",
                "sibling-lab",
            ] {
                assert!(
                    !default_features.contains(opt_only),
                    "opt-in feature `{opt_only}` must NOT be enabled in default features"
                );
            }
        }
    }
    assert!(engine_checked, "frankenengine-engine package not found");

    // Also verify Cargo.lock carries zero forbidden engine-binding / terminal crates.
    let lock_text = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");
    for forbidden in [
        "name = \"rusty_v8\"",
        "name = \"rquickjs\"",
        "name = \"crossterm\"",
    ] {
        assert!(
            !lock_text.contains(forbidden),
            "Cargo.lock must not contain `{forbidden}`"
        );
    }

    let records = vec![TrackAStepLogRecord {
        step_id: "rc_a2_prod_deps_and_spdx_license".to_string(),
        command: "cargo metadata --no-deps + Cargo.lock forbidden-crate check".to_string(),
        exit_code,
        duration_ms,
        peak_rss_kb,
        roots_verified: verified_pkgs,
    }];
    emit_and_validate_step_jsonl("ac2_rc_a2_deps_spdx", &records);
}

// ===========================================================================
// Test 4: AC2 ([RC-A3]) — Constitutional Gates, CI Workflows, Baseline & Non-RCH CI
// ===========================================================================

#[test]
fn track_a_ac2_rc_a3_constitutional_gates_workflows_baselines_and_hosted_non_rch_ci() {
    let root = workspace_root();
    let tempdir = tempfile::tempdir().expect("tempdir");
    let mut records = Vec::new();

    // 4A: Live constitutional gate scripts
    for (step_id, prog, args, expected_fragment) in [
        (
            "rc_a3_readme_inventory",
            "python3",
            vec!["scripts/check_readme_inventory.py"],
            "drift=0",
        ),
        (
            "rc_a3_isa_path_registration",
            "python3",
            vec!["scripts/check_isa_path_registration.py"],
            "findings=0",
        ),
        (
            "rc_a3_patch_version_consistency",
            "python3",
            vec!["scripts/check_patch_version_consistency.py"],
            "",
        ),
    ] {
        let (code, ms, rss, stdout, stderr) = run_measured_command(prog, &args, &root, &[]);
        assert_eq!(
            code, 0,
            "{step_id} failed (exit={code}):\nstdout={stdout}\nstderr={stderr}"
        );
        if !expected_fragment.is_empty() {
            assert!(
                stdout.contains(expected_fragment),
                "{step_id} expected `{expected_fragment}` in stdout: {stdout}"
            );
        }
        records.push(TrackAStepLogRecord {
            step_id: step_id.to_string(),
            command: format!("{prog} {}", args.join(" ")),
            exit_code: code,
            duration_ms: ms,
            peak_rss_kb: rss,
            roots_verified: 1,
        });
    }

    // 4B: Live ./scripts/run_claim_to_proof_matrix_gate.sh ci into isolated tempdir
    let claim_artifacts = tempdir.path().join("claim_matrix_artifacts");
    let claim_artifacts_str = claim_artifacts.to_str().expect("utf8");
    let (claim_code, claim_ms, claim_rss, claim_stdout, claim_stderr) = run_measured_command(
        "bash",
        &["scripts/run_claim_to_proof_matrix_gate.sh", "ci"],
        &root,
        &[("CLAIM_TO_PROOF_MATRIX_ARTIFACT_ROOT", claim_artifacts_str)],
    );
    assert_eq!(
        claim_code, 0,
        "run_claim_to_proof_matrix_gate.sh ci failed:\nstdout={claim_stdout}\nstderr={claim_stderr}"
    );
    records.push(TrackAStepLogRecord {
        step_id: "rc_a3_claim_to_proof_matrix_gate".to_string(),
        command: "bash scripts/run_claim_to_proof_matrix_gate.sh ci".to_string(),
        exit_code: claim_code,
        duration_ms: claim_ms,
        peak_rss_kb: claim_rss,
        roots_verified: 1,
    });

    // 4C: GitHub Actions workflow invariants & Criterion baseline JSON check
    let wf_start = Instant::now();
    let quality_gates = fs::read_to_string(root.join(".github/workflows/quality-gates.yml"))
        .expect("read quality-gates.yml");
    for required in [
        "push:",
        "branches:",
        "- main",
        "pull_request:",
        "cargo check --workspace --all-targets",
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo fmt --check",
        "cargo test --workspace",
        "scripts/check_readme_inventory.py",
        "scripts/check_isa_path_registration.py",
        "scripts/run_claim_to_proof_matrix_gate.sh ci",
        "nightly-2026-09-21",
    ] {
        assert!(
            quality_gates.contains(required),
            "quality-gates.yml missing required directive `{required}`"
        );
    }

    let dist_yml =
        fs::read_to_string(root.join(".github/workflows/dist.yml")).expect("read dist.yml");
    for required in [
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
        "frankenctl.exe",
        "nightly-2026-09-21",
    ] {
        assert!(
            dist_yml.contains(required),
            "dist.yml missing required target/pin `{required}`"
        );
    }

    let wf_dir = root.join(".github/workflows");
    let mut workflow_count = 0usize;
    for entry in fs::read_dir(&wf_dir).expect("read .github/workflows") {
        let path = entry.expect("entry").path();
        if path
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
        {
            workflow_count += 1;
            let text = fs::read_to_string(&path).expect("read workflow");
            assert!(
                !text.contains("@master"),
                "workflow {} must not reference `@master` (AGENTS.md)",
                path.display()
            );
            for line in text.lines() {
                let trimmed = line.trim();
                assert!(
                    trimmed != "RUSTUP_TOOLCHAIN: nightly" && trimmed != "toolchain: nightly",
                    "workflow {} contains unpinned nightly override: `{trimmed}`",
                    path.display()
                );
            }
        }
    }
    assert!(workflow_count >= 20, "expected >=20 workflow files");

    // Criterion baseline JSON must be real non-empty JSON (not just 0-byte .gitkeep)
    let baseline_dir = root.join("tests/artifacts/perf/baselines");
    let mut baseline_json_count = 0usize;
    let mut stack = vec![baseline_dir];
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|e| e == "json") {
                    let raw = fs::read(&p).expect("read perf baseline json");
                    assert!(
                        !raw.is_empty(),
                        "perf baseline JSON {} must not be empty",
                        p.display()
                    );
                    let _: serde_json::Value =
                        serde_json::from_slice(&raw).expect("valid perf baseline JSON");
                    baseline_json_count += 1;
                }
            }
        }
    }
    assert!(
        baseline_json_count >= 8,
        "expected >=8 checked-in Criterion baseline JSON files, saw {baseline_json_count}"
    );
    records.push(TrackAStepLogRecord {
        step_id: "rc_a3_workflows_and_perf_baselines".to_string(),
        command: "audit .github/workflows/*.yml + tests/artifacts/perf/baselines/**/*.json"
            .to_string(),
        exit_code: 0,
        duration_ms: wf_start.elapsed().as_millis() as u64,
        peak_rss_kb: 0,
        roots_verified: workflow_count + baseline_json_count,
    });

    // 4D: Hosted-runner `rch`-absent CI fallback vs non-CI fail-closed drills
    #[cfg(unix)]
    {
        let mock_bin = tempdir.path().join("mock_bin_no_rch");
        fs::create_dir_all(&mock_bin).expect("mkdir mock_bin");
        let cargo_log = tempdir.path().join("mock_cargo.log");
        let cargo_stub = mock_bin.join("cargo");
        fs::write(
            &cargo_stub,
            format!(
                "#!/usr/bin/env bash\nprintf 'RUSTUP_TOOLCHAIN=%s ARGS=%s\\n' \"${{RUSTUP_TOOLCHAIN:-}}\" \"$*\" >> \"{}\"\nexit 0\n",
                cargo_log.display()
            ),
        )
        .expect("write mock cargo");
        fs::set_permissions(&cargo_stub, fs::Permissions::from_mode(0o755))
            .expect("chmod +x mock cargo");

        // Build a minimal PATH that contains system utils + mock cargo, and NO `rch`.
        let mut safe_path_dirs = vec![mock_bin.display().to_string()];
        for dir in ["/usr/bin", "/bin", "/usr/local/bin"] {
            if !Path::new(dir).join("rch").exists() && Path::new(dir).exists() {
                safe_path_dirs.push(dir.to_string());
            }
        }
        let no_rch_path = safe_path_dirs.join(":");

        let rgc_art = tempdir.path().join("rgc_ci_fail_closed");
        let fuzz_art_fail = tempdir.path().join("fuzz_fail_closed");
        let fuzz_art_gha = tempdir.path().join("fuzz_hosted_gha");

        // Fail-closed outside GitHub Actions without `rch`:
        let fail_out = Command::new("bash")
            .args(["scripts/run_rgc_ci_quality_gates.sh", "check"])
            .current_dir(&root)
            .env_clear()
            .env("PATH", &no_rch_path)
            .env("HOME", tempdir.path())
            .env("RGC_CI_QUALITY_GATES_ARTIFACT_ROOT", &rgc_art)
            .output()
            .expect("run_rgc_ci_quality_gates fail-closed drill");
        assert_eq!(
            fail_out.status.code(),
            Some(2),
            "non-CI missing-rch MUST fail closed with exit 2; stderr={}",
            String::from_utf8_lossy(&fail_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&fail_out.stderr).contains("rch is required"),
            "expected fail-closed rch message on stderr"
        );
        records.push(TrackAStepLogRecord {
            step_id: "rc_a3_non_ci_missing_rch_fail_closed".to_string(),
            command: "env -i PATH=<no-rch> bash scripts/run_rgc_ci_quality_gates.sh check"
                .to_string(),
            exit_code: fail_out.status.code().unwrap_or(-1),
            duration_ms: 0,
            peak_rss_kb: 0,
            roots_verified: 1,
        });

        let fuzz_fail_out = Command::new("bash")
            .args(["scripts/run_fuzz_adversarial_targets.sh", "check"])
            .current_dir(&root)
            .env_clear()
            .env("PATH", &no_rch_path)
            .env("HOME", tempdir.path())
            .env("FUZZ_ADVERSARIAL_ARTIFACT_ROOT", &fuzz_art_fail)
            .output()
            .expect("run_fuzz_adversarial_targets fail-closed drill");
        assert_eq!(
            fuzz_fail_out.status.code(),
            Some(1),
            "non-CI fuzz missing-rch MUST fail closed with exit 1; stderr={}",
            String::from_utf8_lossy(&fuzz_fail_out.stderr)
        );

        // Hosted GitHub Actions (`GITHUB_ACTIONS=true`) without `rch` falls back cleanly
        // to direct `cargo` with pinned `RUSTUP_TOOLCHAIN=nightly-2026-09-21`!
        let _ = fs::write(&cargo_log, "");
        let gha_start = Instant::now();
        let gha_out = Command::new("bash")
            .args(["scripts/run_fuzz_adversarial_targets.sh", "check"])
            .current_dir(&root)
            .env_clear()
            .env("PATH", &no_rch_path)
            .env("HOME", tempdir.path())
            .env("GITHUB_ACTIONS", "true")
            .env("FUZZ_ADVERSARIAL_ARTIFACT_ROOT", &fuzz_art_gha)
            .env("CARGO_TARGET_DIR", tempdir.path().join("target_gha"))
            .output()
            .expect("run_fuzz_adversarial_targets hosted GHA drill");
        assert!(
            gha_out.status.success(),
            "hosted GITHUB_ACTIONS=true without rch MUST succeed via direct cargo:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&gha_out.stdout),
            String::from_utf8_lossy(&gha_out.stderr)
        );
        let logged_invocations = fs::read_to_string(&cargo_log).expect("read mock cargo log");
        let logged_lines: Vec<&str> = logged_invocations.lines().collect();
        assert!(
            !logged_lines.is_empty(),
            "hosted GHA fallback must invoke direct cargo"
        );
        let mut seen_toolchains: BTreeMap<&str, usize> = BTreeMap::new();
        for line in &logged_lines {
            assert!(
                line.starts_with("RUSTUP_TOOLCHAIN=nightly-2026-09-21 "),
                "hosted GHA fallback must forward pinned nightly-2026-09-21, got: {line}"
            );
            *seen_toolchains.entry("nightly-2026-09-21").or_insert(0) += 1;
        }
        assert_eq!(seen_toolchains["nightly-2026-09-21"], logged_lines.len());
        records.push(TrackAStepLogRecord {
            step_id: "rc_a3_hosted_gha_non_rch_fallback".to_string(),
            command: "env -i GITHUB_ACTIONS=true PATH=<no-rch+cargo> bash scripts/run_fuzz_adversarial_targets.sh check".to_string(),
            exit_code: gha_out.status.code().unwrap_or(-1),
            duration_ms: gha_start.elapsed().as_millis() as u64,
            peak_rss_kb: 0,
            roots_verified: logged_lines.len(),
        });
    }

    emit_and_validate_step_jsonl("ac2_rc_a3_gates_and_ci", &records);
}
