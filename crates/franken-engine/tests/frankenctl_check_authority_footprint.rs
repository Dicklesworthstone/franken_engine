//! Integration tests for `frankenctl check <file>` — per-span authority
//! footprint (E5.T1, `bd-fqlfw.5.1`).
//!
//! These drive the shipped binary end-to-end (no mocks): a fixture with a known
//! ambient-authority read must produce a span-accurate `error[FE-CAP-0001]`
//! diagnostic and the correct minimal capability set, and `--format json` must
//! be byte-deterministic and content-addressed.
#![forbid(unsafe_code)]

use std::fs;
use std::process::{Command, Output};

use tempfile::tempdir;

fn run_check(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("check")
        .args(args)
        .output()
        .expect("frankenctl check should execute")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn check_reports_span_accurate_ambient_authority_read() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("ext.js");
    // Possessing `process.env` is the ambient-authority read, on line 2.
    fs::write(
        &fixture,
        "const greeting = \"hello\";\nconst secret = process.env;\n",
    )
    .expect("write fixture");

    let output = run_check(&[fixture.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "ambient read => findings present => exit 1\nstdout={}\nstderr={}",
        stdout_of(&output),
        String::from_utf8_lossy(&output.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_str(&stdout_of(&output)).expect("--format json emits a JSON report");

    assert_eq!(
        report["schema_version"],
        "franken-engine.authority-footprint.v1"
    );
    assert_eq!(report["analyzable"], true);

    // E5.T4 completeness marker: lowering fail-closed at the first ambient
    // access, so the analysis is explicitly bounded (not silently exhaustive).
    assert_eq!(
        report["analysis_completeness"], "bounded_at_first_violation",
        "analysis is explicitly bounded at the first ambient violation"
    );

    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1, "first ambient violation is reported");
    assert_eq!(findings[0]["error_code"], "FE-CAP-0001");
    assert_eq!(findings[0]["accessor"], "process.env");
    assert_eq!(findings[0]["implied_capability"], "EnvRead");
    // E5.T4 per-finding confidence marker: this is an enforcer-mirrored
    // determination, never a heuristic guess.
    assert_eq!(findings[0]["confidence"], "definite");
    // Span-accurate: the diagnostic points at line 2 (`process.env`).
    assert_eq!(
        findings[0]["location"]["start_line"], 2,
        "process.env is on line 2"
    );

    // Correct minimal capability set: exactly {EnvRead}.
    let caps = report["required_capabilities"]
        .as_array()
        .expect("required_capabilities array");
    assert_eq!(caps.len(), 1, "minimal capability set has one entry");
    assert_eq!(caps[0]["capability"], "EnvRead");
}

#[test]
fn check_json_output_is_deterministic() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("ext.js");
    fs::write(&fixture, "const secret = process.env;\n").expect("write fixture");

    let first = run_check(&[fixture.to_str().unwrap(), "--format", "json"]);
    let second = run_check(&[fixture.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        first.stdout, second.stdout,
        "`check --format json` must be byte-identical across runs"
    );
}

#[test]
fn check_writes_content_addressed_bundle() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("ext.js");
    fs::write(&fixture, "const secret = process.env;\n").expect("write fixture");
    let bundle = dir.path().join("bundle");

    let output = run_check(&[
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1));

    let manifest =
        fs::read_to_string(bundle.join("run_manifest.json")).expect("run_manifest.json is written");
    let manifest_json: serde_json::Value =
        serde_json::from_str(&manifest).expect("run_manifest.json is valid JSON");
    let report_sha = manifest_json["report_sha256"]
        .as_str()
        .expect("report_sha256 present");
    assert!(!report_sha.is_empty(), "report is content-addressed");

    let events = fs::read_to_string(bundle.join("events.jsonl")).expect("events.jsonl is written");
    let lines: Vec<&str> = events.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(lines.len(), 1, "one finding => one event line");
    let event: serde_json::Value =
        serde_json::from_str(lines[0]).expect("events.jsonl lines are valid JSON");
    assert_eq!(event["error_code"], "FE-CAP-0001");
}

#[test]
fn check_pure_computation_is_clean_exit_zero() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("pure.js");
    fs::write(&fixture, "const a = 1;\nconst b = a + 2;\n").expect("write fixture");

    let output = run_check(&[fixture.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "pure arithmetic uses no ambient authority => clean => exit 0\nstdout={}",
        stdout_of(&output)
    );
    let report: serde_json::Value = serde_json::from_str(&stdout_of(&output)).expect("json report");
    assert_eq!(report["analyzable"], true);
    assert_eq!(
        report["findings"].as_array().map(Vec::len),
        Some(0),
        "no authority/IFC findings for pure arithmetic"
    );
}

#[test]
fn check_unparseable_source_fails_closed_exit_two() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("broken.js");
    // Unterminated string literal: a hard lexer/parse error.
    fs::write(&fixture, "const x = \"unterminated;\n").expect("write fixture");

    let output = run_check(&[fixture.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "unanalyzable source must fail closed with exit 2\nstdout={}",
        stdout_of(&output)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout_of(&output)).expect("json report even when fail-closed");
    assert_eq!(report["analyzable"], false);
    assert_eq!(
        report["analysis_completeness"], "unanalyzable",
        "unanalyzable source is explicitly marked, never silently passed"
    );
    assert!(
        report["fail_closed_reason"].is_string(),
        "fail_closed_reason explains why analysis refused"
    );
}

#[test]
fn check_reports_a_named_environment_read_that_run_answers_from_an_empty_environment() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("named-env.js");
    let bundle = dir.path().join("bundle");
    fs::write(&fixture, "process.env.HOME;").expect("write fixture");
    let output = run_check(&[
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout_of(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    assert_eq!(report["analysis_completeness"], "complete");
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["error_code"], "FE-CAP-0004");
    assert_eq!(report["findings"][0]["implied_capability"], "EnvRead");
    assert_eq!(
        report["capability_policy"]["denied_requirements"][0]["capability"],
        "EnvRead"
    );
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(bundle.join("run_manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest, report);
    let events = fs::read_to_string(bundle.join("events.jsonl")).unwrap();
    let event: serde_json::Value = serde_json::from_str(events.trim()).unwrap();
    assert_eq!(event["error_code"], "FE-CAP-0004");

    // The variable is set for the command, and the program does not see it.
    let run = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .env("HOME", "/of-the-command")
        .args([
            "run",
            "--input",
            fixture.to_str().unwrap(),
            "--extension-id",
            "check-run-environment-policy",
        ])
        .output()
        .expect("run should execute");
    assert_eq!(run.status.code(), Some(0), "{}", stdout_of(&run));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).expect("run report");
    assert_eq!(report["execution_value"], "undefined");
    assert!(!stdout_of(&run).contains("/of-the-command"));
}

#[test]
fn check_explicit_policies_change_only_capability_preflight() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("policy.js");
    let policy = dir.path().join("policy.json");
    fs::write(
        &policy,
        r#"{"policy_id":"named-environment","granted_capabilities":["EnvRead"]}"#,
    )
    .expect("write policy");
    fs::write(&fixture, "process.env.HOME;").expect("write fixture");
    let args = [
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--policy",
        policy.to_str().unwrap(),
    ];
    let first = run_check(&args);
    assert_eq!(first.status.code(), Some(0), "{}", stdout_of(&first));
    let second = run_check(&args);
    assert_eq!(
        first.stdout, second.stdout,
        "policy-bound reports are deterministic"
    );
    let report: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(
        report["capability_policy"]["policy_id"],
        "named-environment"
    );
    assert!(
        report["capability_policy"]["denied_requirements"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    fs::write(&fixture, "process.env;").expect("write raw ambient fixture");
    let ambient = run_check(&args);
    assert_eq!(ambient.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&ambient.stdout).unwrap();
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["error_code"], "FE-CAP-0001");

    fs::write(&fixture, "console.log('hello');").expect("write console fixture");
    assert_eq!(
        run_check(&[fixture.to_str().unwrap(), "--format", "json"])
            .status
            .code(),
        Some(0)
    );
    let strict = run_check(&[
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--policy",
        "strict",
    ]);
    assert_eq!(strict.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&strict.stdout).unwrap();
    assert_eq!(report["findings"][0]["error_code"], "FE-CAP-0004");
    assert_eq!(report["findings"][0]["implied_capability"], "Console");
    fs::write(&fixture, "1 + 2;").expect("write pure fixture");
    assert_eq!(
        run_check(&[fixture.to_str().unwrap(), "--policy", "strict"])
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn check_preserves_registered_promise_and_generator_policy_behavior() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("internal.js");
    let policy = dir.path().join("policy.json");
    fs::write(
        &policy,
        serde_json::to_vec(&serde_json::json!({
            "policy_id": "all-known-capabilities",
            "granted_capabilities": frankenengine_engine::capability::CapabilityProfile::full()
                .capabilities(),
        }))
        .expect("serialize explicit grants"),
    )
    .expect("write policy");

    for (source, goal, internal_tag, needs_filesystem) in [
        (
            "function* values() { yield 1; } values();",
            "script",
            "generator:prologue",
            false,
        ),
        (
            "import { writeFile } from 'node:fs/promises'; writeFile('result.txt', 'payload');",
            "module",
            "promise:resolve",
            true,
        ),
    ] {
        fs::write(&fixture, source).expect("write real source fixture");
        for selected_policy in ["default", "strict", policy.to_str().unwrap()] {
            let output = run_check(&[
                fixture.to_str().unwrap(),
                "--goal",
                goal,
                "--format",
                "json",
                "--policy",
                selected_policy,
            ]);
            let denied_host_authority =
                needs_filesystem && selected_policy != policy.to_str().unwrap();
            assert_eq!(
                output.status.code(),
                Some(i32::from(denied_host_authority)),
                "source={source}, goal={goal}, policy={selected_policy}, stdout={}, stderr={}",
                stdout_of(&output),
                String::from_utf8_lossy(&output.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
            if needs_filesystem {
                // This direct ESM fs/promises call lowers to fs:write plus
                // promise:resolve (bypassing the CJS ambient-require gate). A plain
                // Promise.resolve expression uses a first-class global and would
                // not exercise this regression.
                assert!(
                    report["required_capabilities"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|entry| {
                            entry["capability_tag"] == internal_tag && entry["capability"].is_null()
                        }),
                    "fixture must exercise the registered authority-free operation {internal_tag}; got {:?}",
                    report["required_capabilities"]
                );
            }
            let denied = report["capability_policy"]["denied_requirements"]
                .as_array()
                .unwrap();
            assert!(
                denied
                    .iter()
                    .all(|entry| entry["capability_tag"] != internal_tag)
            );
            if denied_host_authority {
                assert!(denied.iter().any(|entry| entry["capability"] == "FsWrite"));
            } else {
                assert!(denied.is_empty());
            }
        }
    }
}

#[test]
fn check_rejects_invalid_policy_manifests_without_falling_back_to_default() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("pure.js");
    let policy = dir.path().join("policy.json");
    fs::write(&fixture, "42;").expect("write fixture");
    for invalid in [
        r#"{"policy_id":"typo","granted_capabilities":["EnvReed"]}"#,
        r#"{"policy_id":"missing-grants"}"#,
        r#"{"policy_id":" ","granted_capabilities":[]}"#,
        r#"{"policy_id":"unknown-field","granted_capabilities":[],"extra":true}"#,
        "not json",
    ] {
        fs::write(&policy, invalid).expect("write invalid policy");
        let output = run_check(&[
            fixture.to_str().unwrap(),
            "--format",
            "json",
            "--policy",
            policy.to_str().unwrap(),
        ]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "accepted invalid policy {invalid}"
        );
        assert!(
            output.stdout.is_empty(),
            "invalid policy must not emit a clean report"
        );
        assert!(
            !output.stderr.is_empty(),
            "invalid policy must explain its refusal"
        );
    }
}

#[test]
fn check_default_module_policy_uses_run_module_grants() {
    let dir = tempdir().expect("tempdir");
    let fixture = dir.path().join("entry.mjs");
    fs::write(&fixture, "export const answer = 42;").expect("write module fixture");
    let output = run_check(&[
        fixture.to_str().unwrap(),
        "--format",
        "json",
        "--goal",
        "module",
    ]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout_of(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let grants = report["capability_policy"]["granted_capabilities"]
        .as_array()
        .unwrap();
    assert!(grants.iter().any(|capability| capability == "ModuleLoad"));
    assert!(grants.iter().any(|capability| capability == "Console"));
    assert!(!grants.iter().any(|capability| capability == "EnvRead"));
}

/// Without --goal, `check` must read a file as `run` will, or its answer is
/// about a different program (kbhh6.3).
#[test]
fn check_reads_a_file_with_the_goal_that_run_uses() {
    let dir = tempdir().expect("tempdir");
    let cases = [
        ("entry.mjs", "export const answer = 42;\n", "module", true),
        ("entry.cjs", "module.exports = 42;\n", "script", true),
        ("entry.js", "module.exports = 42;\n", "script", true),
        ("syntax.js", "export const answer = 42;\n", "module", true),
        ("page.jsm", "globalThis.answer = 42;\n", "script", false),
    ];
    for (name, source, goal, loads_modules) in cases {
        let file = dir.path().join(name);
        fs::write(&file, source).expect("write program");
        let file = file.to_str().unwrap();
        let output = run_check(&[file, "--format", "json"]);
        assert_eq!(output.status.code(), Some(0), "{}", stdout_of(&output));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["parse_goal"], goal, "{name}");
        let grants = report["capability_policy"]["granted_capabilities"]
            .as_array()
            .unwrap();
        assert_eq!(
            grants.iter().any(|capability| capability == "ModuleLoad"),
            loads_modules,
            "{name}"
        );
        let ran = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["run", "--input", file, "--extension-id", "goal"])
            .output()
            .expect("frankenctl run should execute");
        assert_eq!(ran.status.code(), Some(0), "{name}");
    }
}
