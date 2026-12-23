//! Failed executions retain a signed, exact prefix without certifying success
//! or repeating host effects. These tests drive the actual CLI and filesystem.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use frankenengine_engine::execution_orchestrator::FailedExecutionReplayContext;
use serde_json::Value;
#[cfg(unix)]
use serde_json::json;

fn directory(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "fe_failed_replay_{label}_{}_{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("directory");
    dir
}

fn cli(dir: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .current_dir(dir)
        .args(arguments)
        .output()
        .expect("execute frankenctl")
}

#[cfg(unix)]
fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec(value).expect("JSON")).expect("write JSON");
}

fn failure_report(output: &Output, path: &Path) -> Value {
    assert_eq!(
        output.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let report: Value =
        serde_json::from_slice(&fs::read(path).expect("failure report")).expect("report JSON");
    assert_eq!(
        report,
        serde_json::from_slice::<Value>(&output.stdout).expect("stdout JSON")
    );
    assert!(report["committed_evidence_chain"].is_object());
    assert!(report["replay_input_signature"].is_object());
    assert!(report["replay_input"]["execution"].is_object());
    assert!(report.get("ir4_witness").is_none());
    report
}

fn replay(dir: &Path, path: &Path, original: &Value, authenticated: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_frankenctl"));
    command.current_dir(dir).args([
        "replay",
        "run",
        "--trace",
        path.to_str().expect("path"),
        "--mode",
        "strict",
    ]);
    if authenticated {
        command
            .arg("--trust-snapshot")
            .arg(dir.join("trust.json"))
            .args([
                "--expected-trust-digest",
                original["evidence_trust_snapshot_digest"]
                    .as_str()
                    .expect("independent pin"),
            ]);
    }
    command.output().expect("replay CLI")
}

fn assert_exact_replay(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("replay report");
    assert_eq!(report["complete"], true);
    assert_eq!(report["decisions_match"], true);
    assert_eq!(report["failed_execution_content_match"], true);
    assert_eq!(report["ir3_hash_match"], true);
    assert_eq!(report["randomness_transcript_match"], true);
    assert_eq!(report["divergence_count"], 0);
    assert!(report.get("unsigned_execution_content_match").is_none());
    report
}

#[cfg(unix)]
fn quota_failure(dir: &Path) -> (PathBuf, Value) {
    fs::create_dir(dir.join("root")).expect("sandbox root");
    write_json(
        &dir.join("manifest.json"),
        &json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "failed-replay-agent",
            "tool_grants": [
                {"tool_name": "write_file", "capability_tag": "fs_write"},
                {"tool_name": "js_builtins", "capability_tag": "builtin"}
            ],
            "host_io_root": dir.join("root"),
            "host_io_budget": {"requests": 1, "request_bytes": 4096, "max_in_flight": 1}
        }),
    );
    fs::write(
        dir.join("agent.js"),
        "const fs = require('fs'); console.log('before', Math.random(), Date.now()); \
         fs.writeFileSync('output.txt', 'authorized prefix'); \
         try { fs.writeFileSync('output.txt', 'must not overwrite'); } \
         catch (e) { console.log('must not catch'); } console.log('must not continue');",
    )
    .expect("source");
    let output = cli(
        dir,
        &[
            "agent-sandbox",
            "--manifest",
            "manifest.json",
            "--input",
            "agent.js",
            "--emit-evidence-trust",
            "trust.json",
            "--out",
            "failure.json",
        ],
    );
    let path = dir.join("failure.json");
    let report = failure_report(&output, &path);
    assert_eq!(report["outcome"], "execution_failed");
    assert_eq!(report["command"], "agent-sandbox");
    let execution = &report["replay_input"]["execution"];
    assert!(
        execution["error"]["InternalError"]["details"]
            .as_str()
            .expect("typed quota error")
            .contains("HOST_IO_REQUEST_BUDGET_EXHAUSTED")
    );
    assert_eq!(
        execution["console_output"]
            .as_array()
            .expect("console")
            .len(),
        1
    );
    assert!(
        execution["console_output"][0]["message"]
            .as_str()
            .expect("prefix")
            .starts_with("before ")
    );
    assert!(
        execution["instructions_executed"]
            .as_u64()
            .expect("instructions")
            > 0
    );
    assert_eq!(
        execution["host_effect_transcript"]
            .as_array()
            .expect("effects")
            .len(),
        2
    );
    assert_eq!(
        fs::read_to_string(dir.join("root/output.txt")).expect("real write"),
        "authorized prefix"
    );
    (path, report)
}

#[test]
#[cfg(unix)]
fn quota_failure_replays_with_pinned_trust_without_reopening_the_live_root() {
    let dir = directory("quota");
    let (path, report) = quota_failure(&dir);
    fs::rename(dir.join("root"), dir.join("retained-root")).expect("retain original root");
    fs::create_dir(dir.join("root")).expect("replacement root");
    fs::write(dir.join("root/output.txt"), "replacement canary").expect("canary");
    let replayed = assert_exact_replay(&replay(&dir, &path, &report, true));
    assert_eq!(replayed["evidence_authenticated"], true);
    assert_eq!(
        fs::read_to_string(dir.join("root/output.txt")).expect("replacement"),
        "replacement canary"
    );
    assert_eq!(
        fs::read_to_string(dir.join("retained-root/output.txt")).expect("original"),
        "authorized prefix"
    );

    // The root can also be entirely absent: replay needs only recorded effects.
    fs::rename(dir.join("root"), dir.join("retained-canary")).expect("retain replacement");
    assert_exact_replay(&replay(&dir, &path, &report, true));
    assert!(!dir.join("root").exists());
}

#[test]
#[cfg(unix)]
fn authenticated_failure_replay_rejects_changed_effects_error_console_and_authority() {
    let dir = directory("tampering");
    let (_, report) = quota_failure(&dir);
    let mut variants = Vec::new();
    let mut changed = report.clone();
    changed["replay_input"]["execution"]["host_effect_transcript"]
        .as_array_mut()
        .expect("effects")
        .pop();
    variants.push(changed);
    let mut changed = report.clone();
    changed["replay_input"]["execution"]["error"]["InternalError"]["details"] =
        json!("a different failure");
    variants.push(changed);
    let mut changed = report.clone();
    changed["replay_input"]["execution"]["console_output"][0]["message"] = json!("forged prefix");
    variants.push(changed);
    let mut changed = report.clone();
    changed["replay_input"]["agent_sandbox_manifest"]["host_io_budget"]["requests"] = json!(100);
    variants.push(changed);
    let mut changed = report.clone();
    changed["replay_input"]["capabilities"]
        .as_array_mut()
        .expect("grants")
        .push(json!("net"));
    variants.push(changed);
    for (index, variant) in variants.iter().enumerate() {
        let path = dir.join(format!("tampered-{index}.json"));
        write_json(&path, variant);
        let output = replay(&dir, &path, &report, true);
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("authentication failed before re-execution"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(
        fs::read_to_string(dir.join("root/output.txt")).expect("retained write"),
        "authorized prefix"
    );
}

#[test]
#[cfg(unix)]
fn matching_primary_error_does_not_hide_an_unconsumed_recorded_effect() {
    let dir = directory("leftover");
    let (_, report) = quota_failure(&dir);
    let mut changed = report.clone();
    let effects = changed["replay_input"]["execution"]["host_effect_transcript"]
        .as_array_mut()
        .expect("effects");
    effects.push(effects[0].clone());
    let execution: FailedExecutionReplayContext =
        serde_json::from_value(changed["replay_input"]["execution"].clone())
            .expect("typed context");
    // Deliberately exercise unauthenticated strict re-execution. Rebind the
    // claimant's commitment so only exact recorder finalization can reject it.
    changed["committed_evidence_chain"]["entries"][0]["metadata"]["failed_execution_context_hash"] =
        json!(execution.content_hash().expect("context hash").to_hex());
    let path = dir.join("extra-effect.json");
    write_json(&path, &changed);
    let output = replay(&dir, &path, &report, false);
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("strict re-execution divergence"), "{error}");
    assert!(error.contains("exact failure prefix"), "{error}");
    assert_eq!(
        fs::read_to_string(dir.join("root/output.txt")).expect("unchanged write"),
        "authorized prefix"
    );
}

#[test]
fn instruction_budget_failure_replays_the_partial_clock_randomness_and_console_trace() {
    let dir = directory("instructions");
    fs::write(
        dir.join("budget.js"),
        "console.log('prefix', Date.now(), Math.random(), performance.now(), performance.now()); while (true) {}",
    )
    .expect("source");
    let output = cli(
        &dir,
        &[
            "run",
            "--input",
            "budget.js",
            "--extension-id",
            "failed-budget",
            "--instruction-budget",
            "5000",
            "--clock-epoch",
            "12345000",
            "--emit-evidence-trust",
            "trust.json",
            "--out",
            "failure.json",
        ],
    );
    let path = dir.join("failure.json");
    let report = failure_report(&output, &path);
    let execution = &report["replay_input"]["execution"];
    assert!(execution["error"]["BudgetExhausted"].is_object());
    assert_eq!(report["replay_input"]["clock_epoch_ms"], 12345000);
    let console_entries = execution["console_output"]
        .as_array()
        .expect("captured partial console output");
    assert_eq!(console_entries.len(), 1);
    let message = console_entries[0]["message"]
        .as_str()
        .expect("console message");
    let parts: Vec<&str> = message.split_whitespace().collect();
    assert_eq!(parts.len(), 5, "unexpected console line: {message}");
    assert_eq!(parts[0], "prefix");
    let observed_clock_ms: u64 = parts[1].parse().expect("Date.now() virtual clock ms");
    assert!(
        (12345000..12346000).contains(&observed_clock_ms),
        "Date.now() should advance from --clock-epoch 12345000, got {observed_clock_ms}"
    );
    let observed_random: f64 = parts[2].parse().expect("Math.random() value");
    assert!((0.0..1.0).contains(&observed_random));
    assert!(
        execution["randomness_transcript"]["deterministic_witness"]["event_count"]
            .as_u64()
            .expect("folded deterministic witness count")
            >= 2
    );
    let replayed = assert_exact_replay(&replay(&dir, &path, &report, true));
    assert_eq!(replayed["evidence_authenticated"], true);
    let event_count = replayed["event_count"].as_u64().expect("events");
    assert!(event_count >= 2);
    assert_eq!(replayed["replayed_events"].as_u64(), Some(event_count));
}

#[test]
fn failed_commonjs_replay_detects_changed_consumed_module_bytes() {
    let dir = directory("modules");
    fs::write(dir.join("dep.cjs"), "module.exports = 7;").expect("dependency");
    fs::write(
        dir.join("main.cjs"),
        "console.log(require('./dep.cjs')); throw new Error('terminal');",
    )
    .expect("entry");
    let output = cli(
        &dir,
        &[
            "run",
            "--input",
            "main.cjs",
            "--extension-id",
            "failed-module",
            "--goal",
            "commonjs",
            "--module-root",
            ".",
            "--emit-evidence-trust",
            "trust.json",
            "--out",
            "failure.json",
        ],
    );
    let path = dir.join("failure.json");
    let report = failure_report(&output, &path);
    assert!(
        report["replay_input"]["execution"]["imported_module_hashes"]
            .as_object()
            .expect("module hashes")
            .keys()
            .any(|path| path.ends_with("dep.cjs"))
    );
    assert_exact_replay(&replay(&dir, &path, &report, true));
    fs::write(dir.join("dep.cjs"), "module.exports = 8;").expect("change imported bytes");
    let rejected = replay(&dir, &path, &report, true);
    assert_eq!(rejected.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("strict re-execution divergence"));
}

/// The `error` text says what failed and where. A program from the cache and
/// the safe-mode lane say the same (bd-avsie).
#[test]
fn a_failure_names_the_callee_and_its_place() {
    let dir = directory("place");
    let call = "const o = {};\nfunction go() {\n  o.f();\n}\n";
    for (name, tail, what, place) in [
        (
            "call",
            "go();\n",
            "TypeError: o.f is not a function",
            "at go (",
        ),
        (
            "callback",
            "[1].map((x) => x.y.z);\n",
            "TypeError: Cannot read properties of undefined (reading 'z')",
            "at <anonymous> (",
        ),
        (
            "caught",
            "try { [1].map(go); } catch { }\n\n o.g();\n",
            "TypeError: o.g is not a function",
            "at <anonymous> (",
        ),
        (
            "thrown",
            "function fail() {\n  throw new RangeError('mine');\n}\nfail();\n",
            "RangeError: mine",
            "at fail (",
        ),
        (
            "async",
            "async function work() {\n  await null; o.f();\n}\nwork();\n",
            "TypeError: o.f is not a function",
            "at work (",
        ),
    ] {
        let line = match name {
            "call" => 3,
            "callback" => 5,
            "caught" => 7,
            _ => 6,
        };
        let file = format!("{name}.js");
        fs::write(dir.join(&file), format!("{call}{tail}")).expect("program");
        let mut texts = Vec::new();
        for flags in [&[][..], &[], &["--safe-mode"]] {
            let mut arguments = vec!["run", "--input", &file, "--extension-id", "place"];
            arguments.extend(flags);
            arguments.extend([
                "--emit-evidence-trust",
                "trust.json",
                "--out",
                "failure.json",
            ]);
            let output = cli(&dir, &arguments);
            let path = dir.join("failure.json");
            let report = failure_report(&output, &path);
            assert_exact_replay(&replay(&dir, &path, &report, true));
            texts.push(report["error"].as_str().expect("error").to_string());
        }
        let (message, frame) = texts[0].rsplit_once("\n    ").expect("a place");
        assert!(message.contains(what), "{name}: {message}");
        assert!(frame.starts_with(place), "{name}: {frame}");
        assert!(
            frame.contains(&format!("{file}:{line}:")),
            "{name}: {frame}"
        );
        assert_eq!(texts[0], texts[1], "{name}: from the program cache");
        assert_eq!(texts[0], texts[2], "{name}: in safe mode");
    }
}
