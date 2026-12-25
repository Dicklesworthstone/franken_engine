//! bd-9vouw.5: standing differential probe corpus vs Node on the default
//! `frankenctl run` path.
//!
//! Why this exists: an IFC over-taint regression made `console.log(Math.max(1, 2))`
//! unrunnable for about four weeks while every engine test stayed green, and
//! the only end-to-end smoke ran `const answer = 40 + 2;`. This test runs 50
//! small ES2015-2020 programs through the real CLI and compares their console
//! output byte-for-byte with Node v22.2.0 (recorded in
//! `fixtures/js_probe_corpus_v1.json`).
//!
//! The ledger below is a two-way ratchet:
//! - `Pass` cases must match Node exactly;
//! - `KnownFailure` cases must still fail and name the bead that owns the fix.
//!   When a fix lands the case starts passing, and this test fails until the
//!   case is moved to `Pass` — so the ledger cannot silently go stale;
//! - `DeniedByDesign` cases must be refused by the ambient-authority membrane;
//! - `EvalRefused` cases catch the `EvalError` that a direct `eval` of a string
//!   throws (bd-9vouw.100). They must print exactly what Node prints for them
//!   with `--disallow-code-generation-from-strings`.
//!
//! The one `OutOfScope` case (ES2022 private class fields, beyond the ES2020
//! target) moved to `Pass` with bd-9vouw.64, and the category went with it.
//!
//! Retire this test once the BRIDGE-12 Test262 harness runs on every push and
//! covers these constructs.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Pass,
    /// Names the bead that owns the fix.
    KnownFailure(&'static str),
    DeniedByDesign,
    /// What Node 22.24 and 24.24 print with
    /// `--disallow-code-generation-from-strings`.
    EvalRefused(&'static str),
}

/// Case id -> expectation. Every corpus case must appear exactly once.
/// Filled from the observed verdicts of the first run (2026-09-23): 20 match
/// Node, 4 are refused by design, 26 fail. 29_promise_all_race moved to Pass
/// with bd-auy04 (`new Promise`); on 2026-09-24 06, 15, 37, 40, 42 and 47
/// started matching Node (standard globals and Map/Set iteration, bd-9vouw.17;
/// number formatting, bd-9vouw.2; large integer literals, bd-6vl81), 02 with
/// `super` in classes (bd-9vouw.24), 05 once `await` stopped suspending its
/// caller (bd-9vouw.26), and 23 and 43 with Number.prototype.toPrecision and
/// the arguments object (f2870e990, bd-9vouw.25), and 07, 09, 24, 34 and 45
/// with Date methods, RegExp replace and the URI globals (861c1a92c /
/// 247a2a99c, bd-9vouw.51-.53), 16 once a sloppy write to a read-only
/// property failed silently (bd-9vouw.146, 2026-10-05), 13 with BigInt arithmetic (bd-9vouw.54), 27
/// once array literal elisions became holes, 32 with `Symbol.hasInstance`,
/// 30 once `for await` ran the async iteration protocol, 12 with the
/// DataView Float64/Int16/BigInt64 accessors (2026-09-28), 33 with ES2022
/// private class elements (bd-9vouw.64, 2026-09-30), and 08 and 44 with the
/// backtracking RegExp matcher for look-around and backreferences
/// (bd-9vouw.89), and 49 once a plain `.js` file ran as CommonJS
/// (bd-9vouw.541, 2026-12-22), and 48 once `process` was the object of
/// `require('process')` (bd-8z81b, 2026-12-23). `run` has no environment
/// variables, so its Node output is that of a Node without any. 26 moved from
/// DeniedByDesign to EvalRefused with bd-9vouw.100 (2026-12-25): it catches
/// what its `eval` throws, and does not match a Node that compiles strings.
const LEDGER: &[(&str, Expect)] = &[
    ("01_closure", Expect::Pass),
    ("02_class_super", Expect::Pass),
    ("03_destructure_spread", Expect::Pass),
    ("04_generators", Expect::Pass),
    ("05_async_order", Expect::Pass),
    ("06_map_set", Expect::Pass),
    ("07_json", Expect::Pass),
    ("08_regexp_named_lookbehind", Expect::Pass),
    ("09_regexp_replace", Expect::Pass),
    ("10_proxy_reflect", Expect::Pass),
    ("11_symbol_iter", Expect::Pass),
    ("12_typed_arrays", Expect::Pass),
    ("13_bigint", Expect::Pass),
    ("14_labels_switch", Expect::Pass),
    ("15_try_finally", Expect::Pass),
    ("16_defineProperty", Expect::Pass),
    ("17_array_methods", Expect::Pass),
    ("18_string_methods", Expect::Pass),
    ("19_optional_nullish", Expect::Pass),
    ("20_tagged_template", Expect::Pass),
    ("21_sloppy_with_args", Expect::Pass),
    ("22_eval_function", Expect::DeniedByDesign),
    ("23_number_format", Expect::Pass),
    ("24_date", Expect::Pass),
    ("25_getter_setter_proto", Expect::Pass),
    (
        "26_error_types",
        Expect::EvalRefused("EvalError\nEvalError\nEvalError\nEvalError"),
    ),
    ("27_weakmap_holes", Expect::Pass),
    ("28_sort_stability", Expect::Pass),
    ("29_promise_all_race", Expect::Pass),
    ("30_async_iter", Expect::Pass),
    ("31_object_entries_order", Expect::Pass),
    ("32_instanceof_hasinstance", Expect::Pass),
    ("33_class_private_post2020", Expect::Pass),
    ("34_string_unicode", Expect::Pass),
    ("35_math", Expect::Pass),
    ("36_closures_in_loops", Expect::Pass),
    ("37_function_props", Expect::Pass),
    ("38_json_reviver", Expect::Pass),
    ("39_destructure_default", Expect::Pass),
    ("40_exceptions_across_calls", Expect::Pass),
    ("41_int_overflow", Expect::Pass),
    ("42_int_overflow_loop", Expect::Pass),
    ("43_arguments_object", Expect::Pass),
    ("44_regexp_backref_lookahead", Expect::Pass),
    ("45_date_methods", Expect::Pass),
    ("46_catch_message", Expect::Pass),
    ("47_number_to_string", Expect::Pass),
    ("48_ambient_process", Expect::Pass),
    ("49_ambient_require_fs", Expect::Pass),
    ("50_getter_label_join", Expect::Pass),
    ("51_function_own_props_and_statics", Expect::Pass),
    ("52_es2020_typeof_50_globals", Expect::Pass),
    ("53_test262_assert_sta_prelude", Expect::Pass),
    ("54_strict_frozen_function_rejects_write", Expect::Pass),
    ("55_direct_ambient_require_fs", Expect::DeniedByDesign),
    ("56_private_field_getter_bd_dtitb", Expect::Pass),
    ("57_console_log_object_array_bd_ydllu", Expect::Pass),
    ("58_console_log_nested_depth2_bd_ydllu", Expect::Pass),
    ("59_console_log_map_set_bd_ydllu", Expect::Pass),
    ("60_console_log_quoted_strings_bd_ydllu", Expect::Pass),
    ("61_ifc_keyword_literals_benign_bd_9vouw_19", Expect::Pass),
];

#[derive(Debug, Clone)]
enum Observed {
    Output(String),
    Failed(String),
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn is_denied_stderr(stderr: &str) -> bool {
    stderr.contains("ambient authority violation")
        || stderr.contains("capability denied:")
        || stderr.contains("capability_denied")
}

fn extract_denial_op(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        if is_denied_stderr(line) {
            return Some(line.trim().chars().take(200).collect());
        }
    }
    None
}

fn corpus() -> Vec<(String, String, String)> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/js_probe_corpus_v1.json");
    let doc: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read corpus")).expect("corpus json");
    assert_eq!(doc["oracle"]["version"].as_str(), Some("v22.2.0"));
    doc["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .map(|case| {
            (
                case["id"].as_str().expect("id").to_string(),
                case["source"].as_str().expect("source").to_string(),
                case["node_output"]
                    .as_str()
                    .expect("node_output")
                    .to_string(),
            )
        })
        .collect()
}

fn run_case(dir: &Path, id: &str, source: &str) -> Observed {
    let input = dir.join(format!("{id}.js"));
    let report = dir.join(format!("{id}.run.json"));
    fs::write(&input, source).expect("write case");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            input.to_str().expect("utf8"),
            "--extension-id",
            "probe-corpus",
            "--instruction-budget",
            "10000000",
            "--out",
            report.to_str().expect("utf8"),
        ])
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .output()
        .expect("frankenctl should execute");
    if !output.status.success() {
        return Observed::Failed(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let text = report["console_output"]
        .as_array()
        .expect("console_output")
        .iter()
        .map(|entry| entry["message"].as_str().unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    Observed::Output(text)
}

fn evaluate_observations(
    cases: &[(String, String, String)],
    observations: &BTreeMap<String, Observed>,
    ledger: &BTreeMap<&str, Expect>,
) -> (Vec<String>, Vec<String>, Vec<serde_json::Value>) {
    let mut problems = Vec::new();
    let mut table = Vec::new();
    let mut jsonl_rows = Vec::with_capacity(cases.len());

    for (id, _source, node_output) in cases {
        let observed = observations
            .get(id)
            .expect("every corpus case must have an observation");
        let matches = matches!(observed, Observed::Output(text) if text == node_output);
        let denied = matches!(observed, Observed::Failed(stderr) if is_denied_stderr(stderr));
        let eval_refused = matches!(
            (observed, ledger.get(id.as_str())),
            (Observed::Output(text), Some(Expect::EvalRefused(refused))) if text == refused
        );
        let verdict = if matches {
            "PASS"
        } else if denied || eval_refused {
            "DENIED"
        } else {
            "FAIL"
        };
        let (observed_str, denial_op, detail) = match observed {
            Observed::Output(text) => (text.clone(), None, format!("output={text:?}")),
            Observed::Failed(stderr) => {
                let line = stderr
                    .lines()
                    .find(|line| line.contains("failed for"))
                    .unwrap_or(stderr);
                let truncated: String = line.chars().take(200).collect();
                (
                    truncated.clone(),
                    extract_denial_op(stderr),
                    format!("error={truncated}"),
                )
            }
        };
        table.push(format!("{verdict:6} {id:32} node={node_output:?} {detail}"));
        jsonl_rows.push(serde_json::json!({
            "case_id": id,
            "expected": node_output,
            "observed": observed_str,
            "verdict": verdict,
            "denial_op": denial_op,
        }));
        match ledger.get(id.as_str()) {
            None => problems.push(format!("{id}: missing from LEDGER (observed {verdict})")),
            Some(Expect::Pass) if !matches => {
                problems.push(format!(
                    "{id}: expected Node output {node_output:?}, {detail}"
                ));
            }
            Some(Expect::KnownFailure(bead)) if matches => problems.push(format!(
                "{id}: now matches Node — move it to Pass (fixed under {bead})"
            )),
            Some(Expect::KnownFailure(_)) if denied => problems.push(format!(
                "{id}: listed as KnownFailure but refused by the ambient-authority membrane"
            )),
            Some(Expect::DeniedByDesign) if !denied => {
                problems.push(format!(
                    "{id}: expected an ambient-authority refusal, {detail}"
                ));
            }
            Some(Expect::EvalRefused(refused)) if !eval_refused => {
                problems.push(format!(
                    "{id}: expected the output {refused:?} of a refused eval, {detail}"
                ));
            }
            _ => {}
        }
    }
    for id in ledger.keys() {
        if !cases.iter().any(|(case_id, _, _)| case_id == id) {
            problems.push(format!("{id}: in LEDGER but not in the corpus"));
        }
    }
    (problems, table, jsonl_rows)
}

#[test]
fn js_probe_corpus_matches_node_ledger_bd_9vouw_5() {
    let stamp_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let root = repo_root();
    let run_tag = format!("{}_{stamp_nanos}", std::process::id());
    let dir = root
        .join("target/js_probe_corpus_bd_9vouw_5")
        .join(&run_tag);
    fs::create_dir_all(&dir).expect("scratch dir");

    let artifact_dir = root.join("artifacts/js_probe_corpus").join(&run_tag);
    fs::create_dir_all(&artifact_dir).expect("artifact dir");

    let ledger: BTreeMap<&str, Expect> = LEDGER.iter().copied().collect();
    assert_eq!(ledger.len(), LEDGER.len(), "duplicate ledger entries");

    let cases = corpus();
    let mut observations = BTreeMap::new();
    for (id, source, _node_output) in &cases {
        observations.insert(id.clone(), run_case(&dir, id, source));
    }

    let (problems, table, jsonl_rows) = evaluate_observations(&cases, &observations, &ledger);
    let jsonl_text = jsonl_rows
        .iter()
        .map(|row| serde_json::to_string(row).expect("serialize jsonl row"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let jsonl_path = artifact_dir.join("probe_verdicts.jsonl");
    fs::write(&jsonl_path, jsonl_text).expect("write probe_verdicts.jsonl");
    assert!(jsonl_path.is_file());

    let passing = table.iter().filter(|row| row.starts_with("PASS")).count();
    eprintln!(
        "probe corpus: {passing}/{} match Node (verdicts={})\n{}",
        cases.len(),
        jsonl_path.display(),
        table.join("\n")
    );
    assert!(
        problems.is_empty(),
        "probe corpus ledger violations:\n{}",
        problems.join("\n")
    );
}

#[test]
fn negative_fault_injection_trips_two_way_ratchet_with_readable_diff() {
    let ledger: BTreeMap<&str, Expect> = LEDGER.iter().copied().collect();
    let cases = corpus();
    let mut baseline = BTreeMap::new();
    for (id, _source, node_output) in &cases {
        let obs = match ledger.get(id.as_str()).copied() {
            Some(Expect::Pass) => Observed::Output(node_output.clone()),
            Some(Expect::DeniedByDesign) => Observed::Failed(
                "compile failed for probe: ambient authority violation on host global".to_string(),
            ),
            Some(Expect::EvalRefused(refused)) => Observed::Output(refused.to_string()),
            Some(Expect::KnownFailure(_)) => {
                Observed::Failed("compile failed for probe: unsupported with statement".to_string())
            }
            None => unreachable!(),
        };
        baseline.insert(id.clone(), obs);
    }
    let (clean_problems, _, _) = evaluate_observations(&cases, &baseline, &ledger);
    assert!(clean_problems.is_empty());

    // Fault 1: simulate IFC fail-high over-taint on Math.max (35_math).
    let mut math_overtaint = baseline.clone();
    math_overtaint.insert(
        "35_math".to_string(),
        Observed::Failed(
            "run failed for 35_math.js: unauthorized flow TopSecret -> Internal on Math.max"
                .to_string(),
        ),
    );
    let (math_problems, _, _) = evaluate_observations(&cases, &math_overtaint, &ledger);
    assert_eq!(math_problems.len(), 1);
    assert!(math_problems[0].contains("35_math: expected Node output"));

    // Fault 2: simulate i64 wrap regression on 41_int_overflow.
    let mut int_wrap = baseline.clone();
    int_wrap.insert(
        "41_int_overflow".to_string(),
        Observed::Output("-9223372036854775808".to_string()),
    );
    let (wrap_problems, _, _) = evaluate_observations(&cases, &int_wrap, &ledger);
    assert_eq!(wrap_problems.len(), 1);
    assert!(wrap_problems[0].contains("41_int_overflow: expected Node output"));

    // A refused eval may neither compile its text nor end the program.
    for observed in [
        Observed::Output("ReferenceError\nTypeError\nTypeError\nRangeError".to_string()),
        Observed::Failed(
            "run failed for probe: ambient authority violation: access to 'eval'".to_string(),
        ),
    ] {
        let mut eval_changed = baseline.clone();
        eval_changed.insert("26_error_types".to_string(), observed);
        let (eval_problems, _, _) = evaluate_observations(&cases, &eval_changed, &ledger);
        assert_eq!(eval_problems.len(), 1);
        assert!(eval_problems[0].contains("26_error_types: expected the output"));
    }

    // Fault 3: stale KnownFailure that now matches Node must trip the upward ratchet.
    let mut stale_ledger = ledger.clone();
    stale_ledger.insert("21_sloppy_with_args", Expect::KnownFailure("bd-test-owner"));
    let (stale_problems, _, _) = evaluate_observations(&cases, &baseline, &stale_ledger);
    assert_eq!(stale_problems.len(), 1);
    assert!(stale_problems[0].contains("21_sloppy_with_args: now matches Node"));
}

/// bd-slb7a: `http.get` response objects must populate `statusCode`,
/// `statusMessage`, and lowercase `headers` alongside streamed `data`/`end`
/// chunks. Expected output is pinned against Node (`node -e`):
/// `status 200 OK text/plain bd-slb7a ok-from-loopback`.
#[test]
fn http_get_loopback_response_populates_status_code_status_message_and_headers_bd_slb7a() {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    use frankenengine_engine::baseline_interpreter::LaneChoice;
    use frankenengine_engine::execution_orchestrator::{
        ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
        OrchestratorConfig,
    };
    use frankenengine_extension_host::host_io::{
        HostIoRecorder as _, InMemoryHostIoTranscript, SandboxedHostIo,
    };

    let sandbox_root = tempfile::tempdir().expect("sandbox root");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let address = listener.local_addr().expect("loopback addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept loopback client");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("read timeout");
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .expect("write timeout");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 16384 {
                let n = stream.read(&mut buf).expect("read request");
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Probe: bd-slb7a\r\nContent-Length: 17\r\n\r\nok-from-loopback\n",
                )
                .expect("write response");
            stream.flush().expect("flush response");
            request
        });

        let transcript = Arc::new(InMemoryHostIoTranscript::recording());
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        orchestrator.set_host_io(
            Arc::new(SandboxedHostIo::with_root(sandbox_root.path()).expect("sandboxed host io")),
            Some(transcript.clone()),
        );
        let source = format!(
            "const http = require('http');\n\
             http.get('http://{address}/index.html', (res) => {{\n\
               let b = '';\n\
               res.on('data', c => b += c);\n\
               res.on('end', () => console.log('status', res.statusCode, res.statusMessage, res.headers['content-type'], res.headers['x-probe'], b.trim()));\n\
             }});\n"
        );
        let package = ExtensionPackage {
            extension_id: format!("bd-slb7a-http-get-{lane:?}"),
            source,
            source_file: None,
            module_root: None,
            capabilities: vec![
                "vm_dispatch".to_string(),
                "heap_allocate".to_string(),
                "builtin".to_string(),
                "console".to_string(),
                "network_egress".to_string(),
            ],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        };
        let result = orchestrator
            .execute(&package)
            .unwrap_or_else(|error| panic!("{lane:?}: http.get loopback probe failed: {error}"));
        let request = server.join().expect("loopback server thread");
        assert!(
            request.starts_with(b"GET /index.html HTTP/1.1\r\n"),
            "{lane:?}: unexpected HTTP request: {:?}",
            String::from_utf8_lossy(&request)
        );
        let lines: Vec<&str> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(
            lines,
            ["status 200 OK text/plain bd-slb7a ok-from-loopback"],
            "{lane:?}: http.get response must match Node output"
        );
        assert_eq!(
            transcript.recorded_entries().len(),
            1,
            "{lane:?}: expected exactly one host HTTP request"
        );
    }
}
