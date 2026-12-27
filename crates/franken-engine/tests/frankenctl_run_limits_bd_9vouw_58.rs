//! bd-9vouw.58: default limits that real programs outgrow, on `frankenctl run`.
//!
//! - The parser's token budget. lodash 4.17.21 has 121,349 tokens and failed
//!   with "token budget exceeded" before any of it ran. The commands now
//!   accept 131,072 tokens (bd-v2k83), `--parser-max-tokens` raises that, and
//!   the budget stays fail-closed; strict replay reuses the recorded value.
//! - The event loop stopped after a fixed 10,000 turns, so 10,001 `setTimeout`
//!   callbacks failed as an internal invariant violation. Turns are now
//!   bounded by the instruction budget (at least 10,000), and exhausting them
//!   is a typed budget failure.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

/// Six tokens per statement, well under the 1 MiB source-byte budget.
fn source_of(statements: usize) -> String {
    format!(
        "var s = 0;\n{}console.log(s);\n",
        "s = s + 1;\n".repeat(statements)
    )
}

/// About 150,000 tokens in about 270 KB.
fn large_source() -> String {
    source_of(25_000)
}

fn temp_dir(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("{name}_{}_{nonce}", std::process::id()));
    fs::create_dir_all(&path).expect("temp dir");
    path
}

fn frankenctl(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(args)
        .output()
        .expect("frankenctl should execute")
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn node_builtins_are_selected_and_authenticated_in_success_and_failure_replay() {
    for (name, target, fail, expected) in [
        ("implicit", None, false, "undefined"),
        ("old", Some("node22"), false, "undefined"),
        ("pause", Some("node24"), false, "function"),
        ("latest", Some("node26"), false, "function"),
        ("failed", Some("node26"), true, "function"),
    ] {
        let dir = temp_dir(&format!("fe_builtins_{name}"));
        let source = dir.join("probe.js");
        let report = dir.join("report.json");
        let trust = dir.join("trust.json");
        let tail = if fail {
            "throw new Error('after probe');"
        } else {
            ""
        };
        fs::write(
            &source,
            format!("console.log(typeof Atomics.pause); {tail}"),
        )
        .unwrap();
        let mut args = vec![
            "run",
            "--input",
            utf8(&source),
            "--extension-id",
            "builtin-target",
            "--emit-evidence-trust",
            utf8(&trust),
            "--out",
            utf8(&report),
        ];
        if let Some(target) = target {
            args.extend(["--node-builtins", target]);
        }
        let output = frankenctl(&args);
        assert_eq!(
            output.status.success(),
            !fail,
            "{name} {}",
            stderr_of(&output)
        );
        let mut run: serde_json::Value =
            serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        let input = &run["replay_input"];
        assert_eq!(
            input.get("node_builtins"),
            target.map(serde_json::Value::from).as_ref()
        );
        let execution = if fail { &input["execution"] } else { &run };
        assert_eq!(execution["console_output"][0]["message"], expected);
        let digest = run["evidence_trust_snapshot_digest"]
            .as_str()
            .unwrap()
            .to_owned();
        let replay = |path: &Path| {
            frankenctl(&[
                "replay",
                "run",
                "--trace",
                utf8(path),
                "--mode",
                "strict",
                "--trust-snapshot",
                utf8(&trust),
                "--expected-trust-digest",
                &digest,
            ])
        };
        let repeated = replay(&report);
        assert!(repeated.status.success(), "{name} {}", stderr_of(&repeated));
        let result: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
        assert_eq!(result["complete"], true);
        assert_eq!(result["evidence_authenticated"], true);

        // Even swapping targets with the same observable result for this
        // program must break the signature before any re-execution.
        let other = if target == Some("node26") {
            "node24"
        } else {
            "node26"
        };
        run["replay_input"]["node_builtins"] = serde_json::json!(other);
        let tampered = dir.join("tampered.json");
        fs::write(&tampered, serde_json::to_vec(&run).unwrap()).unwrap();
        let rejected = replay(&tampered);
        assert!(!rejected.status.success());
        let message = stderr_of(&rejected);
        assert!(
            message.contains("signed replay input rejected"),
            "{message}"
        );
    }
}

#[test]
fn default_token_budget_fails_closed_with_the_flag_named_bd_9vouw_58() {
    let dir = temp_dir("fe_run_parser_default");
    let source = dir.join("large.js");
    fs::write(&source, large_source()).expect("write source");

    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&source),
        "--extension-id",
        "parser-ext",
    ]);
    assert!(
        !output.status.success(),
        "a 150k-token source must not parse under the default budget"
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("token budget exceeded"),
        "expected typed token-budget exhaustion, got: {stderr}"
    );
    assert!(
        stderr.contains("--parser-max-tokens"),
        "the failure must name the flag that raises the budget, got: {stderr}"
    );
}

/// As many tokens as lodash.js has: `run`, `check` and `compile` take it.
#[test]
fn a_module_as_large_as_lodash_needs_no_flag_bd_v2k83() {
    let dir = temp_dir("fe_run_parser_lodash");
    let source = dir.join("large.js");
    fs::write(&source, source_of(20_270)).expect("write source");
    let input = utf8(&source);

    let run = frankenctl(&[
        "run",
        "--input",
        input,
        "--extension-id",
        "parser-ext",
        "--instruction-budget",
        "10000000",
    ]);
    assert!(run.status.success(), "run: {}", stderr_of(&run));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).expect("report json");
    assert_eq!(report["console_output"][0]["message"], "20270");

    let check = frankenctl(&["check", input, "--goal", "script"]);
    let findings = String::from_utf8_lossy(&check.stdout).into_owned();
    assert!(!findings.contains("UNANALYZABLE"), "check: {findings}");

    let artifact = dir.join("large.artifact.json");
    let compile = frankenctl(&[
        "compile",
        "--input",
        input,
        "--goal",
        "script",
        "--out",
        utf8(&artifact),
    ]);
    assert!(compile.status.success(), "compile: {}", stderr_of(&compile));
}

#[test]
fn raised_token_budget_runs_a_flat_sum_to_completion_bd_wvj6e() {
    let dir = temp_dir("fe_run_long_sum");
    let source = dir.join("sum.js");
    let sum = format!("let s={}1; console.log(s);", "1+".repeat(261_999));
    fs::write(&source, sum).expect("write flat sum");

    let output = frankenctl(&[
        "run",
        "--goal",
        "script",
        "--input",
        utf8(&source),
        "--extension-id",
        "flat-sum",
        "--parser-max-tokens",
        "1000000",
        "--instruction-budget",
        "3000000",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("run report");
    assert_eq!(report["console_output"][0]["message"], "262000");
}

#[test]
fn run_with_parser_max_tokens_parses_and_replays_strictly_bd_9vouw_58() {
    let dir = temp_dir("fe_run_parser_budget");
    let source = dir.join("large.js");
    fs::write(&source, large_source()).expect("write source");
    let report = dir.join("large.run.json");

    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&source),
        "--extension-id",
        "parser-ext",
        "--parser-max-tokens",
        "200000",
        "--instruction-budget",
        "10000000",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        stderr_of(&output)
    );
    let report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let messages: Vec<&str> = report_json["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(messages, vec!["25000"], "the program must run to the end");
    assert_eq!(
        report_json["replay_input"]["parser_max_token_count"].as_u64(),
        Some(200_000),
        "the override must be recorded for replay"
    );

    let replay = frankenctl(&[
        "replay",
        "run",
        "--trace",
        utf8(&report),
        "--mode",
        "strict",
        "--out",
        utf8(&dir.join("large.replay.json")),
    ]);
    assert!(
        replay.status.success(),
        "strict replay of a run with a raised parser budget failed: {}",
        stderr_of(&replay)
    );

    // NEGATIVE: a replay under a smaller recorded budget cannot parse the
    // source, so it must fail instead of reproducing the run.
    let mut tampered_json = report_json.clone();
    tampered_json["replay_input"]["parser_max_token_count"] = serde_json::json!(1000);
    let tampered = dir.join("large.tampered.json");
    fs::write(
        &tampered,
        serde_json::to_vec_pretty(&tampered_json).expect("serialize tampered report"),
    )
    .expect("write tampered report");
    let tampered_replay = frankenctl(&[
        "replay",
        "run",
        "--trace",
        utf8(&tampered),
        "--mode",
        "strict",
        "--out",
        utf8(&dir.join("large.tampered.replay.json")),
    ]);
    assert!(
        !tampered_replay.status.success(),
        "strict replay under a smaller parser budget must fail, stdout: {} stderr: {}",
        String::from_utf8_lossy(&tampered_replay.stdout),
        stderr_of(&tampered_replay)
    );
}

#[test]
fn default_runs_keep_their_report_shape_bd_9vouw_58() {
    let dir = temp_dir("fe_run_parser_shape");
    let small = dir.join("small.js");
    fs::write(&small, "console.log(40 + 2);").expect("write small source");
    let report = dir.join("small.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&small),
        "--extension-id",
        "parser-ext",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "small run failed: {}",
        stderr_of(&output)
    );
    let report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    assert!(
        report_json["replay_input"]
            .get("parser_max_token_count")
            .is_none(),
        "default runs must not grow a new report field"
    );
}

#[test]
fn parser_max_tokens_flag_is_validated_and_documented_bd_9vouw_58() {
    let dir = temp_dir("fe_run_parser_validation");
    let source = dir.join("small.js");
    fs::write(&source, "console.log(1);").expect("write source");
    for (value, needle) in [
        ("0", "--parser-max-tokens must be at least 1"),
        ("16777217", "--parser-max-tokens must be at most 16777216"),
        ("many", "--parser-max-tokens"),
    ] {
        let output = frankenctl(&[
            "run",
            "--input",
            utf8(&source),
            "--extension-id",
            "parser-ext",
            "--parser-max-tokens",
            value,
        ]);
        assert!(
            !output.status.success(),
            "token budget {value} must be rejected"
        );
        assert!(
            stderr_of(&output).contains(needle),
            "token budget {value}: expected `{needle}` in stderr, got: {}",
            stderr_of(&output)
        );
    }

    let run_help = frankenctl(&["help", "run"]);
    assert!(run_help.status.success());
    assert!(String::from_utf8_lossy(&run_help.stdout).contains("--parser-max-tokens"));
}

/// Every command names the option that raises the limit a file goes over, also
/// when the file is a module that the program loads, and accepts that option.
#[test]
fn a_file_over_a_limit_names_the_option_that_raises_it() {
    let dir = temp_dir("fe_limit_hints");
    let write = |name: &str, text: String| {
        let path = dir.join(name);
        fs::write(&path, text).expect("write source");
        path
    };
    let tokens = write("tokens.js", large_source());
    let bytes = write(
        "bytes.js",
        format!("var s = 1;\n// {}\n", "x".repeat(1 << 20)),
    );
    let manifest = write(
        "manifest.json",
        serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "limits",
            "tool_grants": [
                { "tool_name": "print", "capability_tag": "console" },
                { "tool_name": "load", "capability_tag": "module_load" },
            ],
        })
        .to_string(),
    );
    for (large, flag, value) in [
        (&tokens, "--parser-max-tokens", "200000"),
        (&bytes, "--max-source-bytes", "2000000"),
    ] {
        let name = large
            .file_stem()
            .and_then(|name| name.to_str())
            .expect("name");
        let loads = write(
            &format!("loads_{name}.cjs"),
            format!("require('./{name}.js'); console.log('loaded');"),
        );
        let out = dir.join(format!("{name}.artifact.json"));
        let run = |input| {
            let budget = ["--instruction-budget", "10000000"];
            [
                &["run", "--extension-id", "x", "--input", input][..],
                &budget,
            ]
            .concat()
        };
        let sandbox = |input| {
            let budget = ["--instruction-budget", "10000000"];
            let manifest = utf8(&manifest);
            [
                &["agent-sandbox", "--manifest", manifest, "--input", input][..],
                &budget,
            ]
            .concat()
        };
        for (what, args) in [
            ("run", run(utf8(large))),
            ("run, module", run(utf8(&loads))),
            ("sandbox", sandbox(utf8(large))),
            ("sandbox, module", sandbox(utf8(&loads))),
            ("check", vec!["check", utf8(large), "--goal", "script"]),
            (
                "compile",
                vec![
                    "compile",
                    "--input",
                    utf8(large),
                    "--goal",
                    "script",
                    "--out",
                    utf8(&out),
                ],
            ),
        ] {
            let refused = frankenctl(&args);
            let text = stderr_of(&refused);
            assert_eq!(refused.status.code(), Some(2), "{what} {name}: {text}");
            assert!(
                text.contains(&format!("hint: raise this limit with {flag} <n>")),
                "{what} {name}: {text}"
            );
            let accepted = frankenctl(&[&args[..], &[flag, value]].concat());
            assert_eq!(
                accepted.status.code(),
                Some(0),
                "{what} {name} with {flag}: {}",
                stderr_of(&accepted)
            );
        }
    }
    // `check` that was to write a witness ends with another error.
    let witness = dir.join("witness.json");
    let text = stderr_of(&frankenctl(&[
        "check",
        utf8(&tokens),
        "--goal",
        "script",
        "--emit-witness",
        utf8(&witness),
        "--witness-signing-key",
        "none.seed",
        "--witness-epoch",
        "1",
    ]));
    assert!(
        text.contains("cannot emit PLAS capability witness")
            && text.contains("hint: raise this limit with --parser-max-tokens <n>"),
        "{text}"
    );
    // Another kind of error names no option.
    let broken = write("broken.js", "var = 1;".to_string());
    let text = stderr_of(&frankenctl(&[
        "run",
        "--extension-id",
        "x",
        "--input",
        utf8(&broken),
    ]));
    assert!(
        text.contains("run failed") && !text.contains("hint:"),
        "{text}"
    );
}

/// The sandbox records its token budget, and strict replay parses with it.
#[test]
fn a_sandbox_report_replays_with_its_token_budget() {
    let dir = temp_dir("fe_sandbox_tokens");
    let source = dir.join("large.js");
    fs::write(&source, large_source()).expect("write source");
    let manifest = dir.join("manifest.json");
    fs::write(
        &manifest,
        r#"{"schema_version":"franken-engine.agent-sandbox-manifest.v1","agent_id":"limits","tool_grants":[{"tool_name":"print","capability_tag":"console"}]}"#,
    )
    .expect("write manifest");
    let report = dir.join("report.json");
    let ran = frankenctl(&[
        "agent-sandbox",
        "--manifest",
        utf8(&manifest),
        "--input",
        utf8(&source),
        "--parser-max-tokens",
        "200000",
        "--instruction-budget",
        "10000000",
        "--out",
        utf8(&report),
    ]);
    assert!(ran.status.success(), "{}", stderr_of(&ran));
    let written: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let replay = &written["replay"]["replay_input"];
    assert_eq!(replay["parser_max_token_count"], 200_000);
    let again = frankenctl(&[
        "replay",
        "run",
        "--trace",
        utf8(&report),
        "--mode",
        "strict",
    ]);
    assert!(again.status.success(), "{}", stderr_of(&again));
}

#[test]
fn event_loop_turns_follow_the_instruction_budget_bd_9vouw_58() {
    let dir = temp_dir("fe_run_turns");
    let source = dir.join("timers.js");
    fs::write(
        &source,
        "let n = 0; for (let i = 0; i < 10001; i++) setTimeout(() => { n++; }, 0); \
         setTimeout(() => console.log(n), 1);",
    )
    .expect("write source");
    let report = dir.join("timers.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&source),
        "--extension-id",
        "turns-ext",
        "--instruction-budget",
        "10000000",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "10,001 timers must run: {}",
        stderr_of(&output)
    );
    let report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let messages: Vec<&str> = report_json["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(messages, vec!["10001"], "Node v22.2.0 prints 10001");

    // NEGATIVE: an interval that never stops still ends, as a typed budget
    // failure rather than an internal invariant violation.
    let runaway = dir.join("runaway.js");
    fs::write(&runaway, "setInterval(() => {}, 0);").expect("write runaway source");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&runaway),
        "--extension-id",
        "turns-ext",
    ]);
    assert!(
        !output.status.success(),
        "a runaway interval must not succeed"
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("instruction budget exhausted"),
        "expected a typed budget failure, got: {stderr}"
    );
    assert!(
        !stderr.contains("invariant violated"),
        "budget exhaustion is not an internal invariant violation: {stderr}"
    );
}
