//! bd-9vouw.58: hard-coded limits must not kill or silently truncate
//! ordinary programs on `frankenctl run`, and every operator override must be
//! recorded so strict replay re-executes under the same limits.
//!
//! Each case runs through the real `frankenctl` binary. Expected outputs were
//! produced by Node v22.2.0 on the identical source. Before this change the
//! heap-object cap had no flag and the console transcript cap (1,000 lines on
//! the deterministic profile) could not be raised. The event-loop turn cap
//! (10,001 zero-delay timers) and the parser token budget are main's
//! (f00c4b425, `run --parser-max-tokens`); the cases here check that they
//! compose with these limits.
//! No-claim: this does not change the default instruction budget.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn scratch_dir(tag: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fe_limits_{tag}_{}_{nonce}", std::process::id()));
    fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn frankenctl(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(args)
        .output()
        .expect("frankenctl should execute")
}

/// `frankenctl run` of `source`; returns the process output and, on success,
/// the parsed report.
fn run(
    dir: &Path,
    name: &str,
    source: &str,
    extra: &[&str],
) -> (Output, Option<serde_json::Value>) {
    let input = dir.join(format!("{name}.js"));
    let report = dir.join(format!("{name}.run.json"));
    fs::write(&input, source).expect("write program");
    let mut args = vec![
        "run",
        "--input",
        input.to_str().expect("utf8"),
        "--extension-id",
        "limits",
        "--out",
        report.to_str().expect("utf8"),
    ];
    args.extend_from_slice(extra);
    let output = frankenctl(&args);
    let parsed = output.status.success().then(|| {
        serde_json::from_str(&fs::read_to_string(&report).expect("report")).expect("report json")
    });
    (output, parsed)
}

fn console_lines(report: &serde_json::Value) -> Vec<String> {
    report["console_output"]
        .as_array()
        .expect("console_output")
        .iter()
        .map(|entry| entry["message"].as_str().expect("message").to_string())
        .collect()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn more_than_ten_thousand_timers_run_to_completion() {
    let dir = scratch_dir("timers");
    let source = "let n=0; for (let i=0;i<10001;i++) setTimeout(()=>{ n++; if (n===10001) console.log('all', n) }, 0);\n";
    let (output, report) = run(
        &dir,
        "timers",
        source,
        &["--instruction-budget", "50000000"],
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    // node: all 10001
    assert_eq!(console_lines(&report.expect("report")), vec!["all 10001"]);
}

#[test]
fn heap_object_cap_is_configurable_and_recorded_for_replay() {
    let dir = scratch_dir("heap");
    // The objects stay reachable: the collector (bd-9vouw.57) reclaims
    // garbage, so only a LIVE set above the cap can exceed it.
    let source = "const keep=[]; for (let i=0;i<150000;i++){ keep.push({a:i}); } \
                  let s=0; for (const o of keep) s+=o.a&1; console.log(keep.length, s);\n";
    let budget = ["--instruction-budget", "100000000"];

    // A live set above the default containment cap still fails closed.
    let (default_run, _) = run(&dir, "heap_default", source, &budget);
    assert!(
        !default_run.status.success(),
        "150k live objects must exceed the default cap"
    );
    assert!(
        stderr(&default_run).contains("memory budget exceeded"),
        "{}",
        stderr(&default_run)
    );

    let (raised_run, report) = run(
        &dir,
        "heap_raised",
        source,
        &[budget[0], budget[1], "--max-heap-objects", "1000000"],
    );
    assert!(
        raised_run.status.success(),
        "stderr: {}",
        stderr(&raised_run)
    );
    let report = report.expect("report");
    // node: 150000 75000
    assert_eq!(console_lines(&report), vec!["150000 75000"]);
    assert_eq!(report["replay_input"]["max_heap_objects"], 1_000_000);

    // Strict replay re-executes under the recorded cap (it would fail closed
    // under the default cap).
    let replay_out = dir.join("heap_raised.replay.json");
    let replay = frankenctl(&[
        "replay",
        "run",
        "--trace",
        dir.join("heap_raised.run.json").to_str().expect("utf8"),
        "--mode",
        "strict",
        "--out",
        replay_out.to_str().expect("utf8"),
    ]);
    assert!(
        replay.status.success(),
        "replay stderr: {}",
        stderr(&replay)
    );
}

#[test]
fn default_runs_keep_limit_fields_off_the_replay_input() {
    let dir = scratch_dir("wire");
    let (output, report) = run(&dir, "plain", "console.log(1 + 1);\n", &[]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let replay_input = report.expect("report")["replay_input"].clone();
    for key in [
        "max_heap_objects",
        "max_heap_bytes",
        "max_console_entries",
        "parser_max_token_count",
        "max_source_bytes",
    ] {
        assert!(
            replay_input.get(key).is_none(),
            "{key} must be absent by default"
        );
    }
}

#[test]
fn token_budget_binds_by_default_and_the_run_flag_raises_it() {
    let dir = scratch_dir("tokens");
    // ~160k tokens in ~470 KB: beyond the 131,072 tokens that the commands
    // accept (bd-v2k83), below the 1 MiB byte cap. The default binds, and
    // `--parser-max-tokens` (bd-9vouw.58) raises it.
    let elements: Vec<String> = (0..80_000).map(|i| i.to_string()).collect();
    let source = format!(
        "const a=[{}]; console.log(a.length, a[79999]);\n",
        elements.join(",")
    );
    let (default_run, _) = run(&dir, "big_literal_default", &source, &[]);
    assert!(!default_run.status.success());
    assert!(
        stderr(&default_run).contains("token budget exceeded"),
        "{}",
        stderr(&default_run)
    );
    let (output, report) = run(
        &dir,
        "big_literal",
        &source,
        &[
            "--parser-max-tokens",
            "200000",
            "--instruction-budget",
            "1000000",
        ],
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    // node: 80000 79999
    assert_eq!(console_lines(&report.expect("report")), vec!["80000 79999"]);

    // A lower explicit token cap still binds and fails closed.
    let (capped, _) = run(
        &dir,
        "big_literal_capped",
        &source,
        &["--parser-max-tokens", "1000"],
    );
    assert!(!capped.status.success());
    assert!(
        stderr(&capped).contains("token budget exceeded"),
        "{}",
        stderr(&capped)
    );
}

#[test]
fn console_cap_is_configurable_and_recorded_for_replay() {
    // Default overflow semantics are owned by the console-budget work
    // (fail-closed instead of silent eviction); this bead only makes the cap
    // an operator setting that strict replay reuses.
    let dir = scratch_dir("console");
    let source = "for (let i=0;i<3000;i++) console.log('line', i);\n";
    let (output, report) = run(
        &dir,
        "full",
        source,
        &[
            "--instruction-budget",
            "10000000",
            "--max-console-entries",
            "5000",
        ],
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let report = report.expect("report");
    let lines = console_lines(&report);
    // node: 3000 lines, "line 0" .. "line 2999"
    assert_eq!(lines.len(), 3000);
    assert_eq!(lines[0], "line 0");
    assert_eq!(lines[2999], "line 2999");
    assert_eq!(report["replay_input"]["max_console_entries"], 5000);
}
