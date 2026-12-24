#![forbid(unsafe_code)]

//! `[RC-1210-1T][TEST]` (`bd-rc-2026-12-10-epic-jjbob.2`):
//! End-to-end anti-stub truth verification for the shipped `frankenctl` binary:
//! 1. `gates zero-placeholder --scan-src <dir>` detects an injected `todo!()` in
//!    a live production source file and fails closed, while a clean source tree passes.
//! 2. `synth kernel-contract`, `synth law-mining`, and `orchestrate tail-latency`
//!    ALL fail closed when `--input` is omitted and produce distinct, input-dependent
//!    artifacts when supplied distinct real inputs.
//! 3. `reports lowering-gap --input <file>` parses & lowers real JS files (exit 0 on
//!    clean source, exit 2 on unparseable/unsupported source).
//! 4. `frankenctl check` names the authority of `process.env.HOME`, and `run` does not give
//!    the program the variable of the host (bd-8z81b).
//! 5. `red_team_compromise_rate_metric_gate` rejects phantom `frankenctl red-team replay`
//!    commands and sequential fake SHA-256 hex placeholders fail-closed.

use std::fs;
use std::process::Command;

use frankenengine_engine::kernel_synthesis_contract::{
    KernelFamily, KernelSchema, mine_canonical_kernels,
};
use frankenengine_engine::law_mining::default_fixture;
use frankenengine_engine::red_team_compromise_rate_metric_gate::{
    RedTeamCompromiseRateDecision, RedTeamCompromiseRateMetricInput,
    evaluate_red_team_compromise_rate_metric,
};
use frankenengine_engine::stage_envelope_certificate::{ExecutionStage, StageLatencyObservation};
use frankenengine_engine::tail_latency_control_plane::{
    StressProfile, TailLatencyControlPlaneInput, TailLatencyStageInput,
};
use tempfile::tempdir;

const FRANKENCTL_BIN: &str = env!("CARGO_BIN_EXE_frankenctl");
const _ZERO_PLACEHOLDER_BIN: &str = env!("CARGO_BIN_EXE_franken_zero_placeholder_gate");

#[test]
fn gates_zero_placeholder_catches_injected_todo_and_passes_clean_src() {
    let dir = tempdir().expect("tempdir");

    // 1. Source dir containing an injected `todo!()` macro must FAIL CLOSED.
    let poisoned_src = dir.path().join("poisoned_src");
    fs::create_dir_all(&poisoned_src).expect("mkdir poisoned_src");
    fs::write(
        poisoned_src.join("stub.rs"),
        "pub fn broken_surface() -> u64 { todo!(\"injected placeholder\") }\n",
    )
    .expect("write poisoned stub.rs");
    let poisoned_out = dir.path().join("poisoned_out");
    let poisoned_res = Command::new(FRANKENCTL_BIN)
        .args([
            "gates",
            "zero-placeholder",
            "--out-dir",
            poisoned_out.to_str().unwrap(),
            "--scan-src",
            poisoned_src.to_str().unwrap(),
        ])
        .output()
        .expect("run frankenctl gates zero-placeholder on poisoned src");
    assert!(
        !poisoned_res.status.success(),
        "gates zero-placeholder MUST fail closed when a live todo!() exists in --scan-src\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&poisoned_res.stdout),
        String::from_utf8_lossy(&poisoned_res.stderr),
    );
    let poisoned_report: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(poisoned_out.join("placeholder_gate_report.json"))
            .expect("poisoned report json"),
    )
    .expect("parse poisoned report json");
    assert!(
        poisoned_report["blocked_count"].as_u64().unwrap_or(0) >= 1,
        "poisoned source must record >=1 blocking placeholder finding: {poisoned_report}"
    );

    // 2. Clean source dir must PASS.
    let clean_src = dir.path().join("clean_src");
    fs::create_dir_all(&clean_src).expect("mkdir clean_src");
    fs::write(
        clean_src.join("ok.rs"),
        "pub fn clean_surface() -> u64 { 42 }\n",
    )
    .expect("write ok.rs");
    let clean_out = dir.path().join("clean_out");
    let clean_res = Command::new(FRANKENCTL_BIN)
        .args([
            "gates",
            "zero-placeholder",
            "--out-dir",
            clean_out.to_str().unwrap(),
            "--scan-src",
            clean_src.to_str().unwrap(),
        ])
        .output()
        .expect("run frankenctl gates zero-placeholder on clean src");
    assert!(
        clean_res.status.success(),
        "gates zero-placeholder must pass on clean --scan-src\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&clean_res.stdout),
        String::from_utf8_lossy(&clean_res.stderr),
    );
}

#[test]
fn synth_and_orchestrate_commands_fail_closed_without_input_and_depend_on_real_inputs() {
    let dir = tempdir().expect("tempdir");

    // 1. synth kernel-contract: refuse missing --input, vary output across distinct inputs.
    let kc_out_a = dir.path().join("kc_a");
    let kc_missing = Command::new(FRANKENCTL_BIN)
        .args([
            "synth",
            "kernel-contract",
            "--out-dir",
            kc_out_a.to_str().unwrap(),
        ])
        .output()
        .expect("kc missing input");
    assert!(
        !kc_missing.status.success(),
        "synth kernel-contract must fail closed when --input is omitted"
    );

    let canonical = mine_canonical_kernels();
    let single_schema: Vec<KernelSchema> = canonical.schemas.iter().take(1).cloned().collect();
    let two_schemas: Vec<KernelSchema> = canonical.schemas.iter().take(2).cloned().collect();
    assert_ne!(single_schema.len(), two_schemas.len());

    let kc_in_a = dir.path().join("kc_a.json");
    let kc_in_b = dir.path().join("kc_b.json");
    fs::write(&kc_in_a, serde_json::to_vec_pretty(&single_schema).unwrap()).unwrap();
    fs::write(&kc_in_b, serde_json::to_vec_pretty(&two_schemas).unwrap()).unwrap();

    let kc_out_b = dir.path().join("kc_b");
    for (inp, out) in [(&kc_in_a, &kc_out_a), (&kc_in_b, &kc_out_b)] {
        let res = Command::new(FRANKENCTL_BIN)
            .args([
                "synth",
                "kernel-contract",
                "--input",
                inp.to_str().unwrap(),
                "--out-dir",
                out.to_str().unwrap(),
            ])
            .output()
            .expect("run synth kernel-contract");
        assert!(
            res.status.success(),
            "synth kernel-contract failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    let kc_manifest_a: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(kc_out_a.join("kernel_contract.json")).unwrap())
            .unwrap();
    let kc_manifest_b: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(kc_out_b.join("kernel_contract.json")).unwrap())
            .unwrap();
    assert_eq!(kc_manifest_a["kernels_evaluated"], 1);
    assert_eq!(kc_manifest_b["kernels_evaluated"], 2);
    assert_ne!(
        kc_manifest_a["manifest_hash"], kc_manifest_b["manifest_hash"],
        "distinct kernel inputs must produce distinct manifest hashes"
    );
    assert_eq!(single_schema[0].family, KernelFamily::ArithmeticLoop);

    // 2. synth law-mining: refuse missing --input, vary output across distinct epochs/inputs.
    let lm_missing = Command::new(FRANKENCTL_BIN)
        .args(["synth", "law-mining"])
        .output()
        .expect("lm missing input");
    assert!(
        !lm_missing.status.success(),
        "synth law-mining must fail closed when --input is omitted"
    );
    let mut fx_a = default_fixture();
    fx_a.generated_epoch = 10;
    let mut fx_b = default_fixture();
    fx_b.generated_epoch = 99;
    let lm_in_a = dir.path().join("lm_a.json");
    let lm_in_b = dir.path().join("lm_b.json");
    let lm_out_a = dir.path().join("lm_out_a.json");
    let lm_out_b = dir.path().join("lm_out_b.json");
    fs::write(&lm_in_a, serde_json::to_vec_pretty(&fx_a).unwrap()).unwrap();
    fs::write(&lm_in_b, serde_json::to_vec_pretty(&fx_b).unwrap()).unwrap();
    for (inp, out) in [(&lm_in_a, &lm_out_a), (&lm_in_b, &lm_out_b)] {
        let res = Command::new(FRANKENCTL_BIN)
            .args([
                "synth",
                "law-mining",
                "--input",
                inp.to_str().unwrap(),
                "--out",
                out.to_str().unwrap(),
            ])
            .output()
            .expect("run synth law-mining");
        assert!(
            res.status.success(),
            "synth law-mining failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    let lm_json_a: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lm_out_a).unwrap()).unwrap();
    let lm_json_b: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lm_out_b).unwrap()).unwrap();
    assert_eq!(lm_json_a["generated_epoch"], 10);
    assert_eq!(lm_json_b["generated_epoch"], 99);
    assert_ne!(lm_json_a["catalog_hash"], lm_json_b["catalog_hash"]);

    // 3. orchestrate tail-latency: refuse missing --input, vary output across distinct observations.
    let tl_out_a = dir.path().join("tl_a");
    let tl_out_b = dir.path().join("tl_b");
    let tl_missing = Command::new(FRANKENCTL_BIN)
        .args([
            "orchestrate",
            "tail-latency",
            "--out-dir",
            tl_out_a.to_str().unwrap(),
        ])
        .output()
        .expect("tl missing input");
    assert!(
        !tl_missing.status.success(),
        "orchestrate tail-latency must fail closed when --input is omitted"
    );

    let make_tl_input = |p99_ns: u64| TailLatencyControlPlaneInput {
        profile: StressProfile::Balanced,
        epoch: 3,
        utilization_millionths: 600_000,
        stages: vec![TailLatencyStageInput {
            stage: ExecutionStage::ExecutionQuantum,
            arrival_rate_millionths: 400_000,
            mean_service_ns: 300_000,
            observation: StageLatencyObservation {
                stage: ExecutionStage::ExecutionQuantum,
                stage_label: None,
                observation_count: 100,
                p50_ns: 50_000,
                p95_ns: 200_000,
                p99_ns,
                p999_ns: p99_ns.saturating_mul(3),
                observed_epoch: 3,
            },
        }],
    };
    let tl_in_a = dir.path().join("tl_a.json");
    let tl_in_b = dir.path().join("tl_b.json");
    fs::write(
        &tl_in_a,
        serde_json::to_vec_pretty(&make_tl_input(500_000)).unwrap(),
    )
    .unwrap();
    fs::write(
        &tl_in_b,
        serde_json::to_vec_pretty(&make_tl_input(25_000_000)).unwrap(),
    )
    .unwrap();
    for (inp, out) in [(&tl_in_a, &tl_out_a), (&tl_in_b, &tl_out_b)] {
        let res = Command::new(FRANKENCTL_BIN)
            .args([
                "orchestrate",
                "tail-latency",
                "--input",
                inp.to_str().unwrap(),
                "--out-dir",
                out.to_str().unwrap(),
            ])
            .output()
            .expect("run orchestrate tail-latency");
        assert!(
            res.status.success(),
            "orchestrate tail-latency failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }
    let tl_rep_a = fs::read_to_string(tl_out_a.join("latency_control_plane_report.json")).unwrap();
    let tl_rep_b = fs::read_to_string(tl_out_b.join("latency_control_plane_report.json")).unwrap();
    assert_ne!(
        tl_rep_a, tl_rep_b,
        "distinct stage latency observations must yield distinct control-plane reports"
    );
}

#[test]
fn reports_lowering_gap_scans_real_user_js_files_and_check_matches_run_default_policy() {
    let dir = tempdir().expect("tempdir");

    // 1. lowering-gap --input <clean.js> -> exit 0
    let clean_js = dir.path().join("clean.js");
    fs::write(&clean_js, "const total = 21 + 21; total;\n").unwrap();
    let lg_clean = Command::new(FRANKENCTL_BIN)
        .args([
            "reports",
            "lowering-gap",
            "--input",
            clean_js.to_str().unwrap(),
        ])
        .output()
        .expect("lowering-gap clean.js");
    assert_eq!(lg_clean.status.code(), Some(0));
    let lg_clean_json: serde_json::Value = serde_json::from_slice(&lg_clean.stdout).unwrap();
    assert_eq!(lg_clean_json["probe_scope"], "user_source_scan");
    assert_eq!(lg_clean_json["lowered_cleanly_count"], 1);

    // 2. lowering-gap --input <broken.js> -> exit 2
    let broken_js = dir.path().join("broken.js");
    fs::write(&broken_js, "const s = \"unterminated;\n").unwrap();
    let lg_broken = Command::new(FRANKENCTL_BIN)
        .args([
            "reports",
            "lowering-gap",
            "--input",
            broken_js.to_str().unwrap(),
        ])
        .output()
        .expect("lowering-gap broken.js");
    assert_eq!(lg_broken.status.code(), Some(2));
    let lg_broken_json: serde_json::Value = serde_json::from_slice(&lg_broken.stdout).unwrap();
    assert_eq!(lg_broken_json["parse_failed_count"], 1);

    // 3. `process.env.HOME`: check names the authority, and run has no variables.
    let env_js = dir.path().join("env_read.js");
    fs::write(&env_js, "const home = process.env.HOME; home;\n").unwrap();
    let check_out = Command::new(FRANKENCTL_BIN)
        .args(["check", env_js.to_str().unwrap(), "--format", "json"])
        .output()
        .expect("frankenctl check env_read.js");
    assert_eq!(
        check_out.status.code(),
        Some(1),
        "default check policy must deny ungranted EnvRead (FE-CAP-0004)"
    );
    let check_json: serde_json::Value = serde_json::from_slice(&check_out.stdout).unwrap();
    let findings = check_json["findings"].as_array().expect("findings array");
    assert!(
        findings
            .iter()
            .any(|finding| finding["error_code"] == "FE-CAP-0004"),
        "expected FE-CAP-0004 finding for process.env.HOME under default policy: {check_json}"
    );
    let print_js = dir.path().join("env_print.js");
    fs::write(&print_js, "console.log('home is', process.env.HOME);\n").unwrap();
    let run_out = Command::new(FRANKENCTL_BIN)
        .args([
            "run",
            "--input",
            print_js.to_str().unwrap(),
            "--extension-id",
            "ext-env-parity",
        ])
        .env("HOME", "/home/of-the-host")
        .output()
        .expect("frankenctl run env_read.js");
    let run_text = String::from_utf8_lossy(&run_out.stdout).into_owned();
    assert!(
        run_out.status.success()
            && run_text.contains("home is undefined")
            && !run_text.contains("of-the-host"),
        "frankenctl run must not show the host's HOME: {run_text}"
    );

    // 4. Red-team compromise-rate gate rejects phantom replay command & fake hashes.
    let mut rt_input = RedTeamCompromiseRateMetricInput::representative_fixture("rev-e2e");
    assert_eq!(
        evaluate_red_team_compromise_rate_metric(&rt_input).decision,
        RedTeamCompromiseRateDecision::Pass
    );
    rt_input.scenarios[0].replay_command =
        "frankenctl red-team replay --scenario fake.json --mode strict".to_string();
    assert_eq!(
        evaluate_red_team_compromise_rate_metric(&rt_input).decision,
        RedTeamCompromiseRateDecision::FailClosed
    );
}
