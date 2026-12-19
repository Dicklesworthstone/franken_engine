//! Integration tests for Pillar 5a (`bd-rc-2026-12-14-bridge-kbhh6.13` & `.14`):
//! - Verifies `benchmarks/runtime_comparison/manifest.json` declares 35 cases with
//!   `resource_envelope` on `memory-allocation-pressure` (`524288` heap objects,
//!   `50_000_000` instructions).
//! - Executes `memory_allocation_pressure.js` end-to-end through `HybridRouter`
//!   using its manifest `resource_envelope`, asserting exact console output `400000`.
//! - Exercises the M3 paired e-process and deterministic BCa 95% CI on
//!   synthetic data. No timing fixture authenticates a live incumbent.

#![forbid(unsafe_code)]

use frankenengine_engine::differential_oracle_perf::load_runtime_comparison_corpus;
use frankenengine_engine::perf_eprocess_gate::{
    PairedTimingSample, PerfComparisonClass, PerfEprocessDecision, evaluate_perf_eprocess_gate,
};
use frankenengine_engine::workspace_locator::resolve_workspace_root;
use frankenengine_engine::{EngineMemoryBudget, HybridRouter};

#[test]
fn runtime_comparison_manifest_declares_35_cases_and_memory_pressure_runs_to_exact_400000() {
    let ws = resolve_workspace_root(None).expect("locate workspace root");
    let manifest_path = ws.root.join("benchmarks/runtime_comparison/manifest.json");
    let corpus =
        load_runtime_comparison_corpus(&manifest_path).expect("load 35-case comparison manifest");
    assert_eq!(
        corpus.len(),
        35,
        "manifest must contain all 35 corpus cases"
    );

    let mem_case = corpus
        .iter()
        .find(|c| c.case_id == "memory-allocation-pressure")
        .expect("memory-allocation-pressure case must exist");
    let envelope = mem_case
        .resource_envelope
        .expect("memory-allocation-pressure must declare resource_envelope");
    assert_eq!(envelope.max_heap_objects, Some(524_288));
    assert_eq!(envelope.instruction_budget, Some(50_000_000));

    let prepared = HybridRouter::prepare_eval(&mem_case.source).expect("prepare mem pressure JS");
    let mut router = HybridRouter::default();
    let outcome = router
        .eval_prepared_with_budgets(
            &prepared,
            envelope.instruction_budget,
            Some(EngineMemoryBudget {
                max_heap_objects: envelope.max_heap_objects.unwrap(),
                max_total_memory_bytes: u64::from(envelope.max_heap_objects.unwrap()) * 4_096,
            }),
        )
        .expect("memory-allocation-pressure must complete under its declared resource_envelope");

    let messages: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        messages,
        vec!["400000"],
        "memory-allocation-pressure must match Node/Bun exact output 400000"
    );
}

#[test]
fn m3_eprocess_distinguishes_synthetic_signals_from_live_credit() {
    let win_sample = |i: u64| PairedTimingSample {
        incumbent_ns: 1_000_000 + (i % 5) * 10_000,
        engine_ns: 500_000 + (i % 3) * 5_000,
    };
    let reg_sample = |i: u64| PairedTimingSample {
        incumbent_ns: 1_000_000 + (i % 4) * 5_000,
        engine_ns: 2_000_000 + (i % 3) * 10_000,
    };
    let short_win: Vec<_> = (0..24).map(win_sample).collect();
    let short_reg: Vec<_> = (0..24).map(reg_sample).collect();
    // v1 admitted DisruptiveWinVerified, MaintenanceUpliftVerified and
    // RegressionBlocked here. Either exact 24-block path has probability
    // 0.94^24 under a null with a 6% adverse tail in the tested direction.
    assert!(0.94_f64.powi(24) > 0.05);
    let rare = (1_000.0_f64 / 131_072_000.0).ln();
    for (win, reg) in short_win.iter().zip(&short_reg) {
        let forward = (win.incumbent_ns as f64 / win.engine_ns as f64).ln();
        let reverse = (reg.engine_ns as f64 / reg.incumbent_ns as f64).ln();
        assert!(0.94 * forward + 0.06 * rare < 1.10_f64.ln());
        assert!(0.94 * reverse + 0.06 * rare < 0.0);
    }
    for class in [
        PerfComparisonClass::LiveIncumbent,
        PerfComparisonClass::MaintenanceSelfSpeedup,
    ] {
        let short =
            evaluate_perf_eprocess_gate("micro-incumbent-win", class, &short_win, 24, 1.10, 0.05);
        assert_eq!(short.decision, PerfEprocessDecision::InconclusiveContinue);
        assert!((short.win_log_e_value - 0.225_715_303_335_054_52).abs() < 1e-14);
        assert!(short.bca_ci95_lower > 1.10);
    }
    let short = evaluate_perf_eprocess_gate(
        "macro-regression-detected",
        PerfComparisonClass::LiveIncumbent,
        &short_reg,
        24,
        1.10,
        0.05,
    );
    assert_eq!(short.decision, PerfEprocessDecision::InconclusiveContinue);
    assert!((short.regression_log_e_value - 0.256_881_736_374_131_7).abs() < 1e-14);
    assert!(short.bca_ci95_upper < 1.0);

    // Independently planned synthetic power controls (kbhh6.54).
    let win_samples: Vec<_> = (0..2_400).map(win_sample).collect();
    let win_report = evaluate_perf_eprocess_gate(
        "micro-incumbent-win",
        PerfComparisonClass::LiveIncumbent,
        &win_samples,
        2_400,
        1.10,
        0.05,
    );
    assert_eq!(
        win_report.decision,
        PerfEprocessDecision::WinPendingVerification
    );
    assert!(win_report.bca_ci95_lower > 1.10);
    assert!(win_report.win_e_value >= 40.0);

    let maint_report = evaluate_perf_eprocess_gate(
        "tier-i-vs-tier-r-maintenance",
        PerfComparisonClass::MaintenanceSelfSpeedup,
        &win_samples,
        2_400,
        1.10,
        0.05,
    );
    assert_eq!(
        maint_report.decision,
        PerfEprocessDecision::MaintenanceUpliftVerified
    );

    let reg_samples: Vec<_> = (0..2_400).map(reg_sample).collect();
    let reg_report = evaluate_perf_eprocess_gate(
        "macro-regression-detected",
        PerfComparisonClass::LiveIncumbent,
        &reg_samples,
        2_400,
        1.10,
        0.05,
    );
    assert_eq!(reg_report.decision, PerfEprocessDecision::RegressionBlocked);
    assert!(reg_report.bca_ci95_upper < 1.0);
    assert!(reg_report.regression_e_value >= 40.0);

    let mut dropped = win_samples;
    dropped.remove(2);
    let incomplete = evaluate_perf_eprocess_gate(
        "micro-incumbent-win",
        PerfComparisonClass::LiveIncumbent,
        &dropped,
        2_400,
        1.10,
        0.05,
    );
    assert_eq!(incomplete.decision, PerfEprocessDecision::InvalidInput);
    for pair in &mut dropped {
        pair.incumbent_ns = pair.engine_ns;
    }
    let identical = evaluate_perf_eprocess_gate(
        "identical",
        PerfComparisonClass::LiveIncumbent,
        &dropped,
        2_399,
        1.10,
        0.05,
    );
    assert_eq!(
        identical.decision,
        PerfEprocessDecision::InconclusiveContinue
    );
}
