//! Integration tests for Pillar 5a (`bd-rc-2026-12-14-bridge-kbhh6.13` & `.14`):
//! - Verifies `benchmarks/runtime_comparison/manifest.json` declares 35 cases with
//!   `resource_envelope` on `memory-allocation-pressure` (`524288` heap objects,
//!   `50_000_000` instructions).
//! - Executes `memory_allocation_pressure.js` end-to-end through `HybridRouter`
//!   using its manifest `resource_envelope`, asserting exact console output `400000`.
//! - Exercises M3 predictable Fan-Grama-Liu GRO e-process + deterministic BCa 95% CI
//!   and honest-credit `PerfComparisonClass` classification (`perf_eprocess_gate`).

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
fn m3_gro_eprocess_detects_real_speedup_flags_regression_and_classifies_credit_honestly() {
    // 1. Real 2x speedup vs live incumbent (incumbent 1000us, engine 500us).
    let win_samples: Vec<PairedTimingSample> = (0..24)
        .map(|i| PairedTimingSample {
            incumbent_ns: 1_000_000 + (i % 5) * 10_000,
            engine_ns: 500_000 + (i % 3) * 5_000,
        })
        .collect();
    let win_report = evaluate_perf_eprocess_gate(
        "micro-incumbent-win",
        PerfComparisonClass::LiveIncumbent,
        &win_samples,
        1.10,
        0.05,
    );
    assert_eq!(
        win_report.decision,
        PerfEprocessDecision::DisruptiveWinVerified
    );
    assert!(win_report.bca_ci95_lower > 1.10);
    assert!(win_report.win_e_value >= 20.0);

    // 2. Self-speedup (Tier-I vs Tier-R) is MAINTENANCE, NEVER a DisruptiveWinVerified.
    let maint_report = evaluate_perf_eprocess_gate(
        "tier-i-vs-tier-r-maintenance",
        PerfComparisonClass::MaintenanceSelfSpeedup,
        &win_samples,
        1.10,
        0.05,
    );
    assert_eq!(
        maint_report.decision,
        PerfEprocessDecision::MaintenanceUpliftVerified
    );

    // 3. Real 2x regression (engine 2000us vs incumbent 1000us) blocks fail-closed.
    let reg_samples: Vec<PairedTimingSample> = (0..24)
        .map(|i| PairedTimingSample {
            incumbent_ns: 1_000_000 + (i % 4) * 5_000,
            engine_ns: 2_000_000 + (i % 3) * 10_000,
        })
        .collect();
    let reg_report = evaluate_perf_eprocess_gate(
        "macro-regression-detected",
        PerfComparisonClass::LiveIncumbent,
        &reg_samples,
        1.10,
        0.05,
    );
    assert_eq!(reg_report.decision, PerfEprocessDecision::RegressionBlocked);
    assert!(reg_report.bca_ci95_upper < 1.0);
    assert!(reg_report.regression_e_value >= 20.0);
}
