#![forbid(unsafe_code)]
//! Resource limits exercised through the public parse/lower/execute boundary.

use frankenengine_engine as runtime;

use std::collections::BTreeMap;

use runtime::baseline_interpreter::{InterpreterError, LaneChoice};
use runtime::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use runtime::runtime_config::RuntimeConfig;

fn package(source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "orchestrator-resource-budget".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: Vec::new(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn orchestrator(lane: LaneChoice, runtime: RuntimeConfig) -> ExecutionOrchestrator {
    ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .expect("valid lab resource configuration")
}

fn assert_closed(error: &OrchestratorError) {
    let failure = error
        .post_cell_failure()
        .expect("native refusal must retain execution-cell cleanup");
    assert!(failure.cleanup.close_succeeded());
}

#[test]
fn configured_instruction_limits_reach_both_native_profiles() {
    let package = package("while (true) {}");
    for (lane, budget) in [(LaneChoice::QuickJs, 7), (LaneChoice::V8, 11)] {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_budget = 7;
        runtime.execution.throughput_budget = 11;
        let mut orchestrator = orchestrator(lane, runtime);
        let error = orchestrator.execute(&package).expect_err("loop must stop");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                    executed,
                    budget: actual,
                }) if *executed == budget && *actual == budget
            ),
            "{lane}: configured {budget}, got {error:?}"
        );
        assert_closed(&error);
        assert_eq!(orchestrator.execution_count(), 0);
    }
}

#[test]
fn configured_register_limits_reach_both_native_profiles() {
    let package = package("let a = 1; let b = 2; a + b;");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        orchestrator(lane, RuntimeConfig::default())
            .execute(&package)
            .expect("positive control must execute with the ordinary register allowance");
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_max_registers = 2;
        runtime.execution.throughput_max_registers = 2;
        let error = orchestrator(lane, runtime)
            .execute(&package)
            .expect_err("configured register ceiling must be enforced");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::RegisterOutOfBounds {
                    max: 2,
                    ..
                })
            ),
            "{lane}: {error:?}"
        );
        assert_closed(&error);
    }
}

/// A function holding 96 locals and a 64-entry object literal whose last
/// value is another 64-entry literal: its compiled frame is wider than the
/// deterministic lane's default 256 registers (bd-9vouw.262's program).
/// Node v22.2.0 prints "4560 64 64 63".
fn wide_frame_program() -> String {
    let declarations: String = (0..96).map(|i| format!("var v{i} = {i};")).collect();
    let inner: Vec<String> = (0..64).map(|j| format!("i{j}: v{}", j % 96)).collect();
    let mut outer: Vec<String> = (0..63).map(|i| format!("k{i}: v{i}")).collect();
    outer.push(format!("k63: {{ {} }}", inner.join(", ")));
    let uses: Vec<String> = (0..96).map(|i| format!("v{i}")).collect();
    format!(
        "function wide() {{ {declarations} var o = {{ {} }}; return [{}, \
         Object.keys(o).length, Object.keys(o.k63).length, o.k63.i63]; }} \
         console.log(wide().join(' '));",
        outer.join(", "),
        uses.join(" + ")
    )
}

/// bd-9vouw.262 follow-up: growing the lanes' register windows to the entry
/// module's widest frame is the host's opt-in (`frankenctl run` sets it).
/// Without it the deterministic lane's configured 256 registers stay the
/// ceiling and refuse the wide module (as configured_register_limits_*
/// requires of any configured window); with it the module runs. The program
/// calls Object.keys, so the package holds the `builtin` grant frankenctl
/// gives every run (without it the opted-in run is refused at
/// `builtin:ObjectKeys`, not at the window).
#[test]
fn register_window_auto_sizing_is_the_hosts_opt_in() {
    let wide = ExtensionPackage {
        capabilities: vec!["builtin".to_string()],
        ..package(&wide_frame_program())
    };
    let error = orchestrator(LaneChoice::QuickJs, RuntimeConfig::default())
        .execute(&wide)
        .expect_err("the configured 256-register window is the ceiling");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::RegisterOutOfBounds { max: 256, .. })
        ),
        "{error:?}"
    );
    assert_closed(&error);
    let result = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(LaneChoice::QuickJs),
            auto_size_register_window: true,
            ..OrchestratorConfig::default()
        },
        RuntimeConfig::default(),
    )
    .expect("valid lab resource configuration")
    .execute(&wide)
    .expect("the opted-in window grows to the module's widest frame");
    let lines: Vec<&str> = result
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(lines, ["4560 64 64 63"]);
}

#[test]
fn configured_call_depth_reaches_both_native_profiles() {
    let package = package(
        "function descend(n) { if (n === 0) { return 42; } \
         return descend(n - 1); } descend(8);",
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        orchestrator(lane, RuntimeConfig::default())
            .execute(&package)
            .expect("positive control must finish the finite recursive program");
        let mut runtime = RuntimeConfig::default();
        runtime.execution.max_call_depth = 2;
        let error = orchestrator(lane, runtime)
            .execute(&package)
            .expect_err("configured call depth must be enforced");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::StackOverflow { max: 2, .. })
            ),
            "{lane}: {error:?}"
        );
        assert_closed(&error);
    }
}

#[test]
fn operator_can_grant_more_than_the_default_instruction_allowance() {
    let default_runtime = RuntimeConfig::default();
    let default_budget = default_runtime.execution.deterministic_budget;
    let work = package("let count = 0; while (count < 50000) { count = count + 1; } count;");
    let default_error = orchestrator(LaneChoice::QuickJs, default_runtime)
        .execute(&work)
        .expect_err("workload must exceed the default QuickJS instruction allowance");
    assert!(
        matches!(
            default_error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                executed,
                budget,
            }) if *executed == default_budget && *budget == default_budget
        ),
        "expected default budget exhaustion, got {default_error:?}"
    );
    assert_closed(&default_error);

    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 2_000_000;
    let result = orchestrator(LaneChoice::QuickJs, runtime)
        .execute(&work)
        .expect("configured allowance must not silently revert to profile defaults");
    assert!(result.instructions_executed > default_budget);
    assert!(result.instructions_executed <= 2_000_000);
    assert_eq!(result.execution_value, "50000");
    assert_eq!(result.lane, LaneChoice::QuickJs);
}

#[test]
fn adaptive_dispatch_also_uses_the_selected_profiles_configured_limit() {
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 7;
    runtime.execution.throughput_budget = 7;
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig::default(),
        runtime,
    )
    .expect("valid adaptive resource configuration");
    let error = orchestrator
        .execute(&package("while (true) {}"))
        .expect_err("adaptive routing cannot bypass the configured instruction ceiling");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                executed: 7,
                budget: 7,
            })
        ),
        "{error:?}"
    );
    assert_closed(&error);
}

#[test]
fn configured_budget_is_bound_into_the_cell_authority_transcript() {
    for (lane, budget) in [(LaneChoice::QuickJs, 128), (LaneChoice::V8, 256)] {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_budget = 128;
        runtime.execution.throughput_budget = 256;
        let result = orchestrator(lane, runtime)
            .execute(&package("42;"))
            .expect("bounded program must execute");
        let transcript = result
            .cell_execution_transcript
            .as_ref()
            .expect("successful native execution retains its authority transcript");
        transcript
            .verify()
            .expect("configured authority must replay");
        assert_eq!(transcript.authority.instruction_budget, budget);
        assert!(result.instructions_executed <= budget);
    }
}

fn shared_orchestrator(
    pool: &runtime::execution_orchestrator::ExecutionWorkPool,
    lane: Option<LaneChoice>,
) -> ExecutionOrchestrator {
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 128;
    runtime.execution.throughput_budget = 256;
    ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: lane,
            work_pool: Some(pool.clone()),
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .expect("valid shared execution configuration")
}

fn assert_shared_denial(error: &OrchestratorError, requested: u64, remaining: u64) {
    use runtime::execution_orchestrator::WorkBudgetError;
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::WorkBudget(WorkBudgetError::Exhausted {
                requested: actual_requested,
                remaining: actual_remaining,
            }) if *actual_requested == requested && *actual_remaining == remaining
        ),
        "expected shared denial {requested}/{remaining}, got {error:?}"
    );
    assert_closed(error);
}

#[test]
fn ordinary_execute_cannot_reset_the_shared_allowance() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let pool = ExecutionWorkPool::new(256);
    let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
    for remaining in [128, 0] {
        let result = orchestrator.execute(&package("42;")).unwrap();
        assert!(result.instructions_executed > 0 && result.instructions_executed < 128);
        assert_eq!(
            pool.remaining(),
            remaining,
            "early completion is not a refund"
        );
    }
    let error = orchestrator.execute(&package("42;")).unwrap_err();
    assert_shared_denial(&error, 128, 0);
    assert_eq!(orchestrator.execution_count(), 2);
    drop(orchestrator);
    let error = shared_orchestrator(&pool, Some(LaneChoice::QuickJs))
        .execute(&package("42;"))
        .unwrap_err();
    assert_shared_denial(&error, 128, 0);
}

#[test]
fn cloned_orchestrator_configuration_shares_instead_of_minting_work() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let pool = ExecutionWorkPool::new(128);
    let config = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        work_pool: Some(pool.clone()),
        ..OrchestratorConfig::default()
    };
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 128;
    let mut first =
        ExecutionOrchestrator::try_new_lab_with_runtime_config(config.clone(), runtime.clone())
            .unwrap();
    let mut second =
        ExecutionOrchestrator::try_new_lab_with_runtime_config(config, runtime).unwrap();
    first.execute(&package("42;")).unwrap();
    let error = second.execute(&package("42;")).unwrap_err();
    assert_shared_denial(&error, 128, 0);
    assert_eq!(second.execution_count(), 0);
}

#[test]
fn native_failure_and_budget_exhaustion_burn_the_admitted_allowance() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    for source in ["throw 7;", "while (true) {}"] {
        let pool = ExecutionWorkPool::new(128);
        let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
        let error = orchestrator.execute(&package(source)).unwrap_err();
        match source {
            "throw 7;" => assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::UncaughtException { .. })
            )),
            _ => assert!(matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                    budget: 128,
                    ..
                })
            )),
        }
        assert_closed(&error);
        assert_eq!(pool.remaining(), 0);
        let retry = orchestrator.execute(&package("42;")).unwrap_err();
        assert_shared_denial(&retry, 128, 0);
    }
}

#[test]
fn validation_and_parsing_do_not_spend_native_instruction_reservations() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let pool = ExecutionWorkPool::new(128);
    let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
    for source in ["", "let = ;"] {
        let error = orchestrator.execute(&package(source)).unwrap_err();
        assert!(!matches!(
            error.primary_error(),
            OrchestratorError::WorkBudget(_)
        ));
        assert_eq!(pool.remaining(), 128);
    }
    orchestrator.execute(&package("42;")).unwrap();
    assert_eq!(pool.remaining(), 0);
}

#[test]
fn chosen_profile_not_default_or_average_determines_admission() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let pool = ExecutionWorkPool::new(384);
    shared_orchestrator(&pool, Some(LaneChoice::QuickJs))
        .execute(&package("42;"))
        .unwrap();
    assert_eq!(pool.remaining(), 256);
    shared_orchestrator(&pool, Some(LaneChoice::V8))
        .execute(&package("42;"))
        .unwrap();
    assert_eq!(pool.remaining(), 0);
    let error = shared_orchestrator(&pool, Some(LaneChoice::V8))
        .execute(&package("42;"))
        .unwrap_err();
    assert_shared_denial(&error, 256, 0);
}

#[test]
fn exhausted_tenant_cannot_take_a_siblings_delegated_allowance() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let root = ExecutionWorkPool::new(384);
    let tenant_a = root.partition(128).unwrap();
    let tenant_b = root.partition(256).unwrap();
    let mut a = shared_orchestrator(&tenant_a, Some(LaneChoice::QuickJs));
    let mut b = shared_orchestrator(&tenant_b, Some(LaneChoice::V8));
    a.execute(&package("42;")).unwrap();
    assert_shared_denial(&a.execute(&package("42;")).unwrap_err(), 128, 0);
    assert_eq!(tenant_b.remaining(), 256);
    b.execute(&package("42;")).unwrap();
    assert_eq!(tenant_b.remaining(), 0);
    assert_eq!(root.remaining(), 0);
}

#[test]
fn adaptive_selection_reserves_the_profile_that_actually_executes() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let pool = ExecutionWorkPool::new(1024);
    let result = shared_orchestrator(&pool, None)
        .execute(&package("42;"))
        .unwrap();
    let charged = match result.lane {
        LaneChoice::QuickJs => 128,
        LaneChoice::V8 => 256,
    };
    assert_eq!(pool.committed(), charged);
    assert_eq!(pool.remaining(), 1024 - charged);
}

#[test]
fn independent_workers_cannot_overcommit_one_shared_pool() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::{Arc, Barrier};
    let pool = ExecutionWorkPool::new(512);
    let start = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let pool = pool.clone();
            let start = Arc::clone(&start);
            std::thread::spawn(move || {
                // Construct Rc-based interpreter state on its owning thread.
                let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
                start.wait();
                match orchestrator.execute(&package("42;")) {
                    Ok(result) => {
                        assert!(result.instructions_executed > 0);
                        true
                    }
                    Err(error) => {
                        assert_shared_denial(&error, 128, 0);
                        false
                    }
                }
            })
        })
        .collect();
    let admitted = handles
        .into_iter()
        .map(|worker| usize::from(worker.join().expect("worker must not panic")))
        .sum::<usize>();
    assert_eq!(admitted, 4);
    assert_eq!(pool.committed(), 512);
    assert_eq!(pool.remaining(), 0);
}

#[test]
fn core_and_engine_orchestrators_spend_the_same_host_pool() {
    use frankenengine_core::execution_orchestrator as core;
    use runtime::execution_orchestrator::ExecutionWorkPool;

    let pool = ExecutionWorkPool::new(256);
    let mut engine = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
    engine.execute(&package("42;")).unwrap();
    assert_eq!(pool.remaining(), 128);

    let mut runtime = frankenengine_core::runtime_config::RuntimeConfig::default();
    runtime.execution.deterministic_budget = 128;
    let mut core = core::ExecutionOrchestrator::try_new_lab_with_runtime_config(
        core::OrchestratorConfig {
            force_lane: Some(frankenengine_core::baseline_interpreter::LaneChoice::QuickJs),
            work_pool: Some(pool.clone()),
            ..core::OrchestratorConfig::default()
        },
        runtime,
    )
    .unwrap();
    core.execute(&core::ExtensionPackage {
        extension_id: "shared-core-engine-pool".to_string(),
        source: "42;".to_string(),
        source_file: None,
        capabilities: Vec::new(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    })
    .unwrap();
    assert_eq!(pool.remaining(), 0);
    assert_shared_denial(&engine.execute(&package("42;")).unwrap_err(), 128, 0);
}

#[test]
fn shared_denial_prevents_real_filesystem_effects_and_preserves_recorder_history() {
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::Arc;

    let root = tempfile::tempdir().expect("private filesystem root");
    let provider = Arc::new(SandboxedHostIo::with_root(root.path()).unwrap());
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
    let pool = ExecutionWorkPool::new(4096);
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 4096;
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(LaneChoice::QuickJs),
            work_pool: Some(pool.clone()),
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .unwrap();
    orchestrator.set_host_io(provider, Some(recorder_dyn));
    let mut admitted = package(
        "require('fs').writeFileSync('allowed.txt', 'real effect bytes'); \
         require('fs').readFileSync('allowed.txt');",
    );
    admitted.capabilities = ["vm_dispatch", "heap_allocate", "fs_read", "fs_write"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let result = orchestrator.execute(&admitted).unwrap();
    assert_eq!(
        std::fs::read(root.path().join("allowed.txt")).unwrap(),
        b"real effect bytes"
    );
    assert!(!result.host_effect_transcript.is_empty());
    let previous_entries = recorder.entries();
    assert!(!previous_entries.is_empty());
    assert_eq!(pool.remaining(), 0);

    admitted.source = "require('fs').writeFileSync('denied.txt', 'must never run');".to_string();
    let error = orchestrator.execute(&admitted).unwrap_err();
    assert_shared_denial(&error, 4096, 0);
    assert!(!root.path().join("denied.txt").exists());
    assert_eq!(recorder.entries(), previous_entries);
    assert_eq!(orchestrator.execution_count(), 1);
}

#[test]
fn insufficient_admission_leaves_the_residual_pool_untouched() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    for available in [0, 127] {
        let pool = ExecutionWorkPool::new(available);
        let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
        let error = orchestrator.execute(&package("42;")).unwrap_err();
        assert_shared_denial(&error, 128, available);
        assert_eq!(pool.remaining(), available);
        assert_eq!(pool.committed(), 0);
        assert_eq!(orchestrator.execution_count(), 0);
    }
}

// Admission refusal through the ordinary orchestrator, including its cleanup
// path. These pre-dispatch cases do not claim in-flight orchestrator cancellation.
fn assert_scope_revoked(error: &OrchestratorError) {
    use runtime::execution_orchestrator::WorkBudgetError;
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::WorkBudget(WorkBudgetError::Revoked)
        ),
        "expected work-scope revocation, got {error:?}"
    );
    assert_closed(error);
}

#[test]
fn revoked_scope_denies_forced_and_adaptive_dispatch_with_unspent_quota() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
        let pool = ExecutionWorkPool::new(512);
        let mut orchestrator = shared_orchestrator(&pool, lane);
        pool.revoke();
        let error = orchestrator.execute(&package("42;")).unwrap_err();
        assert_scope_revoked(&error);
        assert_eq!(orchestrator.execution_count(), 0);
        assert_eq!(pool.remaining(), 512);
        assert_eq!(pool.committed(), 0);
    }
}

#[test]
fn ancestor_revocation_reaches_existing_and_recreated_orchestrators() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let root = ExecutionWorkPool::new(512);
    let tenant = root.partition(512).unwrap();
    let cell = tenant.partition(512).unwrap();
    let mut existing = shared_orchestrator(&cell, Some(LaneChoice::QuickJs));
    root.revoke();
    assert_scope_revoked(&existing.execute(&package("42;")).unwrap_err());
    drop(existing);
    for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
        let mut recreated = shared_orchestrator(&cell, lane);
        assert_scope_revoked(&recreated.execute(&package("42;")).unwrap_err());
        assert_eq!(recreated.execution_count(), 0);
    }
    assert_eq!(root.remaining(), 0);
    assert_eq!(cell.remaining(), 512);
    assert!(tenant.is_revoked() && cell.is_revoked());
}

#[test]
fn tenant_revocation_stops_reuse_but_preserves_sibling_and_parent_execution() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    let root = ExecutionWorkPool::new(640);
    let tenant_a = root.partition(256).unwrap();
    let tenant_b = root.partition(256).unwrap();
    let mut a = shared_orchestrator(&tenant_a, Some(LaneChoice::QuickJs));
    let mut b = shared_orchestrator(&tenant_b, Some(LaneChoice::V8));
    a.execute(&package("42;")).unwrap();
    assert_eq!(tenant_a.remaining(), 128);
    tenant_a.revoke();
    assert_scope_revoked(&a.execute(&package("42;")).unwrap_err());
    assert_eq!(a.execution_count(), 1);
    assert_eq!(tenant_a.remaining(), 128);
    b.execute(&package("42;")).unwrap();
    shared_orchestrator(&root, Some(LaneChoice::QuickJs))
        .execute(&package("42;"))
        .unwrap();
    assert!(!tenant_b.is_revoked() && !root.is_revoked());
    assert_eq!(tenant_b.remaining(), 0);
    assert_eq!(root.remaining(), 0);
}

#[test]
fn scope_revocation_remains_typed_even_when_the_balance_is_insufficient() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    for available in [0, 127, 512] {
        let pool = ExecutionWorkPool::new(available);
        pool.revoke();
        let mut orchestrator = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
        assert_scope_revoked(&orchestrator.execute(&package("42;")).unwrap_err());
        assert_eq!(pool.remaining(), available);
        assert_eq!(pool.committed(), 0);
        assert_eq!(orchestrator.execution_count(), 0);
    }
}

#[test]
fn revocation_reaches_preconfigured_workers_before_public_dispatch() {
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::mpsc;
    use std::time::Duration;

    let pool = ExecutionWorkPool::new(2048);
    let (ready_tx, ready_rx) = mpsc::channel();
    let mut releases = Vec::new();
    let workers: Vec<_> = (0..8)
        .map(|index| {
            let pool = pool.clone();
            let ready = ready_tx.clone();
            let (release_tx, release_rx) = mpsc::channel();
            releases.push(release_tx);
            std::thread::spawn(move || {
                // Keep the native Rc-based runtime on its owning thread.
                let lane = if index % 2 == 0 {
                    LaneChoice::QuickJs
                } else {
                    LaneChoice::V8
                };
                let mut orchestrator = shared_orchestrator(&pool, Some(lane));
                ready.send(()).unwrap();
                release_rx.recv().unwrap();
                assert_scope_revoked(&orchestrator.execute(&package("42;")).unwrap_err());
                assert_eq!(orchestrator.execution_count(), 0);
            })
        })
        .collect();
    drop(ready_tx);
    for _ in 0..workers.len() {
        ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("worker must initialize before revocation");
    }
    pool.revoke();
    for release in releases {
        release.send(()).unwrap();
    }
    for worker in workers {
        worker
            .join()
            .expect("revoked worker must cleanly deny dispatch");
    }
    assert_eq!(pool.remaining(), 2048);
    assert_eq!(pool.committed(), 0);
}

#[test]
fn revocation_with_remaining_quota_prevents_host_effects_without_resetting_history() {
    use frankenengine_extension_host::host_io::{
        HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::Arc;

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let root = tempfile::tempdir().expect("private filesystem root");
        let provider = Arc::new(SandboxedHostIo::with_root(root.path()).unwrap());
        let recorder = Arc::new(InMemoryHostIoTranscript::recording());
        let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
        let pool = ExecutionWorkPool::new(8192);
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_budget = 4096;
        runtime.execution.throughput_budget = 4096;
        let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                work_pool: Some(pool.clone()),
                ..OrchestratorConfig::default()
            },
            runtime,
        )
        .unwrap();
        orchestrator.set_host_io(provider, Some(recorder_dyn));
        let mut work = package("require('fs').writeFileSync('allowed.txt', 'before revocation');");
        work.capabilities = ["vm_dispatch", "heap_allocate", "fs_read", "fs_write"]
            .into_iter()
            .map(str::to_string)
            .collect();
        orchestrator.execute(&work).unwrap();
        assert_eq!(
            std::fs::read(root.path().join("allowed.txt")).unwrap(),
            b"before revocation"
        );
        let history = recorder.entries();
        assert!(
            !history.is_empty(),
            "positive control must record real host I/O"
        );
        assert_eq!(pool.remaining(), 4096);

        pool.revoke();
        work.source = "require('fs').writeFileSync('denied.txt', 'must not run');".to_string();
        assert_scope_revoked(&orchestrator.execute(&work).unwrap_err());
        assert!(!root.path().join("denied.txt").exists());
        assert_eq!(recorder.entries(), history);
        assert_eq!(orchestrator.execution_count(), 1);
        assert_eq!(pool.remaining(), 4096);
        assert_eq!(pool.committed(), 4096);
    }
}

#[test]
fn one_revocation_blocks_both_core_and_engine_public_entrypoints() {
    use frankenengine_core::execution_orchestrator as core;
    use runtime::execution_orchestrator::ExecutionWorkPool;

    let pool = ExecutionWorkPool::new(512);
    let mut engine = shared_orchestrator(&pool, Some(LaneChoice::QuickJs));
    let mut config = frankenengine_core::runtime_config::RuntimeConfig::default();
    config.execution.deterministic_budget = 128;
    let mut core = core::ExecutionOrchestrator::try_new_lab_with_runtime_config(
        core::OrchestratorConfig {
            force_lane: Some(frankenengine_core::baseline_interpreter::LaneChoice::QuickJs),
            work_pool: Some(pool.clone()),
            ..core::OrchestratorConfig::default()
        },
        config,
    )
    .unwrap();
    pool.revoke();
    assert_scope_revoked(&engine.execute(&package("42;")).unwrap_err());
    let error = core
        .execute(&core::ExtensionPackage {
            extension_id: "cross-crate-revocation".to_string(),
            source: "42;".to_string(),
            source_file: None,
            capabilities: Vec::new(),
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        })
        .unwrap_err();
    assert!(matches!(
        error.primary_error(),
        core::OrchestratorError::WorkBudget(core::WorkBudgetError::Revoked)
    ));
    assert!(
        error
            .post_cell_failure()
            .expect("core denial retains cleanup evidence")
            .cleanup
            .close_succeeded()
    );
    assert_eq!(engine.execution_count(), 0);
    assert_eq!(core.execution_count(), 0);
    assert_eq!(pool.remaining(), 512);
}

#[test]
fn live_scope_revocation_stops_native_work_and_further_real_effects() {
    use frankenengine_extension_host::host_io::{
        HostIoCapability, HostIoExceptionProvenance, HostIoOutcome, HostIoProvider, HostIoRecorder,
        HostIoRequest, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use runtime::checkpoint::CancellationToken;
    use runtime::execution_cell::{CellError, CellExecutionError};
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    // The first effect is real. Revoke only after the sandbox has written its
    // bytes: unlike an admission-race test this proves native execution began.
    #[derive(Debug)]
    struct RevokeAfterEffect {
        provider: SandboxedHostIo,
        root: ExecutionWorkPool,
        caller: CancellationToken,
        calls: AtomicUsize,
    }
    impl HostIoProvider for RevokeAfterEffect {
        fn name(&self) -> &str {
            "revoke-after-real-effect"
        }
        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            self.provider.filesystem_exception_provenance()
        }
        fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let outcome = self.provider.perform(request, granted);
            if outcome.is_ok() {
                self.root.revoke();
                // There is no caller cancellation here. Reset must not erase
                // the independent, irreversible work-scope signal.
                self.caller.reset();
            }
            outcome
        }
    }

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for tail in [
            "while (true) {}",
            "try { require('fs').writeFileSync('denied.txt', 'forbidden'); } catch (e) {} 42;",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let root = ExecutionWorkPool::new(8192);
            let tenant = root.partition(8192).unwrap();
            let caller = CancellationToken::new();
            let provider = Arc::new(RevokeAfterEffect {
                provider: SandboxedHostIo::with_root(directory.path()).unwrap(),
                root: root.clone(),
                caller: caller.clone(),
                calls: AtomicUsize::new(0),
            });
            let recorder = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder_dyn: Arc<dyn HostIoRecorder> = recorder.clone();
            let mut config = RuntimeConfig::default();
            config.execution.deterministic_budget = 4096;
            config.execution.throughput_budget = 4096;
            let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
                OrchestratorConfig {
                    force_lane: Some(lane),
                    work_pool: Some(tenant.clone()),
                    ..OrchestratorConfig::default()
                },
                config,
            )
            .unwrap();
            orchestrator.set_cancellation_token(caller.clone());
            orchestrator.set_host_io(provider.clone(), Some(recorder_dyn));
            let mut package = package(&format!(
                "require('fs').writeFileSync('allowed.txt', 'committed bytes'); {tail}"
            ));
            package.capabilities = ["vm_dispatch", "heap_allocate", "fs_read", "fs_write"]
                .into_iter()
                .map(str::to_string)
                .collect();
            let error = orchestrator.execute(&package).unwrap_err();
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Interpreter(InterpreterError::Cancelled)
                        | OrchestratorError::Cell(CellError::ExecutionBoundary {
                            error: CellExecutionError::Cancelled,
                            ..
                        })
                ),
                "{lane} {tail}: expected typed live cancellation, got {error:?}"
            );
            assert_closed(&error);
            assert_eq!(
                std::fs::read(directory.path().join("allowed.txt")).unwrap(),
                b"committed bytes"
            );
            assert!(!directory.path().join("denied.txt").exists());
            assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
            let entries = recorder.entries();
            assert!(
                matches!(&entries[0].0, HostIoRequest::FsWrite { path, .. } if path == "allowed.txt")
            );
            assert!(
                entries[0].1.is_ok(),
                "revocation cannot undo the completed effect"
            );
            assert_eq!(
                orchestrator.last_failed_host_effect_journal().len(),
                entries.len()
            );
            assert_eq!(
                orchestrator.last_failed_host_effect_journal_records().len(),
                entries.len()
            );
            assert!(orchestrator.last_failed_trace_id().is_some());
            assert_eq!(orchestrator.execution_count(), 0);
            assert_eq!(tenant.remaining(), 4096);
            assert_eq!(tenant.committed(), 4096);
            assert!(tenant.is_revoked());
            assert!(!caller.is_cancelled(), "scope must not mutate caller state");
        }
    }
}

mod live_scope_revocation {
    use super::*;
    use frankenengine_extension_host::host_io::{
        HostIoCapability, HostIoError, HostIoExceptionProvenance, HostIoOutcome, HostIoProvider,
        HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript, SandboxedHostIo,
    };
    use runtime::execution_orchestrator::ExecutionWorkPool;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct RevokeAfterRealIo {
        inner: SandboxedHostIo,
        revoke: ExecutionWorkPool,
        calls: AtomicUsize,
    }

    impl HostIoProvider for RevokeAfterRealIo {
        fn name(&self) -> &str {
            self.inner.name()
        }

        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            self.inner.filesystem_exception_provenance()
        }

        fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
            let outcome = self.inner.perform(request, granted);
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                // The first real effect has completed; only subsequent work
                // is revoked. No polling sleep or race with VM startup.
                self.revoke.revoke();
            }
            outcome
        }
    }

    fn configured(pool: &ExecutionWorkPool, lane: Option<LaneChoice>) -> ExecutionOrchestrator {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_budget = 4096;
        runtime.execution.throughput_budget = 4096;
        ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig {
                work_pool: Some(pool.clone()),
                force_lane: lane,
                ..OrchestratorConfig::default()
            },
            runtime,
        )
        .unwrap()
    }

    fn filesystem_package(source: &str) -> ExtensionPackage {
        let mut package = package(source);
        package.capabilities = ["vm_dispatch", "heap_allocate", "fs_read", "fs_write"]
            .into_iter()
            .map(str::to_string)
            .collect();
        package
    }

    #[test]
    fn revocation_inside_a_real_host_call_stops_the_next_effect() {
        for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
            for revoke_ancestor in [false, true] {
                let root = tempfile::tempdir().unwrap();
                let parent = ExecutionWorkPool::new(12288);
                let tenant = parent.partition(8192).unwrap();
                let sibling = parent.partition(4096).unwrap();
                let provider = Arc::new(RevokeAfterRealIo {
                    inner: SandboxedHostIo::with_root(root.path()).unwrap(),
                    revoke: if revoke_ancestor {
                        parent.clone()
                    } else {
                        tenant.clone()
                    },
                    calls: AtomicUsize::new(0),
                });
                let recorder = Arc::new(InMemoryHostIoTranscript::recording());
                let supervisor = runtime::checkpoint::CancellationToken::new();
                let mut orchestrator = configured(&tenant, lane);
                orchestrator.set_cancellation_token(supervisor.clone());
                orchestrator.set_host_io(provider.clone(), Some(recorder.clone()));
                // Use a call-only `const` fs binding so direct fs lowering
                // invokes `fs:write` within the test's 4096-instruction budget
                // and minimal filesystem-only capability grant.
                let work = filesystem_package(
                    "const fs = require('fs'); \
                     fs.writeFileSync('completed.txt', 'committed before revocation'); \
                     try { fs.writeFileSync('forbidden.txt', 'must not happen'); } catch (e) {} \
                     while (true) {}",
                );
                let error = orchestrator.execute(&work).unwrap_err();
                assert_closed(&error);
                assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
                assert_eq!(
                    std::fs::read(root.path().join("completed.txt")).unwrap(),
                    b"committed before revocation"
                );
                assert!(!root.path().join("forbidden.txt").exists());
                let history = recorder.entries();
                assert!(!history.is_empty(), "completed effect must remain recorded");
                assert!(history[0].1.is_ok());
                assert!(
                    matches!(
                        error.primary_error(),
                        OrchestratorError::Interpreter(InterpreterError::Cancelled)
                            | OrchestratorError::Cell(
                                runtime::execution_cell::CellError::ExecutionBoundary {
                                    error: runtime::execution_cell::CellExecutionError::Cancelled,
                                    ..
                                }
                            )
                    ),
                    "{lane:?}, ancestor={revoke_ancestor}: expected typed cancellation: {error:?}"
                );
                assert_eq!(orchestrator.execution_count(), 0);
                assert_eq!(tenant.remaining(), 4096, "interruption is not a refund");
                assert!(
                    !supervisor.is_cancelled(),
                    "scope must not cancel its caller"
                );
                supervisor.reset();
                assert_scope_revoked(&orchestrator.execute(&package("42;")).unwrap_err());
                assert_eq!(
                    recorder.entries(),
                    history,
                    "retry denial must preserve evidence"
                );
                assert_eq!(sibling.remaining(), 4096);
                if !revoke_ancestor {
                    configured(&sibling, lane).execute(&package("42;")).unwrap();
                    assert_eq!(sibling.remaining(), 0);
                } else {
                    assert_scope_revoked(
                        &configured(&sibling, lane)
                            .execute(&package("42;"))
                            .unwrap_err(),
                    );
                }
            }
        }
    }

    #[test]
    fn revocation_inside_a_real_host_call_interrupts_pure_computation_at_native_checkpoints() {
        for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
            let root = tempfile::tempdir().unwrap();
            let pool = ExecutionWorkPool::new(8192);
            let provider = Arc::new(RevokeAfterRealIo {
                inner: SandboxedHostIo::with_root(root.path()).unwrap(),
                revoke: pool.clone(),
                calls: AtomicUsize::new(0),
            });
            let mut orchestrator = configured(&pool, lane);
            orchestrator.set_host_io(provider.clone(), None);
            let work = filesystem_package(
                "require('fs').writeFileSync('completed.txt', 'before cancellation'); \
                 while (true) {}",
            );
            let error = orchestrator.execute(&work).unwrap_err();
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Interpreter(InterpreterError::Cancelled)
                ),
                "{lane:?}: {error:?}"
            );
            assert_closed(&error);
            assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
            assert_eq!(
                std::fs::read(root.path().join("completed.txt")).unwrap(),
                b"before cancellation"
            );
            assert_eq!(pool.remaining(), 4096);
            assert_eq!(orchestrator.execution_count(), 0);
        }
    }

    #[derive(Debug)]
    struct RevokeOnRecorderBegin {
        inner: InMemoryHostIoTranscript,
        scope: ExecutionWorkPool,
        begins: AtomicUsize,
        finishes: AtomicUsize,
    }

    impl HostIoRecorder for RevokeOnRecorderBegin {
        fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
            self.inner.filesystem_exception_provenance()
        }

        fn begin_execution(&self) -> Result<(), HostIoError> {
            self.inner.begin_execution()?;
            self.begins.fetch_add(1, Ordering::SeqCst);
            self.scope.revoke();
            Ok(())
        }

        fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
            self.inner.replay(request)
        }

        fn record(&self, request: &HostIoRequest, outcome: &HostIoOutcome) {
            self.inner.record(request, outcome);
        }

        fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
            self.finishes.fetch_add(1, Ordering::SeqCst);
            self.inner.finish_execution()
        }
    }

    #[test]
    fn revocation_after_admission_but_during_recorder_setup_denies_native_entry() {
        for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
            let root = tempfile::tempdir().unwrap();
            let pool = ExecutionWorkPool::new(8192);
            let recorder = Arc::new(RevokeOnRecorderBegin {
                inner: InMemoryHostIoTranscript::recording(),
                scope: pool.clone(),
                begins: AtomicUsize::new(0),
                finishes: AtomicUsize::new(0),
            });
            let mut orchestrator = configured(&pool, lane);
            orchestrator.set_host_io(
                Arc::new(SandboxedHostIo::with_root(root.path()).unwrap()),
                Some(recorder.clone()),
            );
            let work =
                filesystem_package("require('fs').writeFileSync('forbidden.txt', 'not admitted');");
            let error = orchestrator.execute(&work).unwrap_err();
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Cell(
                        runtime::execution_cell::CellError::ExecutionBoundary {
                            error: runtime::execution_cell::CellExecutionError::Cancelled,
                            ..
                        }
                    )
                ),
                "{lane:?}: {error:?}"
            );
            assert_closed(&error);
            assert!(!root.path().join("forbidden.txt").exists());
            assert_eq!(recorder.begins.load(Ordering::SeqCst), 1);
            assert_eq!(recorder.finishes.load(Ordering::SeqCst), 1);
            assert!(recorder.inner.entries().is_empty());
            assert_eq!(pool.remaining(), 4096);
            assert_eq!(orchestrator.execution_count(), 0);
        }
    }

    #[test]
    fn provider_denial_without_revocation_is_not_reclassified_as_cancellation() {
        use frankenengine_extension_host::host_io::DenyAllHostIo;

        for lane in [Some(LaneChoice::QuickJs), Some(LaneChoice::V8), None] {
            let pool = ExecutionWorkPool::new(8192);
            let recorder = Arc::new(InMemoryHostIoTranscript::recording());
            let mut orchestrator = configured(&pool, lane);
            orchestrator.set_host_io(Arc::new(DenyAllHostIo), Some(recorder.clone()));
            let error = orchestrator
                .execute(&filesystem_package(
                    "require('fs').writeFileSync('denied.txt', 'no authority');",
                ))
                .unwrap_err();
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Interpreter(InterpreterError::CapabilityDenied {
                        capability
                    }) if capability == "fs_write"
                ),
                "a real provider denial is not scope cancellation: {lane:?}: {error:?}"
            );
            assert_closed(&error);
            let history = recorder.entries();
            assert_eq!(history.len(), 1);
            assert!(matches!(&history[0].1, Err(HostIoError::Denied { .. })));
            assert!(!pool.is_revoked());
            assert_eq!(pool.remaining(), 4096);
            assert_eq!(orchestrator.execution_count(), 0);
        }
    }
}
