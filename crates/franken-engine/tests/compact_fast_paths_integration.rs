#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    Float64, InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, Value,
};
use frankenengine_engine::capability::{CapabilityProfile, RuntimeCapability};
use frankenengine_engine::checkpoint::CancellationToken;
use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Module};
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};
use frankenengine_engine::runtime_config::RuntimeConfig;

fn test_capabilities() -> BTreeSet<RuntimeCapability> {
    CapabilityProfile::engine_core().capabilities().clone()
}

fn quickjs_config(budget: u64) -> InterpreterConfig {
    let mut cfg = InterpreterConfig::quickjs_defaults();
    cfg.instruction_budget = budget;
    cfg.granted_capabilities = test_capabilities();
    cfg
}

fn lower_script(source: &str) -> Ir3Module {
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse(source, ParseGoal::Script)
        .expect("script should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "compact_fast_paths_integration.js");
    let ctx = LoweringContext::new("fast-int-trace", "fast-int-dec", "fast-int-pol");
    lower_ir0_to_ir3(&ir0, &ctx)
        .expect("script should lower to IR3")
        .ir3
}

fn build_orchestrator(budget: u64) -> ExecutionOrchestrator {
    let orch_cfg = OrchestratorConfig {
        parse_goal: ParseGoal::Script,
        force_lane: Some(LaneChoice::QuickJs),
        auto_size_register_window: true,
        ..OrchestratorConfig::default()
    };
    let mut runtime_cfg = RuntimeConfig::default();
    runtime_cfg.execution.deterministic_budget = budget;
    runtime_cfg.execution.throughput_budget = budget;
    let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "compact-fast-paths-integration",
        orch_cfg.epoch,
        1,
        None,
    )
    .expect("runtime evidence authority");
    ExecutionOrchestrator::try_new_with_runtime_config_authority_and_identities(
        orch_cfg,
        runtime_cfg,
        AmbientAuthorityGrant::DenyAll,
        authority,
        &[],
    )
    .expect("execution orchestrator")
}

fn script_package(source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "compact-fast-paths-integration".to_string(),
        source: source.to_string(),
        source_file: Some("compact_fast_paths_integration.js".to_string()),
        module_root: None,
        capabilities: test_capabilities()
            .into_iter()
            .map(|cap| cap.to_string())
            .collect(),
        version: "0.1.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn assert_tier_i_matches_tier_r(source: &str, expected: Value, budget: u64) {
    let module = lower_script(source);

    let cfg_r = quickjs_config(budget);
    let mut core_r = InterpreterCore::new(cfg_r, "parity-trace");
    let res_r = core_r.execute(&module).expect("canonical Tier-R execution");

    let mut orchestrator = build_orchestrator(budget);
    let res_i = orchestrator
        .execute(&script_package(source))
        .expect("Tier-I orchestrated execution");

    assert_eq!(
        res_i.execution_value,
        expected.to_string(),
        "unexpected result for:\n{source}"
    );
    assert_eq!(
        res_i.execution_value,
        res_r.value.to_string(),
        "value mismatch for:\n{source}"
    );
    assert_eq!(
        res_i.completion_label, res_r.completion_label,
        "completion_label mismatch for:\n{source}"
    );
    assert_eq!(
        res_i.instructions_executed, res_r.instructions_executed,
        "instructions_executed mismatch for:\n{source}"
    );
    assert_eq!(
        res_i.console_output, res_r.console_output,
        "console_output mismatch for:\n{source}"
    );
    assert!(
        res_i.tier_i_specialized_instructions_executed > 0,
        "expected specialized Tier-I hoisted fast loop execution (got tier_i={}, specialized={}) for:\n{source}",
        res_i.tier_i_instructions_executed,
        res_i.tier_i_specialized_instructions_executed
    );
}

#[test]
fn fast_tarjan_global_var_arithmetic_loop_matches_tier_r() {
    let src = r#"
        var sum = 0;
        for (var i = 0; i < 500; i++) {
            sum = sum + i;
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(124_750), 100_000);
}

#[test]
fn fast_tarjan_crosses_jit_hot_threshold_with_exact_parity() {
    let src = r#"
        var sum = 0;
        for (var i = 0; i < 10050; i++) {
            sum = sum + (i & 7);
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(35_169), 1_000_000);
}

#[test]
fn fast_tarjan_float_and_monomorphic_property_ic_match_tier_r() {
    let src = r#"
        var obj = { a: 1, b: 2, c: 3, d: 4 };
        var total = 0;
        for (var i = 0; i < 200; i++) {
            obj.a = i;
            total = total + obj.a + obj.b + obj.c + obj.d;
        }
        total;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(21_700), 100_000);

    let float_src = r#"
        var acc = 0.5;
        for (var i = 0; i < 100; i++) {
            acc = acc + 1.25;
        }
        acc;
    "#;
    assert_tier_i_matches_tier_r(float_src, Value::Float(Float64::new(125.5)), 100_000);
}

#[test]
fn fast_tarjan_polymorphic_property_read_matches_tier_r() {
    let src = r#"
        var a = { x: 1, y: 2 };
        var b = { y: 3, x: 4 };
        var c = { z: 9, x: 7 };
        var objs = [a, b, c];
        var sum = 0;
        for (var i = 0; i < 150; i++) {
            var o = objs[i % 3];
            sum = sum + o.x;
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(600), 100_000);
}

#[test]
fn fast_tarjan_dense_array_read_and_write_match_tier_r() {
    let src = r#"
        var arr = [1, 2, 3, 4, 5, 6, 7, 8];
        var sum = 0;
        for (var i = 0; i < 200; i++) {
            var idx = i & 7;
            arr[idx] = arr[idx] + 1;
            sum = sum + arr[idx];
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(3_500), 100_000);
}

#[test]
fn fast_tarjan_object_creation_loop_matches_tier_r() {
    let src = r#"
        var sum = 0;
        for (var i = 0; i < 100; i++) {
            var o = { x: i, y: i + 1 };
            sum = sum + o.x + o.y;
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(10_000), 100_000);
}

#[test]
fn fast_tarjan_invalidates_on_accessor_and_frozen_object() {
    let accessor_src = r#"
        var obj = { a: 1 };
        var sum = 0;
        for (var i = 0; i < 20; i++) {
            if (i === 10) {
                Object.defineProperty(obj, "a", { get: function() { return 100; } });
            }
            sum = sum + obj.a;
        }
        sum;
    "#;
    let res_acc = build_orchestrator(100_000)
        .execute(&script_package(accessor_src))
        .expect("accessor invalidation execution");
    assert_eq!(res_acc.execution_value, "1010");

    let frozen_src = r#"
        var obj = { a: 1 };
        var sum = 0;
        for (var i = 0; i < 20; i++) {
            if (i === 10) {
                Object.freeze(obj);
            }
            obj.a = i;
            sum = sum + obj.a;
        }
        sum;
    "#;
    let frozen_module = lower_script(frozen_src);
    let mut core_r = InterpreterCore::new(quickjs_config(100_000), "frozen-r");
    let res_r = core_r
        .execute(&frozen_module)
        .expect("Tier-R frozen execution");
    let res_i = build_orchestrator(100_000)
        .execute(&script_package(frozen_src))
        .expect("Tier-I frozen execution");
    assert_eq!(res_i.execution_value, res_r.value.to_string());
    assert_eq!(res_i.instructions_executed, res_r.instructions_executed);
}

#[test]
fn fast_tarjan_respects_exact_instruction_budget_exhaustion() {
    let src = r#"
        var sum = 0;
        for (var i = 0; i < 500; i++) {
            sum = sum + i;
        }
        sum;
    "#;
    let module = lower_script(src);

    let cfg_r = quickjs_config(250);
    let err_r = InterpreterCore::new(cfg_r, "budget-r")
        .execute(&module)
        .expect_err("Tier-R should exhaust budget");
    assert!(
        matches!(err_r, InterpreterError::BudgetExhausted { .. }),
        "expected BudgetExhausted from Tier-R, got {err_r:?}"
    );

    let err_orch = build_orchestrator(250)
        .execute(&script_package(src))
        .expect_err("Tier-I should exhaust budget");
    let OrchestratorError::Interpreter(err_i) = err_orch.primary_error() else {
        panic!("expected interpreter budget error, got {err_orch:?}");
    };
    assert_eq!(
        *err_i, err_r,
        "budget exhaustion error must match Tier-R at exact tick"
    );
}

#[test]
fn fast_tarjan_executes_under_live_cancellation_token_and_honors_cancel() {
    let src = r#"
        var sum = 0;
        for (var i = 0; i < 600; i++) {
            sum = sum + i;
        }
        sum;
    "#;
    // Orchestrator installs a live uncancelled CancellationToken + GuardplaneAdapter;
    // must enter hoisted Tier-I fast loop and match Tier-R bit-for-bit.
    assert_tier_i_matches_tier_r(src, Value::Int(179_700), 100_000);

    // Pre-cancelled token on InterpreterCore must observe cancellation at exact density tick.
    let module = lower_script(src);
    let cancelled_token = CancellationToken::new();
    cancelled_token.cancel();
    let mut c_cfg_r = quickjs_config(100_000);
    c_cfg_r.checkpoint_density = 3;
    c_cfg_r.cancellation_token = Some(cancelled_token);
    let err_r = InterpreterCore::new(c_cfg_r, "cancel-r")
        .execute(&module)
        .expect_err("Tier-R must cancel");
    assert_eq!(err_r, InterpreterError::Cancelled);
}
