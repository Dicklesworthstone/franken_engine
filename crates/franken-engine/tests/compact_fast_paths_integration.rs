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

#[test]
fn fast_tarjan_function_call_loop_matches_tier_r_across_jit_hot_threshold() {
    let src = r#"
        function add(a, b) {
            return a + b;
        }
        var sum = 0;
        for (var i = 0; i < 10050; i++) {
            sum = add(sum, i & 7);
        }
        sum;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(35_169), 2_000_000);
}

#[test]
fn fast_tarjan_recursive_fibonacci_matches_tier_r() {
    let src = r#"
        function fib(n) {
            if (n <= 1) {
                return n;
            }
            return fib(n - 1) + fib(n - 2);
        }
        var total = 0;
        for (var i = 0; i < 5; i++) {
            total = total + fib(13);
        }
        total;
    "#;
    assert_tier_i_matches_tier_r(src, Value::Int(233 * 5), 2_000_000);
}

#[test]
fn fast_tarjan_closure_capture_scoped_ic_matches_tier_r() {
    let src = r#"
        function makeCounter(base, step) {
            var acc = base;
            return function(x) {
                acc = acc + step + x;
                return acc;
            };
        }
        var next = makeCounter(10, 3);
        var out = 0;
        for (var i = 0; i < 500; i++) {
            out = next(i & 3);
        }
        out;
    "#;
    // base=10, 500 * 3 = 1500, sum_{i=0..500}(i & 3) = 125 * (0+1+2+3) = 750 => 2260.
    assert_tier_i_matches_tier_r(src, Value::Int(2_260), 500_000);
}

#[test]
fn fast_tarjan_string_concat_and_dense_array_append_match_tier_r() {
    let str_src = r#"
        var s = "";
        for (var i = 0; i < 120; i++) {
            s = s + "a";
        }
        s.length;
    "#;
    assert_tier_i_matches_tier_r(str_src, Value::Int(120), 200_000);

    let mixed_src = r#"
        var acc = "";
        for (var i = 0; i < 40; i++) {
            acc = "k" + i;
        }
        acc;
    "#;
    assert_tier_i_matches_tier_r(mixed_src, Value::Str("k39".into()), 200_000);

    let sieve_src = r#"
        var n = 200;
        var flags = [];
        for (var i = 0; i <= n; i++) {
            flags[i] = 1;
        }
        flags[0] = 0;
        flags[1] = 0;
        for (var p = 2; p * p <= n; p++) {
            if (flags[p] === 1) {
                for (var m = p * p; m <= n; m = m + p) {
                    flags[m] = 0;
                }
            }
        }
        var count = 0;
        for (var k = 0; k <= n; k++) {
            count = count + flags[k];
        }
        count;
    "#;
    assert_tier_i_matches_tier_r(sieve_src, Value::Int(46), 500_000);
}

#[test]
fn fast_array_sort_leaf_comparator_and_push_pop_match_tier_r() {
    let src = r#"
        var arr = [];
        var seed = 42;
        for (var i = 0; i < 80; i++) {
            seed = (seed * 1103515245 + 12345) & 0x7fffffff;
            arr.push(seed % 1000);
        }
        var popped = arr.pop();
        arr.push(popped);
        arr.sort(function(a, b) {
            return a - b;
        });
        var sum = 0;
        for (var j = 1; j < arr.length; j++) {
            if (arr[j - 1] > arr[j]) {
                sum = -1;
            }
            sum = sum + arr[j];
        }
        arr.sort(function(a, b) {
            return b - a;
        });
        sum + arr[0] - arr[arr.length - 1];
    "#;
    let module = lower_script(src);
    let mut core_r = InterpreterCore::new(quickjs_config(500_000), "sort-r");
    let res_r = core_r.execute(&module).expect("Tier-R sort execution");
    assert_tier_i_matches_tier_r(src, res_r.value, 500_000);

    // Side-effecting comparator must fall back seamlessly and produce exact order.
    let fallback_src = r#"
        var calls = 0;
        var xs = [5, 2, 4, 1, 3];
        xs.sort(function(a, b) {
            calls = calls + 1;
            return a - b;
        });
        xs[0] * 10000 + xs[4] * 100 + calls;
    "#;
    let fb_mod = lower_script(fallback_src);
    let mut fb_r = InterpreterCore::new(quickjs_config(200_000), "sort-fb-r");
    let fb_res = fb_r.execute(&fb_mod).expect("Tier-R fallback sort");
    let fb_orch = build_orchestrator(200_000)
        .execute(&script_package(fallback_src))
        .expect("Tier-I fallback sort");
    assert_eq!(fb_orch.execution_value, fb_res.value.to_string());
    assert_eq!(fb_orch.instructions_executed, fb_res.instructions_executed);
}

#[test]
fn fast_call_respects_stack_overflow_and_budget_exhaustion_parity() {
    let overflow_src = r#"
        function boom(n) {
            return boom(n + 1);
        }
        var out = 0;
        for (var i = 0; i < 2; i++) {
            out = boom(0);
        }
        out;
    "#;
    let overflow_mod = lower_script(overflow_src);
    let err_r = InterpreterCore::new(quickjs_config(500_000), "overflow-r")
        .execute(&overflow_mod)
        .expect_err("Tier-R should overflow stack");
    assert!(
        matches!(err_r, InterpreterError::StackOverflow { .. }),
        "expected StackOverflow from Tier-R, got {err_r:?}"
    );
    let err_i_orch = build_orchestrator(500_000)
        .execute(&script_package(overflow_src))
        .expect_err("Tier-I should overflow stack identically");
    let OrchestratorError::Interpreter(err_i) = err_i_orch.primary_error() else {
        panic!("expected interpreter StackOverflow error, got {err_i_orch:?}");
    };
    assert_eq!(*err_i, err_r, "fast call StackOverflow must match Tier-R");

    let budget_src = r#"
        function fib(n) {
            if (n <= 1) {
                return n;
            }
            return fib(n - 1) + fib(n - 2);
        }
        var acc = 0;
        for (var i = 0; i < 4; i++) {
            acc = acc + fib(12);
        }
        acc;
    "#;
    let budget_mod = lower_script(budget_src);
    let err_br = InterpreterCore::new(quickjs_config(400), "call-budget-r")
        .execute(&budget_mod)
        .expect_err("Tier-R should exhaust budget inside recursion");
    assert!(
        matches!(err_br, InterpreterError::BudgetExhausted { .. }),
        "expected BudgetExhausted from Tier-R, got {err_br:?}"
    );
    let err_bi_orch = build_orchestrator(400)
        .execute(&script_package(budget_src))
        .expect_err("Tier-I should exhaust budget inside recursion");
    let OrchestratorError::Interpreter(err_bi) = err_bi_orch.primary_error() else {
        panic!("expected interpreter budget error, got {err_bi_orch:?}");
    };
    assert_eq!(
        *err_bi, err_br,
        "mid-recursion BudgetExhausted must match Tier-R at exact tick"
    );
}
