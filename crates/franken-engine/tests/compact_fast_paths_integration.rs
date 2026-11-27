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

#[test]
fn fast_wave5_array_push_pop_shift_and_string_substr_match_tier_r() {
    let queue_src = r#"
        var q = [];
        var acc = 0;
        for (var i = 0; i < 120; i++) {
            q.push(i * 3 + 1);
            if ((i & 1) === 1) {
                acc = acc + q.shift();
            }
        }
        while (q.length > 0) {
            acc = acc + q.pop();
        }
        acc;
    "#;
    let q_mod = lower_script(queue_src);
    let q_r = InterpreterCore::new(quickjs_config(500_000), "queue-r")
        .execute(&q_mod)
        .expect("Tier-R queue");
    assert_tier_i_matches_tier_r(queue_src, q_r.value, 500_000);

    let scan_src = r#"
        var text = "alpha-beta-gamma-alpha-delta-alpha-epsilon-alpha";
        var count = 0;
        var len = text.length;
        for (var i = 0; i <= len - 5; i++) {
            if (text.substr(i, 5) === "alpha") {
                count = count + 1;
            }
        }
        count;
    "#;
    assert_tier_i_matches_tier_r(scan_src, Value::Int(4), 500_000);

    // Mutating Array.prototype.push mid-loop must invalidate ProtoMethod IC.
    let inv_src = r#"
        var a = [];
        var out = 0;
        for (var i = 0; i < 10; i++) {
            if (i === 5) {
                Array.prototype.push = function(x) { return x * 100; };
            }
            out = out + a.push(i);
        }
        out;
    "#;
    let inv_mod = lower_script(inv_src);
    let inv_r = InterpreterCore::new(quickjs_config(200_000), "inv-push-r")
        .execute(&inv_mod)
        .expect("Tier-R invalidated push");
    let inv_i = build_orchestrator(200_000)
        .execute(&script_package(inv_src))
        .expect("Tier-I invalidated push");
    assert_eq!(inv_i.execution_value, inv_r.value.to_string());
}

#[test]
fn fast_wave5_regexp_test_and_legacy_statics_match_tier_r() {
    let src = r#"
        var re = /fox\d+bar/;
        var hits = 0;
        var s0 = "the quick brown fox123bar jumps";
        var s1 = "no match here at all";
        for (var i = 0; i < 200; i++) {
            var s = (i & 1) === 0 ? s0 : s1;
            if (re.test(s)) {
                hits = hits + 1;
            }
        }
        hits + ":" + RegExp.lastMatch + ":" + RegExp.leftContext;
    "#;
    assert_tier_i_matches_tier_r(
        src,
        Value::Str("100:fox123bar:the quick brown ".into()),
        500_000,
    );

    // Global regex & overridden exec must keep exact ES2020 semantics.
    let custom_src = r#"
        var g = /a\d/g;
        var c = 0;
        while (g.test("a1 a2 a3")) {
            c = c + 1;
        }
        var r = /foo/;
        r.exec = function() { return ["override"]; };
        c * 10 + (r.test("zzz") ? 1 : 0);
    "#;
    let cm = lower_script(custom_src);
    let cr = InterpreterCore::new(quickjs_config(200_000), "re-custom-r")
        .execute(&cm)
        .expect("Tier-R custom regexp");
    let ci = build_orchestrator(200_000)
        .execute(&script_package(custom_src))
        .expect("Tier-I custom regexp");
    assert_eq!(cr.value, Value::Int(31));
    assert_eq!(ci.execution_value, "31");
}

#[test]
fn fast_wave5_try_catch_loop_begin_end_try_matches_tier_r() {
    let src = r#"
        var sum = 0;
        var i = 0;
        while (i < 400) {
            try {
                if ((i & 31) === 0) {
                    throw i;
                }
                sum = sum + i;
            } catch (err) {
                sum = sum + err + 1;
            }
            i = i + 1;
        }
        sum;
    "#;
    let m = lower_script(src);
    let r = InterpreterCore::new(quickjs_config(500_000), "try-r")
        .execute(&m)
        .expect("Tier-R try/catch loop");
    assert_tier_i_matches_tier_r(src, r.value, 500_000);
}

#[test]
fn fast_wave5_json_roundtrip_and_edge_cases_match_tier_r() {
    let src = r#"
        var payload = {
            id: 42,
            neg: -17,
            flt: 3.25,
            ok: true,
            nil: null,
            omitted: undefined,
            text: "hello \"world\"\nline2\\end",
            items: [1, 2, undefined, "a", { nested: [10, 20] }]
        };
        var sum = 0;
        for (var i = 0; i < 20; i++) {
            var encoded = JSON.stringify(payload);
            var parsed = JSON.parse(encoded);
            sum = sum + parsed.id + parsed.items[4].nested[1] + parsed.text.length;
        }
        var withToJson = JSON.stringify({ toJSON: function() { return "custom"; } });
        var withProto = JSON.parse('{"__proto__":7,"x":3}');
        var withUnicode = JSON.parse('{"s":"\\u0041"}');
        var cycleCaught = 0;
        try {
            var cyc = {};
            cyc.self = cyc;
            JSON.stringify(cyc);
        } catch (e) {
            cycleCaught = 1;
        }
        var syntaxCaught = 0;
        try {
            JSON.parse('{"a": [1, 2, }');
        } catch (e) {
            syntaxCaught = 1;
        }
        sum + ":" + withToJson + ":" + withProto.x + ":" + withUnicode.s + ":" + cycleCaught + ":" + syntaxCaught;
    "#;
    let m = lower_script(src);
    let r = InterpreterCore::new(quickjs_config(1_000_000), "json-r")
        .execute(&m)
        .expect("Tier-R json");
    let i = build_orchestrator(1_000_000)
        .execute(&script_package(src))
        .expect("Tier-I json");
    assert_eq!(i.execution_value, r.value.to_string());
    assert!(
        i.execution_value.ends_with(":\"custom\":3:A:1:1"),
        "unexpected JSON result: {}",
        i.execution_value
    );
}

#[test]
fn fast_wave5_class_instantiation_and_dense_sort_with_undefined_match_tier_r() {
    let src = r#"
        class Counter {
            constructor(v) {
                this.v = v;
            }
            bump(d) {
                this.v = this.v + d;
                return this.v;
            }
        }
        var total = 0;
        for (var i = 0; i < 150; i++) {
            var c = new Counter(i);
            total = total + c.bump(2);
        }
        var xs = [undefined, 9, 2, undefined, 7, 1, 5];
        xs.sort(function(a, b) {
            return a - b;
        });
        total + xs[0] * 1000 + xs[4] * 10 + (xs[5] === undefined && xs[6] === undefined ? 1 : 0);
    "#;
    let m = lower_script(src);
    let r = InterpreterCore::new(quickjs_config(1_000_000), "class-sort-r")
        .execute(&m)
        .expect("Tier-R class+sort");
    let i = build_orchestrator(1_000_000)
        .execute(&script_package(src))
        .expect("Tier-I class+sort");
    assert_eq!(i.execution_value, r.value.to_string());
}

#[test]
fn fast_wave5_proto_ic_invalidation_regexp_last_index_json_to_json_and_readonly_length_match_tier_r()
 {
    // 1. Overwriting an EXISTING own property on a user prototype or String.prototype
    //    via Tier-I in-place slot write must not serve stale cached values.
    let proto_overwrite_src = r#"
        var proto = { v: 1 };
        var obj = Object.create(proto);
        var sum = 0;
        for (var i = 0; i < 20; i++) {
            if (i === 10) {
                proto.v = 5;
            }
            sum = sum + obj.v;
        }
        String.prototype.customTag = 2;
        var ssum = 0;
        for (var j = 0; j < 20; j++) {
            if (j === 10) {
                String.prototype.customTag = 7;
            }
            ssum = ssum + "abc".customTag;
        }
        delete String.prototype.customTag;
        sum * 1000 + ssum;
    "#;
    assert_tier_i_matches_tier_r(proto_overwrite_src, Value::Int(60_090), 500_000);

    // 2. Deleting a virtual builtin prototype method + touching another property
    //    must never re-intern the pre-deletion shape and serve the deleted method.
    let delete_virtual_src = r#"
        var savedPush = Array.prototype.push;
        var savedSlice = String.prototype.slice;
        var a = [];
        var hitUndefined = 0;
        var strUndefined = 0;
        for (var i = 0; i < 12; i++) {
            if (i === 6) {
                delete Array.prototype.push;
                var _touchArr = a.pop;
                delete String.prototype.slice;
                var _touchStr = "hi".substr;
            }
            var p = a.push;
            if (p === undefined) {
                hitUndefined = hitUndefined + 1;
            }
            var sl = "hi".slice;
            if (sl === undefined) {
                strUndefined = strUndefined + 1;
            }
        }
        Array.prototype.push = savedPush;
        String.prototype.slice = savedSlice;
        hitUndefined * 10 + strUndefined;
    "#;
    let dm = lower_script(delete_virtual_src);
    let dr = InterpreterCore::new(quickjs_config(500_000), "del-virt-r")
        .execute(&dm)
        .expect("Tier-R delete virtual proto");
    let di = build_orchestrator(500_000)
        .execute(&script_package(delete_virtual_src))
        .expect("Tier-I delete virtual proto");
    assert_eq!(dr.value, Value::Int(66));
    assert_eq!(di.execution_value, "66");

    // 3. An object with an own accessor must never alias `{}`'s shape and bypass its getter.
    let accessor_alias_src = r#"
        var proto = { k: 1 };
        var plain = Object.create(proto);
        var withGetter = Object.create(proto);
        Object.defineProperty(withGetter, "k", {
            get: function() { return 100; },
            enumerable: true,
            configurable: true
        });
        var acc = 0;
        for (var i = 0; i < 10; i++) {
            var cur = (i & 1) === 0 ? plain : withGetter;
            acc = acc + cur.k;
        }
        acc;
    "#;
    let am = lower_script(accessor_alias_src);
    let ar = InterpreterCore::new(quickjs_config(500_000), "acc-alias-r")
        .execute(&am)
        .expect("Tier-R accessor shape");
    let ai = build_orchestrator(500_000)
        .execute(&script_package(accessor_alias_src))
        .expect("Tier-I accessor shape");
    assert_eq!(ar.value, Value::Int(505));
    assert_eq!(ai.execution_value, "505");

    // 4. Non-writable `length` on an array must throw TypeError on `push` in Tier-I.
    let readonly_len_src = r#"
        var a = [1, 2];
        Object.defineProperty(a, "length", { writable: false });
        var caught = 0;
        for (var i = 0; i < 6; i++) {
            try {
                a.push(9);
            } catch (e) {
                caught = caught + 1;
            }
        }
        caught * 10 + a.length;
    "#;
    let rm = lower_script(readonly_len_src);
    let rr = InterpreterCore::new(quickjs_config(500_000), "ro-len-r")
        .execute(&rm)
        .expect("Tier-R readonly length");
    let ri = build_orchestrator(500_000)
        .execute(&script_package(readonly_len_src))
        .expect("Tier-I readonly length");
    assert_eq!(rr.value, Value::Int(62));
    assert_eq!(ri.execution_value, "62");

    // 5. `RegExp.prototype.test` must still run `ToLength(Get(R, "lastIndex"))`
    //    and throw TypeError for Symbol/BigInt lastIndex on non-global regexes.
    let regexp_li_src = r#"
        var r1 = /abc/;
        r1.lastIndex = Symbol("li");
        var r2 = /abc/;
        r2.lastIndex = 1n;
        var symCaught = 0;
        var biCaught = 0;
        for (var i = 0; i < 6; i++) {
            try {
                r1.test("abc");
            } catch (e) {
                symCaught = symCaught + 1;
            }
            try {
                r2.test("abc");
            } catch (e) {
                biCaught = biCaught + 1;
            }
        }
        symCaught * 10 + biCaught;
    "#;
    let rlm = lower_script(regexp_li_src);
    let rlr = InterpreterCore::new(quickjs_config(500_000), "re-li-r")
        .execute(&rlm)
        .expect("Tier-R regexp lastIndex");
    let rli = build_orchestrator(500_000)
        .execute(&script_package(regexp_li_src))
        .expect("Tier-I regexp lastIndex");
    assert_eq!(rlr.value, Value::Int(66));
    assert_eq!(rli.execution_value, "66");

    // 6. `JSON.stringify` must invoke own `fn.toJSON` and `Function.prototype.toJSON`
    //    at root, inside objects, and inside arrays.
    let fn_to_json_src = r#"
        var f = function() {};
        f.toJSON = function() { return "own-fn"; };
        var ownRoot = JSON.stringify(f);
        var ownObj = JSON.stringify({ f: f });
        var ownArr = JSON.stringify([f]);
        Function.prototype.toJSON = function() { return "proto-fn"; };
        var g = function() {};
        var protoRoot = JSON.stringify(g);
        var protoObj = JSON.stringify({ g: g });
        var protoArr = JSON.stringify([g]);
        delete Function.prototype.toJSON;
        ownRoot + "|" + ownObj + "|" + ownArr + "|" + protoRoot + "|" + protoObj + "|" + protoArr;
    "#;
    let fm = lower_script(fn_to_json_src);
    let fr = InterpreterCore::new(quickjs_config(500_000), "fn-tojson-r")
        .execute(&fm)
        .expect("Tier-R fn toJSON");
    let fi = build_orchestrator(500_000)
        .execute(&script_package(fn_to_json_src))
        .expect("Tier-I fn toJSON");
    let expected = "\"own-fn\"|{\"f\":\"own-fn\"}|[\"own-fn\"]|\"proto-fn\"|{\"g\":\"proto-fn\"}|[\"proto-fn\"]";
    assert_eq!(fr.value, Value::Str(expected.into()));
    assert_eq!(fi.execution_value, expected);
}
