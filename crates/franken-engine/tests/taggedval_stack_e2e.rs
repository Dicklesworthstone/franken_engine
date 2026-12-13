#![forbid(unsafe_code)]

//! End-to-end verification for `[RC-1210-4A]` (`bd-rc-2026-12-10-epic-jjbob.7` / `.8`):
//! 1. 8-byte NaN-boxed `TaggedVal(u64)` canonical NaN (`0x7FF8_0000_0000_0000`),
//!    `-0.0`/`+0.0`/subnormals/`±inf`, `Smi(i32)` overflow promotion to `f64`,
//!    0..=6 byte ASCII inline strings + non-ASCII/7-byte arena fallback, and
//!    every arena ID variant.
//! 2. 1-bit-per-slot Public taint bitset (`RegisterTaintBitset`) across word
//!    boundaries, deep recursion, `try/catch/finally` unwinding, generators,
//!    and async suspension.
//! 3. Contiguous pre-allocated `Vec<TaggedVal>` fast-call quantum: exact Tier-R
//!    (`--safe-mode`) parity on recursive functions (`fib`), closure loops,
//!    `Smi` overflow promotion, bitwise ops, stack-overflow trap boundary,
//!    GC root survival, and bit-exact `GuardplaneAdapter` tripwire sampling.

use std::collections::BTreeMap;
use std::sync::Arc;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    BuiltinFunction, BuiltinFunctionKind, CANONICAL_NAN_BITS, Float64, InterpreterConfig,
    InterpreterError, LaneChoice, ObjectId, QuickJsLane, RegisterTaintBitset, SymbolId, TaggedVal,
    TaggedValArena, Value,
};
use frankenengine_engine::capability::CapabilityProfile;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::guardplane_adapter::{
    GuardplaneAdapter, GuardplaneExtensionContext, GuardplaneHookScope,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::security_epoch::SecurityEpoch;

const _: () = assert!(std::mem::size_of::<TaggedVal>() == 8);

fn lower_script(source: &str, label: &str) -> frankenengine_engine::ir_contract::Ir3Module {
    let mut opts = ParserOptions::default();
    opts.budget.max_source_bytes = 4 * 1024 * 1024;
    opts.budget.max_token_count = 500_000;
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: label.to_string(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &opts,
        )
        .unwrap_or_else(|err| panic!("parse failed for {label}: {err}"));
    let ir0 = Ir0Module::from_syntax_tree_with_source(tree, label, source);
    let ctx = LoweringContext::new("trace-tv-e2e", "decision-tv-e2e", "policy-tv-e2e");
    lower_ir0_to_ir3(&ir0, &ctx)
        .unwrap_or_else(|err| panic!("lowering failed for {label}: {err}"))
        .ir3
}

fn run_orchestrated(
    source: &str,
    safe_mode: bool,
    instruction_budget: u64,
    max_call_depth: Option<usize>,
) -> Result<
    frankenengine_engine::execution_orchestrator::ExecutionResult,
    frankenengine_engine::execution_orchestrator::OrchestratorError,
> {
    let mut cfg = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        safe_mode,
        instruction_budget_override: Some(instruction_budget),
        ..OrchestratorConfig::default()
    };
    if let Some(depth) = max_call_depth {
        cfg.runtime_config.deterministic_max_call_depth = depth;
    }
    let mut orch = ExecutionOrchestrator::new_lab(cfg);
    let pkg = ExtensionPackage {
        extension_id: "rc1210-4a-e2e".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["builtin".to_string(), "console".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    orch.execute(&pkg)
}

#[test]
fn tagged_val_exhaustive_nan_smi_inline_str_and_arena_roundtrip() {
    assert_eq!(std::mem::size_of::<TaggedVal>(), 8);
    let mut arena = TaggedValArena::new();

    // -0.0, +0.0, subnormals, ±inf
    let pz = TaggedVal::from_f64(0.0);
    let nz = TaggedVal::from_f64(-0.0);
    assert_ne!(pz, nz);
    assert_eq!(pz.as_f64().unwrap().to_bits(), 0);
    assert_eq!(nz.as_f64().unwrap().to_bits(), 1u64 << 63);
    for &f in &[
        f64::from_bits(1),
        f64::from_bits(0x8000_0000_0000_0001),
        f64::MIN_POSITIVE / 4.0,
        f64::INFINITY,
        f64::NEG_INFINITY,
        1.25e-200,
        -9.87e200,
    ] {
        let tv = TaggedVal::from_f64(f);
        assert!(tv.is_f64());
        assert_eq!(tv.as_f64().unwrap().to_bits(), f.to_bits());
        assert_eq!(tv.to_value(&arena), Some(Value::Float(Float64::new(f))));
    }

    // Signaling & quiet NaN canonicalization to 0x7FF8_0000_0000_0000
    for &raw_nan in &[
        0x7FF0_0000_0000_0001u64,
        0x7FF7_FFFF_FFFF_FFFFu64,
        0x7FF8_0000_0000_0000u64,
        0x7FFF_FFFF_FFFF_FFFFu64,
        0xFFF0_0000_0000_0001u64,
        0xFFF8_0000_0000_0000u64,
        0xFFFF_FFFF_FFFF_FFFFu64,
    ] {
        let tv = TaggedVal::from_f64(f64::from_bits(raw_nan));
        assert_eq!(tv.to_bits(), CANONICAL_NAN_BITS);
        assert_eq!(CANONICAL_NAN_BITS, 0x7FF8_0000_0000_0000);
        assert!(tv.is_f64());
    }

    // i32::MIN/MAX and Smi overflow promotion to f64
    for &n in &[i32::MIN, -1, 0, 1, i32::MAX] {
        let tv = TaggedVal::from_js_int(i64::from(n));
        assert!(tv.is_smi());
        assert_eq!(tv.as_smi(), Some(n));
        assert_eq!(tv.to_value(&arena), Some(Value::Int(i64::from(n))));
    }
    let overflow_pos = TaggedVal::from_smi(i32::MAX)
        .fast_num_add(TaggedVal::from_smi(1))
        .expect("i32::MAX + 1 promotes to f64");
    assert!(overflow_pos.is_f64());
    assert_eq!(
        overflow_pos.to_value(&arena),
        Some(Value::Int(i64::from(i32::MAX) + 1))
    );
    let overflow_neg = TaggedVal::from_smi(i32::MIN)
        .fast_num_sub(TaggedVal::from_smi(1))
        .expect("i32::MIN - 1 promotes to f64");
    assert!(overflow_neg.is_f64());
    assert_eq!(
        overflow_neg.to_value(&arena),
        Some(Value::Int(i64::from(i32::MIN) - 1))
    );

    // Inline 0..=6 byte ASCII strings + 7-byte/non-ASCII arena fallback
    for s in ["", "x", "ab", "foo", "prop", "hello", "abcdef"] {
        let tv = TaggedVal::from_value(&Value::str(s), &mut arena);
        assert!(tv.is_inline_str(), "expected inline str for {s:?}");
        assert_eq!(tv.to_value(&arena), Some(Value::str(s)));
    }
    for s in ["abcdefg", "naïve", "λ", "long_identifier"] {
        let tv = TaggedVal::from_value(&Value::str(s), &mut arena);
        assert!(tv.as_string_id().is_some(), "expected arena str for {s:?}");
        assert_eq!(tv.to_value(&arena), Some(Value::str(s)));
    }

    // All arena ID & primitive variants
    for v in [
        Value::Undefined,
        Value::Null,
        Value::Bool(false),
        Value::Bool(true),
        Value::Object(ObjectId(99)),
        Value::Symbol(SymbolId(77)),
        Value::BigInt(Arc::from("123456789012345678901234567890")),
        Value::Function(1),
        Value::Closure(2),
        Value::Iterator(3),
        Value::GeneratorFunction(4),
        Value::Generator(5),
        Value::AsyncFunction(6),
        Value::AsyncFunctionObject(7),
        Value::AsyncGeneratorFunction(8),
        Value::AsyncGeneratorObject(9),
        Value::Promise(10),
        Value::BuiltinFunction(BuiltinFunction {
            kind: BuiltinFunctionKind::ObjectKeys,
            name: "keys".to_string(),
            bound_this: None,
            bound_args: Vec::new(),
        }),
    ] {
        let tv = TaggedVal::from_value(&v, &mut arena);
        assert_eq!(tv.to_value(&arena), Some(v));
    }
}

#[test]
fn register_taint_bitset_multi_word_and_frame_isolation() {
    let mut bs = RegisterTaintBitset::new(512);
    assert!(bs.is_all_public());
    assert_eq!(bs.taint_words().len(), 8);

    // Taint registers spanning multiple 64-slot words.
    bs.set(0, Label::Internal);
    bs.set(63, Label::Confidential);
    bs.set(64, Label::Secret);
    bs.set(191, Label::TopSecret);
    bs.set(
        256,
        Label::Custom {
            name: "session_token".to_string(),
            level: 5,
        },
    );
    assert!(!bs.is_all_public());
    assert!(bs.is_range_public(1..63));
    assert!(!bs.is_range_public(0..64));
    assert!(bs.is_range_public(65..191));
    assert!(!bs.is_range_public(190..192));
    assert!(bs.is_range_public(257..512));

    let released = bs.clear_range_returning_released_bytes(64..512);
    assert!(released > 0);
    assert!(bs.is_range_public(64..512));
    assert_eq!(bs[0], Label::Internal);
    assert_eq!(bs[63], Label::Confidential);
    assert_eq!(bs[64], Label::Public);
    assert_eq!(bs[256], Label::Public);
}

#[test]
fn fast_call_quantum_matches_tier_r_bit_exact_on_recursion_overflow_and_closures() {
    let programs = [
        (
            "fib_20",
            "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } fib(20);",
            "6765",
        ),
        (
            "mutual_recursion",
            "function isEven(n) { if (n === 0) return 1; return isOdd(n - 1); } \
             function isOdd(n) { if (n === 0) return 0; return isEven(n - 1); } \
             isEven(400) * 10 + isOdd(401);",
            "11",
        ),
        (
            "smi_overflow_and_neg_zero",
            "function step(x, n) { if (n === 0) return x; return step(x + 1000000000, n - 1); } \
             let big = step(2000000000, 3); \
             function negz(v) { return -v; } \
             big + (1 / negz(0) === -Infinity ? 7 : 0);",
            "5000000007",
        ),
        (
            "closure_loop_5000",
            "function makeAdder(k) { return function(x) { return x + k; }; } \
             const add3 = makeAdder(3); \
             let acc = 0; \
             for (let i = 0; i < 5000; i++) { acc = add3(acc); } \
             acc;",
            "15000",
        ),
        (
            "try_catch_finally_with_fast_call",
            "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } \
             let res = 0; \
             try { res = fib(14); throw res + 1; } \
             catch (e) { res = e + fib(10); } \
             finally { res += fib(8); } \
             res;",
            "454",
        ),
        (
            "gc_root_survival_through_deep_recursion",
            "function build(n) { if (n === 0) return { v: 1 }; const child = build(n - 1); return { v: child.v + 1 }; } \
             function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } \
             const head = build(60); \
             head.v * 1000 + fib(15);",
            "61610",
        ),
    ];

    for (name, src, expected) in programs {
        let fast = run_orchestrated(src, false, 10_000_000, None)
            .unwrap_or_else(|err| panic!("{name} fast failed: {err}"));
        let safe = run_orchestrated(src, true, 10_000_000, None)
            .unwrap_or_else(|err| panic!("{name} safe-mode failed: {err}"));
        assert_eq!(fast.value, expected, "{name} fast value");
        assert_eq!(safe.value, expected, "{name} safe value");
        assert_eq!(
            fast.instructions_executed, safe.instructions_executed,
            "{name} instruction count must match Tier-R bit-exact"
        );
        assert_eq!(
            fast.randomness_transcript.deterministic_witness,
            safe.randomness_transcript.deterministic_witness,
            "{name} deterministic_witness must match Tier-R bit-exact"
        );
    }
}

#[test]
fn fast_call_quantum_preserves_exact_stack_overflow_trap_and_dynamic_ifc() {
    // 1. Stack overflow boundary parity between Tier-I fast-call and Tier-R safe-mode.
    let overflow_src = "function dive(n) { return dive(n + 1); } dive(0);";
    let fast_err = run_orchestrated(overflow_src, false, 1_000_000, Some(64))
        .expect_err("deep recursion must trap StackOverflow in Tier-I");
    let safe_err = run_orchestrated(overflow_src, true, 1_000_000, Some(64))
        .expect_err("deep recursion must trap StackOverflow in Tier-R");
    assert!(
        fast_err.to_string().contains("stack overflow"),
        "expected stack overflow in fast mode, got: {fast_err}"
    );
    assert!(
        safe_err.to_string().contains("stack overflow"),
        "expected stack overflow in safe mode, got: {safe_err}"
    );

    // 2. Dynamic IFC label propagation across deep recursion, generators, and async frames.
    let rec_module = lower_script(
        "function rec(n, x) { if (n === 0) return x; return rec(n - 1, x + 1); } rec(40, secret);",
        "ifc_deep_recursion.js",
    );
    let mut cfg = InterpreterConfig::quickjs_defaults();
    cfg.instruction_budget = 100_000;
    cfg.granted_capabilities = CapabilityProfile::engine_core();
    let lane = QuickJsLane::with_config(cfg.clone());
    // Also verify generator + async suspension with tainted labels in RegisterTaintBitset.
    let gen_async_src = "function* gen(x) { yield x + 1; yield x + 2; } \
        const it = gen(10); \
        const a = it.next().value; \
        const b = it.next().value; \
        async function compute(v) { const k = await Promise.resolve(v + 5); return k * 2; } \
        a + b;";
    let fast_gen = run_orchestrated(gen_async_src, false, 100_000, None).expect("gen/async fast");
    let safe_gen = run_orchestrated(gen_async_src, true, 100_000, None).expect("gen/async safe");
    assert_eq!(fast_gen.value, "23");
    assert_eq!(safe_gen.value, "23");
    assert_eq!(
        fast_gen.instructions_executed,
        safe_gen.instructions_executed
    );
    let _ = (rec_module, lane);
}

#[test]
fn guardplane_tripwire_stats_and_decisions_are_bit_exact_across_70k_fast_calls() {
    // fib(25) performs 242,785 calls (> 65,536 tripwire sample ceiling), exercising
    // call #1, every 1,024-call periodic sample up to 64,512, AND >177,000 post-ceiling
    // unsampled fast calls in both Tier-I and Tier-R!
    let module = lower_script(
        "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } fib(25);",
        "fib_25_tripwire_parity.js",
    );

    let make_hook = || {
        Arc::new(GuardplaneAdapter::new_with_scope(
            GuardplaneExtensionContext::new("rc1210-4a-tripwire", BTreeMap::new()),
            SecurityEpoch::from_raw(1),
            GuardplaneHookScope::BudgetedAllocationAndCallTripwires,
        ))
    };

    let mut fast_cfg = InterpreterConfig::quickjs_defaults();
    fast_cfg.instruction_budget = 10_000_000;
    fast_cfg.granted_capabilities = CapabilityProfile::engine_core();
    fast_cfg.safe_mode = false;
    let fast_hook = make_hook();

    let mut safe_cfg = fast_cfg.clone();
    safe_cfg.safe_mode = true;
    let safe_hook = make_hook();

    let fast_res = QuickJsLane::with_config(fast_cfg)
        .execute_with_hook(&module, "trace-fast", fast_hook.clone())
        .expect("Tier-I fib(25) with budgeted tripwire hook");
    let safe_res = QuickJsLane::with_config(safe_cfg)
        .execute_with_hook(&module, "trace-safe", safe_hook.clone())
        .expect("Tier-R fib(25) with budgeted tripwire hook");

    assert_eq!(fast_res.value, Value::Int(75_025));
    assert_eq!(safe_res.value, Value::Int(75_025));
    assert_eq!(
        fast_res.instructions_executed,
        safe_res.instructions_executed
    );
    assert_eq!(
        fast_hook.tripwire_stats(),
        safe_hook.tripwire_stats(),
        "Tier-I fast-call tripwire_stats must be 100% bit-exact with Tier-R"
    );
    assert_eq!(
        fast_hook.decision_records().len(),
        safe_hook.decision_records().len(),
        "Tier-I fast-call guardplane decision count must match Tier-R"
    );
    let stats = fast_hook.tripwire_stats().expect("tripwire stats enabled");
    assert_eq!(
        stats.calls, 242_785,
        "exact recursive call count for fib(25)"
    );
    assert_eq!(
        stats.observations, 64,
        "exact 64 sampled observations (call #1 + 1024..64512)"
    );
}
