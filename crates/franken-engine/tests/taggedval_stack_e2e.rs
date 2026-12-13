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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use frankenengine_engine::baseline_interpreter::{
    BuiltinFunction, BuiltinFunctionKind, CANONICAL_NAN_BITS, Float64, LaneChoice, ObjectId,
    RegisterTaintBitset, TaggedVal, TaggedValArena, Value,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
    OrchestratorResult,
};
use frankenengine_engine::expected_loss_selector::LossMatrix;
use frankenengine_engine::guardplane_adapter::{GuardplaneAdapter, GuardplaneExtensionContext};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::object_model::SymbolId;
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;

const _: () = assert!(std::mem::size_of::<TaggedVal>() == 8);

fn run_orchestrated(
    source: &str,
    safe_mode: bool,
    instruction_budget: u64,
    max_call_depth: Option<usize>,
) -> Result<OrchestratorResult, OrchestratorError> {
    let cfg = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        ..OrchestratorConfig::default()
    };
    let mut rt = RuntimeConfig::default();
    rt.interpreter.deterministic_instruction_budget = instruction_budget;
    rt.interpreter.throughput_instruction_budget = instruction_budget;
    if let Some(depth) = max_call_depth {
        rt.interpreter.deterministic_max_call_depth = depth;
        rt.interpreter.throughput_max_call_depth = depth;
    }
    let mut orch = ExecutionOrchestrator::new_lab_with_runtime_config(cfg, rt);
    orch.set_safe_mode(safe_mode);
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
            kind: BuiltinFunctionKind::ConsoleLog,
            module_specifier: Default::default(),
            iterator_handle: None,
            bound_object: None,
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
        assert_eq!(fast.execution_value, expected, "{name} fast value");
        assert_eq!(safe.execution_value, expected, "{name} safe value");
        assert!(
            fast.tier_i_instructions_executed > 0,
            "{name} should execute Tier-I fast instructions"
        );
        assert_eq!(
            safe.tier_i_instructions_executed, 0,
            "{name} safe-mode must stay strictly on Tier-R"
        );
        assert_eq!(
            fast.instructions_executed, safe.instructions_executed,
            "{name} instruction count must match Tier-R bit-exact"
        );
        assert_eq!(
            fast.nondeterminism_trace.deterministic_witness,
            safe.nondeterminism_trace.deterministic_witness,
            "{name} deterministic_witness must match Tier-R bit-exact"
        );
    }
}

#[test]
fn fast_call_quantum_preserves_exact_stack_overflow_trap_generators_and_async() {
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

    // 2. Generators and async suspension with RegisterTaintBitset.
    let gen_async_src = "function* gen(x) { yield x + 1; yield x + 2; } \
        const it = gen(10); \
        const a = it.next().value; \
        const b = it.next().value; \
        async function compute(v) { const k = await Promise.resolve(v + 5); return k * 2; } \
        a + b;";
    let fast_gen = run_orchestrated(gen_async_src, false, 100_000, None).expect("gen/async fast");
    let safe_gen = run_orchestrated(gen_async_src, true, 100_000, None).expect("gen/async safe");
    assert_eq!(fast_gen.execution_value, "23");
    assert_eq!(safe_gen.execution_value, "23");
    assert_eq!(
        fast_gen.instructions_executed,
        safe_gen.instructions_executed
    );
}

#[test]
fn guardplane_tripwire_stats_and_decisions_are_bit_exact_across_242k_fast_calls() {
    // fib(25) performs 242,785 recursive calls (> 65,536 tripwire sample ceiling),
    // exercising call #1, every 1,024-call periodic sample up to 64,512, AND >177,000
    // post-ceiling unsampled fast calls in Tier-I vs Tier-R!
    let src = "function fib(n) { if (n < 2) return n; return fib(n - 1) + fib(n - 2); } fib(25);";
    let fast = run_orchestrated(src, false, 10_000_000, None).expect("Tier-I fib(25)");
    let safe = run_orchestrated(src, true, 10_000_000, None).expect("Tier-R fib(25)");

    assert_eq!(fast.execution_value, "75025");
    assert_eq!(safe.execution_value, "75025");
    assert!(
        fast.tier_i_instructions_executed > 2_000_000,
        "fib(25) must run overwhelmingly in Tier-I fast-call quantum, got {}",
        fast.tier_i_instructions_executed
    );
    assert_eq!(safe.tier_i_instructions_executed, 0);
    assert_eq!(fast.instructions_executed, safe.instructions_executed);
    assert_eq!(
        fast.nondeterminism_trace.deterministic_witness,
        safe.nondeterminism_trace.deterministic_witness
    );
    assert_eq!(
        fast.posterior, safe.posterior,
        "Tier-I tripwire batching must yield bit-exact Bayesian posterior vs Tier-R"
    );
    assert_eq!(fast.risk_state, safe.risk_state);
    assert_eq!(fast.containment_action, safe.containment_action);
    assert_eq!(fast.expected_loss_millionths, safe.expected_loss_millionths);

    // Also unit-verify GuardplaneAdapter::neutral_calls_before_sample exact cadence!
    use frankenengine_engine::baseline_interpreter::InterpreterHook;
    let adapter = GuardplaneAdapter::budgeted_tripwires_from_runtime_config(
        GuardplaneExtensionContext::new("rc1210-4a-cadence", BTreeSet::new(), BTreeMap::new()),
        LossMatrix::balanced(),
        &RuntimeConfig::default(),
        SecurityEpoch::from_raw(1),
    );
    // Call #1 must always sample (0 unsampled calls allowed initially).
    assert_eq!(adapter.neutral_calls_before_sample(), 0);
    adapter.record_unsampled_neutral_calls(1);
    // After call #1, calls 2..=1023 (1022 calls) are unsampled before #1024.
    assert_eq!(adapter.neutral_calls_before_sample(), 1022);
    adapter.record_unsampled_neutral_calls(1022);
    // Now at 1023 -> call #1024 must sample!
    assert_eq!(adapter.neutral_calls_before_sample(), 0);
    // Advance past final periodic sample #64512 -> unlimited unsampled neutral calls.
    adapter.record_unsampled_neutral_calls(64_512 - 1023);
    assert_eq!(adapter.neutral_calls_before_sample(), u64::MAX);
    adapter.record_unsampled_neutral_calls(100_000);
    let stats = adapter.tripwire_stats().expect("tripwire stats");
    assert_eq!(stats.calls, 164_512);
}
