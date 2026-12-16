#![forbid(unsafe_code)]

//! End-to-end verification for `[RC-1210-5A]` (`bd-rc-2026-12-10-epic-jjbob.9` / `.10`):
//! 1. Linear `O(E)` sparse SSA / `DirectBindingFlowGraph` IR2 flow convergence on
//!    multi-thousand-binding reverse chains (both flat and with nested functions).
//! 2. `StaticPurityWitness` derivation and fail-closed `IrVerifier` validation
//!    (rejecting mutated effect, Secret taint, declassification, capability, or hash tampering).
//! 3. Mazurkiewicz causal-cone `WitnessMode` (`CanonicalPropertyResolution`,
//!    `BoundaryOnly`, `CompactDiagnosticTuple`, `ComposableV1`) differential replay equivalence,
//!    Tier-I / Tier-R digest parity, counterfactual divergence detection, and
//!    `--safe-mode` enforcement.

use std::collections::BTreeMap;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, QuickJsLane, V8Lane};
use frankenengine_engine::capability::CapabilityProfile;
use frankenengine_engine::deterministic_replay::{
    DeterministicEventWitness, NondeterminismSource, ReplayEngine, ReplayMode, WitnessMode,
};
use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{
    CapabilityTag, EffectBoundary, FlowAnnotation, Ir0Module, Ir1Op, IrErrorCode, IrVerifier,
    derive_static_purity_witnesses, verify_static_purity_witness,
};
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3, lower_ir0_to_ir3_profiled,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::runtime_config::RuntimeConfig;

fn script_input(source: &str, label: &str) -> (Ir0Module, LoweringContext) {
    let mut opts = ParserOptions::default();
    opts.budget.max_source_bytes = 16 * 1024 * 1024;
    opts.budget.max_token_count = 1_000_000;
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
    let ctx = LoweringContext::new("trace-ssa-e2e", "decision-ssa-e2e", "policy-ssa-e2e");
    (ir0, ctx)
}

fn lower_script(
    source: &str,
    label: &str,
) -> frankenengine_engine::lowering_pipeline::LoweringPipelineOutput {
    let (ir0, ctx) = script_input(source, label);
    lower_ir0_to_ir3(&ir0, &ctx).unwrap_or_else(|err| panic!("lowering failed for {label}: {err}"))
}

fn build_reverse_chain_source(bindings: usize, with_nested_fn: bool) -> String {
    let mut src = String::with_capacity(bindings * 32);
    if with_nested_fn {
        src.push_str("function helper(x) { return x + 1; }\n");
    }
    src.push_str("let b0 = Math.random();\n");
    for i in 1..bindings {
        src.push_str(&format!("let b{i} = 0;\n"));
    }
    src.push_str("for (let k = 0; k < 2; k++) {\n");
    for i in (1..bindings).rev() {
        src.push_str(&format!("  b{i} = b{};\n", i - 1));
    }
    src.push_str("}\n");
    // Both calls load the same console intrinsic. Only the data reaching
    // the second one depends on the reverse chain.
    src.push_str(&format!(
        "console.log(0);\nconsole.log(b{});\n",
        bindings - 1
    ));
    if with_nested_fn {
        src.push_str(&format!("helper(b{});\n", bindings - 1));
    } else {
        src.push_str(&format!("b{};\n", bindings - 1));
    }
    src
}

#[test]
fn sparse_direct_binding_flow_converges_on_large_flat_and_nested_reverse_chains() {
    // Regression: previously even 30 reverse bindings alongside a nested function
    // crashed compute_whole_program_flow_fixpoint with "exceeded its pass budget".
    for (count, nested) in [
        (64, true),
        (512, true),
        (1000, true),
        (1500, true),
        (1000, false),
        (1500, false),
        (5000, false),
        (20000, false),
    ] {
        let label = format!("chain_{count}_nested_{nested}.js");
        let src = build_reverse_chain_source(count, nested);
        let (ir0, ctx) = script_input(&src, &label);
        let start = std::time::Instant::now();
        let (out, work) = lower_ir0_to_ir3_profiled(&ir0, &ctx).expect("reverse chain lowers");
        let lowering_ms = start.elapsed().as_secs_f64() * 1000.0;
        println!(
            "{}",
            serde_json::json!({
                "fixture": label, "bindings": count, "nested_fn": nested,
                "lowering_ms": lowering_ms, "sparse_flow": work,
            })
        );
        // Each chain has at least n-1 def-use links. Compare *all* work
        // against the largest graph, so rebuilding it cannot inflate the cap.
        assert!(work.relaxations >= count - 1, "{label}: {work:?}");
        assert!(work.relaxations <= work.edges, "{label}: {work:?}");
        assert!(
            work.relaxations <= 5 * work.largest_graph_edges,
            "{label}: {work:?}"
        );
        assert!(work.largest_graph_edges <= 16 * count, "{label}: {work:?}");
        if count == 64 {
            assert_eq!(
                out,
                lower_ir0_to_ir3(&ir0, &ctx).expect("ordinary lowering")
            );
            let (_, next) = lower_ir0_to_ir3_profiled(&ir0, &ctx).expect("second lowering");
            assert_eq!(next, work, "counters leaked between calls");
        }
        assert!(!out.ir3.instructions.is_empty(), "{label}");
        // The Math lookup already carries Internal. Checking for *any*
        // non-public op would pass even with the whole chain disconnected.
        let outputs: Vec<_> = out.ir2.ops.iter().filter(|op| {
            matches!(&op.inner, Ir1Op::HostCall { capability, .. } if capability == "console:log")
        }).map(|op| {
            let flow = op.flow.as_ref().expect("console sink needs a flow annotation");
            assert_eq!(flow.sink_clearance, Label::Internal, "{label}");
            assert!(!flow.declassification_required, "{label}");
            flow.data_label.clone()
        }).collect();
        assert_eq!(outputs, [Label::Public, Label::Internal], "{label}");
    }
}

#[test]
fn static_purity_witness_verifies_pure_regions_and_fails_closed_on_any_mutation() {
    let source = "let x = 10; let y = 32; let z = x + y; z * 2;";
    let lowered = lower_script(source, "pure_arith.js");
    let witnesses = derive_static_purity_witnesses(&lowered.ir2);
    assert!(
        !witnesses.is_empty(),
        "pure Public arithmetic module must emit at least one StaticPurityWitness"
    );

    let mut verifier = IrVerifier::new();
    for witness in &witnesses {
        verifier
            .verify_static_purity_witness(&lowered.ir2, witness, "trace-purity-ok")
            .expect("unmodified IR2 must verify its derived StaticPurityWitness");
    }
    let events = verifier.drain_events();
    assert_eq!(events.len(), witnesses.len());
    assert!(events.iter().all(|event| event.outcome == "ok"));

    let target_witness = &witnesses[0];

    // Negative control 1: mutate effect to HostcallEffect -> must fail closed.
    let mut mutated_effect = lowered.ir2.clone();
    mutated_effect.ops[target_witness.start_op].effect = EffectBoundary::HostcallEffect;
    let err = verify_static_purity_witness(&mutated_effect, target_witness)
        .expect_err("effectful op inside witnessed region must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    // Negative control 2: mutate flow data_label to Secret -> must fail closed.
    let mut mutated_label = lowered.ir2.clone();
    mutated_label.ops[target_witness.start_op].flow = Some(FlowAnnotation {
        data_label: Label::Secret,
        sink_clearance: Label::Public,
        declassification_required: false,
    });
    let err = verify_static_purity_witness(&mutated_label, target_witness)
        .expect_err("Secret data_label inside witnessed region must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    // Negative control 3: require declassification -> must fail closed.
    let mut mutated_declass = lowered.ir2.clone();
    mutated_declass.ops[target_witness.start_op].flow = Some(FlowAnnotation {
        data_label: Label::Public,
        sink_clearance: Label::Public,
        declassification_required: true,
    });
    let err = verify_static_purity_witness(&mutated_declass, target_witness)
        .expect_err("declassification_required op must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    // Negative control 4: attach a required capability -> must fail closed.
    let mut mutated_cap = lowered.ir2.clone();
    mutated_cap.ops[target_witness.start_op].required_capability =
        Some(CapabilityTag("fs:read".to_string()));
    let err = verify_static_purity_witness(&mutated_cap, target_witness)
        .expect_err("capability-requiring op inside witnessed region must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    // Negative control 5: tamper witness self-hash / bounds -> must fail closed.
    let mut tampered_witness = target_witness.clone();
    tampered_witness.end_op = lowered.ir2.ops.len() + 1;
    let err = verify_static_purity_witness(&lowered.ir2, &tampered_witness)
        .expect_err("out-of-bounds witness must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    let mut tampered_hash = target_witness.clone();
    tampered_hash.witness_hash = frankenengine_engine::hash_tiers::ContentHash::compute(b"forged");
    let err = verifier
        .verify_static_purity_witness(&lowered.ir2, &tampered_hash, "trace-purity-tamper")
        .expect_err("forged witness hash must fail closed");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);

    // Negative control 6: mixed-taint module (Math.random() + bare arithmetic)
    // must fail closed and refuse to witness bare ops without explicit Public flow.
    let mixed = lower_script("let s = Math.random(); let x = 1 + 2; x + s;", "mixed.js");
    let mixed_witnesses = derive_static_purity_witnesses(&mixed.ir2);
    assert!(
        mixed_witnesses.is_empty(),
        "mixed-taint module must not witness bare pure ops; got {:?}",
        mixed_witnesses
    );
}

#[test]
fn mazurkiewicz_witness_modes_preserve_replay_equivalence_and_tier_parity() {
    let programs = [
        r#"
            const cfg = { a: 10, b: 20, c: 30 };
            const t = performance.now();
            let sum = 0;
            for (let i = 0; i < 64; i++) { sum += cfg.a + cfg.b + cfg.c; }
            sum + (t >= 0 ? 1 : 0);
        "#,
        r#"
            const arr = [3, 5, 7, 11, 13, 17, 19, 23];
            let acc = 0;
            for (let i = 0; i < 64; i++) { acc += arr[i & 7]; }
            acc;
        "#,
        r#"
            function readPair(o) { return o.x * 2 + o.y; }
            const p = { x: 4, y: 9 };
            let total = 0;
            for (let i = 0; i < 32; i++) { total += readPair(p); }
            total;
        "#,
    ];

    for (idx, source) in programs.iter().enumerate() {
        let lowered = lower_script(source, &format!("mazurkiewicz_{idx}.js"));
        let mut results = Vec::new();
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::ComposableV1,
        ] {
            let mut qjs_cfg = InterpreterConfig::quickjs_defaults();
            qjs_cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
            qjs_cfg.witness_mode = mode;
            let qjs_res = QuickJsLane::with_config(qjs_cfg)
                .execute(&lowered.ir3, &format!("qjs-{idx}-{mode}"))
                .expect("QuickJsLane execution must succeed");

            let mut v8_cfg = InterpreterConfig::v8_defaults();
            v8_cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
            v8_cfg.witness_mode = mode;
            let v8_res = V8Lane::with_config(v8_cfg)
                .execute(&lowered.ir3, &format!("v8-{idx}-{mode}"))
                .expect("V8Lane execution must succeed");

            assert_eq!(
                qjs_res.value, v8_res.value,
                "lane value parity for mode {mode}"
            );
            assert_eq!(
                qjs_res.nondeterminism_trace.events, v8_res.nondeterminism_trace.events,
                "boundary events nu must match across lanes for mode {mode}"
            );
            assert_eq!(
                qjs_res.nondeterminism_trace.deterministic_witness,
                v8_res.nondeterminism_trace.deterministic_witness,
                "deterministic_witness must match across lanes for mode {mode}"
            );

            // Strict replay verification on a fresh re-execution in the same mode.
            let mut qjs_cfg_2 = InterpreterConfig::quickjs_defaults();
            qjs_cfg_2.granted_capabilities =
                CapabilityProfile::engine_core().capabilities().clone();
            qjs_cfg_2.witness_mode = mode;
            let replay_run = QuickJsLane::with_config(qjs_cfg_2)
                .execute(&lowered.ir3, &format!("qjs-replay-{idx}-{mode}"))
                .expect("replay run must succeed");

            let mut engine =
                ReplayEngine::new(qjs_res.nondeterminism_trace.clone(), ReplayMode::Strict);
            for ev in &replay_run.nondeterminism_trace.events {
                engine
                    .replay_next(ev.source.clone(), &ev.value)
                    .expect("strict boundary replay must accept identical run");
            }
            engine
                .verify_deterministic_witness(
                    &replay_run.nondeterminism_trace.deterministic_witness,
                )
                .expect("strict deterministic witness must accept identical run");
            assert!(engine.is_complete() && engine.divergence_count() == 0);

            results.push((mode, qjs_res));
        }

        // Outputs and boundary events must be identical across witness modes.
        let canon = &results[0].1;
        let boundary = &results[1].1;
        let compact = &results[2].1;
        let composed = &results[3].1;
        assert_eq!(canon.value, composed.value);
        assert_eq!(canon.instructions_executed, composed.instructions_executed);
        assert_eq!(
            canon.nondeterminism_trace.events,
            composed.nondeterminism_trace.events
        );
        assert_eq!(
            canon.nondeterminism_trace.deterministic_witness.event_count,
            composed
                .nondeterminism_trace
                .deterministic_witness
                .event_count
        );
        assert_ne!(
            canon.nondeterminism_trace.deterministic_witness.digest,
            composed.nondeterminism_trace.deterministic_witness.digest
        );
        assert_eq!(canon.value, boundary.value);
        assert_eq!(canon.value, compact.value);
        assert_eq!(
            canon.nondeterminism_trace.events,
            boundary.nondeterminism_trace.events
        );
        assert_eq!(
            canon.nondeterminism_trace.events,
            compact.nondeterminism_trace.events
        );
        // BoundaryOnly performs 0 property-resolution folds; Canonical and Compact both fold >0.
        assert_eq!(
            boundary.nondeterminism_trace.deterministic_witness,
            DeterministicEventWitness::default(),
            "BoundaryOnly must fold zero internal property events"
        );
        assert!(canon.nondeterminism_trace.deterministic_witness.event_count > 0);
        assert_eq!(
            compact
                .nondeterminism_trace
                .deterministic_witness
                .event_count,
            canon.nondeterminism_trace.deterministic_witness.event_count,
            "CompactDiagnosticTuple must cover the same property event count as canonical mode"
        );
        if idx == 0 {
            // Confirm boundary TimerRead is preserved even in BoundaryOnly mode.
            assert!(
                boundary
                    .nondeterminism_trace
                    .events
                    .iter()
                    .any(|e| e.source == NondeterminismSource::TimerRead)
            );
        }
    }

    // Counterfactual divergence under CompactDiagnosticTuple: reading a different property
    // must fail strict ReplayEngine verification.
    let base_ir3 = lower_script("const o = { a: 1, b: 2 }; o.a;", "cf_base.js").ir3;
    let alt_ir3 = lower_script("const o = { a: 1, b: 2 }; o.missing;", "cf_alt.js").ir3;
    let mut cfg = InterpreterConfig::quickjs_defaults();
    cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
    cfg.witness_mode = WitnessMode::CompactDiagnosticTuple;
    let base_res = QuickJsLane::with_config(cfg.clone())
        .execute(&base_ir3, "cf-base")
        .unwrap();
    let alt_res = QuickJsLane::with_config(cfg)
        .execute(&alt_ir3, "cf-alt")
        .unwrap();
    assert_ne!(
        base_res.nondeterminism_trace.deterministic_witness,
        alt_res.nondeterminism_trace.deterministic_witness,
        "CompactDiagnosticTuple must distinguish different property resolution paths"
    );
    let mut replay = ReplayEngine::new(base_res.nondeterminism_trace, ReplayMode::Strict);
    assert!(
        replay
            .verify_deterministic_witness(&alt_res.nondeterminism_trace.deterministic_witness)
            .is_err(),
        "strict replay must reject counterfactual CompactDiagnosticTuple witness"
    );
}

#[test]
fn orchestrator_safe_mode_overrides_boundary_only_to_canonical_witness() {
    let config = OrchestratorConfig {
        witness_mode: WitnessMode::BoundaryOnly,
        ..OrchestratorConfig::default()
    };
    let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "test.safe-mode-witness",
        config.epoch,
        1,
        None,
    )
    .expect("authority");
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        config,
        RuntimeConfig::default(),
        AmbientAuthorityGrant::DenyAll,
        authority,
    )
    .expect("orchestrator");
    orchestrator.set_safe_mode(true);

    let package = ExtensionPackage {
        extension_id: "ext:safe-mode-witness".to_string(),
        source: "const cfg = { k: 42 }; cfg.k;".to_string(),
        source_file: Some("safe_mode_witness.js".to_string()),
        module_root: None,
        capabilities: CapabilityProfile::engine_core()
            .capabilities()
            .iter()
            .map(ToString::to_string)
            .collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };

    let result = orchestrator.execute(&package).expect("safe-mode execute");
    assert_eq!(result.execution_value, "42");
    assert!(
        result
            .nondeterminism_trace
            .deterministic_witness
            .event_count
            > 0,
        "safe-mode must disable BoundaryOnly elision and capture full canonical witness"
    );
}

#[test]
fn tier1_hoisted_loop_honors_budgeted_call_and_allocation_tripwires_without_bypass() {
    let config = OrchestratorConfig {
        witness_mode: WitnessMode::BoundaryOnly,
        ..OrchestratorConfig::default()
    };
    let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "test.tier1-tripwire-fidelity",
        config.epoch,
        1,
        None,
    )
    .expect("authority");
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 2_000_000;
    runtime.execution.throughput_budget = 2_000_000;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        config,
        runtime,
        AmbientAuthorityGrant::DenyAll,
        authority,
    )
    .expect("orchestrator");

    // 1. Pure property-read loop (zero calls/allocations): runs at full Tier-I speed.
    let pure_pkg = ExtensionPackage {
        extension_id: "ext:tier1-pure-loop".to_string(),
        source: "const o = { a: 3, b: 5 }; let s = 0; for (let i = 0; i < 1000; i++) { s += o.a + o.b; } s;".to_string(),
        source_file: Some("tier1_pure.js".to_string()),
        module_root: None,
        capabilities: CapabilityProfile::engine_core()
            .capabilities()
            .iter()
            .map(ToString::to_string)
            .collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let pure_res = orchestrator.execute(&pure_pkg).expect("pure loop");
    assert_eq!(pure_res.execution_value, "8000");
    assert_eq!(
        pure_res.guardplane_hook_scope(),
        Some("budgeted_allocation_and_call_tripwires")
    );
    assert_eq!(
        pure_res
            .nondeterminism_trace
            .deterministic_witness
            .event_count,
        0,
        "BoundaryOnly mode must not fold per-property witnesses in pure loop"
    );

    // 2. Loop with real calls + object/array allocations must never bypass tripwires.
    let hooked_pkg = ExtensionPackage {
        extension_id: "ext:tier1-hooked-loop".to_string(),
        source: "function mk(v) { return [v, { x: v }]; } let s = 0; for (let i = 0; i < 128; i++) { s += mk(i)[1].x; } s;".to_string(),
        source_file: Some("tier1_hooked.js".to_string()),
        module_root: None,
        capabilities: CapabilityProfile::engine_core()
            .capabilities()
            .iter()
            .map(ToString::to_string)
            .collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let hooked_res = orchestrator.execute(&hooked_pkg).expect("hooked loop");
    assert_eq!(hooked_res.execution_value, "8128");
    let primary = &hooked_res.evidence_entries[0];
    let calls: u64 = primary.metadata["guardplane_tripwire_calls"]
        .parse()
        .expect("tripwire calls");
    let allocs: u64 = primary.metadata["guardplane_tripwire_allocations"]
        .parse()
        .expect("tripwire allocations");
    assert!(
        calls >= 128,
        "Tier-I loop must never bypass call tripwires: observed {calls}"
    );
    assert!(
        allocs >= 256,
        "Tier-I loop must never bypass object+array allocation tripwires: observed {allocs}"
    );
}

#[test]
fn direct_binding_flow_graph_soundness_no_spurious_overtaint_on_reassign_dynamic_prop_and_try_catch()
 {
    // Build a 32-binding reverse chain with a nested function so `DirectBindingFlowGraph`
    // fires on pass 2 (`compute_whole_program_flow_fixpoint`). Interleave:
    // - `let y = (x = 1)` after `x = env.SECRET` (must NOT taint `y` via `x`'s cell)
    // - dynamic property read/write `arr[idx]` / `arr[idx] = 7` (2-pop / 3-pop stack arity)
    // - `try { ... } catch (err) { ... }` (catch-entry Label boundary)
    let mut src = String::from("function helper(k) { return k + 1; }\n");
    src.push_str("let v0 = 1;\n");
    for i in 1..32 {
        src.push_str(&format!("let v{i} = 0;\n"));
    }
    src.push_str("const arr = [10, 20, 30];\n");
    src.push_str("let idx = 1;\n");
    src.push_str("let r = arr[idx];\n");
    src.push_str("arr[idx] = 42;\n");
    src.push_str("let caught = 0;\n");
    src.push_str("try { if (r < 0) { throw 99; } } catch (e) { caught = 1; }\n");
    src.push_str("let x = 100;\n");
    src.push_str("let y = (x = 7);\n");
    for i in (1..32).rev() {
        src.push_str(&format!("v{i} = v{} + 1;\n", i - 1));
    }
    src.push_str("helper(v31) + arr[1] + y + caught;\n");

    let lowered = lower_script(&src, "direct_flow_soundness.js");
    assert!(
        !lowered.ir3.instructions.is_empty(),
        "32-binding chain with dynamic props + try/catch + reassign must lower cleanly"
    );

    let mut qjs_cfg = InterpreterConfig::quickjs_defaults();
    qjs_cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
    let canonical = QuickJsLane::with_config(qjs_cfg)
        .execute(&lowered.ir3, "trace-soundness")
        .expect("execution must succeed");
    // Reverse single-pass chain: v31 = v30 (0) + 1 = 1; helper(1) = 2; arr[1] = 42; y = 7; caught = 0 -> 51
    assert_eq!(canonical.value.to_string(), "51");

    // Stronger IFC over-taint check: taint `x` with an `env:read` Secret source inside a
    // 32-binding reverse chain + nested function, then reassign `let y = (x = 7)` and pass
    // `y` to `console.log(y)`. Because `y` only receives the public literal `7` (never `x`'s
    // prior Secret value), `DirectBindingFlowGraph` must NOT spuriously taint `y` as Secret
    // (which would create a false-positive declassification obligation on `console.log(y)`).
    let mut ifc_src = String::from("function helper(k) { return k + 1; }\n");
    ifc_src.push_str("let v0 = 1;\n");
    for i in 1..32 {
        ifc_src.push_str(&format!("let v{i} = 0;\n"));
    }
    ifc_src.push_str("let x = process.env.SECRET_TOKEN;\n");
    ifc_src.push_str("let y = (x = 7);\n");
    for i in (1..32).rev() {
        ifc_src.push_str(&format!("v{i} = v{} + 1;\n", i - 1));
    }
    ifc_src.push_str("console.log(y);\n");
    ifc_src.push_str("helper(v31) + y;\n");
    let ifc_lowered = lower_script(&ifc_src, "direct_flow_no_overtaint.js");
    assert!(
        ifc_lowered
            .ir2_flow_proof_artifact
            .required_declassifications
            .is_empty(),
        "reassigning `let y = (x = 7)` after `x = process.env.SECRET_TOKEN` must not spuriously taint `y` (got declassifications: {:?})",
        ifc_lowered
            .ir2_flow_proof_artifact
            .required_declassifications
    );

    // Verify module-level required_capabilities causes StaticPurityWitness to fail closed.
    let pure_lowered = lower_script("let a = 1; let b = a + 2; b;", "pure_cap_neg.js");
    let witnesses = derive_static_purity_witnesses(&pure_lowered.ir2);
    assert!(!witnesses.is_empty());
    let mut mutated_ir2 = pure_lowered.ir2.clone();
    mutated_ir2
        .required_capabilities
        .push(CapabilityTag("module_load".to_string()));
    let err = verify_static_purity_witness(&mutated_ir2, &witnesses[0])
        .expect_err("module-level required_capabilities must invalidate bare purity witness");
    assert_eq!(err.code, IrErrorCode::WitnessIntegrityViolation);
}

#[test]
fn boundary_only_array_push_and_compact_symbol_keys_distinct() {
    // 1. Array literal construction & ArrayPush must record 0 deterministic witness
    //    events under BoundaryOnly (confirming core_dispatch_and_arrays ArrayPush gating).
    let arr_lowered = lower_script(
        "const a = [1, 2, 3, 4, 5]; let s = 0; for (let i = 0; i < 5; i++) { s += a[i]; } s;",
        "boundary_array_push.js",
    );
    let mut boundary_cfg = InterpreterConfig::quickjs_defaults();
    boundary_cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
    boundary_cfg.witness_mode = WitnessMode::BoundaryOnly;
    let boundary_res = QuickJsLane::with_config(boundary_cfg)
        .execute(&arr_lowered.ir3, "trace-arr-boundary")
        .expect("array literal under BoundaryOnly");
    assert_eq!(boundary_res.value.to_string(), "15");
    assert_eq!(
        boundary_res
            .nondeterminism_trace
            .deterministic_witness
            .event_count,
        0,
        "BoundaryOnly must fold 0 internal ArrayPush/property witness events"
    );

    // 2. CompactDiagnosticTuple must hash distinct Symbol keys distinctly (never
    //    collapsing them to empty string).
    let sym_a = lower_script(
        "const s1 = Symbol('alpha'); const s2 = Symbol('beta'); const o = {}; o[s1] = 11; o[s2] = 22; o[s1];",
        "sym_a.js",
    );
    let sym_b = lower_script(
        "const s1 = Symbol('alpha'); const s2 = Symbol('beta'); const o = {}; o[s1] = 11; o[s2] = 22; o[s2];",
        "sym_b.js",
    );
    let mut diag_cfg = InterpreterConfig::quickjs_defaults();
    diag_cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
    diag_cfg.witness_mode = WitnessMode::CompactDiagnosticTuple;
    let res_a = QuickJsLane::with_config(diag_cfg.clone())
        .execute(&sym_a.ir3, "trace-sym-a")
        .expect("sym_a");
    let res_b = QuickJsLane::with_config(diag_cfg)
        .execute(&sym_b.ir3, "trace-sym-b")
        .expect("sym_b");
    assert_eq!(res_a.value.to_string(), "11");
    assert_eq!(res_b.value.to_string(), "22");
    assert_ne!(
        res_a.nondeterminism_trace.deterministic_witness,
        res_b.nondeterminism_trace.deterministic_witness,
        "distinct Symbol property lookups must yield distinct CompactDiagnosticTuple digests"
    );
}

#[test]
fn randomized_50_program_ssa_and_witness_equivalence() {
    // Deterministic xorshift64 generator producing 50 diverse JS programs mixing
    // reverse binding chains, nested closures, arrays, objects, loops, branches,
    // and try/catch blocks. Verifies clean lowering and exact value + replay
    // equivalence across all 3 WitnessModes.
    let mut rng: u64 = 0x5EED_1210_5A5A_u64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    for idx in 0..50usize {
        let chain_len = 20 + (next_u64() % 28) as usize;
        let loop_iters = 4 + (next_u64() % 12) as usize;
        let seed_val = (next_u64() % 17) as i64 + 1;
        let use_try = (next_u64() & 1) == 1;
        let use_closure = (next_u64() & 1) == 1;

        let mut src = String::new();
        if use_closure {
            src.push_str(&format!(
                "function step(x) {{ return (x * 3 + {seed_val}) % 97; }}\n"
            ));
        }
        src.push_str(&format!("let b0 = {seed_val};\n"));
        for k in 1..chain_len {
            src.push_str(&format!("let b{k} = 0;\n"));
        }
        src.push_str("const box = { acc: 0, arr: [1, 2, 3, 4] };\n");
        src.push_str(&format!(
            "for (let i = 0; i < {loop_iters}; i++) {{ box.acc += box.arr[i % 4] + i; }}\n"
        ));
        if use_try {
            src.push_str("try { box.acc += 5; } catch (err) { box.acc -= 1; }\n");
        }
        for k in (1..chain_len).rev() {
            src.push_str(&format!("b{k} = b{} + 1;\n", k - 1));
        }
        if use_closure {
            src.push_str(&format!("step(b{}) + box.acc;\n", chain_len - 1));
        } else {
            src.push_str(&format!("b{} + box.acc;\n", chain_len - 1));
        }

        let lowered = lower_script(&src, &format!("fuzz_{idx}.js"));
        let mut results = Vec::with_capacity(4);
        for mode in [
            WitnessMode::CanonicalPropertyResolution,
            WitnessMode::BoundaryOnly,
            WitnessMode::CompactDiagnosticTuple,
            WitnessMode::ComposableV1,
        ] {
            let mut cfg = InterpreterConfig::quickjs_defaults();
            cfg.granted_capabilities = CapabilityProfile::engine_core().capabilities().clone();
            cfg.witness_mode = mode;
            let r1 = QuickJsLane::with_config(cfg.clone())
                .execute(&lowered.ir3, &format!("fuzz-{idx}-{mode}"))
                .unwrap_or_else(|e| panic!("fuzz program {idx} failed in {mode}: {e}"));
            let r2 = QuickJsLane::with_config(cfg)
                .execute(&lowered.ir3, &format!("fuzz-{idx}-{mode}-re"))
                .unwrap_or_else(|e| panic!("fuzz program {idx} replay failed in {mode}: {e}"));
            assert_eq!(r1.value, r2.value);
            assert_eq!(
                r1.nondeterminism_trace.deterministic_witness,
                r2.nondeterminism_trace.deterministic_witness
            );
            assert_eq!(
                r1.nondeterminism_trace.events,
                r2.nondeterminism_trace.events
            );
            if mode == WitnessMode::BoundaryOnly {
                assert_eq!(r1.nondeterminism_trace.deterministic_witness.event_count, 0);
            }
            results.push(r1.value.to_string());
        }
        assert_eq!(results[0], results[1], "fuzz {idx} canonical vs boundary");
        assert_eq!(results[0], results[2], "fuzz {idx} canonical vs diagnostic");
        assert_eq!(results[0], results[3], "fuzz {idx} canonical vs composable");
    }
}
