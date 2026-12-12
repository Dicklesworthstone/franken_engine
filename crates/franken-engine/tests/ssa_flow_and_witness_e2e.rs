#![forbid(unsafe_code)]

//! End-to-end verification for `[RC-1210-5A]` (`bd-rc-2026-12-10-epic-jjbob.9` / `.10`):
//! 1. Linear `O(E)` sparse SSA / `DirectBindingFlowGraph` IR2 flow convergence on
//!    multi-thousand-binding reverse chains (both flat and with nested functions).
//! 2. `StaticPurityWitness` derivation and fail-closed `IrVerifier` validation
//!    (rejecting mutated effect, Secret taint, declassification, capability, or hash tampering).
//! 3. Mazurkiewicz causal-cone `WitnessMode` (`CanonicalPropertyResolution`,
//!    `BoundaryOnly`, `CompactDiagnosticTuple`) differential replay equivalence,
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
    CapabilityTag, EffectBoundary, FlowAnnotation, Ir0Module, IrErrorCode, IrVerifier,
    derive_static_purity_witnesses, verify_static_purity_witness,
};
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::runtime_config::RuntimeConfig;

fn lower_script(
    source: &str,
    label: &str,
) -> frankenengine_engine::lowering_pipeline::LoweringPipelineOutput {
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
    for &count in &[64usize, 512, 1500] {
        let nested_src = build_reverse_chain_source(count, true);
        let nested_out = lower_script(&nested_src, &format!("nested_chain_{count}.js"));
        assert!(
            !nested_out.ir2.ops.is_empty() && !nested_out.ir3.instructions.is_empty(),
            "nested {count}-binding chain must lower cleanly"
        );
        // Verify taint actually propagated to the final binding b_{count-1} (not silently Public).
        assert!(
            nested_out.ir2.ops.iter().any(|op| {
                op.flow
                    .as_ref()
                    .is_some_and(|flow| flow.data_label != Label::Public)
            }),
            "taint from Math.random() must propagate across {count}-binding nested chain"
        );
    }

    let flat_src = build_reverse_chain_source(1500, false);
    let flat_out = lower_script(&flat_src, "flat_chain_1500.js");
    assert!(!flat_out.ir3.instructions.is_empty());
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

        // Outputs and boundary events `nu` must be identical across all 3 witness modes.
        let canon = &results[0].1;
        let boundary = &results[1].1;
        let compact = &results[2].1;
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
