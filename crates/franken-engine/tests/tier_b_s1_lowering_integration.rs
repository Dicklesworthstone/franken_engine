#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{LaneChoice, MAX_SAFE_INTEGER, Value};
use frankenengine_engine::execution_orchestrator::{
    AdaptiveRoutingReason, ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{CapabilityTag, Ir0Module, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::tier_b_s1_lowering::{
    S1DeoptReason, S1ExecutionOutcome, S1NativeRegionPlan, S1Op, S1PlanVerificationError,
    S1RefusalReason, S1RegionKind, TierBS1Config, execute_s1_plan, execute_s1_plan_from_pc,
    lower_ir3_to_s1_region_plans,
};

fn lower_script(source: &str) -> Ir3Module {
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse(source, ParseGoal::Script)
        .expect("parse JS script");
    let ir0 = Ir0Module::from_syntax_tree(tree, "tier_b_s1_integration.js");
    let ctx = LoweringContext::new("trace-s1-int", "dec-s1-int", "policy-s1-int");
    lower_ir0_to_ir3(&ir0, &ctx).expect("lower IR0->IR3").ir3
}

fn run_orchestrator(
    source: &str,
    safe_mode: bool,
    adaptive: bool,
) -> (String, u64, LaneChoice, AdaptiveRoutingReason) {
    let mut rt_cfg = RuntimeConfig::default();
    rt_cfg.orchestrator.adaptive_routing_enabled = adaptive;
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig::default(),
        rt_cfg,
    )
    .expect("construct orchestrator");
    orchestrator.set_safe_mode(safe_mode);
    assert_eq!(orchestrator.safe_mode_enabled(), safe_mode);
    let package = ExtensionPackage {
        extension_id: "tier-b-s1-ext".to_string(),
        source: source.to_string(),
        source_file: Some("tier_b_s1_integration.js".to_string()),
        module_root: None,
        capabilities: Vec::new(),
        version: "0.1.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let result = orchestrator.execute(&package).expect("execute package");
    (
        result.execution_value,
        result.instructions_executed,
        result.lane,
        result.adaptive_routing_decision.reason,
    )
}

fn find_fn_plan(ir3: &Ir3Module) -> S1NativeRegionPlan {
    let report = lower_ir3_to_s1_region_plans(ir3, &TierBS1Config::default());
    assert!(
        report.module_refusal.is_none(),
        "unexpected module refusal: {:?}",
        report.module_refusal
    );
    let plan = report
        .plans
        .into_iter()
        .find(|p| p.region_kind == S1RegionKind::ScalarFunction)
        .expect("expected admitted ScalarFunction plan");
    plan.verify_integrity().expect("plan integrity");
    plan
}

#[test]
fn s1_scalar_loops_match_tier_r_and_safe_mode_bit_for_bit() {
    let cases = [
        (
            "sum_to_exclusive_200",
            "let s = 0; for (let i = 0; i < 200; i++) { s = s + i; } s;",
            19_900_i64,
        ),
        (
            "fibonacci_iter_25",
            "let a = 0; let b = 1; for (let i = 0; i < 25; i++) { let t = a + b; a = b; b = t; } a;",
            75_025_i64,
        ),
        (
            "bitwise_hash_loop",
            "let h = 2166136261 | 0; for (let i = 1; i <= 32; i++) { h = ((h ^ i) + ((h << 3) ^ (h >>> 2))) | 0; } h;",
            {
                let mut h: i32 = 2_166_136_261_u32 as i32;
                for i in 1_i32..=32 {
                    let t1 = h ^ i;
                    let t2 = h.wrapping_shl(3) ^ ((h as u32) >> 2) as i32;
                    h = t1.wrapping_add(t2);
                }
                i64::from(h)
            },
        ),
        (
            "signed_arithmetic_and_comparisons",
            "let acc = 0; for (let i = 1; i <= 20; i++) { if ((i % 2) === 0) { acc = acc + (i * 3) - (i / 2); } else { acc = acc - i; } } acc;",
            {
                let mut acc = 0_i64;
                for i in 1_i64..=20 {
                    if i % 2 == 0 {
                        acc = acc + (i * 3) - (i / 2);
                    } else {
                        acc -= i;
                    }
                }
                acc
            },
        ),
    ];

    for (name, source, expected) in cases {
        let ir3 = lower_script(source);
        let plan = find_fn_plan(&ir3);
        let outcome = execute_s1_plan(&plan, &BTreeMap::new(), &BTreeMap::new(), 100_000, None)
            .expect("execute S1 plan");
        let (s1_val, s1_insns) = match outcome {
            S1ExecutionOutcome::Returned {
                value,
                instructions_executed,
                ..
            } => (value, instructions_executed),
            other => panic!("{name}: expected Returned, got {other:?}"),
        };
        assert_eq!(s1_val, Value::Int(expected), "{name}: S1 result mismatch");

        let (default_val, default_insns, _, _) = run_orchestrator(source, false, false);
        let (safe_val, safe_insns, safe_lane, safe_reason) = run_orchestrator(source, true, true);
        assert_eq!(
            default_val,
            expected.to_string(),
            "{name}: Tier-R default mismatch"
        );
        assert_eq!(
            safe_val,
            expected.to_string(),
            "{name}: safe-mode result mismatch"
        );
        assert_eq!(
            default_insns, safe_insns,
            "{name}: instruction count drifted under safe-mode"
        );
        assert_eq!(
            s1_insns, safe_insns,
            "{name}: S1 instruction count must match Tier-R exactly"
        );
        assert_eq!(
            safe_lane,
            LaneChoice::QuickJs,
            "{name}: safe-mode must select QuickJs baseline"
        );
        assert_eq!(
            safe_reason,
            AdaptiveRoutingReason::SafeModeFallback,
            "{name}: safe-mode must emit SafeModeFallback under adaptive routing"
        );
    }

    // Safe mode must also override an explicit `force_lane = Some(LaneChoice::V8)`
    // cleanly (both with adaptive routing enabled and disabled) without triggering
    // `AdaptiveRoutingDecisionInvalid`, and toggling safe mode off restores normal
    // forced-lane routing.
    let probe_pkg = ExtensionPackage {
        extension_id: "tier-b-s1-safe-override".to_string(),
        source: "let s = 0; for (let i = 0; i < 20; i++) { s = s + i; } s;".to_string(),
        source_file: Some("tier_b_s1_integration.js".to_string()),
        module_root: None,
        capabilities: Vec::new(),
        version: "0.1.0".to_string(),
        metadata: BTreeMap::new(),
    };
    for adaptive in [true, false] {
        let mut rt_cfg = RuntimeConfig::default();
        rt_cfg.orchestrator.adaptive_routing_enabled = adaptive;
        let orch_cfg = OrchestratorConfig {
            force_lane: Some(LaneChoice::V8),
            ..OrchestratorConfig::default()
        };
        let mut orch = ExecutionOrchestrator::try_new_lab_with_runtime_config(orch_cfg, rt_cfg)
            .expect("construct orchestrator");
        orch.set_safe_mode(true);
        let safe_res = orch
            .execute(&probe_pkg)
            .expect("safe-mode must override forced V8 cleanly");
        assert_eq!(safe_res.execution_value, "190");
        assert_eq!(safe_res.lane, LaneChoice::QuickJs);
        if adaptive {
            assert_eq!(
                safe_res.adaptive_routing_decision.reason,
                AdaptiveRoutingReason::SafeModeFallback
            );
        }

        orch.set_safe_mode(false);
        assert!(!orch.safe_mode_enabled());
        let restored = orch
            .execute(&probe_pkg)
            .expect("disabling safe-mode must restore forced V8 cleanly");
        assert_eq!(restored.execution_value, "190");
        assert_eq!(restored.lane, LaneChoice::V8);
        assert_eq!(
            restored.adaptive_routing_decision.reason,
            AdaptiveRoutingReason::ExplicitLaneOverride
        );
    }
}

#[test]
fn mid_loop_deopt_injection_and_resume_preserve_exact_state_and_instruction_count() {
    let source = "let s = 0; for (let i = 0; i < 60; i++) { s = s + i; } s;";
    let ir3 = lower_script(source);
    let plan = find_fn_plan(&ir3);

    let full = execute_s1_plan(&plan, &BTreeMap::new(), &BTreeMap::new(), 50_000, None)
        .expect("full S1 run");
    let (full_val, full_insns) = match full {
        S1ExecutionOutcome::Returned {
            value,
            instructions_executed,
            ..
        } => (value, instructions_executed),
        other => panic!("expected full Returned, got {other:?}"),
    };
    assert_eq!(full_val, Value::Int(1770));

    for cut_step in [0_u64, 1, 5, 19, 77, full_insns.saturating_sub(1)] {
        let first = execute_s1_plan(
            &plan,
            &BTreeMap::new(),
            &BTreeMap::new(),
            50_000,
            Some(cut_step),
        )
        .expect("deopt-injected S1 run");
        let (deopt_pc, state) = match first {
            S1ExecutionOutcome::Deopted {
                s1_pc,
                reason: S1DeoptReason::InjectedDeopt,
                state,
            } => (s1_pc, state),
            other => panic!("step {cut_step}: expected InjectedDeopt, got {other:?}"),
        };
        assert_eq!(state.instructions_executed, cut_step);
        let sp = plan
            .deopt_safepoints
            .get(&deopt_pc)
            .expect("deopt safepoint must exist");
        assert_eq!(sp.resume_ir3_ip, state.resume_ir3_ip);

        let resumed = execute_s1_plan_from_pc(
            &plan,
            deopt_pc,
            &state.registers,
            &BTreeMap::new(),
            50_000,
            None,
        )
        .expect("resumed S1 run");
        match resumed {
            S1ExecutionOutcome::Returned {
                value,
                instructions_executed,
                ..
            } => {
                assert_eq!(value, full_val, "step {cut_step}: resumed value diverged");
                assert_eq!(
                    state.instructions_executed + instructions_executed,
                    full_insns,
                    "step {cut_step}: total instruction count diverged"
                );
            }
            other => panic!("step {cut_step}: expected resumed Returned, got {other:?}"),
        }
    }
}

#[test]
fn scalar_loop_inside_non_s1_script_still_admits_osr_loop_plan() {
    let source =
        "let s = 0; for (let i = 0; i < 50; i++) { s = s + i; } let out = { s: s }; out.s;";
    let ir3 = lower_script(source);
    let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
    assert!(report.module_refusal.is_none());
    // Whole script is rejected because of object allocation/property access (`NewObject` / `SetPropertyStatic`).
    assert!(
        report
            .rejected
            .iter()
            .any(|r| r.region_kind == S1RegionKind::ScalarFunction),
        "whole script with object allocation must be rejected from ScalarFunction"
    );
    // Inner scalar loop is admitted with an OSR entry map and fixed-probe recognition!
    let loop_plan = report
        .plans
        .iter()
        .find(|p| p.region_kind == S1RegionKind::ScalarLoop)
        .expect("inner scalar loop should admit as ScalarLoop");
    loop_plan.verify_integrity().expect("loop plan integrity");
    assert!(
        !loop_plan.osr_entry.live_in_registers.is_empty(),
        "OSR loop must declare live-in registers"
    );
    assert!(
        !loop_plan.exit_ir3_ips.is_empty(),
        "OSR loop must declare exit IR3 IP"
    );
    let probe = loop_plan
        .fixed_probe_match
        .expect("inner sum loop should match SumToExclusiveU64");
    assert_eq!(probe.known_constant_limit, Some(50));

    // Planted negatives: non-zero accumulator seed or non-zero start index
    // MUST NOT falsely match SumToExclusiveU64.
    for non_zero_src in [
        "let s = 10; for (let i = 0; i < 50; i++) { s = s + i; } s;",
        "let s = 0; for (let i = 5; i < 50; i++) { s = s + i; } s;",
    ] {
        let plan = find_fn_plan(&lower_script(non_zero_src));
        assert!(
            plan.fixed_probe_match.is_none(),
            "non-zero initial seed/index `{non_zero_src}` must not match SumToExclusiveU64"
        );
    }
}

#[test]
fn arithmetic_edge_cases_taint_and_budget_fail_closed_at_safepoints() {
    // 1. Safe-integer overflow deopts cleanly.
    let overflow_src = format!("let x = {MAX_SAFE_INTEGER}; let y = x + 1; y;");
    let overflow_plan = find_fn_plan(&lower_script(&overflow_src));
    let overflow_res = execute_s1_plan(
        &overflow_plan,
        &BTreeMap::new(),
        &BTreeMap::new(),
        1_000,
        None,
    )
    .expect("overflow execute");
    assert!(matches!(
        overflow_res,
        S1ExecutionOutcome::Deopted {
            reason: S1DeoptReason::IntegerOverflow,
            ..
        }
    ));

    // 2. Negative zero via UnaryNeg(0), 0 * -1, -4 % 2, and 0 / -1 all deopt cleanly.
    for neg_zero_src in [
        "let x = 0; -x;",
        "let x = 0; let y = -1; x * y;",
        "let x = -4; let y = 2; x % y;",
        "let x = 0; let y = -1; x / y;",
    ] {
        let plan = find_fn_plan(&lower_script(neg_zero_src));
        let res = execute_s1_plan(&plan, &BTreeMap::new(), &BTreeMap::new(), 1_000, None)
            .expect("neg-zero execute");
        assert!(
            matches!(
                res,
                S1ExecutionOutcome::Deopted {
                    reason: S1DeoptReason::NegativeZeroTransition,
                    ..
                }
            ),
            "source `{neg_zero_src}` must deopt on NegativeZeroTransition, got {res:?}"
        );
    }

    // 3. Fractional division and division by zero deopt cleanly.
    for div_src in [
        "let x = 5; let y = 2; x / y;",
        "let x = 5; let y = 0; x / y;",
    ] {
        let plan = find_fn_plan(&lower_script(div_src));
        let res = execute_s1_plan(&plan, &BTreeMap::new(), &BTreeMap::new(), 1_000, None)
            .expect("div execute");
        assert!(
            matches!(
                res,
                S1ExecutionOutcome::Deopted {
                    reason: S1DeoptReason::DivisionByZeroOrFractional,
                    ..
                }
            ),
            "source `{div_src}` must deopt on DivisionByZeroOrFractional, got {res:?}"
        );
    }

    // 4. Tainted live-in register on an OSR loop deopts immediately at pc=0 with 0 insns.
    let loop_ir3 = lower_script(
        "let s = 0; for (let i = 0; i < 20; i++) { s = s + i; } let out = { s: s }; out.s;",
    );
    let loop_report = lower_ir3_to_s1_region_plans(&loop_ir3, &TierBS1Config::default());
    let loop_plan = loop_report
        .plans
        .iter()
        .find(|p| p.region_kind == S1RegionKind::ScalarLoop)
        .expect("OSR loop plan");
    let first_live_in = loop_plan.osr_entry.live_in_registers[0].ir3_reg;
    let tainted_labels = BTreeMap::from([(first_live_in, Label::Secret)]);
    let taint_res = execute_s1_plan(loop_plan, &BTreeMap::new(), &tainted_labels, 1_000, None)
        .expect("tainted execute");
    match taint_res {
        S1ExecutionOutcome::Deopted {
            s1_pc: 0,
            reason: S1DeoptReason::NonPublicLabelGuardFailed,
            state,
        } => assert_eq!(state.instructions_executed, 0),
        other => panic!("expected pc=0 NonPublicLabelGuardFailed, got {other:?}"),
    }

    // 5. Type guard failure when live-in register holds a string instead of integer.
    let mut bad_regs = BTreeMap::new();
    for m in &loop_plan.osr_entry.live_in_registers {
        bad_regs.insert(m.ir3_reg, Value::str("not-a-number"));
    }
    let type_res = execute_s1_plan(loop_plan, &bad_regs, &BTreeMap::new(), 1_000, None)
        .expect("type-guard execute");
    assert!(matches!(
        type_res,
        S1ExecutionOutcome::Deopted {
            reason: S1DeoptReason::TypeGuardFailed,
            ..
        }
    ));

    // 6. Tight instruction budget deopts deterministically at exact budget boundary.
    let sum_plan = find_fn_plan(&lower_script(
        "let s = 0; for (let i = 0; i < 100; i++) { s = s + i; } s;",
    ));
    let budget_res = execute_s1_plan(&sum_plan, &BTreeMap::new(), &BTreeMap::new(), 12, None)
        .expect("budget execute");
    match budget_res {
        S1ExecutionOutcome::Deopted {
            reason: S1DeoptReason::InstructionBudgetExhausted,
            state,
            ..
        } => assert_eq!(state.instructions_executed, 12),
        other => panic!("expected InstructionBudgetExhausted at 12, got {other:?}"),
    }
}

#[test]
fn capability_bearing_module_and_tampered_plan_fail_closed() {
    let mut ir3 = lower_script("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s;");
    ir3.required_capabilities
        .push(CapabilityTag("fs:read".to_string()));
    let report = lower_ir3_to_s1_region_plans(&ir3, &TierBS1Config::default());
    assert_eq!(
        report.module_refusal,
        Some(S1RefusalReason::CapabilityEffectPresent {
            capability_count: 1
        })
    );
    assert!(report.plans.is_empty());

    // Real JS capability-bearing script (`console.log`) also fails closed at module admission.
    let console_ir3 =
        lower_script("let s = 0; for (let i = 0; i < 50; i++) { s = s + i; } console.log(s);");
    let console_report = lower_ir3_to_s1_region_plans(&console_ir3, &TierBS1Config::default());
    assert!(
        matches!(
            console_report.module_refusal,
            Some(S1RefusalReason::CapabilityEffectPresent { capability_count }) if capability_count >= 1
        ),
        "console.log module must fail closed on CapabilityEffectPresent, got {:?}",
        console_report.module_refusal
    );
    assert!(console_report.plans.is_empty());

    // Tampering with plan ops or deopt safepoints fails integrity verification.
    let clean_ir3 = lower_script("let s = 0; for (let i = 0; i < 10; i++) { s = s + i; } s;");
    let mut plan = find_fn_plan(&clean_ir3);
    plan.ops[0].op = S1Op::LoadInt { dst: 0, value: 42 };
    assert!(matches!(
        plan.verify_integrity(),
        Err(S1PlanVerificationError::PlanHashMismatch { .. })
    ));
}

#[cfg(feature = "native-capsule-fixed-probe")]
#[test]
fn js_sum_loop_executes_end_to_end_through_live_cranelift_native_capsule() {
    use frankenengine_engine::native_capsule_fixed_probe::{
        NativeCapsuleProbeError, NativeCapsuleProbeRuntime,
    };
    use frankenengine_engine::tier_b_s1_lowering::MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT;
    use frankenengine_engine::tier_b_s1_lowering::capsule_bridge::{
        S1CapsuleBridgeError, S1CapsuleExecutionRequest, build_fixed_probe_plan_from_s1,
        execute_s1_sum_to_exclusive_in_capsule,
    };
    use frankenengine_native_capsule::CapsuleError;
    use frankenengine_native_capsule_api::{
        ActivationAuthorizationV1, AuthorityProfile, CodeMode, CompileAuthorizationV1,
        CompileBudgetsV1, ExecutionProfile, FaultDomain, Hash32, OperatorMode, SandboxProfile,
    };

    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return;
    }

    let source = "let s = 0; for (let i = 0; i < 1000; i++) { s = s + i; } s;";
    let ir3 = lower_script(source);
    let s1_plan = find_fn_plan(&ir3);
    let probe_match = s1_plan
        .fixed_probe_match
        .expect("JS sum loop must structurally match SumToExclusiveU64");
    assert_eq!(probe_match.known_constant_limit, Some(1000));

    let cfg = TierBS1Config::default();
    let max_input = 10_000_u64;
    let capsule_plan = build_fixed_probe_plan_from_s1(&s1_plan, &cfg, max_input)
        .expect("derive FixedNativeRegionPlanV0");

    // Safe mode MUST refuse native capsule bridging fail-closed.
    let safe_cfg = TierBS1Config {
        safe_mode: true,
        ..TierBS1Config::default()
    };
    assert!(matches!(
        build_fixed_probe_plan_from_s1(&s1_plan, &safe_cfg, max_input),
        Err(S1CapsuleBridgeError::SafeModeDisabled)
    ));

    // Non-Public IFC ceiling MUST fail closed at the capsule bridge too.
    let secret_cfg = TierBS1Config {
        entry_flow_label_ceiling: Label::Secret,
        ..TierBS1Config::default()
    };
    assert!(matches!(
        build_fixed_probe_plan_from_s1(&s1_plan, &secret_cfg, max_input),
        Err(S1CapsuleBridgeError::NonPublicLabelFlow {
            ceiling: Label::Secret
        })
    ));

    // Inputs above JS MAX_SAFE_INTEGER sum ceiling MUST fail closed.
    assert!(matches!(
        build_fixed_probe_plan_from_s1(&s1_plan, &cfg, MAX_SAFE_SUM_TO_EXCLUSIVE_INPUT + 1),
        Err(S1CapsuleBridgeError::SafeIntegerLimitExceeded { .. })
    ));

    let profile = ExecutionProfile {
        code_mode: CodeMode::Jit,
        fault_domain: FaultDomain::EmbeddedProcess,
        authority_profile: AuthorityProfile::TrustedThroughput,
        sandbox_profile: SandboxProfile::None,
        operator_mode: OperatorMode::Preferred,
    };
    let compile_auth = CompileAuthorizationV1 {
        authorization_id: Hash32::of(b"tier-b-s1-capsule-compile-auth"),
        plan_sha256: capsule_plan.canonical_hash().expect("plan hash"),
        target: capsule_plan.target,
        profile,
        budgets: CompileBudgetsV1 {
            elapsed_ns: 10_000_000_000,
            transient_bytes: 128 * 1024 * 1024,
            output_bytes: 1024 * 1024,
        },
        policy_epoch: 7,
        security_epoch: 11,
        not_before_unix_ns: 1,
        expires_unix_ns: 10,
        nonce: Hash32::of(b"tier-b-s1-capsule-compile-nonce"),
    };

    let mut runtime = NativeCapsuleProbeRuntime::default();
    let request = S1CapsuleExecutionRequest {
        config: &cfg,
        maximum_input: max_input,
        input: 1000,
        compile_authorization: &compile_auth,
        now_unix_ns: 5,
        retirement_epoch: 12,
    };
    let receipt = execute_s1_sum_to_exclusive_in_capsule(
        &s1_plan,
        &request,
        |prepared| {
            let comp_receipt = prepared.compilation_receipt();
            Ok(ActivationAuthorizationV1 {
                authorization_id: Hash32::of(b"tier-b-s1-capsule-activation-auth"),
                compile_authorization_id: comp_receipt.authorization_id,
                compile_receipt_sha256: comp_receipt
                    .canonical_hash()
                    .map_err(NativeCapsuleProbeError::Contract)?,
                rco_sha256: prepared.sealed_rco().payload_sha256,
                target: prepared.sealed_rco().payload.target,
                profile,
                executable_byte_budget: 1024 * 1024,
                policy_epoch: 7,
                security_epoch: 11,
                not_before_unix_ns: 1,
                expires_unix_ns: 10,
                nonce: Hash32::of(b"tier-b-s1-capsule-activation-nonce"),
            })
        },
        &mut runtime,
    )
    .expect("execute JS sum loop inside live Cranelift native capsule");

    assert_eq!(receipt.s1_plan_hash, s1_plan.plan_hash);
    assert_eq!(receipt.result, Value::Int(499_500));
    assert!(receipt.retirement_receipt.refunded_executable_bytes > 0);

    // Verify bit-for-bit parity with live Tier-R / ExecutionOrchestrator!
    let (tier_r_val, _, _, _) = run_orchestrator(source, false, false);
    let (safe_val, _, _, _) = run_orchestrator(source, true, true);
    assert_eq!(tier_r_val, "499500");
    assert_eq!(safe_val, "499500");

    // Reusing the exact same activation nonce MUST fail closed.
    let replay_err = execute_s1_sum_to_exclusive_in_capsule(
        &s1_plan,
        &request,
        |prepared| {
            let comp_receipt = prepared.compilation_receipt();
            Ok(ActivationAuthorizationV1 {
                authorization_id: Hash32::of(b"tier-b-s1-capsule-activation-auth"),
                compile_authorization_id: comp_receipt.authorization_id,
                compile_receipt_sha256: comp_receipt
                    .canonical_hash()
                    .map_err(NativeCapsuleProbeError::Contract)?,
                rco_sha256: prepared.sealed_rco().payload_sha256,
                target: prepared.sealed_rco().payload.target,
                profile,
                executable_byte_budget: 1024 * 1024,
                policy_epoch: 7,
                security_epoch: 11,
                not_before_unix_ns: 1,
                expires_unix_ns: 10,
                nonce: Hash32::of(b"tier-b-s1-capsule-activation-nonce"),
            })
        },
        &mut runtime,
    )
    .expect_err("reused activation nonce must fail closed");
    assert!(matches!(
        replay_err,
        S1CapsuleBridgeError::Capsule(NativeCapsuleProbeError::Capsule(
            CapsuleError::ActivationNonceReused
        ))
    ));
}
