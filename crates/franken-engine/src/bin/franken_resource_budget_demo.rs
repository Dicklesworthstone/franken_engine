#![forbid(unsafe_code)]
//! Resource Budget Escalation Demo (bd-9vouw.20).
//!
//! Drives the four live governance/control subsystems in sequence and records
//! their actual decisions into a replay-stable `EscalationLog`:
//!   1. `queueing_admission_control::AdmissionController` -> real `Queue` throttle receipt
//!   2. `resource_certificate_governance::GovernanceEvaluator` -> real `MultipleViolations` receipt
//!   3. `runtime_decision_theory::DecisionContext` (with genuinely exhausted budget) ->
//!      real `LaneAction::SuspendAdaptive` (`DemotionReason::BudgetExhausted`)
//!   4. `resource_escalation_control::ResourceEscalationController::execute_escalation_from_inputs`
//!      -> real `TerminationReason::PersistentExhaustion` derived from measured usage

use std::collections::BTreeMap;
use std::env;
use std::process;

use frankenengine_engine::aara_resource_certificate::{
    CertificateInput, EffectEntry, EffectKind, EffectSummary, ResourceBound, ResourceCertificate,
    ResourceDimension as AaraResourceDimension,
};
use frankenengine_engine::baseline_interpreter::InterpreterError;
use frankenengine_engine::capability::CapabilityProfile;
use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::lowering_pipeline::AmbientAuthorityGrant;
use frankenengine_engine::queueing_admission_control::{
    AdmissionControlPolicy, AdmissionController, AdmissionDecision, AdmissionPriority,
};
use frankenengine_engine::resource_certificate_governance::{
    GovernanceEvaluator, GovernanceVerdict, PublicationPolicy, ResourceDimension,
};
use frankenengine_engine::resource_escalation_control::{
    EscalationInputs, EscalationLog, ResourceEscalationController, TerminationReason,
};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::runtime_decision_theory::{
    DecisionContext, DecisionContextConfig, DecisionState, LatencyQuantiles, RegimeLabel,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::stage_envelope_certificate::ExecutionStage;

const LIVE_BUDGET_JS_SOURCE: &str =
    "let sum = 0; for (let i = 0; i < 1000; i++) { sum += i; } sum;";
const LIVE_AARA_CERTIFIED_INSTRUCTION_BOUND: i64 = 25;

const CPU_CERTIFIED_BUDGET_US: u64 = 100_000;
const CPU_PREVIOUS_USAGE_US: u64 = 90_000;
const CPU_SANDBOX_MEASURED_US: u64 = 112_000;
const CPU_FINAL_MEASURED_US: u64 = 125_000;

const HEAP_CERTIFIED_BUDGET_BYTES: u64 = 67_108_864;
const HEAP_SANDBOX_MEASURED_BYTES: u64 = 75_497_472;
const HEAP_FINAL_MEASURED_BYTES: u64 = 80_000_000;

const OVERLOAD_UTILIZATION_MILLIONTHS: u64 = 880_000;
const GOVERNANCE_SAMPLE_COUNT: u64 = 100;

fn run_live_aara_js_budget_exhaustion(
    workload_id: &str,
    epoch: SecurityEpoch,
) -> Result<serde_json::Value, String> {
    let bounds = vec![
        ResourceBound {
            dimension: AaraResourceDimension::Time,
            upper_bound_millionths: LIVE_AARA_CERTIFIED_INSTRUCTION_BOUND * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::HeapMemory,
            upper_bound_millionths: 16 * 1024 * 1024 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::StackDepth,
            upper_bound_millionths: 64 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::HostcallCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::GcPressure,
            upper_bound_millionths: 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::ModuleLoadCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: AaraResourceDimension::IoOperationCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
    ];
    let region_id = format!("ext:{workload_id}");
    let certificate = ResourceCertificate::new(CertificateInput {
        certificate_id: format!("aara-live-demo-{workload_id}"),
        region_id: region_id.clone(),
        epoch,
        bounds,
        effect_summary: EffectSummary::build(
            &region_id,
            vec![EffectEntry {
                kind: EffectKind::Allocation,
                program_point: "demo_loop".to_string(),
                worst_case_count_millionths: 1_000_000,
                is_exact: true,
            }],
            Vec::new(),
        ),
        assumptions: Vec::new(),
        abstention_points: Vec::new(),
        potentials: Vec::new(),
    });
    let cert_id = certificate.certificate_id.clone();
    let cert_hash = certificate.content_hash.to_hex();

    let config = OrchestratorConfig::default();
    let evidence_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        format!("franken-resource-budget-demo.{workload_id}"),
        config.epoch,
        1,
        None,
    )
    .map_err(|err| format!("failed to initialize AARA runtime evidence authority: {err}"))?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        config,
        RuntimeConfig::default(),
        AmbientAuthorityGrant::DenyAll,
        evidence_authority,
    )
    .map_err(|err| format!("failed to construct AARA orchestrator: {err}"))?;
    orchestrator.set_aara_resource_certificate(certificate);

    let package = ExtensionPackage {
        extension_id: workload_id.to_string(),
        source: LIVE_BUDGET_JS_SOURCE.to_string(),
        source_file: Some("resource_budget_demo.js".to_string()),
        module_root: None,
        capabilities: CapabilityProfile::engine_core()
            .capabilities()
            .iter()
            .map(ToString::to_string)
            .collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };

    match orchestrator.execute(&package) {
        Err(OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
            executed,
            budget,
        })) => Ok(serde_json::json!({
            "source_executed": LIVE_BUDGET_JS_SOURCE,
            "source_sha256": ContentHash::compute(LIVE_BUDGET_JS_SOURCE.as_bytes()).to_hex(),
            "certificate_id": cert_id,
            "certificate_hash": cert_hash,
            "certified_instruction_bound": LIVE_AARA_CERTIFIED_INSTRUCTION_BOUND,
            "instructions_executed_before_halt": executed,
            "enforced_budget": budget,
            "execution_outcome": "budget_exhausted",
            "aara_enforced": true,
        })),
        Err(OrchestratorError::PostCellFailure(failure)) => match failure.primary_error.as_ref() {
            OrchestratorError::Interpreter(InterpreterError::BudgetExhausted {
                executed,
                budget,
            }) => Ok(serde_json::json!({
                "source_executed": LIVE_BUDGET_JS_SOURCE,
                "source_sha256": ContentHash::compute(LIVE_BUDGET_JS_SOURCE.as_bytes()).to_hex(),
                "certificate_id": cert_id,
                "certificate_hash": cert_hash,
                "certified_instruction_bound": LIVE_AARA_CERTIFIED_INSTRUCTION_BOUND,
                "instructions_executed_before_halt": executed,
                "enforced_budget": budget,
                "execution_outcome": "budget_exhausted",
                "cell_close_succeeded": failure.cleanup.close_succeeded(),
                "aara_enforced": true,
            })),
            other => Err(format!(
                "expected live JS AARA BudgetExhausted error inside PostCellFailure, got: {other}"
            )),
        },
        Err(other) => Err(format!(
            "expected live JS AARA BudgetExhausted error, got: {other}"
        )),
        Ok(res) => Err(format!(
            "expected live JS AARA budget exhaustion, but program completed with value {}",
            res.execution_value
        )),
    }
}

fn build_live_escalation_log(
    workload_id: String,
    current_timestamp_ns: u64,
    exhaust_adaptive_budget: bool,
) -> Result<EscalationLog, String> {
    let epoch = SecurityEpoch::from_raw(1);
    let live_js_exhaustion = run_live_aara_js_budget_exhaustion(&workload_id, epoch)?;
    let bounded_dimensions = vec![ResourceDimension::CpuTime, ResourceDimension::HeapMemory];

    // Step 1: Real queueing admission control under sustained module-load backlog.
    let mut admission = AdmissionController::new(AdmissionControlPolicy::default());
    admission.init_partition(ExecutionStage::ModuleLoad, 8);
    for _ in 0..3 {
        let _ = admission.check_admission(ExecutionStage::ModuleLoad, AdmissionPriority::Normal);
    }
    admission.update_utilization(OVERLOAD_UTILIZATION_MILLIONTHS);
    let throttle_receipt =
        admission.check_admission(ExecutionStage::ModuleLoad, AdmissionPriority::Normal);
    let (queue_position, estimated_wait_ns) = match &throttle_receipt.decision {
        AdmissionDecision::Queue {
            estimated_wait_ns,
            position,
        } => (*position, *estimated_wait_ns),
        other => {
            return Err(format!(
                "expected queueing_admission_control to return Queue under overload, got {other}"
            ));
        }
    };
    let admission_receipt_id = throttle_receipt.receipt_id.clone();
    let throttle_basis = serde_json::json!({
        "admission_receipt_id": admission_receipt_id,
        "admission_receipt_hash": throttle_receipt.content_hash.to_hex(),
        "stage": throttle_receipt.stage.to_string(),
        "admission_decision": "queue",
        "queue_position": queue_position,
        "estimated_wait_ns": estimated_wait_ns,
        "queue_depth_snapshot": throttle_receipt.queue_depth_snapshot,
        "utilization_millionths": throttle_receipt.utilization_snapshot_millionths,
    });

    // Step 2: Real resource certificate governance evaluation with over-budget
    // CPU & heap measurements plus a CPU regression beyond policy bounds.
    let mut gov_policy = PublicationPolicy::relaxed();
    gov_policy.max_utilisation_millionths = 900_000;
    gov_policy.min_samples = 10;
    gov_policy.required_dimensions = bounded_dimensions.iter().copied().collect();
    let mut evaluator = GovernanceEvaluator::new(gov_policy);
    evaluator.add_certificate(
        ResourceDimension::CpuTime,
        workload_id.clone(),
        CPU_CERTIFIED_BUDGET_US,
        CPU_SANDBOX_MEASURED_US,
        GOVERNANCE_SAMPLE_COUNT,
    );
    evaluator.add_certificate(
        ResourceDimension::HeapMemory,
        workload_id.clone(),
        HEAP_CERTIFIED_BUDGET_BYTES,
        HEAP_SANDBOX_MEASURED_BYTES,
        GOVERNANCE_SAMPLE_COUNT,
    );
    evaluator.add_regression(
        ResourceDimension::CpuTime,
        workload_id.clone(),
        CPU_PREVIOUS_USAGE_US,
        CPU_SANDBOX_MEASURED_US,
    );
    let gov_receipt = evaluator.evaluate(epoch);
    if gov_receipt.verdict == GovernanceVerdict::Approved {
        return Err(
            "expected resource_certificate_governance to reject over-budget workload".to_string(),
        );
    }
    let governance_receipt_hash = gov_receipt.content_hash.to_hex();
    let evaluated_certificates: Vec<serde_json::Value> = gov_receipt
        .certificates
        .iter()
        .map(|cert| {
            serde_json::json!({
                "dimension": cert.dimension.to_string(),
                "certified_budget": cert.certified_budget,
                "measured_usage": cert.measured_usage,
                "utilisation_millionths": cert.utilisation_millionths,
                "within_budget": cert.within_budget,
                "evidence_hash": cert.evidence_hash.to_hex(),
            })
        })
        .collect();
    let sandbox_basis = serde_json::json!({
        "governance_verdict": gov_receipt.verdict.to_string(),
        "governance_receipt_hash": governance_receipt_hash,
        "violation_count": gov_receipt.violations.len(),
        "certificates": evaluated_certificates,
    });

    // Step 3: Real runtime decision context whose BudgetController consumes the
    // observed CPU/heap usage so `DecisionContext::decide` triggers
    // `LaneAction::SuspendAdaptive` with `DemotionReason::BudgetExhausted`.
    let mut decision_context = DecisionContext::new(DecisionContextConfig::default(), epoch);
    if exhaust_adaptive_budget {
        let _ = decision_context.record_compute(CPU_SANDBOX_MEASURED_US);
        let _ = decision_context.record_memory(HEAP_SANDBOX_MEASURED_BYTES);
    }
    let mut controller = ResourceEscalationController::try_new(epoch, decision_context)
        .map_err(|e| e.to_string())?;
    let decision_state = DecisionState {
        epoch,
        regime: RegimeLabel::Elevated,
        risk_belief_millionths: BTreeMap::new(),
        latency_quantiles_us: LatencyQuantiles {
            p50_us: 1_200,
            p95_us: 8_500,
            p99_us: 18_000,
            p999_us: 45_000,
        },
        budget_remaining_millionths: if exhaust_adaptive_budget {
            0
        } else {
            1_000_000
        },
        decisions_in_epoch: 1,
        safe_mode_active: false,
    };

    // Step 4: Final exhaustion measurements and termination reason derived
    // directly from measured usage against certified budget.
    let final_cpu_utilization_millionths =
        CPU_FINAL_MEASURED_US.saturating_mul(1_000_000) / CPU_CERTIFIED_BUDGET_US;
    let mut final_measurements = BTreeMap::new();
    final_measurements.insert(ResourceDimension::CpuTime, CPU_FINAL_MEASURED_US);
    final_measurements.insert(ResourceDimension::HeapMemory, HEAP_FINAL_MEASURED_BYTES);

    let inputs = EscalationInputs {
        workload_id,
        bounded_dimensions,
        current_timestamp_ns,
        throttle_decision: throttle_receipt.decision,
        throttle_rationale:
            "Queueing under sustained overload is the deterministic throttle boundary.".to_string(),
        throttle_basis,
        sandbox_verdict: gov_receipt.verdict,
        sandbox_rationale:
            "Resource-governance failure isolates the over-budget extension before termination."
                .to_string(),
        sandbox_basis,
        decision_state,
        suspend_rationale:
            "Exhausted adaptive compute budget invokes DecisionContext::decide fallback."
                .to_string(),
        termination_reason: TerminationReason::PersistentExhaustion {
            dimension: ResourceDimension::CpuTime,
            utilization_millionths: final_cpu_utilization_millionths,
            escalation_attempts: 3,
        },
        final_measurements,
        terminate_rationale:
            "Deterministic termination enforced after persistent resource exhaustion despite escalation attempts."
                .to_string(),
        terminate_basis: serde_json::json!({
            "termination_reason": "persistent_exhaustion",
            "escalation_sequence_completed": true,
            "final_resource_state": "over_budget",
            "admission_receipt_id": admission_receipt_id,
            "governance_receipt_hash": governance_receipt_hash,
            "live_js_execution": live_js_exhaustion,
        }),
    };

    Ok(controller.execute_escalation_from_inputs(inputs))
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!("Usage: {} <workload_id>", args[0]);
        eprintln!("Example: {} demo:budget-exhaustion", args[0]);
        process::exit(1);
    }

    let workload_id = args[1].clone();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let current_timestamp = u64::try_from(nanos).unwrap_or(u64::MAX);

    let log = match build_live_escalation_log(workload_id, current_timestamp, true) {
        Ok(log) => log,
        Err(err) => {
            eprintln!("ERROR: resource escalation demo failed: {err}");
            process::exit(1);
        }
    };

    let json = match serde_json::to_string_pretty(&log) {
        Ok(json) => json,
        Err(err) => {
            eprintln!("ERROR: failed to serialize escalation log: {err}");
            process::exit(1);
        }
    };
    println!("{json}");

    if !log.is_complete() {
        eprintln!("ERROR: Escalation sequence incomplete");
        process::exit(1);
    }

    if !log.has_monotonic_timestamps() {
        eprintln!("ERROR: Timestamps are not monotonic");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_engine::resource_escalation_control::EscalationAction;
    use frankenengine_engine::runtime_decision_theory::LaneAction;

    #[test]
    fn live_escalation_drives_all_four_real_subsystems() {
        let log = build_live_escalation_log("demo:budget-exhaustion".to_string(), 1_000_000, true)
            .expect("live escalation should succeed");
        assert!(log.is_complete());
        assert!(log.has_monotonic_timestamps());
        assert_eq!(log.events.len(), 4);

        // Step 1: real queueing admission control receipt
        assert_eq!(log.events[0].source_module, "queueing_admission_control");
        assert!(matches!(
            log.events[0].action,
            EscalationAction::Throttle {
                decision: AdmissionDecision::Queue { position: 3, .. },
                ..
            }
        ));
        assert!(
            log.events[0]
                .basis
                .get("admission_receipt_id")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.starts_with("adm-"))
        );

        // Step 2: real certificate governance MultipleViolations receipt
        assert_eq!(
            log.events[1].source_module,
            "resource_certificate_governance"
        );
        assert!(matches!(
            log.events[1].action,
            EscalationAction::Sandbox {
                verdict: GovernanceVerdict::MultipleViolations,
                ..
            }
        ));
        assert!(
            log.events[1]
                .basis
                .get("violation_count")
                .and_then(|v| v.as_u64())
                .is_some_and(|count| count >= 3)
        );
        assert!(
            log.events[1]
                .basis
                .get("governance_receipt_hash")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.len() == 64)
        );

        // Step 3: real DecisionContext::decide budget-exhausted suspend
        assert_eq!(log.events[2].source_module, "runtime_decision_theory");
        assert!(matches!(
            log.events[2].action,
            EscalationAction::Suspend {
                action: LaneAction::SuspendAdaptive,
                ..
            }
        ));
        assert_eq!(
            log.events[2]
                .basis
                .get("demotion_reason")
                .and_then(|v| v.as_str()),
            Some("budget_exhausted")
        );

        // Step 4: real measured termination
        assert_eq!(log.events[3].source_module, "resource_escalation_control");
        assert!(matches!(
            log.events[3].action,
            EscalationAction::Terminate {
                reason: TerminationReason::PersistentExhaustion {
                    dimension: ResourceDimension::CpuTime,
                    utilization_millionths: 1_250_000,
                    escalation_attempts: 3,
                },
                ..
            }
        ));
    }

    #[test]
    fn unexhausted_decision_context_does_not_fabricate_suspend_adaptive() {
        let log = build_live_escalation_log("demo:not-exhausted".to_string(), 1_000_000, false)
            .expect("live escalation with unexhausted budget should build");
        match &log.events[2].action {
            EscalationAction::Suspend { action, .. } => {
                assert_ne!(
                    *action,
                    LaneAction::SuspendAdaptive,
                    "DecisionContext::decide must not fabricate SuspendAdaptive when budget is not exhausted"
                );
            }
            other => panic!("expected Suspend event at index 2, got {other:?}"),
        }
        assert!(
            log.events[2]
                .basis
                .get("demotion_reason")
                .is_some_and(serde_json::Value::is_null),
            "unexhausted budget must not fabricate budget_exhausted demotion"
        );
    }
}
