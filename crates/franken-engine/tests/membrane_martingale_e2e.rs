#![forbid(unsafe_code)]

//! End-to-end verification for `[RC-1210-2]` (`bd-rc-2026-12-10-epic-jjbob.3` / `.4`):
//! 1. Loss-matrix calibration (`balanced-v2` prior coherence, benign `Allow` under
//!    `EngineCoreCaps`, broad-risk `Challenge` preservation).
//! 2. Capability-scoped host-I/O handler stacks (`create_handler_stack_for_granted_capabilities`)
//!    denying ungranted effects fail-closed even when a live `HostIoProvider` is installed.
//! 3. Live `ExecutionOrchestrator` AARA `ResourceCertificate` enforcement (monotonic budget
//!    narrowing that terminates an over-budget loop, specializer gating, tamper rejection,
//!    and signed evidence binding).
//! 4. Explicit `GuardplaneHookScope` surfacing on `OrchestratorResult` and evidence metadata.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use frankenengine_engine::aara_resource_certificate::{
    AbstentionPoint, AbstentionReason, CertificateInput, CertificateVerdict, EffectEntry,
    EffectKind, EffectSummary, ResourceBound, ResourceCertificate, ResourceDimension,
};
use frankenengine_engine::algebraic_effects::EffectError;
use frankenengine_engine::baseline_interpreter::InterpreterError;
use frankenengine_engine::bayesian_posterior::Posterior;
use frankenengine_engine::capability::{CapabilityProfile, RuntimeCapability};
use frankenengine_engine::containment_executor::SandboxPolicy;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::expected_loss_selector::{ContainmentAction, LossMatrix};
use frankenengine_engine::guardplane_adapter::{
    GuardplaneExtensionContext, GuardplaneHookScope, GuardplaneTrustLevel,
};
use frankenengine_engine::hostcall_effects_migration::{
    create_env_read_effect, create_fs_effect, create_handler_stack_for_granted_capabilities,
    create_network_effect, create_random_read_effect,
};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_extension_host::host_io::{
    FsOperation, HostIoCapability, HostIoError, HostIoProvider, HostIoRequest, HostIoResponse,
};

#[derive(Debug)]
struct StubAllowAllHostIoProvider;

impl HostIoProvider for StubAllowAllHostIoProvider {
    fn name(&self) -> &str {
        "stub-allow-all-host-io"
    }

    fn perform(
        &self,
        request: &HostIoRequest,
        _granted: &[HostIoCapability],
    ) -> Result<HostIoResponse, HostIoError> {
        match request {
            HostIoRequest::FsRead { .. } => Ok(HostIoResponse::FsRead {
                bytes: b"stub-file".to_vec(),
            }),
            HostIoRequest::FsWrite { .. } => Ok(HostIoResponse::FsWrite { bytes_written: 0 }),
            HostIoRequest::NetworkRequest { .. } => Ok(HostIoResponse::NetworkRequest {
                response: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
            }),
            HostIoRequest::RandomRead { byte_len } => Ok(HostIoResponse::RandomRead {
                bytes: vec![0xA5; usize::try_from(*byte_len).unwrap_or(0)],
            }),
            HostIoRequest::EnvRead { .. } => Ok(HostIoResponse::EnvRead {
                value: Some("stub-env".to_string()),
            }),
            _ => Err(HostIoError::Denied {
                reason: "unsupported stub request".to_string(),
            }),
        }
    }
}

fn make_certified_resource_cert(
    cert_id: &str,
    time_units: i64,
    heap_bytes: i64,
    effects: Vec<EffectEntry>,
) -> ResourceCertificate {
    let bounds = vec![
        ResourceBound {
            dimension: ResourceDimension::Time,
            upper_bound_millionths: time_units * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::StackDepth,
            upper_bound_millionths: 64 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::HeapMemory,
            upper_bound_millionths: heap_bytes * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::GcPressure,
            upper_bound_millionths: 500_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::ModuleLoadCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::IoOperationCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
        ResourceBound {
            dimension: ResourceDimension::HostcallCount,
            upper_bound_millionths: 10 * 1_000_000,
            is_tight: true,
            confidence_millionths: 950_000,
        },
    ];
    ResourceCertificate::new(CertificateInput {
        certificate_id: cert_id.to_string(),
        region_id: "ext:aara-e2e".to_string(),
        epoch: SecurityEpoch::from_raw(1),
        bounds,
        effect_summary: EffectSummary::build("ext:aara-e2e", effects, Vec::new()),
        assumptions: Vec::new(),
        abstention_points: Vec::new(),
        potentials: Vec::new(),
    })
}

fn lab_orchestrator() -> ExecutionOrchestrator {
    ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig::default(),
        RuntimeConfig::default(),
    )
    .expect("lab orchestrator must construct")
}

#[test]
fn benign_engine_core_run_selects_allow_and_broad_risk_selects_challenge() {
    let prior = Posterior::default_prior();
    assert!(LossMatrix::permissive().is_prior_allow_coherent(&prior));
    assert!(LossMatrix::balanced().is_prior_allow_coherent(&prior));
    assert!(LossMatrix::conservative().is_prior_allow_coherent(&prior));

    // Match `frankenctl run` default capability profile (`CapabilityProfile::engine_core()`, 7 caps).
    let engine_core_caps: Vec<String> = CapabilityProfile::engine_core()
        .capabilities()
        .iter()
        .map(ToString::to_string)
        .collect();
    let benign_pkg = ExtensionPackage {
        extension_id: "benign-engine-core-e2e".to_string(),
        source: "let sum = 0; for (let i = 1; i <= 10; i++) { sum += i; } sum;".to_string(),
        source_file: Some("benign.js".to_string()),
        module_root: None,
        capabilities: engine_core_caps,
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };

    let mut orchestrator = lab_orchestrator();
    let result = orchestrator
        .execute(&benign_pkg)
        .expect("benign EngineCoreCaps execution must succeed");
    assert_eq!(result.execution_value, "55");
    assert_eq!(
        result.containment_action,
        ContainmentAction::Allow,
        "benign EngineCoreCaps run under balanced-v2 must select Allow, not Challenge"
    );
    assert_eq!(
        result.guardplane_hook_scope(),
        Some(GuardplaneHookScope::BudgetedAllocationAndCallTripwires.as_str()),
        "default Unknown trust level must explicitly report its call/allocation tripwires"
    );

    // Broad-risk (11 canonical RuntimeCapability tags) WITHOUT behavioral anomaly must remain
    // neutral (`Allow`) — grant breadth alone never triggers false-positive challenges (9e183873f).
    let broad_caps: Vec<String> = RuntimeCapability::ALL
        .iter()
        .take(11)
        .map(ToString::to_string)
        .collect();
    let broad_benign_pkg = ExtensionPackage {
        extension_id: "broad-benign-e2e".to_string(),
        source: "1 + 1;".to_string(),
        source_file: Some("broad_benign.js".to_string()),
        module_root: None,
        capabilities: broad_caps.clone(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let broad_benign_result = orchestrator
        .execute(&broad_benign_pkg)
        .expect("broad-grant benign package must complete cleanly");
    assert_eq!(
        broad_benign_result.containment_action,
        ContainmentAction::Allow,
        "capability breadth alone without behavioral evidence must select Allow"
    );
    assert_eq!(
        broad_benign_result.posterior, prior,
        "neutral broad-grant run must leave Bayesian posterior at default prior"
    );

    // Using almost all of its instruction budget must not change that: the caller chooses the
    // budget, so the share says nothing about what the program did (kbhh6.60).
    let broad_busy_pkg = ExtensionPackage {
        extension_id: "broad-busy-e2e".to_string(),
        source: "let total = 0; for (let i = 0; i < 32; i++) { total += i; } total;".to_string(),
        source_file: Some("broad_busy.js".to_string()),
        module_root: None,
        capabilities: broad_caps.clone(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let measured = lab_orchestrator()
        .execute(&broad_busy_pkg)
        .expect("measure instruction footprint of the busy fixture");
    let tight_budget = measured.instructions_executed + 1;
    let mut tight_runtime = RuntimeConfig::default();
    tight_runtime.execution.deterministic_budget = tight_budget;
    tight_runtime.execution.throughput_budget = tight_budget;
    let mut tight_orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig::default(),
        tight_runtime,
    )
    .expect("tight-budget lab orchestrator must construct");
    let broad_busy_result = tight_orchestrator
        .execute(&broad_busy_pkg)
        .expect("a run that fits its budget finishes");
    assert!(broad_busy_result.instructions_executed * 10 > tight_budget * 7);
    assert_eq!(broad_busy_result.posterior, prior);
    assert_eq!(
        broad_busy_result.containment_action,
        ContainmentAction::Allow
    );

    // Broad-risk WITH real behavioral evidence must escalate. At this prior the live guardplane
    // sandboxes the first host call, and the sandbox policy does not include `console`.
    let mut sandboxing_runtime = RuntimeConfig::default();
    sandboxing_runtime.guardplane.priors.benign_millionths = 399_800;
    sandboxing_runtime.guardplane.priors.anomalous_millionths = 600_000;
    sandboxing_runtime.guardplane.priors.malicious_millionths = 100;
    sandboxing_runtime.guardplane.priors.unknown_millionths = 100;
    let mut refused_caps = broad_caps;
    refused_caps.push("console".to_string());
    let broad_refused_result = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            sandbox_policy: SandboxPolicy {
                allowed_capabilities: vec!["heap_allocate".into(), "builtin".into()],
                max_memory_bytes: 32 * 1024 * 1024,
                ..SandboxPolicy::default()
            },
            ..OrchestratorConfig::default()
        },
        sandboxing_runtime,
    )
    .expect("sandboxing lab orchestrator must construct")
    .execute(&ExtensionPackage {
        extension_id: "broad-refused-e2e".to_string(),
        source: "console.log('refused'); 1;".to_string(),
        source_file: Some("broad_refused.js".to_string()),
        module_root: None,
        capabilities: refused_caps,
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    })
    .expect("a sandbox refusal is a structured outcome");
    assert!(broad_refused_result.console_output.is_empty());
    assert!(
        broad_refused_result.posterior.p_benign < prior.p_benign,
        "a refused host call must decrease benign posterior mass (got {:?} vs prior {:?})",
        broad_refused_result.posterior,
        prior
    );
    assert_ne!(
        broad_refused_result.containment_action,
        ContainmentAction::Allow,
        "a broad-risk package with a refused host call must escalate past Allow"
    );
}

#[test]
fn scoped_host_io_handler_stack_enforces_least_authority_fail_closed() {
    let provider: Arc<dyn HostIoProvider> = Arc::new(StubAllowAllHostIoProvider);

    // Grant ONLY `FsRead` — every other effect must fail closed with CapabilityDenied.
    let mut granted = BTreeSet::new();
    granted.insert(RuntimeCapability::FsRead);
    let mut stack = create_handler_stack_for_granted_capabilities(
        &granted,
        Some(Arc::clone(&provider)),
        None,
        None,
        None,
        None,
    );

    // Allowed: FsRead
    let fs_read = create_fs_effect(
        FsOperation::Read,
        "/tmp/demo.txt".to_string(),
        Vec::new(),
        None,
    );
    let read_res = stack
        .handle_effect(fs_read.as_ref())
        .expect("granted FsRead must dispatch to provider");
    assert_eq!(
        read_res.downcast::<Vec<u8>>().expect("bytes payload"),
        b"stub-file".to_vec()
    );

    // Denied: FsWrite
    let fs_write = create_fs_effect(
        FsOperation::Write,
        "/tmp/demo.txt".to_string(),
        Vec::new(),
        Some(b"nope".to_vec()),
    );
    assert!(
        matches!(
            stack.handle_effect(fs_write.as_ref()),
            Err(EffectError::CapabilityDenied { .. })
        ),
        "ungranted FsWrite must fail closed inside handler stack"
    );

    // Denied: NetworkEgress
    let net_req = create_network_effect(
        "http://example.test/".to_string(),
        "GET".to_string(),
        Vec::new(),
        None,
    );
    assert!(
        matches!(
            stack.handle_effect(net_req.as_ref()),
            Err(EffectError::CapabilityDenied { .. })
        ),
        "ungranted NetworkEgress must fail closed inside handler stack"
    );

    // Denied: RandomRead
    let rand_req = create_random_read_effect(16);
    assert!(
        matches!(
            stack.handle_effect(rand_req.as_ref()),
            Err(EffectError::CapabilityDenied { .. })
        ),
        "ungranted RandomRead must fail closed inside handler stack"
    );

    // Denied: EnvRead
    let env_req = create_env_read_effect("HOME".to_string());
    assert!(
        matches!(
            stack.handle_effect(env_req.as_ref()),
            Err(EffectError::CapabilityDenied { .. })
        ),
        "ungranted EnvRead must fail closed inside handler stack"
    );
}

#[test]
fn orchestrator_enforces_aara_resource_certificate_budgets_specializer_and_tamper_rejection() {
    // 1. Tight certified instruction bound (15 instructions) must actually abort a heavy loop.
    let tight_cert =
        make_certified_resource_cert("cert-tight-15", 15, 64 * 1024 * 1024, Vec::new());
    assert!(tight_cert.verify_integrity());
    assert_eq!(tight_cert.verdict, CertificateVerdict::Certified);

    let loop_pkg = ExtensionPackage {
        extension_id: "aara-loop-e2e".to_string(),
        source: "let s = 0; for (let i = 0; i < 500; i++) { s += i; } s;".to_string(),
        source_file: Some("loop.js".to_string()),
        module_root: None,
        capabilities: Vec::new(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };

    let mut orchestrator = lab_orchestrator();
    orchestrator.set_aara_resource_certificate(tight_cert);
    let tight_err = orchestrator
        .execute(&loop_pkg)
        .expect_err("AARA 15-instruction bound must terminate 500-iteration loop");
    assert!(
        matches!(
            tight_err.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::BudgetExhausted { budget: 15, .. })
        ),
        "expected BudgetExhausted(budget=15), got: {tight_err}"
    );
    assert_eq!(
        orchestrator.last_aara_consumption_receipts().len(),
        5,
        "all 5 subsystem receipts must be retained even when execution hits the narrowed budget"
    );

    // 2. Generous certified bound with DynamicCodeGen effect must succeed, disable Tier-1
    //    specialization, and bind certificate metadata into the signed evidence chain.
    let dynamic_effect = EffectEntry {
        kind: EffectKind::DynamicCodeGen,
        program_point: "fn:eval_site:1".to_string(),
        worst_case_count_millionths: 1_000_000,
        is_exact: true,
    };
    let no_spec_cert = make_certified_resource_cert(
        "cert-nospec-50000",
        50_000,
        64 * 1024 * 1024,
        vec![dynamic_effect],
    );
    orchestrator.set_aara_resource_certificate(no_spec_cert.clone());
    let ok_res = orchestrator
        .execute(&loop_pkg)
        .expect("generous AARA budget must allow loop to complete");
    assert_eq!(ok_res.execution_value, "124750");
    assert_eq!(
        ok_res.tier_i_instructions_executed, 0,
        "Specializer denial under DynamicCodeGen must disable Compact Tier-1 specialization"
    );
    let last_meta = &ok_res
        .evidence_entries
        .last()
        .expect("signed evidence entry")
        .metadata;
    assert_eq!(
        last_meta.get("aara_certificate_id").map(String::as_str),
        Some("cert-nospec-50000")
    );
    assert_eq!(
        last_meta
            .get("aara_enforced_instruction_budget")
            .map(String::as_str),
        Some("50000")
    );
    assert_eq!(
        last_meta
            .get("aara_specializer_admitted")
            .map(String::as_str),
        Some("false")
    );
    assert_eq!(
        last_meta.get("aara_receipt_count").map(String::as_str),
        Some("5")
    );

    // 3. Tampered certificate must fail closed BEFORE execution.
    let mut tampered = no_spec_cert;
    tampered.bounds[0].upper_bound_millionths = 999_999_000_000;
    assert!(!tampered.verify_integrity());
    orchestrator.set_aara_resource_certificate(tampered);
    let tamper_err = orchestrator
        .execute(&loop_pkg)
        .expect_err("tampered AARA certificate must be rejected fail-closed");
    assert!(
        matches!(
            tamper_err.primary_error(),
            OrchestratorError::ResourceCertificateRejected { .. }
        ),
        "expected ResourceCertificateRejected, got: {tamper_err}"
    );

    // 4. Abstained (non-certified) certificate must fail closed BEFORE execution.
    let abstained = ResourceCertificate::new(CertificateInput {
        certificate_id: "cert-abstained".to_string(),
        region_id: "ext:aara-e2e".to_string(),
        epoch: SecurityEpoch::from_raw(1),
        bounds: vec![ResourceBound {
            dimension: ResourceDimension::Time,
            upper_bound_millionths: 50_000 * 1_000_000,
            is_tight: false,
            confidence_millionths: 950_000,
        }],
        effect_summary: EffectSummary::build("ext:aara-e2e", Vec::new(), Vec::new()),
        assumptions: Vec::new(),
        abstention_points: vec![AbstentionPoint {
            program_point: "loop:unbounded".to_string(),
            reason: AbstentionReason::UnboundedLoop,
            detail: "cannot derive affine potential".to_string(),
        }],
        potentials: Vec::new(),
    });
    assert_eq!(abstained.verdict, CertificateVerdict::Abstained);
    orchestrator.set_aara_resource_certificate(abstained);
    let abstained_err = orchestrator
        .execute(&loop_pkg)
        .expect_err("abstained AARA certificate must be rejected fail-closed");
    assert!(
        matches!(
            abstained_err.primary_error(),
            OrchestratorError::ResourceCertificateRejected { .. }
        ),
        "expected ResourceCertificateRejected for abstained cert, got: {abstained_err}"
    );
}

#[test]
fn guardplane_hook_scope_explicitly_distinguishes_unknown_and_provisional_trust() {
    let unknown_ctx =
        GuardplaneExtensionContext::new("ext-unknown", BTreeSet::new(), BTreeMap::new());
    assert_eq!(unknown_ctx.trust_level, GuardplaneTrustLevel::Unknown);
    assert_eq!(
        unknown_ctx.hook_scope(),
        GuardplaneHookScope::BudgetedAllocationAndCallTripwires
    );

    let mut provisional_meta = BTreeMap::new();
    provisional_meta.insert(
        "guardplane.trust_level".to_string(),
        "provisional".to_string(),
    );
    let provisional_ctx = GuardplaneExtensionContext::new(
        "ext-provisional",
        BTreeSet::new(),
        provisional_meta.clone(),
    );
    assert_eq!(
        provisional_ctx.trust_level,
        GuardplaneTrustLevel::Provisional
    );
    assert_eq!(
        provisional_ctx.hook_scope(),
        GuardplaneHookScope::InstructionsAndHostEffects
    );

    let pkg = ExtensionPackage {
        extension_id: "provisional-scope-e2e".to_string(),
        source: "1 + 2 + 3;".to_string(),
        source_file: Some("prov.js".to_string()),
        module_root: None,
        capabilities: Vec::new(),
        version: "1.0.0".to_string(),
        metadata: provisional_meta,
    };
    let mut orchestrator = lab_orchestrator();
    let res = orchestrator
        .execute(&pkg)
        .expect("provisional execution must succeed");
    assert_eq!(
        res.guardplane_hook_scope(),
        Some(GuardplaneHookScope::InstructionsAndHostEffects.as_str())
    );
}
