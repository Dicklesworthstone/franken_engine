//! Default live host-effect guardplane coverage (bd-9vouw.7).
//!
//! Instruction heuristics are a separate policy choice. Ordinary executions
//! still observe the real capability decision before an external effect.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use frankenengine_engine::baseline_interpreter::{
    HookAction, InterpreterConfig, InterpreterError, LaneChoice, LaneRouter, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::containment_executor::{
    ContainmentContext, ContainmentError, ContainmentExecutor, ContainmentState, SandboxPolicy,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
    OrchestratorResult,
};
use frankenengine_engine::expected_loss_selector::{ContainmentAction, LossMatrix};
use frankenengine_engine::guardplane_adapter::{
    GuardplaneAdapter, GuardplaneExtensionContext, GuardplaneOperation,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{CapabilityTag, Ir3Instruction, Ir3Module, RegRange};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::storage_adapter::{
    BatchPutEntry, CompareAndSwapOutcome, EventContext, InMemoryStorageAdapter, MigrationReceipt,
    StorageAdapter, StorageError, StorageEvent, StoreKind, StoreQuery, StoreRecord,
};
use frankenengine_extension_host::host_io::{
    EnvironmentSnapshotHostIo, HostIoRecorder, InMemoryHostIoTranscript,
};

fn package(source: &str, metadata: &[(&str, &str)]) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "default-host-guard".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["builtin".to_string(), "console".to_string()],
        version: "1.0.0".to_string(),
        metadata: metadata
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
    }
}

#[test]
fn default_and_false_flags_keep_live_signed_host_observations_in_both_lanes() {
    let metadata_cases: &[(&[(&str, &str)], &str)] = &[
        (&[], "budgeted_allocation_and_call_tripwires"),
        (
            &[("guardplane.enable_instruction_hooks", "false")],
            "budgeted_allocation_and_call_tripwires",
        ),
        (
            &[("capability_witness.enable_hooks", "false")],
            "budgeted_allocation_and_call_tripwires",
        ),
        (
            &[("capability_witness.trust_level", "signed")],
            "budgeted_allocation_and_call_tripwires",
        ),
    ];
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (metadata, scope) in metadata_cases {
            let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let trusted_identity = orchestrator.evidence_verification_identity();
            let result = orchestrator
                .execute(&package("console.log('observed');", metadata))
                .expect("an ordinary authorized console effect must complete");
            assert_eq!(result.console_output.len(), 1);
            assert_eq!(result.console_output[0].message, "observed");
            let primary = &result.evidence_entries[0];
            assert_eq!(
                primary
                    .metadata
                    .get("guardplane_hook_enabled")
                    .map(String::as_str),
                Some("true")
            );
            assert_eq!(
                primary
                    .metadata
                    .get("guardplane_hook_scope")
                    .map(String::as_str),
                Some(*scope)
            );
            assert!(!primary.metadata.contains_key("hook_requested_action"));
            let effects: Vec<_> = result
                .evidence_entries
                .iter()
                .filter(|entry| {
                    entry
                        .metadata
                        .get("guardplane_operation")
                        .map(String::as_str)
                        == Some("hostcall")
                })
                .collect();
            assert_eq!(effects.len(), 1, "{lane:?}: {metadata:?}");
            assert_eq!(
                effects[0]
                    .metadata
                    .get("guardplane_hostcall_capability")
                    .map(String::as_str),
                Some("console:log")
            );
            assert_eq!(
                effects[0]
                    .metadata
                    .get("guardplane_hostcall_allowed")
                    .map(String::as_str),
                Some("true")
            );
            assert_eq!(
                effects[0]
                    .metadata
                    .get("guardplane_action")
                    .map(String::as_str),
                Some("allow")
            );
            for entry in &result.evidence_entries {
                entry
                    .verify_with_trusted_identity(&trusted_identity)
                    .expect("the host observation is signed by the configured authority");
            }
            result
                .evidence_chain_receipt
                .verify_exact_batch(
                    &result.evidence_entries,
                    &trusted_identity,
                    orchestrator.evidence_ledger_id(),
                    &result.trace_id,
                    0,
                    None,
                )
                .expect("the default host observations are in the authenticated run chain");
        }
    }
}

#[test]
fn a_run_signs_the_first_grants_of_a_capability_and_counts_the_rest_bd_9vouw_536() {
    let source = "for (let i = 0; i < 200; i++) { console.log('line ' + i); } \
         for (let i = 0; i < 3; i++) { console.error('last ' + i); }";
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let trusted_identity = orchestrator.evidence_verification_identity();
        let result = orchestrator
            .execute(&package(source, &[]))
            .expect("printing is an ordinary authorized effect");
        assert_eq!(result.console_output.len(), 203);
        assert_eq!(result.console_output[202].message, "last 2");
        let signed = |capability: &str| {
            let of_capability = |entry: &&_| {
                let entry: &frankenengine_engine::evidence_ledger::EvidenceEntry = entry;
                let recorded = entry.metadata.get("guardplane_hostcall_capability");
                recorded.is_some_and(|recorded| recorded == capability)
            };
            result.evidence_entries.iter().filter(of_capability).count()
        };
        // What came first of its kind is on record after any number of others.
        assert_eq!(signed("console:log"), 64, "{lane:?}");
        assert_eq!(signed("console:error"), 3, "{lane:?}");
        let run = &result.evidence_entries[0].metadata;
        assert_eq!(run["guardplane_unrecorded_hostcalls"], "136", "{lane:?}");
        // The signed record of the run names the witness, and that has all.
        assert_eq!(
            run["ir4_witness_hash"],
            result.ir4_witness.content_hash().to_hex()
        );
        let listed = |capability: &str| {
            let calls = result.ir4_witness.hostcall_decisions.iter();
            calls
                .filter(|call| call.capability.0 == capability && call.allowed)
                .count()
        };
        assert_eq!(listed("console:log"), 200, "{lane:?}");
        assert_eq!(listed("console:error"), 3, "{lane:?}");
        result
            .evidence_chain_receipt
            .verify_exact_batch(
                &result.evidence_entries,
                &trusted_identity,
                orchestrator.evidence_ledger_id(),
                &result.trace_id,
                0,
                None,
            )
            .expect("the shorter chain is authenticated as a whole");
    }
}

/// The decisions that a run lists are not all of them. What it does not list
/// has to be counted wherever a reader could take the list for complete.
#[test]
fn grants_that_are_only_counted_are_named_next_to_the_decisions_bd_9vouw_536() {
    let print = "for (let i = 0; i < 200; i++) { console.log(i); }";
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let orchestrator = || {
            ExecutionOrchestrator::new_lab(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            })
        };
        let result = orchestrator()
            .execute(&package(print, &[]))
            .expect("printing is an ordinary authorized effect");
        let report = result.export_guardplane_latency_report("default-policy");
        assert_eq!(report.decision_count, 64, "{lane:?}");
        assert_eq!(report.unrecorded_operations.hostcalls, 136, "{lane:?}");
        let listed = serde_json::to_value(&report).expect("the report is plain data");
        assert_eq!(listed["unrecorded_operations"]["hostcalls"], 136);

        // A failed run signs one record and lists no decision.
        let mut failing = orchestrator();
        let error = failing
            .execute(&package(&format!("{print} throw new Error('end');"), &[]))
            .expect_err("the program throws");
        let chain = error
            .post_cell_failure()
            .and_then(|failure| failure.committed_evidence_chain.as_ref())
            .expect("a failed run leaves its record");
        assert_eq!(chain.entries.len(), 1, "{lane:?}");
        assert_eq!(
            chain.entries[0].metadata["guardplane_unrecorded_hostcalls"], "136",
            "{lane:?}"
        );
        assert_eq!(failing.last_guardplane_decisions().len(), 64, "{lane:?}");
        let unrecorded = failing.last_guardplane_unrecorded_operations();
        assert_eq!(unrecorded.hostcalls, 136, "{lane:?}");

        // Few grants are all listed, and then no count says zero.
        let result = orchestrator()
            .execute(&package("console.log('one');", &[]))
            .expect("printing is an ordinary authorized effect");
        let report = result.export_guardplane_latency_report("default-policy");
        assert_eq!(report.decision_count, 1, "{lane:?}");
        let listed = serde_json::to_value(&report).expect("the report is plain data");
        assert!(listed.get("unrecorded_operations").is_none(), "{lane:?}");
    }
}

#[test]
fn default_monitoring_preserves_symbol_utf16_and_ordinary_instruction_semantics() {
    let source = r#"
        const key = Symbol.iterator;
        function f() { return 1; }
        f[key] = 9;
        f["\ud800"] = 7;
        const o = { process: 3, require: 4, module: 5 };
        let total = o.process + o.require + o.module;
        for (const n of [1, 2, 3]) { total += n; }
        const iteratorMethod = "ab"[key];
        const large = new Array(1000);
        total + f[key] + f["\ud800"] +
            (typeof iteratorMethod === "function" ? 1 : 0) + large.length;
    "#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute(&package(source, &[]))
            .expect("bounded call/allocation hooks must not impose the legacy property-key ABI");
        assert_eq!(result.execution_value, "1035", "{lane:?}");
        let metadata = &result.evidence_entries[0].metadata;
        let count = metadata["guardplane_hook_decisions"]
            .parse::<u64>()
            .unwrap();
        assert!(
            count <= 2,
            "ordinary instruction observations are bounded: {count}"
        );
        assert!(
            metadata["guardplane_tripwire_allocations"]
                .parse::<u64>()
                .unwrap()
                > 0
        );
        assert!(
            result
                .guardplane_signal_latencies
                .iter()
                .all(|record| record.action == HookAction::Allow)
        );
        assert!(
            !result.evidence_entries[0]
                .metadata
                .contains_key("hook_requested_action")
        );
    }
}

#[test]
fn unknown_tripwires_observe_real_user_calls_and_allocations_in_both_lanes() {
    const SOURCE: &str = r#"
        function constructor(value) { return { value: value }; }
        let total = 0;
        for (let i = 0; i < 4096; i++) { total += constructor(i).value; }
        total;
    "#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.deterministic_budget = 1_000_000;
        runtime.execution.throughput_budget = 1_000_000;
        let mut orchestrator = ExecutionOrchestrator::new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            },
            runtime,
        );
        let identity = orchestrator.evidence_verification_identity();
        let result = orchestrator
            .execute(&package(SOURCE, &[]))
            .expect("ordinary calls remain benign");
        assert_eq!(result.execution_value, "8386560", "{lane:?}");
        assert_eq!(result.containment_action, ContainmentAction::Allow);
        assert_eq!(
            result.guardplane_hook_scope(),
            Some("budgeted_allocation_and_call_tripwires")
        );
        let primary = &result.evidence_entries[0];
        let calls = primary.metadata["guardplane_tripwire_calls"]
            .parse::<u64>()
            .unwrap();
        let allocations = primary.metadata["guardplane_tripwire_allocations"]
            .parse::<u64>()
            .unwrap();
        let observations = primary.metadata["guardplane_tripwire_observations"]
            .parse::<u64>()
            .unwrap();
        assert!(
            calls >= 4096,
            "the real call boundary must stay live: {lane:?}: {calls}"
        );
        assert!(
            allocations >= 4096,
            "the real allocation boundary must stay live: {lane:?}: {allocations}"
        );
        assert!(
            observations > 0 && observations <= 128,
            "bounded ordinary transcript: {observations}"
        );
        assert_eq!(
            primary.metadata["guardplane_last_log_likelihood_ratio_millionths"],
            "0"
        );
        assert!(
            result
                .guardplane_signal_latencies
                .iter()
                .all(|record| record.action == HookAction::Allow)
        );
        primary
            .verify_with_trusted_identity(&identity)
            .expect("coverage counters are signed");
    }
}

#[test]
fn declared_capability_breadth_does_not_contain_an_authorized_effect() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut input = package("console.log('broad-authority');", &[]);
        input.capabilities.extend(
            [
                "vm_dispatch",
                "heap_allocate",
                "gc_invoke",
                "ir_lowering",
                "policy_read",
                "policy_write",
                "evidence_emit",
                "decision_invoke",
                "network_egress",
                "lease_management",
                "idempotency_derive",
            ]
            .into_iter()
            .map(str::to_string),
        );
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let result = orchestrator.execute(&input).expect("authorized effect");
        assert_eq!(result.console_output.len(), 1, "{lane:?}");
        assert_eq!(result.console_output[0].message, "broad-authority");
        assert!(
            !result.evidence_entries[0]
                .metadata
                .contains_key("hook_requested_action")
        );
        // Post-execution policy may still consider the declared authority.
        // The live hook must not treat declaration alone as an attempted abuse.
        assert!(result.evidence_entries.iter().any(|entry| {
            entry
                .metadata
                .get("guardplane_hostcall_capability")
                .map(String::as_str)
                == Some("console:log")
                && entry.metadata.get("guardplane_action").map(String::as_str) == Some("allow")
        }));
    }
}

#[test]
fn effects_only_policy_preserves_real_authority_and_stops_witness_denied_effects() {
    let mut module = Ir3Module::new(
        ContentHash::compute(b"default-env-guard"),
        "default-env-guard",
    );
    module.constant_pool = vec!["KEY".into()];
    module.instructions = vec![
        Ir3Instruction::LoadStr {
            dst: 0,
            pool_index: 0,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("env:read".into()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::Return { value: 1 },
    ];
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for (authorized, witness_denied) in [(true, false), (true, true), (false, false)] {
            let mut grants = BTreeSet::from([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
            ]);
            if authorized {
                grants.insert(RuntimeCapability::EnvRead);
            }
            let mut deterministic = InterpreterConfig::quickjs_defaults();
            deterministic.granted_capabilities = grants.clone();
            let mut throughput = InterpreterConfig::v8_defaults();
            throughput.granted_capabilities = grants;
            let mut router = LaneRouter::with_configs(deterministic, throughput);
            let transcript = Arc::new(InMemoryHostIoTranscript::recording());
            let recorder: Arc<dyn HostIoRecorder> = transcript.clone();
            let provider = EnvironmentSnapshotHostIo::new(BTreeMap::from([(
                "KEY".to_string(),
                "secret-value".to_string(),
            )]))
            .expect("bounded explicit host snapshot");
            router.set_host_io(Arc::new(provider), Some(recorder));
            // A claimed grant is not a live capability. It must not authorize
            // the final case, whose real interpreter grant set lacks EnvRead.
            let mut context = GuardplaneExtensionContext::new(
                "default-env-guard",
                BTreeSet::from(["env_read".to_string()]),
                BTreeMap::new(),
            );
            context.required_capabilities.insert("env_read".to_string());
            if witness_denied {
                context.denied_capabilities.insert("env_read".to_string());
            }
            let adapter = Arc::new(GuardplaneAdapter::host_effects_from_runtime_config(
                context,
                LossMatrix::balanced(),
                &RuntimeConfig::default(),
                SecurityEpoch::from_raw(1),
            ));
            assert!(!adapter.instruction_hooks_enabled());
            let result = router.execute_with_hook(
                &module,
                "default-env-guard",
                Some(lane),
                Some(adapter.clone()),
            );
            let records = adapter.decision_records();
            assert_eq!(records.len(), 1);
            assert_eq!(
                records[0].operation,
                GuardplaneOperation::Hostcall {
                    capability: "env:read".to_string(),
                    allowed: authorized,
                }
            );
            if !authorized {
                assert!(matches!(
                    result,
                    Err(InterpreterError::CapabilityDenied { .. })
                ));
                assert!(
                    transcript.entries().is_empty(),
                    "no unauthorized provider call"
                );
            } else if witness_denied {
                let result = result.expect("containment stays a structured execution result");
                assert_ne!(records[0].action, HookAction::Allow);
                assert_eq!(
                    result.result.requested_hook_action,
                    Some(records[0].action.clone())
                );
                assert!(
                    transcript.entries().is_empty(),
                    "contain before the snapshot read"
                );
            } else {
                let result = result.expect("authorized snapshot read");
                assert_eq!(records[0].action, HookAction::Allow);
                assert_eq!(result.result.value, Value::str("secret-value"));
                assert_eq!(result.result.value_label, Label::Secret);
                assert_eq!(transcript.entries().len(), 1);
            }
        }
    }
}

#[test]
fn explicit_instruction_policy_retains_its_scope_and_containment() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute(&package(
                "const object = { value: 1 }; object.value; console.log('unreachable');",
                &[
                    ("guardplane.enable_instruction_hooks", "true"),
                    ("capability_witness.trust_level", "suspicious"),
                    ("capability_witness.confidence_millionths", "200000"),
                    ("capability_witness.denied_capabilities", "object.property"),
                ],
            ))
            .expect("full instruction containment remains a structured result");
        assert!(result.console_output.is_empty());
        assert!(
            result.evidence_entries[0]
                .metadata
                .contains_key("hook_requested_action")
        );
        assert_eq!(
            result.evidence_entries[0]
                .metadata
                .get("guardplane_hook_scope")
                .map(String::as_str),
            Some("instructions_and_host_effects")
        );
    }
}

#[test]
fn full_instruction_monitoring_keeps_the_evidence_of_a_loop_short_bd_vn1bd() {
    // The guard scores the last write. It must still stop the program and be
    // on record after thousands of routine operations.
    let source = "const o = { a: 1 }; const add = (x, y) => x + y; let n = 0; \
         for (let i = 0; i < 2000; i++) { n = add(n, o.a); } \
         const list = []; for (let i = 0; i < 500; i++) { list.push({ i }); } \
         console.log(n, list.length); o.__proto__.admin = 1; console.log('not reached');";
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute(&package(
                source,
                &[("guardplane.enable_instruction_hooks", "true")],
            ))
            .expect("the guard stops the program with a structured result");
        assert_eq!(result.console_output.len(), 1, "{lane:?}");
        assert_eq!(result.console_output[0].message, "2000 500");
        let of_kind = |label: &str| {
            result
                .evidence_entries
                .iter()
                .filter(|entry| {
                    entry
                        .metadata
                        .get("guardplane_operation")
                        .is_some_and(|operation| operation == label)
                })
                .count()
        };
        let main = &result.evidence_entries[0].metadata;
        let unrecorded = |kind: &str| {
            main[&format!("guardplane_unrecorded_{kind}")]
                .parse::<usize>()
                .expect("a count")
        };
        // 64 of each kind, and the one write to `Object.prototype`.
        assert_eq!(of_kind("prototype_write"), 1, "{lane:?}");
        for (label, kind, at_least, recorded) in [
            ("property_access", "property_accesses", 2_000, 64),
            ("call", "calls", 2_000, 64),
            ("allocation", "allocations", 500, 64),
        ] {
            assert_eq!(of_kind(label), recorded, "{lane:?} {label}");
            assert!(
                unrecorded(kind) + recorded >= at_least,
                "{lane:?} {label}: {}",
                unrecorded(kind)
            );
        }
        assert_eq!(
            main["guardplane_hook_decisions"],
            result.guardplane_signal_latencies.len().to_string()
        );
        let last = result.guardplane_signal_latencies.last().unwrap();
        assert_eq!(
            last.operation,
            GuardplaneOperation::PrototypeWrite {
                prototype: "Object".to_string(),
                key: "admin".to_string(),
            }
        );
        assert_ne!(last.action, HookAction::Allow);
    }
}

fn sandbox_runtime_config() -> RuntimeConfig {
    // The real neutral-hostcall threshold policy selects Sandbox at this
    // anomalous prior. No action override or fabricated risk observation.
    let mut runtime = RuntimeConfig::default();
    runtime.guardplane.priors.benign_millionths = 399_800;
    runtime.guardplane.priors.anomalous_millionths = 600_000;
    runtime.guardplane.priors.malicious_millionths = 100;
    runtime.guardplane.priors.unknown_millionths = 100;
    runtime.validate().expect("valid sandbox prior");
    runtime
}

fn computation_sandbox_policy() -> SandboxPolicy {
    SandboxPolicy {
        allowed_capabilities: vec!["console".into(), "heap-allocate".into(), "builtin".into()],
        max_memory_bytes: 32 * 1024 * 1024,
        ..SandboxPolicy::default()
    }
}

fn assert_signed_sandbox_policy(
    orchestrator: &ExecutionOrchestrator,
    result: &OrchestratorResult,
    policy: &SandboxPolicy,
) {
    assert!(result.containment_action.severity() >= ContainmentAction::Sandbox.severity());
    let receipt = result
        .containment_receipt
        .as_ref()
        .expect("containment receipt");
    assert_eq!(receipt.action, result.containment_action);
    assert!(receipt.success && receipt.verify_integrity());
    let hash = policy.content_hash().to_string();
    if receipt.action == ContainmentAction::Sandbox {
        assert_eq!(receipt.new_state, ContainmentState::Sandboxed);
        assert_eq!(receipt.metadata.get("sandbox_policy_hash"), Some(&hash));
    }
    let primary = &result.evidence_entries[0];
    assert_eq!(primary.metadata.get("sandbox_policy_hash"), Some(&hash));
    let hook_action = primary
        .metadata
        .get("hook_requested_action")
        .expect("live action");
    let requested = match hook_action.split(':').next().unwrap() {
        "sandbox" => ContainmentAction::Sandbox,
        "suspend" => ContainmentAction::Suspend,
        "terminate" => ContainmentAction::Terminate,
        "quarantine" => ContainmentAction::Quarantine,
        other => panic!("applied sandbox was lost: {other}"),
    };
    assert!(result.containment_action.severity() >= requested.severity());
    assert!(result.evidence_entries.iter().any(|entry| {
        entry.metadata.get("guardplane_action").map(String::as_str) == Some("sandbox")
    }));
    let identity = orchestrator.evidence_verification_identity();
    result
        .evidence_chain_receipt
        .verify_exact_batch(
            &result.evidence_entries,
            &identity,
            orchestrator.evidence_ledger_id(),
            &result.trace_id,
            0,
            None,
        )
        .expect("the applied sandbox policy is authenticated in the exact run batch");
}

#[test]
fn live_sandbox_continues_computation_with_the_signed_policy_in_both_lanes() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let policy = computation_sandbox_policy();
        let mut orchestrator = ExecutionOrchestrator::new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                sandbox_policy: policy.clone(),
                ..OrchestratorConfig::default()
            },
            sandbox_runtime_config(),
        );
        let result = orchestrator.execute(&package(
            "console.log('admitted'); let total = 0; for (let i = 0; i < 5; i++) { total += i; } const values = [total, 32]; console.log(values[0] + values[1]); 42;",
            &[],
        )).expect("sandbox permits bounded computation after the triggering effect");
        assert_eq!(result.containment_action, ContainmentAction::Sandbox);
        assert_eq!(result.execution_value, "42", "{lane:?}");
        assert_eq!(
            result
                .console_output
                .iter()
                .map(|record| record.message.as_str())
                .collect::<Vec<_>>(),
            ["admitted", "42"],
            "{lane:?}"
        );
        assert_signed_sandbox_policy(&orchestrator, &result, &policy);
    }
}

#[test]
fn live_sandbox_rechecks_the_effect_that_triggered_it_in_both_lanes() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let policy = SandboxPolicy {
            allowed_capabilities: vec!["heap_allocate".into(), "builtin".into()],
            ..computation_sandbox_policy()
        };
        let mut orchestrator = ExecutionOrchestrator::new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                sandbox_policy: policy.clone(),
                ..OrchestratorConfig::default()
            },
            sandbox_runtime_config(),
        );
        let result = orchestrator
            .execute(&package("console.log('forbidden'); 42;", &[]))
            .expect("sandbox refusal remains a structured containment outcome");
        // The live hook requests Sandbox and immediately rechecks + denies the
        // sole hostcall (`1/1` = 100% denial rate), so post-execution Bayesian
        // scoring escalates the final containment transition to Suspend while
        // `assert_signed_sandbox_policy` verifies the live `"sandbox"` hook
        // decision and authenticated `sandbox_policy_hash`.
        assert_eq!(result.containment_action, ContainmentAction::Suspend);
        assert!(result.console_output.is_empty(), "{lane:?}");
        assert!(result.host_effect_transcript.is_empty());
        assert!(result.host_effect_journal.is_empty());
        assert_signed_sandbox_policy(&orchestrator, &result, &policy);
    }
}

#[test]
fn live_sandbox_preserves_completed_effects_but_refuses_later_authority() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let policy = computation_sandbox_policy();
        let mut orchestrator = ExecutionOrchestrator::new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                sandbox_policy: policy.clone(),
                ..OrchestratorConfig::default()
            },
            sandbox_runtime_config(),
        );
        let transcript = Arc::new(InMemoryHostIoTranscript::recording());
        let provider =
            EnvironmentSnapshotHostIo::new(BTreeMap::from([("KEY".into(), "secret".into())]))
                .expect("explicit host snapshot");
        orchestrator.set_host_io(Arc::new(provider), Some(transcript.clone()));
        let mut input = package(
            "console.log('admitted'); process.env.KEY; console.log('unreachable');",
            &[],
        );
        input.capabilities.push("env_read".into());
        let result = orchestrator.execute(&input).expect("later sandbox refusal");
        assert_eq!(result.console_output.len(), 1, "{lane:?}");
        assert_eq!(result.console_output[0].message, "admitted");
        assert!(
            transcript.entries().is_empty(),
            "no environment provider call after sandboxing"
        );
        assert!(result.host_effect_transcript.is_empty());
        assert!(result.host_effect_journal.is_empty());
        assert_signed_sandbox_policy(&orchestrator, &result, &policy);
    }
}

#[test]
fn failed_close_cannot_substitute_a_different_sandbox_policy_receipt() {
    let policy = computation_sandbox_policy();
    let mut orchestrator = ExecutionOrchestrator::new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(LaneChoice::QuickJs),
            sandbox_policy: policy.clone(),
            cell_close_budget_ms: 1,
            ..OrchestratorConfig::default()
        },
        sandbox_runtime_config(),
    );
    let error = orchestrator
        .execute(&package("console.log('admitted'); 42;", &[]))
        .expect_err("insufficient close budget retains the signed batch");
    let staged = error.uncommitted_evidence_chain().expect("staged evidence");
    let run_id = &staged.artifact.entries[0].trace_id;
    let verify = |artifact: &frankenengine_engine::execution_orchestrator::UncommittedEvidenceChainEvidence| {
        artifact.verify_with_context(
            &orchestrator.evidence_verification_identity(),
            orchestrator.evidence_chain_instance_id(),
            orchestrator.evidence_ledger_id(),
            run_id,
            0,
            None,
        )
    };
    verify(staged).expect("the actual applied policy remains verifiable");
    let original_receipt = staged
        .containment_receipt
        .as_ref()
        .expect("sandbox applied");
    assert_eq!(original_receipt.action, ContainmentAction::Sandbox);
    let primary = &staged.artifact.entries[0];
    let mut alternative_executor = ContainmentExecutor::new();
    alternative_executor.register(&original_receipt.target_extension_id);
    let alternative = alternative_executor
        .execute(
            ContainmentAction::Sandbox,
            &original_receipt.target_extension_id,
            &ContainmentContext {
                decision_id: primary.decision_id.clone(),
                epoch: primary.epoch_id,
                evidence_refs: vec![run_id.clone()],
                sandbox_policy: SandboxPolicy {
                    max_memory_bytes: policy.max_memory_bytes + 1,
                    ..policy
                },
                ..ContainmentContext::default()
            },
        )
        .expect("a self-consistent receipt for a different policy");
    assert!(alternative.verify_integrity());
    let mut spliced = staged.clone();
    spliced.containment_receipt = Some(alternative);
    assert!(
        verify(&spliced).is_err(),
        "a different enforced policy cannot replace the signed policy"
    );
}

fn quarantine_orchestrator(lane: LaneChoice) -> ExecutionOrchestrator {
    // A configured high-risk prior exercises the real default host-effect
    // decision path, without test-only action overrides or instruction hooks.
    let mut runtime = RuntimeConfig::default();
    runtime.guardplane.priors.benign_millionths = 100;
    runtime.guardplane.priors.anomalous_millionths = 100;
    runtime.guardplane.priors.malicious_millionths = 999_700;
    runtime.guardplane.priors.unknown_millionths = 100;
    runtime.validate().expect("valid high-risk prior");
    ExecutionOrchestrator::new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        },
        runtime,
    )
}

fn storage_context() -> EventContext {
    EventContext::new(
        "quarantine-test",
        "quarantine-decision",
        "quarantine-policy",
    )
    .unwrap()
}

fn stored_quarantine(orchestrator: &mut ExecutionOrchestrator) -> StoreRecord {
    let mut records = orchestrator
        .storage_adapter_mut()
        .query(
            StoreKind::PolicyCache,
            &StoreQuery {
                key_prefix: Some("quarantine/v1/".to_string()),
                ..StoreQuery::default()
            },
            &storage_context(),
        )
        .expect("read quarantine authority");
    assert_eq!(records.len(), 1, "exactly one identity was quarantined");
    records.pop().unwrap()
}

fn contain_at_host_effect(orchestrator: &mut ExecutionOrchestrator) -> StoreRecord {
    let result = orchestrator
        .execute(&package("console.log('must-not-run');", &[]))
        .expect("quarantine completes only after committing its admission barrier");
    assert_eq!(result.containment_action, ContainmentAction::Quarantine);
    let receipt = result
        .containment_receipt
        .as_ref()
        .expect("quarantine receipt");
    assert_eq!(receipt.new_state, ContainmentState::Quarantined);
    assert!(receipt.success && receipt.verify_integrity());
    assert!(
        result.console_output.is_empty(),
        "contain before the host effect"
    );
    assert!(result.host_effect_transcript.is_empty());
    assert!(result.host_effect_journal.is_empty());
    let record = stored_quarantine(orchestrator);
    let payload: serde_json::Value = serde_json::from_slice(&record.value).unwrap();
    assert_eq!(payload["schema_version"], 1);
    assert_eq!(payload["trace_id"], result.trace_id);
    assert_eq!(payload["receipt"], serde_json::to_value(receipt).unwrap());
    record
}

fn assert_quarantined_before_execution(
    orchestrator: &mut ExecutionOrchestrator,
    input: &ExtensionPackage,
) {
    let attempts_before = orchestrator.execution_count();
    let error = orchestrator
        .execute(input)
        .expect_err("quarantine must survive admission");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Containment(ContainmentError::AlreadyContained {
                extension_id,
                current_state: ContainmentState::Quarantined,
            }) if extension_id == &input.extension_id
        ),
        "{error}"
    );
    assert_eq!(orchestrator.execution_count(), attempts_before);
    // The refusal is signed under its own trace (kbhh6.64).
    let record = orchestrator.ledger().entries().last().expect("a record");
    assert_eq!(record.metadata["outcome"], "refused_while_contained");
    assert_eq!(
        orchestrator.last_failed_trace_id(),
        Some(record.trace_id.as_str())
    );
    assert!(orchestrator.last_failed_console_output().is_empty());
    assert!(orchestrator.last_failed_host_effect_journal().is_empty());
}

fn storage_with_record(record: &StoreRecord) -> InMemoryStorageAdapter {
    let mut storage = InMemoryStorageAdapter::new();
    storage
        .put(
            record.store,
            record.key.clone(),
            record.value.clone(),
            record.metadata.clone(),
            &storage_context(),
        )
        .unwrap();
    storage
}

fn assert_failed_persistence_retains_local_quarantine_receipt(
    orchestrator: &ExecutionOrchestrator,
    error: &OrchestratorError,
) {
    let trace_id = orchestrator
        .last_failed_trace_id()
        .expect("failed run trace");
    let staged = error
        .uncommitted_evidence_chain()
        .expect("the signed run evidence must survive a later persistence failure");
    let receipt = staged
        .containment_receipt
        .as_ref()
        .expect("the completed local containment transition must retain its receipt");
    assert_eq!(receipt.action, ContainmentAction::Quarantine);
    assert_eq!(receipt.target_extension_id, "default-host-guard");
    assert_eq!(receipt.new_state, ContainmentState::Quarantined);
    assert!(receipt.success && receipt.verify_integrity());
    assert_eq!(receipt.evidence_refs, [trace_id.to_string()]);
    assert!(
        staged.saga_id.is_none(),
        "persistence failed before saga creation"
    );
    assert!(
        staged
            .quarantine_persistence_error
            .as_ref()
            .is_some_and(|error| !error.is_empty())
    );
    staged
        .verify_with_context(
            &orchestrator.evidence_verification_identity(),
            orchestrator.evidence_chain_instance_id(),
            orchestrator.evidence_ledger_id(),
            trace_id,
            0,
            None,
        )
        .expect("failure evidence and the local receipt retain their exact signed linkage");

    let mut missing_failure = staged.clone();
    missing_failure.quarantine_persistence_error = None;
    let mut blank_failure = staged.clone();
    blank_failure.quarantine_persistence_error = Some(" ".to_string());
    let mut missing_receipt = staged.clone();
    missing_receipt.containment_receipt = None;
    let mut invented_saga = staged.clone();
    invented_saga.saga_id = Some(format!("{trace_id}:saga"));
    for malformed in [
        missing_failure,
        blank_failure,
        missing_receipt,
        invented_saga,
    ] {
        assert!(
            malformed
                .verify_with_context(
                    &orchestrator.evidence_verification_identity(),
                    orchestrator.evidence_chain_instance_id(),
                    orchestrator.evidence_ledger_id(),
                    trace_id,
                    0,
                    None,
                )
                .is_err(),
            "a partial lifecycle must not be accepted as successful durability or saga creation"
        );
    }
}

#[test]
fn quarantine_admission_survives_a_new_orchestrator_and_unrelated_allowed_execution() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut original = quarantine_orchestrator(lane);
        let record = contain_at_host_effect(&mut original);
        assert_quarantined_before_execution(&mut original, &package("42;", &[]));

        // Reconstruct the adapter from its committed record. The on-disk
        // reopen test below exercises the durable backend under its feature.
        let mut restarted = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            policy_id: "a-later-policy".to_string(),
            ..OrchestratorConfig::default()
        });
        restarted.set_storage_adapter(storage_with_record(&record));
        let changed_source = package("console.log('resurrected');", &[]);
        assert_quarantined_before_execution(&mut restarted, &changed_source);
        // Admission precedes source ingestion, not just external dispatch.
        assert_quarantined_before_execution(&mut restarted, &package("const = ;", &[]));

        let mut unrelated = changed_source.clone();
        unrelated.extension_id = "another-extension".to_string();
        let result = restarted
            .execute(&unrelated)
            .expect("unrelated identity remains usable");
        assert_eq!(result.console_output[0].message, "resurrected");
        assert_eq!(stored_quarantine(&mut restarted), record);
        assert_quarantined_before_execution(&mut restarted, &changed_source);
    }
}

#[cfg(feature = "sibling-persistence")]
#[test]
fn quarantine_survives_state_db_reopen_and_is_seen_by_an_already_open_orchestrator() {
    for (idx, lane) in [LaneChoice::QuickJs, LaneChoice::V8]
        .into_iter()
        .enumerate()
    {
        let directory = guardplane_artifact_dir(&format!("state_db_reopen_{idx}"));
        let path = directory.join("containment.db");
        let record;
        {
            let mut original = quarantine_orchestrator(lane);
            original
                .open_state_db(&path)
                .expect("open durable authority");
            let mut already_open = ExecutionOrchestrator::new_lab(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            already_open
                .open_state_db(&path)
                .expect("open second reader");
            // Establish a successful admission before the other instance
            // commits quarantine, so a cached 'not contained' would fail.
            already_open.execute(&package("1 + 1;", &[])).unwrap();
            record = contain_at_host_effect(&mut original);
            assert_quarantined_before_execution(
                &mut already_open,
                &package("console.log('must-stay-blocked');", &[]),
            );
        }
        let mut reopened = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            policy_id: "policy-after-restart".to_string(),
            ..OrchestratorConfig::default()
        });
        reopened
            .open_state_db(&path)
            .expect("reopen durable authority");
        assert_quarantined_before_execution(
            &mut reopened,
            &package("console.log('must-stay-blocked');", &[]),
        );
        assert_eq!(stored_quarantine(&mut reopened), record);
    }
}

/// The shipped command, as a new process, honours a quarantine that another
/// process stored. A database it cannot read is refused and left unchanged.
#[cfg(feature = "sibling-persistence")]
#[test]
fn a_stored_quarantine_is_refused_by_a_later_frankenctl_process() {
    let directory = guardplane_artifact_dir("state_db_cli");
    let state_db = directory.join("containment.db");
    let program = directory.join("program.js");
    std::fs::write(&program, "console.log('ran');").expect("write program");
    let run = |extension_id: &str, state_db: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .arg("run")
            .arg("--input")
            .arg(&program)
            .args(["--extension-id", extension_id, "--state-db"])
            .arg(state_db)
            .output()
            .expect("run frankenctl")
    };

    // Before the quarantine the same command runs, so the refusal below is
    // caused by the stored record and by nothing else.
    let before = run("default-host-guard", &state_db);
    assert_eq!(before.status.code(), Some(0), "{before:?}");
    {
        let mut original = quarantine_orchestrator(LaneChoice::QuickJs);
        original.open_state_db(&state_db).expect("open state db");
        contain_at_host_effect(&mut original);
    }

    for restart in 0..2 {
        let refused = run("default-host-guard", &state_db);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "restart {restart}: {refused:?}"
        );
        assert!(
            stderr.contains("default-host-guard") && stderr.contains("quarantined"),
            "restart {restart}: {stderr}"
        );
        assert!(!String::from_utf8_lossy(&refused.stdout).contains("\"ran\""));
    }
    let unrelated = run("another-extension", &state_db);
    assert_eq!(unrelated.status.code(), Some(0), "{unrelated:?}");

    let damaged = directory.join("damaged.db");
    std::fs::write(&damaged, b"not a database").expect("write damaged database");
    let refused = run("another-extension", &damaged);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("damaged.db"),
        "{refused:?}"
    );
    assert_eq!(
        std::fs::read(&damaged).expect("damaged database remains"),
        b"not a database"
    );
}

/// kbhh6.58: no flag names the database, and the caller picks another name.
#[cfg(feature = "sibling-persistence")]
#[test]
fn a_quarantined_program_stays_refused_under_another_name_with_default_settings() {
    let directory = guardplane_artifact_dir("quarantine_by_content");
    let state = directory.join("state");
    let program = directory.join("program.js");
    std::fs::write(&program, "console.log('ran');").expect("write program");
    let changed = directory.join("changed.js");
    std::fs::write(&changed, "console.log('ran', 2);").expect("write changed program");
    let frankenctl = |command: &str, input: &std::path::Path, name: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .arg(command)
            .arg("--input")
            .arg(input)
            .args(["--extension-id", name])
            .env_remove("FRANKENENGINE_STATE_DB")
            .env("XDG_STATE_HOME", &state)
            .output()
            .expect("run frankenctl")
    };

    let before = frankenctl("run", &program, "second-name");
    assert_eq!(before.status.code(), Some(0), "{before:?}");
    assert!(!state.exists(), "an ordinary run stores nothing");
    let quarantine = frankenctl("quarantine", &program, "first-name");
    assert_eq!(quarantine.status.code(), Some(0), "{quarantine:?}");

    for (input, name) in [
        (&program, "first-name"),
        (&program, "second-name"),
        (&changed, "first-name"),
    ] {
        let refused = frankenctl("run", input, name);
        assert_eq!(refused.status.code(), Some(2), "{name}: {refused:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("quarantined"),
            "{name}: {refused:?}"
        );
        let report: serde_json::Value =
            serde_json::from_slice(&refused.stdout).expect("failure report");
        assert_eq!(report["outcome"], "refused_while_contained");
    }
    let other = frankenctl("run", &changed, "second-name");
    assert_eq!(other.status.code(), Some(0), "{other:?}");
}

#[test]
fn corrupt_or_incompatible_quarantine_records_fail_closed_before_source_ingestion() {
    let mut original = quarantine_orchestrator(LaneChoice::QuickJs);
    let record = contain_at_host_effect(&mut original);
    let payload: serde_json::Value = serde_json::from_slice(&record.value).unwrap();
    let mut invalid_records = vec![b"not JSON".to_vec()];
    for field in ["schema_version", "trace_id", "policy_id", "receipt"] {
        let mut invalid = payload.clone();
        invalid.as_object_mut().unwrap().remove(field);
        invalid_records.push(serde_json::to_vec(&invalid).unwrap());
    }
    let mut future_version = payload.clone();
    future_version["schema_version"] = 2.into();
    invalid_records.push(serde_json::to_vec(&future_version).unwrap());
    let mut forged_identity = payload.clone();
    forged_identity["receipt"]["target_extension_id"] = "somebody-else".into();
    invalid_records.push(serde_json::to_vec(&forged_identity).unwrap());
    let mut altered_receipt = payload.clone();
    altered_receipt["receipt"]["timestamp_ns"] = 999.into();
    invalid_records.push(serde_json::to_vec(&altered_receipt).unwrap());
    let mut missing_linkage = payload;
    missing_linkage["trace_id"] = "unrelated-trace".into();
    invalid_records.push(serde_json::to_vec(&missing_linkage).unwrap());

    for value in invalid_records {
        let mut invalid = record.clone();
        invalid.value = value;
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        orchestrator.set_storage_adapter(storage_with_record(&invalid));
        let error = orchestrator
            .execute(&package("const = ;", &[]))
            .unwrap_err();
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Containment(ContainmentError::Internal { detail })
                    if detail.starts_with("invalid durable quarantine record:")
            ),
            "{error}"
        );
        assert_eq!(orchestrator.execution_count(), 0);
        assert!(orchestrator.last_failed_trace_id().is_none());
        assert!(orchestrator.last_failed_console_output().is_empty());
        assert_eq!(stored_quarantine(&mut orchestrator), invalid);
    }
}

#[test]
fn a_rejected_quarantine_commit_returns_failure_and_keeps_the_local_identity_blocked() {
    let mut orchestrator = quarantine_orchestrator(LaneChoice::QuickJs);
    orchestrator.set_storage_adapter(InMemoryStorageAdapter::new().with_fail_writes(true));
    let error = orchestrator
        .execute(&package("console.log('must-not-run');", &[]))
        .expect_err("a rejected durable commit cannot report successful quarantine");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Containment(ContainmentError::Internal { detail })
                if detail.starts_with("durable quarantine commit failed:")
        ),
        "{error}"
    );
    assert_failed_persistence_retains_local_quarantine_receipt(&orchestrator, &error);
    assert!(orchestrator.last_failed_console_output().is_empty());
    assert!(orchestrator.last_failed_host_effect_journal().is_empty());
    // Recovering the backend cannot resurrect the locally contained identity.
    orchestrator.set_storage_adapter(InMemoryStorageAdapter::new());
    assert_quarantined_before_execution(&mut orchestrator, &package("42;", &[]));
}

/// Faults only the storage boundary; execution, guardplane decisions, receipt
/// generation, and containment still use the production pipeline.
#[derive(Default)]
struct QuarantineStorageFaults {
    inner: InMemoryStorageAdapter,
    reject_reads: bool,
    // Publish another writer's barrier between admission and our atomic insert.
    concurrent_quarantine: Option<StoreRecord>,
}

impl StorageAdapter for QuarantineStorageFaults {
    fn backend_name(&self) -> &'static str {
        self.inner.backend_name()
    }

    fn current_schema_version(&self) -> u32 {
        self.inner.current_schema_version()
    }

    fn ensure_schema_version(&self, expected: u32) -> Result<(), StorageError> {
        self.inner.ensure_schema_version(expected)
    }

    fn migrate_to(&mut self, target: u32) -> Result<MigrationReceipt, StorageError> {
        self.inner.migrate_to(target)
    }

    fn put(
        &mut self,
        store: StoreKind,
        key: String,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<StoreRecord, StorageError> {
        self.inner.put(store, key, value, metadata, context)
    }

    fn compare_and_swap(
        &mut self,
        store: StoreKind,
        key: String,
        expected_revision: Option<u64>,
        value: Vec<u8>,
        metadata: BTreeMap<String, String>,
        context: &EventContext,
    ) -> Result<CompareAndSwapOutcome, StorageError> {
        if store == StoreKind::PolicyCache && key.starts_with("quarantine/v1/") {
            assert_eq!(
                expected_revision, None,
                "quarantine must never replace an authority row"
            );
            if let Some(existing) = self.concurrent_quarantine.take() {
                assert_eq!(existing.store, store);
                assert_eq!(existing.key, key);
                self.inner.put(
                    store,
                    existing.key,
                    existing.value,
                    existing.metadata,
                    context,
                )?;
            }
        }
        self.inner
            .compare_and_swap(store, key, expected_revision, value, metadata, context)
    }

    fn get(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<Option<StoreRecord>, StorageError> {
        if self.reject_reads && store == StoreKind::PolicyCache {
            return Err(StorageError::BackendUnavailable {
                backend: "quarantine-test".to_string(),
                detail: "admission authority is temporarily unreadable".to_string(),
            });
        }
        self.inner.get(store, key, context)
    }

    fn query(
        &mut self,
        store: StoreKind,
        query: &StoreQuery,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        self.inner.query(store, query, context)
    }

    fn delete(
        &mut self,
        store: StoreKind,
        key: &str,
        context: &EventContext,
    ) -> Result<bool, StorageError> {
        self.inner.delete(store, key, context)
    }

    fn put_batch(
        &mut self,
        store: StoreKind,
        entries: Vec<BatchPutEntry>,
        context: &EventContext,
    ) -> Result<Vec<StoreRecord>, StorageError> {
        self.inner.put_batch(store, entries, context)
    }

    fn events(&self) -> &[StorageEvent] {
        self.inner.events()
    }
}

#[test]
fn unreadable_quarantine_authority_blocks_admission_before_source_ingestion() {
    let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
    orchestrator.set_storage_adapter(QuarantineStorageFaults {
        reject_reads: true,
        ..QuarantineStorageFaults::default()
    });
    let error = orchestrator
        .execute(&package("const = ;", &[]))
        .unwrap_err();
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Containment(ContainmentError::Internal { detail })
                if detail.starts_with("durable quarantine read failed:")
        ),
        "{error}"
    );
    assert_eq!(orchestrator.execution_count(), 0);
    assert!(orchestrator.last_failed_trace_id().is_none());
    assert!(orchestrator.last_failed_console_output().is_empty());
    assert!(orchestrator.last_failed_host_effect_journal().is_empty());
}

#[test]
fn racing_quarantine_commit_preserves_the_first_barrier_and_rejects_corruption() {
    let mut original = quarantine_orchestrator(LaneChoice::QuickJs);
    let record = contain_at_host_effect(&mut original);
    for corrupt in [false, true] {
        let mut competing_record = record.clone();
        if corrupt {
            competing_record.value = b"corrupt authority".to_vec();
        }
        let mut orchestrator = quarantine_orchestrator(LaneChoice::V8);
        orchestrator.set_storage_adapter(QuarantineStorageFaults {
            concurrent_quarantine: Some(competing_record.clone()),
            ..QuarantineStorageFaults::default()
        });
        let outcome = orchestrator.execute(&package("console.log('later-attempt');", &[]));
        if corrupt {
            let error = outcome.expect_err("a racing corrupt barrier must not be replaced");
            assert!(
                matches!(
                    error.primary_error(),
                    OrchestratorError::Containment(ContainmentError::Internal { detail })
                        if detail.starts_with("invalid durable quarantine record:")
                ),
                "{error}"
            );
            assert_failed_persistence_retains_local_quarantine_receipt(&orchestrator, &error);
        } else {
            let result = outcome.expect("an existing valid quarantine is already durable");
            assert_eq!(result.containment_action, ContainmentAction::Quarantine);
            assert!(result.console_output.is_empty());
        }
        assert_eq!(stored_quarantine(&mut orchestrator), competing_record);
        assert!(orchestrator.last_failed_console_output().is_empty());
        assert_quarantined_before_execution(&mut orchestrator, &package("42;", &[]));
    }
}

fn guardplane_artifact_dir(tag: &str) -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock")
        .as_nanos();
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(std::path::Path::parent)
        .expect("workspace root")
        .join("target")
        .join("guardplane_bd_9vouw_7")
        .join(format!("{tag}_{}_{nonce}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create guardplane test artifact dir");
    dir
}

#[test]
fn guardplane_signal_to_action_latency_report_exports_per_decision_telemetry() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = quarantine_orchestrator(lane);
        let result = orchestrator
            .execute(&package(
                "console.log('blocked-first'); console.log('blocked-second');",
                &[],
            ))
            .expect("quarantine containment completes with structured telemetry");
        assert_eq!(result.containment_action, ContainmentAction::Quarantine);
        assert!(result.console_output.is_empty());
        assert_eq!(
            result.guardplane_signal_latencies.len(),
            1,
            "in-flight containment must stop before the second hostcall"
        );
        let report = result.export_guardplane_latency_report("default-policy");
        assert_eq!(
            report.schema_version,
            "franken-engine.guardplane-latency-report.v1"
        );
        assert_eq!(report.decision_count, 1);
        assert_eq!(report.containment_action, "quarantine");
        assert!(report.containment_instruction_index.is_some());
        assert_eq!(
            report.containment_signal_to_action_latency_ns,
            Some(report.decisions[0].signal_to_action_latency_ns)
        );
        assert_eq!(
            report.max_signal_to_action_latency_ns,
            report.decisions[0].signal_to_action_latency_ns
        );
    }
}

#[test]
fn benign_corpus_reports_zero_false_positives_in_structured_log() {
    let benign_probes: Vec<String> = (0..25)
        .flat_map(|i| {
            [
                format!(
                    "const arr = [1, 2, 3, {i}]; const sum = arr.reduce((a, b) => a + b, 0); console.log('sum', sum);"
                ),
                format!(
                    "function fib(n) {{ return n <= 1 ? n : fib(n - 1) + fib(n - 2); }} const obj = {{ k: fib({}) }}; console.log(JSON.stringify(obj));",
                    (i % 7) + 2
                ),
            ]
        })
        .collect();
    assert_eq!(benign_probes.len(), 50);

    let mut false_positive_count = 0usize;
    let mut records = Vec::with_capacity(benign_probes.len());
    for (idx, source) in benign_probes.iter().enumerate() {
        let lane = if idx % 2 == 0 {
            LaneChoice::QuickJs
        } else {
            LaneChoice::V8
        };
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let mut pkg = package(source, &[]);
        pkg.extension_id = format!("benign-probe-{idx:02}");
        let result = orchestrator
            .execute(&pkg)
            .expect("benign probe must execute without error");
        let is_false_positive = result.containment_action != ContainmentAction::Allow
            || result.console_output.len() != 1;
        if is_false_positive {
            false_positive_count += 1;
        }
        records.push(serde_json::json!({
            "probe_index": idx,
            "lane": lane.to_string(),
            "trace_id": result.trace_id,
            "containment_action": result.containment_action.to_string(),
            "guardplane_decisions": result.guardplane_signal_latencies.len(),
            "false_positive": is_false_positive,
        }));
    }

    let rate_millionths = (false_positive_count as u64 * 1_000_000) / (benign_probes.len() as u64);
    let log_dir = guardplane_artifact_dir("benign_corpus");
    let log_path = log_dir.join("benign_false_positive_report.json");
    let structured_log = serde_json::json!({
        "schema_version": "franken-engine.guardplane-benign-corpus-report.v1",
        "total_probes": benign_probes.len(),
        "false_positive_count": false_positive_count,
        "false_positive_rate_millionths": rate_millionths,
        "probes": records,
    });
    std::fs::write(
        &log_path,
        serde_json::to_vec_pretty(&structured_log).expect("serialize benign report"),
    )
    .expect("write structured benign false-positive report");
    assert_eq!(
        false_positive_count, 0,
        "benign corpus must incur zero false-positive containment actions"
    );
    assert_eq!(rate_millionths, 0);
}

/// Grants that the guard only counted have no entry of their own, so strict
/// replay has to compare the count.
#[test]
fn cli_strict_replay_compares_the_count_of_unrecorded_grants_bd_9vouw_536() {
    let dir = guardplane_artifact_dir("cli_replay_counts");
    let frankenctl = |arguments: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(arguments)
            .output()
            .expect("frankenctl starts")
    };
    let source = dir.join("prints.js");
    let report = dir.join("prints.run.json");
    std::fs::write(&source, "for (let i = 0; i < 100; i++) console.log(i);\n")
        .expect("write the program");
    let run = frankenctl(&[
        "run",
        "--input",
        source.to_str().unwrap(),
        "--extension-id",
        "counted-grants",
        "--goal",
        "script",
        "--out",
        report.to_str().unwrap(),
    ]);
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let mut document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("read the report"))
            .expect("the report is JSON");
    let count = document["evidence_chain_artifact"]["entries"][0]["metadata"]
        ["guardplane_unrecorded_hostcalls"]
        .take();
    assert_eq!(count, "36");
    for (claimed, reproduced) in [("36", true), ("35", false)] {
        document["evidence_chain_artifact"]["entries"][0]["metadata"]["guardplane_unrecorded_hostcalls"] =
            claimed.into();
        let trace = dir.join(format!("claims_{claimed}.run.json"));
        std::fs::write(&trace, serde_json::to_vec(&document).unwrap()).expect("write the claim");
        let replay = frankenctl(&[
            "replay",
            "run",
            "--trace",
            trace.to_str().unwrap(),
            "--mode",
            "strict",
        ]);
        let output = [replay.stdout, replay.stderr].concat();
        let output = String::from_utf8_lossy(&output);
        assert_eq!(replay.status.success(), reproduced, "{claimed}: {output}");
        assert_eq!(
            output.contains("re-execution counted"),
            !reproduced,
            "{claimed}: {output}"
        );
    }
}

#[test]
fn cli_strict_replay_reproduces_mid_execution_containment_and_latency_export() {
    let dir = guardplane_artifact_dir("cli_replay");
    let frankenctl = env!("CARGO_BIN_EXE_frankenctl");

    // 1. Verify `--emit-guardplane-latency` on `frankenctl run` exports FE-CLAIM-012 JSON
    // without perturbing deterministic replay.
    let run_js = dir.join("authorized_effect.js");
    let run_report = dir.join("authorized_effect.run.json");
    let latency_json = dir.join("authorized_effect.latency.json");
    let run_replay = dir.join("authorized_effect.replay.json");
    std::fs::write(&run_js, "console.log('hello-guardplane');\n").expect("write run_js");
    let run_out = std::process::Command::new(frankenctl)
        .args([
            "run",
            "--input",
            run_js.to_str().unwrap(),
            "--extension-id",
            "cli-latency-check",
            "--goal",
            "script",
            "--emit-guardplane-latency",
            latency_json.to_str().unwrap(),
            "--out",
            run_report.to_str().unwrap(),
        ])
        .output()
        .expect("frankenctl run");
    assert!(
        run_out.status.success(),
        "frankenctl run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let latency_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&latency_json).expect("read latency json"))
            .expect("parse latency json");
    assert_eq!(
        latency_doc["schema_version"],
        "franken-engine.guardplane-latency-report.v1"
    );
    assert_eq!(latency_doc["decision_count"], 1);
    assert!(
        latency_doc["decisions"][0]["instruction_index"]
            .as_u64()
            .is_some()
    );
    assert!(
        latency_doc["decisions"][0]["signal_to_action_latency_ns"]
            .as_u64()
            .is_some()
    );

    let replay_out = std::process::Command::new(frankenctl)
        .args([
            "replay",
            "run",
            "--trace",
            run_report.to_str().unwrap(),
            "--mode",
            "strict",
            "--out",
            run_replay.to_str().unwrap(),
        ])
        .output()
        .expect("frankenctl replay run");
    assert!(
        replay_out.status.success(),
        "strict replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );

    // 2. Verify mid-execution containment in `frankenctl agent-sandbox` stops BEFORE
    // trailing effects AND `frankenctl replay run --mode strict` reproduces the exact
    // containment decision and instruction index!
    let manifest_path = dir.join("sandbox_manifest.json");
    let malicious_js = dir.join("malicious_probe.js");
    let sandbox_report = dir.join("sandbox.run.json");
    let sandbox_replay = dir.join("sandbox.replay.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "untrusted-agent-bd-9vouw-7",
            "tool_grants": [
                {
                    "tool_name": "log",
                    "capability_tag": "console"
                }
            ],
            "denied_capability_tags": ["process_spawn", "network"]
        }))
        .unwrap(),
    )
    .expect("write manifest");
    std::fs::write(
        &malicious_js,
        "const probe = {};\n\
         for (let i = 0; i < 40; i++) { probe.__proto__.admin = i; }\n\
         console.log('must-be-contained-before-this-effect');\n",
    )
    .expect("write malicious_js");
    let sandbox_out = std::process::Command::new(frankenctl)
        .args([
            "agent-sandbox",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--input",
            malicious_js.to_str().unwrap(),
            "--out",
            sandbox_report.to_str().unwrap(),
        ])
        .output()
        .expect("frankenctl agent-sandbox");
    assert_eq!(
        sandbox_out.status.code(),
        Some(3),
        "agent-sandbox must exit with AGENT_SANDBOX_EXIT_CONTAINED (3) on in-flight containment: {}",
        String::from_utf8_lossy(&sandbox_out.stderr)
    );
    let sandbox_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sandbox_report).expect("read sandbox report"))
            .expect("parse sandbox report");
    assert_ne!(
        sandbox_doc["replay"]["containment_action"], "allow",
        "repeated suspicious probes must trigger mid-execution containment"
    );
    assert_eq!(
        sandbox_doc["replay"]["console_output"]
            .as_array()
            .expect("console array")
            .len(),
        0,
        "containment must take effect mid-execution BEFORE the trailing console effect"
    );

    let sandbox_replay_out = std::process::Command::new(frankenctl)
        .args([
            "replay",
            "run",
            "--trace",
            sandbox_report.to_str().unwrap(),
            "--mode",
            "strict",
            "--out",
            sandbox_replay.to_str().unwrap(),
        ])
        .output()
        .expect("frankenctl replay sandbox");
    assert!(
        sandbox_replay_out.status.success(),
        "strict replay of mid-execution containment failed: {}",
        String::from_utf8_lossy(&sandbox_replay_out.stderr)
    );
    let sandbox_replay_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&sandbox_replay).expect("read sandbox replay"))
            .expect("parse sandbox replay");
    assert_eq!(sandbox_replay_doc["complete"], true);
    assert_eq!(sandbox_replay_doc["decisions_match"], true);
}
