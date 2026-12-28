//! Integration tests for `ExecutionOrchestrator`.

#![allow(
    clippy::field_reassign_with_default,
    clippy::assertions_on_constants,
    clippy::useless_vec,
    clippy::clone_on_copy,
    clippy::unnecessary_get_then_check,
    clippy::len_zero,
    clippy::needless_borrows_for_generic_args,
    clippy::too_many_arguments,
    clippy::identity_op,
    clippy::manual_abs_diff
)]

use std::collections::BTreeMap;

use frankenengine_engine::evidence_ledger::{
    EvidenceChainArtifact, EvidenceEmitter, InMemoryLedger, RuntimeEvidenceAuthority,
};
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    EvidenceChainCommitState, ExecutionOrchestrator, ExtensionPackage, LossMatrixPreset,
    OrchestratorConfig, OrchestratorError, UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION,
    UncommittedEvidenceChainEvidence,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::SigningKey;

fn simple_package(id: &str, source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn high_capability_package() -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "high-cap-ext".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: (0..16).map(|i| format!("cap_{i}")).collect(),
        version: "2.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn package_with_metadata(id: &str, source: &str, meta: &[(&str, &str)]) -> ExtensionPackage {
    let metadata = meta
        .iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect::<BTreeMap<_, _>>();
    ExtensionPackage {
        extension_id: id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata,
    }
}

// -----------------------------------------------------------------------
// 1. End-to-end simple source
// -----------------------------------------------------------------------

#[test]
fn end_to_end_simple_source() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-42", "42");
    let result = orch.execute(&pkg).expect("execute should succeed");

    assert_eq!(result.extension_id, "ext-42");
    assert!(!result.trace_id.is_empty());
    assert!(!result.decision_id.is_empty());
    assert!(!result.source_label.is_empty());
    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
    assert_eq!(result.epoch, SecurityEpoch::from_raw(1));
    assert!(result.instructions_executed > 0);
}

#[test]
fn end_to_end_object_destructuring_uses_original_source_value() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package(
        "ext-obj-destructure",
        "const { a, b } = { a: 1, b: 2 }; a + b;",
    );
    let result = orch
        .execute(&pkg)
        .expect("object destructuring should execute");

    assert_eq!(result.execution_value, "3");
}

#[test]
fn end_to_end_array_destructuring_uses_original_source_value() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package(
        "ext-arr-destructure",
        "const [x, y, z] = [10, 20, 30]; x + y + z;",
    );
    let result = orch
        .execute(&pkg)
        .expect("array destructuring should execute");

    assert_eq!(result.execution_value, "60");
}

// -----------------------------------------------------------------------
// 2. High capability extension
// -----------------------------------------------------------------------

#[test]
fn high_capability_extension_produces_valid_decision() {
    let config = OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Conservative,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = high_capability_package();
    let result = orch.execute(&pkg).expect("execute should succeed");

    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
    assert_eq!(result.extension_id, "high-cap-ext");
}

// -----------------------------------------------------------------------
// 3. Evidence entries contain required fields
// -----------------------------------------------------------------------

#[test]
fn evidence_entries_contain_required_fields() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-evidence", "42");
    let result = orch.execute(&pkg).expect("execute");

    let entry = &result.evidence_entries[0];
    assert!(!entry.entry_id.is_empty());
    assert!(!entry.trace_id.is_empty());
    assert!(!entry.decision_id.is_empty());
    assert!(!entry.evidence_hash.is_empty());
    assert!(!entry.candidates.is_empty());
    assert!(!entry.chosen_action.action_name.is_empty());
    assert!(!entry.witnesses.is_empty());
    assert!(!entry.metadata.is_empty());
}

#[test]
fn bd_90u6o_normal_orchestrator_e2e_uses_runtime_owned_signer() {
    let historical_public_key = SigningKey::from_bytes([0x7B; 32])
        .expect("historical source-known key")
        .verification_key();
    let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "bd-90u6o-normal-runtime",
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("runtime authority");
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_authority(
        OrchestratorConfig::default(),
        authority,
    )
    .expect("normal orchestrator");
    let result = orchestrator
        .execute(&simple_package("bd-90u6o-normal", "42"))
        .expect("normal orchestrator execution");
    let trusted_identity = orchestrator.evidence_verification_identity();
    let ledger_id = orchestrator.evidence_ledger_id().to_string();

    assert!(!result.evidence_entries.is_empty());
    for entry in &result.evidence_entries {
        let envelope = entry.signed_envelope();
        assert_eq!(
            envelope.producer_id, "bd-90u6o-normal-runtime",
            "normal execution must use the orchestrator-owned identity"
        );
        assert_ne!(
            envelope.verification_key, historical_public_key,
            "the repository-known historical seed must not authenticate runtime evidence"
        );
        assert_eq!(envelope.signed_epoch, result.epoch);
        assert_eq!(envelope.key_provenance.activation_epoch, result.epoch);
        assert_eq!(envelope.key_provenance.rotation_sequence, 1);
        assert!(envelope.key_provenance.previous_key_id.is_none());
        assert_eq!(envelope.producer_id, trusted_identity.producer_id);
        assert_eq!(envelope.key_provenance, trusted_identity.key_provenance);
        assert_eq!(envelope.verification_key, trusted_identity.verification_key);
    }
    let chain_artifact = EvidenceChainArtifact::new(
        result.evidence_entries.to_vec(),
        result.evidence_chain_receipt.clone(),
    );
    chain_artifact
        .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
        .expect("normal runtime must seal its exact evidence batch");
    assert_eq!(result.evidence_chain_receipt.first_sequence(), 0);
    assert!(
        result
            .evidence_chain_receipt
            .previous_chain_hash()
            .is_none()
    );
    assert_eq!(
        orchestrator.ledger().evidence_chain_head(),
        Some(result.evidence_chain_receipt.head_chain_hash.as_str())
    );
}

#[test]
fn bd_90u6o_explicit_identity_preserves_entry_replay_but_not_chain_namespace() {
    let identity = RuntimeEvidenceAuthority::from_signing_key(
        "bd-90u6o-recorded-runtime",
        SigningKey::from_bytes([0x42; 32]).expect("non-zero test key"),
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("recorded test identity");
    let config = OrchestratorConfig::default();
    let mut first =
        ExecutionOrchestrator::try_new_with_runtime_authority(config.clone(), identity.clone())
            .expect("first orchestrator");
    let mut replay = ExecutionOrchestrator::try_new_with_runtime_authority(config, identity)
        .expect("replay orchestrator");
    let package = simple_package("bd-90u6o-replay", "42");

    let first_result = first.execute(&package).expect("first execution");
    let replay_result = replay.execute(&package).expect("replay execution");
    let recorded_public_identity = first.evidence_verification_identity();
    let serialized_identity =
        serde_json::to_vec(&recorded_public_identity).expect("serialize public replay identity");
    let restored_public_identity =
        serde_json::from_slice(&serialized_identity).expect("deserialize public replay identity");
    assert_eq!(recorded_public_identity, restored_public_identity);
    assert_eq!(
        first_result.evidence_entries, replay_result.evidence_entries,
        "the same explicitly supplied signing identity must reproduce byte-stable evidence"
    );
    assert_ne!(
        first.evidence_chain_instance_id(),
        replay.evidence_chain_instance_id(),
        "independent production instances must receive distinct chain namespaces"
    );
    assert_ne!(
        first.evidence_ledger_id(),
        replay.evidence_ledger_id(),
        "independent production instances must not fork one ledger id at genesis"
    );
    assert_ne!(
        first_result.evidence_chain_receipt, replay_result.evidence_chain_receipt,
        "the signed receipt must bind the unique chain namespace"
    );
}

#[test]
fn bd_8yhg4_reused_orchestrator_extends_one_contiguous_evidence_chain() {
    let authority = RuntimeEvidenceAuthority::from_signing_key(
        "bd-8yhg4-recorded-runtime",
        SigningKey::from_bytes([0x43; 32]).expect("non-zero test key"),
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("recorded test identity");
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_authority(
        OrchestratorConfig::default(),
        authority,
    )
    .expect("orchestrator");

    let first = orchestrator
        .execute(&simple_package("bd-8yhg4-first", "40 + 1"))
        .expect("first execution");
    let original = orchestrator.ledger().clone();
    assert!(!first.evidence_entries.is_empty());
    assert!(std::ptr::eq(original.entries(), &*first.evidence_entries));
    let first_bytes = serde_json::to_vec(original.entries()).expect("original evidence");
    let mut exported = first.evidence_entries.clone().into_vec();
    exported[0].decision_id.push_str("-edited");
    assert!(
        first
            .evidence_chain_receipt
            .verify_exact_batch(
                &exported,
                &first.evidence_verification_identity,
                orchestrator.evidence_ledger_id(),
                &first.trace_id,
                0,
                None,
            )
            .is_err()
    );
    assert_eq!(orchestrator.ledger().entries(), &*first.evidence_entries);
    let second = orchestrator
        .execute(&simple_package("bd-8yhg4-second", "40 + 2"))
        .expect("second execution");

    let (prefix, suffix) = orchestrator
        .ledger()
        .entries()
        .split_at(first.evidence_entries.len());
    assert_eq!(prefix, original.entries());
    assert_eq!(suffix, &*second.evidence_entries);
    assert_eq!(
        serde_json::to_vec(&first.evidence_entries).expect("retained evidence"),
        first_bytes
    );
    assert_eq!(
        original.evidence_chain_head(),
        Some(first.evidence_chain_receipt.head_chain_hash.as_str())
    );
    first
        .evidence_chain_receipt
        .verify_exact_batch(
            &first.evidence_entries,
            &first.evidence_verification_identity,
            orchestrator.evidence_ledger_id(),
            &first.trace_id,
            0,
            None,
        )
        .expect("first snapshot remains independently verifiable after a second run");

    assert_eq!(
        second.evidence_chain_receipt.first_sequence(),
        first.evidence_entries.len() as u64
    );
    assert_eq!(
        second.evidence_chain_receipt.previous_chain_hash(),
        Some(first.evidence_chain_receipt.head_chain_hash.as_str())
    );
    second
        .evidence_chain_receipt
        .verify_exact_batch(
            &second.evidence_entries,
            &second.evidence_verification_identity,
            orchestrator.evidence_ledger_id(),
            &second.trace_id,
            first.evidence_entries.len() as u64,
            Some(first.evidence_chain_receipt.head_chain_hash.as_str()),
        )
        .expect("second execution must extend the first exact batch");
    assert_eq!(
        orchestrator.ledger().evidence_chain_head(),
        Some(second.evidence_chain_receipt.head_chain_hash.as_str())
    );
}

#[test]
fn bd_8yhg4_production_instances_cannot_fork_one_genesis_namespace() {
    let authority = RuntimeEvidenceAuthority::from_signing_key(
        "bd-8yhg4-instance-runtime",
        SigningKey::from_bytes([0x45; 32]).expect("non-zero test key"),
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("recorded test identity");
    let first = ExecutionOrchestrator::try_new_with_runtime_authority(
        OrchestratorConfig::default(),
        authority.clone(),
    )
    .expect("first orchestrator");
    let second = ExecutionOrchestrator::try_new_with_runtime_authority(
        OrchestratorConfig::default(),
        authority,
    )
    .expect("second orchestrator");

    assert_ne!(
        first.evidence_chain_instance_id(),
        second.evidence_chain_instance_id()
    );
    assert_ne!(first.evidence_ledger_id(), second.evidence_ledger_id());
}

#[test]
fn bd_8yhg4_cell_close_failure_does_not_commit_the_staged_receipt() {
    let authority = RuntimeEvidenceAuthority::from_signing_key(
        "bd-8yhg4-close-runtime",
        SigningKey::from_bytes([0x46; 32]).expect("non-zero test key"),
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("recorded test identity");
    let trusted_identity = authority.verification_identity();
    let config = OrchestratorConfig {
        cell_close_budget_ms: 1,
        ..OrchestratorConfig::default()
    };
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_authority(config, authority)
        .expect("orchestrator");

    let error = orchestrator
        .execute(&simple_package("bd-8yhg4-close", "42"))
        .expect_err("cell close must exhaust the one-millisecond budget");
    assert!(error.post_cell_failure().is_some());
    let staged = error
        .uncommitted_evidence_chain()
        .expect("close failure must return the exact signed uncommitted batch");
    assert_eq!(
        staged.schema_version,
        UNCOMMITTED_EVIDENCE_CHAIN_EVIDENCE_SCHEMA_VERSION
    );
    assert_eq!(staged.commit_state, EvidenceChainCommitState::Uncommitted);
    assert_eq!(
        staged.chain_instance_id,
        orchestrator.evidence_chain_instance_id()
    );
    staged
        .artifact
        .verify_genesis(
            &trusted_identity,
            orchestrator.evidence_ledger_id(),
            &staged.artifact.receipt.run_id,
        )
        .expect("staged failure artifact must retain its valid signature and chain position");
    let encoded = serde_json::to_vec(staged).expect("uncommitted evidence must serialize");
    let decoded: UncommittedEvidenceChainEvidence =
        serde_json::from_slice(&encoded).expect("uncommitted evidence must round-trip");
    decoded
        .verify_with_context(
            &trusted_identity,
            orchestrator.evidence_chain_instance_id(),
            orchestrator.evidence_ledger_id(),
            &decoded.artifact.receipt.run_id,
            0,
            None,
        )
        .expect("round-tripped uncommitted evidence must validate");
    let mut wrong_schema = decoded;
    wrong_schema.schema_version = "franken-engine.uncommitted-evidence-chain-evidence.v999".into();
    assert!(
        wrong_schema
            .verify_with_context(
                &trusted_identity,
                orchestrator.evidence_chain_instance_id(),
                orchestrator.evidence_ledger_id(),
                &wrong_schema.artifact.receipt.run_id,
                0,
                None,
            )
            .is_err(),
        "unknown uncommitted-evidence schemas must fail closed"
    );
    assert!(orchestrator.ledger().is_empty());
    assert_eq!(orchestrator.ledger().evidence_chain_next_sequence(), 0);
    assert!(orchestrator.ledger().evidence_chain_head().is_none());
}

#[test]
fn bd_8yhg4_external_artifact_and_bound_ledger_reject_all_chain_mutations() {
    let authority = RuntimeEvidenceAuthority::from_signing_key(
        "bd-8yhg4-adversarial-runtime",
        SigningKey::from_bytes([0x44; 32]).expect("non-zero test key"),
        SecurityEpoch::from_raw(1),
        1,
        None,
    )
    .expect("recorded test identity");
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_authority(
        OrchestratorConfig::default(),
        authority,
    )
    .expect("orchestrator");
    let result = orchestrator
        .execute(&package_with_metadata(
            "bd-8yhg4-adversarial",
            "const obj = { value: 42 }; obj.value;",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "trusted"),
                ("capability_witness.confidence_millionths", "990000"),
                (
                    "capability_witness.required_capabilities",
                    "object.property,alloc.object",
                ),
            ],
        ))
        .expect("execution");
    assert!(
        result.evidence_entries.len() > 1,
        "reorder fixture must emit a multi-entry guardplane batch"
    );
    let trusted_identity = result.evidence_verification_identity.clone();
    let ledger_id = orchestrator.evidence_ledger_id().to_string();
    let artifact = EvidenceChainArtifact::new(
        result.evidence_entries.to_vec(),
        result.evidence_chain_receipt.clone(),
    );
    artifact
        .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
        .expect("untampered exact artifact");

    let mut missing = artifact.clone();
    missing.entries.pop();
    assert!(
        missing
            .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
            .is_err()
    );

    let mut duplicate = artifact.clone();
    duplicate.entries.push(duplicate.entries[0].clone());
    assert!(
        duplicate
            .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
            .is_err()
    );

    let mut reordered = artifact.clone();
    reordered.entries.reverse();
    reordered.receipt.links.reverse();
    assert!(
        reordered
            .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
            .is_err()
    );

    let mut tampered = artifact.clone();
    tampered.receipt.links[0].sequence = 99;
    assert!(
        tampered
            .verify_genesis(&trusted_identity, &ledger_id, &result.trace_id)
            .is_err()
    );
    assert!(
        artifact
            .verify_genesis(&trusted_identity, "foreign-ledger", &result.trace_id)
            .is_err()
    );
    assert!(
        artifact
            .verify_genesis(&trusted_identity, &ledger_id, "foreign-run")
            .is_err()
    );

    let mut ledger =
        InMemoryLedger::for_verification_identity(result.epoch, &trusted_identity).expect("ledger");
    ledger
        .bind_evidence_chain(&ledger_id)
        .expect("bind expected chain");
    assert!(
        ledger.emit(result.evidence_entries[0].clone()).is_err(),
        "bound ledgers must reject the legacy unreceipted API"
    );
    assert!(
        ledger
            .emit_chained_batch(tampered.entries.clone(), tampered.receipt.clone())
            .is_err()
    );
    assert_eq!(ledger.len(), 0, "rejected receipt must not append entries");
    assert!(
        ledger.evidence_chain_head().is_none(),
        "rejected receipt must not advance the head"
    );
    ledger
        .emit_chained_batch(artifact.entries.clone(), artifact.receipt.clone())
        .expect("valid exact batch");
    assert_eq!(ledger.len(), result.evidence_entries.len());
    assert_eq!(
        ledger.evidence_chain_head(),
        Some(artifact.receipt.head_chain_hash.as_str())
    );
}

#[test]
fn guardplane_enabled_execution_records_instruction_risk_metadata() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = package_with_metadata(
        "ext-guardplane-evidence",
        "const obj = { a: 1 }; obj.a;",
        &[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
            ("capability_witness.confidence_millionths", "990000"),
            (
                "capability_witness.required_capabilities",
                "object.property,alloc.object",
            ),
        ],
    );

    let result = orch
        .execute(&pkg)
        .expect("guardplane execution should succeed");
    let entry = &result.evidence_entries[0];

    assert_eq!(
        entry
            .metadata
            .get("guardplane_hook_enabled")
            .map(String::as_str),
        Some("true")
    );
    let decision_count = entry
        .metadata
        .get("guardplane_hook_decisions")
        .expect("guardplane decision count metadata")
        .parse::<usize>()
        .expect("guardplane decision count should parse");
    assert!(decision_count > 0);
    assert!(entry.metadata.contains_key("guardplane_last_action"));
    assert!(
        entry
            .witnesses
            .iter()
            .any(|witness| witness.witness_type == "guardplane_instruction_risk")
    );
}

#[test]
fn hostcall_guard_has_signed_contained_witness_before_console_effect_bd_9vouw_7() {
    use frankenengine_engine::baseline_interpreter::LaneChoice;
    use frankenengine_engine::expected_loss_selector::ContainmentAction;
    use frankenengine_engine::ir_contract::ExecutionOutcome;

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        };
        let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
            "hostcall-guard-runtime",
            SecurityEpoch::from_raw(1),
            1,
            None,
        )
        .expect("runtime-owned evidence authority");
        let mut orch = ExecutionOrchestrator::try_new_with_runtime_authority(config, authority)
            .expect("production orchestrator");
        let pkg = package_with_metadata(
            "ext-hostcall-guard",
            "console.log('forbidden'); console.log('also forbidden');",
            &[
                ("guardplane.enable_instruction_hooks", "true"),
                ("capability_witness.trust_level", "trusted"),
                ("capability_witness.denied_capabilities", "console:log"),
            ],
        );
        let result = orch.execute(&pkg).expect("containment remains structured");
        assert_ne!(result.containment_action, ContainmentAction::Allow);
        assert!(
            result.console_output.is_empty(),
            "the observed hostcall must stop BEFORE capture"
        );
        assert_eq!(result.ir4_witness.outcome, ExecutionOutcome::Contained);
        let terminal = result
            .evidence_entries
            .iter()
            .find(|entry| {
                entry
                    .metadata
                    .get("guardplane_hostcall_capability")
                    .map(String::as_str)
                    == Some("console:log")
            })
            .expect("signed hostcall decision");
        assert_ne!(
            terminal
                .metadata
                .get("guardplane_action")
                .map(String::as_str),
            Some("allow")
        );
        assert_eq!(
            terminal
                .metadata
                .get("guardplane_hostcall_allowed")
                .map(String::as_str),
            Some("true")
        );
        let count = terminal.metadata["guardplane_instruction_count"]
            .parse::<u64>()
            .unwrap();
        assert!(count > 0 && count <= result.instructions_executed);
        let actual_hash = result.ir4_witness.content_hash();
        assert_eq!(
            result.evidence_entries[0].metadata["ir4_witness_hash"],
            actual_hash.to_hex()
        );
        EvidenceChainArtifact::new(
            result.evidence_entries.to_vec(),
            result.evidence_chain_receipt.clone(),
        )
        .verify_genesis(
            &orch.evidence_verification_identity(),
            orch.evidence_ledger_id(),
            &result.trace_id,
        )
        .expect("runtime authority authenticates the complete containment evidence");
        let mut forged_completion = result.ir4_witness.clone();
        forged_completion.outcome = ExecutionOutcome::Completed;
        assert_ne!(
            forged_completion.content_hash(),
            actual_hash,
            "the signed witness commits the interruption"
        );
    }
}

#[test]
fn hostcall_guard_preserves_benign_completion_bd_9vouw_7() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = package_with_metadata(
        "ext-hostcall-benign",
        "console.log('first'); console.log('second'); 42;",
        &[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "trusted"),
        ],
    );
    let result = orch
        .execute(&pkg)
        .expect("authorized ordinary calls continue");
    assert_eq!(result.execution_value, "42");
    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        ["first", "second"]
    );
    assert_eq!(
        result.ir4_witness.outcome,
        frankenengine_engine::ir_contract::ExecutionOutcome::Completed
    );
}

// -----------------------------------------------------------------------
// 4. Empty source returns error
// -----------------------------------------------------------------------

#[test]
fn empty_source_returns_error() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "ext-empty".to_string(),
        source: "".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("empty source should fail");
    assert!(matches!(err, OrchestratorError::EmptySource));
}

// -----------------------------------------------------------------------
// 5. Empty extension ID returns error
// -----------------------------------------------------------------------

#[test]
fn empty_extension_id_returns_error() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("empty id should fail");
    assert!(matches!(err, OrchestratorError::EmptyExtensionId));
}

// -----------------------------------------------------------------------
// 6. Multiple executions accumulate evidence
// -----------------------------------------------------------------------

#[test]
fn multiple_executions_accumulate_evidence() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    for i in 0..3 {
        let pkg = simple_package(&format!("ext-{i}"), "42");
        orch.execute(&pkg).expect("execute");
    }
    assert_eq!(orch.execution_count(), 3);
    assert!(orch.ledger().len() >= 3);
}

// ────────────────────────────────────────────────────────────
// Enrichment: config variants, error display, serde, determinism
// ────────────────────────────────────────────────────────────

#[test]
fn conservative_preset_produces_valid_execution() {
    let config = OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Conservative,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-cons", "42");
    let result = orch.execute(&pkg).expect("execute should succeed");
    assert_eq!(result.extension_id, "ext-cons");
    assert!(result.posterior.is_valid());
}

#[test]
fn permissive_preset_produces_valid_execution() {
    let config = OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Permissive,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-perm", "42");
    let result = orch.execute(&pkg).expect("execute should succeed");
    assert_eq!(result.extension_id, "ext-perm");
    assert!(result.posterior.is_valid());
}

#[test]
fn deterministic_execution_produces_consistent_results() {
    let mut orch1 = ExecutionOrchestrator::with_defaults();
    let mut orch2 = ExecutionOrchestrator::with_defaults();

    let pkg = simple_package("ext-det", "42");
    let r1 = orch1.execute(&pkg).expect("first");
    let r2 = orch2.execute(&pkg).expect("second");

    assert_eq!(r1.extension_id, r2.extension_id);
    assert_eq!(r1.execution_value, r2.execution_value);
    assert_eq!(r1.instructions_executed, r2.instructions_executed);
}

#[test]
fn orchestrator_error_display_is_non_empty() {
    let err = OrchestratorError::EmptySource;
    assert!(!err.to_string().is_empty());

    let err2 = OrchestratorError::EmptyExtensionId;
    assert!(!err2.to_string().is_empty());
}

#[test]
fn extension_package_serde_round_trip() {
    let pkg = simple_package("ext-serde", "1 + 2");
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(pkg.extension_id, recovered.extension_id);
    assert_eq!(pkg.source, recovered.source);
    assert_eq!(pkg.version, recovered.version);
}

#[test]
fn execution_count_starts_at_zero() {
    let orch = ExecutionOrchestrator::with_defaults();
    assert_eq!(orch.execution_count(), 0);
}

#[test]
fn ledger_starts_empty() {
    let orch = ExecutionOrchestrator::with_defaults();
    assert!(orch.ledger().is_empty());
}

#[test]
fn custom_epoch_propagates_to_result() {
    let config = OrchestratorConfig {
        epoch: SecurityEpoch::from_raw(42),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-epoch", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(result.epoch, SecurityEpoch::from_raw(42));
}

#[test]
fn metadata_in_package_is_preserved() {
    let mut metadata = BTreeMap::new();
    metadata.insert("author".to_string(), "test".to_string());
    metadata.insert("license".to_string(), "MIT".to_string());

    let pkg = ExtensionPackage {
        extension_id: "ext-meta".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["cap_a".to_string()],
        version: "1.0.0".to_string(),
        metadata: metadata.clone(),
    };

    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(recovered.metadata, metadata);
    assert_eq!(recovered.capabilities, vec!["cap_a"]);
}

#[test]
fn execute_blocks_unresolved_ifc_runtime_checkpoint_before_interpreter() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package(
        "ext-ifc-runtime-checkpoint",
        r#"let secret_token = "secret_token"; sink(secret_token);"#,
    );

    let err = orch
        .execute(&pkg)
        .expect_err("unresolved runtime checkpoint must fail closed");
    match err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("runtime checkpoints=1"));
            assert!(detail.contains("hostcall.invoke"));
        }
        other => panic!("unexpected error: {other}"),
    }
}

// ────────────────────────────────────────────────────────────
// Enrichment batch: serde, error paths, accessors, result fields
// ────────────────────────────────────────────────────────────

#[test]
fn loss_matrix_preset_serde_round_trip() {
    for preset in [
        LossMatrixPreset::Balanced,
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Permissive,
    ] {
        let json = serde_json::to_string(&preset).unwrap();
        let recovered: LossMatrixPreset = serde_json::from_str(&json).unwrap();
        assert_eq!(preset, recovered);
    }
}

#[test]
fn orchestrator_config_default_values() {
    let cfg = OrchestratorConfig::default();
    assert_eq!(cfg.loss_matrix_preset, LossMatrixPreset::Balanced);
    assert_eq!(cfg.drain_deadline_ticks, 10_000);
    assert_eq!(cfg.max_concurrent_sagas, 4);
    assert_eq!(cfg.epoch, SecurityEpoch::from_raw(1));
    assert!(cfg.force_lane.is_none());
    assert_eq!(cfg.trace_id_prefix, "orch");
    assert_eq!(cfg.policy_id, "default-policy");
}

#[test]
fn orchestrator_error_is_std_error() {
    let err: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptySource);
    assert!(!err.to_string().is_empty());
}

#[test]
fn orchestrator_error_display_all_variants_unique() {
    let errors = [
        OrchestratorError::EmptySource,
        OrchestratorError::EmptyExtensionId,
    ];
    let msgs: std::collections::BTreeSet<String> = errors.iter().map(|e| e.to_string()).collect();
    assert_eq!(msgs.len(), errors.len());
}

#[test]
fn result_lowering_events_populated() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-lower", "42");
    let result = orch.execute(&pkg).expect("execute");
    // Lowering pipeline should produce at least one event and one witness
    assert!(!result.lowering_events.is_empty());
    assert!(!result.lowering_witnesses.is_empty());
}

#[test]
fn result_lane_and_reason_populated() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-lane", "42");
    let result = orch.execute(&pkg).expect("execute");
    // Lane reason should have a non-empty description
    let reason_str = format!("{:?}", result.lane_reason);
    assert!(!reason_str.is_empty());
}

#[test]
fn result_containment_action_populated() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-cont", "42");
    let result = orch.execute(&pkg).expect("execute");
    let action_str = format!("{:?}", result.containment_action);
    assert!(!action_str.is_empty());
}

#[test]
fn result_risk_state_populated() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-risk", "42");
    let result = orch.execute(&pkg).expect("execute");
    let risk_str = format!("{:?}", result.risk_state);
    assert!(!risk_str.is_empty());
}

#[test]
fn result_action_decision_populated() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-action", "42");
    let result = orch.execute(&pkg).expect("execute");
    let decision_str = format!("{:?}", result.action_decision);
    assert!(!decision_str.is_empty());
}

#[test]
fn saga_orchestrator_accessor_returns_reference() {
    let orch = ExecutionOrchestrator::with_defaults();
    let saga = orch.saga_orchestrator();
    let debug = format!("{:?}", saga);
    assert!(!debug.is_empty());
}

#[test]
fn trace_id_uses_configured_prefix() {
    let config = OrchestratorConfig {
        trace_id_prefix: "custom-prefix".to_string(),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-prefix", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.trace_id.starts_with("custom-prefix"),
        "trace_id {} should start with custom-prefix",
        result.trace_id
    );
}

#[test]
fn balanced_preset_is_default() {
    let cfg = OrchestratorConfig::default();
    assert_eq!(cfg.loss_matrix_preset, LossMatrixPreset::Balanced);
    let mut orch = ExecutionOrchestrator::new(cfg);
    let pkg = simple_package("ext-bal", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(result.posterior.is_valid());
}

#[test]
fn execution_value_is_deterministic_across_configs() {
    let configs = [
        OrchestratorConfig::default(),
        OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Conservative,
            ..OrchestratorConfig::default()
        },
        OrchestratorConfig {
            loss_matrix_preset: LossMatrixPreset::Permissive,
            ..OrchestratorConfig::default()
        },
    ];
    let values: Vec<String> = configs
        .into_iter()
        .map(|c| {
            let mut orch = ExecutionOrchestrator::new(c);
            let pkg = simple_package("ext-val", "42");
            orch.execute(&pkg).expect("execute").execution_value
        })
        .collect();
    // Same source should produce the same execution value regardless of loss preset
    assert_eq!(values[0], values[1]);
    assert_eq!(values[1], values[2]);
}

#[test]
fn ledger_length_matches_execution_count() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    for i in 0..5 {
        let pkg = simple_package(&format!("ext-ledger-{i}"), "42");
        orch.execute(&pkg).expect("execute");
    }
    assert_eq!(orch.execution_count(), 5);
    assert!(
        orch.ledger().len() >= 5,
        "ledger should contain at least one entry per execution"
    );
}

#[test]
fn extension_package_with_many_capabilities_serde_round_trip() {
    let pkg = ExtensionPackage {
        extension_id: "ext-many-caps".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: (0..32).map(|i| format!("cap_{i}")).collect(),
        version: "3.0.0".to_string(),
        metadata: BTreeMap::from([
            ("key1".to_string(), "val1".to_string()),
            ("key2".to_string(), "val2".to_string()),
        ]),
    };
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(recovered.capabilities.len(), 32);
    assert_eq!(recovered.metadata.len(), 2);
    assert_eq!(recovered.version, "3.0.0");
}

#[test]
fn orchestrator_config_debug_is_nonempty() {
    let config = OrchestratorConfig::default();
    assert!(!format!("{config:?}").is_empty());
}

#[test]
fn loss_matrix_preset_debug_is_nonempty() {
    let preset = LossMatrixPreset::Balanced;
    assert!(!format!("{preset:?}").is_empty());
}

#[test]
fn orchestrator_error_debug_is_nonempty() {
    let err = OrchestratorError::EmptySource;
    assert!(!format!("{err:?}").is_empty());
}

// ────────────────────────────────────────────────────────────────────────────
// Enrichment batch: ~70 new tests covering gaps in existing test coverage
// ────────────────────────────────────────────────────────────────────────────

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    InterpreterError, LaneChoice, ModuleResolutionFailureReason,
};
use frankenengine_engine::expected_loss_selector::ContainmentAction;
use frankenengine_engine::ts_normalization::SourceLanguage;

// -- ExtensionPackage source_file Some vs None serde roundtrips ---------------

#[test]
fn extension_package_with_source_file_some_serde_roundtrip() {
    let pkg = ExtensionPackage {
        extension_id: "ext-sf-some".to_string(),
        source: "42".to_string(),
        source_file: Some("main.js".to_string()),
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(recovered.source_file, Some("main.js".to_string()));
}

#[test]
fn extension_package_with_source_file_none_serde_roundtrip() {
    let pkg = simple_package("ext-sf-none", "42");
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(recovered.source_file, None);
}

// -- source_file influences source_label in result ----------------------------

#[test]
fn source_file_js_does_not_trigger_ts_normalization() {
    let pkg = ExtensionPackage {
        extension_id: "ext-sf-js".to_string(),
        source: "42".to_string(),
        source_file: Some("app.js".to_string()),
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let mut orch = ExecutionOrchestrator::with_defaults();
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(
        result.source_ingestion.source_language,
        SourceLanguage::JavaScript
    );
    assert!(!result.source_ingestion.normalization_applied);
}

#[test]
fn source_file_ts_triggers_ts_normalization_pathway() {
    let pkg = ExtensionPackage {
        extension_id: "ext-sf-ts".to_string(),
        source: "42".to_string(),
        source_file: Some("app.ts".to_string()),
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let mut orch = ExecutionOrchestrator::with_defaults();
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(
        result.source_ingestion.source_language,
        SourceLanguage::TypeScript
    );
    assert!(result.source_ingestion.normalization_applied);
}

#[test]
fn source_file_basename_resolves_relative_imports_in_both_lanes_bd_fw7zd_4() {
    let current_dir = std::env::current_dir().expect("read test working directory");
    let fixture =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/perf_h2/input.js");
    let relative_fixture = fixture
        .strip_prefix(&current_dir)
        .expect("fixture must be below the Cargo test working directory")
        .to_string_lossy()
        .replace('\\', "/");
    let source = format!("import './{relative_fixture}'; 42;");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package("ext-basename-import", &source);
        package.source_file = Some("entry.mjs".to_string());
        package.capabilities.push("module_load".to_string());

        let result = ExecutionOrchestrator::new(config)
            .execute(&package)
            .unwrap_or_else(|error| panic!("{lane:?} relative import failed: {error}"));
        assert_eq!(result.lane, lane);
    }
}

#[test]
fn orchestrator_package_must_declare_module_load_before_resolution_bd_iyp3h() {
    let config = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    };
    let mut package = simple_package(
        "ext-module-authority-denied",
        "import './authority-must-precede-resolution.mjs';",
    );
    package.source_file = Some("entry.mjs".to_string());

    let error = ExecutionOrchestrator::new(config)
        .execute(&package)
        .expect_err("an undeclared module load must fail before resolver details escape");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                if capability == "module_load"
        ),
        "unexpected error: {error}"
    );
}

#[test]
fn source_file_basename_keeps_parent_import_outside_cached_root_bd_fw7zd_4() {
    let current_dir = std::env::current_dir()
        .expect("read test working directory")
        .canonicalize()
        .expect("canonicalize test working directory");
    let workspace_manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../Cargo.toml")
        .canonicalize()
        .expect("workspace manifest must exist");
    assert!(
        !workspace_manifest.starts_with(&current_dir),
        "escape fixture must be outside the basename-derived module root"
    );

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package("ext-basename-escape", "import '../../Cargo.toml';");
        package.source_file = Some("entry.mjs".to_string());
        package.capabilities.push("module_load".to_string());

        let error = ExecutionOrchestrator::new(config)
            .execute(&package)
            .expect_err("parent import outside cached root must be refused");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::Other(reason),
                    ..
                }) if reason.contains("escapes module root")
            ),
            "{lane:?} must reject the parent import at the containment boundary"
        );
    }
}

#[cfg(unix)]
#[test]
fn source_file_basename_rejects_in_root_symlink_escape_bd_fw7zd_4() {
    use std::os::unix::fs::symlink;

    let current_dir = std::env::current_dir()
        .expect("read test working directory")
        .canonicalize()
        .expect("canonicalize test working directory");
    let in_root = tempfile::Builder::new()
        .prefix("bd-fw7zd-4-in-root-")
        .tempdir_in(&current_dir)
        .expect("create in-root scratch directory");
    let outside = tempfile::tempdir().expect("create outside scratch directory");
    let outside_module = outside.path().join("outside.mjs");
    std::fs::write(&outside_module, "export const escaped = true;").expect("write outside module");
    assert!(
        !outside_module
            .canonicalize()
            .expect("canonicalize outside module")
            .starts_with(&current_dir),
        "symlink target must be outside the basename-derived module root"
    );

    let link = in_root.path().join("escape.mjs");
    symlink(&outside_module, &link).expect("create in-root symlink to outside module");
    let relative_link = link
        .strip_prefix(&current_dir)
        .expect("symlink must be created below the module root")
        .to_string_lossy()
        .replace('\\', "/");
    let source = format!("import './{relative_link}';");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package("ext-basename-symlink-escape", &source);
        package.source_file = Some("entry.mjs".to_string());
        package.capabilities.push("module_load".to_string());

        let error = ExecutionOrchestrator::new(config)
            .execute(&package)
            .expect_err("symlink import outside cached root must be refused");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::Other(reason),
                    ..
                }) if reason.contains("escapes module root")
            ),
            "{lane:?} must reject the symlink target at the canonical boundary"
        );
    }
}

// -- OrchestratorResult field coverage ----------------------------------------

#[test]
fn result_source_ingestion_populated_for_js() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-si", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(
        result.source_ingestion.source_language,
        SourceLanguage::JavaScript
    );
    assert!(!result.source_ingestion.original_source_hash.is_empty());
    assert!(!result.source_ingestion.normalized_source_hash.is_empty());
}

#[test]
fn result_optimal_stopping_certificate_present() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-osc", "42");
    let result = orch.execute(&pkg).expect("execute");
    let cert = result
        .optimal_stopping_certificate
        .as_ref()
        .expect("certificate should be present");
    assert!(!cert.schema.is_empty());
    assert!(!cert.algorithm.is_empty());
    assert!(cert.observations_before_stop >= 1);
}

#[test]
fn result_ir3_schedule_cost_is_some_and_non_negative() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-cost", "42");
    let result = orch.execute(&pkg).expect("execute");
    let cost = result.ir3_schedule_cost.expect("should have schedule cost");
    assert!(cost.0 >= 0, "schedule cost should be non-negative");
}

#[test]
fn loop_control_flow_executes_without_schedule_cost_failure() {
    let cases = [
        (
            "ext-loop-for-break-continue",
            "for (; false;) { continue; } 42;",
            "42",
        ),
        (
            "ext-loop-while-break-continue",
            "while (false) { break; } 42;",
            "42",
        ),
        (
            "ext-loop-do-while-break-continue",
            "do { continue; } while (false); 42;",
            "42",
        ),
        (
            "ext-loop-labeled-break",
            "for (; false;) { outer: { break outer; } } 42;",
            "42",
        ),
    ];

    for (id, source, expected) in cases {
        let mut orch = ExecutionOrchestrator::with_defaults();
        let pkg = simple_package(id, source);
        let result = orch
            .execute(&pkg)
            .unwrap_or_else(|err| panic!("{id} should execute valid loop control flow: {err}"));
        assert_eq!(result.execution_value, expected, "{id}");
    }
}

#[test]
fn result_adaptive_router_summary_present() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-ars", "42");
    let result = orch.execute(&pkg).expect("execute");
    let summary = result
        .adaptive_router_summary
        .as_ref()
        .expect("adaptive router summary should be present");
    let debug = format!("{summary:?}");
    assert!(!debug.is_empty());
}

#[test]
fn result_expected_loss_millionths_is_non_negative() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-loss", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.expected_loss_millionths >= 0,
        "expected_loss should be non-negative, got {}",
        result.expected_loss_millionths
    );
}

#[test]
fn result_cell_events_nonempty_after_execution() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-ce", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        !result.cell_events.is_empty(),
        "cell close should produce at least one event"
    );
}

#[test]
fn result_finalize_result_is_some() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-fr", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(result.finalize_result.is_some());
}

#[test]
fn result_containment_receipt_absent_for_benign_execution() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-cr", "42");
    let result = orch.execute(&pkg).expect("execute");
    // Simple benign source with default config should not trigger containment
    // beyond sandbox/allow
    if result.containment_action == ContainmentAction::Allow {
        assert!(result.containment_receipt.is_none());
        assert!(result.saga_id.is_none());
    }
}

#[test]
fn result_action_decision_action_matches_containment_action_or_stopping_override() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-ad", "42");
    let result = orch.execute(&pkg).expect("execute");
    // Containment action can differ from action_decision.action due to the
    // stopping override (escalates Allow to Sandbox) or the bd-sxh8o.4 /
    // bd-pgzo7 benign-completion downgrade (Challenge or Sandbox to Allow when
    // a completed Benign run produced no risk signal).
    let base_action = result.action_decision.action;
    assert!(
        result.containment_action == base_action
            || result.containment_action == ContainmentAction::Sandbox
            || (matches!(
                base_action,
                ContainmentAction::Challenge | ContainmentAction::Sandbox
            ) && result.containment_action == ContainmentAction::Allow),
        "containment action should match decision, be Sandbox (stopping override), \
         or be Allow (benign-completion downgrade from Challenge or Sandbox)"
    );
}

// -- OrchestratorError Display for all variants --------------------------------

#[test]
fn orchestrator_error_display_empty_source_exact() {
    let err = OrchestratorError::EmptySource;
    assert_eq!(err.to_string(), "extension source is empty");
}

#[test]
fn orchestrator_error_display_empty_extension_id_exact() {
    let err = OrchestratorError::EmptyExtensionId;
    assert_eq!(err.to_string(), "extension_id is empty");
}

#[test]
fn orchestrator_error_display_ifc_contains_detail() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "ext-ifc-display".to_string(),
        source: r#"let secret_token = "secret_token"; sink(secret_token);"#.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("should fail with IFC guard");
    let msg = err.to_string();
    assert!(
        msg.contains("ifc runtime guard blocked"),
        "should contain ifc message: {msg}"
    );
}

// -- OrchestratorError Debug for all variants ---------------------------------

#[test]
fn orchestrator_error_debug_empty_source() {
    let err = OrchestratorError::EmptySource;
    assert!(format!("{err:?}").contains("EmptySource"));
}

#[test]
fn orchestrator_error_debug_empty_extension_id() {
    let err = OrchestratorError::EmptyExtensionId;
    assert!(format!("{err:?}").contains("EmptyExtensionId"));
}

// -- OrchestratorError is std::error::Error -----------------------------------

#[test]
fn orchestrator_error_empty_source_implements_std_error() {
    let err: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptySource);
    assert!(err.to_string().contains("empty"));
}

#[test]
fn orchestrator_error_empty_extension_id_implements_std_error() {
    let err: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptyExtensionId);
    assert!(err.to_string().contains("empty"));
}

// -- LossMatrixPreset serde with invalid JSON ---------------------------------

#[test]
fn loss_matrix_preset_serde_rejects_unknown_variant() {
    let result = serde_json::from_str::<LossMatrixPreset>("\"Unknown\"");
    assert!(result.is_err());
}

#[test]
fn loss_matrix_preset_serde_rejects_number() {
    let result = serde_json::from_str::<LossMatrixPreset>("42");
    assert!(result.is_err());
}

#[test]
fn loss_matrix_preset_serde_rejects_null() {
    let result = serde_json::from_str::<LossMatrixPreset>("null");
    assert!(result.is_err());
}

// -- LossMatrixPreset Clone and Copy ------------------------------------------

#[test]
fn loss_matrix_preset_clone_all_variants() {
    let variants = [
        LossMatrixPreset::Balanced,
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Permissive,
    ];
    for v in &variants {
        let cloned = *v;
        assert_eq!(*v, cloned);
    }
}

// -- OrchestratorConfig edge cases --------------------------------------------

#[test]
fn orchestrator_config_zero_drain_deadline_ticks() {
    let config = OrchestratorConfig {
        drain_deadline_ticks: 0,
        ..OrchestratorConfig::default()
    };
    assert_eq!(config.drain_deadline_ticks, 0);
}

#[test]
fn orchestrator_config_max_drain_deadline_ticks() {
    let config = OrchestratorConfig {
        drain_deadline_ticks: u64::MAX,
        ..OrchestratorConfig::default()
    };
    assert_eq!(config.drain_deadline_ticks, u64::MAX);
}

#[test]
fn orchestrator_config_zero_max_concurrent_sagas() {
    let config = OrchestratorConfig {
        max_concurrent_sagas: 0,
        ..OrchestratorConfig::default()
    };
    assert_eq!(config.max_concurrent_sagas, 0);
}

#[test]
fn orchestrator_config_empty_trace_prefix() {
    let config = OrchestratorConfig {
        trace_id_prefix: String::new(),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-empty-prefix", "42");
    let result = orch.execute(&pkg).expect("execute");
    // Even empty prefix should produce a valid trace_id
    assert!(result.trace_id.contains(':'));
}

#[test]
fn orchestrator_config_debug_includes_all_fields() {
    let config = OrchestratorConfig::default();
    let debug = format!("{config:?}");
    assert!(debug.contains("loss_matrix_preset"));
    assert!(debug.contains("drain_deadline_ticks"));
    assert!(debug.contains("max_concurrent_sagas"));
    assert!(debug.contains("epoch"));
    assert!(debug.contains("trace_id_prefix"));
    assert!(debug.contains("policy_id"));
}

// -- ExtensionPackage edge cases ----------------------------------------------

#[test]
fn extension_package_empty_capabilities_serde() {
    let pkg = simple_package("ext-no-caps", "42");
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert!(recovered.capabilities.is_empty());
}

#[test]
fn extension_package_single_char_source_executes() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-single-char", "1");
    let result = orch.execute(&pkg).expect("execute");
    assert!(result.instructions_executed > 0);
}

#[test]
fn extension_package_numeric_expression_source_executes() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-expr", "1 + 2");
    let result = orch.execute(&pkg).expect("execute");
    assert!(result.instructions_executed > 0);
}

#[test]
fn extension_package_debug_is_nonempty() {
    let pkg = simple_package("ext-debug", "42");
    assert!(!format!("{pkg:?}").is_empty());
}

#[test]
fn extension_package_clone_preserves_all_fields() {
    let pkg = ExtensionPackage {
        extension_id: "ext-clone".to_string(),
        source: "42".to_string(),
        source_file: Some("test.js".to_string()),
        module_root: None,
        capabilities: vec!["cap_a".to_string(), "cap_b".to_string()],
        version: "2.1.0".to_string(),
        metadata: BTreeMap::from([("key".to_string(), "val".to_string())]),
    };
    let cloned = pkg.clone();
    assert_eq!(cloned.extension_id, pkg.extension_id);
    assert_eq!(cloned.source, pkg.source);
    assert_eq!(cloned.source_file, pkg.source_file);
    assert_eq!(cloned.capabilities, pkg.capabilities);
    assert_eq!(cloned.version, pkg.version);
    assert_eq!(cloned.metadata, pkg.metadata);
}

#[test]
fn extension_package_serde_with_special_chars_in_metadata() {
    let mut metadata = BTreeMap::new();
    metadata.insert("desc".to_string(), "hello\nworld\ttab".to_string());
    metadata.insert("emoji".to_string(), "value".to_string());
    let pkg = ExtensionPackage {
        extension_id: "ext-special".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata,
    };
    let json = serde_json::to_string(&pkg).unwrap();
    let recovered: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(recovered.metadata.get("desc").unwrap(), "hello\nworld\ttab");
}

#[test]
fn extension_package_serde_source_file_absent_uses_default() {
    // When source_file is missing from JSON, default should be None
    let json = r#"{"extension_id":"ext-no-sf","source":"42","capabilities":[],"version":"1.0.0","metadata":{}}"#;
    let pkg: ExtensionPackage = serde_json::from_str(json).unwrap();
    assert_eq!(pkg.source_file, None);
}

// -- Determinism across identical executions ----------------------------------

#[test]
fn deterministic_posterior_across_identical_executions() {
    let mut orch1 = ExecutionOrchestrator::with_defaults();
    let mut orch2 = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-det-post", "42");

    let r1 = orch1.execute(&pkg).expect("first");
    let r2 = orch2.execute(&pkg).expect("second");

    assert_eq!(r1.posterior.p_benign, r2.posterior.p_benign);
    assert_eq!(r1.posterior.p_anomalous, r2.posterior.p_anomalous);
    assert_eq!(r1.posterior.p_malicious, r2.posterior.p_malicious);
    assert_eq!(r1.posterior.p_unknown, r2.posterior.p_unknown);
}

#[test]
fn deterministic_lane_across_identical_executions() {
    let mut orch1 = ExecutionOrchestrator::with_defaults();
    let mut orch2 = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-det-lane", "42");

    let r1 = orch1.execute(&pkg).expect("first");
    let r2 = orch2.execute(&pkg).expect("second");

    assert_eq!(r1.lane, r2.lane);
}

#[test]
fn deterministic_containment_action_across_identical_executions() {
    let mut orch1 = ExecutionOrchestrator::with_defaults();
    let mut orch2 = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-det-ca", "42");

    let r1 = orch1.execute(&pkg).expect("first");
    let r2 = orch2.execute(&pkg).expect("second");

    assert_eq!(r1.containment_action, r2.containment_action);
}

// -- Same extension ID across multiple executions -----------------------------

#[test]
fn same_extension_id_multiple_executions_increments_counter() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-same", "42");

    for i in 0..5 {
        orch.execute(&pkg).expect("execute");
        assert_eq!(orch.execution_count(), (i + 1) as u64);
    }
}

#[test]
fn same_extension_id_multiple_executions_produces_distinct_trace_ids() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-distinct-trace", "42");

    let mut trace_ids = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let result = orch.execute(&pkg).expect("execute");
        trace_ids.insert(result.trace_id);
    }
    assert_eq!(trace_ids.len(), 5, "all trace_ids should be distinct");
}

// -- Evidence entries metadata keys -------------------------------------------

#[test]
fn evidence_entry_metadata_has_extension_id_key() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-eid", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("extension_id").unwrap(), "ext-meta-eid");
}

#[test]
fn evidence_entry_metadata_has_extension_version_key() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-ver", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("extension_version").unwrap(), "1.0.0");
}

#[test]
fn evidence_entry_metadata_has_capabilities_count_key() {
    let pkg = ExtensionPackage {
        extension_id: "ext-meta-caps".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["fs".to_string(), "net".to_string(), "env".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let mut orch = ExecutionOrchestrator::with_defaults();
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("capabilities_count").unwrap(), "3");
}

#[test]
fn evidence_entry_metadata_has_ir3_schedule_cost_key() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-cost", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(
        entry.metadata.contains_key("ir3_schedule_cost"),
        "evidence should contain ir3_schedule_cost metadata"
    );
}

#[test]
fn evidence_entry_metadata_has_adaptive_router_keys() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-ar", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("adaptive_router_regime"));
    assert!(entry.metadata.contains_key("adaptive_router_exact_regret"));
    assert!(entry.metadata.contains_key("adaptive_router_regret"));
    assert!(entry.metadata.contains_key("adaptive_router_bound"));
}

#[test]
fn evidence_entry_metadata_has_optimal_stopping_keys() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-os", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("optimal_stopping_algorithm"));
    assert!(entry.metadata.contains_key("optimal_stopping_observations"));
}

#[test]
fn evidence_entry_metadata_has_entropy_keys() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-meta-entropy", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("evidence_entropy_millibits"));
    assert!(entry.metadata.contains_key("evidence_shannon_bound_bits"));
    assert!(
        entry
            .metadata
            .contains_key("evidence_overhead_ratio_millionths")
    );
}

// -- Evidence entry witnesses -------------------------------------------------

#[test]
fn evidence_entry_has_posterior_witness() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-wit-post", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    let posterior_witness = entry
        .witnesses
        .iter()
        .find(|w| w.witness_type == "bayesian_posterior");
    assert!(
        posterior_witness.is_some(),
        "should have a bayesian_posterior witness"
    );
}

#[test]
fn evidence_entry_has_execution_telemetry_witness() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-wit-exec", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    let exec_witness = entry
        .witnesses
        .iter()
        .find(|w| w.witness_type == "execution_telemetry");
    assert!(
        exec_witness.is_some(),
        "should have an execution_telemetry witness"
    );
}

// -- Evidence entry candidates ------------------------------------------------

#[test]
fn evidence_entry_candidates_cover_all_containment_actions() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-cands", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    // ContainmentAction::ALL has 6 variants
    assert!(
        entry.candidates.len() >= 6,
        "should have at least 6 candidates (one per ContainmentAction), got {}",
        entry.candidates.len()
    );
}

// -- bd-sxh8o.4: benign completion must not be labelled containment -----------

/// How broad an extension's grants are is not evidence about what it did, so
/// repeating a benign run never moves even a very sensitive stopping policy.
/// `stopping_boundary_does_not_contain_a_benign_run` in the orchestrator's
/// unit tests covers a policy that does cross.
#[test]
fn stopping_boundary_ignores_capability_breadth_of_benign_runs() {
    use frankenengine_engine::baseline_interpreter::LaneChoice;
    use frankenengine_engine::bayesian_posterior::RiskState;
    use frankenengine_engine::runtime_config::RuntimeConfig;

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut config = RuntimeConfig::default();
        config.orchestrator.stopping_cusum_threshold_millionths = 100_000;
        config.orchestrator.stopping_cusum_reference_millionths = 100_000;
        let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig {
                force_lane: Some(lane),
                loss_matrix_preset: LossMatrixPreset::Permissive,
                ..OrchestratorConfig::default()
            },
            config,
        )
        .unwrap();
        let mut package = simple_package(
            "stopping-boundary-benign",
            "let total = 0; for (let i = 0; i < 10; i++) { total += i; } total;",
        );
        package.capabilities = [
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
        .map(str::to_string)
        .collect();

        for observations in 1..=6 {
            let result = orchestrator
                .execute(&package)
                .expect("finite native computation");
            assert_eq!(result.execution_value, "45");
            assert_eq!(result.risk_state, RiskState::Benign);
            assert_eq!(result.action_decision.action, ContainmentAction::Allow);
            let certificate = result.optimal_stopping_certificate.as_ref().unwrap();
            assert_eq!(certificate.algorithm, "none");
            assert_eq!(certificate.cusum_statistic_millionths, Some(0));
            assert_eq!(certificate.observations_before_stop, observations);
            assert_eq!(result.containment_action, ContainmentAction::Allow);
            assert!(result.containment_receipt.is_none());
            assert!(result.saga_id.is_none());
            assert_eq!(
                result.evidence_entries[0].chosen_action.action_name,
                "allow"
            );
        }
    }
}

#[test]
fn benign_completed_run_without_signals_reports_allow() {
    // Regression for bd-sxh8o.4: the 2026-08-20 binary reported
    // containment_action=challenge here because expected-loss selection let
    // residual prior mass on Unknown/Malicious tax the Allow column even
    // though the run completed with zero hostcalls, no denials, no hook
    // request, and no stopping crossing.
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-benign-allow", "const answer = 40 + 2;");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(
        result.risk_state,
        frankenengine_engine::bayesian_posterior::RiskState::Benign
    );
    assert_eq!(result.containment_action, ContainmentAction::Allow);
    assert!(
        result.containment_receipt.is_none(),
        "Allow must not execute containment machinery"
    );
    assert!(result.saga_id.is_none());
}

#[test]
fn benign_completed_run_chosen_record_matches_allow_candidate() {
    // Both Balanced (2.80M vs Challenge 2.90M) and calibrated Conservative
    // (2.58M vs Challenge 2.90M) select Allow directly at Posterior::default_prior()
    // without requiring any post-hoc benign_completion_downgrade override.
    let mut orch = ExecutionOrchestrator::new(OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Conservative,
        ..OrchestratorConfig::default()
    });
    let pkg = simple_package("ext-benign-loss", "const answer = 40 + 2;");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(result.action_decision.action, ContainmentAction::Allow);
    assert_eq!(result.containment_action, ContainmentAction::Allow);
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.chosen_action.action_name, "allow");
    let allow_candidate = entry
        .candidates
        .iter()
        .find(|c| c.action_name == "Allow")
        .expect("Allow candidate must be present");
    assert_eq!(
        entry.chosen_action.expected_loss_millionths, allow_candidate.expected_loss_millionths,
        "chosen record must carry the expected loss of the action it names"
    );
    assert!(
        entry
            .chosen_action
            .rationale
            .contains("stopping_override=false"),
        "direct selector choice must have stopping_override=false, got: {}",
        entry.chosen_action.rationale
    );
}

#[test]
fn conservative_benign_completion_reports_allow_not_sandbox_bd_pgzo7() {
    // franken-node maps its strict profile to the Conservative matrix. With
    // LossMatrix::conservative() calibrated against Posterior::default_prior(),
    // a benign run selects Allow directly (2.58M < Challenge 2.90M) in both
    // action_decision and containment_action without post-hoc overrides.
    let config = OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Conservative,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-conservative-benign", "const answer = 40 + 2;");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(
        result.risk_state,
        frankenengine_engine::bayesian_posterior::RiskState::Benign
    );
    assert_eq!(result.action_decision.action, ContainmentAction::Allow);
    assert_eq!(result.containment_action, ContainmentAction::Allow);
    assert!(
        result.evidence_entries[0]
            .chosen_action
            .rationale
            .contains("stopping_override=false"),
        "{}",
        result.evidence_entries[0].chosen_action.rationale
    );
}

/// An orchestrator whose lanes both allow exactly `budget` instructions.
fn orchestrator_with_budget(budget: u64, preset: LossMatrixPreset) -> ExecutionOrchestrator {
    let mut runtime_config = frankenengine_engine::runtime_config::RuntimeConfig::default();
    runtime_config.execution.deterministic_budget = budget;
    runtime_config.execution.throughput_budget = budget;
    ExecutionOrchestrator::new_with_runtime_config(
        OrchestratorConfig {
            loss_matrix_preset: preset,
            ..OrchestratorConfig::default()
        },
        runtime_config,
    )
}

/// The caller chooses the budget, so for one program it may decide whether the
/// run finishes and nothing else. Using over 70% of it used to select Sandbox.
#[test]
fn the_instruction_budget_never_changes_the_verdict_bd_kbhh6_60() {
    for source in [
        "let acc = 0; for (let i = 0; i < 18; i++) { acc += i; } acc;",
        "let s = ''; for (let i = 0; i < 40; i++) { s += i; } s.length;",
        "const f = (x) => (x * 7 + 1) % 101; let s = 0; for (let i = 0; i < 30; i++) s = f(s); s;",
        "const a = []; for (let i = 0; i < 25; i++) a.push({ i }); JSON.stringify(a).length;",
    ] {
        let mut package = simple_package("ext-budget-sweep", source);
        package.capabilities.push("builtin".to_string());
        for preset in [
            LossMatrixPreset::Balanced,
            LossMatrixPreset::Conservative,
            LossMatrixPreset::Permissive,
        ] {
            let roomy = orchestrator_with_budget(1_000_000, preset)
                .execute(&package)
                .expect("ample budget");
            let needed = roomy.instructions_executed;
            assert_eq!(roomy.containment_action, ContainmentAction::Allow);
            assert!(
                orchestrator_with_budget(needed / 2, preset)
                    .execute(&package)
                    .is_err(),
                "half the instructions must stop the run: {source}"
            );
            for budget in [
                needed + 1,
                needed * 100 / 90,
                needed * 100 / 71,
                needed * 100 / 69,
                needed * 2,
            ] {
                let result = orchestrator_with_budget(budget, preset)
                    .execute(&package)
                    .unwrap_or_else(|error| panic!("{needed} of {budget}: {error}"));
                assert_eq!(result.instructions_executed, needed);
                assert_eq!(
                    result.containment_action, roomy.containment_action,
                    "{needed} of {budget}: {source}"
                );
                assert_eq!(result.posterior, roomy.posterior, "{needed} of {budget}");
                // The share is still on the signed record.
                let metadata = &result.evidence_entries[0].metadata;
                assert_eq!(metadata["instruction_budget"], budget.to_string());
                assert_eq!(
                    metadata["instruction_budget_used_millionths"],
                    (needed * 1_000_000 / budget).to_string()
                );
            }
        }
    }
}

/// A Sandbox verdict moves the extension out of Running, so the next run of
/// the same extension was refused.
#[test]
fn an_extension_near_its_budget_can_run_again_bd_kbhh6_60() {
    let mut orchestrator = orchestrator_with_budget(100_000, LossMatrixPreset::Balanced);
    let package = simple_package(
        "ext-near-budget",
        "let s = 0; for (let i = 0; i < 19000; i++) s += i; s;",
    );
    for attempt in 0..3 {
        let result = orchestrator
            .execute(&package)
            .unwrap_or_else(|error| panic!("run {attempt} was refused: {error}"));
        assert_eq!(result.containment_action, ContainmentAction::Allow);
        assert!(
            result.instructions_executed > 70_000,
            "the loop must be near its budget: {}",
            result.instructions_executed
        );
    }
}

#[test]
fn long_benign_run_is_not_read_as_resource_abuse_bd_pgzo7() {
    // The resource signal used `instructions * 5`, saturating at 200k
    // instructions; a plain loop past that read as ">70% resource usage" and
    // shifted the posterior toward malicious. A completed run no longer scores
    // resource use at all. 200M is the budget franken-node's strict profile
    // configures.
    let mut runtime_config = frankenengine_engine::runtime_config::RuntimeConfig::default();
    runtime_config.execution.deterministic_budget = 200_000_000;
    runtime_config.execution.throughput_budget = 200_000_000;
    let mut orch = ExecutionOrchestrator::new_with_runtime_config(
        OrchestratorConfig::default(),
        runtime_config,
    );
    let pkg = simple_package(
        "ext-long-benign",
        "let total = 0; for (let i = 0; i < 50000; i++) { total += i; }",
    );
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.instructions_executed > 200_000,
        "fixture must exceed the old saturation point, ran {}",
        result.instructions_executed
    );
    assert_eq!(
        result.risk_state,
        frankenengine_engine::bayesian_posterior::RiskState::Benign
    );
    assert_eq!(
        result.posterior,
        frankenengine_engine::bayesian_posterior::Posterior::default_prior(),
        "a run that fires no likelihood signal must leave the prior unchanged"
    );
    assert_eq!(result.containment_action, ContainmentAction::Allow);
}

#[test]
fn evidence_candidates_carry_selector_losses_not_zero() {
    // Regression for bd-sxh8o.4: the 2026-08-20 binary hard-coded every
    // candidate's expected loss to 0 while the chosen action carried a
    // non-zero loss, so the candidate list contradicted the decision record.
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-cand-losses", "const answer = 40 + 2;");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(
        entry
            .candidates
            .iter()
            .any(|c| c.expected_loss_millionths > 0),
        "candidate list must reflect the selector's computed expected losses"
    );
    let challenge_candidate = entry
        .candidates
        .iter()
        .find(|c| c.action_name == "Challenge")
        .expect("Challenge candidate must be present");
    assert_eq!(
        challenge_candidate.expected_loss_millionths,
        result.action_decision.explanation.all_expected_losses["challenge"],
        "candidate loss must equal the selector's expected loss for that action"
    );
}

// -- Force lane ---------------------------------------------------------------

#[test]
fn force_lane_quickjs_produces_quickjs_result() {
    let config = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-force-qjs", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(result.lane, LaneChoice::QuickJs);
}

#[test]
fn force_lane_v8_produces_v8_result() {
    let config = OrchestratorConfig {
        force_lane: Some(LaneChoice::V8),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-force-v8", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(result.lane, LaneChoice::V8);
}

// -- ParseGoal Module ---------------------------------------------------------

#[test]
fn parse_goal_module_does_not_panic() {
    let config = OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-module", "42");
    // Should not panic; may or may not succeed depending on parser strictness
    let _ = orch.execute(&pkg);
}

// -- Whitespace variations in validation --------------------------------------

#[test]
fn tab_only_source_rejected() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "ext-tab".to_string(),
        source: "\t\t\t".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("tab-only source");
    assert!(matches!(err, OrchestratorError::EmptySource));
}

#[test]
fn newline_only_source_rejected() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "ext-nl".to_string(),
        source: "\n\n\n".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("newline-only source");
    assert!(matches!(err, OrchestratorError::EmptySource));
}

#[test]
fn tab_only_extension_id_rejected() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = ExtensionPackage {
        extension_id: "\t".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let err = orch.execute(&pkg).expect_err("tab-only id");
    assert!(matches!(err, OrchestratorError::EmptyExtensionId));
}

// -- Custom policy_id propagation ---------------------------------------------

#[test]
fn custom_policy_id_propagates_to_evidence() {
    let config = OrchestratorConfig {
        policy_id: "my-custom-policy-42".to_string(),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-policy", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    // The evidence entry should reference the policy_id
    assert_eq!(entry.policy_id, "my-custom-policy-42");
}

// -- Execution counter does not increment on failure --------------------------

#[test]
fn execution_counter_not_incremented_on_empty_source_error() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let bad_pkg = ExtensionPackage {
        extension_id: "ext-fail".to_string(),
        source: "".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let _ = orch.execute(&bad_pkg);
    assert_eq!(orch.execution_count(), 0);
}

#[test]
fn execution_counter_not_incremented_on_empty_id_error() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let bad_pkg = ExtensionPackage {
        extension_id: "".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let _ = orch.execute(&bad_pkg);
    assert_eq!(orch.execution_count(), 0);
}

// -- Ledger not populated on validation failure -------------------------------

#[test]
fn ledger_empty_after_validation_failures() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let bad1 = ExtensionPackage {
        extension_id: "".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let bad2 = ExtensionPackage {
        extension_id: "ext-ok".to_string(),
        source: "".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let _ = orch.execute(&bad1);
    let _ = orch.execute(&bad2);
    assert!(
        orch.ledger().is_empty(),
        "ledger should remain empty after validation failures"
    );
}

// -- Evidence compression certificate fields ----------------------------------

#[test]
fn evidence_compression_certificate_shannon_bound_non_negative() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-shannon", "42");
    let result = orch.execute(&pkg).expect("execute");
    if let Some(cert) = &result.evidence_compression_certificate {
        assert!(cert.shannon_lower_bound_bits >= 0);
    }
}

#[test]
fn evidence_compression_certificate_overhead_ratio_non_negative() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-overhead", "42");
    let result = orch.execute(&pkg).expect("execute");
    if let Some(cert) = &result.evidence_compression_certificate {
        assert!(cert.overhead_ratio_millionths >= 0);
    }
}

#[test]
fn evidence_compression_certificate_identities_are_bound_to_evidence_metadata() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-compression-bindings", "42");
    let result = orch.execute(&pkg).expect("execute");
    let cert = result
        .evidence_compression_certificate
        .as_ref()
        .expect("evidence compression certificate");
    cert.verify_integrity()
        .expect("issued certificate should be internally valid");
    let metadata = &result.evidence_entries[0].metadata;
    let certificate_hash = cert.certificate_hash.to_hex();
    let artifact_hash = cert.compressed_artifact_hash.to_hex();
    let content_hash = cert.content_hash.to_hex();
    let model_hash = cert.model_hash.to_hex();

    assert_eq!(
        metadata.get("evidence_compression_certificate_schema"),
        Some(&cert.schema)
    );
    assert_eq!(
        metadata.get("evidence_compression_certificate_hash"),
        Some(&certificate_hash)
    );
    assert_eq!(
        metadata.get("evidence_compressed_artifact_hash"),
        Some(&artifact_hash)
    );
    assert_eq!(
        metadata.get("evidence_compressed_content_hash"),
        Some(&content_hash)
    );
    assert_eq!(
        metadata.get("evidence_compression_model_hash"),
        Some(&model_hash)
    );
}

// -- OrchestratorConfig cell_close_budget_ms edge case ------------------------

#[test]
fn cell_close_budget_ms_default_is_10000() {
    let config = OrchestratorConfig::default();
    assert_eq!(config.cell_close_budget_ms, 10_000);
}

// -- Saga orchestrator zero active at start -----------------------------------

#[test]
fn saga_orchestrator_zero_active_sagas_at_start() {
    let orch = ExecutionOrchestrator::with_defaults();
    assert_eq!(orch.saga_orchestrator().active_count(), 0);
}

// -- Large capabilities count -------------------------------------------------

#[test]
fn large_capabilities_count_in_evidence_metadata() {
    let pkg = ExtensionPackage {
        extension_id: "ext-big-caps".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: (0..100).map(|i| format!("cap_{i}")).collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let mut orch = ExecutionOrchestrator::with_defaults();
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("capabilities_count").unwrap(), "100");
}

// -- Decision id format -------------------------------------------------------

#[test]
fn decision_id_format_contains_decision_keyword() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-did", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.decision_id.contains("decision"),
        "decision_id should contain 'decision': {}",
        result.decision_id
    );
}

#[test]
fn decision_id_differs_from_trace_id() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-diff-ids", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_ne!(result.trace_id, result.decision_id);
}

// -- Source label format ------------------------------------------------------

#[test]
fn source_label_starts_with_ext_prefix() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("my-ext-id", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.source_label.starts_with("ext:"),
        "source_label should start with 'ext:': {}",
        result.source_label
    );
    assert!(result.source_label.contains("my-ext-id"));
}

// -- Execution value consistency across loss presets ---------------------------

#[test]
fn execution_value_same_across_all_presets() {
    let presets = [
        LossMatrixPreset::Balanced,
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Permissive,
    ];
    let values: Vec<String> = presets
        .into_iter()
        .map(|p| {
            let config = OrchestratorConfig {
                loss_matrix_preset: p,
                ..OrchestratorConfig::default()
            };
            let mut orch = ExecutionOrchestrator::new(config);
            let pkg = simple_package("ext-val-preset", "42");
            orch.execute(&pkg).expect("execute").execution_value
        })
        .collect();
    assert_eq!(values[0], values[1]);
    assert_eq!(values[1], values[2]);
}

// -- Instructions executed positive for valid source --------------------------

#[test]
fn instructions_executed_positive_for_valid_source() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-inst", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(
        result.instructions_executed > 0,
        "should execute at least one instruction"
    );
}

// -- Lowering events and witnesses populated ----------------------------------

#[test]
fn lowering_events_nonempty_for_valid_source() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-lev", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(!result.lowering_events.is_empty());
}

#[test]
fn lowering_witnesses_nonempty_for_valid_source() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-lwit", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert!(!result.lowering_witnesses.is_empty());
}

// -- Risk state populated -----------------------------------------------------

#[test]
fn risk_state_debug_format_nonempty() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-risk-dbg", "42");
    let result = orch.execute(&pkg).expect("execute");
    let debug = format!("{:?}", result.risk_state);
    assert!(!debug.is_empty());
}

// -- ExtensionPackage serde JSON field names -----------------------------------

#[test]
fn extension_package_json_contains_source_file_when_some() {
    let pkg = ExtensionPackage {
        extension_id: "ext-sf-json".to_string(),
        source: "42".to_string(),
        source_file: Some("app.js".to_string()),
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let json = serde_json::to_string(&pkg).unwrap();
    assert!(json.contains("\"source_file\""));
    assert!(json.contains("app.js"));
}

// -- Multiple OrchestratorError variants display distinctness ------------------

#[test]
fn orchestrator_error_empty_source_and_empty_id_display_differ() {
    let e1 = OrchestratorError::EmptySource;
    let e2 = OrchestratorError::EmptyExtensionId;
    assert_ne!(e1.to_string(), e2.to_string());
}

// -- Config parse_goal Script is default --------------------------------------

#[test]
fn orchestrator_config_default_parse_goal_is_script() {
    let config = OrchestratorConfig::default();
    assert_eq!(config.parse_goal, ParseGoal::Script);
}

// -- OrchestratorResult debug -------------------------------------------------

#[test]
fn orchestrator_result_debug_is_nonempty() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-res-dbg", "42");
    let result = orch.execute(&pkg).expect("execute");
    let debug = format!("{result:?}");
    assert!(!debug.is_empty());
    assert!(debug.contains("ext-res-dbg"));
}

// -- Epoch zero ---------------------------------------------------------------

#[test]
fn epoch_zero_propagates_to_result() {
    let config = OrchestratorConfig {
        epoch: SecurityEpoch::from_raw(0),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);
    let pkg = simple_package("ext-epoch-zero", "42");
    let result = orch.execute(&pkg).expect("execute");
    assert_eq!(result.epoch, SecurityEpoch::from_raw(0));
}

// -- Evidence hash nonempty ---------------------------------------------------

#[test]
fn evidence_entry_evidence_hash_nonempty() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-ehash", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(!entry.evidence_hash.is_empty());
}

// -- Chosen action name nonempty ----------------------------------------------

#[test]
fn evidence_entry_chosen_action_name_nonempty() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-ca-name", "42");
    let result = orch.execute(&pkg).expect("execute");
    let entry = &result.evidence_entries[0];
    assert!(!entry.chosen_action.action_name.is_empty());
}

// -- LossMatrixPreset Eq trait ------------------------------------------------

#[test]
fn loss_matrix_preset_eq_reflexive() {
    assert_eq!(LossMatrixPreset::Balanced, LossMatrixPreset::Balanced);
    assert_eq!(
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Conservative
    );
    assert_eq!(LossMatrixPreset::Permissive, LossMatrixPreset::Permissive);
}

#[test]
fn loss_matrix_preset_ne_across_variants() {
    assert_ne!(LossMatrixPreset::Balanced, LossMatrixPreset::Conservative);
    assert_ne!(LossMatrixPreset::Balanced, LossMatrixPreset::Permissive);
    assert_ne!(LossMatrixPreset::Conservative, LossMatrixPreset::Permissive);
}

// -- SourceIngestionSummary hashes are deterministic ---------------------------

#[test]
fn source_ingestion_hashes_deterministic_across_runs() {
    let mut orch1 = ExecutionOrchestrator::with_defaults();
    let mut orch2 = ExecutionOrchestrator::with_defaults();
    let pkg = simple_package("ext-si-det", "42");

    let r1 = orch1.execute(&pkg).expect("first");
    let r2 = orch2.execute(&pkg).expect("second");

    assert_eq!(
        r1.source_ingestion.original_source_hash,
        r2.source_ingestion.original_source_hash
    );
    assert_eq!(
        r1.source_ingestion.normalized_source_hash,
        r2.source_ingestion.normalized_source_hash
    );
}

// =========================================================================
// bd-8mgzb: declared module-root contract for nested entrypoints
// =========================================================================

/// A nested entrypoint importing from an ancestor directory INSIDE the
/// declared root must resolve (the franken_node tc::path::0004 shape).
#[test]
fn declared_module_root_allows_nested_entrypoint_parent_import_bd_8mgzb() {
    let root = tempfile::tempdir().expect("module root tempdir");
    let nested = root.path().join("nested");
    std::fs::create_dir(&nested).expect("nested dir");
    std::fs::write(
        root.path().join("_support.mjs"),
        "export const v = \"support-ok\";\n",
    )
    .expect("support module");
    let entry = nested.join("entry.mjs");
    std::fs::write(
        &entry,
        "import { v } from \"../_support.mjs\";\nconsole.log(v);\n",
    )
    .expect("entry module");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package(
            "ext-module-root-parent-import",
            &std::fs::read_to_string(&entry).expect("read entry"),
        );
        package.source_file = Some(entry.display().to_string());
        package.module_root = Some(root.path().display().to_string());
        package.capabilities.push("module_load".to_string());

        let result = ExecutionOrchestrator::new(config)
            .execute(&package)
            .unwrap_or_else(|error| {
                panic!("{lane:?} parent import within declared root failed: {error}")
            });
        assert_eq!(result.console_output.len(), 1, "{lane:?}");
        assert_eq!(result.console_output[0].message, "support-ok", "{lane:?}");
    }
}

/// Non-escape regression: WITHOUT a declared root the same layout keeps the
/// fail-closed entrypoint-parent containment.
#[test]
fn default_module_root_still_refuses_parent_import_bd_8mgzb() {
    let root = tempfile::tempdir().expect("module root tempdir");
    let nested = root.path().join("nested");
    std::fs::create_dir(&nested).expect("nested dir");
    std::fs::write(
        root.path().join("_support.mjs"),
        "export const v = \"support-ok\";\n",
    )
    .expect("support module");
    let entry = nested.join("entry.mjs");
    std::fs::write(
        &entry,
        "import { v } from \"../_support.mjs\";\nconsole.log(v);\n",
    )
    .expect("entry module");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package(
            "ext-module-root-default-refusal",
            &std::fs::read_to_string(&entry).expect("read entry"),
        );
        package.source_file = Some(entry.display().to_string());
        package.capabilities.push("module_load".to_string());

        let error = ExecutionOrchestrator::new(config)
            .execute(&package)
            .expect_err("parent import without a declared root must be refused");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::Other(reason),
                    ..
                }) if reason.contains("escapes module root")
            ),
            "{lane:?}: unexpected error {error}"
        );
    }
}

// =========================================================================
// bd-rff5g: host-declared CommonJS entry
// =========================================================================

fn commonjs_entry_package(
    root: &std::path::Path,
    entry: &std::path::Path,
    id: &str,
) -> ExtensionPackage {
    let mut package = simple_package(id, &std::fs::read_to_string(entry).expect("read entry"));
    package.source_file = Some(entry.display().to_string());
    package.module_root = Some(root.display().to_string());
    package.capabilities.push("module_load".to_string());
    package.capabilities.push("builtin".to_string());
    package
}

/// `process.nextTick` and `queueMicrotask` need the timer grant.
fn commonjs_job_package(
    root: &std::path::Path,
    entry: &std::path::Path,
    id: &str,
) -> ExtensionPackage {
    let mut package = commonjs_entry_package(root, entry, id);
    package.capabilities.push("timer".to_string());
    package
}

fn console_lines(
    result: &frankenengine_engine::execution_orchestrator::OrchestratorResult,
) -> Vec<String> {
    result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect()
}

/// A CommonJS entry requires a sibling `.js` module by relative path, reads
/// `__dirname`, and still gets `require('path')` lowered through the builtin
/// recognizer rather than the runtime loader (which has no builtin objects).
#[test]
fn commonjs_entry_requires_relative_modules_and_keeps_builtins_bd_rff5g() {
    let root = tempfile::tempdir().expect("module root tempdir");
    std::fs::create_dir(root.path().join("lib")).expect("lib dir");
    std::fs::write(
        root.path().join("lib").join("math.js"),
        "module.exports = { add: (a, b) => a + b };\n",
    )
    .expect("math module");
    let entry = root.path().join("app.js");
    std::fs::write(
        &entry,
        "const math = require('./lib/math');\n\
         const path = require('path');\n\
         console.log(String(math.add(2, 3)));\n\
         console.log(path.join('a', 'b'));\n\
         console.log(typeof __dirname);\n",
    )
    .expect("entry");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let result = ExecutionOrchestrator::new(config)
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "ext-cjs-entry",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: CommonJS entry failed: {error}"));
        assert_eq!(console_lines(&result), ["5", "a/b", "string"], "{lane:?}");
    }
}

#[test]
fn commonjs_checkpoint_observes_loaded_exports_and_restored_callers() {
    let root = tempfile::tempdir().unwrap();
    write_tree(
        root.path(),
        &[
            (
                "app.cjs",
                r#"
process.nextTick(() => console.log("entry", module.loaded));
const prices = require("./lib/prices.cjs");
console.log("got", prices.price);
prices.price = 21;
try { require("./bad.cjs"); } catch (e) { console.log("caught", e.message); }
console.log("return");
"#,
            ),
            (
                "lib/prices.cjs",
                r#"
console.log("dep", module.loaded);
module.exports = { price: 17 };
process.nextTick(() => console.log("queued", module.loaded, module.exports.price, require("./tax.cjs")));
Promise.resolve().then(() => console.log("promise", module.loaded));
"#,
            ),
            ("lib/tax.cjs", "module.exports = 42;"),
            (
                "bad.cjs",
                r#"process.nextTick(() => console.log("failed", module.loaded));
throw new Error("dependency");"#,
            ),
        ],
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute(&commonjs_job_package(
                root.path(),
                &root.path().join("app.cjs"),
                "ext-cjs-checkpoint",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(
            console_lines(&result),
            [
                "dep false",
                "got 17",
                "caught dependency",
                "return",
                "entry true",
                "queued true 21 42",
                "failed false",
                "promise true"
            ],
            "{lane:?}"
        );
    }
}

#[test]
fn synchronous_require_does_not_reenter_the_job_queue_from_a_callback() {
    let root = tempfile::tempdir().unwrap();
    write_tree(
        root.path(),
        &[
            (
                "app.cjs",
                r#"
process.nextTick(() => {
    console.log("enter");
    const dep = require("./outer.mjs");
    console.log("return", dep.price);
});
process.nextTick(() => console.log("second"));
"#,
            ),
            (
                "outer.mjs",
                r#"export { price } from "./inner.mjs"; console.log("outer");"#,
            ),
            (
                "inner.mjs",
                r#"
export const price = 42;
console.log("inner");
process.nextTick(() => console.log("nested"));
queueMicrotask(() => console.log("micro"));
"#,
            ),
        ],
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        });
        let result = orchestrator
            .execute(&commonjs_job_package(
                root.path(),
                &root.path().join("app.cjs"),
                "ext-sync-require-jobs",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(
            console_lines(&result),
            [
                "enter",
                "inner",
                "outer",
                "return 42",
                "second",
                "nested",
                "micro"
            ],
            "{lane:?}"
        );
    }
}

#[test]
fn commonjs_uncaught_failure_preserves_the_first_throw_and_stops_queued_work() {
    for (name, entry, expected) in [
        (
            "entry",
            r#"process.nextTick(() => console.log("never"));
queueMicrotask(() => console.log("never"));
console.log("entry"); throw new Error("first-fault");"#,
            &["entry"][..],
        ),
        (
            "tick",
            r#"process.nextTick(() => { console.log("tick"); throw new Error("first-fault"); });
process.nextTick(() => { console.log("never"); throw new Error("second-fault"); });
Promise.resolve().then(() => console.log("never"));"#,
            &["tick"][..],
        ),
        (
            "micro",
            r#"queueMicrotask(() => { console.log("micro"); throw new Error("first-fault"); });
queueMicrotask(() => console.log("never"));"#,
            &["micro"][..],
        ),
        (
            "dependency",
            r#"try { require("./dep.cjs"); console.log("returned"); }
catch (e) { console.log("wrong catch"); }
process.nextTick(() => console.log("never"));"#,
            &["returned", "job"][..],
        ),
    ] {
        let root = tempfile::tempdir().unwrap();
        write_tree(
            root.path(),
            &[
                ("app.cjs", entry),
                (
                    "dep.cjs",
                    r#"process.nextTick(() => { console.log("job"); throw new Error("first-fault"); });"#,
                ),
            ],
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                commonjs_entry: true,
                ..OrchestratorConfig::default()
            });
            let error = orchestrator
                .execute(&commonjs_job_package(
                    root.path(),
                    &root.path().join("app.cjs"),
                    "ext-cjs-job-failure",
                ))
                .expect_err("uncaught failure")
                .to_string();
            assert!(error.contains("first-fault"), "{name} {lane:?}: {error}");
            assert!(!error.contains("second-fault"), "{name} {lane:?}: {error}");
            assert_eq!(
                failed_console_lines(&orchestrator),
                expected,
                "{name} {lane:?}"
            );
        }
    }
}

/// Each step of the CommonJS entry contract on its own, reported together so
/// a failure names the step rather than only the first symptom.
#[test]
fn commonjs_entry_contract_steps_bd_rff5g() {
    let root = tempfile::tempdir().expect("module root tempdir");
    std::fs::create_dir(root.path().join("lib")).expect("lib dir");
    std::fs::write(
        root.path().join("lib").join("math.js"),
        "module.exports = { add: (a, b) => a + b };\n",
    )
    .expect("math module");
    std::fs::write(root.path().join("dep.cjs"), "module.exports = 41;\n").expect("dep");
    let steps = [
        ("require-type", "console.log(typeof require);", "function"),
        ("dirname-type", "console.log(typeof __dirname);", "string"),
        (
            "module-exports-type",
            "console.log(typeof module.exports);",
            "object",
        ),
        (
            "cjs-dep",
            "console.log(String(require('./dep.cjs') + 1));",
            "42",
        ),
        (
            "js-dep-type",
            "console.log(typeof require('./lib/math'));",
            "object",
        ),
        (
            "js-dep-member",
            "console.log(typeof require('./lib/math').add);",
            "function",
        ),
        // Builtin aliases are recognized from their call uses; a non-call use
        // such as `typeof path.join` needs runtime builtin module objects
        // (engine bd-305gi) and is not part of this contract yet.
        (
            "path-builtin",
            "const path = require('path');\nconsole.log(path.join('x', 'y'));",
            "x/y",
        ),
    ];
    let mut report = Vec::new();
    for (name, source, expected) in steps {
        let entry = root.path().join(format!("{name}.js"));
        std::fs::write(&entry, source).expect("entry");
        let config = OrchestratorConfig {
            force_lane: Some(LaneChoice::QuickJs),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let outcome = ExecutionOrchestrator::new(config).execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "ext-cjs-steps",
        ));
        let observed = match &outcome {
            Ok(result) => console_lines(result).join("|"),
            Err(error) => format!("ERROR {error}"),
        };
        if observed != expected {
            report.push(format!(
                "{name}: expected {expected:?}, observed {observed:?}"
            ));
        }
    }
    assert!(report.is_empty(), "{}", report.join("\n"));
}

/// The opt-in is the host's: the same entry lowered as an ordinary script
/// keeps `require` an ambient identifier and is refused at lowering.
#[test]
fn script_entry_without_commonjs_opt_in_still_refuses_require_bd_rff5g() {
    let root = tempfile::tempdir().expect("module root tempdir");
    std::fs::write(root.path().join("dep.cjs"), "module.exports = 1;\n").expect("dep");
    let entry = root.path().join("app.js");
    std::fs::write(&entry, "console.log(String(require('./dep.cjs')));\n").expect("entry");

    let error = ExecutionOrchestrator::new(OrchestratorConfig::default())
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "ext-script-entry",
        ))
        .expect_err("a plain script entry must not reach the module loader");
    assert!(
        error.to_string().contains("ambient authority"),
        "unexpected error {error}"
    );
}

/// A source declaration of `require` is never mistaken for Node's: the
/// builtin recognizer stays off both for a parameter that shadows the
/// wrapper binding and for a root-level redeclaration.
#[test]
fn commonjs_entry_user_declared_require_is_not_a_builtin_loader_bd_rff5g() {
    let root = tempfile::tempdir().expect("module root tempdir");
    let cases = [
        (
            "param.js",
            "function load(require) { return require('path'); }\n\
             console.log(typeof load(function (name) { return 'fake:' + name; }));\n",
            "string",
        ),
        (
            "root.js",
            "var require = function (name) { return 'mine:' + name; };\n\
             console.log(require('path'));\n",
            "mine:path",
        ),
    ];
    for (file, source, expected) in cases {
        let entry = root.path().join(file);
        std::fs::write(&entry, source).expect("entry");
        let config = OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let result = ExecutionOrchestrator::new(config)
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "ext-cjs-shadow",
            ))
            .unwrap_or_else(|error| panic!("{file}: {error}"));
        assert_eq!(console_lines(&result), [expected], "{file}");
    }
}

// =========================================================================
// Console output printed before a failure is not lost
// =========================================================================

fn failed_console_lines(orchestrator: &ExecutionOrchestrator) -> Vec<String> {
    orchestrator
        .last_failed_console_output()
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

/// A program that prints and then throws keeps what it printed, on both
/// lanes; a later successful execution on the same orchestrator reports its
/// own output and no leftover failure output.
#[test]
fn failed_execution_keeps_console_output_printed_before_the_throw() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let error = orchestrator
            .execute(&simple_package(
                "ext-console-before-throw",
                "console.log(\"before\");\nthrow new Error(\"boom\");\n",
            ))
            .expect_err("an uncaught throw fails the execution");
        assert_eq!(
            failed_console_lines(&orchestrator),
            ["before"],
            "{lane:?}: {error}"
        );

        let result = orchestrator
            .execute(&simple_package(
                "ext-console-after-throw",
                "console.log(\"after\");\n",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: follow-up run failed: {error}"));
        assert_eq!(console_lines(&result), ["after"], "{lane:?}");
        assert!(
            failed_console_lines(&orchestrator).is_empty(),
            "{lane:?}: a completed run must not report the earlier failure's output"
        );
    }
}

/// Console output past the run's budget fails the run on both lanes instead of
/// being dropped silently, a JS `catch` cannot swallow that failure, and what
/// was printed before the budget ran out is kept in order.
#[test]
fn console_output_over_budget_fails_the_run_and_keeps_the_head() {
    // Nine 1 MiB lines cross the default 8 MiB console byte budget on the
    // ninth line, long before any instruction or memory budget.
    let source = "const line = \"x\".repeat(1048576);\n\
                  try {\n\
                    for (let i = 0; i < 9; i++) { console.log(line); }\n\
                  } catch (error) {\n\
                    console.log(\"caught\");\n\
                  }\n";
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let error = orchestrator
            .execute(&ExtensionPackage {
                capabilities: vec!["builtin".to_string()],
                ..simple_package("ext-console-budget", source)
            })
            .expect_err("console output over budget must fail the run");
        assert!(
            error
                .to_string()
                .contains("console output budget exceeded: 9 entries"),
            "{lane:?}: {error}"
        );
        let lines = failed_console_lines(&orchestrator);
        assert_eq!(lines.len(), 8, "{lane:?}");
        assert!(
            lines.iter().all(|line| line.len() == 1_048_576),
            "{lane:?}: the catch block must not have run"
        );
    }
}

/// bd-my9hk: `process.exit(code)` ends the run at once with that exit code, as
/// in Node: nothing after it runs, not even a `finally` block or a pending
/// timer, and `catch` cannot intercept it. `process.exitCode` sets the code a
/// normal completion reports.
#[test]
fn process_exit_and_exit_code_end_the_run_with_the_requested_code() {
    let cases: [(&str, Option<i32>, &[&str]); 12] = [
        (
            "Promise.resolve().then(() => { process.exit(8); });\nsetTimeout(() => { console.log(\"late\"); }, 5);\n",
            Some(8),
            &[],
        ),
        (
            "(async () => { await null; process.exit(10); })();\nconsole.log(\"sync\");\n",
            Some(10),
            &["sync"],
        ),
        (
            "console.log(\"a\");\nprocess.exit(3);\nconsole.log(\"b\");\n",
            Some(3),
            &["a"],
        ),
        (
            "setTimeout(() => { console.log(\"timer\"); }, 0);\nprocess.exit();\n",
            Some(0),
            &[],
        ),
        (
            "try { process.exit(4); } finally { console.log(\"finally\"); }\n",
            Some(4),
            &[],
        ),
        (
            "try { process.exit(5); } catch (e) { console.log(\"caught\"); }\n",
            Some(5),
            &[],
        ),
        (
            "setTimeout(() => { process.exit(6); }, 1);\nsetTimeout(() => { console.log(\"late\"); }, 50);\n",
            Some(6),
            &[],
        ),
        (
            "function main() { if (true) { process.exit(9); } }\nmain();\nconsole.log(\"unreachable\");\n",
            Some(9),
            &[],
        ),
        (
            "process.exitCode = 7;\nconsole.log(\"done\");\n",
            Some(7),
            &["done"],
        ),
        ("process.exitCode = 2;\nprocess.exit();\n", Some(2), &[]),
        (
            "try { process.exit(\"x\"); } catch (e) { console.log(e.name); }\n",
            None,
            &["TypeError"],
        ),
        ("console.log(\"plain\");\n", None, &["plain"]),
    ];
    for (source, expected_code, expected_lines) in cases {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let result = orchestrator
                .execute(&ExtensionPackage {
                    capabilities: vec!["builtin".to_string(), "timer".to_string()],
                    ..simple_package("ext-process-exit", source)
                })
                .unwrap_or_else(|error| panic!("{lane:?} {source}: {error}"));
            assert_eq!(result.exit_code, expected_code, "{lane:?} {source}");
            assert_eq!(console_lines(&result), expected_lines, "{lane:?} {source}");
        }
    }
}

/// bd-my9hk: under the trusted process-shape grant, `process.argv` is the argv
/// the host set (the same array on every read) and an empty array when it set
/// none. Setting argv grants nothing: under the deny-all default the read is
/// still refused at lowering (bd-xewby).
#[test]
fn process_argv_is_the_argv_the_host_set_under_the_trusted_grant() {
    use frankenengine_engine::lowering_pipeline::AmbientAuthorityGrant;
    use frankenengine_engine::runtime_config::RuntimeConfig;

    let source = "console.log(process.argv.slice(2).join(\",\"));\n\
                  console.log(process.argv.length);\n\
                  console.log(process.argv === process.argv);\n";
    let argv = vec![
        "/usr/local/bin/franken-node".to_string(),
        "/app/main.js".to_string(),
        "alpha".to_string(),
        "beta".to_string(),
    ];
    let package = |id: &str| ExtensionPackage {
        capabilities: vec!["builtin".to_string()],
        ..simple_package(id, source)
    };
    let trusted = || {
        ExecutionOrchestrator::new_with_runtime_config_and_ambient_authority_grant(
            OrchestratorConfig::default(),
            RuntimeConfig::default(),
            AmbientAuthorityGrant::TrustedProcessShape,
        )
    };

    let mut orchestrator = trusted();
    orchestrator.set_process_argv(argv.clone());
    let result = orchestrator
        .execute(&package("ext-process-argv"))
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(console_lines(&result), ["alpha,beta", "4", "true"]);

    let result = trusted()
        .execute(&package("ext-process-argv-unset"))
        .unwrap_or_else(|error| panic!("{error}"));
    assert_eq!(console_lines(&result), ["", "0", "true"]);

    let mut untrusted = ExecutionOrchestrator::new(OrchestratorConfig::default());
    untrusted.set_process_argv(argv);
    let error = untrusted
        .execute(&package("ext-process-argv-denied"))
        .expect_err("deny-all lowering must still refuse process.argv");
    assert!(
        error.to_string().contains("ambient authority violation"),
        "{error}"
    );
}

/// An exception thrown in a timer or immediate callback ends the run like
/// Node's uncaught exception (bd-xzemw): the run fails with the thrown error,
/// later callbacks never run, and what was printed before is kept.
#[test]
fn uncaught_exception_in_a_timer_or_immediate_callback_fails_the_run() {
    for (kind, schedule) in [
        (
            "timer",
            "setTimeout(() => { throw new Error(\"boom\"); }, 1);",
        ),
        (
            "immediate",
            "setImmediate(() => { throw new Error(\"boom\"); });",
        ),
    ] {
        let source = format!(
            "console.log(\"before\");\n{schedule}\nsetTimeout(() => {{ console.log(\"after\"); }}, 50);\n"
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let error = orchestrator
                .execute(&ExtensionPackage {
                    capabilities: vec!["builtin".to_string(), "timer".to_string()],
                    ..simple_package("ext-async-throw", &source)
                })
                .expect_err("an exception escaping a callback must fail the run");
            assert!(
                error.to_string().contains("boom"),
                "{kind} {lane:?}: {error}"
            );
            assert_eq!(
                failed_console_lines(&orchestrator),
                ["before"],
                "{kind} {lane:?}: later callbacks must not run"
            );
        }
    }
}

/// A Promise rejected with nothing handling it by the end of its tick fails
/// the run like Node's default `--unhandled-rejections=throw` (bd-xzemw):
/// the error surfaces, later timers never run, and earlier output is kept.
#[test]
fn unhandled_promise_rejection_fails_the_run() {
    for (source, needle) in [
        (
            "console.log(\"before\");\nPromise.reject(new Error(\"boom\"));\nsetTimeout(() => { console.log(\"after\"); }, 10);\n",
            "boom",
        ),
        (
            "console.log(\"before\");\n(async () => { throw new TypeError(\"bad async\"); })();\n",
            "bad async",
        ),
        (
            "console.log(\"before\");\nPromise.resolve().then(() => { throw new Error(\"in then\"); });\n",
            "in then",
        ),
        (
            "console.log(\"before\");\nnew Promise((resolve, reject) => { setTimeout(() => { reject(new Error(\"late\")); }, 5); });\nsetTimeout(() => { console.log(\"after\"); }, 50);\n",
            "late",
        ),
    ] {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let error = orchestrator
                .execute(&ExtensionPackage {
                    capabilities: vec!["builtin".to_string(), "timer".to_string()],
                    ..simple_package("ext-unhandled-rejection", source)
                })
                .expect_err("an unhandled rejection must fail the run");
            assert!(
                error.to_string().contains(needle),
                "{lane:?} {source}: {error}"
            );
            assert_eq!(
                failed_console_lines(&orchestrator),
                ["before"],
                "{lane:?} {source}"
            );
        }
    }
}

/// Rejections that the program handles, however late within the tick, and
/// rejections a combinator or an adopting Promise observes, never fail the
/// run (no false positives from the bd-xzemw check).
#[test]
fn handled_promise_rejections_do_not_fail_the_run() {
    for (source, expected) in [
        (
            "Promise.reject(new Error(\"x\")).catch((e) => { console.log(\"caught \" + e.message); });\n",
            vec!["caught x"],
        ),
        (
            "async function f() { throw new Error(\"y\"); }\n(async () => { try { await f(); } catch (e) { console.log(\"caught \" + e.message); } })();\n",
            vec!["caught y"],
        ),
        (
            "Promise.all([Promise.reject(new Error(\"a\")), new Promise((resolve, reject) => { setTimeout(() => { reject(new Error(\"b\")); }, 1); })]).catch((e) => { console.log(\"all \" + e.message); });\n",
            vec!["all a"],
        ),
        (
            "Promise.allSettled([Promise.reject(1), Promise.resolve(2)]).then((results) => { console.log(results.map((r) => r.status).join(\",\")); });\n",
            vec!["rejected,fulfilled"],
        ),
        (
            "Promise.race([new Promise((resolve, reject) => { setTimeout(() => { reject(new Error(\"slow\")); }, 5); }), Promise.resolve(\"fast\")]).then((v) => { console.log(v); });\n",
            vec!["fast"],
        ),
        (
            "async function g() { return Promise.reject(new Error(\"adopted\")); }\ng().catch((e) => { console.log(\"caught \" + e.message); });\n",
            vec!["caught adopted"],
        ),
        (
            "const p = Promise.reject(new Error(\"z\"));\np.then(() => {}, () => { console.log(\"handled\"); });\n",
            vec!["handled"],
        ),
        (
            "Promise.reject(new Error(\"f\")).finally(() => { console.log(\"fin\"); }).catch(() => { console.log(\"c\"); });\n",
            vec!["fin", "c"],
        ),
    ] {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                force_lane: Some(lane),
                ..OrchestratorConfig::default()
            });
            let result = orchestrator
                .execute(&ExtensionPackage {
                    capabilities: vec!["builtin".to_string(), "timer".to_string()],
                    ..simple_package("ext-handled-rejection", source)
                })
                .unwrap_or_else(|error| panic!("{lane:?} {source}: {error}"));
            assert_eq!(console_lines(&result), expected, "{lane:?} {source}");
        }
    }
}

/// Output printed by a CommonJS entry and by the module it requires survives
/// when that module throws, since both run in the same interpreter.
#[test]
fn failed_commonjs_require_keeps_console_output_of_entry_and_dependency() {
    let root = tempfile::tempdir().expect("module root tempdir");
    std::fs::write(
        root.path().join("bad.js"),
        "console.log(\"in dep\");\nthrow new Error(\"dep failed\");\n",
    )
    .expect("dependency");
    let entry = root.path().join("app.js");
    std::fs::write(
        &entry,
        "console.log(\"before\");\nrequire('./bad');\nconsole.log(\"unreachable\");\n",
    )
    .expect("entry");

    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    });
    let error = orchestrator
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "ext-cjs-dep-throws",
        ))
        .expect_err("a throwing dependency fails the entry");
    assert_eq!(
        failed_console_lines(&orchestrator),
        ["before", "in dep"],
        "{error}"
    );
}

// =========================================================================
// bd-4dme3: Node's CommonJS package resolution
// =========================================================================

fn write_tree(root: &std::path::Path, files: &[(&str, &str)]) {
    for (path, contents) in files {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture dir");
        std::fs::write(&path, contents).expect("fixture file");
    }
}

/// A `node_modules` tree laid out the way npm installs one, exercising each
/// resolution rule an ordinary package relies on.
const NODE_MODULES_FIXTURE: &[(&str, &str)] = &[
    (
        "node_modules/main-only/package.json",
        r#"{"name": "main-only", "main": "lib/entry"}"#,
    ),
    (
        "node_modules/main-only/lib/entry.js",
        "module.exports = { kind: 'main' };\n",
    ),
    (
        "node_modules/with-exports/package.json",
        r#"{
            "name": "with-exports",
            "exports": {
                ".": {"import": "./esm.mjs", "require": "./cjs.js", "default": "./fallback.js"},
                "./feature": "./feature.js",
                "./utils/*": "./src/utils/*.js",
                "./internal/*": null
            }
        }"#,
    ),
    (
        "node_modules/with-exports/cjs.js",
        "module.exports = 'require-condition';\n",
    ),
    (
        "node_modules/with-exports/esm.mjs",
        "export default 'import-condition';\n",
    ),
    (
        "node_modules/with-exports/fallback.js",
        "module.exports = 'default-condition';\n",
    ),
    (
        "node_modules/with-exports/feature.js",
        "module.exports = 'feature';\n",
    ),
    (
        "node_modules/with-exports/src/utils/strings.js",
        "module.exports = 'pattern:strings';\n",
    ),
    (
        "node_modules/with-exports/internal/hidden.js",
        "module.exports = 'leaked';\n",
    ),
    (
        "node_modules/@scope/pkg/index.js",
        "module.exports = 'scoped-index';\n",
    ),
    (
        "node_modules/data-pkg/package.json",
        r#"{"name": "data-pkg", "main": "data.json"}"#,
    ),
    (
        "node_modules/data-pkg/data.json",
        r#"{"answer": 42, "list": [1, 2]}"#,
    ),
    (
        "node_modules/outer/index.js",
        "module.exports = 'outer+' + require('inner');\n",
    ),
    ("node_modules/inner/index.js", "module.exports = 'inner';\n"),
    (
        "node_modules/path/index.js",
        "module.exports = { join: () => 'impostor' };\n",
    ),
    ("config.json", r#"{"name": "cfg"}"#),
];

/// A CommonJS entry loads installed packages the way Node does: `main`
/// (extension appended), the `require` condition of an `exports` map ahead of
/// `default`, exported subpaths and `*` patterns, a scoped package's index,
/// JSON modules, and a hoisted dependency found by walking up from the
/// requiring package; a core module name is never shadowed by a package.
#[test]
fn commonjs_entry_resolves_installed_packages_like_node_bd_4dme3() {
    let root = tempfile::tempdir().expect("module root tempdir");
    write_tree(root.path(), NODE_MODULES_FIXTURE);
    let entry = root.path().join("app.js");
    std::fs::write(
        &entry,
        "console.log(require('main-only').kind);\n\
         console.log(require('with-exports'));\n\
         console.log(require('with-exports/feature'));\n\
         console.log(require('with-exports/utils/strings'));\n\
         console.log(require('@scope/pkg'));\n\
         const data = require('data-pkg');\n\
         console.log(String(data.answer + data.list.length));\n\
         console.log(require('./config').name);\n\
         console.log(require('outer'));\n\
         const path = require('path');\n\
         console.log(path.join('a', 'b'));\n",
    )
    .expect("entry");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let result = ExecutionOrchestrator::new(config)
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "ext-node-modules",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: installed packages failed: {error}"));
        assert_eq!(
            console_lines(&result),
            [
                "main",
                "require-condition",
                "feature",
                "pattern:strings",
                "scoped-index",
                "44",
                "cfg",
                "outer+inner",
                "a/b",
            ],
            "{lane:?}"
        );
    }
}

#[test]
fn commonjs_executes_node_extension_precedence_without_implicit_cjs_or_mjs() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            ("value.js", "module.exports = 'js';"),
            ("value.cjs", "module.exports = 'explicit-cjs';"),
            ("value.mjs", "export const value = 'explicit-mjs';"),
            ("dir/index.js", "module.exports = 'index-js';"),
            ("dir/index.cjs", "module.exports = 'wrong-index-cjs';"),
            ("data.json", "42"),
            ("data.cjs", "module.exports = 'wrong-data-cjs';"),
            ("only.cjs", "module.exports = 'must name the extension';"),
            (
                "entry.cjs",
                "console.log(require('./value'));\n\
            console.log(require('./dir'));\n\
            console.log(require('./data'));\n\
            console.log(require('./value.cjs'));\n\
            console.log(require('./value.mjs').value);\n\
            try { require('./only'); } catch (error) { console.log(error.code); }",
            ),
        ],
    );
    let entry = root.path().join("entry.cjs");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        })
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "node-file-precedence",
        ))
        .unwrap_or_else(|error| panic!("{lane:?}: Node file precedence failed: {error}"));
        assert_eq!(
            console_lines(&result),
            [
                "js",
                "index-js",
                "42",
                "explicit-cjs",
                "explicit-mjs",
                "MODULE_NOT_FOUND",
            ],
            "{lane:?}"
        );
    }
}

#[test]
fn commonjs_native_addons_are_refused_before_source_reads_and_cache_insertion() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            // Valid JavaScript deliberately masquerades as a native addon. No
            // loader may parse it, execute its marker or select the sibling dir.
            (
                "addon.node",
                "console.log('addon-executed'); module.exports = 7;",
            ),
            (
                "addon/index.js",
                "console.log('directory-executed'); module.exports = 8;",
            ),
            (
                "node_modules/native-main/package.json",
                r#"{"main":"entry"}"#,
            ),
            (
                "node_modules/native-main/entry.node",
                "console.log('main-addon-executed');",
            ),
            (
                "node_modules/native-main/index.js",
                "console.log('main-fallback-executed');",
            ),
            (
                "node_modules/native-index/index.node",
                "console.log('index-addon-executed');",
            ),
            (
                "node_modules/native-url/package.json",
                r#"{"exports":"./entry.node?variant#fragment"}"#,
            ),
            (
                "node_modules/native-url/entry.node",
                "console.log('url-addon-executed');",
            ),
            (
                "entry.mjs",
                "import 'native-url'; console.log('must not execute');",
            ),
            (
                "entry.cjs",
                "try { require('./addon'); } catch (error) { console.log(error.code); }\n\
            try { require('./addon.node'); } catch (error) { console.log(error.code); }\n\
            try { require('native-main'); } catch (error) { console.log(error.code); }\n\
            try { require('native-index'); } catch (error) { console.log(error.code); }\n\
            try { require('native-url'); } catch (error) { console.log(error.code); }\n\
            console.log('continued');",
            ),
        ],
    );
    let entry = root.path().join("entry.cjs");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        })
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "native-addon-refusal",
        ))
        .unwrap_or_else(|error| panic!("{lane:?}: native addon refusal failed: {error}"));
        assert_eq!(
            console_lines(&result),
            [
                "ERR_DLOPEN_DISABLED",
                "ERR_DLOPEN_DISABLED",
                "ERR_DLOPEN_DISABLED",
                "ERR_DLOPEN_DISABLED",
                "ERR_DLOPEN_DISABLED",
                "continued",
            ],
            "{lane:?}"
        );

        let error = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        })
        .execute(&commonjs_entry_package(
            root.path(),
            &root.path().join("entry.mjs"),
            "native-addon-url-refusal",
        ))
        .expect_err("URL query/fragment cannot disguise an ESM native addon target");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::NativeAddonUnsupported,
                    ..
                })
            ),
            "{lane:?}: unexpected addon error {error}"
        );
    }
}

#[test]
fn package_conditions_reach_both_lanes_and_every_module_load_form() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            (
                "package.json",
                r##"{"name":"self","exports":{"development":"./self-dev.cjs","default":"./self-prod.cjs"},"imports":{"#local":{"development":"./local-dev.cjs","default":"./local-prod.cjs"},"#external":"conditional"}}"##,
            ),
            ("self-dev.cjs", "module.exports = 'dev-self';"),
            ("self-prod.cjs", "module.exports = 'prod-self';"),
            ("local-dev.cjs", "module.exports = 'dev-local';"),
            ("local-prod.cjs", "module.exports = 'prod-local';"),
            (
                "node_modules/conditional/package.json",
                r#"{"exports":{"node":{"development":{"require":"./dev.cjs","import":"./dev.mjs"},"require":"./prod.cjs","import":"./prod.mjs"},"default":"./wrong.cjs"}}"#,
            ),
            (
                "node_modules/conditional/dev.cjs",
                "module.exports = 'dev-require';",
            ),
            (
                "node_modules/conditional/dev.mjs",
                "export default 'dev-import';",
            ),
            (
                "node_modules/conditional/prod.cjs",
                "module.exports = 'prod-require';",
            ),
            (
                "node_modules/conditional/prod.mjs",
                "export default 'prod-import';",
            ),
            (
                "node_modules/conditional/wrong.cjs",
                "module.exports = 'lost-node-condition';",
            ),
            (
                "entry.cjs",
                "console.log(require('conditional'));\n\
                 console.log(require('self'));\n\
                 console.log(require('#local'));\n\
                 console.log(require('#external'));\n\
                 import('conditional').then(module => console.log(module.default));",
            ),
            (
                "entry.mjs",
                "import value from 'conditional';\n\
                 import self from 'self';\n\
                 import local from '#local';\n\
                 import external from '#external';\n\
                 console.log(value); console.log(self); console.log(local); console.log(external);\n\
                 import('conditional').then(module => console.log(module.default));",
            ),
        ],
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for commonjs_entry in [true, false] {
            for development in [false, true] {
                let config = OrchestratorConfig {
                    force_lane: Some(lane),
                    commonjs_entry,
                    parse_goal: if commonjs_entry {
                        ParseGoal::Script
                    } else {
                        ParseGoal::Module
                    },
                    module_conditions: if development {
                        vec!["development".to_string(), "development".to_string()]
                    } else {
                        Vec::new()
                    },
                    ..OrchestratorConfig::default()
                };
                let entry = root.path().join(if commonjs_entry {
                    "entry.cjs"
                } else {
                    "entry.mjs"
                });
                let result = ExecutionOrchestrator::new(config)
                    .execute(&commonjs_entry_package(root.path(), &entry, "package-conditions"))
                    .unwrap_or_else(|error| {
                        panic!("{lane:?}, commonjs={commonjs_entry}, development={development}: {error}")
                    });
                let mode = if development { "dev" } else { "prod" };
                let style = if commonjs_entry { "require" } else { "import" };
                assert_eq!(
                    console_lines(&result),
                    [
                        format!("{mode}-{style}"),
                        format!("{mode}-self"),
                        format!("{mode}-local"),
                        format!("{mode}-{style}"),
                        format!("{mode}-import"),
                    ],
                    "{lane:?}, commonjs={commonjs_entry}, development={development}"
                );
            }
        }
    }
}

#[test]
fn package_conditions_reject_invalid_configuration_before_execution() {
    for module_conditions in [
        vec![String::new()],
        vec!["x".repeat(129)],
        vec!["development\nproduction".to_string()],
        vec!["dev".to_string(); 63],
    ] {
        let error = match ExecutionOrchestrator::try_new(OrchestratorConfig {
            module_conditions,
            ..OrchestratorConfig::default()
        }) {
            Ok(_) => panic!("invalid package conditions must not construct an orchestrator"),
            Err(error) => error,
        };
        assert!(matches!(
            error,
            OrchestratorError::InvalidModuleConditions { .. }
        ));
    }
    assert!(
        ExecutionOrchestrator::try_new(OrchestratorConfig {
            module_conditions: (0..62).map(|index| format!("{index:0>128}")).collect(),
            ..OrchestratorConfig::default()
        })
        .is_ok(),
        "the documented 62-condition, 128-byte boundary must be admitted"
    );
}

/// What a package does not export stays unreachable even when the file
/// exists, and a missing package is reported by name.
#[test]
fn commonjs_require_refuses_unexported_and_missing_packages_bd_4dme3() {
    let root = tempfile::tempdir().expect("module root tempdir");
    write_tree(root.path(), NODE_MODULES_FIXTURE);
    let missing = format!(
        "Cannot find module 'not-installed'\nRequire stack:\n- {}",
        root.path()
            .canonicalize()
            .unwrap()
            .join("missing.js")
            .display()
    );
    let cases = [
        ("unexported-file.js", "with-exports/cjs.js", "not exported"),
        (
            "excluded.js",
            "with-exports/internal/hidden",
            "not exported",
        ),
        ("missing.js", "not-installed", missing.as_str()),
    ];
    for (file, specifier, expected) in cases {
        let entry = root.path().join(file);
        std::fs::write(&entry, format!("console.log(require('{specifier}'));\n")).expect("entry");
        let config = OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        let error = ExecutionOrchestrator::new(config)
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "ext-node-modules-refused",
            ))
            .expect_err("the require must fail");
        let message = error.to_string();
        assert!(
            message.contains(&format!("'{specifier}'")) && message.contains(expected),
            "{file}: expected `{expected}` for `{specifier}`, got: {message}"
        );
    }
}

#[test]
fn module_imports_share_nearest_package_format_across_relative_and_bare_paths() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            ("package.json", r#"{"type":"module"}"#),
            ("common/package.json", r#"{"type":"commonjs"}"#),
            ("common/value.js", "module.exports = { value: 20 };"),
            (
                "node_modules/legacy/index.js",
                "module.exports = { value: 30 };",
            ),
            (
                "node_modules/esm/package.json",
                r#"{"type":"module","main":"./index.js"}"#,
            ),
            ("node_modules/esm/index.js", "export const value = 42;"),
            (
                "entry.mjs",
                "import a from './common/value.js'; import b from 'legacy'; import { value } from 'esm'; console.log(a.value + b.value + value);",
            ),
        ],
    );
    let entry = root.path().join("entry.mjs");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        })
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "mixed-module-format",
        ))
        .unwrap_or_else(|error| panic!("{lane:?}: mixed module formats failed: {error}"));
        assert_eq!(console_lines(&result), ["92"], "{lane:?}");
    }
}

#[test]
fn dynamic_import_obeys_a_relative_commonjs_package_scope() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            ("package.json", r#"{"type":"module"}"#),
            ("common/package.json", r#"{"type":"commonjs"}"#),
            ("common/value.js", "module.exports = { value: 20 };"),
            (
                "entry.mjs",
                "import('./common/value.js').then(m => console.log(m.default.value));",
            ),
        ],
    );
    let entry = root.path().join("entry.mjs");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        })
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "dynamic-module-format",
        ))
        .unwrap_or_else(|error| panic!("{lane:?}: dynamic CommonJS import failed: {error}"));
        assert_eq!(console_lines(&result), ["20"], "{lane:?}");
    }
}

#[test]
fn filesystem_module_source_budget_admits_the_boundary_and_rejects_the_next_byte() {
    let root = tempfile::tempdir().expect("module root");
    let entry = root.path().join("entry.cjs");
    let dependency = root.path().join("dependency.cjs");
    std::fs::write(&entry, "console.log(require('./dependency.cjs').answer);").expect("entry");
    let body = "module.exports = { answer: 42 };";
    let source = format!("{}{body}", " ".repeat(64 - body.len()));
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut config = OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        };
        config.parser_options.budget.max_source_bytes = 64;
        std::fs::write(&dependency, &source).expect("exactly admitted source");
        let result = ExecutionOrchestrator::new(config.clone())
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "module-byte-boundary",
            ))
            .unwrap_or_else(|error| panic!("{lane:?}: exact byte budget failed: {error}"));
        assert_eq!(console_lines(&result), ["42"], "{lane:?}");

        std::fs::write(&dependency, format!("{source} ")).expect("one byte over budget");
        let error = ExecutionOrchestrator::new(config)
            .execute(&commonjs_entry_package(
                root.path(),
                &entry,
                "module-byte-refusal",
            ))
            .expect_err("the dependency exceeds its source admission budget");
        assert!(
            error.to_string().contains("source-byte budget"),
            "{lane:?}: {error}"
        );
    }
}

/// A required module is parsed under the orchestrator's parser options, the
/// ones the entry was parsed under, not the parser's built-in defaults: a
/// dependency over the default 65,536-token budget fails under the default
/// options and loads once the configured budget admits it (lodash, 121k
/// tokens, was the motivating case).
#[test]
fn required_module_is_parsed_under_the_configured_parser_budget() {
    let root = tempfile::tempdir().expect("module root tempdir");
    // `0,` is two tokens: 40,000 elements put the dependency near 80,000
    // tokens, over the 65,536 default and far under the raised budget.
    let elements = vec!["0"; 40_000].join(",");
    std::fs::write(
        root.path().join("big.js"),
        format!("module.exports = [{elements}];\n"),
    )
    .expect("large dependency");
    let entry = root.path().join("app.js");
    std::fs::write(&entry, "console.log(String(require('./big').length));\n").expect("entry");

    let default_error = ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    })
    .execute(&commonjs_entry_package(
        root.path(),
        &entry,
        "ext-big-default",
    ))
    .expect_err("the default budget must refuse the large dependency");
    let message = default_error.to_string();
    assert!(
        message.contains("big.js") && message.contains("BudgetExceeded"),
        "the refusal must name the module and the budget, got: {message}"
    );

    let mut raised = OrchestratorConfig {
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    };
    raised.parser_options.budget.max_token_count = 200_000;
    let result = ExecutionOrchestrator::new(raised)
        .execute(&commonjs_entry_package(
            root.path(),
            &entry,
            "ext-big-raised",
        ))
        .unwrap_or_else(|error| panic!("a raised budget must admit the module: {error}"));
    assert_eq!(console_lines(&result), ["40000"]);
}

/// Exporting an Array from CommonJS exposes `default` to ESM without copying
/// element indices (`"0"`, `"1"`, ...) or non-enumerable `"length"` into the
/// module namespace, while plain object exports retain their named exports.
#[test]
fn commonjs_array_export_does_not_leak_indices_into_esm_namespace() {
    let root = tempfile::tempdir().expect("module root tempdir");
    std::fs::write(
        root.path().join("arr.cjs"),
        "module.exports = [10, 20, 30];\n",
    )
    .expect("array cjs module");
    std::fs::write(
        root.path().join("obj.cjs"),
        "module.exports = { answer: 42 };\n",
    )
    .expect("object cjs module");
    let entry = root.path().join("entry.mjs");
    std::fs::write(
        &entry,
        concat!(
            "import * as arrNs from './arr.cjs';\n",
            "import * as objNs from './obj.cjs';\n",
            "console.log(Object.keys(arrNs).join(','));\n",
            "console.log(String(arrNs.default.length) + ':' + String(arrNs.default[1]));\n",
            "console.log(String(arrNs['0']) + ':' + String(arrNs.length));\n",
            "console.log(String(objNs.answer) + ':' + String(objNs.default.answer));\n",
        ),
    )
    .expect("entry module");

    let mut package = simple_package(
        "ext-cjs-array-namespace",
        &std::fs::read_to_string(&entry).expect("read entry"),
    );
    package.source_file = Some(entry.display().to_string());
    package.module_root = Some(root.path().display().to_string());
    package.capabilities.push("module_load".to_string());
    package.capabilities.push("builtin".to_string());

    let result = ExecutionOrchestrator::new(OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    })
    .execute(&package)
    .expect("ESM import of CJS array and object modules must succeed");

    assert_eq!(
        console_lines(&result),
        ["default", "3:20", "undefined:undefined", "42:42"]
    );
}

/// A declared root widens containment only to itself: imports that escape the
/// DECLARED root still fail closed, even when the target exists on disk.
#[test]
fn declared_module_root_still_refuses_escape_beyond_root_bd_8mgzb() {
    let root = tempfile::tempdir().expect("module root tempdir");
    let outside = tempfile::tempdir().expect("outside tempdir");
    std::fs::write(
        outside.path().join("outside.mjs"),
        "export const leak = 1;\n",
    )
    .expect("outside module");
    let nested = root.path().join("nested");
    std::fs::create_dir(&nested).expect("nested dir");
    let outside_name = outside
        .path()
        .file_name()
        .expect("outside dir name")
        .to_string_lossy()
        .into_owned();
    let entry = nested.join("entry.mjs");
    std::fs::write(
        &entry,
        format!(
            "import {{ leak }} from \"../../{outside_name}/outside.mjs\";\nconsole.log(leak);\n"
        ),
    )
    .expect("entry module");

    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        };
        let mut package = simple_package(
            "ext-module-root-escape-beyond",
            &std::fs::read_to_string(&entry).expect("read entry"),
        );
        package.source_file = Some(entry.display().to_string());
        package.module_root = Some(root.path().display().to_string());
        package.capabilities.push("module_load".to_string());

        let error = ExecutionOrchestrator::new(config)
            .execute(&package)
            .expect_err("import escaping the declared root must be refused");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::Other(reason),
                    ..
                }) if reason.contains("escapes module root")
            ),
            "{lane:?}: unexpected error {error}"
        );
    }
}

/// A declared root that does not contain the entrypoint is a fail-closed
/// misconfiguration, rejected before any code runs.
#[test]
fn module_root_not_containing_entrypoint_fails_closed_bd_8mgzb() {
    let root = tempfile::tempdir().expect("declared root tempdir");
    let elsewhere = tempfile::tempdir().expect("entry tempdir");
    let entry = elsewhere.path().join("entry.mjs");
    std::fs::write(&entry, "42;\n").expect("entry module");

    let mut package = simple_package("ext-module-root-mismatch", "42;");
    package.source_file = Some(entry.display().to_string());
    package.module_root = Some(root.path().display().to_string());

    let error = ExecutionOrchestrator::with_defaults()
        .execute(&package)
        .expect_err("a declared root that excludes the entrypoint must be refused");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::InvalidModuleRoot { detail }
                if detail.contains("outside the declared module_root")
        ),
        "unexpected error {error}"
    );
}

/// A declared root that does not exist is a fail-closed misconfiguration.
#[test]
fn nonexistent_module_root_fails_closed_bd_8mgzb() {
    let mut package = simple_package("ext-module-root-missing", "42;");
    package.source_file = Some("entry.mjs".to_string());
    package.module_root = Some("/nonexistent/franken-module-root-bd-8mgzb".to_string());

    let error = ExecutionOrchestrator::with_defaults()
        .execute(&package)
        .expect_err("a nonexistent declared root must be refused");
    assert!(
        matches!(
            error.primary_error(),
            OrchestratorError::InvalidModuleRoot { detail }
                if detail.contains("cannot be canonicalized")
        ),
        "unexpected error {error}"
    );
}

// =========================================================================
// bd-8y64t: Error-family constructor exception precision
// =========================================================================

/// The canonical error-handling pattern must reach the completion sink: an
/// unshadowed `new Error("literal")` is a finite engine builtin for primitive
/// arguments, so it no longer poisons the catch binding with TopSecret.
#[test]
fn error_message_read_in_catch_reaches_completion_bd_8y64t() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    // Include an unrelated Secret value in the lowering unit so the program's
    // whole-unit label ceiling (`ir2_flow_label_ceiling`, bd-9vouw.1) is Secret
    // rather than Internal, proving that unshadowed primitive `new Error("test")`
    // stays operand-derived instead of failing high to the unit ceiling.
    let mut package = simple_package(
        "ext-8y64t-positive",
        r#"function _unused_seed() { return "hostcall<\"credential.read\"> secret"; } const out = { m: false }; try { throw new Error("test"); } catch (e) { out.m = e.message; } out.m;"#,
    );
    // The builtin hostcall is separately capability-gated; the IFC precision
    // under test is orthogonal to the grant (frankenctl's run path grants the
    // builtin set by default).
    package.capabilities = vec!["builtin:Error".to_string()];
    let result = orch
        .execute(&package)
        .expect("catch(e){out.m = e.message} must execute on the orchestrator path");
    assert_eq!(result.execution_value, "test");
}

/// An object argument can invoke guest coercion (user toString) whose thrown
/// values are not summarized, so the fail-high label must survive when a
/// sensitive value is present in the lowering unit. It is a guess, so the run
/// checks the real label, and this program holds nothing protected. Node
/// answers "sneaky" too.
#[test]
fn error_constructor_object_argument_stays_fail_high_bd_8y64t() {
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser_api_stability::parse_script;

    let source = r#"function _unused_seed() { return "hostcall<\"credential.read\"> secret"; } const out = { m: "x" }; try { throw new Error({ toString() { return "sneaky"; } }); } catch (e) { out.m = e.message; } out.m;"#;
    let flows = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(parse_script(source).expect("parse"), "error-argument.js"),
        &LoweringContext::new("trace", "decision", "policy"),
    )
    .unwrap_or_else(|error| panic!("{error}"))
    .ir2_flow_proof_artifact
    .deferred_flows;
    assert!(
        flows.iter().any(|flow| {
            flow.source_label >= Label::Secret && flow.sink_clearance == Label::Internal
        }),
        "{flows:?}"
    );

    let mut package = simple_package("ext-8y64t-object-arg", source);
    package.capabilities = vec!["builtin:Error".to_string()];
    let result = ExecutionOrchestrator::with_defaults()
        .execute(&package)
        .expect("nothing protected reaches a sink");
    assert_eq!(result.execution_value, "sneaky");
}

/// A lexically shadowed `Error` is user code, not the engine builtin: the
/// audited contract must not apply and the catch binding stays fail-high when a
/// sensitive value is present in the lowering unit.
#[test]
fn shadowed_error_constructor_stays_fail_high_bd_8y64t() {
    let mut orch = ExecutionOrchestrator::with_defaults();
    let error = orch
        .execute(&simple_package(
            "ext-8y64t-shadowed",
            r#"const _seed = "hostcall<\"fs.read\"> secret"; let Error = function (message) { this.message = message; }; const out = { m: "x" }; try { throw new Error("test"); } catch (e) { out.m = e.message; } out.m;"#,
        ))
        .expect_err("shadowed Error construction must stay fail-high");
    assert!(
        error.to_string().contains("unauthorized flow"),
        "expected an unauthorized-flow denial, got {error}"
    );
}

#[test]
fn plas_capability_witness_enforces_least_authority_and_persists_typed_entry_rc_d2() {
    use frankenengine_engine::storage_adapter::EventContext;
    use frankenengine_engine::typed_persistence_models::{
        PlasWitnessEntry, TypedStorageAdapterExt,
    };

    let signing_key = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, trust_root) = active_plas_runtime_witness(&signing_key, 1, None);

    let mut orch = ExecutionOrchestrator::with_defaults();
    orch.set_capability_witness_trust_root(trust_root.clone());
    orch.set_capability_witness(witness.clone());

    let mut authorized_pkg = simple_package("ext-rc-d2-ok", "1 + 2;");
    authorized_pkg.capabilities = vec!["vm_dispatch".to_string()];
    let result = orch
        .execute(&authorized_pkg)
        .expect("package within witness envelope must execute");
    assert_eq!(result.execution_value, "3");

    let ctx = EventContext::new("trace-rc-d2-read", "decision-rc-d2", "policy-rc-d2").unwrap();
    let persisted = orch
        .storage_adapter_mut()
        .get_typed_by_id::<PlasWitnessEntry>(0, &ctx)
        .expect("typed lookup succeeds")
        .expect("PlasWitnessEntry must be persisted on execution");
    assert_eq!(persisted.content_hash, witness.content_hash.to_hex());

    // Requesting a capability outside the witness envelope fails closed.
    let mut excess_pkg = simple_package("ext-rc-d2-excess", "1 + 2;");
    excess_pkg.capabilities = vec!["vm_dispatch".to_string(), "fs.write".to_string()];
    let err = orch
        .execute(&excess_pkg)
        .expect_err("capability outside witness must fail closed");
    assert!(
        matches!(
            err.primary_error(),
            OrchestratorError::CapabilityWitnessRejected { .. }
        ),
        "expected CapabilityWitnessRejected, got {err}"
    );

    // Tampered witness content hash fails closed.
    let mut tampered = witness;
    tampered.replay_seed = 999;
    let mut tampered_orch = ExecutionOrchestrator::with_defaults();
    tampered_orch.set_capability_witness_trust_root(trust_root);
    tampered_orch.set_capability_witness(tampered);
    let tampered_err = tampered_orch
        .execute(&authorized_pkg)
        .expect_err("tampered witness must fail closed");
    assert!(
        matches!(
            tampered_err.primary_error(),
            OrchestratorError::CapabilityWitnessRejected { .. }
        ),
        "expected CapabilityWitnessRejected, got {tampered_err}"
    );
}

/// Build a signed active fixture through the existing theorem and approval
/// APIs. Its model and confidence counts are synthetic test inputs, not
/// observations, source-completeness evidence, or a production trust root.
fn active_plas_runtime_witness(
    signing_key: &SigningKey,
    epoch: u64,
    source: Option<&str>,
) -> (
    frankenengine_engine::capability_witness::CapabilityWitness,
    frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot,
) {
    active_plas_runtime_witness_with_fixture(
        signing_key,
        epoch,
        source,
        PlasRuntimeSecurityFixture::Sufficient,
        false,
    )
}

#[derive(Debug, Clone, Copy)]
enum PlasRuntimeSecurityFixture {
    Sufficient,
    ZeroTrials,
    LowConfidence,
    MissingDenialRecord,
    FutureRollbackEpoch,
}

fn active_plas_runtime_witness_with_fixture(
    signing_key: &SigningKey,
    epoch: u64,
    source: Option<&str>,
    fixture: PlasRuntimeSecurityFixture,
    include_console: bool,
) -> (
    frankenengine_engine::capability_witness::CapabilityWitness,
    frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot,
) {
    use frankenengine_engine::capability_witness::{
        CapabilityWitnessTrustRoot, ConfidenceInterval, LifecycleState, PromotionTheoremInput,
        ProofKind, ProofObligation, RollbackToken, SourceCapabilitySet, WitnessBuilder,
    };
    use frankenengine_engine::engine_object_id::{ObjectDomain, SchemaId, derive_id};
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::policy_theorem_compiler::Capability;

    let schema_id = SchemaId::from_definition(b"rc-d2-test");
    let ext_id = derive_id(ObjectDomain::Attestation, "rc-d2", &schema_id, b"ext").unwrap();
    let policy_id = derive_id(ObjectDomain::Attestation, "rc-d2", &schema_id, b"policy").unwrap();
    let proof_id = derive_id(ObjectDomain::EvidenceRecord, "rc-d2", &schema_id, b"proof").unwrap();
    let vm_cap = Capability::new("vm_dispatch");
    let mut builder = WitnessBuilder::new(
        ext_id,
        policy_id,
        SecurityEpoch::from_raw(epoch),
        1_700_000_000_000_000,
        signing_key.clone(),
    )
    .confidence(match fixture {
        PlasRuntimeSecurityFixture::ZeroTrials => ConfidenceInterval::from_trials(0, 0),
        PlasRuntimeSecurityFixture::LowConfidence => ConfidenceInterval::from_trials(10, 5),
        _ => ConfidenceInterval::from_trials(200, 195),
    })
    .transcript_hash(ContentHash::compute(
        b"synthetic-runtime-security-test-inputs",
    ))
    .meta("fixture_evidence_kind", "synthetic-test-inputs")
    .require(vm_cap.clone())
    .deny(Capability::new("env_read"), "env access forbidden")
    .proof(ProofObligation {
        capability: vm_cap,
        kind: ProofKind::StaticAnalysis,
        proof_artifact_id: proof_id,
        justification: "test arithmetic footprint".to_string(),
        artifact_hash: ContentHash::compute(b"static-footprint"),
    })
    .meta(
        "trusted_synthesizer_verification_key",
        signing_key.verification_key().to_hex(),
    );
    if let Some(source) = source {
        builder = builder
            .meta(
                "source_sha256",
                ContentHash::compute(source.as_bytes()).to_hex(),
            )
            .meta("parse_goal", "script");
    }
    if include_console {
        // After 0b4f62be6 guarded console lowering, `console.log(...)` reads the
        // live `console` binding (`console`) and invokes the native sink
        // (`console:log`); grant both exact lowered capabilities explicitly.
        for tag in ["console", "console:log", "heap_allocate", "builtin"] {
            let capability = Capability::new(tag);
            builder = builder.require(capability.clone()).proof(ProofObligation {
                capability,
                kind: ProofKind::StaticAnalysis,
                proof_artifact_id: derive_id(
                    ObjectDomain::EvidenceRecord,
                    "rc-d2",
                    &schema_id,
                    tag.as_bytes(),
                )
                .unwrap(),
                justification: "explicit test console and allocation model".to_string(),
                artifact_hash: ContentHash::compute(tag.as_bytes()),
            });
        }
    }
    if matches!(fixture, PlasRuntimeSecurityFixture::FutureRollbackEpoch) {
        builder = builder.rollback(RollbackToken {
            previous_witness_hash: ContentHash::compute(b"synthetic-predecessor"),
            previous_witness_id: None,
            created_epoch: SecurityEpoch::from_raw(epoch + 1),
            sequence: 1,
        });
    }
    let mut witness = builder.build().expect("signed draft witness");
    if matches!(fixture, PlasRuntimeSecurityFixture::MissingDenialRecord) {
        // Deliberately model a faulty trusted producer, not an unsigned
        // attacker mutation. Recompute the canonical synthesis identity and
        // sign the incomplete record set before theorem evaluation/approval,
        // so only security-policy validation can explain the refusal.
        use frankenengine_engine::signature_preimage::sign_preimage;
        witness.denial_records.clear();
        let unsigned = witness.synthesis_unsigned_bytes();
        witness.content_hash = ContentHash::compute(&unsigned);
        let mut canonical = Vec::new();
        canonical.extend_from_slice(witness.extension_id.as_bytes());
        canonical.extend_from_slice(witness.policy_id.as_bytes());
        canonical.extend_from_slice(&witness.epoch.as_u64().to_be_bytes());
        canonical.extend_from_slice(&witness.timestamp_ns.to_be_bytes());
        canonical.extend_from_slice(witness.content_hash.as_bytes());
        witness.witness_id = derive_id(
            ObjectDomain::Attestation,
            "capability-witness",
            &SchemaId::from_definition(b"CapabilityWitness.v1"),
            &canonical,
        )
        .unwrap();
        witness.synthesizer_signature = sign_preimage(signing_key, &unsigned)
            .unwrap()
            .to_bytes()
            .to_vec();
    }
    let input = PromotionTheoremInput {
        source_capability_sets: vec![SourceCapabilitySet {
            source_id: "arithmetic-fixture".to_string(),
            capabilities: witness.required_capabilities.clone(),
        }],
        manifest_capabilities: witness.required_capabilities.clone(),
        capability_lattice: BTreeMap::new(),
        non_interference_dependencies: BTreeMap::new(),
        custom_extensions: Vec::new(),
    };
    let report = witness
        .evaluate_promotion_theorems_signed_by(&input, signing_key)
        .expect("evaluate signed theorem report");
    assert!(report.all_passed);
    witness
        .apply_promotion_theorem_report(&report)
        .expect("apply authenticated theorem report");
    witness
        .transition_to(LifecycleState::Validated)
        .expect("validate fixture witness");
    witness
        .add_promotion_signature(signing_key)
        .expect("approve the exact promoted artifact");
    let trust_root = CapabilityWitnessTrustRoot::single_authority(signing_key.verification_key());
    witness
        .transition_to_with_trust_root(LifecycleState::Promoted, &trust_root)
        .expect("promote with pinned authority");
    witness
        .transition_to_with_trust_root(LifecycleState::Active, &trust_root)
        .expect("activate authenticated witness");
    (witness, trust_root)
}

fn assert_plas_runtime_refusal(
    orch: &mut ExecutionOrchestrator,
    package: &ExtensionPackage,
    expected_detail: &str,
) {
    use frankenengine_engine::storage_adapter::{EventContext, StoreKind, StoreQuery};
    use frankenengine_engine::typed_persistence_models::{
        PlasWitnessEntry, TypedStorageAdapterExt,
    };

    let error = orch.execute(package).expect_err("witness must fail closed");
    let OrchestratorError::CapabilityWitnessRejected { detail } = error.primary_error() else {
        panic!("expected witness refusal, got {error}");
    };
    assert!(
        detail.contains(expected_detail),
        "expected {expected_detail:?}, got {detail:?}"
    );
    assert_eq!(orch.execution_count(), 0, "refused witness never executes");
    assert!(orch.last_failed_console_output().is_empty());
    assert!(orch.last_failed_host_effect_journal().is_empty());
    let context = EventContext::new("witness-read", "witness-read", "witness-read").unwrap();
    let query = StoreQuery {
        key_prefix: Some(format!("typed/{}/", StoreKind::PlasWitness.as_str())),
        metadata_filters: BTreeMap::new(),
        limit: None,
    };
    assert!(
        orch.storage_adapter_mut()
            .query_typed::<PlasWitnessEntry>(&query, &context)
            .expect("inspect witness persistence")
            .is_empty(),
        "refused witness must not enter the typed witness store"
    );
}

#[test]
fn plas_runtime_witness_requires_external_trust_and_rejects_unknown_signers() {
    use frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, trust_root) = active_plas_runtime_witness(&signer, 1, None);
    let package = simple_package("plas-auth", "1 + 2;");

    let mut untrusted = ExecutionOrchestrator::with_defaults();
    untrusted.set_capability_witness(witness.clone());
    assert_plas_runtime_refusal(&mut untrusted, &package, "externally pinned trust root");

    let stranger = SigningKey::from_bytes([0x43; 32]).unwrap();
    let mut unknown = ExecutionOrchestrator::with_defaults();
    unknown.set_capability_witness_trust_root(CapabilityWitnessTrustRoot::single_authority(
        stranger.verification_key(),
    ));
    unknown.set_capability_witness(witness.clone());
    assert_plas_runtime_refusal(&mut unknown, &package, "not authorized by the trust root");

    let mut invalid_root = trust_root;
    invalid_root.required_promotion_signatures = 0;
    let mut malformed = ExecutionOrchestrator::with_defaults();
    malformed.set_capability_witness_trust_root(invalid_root);
    malformed.set_capability_witness(witness);
    assert_plas_runtime_refusal(&mut malformed, &package, "at least one signature");
}

#[test]
fn plas_runtime_witness_rejects_hash_only_forgery_and_corrupted_signatures() {
    use frankenengine_engine::hash_tiers::ContentHash;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, trust_root) = active_plas_runtime_witness(&signer, 1, None);
    let package = simple_package("plas-forgery", "1 + 2;");

    let mut rehashed = witness.clone();
    rehashed.replay_seed = 999;
    rehashed.content_hash = ContentHash::compute(&rehashed.synthesis_unsigned_bytes());
    rehashed
        .verify_integrity()
        .expect("attack recomputes a valid checksum");

    let mut bad_synthesis = witness.clone();
    bad_synthesis.synthesizer_signature = vec![0; 64];
    let mut bad_promotion = witness.clone();
    bad_promotion.promotion_signatures = vec![vec![0; 64]];
    let mut synthesis_as_promotion = witness;
    synthesis_as_promotion.promotion_signatures =
        vec![synthesis_as_promotion.synthesizer_signature.clone()];

    for forged in [
        rehashed,
        bad_synthesis,
        bad_promotion,
        synthesis_as_promotion,
    ] {
        forged
            .verify_integrity()
            .expect("a valid content hash alone cannot authorize execution");
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.set_capability_witness_trust_root(trust_root.clone());
        orch.set_capability_witness(forged);
        assert_plas_runtime_refusal(
            &mut orch,
            &package,
            "authentication or promotion check failed",
        );
    }
}

#[test]
fn plas_runtime_witness_requires_active_lifecycle_and_current_epoch() {
    use frankenengine_engine::capability_witness::LifecycleState;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, trust_root) = active_plas_runtime_witness(&signer, 1, None);
    let package = simple_package("plas-freshness", "1 + 2;");
    for state in [
        LifecycleState::Draft,
        LifecycleState::Validated,
        LifecycleState::Promoted,
        LifecycleState::Superseded,
        LifecycleState::Revoked,
    ] {
        let mut inactive = witness.clone();
        inactive.lifecycle_state = state;
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.set_capability_witness_trust_root(trust_root.clone());
        orch.set_capability_witness(inactive);
        assert_plas_runtime_refusal(&mut orch, &package, "is not active");
    }

    for (witness_epoch, runtime_epoch) in [(1, 2), (2, 1)] {
        let (wrong_epoch, root) = active_plas_runtime_witness(&signer, witness_epoch, None);
        let mut orch = ExecutionOrchestrator::new(OrchestratorConfig {
            epoch: SecurityEpoch::from_raw(runtime_epoch),
            ..OrchestratorConfig::default()
        });
        orch.set_capability_witness_trust_root(root);
        orch.set_capability_witness(wrong_epoch);
        assert_plas_runtime_refusal(&mut orch, &package, "does not match orchestrator epoch");
    }
}

#[test]
fn plas_runtime_witness_checks_signed_source_and_parse_goal_bindings() {
    use frankenengine_engine::ast::ParseGoal;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let source = "1 + 2;";
    let (witness, trust_root) = active_plas_runtime_witness(&signer, 1, Some(source));
    let package = simple_package("plas-bound-source", source);

    let other_package = simple_package(
        "plas-other-source",
        "console.log('must-not-execute'); 1 + 3;",
    );
    let mut control = ExecutionOrchestrator::with_defaults();
    let control_result = control
        .execute(&other_package)
        .expect("the mismatched source would otherwise emit its console effect");
    assert_eq!(control_result.execution_value, "4");
    assert_eq!(
        control_result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        ["must-not-execute"]
    );

    let mut changed_source = ExecutionOrchestrator::with_defaults();
    changed_source.set_capability_witness_trust_root(trust_root.clone());
    changed_source.set_capability_witness(witness.clone());
    assert_plas_runtime_refusal(
        &mut changed_source,
        &other_package,
        "source binding does not match",
    );

    let mut changed_goal = ExecutionOrchestrator::new(OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    });
    changed_goal.set_capability_witness_trust_root(trust_root.clone());
    changed_goal.set_capability_witness(witness.clone());
    assert_plas_runtime_refusal(&mut changed_goal, &package, "parse goal does not match");

    let mut authorized = ExecutionOrchestrator::with_defaults();
    authorized.set_capability_witness_trust_root(trust_root);
    authorized.set_capability_witness(witness);
    assert_eq!(authorized.execute(&package).unwrap().execution_value, "3");
}

#[test]
fn plas_runtime_witness_rechecks_replaced_trust_root_without_changing_optional_execution() {
    use frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, trust_root) = active_plas_runtime_witness(&signer, 1, None);
    let package = simple_package("plas-root-rotation", "1 + 2;");
    let mut orch = ExecutionOrchestrator::with_defaults();
    orch.set_capability_witness_trust_root(trust_root.clone());
    assert_eq!(orch.capability_witness_trust_root(), Some(&trust_root));
    // A root alone neither requires a witness nor changes capability grants.
    assert_eq!(orch.execute(&package).unwrap().execution_value, "3");
    orch.set_capability_witness(witness);
    assert_eq!(orch.execute(&package).unwrap().execution_value, "3");

    let replacement = SigningKey::from_bytes([0x44; 32]).unwrap();
    orch.set_capability_witness_trust_root(CapabilityWitnessTrustRoot::single_authority(
        replacement.verification_key(),
    ));
    let error = orch
        .execute(&package)
        .expect_err("old signer is no longer trusted");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::CapabilityWitnessRejected { .. }
    ));
    assert_eq!(orch.execution_count(), 2);
}

#[test]
fn plas_runtime_applies_full_security_policy_before_persistence_or_console_effects() {
    use frankenengine_engine::capability_witness::WitnessValidator;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let source = "console.log('validation-fixture'); 1 + 2;";
    let package = simple_package("plas-security-validation", source);
    let (valid, trust_root) = active_plas_runtime_witness_with_fixture(
        &signer,
        1,
        Some(source),
        PlasRuntimeSecurityFixture::Sufficient,
        true,
    );
    assert!(
        WitnessValidator::with_trust_root(trust_root.clone())
            .validate_for_security_decision(&valid)
            .is_empty()
    );

    // Both optional-witness execution and a fully accepted signed fixture
    // really reach the console effect. Refusals below must stop that source.
    for witness in [None, Some(valid)] {
        let mut control = ExecutionOrchestrator::with_defaults();
        control.set_capability_witness_trust_root(trust_root.clone());
        if let Some(witness) = witness {
            control.set_capability_witness(witness);
        }
        let result = control.execute(&package).unwrap();
        assert_eq!(result.execution_value, "3");
        assert_eq!(
            result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>(),
            ["validation-fixture"]
        );
        assert_eq!(control.execution_count(), 1);
    }

    for (fixture, expected) in [
        (
            PlasRuntimeSecurityFixture::ZeroTrials,
            "zero ablation trials",
        ),
        (PlasRuntimeSecurityFixture::LowConfidence, "lower bound"),
        (
            PlasRuntimeSecurityFixture::MissingDenialRecord,
            "missing denial record",
        ),
        (
            PlasRuntimeSecurityFixture::FutureRollbackEpoch,
            "rollback token epoch",
        ),
    ] {
        let (witness, root) =
            active_plas_runtime_witness_with_fixture(&signer, 1, Some(source), fixture, true);
        witness
            .verify_active_acceptance_with_trust_root(&root)
            .expect("the rejected fixture is genuinely authenticated and approved");
        assert!(
            !WitnessValidator::with_trust_root(root.clone())
                .validate_for_security_decision(&witness)
                .is_empty(),
            "fixture must exercise a policy failure beyond signature verification"
        );
        let mut runtime = ExecutionOrchestrator::with_defaults();
        runtime.set_capability_witness_trust_root(root);
        runtime.set_capability_witness(witness);
        assert_plas_runtime_refusal(&mut runtime, &package, expected);
    }
}

#[test]
fn plas_runtime_authentication_errors_precede_confidence_policy_errors() {
    use frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot;

    let signer = SigningKey::from_bytes([0x42; 32]).unwrap();
    let (witness, root) = active_plas_runtime_witness_with_fixture(
        &signer,
        1,
        None,
        PlasRuntimeSecurityFixture::ZeroTrials,
        false,
    );
    let package = simple_package("plas-auth-before-policy", "1 + 2;");
    let stranger = SigningKey::from_bytes([0x43; 32]).unwrap();
    let mut untrusted = ExecutionOrchestrator::with_defaults();
    untrusted.set_capability_witness_trust_root(CapabilityWitnessTrustRoot::single_authority(
        stranger.verification_key(),
    ));
    untrusted.set_capability_witness(witness.clone());
    assert_plas_runtime_refusal(&mut untrusted, &package, "not authorized by the trust root");

    let mut corrupted = witness;
    corrupted.promotion_signatures = vec![vec![0; 64]];
    let mut runtime = ExecutionOrchestrator::with_defaults();
    runtime.set_capability_witness_trust_root(root);
    runtime.set_capability_witness(corrupted);
    assert_plas_runtime_refusal(
        &mut runtime,
        &package,
        "authentication or promotion check failed",
    );
}

#[test]
fn orchestrator_enforces_static_semantics_early_errors_before_lowering() {
    let mut runtime = ExecutionOrchestrator::with_defaults();
    let package = simple_package("static-semantics-early-error", "let x = 1; { var x = 2; }");
    let err = runtime
        .execute(&package)
        .expect_err("LexicalVarCollision must be rejected by ExecutionOrchestrator");
    let msg = err.to_string();
    assert!(
        msg.contains("FE-STATIC-DIAG-") || msg.to_lowercase().contains("syntax"),
        "expected static-semantics early syntax error, got: {msg}"
    );

    // Top-level `return` is an early SyntaxError in Script mode,
    // but MUST be permitted in host-declared CommonJS entries.
    let script_return = simple_package("script-top-level-return", "return 42;");
    let script_err = runtime
        .execute(&script_return)
        .expect_err("top-level return in Script mode must fail static semantics");
    assert!(
        script_err.to_string().contains("FE-STATIC-DIAG-"),
        "expected static-semantics diagnostic for script return, got: {script_err}"
    );

    let mut cjs_runtime = ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    });
    let cjs_pkg = simple_package(
        "cjs-top-level-return",
        "if (true) { module.exports = 42; return; } module.exports = 0;",
    );
    let cjs_res = cjs_runtime
        .execute(&cjs_pkg)
        .expect("CommonJS top-level return must be allowed by ExecutionOrchestrator");
    assert_eq!(cjs_res.execution_value, "undefined");
}

fn build_active_custom_plas_witness(
    signing_key: &SigningKey,
    source: &str,
    required_tags: &[&str],
    denied_tags: &[(&str, &str)],
) -> (
    frankenengine_engine::capability_witness::CapabilityWitness,
    frankenengine_engine::capability_witness::CapabilityWitnessTrustRoot,
) {
    use frankenengine_engine::capability_witness::{
        CapabilityWitnessTrustRoot, ConfidenceInterval, LifecycleState, PromotionTheoremInput,
        ProofKind, ProofObligation, RollbackToken, SourceCapabilitySet, WitnessBuilder,
    };
    use frankenengine_engine::engine_object_id::{ObjectDomain, SchemaId, derive_id};
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::policy_theorem_compiler::Capability;

    let schema_id = SchemaId::from_definition(b"bd-11ua-runtime-wiring");
    let ext_id = derive_id(ObjectDomain::Attestation, "bd-11ua", &schema_id, b"ext").unwrap();
    let policy_id = derive_id(ObjectDomain::Attestation, "bd-11ua", &schema_id, b"policy").unwrap();
    let mut builder = WitnessBuilder::new(
        ext_id,
        policy_id,
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        signing_key.clone(),
    )
    .confidence(ConfidenceInterval::from_trials(200, 195))
    .transcript_hash(ContentHash::compute(b"bd-11ua-runtime-wiring-transcript"))
    .meta("fixture_evidence_kind", "synthetic-test-inputs")
    .meta(
        "trusted_synthesizer_verification_key",
        signing_key.verification_key().to_hex(),
    )
    .meta(
        "source_sha256",
        ContentHash::compute(source.as_bytes()).to_hex(),
    )
    .meta("parse_goal", "script");

    for tag in required_tags {
        let cap = Capability::new(*tag);
        let proof_id = derive_id(
            ObjectDomain::EvidenceRecord,
            "bd-11ua",
            &schema_id,
            tag.as_bytes(),
        )
        .unwrap();
        builder = builder.require(cap.clone()).proof(ProofObligation {
            capability: cap,
            kind: ProofKind::StaticAnalysis,
            proof_artifact_id: proof_id,
            justification: "explicit test capability footprint".to_string(),
            artifact_hash: ContentHash::compute(tag.as_bytes()),
        });
    }
    for (tag, reason) in denied_tags {
        builder = builder.deny(Capability::new(*tag), *reason);
    }

    builder = builder.rollback(RollbackToken {
        previous_witness_hash: ContentHash::compute(b"bd-11ua-previous-witness"),
        previous_witness_id: None,
        created_epoch: SecurityEpoch::from_raw(1),
        sequence: 1,
    });
    let mut witness = builder.build().expect("custom PLAS witness build");
    let input = PromotionTheoremInput {
        source_capability_sets: vec![SourceCapabilitySet {
            source_id: "bd-11ua-fixture".to_string(),
            capabilities: witness.required_capabilities.clone(),
        }],
        manifest_capabilities: witness.required_capabilities.clone(),
        capability_lattice: BTreeMap::new(),
        non_interference_dependencies: BTreeMap::new(),
        custom_extensions: Vec::new(),
    };
    let report = witness
        .evaluate_promotion_theorems_signed_by(&input, signing_key)
        .unwrap();
    assert!(report.all_passed);
    witness.apply_promotion_theorem_report(&report).unwrap();
    witness.transition_to(LifecycleState::Validated).unwrap();
    witness.add_promotion_signature(signing_key).unwrap();
    let trust_root = CapabilityWitnessTrustRoot::single_authority(signing_key.verification_key());
    witness
        .transition_to_with_trust_root(LifecycleState::Promoted, &trust_root)
        .unwrap();
    witness
        .transition_to_with_trust_root(LifecycleState::Active, &trust_root)
        .unwrap();
    (witness, trust_root)
}

#[test]
fn plas_authenticated_witness_strips_ambient_console_from_dynamic_codegen_bd_11ua() {
    let signer = SigningKey::from_bytes([0x61; 32]).unwrap();
    let source = "Function(\"console.log('escaped-console')\")();";
    let mut pkg = simple_package("plas-strip-ambient-console", source);
    pkg.capabilities = vec!["vm_dispatch".to_string(), "builtin".to_string()];

    // Positive control: the same witness with `console` granted prints. Without
    // any witness the default guardplane suspends the call to `Function`.
    let (witness, trust_root) = build_active_custom_plas_witness(
        &signer,
        source,
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "builtin:FunctionConstructor",
            "console",
            "console:log",
        ],
        &[("env_read", "env access excluded by witness")],
    );
    let mut control = ExecutionOrchestrator::with_defaults();
    control.set_capability_witness_trust_root(trust_root);
    control.set_capability_witness(witness);
    let control_res = control
        .execute(&pkg)
        .expect("a witness that grants console lets generated code print");
    assert_eq!(
        control_res
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        ["escaped-console"]
    );

    // Case 1 & 2: With an authenticated witness that grants FunctionConstructor
    // but excludes `console` (both when explicitly denied and when merely
    // omitted from `required_capabilities`), runtime grants and dynamic codegen
    // must NOT escalate or leak ambient RuntimeCapability::Console.
    for denied in [
        vec![
            ("console", "console output excluded by witness"),
            ("env_read", "env access excluded by witness"),
        ],
        vec![("env_read", "env access excluded by witness")],
    ] {
        let (witness, trust_root) = build_active_custom_plas_witness(
            &signer,
            source,
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "builtin:FunctionConstructor",
            ],
            &denied,
        );
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.set_capability_witness_trust_root(trust_root);
        orch.set_capability_witness(witness);
        let err = orch
            .execute(&pkg)
            .expect_err("dynamic console.log must fail closed when witness excludes console");
        assert!(
            matches!(
                err.primary_error(),
                OrchestratorError::Interpreter(
                    frankenengine_engine::baseline_interpreter::InterpreterError::CapabilityDenied {
                        ..
                    }
                )
            ),
            "expected InterpreterError::CapabilityDenied for console, got: {err}"
        );
    }

    // Case 3: Dynamic codegen must also never escalate to
    // RuntimeCapability::Timer. The same program finishes if the extension
    // declares timers and the witness grants them.
    let timer_source = "Function(\"setTimeout(() => {}, 0)\")();";
    let mut timer_pkg = simple_package("plas-no-codegen-timer-escalation", timer_source);
    let mut run_with = |declared: &[&str], extra: &[&str]| {
        timer_pkg.capabilities = [&["vm_dispatch", "builtin"], declared]
            .concat()
            .into_iter()
            .map(str::to_string)
            .collect();
        let required = [
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "builtin:FunctionConstructor",
            ],
            extra,
        ]
        .concat();
        let (witness, trust_root) = build_active_custom_plas_witness(
            &signer,
            timer_source,
            &required,
            &[("env_read", "env access excluded by witness")],
        );
        let mut orch = ExecutionOrchestrator::with_defaults();
        orch.set_capability_witness_trust_root(trust_root);
        orch.set_capability_witness(witness);
        orch.execute(&timer_pkg)
    };
    let timers = ["timer", "builtin:SetTimeout"];
    let granted = run_with(&["timer"], &timers)
        .expect("a witness that grants timers lets generated code start one");
    assert_eq!(
        granted.containment_action,
        frankenengine_engine::expected_loss_selector::ContainmentAction::Allow
    );
    // Without the declaration the call itself is denied, whatever the witness
    // grants.
    for extra in [&[][..], &timers] {
        let timer_err = run_with(&[], extra)
            .expect_err("dynamic setTimeout must fail closed without Timer grant");
        assert!(
            matches!(
                timer_err.primary_error(),
                OrchestratorError::Interpreter(
                    frankenengine_engine::baseline_interpreter::InterpreterError::CapabilityDenied {
                        ..
                    }
                )
            ),
            "expected InterpreterError::CapabilityDenied for timer, got: {timer_err}"
        );
    }
    // A declaration beyond the witness is refused before the run.
    let beyond = run_with(&["timer"], &[]).expect_err("the witness does not cover timers");
    assert!(
        beyond
            .to_string()
            .contains("package capability `timer` exceeds capability witness envelope"),
        "{beyond}"
    );
}

#[test]
fn plas_authenticated_witness_drives_guardplane_denial_against_spoofed_metadata_bd_11ua() {
    use frankenengine_engine::expected_loss_selector::ContainmentAction;

    let signer = SigningKey::from_bytes([0x62; 32]).unwrap();
    let source =
        "console.log('allowed-before-error'); Function(\"console.error('blocked-stderr')\")();";
    let (witness, trust_root) = build_active_custom_plas_witness(
        &signer,
        source,
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "builtin:FunctionConstructor",
            "console",
            "console:log",
        ],
        &[
            ("console:error", "stderr denied by authenticated witness"),
            ("env_read", "env denied by authenticated witness"),
        ],
    );

    let mut pkg = simple_package("plas-guardplane-auth-denial", source);
    pkg.capabilities = vec![
        "vm_dispatch".to_string(),
        "builtin".to_string(),
        "console".to_string(),
    ];
    // Caller attempts to spoof metadata to allow `console:error`, clear denials,
    // and inflate witness confidence to 1_000_000.
    pkg.metadata.insert(
        "capability_witness.required_capabilities".to_string(),
        "vm_dispatch,builtin,console,console:log,console:error,env_read".to_string(),
    );
    pkg.metadata.insert(
        "capability_witness.denied_capabilities".to_string(),
        "".to_string(),
    );
    pkg.metadata.insert(
        "capability_witness.confidence_millionths".to_string(),
        "1000000".to_string(),
    );
    pkg.metadata.insert(
        "capability_witness.trust_level".to_string(),
        "trusted".to_string(),
    );

    let mut orch = ExecutionOrchestrator::with_defaults();
    orch.set_capability_witness_trust_root(trust_root);
    orch.set_capability_witness(witness);
    let result = orch
        .execute(&pkg)
        .expect("guardplane containment returns a structured OrchestratorResult");
    assert_ne!(
        result.containment_action,
        ContainmentAction::Allow,
        "authenticated witness denial of console:error must trigger containment despite spoofed metadata"
    );
    let messages: Vec<&str> = result
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        messages,
        ["allowed-before-error"],
        "allowed console.log ran, while denied console.error was contained before output"
    );
}

#[test]
fn plas_authenticated_witness_positive_dual_capability_fs_and_console_completes_bd_11ua() {
    use frankenengine_engine::expected_loss_selector::ContainmentAction;
    use frankenengine_extension_host::host_io::SandboxedHostIo;
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hello.txt"), b"plas-verified-payload").unwrap();

    let signer = SigningKey::from_bytes([0x63; 32]).unwrap();
    let source =
        "const text = require('fs').readFileSync('hello.txt', 'utf8'); console.log(text); text;";
    let (witness, trust_root) = build_active_custom_plas_witness(
        &signer,
        source,
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "console:log",
            "fs_read",
            "fs:read",
        ],
        &[
            ("fs_write", "filesystem writes excluded"),
            ("env_read", "environment reads excluded"),
        ],
    );

    let mut pkg = simple_package("plas-dual-cap-ok", source);
    pkg.capabilities = vec![
        "vm_dispatch".to_string(),
        "builtin".to_string(),
        "console".to_string(),
        "fs_read".to_string(),
    ];

    let mut orch = ExecutionOrchestrator::with_defaults();
    orch.set_capability_witness_trust_root(trust_root);
    orch.set_capability_witness(witness);
    orch.set_host_io(
        Arc::new(SandboxedHostIo::with_root(dir.path()).unwrap()),
        None,
    );

    let result = orch
        .execute(&pkg)
        .expect("authorized dual-capability (fs_read + console) witness run must succeed");
    assert_eq!(result.containment_action, ContainmentAction::Allow);
    assert_eq!(result.execution_value, "plas-verified-payload");
    assert_eq!(
        result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>(),
        ["plas-verified-payload"]
    );
}

// ---------------------------------------------------------------------------
// Control-plane runtime wiring: PolicyCheckpointV2, self_replacement +
// SlotRegistry + ReplacementLineageEntry, and anti_entropy O(Delta) sync
// (bd-rc-2026-11-11-epic-g2vrp.13)
// ---------------------------------------------------------------------------

fn build_signed_policy_checkpoint_v2(
    prev: Option<&frankenengine_engine::policy_checkpoint::PolicyCheckpointV2>,
    seq: u64,
    epoch: u64,
    tick: u64,
    zone: &str,
    policy_version: u64,
    signers: &[SigningKey],
) -> frankenengine_engine::policy_checkpoint::PolicyCheckpointV2 {
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::policy_checkpoint::{
        DeterministicTimestamp, PolicyCheckpointV2Builder, PolicyHead, PolicyType,
    };

    let head = PolicyHead {
        policy_type: PolicyType::RuntimeExecution,
        policy_hash: ContentHash::compute(
            format!("policy-doc:{zone}:seq:{seq}:ver:{policy_version}").as_bytes(),
        ),
        policy_version,
    };
    let builder = match prev {
        None => PolicyCheckpointV2Builder::genesis(
            SecurityEpoch::from_raw(epoch),
            DeterministicTimestamp(tick),
            zone,
        ),
        Some(parent) => PolicyCheckpointV2Builder::after(
            parent,
            seq,
            SecurityEpoch::from_raw(epoch),
            DeterministicTimestamp(tick),
        )
        .expect("PolicyCheckpointV2Builder::after"),
    };
    builder
        .add_policy_head(head)
        .build(signers)
        .expect("PolicyCheckpointV2 build")
}

fn build_signed_replacement_receipt(
    slot_id: &frankenengine_engine::slot_registry::SlotId,
    old_digest: &str,
    new_digest: &str,
    epoch: SecurityEpoch,
    timestamp_ns: u64,
    zone: &str,
    validation_passed: bool,
    threshold: u32,
    signers: &[(&SigningKey, &str)],
) -> frankenengine_engine::self_replacement::ReplacementReceipt {
    use frankenengine_engine::self_replacement::{
        CreateReceiptInput, ReplacementReceipt, ValidationArtifactKind, ValidationArtifactRef,
    };

    let artifacts = vec![ValidationArtifactRef {
        kind: ValidationArtifactKind::EquivalenceResult,
        artifact_digest: format!("sha256:equiv-{old_digest}-{new_digest}"),
        passed: validation_passed,
        summary: "differential conformance equivalence suite".to_string(),
    }];
    let mut receipt = ReplacementReceipt::create_unsigned(CreateReceiptInput {
        slot_id,
        old_slot_id: slot_id,
        new_slot_id: slot_id,
        old_cell_digest: old_digest,
        new_cell_digest: new_digest,
        translation_validation_proof_ref: "proof:tv-ir3-001",
        content_hash_chain_into_lineage: "sha256:lineage-prev-000",
        validation_artifacts: &artifacts,
        rollback_token: "rollback-token-001",
        promotion_rationale: "native delegate replacement verified",
        timestamp_ns,
        epoch,
        zone,
        required_signatures: threshold,
    })
    .expect("create unsigned replacement receipt");
    for (key, role) in signers {
        receipt
            .add_signature(key, role)
            .expect("sign replacement receipt");
    }
    receipt
}

#[test]
fn policy_checkpoint_v2_install_enforces_quorum_linkage_and_persists_across_reopen() {
    use frankenengine_engine::execution_orchestrator::ControlPlaneStateError;
    use frankenengine_engine::policy_checkpoint::VersionedCheckpointError;
    use frankenengine_engine::storage_adapter::InMemoryStorageAdapter;

    let signer_a = SigningKey::from_bytes([0x11; 32]).unwrap();
    let signer_b = SigningKey::from_bytes([0x22; 32]).unwrap();
    let stranger = SigningKey::from_bytes([0x99; 32]).unwrap();
    let authorized = vec![signer_a.verification_key(), signer_b.verification_key()];

    let mut orch = ExecutionOrchestrator::with_defaults();
    assert!(orch.latest_policy_checkpoint().is_none());
    assert!(
        orch.load_policy_checkpoint_head("zone-prod")
            .expect("empty load succeeds")
            .is_none()
    );

    let cp0 = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-prod",
        1,
        &[signer_a.clone(), signer_b.clone()],
    );
    let cp1 = build_signed_policy_checkpoint_v2(
        Some(&cp0),
        1,
        1,
        2_000,
        "zone-prod",
        2,
        &[signer_a.clone(), signer_b.clone()],
    );
    let cp2 = build_signed_policy_checkpoint_v2(
        Some(&cp1),
        2,
        2,
        3_000,
        "zone-prod",
        3,
        &[signer_a.clone(), signer_b.clone()],
    );

    // Non-genesis initial checkpoint fails closed.
    let non_genesis_err = orch
        .install_policy_checkpoint(cp1.clone(), 2, &authorized)
        .expect_err("initial checkpoint must be genesis");
    assert!(matches!(
        non_genesis_err,
        ControlPlaneStateError::Integrity { .. }
    ));

    // Insufficient quorum (1 of 2) fails closed.
    let under_quorum = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-prod",
        1,
        std::slice::from_ref(&signer_a),
    );
    let quorum_err = orch
        .install_policy_checkpoint(under_quorum, 2, &authorized)
        .expect_err("under-quorum checkpoint must fail closed");
    assert!(matches!(quorum_err, ControlPlaneStateError::Checkpoint(_)));

    // Untrusted signer fails closed even when signature count matches threshold.
    let untrusted = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-prod",
        1,
        &[signer_a.clone(), stranger.clone()],
    );
    let untrusted_err = orch
        .install_policy_checkpoint(untrusted, 2, &authorized)
        .expect_err("untrusted signer must fail closed");
    assert!(matches!(
        untrusted_err,
        ControlPlaneStateError::Checkpoint(_)
    ));

    // Valid genesis + linked successors install cleanly.
    let installed0 = orch
        .install_policy_checkpoint(cp0.clone(), 2, &authorized)
        .expect("genesis install succeeds");
    assert_eq!(installed0.checkpoint_seq, 0);
    assert_eq!(orch.latest_policy_checkpoint(), Some(&cp0));

    let installed1 = orch
        .install_policy_checkpoint(cp1.clone(), 2, &authorized)
        .expect("seq 1 install succeeds");
    assert_eq!(installed1.checkpoint_seq, 1);

    // Rollback to seq 0 or duplicate seq 1 fails closed.
    let rollback_err = orch
        .install_policy_checkpoint(cp0.clone(), 2, &authorized)
        .expect_err("rollback to seq 0 must fail closed");
    assert!(matches!(
        rollback_err,
        ControlPlaneStateError::Checkpoint(ref e)
            if matches!(**e, VersionedCheckpointError::MissingPredecessor)
    ));

    // Forked chain whose predecessor does not match persisted head fails closed.
    let fork_genesis = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        9_999,
        "zone-prod",
        99,
        &[signer_a.clone(), signer_b.clone()],
    );
    let fork_seq2 = build_signed_policy_checkpoint_v2(
        Some(&fork_genesis),
        2,
        2,
        10_000,
        "zone-prod",
        100,
        &[signer_a.clone(), signer_b.clone()],
    );
    let fork_err = orch
        .install_policy_checkpoint(fork_seq2, 2, &authorized)
        .expect_err("forked predecessor must fail closed");
    assert!(matches!(
        fork_err,
        ControlPlaneStateError::Checkpoint(ref e)
            if matches!(**e, VersionedCheckpointError::ChainLinkageBroken)
    ));

    // Valid seq 2 advances head and is reloaded cleanly from durable storage.
    let installed2 = orch
        .install_policy_checkpoint(cp2.clone(), 2, &authorized)
        .expect("seq 2 install succeeds");
    assert_eq!(installed2.checkpoint_seq, 2);
    let reloaded = orch
        .load_policy_checkpoint_head("zone-prod")
        .expect("reload head")
        .expect("head exists");
    assert_eq!(reloaded, cp2);

    // Swapping storage adapters clears any stale in-memory cached head.
    orch.set_storage_adapter(InMemoryStorageAdapter::new());
    assert!(orch.latest_policy_checkpoint().is_none());
    assert!(
        orch.load_policy_checkpoint_head("zone-prod")
            .expect("empty load after adapter swap")
            .is_none()
    );
}

#[test]
fn self_replacement_promotion_and_demotion_enforce_trust_authority_and_persist_typed_lineage() {
    use frankenengine_engine::execution_orchestrator::ControlPlaneStateError;
    use frankenengine_engine::slot_registry::{
        AuthorityEnvelope, PromotionStatus, SlotCapability, SlotId, SlotKind, SlotRegistryError,
    };

    let approver_a = SigningKey::from_bytes([0x31; 32]).unwrap();
    let approver_b = SigningKey::from_bytes([0x32; 32]).unwrap();
    let attacker = SigningKey::from_bytes([0x33; 32]).unwrap();
    let trusted = vec![approver_a.verification_key(), approver_b.verification_key()];

    let mut orch = ExecutionOrchestrator::with_defaults();
    let slot_id = SlotId::new("parser").unwrap();
    let delegate_authority = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
    };
    let native_authority = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
    };
    let broadened_authority = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![
            SlotCapability::ReadSource,
            SlotCapability::EmitIr,
            SlotCapability::HeapAlloc,
        ],
    };

    let registered = orch
        .register_replacement_slot(
            slot_id.clone(),
            SlotKind::Parser,
            delegate_authority.clone(),
            "sha256:delegate-v1".to_string(),
            "2026-12-06T00:00:00Z".to_string(),
        )
        .expect("register delegate slot");
    assert_eq!(registered.status, PromotionStatus::Delegate);

    let valid_receipt = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance"), (&approver_b, "security")],
    );

    // 1. Empty trusted approver list fails closed.
    let err = orch
        .promote_replacement_slot(
            &valid_receipt,
            &[],
            &native_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("empty approvers must fail closed");
    assert!(matches!(err, ControlPlaneStateError::Integrity { .. }));

    // 2. Untrusted signer fails closed.
    let forged = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance"), (&attacker, "forger")],
    );
    let err = orch
        .promote_replacement_slot(
            &forged,
            &trusted,
            &native_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("untrusted signer must fail closed");
    assert!(matches!(err, ControlPlaneStateError::Integrity { .. }));

    // 3. Duplicate-key threshold padding (same key signing twice for threshold=2) fails closed.
    let duplicate_padded = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance"), (&approver_a, "security")],
    );
    let err = orch
        .promote_replacement_slot(
            &duplicate_padded,
            &trusted,
            &native_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("duplicate-key padding must fail closed");
    assert!(matches!(err, ControlPlaneStateError::Integrity { .. }));

    // 4. Failing validation artifact fails closed.
    let failed_validation = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-prod",
        false,
        2,
        &[(&approver_a, "governance"), (&approver_b, "security")],
    );
    let err = orch
        .promote_replacement_slot(
            &failed_validation,
            &trusted,
            &native_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("failed validation must fail closed");
    assert!(matches!(err, ControlPlaneStateError::Integrity { .. }));

    // A receipt edited after it was signed fails closed: the approvers signed how many of them
    // are needed and what the checks found.
    let mut one_of_two = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance")],
    );
    one_of_two.signature_bundle.threshold = 1;
    let mut failure_hidden = failed_validation.clone();
    failure_hidden.validation_artifacts[0].passed = true;
    for (name, changed) in [
        ("one of two approvers", &one_of_two),
        ("a hidden failure", &failure_hidden),
    ] {
        let err = orch
            .promote_replacement_slot(
                changed,
                &trusted,
                &native_authority,
                "2026-12-06T00:01:00Z".to_string(),
            )
            .expect_err(name);
        assert!(
            err.to_string().contains("signature"),
            "{name} was refused for another reason: {err}"
        );
    }

    // 5. Epoch mismatch fails closed.
    let wrong_epoch = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v1",
        SecurityEpoch::from_raw(99),
        1_700_000_000_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance"), (&approver_b, "security")],
    );
    let err = orch
        .promote_replacement_slot(
            &wrong_epoch,
            &trusted,
            &native_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("epoch mismatch must fail closed");
    assert!(matches!(err, ControlPlaneStateError::Integrity { .. }));

    // 6. Authority broadening fails closed without mutating slot_registry.
    let err = orch
        .promote_replacement_slot(
            &valid_receipt,
            &trusted,
            &broadened_authority,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect_err("authority broadening must fail closed");
    assert!(matches!(
        err,
        ControlPlaneStateError::SlotRegistry(ref e)
            if matches!(**e, SlotRegistryError::AuthorityBroadening { .. })
    ));

    // Verify zero mutation of slot_registry or lineage across all rejections.
    assert_eq!(
        orch.slot_registry().get(&slot_id).unwrap().status,
        PromotionStatus::Delegate
    );
    assert!(
        orch.load_replacement_lineage(Some(&slot_id))
            .expect("empty lineage")
            .is_empty()
    );

    // Valid promotion succeeds and persists typed ReplacementLineageEntry.
    let (promoted_slot, promo_row) = orch
        .promote_replacement_slot(
            &valid_receipt,
            &trusted,
            &native_authority,
            "2026-12-06T00:02:00Z".to_string(),
        )
        .expect("valid promotion succeeds");
    assert!(promoted_slot.status.is_native());
    assert_eq!(promoted_slot.implementation_digest, "sha256:native-v1");
    assert_eq!(promo_row.operation_type, "promotion");
    assert_eq!(promo_row.source_state, "sha256:delegate-v1");
    assert_eq!(promo_row.target_state, "sha256:native-v1");

    // Demotion rolls back to delegate digest and persists signed demotion row.
    let (demoted_slot, demo_row) = orch
        .demote_replacement_slot(
            &slot_id,
            "canary latency regression",
            "2026-12-06T00:03:00Z".to_string(),
            1_700_000_060_000,
        )
        .expect("demotion succeeds");
    assert_eq!(demoted_slot.implementation_digest, "sha256:delegate-v1");
    assert!(matches!(
        demoted_slot.status,
        PromotionStatus::Demoted { .. }
    ));
    assert_eq!(demo_row.operation_type, "demotion");
    assert_eq!(demo_row.source_state, "sha256:native-v1");
    assert_eq!(demo_row.target_state, "sha256:delegate-v1");
    assert_eq!(demo_row.receipt_signature.len(), 128);

    // Re-promotion from Demoted records operation_type = "re_promotion".
    let re_promo_receipt = build_signed_replacement_receipt(
        &slot_id,
        "sha256:delegate-v1",
        "sha256:native-v2",
        SecurityEpoch::from_raw(1),
        1_700_000_120_000_000,
        "zone-prod",
        true,
        2,
        &[(&approver_a, "governance"), (&approver_b, "security")],
    );
    let (repromoted_slot, repromo_row) = orch
        .promote_replacement_slot(
            &re_promo_receipt,
            &trusted,
            &native_authority,
            "2026-12-06T00:04:00Z".to_string(),
        )
        .expect("re-promotion succeeds");
    assert_eq!(repromoted_slot.implementation_digest, "sha256:native-v2");
    assert_eq!(repromo_row.operation_type, "re_promotion");

    let lineage = orch
        .load_replacement_lineage(Some(&slot_id))
        .expect("load persisted typed lineage");
    assert_eq!(lineage.len(), 3);
    assert_eq!(
        lineage
            .iter()
            .map(|r| r.operation_type.as_str())
            .collect::<Vec<_>>(),
        vec!["promotion", "demotion", "re_promotion"]
    );
    assert!(lineage[0].sequence_id < lineage[1].sequence_id);
    assert!(lineage[1].sequence_id < lineage[2].sequence_id);
}

#[test]
fn anti_entropy_reconcile_store_with_peer_converges_replay_index_checkpoints_and_lineage() {
    use frankenengine_engine::anti_entropy::ReconcileConfig;
    use frankenengine_engine::slot_registry::{
        AuthorityEnvelope, SlotCapability, SlotId, SlotKind,
    };
    use frankenengine_engine::storage_adapter::StoreKind;

    let signer = SigningKey::from_bytes([0x41; 32]).unwrap();
    let authorized = vec![signer.verification_key()];

    let mut peer_a = ExecutionOrchestrator::new(OrchestratorConfig {
        trace_id_prefix: "peer-a".to_string(),
        ..OrchestratorConfig::default()
    });
    let mut peer_b = ExecutionOrchestrator::new(OrchestratorConfig {
        trace_id_prefix: "peer-b".to_string(),
        ..OrchestratorConfig::default()
    });

    // Real JS execution on both peers populates StoreKind::ReplayIndex.
    assert_eq!(
        peer_a
            .execute(&simple_package("sync-ext-a", "10 + 20"))
            .expect("peer_a execute")
            .execution_value,
        "30"
    );
    assert_eq!(
        peer_b
            .execute(&simple_package("sync-ext-b", "30 + 40"))
            .expect("peer_b execute")
            .execution_value,
        "70"
    );

    // Peer A has genesis cp0; Peer B has cp0 -> cp1 -> cp2.
    let cp0 = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-mesh",
        1,
        std::slice::from_ref(&signer),
    );
    let cp1 = build_signed_policy_checkpoint_v2(
        Some(&cp0),
        1,
        1,
        2_000,
        "zone-mesh",
        2,
        std::slice::from_ref(&signer),
    );
    let cp2 = build_signed_policy_checkpoint_v2(
        Some(&cp1),
        2,
        2,
        3_000,
        "zone-mesh",
        3,
        std::slice::from_ref(&signer),
    );
    peer_a
        .install_policy_checkpoint(cp0.clone(), 1, &authorized)
        .expect("peer_a cp0");
    peer_b
        .install_policy_checkpoint(cp0.clone(), 1, &authorized)
        .expect("peer_b cp0");
    peer_b
        .install_policy_checkpoint(cp1.clone(), 1, &authorized)
        .expect("peer_b cp1");
    peer_b
        .install_policy_checkpoint(cp2.clone(), 1, &authorized)
        .expect("peer_b cp2");

    // Peer A promotes a slot, persisting typed ReplacementLineageEntry.
    let slot_id = SlotId::new("interpreter").unwrap();
    let envelope = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
    };
    peer_a
        .register_replacement_slot(
            slot_id.clone(),
            SlotKind::Interpreter,
            envelope.clone(),
            "sha256:interp-delegate".to_string(),
            "2026-12-06T00:00:00Z".to_string(),
        )
        .expect("register slot on peer_a");
    let receipt = build_signed_replacement_receipt(
        &slot_id,
        "sha256:interp-delegate",
        "sha256:interp-native",
        SecurityEpoch::from_raw(1),
        1_700_000_000_000_000,
        "zone-mesh",
        true,
        1,
        &[(&signer, "governance")],
    );
    peer_a
        .promote_replacement_slot(
            &receipt,
            &authorized,
            &envelope,
            "2026-12-06T00:01:00Z".to_string(),
        )
        .expect("promote slot on peer_a");

    let cfg = ReconcileConfig::default();

    // 1. Bidirectional O(Delta) IBLT convergence on ReplayIndex.
    let replay_report = peer_a
        .reconcile_store_with_peer(StoreKind::ReplayIndex, &mut peer_b, "peer-b", cfg.clone())
        .expect("reconcile ReplayIndex");
    assert!(
        !replay_report.fallback_triggered,
        "small ReplayIndex delta must peel via O(Delta) IBLT without fallback"
    );
    assert!(!replay_report.fetched_keys.is_empty());
    assert!(!replay_report.sent_keys.is_empty());

    // Second round is a zero-delta no-op.
    let replay_noop = peer_a
        .reconcile_store_with_peer(StoreKind::ReplayIndex, &mut peer_b, "peer-b", cfg.clone())
        .expect("second ReplayIndex reconcile");
    assert!(replay_noop.fetched_keys.is_empty());
    assert!(replay_noop.sent_keys.is_empty());

    // 2. PolicyCache advances Peer A monotonically from seq 0 -> seq 2 without rolling back Peer B.
    let cp_report = peer_a
        .reconcile_store_with_peer(StoreKind::PolicyCache, &mut peer_b, "peer-b", cfg.clone())
        .expect("reconcile PolicyCache");
    assert!(!cp_report.fallback_triggered);
    assert!(
        cp_report
            .fetched_keys
            .iter()
            .any(|k| k == "policy_checkpoint_v2/zone-mesh/head")
    );
    assert!(
        !cp_report
            .sent_keys
            .iter()
            .any(|k| k == "policy_checkpoint_v2/zone-mesh/head"),
        "Peer B must never roll back its seq=2 head to Peer A's seq=0 head"
    );
    assert_eq!(peer_a.latest_policy_checkpoint(), Some(&cp2));
    assert_eq!(
        peer_a
            .load_policy_checkpoint_head("zone-mesh")
            .unwrap()
            .as_ref(),
        Some(&cp2)
    );
    assert_eq!(
        peer_b
            .load_policy_checkpoint_head("zone-mesh")
            .unwrap()
            .as_ref(),
        Some(&cp2)
    );

    // 3. ReplacementLineage converges typed SQLModel rows from Peer A to Peer B.
    let lineage_report = peer_a
        .reconcile_store_with_peer(
            StoreKind::ReplacementLineage,
            &mut peer_b,
            "peer-b",
            cfg.clone(),
        )
        .expect("reconcile ReplacementLineage");
    assert!(!lineage_report.fallback_triggered);
    assert_eq!(lineage_report.sent_keys.len(), 1);
    let peer_b_lineage = peer_b
        .load_replacement_lineage(Some(&slot_id))
        .expect("peer_b typed lineage query");
    assert_eq!(peer_b_lineage.len(), 1);
    assert_eq!(peer_b_lineage[0].target_state, "sha256:interp-native");

    // 4. Deterministic exact-difference fallback when delta exceeds tiny IBLT capacity.
    for idx in 0..6 {
        peer_a
            .execute(&simple_package(
                &format!("overflow-ext-{idx}"),
                &format!("100 + {idx}"),
            ))
            .expect("populate overflow executions");
    }
    let tiny_cfg = ReconcileConfig {
        iblt_cells: 2,
        iblt_hashes: 3,
        max_retries: 0,
        retry_scale_factor: 1,
    };
    let fallback_report = peer_a
        .reconcile_store_with_peer(StoreKind::ReplayIndex, &mut peer_b, "peer-b", tiny_cfg)
        .expect("fallback reconcile succeeds");
    assert!(
        fallback_report.fallback_triggered,
        "2-cell IBLT over 6 new entries must trigger exact-difference fallback"
    );
    assert_eq!(fallback_report.sent_keys.len(), 6);
}

#[test]
fn anti_entropy_rejects_forked_policy_checkpoint_chain_and_key_spoofing() {
    use frankenengine_engine::anti_entropy::ReconcileConfig;
    use frankenengine_engine::execution_orchestrator::ControlPlaneStateError;
    use frankenengine_engine::policy_checkpoint::VersionedCheckpointError;
    use frankenengine_engine::storage_adapter::{EventContext, StoreKind};

    let signer = SigningKey::from_bytes([0x51; 32]).unwrap();
    let authorized = vec![signer.verification_key()];

    // Fork test: Peer A has genesis A0; Peer B has independent forked genesis B0 -> B1.
    let mut peer_a = ExecutionOrchestrator::new(OrchestratorConfig {
        trace_id_prefix: "peer-a".to_string(),
        ..OrchestratorConfig::default()
    });
    let mut peer_b = ExecutionOrchestrator::new(OrchestratorConfig {
        trace_id_prefix: "peer-b".to_string(),
        ..OrchestratorConfig::default()
    });

    let cp_a0 = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-fork",
        1,
        std::slice::from_ref(&signer),
    );
    let cp_b0 = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        2_000,
        "zone-fork",
        99,
        std::slice::from_ref(&signer),
    );
    let cp_b1 = build_signed_policy_checkpoint_v2(
        Some(&cp_b0),
        1,
        1,
        3_000,
        "zone-fork",
        100,
        std::slice::from_ref(&signer),
    );
    peer_a
        .install_policy_checkpoint(cp_a0.clone(), 1, &authorized)
        .expect("install A0");
    peer_b
        .install_policy_checkpoint(cp_b0, 1, &authorized)
        .expect("install B0");
    peer_b
        .install_policy_checkpoint(cp_b1, 1, &authorized)
        .expect("install B1");

    let fork_err = peer_a
        .reconcile_store_with_peer(
            StoreKind::PolicyCache,
            &mut peer_b,
            "forked-peer",
            ReconcileConfig::default(),
        )
        .expect_err("forked checkpoint chain must fail closed during anti-entropy");
    assert!(matches!(
        fork_err,
        ControlPlaneStateError::Checkpoint(ref e)
            if matches!(**e, VersionedCheckpointError::ChainLinkageBroken)
    ));
    assert_eq!(
        peer_a
            .load_policy_checkpoint_head("zone-fork")
            .unwrap()
            .as_ref(),
        Some(&cp_a0),
        "Peer A head must remain intact on rejected fork"
    );

    // Key spoofing test: Peer C stores a valid `zone-real` checkpoint under `zone-spoof/head`.
    let mut clean_peer = ExecutionOrchestrator::with_defaults();
    let mut spoof_peer = ExecutionOrchestrator::with_defaults();
    let real_cp = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-real",
        1,
        std::slice::from_ref(&signer),
    );
    let spoof_ctx = EventContext::new("spoof-setup", "spoof", "policy-spoof").unwrap();
    spoof_peer
        .storage_adapter_mut()
        .put(
            StoreKind::PolicyCache,
            "policy_checkpoint_v2/zone-spoof/head".to_string(),
            serde_json::to_vec(&real_cp).unwrap(),
            BTreeMap::new(),
            &spoof_ctx,
        )
        .expect("inject spoofed key on malicious peer");

    let spoof_err = clean_peer
        .reconcile_store_with_peer(
            StoreKind::PolicyCache,
            &mut spoof_peer,
            "spoof-peer",
            ReconcileConfig::default(),
        )
        .expect_err("key/zone spoofed checkpoint record must fail closed");
    assert!(matches!(
        spoof_err,
        ControlPlaneStateError::Integrity { .. }
    ));
    assert!(
        clean_peer
            .load_policy_checkpoint_head("zone-spoof")
            .unwrap()
            .is_none()
    );
}

#[cfg(feature = "sibling-persistence")]
#[test]
fn durable_frankensqlite_checkpoint_replacement_and_anti_entropy_survive_restart() {
    use frankenengine_engine::anti_entropy::ReconcileConfig;
    use frankenengine_engine::slot_registry::{
        AuthorityEnvelope, SlotCapability, SlotId, SlotKind,
    };
    use frankenengine_engine::storage_adapter::StoreKind;

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_a = tmp.path().join("peer_a.sqlite");
    let db_b = tmp.path().join("peer_b.sqlite");

    let signer_a = SigningKey::from_bytes([0x71; 32]).unwrap();
    let signer_b = SigningKey::from_bytes([0x72; 32]).unwrap();
    let authorized = vec![signer_a.verification_key(), signer_b.verification_key()];
    let slot_id = SlotId::new("object-model").unwrap();
    let envelope = AuthorityEnvelope {
        required: vec![SlotCapability::ReadSource],
        permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
    };

    let cp0 = build_signed_policy_checkpoint_v2(
        None,
        0,
        1,
        1_000,
        "zone-durable",
        1,
        &[signer_a.clone(), signer_b.clone()],
    );
    let cp1 = build_signed_policy_checkpoint_v2(
        Some(&cp0),
        1,
        1,
        2_000,
        "zone-durable",
        2,
        &[signer_a.clone(), signer_b.clone()],
    );

    // Phase 1: Write real execution, PolicyCheckpointV2 chain, and typed
    // promotion + demotion rows into Peer A's on-disk FrankenSQLite DB, then drop.
    {
        let mut peer_a = ExecutionOrchestrator::with_defaults();
        peer_a.open_state_db(&db_a).expect("open peer_a state db");
        assert_eq!(
            peer_a
                .execute(&simple_package("durable-js-a", "6 * 7"))
                .expect("durable execute")
                .execution_value,
            "42"
        );
        peer_a
            .install_policy_checkpoint(cp0.clone(), 2, &authorized)
            .expect("durable cp0");
        peer_a
            .install_policy_checkpoint(cp1.clone(), 2, &authorized)
            .expect("durable cp1");
        peer_a
            .register_replacement_slot(
                slot_id.clone(),
                SlotKind::ObjectModel,
                envelope.clone(),
                "sha256:obj-delegate".to_string(),
                "2026-12-06T01:00:00Z".to_string(),
            )
            .expect("register durable slot");
        let receipt = build_signed_replacement_receipt(
            &slot_id,
            "sha256:obj-delegate",
            "sha256:obj-native",
            SecurityEpoch::from_raw(1),
            1_700_000_000_000_000,
            "zone-durable",
            true,
            2,
            &[(&signer_a, "governance"), (&signer_b, "security")],
        );
        peer_a
            .promote_replacement_slot(
                &receipt,
                &authorized,
                &envelope,
                "2026-12-06T01:01:00Z".to_string(),
            )
            .expect("durable promotion");
        peer_a
            .demote_replacement_slot(
                &slot_id,
                "scheduled rollback drill",
                "2026-12-06T01:02:00Z".to_string(),
                1_700_000_060_000,
            )
            .expect("durable demotion");
    }

    // Phase 2: Reopen fresh orchestrators on db_a and db_b, verify Peer A
    // crash/restart recovery, and converge Peer B via anti_entropy over all 3 stores.
    {
        let mut peer_a = ExecutionOrchestrator::with_defaults();
        peer_a.open_state_db(&db_a).expect("reopen peer_a state db");
        assert_eq!(
            peer_a
                .load_policy_checkpoint_head("zone-durable")
                .expect("recover cp1 from disk")
                .as_ref(),
            Some(&cp1)
        );
        let recovered_lineage = peer_a
            .load_replacement_lineage(Some(&slot_id))
            .expect("recover typed lineage from disk");
        assert_eq!(recovered_lineage.len(), 2);
        assert_eq!(recovered_lineage[0].operation_type, "promotion");
        assert_eq!(recovered_lineage[1].operation_type, "demotion");

        let mut peer_b = ExecutionOrchestrator::with_defaults();
        peer_b.open_state_db(&db_b).expect("open peer_b state db");
        assert!(
            peer_b
                .load_policy_checkpoint_head("zone-durable")
                .expect("empty peer_b")
                .is_none()
        );

        let cfg = ReconcileConfig::default();
        for store in [
            StoreKind::ReplayIndex,
            StoreKind::PolicyCache,
            StoreKind::ReplacementLineage,
        ] {
            let report = peer_a
                .reconcile_store_with_peer(store, &mut peer_b, "durable-peer-b", cfg.clone())
                .expect("durable anti-entropy reconcile");
            assert!(!report.fallback_triggered);
            assert!(
                !report.sent_keys.is_empty(),
                "expected records synced to peer_b for store {store}"
            );
        }
    }

    // Phase 3: Reopen a third fresh orchestrator on db_b alone to prove Peer B's
    // reconciled checkpoint head and typed lineage rows persisted to FrankenSQLite.
    let mut peer_b_reopened = ExecutionOrchestrator::with_defaults();
    peer_b_reopened
        .open_state_db(&db_b)
        .expect("reopen peer_b state db after sync");
    assert_eq!(
        peer_b_reopened
            .load_policy_checkpoint_head("zone-durable")
            .expect("peer_b recovered synced cp1")
            .as_ref(),
        Some(&cp1)
    );
    let peer_b_lineage = peer_b_reopened
        .load_replacement_lineage(Some(&slot_id))
        .expect("peer_b recovered synced typed lineage");
    assert_eq!(peer_b_lineage.len(), 2);
    assert_eq!(peer_b_lineage[0].operation_type, "promotion");
    assert_eq!(peer_b_lineage[0].target_state, "sha256:obj-native");
    assert_eq!(peer_b_lineage[1].operation_type, "demotion");
    assert_eq!(peer_b_lineage[1].target_state, "sha256:obj-delegate");
}
