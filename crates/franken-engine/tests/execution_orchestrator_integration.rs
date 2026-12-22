#![forbid(unsafe_code)]
//! Comprehensive integration tests for the `execution_orchestrator` module.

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

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{ConsoleLevel, InterpreterError, LaneChoice};
use frankenengine_engine::bayesian_posterior::RiskState;
use frankenengine_engine::containment_executor::SandboxPolicy;
use frankenengine_engine::control_plane_mock_inventory::{
    OrchestratorContextRefactorOutcome, OrchestratorContextRefactorRunManifest,
    write_orchestrator_context_refactor_bundle_in_root,
};
use frankenengine_engine::declassification_pipeline::{
    DeclassificationPipeline, DeclassificationRequest, LossAssessment,
};
use frankenengine_engine::deterministic_replay::WitnessMode;
use frankenengine_engine::execution_cell::CellError;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    EvidenceCompressionStatus, ExecutionOrchestrator, ExtensionPackage, LossMatrixPreset,
    OrchestratorConfig, OrchestratorError, OrchestratorResult,
};
use frankenengine_engine::expected_loss_selector::ContainmentAction;
use frankenengine_engine::ifc_artifacts::{
    DeclassificationRoute, FlowPolicy, FlowPolicyEnforcement, IfcSchemaVersion, Label,
};
use frankenengine_engine::ir_contract::{ExecutionOutcome, Ir0Module, verify_ir4_linkage};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};

const TEST_DECLASS_ROUTE_ID: &str = "declassify.audit";
const EXPECTED_REPLAY_HINT: &str = "frankenctl replay run --trace <trace.json> --mode strict";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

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

fn package_with_caps(id: &str, source: &str, caps: &[&str]) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: caps.iter().map(|c| c.to_string()).collect(),
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn package_with_metadata(id: &str, source: &str, meta: &[(&str, &str)]) -> ExtensionPackage {
    let mut metadata = BTreeMap::new();
    for (k, v) in meta {
        metadata.insert(k.to_string(), v.to_string());
    }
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

fn default_orch() -> ExecutionOrchestrator {
    ExecutionOrchestrator::with_defaults()
}

fn orch_with_preset(preset: LossMatrixPreset) -> ExecutionOrchestrator {
    ExecutionOrchestrator::new(OrchestratorConfig {
        loss_matrix_preset: preset,
        ..OrchestratorConfig::default()
    })
}

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock should be monotonic enough for temp paths")
        .as_nanos();
    let dir = env::temp_dir().join(format!("{prefix}-{nanos}"));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn execute_simple(orch: &mut ExecutionOrchestrator) -> OrchestratorResult {
    orch.execute(&simple_package("ext-test", "42"))
        .expect("execute should succeed")
}

fn declassification_policy(extension_id: &str) -> FlowPolicy {
    FlowPolicy {
        policy_id: "policy-orchestrator-declass".to_string(),
        extension_id: extension_id.to_string(),
        label_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        clearance_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        allowed_flows: vec![],
        prohibited_flows: vec![],
        declassification_routes: vec![DeclassificationRoute {
            route_id: TEST_DECLASS_ROUTE_ID.to_string(),
            source_label: Label::Secret,
            target_clearance: Label::Public,
            conditions: vec!["audit_approval".to_string()],
        }],
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    }
}

fn low_loss_assessment() -> LossAssessment {
    LossAssessment {
        expected_loss_milli: 10_000,
        data_sensitivity_bps: 1_200,
        sink_exposure_bps: 800,
        historical_abuse_detected: false,
        summary: "low risk".to_string(),
    }
}

fn approved_receipt_for_prepared_declassification(
    orch: &mut ExecutionOrchestrator,
    pkg: &ExtensionPackage,
    prepared: &frankenengine_engine::execution_orchestrator::PreparedRuntimeFlowGuards,
    signing_key: &SigningKey,
) -> (
    String,
    frankenengine_engine::ifc_artifacts::DeclassificationReceipt,
) {
    let obligation = prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("prepared flow guards should expose one declassification obligation");
    let request = DeclassificationRequest {
        request_id: format!("req-{}", prepared.trace_id),
        source_label: Label::Secret,
        sink_clearance: Label::Public,
        extension_id: pkg.extension_id.clone(),
        code_location: "execution_orchestrator_integration::declassify".to_string(),
        trace_id: prepared.trace_id.clone(),
        requested_route_id: obligation
            .declassification_route_ref
            .clone()
            .unwrap_or_else(|| TEST_DECLASS_ROUTE_ID.to_string()),
        decision_contract_id: prepared.decision_id.clone(),
        is_emergency: false,
        timestamp_ms: 1_700_000_010_000,
    };
    let mut pipeline = DeclassificationPipeline::default();
    let receipt = pipeline
        .process(
            &request,
            &declassification_policy(&pkg.extension_id),
            &low_loss_assessment(),
            signing_key,
        )
        .expect("declassification request should be approved");
    assert_eq!(
        receipt.declassification_route_ref.as_str(),
        obligation
            .declassification_route_ref
            .as_deref()
            .unwrap_or(TEST_DECLASS_ROUTE_ID)
    );

    orch.trust_declassification_authorizer_for_contract(
        prepared.decision_id.clone(),
        signing_key.verification_key(),
    );

    (obligation.obligation_id.clone(), receipt)
}

fn assert_required_declassification_summary_in_detail(
    detail: &str,
    obligation: &frankenengine_engine::lowering_pipeline::RequiredDeclassificationArtifactEntry,
) {
    let mut expected_parts = vec![format!(
        "{}@op{}",
        obligation.obligation_id, obligation.op_index
    )];
    if let Some(capability) = obligation.capability.as_deref() {
        expected_parts.push(format!("capability={capability}"));
    }
    expected_parts.push(format!(
        "decision_contract={}",
        obligation.decision_contract_id
    ));
    if let Some(route) = obligation.declassification_route_ref.as_deref() {
        expected_parts.push(format!("route={route}"));
    }
    expected_parts.push(format!("replay_hint='{EXPECTED_REPLAY_HINT}'"));

    let expected_summary = expected_parts.join(" ");
    assert!(detail.contains(&expected_summary));
    assert!(!detail.contains("--obligation"));
}

// =========================================================================
// Section 1: End-to-end pipeline
// =========================================================================

#[test]
fn e2e_simple_literal_produces_complete_result() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);

    assert_eq!(result.extension_id, "ext-test");
    assert!(!result.trace_id.is_empty());
    assert!(!result.decision_id.is_empty());
    assert!(!result.source_label.is_empty());
    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
    assert!(result.instructions_executed > 0);
    assert_eq!(result.epoch, SecurityEpoch::from_raw(1));
}

#[test]
fn declared_package_capability_allows_orchestrated_hostcall_execution() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-hostcall-allow",
        r#""hostcall<\"net.write\">";"#,
        &["net.write"],
    );

    let result = orch
        .execute(&pkg)
        .expect("declared package capability should reach the interpreter lane");

    assert_eq!(result.execution_value, "undefined");
    assert!(result.instructions_executed > 0);
}

#[test]
fn missing_package_capability_denies_orchestrated_hostcall_execution() {
    let mut orch = default_orch();
    let pkg = simple_package("ext-hostcall-deny", r#""hostcall<\"net.write\">";"#);

    let err = orch
        .execute(&pkg)
        .expect_err("hostcall should fail closed when package capability is missing");

    match err.primary_error() {
        OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability }) => {
            assert_eq!(capability, "net.write");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn staged_receipt_allows_public_orchestrator_declassification_without_internal_guard_capability() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-allow",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    assert!(
        !pkg.capabilities.iter().any(|cap| cap == "ifc.check_flow"),
        "packages should not need to declare the internal IFC runtime guard capability"
    );

    let prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("preflight should expose the declassification obligation");
    assert_eq!(
        prepared
            .ir2_flow_proof_artifact
            .required_declassifications
            .len(),
        1
    );
    let obligation = &prepared.ir2_flow_proof_artifact.required_declassifications[0];
    assert_eq!(obligation.capability.as_deref(), Some("declassify.audit"));
    assert_eq!(obligation.decision_contract_id, prepared.decision_id);
    assert_eq!(
        obligation.declassification_route_ref.as_deref(),
        Some(TEST_DECLASS_ROUTE_ID)
    );

    let signing_key = SigningKey::from_bytes([23u8; 32]).unwrap();
    let (obligation_id, receipt) =
        approved_receipt_for_prepared_declassification(&mut orch, &pkg, &prepared, &signing_key);
    assert_eq!(
        receipt.declassification_route_ref.as_str(),
        TEST_DECLASS_ROUTE_ID
    );
    orch.stage_declassification_receipt_for_obligation(
        prepared.trace_id.clone(),
        obligation_id,
        receipt,
    );

    let result = orch
        .execute(&pkg)
        .expect("approved staged receipt should allow the runtime-guarded declassification path");

    assert_eq!(result.trace_id, prepared.trace_id);
    assert_eq!(result.decision_id, prepared.decision_id);
    assert_eq!(result.execution_value, "undefined");
    assert!(result.instructions_executed > 0);
}

#[test]
fn unresolved_declassification_obligation_surfaces_operator_detail_on_execute_path() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-unresolved",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("preflight should expose the declassification obligation");
    let obligation = prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("preflight should expose one declassification obligation");

    let err = orch
        .execute(&pkg)
        .expect_err("unresolved declassification should fail closed on the execute path");
    match err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("unresolved IFC runtime obligations"));
            assert!(detail.contains("pending declassifications=1"));
            assert_required_declassification_summary_in_detail(detail, obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn staged_receipt_with_route_mismatch_fails_closed_after_preflight() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-route-mismatch",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("preflight should expose the declassification obligation");
    let obligation = prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("preflight should expose one declassification obligation");
    assert_eq!(
        obligation.declassification_route_ref.as_deref(),
        Some(TEST_DECLASS_ROUTE_ID)
    );

    let signing_key = SigningKey::from_bytes([41u8; 32]).unwrap();
    let (obligation_id, receipt) =
        approved_receipt_for_prepared_declassification(&mut orch, &pkg, &prepared, &signing_key);
    let mut wrong_route_receipt = receipt.clone();
    wrong_route_receipt.declassification_route_ref = "declassify.other".to_string();
    wrong_route_receipt
        .sign(&signing_key)
        .expect("mutated route receipt should be re-signed");
    orch.stage_declassification_receipt_for_obligation(
        prepared.trace_id.clone(),
        obligation_id,
        wrong_route_receipt,
    );

    let err = orch
        .execute(&pkg)
        .expect_err("route-mismatched staged receipt must fail closed");
    match err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("receipt-linked declassification failed"));
            assert!(detail.contains("route"));
            assert_required_declassification_summary_in_detail(detail, obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn failed_staged_receipt_with_decision_contract_mismatch_allows_clean_retry() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-contract-mismatch",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let first_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("initial preflight should succeed");
    let first_obligation = first_prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("initial preflight should expose a declassification obligation");

    let bad_signing_key = SigningKey::from_bytes([26u8; 32]).unwrap();
    let (_, bad_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &first_prepared,
        &bad_signing_key,
    );
    let mut wrong_contract_receipt = bad_receipt.clone();
    wrong_contract_receipt.decision_contract_id = "decision-other".to_string();
    wrong_contract_receipt
        .sign(&bad_signing_key)
        .expect("mutated receipt should be re-signed for a valid contract-mismatch test");
    orch.stage_declassification_receipt_for_obligation(
        first_prepared.trace_id.clone(),
        first_obligation.obligation_id.clone(),
        wrong_contract_receipt,
    );

    let first_err = orch
        .execute(&pkg)
        .expect_err("contract-mismatched staged receipt should fail closed");
    match first_err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("receipt-linked declassification failed"));
            assert!(detail.contains("decision contract"));
            assert_required_declassification_summary_in_detail(detail, first_obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let second_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("fresh preflight should still succeed after the failed attempt");
    assert_ne!(second_prepared.trace_id, first_prepared.trace_id);
    assert_ne!(second_prepared.decision_id, first_prepared.decision_id);

    let good_signing_key = SigningKey::from_bytes([27u8; 32]).unwrap();
    let (second_obligation_id, good_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &second_prepared,
        &good_signing_key,
    );
    orch.stage_declassification_receipt_for_obligation(
        second_prepared.trace_id.clone(),
        second_obligation_id,
        good_receipt,
    );

    let result = orch
        .execute(&pkg)
        .expect("fresh preflight and valid receipt should recover after contract mismatch");
    assert_eq!(result.trace_id, second_prepared.trace_id);
    assert_eq!(result.decision_id, second_prepared.decision_id);
    assert_eq!(result.execution_value, "undefined");
}

#[test]
fn failed_staged_receipt_with_source_label_mismatch_allows_clean_retry() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-source-mismatch",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let first_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("initial preflight should succeed");
    let first_obligation = first_prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("initial preflight should expose a declassification obligation");

    let bad_signing_key = SigningKey::from_bytes([28u8; 32]).unwrap();
    let (_, bad_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &first_prepared,
        &bad_signing_key,
    );
    let mut wrong_source_receipt = bad_receipt.clone();
    wrong_source_receipt.source_label = Label::Public;
    wrong_source_receipt
        .sign(&bad_signing_key)
        .expect("mutated receipt should be re-signed for a valid source-label mismatch test");
    orch.stage_declassification_receipt_for_obligation(
        first_prepared.trace_id.clone(),
        first_obligation.obligation_id.clone(),
        wrong_source_receipt,
    );

    let first_err = orch
        .execute(&pkg)
        .expect_err("source-label-mismatched staged receipt should fail closed");
    match first_err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("receipt-linked declassification failed"));
            assert!(detail.contains("source label does not match"));
            assert_required_declassification_summary_in_detail(detail, first_obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let second_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("fresh preflight should still succeed after the failed attempt");
    assert_ne!(second_prepared.trace_id, first_prepared.trace_id);
    assert_ne!(second_prepared.decision_id, first_prepared.decision_id);

    let good_signing_key = SigningKey::from_bytes([29u8; 32]).unwrap();
    let (second_obligation_id, good_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &second_prepared,
        &good_signing_key,
    );
    orch.stage_declassification_receipt_for_obligation(
        second_prepared.trace_id.clone(),
        second_obligation_id,
        good_receipt,
    );

    let result = orch
        .execute(&pkg)
        .expect("fresh preflight and valid receipt should recover after source-label mismatch");
    assert_eq!(result.trace_id, second_prepared.trace_id);
    assert_eq!(result.decision_id, second_prepared.decision_id);
    assert_eq!(result.execution_value, "undefined");
}

#[test]
fn failed_staged_receipt_with_sink_clearance_mismatch_allows_clean_retry() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-sink-mismatch",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let first_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("initial preflight should succeed");
    let first_obligation = first_prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("initial preflight should expose a declassification obligation");

    let bad_signing_key = SigningKey::from_bytes([30u8; 32]).unwrap();
    let (_, bad_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &first_prepared,
        &bad_signing_key,
    );
    let mut wrong_sink_receipt = bad_receipt.clone();
    wrong_sink_receipt.sink_clearance = Label::Internal;
    wrong_sink_receipt
        .sign(&bad_signing_key)
        .expect("mutated receipt should be re-signed for a valid sink-clearance mismatch test");
    orch.stage_declassification_receipt_for_obligation(
        first_prepared.trace_id.clone(),
        first_obligation.obligation_id.clone(),
        wrong_sink_receipt,
    );

    let first_err = orch
        .execute(&pkg)
        .expect_err("sink-clearance-mismatched staged receipt should fail closed");
    match first_err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("receipt-linked declassification failed"));
            assert!(detail.contains("sink clearance internal cannot flow"));
            assert_required_declassification_summary_in_detail(detail, first_obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let second_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("fresh preflight should still succeed after the failed attempt");
    assert_ne!(second_prepared.trace_id, first_prepared.trace_id);
    assert_ne!(second_prepared.decision_id, first_prepared.decision_id);

    let good_signing_key = SigningKey::from_bytes([31u8; 32]).unwrap();
    let (second_obligation_id, good_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &second_prepared,
        &good_signing_key,
    );
    orch.stage_declassification_receipt_for_obligation(
        second_prepared.trace_id.clone(),
        second_obligation_id,
        good_receipt,
    );

    let result = orch
        .execute(&pkg)
        .expect("fresh preflight and valid receipt should recover after sink-clearance mismatch");
    assert_eq!(result.trace_id, second_prepared.trace_id);
    assert_eq!(result.decision_id, second_prepared.decision_id);
    assert_eq!(result.execution_value, "undefined");
}

#[test]
fn failed_staged_receipt_allows_clean_retry_via_fresh_preflight_and_receipt() {
    let mut orch = default_orch();
    let pkg = package_with_caps(
        "ext-declassify-retry",
        r#""hostcall<\"declassify.audit\"> secret_token";"#,
        &["declassify.audit"],
    );

    let first_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("initial preflight should succeed");
    let first_obligation = first_prepared
        .ir2_flow_proof_artifact
        .required_declassifications
        .first()
        .expect("initial preflight should expose a declassification obligation");
    let bad_signing_key = SigningKey::from_bytes([24u8; 32]).unwrap();
    let (_, bad_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &first_prepared,
        &bad_signing_key,
    );
    let mut wrong_trace_receipt = bad_receipt.clone();
    wrong_trace_receipt.replay_linkage = "trace-other".to_string();
    wrong_trace_receipt
        .sign(&bad_signing_key)
        .expect("mutated receipt should be re-signed for a valid invalid-linkage test");
    orch.stage_declassification_receipt_for_obligation(
        first_prepared.trace_id.clone(),
        first_obligation.obligation_id.clone(),
        wrong_trace_receipt,
    );

    let first_err = orch
        .execute(&pkg)
        .expect_err("invalid staged receipt should fail closed");
    match first_err.primary_error() {
        OrchestratorError::IfcRuntimeGuardBlocked { detail } => {
            assert!(detail.contains("receipt-linked declassification failed"));
            assert!(detail.contains("replay linkage does not match trace"));
            assert_required_declassification_summary_in_detail(detail, first_obligation);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let second_prepared = orch
        .prepare_next_runtime_flow_guards(&pkg)
        .expect("fresh preflight should still succeed after the failed attempt");
    assert_ne!(second_prepared.trace_id, first_prepared.trace_id);
    assert_ne!(second_prepared.decision_id, first_prepared.decision_id);

    let good_signing_key = SigningKey::from_bytes([25u8; 32]).unwrap();
    let (second_obligation_id, good_receipt) = approved_receipt_for_prepared_declassification(
        &mut orch,
        &pkg,
        &second_prepared,
        &good_signing_key,
    );
    orch.stage_declassification_receipt_for_obligation(
        second_prepared.trace_id.clone(),
        second_obligation_id,
        good_receipt,
    );

    let result = orch
        .execute(&pkg)
        .expect("fresh preflight and valid receipt should recover after the failed attempt");
    assert_eq!(result.trace_id, second_prepared.trace_id);
    assert_eq!(result.decision_id, second_prepared.decision_id);
    assert_eq!(result.execution_value, "undefined");
}

#[test]
fn e2e_result_has_lowering_witnesses() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(!result.lowering_witnesses.is_empty());
}

#[test]
fn e2e_result_has_lowering_events() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(!result.lowering_events.is_empty());
}

#[test]
fn e2e_result_has_cell_events() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(!result.cell_events.is_empty());
}

#[test]
fn e2e_result_has_finalize_result() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(
        result
            .finalize_result
            .as_ref()
            .is_some_and(|done| done.success)
    );
}

#[test]
fn low_cell_close_budget_returns_cell_budget_exhausted_error() {
    let cfg = OrchestratorConfig {
        cell_close_budget_ms: 1,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let err = orch
        .execute(&simple_package("ext-budget", "42"))
        .expect_err("close budget should fail fast");
    let failure = err
        .post_cell_failure()
        .expect("cell-close failures must retain cleanup evidence");

    match failure.primary_error.as_ref() {
        OrchestratorError::Cell(CellError::BudgetExhausted {
            requested_ms,
            remaining_ms,
            ..
        }) => {
            assert_eq!(*requested_ms, 2);
            assert_eq!(*remaining_ms, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(matches!(
        failure.cleanup.close_error,
        Some(CellError::BudgetExhausted { .. })
    ));
}

#[test]
fn production_orchestrator_source_avoids_control_plane_mocks() {
    let path = format!(
        "{}/src/execution_orchestrator.rs",
        env!("CARGO_MANIFEST_DIR")
    );
    let source = fs::read_to_string(path).expect("read execution_orchestrator source");

    assert!(!source.contains("use crate::control_plane::mocks"));
    assert!(!source.contains("MockCx::new("));
    assert!(!source.contains("MockBudget::new("));
    assert!(!source.contains("trace_id_from_seed"));
}

#[test]
fn orchestrator_context_refactor_bundle_emits_expected_artifacts() {
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("canonicalize workspace root");
    let out_dir = unique_temp_dir("orchestrator-context-refactor");
    let commands = vec![
        "rch exec -- cargo run -p frankenengine-engine --bin franken_orchestrator_context_refactor -- --out-dir /tmp/out"
            .to_string(),
    ];

    let artifacts =
        write_orchestrator_context_refactor_bundle_in_root(&workspace_root, &out_dir, &commands)
            .expect("bundle should be written");

    assert_eq!(artifacts.outcome, OrchestratorContextRefactorOutcome::Pass);
    assert!(artifacts.contract_path.exists());
    assert!(artifacts.report_path.exists());
    assert!(artifacts.trace_ids_path.exists());
    assert!(artifacts.run_manifest_path.exists());
    assert!(artifacts.events_path.exists());
    assert!(artifacts.commands_path.exists());
    assert!(artifacts.step_logs_dir.join("step_001_scan.log").exists());
    assert!(artifacts.summary_path.exists());
    assert!(artifacts.env_path.exists());
    assert!(artifacts.repro_lock_path.exists());

    let manifest: OrchestratorContextRefactorRunManifest =
        serde_json::from_slice(&fs::read(&artifacts.run_manifest_path).expect("read manifest"))
            .unwrap();
    assert_eq!(manifest.outcome, OrchestratorContextRefactorOutcome::Pass);
    assert_eq!(
        manifest.artifact_paths.production_context_path_contract,
        "production_context_path_contract.json"
    );
    assert_eq!(
        manifest.artifact_paths.orchestrator_context_refactor_report,
        "orchestrator_context_refactor_report.json"
    );

    let _ = fs::remove_dir_all(out_dir);
}

#[test]
fn e2e_result_has_adaptive_router_summary() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.adaptive_router_summary.is_some());
}

#[test]
fn e2e_result_has_ir3_schedule_cost() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.ir3_schedule_cost.is_some());
}

#[test]
fn e2e_result_has_optimal_stopping_certificate() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.optimal_stopping_certificate.is_some());
}

#[test]
fn e2e_result_has_evidence_compression_certificate() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert_eq!(
        result.evidence_compression_status,
        EvidenceCompressionStatus::Certified
    );
    assert!(result.evidence_compression_certificate.is_some());
}

// =========================================================================
// Section 2: Validation errors
// =========================================================================

#[test]
fn empty_source_returns_empty_source_error() {
    let mut orch = default_orch();
    let pkg = simple_package("ext-1", "");
    let err = orch.execute(&pkg).expect_err("should fail");
    assert!(matches!(err, OrchestratorError::EmptySource));
}

#[test]
fn whitespace_only_source_returns_empty_source_error() {
    let mut orch = default_orch();
    let pkg = simple_package("ext-ws", "   \t\n  ");
    let err = orch.execute(&pkg).expect_err("should fail");
    assert!(matches!(err, OrchestratorError::EmptySource));
}

#[test]
fn empty_extension_id_returns_empty_id_error() {
    let mut orch = default_orch();
    let pkg = simple_package("", "42");
    let err = orch.execute(&pkg).expect_err("should fail");
    assert!(matches!(err, OrchestratorError::EmptyExtensionId));
}

#[test]
fn whitespace_only_extension_id_returns_empty_id_error() {
    let mut orch = default_orch();
    let pkg = simple_package("   ", "42");
    let err = orch.execute(&pkg).expect_err("should fail");
    assert!(matches!(err, OrchestratorError::EmptyExtensionId));
}

#[test]
fn both_empty_source_and_id_returns_first_validation_error() {
    let mut orch = default_orch();
    let pkg = simple_package("", "");
    let err = orch.execute(&pkg).expect_err("should fail");
    // Source is checked first in validate_package
    assert!(matches!(err, OrchestratorError::EmptySource));
}

// =========================================================================
// Section 3: OrchestratorError Display + trait
// =========================================================================

#[test]
fn error_display_empty_source_contains_keyword() {
    let err = OrchestratorError::EmptySource;
    assert!(err.to_string().contains("empty"), "got: {}", err);
}

#[test]
fn error_display_empty_extension_id_contains_keyword() {
    let err = OrchestratorError::EmptyExtensionId;
    let msg = err.to_string();
    assert!(
        msg.contains("extension_id") || msg.contains("empty"),
        "got: {msg}"
    );
}

#[test]
fn error_display_variants_are_distinct() {
    let a = OrchestratorError::EmptySource.to_string();
    let b = OrchestratorError::EmptyExtensionId.to_string();
    assert_ne!(a, b);
}

#[test]
fn error_implements_std_error_trait() {
    let e: Box<dyn std::error::Error> = Box::new(OrchestratorError::EmptySource);
    assert!(!e.to_string().is_empty());
}

// =========================================================================
// Section 4: LossMatrixPreset
// =========================================================================

#[test]
fn loss_matrix_preset_serde_roundtrip_all_variants() {
    for preset in [
        LossMatrixPreset::Balanced,
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Permissive,
    ] {
        let json = serde_json::to_string(&preset).unwrap();
        let back: LossMatrixPreset = serde_json::from_str(&json).unwrap();
        assert_eq!(preset, back, "roundtrip failed for {preset:?}");
    }
}

#[test]
fn loss_matrix_preset_debug_format() {
    assert_eq!(format!("{:?}", LossMatrixPreset::Balanced), "Balanced");
    assert_eq!(
        format!("{:?}", LossMatrixPreset::Conservative),
        "Conservative"
    );
    assert_eq!(format!("{:?}", LossMatrixPreset::Permissive), "Permissive");
}

#[test]
fn loss_matrix_preset_copy_and_clone() {
    let a = LossMatrixPreset::Balanced;
    let b = a; // Copy
    let c = a; // Clone
    assert_eq!(a, b);
    assert_eq!(a, c);
}

#[test]
fn loss_matrix_preset_eq_ne() {
    assert_eq!(LossMatrixPreset::Balanced, LossMatrixPreset::Balanced);
    assert_ne!(LossMatrixPreset::Balanced, LossMatrixPreset::Conservative);
    assert_ne!(LossMatrixPreset::Conservative, LossMatrixPreset::Permissive);
    assert_ne!(LossMatrixPreset::Permissive, LossMatrixPreset::Balanced);
}

// =========================================================================
// Section 5: OrchestratorConfig
// =========================================================================

#[test]
fn default_config_field_values() {
    let cfg = OrchestratorConfig::default();
    assert_eq!(cfg.loss_matrix_preset, LossMatrixPreset::Balanced);
    assert!(cfg.force_lane.is_none());
    assert_eq!(cfg.drain_deadline_ticks, 10_000);
    assert_eq!(cfg.cell_close_budget_ms, 10_000);
    assert_eq!(cfg.max_concurrent_sagas, 4);
    assert_eq!(cfg.epoch, SecurityEpoch::from_raw(1));
    assert_eq!(cfg.parse_goal, ParseGoal::Script);
    assert_eq!(cfg.trace_id_prefix, "orch");
    assert_eq!(cfg.policy_id, "default-policy");
    assert_eq!(cfg.witness_mode, WitnessMode::CanonicalPropertyResolution);
}

#[test]
fn config_clone_preserves_all_fields() {
    let cfg = OrchestratorConfig {
        loss_matrix_preset: LossMatrixPreset::Conservative,
        force_lane: Some(LaneChoice::V8),
        sandbox_policy: Default::default(),
        drain_deadline_ticks: 99_999,
        work_pool: None,
        cell_close_budget_ms: 77,
        max_concurrent_sagas: 16,
        epoch: SecurityEpoch::from_raw(77),
        parse_goal: ParseGoal::Module,
        commonjs_entry: false,
        trace_id_prefix: "clone-test".to_string(),
        policy_id: "policy-clone".to_string(),
        parser_options: Default::default(),
        module_conditions: vec!["development".to_string()],
        auto_size_register_window: false,
        witness_mode: WitnessMode::ComposableV1,
    };
    let cloned = cfg.clone();
    assert_eq!(cloned.loss_matrix_preset, LossMatrixPreset::Conservative);
    assert_eq!(cloned.force_lane, Some(LaneChoice::V8));
    assert_eq!(cloned.sandbox_policy, cfg.sandbox_policy);
    assert_eq!(cloned.drain_deadline_ticks, 99_999);
    assert_eq!(cloned.cell_close_budget_ms, 77);
    assert_eq!(cloned.max_concurrent_sagas, 16);
    assert_eq!(cloned.epoch, SecurityEpoch::from_raw(77));
    assert_eq!(cloned.parse_goal, ParseGoal::Module);
    assert_eq!(cloned.trace_id_prefix, "clone-test");
    assert_eq!(cloned.policy_id, "policy-clone");
    assert_eq!(cloned.module_conditions, ["development"]);
    assert_eq!(cloned.witness_mode, WitnessMode::ComposableV1);
}

// =========================================================================
// Section 6: ExtensionPackage serde
// =========================================================================

#[test]
fn extension_package_serde_roundtrip() {
    let pkg = ExtensionPackage {
        extension_id: "ext-serde".to_string(),
        source: "1+2".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["fs_read".to_string(), "net".to_string()],
        version: "2.0.0".to_string(),
        metadata: {
            let mut m = BTreeMap::new();
            m.insert("author".to_string(), "test".to_string());
            m
        },
    };
    let json = serde_json::to_string(&pkg).unwrap();
    let back: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(back.extension_id, "ext-serde");
    assert_eq!(back.source, "1+2");
    assert_eq!(back.capabilities.len(), 2);
    assert_eq!(back.version, "2.0.0");
    assert_eq!(back.metadata.get("author").unwrap(), "test");
}

#[test]
fn extension_package_empty_metadata_serde() {
    let pkg = simple_package("ext-empty-meta", "42");
    let json = serde_json::to_string(&pkg).unwrap();
    let restored: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert!(restored.metadata.is_empty());
    assert_eq!(restored.extension_id, "ext-empty-meta");
}

#[test]
fn extension_package_serde_deterministic() {
    let pkg = simple_package("det-ext", "42");
    let json1 = serde_json::to_string(&pkg).unwrap();
    let json2 = serde_json::to_string(&pkg).unwrap();
    assert_eq!(json1, json2);
}

#[test]
fn extension_package_many_capabilities_serde() {
    let caps: Vec<String> = (0..20).map(|i| format!("cap_{i}")).collect();
    let pkg = ExtensionPackage {
        extension_id: "many-cap".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: caps.clone(),
        version: "3.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let json = serde_json::to_string(&pkg).unwrap();
    let back: ExtensionPackage = serde_json::from_str(&json).unwrap();
    assert_eq!(back.capabilities.len(), 20);
}

// =========================================================================
// Section 7: Fresh orchestrator state
// =========================================================================

#[test]
fn fresh_orchestrator_execution_count_zero() {
    let orch = default_orch();
    assert_eq!(orch.execution_count(), 0);
}

#[test]
fn fresh_orchestrator_ledger_empty() {
    let orch = default_orch();
    assert_eq!(orch.ledger().len(), 0);
    assert!(orch.ledger().is_empty());
}

#[test]
fn fresh_orchestrator_saga_orchestrator_empty() {
    let orch = default_orch();
    assert_eq!(orch.saga_orchestrator().active_count(), 0);
}

// =========================================================================
// Section 8: Execution counting
// =========================================================================

#[test]
fn execution_count_increments_per_call() {
    let mut orch = default_orch();
    assert_eq!(orch.execution_count(), 0);
    orch.execute(&simple_package("ext-a", "42")).unwrap();
    assert_eq!(orch.execution_count(), 1);
    orch.execute(&simple_package("ext-b", "42")).unwrap();
    assert_eq!(orch.execution_count(), 2);
    orch.execute(&simple_package("ext-c", "42")).unwrap();
    assert_eq!(orch.execution_count(), 3);
}

#[test]
fn execution_count_does_not_increment_on_validation_error() {
    let mut orch = default_orch();
    let _ = orch.execute(&simple_package("", "42"));
    assert_eq!(orch.execution_count(), 0);
}

// =========================================================================
// Section 9: Multiple executions
// =========================================================================

#[test]
fn multiple_executions_accumulate_ledger_entries() {
    let mut orch = default_orch();
    for i in 0..5 {
        let pkg = simple_package(&format!("ext-{i}"), "42");
        orch.execute(&pkg).expect("execute");
    }
    assert_eq!(orch.execution_count(), 5);
    assert!(orch.ledger().len() >= 5);
}

#[test]
fn successive_trace_ids_are_unique() {
    let mut orch = default_orch();
    let r0 = orch.execute(&simple_package("ext-0", "42")).unwrap();
    let r1 = orch.execute(&simple_package("ext-1", "42")).unwrap();
    let r2 = orch.execute(&simple_package("ext-2", "42")).unwrap();
    assert_ne!(r0.trace_id, r1.trace_id);
    assert_ne!(r1.trace_id, r2.trace_id);
    assert_ne!(r0.trace_id, r2.trace_id);
}

#[test]
fn successive_decision_ids_are_unique() {
    let mut orch = default_orch();
    let r0 = orch.execute(&simple_package("ext-0", "42")).unwrap();
    let r1 = orch.execute(&simple_package("ext-1", "42")).unwrap();
    assert_ne!(r0.decision_id, r1.decision_id);
}

// =========================================================================
// Section 10: Trace and decision ID format
// =========================================================================

#[test]
fn trace_id_uses_configured_prefix() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.trace_id.starts_with("orch:"));
}

#[test]
fn decision_id_uses_configured_prefix() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.decision_id.starts_with("orch:decision:"));
}

#[test]
fn custom_trace_prefix_appears_in_ids() {
    let cfg = OrchestratorConfig {
        trace_id_prefix: "myprefix".to_string(),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-x", "42")).unwrap();
    assert!(result.trace_id.starts_with("myprefix:"));
    assert!(result.decision_id.starts_with("myprefix:decision:"));
}

// =========================================================================
// Section 11: Source label
// =========================================================================

#[test]
fn source_label_contains_extension_id() {
    let mut orch = default_orch();
    let result = orch.execute(&simple_package("my-ext-123", "42")).unwrap();
    assert!(
        result.source_label.contains("my-ext-123"),
        "got: {}",
        result.source_label
    );
}

// =========================================================================
// Section 12: Preset variations
// =========================================================================

#[test]
fn balanced_preset_produces_valid_result() {
    let mut orch = orch_with_preset(LossMatrixPreset::Balanced);
    let result = orch.execute(&simple_package("ext-b", "42")).unwrap();
    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
}

#[test]
fn conservative_preset_produces_valid_result() {
    let mut orch = orch_with_preset(LossMatrixPreset::Conservative);
    let result = orch.execute(&simple_package("ext-c", "42")).unwrap();
    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
}

#[test]
fn permissive_preset_produces_valid_result() {
    let mut orch = orch_with_preset(LossMatrixPreset::Permissive);
    let result = orch.execute(&simple_package("ext-p", "42")).unwrap();
    assert!(result.posterior.is_valid());
    assert!(!result.evidence_entries.is_empty());
}

#[test]
fn all_presets_produce_valid_posteriors() {
    for preset in [
        LossMatrixPreset::Balanced,
        LossMatrixPreset::Conservative,
        LossMatrixPreset::Permissive,
    ] {
        let mut orch = orch_with_preset(preset);
        let result = orch
            .execute(&simple_package("ext-all", "42"))
            .unwrap_or_else(|e| panic!("{preset:?} failed: {e}"));
        assert!(result.posterior.is_valid(), "{preset:?}: invalid posterior");
    }
}

// =========================================================================
// Section 13: Epoch propagation
// =========================================================================

#[test]
fn custom_epoch_propagates_to_result() {
    let cfg = OrchestratorConfig {
        epoch: SecurityEpoch::from_raw(42),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-ep", "42")).unwrap();
    assert_eq!(result.epoch, SecurityEpoch::from_raw(42));
}

#[test]
fn high_epoch_propagates() {
    let cfg = OrchestratorConfig {
        epoch: SecurityEpoch::from_raw(999_999),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-high", "42")).unwrap();
    assert_eq!(result.epoch, SecurityEpoch::from_raw(999_999));
}

// =========================================================================
// Section 14: Evidence entry field validation
// =========================================================================

#[test]
fn evidence_entry_has_trace_id_matching_result() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    for entry in &result.evidence_entries {
        assert_eq!(entry.trace_id, result.trace_id);
    }
}

#[test]
fn evidence_entry_has_decision_id_matching_result() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    for entry in &result.evidence_entries {
        assert_eq!(entry.decision_id, result.decision_id);
    }
}

#[test]
fn evidence_entry_has_populated_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let entry = &result.evidence_entries[0];
    assert!(!entry.entry_id.is_empty());
    assert!(!entry.evidence_hash.is_empty());
    assert!(!entry.candidates.is_empty());
    assert!(!entry.chosen_action.action_name.is_empty());
    assert!(!entry.witnesses.is_empty());
}

#[test]
fn evidence_entry_metadata_contains_extension_fields() {
    let mut orch = default_orch();
    let result = orch.execute(&simple_package("ext-meta", "42")).unwrap();
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("extension_id"));
    assert!(entry.metadata.contains_key("extension_version"));
    assert!(entry.metadata.contains_key("capabilities_count"));
}

#[test]
fn evidence_entry_metadata_contains_adaptive_router_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("adaptive_router_regime"));
    assert!(entry.metadata.contains_key("adaptive_router_regret"));
    assert!(entry.metadata.contains_key("adaptive_router_bound"));
    assert!(entry.metadata.contains_key("adaptive_router_exact_regret"));
}

#[test]
fn evidence_entry_metadata_contains_ir3_schedule_cost() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("ir3_schedule_cost"));
}

#[test]
fn evidence_entry_metadata_contains_optimal_stopping_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("optimal_stopping_algorithm"));
    assert!(entry.metadata.contains_key("optimal_stopping_observations"));
}

#[test]
fn evidence_entry_metadata_contains_compression_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let entry = &result.evidence_entries[0];
    assert!(entry.metadata.contains_key("evidence_entropy_millibits"));
    assert!(entry.metadata.contains_key("evidence_shannon_bound_bits"));
    assert!(
        entry
            .metadata
            .contains_key("evidence_overhead_ratio_millionths")
    );
}

// =========================================================================
// Section 15: Capabilities propagation
// =========================================================================

#[test]
fn capabilities_count_recorded_in_evidence_metadata() {
    let pkg = package_with_caps("ext-cap", "42", &["fs_read", "net", "crypto"]);
    let mut orch = default_orch();
    let result = orch.execute(&pkg).unwrap();
    let entry = &result.evidence_entries[0];
    let count = entry.metadata.get("capabilities_count").unwrap();
    assert_eq!(count, "3");
    assert_eq!(
        entry
            .metadata
            .get("canonical_capabilities_count")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn canonical_capability_count_prevents_alias_duplicate_and_unknown_risk_inflation() {
    let canonical = package_with_caps("ext-cap-risk", "42", &["fs_read", "network_egress"]);
    let noisy = package_with_caps(
        "ext-cap-risk",
        "42",
        &[
            "fs_read",
            "fs",
            "fs:read",
            "network_egress",
            "net",
            "unknown",
            "unknown",
        ],
    );

    let canonical_result = default_orch().execute(&canonical).unwrap();
    let noisy_result = default_orch().execute(&noisy).unwrap();
    let canonical_metadata = &canonical_result.evidence_entries[0].metadata;
    let noisy_metadata = &noisy_result.evidence_entries[0].metadata;

    assert_eq!(
        canonical_metadata
            .get("canonical_capabilities_count")
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        noisy_metadata
            .get("canonical_capabilities_count")
            .map(String::as_str),
        Some("2")
    );
    assert_eq!(
        noisy_metadata.get("capabilities_count").map(String::as_str),
        Some("7")
    );
    assert_eq!(canonical_result.posterior, noisy_result.posterior);
}

#[test]
fn posterior_and_stopping_state_are_isolated_per_extension() {
    // Only a refused host call moves the posterior of a run that finishes. At
    // this prior the live guardplane sandboxes the first host call, and the
    // sandbox policy does not include `console`. The posteriors compared below
    // start from the default prior.
    let refusing_orch = || {
        let mut runtime = RuntimeConfig::default();
        runtime.guardplane.priors.benign_millionths = 399_800;
        runtime.guardplane.priors.anomalous_millionths = 600_000;
        runtime.guardplane.priors.malicious_millionths = 100;
        runtime.guardplane.priors.unknown_millionths = 100;
        ExecutionOrchestrator::new_lab_with_runtime_config(
            OrchestratorConfig {
                sandbox_policy: SandboxPolicy {
                    allowed_capabilities: vec!["heap_allocate".into(), "builtin".into()],
                    max_memory_bytes: 32 * 1024 * 1024,
                    ..SandboxPolicy::default()
                },
                ..OrchestratorConfig::default()
            },
            runtime,
        )
    };
    let broad = package_with_caps(
        "ext-broad-risk",
        "console.log('refused'); 42;",
        &[
            "vm_dispatch",
            "heap_allocate",
            "console",
            "gc_invoke",
            "ir_lowering",
            "policy_read",
            "policy_write",
            "evidence_emit",
            "decision_invoke",
            "network_egress",
            "lease_management",
            "idempotency_derive",
        ],
    );
    let target = simple_package("ext-isolated-target", "42");
    let mut interleaved = refusing_orch();
    let broad_result = interleaved.execute(&broad).unwrap();
    assert!(broad_result.console_output.is_empty());
    let target_after_broad = interleaved.execute(&target).unwrap();

    let mut fresh = refusing_orch();
    let fresh_target = fresh.execute(&target).unwrap();

    assert_ne!(broad_result.posterior, fresh_target.posterior);
    assert_eq!(target_after_broad.posterior, fresh_target.posterior);
    assert_eq!(
        target_after_broad.optimal_stopping_certificate,
        fresh_target.optimal_stopping_certificate
    );

    let repeated_target = interleaved.execute(&target).unwrap();
    assert_eq!(repeated_target.posterior, target_after_broad.posterior);
    assert_eq!(
        repeated_target
            .optimal_stopping_certificate
            .as_ref()
            .map(|certificate| certificate.observations_before_stop),
        Some(2)
    );
}

#[test]
fn zero_capabilities_recorded_correctly() {
    let pkg = simple_package("ext-no-cap", "42");
    let mut orch = default_orch();
    let result = orch.execute(&pkg).unwrap();
    let entry = &result.evidence_entries[0];
    let count = entry.metadata.get("capabilities_count").unwrap();
    assert_eq!(count, "0");
}

#[test]
fn high_capability_extension_executes_successfully() {
    let caps: Vec<&str> = (0..16).map(|_| "cap").collect();
    let pkg = package_with_caps("high-cap", "42", &caps);
    let mut orch = orch_with_preset(LossMatrixPreset::Conservative);
    let result = orch.execute(&pkg).unwrap();
    assert!(result.posterior.is_valid());
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("capabilities_count").unwrap(), "16");
}

// =========================================================================
// Section 16: Metadata propagation
// =========================================================================

#[test]
fn package_metadata_does_not_break_execution() {
    let pkg = package_with_metadata(
        "ext-with-meta",
        "42",
        &[("author", "tester"), ("env", "ci")],
    );
    let mut orch = default_orch();
    let result = orch.execute(&pkg).unwrap();
    assert_eq!(result.extension_id, "ext-with-meta");
}

// =========================================================================
// Section 17: Risk assessment
// =========================================================================

#[test]
fn simple_source_produces_benign_risk_state() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // A simple `42` literal should not trigger malicious classification.
    assert!(
        result.risk_state == RiskState::Benign || result.risk_state == RiskState::Unknown,
        "unexpected risk: {:?}",
        result.risk_state
    );
}

#[test]
fn posterior_probabilities_valid_after_execution() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    assert!(result.posterior.is_valid());
    // All probabilities should be non-negative
    assert!(result.posterior.p_benign >= 0);
    assert!(result.posterior.p_anomalous >= 0);
    assert!(result.posterior.p_malicious >= 0);
    assert!(result.posterior.p_unknown >= 0);
}

// =========================================================================
// Section 18: Containment action
// =========================================================================

#[test]
fn simple_source_gets_low_severity_containment() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // Simple benign code should not trigger harsh containment.
    let severity = result.containment_action.severity();
    assert!(
        severity <= 3,
        "unexpected high severity {severity} for simple source"
    );
}

#[test]
fn containment_action_severity_method_works() {
    assert_eq!(ContainmentAction::Allow.severity(), 0);
    assert_eq!(ContainmentAction::Challenge.severity(), 1);
    assert_eq!(ContainmentAction::Sandbox.severity(), 2);
    assert_eq!(ContainmentAction::Suspend.severity(), 3);
    assert_eq!(ContainmentAction::Terminate.severity(), 4);
    assert_eq!(ContainmentAction::Quarantine.severity(), 5);
}

// =========================================================================
// Section 19: Optimal stopping certificate
// =========================================================================

#[test]
fn optimal_stopping_certificate_has_valid_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let cert = result.optimal_stopping_certificate.as_ref().unwrap();
    assert!(!cert.schema.is_empty());
    assert!(!cert.algorithm.is_empty());
    assert!(cert.cusum_statistic_millionths.is_some());
    assert!(cert.arl0_lower_bound.is_some());
    assert_eq!(cert.epoch, SecurityEpoch::from_raw(1));
}

// =========================================================================
// Section 20: Compression certificate
// =========================================================================

#[test]
fn compression_certificate_has_valid_fields() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let cert = result.evidence_compression_certificate.as_ref().unwrap();
    assert!(cert.entropy_millibits_per_symbol >= 0);
    assert!(cert.shannon_lower_bound_bits >= 0);
    assert!(cert.achieved_bits >= 0);
}

#[test]
fn high_cardinality_capabilities_preserve_certified_evidence_and_containment() {
    let mut seen_symbols = BTreeSet::new();
    let mut capabilities = Vec::new();
    // Keep the legacy sketch symbols distinct too: this makes the public test
    // reproduce the pre-fix 257-symbol coder failure deterministically.
    for index in 0..20_000 {
        let capability = format!("unknown-compression-capability-{index}");
        let stable_symbol = capability.bytes().fold(0x811C9DC5_u32, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x01000193)
        });
        if seen_symbols.insert(1_000 + stable_symbol % 10_000) {
            capabilities.push(capability);
            if capabilities.len() == 257 {
                break;
            }
        }
    }
    assert_eq!(capabilities.len(), 257);

    let mut package = package_with_metadata(
        "ext-high-cardinality-capabilities",
        "const obj = { constructor: 1 }; obj.constructor;",
        &[
            ("guardplane.enable_instruction_hooks", "true"),
            ("capability_witness.trust_level", "suspicious"),
            ("capability_witness.confidence_millionths", "200000"),
            ("capability_witness.denied_capabilities", "object.property"),
        ],
    );
    package.capabilities = capabilities;

    let mut orch = default_orch();
    let result = orch
        .execute(&package)
        .expect("high-cardinality compression input should complete containment");

    assert_eq!(
        result.evidence_compression_status,
        EvidenceCompressionStatus::Certified
    );
    let certificate = result
        .evidence_compression_certificate
        .as_ref()
        .expect("certified compression should emit a certificate");
    certificate
        .verify_integrity()
        .expect("emitted compression certificate should verify");
    assert_ne!(result.containment_action, ContainmentAction::Allow);
    let receipt = result
        .containment_receipt
        .as_ref()
        .expect("non-allow action should emit a containment receipt");
    assert_eq!(receipt.action, result.containment_action);
    assert!(
        result
            .finalize_result
            .as_ref()
            .is_some_and(|done| done.success)
    );
    assert!(!result.cell_events.is_empty());
    assert_eq!(orch.execution_count(), 1);

    let metadata = &result.evidence_entries[0].metadata;
    assert_eq!(
        metadata
            .get("evidence_compression_status")
            .map(String::as_str),
        Some("certified")
    );
    assert_eq!(
        metadata.get("guardplane_hook_enabled").map(String::as_str),
        Some("true")
    );
    assert!(metadata.contains_key("hook_requested_action"));
    let sketch_hash = metadata
        .get("evidence_compression_sketch_hash")
        .expect("compression metadata should bind the complete sketch");
    assert_eq!(sketch_hash.len(), 64);
    assert!(sketch_hash.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let certificate_symbol_count = certificate.symbol_count.to_string();
    assert_eq!(
        metadata
            .get("evidence_compression_symbol_count")
            .map(String::as_str),
        Some(certificate_symbol_count.as_str())
    );
    let alphabet_size = metadata["evidence_compression_alphabet_size"]
        .parse::<usize>()
        .expect("alphabet size metadata should be numeric");
    assert!((1..=256).contains(&alphabet_size));
    assert_eq!(
        metadata.get("capabilities_count").map(String::as_str),
        Some("257")
    );
}

#[test]
fn high_cardinality_hostcalls_preserve_certified_evidence_and_finalization() {
    let source = (0..257)
        .map(|index| format!(r#""hostcall<\"console:compression-{index}\">";"#))
        .collect::<Vec<_>>()
        .join("\n");
    let config = OrchestratorConfig {
        force_lane: Some(LaneChoice::V8),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(config);

    let result = orch
        .execute(&simple_package("ext-high-cardinality-hostcalls", &source))
        .expect("high-cardinality hostcall telemetry should complete execution");

    assert_eq!(result.lane, LaneChoice::V8);
    let telemetry = result.evidence_entries[0]
        .witnesses
        .iter()
        .find(|witness| witness.witness_type == "execution_telemetry")
        .expect("primary evidence should contain execution telemetry");
    assert!(
        telemetry
            .value
            .split_ascii_whitespace()
            .any(|field| field == "hostcalls=257"),
        "unexpected execution telemetry: {}",
        telemetry.value
    );
    assert_eq!(
        result.evidence_compression_status,
        EvidenceCompressionStatus::Certified
    );
    result
        .evidence_compression_certificate
        .as_ref()
        .expect("certified compression should emit a certificate")
        .verify_integrity()
        .expect("emitted compression certificate should verify");
    assert!(
        result
            .finalize_result
            .as_ref()
            .is_some_and(|done| done.success)
    );
    assert!(!result.cell_events.is_empty());
    assert_eq!(orch.execution_count(), 1);
}

// =========================================================================
// Section 21: Adaptive router summary
// =========================================================================

#[test]
fn adaptive_router_summary_has_two_arms() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let summary = result.adaptive_router_summary.as_ref().unwrap();
    assert_eq!(summary.num_arms, 2);
}

#[test]
fn adaptive_router_summary_one_round_after_first_execution() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let summary = result.adaptive_router_summary.as_ref().unwrap();
    assert_eq!(summary.rounds, 1);
}

#[test]
fn adaptive_router_summary_accumulates_rounds() {
    let mut orch = default_orch();
    orch.execute(&simple_package("ext-0", "42")).unwrap();
    let result = orch.execute(&simple_package("ext-1", "42")).unwrap();
    let summary = result.adaptive_router_summary.as_ref().unwrap();
    assert_eq!(summary.rounds, 2);
}

// =========================================================================
// Section 22: Lane and lane reason
// =========================================================================

#[test]
fn lane_is_valid_variant() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // Should be one of the two valid lanes
    assert!(
        result.lane == LaneChoice::QuickJs || result.lane == LaneChoice::V8,
        "unexpected lane: {:?}",
        result.lane
    );
}

// =========================================================================
// Section 23: Force lane
// =========================================================================

#[test]
fn force_lane_quickjs_produces_quickjs() {
    let cfg = OrchestratorConfig {
        force_lane: Some(LaneChoice::QuickJs),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-qjs", "42")).unwrap();
    assert_eq!(result.lane, LaneChoice::QuickJs);
}

#[test]
fn force_lane_v8_produces_v8() {
    let cfg = OrchestratorConfig {
        force_lane: Some(LaneChoice::V8),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-v8", "42")).unwrap();
    assert_eq!(result.lane, LaneChoice::V8);
}

// =========================================================================
// Section 24: Containment receipts and sagas
// =========================================================================

#[test]
fn simple_source_receipt_matches_selected_containment_action() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);

    if result.containment_action == ContainmentAction::Allow {
        assert!(result.containment_receipt.is_none());
        assert!(result.saga_id.is_none());
    } else if result.containment_action == ContainmentAction::Challenge
        || result.containment_action == ContainmentAction::Sandbox
    {
        let receipt = result
            .containment_receipt
            .as_ref()
            .expect("challenge/sandbox actions should emit a containment receipt");
        assert_eq!(receipt.action, result.containment_action);
        assert!(result.saga_id.is_none());
    }
}

// =========================================================================
// Section 25: Expected loss
// =========================================================================

#[test]
fn expected_loss_is_non_negative_for_simple_source() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // Expected loss should be a valid number; it can be zero.
    assert!(
        result.expected_loss_millionths >= 0,
        "negative expected loss: {}",
        result.expected_loss_millionths
    );
}

// =========================================================================
// Section 26: Module parse goal
// =========================================================================

#[test]
fn module_parse_goal_does_not_panic() {
    let cfg = OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    // May succeed or fail depending on parser strictness, but must not panic.
    let _ = orch.execute(&simple_package("ext-mod", "42"));
}

// =========================================================================
// Section 27: Custom policy_id
// =========================================================================

#[test]
fn custom_policy_id_propagates_to_evidence() {
    let cfg = OrchestratorConfig {
        policy_id: "custom-policy-42".to_string(),
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-pol", "42")).unwrap();
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.policy_id, "custom-policy-42");
}

// =========================================================================
// Section 28: Drain deadline ticks
// =========================================================================

#[test]
fn custom_drain_deadline_does_not_break_execution() {
    let cfg = OrchestratorConfig {
        drain_deadline_ticks: 1,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    // Even with a very short deadline, execution should complete.
    let result = orch.execute(&simple_package("ext-dd", "42")).unwrap();
    assert!(result.posterior.is_valid());
}

#[test]
fn large_drain_deadline_does_not_break_execution() {
    let cfg = OrchestratorConfig {
        drain_deadline_ticks: 1_000_000,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-ldd", "42")).unwrap();
    assert!(result.posterior.is_valid());
}

// =========================================================================
// Section 29: Saga orchestrator accessor
// =========================================================================

#[test]
fn saga_orchestrator_accessible_and_initially_empty() {
    let orch = default_orch();
    assert_eq!(orch.saga_orchestrator().active_count(), 0);
    assert_eq!(orch.saga_orchestrator().total_count(), 0);
}

// =========================================================================
// Section 30: Different extension IDs
// =========================================================================

#[test]
fn different_extensions_produce_different_extension_ids_in_result() {
    let mut orch = default_orch();
    let r1 = orch.execute(&simple_package("alpha", "42")).unwrap();
    let r2 = orch.execute(&simple_package("beta", "42")).unwrap();
    assert_eq!(r1.extension_id, "alpha");
    assert_eq!(r2.extension_id, "beta");
}

// =========================================================================
// Section 31: Execution value
// =========================================================================

#[test]
fn execution_value_is_populated() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // `execute_simple` runs the source `42`, so the orchestrator must surface
    // the *computed* value, not merely a non-empty string. A non-empty-only
    // check (the prior assertion) would silently pass for a regression that
    // returned the wrong value (e.g. "undefined" or a stale digest).
    assert_eq!(result.execution_value, "42");
}

#[test]
fn arithmetic_expression_yields_computed_value() {
    // Drive a real arithmetic expression end-to-end through the orchestrator
    // (parse -> lower -> interpret) and assert the exact computed value. This
    // gives the e2e path teeth: an interpreter/lowering regression that yields
    // a non-empty but WRONG value (which `!is_empty()` would accept) now fails.
    let mut orch = default_orch();
    let result = orch
        .execute(&simple_package("ext-arith", "40 + 2;"))
        .expect("arithmetic expression should execute");
    assert_eq!(result.execution_value, "42");
}

#[test]
fn console_output_is_captured_through_orchestrator() {
    // `console_output` was never asserted anywhere in this file, so an
    // orchestrator regression that dropped console capture would pass silently.
    // Run a program that both logs and returns a value, then assert BOTH the
    // captured console entry and the trailing expression value.
    let mut orch = default_orch();
    let result = orch
        .execute(&simple_package(
            "ext-console",
            "console.log(\"orchestrator-console-probe\"); 1 + 1;",
        ))
        .expect("console.log program should execute");

    // Trailing expression value must still be computed correctly.
    assert_eq!(result.execution_value, "2");

    // The console.log call must be captured and surfaced on the result.
    let probe = result
        .console_output
        .iter()
        .find(|entry| entry.message == "orchestrator-console-probe")
        .expect("console.log output must be captured and surfaced by the orchestrator");
    assert_eq!(probe.level, ConsoleLevel::Log);
}

// =========================================================================
// Section 32: Action decision
// =========================================================================

#[test]
fn action_decision_has_valid_action() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    // The action decision should have a valid containment action.
    let _ = result.action_decision.action.severity();
    let _ = result.action_decision.runner_up_action.severity();
}

// =========================================================================
// Section 33: Max concurrent sagas configuration
// =========================================================================

#[test]
fn custom_max_concurrent_sagas_accepted() {
    let cfg = OrchestratorConfig {
        max_concurrent_sagas: 1,
        ..OrchestratorConfig::default()
    };
    let mut orch = ExecutionOrchestrator::new(cfg);
    let result = orch.execute(&simple_package("ext-saga", "42")).unwrap();
    assert!(result.posterior.is_valid());
}

// =========================================================================
// Section 34: Ledger accessor
// =========================================================================

#[test]
fn ledger_grows_with_executions() {
    let mut orch = default_orch();
    assert_eq!(orch.ledger().len(), 0);
    orch.execute(&simple_package("ext-0", "42")).unwrap();
    assert_eq!(orch.ledger().len(), 1);
    orch.execute(&simple_package("ext-1", "42")).unwrap();
    assert_eq!(orch.ledger().len(), 2);
}

// =========================================================================
// Section 35: Extension version propagation
// =========================================================================

#[test]
fn extension_version_recorded_in_evidence() {
    let pkg = ExtensionPackage {
        extension_id: "ext-ver".to_string(),
        source: "42".to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![],
        version: "5.3.1".to_string(),
        metadata: BTreeMap::new(),
    };
    let mut orch = default_orch();
    let result = orch.execute(&pkg).unwrap();
    let entry = &result.evidence_entries[0];
    assert_eq!(entry.metadata.get("extension_version").unwrap(), "5.3.1");
}

// =========================================================================
// Section 36: Stopping policies are per-extension
// =========================================================================

#[test]
fn stopping_policies_isolated_per_extension_across_executions() {
    let mut orch = default_orch();
    orch.execute(&simple_package("ext-a", "42")).unwrap();
    orch.execute(&simple_package("ext-b", "42")).unwrap();
    // Both extensions have their own stopping state - certificates should exist
    let ra = orch.execute(&simple_package("ext-a", "42")).unwrap();
    let rb = orch.execute(&simple_package("ext-b", "42")).unwrap();
    let cert_a = ra.optimal_stopping_certificate.as_ref().unwrap();
    let cert_b = rb.optimal_stopping_certificate.as_ref().unwrap();
    // Both should have 2 observations for their respective extension
    assert_eq!(cert_a.observations_before_stop, 2);
    assert_eq!(cert_b.observations_before_stop, 2);
}

// =========================================================================
// Section 37: IR4 WitnessIR sealed on the live execution path (bd-drb55)
// =========================================================================

/// Independently recompute the IR3 the orchestrator executed for a plain-JS
/// script package: same source, same script-goal source label, and a fresh
/// lowering context. The IR3 content hash must not depend on trace identity,
/// so dummy trace/decision ids are deliberate — if the hash ever starts
/// depending on them, this helper's caller fails and surfaces that drift.
fn recompute_script_ir3_hash(
    extension_id: &str,
    source: &str,
) -> frankenengine_engine::hash_tiers::ContentHash {
    let source_label = format!("ext:{extension_id}");
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(
            ParserSource {
                label: source_label.clone(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("independent parse should succeed");
    let ir0 = Ir0Module::from_syntax_tree_with_source(tree, &source_label, source);
    let ctx = LoweringContext::new("recompute-trace", "recompute-decision", "default-policy");
    let output = lower_ir0_to_ir3(&ir0, &ctx).expect("independent lowering should succeed");
    output.ir3.content_hash()
}

#[test]
fn ir4_witness_sealed_on_live_execution_path() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let witness = &result.ir4_witness;

    assert_eq!(witness.outcome, ExecutionOutcome::Completed);
    assert_eq!(witness.instructions_executed, result.instructions_executed);
    assert!(witness.instructions_executed > 0);
    assert_eq!(witness.duration_ticks, result.instructions_executed);
    // The interpreter's event trace flows through the seal: every successful
    // run records a terminal ExecutionCompleted witness event, so a seal
    // that dropped events would fail here.
    let last_event = witness
        .events
        .last()
        .expect("successful runs always record witness events");
    assert_eq!(
        last_event.kind,
        frankenengine_engine::ir_contract::WitnessEventKind::ExecutionCompleted
    );
    // Self-consistent linkage: header source hash matches the executed IR3
    // hash and the event trace is strictly monotonic.
    verify_ir4_linkage(witness, &witness.executed_ir3_hash)
        .expect("sealed witness must verify against its own executed IR3 hash");
}

#[test]
fn ir4_witness_links_to_independently_recomputed_ir3() {
    let mut orch = default_orch();
    let result = orch
        .execute(&simple_package(
            "ext-ir4-link",
            "const a = 40; const b = 2; a + b;",
        ))
        .expect("execute should succeed");
    let independent_ir3_hash =
        recompute_script_ir3_hash("ext-ir4-link", "const a = 40; const b = 2; a + b;");
    verify_ir4_linkage(&result.ir4_witness, &independent_ir3_hash)
        .expect("witness must link to the IR3 recomputed independently from the same source");
}

#[test]
fn ir4_witness_hash_bound_into_signed_evidence_chain() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let bound_hash = result.evidence_entries[0]
        .metadata
        .get("ir4_witness_hash")
        .expect("evidence entry must bind the sealed witness hash");
    assert_eq!(bound_hash, &result.ir4_witness.content_hash().to_hex());
}

#[test]
fn ir4_witness_tamper_is_rejected_by_linkage_verification() {
    let mut orch = default_orch();
    let result = orch
        .execute(&simple_package("ext-ir4-tamper", "1 + 1"))
        .expect("execute should succeed");
    let ir3_hash = result.ir4_witness.executed_ir3_hash;

    // Tamper 1: re-anchor the witness to a different IR3.
    let mut retargeted = result.ir4_witness.clone();
    retargeted.executed_ir3_hash =
        frankenengine_engine::hash_tiers::ContentHash::compute(b"forged-ir3");
    assert!(verify_ir4_linkage(&retargeted, &ir3_hash).is_err());

    // Tamper 2: strip the header linkage.
    let mut stripped = result.ir4_witness.clone();
    stripped.header.source_hash = None;
    assert!(verify_ir4_linkage(&stripped, &ir3_hash).is_err());

    // Tamper 3: splice a non-monotonic event into the trace (event forgery).
    let mut spliced = result.ir4_witness.clone();
    spliced
        .events
        .push(frankenengine_engine::ir_contract::WitnessEvent {
            seq: 0,
            kind: frankenengine_engine::ir_contract::WitnessEventKind::ExecutionCompleted,
            instruction_index: 0,
            payload_hash: frankenengine_engine::hash_tiers::ContentHash::compute(b"spliced"),
            timestamp_tick: 0,
        });
    spliced
        .events
        .push(frankenengine_engine::ir_contract::WitnessEvent {
            seq: 0,
            kind: frankenengine_engine::ir_contract::WitnessEventKind::ExecutionCompleted,
            instruction_index: 0,
            payload_hash: frankenengine_engine::hash_tiers::ContentHash::compute(b"spliced-2"),
            timestamp_tick: 0,
        });
    assert!(verify_ir4_linkage(&spliced, &ir3_hash).is_err());

    // Discrimination limit, pinned deliberately: a CONSISTENTLY forged
    // witness (executed hash and header re-anchored together) self-verifies,
    // so self-linkage alone cannot catch anchor forgery. Only verification
    // against the independently recomputed IR3 hash rejects it — which is
    // why `ir4_witness_links_to_independently_recomputed_ir3` exists and
    // must never be weakened to a self-check.
    let mut consistent_forgery = result.ir4_witness.clone();
    let forged = frankenengine_engine::hash_tiers::ContentHash::compute(b"consistent-forgery");
    consistent_forgery.executed_ir3_hash = forged;
    consistent_forgery.header.source_hash = Some(forged);
    assert!(verify_ir4_linkage(&consistent_forgery, &forged).is_ok());
    assert!(verify_ir4_linkage(&consistent_forgery, &ir3_hash).is_err());
}

#[test]
fn ir4_witness_is_deterministic_across_fresh_orchestrators() {
    let mut orch_a = default_orch();
    let mut orch_b = default_orch();
    let package = simple_package(
        "ext-ir4-determ",
        "let s = 0; for (let i = 0; i < 3; i = i + 1) { s = s + i; } s;",
    );
    let witness_a = orch_a.execute(&package).expect("run a").ir4_witness;
    let witness_b = orch_b.execute(&package).expect("run b").ir4_witness;
    assert_eq!(
        witness_a.content_hash(),
        witness_b.content_hash(),
        "sealed witness must be byte-identical for identical fixed inputs"
    );
}

#[test]
fn ir4_witness_serialization_round_trips() {
    let mut orch = default_orch();
    let result = execute_simple(&mut orch);
    let json = serde_json::to_string(&result.ir4_witness).expect("witness serializes");
    let restored: frankenengine_engine::ir_contract::Ir4Module =
        serde_json::from_str(&json).expect("witness deserializes");
    assert_eq!(restored, result.ir4_witness);
    assert_eq!(restored.content_hash(), result.ir4_witness.content_hash());
}
