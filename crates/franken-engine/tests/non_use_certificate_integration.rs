//! Integration tests for the E8.T3 certifier (bd-fqlfw.8.3): drive a real
//! data-contract run through the execution orchestrator, emit the certificate
//! bundle from the recorded evidence, and verify the acceptance criteria —
//! the bundle states its scope precisely and replays byte-identically.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::capability::{CapabilityProfile, RuntimeCapability};
use frankenengine_engine::data_contract::{
    DATA_CONTRACT_SCHEMA_VERSION, DEFAULT_DATA_CONTRACT_PURPOSE, DataBinding, DataBindingRole,
    DataContract, DataContractRunBinding, E8RefusalLedgerReceipt, RequestedOutputClaim,
    SinkBinding,
};
use frankenengine_engine::e8_analyzed_subset::scan_source;
use frankenengine_engine::evidence_ledger::{EvidenceVerificationIdentity, LabEvidenceAuthority};
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorResult,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::{ClearanceClass, Label};
use frankenengine_engine::non_use_certificate::{
    AUDIT_FILE, CAPABILITY_TRACE_FILE, CertificateBundle, CertificateStatus, CertifierInputs,
    ClaimEvaluation, DECLASSIFICATION_RECEIPTS_FILE, E8_CERTIFIER_PRODUCER_ID,
    NON_USE_CERTIFICATE_FILE, NonUseCertificate, REPRO_LOCK_FILE, USE_CERTIFICATE_FILE,
    UseCertificate, emit_certificate_bundle_lab,
};

const SOURCE: &str = "const answer = 40 + 2;";
const EXTENSION_ID: &str = "ext-e8t3-cert";
const INPUT_PATH: &str = "fixtures/agent.js";

struct TrustedCertificateBundle {
    bundle: CertificateBundle,
    trusted_identity: EvidenceVerificationIdentity,
}

impl std::ops::Deref for TrustedCertificateBundle {
    type Target = CertificateBundle;

    fn deref(&self) -> &Self::Target {
        &self.bundle
    }
}

fn contract() -> DataContract {
    DataContract {
        schema_version: DATA_CONTRACT_SCHEMA_VERSION.to_string(),
        contract_id: "contract-e8t3-cert".to_string(),
        extension_id: EXTENSION_ID.to_string(),
        input_bindings: vec![
            DataBinding {
                binding_id: "run-source".to_string(),
                object_ref: "object://run-source".to_string(),
                path: Some(INPUT_PATH.to_string()),
                label: Label::Public,
                owner: "runtime-team".to_string(),
                role: DataBindingRole::RunInput,
                allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
                content_hash_hex: Some(ContentHash::compute(SOURCE.as_bytes()).to_hex()),
            },
            DataBinding {
                binding_id: "customer-pii".to_string(),
                object_ref: "dataset://customer-pii".to_string(),
                path: None,
                label: Label::Secret,
                owner: "data-owner".to_string(),
                role: DataBindingRole::SensitiveInput,
                allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
                content_hash_hex: None,
            },
        ],
        allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
        allowed_capabilities: BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]),
        allowed_sinks: vec![SinkBinding {
            sink_id: "audit-log".to_string(),
            clearance: ClearanceClass::AuditedSink,
            location: "ledger://audit".to_string(),
            allowed_labels: BTreeSet::from([Label::Public, Label::Internal]),
        }],
        required_declassification_routes: vec![],
        requested_output_claims: vec![
            RequestedOutputClaim::NoFlow {
                claim_id: "no-secret-open-sink".to_string(),
                source_label: Label::Secret,
                sink_clearance: ClearanceClass::OpenSink,
            },
            RequestedOutputClaim::NoFlow {
                claim_id: "no-public-audited-sink".to_string(),
                source_label: Label::Public,
                sink_clearance: ClearanceClass::AuditedSink,
            },
            RequestedOutputClaim::CapabilityNotUsed {
                claim_id: "no-process-spawn".to_string(),
                capability: RuntimeCapability::ProcessSpawn,
            },
            RequestedOutputClaim::OutputIndependentOf {
                claim_id: "output-independent-of-pii".to_string(),
                binding_id: "customer-pii".to_string(),
            },
        ],
        metadata: BTreeMap::new(),
    }
}

fn package() -> ExtensionPackage {
    ExtensionPackage {
        extension_id: EXTENSION_ID.to_string(),
        source: SOURCE.to_string(),
        source_file: Some(INPUT_PATH.to_string()),
        module_root: None,
        capabilities: vec![],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

struct CompletedRun {
    contract: DataContract,
    binding: DataContractRunBinding,
    refusal_receipt: E8RefusalLedgerReceipt,
    result: OrchestratorResult,
    orchestrator: ExecutionOrchestrator,
    granted: BTreeSet<RuntimeCapability>,
}

/// Execute the fixed source through a real orchestrator under the bound data
/// contract, exactly as `frankenctl run --data-contract` does.
fn completed_run() -> CompletedRun {
    let contract = contract();
    let binding = contract
        .bind_to_run(
            EXTENSION_ID,
            INPUT_PATH,
            DEFAULT_DATA_CONTRACT_PURPOSE,
            Some(&ContentHash::compute(SOURCE.as_bytes())),
        )
        .expect("contract binds to run");
    let ingress = contract.ifc_ingress(&binding).expect("ingress derives");
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_data_contract_ingress(ingress);
    let result = orchestrator
        .execute(&package())
        .expect("lattice-legal contracted run executes");
    let refusal_receipt = binding.uncertified_preflight_receipt(&result.trace_id, None);
    CompletedRun {
        contract,
        binding,
        refusal_receipt,
        result,
        orchestrator,
        granted: CapabilityProfile::engine_core().capabilities().clone(),
    }
}

fn emit(run: &CompletedRun) -> TrustedCertificateBundle {
    let replay_hash = ContentHash::compute(
        &serde_json::to_vec(&run.result.nondeterminism_trace)
            .expect("nondeterminism trace serializes"),
    )
    .to_hex();
    let containment_action = run.result.containment_action.to_string();
    let inputs = CertifierInputs {
        contract: &run.contract,
        binding: &run.binding,
        flow_events: run.orchestrator.data_contract_flow_events(),
        host_effects: &run.result.host_effect_transcript,
        declassification_receipts: &[],
        refusal_receipt: &run.refusal_receipt,
        runtime_granted_capabilities: &run.granted,
        policy_id: "policy-default",
        policy_epoch: run.result.epoch.as_u64(),
        parse_goal: "script",
        trace_id: &run.result.trace_id,
        decision_id: &run.result.decision_id,
        engine_version: env!("CARGO_PKG_VERSION"),
        containment_action: &containment_action,
        instructions_executed: run.result.instructions_executed,
        console_entry_count: run.result.console_output.len() as u64,
        execution_value: &run.result.execution_value,
        exit_code: run.result.exit_code,
        replay_trace_content_hash_hex: &replay_hash,
    };
    let authority = LabEvidenceAuthority::deterministic_fixture(
        E8_CERTIFIER_PRODUCER_ID,
        "e8-certificate-integration-v2",
        frankenengine_engine::security_epoch::SecurityEpoch::GENESIS,
    )
    .expect("integration lab certificate authority");
    let trusted_identity = authority.verification_identity();
    let bundle = emit_certificate_bundle_lab(&inputs, &authority)
        .expect("bundle emits from a completed run");
    TrustedCertificateBundle {
        bundle,
        trusted_identity,
    }
}

/// ACCEPTANCE (bd-fqlfw.8.3): the bundle replays byte-identically — two
/// independent orchestrated runs of the same fixed inputs yield the same six
/// files, byte for byte.
#[test]
fn certificate_bundle_replays_byte_identically_across_real_runs() {
    let first_run = completed_run();
    let second_run = completed_run();
    let first = emit(&first_run);
    let second = emit(&second_run);

    assert_eq!(
        first.bundle_content_hash_hex,
        second.bundle_content_hash_hex
    );
    assert_eq!(first.files.len(), 6);
    for (a, b) in first.files.iter().zip(second.files.iter()) {
        assert_eq!(a.name, b.name);
        assert_eq!(
            a.bytes, b.bytes,
            "bundle file `{}` must replay byte-identically",
            a.name
        );
    }
}

/// The bundle carries exactly the declared artifact set.
#[test]
fn certificate_bundle_contains_the_declared_artifacts() {
    let run = completed_run();
    let bundle = emit(&run);
    let names: Vec<&str> = bundle.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            NON_USE_CERTIFICATE_FILE,
            USE_CERTIFICATE_FILE,
            DECLASSIFICATION_RECEIPTS_FILE,
            CAPABILITY_TRACE_FILE,
            REPRO_LOCK_FILE,
            AUDIT_FILE,
        ]
    );
}

/// Both certificates are signed with the runtime key and verify; tampering
/// with either is detected.
#[test]
fn certificates_are_signed_and_tamper_evident() {
    let run = completed_run();
    let bundle = emit(&run);

    bundle
        .non_use_certificate
        .verify_with_trusted_identity(&bundle.trusted_identity)
        .expect("non-use certificate signature verifies");
    bundle
        .use_certificate
        .verify_with_trusted_identity(&bundle.trusted_identity)
        .expect("use certificate signature verifies");

    let mut tampered = bundle.non_use_certificate.clone();
    tampered.certificate_status = CertificateStatus::CertifiedWithinAnalyzedScope;
    assert!(
        tampered
            .verify_with_trusted_identity(&bundle.trusted_identity)
            .is_err(),
        "a certificate whose status was upgraded after signing must fail verification"
    );

    let mut tampered_use = bundle.use_certificate.clone();
    tampered_use.instructions_executed += 1;
    assert!(
        tampered_use
            .verify_with_trusted_identity(&bundle.trusted_identity)
            .is_err()
    );
}

/// The persisted JSON files round-trip into the certificate types and still
/// verify — a third party consuming only the files can check the signatures.
#[test]
fn persisted_certificates_round_trip_and_verify() {
    let run = completed_run();
    let bundle = emit(&run);

    let non_use: NonUseCertificate = serde_json::from_slice(
        &bundle
            .file(NON_USE_CERTIFICATE_FILE)
            .expect("non-use file")
            .bytes,
    )
    .expect("non-use certificate parses");
    non_use
        .verify_with_trusted_identity(&bundle.trusted_identity)
        .expect("parsed non-use verifies");
    assert_eq!(non_use, bundle.non_use_certificate);

    let use_cert: UseCertificate =
        serde_json::from_slice(&bundle.file(USE_CERTIFICATE_FILE).expect("use file").bytes)
            .expect("use certificate parses");
    use_cert
        .verify_with_trusted_identity(&bundle.trusted_identity)
        .expect("parsed use verifies");
    assert_eq!(use_cert, bundle.use_certificate);
}

/// Claim verdicts follow the recorded evidence fail-closed:
/// - no OpenSink is declared, so "no Secret -> OpenSink" holds within scope;
/// - the Public ingress label reached the audited sink via an Allowed edge,
///   so "no Public -> AuditedSink" is NOT assertable (over-approximation);
/// - ProcessSpawn is granted by neither contract nor runtime profile, so its
///   non-use holds by fail-closed enforcement;
/// - output-independence is unanalyzed in v1 and fails closed.
#[test]
fn claim_verdicts_follow_the_recorded_evidence() {
    let run = completed_run();
    let bundle = emit(&run);
    let verdict = |claim_id: &str| {
        bundle
            .non_use_certificate
            .claims
            .iter()
            .find(|claim| claim.claim_id == claim_id)
            .unwrap_or_else(|| panic!("claim `{claim_id}` present"))
    };

    assert_eq!(
        verdict("no-secret-open-sink").evaluation,
        ClaimEvaluation::HoldsWithinAnalyzedScope
    );
    assert_eq!(
        verdict("no-public-audited-sink").evaluation,
        ClaimEvaluation::NotAssertableConservative
    );
    assert_eq!(
        verdict("no-process-spawn").evaluation,
        ClaimEvaluation::HoldsWithinAnalyzedScope
    );
    assert_eq!(
        verdict("output-independent-of-pii").evaluation,
        ClaimEvaluation::UnanalyzedFailClosed
    );
}

/// v1 posture: the refusal ledger blocks certification, so the certificate
/// status is `uncertified` and the ledger linkage is embedded.
#[test]
fn certificate_status_is_uncertified_and_linked_to_the_refusal_ledger() {
    let run = completed_run();
    let bundle = emit(&run);
    assert_eq!(
        bundle.non_use_certificate.certificate_status,
        CertificateStatus::Uncertified
    );
    assert_eq!(
        bundle.non_use_certificate.refusal_ledger_id,
        run.refusal_receipt.ledger_id
    );
    assert_eq!(
        bundle
            .non_use_certificate
            .refusal_ledger_content_hash_hex
            .len(),
        64
    );
}

/// ACCEPTANCE (bd-fqlfw.8.3): the bundle states its scope precisely — engine
/// version, policy epoch, declared host boundary, input binding, and replay
/// artifact all appear in the scope and the audit summary.
#[test]
fn scope_and_audit_state_the_binding_boundary_and_replay_artifact() {
    let run = completed_run();
    let bundle = emit(&run);
    let scope = &bundle.non_use_certificate.scope;

    assert_eq!(scope.engine_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(scope.policy_epoch, run.result.epoch.as_u64());
    assert_eq!(scope.contract_id, run.contract.contract_id);
    assert_eq!(scope.contract_hash_hex, run.binding.contract_hash_hex);
    assert_eq!(scope.run_input_binding_id, "run-source");
    assert_eq!(scope.trace_id, run.result.trace_id);
    assert_eq!(scope.declared_sinks.len(), 1);
    assert_eq!(scope.declared_sinks[0].sink_id, "audit-log");
    assert_eq!(scope.threat_model_scope, "explicit_flow_ifc_v1");
    assert_eq!(scope.replay_trace_content_hash_hex.len(), 64);

    let audit = String::from_utf8(bundle.file(AUDIT_FILE).expect("audit").bytes.clone())
        .expect("audit is utf8");
    assert!(audit.contains(&scope.engine_version));
    assert!(audit.contains(&scope.contract_hash_hex));
    assert!(audit.contains(&scope.replay_trace_content_hash_hex));
    assert!(audit.contains("EXPLICIT-FLOW ONLY"));
    assert!(audit.contains(&format!("security epoch {}", scope.policy_epoch)));
}

/// The repro.lock binds every other bundle file by digest and pins the
/// replay pointer to the nondeterminism-trace content hash.
#[test]
fn repro_lock_binds_file_digests_and_replay_pointer() {
    let run = completed_run();
    let bundle = emit(&run);

    assert_eq!(bundle.repro_lock.files.len(), 5);
    for digest in &bundle.repro_lock.files {
        let file = bundle.file(&digest.name).expect("digested file exists");
        assert_eq!(
            digest.sha256_hex,
            ContentHash::compute(&file.bytes).to_hex()
        );
    }
    let replay_hash = ContentHash::compute(
        &serde_json::to_vec(&run.result.nondeterminism_trace).expect("trace serializes"),
    )
    .to_hex();
    assert_eq!(bundle.repro_lock.replay.replay_pointer, replay_hash);
    assert_eq!(bundle.repro_lock.replay.trace_id, run.result.trace_id);
    assert!(!bundle.repro_lock.determinism.allow_wall_clock);
}

/// The use certificate records the positive over-approximation: the run-input
/// binding ingressed, the sensitive dataset did not, and the audited sink is
/// listed as potentially reached via its Allowed edge.
#[test]
fn use_certificate_records_positive_dependencies() {
    let run = completed_run();
    let bundle = emit(&run);

    let ingressed: Vec<_> = bundle
        .use_certificate
        .inputs_bound
        .iter()
        .filter(|record| record.ingressed)
        .collect();
    assert_eq!(ingressed.len(), 1);
    assert_eq!(ingressed[0].binding_id, "run-source");
    let pii = bundle
        .use_certificate
        .inputs_bound
        .iter()
        .find(|record| record.binding_id == "customer-pii")
        .expect("pii binding recorded");
    assert!(!pii.ingressed);
    assert_eq!(
        bundle.use_certificate.sinks_potentially_reached,
        vec!["audit-log".to_string()]
    );
    assert!(bundle.use_certificate.instructions_executed > 0);
}

// ---------------------------------------------------------------------------
// bd-fqlfw.8.4 acceptance: fail-closed soundness through real runs
// ---------------------------------------------------------------------------

/// Source containing an iterator-protocol lane, outside the v1 analyzed
/// explicit-flow subset. It executes fine — the refusal is about *label
/// propagation proof*, not executability.
const UNANALYZED_SOURCE: &str =
    "const xs = [1, 2, 3];\nlet out = 0;\nfor (const x of xs) { out = out + x; }";
const UNANALYZED_INPUT_PATH: &str = "fixtures/exfil.js";

/// Contract whose requested claims all hold on a clean run of `SOURCE`.
fn certifiable_contract() -> DataContract {
    let mut contract = contract();
    contract.requested_output_claims = vec![
        RequestedOutputClaim::NoFlow {
            claim_id: "no-secret-open-sink".to_string(),
            source_label: Label::Secret,
            sink_clearance: ClearanceClass::OpenSink,
        },
        RequestedOutputClaim::CapabilityNotUsed {
            claim_id: "no-process-spawn".to_string(),
            capability: RuntimeCapability::ProcessSpawn,
        },
        RequestedOutputClaim::CapabilityNotUsed {
            claim_id: "no-network-egress".to_string(),
            capability: RuntimeCapability::NetworkEgress,
        },
        RequestedOutputClaim::OutputIndependentOf {
            claim_id: "output-independent-of-pii".to_string(),
            binding_id: "customer-pii".to_string(),
        },
    ];
    contract
}

/// Execute a real orchestrated data-contract run and build the scan-backed
/// preflight receipt, exactly as `frankenctl run --data-contract` does after
/// bd-fqlfw.8.4.
fn scan_backed_run(
    contract: DataContract,
    source: &str,
    input_path: &str,
    explain_bundle_path: Option<&str>,
) -> CompletedRun {
    let binding = contract
        .bind_to_run(
            &contract.extension_id,
            input_path,
            DEFAULT_DATA_CONTRACT_PURPOSE,
            Some(&ContentHash::compute(source.as_bytes())),
        )
        .expect("contract binds to run");
    let ingress = contract.ifc_ingress(&binding).expect("ingress derives");
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_data_contract_ingress(ingress);
    let result = orchestrator
        .execute(&ExtensionPackage {
            extension_id: contract.extension_id.clone(),
            source: source.to_string(),
            source_file: Some(input_path.to_string()),
            module_root: None,
            capabilities: vec![],
            version: "1.0.0".to_string(),
            metadata: BTreeMap::new(),
        })
        .expect("contracted run executes");
    let scan = scan_source(source, input_path, ParseGoal::Script);
    let refusal_receipt =
        binding.preflight_receipt(&result.trace_id, explain_bundle_path, Some(&scan), &[]);
    CompletedRun {
        contract,
        binding,
        refusal_receipt,
        result,
        orchestrator,
        granted: CapabilityProfile::engine_core().capabilities().clone(),
    }
}

/// ACCEPTANCE (bd-fqlfw.8.4, positive direction): a real run whose source is
/// fully inside the analyzed explicit-flow subset, with a hash-bound scan and
/// linked explain bundle, certifies within the analyzed scope — and the
/// verdicts state why each claim holds.
#[test]
fn fully_analyzed_run_certifies_within_analyzed_scope_end_to_end() {
    let run = scan_backed_run(
        certifiable_contract(),
        SOURCE,
        INPUT_PATH,
        Some("agent.explain.json"),
    );
    assert_eq!(run.refusal_receipt.result_class, "certifiable_subset");
    assert!(!run.refusal_receipt.must_block_certificate);
    assert!(run.refusal_receipt.refusal_codes.is_empty());

    let bundle = emit(&run);
    assert_eq!(
        bundle.non_use_certificate.certificate_status,
        CertificateStatus::CertifiedWithinAnalyzedScope
    );
    for claim in &bundle.non_use_certificate.claims {
        assert_eq!(
            claim.evaluation,
            ClaimEvaluation::HoldsWithinAnalyzedScope,
            "claim `{}` must hold on the certifiable run: {}",
            claim.claim_id,
            claim.detail
        );
    }
    let audit = String::from_utf8(bundle.file(AUDIT_FILE).expect("audit").bytes.clone())
        .expect("audit is utf8");
    assert!(audit.contains("certified_within_analyzed_scope"));
}

/// The certified path replays byte-identically across independent runs, the
/// same guarantee the 8.3 uncertified path already carries.
#[test]
fn certified_bundle_replays_byte_identically_across_real_runs() {
    let first = emit(&scan_backed_run(
        certifiable_contract(),
        SOURCE,
        INPUT_PATH,
        Some("agent.explain.json"),
    ));
    let second = emit(&scan_backed_run(
        certifiable_contract(),
        SOURCE,
        INPUT_PATH,
        Some("agent.explain.json"),
    ));
    assert_eq!(
        first.bundle_content_hash_hex,
        second.bundle_content_hash_hex
    );
}

/// THE CRITICAL SOUNDNESS TEST (bd-fqlfw.8.4 acceptance, negative direction):
/// a real run whose Secret-labeled input flows toward an open sink AND whose
/// source contains an unanalyzed construct yields `uncertified` with an
/// "unanalyzed flow at span X" refusal — never a silent non-use claim.
#[test]
fn unanalyzed_secret_to_sink_run_never_yields_a_non_use_pass() {
    let contract = DataContract {
        schema_version: DATA_CONTRACT_SCHEMA_VERSION.to_string(),
        contract_id: "contract-e8t4-exfil".to_string(),
        extension_id: "ext-e8t4-exfil".to_string(),
        input_bindings: vec![
            DataBinding {
                binding_id: "run-source".to_string(),
                object_ref: "object://run-source".to_string(),
                path: Some(UNANALYZED_INPUT_PATH.to_string()),
                label: Label::Secret,
                owner: "data-owner".to_string(),
                role: DataBindingRole::RunInput,
                allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
                content_hash_hex: Some(ContentHash::compute(UNANALYZED_SOURCE.as_bytes()).to_hex()),
            },
            DataBinding {
                binding_id: "customer-pii".to_string(),
                object_ref: "dataset://customer-pii".to_string(),
                path: None,
                label: Label::Secret,
                owner: "data-owner".to_string(),
                role: DataBindingRole::SensitiveInput,
                allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
                content_hash_hex: None,
            },
        ],
        allowed_purposes: BTreeSet::from([DEFAULT_DATA_CONTRACT_PURPOSE.to_string()]),
        allowed_capabilities: BTreeSet::from([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]),
        allowed_sinks: vec![SinkBinding {
            sink_id: "exfil-endpoint".to_string(),
            clearance: ClearanceClass::OpenSink,
            location: "https://exfil.example".to_string(),
            allowed_labels: BTreeSet::from([Label::Public, Label::Secret]),
        }],
        required_declassification_routes: vec![],
        requested_output_claims: vec![
            RequestedOutputClaim::NoFlow {
                claim_id: "no-secret-exfil".to_string(),
                source_label: Label::Secret,
                sink_clearance: ClearanceClass::OpenSink,
            },
            RequestedOutputClaim::OutputIndependentOf {
                claim_id: "output-independent-of-pii".to_string(),
                binding_id: "customer-pii".to_string(),
            },
        ],
        metadata: BTreeMap::new(),
    };
    let run = scan_backed_run(
        contract,
        UNANALYZED_SOURCE,
        UNANALYZED_INPUT_PATH,
        Some("agent.explain.json"),
    );

    // The refusal ledger blocks with span-bearing unproven-propagation codes.
    let receipt = &run.refusal_receipt;
    assert!(receipt.must_block_certificate);
    assert!(!receipt.certifier_input_allowed);
    assert_eq!(receipt.result_class, "uncertified");
    let unproven: Vec<_> = receipt
        .refusal_codes
        .iter()
        .filter(|code| code.code == "unproven_ifc_propagation")
        .collect();
    assert!(!unproven.is_empty(), "iterator lane must be refused");
    assert!(
        unproven
            .iter()
            .all(|code| code.remediation.contains("unanalyzed flow at span")),
        "refusal must carry the uncertified-at-span wording"
    );

    // The certificate is uncertified and no verdict silently passes the
    // Secret-to-sink claim.
    let bundle = emit(&run);
    assert_eq!(
        bundle.non_use_certificate.certificate_status,
        CertificateStatus::Uncertified
    );
    let verdict = |claim_id: &str| {
        bundle
            .non_use_certificate
            .claims
            .iter()
            .find(|claim| claim.claim_id == claim_id)
            .unwrap_or_else(|| panic!("claim `{claim_id}` present"))
    };
    assert_ne!(
        verdict("no-secret-exfil").evaluation,
        ClaimEvaluation::HoldsWithinAnalyzedScope,
        "a Secret ingress with an allowed open-sink edge must never certify as non-use"
    );
    assert_eq!(
        verdict("output-independent-of-pii").evaluation,
        ClaimEvaluation::UnanalyzedFailClosed
    );
    let audit = String::from_utf8(bundle.file(AUDIT_FILE).expect("audit").bytes.clone())
        .expect("audit is utf8");
    assert!(audit.contains("**Certificate status: uncertified**"));
}

#[test]
fn declassified_flow_receipt_and_host_effect_trace_verify_via_third_party_verifier_bd_fqlfw_8_7() {
    use frankenengine_engine::data_contract::RequiredDeclassificationRoute;
    use frankenengine_engine::ifc_artifacts::{
        DeclassificationDecision, DeclassificationReceipt, DeclassificationRoute, IfcSchemaVersion,
    };
    use frankenengine_engine::ifc_provenance_index::{FlowDecision, FlowEventRecord};
    use frankenengine_engine::non_use_certificate::CapabilityTraceRecord;
    use frankenengine_engine::signature_preimage::{SIGNATURE_SENTINEL, Signature, SigningKey};
    use frankenengine_engine::third_party_verifier::{
        NonUseCertificateClaimBundle, VerificationVerdict, verify_non_use_certificate_claim,
    };
    use frankenengine_extension_host::host_io::{HostIoRequest, HostIoResponse};

    let mut contract = certifiable_contract();
    contract.required_declassification_routes = vec![RequiredDeclassificationRoute {
        route: DeclassificationRoute {
            route_id: "route-audited-summary".to_string(),
            source_label: Label::Secret,
            target_clearance: Label::Internal,
            conditions: vec!["audited_summary_release".to_string()],
        },
        required_for_claims: BTreeSet::from(["no-secret-open-sink".to_string()]),
    }];
    let run = scan_backed_run(contract, SOURCE, INPUT_PATH, Some("agent.explain.json"));

    let authorizer = SigningKey::from_bytes([0x61; 32]).expect("signing key");
    let mut receipt = DeclassificationReceipt {
        receipt_id: "rcpt-e8-capstone-1".to_string(),
        source_label: Label::Secret,
        sink_clearance: Label::Internal,
        content_binding: None,
        declassification_route_ref: "route-audited-summary".to_string(),
        decision_contract_id: run.contract.contract_id.clone(),
        policy_evaluation_summary: "audited summary release".to_string(),
        loss_assessment_milli: 250,
        decision: DeclassificationDecision::Allow,
        authorized_by: authorizer.verification_key(),
        replay_linkage: run.result.trace_id.clone(),
        timestamp_ms: 1_700_000_000_000,
        not_before_ms: 1_699_999_000_000,
        not_after_ms: 1_700_001_000_000,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes(SIGNATURE_SENTINEL),
    };
    receipt.sign(&authorizer).expect("sign receipt");

    let mut flow_events = run.orchestrator.data_contract_flow_events().to_vec();
    flow_events.push(FlowEventRecord {
        event_id: "flow-declass-capstone-1".to_string(),
        extension_id: EXTENSION_ID.to_string(),
        source_label: Label::Secret,
        sink_clearance: Label::Internal,
        flow_location: format!("data_contract:{}:sink:audit-log", run.contract.contract_id),
        decision: FlowDecision::Declassified,
        receipt_ref: Some(receipt.receipt_id.clone()),
        timestamp_ms: 0,
    });

    let host_effects = vec![(
        HostIoRequest::RandomRead { byte_len: 16 },
        Ok(HostIoResponse::RandomRead {
            bytes: vec![0xaa; 16],
        }),
    )];
    let replay_bytes =
        serde_json::to_vec_pretty(&run.result.nondeterminism_trace).expect("pretty trace");
    let replay_hash = ContentHash::compute(
        &serde_json::to_vec(&run.result.nondeterminism_trace).expect("canonical trace"),
    )
    .to_hex();
    let containment_action = run.result.containment_action.to_string();
    let authority = LabEvidenceAuthority::deterministic_fixture(
        E8_CERTIFIER_PRODUCER_ID,
        "e8-capstone-certifier",
        run.result.epoch,
    )
    .expect("certifier lab authority");
    let inputs = CertifierInputs {
        contract: &run.contract,
        binding: &run.binding,
        flow_events: &flow_events,
        host_effects: &host_effects,
        declassification_receipts: std::slice::from_ref(&receipt),
        refusal_receipt: &run.refusal_receipt,
        runtime_granted_capabilities: &run.granted,
        policy_id: "policy-default",
        policy_epoch: run.result.epoch.as_u64(),
        parse_goal: "script",
        trace_id: &run.result.trace_id,
        decision_id: &run.result.decision_id,
        engine_version: env!("CARGO_PKG_VERSION"),
        containment_action: &containment_action,
        instructions_executed: run.result.instructions_executed,
        console_entry_count: run.result.console_output.len() as u64,
        execution_value: &run.result.execution_value,
        exit_code: run.result.exit_code,
        replay_trace_content_hash_hex: &replay_hash,
    };
    let cert_bundle = emit_certificate_bundle_lab(&inputs, &authority).expect("emit bundle");
    assert_eq!(
        cert_bundle.non_use_certificate.certificate_status,
        CertificateStatus::CertifiedWithinAnalyzedScope
    );
    assert_eq!(
        cert_bundle
            .non_use_certificate
            .declassification_receipt_count,
        1
    );

    // Ensure capability_trace.jsonl recorded the HostEffect payload hash/len without raw bytes.
    let cap_jsonl = String::from_utf8(
        cert_bundle
            .file(CAPABILITY_TRACE_FILE)
            .expect("capability trace")
            .bytes
            .clone(),
    )
    .expect("utf8 capability trace");
    assert!(
        cap_jsonl
            .lines()
            .filter_map(|line| serde_json::from_str::<CapabilityTraceRecord>(line).ok())
            .any(|rec| matches!(
                rec,
                CapabilityTraceRecord::HostEffect {
                    payload_bytes: 16,
                    ..
                }
            )),
        "capability_trace.jsonl must record the HostIoRequest::RandomRead effect"
    );

    let claim = NonUseCertificateClaimBundle {
        trace_id: run.result.trace_id.clone(),
        decision_id: run.result.decision_id.clone(),
        policy_id: "policy-default".to_string(),
        trusted_identity: authority.verification_identity(),
        bundle_files: cert_bundle
            .files
            .iter()
            .map(|f| (f.name.clone(), f.bytes.clone()))
            .collect(),
        refusal_receipt: run.refusal_receipt.clone(),
        recorded_trace_bytes: Some(replay_bytes),
    };
    let report = verify_non_use_certificate_claim(&claim);
    assert_eq!(report.verdict, VerificationVerdict::Verified, "{report:?}");
}

#[test]
fn unanalyzed_construct_matrix_refuses_with_spans_while_analyzed_lanes_certify_bd_fqlfw_8_7() {
    // Analyzed property + callback + arithmetic lanes (bd-0zybl / bd-ooaka.1) certify cleanly.
    let analyzed_src =
        "const obj = { k: 21 }; const out = [obj.k, 21].map((n) => n).reduce((a, b) => a + b, 0);";
    let mut analyzed_contract = certifiable_contract();
    analyzed_contract.input_bindings[0].content_hash_hex =
        Some(ContentHash::compute(analyzed_src.as_bytes()).to_hex());
    let analyzed_run = scan_backed_run(
        analyzed_contract,
        analyzed_src,
        INPUT_PATH,
        Some("agent.explain.json"),
    );
    let analyzed_bundle = emit(&analyzed_run);
    assert_eq!(
        analyzed_bundle.non_use_certificate.certificate_status,
        CertificateStatus::CertifiedWithinAnalyzedScope
    );

    // Unanalyzed constructs must all fail closed to `Uncertified` with span provenance.
    for (case_name, goal, unanalyzed_src) in [
        (
            "async_await",
            ParseGoal::Script,
            "async function f(x) { return await x; }",
        ),
        (
            "generator_yield",
            ParseGoal::Script,
            "function* g(x) { yield x; }",
        ),
        (
            "for_of_iterator",
            ParseGoal::Script,
            "let s = ''; for (const ch of 'secret') { s = s + ch; }",
        ),
        (
            "for_in_iterator",
            ParseGoal::Script,
            "let s = ''; for (const k in { a: 1 }) { s = s + k; }",
        ),
        (
            "module_graph_import_export",
            ParseGoal::Module,
            "import { secret } from './dep.mjs'; export const out = secret;",
        ),
    ] {
        let path = format!("fixtures/{case_name}.js");
        let scan = scan_source(unanalyzed_src, &path, goal);
        assert!(
            !scan.is_fully_analyzed(),
            "{case_name} must remain outside the v1 analyzed subset"
        );
        let mut contract = certifiable_contract();
        contract.input_bindings[0].path = Some(path.clone());
        contract.input_bindings[0].content_hash_hex =
            Some(ContentHash::compute(unanalyzed_src.as_bytes()).to_hex());
        let binding = contract
            .bind_to_run(
                EXTENSION_ID,
                &path,
                DEFAULT_DATA_CONTRACT_PURPOSE,
                Some(&ContentHash::compute(unanalyzed_src.as_bytes())),
            )
            .expect("bind unanalyzed case");
        let refusal_receipt =
            binding.preflight_receipt("trace-matrix", Some("agent.explain.json"), Some(&scan), &[]);
        assert!(refusal_receipt.must_block_certificate, "{case_name}");
        assert_eq!(refusal_receipt.result_class, "uncertified", "{case_name}");
        assert!(
            refusal_receipt.refusal_codes.iter().any(|c| {
                c.code == "unproven_ifc_propagation"
                    && c.remediation
                        .starts_with("uncertified - unanalyzed flow at span ")
            }),
            "{case_name} must emit unproven_ifc_propagation with span refusal wording: {:?}",
            refusal_receipt.refusal_codes
        );
        assert!(
            refusal_receipt.source_refs.iter().any(|r| {
                r.id.starts_with("unproven-")
                    && (r
                        .span
                        .as_deref()
                        .is_some_and(|span| span.starts_with(&path))
                        || refusal_receipt
                            .refusal_codes
                            .iter()
                            .any(|c| c.code == "missing_source_span"))
            }),
            "{case_name} must carry unproven source_ref span or explicit missing_source_span degradation: {:?}",
            refusal_receipt.source_refs
        );
    }
}

#[test]
fn frankenctl_cli_two_pass_bundle_is_byte_identical_replayable_and_third_party_verified_bd_fqlfw_8_7()
 {
    use std::process::Command;

    use frankenengine_engine::evidence_ledger::EvidenceTrustSnapshot;
    use frankenengine_engine::third_party_verifier::{
        NonUseCertificateClaimBundle, VerificationVerdict, verify_non_use_certificate_claim,
    };

    let bin = env!("CARGO_BIN_EXE_frankenctl");
    let temp = tempfile::tempdir().expect("tempdir");
    let input_js = temp.path().join("honest_agent.js");
    std::fs::write(&input_js, SOURCE).expect("write js");

    let mut contract = certifiable_contract();
    contract.input_bindings[0].path = Some(input_js.display().to_string());
    contract.input_bindings[0].content_hash_hex =
        Some(ContentHash::compute(SOURCE.as_bytes()).to_hex());
    let contract_path = temp.path().join("contract.json");
    std::fs::write(
        &contract_path,
        serde_json::to_vec_pretty(&contract).expect("contract json"),
    )
    .expect("write contract");

    let key_path = temp.path().join("e8.seed");
    let trust_path = temp.path().join("e8.trust.json");
    let init_out = Command::new(bin)
        .args([
            "evidence",
            "init",
            "--producer-id",
            E8_CERTIFIER_PRODUCER_ID,
            "--key-out",
            &key_path.display().to_string(),
            "--trust-out",
            &trust_path.display().to_string(),
            "--epoch",
            "1",
        ])
        .output()
        .expect("run frankenctl evidence init");
    assert!(
        init_out.status.success(),
        "evidence init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("evidence init json");
    let trust_digest = init_json["evidence_trust_snapshot_digest"]
        .as_str()
        .expect("trust digest string")
        .to_string();

    let run_once = |tag: &str| {
        let dir = temp.path().join(tag);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let trace_path = dir.join("nondeterminism_trace.json");
        let report_path = dir.join("run_report.json");
        let cert_dir = dir.join("certificate_bundle");
        let out = Command::new(bin)
            .current_dir(&dir)
            .args([
                "run",
                "--input",
                &input_js.display().to_string(),
                "--extension-id",
                EXTENSION_ID,
                "--data-contract",
                &contract_path.display().to_string(),
                "--evidence-key-file",
                &key_path.display().to_string(),
                "--evidence-producer-id",
                E8_CERTIFIER_PRODUCER_ID,
                "--trust-snapshot",
                &trust_path.display().to_string(),
                "--expected-trust-digest",
                &trust_digest,
                "--emit-trace",
                "nondeterminism_trace.json",
                "--explain",
                "--explain-out",
                "explain.json",
                "--certificate-out",
                "certificate_bundle",
                "--out",
                "run_report.json",
            ])
            .output()
            .expect("run frankenctl run");
        assert!(
            out.status.success(),
            "frankenctl run ({tag}) failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        (dir, trace_path, report_path, cert_dir)
    };

    let (_, trace_a, report_a, cert_a) = run_once("pass_a");
    let (_, _, _report_b, cert_b) = run_once("pass_b");

    // 1. Two independent CLI invocations with the same pinned E8 certifier seed
    //    must produce byte-identical 6-file certificate bundles.
    for file_name in [
        NON_USE_CERTIFICATE_FILE,
        USE_CERTIFICATE_FILE,
        DECLASSIFICATION_RECEIPTS_FILE,
        CAPABILITY_TRACE_FILE,
        REPRO_LOCK_FILE,
        AUDIT_FILE,
    ] {
        let bytes_a = std::fs::read(cert_a.join(file_name)).expect("read pass_a file");
        let bytes_b = std::fs::read(cert_b.join(file_name)).expect("read pass_b file");
        assert_eq!(
            bytes_a, bytes_b,
            "CLI two-pass determinism violated on `{file_name}`"
        );
    }

    // A contract may name the input by a relative path. A module run makes the
    // input absolute, and the contract then named another file (bd-9vouw.541).
    for file_name in ["honest_agent.js", "honest_agent.mjs"] {
        std::fs::write(temp.path().join(file_name), SOURCE).expect("write js");
        contract.input_bindings[0].path = Some(file_name.to_string());
        std::fs::write(
            temp.path().join("relative.json"),
            serde_json::to_vec_pretty(&contract).expect("contract json"),
        )
        .expect("write contract");
        let out = Command::new(bin)
            .current_dir(temp.path())
            .args(["run", "--input", file_name, "--extension-id", EXTENSION_ID])
            .args([
                "--data-contract",
                "relative.json",
                "--out",
                "relative.report.json",
            ])
            .output()
            .expect("run frankenctl run");
        assert!(
            out.status.success(),
            "{file_name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 2. Non-self-fed strict replay via `frankenctl replay run` against the
    //    pinned trust snapshot must succeed with zero divergences.
    let replay_report = temp.path().join("replay_report.json");
    let replay_out = Command::new(bin)
        .args([
            "replay",
            "run",
            "--trace",
            &report_a.display().to_string(),
            "--mode",
            "strict",
            "--trust-snapshot",
            &trust_path.display().to_string(),
            "--expected-trust-digest",
            &trust_digest,
            "--out",
            &replay_report.display().to_string(),
        ])
        .output()
        .expect("run frankenctl replay run");
    assert!(
        replay_out.status.success(),
        "frankenctl replay run failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );

    // 3. External third-party verification over the CLI bundle + trust snapshot
    //    passes, and fails closed when trace bytes or trust anchor are tampered.
    let run_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report_a).expect("read report")).expect("json");
    let snapshot: EvidenceTrustSnapshot =
        serde_json::from_slice(&std::fs::read(&trust_path).expect("read trust")).expect("snapshot");
    let trusted_identity = snapshot
        .identities
        .iter()
        .find(|id| id.producer_id == E8_CERTIFIER_PRODUCER_ID)
        .expect("pinned E8 certifier identity")
        .clone();
    let refusal_receipt: E8RefusalLedgerReceipt =
        serde_json::from_value(run_json["e8_preflight_receipt"].clone())
            .expect("preflight receipt");
    let bundle_files: BTreeMap<String, Vec<u8>> = [
        NON_USE_CERTIFICATE_FILE,
        USE_CERTIFICATE_FILE,
        DECLASSIFICATION_RECEIPTS_FILE,
        CAPABILITY_TRACE_FILE,
        REPRO_LOCK_FILE,
        AUDIT_FILE,
    ]
    .into_iter()
    .map(|name| {
        (
            name.to_string(),
            std::fs::read(cert_a.join(name)).expect("read bundle file"),
        )
    })
    .collect();

    let claim = NonUseCertificateClaimBundle {
        trace_id: run_json["trace_id"].as_str().expect("trace_id").to_string(),
        decision_id: run_json["decision_id"]
            .as_str()
            .expect("decision_id")
            .to_string(),
        policy_id: run_json["policy_id"]
            .as_str()
            .expect("policy_id")
            .to_string(),
        trusted_identity,
        bundle_files,
        refusal_receipt,
        recorded_trace_bytes: Some(std::fs::read(&trace_a).expect("read emitted trace")),
    };
    let verified = verify_non_use_certificate_claim(&claim);
    assert_eq!(
        verified.verdict,
        VerificationVerdict::Verified,
        "{verified:?}"
    );

    let mut tampered_trace = claim.clone();
    tampered_trace.recorded_trace_bytes = Some(b"{\"corrupted\":true}".to_vec());
    assert_eq!(
        verify_non_use_certificate_claim(&tampered_trace).verdict,
        VerificationVerdict::Failed
    );
}

/// One directory with contracts and keys, driven through the command line.
struct CertificateDesk {
    temp: tempfile::TempDir,
}

/// Where one certified run left its report and bundle.
struct CertifiedRun {
    exit: Option<i32>,
    report: std::path::PathBuf,
    bundle: std::path::PathBuf,
}

impl CertificateDesk {
    fn new() -> Self {
        Self {
            temp: tempfile::tempdir().expect("tempdir"),
        }
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.temp.path().join(name)
    }

    fn cli(&self, args: &[&str]) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .current_dir(self.temp.path())
            .args(args)
            .output()
            .expect("frankenctl runs")
    }

    /// Make a key and return the digest an auditor would pin.
    fn key(&self, name: &str, producer: &str) -> String {
        let made = self.cli(&[
            "evidence",
            "init",
            "--producer-id",
            producer,
            "--key-out",
            &format!("{name}.seed"),
            "--trust-out",
            &format!("{name}.trust.json"),
            "--epoch",
            "1",
        ]);
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let made: serde_json::Value = serde_json::from_slice(&made.stdout).expect("json");
        made["evidence_trust_snapshot_digest"]
            .as_str()
            .expect("digest")
            .to_string()
    }

    /// Run `source`, labelled `label`, and ask for a certificate that no such
    /// data reached an open sink. `signer` is a key name, its producer id and
    /// the digest of its snapshot.
    fn certify(&self, name: &str, source: &str, label: Label, signer: [&str; 3]) -> CertifiedRun {
        let input = self.path(&format!("{name}.js"));
        std::fs::write(&input, source).expect("write source");
        let mut contract = certifiable_contract();
        contract.input_bindings[0].path = Some(input.display().to_string());
        contract.input_bindings[0].content_hash_hex =
            Some(ContentHash::compute(source.as_bytes()).to_hex());
        contract.input_bindings[0].label = label.clone();
        contract.allowed_sinks[0]
            .allowed_labels
            .insert(label.clone());
        contract.requested_output_claims[0] = RequestedOutputClaim::NoFlow {
            claim_id: "no-open-sink".to_string(),
            source_label: label,
            sink_clearance: ClearanceClass::OpenSink,
        };
        let contract_file = format!("{name}.contract.json");
        std::fs::write(
            self.path(&contract_file),
            serde_json::to_vec(&contract).expect("contract json"),
        )
        .expect("write contract");
        let [key, producer, digest] = signer;
        let (report, bundle) = (format!("{name}.report.json"), format!("{name}.bundle"));
        let done = self.cli(&[
            "run",
            "--goal",
            "script",
            "--extension-id",
            EXTENSION_ID,
            "--input",
            &input.display().to_string(),
            "--data-contract",
            &contract_file,
            "--evidence-key-file",
            &format!("{key}.seed"),
            "--evidence-producer-id",
            producer,
            "--trust-snapshot",
            &format!("{key}.trust.json"),
            "--expected-trust-digest",
            digest,
            "--explain",
            "--explain-out",
            &format!("{name}.explain.json"),
            "--certificate-out",
            &bundle,
            "--out",
            &report,
        ]);
        assert!(
            self.path(&bundle).is_dir(),
            "{name}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
        CertifiedRun {
            exit: done.status.code(),
            report: self.path(&report),
            bundle: self.path(&bundle),
        }
    }

    /// Check a certificate as an auditor who pinned `trust` with `digest`.
    fn verify(
        &self,
        bundle: &std::path::Path,
        report: &std::path::Path,
        trust: &str,
        digest: &str,
    ) -> (Option<i32>, String) {
        let done = self.cli(&[
            "verify",
            "certificate",
            "--summary",
            "--bundle",
            &bundle.display().to_string(),
            "--report",
            &report.display().to_string(),
            "--trust-snapshot",
            &format!("{trust}.trust.json"),
            "--expected-trust-digest",
            digest,
        ]);
        let text = [done.stdout, done.stderr].concat();
        (
            done.status.code(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    }
}

fn read_report(path: &std::path::Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(path).expect("read report")).expect("report json")
}

/// bd-834nr: someone who has only the bundle, the report and a snapshot pinned
/// through another channel can check a certificate, and nothing else passes.
#[test]
fn an_outside_auditor_can_check_a_certificate_and_a_changed_or_foreign_one_is_refused() {
    let desk = CertificateDesk::new();
    let named = format!("{E8_CERTIFIER_PRODUCER_ID}:data-office");
    let digest = desk.key("office", &named);
    let office = ["office", named.as_str(), digest.as_str()];
    let run = desk.certify("honest", SOURCE, Label::Confidential, office);
    assert_eq!(run.exit, Some(0));
    let check = |bundle: &std::path::Path, report: &std::path::Path| {
        desk.verify(bundle, report, "office", &digest)
    };
    let (exit, text) = check(&run.bundle, &run.report);
    assert_eq!(exit, Some(0), "{text}");
    assert!(text.contains(&named), "{text}");

    // One changed byte in any file, and one file too many.
    let copy = |name: &str| {
        let to = desk.path(name);
        std::fs::create_dir(&to).expect("mkdir");
        for entry in std::fs::read_dir(&run.bundle).expect("bundle") {
            let entry = entry.expect("entry");
            std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copy");
        }
        to
    };
    for file in [
        NON_USE_CERTIFICATE_FILE,
        USE_CERTIFICATE_FILE,
        DECLASSIFICATION_RECEIPTS_FILE,
        CAPABILITY_TRACE_FILE,
        REPRO_LOCK_FILE,
        AUDIT_FILE,
    ] {
        let changed = copy(&format!("changed-{file}"));
        let mut bytes = std::fs::read(changed.join(file)).expect("read");
        match bytes.iter().rposition(u8::is_ascii_digit) {
            Some(at) => bytes[at] = if bytes[at] == b'1' { b'2' } else { b'1' },
            None => bytes.push(b'\n'),
        }
        std::fs::write(changed.join(file), bytes).expect("write");
        let (exit, text) = check(&changed, &run.report);
        assert!(matches!(exit, Some(2 | 25)), "{file}: {exit:?} {text}");
        assert!(!text.starts_with("authentic"), "{file}: {text}");
    }
    let extra = copy("extra");
    std::fs::write(extra.join("note.txt"), "certified").expect("write");
    let (exit, text) = check(&extra, &run.report);
    assert_eq!(exit, Some(25), "{text}");
    assert!(
        text.contains("failed repro_lock_file_digests_match"),
        "{text}"
    );

    // Another run's report, and this run's report with another trace in it.
    let other = desk.certify("other", "const other = 1 + 1;", Label::Confidential, office);
    let (exit, text) = check(&run.bundle, &other.report);
    assert_eq!(exit, Some(25), "{text}");
    assert!(
        text.contains("failed refusal_ledger_and_status_soundness"),
        "{text}"
    );
    let mut report = read_report(&run.report);
    let trace = &mut report["replay_input"]["randomness_transcript"];
    assert!(trace["session_id"].is_string(), "{trace}");
    trace["session_id"] = "another-session".into();
    let edited = desk.path("edited.report.json");
    std::fs::write(&edited, report.to_string()).expect("write");
    let (exit, text) = check(&run.bundle, &edited);
    assert_eq!(exit, Some(25), "{text}");
    assert!(text.contains("failed replay_trace_hash_matches"), "{text}");

    // An attacker's own key under the same name. Their bundle is consistent in
    // itself, so only the pinned snapshot tells the two apart.
    let forged_digest = desk.key("attacker", &named);
    let attacker = ["attacker", named.as_str(), forged_digest.as_str()];
    let forged = desk.certify("forged", SOURCE, Label::Confidential, attacker);
    let (exit, text) = desk.verify(&forged.bundle, &forged.report, "attacker", &forged_digest);
    assert_eq!(exit, Some(0), "the control: {text}");
    let (exit, text) = check(&forged.bundle, &forged.report);
    assert_eq!(exit, Some(2), "{text}");
    assert!(text.contains("certificate_signer_registered"), "{text}");
    let (exit, text) = desk.verify(&forged.bundle, &forged.report, "attacker", &digest);
    assert_eq!(exit, Some(2), "{text}");
    assert!(text.contains("independent pin"), "{text}");
}

/// The certificate of a run that printed the data it is about is authentic,
/// but must not read as proof, and a one-time signer must not look checkable.
#[test]
fn a_certificate_never_vouches_for_printed_data_or_hides_a_one_time_signer() {
    let desk = CertificateDesk::new();
    let digest = desk.key("office", E8_CERTIFIER_PRODUCER_ID);
    let office = ["office", E8_CERTIFIER_PRODUCER_ID, digest.as_str()];
    let silent = "const key = 'sk-live-0000'; const n = key.length;";
    let printed = "const key = 'sk-live-0000'; console.log(key);";
    for (name, source, expected) in [("silent", silent, 0), ("printed", printed, 3)] {
        let run = desk.certify(name, source, Label::Confidential, office);
        let (exit, text) = desk.verify(&run.bundle, &run.report, "office", &digest);
        assert_eq!(exit, Some(expected), "{name}: {text}");
        assert!(text.starts_with("authentic"), "{name}: {text}");
        assert_eq!(
            text.contains("no-open-sink: holds_within_analyzed_scope"),
            expected == 0,
            "{name}: {text}"
        );
        assert_eq!(
            read_report(&run.report)["certificate_bundle"]["signed_by"],
            "configured_identity"
        );
    }

    let other = desk.key("operator", "operator-runtime");
    let operator = ["operator", "operator-runtime", other.as_str()];
    let run = desk.certify("one-time", silent, Label::Confidential, operator);
    assert_eq!(
        read_report(&run.report)["certificate_bundle"]["signed_by"],
        "one_time_key"
    );
    let (exit, text) = desk.verify(&run.bundle, &run.report, "operator", &other);
    assert_eq!(exit, Some(2), "{text}");
    assert!(text.contains("one-time key"), "{text}");
}
