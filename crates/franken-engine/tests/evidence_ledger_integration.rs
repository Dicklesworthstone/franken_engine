#![forbid(unsafe_code)]

//! Integration tests for the `evidence_ledger` module.
//!
//! Covers construction of all public types, Display impls, serde roundtrips,
//! builder ergonomics, InMemoryLedger operations (append, query, filtering,
//! duplicate rejection), deterministic hashing, error handling paths,
//! edge cases (empty inputs, boundary values), and metadata ordering.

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
use std::path::PathBuf;
use std::process::Command;

use frankenengine_engine::evidence_ledger::{
    ArtifactRecord, CandidateAction, ChosenAction, Constraint, DecisionSemanticsAnnotations,
    DecisionType, EvidenceEmitter, EvidenceEntry, EvidenceEntryBuilder, EvidenceGraphEdgeKind,
    EvidenceLedgerStitchingBundle, InMemoryLedger, LabFixtureEvidenceEntryBuilderExt as _,
    LabFixtureInMemoryLedgerExt as _, LedgerError, SchemaVersionExt, StitchingArtifactContext,
    Witness, current_schema_version, emit_default_stitching_bundle, render_stitching_summary,
};
use frankenengine_engine::hindsight_boundary_capture::{
    BoundaryCaptureRecord, BoundaryCaptureSession, BoundaryContext,
};
use frankenengine_engine::security_epoch::SecurityEpoch;

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn sample_chosen() -> ChosenAction {
    ChosenAction {
        action_name: "sandbox".to_string(),
        expected_loss_millionths: 100_000,
        rationale: "lowest expected loss within constraints".to_string(),
    }
}

fn sample_witness() -> Witness {
    Witness {
        witness_id: "obs-001".to_string(),
        witness_type: "posterior".to_string(),
        value: "0.85".to_string(),
    }
}

fn sample_constraint() -> Constraint {
    Constraint {
        constraint_id: "max-loss".to_string(),
        description: "maximum expected loss threshold".to_string(),
        active: true,
    }
}

fn sample_entry() -> EvidenceEntry {
    EvidenceEntryBuilder::new(
        "trace-001",
        "decision-001",
        "policy-v1",
        SecurityEpoch::from_raw(5),
        DecisionType::SecurityAction,
    )
    .timestamp_ns(1_000_000)
    .candidate(CandidateAction::new("sandbox", 100_000))
    .candidate(CandidateAction::new("terminate", 500_000))
    .candidate(CandidateAction::filtered(
        "ignore",
        900_000,
        "exceeds loss budget",
    ))
    .constraint(sample_constraint())
    .chosen(sample_chosen())
    .witness(sample_witness())
    .meta("extension_id", "ext-abc")
    .build()
    .expect("build sample entry")
}

#[test]
fn bd_kxp4o_engine_rejects_hash_valid_legacy_core_unsigned_wire() {
    use frankenengine_core::evidence_ledger::{
        ChosenAction as CoreChosenAction, DecisionType as CoreDecisionType,
        LegacyUnsignedEvidenceEntryV1, SchemaVersion as CoreSchemaVersion,
    };
    use frankenengine_core::hash_tiers::ContentHash as CoreContentHash;
    use frankenengine_core::security_epoch::SecurityEpoch as CoreSecurityEpoch;

    let mut legacy = LegacyUnsignedEvidenceEntryV1 {
        schema_version: CoreSchemaVersion::new(1, 0, 0),
        entry_id: String::new(),
        trace_id: "trace-legacy-core".to_string(),
        decision_id: "decision-legacy-core".to_string(),
        policy_id: "policy-legacy-core".to_string(),
        epoch_id: CoreSecurityEpoch::from_raw(5),
        timestamp_ns: 1_000_000,
        decision_type: CoreDecisionType::SecurityAction,
        candidates: Vec::new(),
        constraints: Vec::new(),
        chosen_action: CoreChosenAction {
            action_name: "sandbox".to_string(),
            expected_loss_millionths: 100_000,
            rationale: "legacy unsigned fixture".to_string(),
        },
        witnesses: Vec::new(),
        evidence_hash: String::new(),
        metadata: BTreeMap::new(),
    };
    let hash_preimage =
        serde_json::to_string(&legacy).expect("serialize legacy core hash preimage");
    legacy.evidence_hash = CoreContentHash::compute(hash_preimage.as_bytes()).to_hex();
    legacy.entry_id = format!("ev-{}", &legacy.evidence_hash[..32]);
    let wire = serde_json::to_string(&legacy).expect("serialize legacy core entry");

    LegacyUnsignedEvidenceEntryV1::parse_json(&wire)
        .expect("explicit core legacy parser accepts hash-valid v1 as untrusted");
    let error = serde_json::from_str::<EvidenceEntry>(&wire)
        .expect_err("engine authenticated evidence must reject unsigned core v1");
    assert!(
        error.to_string().contains("signed_envelope"),
        "rejection must identify the mandatory authentication field: {error}"
    );
}

#[test]
fn bd_kxp4o_engine_verifies_normal_core_authenticated_wire() {
    use frankenengine_core::evidence_ledger::{
        ChosenAction as CoreChosenAction, DecisionType as CoreDecisionType,
        EvidenceEntryBuilder as CoreEvidenceEntryBuilder, RuntimeEvidenceAuthority,
    };
    use frankenengine_core::security_epoch::SecurityEpoch as CoreSecurityEpoch;
    use frankenengine_core::signature_preimage::SigningKey as CoreSigningKey;
    use frankenengine_engine::evidence_ledger::EvidenceVerificationIdentity;

    let authority = RuntimeEvidenceAuthority::from_signing_key(
        "franken-core.compatibility-test",
        CoreSigningKey::from_bytes([0x6a; 32]).expect("non-zero core runtime key"),
        CoreSecurityEpoch::GENESIS,
        1,
        None,
    )
    .expect("core runtime authority");
    let core_trusted_identity = authority.verification_identity();
    let core_entry = CoreEvidenceEntryBuilder::new_with_runtime_authority(
        "trace-authenticated-core",
        "decision-authenticated-core",
        "policy-authenticated-core",
        CoreSecurityEpoch::from_raw(5),
        CoreDecisionType::SecurityAction,
        &authority,
    )
    .timestamp_ns(1_000_000)
    .chosen(CoreChosenAction {
        action_name: "sandbox".to_string(),
        expected_loss_millionths: 100_000,
        rationale: "authenticated compatibility fixture".to_string(),
    })
    .build()
    .expect("build authenticated core entry");
    core_entry
        .verify_with_trusted_identity(&core_trusted_identity)
        .expect("core verifies its entry against external trust");

    let entry_wire = serde_json::to_string(&core_entry).expect("serialize core v2 entry");
    let engine_entry: EvidenceEntry =
        serde_json::from_str(&entry_wire).expect("engine parses authenticated core v2 wire");
    let identity_wire =
        serde_json::to_value(core_trusted_identity).expect("serialize core public identity");
    let engine_trusted_identity: EvidenceVerificationIdentity =
        serde_json::from_value(identity_wire)
            .expect("engine parses the separately supplied core trust root");

    engine_entry
        .verify_with_trusted_identity(&engine_trusted_identity)
        .expect("engine verifies normal core evidence end to end");
    // Core still writes 2.0, which a 2.1 reader accepts.
    assert_eq!(engine_entry.schema_version.to_string(), "2.0.0");
}

fn make_entry(
    trace: &str,
    decision: &str,
    epoch: u64,
    decision_type: DecisionType,
) -> EvidenceEntry {
    EvidenceEntryBuilder::new(
        trace,
        decision,
        "policy-v1",
        SecurityEpoch::from_raw(epoch),
        decision_type,
    )
    .chosen(ChosenAction {
        action_name: "default_action".to_string(),
        expected_loss_millionths: 0,
        rationale: "test entry".to_string(),
    })
    .build()
    .expect("build entry")
}

fn sample_boundary_records() -> Vec<BoundaryCaptureRecord> {
    let mut session = BoundaryCaptureSession::default_v1();
    let context = BoundaryContext::new(
        "trace-001",
        "decision-001",
        "policy-v1",
        "integration-orchestrator",
        128,
    );
    let scheduling = session
        .capture_scheduling_decision(&context, "hot-lane", "task-17", "digest-order", None)
        .expect("capture scheduling decision");
    let override_record = session
        .capture_controller_override(
            &context,
            "safety-router",
            "force-sandbox",
            "digest-override",
            None,
        )
        .expect("capture controller override");
    let policy = session
        .capture_external_policy_read(&context, "release_policy", "digest-policy", 11, None)
        .expect("capture policy read");
    vec![scheduling, override_record, policy]
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time before epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "franken-engine-evidence-ledger-integration-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn log_e2e_phase(test: &str, phase: &str, event: &str, data: serde_json::Value) {
    eprintln!(
        "{}",
        serde_json::json!({
            "suite": "evidence-ledger-real-service-e2e",
            "test": test,
            "phase": phase,
            "event": event,
            "data": data,
        })
    );
}

// ===========================================================================
// 1. DecisionType — Display impl
// ===========================================================================

#[test]
fn decision_type_display_security_action() {
    assert_eq!(DecisionType::SecurityAction.to_string(), "security_action");
}

#[test]
fn decision_type_display_policy_update() {
    assert_eq!(DecisionType::PolicyUpdate.to_string(), "policy_update");
}

#[test]
fn decision_type_display_epoch_transition() {
    assert_eq!(
        DecisionType::EpochTransition.to_string(),
        "epoch_transition"
    );
}

#[test]
fn decision_type_display_revocation() {
    assert_eq!(DecisionType::Revocation.to_string(), "revocation");
}

#[test]
fn decision_type_display_extension_lifecycle() {
    assert_eq!(
        DecisionType::ExtensionLifecycle.to_string(),
        "extension_lifecycle"
    );
}

#[test]
fn decision_type_display_capability_decision() {
    assert_eq!(
        DecisionType::CapabilityDecision.to_string(),
        "capability_decision"
    );
}

#[test]
fn decision_type_display_contract_evaluation() {
    assert_eq!(
        DecisionType::ContractEvaluation.to_string(),
        "contract_evaluation"
    );
}

#[test]
fn decision_type_display_remote_authorization() {
    assert_eq!(
        DecisionType::RemoteAuthorization.to_string(),
        "remote_authorization"
    );
}

// ===========================================================================
// 2. DecisionType — serde roundtrip for all variants
// ===========================================================================

#[test]
fn decision_type_serde_roundtrip_all_variants() {
    let variants = [
        DecisionType::SecurityAction,
        DecisionType::PolicyUpdate,
        DecisionType::EpochTransition,
        DecisionType::Revocation,
        DecisionType::ExtensionLifecycle,
        DecisionType::CapabilityDecision,
        DecisionType::ContractEvaluation,
        DecisionType::RemoteAuthorization,
    ];
    for dt in &variants {
        let json = serde_json::to_string(dt).unwrap();
        let restored: DecisionType = serde_json::from_str(&json).unwrap();
        assert_eq!(*dt, restored);
    }
}

// ===========================================================================
// 3. CandidateAction — construction and serde
// ===========================================================================

#[test]
fn candidate_action_new_is_unfiltered() {
    let c = CandidateAction::new("allow", 50_000);
    assert_eq!(c.action_name, "allow");
    assert_eq!(c.expected_loss_millionths, 50_000);
    assert!(!c.filtered);
    assert!(c.filter_reason.is_none());
}

#[test]
fn candidate_action_filtered_constructor() {
    let c = CandidateAction::filtered("terminate", 999_000, "policy forbids");
    assert_eq!(c.action_name, "terminate");
    assert_eq!(c.expected_loss_millionths, 999_000);
    assert!(c.filtered);
    assert_eq!(c.filter_reason.as_deref(), Some("policy forbids"));
}

#[test]
fn candidate_action_serde_roundtrip_unfiltered() {
    let c = CandidateAction::new("sandbox", 200_000);
    let json = serde_json::to_string(&c).unwrap();
    let restored: CandidateAction = serde_json::from_str(&json).unwrap();
    assert_eq!(c, restored);
}

#[test]
fn candidate_action_serde_roundtrip_filtered() {
    let c = CandidateAction::filtered("quarantine", 750_000, "exceeds threshold");
    let json = serde_json::to_string(&c).unwrap();
    let restored: CandidateAction = serde_json::from_str(&json).unwrap();
    assert_eq!(c, restored);
}

#[test]
fn candidate_action_zero_loss() {
    let c = CandidateAction::new("noop", 0);
    assert_eq!(c.expected_loss_millionths, 0);
}

#[test]
fn candidate_action_negative_loss() {
    let c = CandidateAction::new("reward", -500_000);
    assert_eq!(c.expected_loss_millionths, -500_000);
}

// ===========================================================================
// 4. Constraint — construction and serde
// ===========================================================================

#[test]
fn constraint_construction() {
    let c = Constraint {
        constraint_id: "rate-limit".to_string(),
        description: "max 10 requests per second".to_string(),
        active: false,
    };
    assert_eq!(c.constraint_id, "rate-limit");
    assert!(!c.active);
}

#[test]
fn constraint_serde_roundtrip() {
    let c = sample_constraint();
    let json = serde_json::to_string(&c).unwrap();
    let restored: Constraint = serde_json::from_str(&json).unwrap();
    assert_eq!(c, restored);
}

// ===========================================================================
// 5. Witness — construction and serde
// ===========================================================================

#[test]
fn witness_construction() {
    let w = Witness {
        witness_id: "sensor-42".to_string(),
        witness_type: "temperature".to_string(),
        value: "72500000".to_string(),
    };
    assert_eq!(w.witness_id, "sensor-42");
    assert_eq!(w.witness_type, "temperature");
}

#[test]
fn witness_serde_roundtrip() {
    let w = sample_witness();
    let json = serde_json::to_string(&w).unwrap();
    let restored: Witness = serde_json::from_str(&json).unwrap();
    assert_eq!(w, restored);
}

// ===========================================================================
// 6. ChosenAction — construction and serde
// ===========================================================================

#[test]
fn chosen_action_construction() {
    let ca = sample_chosen();
    assert_eq!(ca.action_name, "sandbox");
    assert_eq!(ca.expected_loss_millionths, 100_000);
    assert!(!ca.rationale.is_empty());
}

#[test]
fn chosen_action_serde_roundtrip() {
    let ca = sample_chosen();
    let json = serde_json::to_string(&ca).unwrap();
    let restored: ChosenAction = serde_json::from_str(&json).unwrap();
    assert_eq!(ca, restored);
}

// ===========================================================================
// 7. SchemaVersion — current version and compatibility
// ===========================================================================

#[test]
fn current_schema_version_is_2_1_0() {
    let v = current_schema_version();
    assert_eq!(v.major_val(), 2);
    assert_eq!(v.minor_val(), 1);
    assert_eq!(v.to_string(), "2.1.0");
}

#[test]
fn schema_version_serde_roundtrip() {
    let v = current_schema_version();
    let json = serde_json::to_string(&v).unwrap();
    let restored: frankenengine_engine::control_plane::SchemaVersion =
        serde_json::from_str(&json).unwrap();
    assert_eq!(v, restored);
}

#[test]
fn schema_version_same_major_same_minor_compatible() {
    let v1_0 = frankenengine_engine::control_plane::SchemaVersion::new(1, 0, 0);
    assert!(v1_0.is_compatible_with(&v1_0));
}

#[test]
fn schema_version_same_major_lower_minor_compatible() {
    let v1_0 = frankenengine_engine::control_plane::SchemaVersion::new(1, 0, 0);
    let v1_1 = frankenengine_engine::control_plane::SchemaVersion::new(1, 1, 0);
    // v1.0 entry is compatible with v1.1 reader
    assert!(v1_0.is_compatible_with(&v1_1));
}

#[test]
fn schema_version_same_major_higher_minor_incompatible() {
    let v1_0 = frankenengine_engine::control_plane::SchemaVersion::new(1, 0, 0);
    let v1_1 = frankenengine_engine::control_plane::SchemaVersion::new(1, 1, 0);
    // v1.1 entry NOT compatible with v1.0 reader
    assert!(!v1_1.is_compatible_with(&v1_0));
}

#[test]
fn schema_version_different_major_incompatible() {
    let v1_0 = frankenengine_engine::control_plane::SchemaVersion::new(1, 0, 0);
    let v2_0 = frankenengine_engine::control_plane::SchemaVersion::new(2, 0, 0);
    assert!(!v1_0.is_compatible_with(&v2_0));
    assert!(!v2_0.is_compatible_with(&v1_0));
}

// ===========================================================================
// 8. EvidenceEntryBuilder — building entries
// ===========================================================================

#[test]
fn builder_produces_valid_entry_with_all_fields() {
    let entry = sample_entry();
    assert_eq!(entry.schema_version, current_schema_version());
    assert!(entry.entry_id.starts_with("ev-"));
    assert_eq!(entry.trace_id, "trace-001");
    assert_eq!(entry.decision_id, "decision-001");
    assert_eq!(entry.policy_id, "policy-v1");
    assert_eq!(entry.epoch_id, SecurityEpoch::from_raw(5));
    assert_eq!(entry.timestamp_ns, 1_000_000);
    assert_eq!(entry.decision_type, DecisionType::SecurityAction);
    assert_eq!(entry.candidates.len(), 3);
    assert_eq!(entry.constraints.len(), 1);
    assert_eq!(entry.chosen_action.action_name, "sandbox");
    assert_eq!(entry.witnesses.len(), 1);
    assert!(!entry.evidence_hash.is_empty());
    assert_eq!(entry.metadata["extension_id"], "ext-abc");
}

#[test]
fn builder_minimal_entry() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::PolicyUpdate,
    )
    .chosen(ChosenAction {
        action_name: "rotate".to_string(),
        expected_loss_millionths: 0,
        rationale: "scheduled".to_string(),
    })
    .build()
    .expect("build minimal entry");

    assert!(entry.entry_id.starts_with("ev-"));
    assert_eq!(entry.trace_id, "t");
    assert_eq!(entry.candidates.len(), 0);
    assert_eq!(entry.constraints.len(), 0);
    assert_eq!(entry.witnesses.len(), 0);
    assert!(entry.metadata.is_empty());
    assert_eq!(entry.timestamp_ns, 0);
}

#[test]
fn builder_missing_chosen_action_returns_error() {
    let result = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::PolicyUpdate,
    )
    .build();
    assert_eq!(result.unwrap_err(), LedgerError::MissingChosenAction);
}

#[test]
fn builder_timestamp_ns_is_set() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::Revocation,
    )
    .timestamp_ns(999_999_999)
    .chosen(ChosenAction {
        action_name: "revoke".to_string(),
        expected_loss_millionths: 0,
        rationale: "test".to_string(),
    })
    .build()
    .expect("build");

    assert_eq!(entry.timestamp_ns, 999_999_999);
}

#[test]
fn builder_multiple_metadata_keys_preserved() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::CapabilityDecision,
    )
    .meta("key_a", "value_a")
    .meta("key_b", "value_b")
    .meta("key_c", "value_c")
    .chosen(ChosenAction {
        action_name: "grant".to_string(),
        expected_loss_millionths: 0,
        rationale: "test".to_string(),
    })
    .build()
    .expect("build");

    assert_eq!(entry.metadata.len(), 3);
    assert_eq!(entry.metadata["key_a"], "value_a");
    assert_eq!(entry.metadata["key_b"], "value_b");
    assert_eq!(entry.metadata["key_c"], "value_c");
}

#[test]
fn builder_metadata_btreemap_is_deterministic_order() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .meta("zebra", "1")
    .meta("alpha", "2")
    .meta("mango", "3")
    .chosen(sample_chosen())
    .build()
    .expect("build");

    let keys: Vec<&String> = entry.metadata.keys().collect();
    assert_eq!(keys, vec!["alpha", "mango", "zebra"]);
}

#[test]
fn builder_multiple_witnesses() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .witness(Witness {
        witness_id: "w1".to_string(),
        witness_type: "sensor".to_string(),
        value: "100".to_string(),
    })
    .witness(Witness {
        witness_id: "w2".to_string(),
        witness_type: "posterior".to_string(),
        value: "0.75".to_string(),
    })
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_eq!(entry.witnesses.len(), 2);
    assert_eq!(entry.witnesses[0].witness_id, "w1");
    assert_eq!(entry.witnesses[1].witness_id, "w2");
}

#[test]
fn builder_multiple_constraints() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .constraint(Constraint {
        constraint_id: "c1".to_string(),
        description: "first".to_string(),
        active: true,
    })
    .constraint(Constraint {
        constraint_id: "c2".to_string(),
        description: "second".to_string(),
        active: false,
    })
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_eq!(entry.constraints.len(), 2);
    assert!(entry.constraints[0].active);
    assert!(!entry.constraints[1].active);
}

// ===========================================================================
// 9. Deterministic hashing
// ===========================================================================

#[test]
fn entry_id_and_hash_are_deterministic_across_calls() {
    let e1 = sample_entry();
    let e2 = sample_entry();
    assert_eq!(e1.entry_id, e2.entry_id);
    assert_eq!(e1.evidence_hash, e2.evidence_hash);
}

#[test]
fn different_entries_produce_different_hashes() {
    let e1 = make_entry("trace-a", "dec-a", 1, DecisionType::SecurityAction);
    let e2 = make_entry("trace-b", "dec-b", 2, DecisionType::PolicyUpdate);
    assert_ne!(e1.entry_id, e2.entry_id);
    assert_ne!(e1.evidence_hash, e2.evidence_hash);
}

#[test]
fn entry_id_has_ev_prefix_and_32_char_hash_suffix() {
    let entry = sample_entry();
    assert!(entry.entry_id.starts_with("ev-"));
    // "ev-" (3 chars) + 32 hex chars = 35 chars total
    assert_eq!(entry.entry_id.len(), 35);
}

#[test]
fn evidence_hash_is_64_hex_digits() {
    let entry = sample_entry();
    assert_eq!(entry.evidence_hash.len(), 64);
    assert!(entry.evidence_hash.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn changing_metadata_changes_hash() {
    let e1 = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .meta("key", "value_a")
    .chosen(sample_chosen())
    .build()
    .expect("build");

    let e2 = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .meta("key", "value_b")
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_ne!(e1.evidence_hash, e2.evidence_hash);
}

#[test]
fn changing_epoch_changes_hash() {
    let e1 = make_entry("t", "d", 1, DecisionType::SecurityAction);
    let e2 = make_entry("t", "d", 2, DecisionType::SecurityAction);
    assert_ne!(e1.evidence_hash, e2.evidence_hash);
}

#[test]
fn changing_decision_type_changes_hash() {
    let e1 = make_entry("t", "d", 1, DecisionType::SecurityAction);
    let e2 = make_entry("t", "d", 1, DecisionType::PolicyUpdate);
    assert_ne!(e1.evidence_hash, e2.evidence_hash);
}

// ===========================================================================
// 10. EvidenceEntry — serde roundtrip
// ===========================================================================

#[test]
fn evidence_entry_serde_roundtrip() {
    let entry = sample_entry();
    let json = serde_json::to_string(&entry).unwrap();
    let restored: EvidenceEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(entry, restored);
}

#[test]
fn evidence_entry_deterministic_serialization() {
    let entry = sample_entry();
    let json1 = serde_json::to_string(&entry).unwrap();
    let json2 = serde_json::to_string(&entry).unwrap();
    assert_eq!(json1, json2);
}

#[test]
fn evidence_entry_pretty_json_roundtrip() {
    let entry = sample_entry();
    let json = serde_json::to_string_pretty(&entry).unwrap();
    let restored: EvidenceEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(entry, restored);
}

#[test]
fn evidence_entry_clone_equality() {
    let entry = sample_entry();
    let cloned = entry.clone();
    assert_eq!(entry, cloned);
}

// ===========================================================================
// 11. LedgerError — display and serde
// ===========================================================================

#[test]
fn ledger_error_missing_chosen_action_display() {
    let err = LedgerError::MissingChosenAction;
    assert_eq!(err.to_string(), "chosen action is required");
}

#[test]
fn ledger_error_schema_validation_failed_display() {
    let err = LedgerError::SchemaValidationFailed {
        reason: "field X missing".to_string(),
    };
    assert_eq!(err.to_string(), "schema validation failed: field X missing");
}

#[test]
fn ledger_error_incompatible_schema_display() {
    let err = LedgerError::IncompatibleSchema {
        entry_version: frankenengine_engine::control_plane::SchemaVersion::new(3, 0, 0),
        reader_version: current_schema_version(),
    };
    assert_eq!(
        err.to_string(),
        "incompatible schema: entry 3.0.0, reader 2.1.0"
    );
}

#[test]
fn ledger_error_duplicate_entry_id_display() {
    let err = LedgerError::DuplicateEntryId {
        entry_id: "ev-abc123".to_string(),
    };
    assert_eq!(err.to_string(), "duplicate entry id: ev-abc123");
}

#[test]
fn ledger_error_serde_roundtrip_all_variants() {
    let errors = vec![
        LedgerError::MissingChosenAction,
        LedgerError::SchemaValidationFailed {
            reason: "test reason".to_string(),
        },
        LedgerError::IncompatibleSchema {
            entry_version: frankenengine_engine::control_plane::SchemaVersion::new(2, 1, 0),
            reader_version: current_schema_version(),
        },
        LedgerError::DuplicateEntryId {
            entry_id: "ev-test".to_string(),
        },
    ];
    for err in &errors {
        let json = serde_json::to_string(err).unwrap();
        let restored: LedgerError = serde_json::from_str(&json).unwrap();
        assert_eq!(*err, restored);
    }
}

#[test]
fn ledger_error_implements_std_error() {
    let err = LedgerError::MissingChosenAction;
    // Verify it implements std::error::Error by calling source()
    let _source: Option<&dyn std::error::Error> = std::error::Error::source(&err);
}

// ===========================================================================
// 12. InMemoryLedger — basic operations
// ===========================================================================

#[test]
fn in_memory_ledger_default_is_empty() {
    let ledger = InMemoryLedger::new();
    assert!(ledger.is_empty());
    assert_eq!(ledger.len(), 0);
    assert!(ledger.entries().is_empty());
}

#[test]
fn in_memory_ledger_emit_increments_len() {
    let mut ledger = InMemoryLedger::new();
    ledger.emit(sample_entry()).expect("emit");
    assert_eq!(ledger.len(), 1);
    assert!(!ledger.is_empty());
}

#[test]
fn in_memory_ledger_entries_preserves_insertion_order() {
    let mut ledger = InMemoryLedger::new();

    let e1 = make_entry("trace-1", "dec-1", 1, DecisionType::SecurityAction);
    let e2 = make_entry("trace-2", "dec-2", 2, DecisionType::PolicyUpdate);
    let e3 = make_entry("trace-3", "dec-3", 3, DecisionType::Revocation);

    ledger.emit(e1.clone()).expect("emit 1");
    ledger.emit(e2.clone()).expect("emit 2");
    ledger.emit(e3.clone()).expect("emit 3");

    assert_eq!(ledger.len(), 3);
    assert_eq!(ledger.entries()[0].trace_id, "trace-1");
    assert_eq!(ledger.entries()[1].trace_id, "trace-2");
    assert_eq!(ledger.entries()[2].trace_id, "trace-3");
}

#[test]
fn in_memory_ledger_rejects_duplicate_entry_id() {
    let mut ledger = InMemoryLedger::new();
    let entry = sample_entry();
    ledger.emit(entry.clone()).expect("first emit");

    let err = ledger.emit(entry.clone()).unwrap_err();
    if let LedgerError::DuplicateEntryId { entry_id } = &err {
        assert_eq!(*entry_id, entry.entry_id);
    } else {
        panic!("expected DuplicateEntryId, got: {err:?}");
    }
}

#[test]
fn in_memory_ledger_accepts_distinct_entries() {
    let mut ledger = InMemoryLedger::new();
    for i in 0..10 {
        let entry = make_entry(
            &format!("trace-{i}"),
            &format!("dec-{i}"),
            i,
            DecisionType::SecurityAction,
        );
        ledger.emit(entry).expect("emit");
    }
    assert_eq!(ledger.len(), 10);
}

// ===========================================================================
// 13. InMemoryLedger — query by decision type
// ===========================================================================

#[test]
fn by_decision_type_filters_correctly() {
    let mut ledger = InMemoryLedger::new();

    ledger
        .emit(make_entry("t1", "d1", 1, DecisionType::SecurityAction))
        .expect("emit");
    ledger
        .emit(make_entry("t2", "d2", 2, DecisionType::PolicyUpdate))
        .expect("emit");
    ledger
        .emit(make_entry("t3", "d3", 3, DecisionType::SecurityAction))
        .expect("emit");
    ledger
        .emit(make_entry("t4", "d4", 4, DecisionType::Revocation))
        .expect("emit");

    let security = ledger.by_decision_type(DecisionType::SecurityAction);
    assert_eq!(security.len(), 2);

    let policy = ledger.by_decision_type(DecisionType::PolicyUpdate);
    assert_eq!(policy.len(), 1);

    let revocation = ledger.by_decision_type(DecisionType::Revocation);
    assert_eq!(revocation.len(), 1);

    let lifecycle = ledger.by_decision_type(DecisionType::ExtensionLifecycle);
    assert!(lifecycle.is_empty());
}

#[test]
fn by_decision_type_on_empty_ledger_returns_empty() {
    let ledger = InMemoryLedger::new();
    assert!(
        ledger
            .by_decision_type(DecisionType::SecurityAction)
            .is_empty()
    );
}

// ===========================================================================
// 14. InMemoryLedger — query by epoch
// ===========================================================================

#[test]
fn by_epoch_filters_correctly() {
    let mut ledger = InMemoryLedger::new();

    ledger
        .emit(make_entry("t1", "d1", 5, DecisionType::SecurityAction))
        .expect("emit");
    ledger
        .emit(make_entry("t2", "d2", 5, DecisionType::PolicyUpdate))
        .expect("emit");
    ledger
        .emit(make_entry("t3", "d3", 10, DecisionType::Revocation))
        .expect("emit");

    let epoch5 = ledger.by_epoch(SecurityEpoch::from_raw(5));
    assert_eq!(epoch5.len(), 2);

    let epoch10 = ledger.by_epoch(SecurityEpoch::from_raw(10));
    assert_eq!(epoch10.len(), 1);

    let epoch0 = ledger.by_epoch(SecurityEpoch::GENESIS);
    assert!(epoch0.is_empty());
}

#[test]
fn by_epoch_on_empty_ledger_returns_empty() {
    let ledger = InMemoryLedger::new();
    assert!(ledger.by_epoch(SecurityEpoch::from_raw(99)).is_empty());
}

// ===========================================================================
// 15. Edge cases — empty strings, boundary epoch values
// ===========================================================================

#[test]
fn builder_accepts_empty_string_fields() {
    let entry = EvidenceEntryBuilder::new(
        "",
        "",
        "",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .chosen(ChosenAction {
        action_name: String::new(),
        expected_loss_millionths: 0,
        rationale: String::new(),
    })
    .build()
    .expect("build with empty strings");

    assert_eq!(entry.trace_id, "");
    assert_eq!(entry.decision_id, "");
    assert!(entry.entry_id.starts_with("ev-"));
}

#[test]
fn builder_with_genesis_epoch() {
    let entry = make_entry("t", "d", 0, DecisionType::SecurityAction);
    assert_eq!(entry.epoch_id, SecurityEpoch::GENESIS);
}

#[test]
fn builder_with_max_epoch() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::from_raw(u64::MAX),
        DecisionType::EpochTransition,
    )
    .chosen(ChosenAction {
        action_name: "transition".to_string(),
        expected_loss_millionths: 0,
        rationale: "max epoch".to_string(),
    })
    .build()
    .expect("build");

    assert_eq!(entry.epoch_id.as_u64(), u64::MAX);
}

#[test]
fn builder_with_max_timestamp_ns() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .timestamp_ns(u64::MAX)
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_eq!(entry.timestamp_ns, u64::MAX);
}

#[test]
fn builder_with_extreme_loss_values() {
    let c_max = CandidateAction::new("max", i64::MAX);
    let c_min = CandidateAction::new("min", i64::MIN);

    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .candidate(c_max)
    .candidate(c_min)
    .chosen(ChosenAction {
        action_name: "extreme".to_string(),
        expected_loss_millionths: i64::MAX,
        rationale: "test".to_string(),
    })
    .build()
    .expect("build");

    assert_eq!(entry.candidates[0].expected_loss_millionths, i64::MAX);
    assert_eq!(entry.candidates[1].expected_loss_millionths, i64::MIN);
}

// ===========================================================================
// 16. Large ledger stress
// ===========================================================================

#[test]
fn ledger_handles_100_entries() {
    let mut ledger = InMemoryLedger::new();
    for i in 0_u64..100 {
        let decision_type = match i % 4 {
            0 => DecisionType::SecurityAction,
            1 => DecisionType::PolicyUpdate,
            2 => DecisionType::Revocation,
            _ => DecisionType::EpochTransition,
        };
        let entry = make_entry(
            &format!("trace-{i}"),
            &format!("dec-{i}"),
            i / 10,
            decision_type,
        );
        ledger.emit(entry).expect("emit");
    }
    assert_eq!(ledger.len(), 100);

    // Verify filtering works on larger datasets
    let security = ledger.by_decision_type(DecisionType::SecurityAction);
    assert_eq!(security.len(), 25);

    let epoch_0 = ledger.by_epoch(SecurityEpoch::GENESIS);
    assert_eq!(epoch_0.len(), 10);
}

// ===========================================================================
// 17. All decision type variants produce unique entries
// ===========================================================================

#[test]
fn all_decision_type_variants_create_distinct_entries() {
    let variants = [
        DecisionType::SecurityAction,
        DecisionType::PolicyUpdate,
        DecisionType::EpochTransition,
        DecisionType::Revocation,
        DecisionType::ExtensionLifecycle,
        DecisionType::CapabilityDecision,
        DecisionType::ContractEvaluation,
        DecisionType::RemoteAuthorization,
    ];

    let mut ledger = InMemoryLedger::new();
    for (i, dt) in variants.iter().enumerate() {
        let entry = make_entry(&format!("trace-{i}"), &format!("dec-{i}"), i as u64, *dt);
        ledger.emit(entry).expect("emit");
    }
    assert_eq!(ledger.len(), 8);

    // Each decision type query returns exactly 1
    for dt in &variants {
        let results = ledger.by_decision_type(*dt);
        assert_eq!(results.len(), 1, "expected 1 entry for {dt}");
    }
}

// ===========================================================================
// 18. Metadata edge cases
// ===========================================================================

#[test]
fn metadata_key_overwrite_keeps_last_value() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .meta("key", "first")
    .meta("key", "second")
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_eq!(entry.metadata.len(), 1);
    assert_eq!(entry.metadata["key"], "second");
}

#[test]
fn metadata_empty_key_and_value() {
    let entry = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    )
    .meta("", "")
    .chosen(sample_chosen())
    .build()
    .expect("build");

    assert_eq!(entry.metadata.len(), 1);
    assert_eq!(entry.metadata[""], "");
}

// ===========================================================================
// 19. DecisionType ordering
// ===========================================================================

#[test]
fn decision_type_ord_is_defined() {
    // DecisionType derives Ord; verify that ordering is consistent.
    let mut types = vec![
        DecisionType::RemoteAuthorization,
        DecisionType::SecurityAction,
        DecisionType::PolicyUpdate,
        DecisionType::ContractEvaluation,
    ];
    types.sort();
    // Verify sort is deterministic by sorting again
    let mut types2 = types.clone();
    types2.sort();
    assert_eq!(types, types2);
}

// ===========================================================================
// 20. InMemoryLedger — Debug impl
// ===========================================================================

#[test]
fn in_memory_ledger_debug_impl() {
    let ledger = InMemoryLedger::new();
    let debug_str = format!("{ledger:?}");
    assert!(debug_str.contains("InMemoryLedger"));
}

// ===========================================================================
// 21. EvidenceEntryBuilder — Debug impl
// ===========================================================================

#[test]
fn evidence_entry_builder_debug_impl() {
    let builder = EvidenceEntryBuilder::new(
        "t",
        "d",
        "p",
        SecurityEpoch::GENESIS,
        DecisionType::SecurityAction,
    );
    let debug_str = format!("{builder:?}");
    assert!(debug_str.contains("EvidenceEntryBuilder"));
}

// ===========================================================================
// 22. Combined query: filter by epoch then type
// ===========================================================================

#[test]
fn combined_epoch_and_type_filtering() {
    let mut ledger = InMemoryLedger::new();

    // Epoch 1: SecurityAction + PolicyUpdate
    ledger
        .emit(make_entry("t1", "d1", 1, DecisionType::SecurityAction))
        .expect("emit");
    ledger
        .emit(make_entry("t2", "d2", 1, DecisionType::PolicyUpdate))
        .expect("emit");
    // Epoch 2: SecurityAction
    ledger
        .emit(make_entry("t3", "d3", 2, DecisionType::SecurityAction))
        .expect("emit");

    let epoch1 = ledger.by_epoch(SecurityEpoch::from_raw(1));
    assert_eq!(epoch1.len(), 2);

    // Manual intersection: epoch 1 + SecurityAction
    let epoch1_security: Vec<_> = epoch1
        .iter()
        .filter(|e| e.decision_type == DecisionType::SecurityAction)
        .collect();
    assert_eq!(epoch1_security.len(), 1);
    assert_eq!(epoch1_security[0].trace_id, "t1");
}

// ===========================================================================
// 23. LedgerError equality
// ===========================================================================

#[test]
fn ledger_error_equality() {
    let e1 = LedgerError::MissingChosenAction;
    let e2 = LedgerError::MissingChosenAction;
    assert_eq!(e1, e2);

    let e3 = LedgerError::DuplicateEntryId {
        entry_id: "a".to_string(),
    };
    let e4 = LedgerError::DuplicateEntryId {
        entry_id: "b".to_string(),
    };
    assert_ne!(e3, e4);
}

// ===========================================================================
// 24. Entry fields are accessible after building
// ===========================================================================

#[test]
fn entry_schema_version_matches_current() {
    let entry = sample_entry();
    assert_eq!(entry.schema_version.major, 2);
    assert_eq!(entry.schema_version.minor, 1);
}

// ===========================================================================
// 25. Serde roundtrip for entry with all optional fields populated
// ===========================================================================

#[test]
fn serde_roundtrip_fully_populated_entry() {
    let mut metadata = BTreeMap::new();
    metadata.insert("region".to_string(), "us-east-1".to_string());
    metadata.insert("severity".to_string(), "high".to_string());

    let entry = EvidenceEntryBuilder::new(
        "trace-full",
        "decision-full",
        "policy-full",
        SecurityEpoch::from_raw(42),
        DecisionType::ContractEvaluation,
    )
    .timestamp_ns(12_345_678)
    .candidate(CandidateAction::new("allow", 10_000))
    .candidate(CandidateAction::filtered("deny", 800_000, "too risky"))
    .constraint(Constraint {
        constraint_id: "budget-limit".to_string(),
        description: "max budget per decision".to_string(),
        active: true,
    })
    .constraint(Constraint {
        constraint_id: "rate-limit".to_string(),
        description: "max decisions per second".to_string(),
        active: false,
    })
    .chosen(ChosenAction {
        action_name: "allow".to_string(),
        expected_loss_millionths: 10_000,
        rationale: "within budget and rate limit".to_string(),
    })
    .witness(Witness {
        witness_id: "obs-1".to_string(),
        witness_type: "bayesian_posterior".to_string(),
        value: "950000".to_string(),
    })
    .witness(Witness {
        witness_id: "obs-2".to_string(),
        witness_type: "sensor_reading".to_string(),
        value: "37".to_string(),
    })
    .meta("region", "us-east-1")
    .meta("severity", "high")
    .build()
    .expect("build fully populated entry");

    let json = serde_json::to_string(&entry).unwrap();
    let restored: EvidenceEntry = serde_json::from_str(&json).unwrap();
    assert_eq!(entry, restored);
    assert_eq!(restored.candidates.len(), 2);
    assert_eq!(restored.constraints.len(), 2);
    assert_eq!(restored.witnesses.len(), 2);
    assert_eq!(restored.metadata.len(), 2);
}

// ===========================================================================
// 26. Evidence-ledger stitching bundle integration
// ===========================================================================

#[test]
fn stitching_bundle_supports_controller_benchmark_support_and_release_queries() {
    let entry = sample_entry();
    let boundaries = sample_boundary_records();
    let artifacts = vec![
        ArtifactRecord::new(
            "benchmark-snapshot",
            "benchmark_manifest",
            "artifacts/benchmark-snapshot.json",
            "hash-benchmark",
        )
        .supporting_boundary(boundaries[0].correlation_key.clone()),
        ArtifactRecord::new(
            "release-gate",
            "release_gate_report",
            "artifacts/release-gate.json",
            "hash-release",
        )
        .supporting_boundary(boundaries[2].correlation_key.clone()),
        ArtifactRecord::new(
            "support-export",
            "support_bundle",
            "artifacts/support-export.json",
            "hash-support",
        ),
    ];
    let annotations = DecisionSemanticsAnnotations {
        confidence_tier: Some("high".to_string()),
        fallback_reason: Some("safe-mode-ready".to_string()),
        regret_summary: Some("expected_regret<=1000".to_string()),
        scope_limits: vec![
            "controller=safety-router".to_string(),
            "release=report-only".to_string(),
        ],
        assumptions: BTreeMap::from([
            ("benchmark_profile".to_string(), "p95".to_string()),
            ("support_visibility".to_string(), "operator".to_string()),
        ]),
        linked_boundary_correlation_keys: boundaries
            .iter()
            .map(|boundary| boundary.correlation_key.clone())
            .collect(),
    };

    let bundle =
        EvidenceLedgerStitchingBundle::stitch(&entry, &boundaries, &artifacts, annotations)
            .expect("stitching bundle");

    assert_eq!(bundle.decision_semantics_log.len(), 1);
    assert_eq!(bundle.artifact_lineage_index.len(), 3);
    assert_eq!(bundle.evidence_ledger_graph.nodes.len(), 7);
    assert_eq!(
        bundle
            .evidence_ledger_graph
            .edges
            .iter()
            .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::BoundaryInformsDecision)
            .count(),
        3
    );
    assert_eq!(
        bundle
            .evidence_ledger_graph
            .edges
            .iter()
            .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::DecisionProducesArtifact)
            .count(),
        3
    );
    assert_eq!(
        bundle
            .evidence_ledger_graph
            .edges
            .iter()
            .filter(|edge| edge.edge_kind == EvidenceGraphEdgeKind::BoundarySupportsArtifact)
            .count(),
        5
    );

    let semantics = &bundle.decision_semantics_log[0];
    assert_eq!(semantics.boundary_correlation_keys.len(), 3);
    assert_eq!(semantics.confidence_tier.as_deref(), Some("high"));
    assert_eq!(
        semantics.fallback_reason.as_deref(),
        Some("safe-mode-ready")
    );
    assert_eq!(semantics.assumptions["benchmark_profile"], "p95");

    let benchmark_lineage = bundle
        .artifact_lineage_index
        .iter()
        .find(|artifact| artifact.artifact_id == "benchmark-snapshot")
        .expect("benchmark lineage");
    assert_eq!(benchmark_lineage.boundary_correlation_keys.len(), 1);
    assert_eq!(
        benchmark_lineage.boundary_correlation_keys[0],
        boundaries[0].correlation_key
    );

    let support_lineage = bundle
        .artifact_lineage_index
        .iter()
        .find(|artifact| artifact.artifact_id == "support-export")
        .expect("support lineage");
    assert_eq!(support_lineage.boundary_correlation_keys.len(), 3);

    let query = bundle
        .evidence_query_surface_snapshot
        .by_decision("decision-001")
        .expect("query record");
    assert_eq!(query.boundary_correlation_keys.len(), 3);
    assert_eq!(
        query.artifact_ids,
        vec!["benchmark-snapshot", "release-gate", "support-export"]
    );
    assert_eq!(query.confidence_tier.as_deref(), Some("high"));
    assert_eq!(query.fallback_reason.as_deref(), Some("safe-mode-ready"));
}

#[test]
fn stitching_bundle_rejects_artifact_boundary_gap() {
    let entry = sample_entry();
    let boundaries = sample_boundary_records();
    let artifacts = vec![
        ArtifactRecord::new(
            "support-export",
            "support_bundle",
            "artifacts/support-export.json",
            "hash-support",
        )
        .supporting_boundary("bcorr_missing"),
    ];

    let err = EvidenceLedgerStitchingBundle::stitch(
        &entry,
        &boundaries,
        &artifacts,
        DecisionSemanticsAnnotations::default(),
    )
    .unwrap_err();

    assert_eq!(
        err,
        LedgerError::SchemaValidationFailed {
            reason: "support-export references missing boundary correlation key: bcorr_missing"
                .to_string(),
        }
    );
}

#[test]
fn emitted_stitching_bundle_publishes_operator_replay_artifacts() {
    let artifact_dir = temp_dir("bundle");
    let mut context = StitchingArtifactContext::new(&artifact_dir);
    context.run_id = "run-rgc-811b-integration".to_string();
    context.trace_id = "trace-rgc-811b-integration".to_string();
    context.decision_id = "decision-rgc-811b-integration".to_string();
    context.policy_id = "policy-rgc-811b-integration".to_string();
    context.generated_at_utc = "2026-03-07T00:00:00Z".to_string();
    context.source_commit = "deadbeef".to_string();
    context.toolchain = "nightly".to_string();
    context.command_invocation = format!(
        "cargo run -p frankenengine-engine --bin franken_evidence_ledger_stitching -- --artifact-dir {}",
        artifact_dir.display()
    );

    let report = emit_default_stitching_bundle(&context).expect("bundle should write");
    let summary = render_stitching_summary(&report.bundle);

    for artifact in [
        "artifact_lineage_index.json",
        "commands.txt",
        "decision_semantics_log.jsonl",
        "env.json",
        "evidence_ledger_graph.json",
        "evidence_ledger_stitching_bundle.json",
        "evidence_query_surface_snapshot.json",
        "events.jsonl",
        "manifest.json",
        "repro.lock",
        "run_manifest.json",
        "summary.md",
        "trace_ids.json",
    ] {
        assert!(
            artifact_dir.join(artifact).exists(),
            "expected artifact `{artifact}` to exist",
        );
    }

    let query_surface: serde_json::Value = serde_json::from_slice(
        &std::fs::read(artifact_dir.join("evidence_query_surface_snapshot.json"))
            .expect("read query surface"),
    )
    .expect("parse query surface");
    assert_eq!(
        query_surface["decisions"][0]["artifact_ids"]
            .as_array()
            .expect("artifact ids array")
            .len(),
        3
    );
    assert_eq!(
        query_surface["decisions"][0]["chosen_action"].as_str(),
        Some("sandbox")
    );
    assert_eq!(
        query_surface["decisions"][0]["boundary_correlation_keys"]
            .as_array()
            .expect("boundary keys array")
            .len(),
        3
    );

    let run_manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(artifact_dir.join("run_manifest.json")).expect("read run manifest"),
    )
    .expect("parse run manifest");
    assert_eq!(
        run_manifest["schema_version"].as_str(),
        Some("franken-engine.rgc-evidence-ledger-stitching-run-manifest.v1")
    );
    assert_eq!(run_manifest["artifact_count"].as_u64(), Some(3));
    assert_eq!(run_manifest["boundary_count"].as_u64(), Some(3));

    assert!(summary.contains("benchmark-snapshot"));
    assert!(summary.contains("release-gate"));
    assert!(summary.contains("support-export"));

    let _ = std::fs::remove_dir_all(&artifact_dir);
}

#[test]
fn evidence_ledger_cli_writes_real_artifacts_and_structured_logs() {
    let test_name = "evidence_ledger_cli_writes_real_artifacts_and_structured_logs";
    let artifact_dir = temp_dir("cli-real-service");
    let trace_id = "trace-real-e2e-evidence-ledger";
    let decision_id = "decision-real-e2e-evidence-ledger";
    let policy_id = "policy-real-e2e-evidence-ledger";
    let run_id = "run-real-e2e-evidence-ledger";

    log_e2e_phase(
        test_name,
        "setup",
        "artifact_store_provisioned",
        serde_json::json!({
            "artifact_dir": artifact_dir.display().to_string(),
            "real_service": "franken_evidence_ledger_stitching",
            "mocked": false,
        }),
    );

    let output = Command::new(env!("CARGO_BIN_EXE_franken_evidence_ledger_stitching"))
        .args([
            "--artifact-dir",
            artifact_dir.to_str().expect("artifact dir must be utf-8"),
            "--trace-id",
            trace_id,
            "--decision-id",
            decision_id,
            "--policy-id",
            policy_id,
            "--run-id",
            run_id,
            "--generated-at-utc",
            "2026-04-21T00:00:00Z",
            "--source-commit",
            "integration-test-commit",
            "--toolchain",
            "integration-test-toolchain",
            "--summary",
        ])
        .output()
        .expect("execute real evidence-ledger stitching binary");

    log_e2e_phase(
        test_name,
        "act",
        "binary_exited",
        serde_json::json!({
            "status": output.status.code(),
            "stdout_bytes": output.stdout.len(),
            "stderr_bytes": output.stderr.len(),
        }),
    );

    assert!(
        output.status.success(),
        "real evidence-ledger stitching binary failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let persisted_files = std::fs::read_dir(&artifact_dir)
        .expect("read persisted artifact dir")
        .map(|entry| {
            entry
                .expect("read persisted artifact entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    log_e2e_phase(
        test_name,
        "assert",
        "artifact_store_snapshot",
        serde_json::json!({
            "file_count": persisted_files.len(),
            "files": persisted_files,
        }),
    );

    for artifact in [
        "commands.txt",
        "events.jsonl",
        "evidence_ledger_stitching_bundle.json",
        "evidence_query_surface_snapshot.json",
        "manifest.json",
        "run_manifest.json",
        "trace_ids.json",
    ] {
        assert!(
            artifact_dir.join(artifact).exists(),
            "real artifact store missing {artifact}"
        );
    }

    let run_manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(artifact_dir.join("run_manifest.json")).expect("read run manifest"),
    )
    .expect("parse run manifest from real artifact store");
    assert_eq!(run_manifest["trace_id"].as_str(), Some(trace_id));
    assert_eq!(run_manifest["decision_id"].as_str(), Some(decision_id));
    assert_eq!(run_manifest["policy_id"].as_str(), Some(policy_id));
    assert_eq!(run_manifest["artifact_count"].as_u64(), Some(3));
    assert_eq!(run_manifest["boundary_count"].as_u64(), Some(3));

    let events_raw =
        std::fs::read_to_string(artifact_dir.join("events.jsonl")).expect("read events jsonl");
    let events = events_raw
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("parse event line"))
        .collect::<Vec<_>>();
    assert!(
        events.iter().all(|event| {
            event["trace_id"].as_str() == Some(trace_id)
                && event["decision_id"].as_str() == Some(decision_id)
                && event["policy_id"].as_str() == Some(policy_id)
                && event["component"].as_str() == Some("evidence_ledger_stitching")
                && event["outcome"].as_str() == Some("pass")
                && event.get("error_code").is_some()
        }),
        "all persisted events must carry stable structured log fields"
    );
    assert!(
        events
            .iter()
            .any(|event| event["event"].as_str() == Some("boundary_linked"))
    );
    assert!(
        events
            .iter()
            .any(|event| event["event"].as_str() == Some("artifact_lineage_recorded"))
    );
    assert!(
        events
            .iter()
            .any(|event| event["event"].as_str() == Some("stitching_bundle_built"))
    );

    let trace_ids: serde_json::Value = serde_json::from_slice(
        &std::fs::read(artifact_dir.join("trace_ids.json")).expect("read trace ids"),
    )
    .expect("parse trace ids artifact");
    assert_eq!(trace_ids["trace_ids"][0].as_str(), Some(trace_id));

    let summary = String::from_utf8(output.stdout).expect("summary stdout is utf-8");
    assert!(summary.contains("benchmark-snapshot"));
    assert!(summary.contains("release-gate"));
    assert!(summary.contains("support-export"));

    log_e2e_phase(
        test_name,
        "assert",
        "assertions_completed",
        serde_json::json!({
            "event_count": events.len(),
            "run_manifest_artifact_count": run_manifest["artifact_count"],
            "run_manifest_boundary_count": run_manifest["boundary_count"],
        }),
    );
}

// ---------------------------------------------------------------------------
// Golden artifact tests for evidence ledger output
// ---------------------------------------------------------------------------

use regex::Regex;
use std::sync::LazyLock;

// Hoisted scrub patterns (bd-ub6x8.13).
static SCRUB_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}").unwrap()
});
static SCRUB_TIMESTAMP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d{10,}").unwrap());
static SCRUB_EVIDENCE_HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""evidence_hash": "[0-9a-f]{64}""#).unwrap());
static SCRUB_ENTRY_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""entry_id": "[^"]+""#).unwrap());
static SCRUB_EVIDENCE_KEY_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""key_id": "[^"]+""#).unwrap());
static SCRUB_EVIDENCE_VERIFICATION_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""verification_key": \{\s*"inner": \[[^\]]*\]\s*\}"#).unwrap());
static SCRUB_EVIDENCE_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""signature": \{\s*"lower": \[[^\]]*\],\s*"upper": \[[^\]]*\]\s*\}"#).unwrap()
});

/// Assert evidence entry matches its insta snapshot with scrubbed dynamic values.
fn assert_evidence_snapshot(test_name: &str, entry: &EvidenceEntry) {
    let actual =
        serde_json::to_string_pretty(entry).expect("EvidenceEntry should serialize to JSON");
    let scrubbed_actual = scrub_evidence_dynamic_fields(&actual);
    insta::assert_snapshot!(test_name, scrubbed_actual);
}

/// Scrub dynamic values from evidence entry JSON for stable golden comparison.
fn scrub_evidence_dynamic_fields(json: &str) -> String {
    let mut scrubbed = json.to_string();
    scrubbed = SCRUB_UUID.replace_all(&scrubbed, "[UUID]").into_owned();
    scrubbed = SCRUB_EVIDENCE_HASH
        .replace_all(&scrubbed, r#""evidence_hash": "[HASH]""#)
        .into_owned();
    scrubbed = SCRUB_ENTRY_ID
        .replace_all(&scrubbed, r#""entry_id": "[ENTRY_ID]""#)
        .into_owned();
    scrubbed = SCRUB_EVIDENCE_KEY_ID
        .replace_all(&scrubbed, r#""key_id": "[KEY_ID]""#)
        .into_owned();
    scrubbed = SCRUB_EVIDENCE_VERIFICATION_KEY
        .replace_all(&scrubbed, r#""verification_key": "[VERIFICATION_KEY]""#)
        .into_owned();
    scrubbed = SCRUB_EVIDENCE_SIGNATURE
        .replace_all(&scrubbed, r#""signature": "[SIGNATURE]""#)
        .into_owned();
    scrubbed = SCRUB_TIMESTAMP
        .replace_all(&scrubbed, "[TIMESTAMP]")
        .into_owned();
    scrubbed
}

#[test]
fn golden_evidence_entry_security_action_sandbox() {
    let entry = EvidenceEntryBuilder::new(
        "trace-security-001",
        "decision-sandbox-001",
        "policy-v1.0",
        SecurityEpoch::from_raw(42),
        DecisionType::SecurityAction,
    )
    .candidate(CandidateAction::new("allow", 50_000))
    .candidate(CandidateAction::new("challenge", 80_000))
    .candidate(CandidateAction::new("sandbox", 100_000))
    .constraint(Constraint {
        constraint_id: "resource_budget".to_string(),
        description: "cpu_time_ms < 1000".to_string(),
        active: true,
    })
    .constraint(Constraint {
        constraint_id: "capability_required".to_string(),
        description: "network.access".to_string(),
        active: true,
    })
    .chosen(ChosenAction {
        action_name: "sandbox".to_string(),
        expected_loss_millionths: 100_000,
        rationale: "resource limits exceeded, require isolation".to_string(),
    })
    .witness(Witness {
        witness_id: "resource_monitor".to_string(),
        witness_type: "resource_monitor".to_string(),
        value: "cpu_usage_90_percent".to_string(),
    })
    .witness(Witness {
        witness_id: "capability_check".to_string(),
        witness_type: "capability_check".to_string(),
        value: "network_access_requested".to_string(),
    })
    .meta("extension_id", "ext-malicious-crypto")
    .meta("enforcement_mode", "strict")
    .build()
    .expect("Evidence entry should build successfully");

    assert_evidence_snapshot("security_action_sandbox", &entry);
}

#[test]
fn golden_evidence_entry_capability_decision_deny() {
    let entry = EvidenceEntryBuilder::new(
        "trace-capability-002",
        "decision-deny-002",
        "policy-v2.1",
        SecurityEpoch::from_raw(100),
        DecisionType::CapabilityDecision,
    )
    .candidate(CandidateAction::new("grant", 200_000))
    .candidate(CandidateAction::new("deny", 10_000))
    .constraint(Constraint {
        constraint_id: "permission_level".to_string(),
        description: "user_permission < required_level".to_string(),
        active: true,
    })
    .chosen(ChosenAction {
        action_name: "deny".to_string(),
        expected_loss_millionths: 10_000,
        rationale: "insufficient permissions for requested capability".to_string(),
    })
    .witness(Witness {
        witness_id: "permission_checker".to_string(),
        witness_type: "permission_checker".to_string(),
        value: "user_level_2_required_level_5".to_string(),
    })
    .meta("requested_capability", "filesystem.write")
    .meta("user_context", "untrusted_extension")
    .build()
    .expect("Evidence entry should build successfully");

    assert_evidence_snapshot("capability_decision_deny", &entry);
}

#[test]
fn golden_evidence_entry_policy_update() {
    let entry = EvidenceEntryBuilder::new(
        "trace-policy-003",
        "decision-update-003",
        "policy-v3.0",
        SecurityEpoch::from_raw(250),
        DecisionType::PolicyUpdate,
    )
    .candidate(CandidateAction::new("keep_current", 500_000))
    .candidate(CandidateAction::new("update_policy", 150_000))
    .candidate(CandidateAction::new("rollback_policy", 300_000))
    .constraint(Constraint {
        constraint_id: "update_window".to_string(),
        description: "within_maintenance_hours".to_string(),
        active: true,
    })
    .constraint(Constraint {
        constraint_id: "policy_validation".to_string(),
        description: "schema_v3_compatible".to_string(),
        active: true,
    })
    .chosen(ChosenAction {
        action_name: "update_policy".to_string(),
        expected_loss_millionths: 150_000,
        rationale: "security vulnerabilities fixed in new policy version".to_string(),
    })
    .witness(Witness {
        witness_id: "policy_validator".to_string(),
        witness_type: "policy_validator".to_string(),
        value: "schema_validation_passed".to_string(),
    })
    .witness(Witness {
        witness_id: "security_scanner".to_string(),
        witness_type: "security_scanner".to_string(),
        value: "5_vulnerabilities_fixed".to_string(),
    })
    .witness(Witness {
        witness_id: "rollback_plan".to_string(),
        witness_type: "rollback_plan".to_string(),
        value: "automatic_rollback_available".to_string(),
    })
    .meta("policy_source", "security_team")
    .meta("update_urgency", "high")
    .meta("affected_extensions", "network,filesystem,crypto")
    .build()
    .expect("Evidence entry should build successfully");

    assert_evidence_snapshot("policy_update", &entry);
}

#[test]
fn golden_evidence_entry_extension_lifecycle_terminate() {
    let entry = EvidenceEntryBuilder::new(
        "trace-lifecycle-004",
        "decision-terminate-004",
        "policy-v1.5",
        SecurityEpoch::from_raw(75),
        DecisionType::ExtensionLifecycle,
    )
    .candidate(CandidateAction::new("suspend", 400_000))
    .candidate(CandidateAction::new("restart", 600_000))
    .candidate(CandidateAction::new("terminate", 800_000))
    .constraint(Constraint {
        constraint_id: "violation_count".to_string(),
        description: "security_violations >= 3".to_string(),
        active: true,
    })
    .constraint(Constraint {
        constraint_id: "recovery_attempts".to_string(),
        description: "restart_attempts >= 2".to_string(),
        active: true,
    })
    .chosen(ChosenAction {
        action_name: "terminate".to_string(),
        expected_loss_millionths: 800_000,
        rationale: "repeated security violations with failed recovery attempts".to_string(),
    })
    .witness(Witness {
        witness_id: "violation_tracker".to_string(),
        witness_type: "violation_tracker".to_string(),
        value: "policy_violations_3_restart_failures_2".to_string(),
    })
    .witness(Witness {
        witness_id: "extension_monitor".to_string(),
        witness_type: "extension_monitor".to_string(),
        value: "unresponsive_for_30s".to_string(),
    })
    .meta("extension_id", "ext-untrusted-network")
    .meta(
        "violation_types",
        "unauthorized_network_access,capability_escalation",
    )
    .meta("termination_reason", "security_risk")
    .build()
    .expect("Evidence entry should build successfully");

    assert_evidence_snapshot("extension_lifecycle_terminate", &entry);
}

#[test]
fn golden_evidence_entry_minimal_contract_evaluation() {
    // Test evidence entry with minimal fields for edge case coverage
    let entry = EvidenceEntryBuilder::new(
        "trace-minimal-005",
        "decision-minimal-005",
        "policy-minimal",
        SecurityEpoch::GENESIS,
        DecisionType::ContractEvaluation,
    )
    .candidate(CandidateAction::new("default", 0))
    .chosen(ChosenAction {
        action_name: "default".to_string(),
        expected_loss_millionths: 0,
        rationale: "no action required".to_string(),
    })
    .build()
    .expect("Minimal evidence entry should build successfully");

    assert_evidence_snapshot("minimal_contract_evaluation", &entry);
}
