#![forbid(unsafe_code)]
#![cfg(feature = "governance-surfaces")]

//! Integration tests for the live FE-CLAIM-017 translation-validation producer
//! (`bd-performance-conformance-bridge-tu32j.1.10`).
//!
//! Proves that real JS -> IR0 -> IR1 -> IR2 -> IR3 compiler lowering plus all
//! six G.6 differential abstract-interpreter validators (positive equivalence
//! AND negative semantics-breaking mutation rejection controls) produce valid,
//! deterministic, non-fixture E6 & G.9 artifacts accepted by the claim gate,
//! and fail closed when inputs break or artifacts are tampered.

use std::fs;

use frankenengine_engine::proof_schema::{
    ProofCheckerResult, ProofProducerArtifact, validate_proof_producer_artifact,
};
use frankenengine_engine::proof_spine_claim_gate::{
    ClaimSpineAction, ClaimSpineFailure, decide_claim_state,
};
use frankenengine_engine::translation_validation_proof_carrier::{
    FE_CLAIM_017_CLAIM_ID, TranslationValidationError, TranslationValidationWitnessVerdict,
    live_producer::{
        LIVE_TRANSLATION_VALIDATOR_ID, LiveFeClaim017Config, run_live_fe_claim_017_validation,
        write_live_fe_claim_017_artifacts,
    },
};

#[test]
fn live_fe_claim_017_lowers_all_default_js_modules_and_verifies_all_six_g6_validators() {
    let config = LiveFeClaim017Config::default_corpus();
    let report = run_live_fe_claim_017_validation(&config).expect("live producer run");

    assert!(
        report.proof.is_valid(),
        "live validation must succeed: {}",
        report.proof.summary()
    );
    assert_eq!(
        report.witness.verdict,
        TranslationValidationWitnessVerdict::Proven
    );
    assert!(report.witness.verify_content_hash());
    assert_eq!(
        report.e6_artifact.checker_result,
        ProofCheckerResult::Passed
    );
    assert_eq!(report.e6_artifact.claim_ids, vec![FE_CLAIM_017_CLAIM_ID]);
    assert_eq!(
        report.e6_artifact.theorem_or_validator_id,
        LIVE_TRANSLATION_VALIDATOR_ID
    );
    validate_proof_producer_artifact(&report.e6_artifact)
        .expect("strict E6 schema accepts live FE-CLAIM-017 artifact");

    // All 6 real JS modules lowered cleanly with non-empty IR3, witnesses, and isomorphism ledger.
    assert_eq!(report.compiler_lowerings.len(), 6);
    for lowering in &report.compiler_lowerings {
        assert!(lowering.ir3_instructions > 0, "{}", lowering.program_name);
        assert!(lowering.pass_witnesses > 0, "{}", lowering.program_name);
        assert!(
            lowering.isomorphism_entries > 0,
            "{}",
            lowering.program_name
        );
        assert!(
            lowering.deterministic_replay_ok,
            "{}",
            lowering.program_name
        );
    }

    // All 6 G.6 differential validators ran positive + negative soundness checks.
    assert_eq!(report.validator_summaries.len(), 6);
    let mut total_positive = 0u32;
    let mut total_neg_rejected = 0u32;
    for summary in &report.validator_summaries {
        assert!(
            summary.failures.is_empty(),
            "validator {} reported failures: {:?}",
            summary.class_name,
            summary.failures
        );
        assert!(summary.positive_total > 0, "{}", summary.class_name);
        assert_eq!(
            summary.positive_passed, summary.positive_total,
            "{}",
            summary.class_name
        );
        assert!(
            summary.negative_mutations_rejected > 0,
            "negative control for {} must catch mutations",
            summary.class_name
        );
        assert!(
            summary.negative_mutation_classes_verified >= 2,
            "{}",
            summary.class_name
        );
        total_positive += summary.positive_passed;
        total_neg_rejected += summary.negative_mutations_rejected;
    }
    assert!(
        total_positive >= 150,
        "expected >=150 positive G.6 checks, got {total_positive}"
    );
    assert!(
        total_neg_rejected >= 100,
        "expected >=100 rejected G.6 mutations, got {total_neg_rejected}"
    );
}

#[test]
fn live_fe_claim_017_artifact_promotes_through_proof_spine_claim_gate() {
    let config = LiveFeClaim017Config::default_corpus();
    let report = run_live_fe_claim_017_validation(&config).expect("live run");

    let verdict = decide_claim_state(
        FE_CLAIM_017_CLAIM_ID,
        false,
        std::slice::from_ref(&report.e6_artifact),
    );
    assert_eq!(verdict.action, ClaimSpineAction::PromoteObserved);
    assert!(verdict.findings.iter().all(|f| f.failure.is_none()));
}

#[test]
fn live_fe_claim_017_writes_non_fixture_g9_bundle_and_roundtrips_e6_artifact() {
    let temp = tempfile::tempdir().expect("tempdir");
    let e6_path = temp.path().join("e6/FE-CLAIM-017.e6.proof.json");
    let g9_dir = temp.path().join("g9_bundle");

    let config = LiveFeClaim017Config::default_corpus();
    let report =
        write_live_fe_claim_017_artifacts(&config, Some(&e6_path), Some(&g9_dir)).expect("write");

    // E6 artifact round-trips cleanly.
    let e6_written: ProofProducerArtifact =
        serde_json::from_str(&fs::read_to_string(&e6_path).expect("read e6")).expect("parse e6");
    assert_eq!(e6_written, report.e6_artifact);
    validate_proof_producer_artifact(&e6_written).expect("round-tripped E6 validates");

    // G.9 bundle FE-CLAIM-017.proof.json exists, is proven, has zero fixture/simulation strings.
    let g9_path = g9_dir.join("FE-CLAIM-017.proof.json");
    let g9_raw = fs::read_to_string(&g9_path).expect("read FE-CLAIM-017.proof.json");
    let lower = g9_raw.to_ascii_lowercase();
    for forbidden in [
        "simulate",
        "simulated",
        "placeholder",
        "mockcertificate",
        "hot_paths_simulation",
        "selftest-fixture",
    ] {
        assert!(
            !lower.contains(forbidden),
            "G.9 proof bundle must not contain forbidden marker `{forbidden}`"
        );
    }
    let g9_json: serde_json::Value = serde_json::from_str(&g9_raw).expect("valid json");
    assert_eq!(g9_json["claim_id"].as_str(), Some("FE-CLAIM-017"));
    assert_eq!(g9_json["verdict"].as_str(), Some("proven"));
    assert_eq!(
        g9_json["source_module"].as_str(),
        Some("frankenengine_engine::translation_validation_proof_carrier")
    );
    assert!(
        g9_json["content_hash"]
            .as_str()
            .is_some_and(|h| h.starts_with("sha256:") && h.len() == 71)
    );
}

#[test]
fn live_fe_claim_017_is_deterministic_across_identical_runs() {
    let config = LiveFeClaim017Config::default_corpus();
    let a = run_live_fe_claim_017_validation(&config).expect("run a");
    let b = run_live_fe_claim_017_validation(&config).expect("run b");

    assert_eq!(a.proof.proof_id, b.proof.proof_id);
    assert_eq!(a.witness.content_hash, b.witness.content_hash);
    assert_eq!(a.e6_artifact, b.e6_artifact);
}

#[test]
fn live_fe_claim_017_fails_closed_on_unparseable_compiler_source_and_refuses_g9_bundle() {
    let mut config = LiveFeClaim017Config::default_corpus();
    config
        .compiler_sources
        .push(("broken_syntax".to_string(), "function {{{{".to_string()));

    let temp = tempfile::tempdir().expect("tempdir");
    let e6_path = temp.path().join("broken.e6.json");
    let g9_dir = temp.path().join("broken_g9");

    let err = write_live_fe_claim_017_artifacts(&config, Some(&e6_path), Some(&g9_dir))
        .expect_err("broken lowering must refuse G.9 bundle emission");
    assert!(matches!(
        err,
        TranslationValidationError::ValidationNotProven(_)
    ));
    assert!(!g9_dir.join("FE-CLAIM-017.proof.json").exists());

    // E6 artifact WAS written as Failed/Counterexample so triage and gate demotion work.
    let e6_written: ProofProducerArtifact =
        serde_json::from_str(&fs::read_to_string(&e6_path).expect("read broken e6"))
            .expect("parse broken e6");
    assert!(matches!(
        e6_written.checker_result,
        ProofCheckerResult::Failed { .. }
    ));
    let verdict = decide_claim_state(
        FE_CLAIM_017_CLAIM_ID,
        true,
        std::slice::from_ref(&e6_written),
    );
    assert_eq!(verdict.action, ClaimSpineAction::Demote);
    assert!(verdict.findings.iter().any(|f| matches!(
        f.failure,
        Some(ClaimSpineFailure::CounterexampleFound { .. })
    )));
}

#[test]
fn live_fe_claim_017_fails_closed_on_empty_compiler_sources() {
    let mut config = LiveFeClaim017Config::default_corpus();
    config.compiler_sources.clear();

    let report = run_live_fe_claim_017_validation(&config).expect("report");
    assert!(!report.proof.is_valid());
    assert_eq!(
        report.witness.verdict,
        TranslationValidationWitnessVerdict::Counterexample
    );
    assert!(matches!(
        report.e6_artifact.checker_result,
        ProofCheckerResult::Failed { .. }
    ));
    assert!(validate_proof_producer_artifact(&report.e6_artifact).is_err());
}

#[test]
fn live_fe_claim_017_rejects_tampered_e6_artifact_at_claim_gate() {
    let config = LiveFeClaim017Config::default_corpus();
    let mut tampered = run_live_fe_claim_017_validation(&config)
        .expect("live run")
        .e6_artifact;
    tampered.theorem_or_validator_id.push_str("-tampered");

    assert!(validate_proof_producer_artifact(&tampered).is_err());
    let verdict = decide_claim_state(FE_CLAIM_017_CLAIM_ID, true, std::slice::from_ref(&tampered));
    assert_eq!(verdict.action, ClaimSpineAction::Demote);
}
