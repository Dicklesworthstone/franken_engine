//! Integration tests for Pillar 5b (`bd-rc-2026-12-14-bridge-kbhh6.15` & `.16`):
//! - Verifies tracked `docs/adr/native_code_capsule_decision_v1.json` &
//!   `native_code_capsule_owner_trust_root_v1.json` remain strictly fail-closed
//!   (`proposed` / `unconfigured`) under `authorize_tier_b_s1_native_execution`.
//! - Verifies ephemeral Ed25519 signing passes ONLY when `--safe-mode=false`,
//!   `status == "accepted"`, `implementation_authorized == true`, `trust_root == "configured"`,
//!   and the RFC-8032 strict signature verifies against `trusted_owner_keys`; fails
//!   closed on `--safe-mode=true`, untrusted key, or 1-bit tampered preimage.
//! - Verifies real persisted Tier-A `.rco` compiled-module snapshots: compile JS ->
//!   write `.rco` -> reject 1-byte tamper -> reload without re-parsing JS -> execute
//!   directly on `InterpreterCore` matching fresh execution bit-for-bit.

#![forbid(unsafe_code)]

use std::fs;

use ed25519_dalek::{Signer, SigningKey};
use frankenengine_engine::HybridRouter;
use frankenengine_engine::aot_entrygraph_compiler::{
    CompileConfig, RcoSnapshotError, compile_source_to_rco_snapshot, execute_rco_snapshot,
    load_and_verify_rco_snapshot, write_rco_snapshot,
};
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::InterpreterConfig;
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::tier_b_s1_lowering::{
    Adr0010OwnerApprovalBundle, S1RefusalReason, TierBS1Config,
    authorize_tier_b_s1_native_execution,
};
use frankenengine_engine::workspace_locator::resolve_workspace_root;

#[test]
fn tracked_adr_0010_documents_fail_closed_by_default() {
    let ws = resolve_workspace_root(None).expect("locate workspace root");
    let decision_json = fs::read_to_string(
        ws.root
            .join("docs/adr/native_code_capsule_decision_v1.json"),
    )
    .expect("read ADR-0010 decision JSON");
    let trust_root_json = fs::read_to_string(
        ws.root
            .join("docs/adr/native_code_capsule_owner_trust_root_v1.json"),
    )
    .expect("read ADR-0010 trust root JSON");

    let bundle = Adr0010OwnerApprovalBundle {
        decision_json,
        trust_root_json,
        canonical_preimage: b"proposed-preimage".to_vec(),
        ed25519_signature: vec![0u8; 64],
        signer_public_key: vec![0u8; 32],
    };

    let err = authorize_tier_b_s1_native_execution(&TierBS1Config::default(), &bundle, &[])
        .expect_err("tracked proposed ADR-0010 must fail closed");
    assert!(matches!(err, S1RefusalReason::Adr0010Unapproved { .. }));
}

#[test]
fn adr_0010_ed25519_gate_enforces_safe_mode_trust_root_and_strict_signature() {
    let seed = [0x42u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let pk_bytes = signing_key.verifying_key().to_bytes();
    let preimage =
        br#"{"decision_id":"ADR-0010","status":"accepted","implementation_authorized":true}"#
            .to_vec();
    let sig_bytes = signing_key.sign(&preimage).to_bytes().to_vec();

    let accepted_decision = serde_json::json!({
        "decision_id": "ADR-0010",
        "contract_marker": "NCC-ADR-0010-V1",
        "status": "accepted",
        "implementation_authorized": true
    })
    .to_string();
    let configured_trust_root = serde_json::json!({
        "status": "configured",
        "trusted_keys": []
    })
    .to_string();

    let valid_bundle = Adr0010OwnerApprovalBundle {
        decision_json: accepted_decision,
        trust_root_json: configured_trust_root,
        canonical_preimage: preimage.clone(),
        ed25519_signature: sig_bytes,
        signer_public_key: pk_bytes.to_vec(),
    };

    // 1. Valid Ed25519 signature + trusted anchor + safe_mode=false -> Authorized.
    let receipt =
        authorize_tier_b_s1_native_execution(&TierBS1Config::default(), &valid_bundle, &[pk_bytes])
            .expect("valid signed ADR-0010 must authorize");
    assert_eq!(receipt.decision_id, "ADR-0010");
    assert_eq!(receipt.preimage_sha256, ContentHash::compute(&preimage));

    // 2. Deterministic `--safe-mode` kill switch overrides even a valid owner signature.
    let safe_cfg = TierBS1Config {
        safe_mode: true,
        ..TierBS1Config::default()
    };
    let safe_err = authorize_tier_b_s1_native_execution(&safe_cfg, &valid_bundle, &[pk_bytes])
        .expect_err("safe_mode must refuse Tier-B S1");
    assert_eq!(safe_err, S1RefusalReason::SafeModeDisabled);

    // 3. Untrusted signer key fails closed.
    let other_pk = SigningKey::from_bytes(&[0x99u8; 32])
        .verifying_key()
        .to_bytes();
    let untrusted_err =
        authorize_tier_b_s1_native_execution(&TierBS1Config::default(), &valid_bundle, &[other_pk])
            .expect_err("untrusted key must fail closed");
    assert!(matches!(
        untrusted_err,
        S1RefusalReason::Adr0010Unapproved { .. }
    ));

    // 4. 1-byte tampered preimage fails strict RFC-8032 verification.
    let mut tampered = valid_bundle.clone();
    tampered.canonical_preimage[0] ^= 0x01;
    let tamper_err =
        authorize_tier_b_s1_native_execution(&TierBS1Config::default(), &tampered, &[pk_bytes])
            .expect_err("tampered preimage must fail Ed25519 verification");
    assert!(matches!(
        tamper_err,
        S1RefusalReason::Adr0010Unapproved { .. }
    ));
}

#[test]
fn tier_a_rco_snapshot_persists_real_ir3_rejects_tamper_and_executes_identically() {
    let source = r#"
        let acc = 0;
        for (let i = 1; i <= 100; i++) {
            acc += i * 2;
        }
        acc;
    "#;
    let cfg = CompileConfig::default();
    let snapshot = compile_source_to_rco_snapshot(
        "bench/rco_sum.js",
        source,
        ParseGoal::Script,
        &cfg,
        SecurityEpoch::from_raw(5),
    )
    .expect("compile real JS to Tier-A .rco snapshot");
    assert!(snapshot.ir3_payload_bytes > 0);
    assert!(!snapshot.ir3.instructions.is_empty());

    let tmp = tempfile::tempdir_in("/tmp").expect("tempdir in /tmp");
    let rco_path = tmp.path().join("rco_sum.rco");
    let written = write_rco_snapshot(&snapshot, &rco_path).expect("write .rco");
    assert!(written > snapshot.ir3_payload_bytes);

    // Reload from disk and verify cryptographic integrity + source/version match.
    let source_hash = ContentHash::compute(source.as_bytes());
    let reloaded = load_and_verify_rco_snapshot(&rco_path, &source_hash, &cfg.engine_version)
        .expect("reload verified .rco");
    assert_eq!(reloaded.ir3_payload_sha256, snapshot.ir3_payload_sha256);

    // Execute directly from reloaded IR3 without re-parsing JS and compare with fresh eval.
    let mut interp_cfg = InterpreterConfig::quickjs_defaults();
    interp_cfg
        .granted_capabilities
        .insert(RuntimeCapability::VmDispatch);
    interp_cfg
        .granted_capabilities
        .insert(RuntimeCapability::HeapAllocate);
    let rco_result =
        execute_rco_snapshot(&reloaded, interp_cfg).expect("execute reloaded .rco directly");
    let mut fresh_router = HybridRouter::default();
    let fresh = fresh_router.eval(source).expect("fresh eval");
    assert_eq!(rco_result.value.to_string(), fresh.value);
    assert_eq!(fresh.value, "10100");

    // Wrong source hash fails closed.
    let wrong_hash_err = load_and_verify_rco_snapshot(
        &rco_path,
        &ContentHash::compute(b"different source"),
        &cfg.engine_version,
    )
    .expect_err("source mismatch must fail closed");
    assert!(matches!(
        wrong_hash_err,
        RcoSnapshotError::SourceHashMismatch { .. }
    ));

    // Mutated IR3 payload byte on disk fails closed.
    let mut raw = fs::read(&rco_path).expect("read raw .rco");
    let tamper_idx = raw.len() - 4;
    raw[tamper_idx] ^= 0xFF;
    let bad_path = tmp.path().join("tampered.rco");
    fs::write(&bad_path, &raw).expect("write tampered .rco");
    assert!(
        load_and_verify_rco_snapshot(&bad_path, &source_hash, &cfg.engine_version).is_err(),
        "tampered .rco file must fail closed"
    );
}
