//! Conformance harness for attested_execution_cell trust-root interface contract.
//!
//! Tests the documented invariants for TrustRootBackend implementations:
//! - Identical inputs produce identical measurements and object IDs
//! - Changed code/config/policy/schema changes measurement
//! - Attest+verify accepts only matching nonce/fresh quote/signature
//! - Revoked signer and expired quote fail closed
//! - Lifecycle transitions follow documented state machine
//! - Safe-mode fallback semantics

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use frankenengine_engine::attested_execution_cell::{
    CellError, CellFunction, CellLifecycle, CellRegistry, CreateCellInput, PlatformKind,
    SoftwareTrustRoot, TrustLevel, TrustRootBackend, VerificationResult,
};
use frankenengine_engine::security_epoch::SecurityEpoch;

const HOUR_NS: u64 = 3_600_000_000_000;

// ---------------------------------------------------------------------------
// Generic TrustRootBackend contract tests
// ---------------------------------------------------------------------------

/// Generic contract test function that validates all TrustRootBackend implementations
/// follow the documented trust-root interface contract.
fn assert_trust_root_backend_contract<T: TrustRootBackend>(backend: T) {
    // Test 1: Identical inputs produce identical measurements and object IDs
    test_measurement_determinism(&backend);

    // Test 2: Changed code/config/policy/schema changes measurement
    test_measurement_sensitivity(&backend);

    // Test 3: Attest+verify flow with matching parameters succeeds
    test_attest_verify_success(&backend);

    // Test 4: Nonce mismatch fails closed
    test_nonce_mismatch_fails(&backend);

    // Test 5: Expired quote fails closed
    test_expired_quote_fails(&backend);

    // Test 6: Signature verification requirements
    test_signature_verification(&backend);
}

fn test_measurement_determinism<T: TrustRootBackend>(backend: &T) {
    let code = b"test-code-v1";
    let config = b"test-config-v1";
    let policy = b"test-policy-v1";
    let schema = b"test-schema-v1";
    let runtime = "1.0.0";

    // Measure same inputs multiple times
    let measurement1 = backend.measure(code, config, policy, schema, runtime);
    let measurement2 = backend.measure(code, config, policy, schema, runtime);
    let measurement3 = backend.measure(code, config, policy, schema, runtime);

    // Assert identical measurements
    assert_eq!(
        measurement1, measurement2,
        "Identical inputs should produce identical measurements"
    );
    assert_eq!(
        measurement2, measurement3,
        "Measurement should be deterministic across calls"
    );

    // Assert identical canonical bytes
    let canonical1 = measurement1.canonical_bytes();
    let canonical2 = measurement2.canonical_bytes();
    assert_eq!(
        canonical1, canonical2,
        "Canonical bytes should be identical for identical measurements"
    );

    // Assert identical composite hashes
    let hash1 = measurement1.composite_hash();
    let hash2 = measurement2.composite_hash();
    assert_eq!(
        hash1, hash2,
        "Composite hashes should be identical for identical measurements"
    );

    // Assert identical object IDs
    let zone = "test-zone";
    let id1 = measurement1
        .derive_id(zone)
        .expect("ID derivation should succeed");
    let id2 = measurement2
        .derive_id(zone)
        .expect("ID derivation should succeed");
    assert_eq!(
        id1, id2,
        "Object IDs should be identical for identical measurements"
    );
}

fn test_measurement_sensitivity<T: TrustRootBackend>(backend: &T) {
    let base_code = b"base-code-v1";
    let base_config = b"base-config-v1";
    let base_policy = b"base-policy-v1";
    let base_schema = b"base-schema-v1";
    let base_runtime = "1.0.0";

    let base_measurement = backend.measure(
        base_code,
        base_config,
        base_policy,
        base_schema,
        base_runtime,
    );

    // Test code change
    let changed_code = b"changed-code-v1";
    let code_measurement = backend.measure(
        changed_code,
        base_config,
        base_policy,
        base_schema,
        base_runtime,
    );
    assert_ne!(
        base_measurement, code_measurement,
        "Changed code should produce different measurement"
    );
    assert_ne!(
        base_measurement.code_hash, code_measurement.code_hash,
        "Code hash should change with code"
    );

    // Test config change
    let changed_config = b"changed-config-v1";
    let config_measurement = backend.measure(
        base_code,
        changed_config,
        base_policy,
        base_schema,
        base_runtime,
    );
    assert_ne!(
        base_measurement, config_measurement,
        "Changed config should produce different measurement"
    );
    assert_ne!(
        base_measurement.config_hash, config_measurement.config_hash,
        "Config hash should change with config"
    );

    // Test policy change
    let changed_policy = b"changed-policy-v1";
    let policy_measurement = backend.measure(
        base_code,
        base_config,
        changed_policy,
        base_schema,
        base_runtime,
    );
    assert_ne!(
        base_measurement, policy_measurement,
        "Changed policy should produce different measurement"
    );
    assert_ne!(
        base_measurement.policy_hash, policy_measurement.policy_hash,
        "Policy hash should change with policy"
    );

    // Test schema change
    let changed_schema = b"changed-schema-v1";
    let schema_measurement = backend.measure(
        base_code,
        base_config,
        base_policy,
        changed_schema,
        base_runtime,
    );
    assert_ne!(
        base_measurement, schema_measurement,
        "Changed schema should produce different measurement"
    );
    assert_ne!(
        base_measurement.evidence_schema_hash, schema_measurement.evidence_schema_hash,
        "Schema hash should change with schema"
    );

    // Test runtime version change
    let changed_runtime = "2.0.0";
    let runtime_measurement = backend.measure(
        base_code,
        base_config,
        base_policy,
        base_schema,
        changed_runtime,
    );
    assert_ne!(
        base_measurement, runtime_measurement,
        "Changed runtime should produce different measurement"
    );
    assert_ne!(
        base_measurement.runtime_version, runtime_measurement.runtime_version,
        "Runtime version should change"
    );

    // Assert all measurements have different composite hashes
    let measurements = [
        &base_measurement,
        &code_measurement,
        &config_measurement,
        &policy_measurement,
        &schema_measurement,
        &runtime_measurement,
    ];

    for (i, measurement1) in measurements.iter().enumerate() {
        for (j, measurement2) in measurements.iter().enumerate() {
            if i != j {
                assert_ne!(
                    measurement1.composite_hash(),
                    measurement2.composite_hash(),
                    "Different inputs should produce different composite hashes (measurement {} vs {})",
                    i,
                    j
                );
            }
        }
    }
}

fn test_attest_verify_success<T: TrustRootBackend>(backend: &T) {
    let measurement = backend.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let nonce = [1u8; 32];
    let validity_window_ns = HOUR_NS;
    let issued_at_ns = 1_000_000_000_000; // Fixed timestamp

    // Create attestation quote
    let quote = backend.attest(&measurement, nonce, validity_window_ns, issued_at_ns);

    // Verify attestation should succeed with matching parameters
    let verification_time = issued_at_ns + HOUR_NS / 2;
    let result = backend.verify(&quote, &measurement, &nonce, verification_time);

    assert_eq!(
        result,
        VerificationResult::Valid,
        "Verification should succeed with matching parameters"
    );

    // Test that quote contains expected fields
    assert_eq!(
        quote.measurement, measurement,
        "Quote should contain the measurement"
    );
    assert_eq!(quote.nonce, nonce, "Quote should contain the nonce");
    assert_eq!(
        quote.issued_at_ns, issued_at_ns,
        "Quote should have correct issued timestamp"
    );
    assert_eq!(
        quote.validity_window_ns, validity_window_ns,
        "Quote should have correct validity window"
    );
    assert_eq!(
        quote.trust_level,
        backend.trust_level(),
        "Quote should have backend's trust level"
    );
    assert_eq!(
        quote.platform,
        backend.platform(),
        "Quote should have backend's platform"
    );
    assert!(
        !quote.signature_bytes.is_empty(),
        "Quote should have non-empty signature"
    );
    assert!(
        !quote.signer_key_id.is_empty(),
        "Quote should have non-empty signer key ID"
    );

    // Test freshness methods
    assert!(
        quote.is_fresh_at(issued_at_ns),
        "Quote should be fresh at issuance time"
    );
    assert!(!quote.is_fresh_at(issued_at_ns - 1));
    assert_eq!(
        backend.verify(&quote, &measurement, &nonce, issued_at_ns - 1),
        VerificationResult::NotYetValid {
            issued_at_ns,
            checked_at_ns: issued_at_ns - 1
        }
    );
    for boundary in [issued_at_ns, issued_at_ns + validity_window_ns] {
        assert_eq!(
            backend.verify(&quote, &measurement, &nonce, boundary),
            VerificationResult::Valid
        );
    }
    assert!(
        quote.is_fresh_at(verification_time),
        "Quote should be fresh within validity window"
    );
    assert!(
        !quote.is_expired_at(issued_at_ns),
        "Quote should not be expired at issuance time"
    );
    assert!(
        !quote.is_expired_at(verification_time),
        "Quote should not be expired within validity window"
    );
}

fn test_nonce_mismatch_fails<T: TrustRootBackend>(backend: &T) {
    let measurement = backend.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let correct_nonce = [1u8; 32];
    let wrong_nonce = [2u8; 32];
    let validity_window_ns = HOUR_NS;
    let issued_at_ns = 1_000_000_000_000;

    // Create quote with correct nonce
    let quote = backend.attest(
        &measurement,
        correct_nonce,
        validity_window_ns,
        issued_at_ns,
    );

    // Verify with wrong nonce should fail
    let verification_time = issued_at_ns + HOUR_NS / 2;
    let result = backend.verify(&quote, &measurement, &wrong_nonce, verification_time);

    assert_eq!(
        result,
        VerificationResult::NonceMismatch,
        "Verification should fail with nonce mismatch"
    );
}

fn test_expired_quote_fails<T: TrustRootBackend>(backend: &T) {
    let measurement = backend.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let nonce = [1u8; 32];
    let validity_window_ns = HOUR_NS;
    let issued_at_ns = 1_000_000_000_000;

    // Create quote
    let quote = backend.attest(&measurement, nonce, validity_window_ns, issued_at_ns);

    // Verify after expiration should fail
    let expired_verification_time = issued_at_ns + validity_window_ns + 1; // 1 ns past expiration
    let result = backend.verify(&quote, &measurement, &nonce, expired_verification_time);

    assert_eq!(
        result,
        VerificationResult::Expired {
            issued_at_ns: quote.issued_at_ns,
            validity_window_ns: quote.validity_window_ns,
            checked_at_ns: expired_verification_time,
        }
    );

    // Test that expired quote reports as expired
    assert!(
        quote.is_expired_at(expired_verification_time),
        "Quote should be expired past validity window"
    );
    assert!(
        !quote.is_fresh_at(expired_verification_time),
        "Quote should not be fresh past validity window"
    );
}

fn test_signature_verification<T: TrustRootBackend>(backend: &T) {
    let measurement = backend.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let nonce = [1u8; 32];
    let validity_window_ns = HOUR_NS;
    let issued_at_ns = 1_000_000_000_000;

    // Create quote
    let quote = backend.attest(&measurement, nonce, validity_window_ns, issued_at_ns);

    // Test with different measurement (should fail)
    let different_measurement =
        backend.measure(b"different-code", b"config", b"policy", b"schema", "1.0.0");
    let verification_time = issued_at_ns + HOUR_NS / 2;
    let result = backend.verify(&quote, &different_measurement, &nonce, verification_time);

    assert_eq!(
        result,
        VerificationResult::MeasurementMismatch {
            expected: different_measurement.composite_hash(),
            actual: quote.measurement.composite_hash(),
        }
    );
    let mut invalid = quote;
    invalid.signature_bytes[0] ^= 1;
    assert_eq!(
        backend.verify(&invalid, &measurement, &nonce, verification_time),
        VerificationResult::SignatureInvalid
    );
}

// ---------------------------------------------------------------------------
// Lifecycle state machine contract tests
// ---------------------------------------------------------------------------

fn provision(trust_level: TrustLevel) -> (CellRegistry, String) {
    let mut registry = CellRegistry::new();
    let id = registry
        .create_cell(
            CreateCellInput {
                label: "receipt-signer".to_owned(),
                function: CellFunction::DecisionReceiptSigner,
                zone: "test-zone".to_owned(),
                epoch: SecurityEpoch::from_raw(1),
                trust_level,
                authority_envelope: BTreeSet::from(["sign".to_owned()]),
            },
            1,
        )
        .unwrap();
    (registry, id.to_string())
}

fn test_lifecycle_transitions() {
    use CellLifecycle::*;
    let root = SoftwareTrustRoot::new("lifecycle", 43);
    let measurement = root.measure(b"code", b"config", b"policy", b"schema", "1.0");
    let epoch = SecurityEpoch::from_raw(1);
    let challenge = [17; 32];
    let (mut registry, id) = provision(TrustLevel::SoftwareOnly);
    let change = |state: &mut CellRegistry, to, timestamp| match to {
        Measured => state.measure_cell(&id, measurement.clone(), timestamp, epoch),
        Attested => state.attest_cell(
            &id,
            root.attest(&measurement, challenge, 100, timestamp),
            &root,
            &challenge,
            timestamp,
            epoch,
        ),
        Active => state.activate_cell(&id, &root, &challenge, timestamp, epoch),
        Suspended => state.suspend_cell(&id, "pause", timestamp, epoch),
        Decommissioned => state.decommission_cell(&id, "retire", timestamp, epoch),
        Provisioning => unreachable!("creation is a separate operation"),
    };
    // Visit every state through the public registry then attempt all five
    // transitions on independent copies. A rejected operation must leave
    // the cell, its receipts and the event sequence unchanged.
    let route = [
        Provisioning,
        Measured,
        Attested,
        Active,
        Suspended,
        Decommissioned,
    ];
    for (time, from) in route.into_iter().enumerate() {
        let timestamp = 2 + time as u64;
        if from != Provisioning {
            change(&mut registry, from, timestamp).unwrap();
        }
        let current = registry.get(&id).unwrap();
        assert_eq!(current.lifecycle, from);
        assert_eq!(registry.active_cells().len(), usize::from(from == Active));
        for to in [Measured, Attested, Active, Suspended, Decommissioned] {
            let mut probe = registry.clone();
            let result = change(&mut probe, to, timestamp + 1);
            let accepted = matches!(
                (from, to),
                (Provisioning, Measured)
                    | (Measured, Attested)
                    | (Attested, Active)
                    | (Active, Suspended | Decommissioned)
                    | (Suspended, Measured | Attested | Decommissioned)
            );
            if accepted {
                result.unwrap();
                let next = probe.get(&id).unwrap();
                assert_eq!(next.lifecycle, to);
                assert_eq!(probe.events().len(), registry.events().len() + 1);
                assert_eq!(
                    next.transition_receipts.len(),
                    current.transition_receipts.len() + 1
                );
                let receipt = next.transition_receipts.last().unwrap();
                assert_eq!((receipt.from_state, receipt.to_state), (from, to));
                if to == Measured {
                    assert!(next.attestation.is_none());
                }
            } else {
                assert_eq!(result, Err(CellError::InvalidTransition { from, to }));
                assert_eq!(probe.get(&id), Some(current));
                assert_eq!(probe.events(), registry.events());
            }
        }
        // No transition from an existing cell may recreate it.
        assert_eq!(registry.cell_count(), 1);
    }
}

fn test_operational_semantics() {
    // Only Active state should be operational
    assert!(
        CellLifecycle::Active.is_operational(),
        "Active state should be operational"
    );

    let non_operational_states = [
        CellLifecycle::Provisioning,
        CellLifecycle::Measured,
        CellLifecycle::Attested,
        CellLifecycle::Suspended,
        CellLifecycle::Decommissioned,
    ];

    for state in non_operational_states {
        assert!(
            !state.is_operational(),
            "State {} should not be operational",
            state
        );
    }
}

fn test_reattestation_semantics() {
    // Only Suspended and Measured states should allow re-attestation
    let allows_reattestation = [CellLifecycle::Suspended, CellLifecycle::Measured];
    let disallows_reattestation = [
        CellLifecycle::Provisioning,
        CellLifecycle::Attested,
        CellLifecycle::Active,
        CellLifecycle::Decommissioned,
    ];

    for state in allows_reattestation {
        assert!(
            state.allows_reattestation(),
            "State {} should allow re-attestation",
            state
        );
    }

    for state in disallows_reattestation {
        assert!(
            !state.allows_reattestation(),
            "State {} should not allow re-attestation",
            state
        );
    }
}

// ---------------------------------------------------------------------------
// Software trust root revocation tests
// ---------------------------------------------------------------------------

fn test_revocation_semantics() {
    let mut root = SoftwareTrustRoot::new("test-key", 12345);
    let measurement = root.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let nonce = [1u8; 32];
    let validity_window_ns = HOUR_NS;
    let issued_at_ns = 1_000_000_000_000;

    // Create quote before revocation
    let quote = root.attest(&measurement, nonce, validity_window_ns, issued_at_ns);

    // Verify should succeed before revocation
    let verification_time = issued_at_ns + HOUR_NS / 2;
    let result = root.verify(&quote, &measurement, &nonce, verification_time);
    assert_eq!(
        result,
        VerificationResult::Valid,
        "Verification should succeed before revocation"
    );

    // Revoke the key
    root.revoke_key("test-key");

    // Verify should fail after revocation
    let result = root.verify(&quote, &measurement, &nonce, verification_time);
    assert_eq!(
        result,
        VerificationResult::SignerRevoked {
            key_id: "test-key".to_owned()
        }
    );
}

// ---------------------------------------------------------------------------
// Safe-mode fallback tests
// ---------------------------------------------------------------------------

fn test_safe_mode_semantics() {
    // Test that non-operational states enforce safe-mode restrictions
    let safe_mode_states = [
        CellLifecycle::Provisioning,
        CellLifecycle::Measured,
        CellLifecycle::Attested,
        CellLifecycle::Suspended,
        CellLifecycle::Decommissioned,
    ];

    for state in safe_mode_states {
        // Safe mode means high-impact actions should be degraded to deterministic safe alternatives
        // The specific semantics depend on the operation, but we can test the invariant that
        // non-operational states should not permit high-impact operations
        assert!(
            !state.is_operational(),
            "State {} should enforce safe-mode (non-operational) semantics",
            state
        );
    }
}

// ---------------------------------------------------------------------------
// Deterministic behavior tests
// ---------------------------------------------------------------------------

fn test_deterministic_id_allocation() {
    let root = SoftwareTrustRoot::new("deterministic-test", 98765);

    let measurement = root.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    let zone = "test-zone";

    // Multiple ID derivations should be identical
    let id1 = measurement
        .derive_id(zone)
        .expect("ID derivation should succeed");
    let id2 = measurement
        .derive_id(zone)
        .expect("ID derivation should succeed");
    let id3 = measurement
        .derive_id(zone)
        .expect("ID derivation should succeed");

    assert_eq!(id1, id2, "ID derivation should be deterministic");
    assert_eq!(
        id2, id3,
        "ID derivation should be deterministic across calls"
    );
}

// ---------------------------------------------------------------------------
// Platform-specific behavior tests
// ---------------------------------------------------------------------------

fn test_platform_consistency() {
    let root = SoftwareTrustRoot::new("platform-test", 11111);

    // Trust level and platform should be consistent
    assert_eq!(
        root.trust_level(),
        TrustLevel::SoftwareOnly,
        "SoftwareTrustRoot should report SoftwareOnly trust level"
    );
    assert_eq!(
        root.platform(),
        PlatformKind::Software,
        "SoftwareTrustRoot should report Software platform"
    );

    // Measurements should include correct platform
    let measurement = root.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    assert_eq!(
        measurement.platform,
        PlatformKind::Software,
        "Measurement should use Software platform"
    );

    // Quotes should include correct platform and trust level
    let nonce = [1u8; 32];
    let quote = root.attest(&measurement, nonce, HOUR_NS, 1_000_000_000_000);
    assert_eq!(
        quote.platform,
        PlatformKind::Software,
        "Quote should use Software platform"
    );
    assert_eq!(
        quote.trust_level,
        TrustLevel::SoftwareOnly,
        "Quote should use SoftwareOnly trust level"
    );
}

// ---------------------------------------------------------------------------
// Test runner that applies contract to all implementations
// ---------------------------------------------------------------------------

#[test]
fn software_trust_root_contract_conformance() {
    let root = SoftwareTrustRoot::new("conformance-test", 42);
    assert_trust_root_backend_contract(root);
}

#[test]
fn lifecycle_state_machine_conformance() {
    test_lifecycle_transitions();
    test_operational_semantics();
    test_reattestation_semantics();
}

#[test]
fn revocation_contract_conformance() {
    test_revocation_semantics();
}

#[test]
fn safe_mode_fallback_conformance() {
    test_safe_mode_semantics();
}

#[test]
fn deterministic_behavior_conformance() {
    test_deterministic_id_allocation();
}

#[test]
fn platform_behavior_conformance() {
    test_platform_consistency();
}

// ---------------------------------------------------------------------------
// Cross-backend comparison tests (for when multiple backends exist)
// ---------------------------------------------------------------------------

#[test]
fn measurement_consistency_across_backends() {
    let root = SoftwareTrustRoot::new("consistency-test", 77777);
    let other = SoftwareTrustRoot::new("second-signer", 88888);
    let measurement = root.measure(b"code", b"config", b"policy", b"schema", "1.0.0");

    assert_eq!(measurement.platform, PlatformKind::Software);
    assert_eq!(measurement.runtime_version, "1.0.0");
    let independent = other.measure(b"code", b"config", b"policy", b"schema", "1.0.0");
    assert_eq!(independent, measurement);
    let nonce = [12; 32];
    let quote = root.attest(&measurement, nonce, HOUR_NS, 100);
    assert_eq!(
        other.verify(&quote, &independent, &nonce, 101),
        VerificationResult::SignatureInvalid
    );
}

// ---------------------------------------------------------------------------
// Golden fixture tests for regression detection
// ---------------------------------------------------------------------------

#[test]
fn rejected_quotes_never_publish_an_attested_or_active_cell() {
    let mut root = SoftwareTrustRoot::new("signer", 27);
    let nonce = [42; 32];
    let measurement = root.measure(b"application", b"cfg", b"policy", b"schema", "1.0");
    let other = root.measure(b"other", b"cfg", b"policy", b"schema", "1.0");
    let epoch = SecurityEpoch::from_raw(1);
    let (mut registry, id) = provision(TrustLevel::SoftwareOnly);
    registry
        .measure_cell(&id, measurement.clone(), 2, epoch)
        .unwrap();
    let quote = root.attest(&measurement, nonce, 10, 4);
    let mut damaged = quote.clone();
    damaged.signature_bytes[0] ^= 1;
    let wrong = root.attest(&other, nonce, 10, 4);
    let prior = serde_json::to_vec(&registry).unwrap();
    for (candidate, challenge, checked, error) in [
        (quote.clone(), nonce, 3, "not-yet-valid"),
        (quote.clone(), nonce, 15, "expired"),
        (quote.clone(), [5; 32], 5, "nonce-mismatch"),
        (damaged, nonce, 5, "signature-invalid"),
        (wrong, nonce, 5, "measurement-mismatch"),
    ] {
        assert_eq!(
            registry.attest_cell(&id, candidate, &root, &challenge, checked, epoch),
            Err(CellError::AttestationFailed {
                reason: error.to_owned()
            })
        );
        assert_eq!(serde_json::to_vec(&registry).unwrap(), prior);
    }

    let (mut stronger, strong_id) = provision(TrustLevel::Hardware);
    stronger
        .measure_cell(&strong_id, measurement.clone(), 2, epoch)
        .unwrap();
    assert!(matches!(
        stronger.attest_cell(&strong_id, quote.clone(), &root, &nonce, 4, epoch),
        Err(CellError::AttestationFailed { .. })
    ));
    assert_eq!(
        stronger.get(&strong_id).unwrap().lifecycle,
        CellLifecycle::Measured
    );

    registry
        .attest_cell(&id, quote, &root, &nonce, 4, epoch)
        .unwrap();
    let prior = serde_json::to_vec(&registry).unwrap();
    assert_eq!(
        registry.activate_cell(&id, &root, &[3; 32], 5, epoch),
        Err(CellError::AttestationFailed {
            reason: "nonce-mismatch".into()
        })
    );
    assert_eq!(
        registry.activate_cell(&id, &root, &nonce, 15, epoch),
        Err(CellError::AttestationFailed {
            reason: "expired".into()
        })
    );
    assert_eq!(serde_json::to_vec(&registry).unwrap(), prior);
    let mut valid = registry.clone();
    valid.activate_cell(&id, &root, &nonce, 14, epoch).unwrap();
    assert_eq!(valid.active_cells().len(), 1);
    root.revoke_key("signer");
    assert_eq!(
        registry.activate_cell(&id, &root, &nonce, 14, epoch),
        Err(CellError::TrustRootRevoked {
            key_id: "signer".to_owned()
        })
    );
    assert_eq!(serde_json::to_vec(&registry).unwrap(), prior);
    assert!(registry.active_cells().is_empty());
}

#[test]
fn signed_validity_intervals_handle_extreme_timestamps() {
    let root = SoftwareTrustRoot::new("boundaries", 13);
    let measurement = root.measure(b"app", b"cfg", b"policy", b"schema", "1.0");
    let challenge = [99; 32];
    for (issue, window) in [(0, 0), (1, 0), (u64::MAX - 2, 8), (u64::MAX, u64::MAX)] {
        let quote = root.attest(&measurement, challenge, window, issue);
        for checked in [0, 1, 2, u64::MAX - 3, u64::MAX - 2, u64::MAX] {
            let expected =
                checked >= issue && u128::from(checked) <= u128::from(issue) + u128::from(window);
            assert_eq!(quote.is_fresh_at(checked), expected);
            assert_eq!(
                root.verify(&quote, &measurement, &challenge, checked)
                    .is_valid(),
                expected
            );
        }
    }
}

#[test]
fn golden_measurement_regression_detection() {
    // Create deterministic measurements with known inputs to detect regressions
    let root = SoftwareTrustRoot::new("golden-test", 0x12345678);

    let measurement = root.measure(
        b"golden-code-fixture-v1",
        b"golden-config-fixture-v1",
        b"golden-policy-fixture-v1",
        b"golden-schema-fixture-v1",
        "1.2.3",
    );

    // These values should remain stable across versions to catch regressions
    let canonical = measurement.canonical_bytes();
    let composite = measurement.composite_hash();

    // Four SHA-256 digests, the big-endian byte length and version, then
    // the software platform discriminant. Independently computed from
    // the fixture inputs and this layout with Python hashlib.sha256.
    assert_eq!(&canonical[128..136], &5u64.to_be_bytes());
    assert_eq!(&canonical[136..], b"1.2.3\x03");
    assert_eq!(
        composite.to_hex(),
        "2339f75dea826cb2cf001bd6dd4abae14f4804c0865109e75c311c71129a70ca"
    );
    assert_eq!(
        canonical.len(),
        32 + 32 + 32 + 32 + 8 + 5 + 1,
        "Canonical bytes should have expected length"
    );

    // Composite hash should be reproducible
    let composite2 = measurement.composite_hash();
    assert_eq!(
        composite, composite2,
        "Composite hash should be deterministic"
    );

    // Object ID should be deterministic
    let id1 = measurement
        .derive_id("golden-zone")
        .expect("ID derivation should succeed");
    let id2 = measurement
        .derive_id("golden-zone")
        .expect("ID derivation should succeed");
    assert_eq!(id1, id2, "Object ID should be deterministic");
}
