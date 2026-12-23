#![forbid(unsafe_code)]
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

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use frankenengine_engine::attested_execution_cell::{
    SoftwareTrustRoot, TrustLevel, TrustRootBackend,
};
use frankenengine_engine::containment_executor::ContainmentState;
use frankenengine_engine::deterministic_replay::{NondeterminismSource, NondeterminismTrace};
use frankenengine_engine::engine_object_id::EngineObjectId;
use frankenengine_engine::evidence_ledger::EvidenceChainArtifact;
use frankenengine_engine::execution_orchestrator::{
    EvidenceChainCommitState, UncommittedEvidenceChainEvidence,
};
use frankenengine_engine::hash_tiers::{AuthenticityHash, ContentHash};
use frankenengine_engine::mmr_proof::MerkleMountainRange;
use frankenengine_engine::parser_oracle::{
    DEFAULT_FIXTURE_CATALOG_PATH, PARSER_ORACLE_REPORT_SCHEMA_VERSION,
    PARSER_ORACLE_TAXONOMY_VERSION,
};
use frankenengine_engine::proof_schema::{
    AttestationValidityWindow, OptReceipt, OptimizationClass, ReceiptAttestationBindings,
    proof_schema_version_current,
};
use frankenengine_engine::react_mismatch_catalog::{
    ComparisonTarget, MismatchCatalog, MismatchDomain, MismatchEntry, MismatchSeverity,
    RemediationStatus,
};
use frankenengine_engine::receipt_verifier_pipeline::{
    AttestationLayerInput, ConsistencyProofInput, LogOperatorKey, ReceiptVerifierCliInput,
    SignatureLayerInput, SignedLogCheckpoint, SignerRevocationCache, TransparencyLayerInput,
    UnifiedReceiptVerificationRequest,
};
use frankenengine_engine::runtime_diagnostics_cli::{
    GcPressureSample, RuntimeDiagnosticsCliInput, RuntimeExtensionState, RuntimeStateInput,
    SchedulerLaneSample,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::{Signature, SigningKey, sign_preimage};
use frankenengine_engine::tee_attestation_policy::{
    AttestationFreshnessWindow, AttestationQuote as PolicyAttestationQuote, DecisionImpact,
    MeasurementAlgorithm, MeasurementDigest, PlatformTrustRoot, RevocationFallback,
    RevocationProbeStatus, RevocationSource, RevocationSourceType, TeeAttestationPolicy,
    TeePlatform, TrustRootPinning, TrustRootSource,
};
use std::collections::{BTreeMap, BTreeSet};

fn temp_path(name: &str, ext: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after unix epoch")
        .as_nanos();
    path.push(format!("{name}_{}_{}.{}", std::process::id(), nonce, ext));
    path
}

fn temp_dir(name: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after unix epoch")
        .as_nanos();
    path.push(format!("{name}_{}_{}", std::process::id(), nonce));
    fs::create_dir_all(&path).expect("temp dir should be creatable");
    path
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn write_source(path: &Path, source: &str) {
    fs::write(path, source).expect("source fixture should write");
}

fn write_react_mismatch_catalog(path: &Path) {
    let mut catalog = MismatchCatalog::new(SecurityEpoch::from_raw(7));
    catalog
        .add_entry(MismatchEntry {
            entry_id: "react-ssr-open".to_string(),
            domain: MismatchDomain::ServerSideRender,
            severity: MismatchSeverity::Error,
            target: ComparisonTarget::NodeJs,
            summary: "SSR entry mismatch".to_string(),
            expected_behavior: "render should match".to_string(),
            actual_behavior: "render diverged".to_string(),
            reproduction: "cargo test -- react_ssr_case".to_string(),
            remediation: RemediationStatus::InProgress,
            advisory: "Switch to the documented SSR compatibility path.".to_string(),
            react_version_range: ">=18".to_string(),
            evidence_hash: ContentHash::compute(b"react-ssr-open"),
            detected_epoch: SecurityEpoch::from_raw(4),
            verified_epoch: SecurityEpoch::from_raw(7),
            tags: BTreeSet::from(["react".to_string(), "ssr".to_string(), "doctor".to_string()]),
        })
        .expect("catalog entry should be added");
    fs::write(path, serde_json::to_vec_pretty(&catalog).unwrap())
        .expect("catalog fixture should write");
}

fn parse_stdout_json(output: &std::process::Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).expect("stdout should contain valid json")
}

#[test]
fn frankenctl_reports_parser_oracle_executes_documented_options_end_to_end() {
    let root = repo_root();
    let fixture_catalog = root.join(DEFAULT_FIXTURE_CATALOG_PATH);
    let report_path = temp_path("frankenctl_parser_oracle_report", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "reports",
            "parser-oracle",
            "--partition",
            "smoke",
            "--gate-mode",
            "report_only",
            "--seed",
            "4242",
            "--fixture-catalog",
            fixture_catalog
                .to_str()
                .expect("fixture catalog path should be valid UTF-8"),
            "--trace-id",
            "trace-frankenctl-parser-oracle-e2e",
            "--decision-id",
            "decision-frankenctl-parser-oracle-e2e",
            "--policy-id",
            "policy-frankenctl-parser-oracle-e2e",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid UTF-8"),
        ])
        .current_dir(&root)
        .output()
        .expect("documented parser-oracle report command should execute");

    assert!(
        output.status.success(),
        "parser-oracle report failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(report_path.is_file(), "report artifact should be written");

    let report: serde_json::Value = serde_json::from_slice(
        &fs::read(&report_path).expect("parser-oracle report should be readable"),
    )
    .expect("parser-oracle report should contain JSON");
    assert_eq!(
        report["schema_version"],
        PARSER_ORACLE_REPORT_SCHEMA_VERSION
    );
    assert_eq!(report["taxonomy_version"], PARSER_ORACLE_TAXONOMY_VERSION);
    assert_eq!(report["partition"], "smoke");
    assert_eq!(report["gate_mode"], "report_only");
    assert_eq!(report["seed"], 4242);
    assert_eq!(
        report["fixture_catalog_path"],
        fixture_catalog.display().to_string()
    );
    assert_eq!(report["trace_id"], "trace-frankenctl-parser-oracle-e2e");
    assert_eq!(
        report["decision_id"],
        "decision-frankenctl-parser-oracle-e2e"
    );
    assert_eq!(report["policy_id"], "policy-frankenctl-parser-oracle-e2e");
    assert_eq!(report["summary"]["total_fixtures"], 4);
    assert!(
        report["fixture_results"]
            .as_array()
            .is_some_and(|results| results.len() == 4),
        "smoke report should contain exactly four fixture results"
    );
    let catalog_hash = report["fixture_catalog_hash"]
        .as_str()
        .expect("fixture catalog hash should be a string");
    assert!(catalog_hash.starts_with("sha256:"));
    assert_eq!(catalog_hash.len(), "sha256:".len() + 64);

    let stdout_report = parse_stdout_json(&output);
    assert_eq!(
        stdout_report, report,
        "stdout and file artifact should match"
    );
}

fn digest_hex(byte: u8, byte_len: usize) -> String {
    let mut out = String::with_capacity(byte_len * 2);
    for _ in 0..byte_len {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn sample_receipt_policy(
    policy_epoch: SecurityEpoch,
    intel_digest_hex: String,
    trust_root_id: &str,
) -> TeeAttestationPolicy {
    let mut approved_measurements = BTreeMap::new();
    approved_measurements.insert(
        TeePlatform::IntelSgx,
        vec![MeasurementDigest {
            algorithm: MeasurementAlgorithm::Sha256,
            digest_hex: intel_digest_hex,
        }],
    );
    approved_measurements.insert(
        TeePlatform::ArmTrustZone,
        vec![MeasurementDigest {
            algorithm: MeasurementAlgorithm::Sha256,
            digest_hex: digest_hex(0x22, 32),
        }],
    );
    approved_measurements.insert(
        TeePlatform::ArmCca,
        vec![MeasurementDigest {
            algorithm: MeasurementAlgorithm::Sha256,
            digest_hex: digest_hex(0x44, 32),
        }],
    );
    approved_measurements.insert(
        TeePlatform::AmdSev,
        vec![MeasurementDigest {
            algorithm: MeasurementAlgorithm::Sha384,
            digest_hex: digest_hex(0x33, 48),
        }],
    );

    TeeAttestationPolicy {
        schema_version: 1,
        policy_epoch,
        approved_measurements,
        freshness_window: AttestationFreshnessWindow {
            standard_max_age_secs: 120,
            high_impact_max_age_secs: 30,
        },
        revocation_sources: vec![
            RevocationSource {
                source_id: "intel_pcs".to_string(),
                source_type: RevocationSourceType::IntelPcs,
                endpoint: "https://intel.example/pcs".to_string(),
                on_unavailable: RevocationFallback::TryNextSource,
            },
            RevocationSource {
                source_id: "internal_ledger".to_string(),
                source_type: RevocationSourceType::InternalLedger,
                endpoint: "sqlite://revocations".to_string(),
                on_unavailable: RevocationFallback::FailClosed,
            },
        ],
        platform_trust_roots: vec![
            PlatformTrustRoot {
                root_id: trust_root_id.to_string(),
                platform: TeePlatform::IntelSgx,
                trust_anchor_pem: "-----BEGIN KEY-----intel-----END KEY-----".to_string(),
                valid_from_epoch: SecurityEpoch::from_raw(1),
                valid_until_epoch: None,
                pinning: TrustRootPinning::Pinned,
                source: TrustRootSource::Policy,
            },
            PlatformTrustRoot {
                root_id: "arm-root".to_string(),
                platform: TeePlatform::ArmTrustZone,
                trust_anchor_pem: "-----BEGIN KEY-----arm-----END KEY-----".to_string(),
                valid_from_epoch: SecurityEpoch::from_raw(1),
                valid_until_epoch: None,
                pinning: TrustRootPinning::Pinned,
                source: TrustRootSource::Policy,
            },
            PlatformTrustRoot {
                root_id: "cca-root".to_string(),
                platform: TeePlatform::ArmCca,
                trust_anchor_pem: "-----BEGIN KEY-----cca-----END KEY-----".to_string(),
                valid_from_epoch: SecurityEpoch::from_raw(1),
                valid_until_epoch: None,
                pinning: TrustRootPinning::Pinned,
                source: TrustRootSource::Policy,
            },
            PlatformTrustRoot {
                root_id: "amd-root".to_string(),
                platform: TeePlatform::AmdSev,
                trust_anchor_pem: "-----BEGIN KEY-----amd-----END KEY-----".to_string(),
                valid_from_epoch: SecurityEpoch::from_raw(1),
                valid_until_epoch: None,
                pinning: TrustRootPinning::Pinned,
                source: TrustRootSource::Policy,
            },
        ],
    }
}

/// Inject a real Ed25519 trust anchor for `quote`'s trust root into `policy`
/// and return a detached signature over the quote's signing preimage, so the
/// pipeline's `verify_quote_attestation` crypto binding accepts the quote.
/// (bd-bg9l1.26)
fn attest_policy_quote(
    policy: &mut TeeAttestationPolicy,
    quote: &PolicyAttestationQuote,
) -> Signature {
    let signing_key = SigningKey::from_bytes([0x5a; 32]).expect("policy anchor signing key");
    let anchor = format!(
        "-----BEGIN FRANKENENGINE TRUST ANCHOR-----\n{}\n-----END FRANKENENGINE TRUST ANCHOR-----",
        hex::encode(signing_key.verification_key().as_bytes())
    );
    for root in &mut policy.platform_trust_roots {
        if root.platform == quote.platform && root.root_id == quote.trust_root_id {
            root.trust_anchor_pem = anchor.clone();
        }
    }
    sign_preimage(&signing_key, &quote.signing_preimage()).expect("sign policy quote preimage")
}

fn build_valid_receipt_verifier_input() -> (String, ReceiptVerifierCliInput) {
    let receipt_id = "rcpt-001".to_string();
    let signer_key_id = EngineObjectId([0x44; 32]);
    let signer_key_bytes = vec![0x55; 32];

    let software_root = SoftwareTrustRoot::new("root-1", 7);
    let measurement = software_root.measure(
        b"code-v1",
        b"cfg-v1",
        b"policy-v1",
        b"schema-v1",
        "runtime-v1",
    );
    let nonce = [7u8; 32];
    let mut attestation_quote =
        software_root.attest(&measurement, nonce, 30_000_000_000, 10_000_000_000);
    attestation_quote.trust_level = TrustLevel::SoftwareOnly;

    let measurement_zone = "measurement-zone-test".to_string();
    let measurement_id = measurement
        .derive_id(&measurement_zone)
        .expect("measurement ID");
    let quote_digest =
        ContentHash::compute(&serde_json::to_vec(&attestation_quote).expect("quote json"));

    let mut replay_compatibility = BTreeMap::new();
    replay_compatibility.insert("arch".to_string(), "x86_64".to_string());
    replay_compatibility.insert("engine".to_string(), "franken-v1".to_string());

    let bindings = ReceiptAttestationBindings {
        quote_digest,
        measurement_id,
        attested_signer_key_id: signer_key_id.clone(),
        nonce,
        validity_window: AttestationValidityWindow {
            start_timestamp_ticks: 100,
            end_timestamp_ticks: 2_000,
        },
    };

    let unsigned_receipt = OptReceipt {
        schema_version: proof_schema_version_current(),
        optimization_id: "opt-01".to_string(),
        optimization_class: OptimizationClass::Superinstruction,
        baseline_ir_hash: ContentHash::compute(b"baseline"),
        candidate_ir_hash: ContentHash::compute(b"candidate"),
        translation_witness_hash: ContentHash::compute(b"translation"),
        invariance_digest: ContentHash::compute(b"invariance"),
        rollback_token_id: "rollback-01".to_string(),
        replay_compatibility,
        policy_epoch: SecurityEpoch::from_raw(5),
        timestamp_ticks: 1_000,
        signer_key_id: signer_key_id.clone(),
        correlation_id: "corr-01".to_string(),
        decision_impact: DecisionImpact::HighImpact,
        attestation_bindings: Some(bindings),
        signature: AuthenticityHash::compute_keyed(b"placeholder", b"placeholder"),
    };
    let receipt = unsigned_receipt.sign(&signer_key_bytes);
    let expected_preimage_hash = ContentHash::compute(&receipt.signing_preimage());

    let receipt_leaf_hash = ContentHash::compute(&receipt.signing_preimage());
    let leaf0 = ContentHash::compute(b"leaf0");
    let leaf1 = ContentHash::compute(b"leaf1");

    let mut old_mmr = MerkleMountainRange::new(5);
    old_mmr.append(leaf0);
    old_mmr.append(leaf1);
    let old_root = old_mmr.root_hash().expect("old root");

    let mut mmr = MerkleMountainRange::new(5);
    mmr.append(leaf0);
    mmr.append(leaf1);
    mmr.append(receipt_leaf_hash);
    let inclusion_proof = mmr.inclusion_proof(2).expect("inclusion");
    let consistency_proof = mmr.consistency_proof(2).expect("consistency");

    let operator_signing_key = SigningKey::from_bytes([9u8; 32]).unwrap();
    let operator_verification_key = operator_signing_key.verification_key();
    let checkpoint_stub = SignedLogCheckpoint {
        checkpoint_seq: 1,
        log_length: inclusion_proof.stream_length,
        root_hash: mmr.root_hash().expect("root"),
        timestamp_ns: 20_000_000_000,
        operator_key_id: "operator-1".to_string(),
        signature: Signature::from_bytes([0u8; 64]),
    };
    let mut checkpoint = checkpoint_stub.clone();
    let mut preimage = Vec::new();
    preimage.extend_from_slice(b"FrankenEngine.ReceiptTransparencyCheckpoint.v1");
    preimage.extend_from_slice(&checkpoint_stub.checkpoint_seq.to_be_bytes());
    preimage.push(0xff);
    preimage.extend_from_slice(&checkpoint_stub.log_length.to_be_bytes());
    preimage.push(0xff);
    preimage.extend_from_slice(checkpoint_stub.root_hash.as_bytes());
    preimage.push(0xff);
    preimage.extend_from_slice(&checkpoint_stub.timestamp_ns.to_be_bytes());
    preimage.push(0xff);
    preimage.extend_from_slice(&(checkpoint_stub.operator_key_id.len() as u32).to_be_bytes());
    preimage.extend_from_slice(checkpoint_stub.operator_key_id.as_bytes());
    checkpoint.signature = sign_preimage(&operator_signing_key, &preimage).expect("checkpoint sig");

    let measurement_digest_hex = measurement.composite_hash().to_hex();
    let mut policy =
        sample_receipt_policy(SecurityEpoch::from_raw(5), measurement_digest_hex, "root-1");
    let mut revocation_observations = BTreeMap::new();
    revocation_observations.insert("intel_pcs".to_string(), RevocationProbeStatus::Good);
    revocation_observations.insert("internal_ledger".to_string(), RevocationProbeStatus::Good);

    let policy_quote = PolicyAttestationQuote {
        platform: TeePlatform::IntelSgx,
        measurement: MeasurementDigest {
            algorithm: MeasurementAlgorithm::Sha256,
            digest_hex: measurement.composite_hash().to_hex(),
        },
        quote_age_secs: 10,
        trust_root_id: "root-1".to_string(),
        revocation_observations,
    };
    let policy_quote_signature = attest_policy_quote(&mut policy, &policy_quote);

    let request = UnifiedReceiptVerificationRequest {
        trace_id: "trace-verify-01".to_string(),
        decision_id: "decision-verify-01".to_string(),
        policy_id: "policy-verify-01".to_string(),
        verification_timestamp_ns: 20_000_000_000,
        receipt,
        signature: SignatureLayerInput {
            expected_preimage_hash,
            signing_key_bytes: signer_key_bytes,
            signer_revocation: SignerRevocationCache {
                signer_key_id,
                source: "offline-signer-revocations".to_string(),
                is_revoked: false,
                cache_stale: false,
            },
        },
        transparency: TransparencyLayerInput {
            leaf_hash: receipt_leaf_hash,
            leaf_index: 2,
            inclusion_proof,
            consistency_proofs: vec![ConsistencyProofInput {
                from_root: old_root,
                proof: consistency_proof,
            }],
            checkpoint,
            operator_keys: vec![LogOperatorKey {
                key_id: "operator-1".to_string(),
                verification_key: operator_verification_key,
                revoked: false,
            }],
            cache_stale: false,
        },
        attestation: AttestationLayerInput {
            attestation_quote,
            policy_quote,
            policy_quote_signature,
            policy,
            decision_impact: DecisionImpact::HighImpact,
            runtime_epoch: SecurityEpoch::from_raw(5),
            verification_time_ns: 20_000_000_000,
            measurement_zone,
            trust_roots: vec![software_root],
            policy_cache_stale: false,
            revocation_cache_stale: false,
        },
    };

    let mut receipts = BTreeMap::new();
    receipts.insert(receipt_id.clone(), request);
    (receipt_id, ReceiptVerifierCliInput { receipts })
}

fn write_receipt_verifier_input(path: &Path, input: &ReceiptVerifierCliInput) {
    fs::write(path, serde_json::to_vec_pretty(input).unwrap())
        .expect("receipt verifier input should write");
}

fn build_doctor_input() -> RuntimeDiagnosticsCliInput {
    RuntimeDiagnosticsCliInput {
        trace_id: "trace-frankenctl-doctor".to_string(),
        decision_id: "decision-frankenctl-doctor".to_string(),
        policy_id: "policy-frankenctl-doctor".to_string(),
        runtime_state: RuntimeStateInput {
            snapshot_timestamp_ns: 42_000,
            loaded_extensions: vec![RuntimeExtensionState {
                extension_id: "ext-doctor".to_string(),
                containment_state: ContainmentState::Running,
            }],
            active_policies: vec!["policy-main".to_string()],
            security_epoch: SecurityEpoch::from_raw(7),
            gc_pressure: vec![GcPressureSample {
                extension_id: "ext-doctor".to_string(),
                used_bytes: 128,
                budget_bytes: 1_024,
            }],
            scheduler_lanes: vec![SchedulerLaneSample {
                lane: "ready".to_string(),
                queue_depth: 1,
                max_depth: 8,
                tasks_submitted: 3,
                tasks_scheduled: 3,
                tasks_completed: 3,
                tasks_timed_out: 0,
            }],
        },
        evidence_entries: Vec::new(),
        hostcall_records: Vec::new(),
        telemetry_drop_counts: Default::default(),
        containment_receipts: Vec::new(),
        replay_artifacts: Vec::new(),
    }
}

fn write_runtime_diagnostics_input(path: &Path, input: &RuntimeDiagnosticsCliInput) {
    fs::write(path, serde_json::to_vec_pretty(input).unwrap())
        .expect("runtime diagnostics input should write");
}

fn write_benchmark_score_input(path: &Path) {
    let score_input = serde_json::json!({
        "node_cases": [
            {
                "workload_id": "boot-storm/s",
                "throughput_franken_tps": 3000.0,
                "throughput_baseline_tps": 900.0,
                "weight": null,
                "behavior_equivalent": true,
                "latency_envelope_ok": true,
                "error_envelope_ok": true
            }
        ],
        "bun_cases": [
            {
                "workload_id": "boot-storm/s",
                "throughput_franken_tps": 3000.0,
                "throughput_baseline_tps": 950.0,
                "weight": null,
                "behavior_equivalent": true,
                "latency_envelope_ok": true,
                "error_envelope_ok": true
            }
        ],
        "native_coverage_progression": [
            {
                "recorded_at_utc": "2026-03-01T00:00:00Z",
                "native_slots": 42,
                "total_slots": 48
            }
        ],
        "replacement_lineage_ids": ["lineage-a"]
    });
    fs::write(path, serde_json::to_vec_pretty(&score_input).unwrap())
        .expect("score input should write");
}

#[test]
fn frankenctl_help_lists_supported_commands() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("--help")
        .output()
        .expect("help command should execute");

    assert!(
        output.status.success(),
        "help failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(stdout.contains("frankenctl usage"));
    assert!(stdout.contains("frankenctl compile"));
    assert!(stdout.contains("frankenctl run"));
    assert!(stdout.contains("frankenctl doctor"));
    assert!(stdout.contains("frankenctl verify"));
    assert!(stdout.contains("frankenctl benchmark run"));
    assert!(stdout.contains("frankenctl benchmark score"));
    assert!(stdout.contains("frankenctl benchmark verify"));
    assert!(stdout.contains("frankenctl replay run"));
}

#[test]
fn frankenctl_react_help_is_available_without_changing_top_level_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["react", "--help"])
        .output()
        .expect("react help should execute");

    assert!(
        output.status.success(),
        "react help failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(stdout.contains("react usage:"));
    assert!(stdout.contains("frankenctl react compile"));
    assert!(stdout.contains("frankenctl react build"));
    assert!(stdout.contains("frankenctl react doctor"));
    assert!(stdout.contains("frankenctl react contract"));
}

#[test]
fn frankenctl_react_contract_emits_machine_readable_contract() {
    let output_path = temp_path("frankenctl_react_contract", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "react",
            "contract",
            "--trace-id",
            "trace-react-contract",
            "--decision-id",
            "decision-react-contract",
            "--policy-id",
            "policy-react-contract",
            "--out",
            output_path.to_str().expect("path should be utf8"),
        ])
        .output()
        .expect("react contract should execute");

    assert!(
        output.status.success(),
        "react contract failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.react-cli-contract.v1")
    );
    assert_eq!(
        stdout_json["trace_id"].as_str(),
        Some("trace-react-contract")
    );
    assert_eq!(
        stdout_json["decision_id"].as_str(),
        Some("decision-react-contract")
    );
    assert_eq!(
        stdout_json["policy_id"].as_str(),
        Some("policy-react-contract")
    );
    assert_eq!(
        stdout_json["capability_contract_schema_version"].as_str(),
        Some("rgc.react-capability-contract.v1")
    );
    assert_eq!(
        stdout_json["capability_contract_bead"].as_str(),
        Some("bd-1lsy.1.6.1")
    );
    assert_eq!(
        stdout_json["capability_contract_policy_id"].as_str(),
        Some("policy-rgc-react-capability-contract-v1")
    );
    assert!(
        stdout_json["commands"]
            .as_array()
            .is_some_and(|commands| commands.len() >= 3)
    );
    assert!(stdout_json["commands"].as_array().is_some_and(|commands| {
        commands
            .iter()
            .any(|command| command["name"].as_str() == Some("react doctor"))
    }));
    assert!(
        stdout_json["compile_capabilities"]
            .as_array()
            .is_some_and(|caps| !caps.is_empty())
    );
    let output_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&output_path).expect("contract output should exist"))
            .expect("contract output should parse");
    assert_eq!(stdout_json, output_json);

    let _ = fs::remove_file(output_path);
}

#[test]
fn frankenctl_react_doctor_emits_machine_readable_support_report() {
    let catalog_path = temp_path("frankenctl_react_doctor_catalog", "json");
    let report_path = temp_path("frankenctl_react_doctor_report", "json");
    write_react_mismatch_catalog(&catalog_path);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "react",
            "doctor",
            "--catalog",
            catalog_path.to_str().expect("path should be utf8"),
            "--trace-id",
            "trace-react-doctor",
            "--decision-id",
            "decision-react-doctor",
            "--policy-id",
            "policy-react-doctor",
            "--out",
            report_path.to_str().expect("path should be utf8"),
        ])
        .output()
        .expect("react doctor should execute");

    assert_eq!(output.status.code(), Some(25));
    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.react-doctor.v1")
    );
    assert_eq!(stdout_json["blocked"].as_bool(), Some(true));
    assert_eq!(stdout_json["ready"].as_bool(), Some(false));
    assert_eq!(
        stdout_json["support_repro_index"]["entry_count"].as_u64(),
        Some(1)
    );
    assert_eq!(
        stdout_json["support_repro_index"]["entries"][0]["entry_id"].as_str(),
        Some("react-ssr-open")
    );
    assert_eq!(
        stdout_json["support_repro_index"]["entries"][0]["reproduction"].as_str(),
        Some("cargo test -- react_ssr_case")
    );

    let output_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).expect("react doctor report should exist"))
            .expect("react doctor report should parse");
    assert_eq!(stdout_json, output_json);

    let _ = fs::remove_file(catalog_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_react_compile_emits_generated_code_and_receipt() {
    let source_path = temp_path("frankenctl_react_compile_source", "tsx");
    let report_path = temp_path("frankenctl_react_compile_report", "json");
    write_source(&source_path, "<div>Hello</div>\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "react",
            "compile",
            "--input",
            source_path.to_str().expect("path should be utf8"),
            "--source-form",
            "tsx",
            "--runtime",
            "automatic",
            "--trace-id",
            "trace-react-compile",
            "--decision-id",
            "decision-react-compile",
            "--policy-id",
            "policy-react-compile",
            "--out",
            report_path.to_str().expect("path should be utf8"),
        ])
        .output()
        .expect("react compile should execute");

    assert_eq!(output.status.code(), Some(0));
    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.react-cli-report.v1")
    );
    assert_eq!(
        stdout_json["capability_id"].as_str(),
        Some("tsx-automatic-runtime-compile")
    );
    assert_eq!(stdout_json["support_status"].as_str(), Some("shipped"));
    assert_eq!(stdout_json["shipped"].as_bool(), Some(true));
    assert_eq!(stdout_json["blocked"].as_bool(), Some(false));
    assert_eq!(stdout_json["diagnostic"]["error_code"].as_str(), Some("OK"));
    assert_eq!(
        stdout_json["request"]["runtime_mode"].as_str(),
        Some("automatic")
    );
    assert_eq!(stdout_json["compilation"]["language"].as_str(), Some("tsx"));
    assert_eq!(
        stdout_json["compilation"]["runtime_mode"].as_str(),
        Some("automatic")
    );
    assert!(
        stdout_json["compilation"]["generated_code"]
            .as_str()
            .expect("generated code should be a string")
            .contains("div")
    );
    assert!(
        stdout_json["compilation"]["input_hash"]
            .as_str()
            .expect("input hash should be present")
            .len()
            >= 64
    );
    assert_eq!(
        stdout_json["compilation"]["receipt"]["component"].as_str(),
        Some("react_compilation_pipeline")
    );
    let output_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).expect("react report should exist"))
            .expect("react report should parse");
    assert_eq!(stdout_json, output_json);

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_react_ssr_build_renders_multifile_html_and_detects_tampering() {
    let root = temp_path("frankenctl_react_ssr_graph", "dir");
    fs::create_dir(&root).expect("create project");
    let entry = root.join("entry.tsx");
    write_source(
        &entry,
        "import { label } from './label.js';\nexport default function App() { return <main className=\"ssr-shell\" data-mode=\"native\"><h1>{label}</h1></main>; }\n",
    );
    write_source(
        &root.join("label.js"),
        "export const label = 'Rendered on FrankenEngine SSR';\n",
    );
    let out_dir = root.join("dist-ssr");
    let report = root.join("ssr-build.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["react", "build", "--entry"])
            .arg(&entry)
            .args([
                "--target",
                "ssr",
                "--trace-id",
                "trace-react-build-ssr",
                "--decision-id",
                "decision-react-build-ssr",
                "--policy-id",
                "policy-react-build-ssr",
                "--out-dir",
            ])
            .arg(&out_dir)
            .arg("--out")
            .arg(&report)
            .output()
            .expect("execute ssr build")
    };

    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let output = parse_stdout_json(&first);
    assert_eq!(output["capability_id"], "react-ssr-entrypoint");
    assert_eq!(output["support_status"], "gated_preview");
    assert_eq!(output["blocked"], false);
    assert_eq!(output["shipped"], false);
    assert_eq!(output["diagnostic"]["error_code"], "OK");
    assert_eq!(output["request"]["build_target"], "ssr");
    assert_eq!(
        output["ssr_build"]["rendered_html"],
        "<main class=\"ssr-shell\" data-mode=\"native\"><h1>Rendered on FrankenEngine SSR</h1></main>"
    );
    assert_eq!(
        output["ssr_build"]["rendered_root_kind"],
        "function_component"
    );
    assert_eq!(output["ssr_build"]["rendered_element_count"], 2);
    assert_eq!(
        output["ssr_build"]["modules"].as_array().map(Vec::len),
        Some(2)
    );
    let output_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("ssr report should exist"))
            .expect("ssr report should parse");
    assert_eq!(output, output_json);

    let directory = PathBuf::from(output["build_directory"].as_str().expect("published path"));
    let html_path = directory.join("ssr-output.html");
    let manifest_path = directory.join("ssr-manifest.json");
    assert_eq!(
        fs::read_to_string(&html_path).expect("ssr-output.html"),
        "<main class=\"ssr-shell\" data-mode=\"native\"><h1>Rendered on FrankenEngine SSR</h1></main>"
    );
    assert!(manifest_path.is_file());

    let second = run();
    assert!(second.status.success());
    assert_eq!(
        parse_stdout_json(&second),
        output,
        "identical SSR builds must produce identical reports and reuse verified assets"
    );

    fs::write(&html_path, "<!-- tampered -->").expect("corrupt ssr output");
    let corrupted = run();
    assert!(!corrupted.status.success());
    assert!(String::from_utf8_lossy(&corrupted.stderr).contains("does not match this build"));
    assert_eq!(
        fs::read_to_string(&html_path).unwrap(),
        "<!-- tampered -->",
        "never overwrite a tampered SSR output"
    );
}

#[test]
fn frankenctl_react_client_build_publishes_complete_modules_and_detects_tampering() {
    let root = temp_path("frankenctl_react_client_graph", "dir");
    fs::create_dir(&root).expect("create project");
    let entry = root.join("entry.tsx");
    write_source(
        &entry,
        "import { label } from './label.js';\nexport default <main>{label}</main>;\n",
    );
    write_source(
        &root.join("label.ts"),
        "export { label } from './message.mjs';\n",
    );
    write_source(
        &root.join("message.mts"),
        "export const label: string = 'Hello from the dependency';\n",
    );
    let out_dir = root.join("dist");
    let report = root.join("build.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["react", "build", "--entry"])
            .arg(&entry)
            .args([
                "--target",
                "client",
                "--external",
                "react/jsx-runtime=https://example.test/react-runtime.mjs",
                "--out-dir",
            ])
            .arg(&out_dir)
            .arg("--out")
            .arg(&report)
            .output()
            .expect("execute client build")
    };

    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let output = parse_stdout_json(&first);
    assert_eq!(output["blocked"], false);
    assert_eq!(output["support_status"], "gated_preview");
    assert_eq!(
        output["shipped"], false,
        "a successful preview is not a full React support claim"
    );
    let modules = output["build"]["modules"]
        .as_array()
        .expect("module assets");
    assert_eq!(modules.len(), 3);
    assert!(
        modules
            .iter()
            .any(|module| module["source_path"] == "message.mts")
    );
    let directory = PathBuf::from(output["build_directory"].as_str().expect("published path"));
    assert!(directory.join("index.html").is_file());
    assert!(directory.join("import-map.json").is_file());
    for module in modules {
        let asset = directory.join(module["asset_path"].as_str().expect("asset path"));
        assert_eq!(
            fs::read_to_string(&asset).expect("published module"),
            module["code"].as_str().expect("code")
        );
        let map: serde_json::Value =
            serde_json::from_str(module["source_map"].as_str().expect("source map"))
                .expect("map JSON");
        assert!(!map["mappings"].as_str().expect("mappings").is_empty());
    }
    let second = run();
    assert!(second.status.success());
    assert_eq!(
        parse_stdout_json(&second),
        output,
        "identical builds reuse identical assets"
    );

    let entry_asset = directory.join(
        output["build"]["entry_asset"]
            .as_str()
            .expect("entry asset"),
    );
    fs::write(&entry_asset, "tampered").expect("corrupt emitted module");
    let corrupted = run();
    assert!(!corrupted.status.success());
    assert!(String::from_utf8_lossy(&corrupted.stderr).contains("does not match this build"));
    assert_eq!(
        fs::read_to_string(&entry_asset).unwrap(),
        "tampered",
        "never overwrite a conflicting build"
    );
}

#[test]
fn frankenctl_react_client_build_rejects_missing_dependencies_before_publication() {
    let root = temp_path("frankenctl_react_missing_import", "dir");
    fs::create_dir(&root).expect("create project");
    let entry = root.join("entry.js");
    write_source(&entry, "import './missing.js';\n");
    let out_dir = root.join("dist");
    let report = root.join("build.json");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["react", "build", "--entry"])
        .arg(&entry)
        .args(["--target", "client", "--out-dir"])
        .arg(&out_dir)
        .arg("--out")
        .arg(&report)
        .output()
        .expect("execute missing-dependency build");
    assert!(!output.status.success());
    assert!(
        !out_dir.exists(),
        "failed graph capture must not publish assets"
    );
    assert!(
        !report.exists(),
        "failed graph capture must not claim a successful report"
    );
}

#[test]
fn frankenctl_react_hydration_build_publishes_paired_ssr_and_client_handoff() {
    let root = temp_path("frankenctl_react_hydration_graph", "dir");
    fs::create_dir(&root).expect("create project");
    let entry = root.join("entry.jsx");
    write_source(
        &entry,
        "import { label } from './label.js';\nexport default function App() { return <section data-hydrate=\"ok\">{label}</section>; }\n",
    );
    write_source(
        &root.join("label.js"),
        "export const label = 'Hydrated multi-file app';\n",
    );
    let out_dir = root.join("dist-hydration");
    let report = root.join("hydration-build.json");
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["react", "build", "--entry"])
            .arg(&entry)
            .args([
                "--target",
                "hydration",
                "--external",
                "react/jsx-runtime=https://example.test/react-runtime.mjs",
                "--external",
                "react-dom/client=https://example.test/react-dom-client.mjs",
                "--trace-id",
                "trace-react-build-hydration",
                "--decision-id",
                "decision-react-build-hydration",
                "--policy-id",
                "policy-react-build-hydration",
                "--out-dir",
            ])
            .arg(&out_dir)
            .arg("--out")
            .arg(&report)
            .output()
            .expect("execute hydration build")
    };

    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let output = parse_stdout_json(&first);
    assert_eq!(output["capability_id"], "react-hydration-handoff-artifacts");
    assert_eq!(output["support_status"], "gated_preview");
    assert_eq!(output["blocked"], false);
    assert_eq!(output["shipped"], false);
    assert_eq!(output["diagnostic"]["error_code"], "OK");
    assert_eq!(
        output["hydration_build"]["ssr"]["rendered_html"],
        "<section data-hydrate=\"ok\">Hydrated multi-file app</section>"
    );
    assert_eq!(
        output["hydration_build"]["client"]["modules"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
    let directory = PathBuf::from(output["build_directory"].as_str().expect("published path"));
    let index_html = fs::read_to_string(directory.join("index.html")).expect("index.html");
    let bootstrap = fs::read_to_string(directory.join("hydration-bootstrap.mjs"))
        .expect("hydration-bootstrap.mjs");
    assert!(index_html.contains("<section data-hydrate=\"ok\">Hydrated multi-file app</section>"));
    assert!(index_html.contains("__FRANKEN_HYDRATION_DATA__"));
    assert!(bootstrap.contains("hydrateRoot"));
    assert!(directory.join("import-map.json").is_file());
    assert!(directory.join("ssr-output.html").is_file());
    assert!(directory.join("hydration-manifest.json").is_file());

    let second = run();
    assert!(second.status.success());
    assert_eq!(parse_stdout_json(&second), output);

    // Missing required external provider for client half must fail closed before publishing.
    let bad_out = root.join("dist-bad");
    let missing_ext = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["react", "build", "--entry"])
        .arg(&entry)
        .args(["--target", "hydration", "--out-dir"])
        .arg(&bad_out)
        .output()
        .expect("execute hydration without external");
    assert!(!missing_ext.status.success());
    assert!(
        !bad_out.exists(),
        "failed hydration build must not publish partial directory"
    );
}

#[test]
fn frankenctl_react_cli_workflow_script_emits_expected_artifacts_and_routes() {
    let script =
        fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_react_cli_workflow.sh"))
            .expect("react cli workflow script should exist");

    assert!(script.contains("source \"${root_dir}/scripts/e2e/parser_deterministic_env.sh\""));
    assert!(script.contains("parser_frontier_bootstrap_env"));
    assert!(script.contains(
        "artifact_root=\"${FRANKENCTL_REACT_CLI_ARTIFACT_ROOT:-artifacts/frankenctl_react_cli_workflow}\""
    ));
    assert!(script.contains("run_manifest.json"));
    assert!(script.contains("events.jsonl"));
    assert!(script.contains("commands.txt"));
    assert!(script.contains("trace_ids.json"));
    assert!(script.contains("react_cli_contract.json"));
    assert!(script.contains("react_compile_report.json"));
    assert!(script.contains("react_build_report.json"));
    assert!(script.contains("doctor_input.json"));
    assert!(script.contains("support_bundle/index.json"));
    assert!(script.contains("support_bundle/preflight_report.json"));
    assert!(script.contains("support_bundle/onboarding_scorecard.json"));
    assert!(script.contains("support_bundle/rollout_decision_artifact.json"));
    assert!(script.contains("support_bundle/rollout_decision_packet.json"));
    assert!(script.contains("support_bundle/rollout_decision_summary.md"));
    assert!(script.contains("support_bundle/platform_risk_matrix.json"));
    assert!(script.contains("support_bundle/redaction_audit_report.json"));
    assert!(script.contains("support_bundle/leak_fixture_matrix.json"));
    assert!(script.contains("support_bundle/privacy_verdict_summary.md"));
    assert!(script.contains("support_bundle/frankenctl_doctor_report.json"));
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react contract")
    );
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react compile")
    );
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react build")
    );
    assert!(script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- doctor"));
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react --help")
    );
    assert!(script.contains("rch exec"));
    assert!(script.contains("falling back to local"));
    assert!(script.contains("usage: $0 [artifacts|check|test|clippy|ci]"));
}

#[test]
fn frankenctl_react_example_app_workflow_script_emits_expected_artifacts_and_routes() {
    let script = fs::read_to_string(
        repo_root().join("scripts/e2e/frankenctl_react_example_app_workflow.sh"),
    )
    .expect("react example-app workflow script should exist");

    assert!(script.contains("source \"${root_dir}/scripts/e2e/parser_deterministic_env.sh\""));
    assert!(script.contains("parser_frontier_bootstrap_env"));
    assert!(script.contains(
        "artifact_root=\"${FRANKENCTL_REACT_EXAMPLE_APP_ARTIFACT_ROOT:-artifacts/frankenctl_react_example_app_workflow}\""
    ));
    assert!(script.contains("scenario_id=\"bd-1lsy.10.12.3\""));
    assert!(script.contains("react_example_app_e2e_report.json"));
    assert!(script.contains("react_build_ssr_report.json"));
    assert!(script.contains("react_build_client_report.json"));
    assert!(script.contains("react_build_hydration_report.json"));
    assert!(script.contains("support_bundle/index.json"));
    assert!(script.contains("support_bundle/preflight_report.json"));
    assert!(script.contains("support_bundle/onboarding_scorecard.json"));
    assert!(script.contains("support_bundle/rollout_decision_artifact.json"));
    assert!(script.contains("support_bundle/rollout_decision_packet.json"));
    assert!(script.contains("support_bundle/rollout_decision_summary.md"));
    assert!(script.contains("support_bundle/platform_risk_matrix.json"));
    assert!(script.contains("support_bundle/redaction_audit_report.json"));
    assert!(script.contains("support_bundle/leak_fixture_matrix.json"));
    assert!(script.contains("support_bundle/privacy_verdict_summary.md"));
    assert!(script.contains("support_bundle/frankenctl_doctor_report.json"));
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react contract")
    );
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react compile")
    );
    assert!(script.contains(
        "cargo run -q -p frankenengine-engine --bin frankenctl -- react build --entry ${build_entry_path} --target ssr"
    ));
    assert!(script.contains(
        "cargo run -q -p frankenengine-engine --bin frankenctl -- react build --entry ${build_entry_path} --target client"
    ));
    assert!(script.contains(
        "cargo run -q -p frankenengine-engine --bin frankenctl -- react build --entry ${build_entry_path} --target hydration"
    ));
    assert!(script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- doctor"));
    assert!(
        script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- react --help")
    );
    assert!(script.contains("rch exec"));
    assert!(script.contains("falling back to local"));
    assert!(script.contains("usage: $0 [artifacts|check|test|clippy|ci]"));
}

#[test]
fn react_workflow_scripts_pin_support_bundle_index_replay_contract() {
    let cli_script =
        fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_react_cli_workflow.sh"))
            .expect("react cli workflow script should exist");
    assert!(cli_script.contains("support_index_path=\"${support_bundle_dir}/index.json\""));
    assert!(cli_script.contains("${candidate}/support_bundle/index.json"));
    assert!(cli_script.contains(
        "frankenctl React CLI workflow replay support bundle index: ${candidate}/support_bundle/index.json"
    ));
    assert!(cli_script.contains(r#"\"support_bundle_index\": \"${support_index_path}\""#));

    let example_script = fs::read_to_string(
        repo_root().join("scripts/e2e/frankenctl_react_example_app_workflow.sh"),
    )
    .expect("react example-app workflow script should exist");
    assert!(example_script.contains("support_index_path=\"${support_bundle_dir}/index.json\""));
    assert!(example_script.contains("${candidate}/support_bundle/index.json"));
    assert!(example_script.contains(
        "frankenctl React example-app workflow replay support bundle index: ${candidate}/support_bundle/index.json"
    ));
    assert!(example_script.contains(r#"\"support_bundle_index\": \"${support_index_path}\""#));
}

#[test]
fn frankenctl_cli_workflow_script_emits_trace_ids_artifact_contract() {
    let script = fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_cli_workflow.sh"))
        .expect("frankenctl cli workflow script should exist");

    assert!(script.contains("trace_ids_path=\"${run_dir}/trace_ids.json\""));
    assert!(script.contains("franken-engine.frankenctl.cli.workflow.trace-ids.v1"));
    assert!(script.contains(r#"\"trace_ids\": \"${trace_ids_path}\""#));
    assert!(script.contains(r#"\"doctor_input\": \"${doctor_input_path}\""#));
    assert!(script.contains("support_bundle_index: $support_index_path"));
    assert!(script.contains("support_bundle_root: $support_bundle_dir"));
    assert!(script.contains("trace_ids.json"));
    assert!(script.contains("write_trace_ids"));
}

#[test]
fn frankenctl_cli_workflow_script_emits_expected_artifacts_and_routes() {
    let script = fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_cli_workflow.sh"))
        .expect("frankenctl cli workflow script should exist");

    assert!(script.contains("source \"${root_dir}/scripts/e2e/parser_deterministic_env.sh\""));
    assert!(script.contains("parser_frontier_bootstrap_env"));
    assert!(script.contains(
        "artifact_root=\"${FRANKENCTL_CLI_ARTIFACT_ROOT:-artifacts/frankenctl_cli_workflow}\""
    ));
    assert!(script.contains("run_manifest.json"));
    assert!(script.contains("events.jsonl"));
    assert!(script.contains("commands.txt"));
    assert!(script.contains("trace_ids.json"));
    assert!(script.contains("doctor_input.json"));
    assert!(script.contains("support_bundle/index.json"));
    assert!(script.contains("support_bundle/preflight_report.json"));
    assert!(script.contains("support_bundle/onboarding_scorecard.json"));
    assert!(script.contains("support_bundle/rollout_decision_artifact.json"));
    assert!(script.contains("support_bundle/rollout_decision_packet.json"));
    assert!(script.contains("support_bundle/rollout_decision_summary.md"));
    assert!(script.contains("support_bundle/platform_risk_matrix.json"));
    assert!(script.contains("support_bundle/redaction_audit_report.json"));
    assert!(script.contains("support_bundle/leak_fixture_matrix.json"));
    assert!(script.contains("support_bundle/privacy_verdict_summary.md"));
    assert!(script.contains("support_bundle/frankenctl_doctor_report.json"));
    assert!(script.contains("cargo run -q -p frankenengine-engine --bin frankenctl -- doctor"));
    assert!(script.contains("rch exec"));
    assert!(script.contains("usage: $0 [artifacts|check|test|clippy|ci]"));
}

#[test]
fn frankenctl_cli_workflow_script_pins_replay_contract() {
    let script = fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_cli_workflow.sh"))
        .expect("frankenctl cli workflow script should exist");

    assert!(
        script.contains("explicit_replay_run_dir=\"${FRANKENCTL_CLI_WORKFLOW_REPLAY_RUN_DIR:-}\"")
    );
    assert!(script.contains("run_dir_is_complete()"));
    assert!(script.contains("replay_existing_run_dir()"));
    assert!(script.contains(
        "replay_command=\"FRANKENCTL_CLI_WORKFLOW_REPLAY_RUN_DIR=\\\"${run_dir}\\\" ./scripts/e2e/frankenctl_cli_workflow.sh ${mode}\""
    ));
    assert!(script.contains("if [[ -n \"${explicit_replay_run_dir}\" ]]; then"));
    assert!(script.contains("replay_existing_run_dir \"${explicit_replay_run_dir}\""));
    assert!(script.contains("exit 0"));
    assert!(script.contains(
        "frankenctl workflow replay could not use explicit run directory; explicit run directory is incomplete: ${candidate}"
    ));

    for required_path in [
        "${candidate}/run_manifest.json",
        "${candidate}/trace_ids.json",
        "${candidate}/events.jsonl",
        "${candidate}/commands.txt",
        "${candidate}/doctor_input.json",
        "${candidate}/step_logs/step_000.log",
        "${candidate}/support_bundle/index.json",
        "${candidate}/support_bundle/preflight_report.json",
        "${candidate}/support_bundle/onboarding_scorecard.json",
        "${candidate}/support_bundle/rollout_decision_artifact.json",
        "${candidate}/support_bundle/rollout_decision_packet.json",
        "${candidate}/support_bundle/rollout_decision_summary.md",
        "${candidate}/support_bundle/platform_risk_matrix.json",
        "${candidate}/support_bundle/redaction_audit_report.json",
        "${candidate}/support_bundle/leak_fixture_matrix.json",
        "${candidate}/support_bundle/privacy_verdict_summary.md",
        "${candidate}/support_bundle/frankenctl_doctor_report.json",
    ] {
        assert!(
            script.contains(required_path),
            "expected replay completeness check for {required_path}"
        );
    }

    for replay_output in [
        "frankenctl workflow replay manifest: ${candidate}/run_manifest.json",
        "frankenctl workflow replay trace ids: ${candidate}/trace_ids.json",
        "frankenctl workflow replay events: ${candidate}/events.jsonl",
        "frankenctl workflow replay commands: ${candidate}/commands.txt",
        "frankenctl workflow replay doctor input: ${candidate}/doctor_input.json",
        "frankenctl workflow replay first step log: ${candidate}/step_logs/step_000.log",
        "frankenctl workflow replay support bundle index: ${candidate}/support_bundle/index.json",
        "frankenctl workflow replay support bundle preflight: ${candidate}/support_bundle/preflight_report.json",
        "frankenctl workflow replay support bundle onboarding scorecard: ${candidate}/support_bundle/onboarding_scorecard.json",
        "frankenctl workflow replay support bundle rollout decision: ${candidate}/support_bundle/rollout_decision_artifact.json",
        "frankenctl workflow replay support bundle rollout decision packet: ${candidate}/support_bundle/rollout_decision_packet.json",
        "frankenctl workflow replay support bundle rollout decision summary: ${candidate}/support_bundle/rollout_decision_summary.md",
        "frankenctl workflow replay support bundle platform risk matrix: ${candidate}/support_bundle/platform_risk_matrix.json",
        "frankenctl workflow replay support bundle redaction audit: ${candidate}/support_bundle/redaction_audit_report.json",
        "frankenctl workflow replay support bundle leak fixture matrix: ${candidate}/support_bundle/leak_fixture_matrix.json",
        "frankenctl workflow replay support bundle privacy verdict summary: ${candidate}/support_bundle/privacy_verdict_summary.md",
        "frankenctl workflow replay support bundle doctor report: ${candidate}/support_bundle/frankenctl_doctor_report.json",
    ] {
        assert!(
            script.contains(replay_output),
            "expected replay output contract for {replay_output}"
        );
    }
}

#[test]
fn frankenctl_cli_workflow_script_fails_closed_on_rch_drift() {
    let script = fs::read_to_string(repo_root().join("scripts/e2e/frankenctl_cli_workflow.sh"))
        .expect("frankenctl cli workflow script should exist");

    assert!(script.contains("target_namespace=\"${mode}_$$\""));
    assert!(script.contains(
        "target_dir=\"${CARGO_TARGET_DIR:-${root_dir}/target_rch_frankenctl_cli_workflow_${target_namespace}}\""
    ));
    assert!(!script.contains(
        "target_dir=\"${CARGO_TARGET_DIR:-${root_dir}/target_rch_frankenctl_cli_workflow}\""
    ));
    assert!(
        script.contains("rch reported local fallback; refusing local execution for heavy command")
    );
    assert!(script.contains("rch output missing remote exit marker; failing closed"));
    assert!(script.contains("Failed to query daemon:.*running locally"));
    assert!(script.contains("Dependency preflight blocked remote execution"));
    assert!(script.contains("RCH-E326"));
    assert!(script.contains("(timeout-${rch_timeout_seconds}s)"));
    assert!(script.contains("(rch-exit=${status}; missing-remote-exit-marker)"));
    assert!(script.contains("(rch-exit=${status}; remote-exit=${remote_exit_code})"));
    assert!(script.contains("rch_recovered_success"));
    assert!(!script.contains("warning: missing remote exit marker"));
}

#[test]
fn pipeline_integration_verification_script_emits_expected_artifacts_and_routes() {
    let script =
        fs::read_to_string(repo_root().join("scripts/test_pipeline_integration_verification.sh"))
            .expect("pipeline integration verification script should exist");

    assert!(script.contains("source \"${root_dir}/scripts/e2e/parser_deterministic_env.sh\""));
    assert!(script.contains("parser_frontier_bootstrap_env"));
    assert!(script.contains("bead_id=\"bd-6a61n.7\""));
    assert!(script.contains("component=\"pipeline_integration_verification\""));
    assert!(script.contains(
        "toolchain_bin_dir=\"${RUSTUP_HOME:-${HOME}/.rustup}/toolchains/${toolchain}-x86_64-unknown-linux-gnu/bin\""
    ));
    assert!(script.contains(
        "artifact_root_input=\"${PIPELINE_INTEGRATION_VERIFICATION_ARTIFACT_ROOT:-artifacts/pipeline_integration_verification}\""
    ));
    assert!(script.contains("pipeline_verification.jsonl"));
    assert!(script.contains("run_manifest.json"));
    assert!(script.contains("events.jsonl"));
    assert!(script.contains("commands.txt"));
    assert!(script.contains("trace_ids.json"));
    assert!(script.contains("pipeline_verification_report.json"));
    assert!(script.contains("summary.md"));
    assert!(script.contains("specimens_dir"));
    assert!(script.contains("reports_dir"));
    assert!(script.contains("step_logs_dir"));
    assert!(script.contains("rch exec --require-remote -- env"));
    assert!(script.contains("\"PATH=${toolchain_bin_dir}:${PATH}\""));
    assert!(script.contains("cargo run -p frankenengine-engine --bin frankenctl --"));
    assert!(script.contains("extract_json_report_from_step_log()"));
    assert!(script.contains("rch_strip_ansi \"${log_path}\" >\"${stripped_log}\""));
    assert!(script.contains(
        "elif extract_json_report_from_step_log \"${step_log}\" \"${report_file}\"; then"
    ));
    assert!(script.contains("report_source=\"${step_log_rel}\""));
    assert_eq!(script.match_indices("\"name\":").count(), 21);
    assert!(script.contains("\"closure_mutation\""));
    assert!(script.contains("\"promise_resolve\""));
    assert!(script.contains(
        "--arg schema_version \"franken-engine.pipeline-integration-verification.manifest.v1\""
    ));
    assert!(script.contains(
        "--arg schema_version \"franken-engine.pipeline-integration-verification.report.v1\""
    ));
    assert!(script.contains("replay_command: $replay_command"));
}

#[test]
fn pipeline_integration_verification_script_fails_closed_on_rch_drift() {
    let script =
        fs::read_to_string(repo_root().join("scripts/test_pipeline_integration_verification.sh"))
            .expect("pipeline integration verification script should exist");

    assert!(script.contains("rch is required for pipeline integration verification"));
    assert!(script.contains("jq is required for pipeline integration verification"));
    assert!(script.contains("Remote command finished: exit="));
    assert!(script.contains("rch reported local fallback"));
    assert!(script.contains("frankenctl run exited with an error"));
    assert!(script.contains("missing or invalid report json"));
    assert!(script.contains("if [[ \"${fail_count}\" -gt 0 || \"${error_count}\" -gt 0 ]]; then"));
    assert!(script.contains("exit 1"));
}

#[test]
fn pipeline_integration_verification_replay_script_pins_artifact_contract() {
    let script = fs::read_to_string(
        repo_root().join("scripts/e2e/pipeline_integration_verification_replay.sh"),
    )
    .expect("pipeline integration verification replay script should exist");

    assert!(
        script
            .contains("explicit_run_dir=\"${PIPELINE_INTEGRATION_VERIFICATION_REPLAY_RUN_DIR:-}\"")
    );
    assert!(script.contains("run_dir_is_complete()"));
    assert!(script.contains("if [[ -z \"${explicit_run_dir}\" ]]; then"));
    assert!(script.contains(
        "\"${root_dir}/scripts/test_pipeline_integration_verification.sh\" || main_exit=$?"
    ));
    assert!(script.contains("if run_dir_is_complete \"${explicit_run_dir}\"; then"));
    assert!(script.contains(
        "pipeline integration verification replay explicit run directory is incomplete: ${explicit_run_dir}"
    ));

    for required_path in [
        "${candidate}/run_manifest.json",
        "${candidate}/events.jsonl",
        "${candidate}/commands.txt",
        "${candidate}/trace_ids.json",
        "${candidate}/pipeline_verification_report.json",
        "${candidate}/pipeline_verification.jsonl",
        "${candidate}/summary.md",
        "${candidate}/reports",
        "${candidate}/step_logs",
    ] {
        assert!(
            script.contains(required_path),
            "expected replay completeness check for {required_path}"
        );
    }

    for replay_output in [
        "[pipeline-integration-verification] latest manifest: ${latest_run_dir}/run_manifest.json",
        "[pipeline-integration-verification] latest trace ids: ${latest_run_dir}/trace_ids.json",
        "[pipeline-integration-verification] latest events: ${latest_run_dir}/events.jsonl",
        "[pipeline-integration-verification] latest commands: ${latest_run_dir}/commands.txt",
        "[pipeline-integration-verification] latest jsonl log: ${latest_run_dir}/pipeline_verification.jsonl",
        "[pipeline-integration-verification] latest report: ${latest_run_dir}/pipeline_verification_report.json",
        "[pipeline-integration-verification] latest summary: ${latest_run_dir}/summary.md",
        "[pipeline-integration-verification] first step log: ${first_step_log_path}",
    ] {
        assert!(
            script.contains(replay_output),
            "expected replay output contract for {replay_output}"
        );
    }
}

#[test]
fn frankenctl_compile_then_verify_compile_artifact_round_trip() {
    let source_path = temp_path("frankenctl_compile_source", "js");
    let artifact_path = temp_path("frankenctl_compile_artifact", "json");
    let verify_report_path = temp_path("frankenctl_compile_verify_report", "json");
    write_source(&source_path, "const answer = 40 + 2;\n");

    let compile_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--out",
            artifact_path
                .to_str()
                .expect("artifact path should be valid utf8"),
            "--goal",
            "script",
            "--trace-id",
            "trace-cli-compile",
            "--decision-id",
            "decision-cli-compile",
            "--policy-id",
            "policy-cli-compile",
        ])
        .output()
        .expect("compile command should execute");

    assert!(
        compile_output.status.success(),
        "compile failed with stderr={}",
        String::from_utf8_lossy(&compile_output.stderr)
    );
    let compile_json = parse_stdout_json(&compile_output);
    assert_eq!(
        compile_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );
    assert_eq!(compile_json["trace_id"].as_str(), Some("trace-cli-compile"));
    assert_eq!(
        compile_json["decision_id"].as_str(),
        Some("decision-cli-compile")
    );
    assert_eq!(
        compile_json["policy_id"].as_str(),
        Some("policy-cli-compile")
    );
    assert_eq!(compile_json["parse_goal"].as_str(), Some("script"));
    assert_eq!(
        compile_json["artifact_path"].as_str(),
        artifact_path.to_str()
    );
    assert_eq!(
        compile_json["source_ingestion"]["source_language"].as_str(),
        Some("javascript")
    );
    assert_eq!(
        compile_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(false)
    );
    assert_eq!(
        compile_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        compile_json["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        compile_json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );

    let artifact_bytes = fs::read(&artifact_path).expect("compile artifact should exist");
    let artifact_json: serde_json::Value =
        serde_json::from_slice(&artifact_bytes).expect("artifact should be valid json");
    assert_eq!(
        artifact_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.compile-artifact.v1")
    );
    assert_eq!(
        artifact_json["source_ingestion"]["source_language"].as_str(),
        Some("javascript")
    );
    assert_eq!(
        artifact_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(false)
    );

    let verify_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "compile-artifact",
            "--input",
            artifact_path
                .to_str()
                .expect("artifact path should be valid utf8"),
            "--output",
            verify_report_path
                .to_str()
                .expect("verify report path should be valid utf8"),
        ])
        .output()
        .expect("verify command should execute");

    assert!(
        verify_output.status.success(),
        "verify failed with stderr={}",
        String::from_utf8_lossy(&verify_output.stderr)
    );
    let verify_json = parse_stdout_json(&verify_output);
    assert_eq!(
        verify_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );
    assert_eq!(verify_json["trace_id"].as_str(), Some("trace-cli-compile"));
    assert_eq!(
        verify_json["decision_id"].as_str(),
        Some("decision-cli-compile")
    );
    assert_eq!(
        verify_json["policy_id"].as_str(),
        Some("policy-cli-compile")
    );
    assert_eq!(verify_json["passed"].as_bool(), Some(true));
    assert_eq!(verify_json["errors"].as_array().map(Vec::len), Some(0));
    assert_eq!(
        verify_json["report_path"].as_str(),
        verify_report_path.to_str()
    );
    assert_eq!(
        verify_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    let verify_report_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&verify_report_path).expect("verify report should be written"),
    )
    .expect("verify report should parse");
    assert_eq!(verify_report_json, verify_json);

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
    let _ = fs::remove_file(verify_report_path);
}

#[test]
fn frankenctl_compile_normalizes_typescript_input() {
    let source_path = temp_path("frankenctl_compile_source_ts", "ts");
    let artifact_path = temp_path("frankenctl_compile_artifact_ts", "json");
    write_source(&source_path, "const answer: number = 40 + 2;\n");

    let compile_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--out",
            artifact_path
                .to_str()
                .expect("artifact path should be valid utf8"),
            "--goal",
            "script",
            "--trace-id",
            "trace-cli-compile-ts",
            "--decision-id",
            "decision-cli-compile-ts",
            "--policy-id",
            "policy-cli-compile-ts",
        ])
        .output()
        .expect("compile command should execute");

    assert!(
        compile_output.status.success(),
        "compile failed with stderr={}",
        String::from_utf8_lossy(&compile_output.stderr)
    );
    let compile_json = parse_stdout_json(&compile_output);
    assert_eq!(
        compile_json["source_ingestion"]["source_language"].as_str(),
        Some("typescript")
    );
    assert_eq!(
        compile_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );
    assert!(
        compile_json["source_ingestion"]["ts_decision_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );

    let artifact_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&artifact_path).expect("artifact should exist"))
            .expect("artifact should be valid json");
    assert_eq!(
        artifact_json["source_ingestion"]["source_language"].as_str(),
        Some("typescript")
    );
    assert_eq!(
        artifact_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );
    assert_ne!(
        artifact_json["source_ingestion"]["original_source_hash"],
        artifact_json["source_ingestion"]["normalized_source_hash"]
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
}

#[test]
fn bd_8yhg4_frankenctl_run_writes_exact_evidence_chain_report() {
    let source_path = temp_path("frankenctl_run_source", "js");
    let report_path = temp_path("frankenctl_run_report", "json");
    write_source(&source_path, "let value = 2 + 3;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "ext-cli-run",
            "--goal",
            "script",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("run command should execute");

    assert!(
        output.status.success(),
        "run failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.run.v2")
    );
    assert_eq!(stdout_json["extension_id"].as_str(), Some("ext-cli-run"));
    assert!(stdout_json["trace_id"].as_str().is_some());
    assert!(stdout_json["decision_id"].as_str().is_some());
    assert_eq!(stdout_json["policy_id"].as_str(), Some("default-policy"));
    assert_eq!(
        stdout_json["source_ingestion"]["source_language"].as_str(),
        Some("javascript")
    );
    assert_eq!(
        stdout_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(false)
    );
    assert_eq!(
        stdout_json["lane"].as_str(),
        Some("baseline_deterministic_profile")
    );
    assert_eq!(
        stdout_json["lane_reason"].as_str(),
        Some("default_deterministic_profile")
    );
    assert!(stdout_json["containment_action"].as_str().is_some());
    assert_eq!(
        stdout_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        stdout_json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );

    let report_bytes = fs::read(&report_path).expect("run report should be written");
    let report_json: serde_json::Value =
        serde_json::from_slice(&report_bytes).expect("report should parse as json");
    assert_eq!(report_json["extension_id"].as_str(), Some("ext-cli-run"));
    assert_eq!(report_json["policy_id"].as_str(), Some("default-policy"));
    assert_eq!(
        report_json["lane"].as_str(),
        Some("baseline_deterministic_profile")
    );
    assert_eq!(
        report_json["lane_reason"].as_str(),
        Some("default_deterministic_profile")
    );
    assert_eq!(
        report_json["source_ingestion"]["source_language"].as_str(),
        Some("javascript")
    );
    assert_eq!(
        report_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(false)
    );
    assert_eq!(
        report_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert!(
        report_json.get("evidence_verification_identity").is_none(),
        "a claimant-controlled run report must not serialize its own trust root"
    );
    let chain_artifact: EvidenceChainArtifact =
        serde_json::from_value(report_json["evidence_chain_artifact"].clone())
            .expect("run report should carry the exact evidence chain artifact");
    let ledger_id = report_json["evidence_ledger_id"]
        .as_str()
        .expect("run report should expose its evidence ledger id");
    assert_eq!(chain_artifact.receipt.ledger_id, ledger_id);
    assert_eq!(
        chain_artifact.receipt.run_id,
        report_json["trace_id"]
            .as_str()
            .expect("run report should expose its trace id")
    );
    assert!(
        report_json["evidence_chain_instance_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(
        !chain_artifact
            .receipt
            .signed_envelope()
            .producer_id
            .is_empty(),
        "the artifact must expose signer coordinates for external registry lookup"
    );
    assert_eq!(
        report_json["evidence_chain_head"].as_str(),
        Some(chain_artifact.receipt.head_chain_hash.as_str())
    );
    assert_eq!(
        report_json["evidence_entries"].as_u64(),
        Some(chain_artifact.entries.len() as u64)
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn bd_8yhg4_frankenctl_run_emits_exact_uncommitted_chain_on_close_failure() {
    let source_path = temp_path("frankenctl_run_failure_chain_source", "js");
    let report_path = temp_path("frankenctl_run_failure_chain_report", "json");
    write_source(&source_path, "const answer = 40 + 2; answer;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "bd-8yhg4-cli-close-failure",
            "--cell-close-budget-ms",
            "1",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("run command should execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "close failure must be nonzero; stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.orchestration-failure.v1")
    );
    assert_eq!(stdout_json["command"].as_str(), Some("run"));
    assert_eq!(stdout_json["exit_code"].as_i64(), Some(2));
    assert_eq!(
        stdout_json["evidence_chain_next_sequence"].as_u64(),
        Some(0)
    );
    assert!(stdout_json["evidence_chain_head"].is_null());
    assert!(
        stdout_json["error"]
            .as_str()
            .is_some_and(|message| message.contains("remains uncommitted"))
    );

    let staged: UncommittedEvidenceChainEvidence =
        serde_json::from_value(stdout_json["uncommitted_evidence_chain"].clone())
            .expect("failure report must carry the exact staged evidence");
    assert_eq!(staged.commit_state, EvidenceChainCommitState::Uncommitted);
    assert_eq!(
        staged.artifact.receipt.ledger_id,
        stdout_json["evidence_ledger_id"]
            .as_str()
            .expect("failure report must expose its ledger id")
    );
    assert_eq!(
        staged.artifact.receipt.run_id,
        stdout_json["trace_id"]
            .as_str()
            .expect("failure report must expose its trace id")
    );
    assert!(!staged.artifact.entries.is_empty());

    let file_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&report_path).expect("failure report should be written to --out"),
    )
    .expect("failure report file should parse");
    assert_eq!(file_json, stdout_json);

    let unwritable_report_path = source_path.join("failure-report.json");
    let fallback_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "bd-8yhg4-cli-close-failure-fallback",
            "--cell-close-budget-ms",
            "1",
            "--out",
            unwritable_report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("run command with unwritable --out should execute");
    assert_eq!(fallback_output.status.code(), Some(2));
    let fallback_json = parse_stdout_json(&fallback_output);
    assert!(fallback_json["report_path"].is_null());
    assert!(
        fallback_json["report_write_error"]
            .as_str()
            .is_some_and(|message| message.contains("failed to create"))
    );
    assert!(
        fallback_json["uncommitted_evidence_chain"]["artifact"]["entries"]
            .as_array()
            .is_some_and(|entries| !entries.is_empty()),
        "stdout fallback must retain the exact artifact when --out cannot be written"
    );

    let zero_budget_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "bd-8yhg4-cli-zero-close-budget",
            "--cell-close-budget-ms",
            "0",
        ])
        .output()
        .expect("zero-budget command should execute");
    assert_eq!(zero_budget_output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&zero_budget_output.stderr)
            .contains("--cell-close-budget-ms must be at least 1")
    );
}

#[test]
fn bd_8yhg4_agent_sandbox_emits_the_verified_exact_chain_artifact() {
    let source_path = temp_path("frankenctl_agent_sandbox_chain_source", "js");
    let manifest_path = temp_path("frankenctl_agent_sandbox_chain_manifest", "json");
    write_source(&source_path, "const answer = 40 + 2; answer;\n");
    let manifest = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "bd-8yhg4-agent",
        "tool_grants": [],
        "denied_capability_tags": [],
        "acknowledge_unfiltered_network": false,
        "metadata": {}
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("manifest serializes"),
    )
    .expect("manifest writes");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "agent-sandbox",
            "--manifest",
            manifest_path
                .to_str()
                .expect("manifest path should be valid utf8"),
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
        ])
        .output()
        .expect("agent-sandbox command should execute");

    assert!(
        output.status.success(),
        "agent-sandbox failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output_json = parse_stdout_json(&output);
    assert_eq!(
        output_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.agent-sandbox.v2")
    );
    let chain_artifact: EvidenceChainArtifact =
        serde_json::from_value(output_json["evidence_chain_artifact"].clone())
            .expect("agent-sandbox should emit its exact chain artifact");
    assert_eq!(
        output_json["evidence_ledger_id"].as_str(),
        Some(chain_artifact.receipt.ledger_id.as_str())
    );
    assert_eq!(
        output_json["evidence_chain_head"].as_str(),
        Some(chain_artifact.receipt.head_chain_hash.as_str())
    );
    assert_eq!(
        output_json["report"]["trace_id"].as_str(),
        Some(chain_artifact.receipt.run_id.as_str())
    );
    assert!(
        output_json["evidence_chain_instance_id"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
    );
    assert!(!chain_artifact.entries.is_empty());
}

#[test]
fn bd_8yhg4_agent_sandbox_emits_uncommitted_chain_on_close_failure() {
    let source_path = temp_path("frankenctl_agent_sandbox_failure_source", "js");
    let manifest_path = temp_path("frankenctl_agent_sandbox_failure_manifest", "json");
    let report_path = temp_path("frankenctl_agent_sandbox_failure_report", "json");
    write_source(&source_path, "const answer = 40 + 2; answer;\n");
    let manifest = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "bd-8yhg4-agent-failure",
        "tool_grants": [],
        "denied_capability_tags": [],
        "acknowledge_unfiltered_network": false,
        "metadata": {}
    });
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).expect("manifest serializes"),
    )
    .expect("manifest writes");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "agent-sandbox",
            "--manifest",
            manifest_path
                .to_str()
                .expect("manifest path should be valid utf8"),
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--cell-close-budget-ms",
            "1",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("agent-sandbox failure command should execute");

    assert_eq!(output.status.code(), Some(2));
    let output_json = parse_stdout_json(&output);
    assert_eq!(output_json["command"].as_str(), Some("agent-sandbox"));
    assert!(
        output_json["error"]
            .as_str()
            .is_some_and(|message| message.starts_with("agent-sandbox failed for"))
    );
    assert_eq!(
        output_json["uncommitted_evidence_chain"]["commit_state"].as_str(),
        Some("uncommitted")
    );
    assert!(
        output_json["uncommitted_evidence_chain"]["artifact"]["entries"]
            .as_array()
            .is_some_and(|entries| !entries.is_empty())
    );
    let file_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&report_path).expect("agent-sandbox failure report should be written"),
    )
    .expect("agent-sandbox failure report should parse");
    assert_eq!(file_json, output_json);
}

#[test]
fn frankenctl_run_accepts_hashbang_javascript_and_reports_normalization() {
    let source_path = temp_path("frankenctl_run_hashbang_source", "js");
    let report_path = temp_path("frankenctl_run_hashbang_report", "json");
    write_source(
        &source_path,
        "#! /usr/bin/env node\n\"use strict\";\nlet value = 2 + 3;\n",
    );

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "ext-cli-run-hashbang",
            "--goal",
            "script",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("run command should execute");

    assert!(
        output.status.success(),
        "hashbang run failed with status={:?}\nstdout={}\nstderr={}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["source_ingestion"]["source_language"].as_str(),
        Some("javascript")
    );
    assert_eq!(
        stdout_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );
    assert_ne!(
        stdout_json["source_ingestion"]["original_source_hash"],
        stdout_json["source_ingestion"]["normalized_source_hash"]
    );
    assert_eq!(
        stdout_json["extension_id"].as_str(),
        Some("ext-cli-run-hashbang")
    );

    let report_bytes = fs::read(&report_path).expect("hashbang run report should be written");
    let report_json: serde_json::Value =
        serde_json::from_slice(&report_bytes).expect("hashbang report should parse as json");
    assert_eq!(
        report_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );
    assert_eq!(
        report_json["extension_id"].as_str(),
        Some("ext-cli-run-hashbang")
    );
}

#[test]
fn frankenctl_run_normalizes_inline_typescript_input() {
    let source_path = temp_path("frankenctl_run_source_ts", "js");
    let report_path = temp_path("frankenctl_run_report_ts", "json");
    write_source(&source_path, "const value: number = 2 + 3;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "ext-cli-run-ts",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
        ])
        .output()
        .expect("run command should execute");

    assert!(
        output.status.success(),
        "run failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["source_ingestion"]["source_language"].as_str(),
        Some("typescript")
    );
    assert_eq!(
        stdout_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );
    assert!(
        stdout_json["source_ingestion"]["ts_decision_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );

    let report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).expect("run report should be written"))
            .expect("report should parse as json");
    assert_eq!(
        report_json["source_ingestion"]["source_language"].as_str(),
        Some("typescript")
    );
    assert_eq!(
        report_json["source_ingestion"]["normalization_applied"].as_bool(),
        Some(true)
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn bd_8yhg4_frankenctl_run_explain_indexes_evidence_chain_receipt() {
    let source_path = temp_path("frankenctl_run_explain_source", "js");
    let report_path = temp_path("frankenctl_run_explain_report", "json");
    let bundle_path = temp_path("frankenctl_run_explain_bundle", "json");
    let rendered_json_path = temp_path("frankenctl_run_explain_rendered", "json");
    write_source(&source_path, "let answer = 40 + 2; answer;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path
                .to_str()
                .expect("source path should be valid utf8"),
            "--extension-id",
            "ext-cli-run-explain",
            "--out",
            report_path
                .to_str()
                .expect("report path should be valid utf8"),
            "--explain",
            bundle_path
                .to_str()
                .expect("bundle path should be valid utf8"),
        ])
        .output()
        .expect("run command should execute");

    assert!(
        output.status.success(),
        "run --explain failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["explain_bundle_path"].as_str(),
        bundle_path.to_str()
    );

    let bundle_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&bundle_path).expect("explain bundle should be written"))
            .expect("explain bundle should parse as json");
    assert_eq!(bundle_json["run_id"], stdout_json["trace_id"]);
    assert!(
        bundle_json["artifacts"].get("run-report").is_some(),
        "run-report artifact should be indexed"
    );
    assert_eq!(
        bundle_json["artifacts"]["run-report"]["schema_id"].as_str(),
        Some("franken-engine.frankenctl.run.v2")
    );
    assert_eq!(
        bundle_json["artifacts"]["run-report"]["metadata"]["origin_schema"].as_str(),
        Some("franken-engine.frankenctl.run.v2")
    );
    assert!(
        bundle_json["artifacts"].get("action-decision").is_some(),
        "action-decision artifact should be indexed"
    );
    assert!(
        bundle_json["artifacts"]
            .get("evidence-chain-receipt")
            .is_some(),
        "signed evidence-chain receipt should be indexed"
    );
    assert!(
        bundle_json["links"]
            .as_array()
            .is_some_and(|links| links.len() >= 3),
        "explain bundle should include navigation links"
    );

    let summary_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "explain",
            bundle_path
                .to_str()
                .expect("bundle path should be valid utf8"),
        ])
        .output()
        .expect("explain command should execute");
    assert!(
        summary_output.status.success(),
        "explain summary failed with stderr={}",
        String::from_utf8_lossy(&summary_output.stderr)
    );
    let summary = String::from_utf8(summary_output.stdout).expect("summary should be utf8");
    assert!(summary.contains("runtime explain bundle:"));
    assert!(summary.contains("content_hash:"));
    assert!(summary.contains("artifacts:"));

    let json_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "explain",
            bundle_path
                .to_str()
                .expect("bundle path should be valid utf8"),
            "--format",
            "json",
            "--out",
            rendered_json_path
                .to_str()
                .expect("rendered json path should be valid utf8"),
        ])
        .output()
        .expect("explain json command should execute");
    assert!(
        json_output.status.success(),
        "explain json failed with stderr={}",
        String::from_utf8_lossy(&json_output.stderr)
    );
    let rendered_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&rendered_json_path).expect("rendered bundle should be written"),
    )
    .expect("rendered bundle should parse as json");
    assert_eq!(rendered_json, bundle_json);
}

#[test]
fn frankenctl_run_preserves_exception_completion_values() {
    for (specimen_id, source, expected_execution_value) in [
        (
            "try_catch",
            "let r; try { throw 'err'; } catch(e) { r = e; } r;\n",
            "err",
        ),
        (
            "try_finally",
            "let x = 0; try { x = 1; } finally { x = 2; } x;\n",
            "2",
        ),
    ] {
        let source_path = temp_path(&format!("frankenctl_run_{specimen_id}_source"), "js");
        let report_path = temp_path(&format!("frankenctl_run_{specimen_id}_report"), "json");
        write_source(&source_path, source);

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args([
                "run",
                "--input",
                source_path
                    .to_str()
                    .expect("source path should be valid utf8"),
                "--extension-id",
                &format!("ext-cli-{specimen_id}"),
                "--goal",
                "script",
                "--out",
                report_path
                    .to_str()
                    .expect("report path should be valid utf8"),
            ])
            .output()
            .expect("run command should execute");

        assert!(
            output.status.success(),
            "run failed for `{specimen_id}` with stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );

        let stdout_json = parse_stdout_json(&output);
        assert_eq!(
            stdout_json["execution_value"].as_str(),
            Some(expected_execution_value),
            "stdout execution value mismatch for `{specimen_id}`"
        );

        let report_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&report_path).expect("run report should be written"))
                .expect("report should parse as json");
        assert_eq!(
            report_json["execution_value"].as_str(),
            Some(expected_execution_value),
            "report execution value mismatch for `{specimen_id}`"
        );

        let _ = fs::remove_file(source_path);
        let _ = fs::remove_file(report_path);
    }
}

#[test]
fn frankenctl_replay_run_explicitly_compares_traces_without_divergence() {
    let trace_path = temp_path("frankenctl_replay_trace", "json");
    let replay_report_path = temp_path("frankenctl_replay_report", "json");

    let mut trace = NondeterminismTrace::new("session-cli-replay");
    trace.capture(
        NondeterminismSource::LaneSelectionRandom,
        vec![7],
        1,
        "integration-test",
    );
    trace.capture(
        NondeterminismSource::TimerRead,
        vec![1, 2, 3],
        2,
        "integration-test",
    );
    trace.finalise(3);

    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap())
        .expect("trace file should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path
                .to_str()
                .expect("trace path should be valid utf8"),
            "--compare-trace",
            trace_path
                .to_str()
                .expect("trace path should be valid utf8"),
            "--mode",
            "strict",
            "--out",
            replay_report_path
                .to_str()
                .expect("replay report path should be valid utf8"),
        ])
        .output()
        .expect("replay command should execute");

    assert!(
        output.status.success(),
        "replay failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_json = parse_stdout_json(&output);
    assert_eq!(
        stdout_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );
    assert_eq!(
        stdout_json["trace_id"].as_str(),
        Some("frankenctl-replay-trace-session-cli-replay")
    );
    assert_eq!(
        stdout_json["decision_id"].as_str(),
        Some("frankenctl-replay-decision-session-cli-replay")
    );
    assert_eq!(
        stdout_json["policy_id"].as_str(),
        Some("frankenctl.replay.strict.v1")
    );
    assert_eq!(stdout_json["mode"].as_str(), Some("strict"));
    assert_eq!(stdout_json["event_count"].as_u64(), Some(2));
    assert_eq!(stdout_json["divergence_count"].as_u64(), Some(0));
    assert_eq!(stdout_json["critical_divergences"].as_u64(), Some(0));
    assert_eq!(stdout_json["complete"].as_bool(), Some(true));
    assert_eq!(stdout_json["replay_kind"].as_str(), Some("trace_compare"));
    assert_eq!(
        stdout_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );

    let report_bytes = fs::read(&replay_report_path).expect("replay report should be written");
    let report_json: serde_json::Value =
        serde_json::from_slice(&report_bytes).expect("replay report should parse as json");
    assert_eq!(
        report_json["trace_id"].as_str(),
        Some("frankenctl-replay-trace-session-cli-replay")
    );
    assert_eq!(
        report_json["session_id"].as_str(),
        Some("session-cli-replay")
    );

    let _ = fs::remove_file(trace_path);
    let _ = fs::remove_file(replay_report_path);
}

#[test]
fn frankenctl_run_report_reexecutes_javascript_and_detects_source_and_policy_divergence() {
    let source_path = temp_path("frankenctl_reexecution_source", "js");
    let run_report_path = temp_path("frankenctl_reexecution_run", "json");
    let replay_report_path = temp_path("frankenctl_reexecution_replay", "json");
    let changed_source_report_path = temp_path("frankenctl_reexecution_changed_source", "json");
    let changed_policy_report_path = temp_path("frankenctl_reexecution_changed_policy", "json");
    write_source(&source_path, "const answer = 40 + 2;\n");

    let run = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path.to_str().expect("source path should be utf8"),
            "--extension-id",
            "reexecution-integration",
            "--out",
            run_report_path
                .to_str()
                .expect("run report path should be utf8"),
        ])
        .output()
        .expect("run command should execute");
    assert!(
        run.status.success(),
        "run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let run_report_bytes = fs::read(&run_report_path).expect("run report should be written");
    let run_report: serde_json::Value =
        serde_json::from_slice(&run_report_bytes).expect("run report should be valid json");
    assert_eq!(
        run_report["replay_input"]["source"].as_str(),
        Some("const answer = 40 + 2;\n")
    );
    // The replay input names the executed IR3 hash in hex; the witness
    // carries the same 32 bytes as a JSON array.
    let executed_ir3_hash_hex: String = run_report["ir4_witness"]["executed_ir3_hash"]
        .as_array()
        .expect("witness IR3 hash is a byte array")
        .iter()
        .map(|byte| format!("{:02x}", byte.as_u64().expect("hash byte")))
        .collect();
    assert_eq!(executed_ir3_hash_hex.len(), 64);
    assert_eq!(
        run_report["replay_input"]["ir3_hash"].as_str(),
        Some(executed_ir3_hash_hex.as_str())
    );
    assert!(run_report["replay_input"]["randomness_transcript"].is_object());

    let replay = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            run_report_path
                .to_str()
                .expect("run report path should be utf8"),
            "--mode",
            "strict",
            "--out",
            replay_report_path
                .to_str()
                .expect("replay report path should be utf8"),
        ])
        .output()
        .expect("replay command should execute");
    assert!(
        replay.status.success(),
        "re-execution failed: stdout={} stderr={}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_json = parse_stdout_json(&replay);
    assert_eq!(replay_json["replay_kind"].as_str(), Some("reexecution"));
    assert_eq!(replay_json["ir3_hash_match"].as_bool(), Some(true));
    assert_eq!(
        replay_json["unsigned_execution_content_match"].as_bool(),
        Some(true)
    );
    assert_eq!(
        replay_json["randomness_transcript_match"].as_bool(),
        Some(true)
    );
    assert_eq!(replay_json["divergence_count"].as_u64(), Some(0));

    let mut changed_source = run_report.clone();
    changed_source["replay_input"]["source"] =
        serde_json::Value::String("const answer = 40 + 3;\n".to_string());
    fs::write(
        &changed_source_report_path,
        serde_json::to_vec_pretty(&changed_source).unwrap(),
    )
    .expect("changed-source report should write");
    let changed_source_replay = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            changed_source_report_path.to_str().unwrap(),
            "--mode",
            "strict",
        ])
        .output()
        .expect("changed-source replay should execute");
    assert!(!changed_source_replay.status.success());
    assert!(
        String::from_utf8_lossy(&changed_source_replay.stderr)
            .contains("strict re-execution divergence")
    );

    let mut changed_policy = run_report;
    changed_policy["replay_input"]["policy_id"] =
        serde_json::Value::String("different-policy".to_string());
    fs::write(
        &changed_policy_report_path,
        serde_json::to_vec_pretty(&changed_policy).unwrap(),
    )
    .expect("changed-policy report should write");
    let changed_policy_replay = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            changed_policy_report_path.to_str().unwrap(),
            "--mode",
            "strict",
        ])
        .output()
        .expect("changed-policy replay should execute");
    assert!(!changed_policy_replay.status.success());
    assert!(
        String::from_utf8_lossy(&changed_policy_replay.stderr)
            .contains("policy_id differs between report and replay input")
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(run_report_path);
    let _ = fs::remove_file(replay_report_path);
    let _ = fs::remove_file(changed_source_report_path);
    let _ = fs::remove_file(changed_policy_report_path);
}

/// Timer callbacks are folded into a bounded commitment, but the signed
/// witness and strict re-execution must still bind that complete commitment.
#[test]
fn frankenctl_replay_rejects_forged_or_removed_timer_commitment_bd_9vouw_76() {
    use frankenengine_engine::ir_contract::Ir4Module;

    let source_path = temp_path("frankenctl_timer_witness_source", "js");
    let report_path = temp_path("frankenctl_timer_witness_report", "json");
    write_source(
        &source_path,
        "let count = 0; const timer = setInterval(() => { \
         count += 1; if (count === 32) { clearInterval(timer); console.log(count); } \
         }, 1);",
    );
    let run = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("run")
        .arg("--input")
        .arg(&source_path)
        .args(["--extension-id", "timer-witness-reexecution", "--out"])
        .arg(&report_path)
        .output()
        .expect("timer run should execute");
    assert!(
        run.status.success(),
        "timer run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    let witness: Ir4Module = serde_json::from_value(report["ir4_witness"].clone()).unwrap();
    assert_ne!(
        witness.events.last().unwrap().payload_hash,
        ContentHash::compute(b""),
        "a completed timer run must seal its nonempty callback commitment"
    );

    let replay = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["replay", "run", "--trace"])
        .arg(&report_path)
        .args(["--mode", "strict"])
        .output()
        .expect("timer replay should execute");
    assert!(
        replay.status.success(),
        "timer replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&replay.stdout),
        String::from_utf8_lossy(&replay.stderr)
    );
    assert_eq!(
        parse_stdout_json(&replay)["unsigned_execution_content_match"].as_bool(),
        Some(true)
    );

    for mutation in ["forged", "removed"] {
        let mut changed_witness = witness.clone();
        if mutation == "forged" {
            changed_witness.events.last_mut().unwrap().payload_hash =
                ContentHash::compute(b"forged timer callback commitment");
        } else {
            changed_witness.events.pop().unwrap();
        }
        // Change both copies and recompute their hashes: detecting a mismatch
        // between the report and its replay input would not prove replay
        // validates the folded callbacks. Actual re-execution must disagree.
        let encoded = serde_json::to_value(&changed_witness).unwrap();
        let hash = serde_json::Value::String(changed_witness.content_hash().to_hex());
        let mut tampered = report.clone();
        tampered["ir4_witness"] = encoded.clone();
        tampered["ir4_witness_hash"] = hash.clone();
        tampered["replay_input"]["unsigned_execution_content"]["ir4_witness"] = encoded;
        tampered["replay_input"]["unsigned_execution_content"]["ir4_witness_hash"] = hash;

        let tampered_path = temp_path(&format!("frankenctl_timer_witness_{mutation}"), "json");
        fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
        let replay = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["replay", "run", "--trace"])
            .arg(&tampered_path)
            .args(["--mode", "strict"])
            .output()
            .expect("tampered timer replay should execute");
        assert!(
            !replay.status.success(),
            "{mutation} timer commitment replayed"
        );
        assert!(
            String::from_utf8_lossy(&replay.stderr)
                .contains("re-executed unsigned execution content differs"),
            "tamper must be rejected by live re-execution: {}",
            String::from_utf8_lossy(&replay.stderr)
        );
        let _ = fs::remove_file(tampered_path);
    }
    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_replay_trace_without_compare_is_not_a_run_report() {
    let trace_path = temp_path("frankenctl_replay_validate_requires_compare", "json");

    let mut trace = NondeterminismTrace::new("session-validate-requires-compare");
    trace.capture(
        NondeterminismSource::TimerRead,
        vec![1, 2, 3],
        1,
        "integration-test",
    );
    trace.finalise(2);

    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap())
        .expect("trace file should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--mode",
            "validate",
        ])
        .output()
        .expect("replay validate command should execute");

    assert!(
        !output.status.success(),
        "synthetic trace replay should fail closed"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("requires a replayable frankenctl run or agent-sandbox report"),
        "stderr should explain the run-report requirement: {stderr}"
    );

    let _ = fs::remove_file(trace_path);
}

#[test]
fn frankenctl_replay_validate_mode_detects_compare_trace_divergence() {
    let trace_path = temp_path("frankenctl_replay_validate_trace", "json");
    let compare_trace_path = temp_path("frankenctl_replay_validate_compare", "json");

    let mut trace = NondeterminismTrace::new("session-validate-trace");
    trace.capture(
        NondeterminismSource::TimerRead,
        vec![1, 2, 3],
        1,
        "integration-test",
    );
    trace.finalise(2);

    let mut compare_trace = NondeterminismTrace::new("session-validate-live");
    compare_trace.capture(
        NondeterminismSource::TimerRead,
        vec![9, 9, 9],
        1,
        "integration-test",
    );
    compare_trace.finalise(2);

    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap())
        .expect("trace file should write");
    fs::write(
        &compare_trace_path,
        serde_json::to_vec_pretty(&compare_trace).unwrap(),
    )
    .expect("compare trace file should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            compare_trace_path.to_str().unwrap(),
            "--mode",
            "validate",
        ])
        .output()
        .expect("replay validate compare command should execute");

    assert!(
        output.status.success(),
        "validate replay compare failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout_json = parse_stdout_json(&output);
    assert_eq!(stdout_json["mode"].as_str(), Some("validate"));
    assert_eq!(stdout_json["event_count"].as_u64(), Some(1));
    assert_eq!(stdout_json["replayed_events"].as_u64(), Some(1));
    assert_eq!(stdout_json["divergence_count"].as_u64(), Some(1));
    assert_eq!(stdout_json["critical_divergences"].as_u64(), Some(0));
    assert_eq!(stdout_json["complete"].as_bool(), Some(true));

    let _ = fs::remove_file(trace_path);
    let _ = fs::remove_file(compare_trace_path);
}

#[test]
fn frankenctl_verify_compile_artifact_failure_includes_trace_and_remediation() {
    let artifact_path = temp_path("frankenctl_invalid_compile_artifact", "json");
    fs::write(&artifact_path, "{}\n").expect("invalid artifact fixture should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "compile-artifact",
            "--input",
            artifact_path
                .to_str()
                .expect("artifact path should be valid utf8"),
        ])
        .output()
        .expect("verify command should execute");

    assert!(
        !output.status.success(),
        "verify compile-artifact should fail for invalid payload"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=verify"),
        "stderr should include command label, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Inspect input artifact/receipt payload and rerun `frankenctl verify ...`."
        ),
        "stderr should include remediation guidance, got: {stderr}"
    );

    let _ = fs::remove_file(artifact_path);
}

// ── Version and help tests ────────────────────────────────────────────

#[test]
fn frankenctl_version_exits_successfully() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("version")
        .output()
        .expect("version command should execute");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(!stdout.trim().is_empty(), "version should output something");
}

/// Holds for whatever features the test run selects, so a default run and a
/// `--no-default-features` run each check their own build.
#[test]
fn frankenctl_version_reports_its_features_and_revision() {
    let built_with = [
        (
            "asupersync-integration",
            cfg!(feature = "asupersync-integration"),
        ),
        ("governance-surfaces", cfg!(feature = "governance-surfaces")),
        ("sibling-dataframes", cfg!(feature = "sibling-dataframes")),
        ("sibling-persistence", cfg!(feature = "sibling-persistence")),
        ("sibling-service-api", cfg!(feature = "sibling-service-api")),
        ("sibling-tui", cfg!(feature = "sibling-tui")),
    ];
    let revision = option_env!("FRANKENENGINE_GIT_SHA").filter(|value| !value.is_empty());
    let version = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(args)
            .output()
            .expect("version command should execute");
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).expect("stdout should be utf8")
    };

    let json: serde_json::Value =
        serde_json::from_str(&version(&["version", "--json"])).expect("version JSON");
    let features: Vec<&str> = json["features"]
        .as_array()
        .expect("features")
        .iter()
        .map(|feature| feature.as_str().expect("feature name"))
        .collect();
    for (name, enabled) in built_with {
        assert_eq!(features.contains(&name), enabled, "{name} in {features:?}");
    }
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["revision"].as_str(), revision);

    let text = version(&["version"]);
    assert_eq!(text, version(&["--version"]));
    let mut lines = text.lines();
    assert_eq!(
        lines.next(),
        Some(concat!("frankenctl ", env!("CARGO_PKG_VERSION")))
    );
    let listed = if features.is_empty() {
        "none".to_string()
    } else {
        features.join(", ")
    };
    assert_eq!(lines.next(), Some(format!("features: {listed}").as_str()));
    assert_eq!(
        lines.next(),
        Some(format!("revision: {}", revision.unwrap_or("not recorded")).as_str())
    );
    assert_eq!(lines.next(), None);

    let refused = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["version", "--yaml"])
        .output()
        .expect("version command should execute");
    assert!(!refused.status.success());
}

#[test]
fn frankenctl_dash_h_shows_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("-h")
        .output()
        .expect("-h should execute");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(stdout.contains("frankenctl"));
}

#[test]
fn frankenctl_subcommand_help_paths_show_usage() {
    let cases: [(&[&str], &str); 20] = [
        (&["compile", "--help"], "compile usage:"),
        (&["help", "compile"], "compile usage:"),
        (&["run", "--help"], "run usage:"),
        (&["doctor", "--help"], "doctor usage:"),
        (&["verify", "--help"], "verify usage:"),
        (
            &["verify", "compile-artifact", "--help"],
            "verify compile-artifact usage:",
        ),
        (
            &["help", "verify", "compile-artifact"],
            "verify compile-artifact usage:",
        ),
        (&["verify", "receipt", "--help"], "verify receipt usage:"),
        (
            &["verify", "certificate", "--help"],
            "verify certificate usage:",
        ),
        (
            &["help", "verify", "certificate"],
            "verify certificate usage:",
        ),
        (&["benchmark", "--help"], "benchmark usage:"),
        (&["benchmark", "run", "--help"], "benchmark run usage:"),
        (&["benchmark", "score", "--help"], "benchmark score usage:"),
        (&["help", "benchmark", "score"], "benchmark score usage:"),
        (
            &["benchmark", "verify", "--help"],
            "benchmark verify usage:",
        ),
        (&["replay", "--help"], "replay usage:"),
        (&["replay", "run", "--help"], "replay run usage:"),
        (&["help", "replay", "run"], "replay run usage:"),
        (&["help", "react"], "react usage:"),
        (&["help", "react", "build"], "react build usage:"),
    ];

    for (args, expected) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(args)
            .output()
            .expect("subcommand help should execute");
        assert!(
            output.status.success(),
            "help invocation {:?} failed with stderr={}",
            args,
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
        assert!(
            stdout.contains(expected),
            "help invocation {:?} should contain `{expected}`, got stdout={stdout}",
            args
        );
    }
}

#[test]
fn frankenctl_unknown_command_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("nonexistent-command")
        .output()
        .expect("unknown command should execute");
    assert!(!output.status.success());
}

#[test]
fn frankenctl_no_args_shows_help() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .output()
        .expect("no-arg invocation should execute");
    // Should either show help or fail gracefully
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stdout.contains("frankenctl") || stderr.contains("frankenctl"),
        "should mention frankenctl in output"
    );
}

// ── Compile tests ─────────────────────────────────────────────────────

#[test]
fn frankenctl_compile_module_goal() {
    let source_path = temp_path("frankenctl_compile_module", "js");
    let artifact_path = temp_path("frankenctl_compile_module_artifact", "json");
    write_source(&source_path, "const x = 42;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path.to_str().unwrap(),
            "--out",
            artifact_path.to_str().unwrap(),
            "--goal",
            "module",
            "--trace-id",
            "trace-module-compile",
            "--decision-id",
            "decision-module-compile",
            "--policy-id",
            "policy-module-compile",
        ])
        .output()
        .expect("compile module should execute");

    assert!(
        output.status.success(),
        "compile module failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["parse_goal"].as_str(), Some("module"));
    assert_eq!(
        json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_compile_missing_input_fails() {
    let artifact_path = temp_path("frankenctl_compile_no_input", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["compile", "--out", artifact_path.to_str().unwrap()])
        .output()
        .expect("compile with missing input should execute");

    assert!(!output.status.success());

    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_compile_nonexistent_source_fails() {
    let artifact_path = temp_path("frankenctl_compile_nosource", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            "/tmp/nonexistent_source_file_12345.js",
            "--out",
            artifact_path.to_str().unwrap(),
        ])
        .output()
        .expect("compile with nonexistent source should execute");

    assert!(!output.status.success());

    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_compile_default_trace_ids() {
    let source_path = temp_path("frankenctl_compile_defaults", "js");
    let artifact_path = temp_path("frankenctl_compile_defaults_art", "json");
    write_source(&source_path, "var x = 1;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path.to_str().unwrap(),
            "--out",
            artifact_path.to_str().unwrap(),
        ])
        .output()
        .expect("compile with defaults should execute");

    assert!(
        output.status.success(),
        "compile defaults failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["parse_goal"].as_str(), Some("script"));
    assert!(json["hashes"]["parse_event_ir"].as_str().is_some());
    assert!(json["hashes"]["ir0"].as_str().is_some());

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
}

// ── Run tests ─────────────────────────────────────────────────────────

#[test]
fn frankenctl_run_without_out_still_prints_json() {
    let source_path = temp_path("frankenctl_run_noout", "js");
    write_source(&source_path, "let z = 7;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path.to_str().unwrap(),
            "--extension-id",
            "ext-noout",
        ])
        .output()
        .expect("run without --out should execute");

    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(
        json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.run.v2")
    );
    assert_eq!(json["extension_id"].as_str(), Some("ext-noout"));
    assert!(json["trace_id"].as_str().is_some());

    let _ = fs::remove_file(source_path);
}

#[test]
fn frankenctl_run_missing_extension_id_fails() {
    let source_path = temp_path("frankenctl_run_no_extid", "js");
    write_source(&source_path, "let a = 1;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["run", "--input", source_path.to_str().unwrap()])
        .output()
        .expect("run without extension-id should execute");

    assert!(!output.status.success());

    let _ = fs::remove_file(source_path);
}

#[test]
fn frankenctl_doctor_outputs_json_and_writes_support_bundle() {
    let input_path = temp_path("frankenctl_doctor_input", "json");
    let out_dir = temp_dir("frankenctl_doctor_bundle");
    write_runtime_diagnostics_input(&input_path, &build_doctor_input());

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "doctor",
            "--input",
            input_path.to_str().unwrap(),
            "--workload-id",
            "demo-workload",
            "--package-name",
            "demo-package",
            "--target-platform",
            "linux-x86_64",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("doctor command should execute");

    assert!(
        output.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["trace_id"].as_str(), Some("trace-frankenctl-doctor"));
    assert_eq!(
        json["decision_id"].as_str(),
        Some("decision-frankenctl-doctor")
    );
    assert_eq!(json["policy_id"].as_str(), Some("policy-frankenctl-doctor"));
    assert_eq!(json["preflight_verdict"].as_str(), Some("green"));
    assert_eq!(json["readiness"].as_str(), Some("ready"));
    assert_eq!(json["rollout_recommendation"].as_str(), Some("promote"));
    assert_eq!(json["blocked"].as_bool(), Some(false));
    assert_eq!(json["signal_counts"]["external_signals"].as_u64(), Some(0));
    assert_eq!(
        json["signal_counts"]["compatibility_signals"].as_u64(),
        Some(0)
    );
    assert_eq!(json["signal_counts"]["platform_signals"].as_u64(), Some(0));
    assert_eq!(
        json["observability_mode"]["mode_id"].as_str(),
        Some("support_bundle_export")
    );
    assert_eq!(
        json["observability_mode"]["capture_semantics"].as_str(),
        Some("lossless_support_bundle_export")
    );
    assert_eq!(json["observability_mode"]["lossless"].as_bool(), Some(true));
    assert!(
        out_dir.join("support_bundle/index.json").is_file(),
        "expected support bundle index to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/preflight_report.json")
            .is_file(),
        "expected preflight report to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/onboarding_scorecard.json")
            .is_file(),
        "expected onboarding scorecard to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/onboarding_scorecard_summary.md")
            .is_file(),
        "expected onboarding scorecard summary to be written"
    );
    assert!(
        out_dir.join("support_bundle/owner_routing.json").is_file(),
        "expected owner routing artifact to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/rollout_decision_artifact.json")
            .is_file(),
        "expected rollout decision artifact to be written"
    );
    let rollout_packet_path = out_dir.join("support_bundle/rollout_decision_packet.json");
    assert!(
        rollout_packet_path.is_file(),
        "expected rollout decision packet to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/rollout_decision_summary.md")
            .is_file(),
        "expected rollout decision summary to be written"
    );
    let platform_risk_matrix_path = out_dir.join("support_bundle/platform_risk_matrix.json");
    assert!(
        platform_risk_matrix_path.is_file(),
        "expected platform risk matrix to be written"
    );
    let redaction_audit_path = out_dir.join("support_bundle/redaction_audit_report.json");
    assert!(
        redaction_audit_path.is_file(),
        "expected redaction audit report to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/leak_fixture_matrix.json")
            .is_file(),
        "expected leak fixture matrix to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/privacy_verdict_summary.md")
            .is_file(),
        "expected privacy verdict summary to be written"
    );
    assert!(
        out_dir
            .join("support_bundle/frankenctl_doctor_report.json")
            .is_file(),
        "expected doctor report to be written"
    );
    let rollout_packet: serde_json::Value = serde_json::from_slice(
        &fs::read(&rollout_packet_path).expect("rollout packet should be readable"),
    )
    .expect("rollout packet should parse as json");
    assert_eq!(rollout_packet["recommendation"].as_str(), Some("promote"));
    let platform_risk_matrix: serde_json::Value = serde_json::from_slice(
        &fs::read(&platform_risk_matrix_path).expect("platform risk matrix should be readable"),
    )
    .expect("platform risk matrix should parse as json");
    assert_eq!(
        platform_risk_matrix["schema_version"].as_str(),
        Some("franken-engine.runtime-diagnostics.platform-risk-matrix.v1")
    );
    assert_eq!(
        platform_risk_matrix["platform_signal_count"].as_u64(),
        Some(0)
    );
    let redaction_audit: serde_json::Value = serde_json::from_slice(
        &fs::read(&redaction_audit_path).expect("redaction audit should be readable"),
    )
    .expect("redaction audit should parse as json");
    assert_eq!(redaction_audit["verdict"].as_str(), Some("pass"));
    assert_eq!(
        json["preflight"]["support_bundle"]["privacy_verification"]["redaction_audit_report"]
            ["verdict"]
            .as_str(),
        Some("pass")
    );

    let _ = fs::remove_file(input_path);
    let _ = fs::remove_dir_all(out_dir);
}

#[test]
fn frankenctl_doctor_can_inline_compatibility_scenario_report() {
    let input_path = temp_path("frankenctl_doctor_input_with_advisories", "json");
    write_runtime_diagnostics_input(&input_path, &build_doctor_input());
    let scenario_report = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/runtime_compatibility_scenario_report_v1.json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "doctor",
            "--input",
            input_path.to_str().unwrap(),
            "--scenario-report",
            scenario_report.to_str().unwrap(),
        ])
        .output()
        .expect("doctor command should execute");

    assert_eq!(
        output.status.code(),
        Some(25),
        "critical compatibility advisories should produce blocked exit code"
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["preflight_verdict"].as_str(), Some("green"));
    assert_eq!(
        json["signal_counts"]["compatibility_signals"].as_u64(),
        Some(1)
    );
    assert_eq!(json["blocked"].as_bool(), Some(true));
    assert_eq!(
        json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert!(
        json["rollout_decision"]["merged_signals"]
            .as_array()
            .is_some_and(|entries| !entries.is_empty()),
        "expected rollout decision to include compatibility advisory signal"
    );

    let _ = fs::remove_file(input_path);
}

#[test]
fn frankenctl_doctor_summary_mentions_verdict_and_recommendation() {
    let input_path = temp_path("frankenctl_doctor_summary_input", "json");
    write_runtime_diagnostics_input(&input_path, &build_doctor_input());

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "doctor",
            "--input",
            input_path.to_str().unwrap(),
            "--summary",
        ])
        .output()
        .expect("doctor --summary command should execute");

    assert!(
        output.status.success(),
        "doctor --summary failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(stdout.contains("preflight_verdict: green"));
    assert!(stdout.contains("recommendation: promote"));
    assert!(stdout.contains("blocked: false"));

    let _ = fs::remove_file(input_path);
}

// ── Verify tests ──────────────────────────────────────────────────────

#[test]
fn frankenctl_verify_missing_subcommand_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("verify")
        .output()
        .expect("verify without subcommand should execute");

    assert!(!output.status.success());
}

#[test]
fn frankenctl_verify_compile_artifact_nonexistent_file_fails() {
    let artifact_path = temp_path("frankenctl_verify_compile_artifact_missing_input", "json");
    let _ = fs::remove_file(&artifact_path);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "compile-artifact",
            "--input",
            artifact_path
                .to_str()
                .expect("artifact path should be valid utf8"),
        ])
        .output()
        .expect("verify nonexistent file should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(stderr.contains("[frankenctl"));

    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_verify_receipt_missing_receipt_id_fails_with_parse_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["verify", "receipt", "--input", "receipts.json"])
        .output()
        .expect("verify receipt parse failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("verify receipt requires --receipt-id <id>"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_verify_receipt_nonexistent_file_fails_with_runtime_remediation() {
    let input_path = temp_path("frankenctl_verify_receipt_missing_input", "json");
    let _ = fs::remove_file(&input_path);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "receipt",
            "--input",
            input_path.to_str().expect("path should be utf8"),
            "--receipt-id",
            "rcpt-1",
        ])
        .output()
        .expect("verify receipt nonexistent file should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=verify"),
        "stderr should include verify command label, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Inspect input artifact/receipt payload and rerun `frankenctl verify ...`."
        ),
        "stderr should include runtime remediation, got: {stderr}"
    );

    let _ = fs::remove_file(input_path);
}

#[test]
fn frankenctl_verify_receipt_unknown_receipt_id_fails_with_runtime_remediation() {
    let input_path = temp_path("frankenctl_verify_receipt_missing_id_input", "json");
    let (_receipt_id, input) = build_valid_receipt_verifier_input();
    write_receipt_verifier_input(&input_path, &input);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "receipt",
            "--input",
            input_path.to_str().expect("path should be utf8"),
            "--receipt-id",
            "rcpt-missing",
        ])
        .output()
        .expect("verify receipt missing id command should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=verify"),
        "stderr should include verify command label, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "receipt verification failed: receipt 'rcpt-missing' not found in verifier input"
        ),
        "stderr should preserve receipt-not-found failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Inspect input artifact/receipt payload and rerun `frankenctl verify ...`."
        ),
        "stderr should include runtime remediation, got: {stderr}"
    );

    let _ = fs::remove_file(input_path);
}

#[test]
fn frankenctl_verify_receipt_emits_json_verdict_for_valid_input() {
    let input_path = temp_path("frankenctl_verify_receipt_input", "json");
    let report_path = temp_path("frankenctl_verify_receipt_report", "json");
    let (receipt_id, input) = build_valid_receipt_verifier_input();
    write_receipt_verifier_input(&input_path, &input);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "receipt",
            "--input",
            input_path.to_str().expect("path should be utf8"),
            "--receipt-id",
            receipt_id.as_str(),
            "--output",
            report_path.to_str().expect("path should be utf8"),
        ])
        .output()
        .expect("verify receipt command should execute");

    assert!(
        output.status.success(),
        "verify receipt failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let verdict = parse_stdout_json(&output);
    assert_eq!(verdict["receipt_id"].as_str(), Some(receipt_id.as_str()));
    assert_eq!(verdict["trace_id"].as_str(), Some("trace-verify-01"));
    assert_eq!(verdict["decision_id"].as_str(), Some("decision-verify-01"));
    assert_eq!(verdict["policy_id"].as_str(), Some("policy-verify-01"));
    assert_eq!(verdict["passed"].as_bool(), Some(true));
    assert_eq!(verdict["exit_code"].as_i64(), Some(0));
    assert_eq!(verdict["report_path"].as_str(), report_path.to_str());
    assert!(verdict["failure_class"].is_null());
    assert_eq!(verdict["signature"]["passed"].as_bool(), Some(true));
    assert_eq!(verdict["transparency"]["passed"].as_bool(), Some(true));
    assert_eq!(verdict["attestation"]["passed"].as_bool(), Some(true));
    assert_eq!(verdict["warnings"].as_array().map(Vec::len), Some(0));
    assert!(
        verdict["logs"]
            .as_array()
            .is_some_and(|logs| !logs.is_empty())
    );
    let report_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&report_path).expect("report should be written"))
            .expect("report should parse");
    assert_eq!(report_json, verdict);

    let _ = fs::remove_file(input_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_verify_receipt_summary_renders_human_verdict() {
    let input_path = temp_path("frankenctl_verify_receipt_summary_input", "json");
    let (receipt_id, input) = build_valid_receipt_verifier_input();
    write_receipt_verifier_input(&input_path, &input);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "verify",
            "receipt",
            "--input",
            input_path.to_str().expect("path should be utf8"),
            "--receipt-id",
            receipt_id.as_str(),
            "--summary",
        ])
        .output()
        .expect("verify receipt summary command should execute");

    assert!(
        output.status.success(),
        "verify receipt --summary failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout should be utf8");
    assert!(stdout.contains("receipt=rcpt-001"));
    assert!(stdout.contains("passed=true"));
    assert!(stdout.contains("exit_code=0"));
    assert!(stdout.contains("failure_class=none"));
    assert!(stdout.contains("warnings=0"));

    let _ = fs::remove_file(input_path);
}

// ── Replay tests ──────────────────────────────────────────────────────

#[test]
fn frankenctl_replay_best_effort_mode() {
    let trace_path = temp_path("frankenctl_replay_besteffort", "json");
    let report_path = temp_path("frankenctl_replay_besteffort_report", "json");

    let mut trace = NondeterminismTrace::new("session-best-effort");
    trace.capture(
        NondeterminismSource::LaneSelectionRandom,
        vec![42],
        1,
        "integration-test",
    );
    trace.finalise(2);
    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap()).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            trace_path.to_str().unwrap(),
            "--mode",
            "best-effort",
            "--out",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("replay best-effort should execute");

    assert!(
        output.status.success(),
        "replay best-effort failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["mode"].as_str(), Some("best-effort"));
    assert_eq!(json["event_count"].as_u64(), Some(1));

    let _ = fs::remove_file(trace_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_replay_validate_mode() {
    let trace_path = temp_path("frankenctl_replay_validate", "json");
    let compare_trace_path = temp_path("frankenctl_replay_validate_compare_match", "json");

    let mut trace = NondeterminismTrace::new("session-validate");
    trace.capture(
        NondeterminismSource::TimerRead,
        vec![10, 20],
        1,
        "integration-test",
    );
    trace.finalise(2);
    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap()).unwrap();
    fs::write(
        &compare_trace_path,
        serde_json::to_vec_pretty(&trace).unwrap(),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            compare_trace_path.to_str().unwrap(),
            "--mode",
            "validate",
        ])
        .output()
        .expect("replay validate should execute");

    assert!(
        output.status.success(),
        "replay validate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["mode"].as_str(), Some("validate"));
    assert_eq!(json["divergence_count"].as_u64(), Some(0));

    let _ = fs::remove_file(trace_path);
    let _ = fs::remove_file(compare_trace_path);
}

#[test]
fn frankenctl_replay_nonexistent_trace_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            "/tmp/nonexistent_trace_99999.json",
        ])
        .output()
        .expect("replay nonexistent trace should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(stderr.contains("[frankenctl"));
}

#[test]
fn frankenctl_replay_missing_trace_arg_fails() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["replay", "run"])
        .output()
        .expect("replay without trace should execute");

    assert!(!output.status.success());
}

// ── Error output contract tests ───────────────────────────────────────

#[test]
fn frankenctl_error_output_includes_trace_id_and_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            "/tmp/nonexistent_source_for_error_test.js",
            "--out",
            "/tmp/out.json",
        ])
        .output()
        .expect("compile error should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id="),
        "error should include trace_id prefix: {stderr}"
    );
    assert!(
        stderr.contains("command=compile"),
        "error should include command label: {stderr}"
    );
    assert!(
        stderr.contains("remediation:"),
        "error should include remediation guidance: {stderr}"
    );
}

// ── Schema version contract tests ─────────────────────────────────────

#[test]
fn frankenctl_compile_output_schema_version_is_v1() {
    let source_path = temp_path("frankenctl_schema_check", "js");
    let artifact_path = temp_path("frankenctl_schema_check_art", "json");
    write_source(&source_path, "var q = true;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path.to_str().unwrap(),
            "--out",
            artifact_path.to_str().unwrap(),
        ])
        .output()
        .expect("compile should execute");

    if output.status.success() {
        let json = parse_stdout_json(&output);
        assert_eq!(
            json["schema_version"].as_str(),
            Some("franken-engine.frankenctl.v1")
        );

        let art: serde_json::Value =
            serde_json::from_slice(&fs::read(&artifact_path).expect("artifact should exist"))
                .expect("artifact should parse");
        assert_eq!(
            art["schema_version"].as_str(),
            Some("franken-engine.frankenctl.compile-artifact.v1")
        );
    }

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_run_output_has_execution_fields() {
    let source_path = temp_path("frankenctl_run_fields", "js");
    write_source(&source_path, "console.log('sync'); let b = 2 * 3;\n");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path.to_str().unwrap(),
            "--extension-id",
            "ext-fields",
        ])
        .output()
        .expect("run should execute");

    assert!(output.status.success());
    let json = parse_stdout_json(&output);
    assert!(json["lane"].as_str().is_some());
    assert!(json["containment_action"].as_str().is_some());
    assert!(json["instructions_executed"].as_u64().is_some());
    assert!(json["evidence_entries"].as_u64().is_some());
    let console_output = json["console_output"]
        .as_array()
        .expect("console_output should be an array");
    assert_eq!(console_output.len(), 1);
    assert_eq!(console_output[0]["level"].as_str(), Some("Log"));
    assert_eq!(console_output[0]["message"].as_str(), Some("sync"));

    let _ = fs::remove_file(source_path);
}

/// bd-drb55: `frankenctl run` must persist the sealed IR4 witness in its
/// report, self-consistently linked to the executed IR3 and bound into the
/// signed evidence chain. No-mock: this drives the real binary end to end.
#[test]
fn frankenctl_run_report_carries_sealed_ir4_witness() {
    let source_path = temp_path("frankenctl_run_ir4_witness", "js");
    let report_path = temp_path("frankenctl_run_ir4_witness_report", "json");
    write_source(
        &source_path,
        "let total = 0; for (let i = 1; i <= 4; i = i + 1) { total = total + i; } total;\n",
    );

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            source_path.to_str().unwrap(),
            "--extension-id",
            "ext-ir4-witness",
            "--out",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run should execute");

    assert!(
        output.status.success(),
        "run failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    for json in [
        parse_stdout_json(&output),
        serde_json::from_slice(&fs::read(&report_path).expect("report should be written"))
            .expect("report should parse as json"),
    ] {
        let witness: frankenengine_engine::ir_contract::Ir4Module =
            serde_json::from_value(json["ir4_witness"].clone())
                .expect("report ir4_witness must deserialize as Ir4Module");

        // The report-level hash matches the recomputed content hash of the
        // embedded witness, so a report cannot carry a mismatched pair.
        assert_eq!(
            json["ir4_witness_hash"].as_str(),
            Some(witness.content_hash().to_hex().as_str()),
        );

        // Linkage self-verifies: header source hash matches executed IR3 hash
        // and the event trace is strictly monotonic.
        frankenengine_engine::ir_contract::verify_ir4_linkage(&witness, &witness.executed_ir3_hash)
            .expect("persisted witness must pass linkage verification");

        assert_eq!(witness.outcome.as_str(), "completed");
        assert_eq!(
            Some(witness.instructions_executed),
            json["instructions_executed"].as_u64(),
        );
        assert!(witness.instructions_executed > 0);

        // The interpreter's event trace flows through the seal: every
        // successful run records a terminal ExecutionCompleted witness event,
        // so a seal that dropped events would fail here.
        assert_eq!(
            witness
                .events
                .last()
                .expect("successful runs always record witness events")
                .kind,
            frankenengine_engine::ir_contract::WitnessEventKind::ExecutionCompleted,
        );

        // The signed evidence chain binds the same witness hash, making
        // report-level witness swaps detectable through the receipt path.
        assert_eq!(
            json["evidence_chain_artifact"]["entries"][0]["metadata"]["ir4_witness_hash"].as_str(),
            Some(witness.content_hash().to_hex().as_str()),
        );
    }

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_benchmark_run_emits_minimal_artifact_bundle() {
    let output_dir = temp_dir("frankenctl_benchmark_run_bundle");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "run",
            "--seed",
            "7",
            "--run-id",
            "bench-run-cli",
            "--run-date",
            "2026-03-23",
            "--profile",
            "small",
            "--family",
            "boot-storm",
            "--out-dir",
            output_dir
                .to_str()
                .expect("benchmark output dir should be valid utf8"),
        ])
        .output()
        .expect("benchmark run command should execute");

    assert!(
        output.status.success(),
        "benchmark run failed with stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(
        json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );
    assert_eq!(json["run_id"].as_str(), Some("bench-run-cli"));
    assert_eq!(json["run_date"].as_str(), Some("2026-03-23"));
    assert_eq!(json["seed"].as_u64(), Some(7));
    assert_eq!(json["blocked"].as_bool(), Some(false));
    assert_eq!(json["invariant_violations"].as_u64(), Some(0));
    assert!(
        json["total_operations"]
            .as_u64()
            .is_some_and(|value| value > 0),
        "benchmark run should report positive total_operations: {json}"
    );
    assert!(
        json["total_duration_us"]
            .as_u64()
            .is_some_and(|value| value > 0),
        "benchmark run should report positive total_duration_us: {json}"
    );
    assert_eq!(
        json["profiles"]
            .as_array()
            .expect("profiles should be an array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect::<Vec<_>>(),
        vec!["S"]
    );
    assert_eq!(
        json["families"]
            .as_array()
            .expect("families should be an array")
            .iter()
            .filter_map(|value| value.as_str())
            .collect::<Vec<_>>(),
        vec!["boot-storm"]
    );
    assert_eq!(
        json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        json["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );

    let run_manifest_path = output_dir.join("run_manifest.json");
    let evidence_path = output_dir.join("benchmark_evidence.jsonl");
    let events_path = output_dir.join("events.jsonl");
    let commands_path = output_dir.join("commands.txt");
    let env_manifest_path = output_dir.join("benchmark_env_manifest.json");
    let raw_results_path = output_dir.join("raw_results_archive.json");
    let summary_path = output_dir.join("benchmark_summary.json");

    assert_eq!(
        json["artifacts"]["run_manifest"].as_str(),
        Some(
            run_manifest_path
                .to_str()
                .expect("run manifest path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["evidence_jsonl"].as_str(),
        Some(
            evidence_path
                .to_str()
                .expect("evidence path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["events_jsonl"].as_str(),
        Some(
            events_path
                .to_str()
                .expect("events path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["commands_txt"].as_str(),
        Some(
            commands_path
                .to_str()
                .expect("commands path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["benchmark_env_manifest"].as_str(),
        Some(
            env_manifest_path
                .to_str()
                .expect("env manifest path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["raw_results_archive"].as_str(),
        Some(
            raw_results_path
                .to_str()
                .expect("raw results path should be valid utf8")
        )
    );
    assert_eq!(
        json["artifacts"]["summary"].as_str(),
        Some(
            summary_path
                .to_str()
                .expect("summary path should be valid utf8")
        )
    );

    assert!(run_manifest_path.is_file());
    assert!(evidence_path.is_file());
    assert!(events_path.is_file());
    assert!(commands_path.is_file());
    assert!(env_manifest_path.is_file());
    assert!(raw_results_path.is_file());
    assert!(summary_path.is_file());

    let run_manifest_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&run_manifest_path).expect("run manifest should be written"),
    )
    .expect("run manifest should parse");
    assert_eq!(run_manifest_json["run_id"].as_str(), Some("bench-run-cli"));
    assert_eq!(run_manifest_json["run_date"].as_str(), Some("2026-03-23"));
    assert_eq!(run_manifest_json["seed"].as_u64(), Some(7));
    assert_eq!(run_manifest_json["blocked"].as_bool(), Some(false));

    let summary_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&summary_path).expect("summary should be written"))
            .expect("summary should parse");
    assert_eq!(summary_json["run_id"].as_str(), Some("bench-run-cli"));
    assert_eq!(summary_json["blocked"].as_bool(), Some(false));
    assert!(
        summary_json["measurement_count"]
            .as_u64()
            .is_some_and(|value| value > 0),
        "benchmark summary should report at least one measurement: {summary_json}"
    );

    let commands = fs::read_to_string(&commands_path).expect("commands should be readable");
    assert!(commands.contains("cargo test -p frankenengine-engine"));
    assert!(commands.contains("scripts/run_benchmark_e2e_suite.sh report"));

    let _ = fs::remove_dir_all(output_dir);
}

#[test]
fn frankenctl_benchmark_run_missing_out_dir_value_fails_with_parse_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "run",
            "--profile",
            "small",
            "--family",
            "boot-storm",
            "--out-dir",
        ])
        .output()
        .expect("benchmark run parse failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("--out-dir requires a value"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_run_unknown_flag_fails_with_parse_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "run",
            "--profile",
            "small",
            "--family",
            "boot-storm",
            "--out-dir",
            "artifacts/bench-run-cli",
            "--bogus",
        ])
        .output()
        .expect("benchmark run unknown-flag failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("unknown benchmark run flag `--bogus`"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_score_missing_input_flag_fails_with_parse_remediation() {
    let output_path = temp_path("frankenctl_benchmark_score_missing_input", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--output",
            output_path
                .to_str()
                .expect("score output path should be valid utf8"),
        ])
        .output()
        .expect("benchmark score missing-input failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("benchmark score requires --input <path>"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_score_unknown_flag_fails_with_parse_remediation() {
    let score_input_path = temp_path("frankenctl_benchmark_score_unknown_flag_input", "json");

    write_benchmark_score_input(&score_input_path);

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--input",
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8"),
            "--bogus",
        ])
        .output()
        .expect("benchmark score unknown-flag failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("unknown benchmark score flag `--bogus`"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );

    let _ = fs::remove_file(score_input_path);
}

#[test]
fn frankenctl_benchmark_score_nonexistent_input_fails_with_runtime_remediation() {
    let score_input_path = temp_path("frankenctl_benchmark_score_missing_input_file", "json");
    let score_output_path = temp_path("frankenctl_benchmark_score_missing_input_output", "json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--input",
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8"),
            "--output",
            score_output_path
                .to_str()
                .expect("score output path should be valid utf8"),
        ])
        .output()
        .expect("benchmark score missing-file failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=benchmark"),
        "stderr should include benchmark command label, got: {stderr}"
    );
    assert!(
        stderr.contains("failed to read"),
        "stderr should preserve read failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8")
        ),
        "stderr should include the missing input path, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Validate benchmark subcommand args (run|score|verify), then rerun `frankenctl benchmark ...`."
        ),
        "stderr should include runtime remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_score_and_verify_bundle_round_trip() {
    let score_input_path = temp_path("frankenctl_benchmark_score_input", "json");
    let verify_report_path = temp_path("frankenctl_benchmark_verify_report", "json");
    let output_root = temp_dir("frankenctl_benchmark_bundle");
    let score_output_path = output_root.join("benchmark_score.json");
    let bundle_dir = output_root.join("benchmark_score.bundle");
    let bundle_results_path = bundle_dir.join("results.json");

    write_benchmark_score_input(&score_input_path);

    let score_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--input",
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8"),
            "--trace-id",
            "trace-bench-score-cli",
            "--decision-id",
            "decision-bench-score-cli",
            "--policy-id",
            "policy-bench-score-cli",
            "--output",
            score_output_path
                .to_str()
                .expect("score result path should be valid utf8"),
        ])
        .output()
        .expect("benchmark score command should execute");

    assert!(
        score_output.status.success(),
        "benchmark score failed with stderr={}",
        String::from_utf8_lossy(&score_output.stderr)
    );
    let score_json = parse_stdout_json(&score_output);
    assert_eq!(
        score_json["schema_version"].as_str(),
        Some("franken-engine.frankenctl.v1")
    );
    assert_eq!(
        score_json["trace_id"].as_str(),
        Some("trace-bench-score-cli")
    );
    assert_eq!(
        score_json["decision_id"].as_str(),
        Some("decision-bench-score-cli")
    );
    assert_eq!(
        score_json["policy_id"].as_str(),
        Some("policy-bench-score-cli")
    );
    assert_eq!(score_json["publish_allowed"].as_bool(), Some(true));
    assert_eq!(
        score_json["output"].as_str(),
        Some(
            score_output_path
                .to_str()
                .expect("score output path should be valid utf8")
        )
    );
    assert_eq!(
        score_json["bundle_env_path"].as_str(),
        Some(
            bundle_dir
                .join("env.json")
                .to_str()
                .expect("env path should be valid utf8")
        )
    );
    assert_eq!(
        score_json["benchmark_invocation_manifest_path"].as_str(),
        Some(
            bundle_dir
                .join("benchmark_invocation_manifest.json")
                .to_str()
                .expect("benchmark invocation manifest path should be valid utf8")
        )
    );
    assert_eq!(
        score_json["command_mode_receipt_path"].as_str(),
        Some(
            bundle_dir
                .join("command_mode_receipt.json")
                .to_str()
                .expect("command mode receipt path should be valid utf8")
        )
    );
    assert_eq!(
        score_json["runtime"]["mode"].as_str(),
        Some("deterministic-score")
    );
    assert_eq!(
        score_json["runtime"]["lane"].as_str(),
        Some("publication_gate")
    );
    assert_eq!(
        score_json["runtime"]["safe_mode_enabled"].as_bool(),
        Some(true)
    );
    assert!(
        score_json["runtime"]["feature_flags"]
            .as_array()
            .is_some_and(|flags| flags
                .iter()
                .any(|flag| flag.as_str() == Some("benchmark-score-cli")))
    );
    assert_eq!(
        score_json["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        score_json["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        score_json["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );
    assert_eq!(
        score_json["bundle"].as_str(),
        Some(
            bundle_dir
                .to_str()
                .expect("bundle dir should be valid utf8")
        )
    );

    let results_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&bundle_results_path).expect("score results should be written"),
    )
    .expect("score results should parse");
    assert_eq!(
        results_json["trace_id"].as_str(),
        Some("trace-bench-score-cli")
    );
    assert_eq!(
        results_json["claimed"]["publish_allowed"].as_bool(),
        Some(true)
    );
    let score_output_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&score_output_path).expect("requested score output should be written"),
    )
    .expect("requested score output should parse");
    assert_eq!(score_output_json, results_json);
    assert!(bundle_dir.join("env.json").is_file());
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("repro.lock").is_file());
    assert!(bundle_dir.join("commands.txt").is_file());
    assert!(
        bundle_dir
            .join("benchmark_invocation_manifest.json")
            .is_file()
    );
    assert!(bundle_dir.join("command_mode_receipt.json").is_file());
    let env_json: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_dir.join("env.json")).expect("env.json should be written"),
    )
    .expect("env.json should parse");
    assert_eq!(
        env_json["runtime"]["mode"].as_str(),
        Some("deterministic-score")
    );
    assert_eq!(
        env_json["runtime"]["lane"].as_str(),
        Some("publication_gate")
    );
    assert_eq!(
        env_json["runtime"]["safe_mode_enabled"].as_bool(),
        Some(true)
    );
    assert!(
        env_json["runtime"]["feature_flags"]
            .as_array()
            .is_some_and(|flags| flags
                .iter()
                .any(|flag| flag.as_str() == Some("benchmark-score-cli")))
    );
    let manifest_json: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_dir.join("manifest.json")).expect("manifest should be written"),
    )
    .expect("manifest should parse");
    assert_eq!(
        manifest_json["provenance"]["trace_id"].as_str(),
        Some("trace-bench-score-cli")
    );
    assert_eq!(
        manifest_json["artifacts"]["results"]["path"].as_str(),
        Some("results.json")
    );
    assert_eq!(
        manifest_json["artifacts"]["benchmark_invocation_manifest"]["path"].as_str(),
        Some("benchmark_invocation_manifest.json")
    );
    assert_eq!(
        manifest_json["artifacts"]["command_mode_receipt"]["path"].as_str(),
        Some("command_mode_receipt.json")
    );
    let benchmark_invocation_manifest_json: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_dir.join("benchmark_invocation_manifest.json"))
            .expect("benchmark invocation manifest should be written"),
    )
    .expect("benchmark invocation manifest should parse");
    assert_eq!(
        benchmark_invocation_manifest_json["command"].as_str(),
        Some("frankenctl benchmark score")
    );
    assert_eq!(
        benchmark_invocation_manifest_json["requested_output_path"].as_str(),
        Some(
            score_output_path
                .to_str()
                .expect("requested output path should be valid utf8")
        )
    );
    assert_eq!(
        benchmark_invocation_manifest_json["artifacts"]["canonical_results"].as_str(),
        Some("results.json")
    );
    assert_eq!(
        benchmark_invocation_manifest_json["artifacts"]["command_mode_receipt"].as_str(),
        Some("command_mode_receipt.json")
    );
    assert_eq!(
        benchmark_invocation_manifest_json["runtime"]["mode"].as_str(),
        Some("deterministic-score")
    );
    let command_mode_receipt_json: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_dir.join("command_mode_receipt.json"))
            .expect("command mode receipt should be written"),
    )
    .expect("command mode receipt should parse");
    assert_eq!(
        command_mode_receipt_json["command"].as_str(),
        Some("frankenctl benchmark score")
    );
    assert_eq!(
        command_mode_receipt_json["command_family"].as_str(),
        Some("benchmark")
    );
    assert_eq!(
        command_mode_receipt_json["runtime"]["mode"].as_str(),
        Some("deterministic-score")
    );
    assert_eq!(
        command_mode_receipt_json["runtime"]["lane"].as_str(),
        Some("publication_gate")
    );
    assert_eq!(
        command_mode_receipt_json["runtime"]["safe_mode_enabled"].as_bool(),
        Some(true)
    );
    let commands_txt =
        fs::read_to_string(bundle_dir.join("commands.txt")).expect("commands.txt should read");
    assert!(commands_txt.contains("rch exec --"));
    assert!(
        commands_txt.contains(
            score_output_path
                .to_str()
                .expect("score output path should be valid utf8")
        )
    );
    assert!(commands_txt.contains("frankenctl -- benchmark verify"));
    let repro_lock_json: serde_json::Value = serde_json::from_slice(
        &fs::read(bundle_dir.join("repro.lock")).expect("repro.lock should be written"),
    )
    .expect("repro.lock should parse");
    let expected_score_command = format!(
        "rch exec -- cargo run -p frankenengine-engine --bin frankenctl -- benchmark score --input {} --trace-id trace-bench-score-cli --decision-id decision-bench-score-cli --policy-id policy-bench-score-cli --output {}",
        score_input_path.display(),
        score_output_path.display()
    );
    assert_eq!(
        repro_lock_json["commands"][0].as_str(),
        Some(expected_score_command.as_str())
    );

    let verify_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "verify",
            "--bundle",
            bundle_dir
                .to_str()
                .expect("bundle path should be valid utf8"),
            "--summary",
            "--output",
            verify_report_path
                .to_str()
                .expect("verify report path should be valid utf8"),
        ])
        .output()
        .expect("benchmark verify command should execute");

    assert!(
        verify_output.status.success(),
        "benchmark verify failed with stderr={}",
        String::from_utf8_lossy(&verify_output.stderr)
    );
    let verify_stdout = String::from_utf8(verify_output.stdout).expect("stdout should be utf8");
    assert!(verify_stdout.contains("claim_type=benchmark"));

    let verify_report: serde_json::Value = serde_json::from_slice(
        &fs::read(&verify_report_path).expect("verify report should be written"),
    )
    .expect("verify report should parse");
    assert_eq!(verify_report["claim_type"].as_str(), Some("benchmark"));
    assert_eq!(
        verify_report["trace_id"].as_str(),
        Some("trace-bench-score-cli")
    );
    assert_eq!(
        verify_report["decision_id"].as_str(),
        Some("decision-bench-score-cli")
    );
    assert_eq!(
        verify_report["policy_id"].as_str(),
        Some("policy-bench-score-cli")
    );
    assert_eq!(
        verify_report["component"].as_str(),
        Some("third_party_verifier")
    );
    assert_eq!(
        verify_report["report_path"].as_str(),
        verify_report_path.to_str()
    );
    assert_eq!(
        verify_report["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        verify_report["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        verify_report["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );
    assert_eq!(verify_report["verdict"].as_str(), Some("verified"));
    assert!(
        verify_report["checks"]
            .as_array()
            .is_some_and(|checks| !checks.is_empty())
    );
    assert!(
        verify_report["events"]
            .as_array()
            .is_some_and(|events| !events.is_empty())
    );
    let check_names = verify_report["checks"]
        .as_array()
        .expect("checks should be an array")
        .iter()
        .filter_map(|check| check["name"].as_str())
        .collect::<Vec<_>>();
    assert!(check_names.contains(&"bundle_env_runtime_contract_matches"));
    assert!(check_names.contains(&"bundle_env_runtime_feature_flag_present"));
    assert!(check_names.contains(&"bundle_command_mode_receipt_runtime_contract_matches"));
    assert!(
        check_names.contains(&"bundle_benchmark_invocation_manifest_artifact_contract_present")
    );

    let _ = fs::remove_file(score_input_path);
    let _ = fs::remove_file(verify_report_path);
    let _ = fs::remove_dir_all(output_root);
}

#[test]
fn frankenctl_benchmark_score_extensionless_output_path_materializes_bundle() {
    let score_input_path = temp_path("frankenctl_benchmark_score_input_extensionless", "json");
    let output_root = temp_dir("frankenctl_benchmark_bundle_extensionless");
    let score_output_path = output_root.join("benchmark_score");
    let bundle_dir = output_root.join("benchmark_score.bundle");
    let bundle_results_path = bundle_dir.join("results.json");

    write_benchmark_score_input(&score_input_path);

    let score_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--input",
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8"),
            "--trace-id",
            "trace-bench-score-extensionless",
            "--decision-id",
            "decision-bench-score-extensionless",
            "--policy-id",
            "policy-bench-score-extensionless",
            "--output",
            score_output_path
                .to_str()
                .expect("score output path should be valid utf8"),
        ])
        .output()
        .expect("benchmark score command should execute");

    assert!(
        score_output.status.success(),
        "benchmark score failed with stderr={}",
        String::from_utf8_lossy(&score_output.stderr)
    );
    let score_json = parse_stdout_json(&score_output);
    assert_eq!(
        score_json["output"].as_str(),
        Some(
            score_output_path
                .to_str()
                .expect("score output path should be valid utf8")
        )
    );
    assert_eq!(
        score_json["bundle"].as_str(),
        Some(
            bundle_dir
                .to_str()
                .expect("bundle dir should be valid utf8")
        )
    );
    assert!(score_output_path.is_file());
    assert!(bundle_results_path.is_file());
    assert!(bundle_dir.join("env.json").is_file());

    let score_output_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&score_output_path).expect("requested score output should be written"),
    )
    .expect("requested score output should parse");
    let bundle_results_json: serde_json::Value = serde_json::from_slice(
        &fs::read(&bundle_results_path).expect("bundle results should be written"),
    )
    .expect("bundle results should parse");
    assert_eq!(score_output_json, bundle_results_json);

    let _ = fs::remove_file(score_input_path);
    let _ = fs::remove_dir_all(output_root);
}

#[test]
fn frankenctl_benchmark_verify_detects_results_digest_tampering() {
    let score_input_path = temp_path("frankenctl_benchmark_score_input_tamper", "json");
    let bundle_dir = temp_dir("frankenctl_benchmark_bundle_tamper");
    let bundle_results_path = bundle_dir.join("results.json");

    write_benchmark_score_input(&score_input_path);

    let score_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "score",
            "--input",
            score_input_path
                .to_str()
                .expect("score input path should be valid utf8"),
            "--trace-id",
            "trace-bench-score-tamper",
            "--decision-id",
            "decision-bench-score-tamper",
            "--policy-id",
            "policy-bench-score-tamper",
            "--output",
            bundle_results_path
                .to_str()
                .expect("bundle results path should be valid utf8"),
        ])
        .output()
        .expect("benchmark score command should execute");

    assert!(
        score_output.status.success(),
        "benchmark score failed with stderr={}",
        String::from_utf8_lossy(&score_output.stderr)
    );

    let mut tampered_results =
        fs::read_to_string(&bundle_results_path).expect("results.json should be readable");
    tampered_results.push('\n');
    fs::write(&bundle_results_path, tampered_results).expect("results.json should rewrite");

    let verify_output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "verify",
            "--bundle",
            bundle_dir
                .to_str()
                .expect("bundle path should be valid utf8"),
        ])
        .output()
        .expect("benchmark verify command should execute");

    assert_eq!(verify_output.status.code(), Some(25));
    let verify_report = parse_stdout_json(&verify_output);
    assert_eq!(verify_report["claim_type"].as_str(), Some("benchmark"));
    assert_eq!(
        verify_report["trace_id"].as_str(),
        Some("trace-bench-score-tamper")
    );
    assert_eq!(
        verify_report["decision_id"].as_str(),
        Some("decision-bench-score-tamper")
    );
    assert_eq!(
        verify_report["policy_id"].as_str(),
        Some("policy-bench-score-tamper")
    );
    assert_eq!(
        verify_report["component"].as_str(),
        Some("third_party_verifier")
    );
    assert_eq!(
        verify_report["observability_mode"]["mode_id"].as_str(),
        Some("default_capture")
    );
    assert_eq!(
        verify_report["observability_mode"]["capture_semantics"].as_str(),
        Some("default_mixed_capture")
    );
    assert_eq!(
        verify_report["observability_mode"]["lossless"].as_bool(),
        Some(false)
    );
    assert_eq!(verify_report["verdict"].as_str(), Some("failed"));
    assert!(
        verify_report["checks"]
            .as_array()
            .is_some_and(|checks| checks.iter().any(|check| {
                check["name"].as_str() == Some("bundle_manifest_results_digest_matches")
                    && check["passed"].as_bool() == Some(false)
            }))
    );

    let _ = fs::remove_file(score_input_path);
    let _ = fs::remove_dir_all(bundle_dir);
}

// ── Replay trace serde roundtrip tests ────────────────────────────────

#[test]
fn frankenctl_replay_trace_serde_roundtrip_preserves_all_source_kinds() {
    let trace_path = temp_path("frankenctl_replay_serde_all", "json");

    let mut trace = NondeterminismTrace::new("session-serde-all-sources");
    for (vts, source) in NondeterminismSource::ALL.iter().enumerate() {
        trace.capture(
            source.clone(),
            vec![(vts as u8)],
            (vts as u64) + 1,
            "serde-test",
        );
    }
    trace.finalise((NondeterminismSource::ALL.len() as u64) + 1);

    let serialized = serde_json::to_vec_pretty(&trace).unwrap();
    fs::write(&trace_path, &serialized).expect("trace file should write");

    let read_back = fs::read(&trace_path).expect("trace file should be readable");
    let deserialized: NondeterminismTrace =
        serde_json::from_slice(&read_back).expect("trace should deserialize");

    assert_eq!(
        deserialized.event_count(),
        NondeterminismSource::ALL.len(),
        "deserialized trace should preserve all source kind events"
    );
    assert!(deserialized.is_finalised());

    // Verify the roundtripped trace replays successfully (a raw trace is
    // replayed by explicit comparison, here against itself; a plain
    // `replay run` re-executes a run report since bd-sxh8o.5).
    let report_path = temp_path("frankenctl_replay_serde_all_report", "json");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            trace_path.to_str().unwrap(),
            "--mode",
            "best-effort",
            "--out",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("replay should execute");

    assert!(
        output.status.success(),
        "replay of roundtripped trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["replay_kind"].as_str(), Some("trace_compare"));
    assert_eq!(
        json["event_count"].as_u64(),
        Some(NondeterminismSource::ALL.len() as u64)
    );
    assert_eq!(
        json["replayed_events"].as_u64(),
        Some(NondeterminismSource::ALL.len() as u64)
    );
    assert_eq!(json["divergence_count"].as_u64(), Some(0));

    let _ = fs::remove_file(trace_path);
    let _ = fs::remove_file(report_path);
}

#[test]
fn frankenctl_compile_empty_source_file_fails_with_structured_error() {
    let source_path = temp_path("frankenctl_compile_empty", "js");
    let artifact_path = temp_path("frankenctl_compile_empty_art", "json");
    write_source(&source_path, "");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "compile",
            "--input",
            source_path.to_str().unwrap(),
            "--out",
            artifact_path.to_str().unwrap(),
        ])
        .output()
        .expect("compile empty source should execute");

    assert!(
        !output.status.success(),
        "compile of empty source should fail"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl"),
        "error should include frankenctl prefix: {stderr}"
    );
    assert!(
        stderr.contains("remediation:"),
        "error should include remediation guidance: {stderr}"
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_path);
}

#[test]
fn frankenctl_compile_deterministic_hashes_across_runs() {
    let source_path = temp_path("frankenctl_compile_determ", "js");
    let artifact_1 = temp_path("frankenctl_compile_determ_1", "json");
    let artifact_2 = temp_path("frankenctl_compile_determ_2", "json");
    write_source(&source_path, "const pi = 3;\n");

    let run_compile = |art: &std::path::Path| -> serde_json::Value {
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args([
                "compile",
                "--input",
                source_path.to_str().unwrap(),
                "--out",
                art.to_str().unwrap(),
                "--trace-id",
                "trace-determ",
                "--decision-id",
                "decision-determ",
                "--policy-id",
                "policy-determ",
            ])
            .output()
            .expect("compile should execute");
        assert!(output.status.success());
        parse_stdout_json(&output)
    };

    let json1 = run_compile(&artifact_1);
    let json2 = run_compile(&artifact_2);

    assert_eq!(
        json1["hashes"]["parse_event_ir"], json2["hashes"]["parse_event_ir"],
        "parse_event_ir hash must be deterministic across runs"
    );
    assert_eq!(
        json1["hashes"]["ir0"], json2["hashes"]["ir0"],
        "ir0 hash must be deterministic across runs"
    );

    let _ = fs::remove_file(source_path);
    let _ = fs::remove_file(artifact_1);
    let _ = fs::remove_file(artifact_2);
}

#[test]
fn frankenctl_replay_empty_trace_completes_immediately() {
    let trace_path = temp_path("frankenctl_replay_empty", "json");

    let mut trace = NondeterminismTrace::new("session-empty");
    trace.finalise(1);

    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap())
        .expect("trace file should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            trace_path.to_str().unwrap(),
            "--mode",
            "strict",
        ])
        .output()
        .expect("replay empty trace should execute");

    assert!(
        output.status.success(),
        "replay empty trace failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = parse_stdout_json(&output);
    assert_eq!(json["replay_kind"].as_str(), Some("trace_compare"));
    assert_eq!(json["event_count"].as_u64(), Some(0));
    assert_eq!(json["divergence_count"].as_u64(), Some(0));
    assert_eq!(json["complete"].as_bool(), Some(true));

    let _ = fs::remove_file(trace_path);
}

fn compare_replay_traces(
    recorded: &NondeterminismTrace,
    candidate: &NondeterminismTrace,
    mode: &str,
) -> (std::process::Output, bool) {
    let directory = tempfile::tempdir().expect("trace comparison directory");
    let trace_path = directory.path().join("recorded.json");
    let candidate_path = directory.path().join("candidate.json");
    let report_path = directory.path().join("report.json");
    fs::write(&trace_path, serde_json::to_vec(recorded).unwrap()).expect("recorded trace");
    fs::write(&candidate_path, serde_json::to_vec(candidate).unwrap()).expect("candidate trace");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["replay", "run", "--trace"])
        .arg(&trace_path)
        .arg("--compare-trace")
        .arg(&candidate_path)
        .args(["--mode", mode, "--out"])
        .arg(&report_path)
        .output()
        .expect("trace comparison executes");
    (output, report_path.exists())
}

#[test]
fn frankenctl_replay_compares_folded_decisions_even_without_retained_events() {
    for retained_event in [false, true] {
        let mut recorded = NondeterminismTrace::new("folded-decisions");
        if retained_event {
            recorded.capture(NondeterminismSource::TimerRead, vec![7], 1, "clock");
        }
        recorded.witness_deterministic(NondeterminismSource::PropertyResolution, b"own:x");
        recorded.finalise(2);

        let (identical, report_written) = compare_replay_traces(&recorded, &recorded, "strict");
        assert!(
            identical.status.success(),
            "{}",
            String::from_utf8_lossy(&identical.stderr)
        );
        assert!(report_written);
        let report = parse_stdout_json(&identical);
        assert_eq!(report["divergence_count"], 0);
        assert_eq!(report["complete"], true);

        // Retained events, counts and clocks agree; only a folded property
        // decision differs. Comparing just the event vector accepted this.
        let mut candidate = recorded.clone();
        candidate.deterministic_witness = Default::default();
        candidate.witness_deterministic(NondeterminismSource::PropertyResolution, b"prototype:x");
        assert_eq!(candidate.events, recorded.events);
        assert_eq!(
            candidate.deterministic_witness.event_count,
            recorded.deterministic_witness.event_count
        );
        for mode in ["strict", "best-effort", "validate"] {
            let (output, report_written) = compare_replay_traces(&recorded, &candidate, mode);
            if mode == "strict" {
                assert_eq!(output.status.code(), Some(2));
                assert!(
                    String::from_utf8_lossy(&output.stderr)
                        .contains("deterministic witness mismatch")
                );
                assert!(
                    !report_written,
                    "a failed comparison must not publish a success report"
                );
            } else {
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let report = parse_stdout_json(&output);
                assert_eq!(report["divergence_count"], 1);
                assert_eq!(report["critical_divergences"], 1);
                assert_eq!(report["complete"], true);
            }
        }
    }
}

#[test]
fn frankenctl_replay_rejects_missing_and_malformed_folded_decisions() {
    let mut recorded = NondeterminismTrace::new("missing-decisions");
    recorded.witness_deterministic(NondeterminismSource::ArrayCacheInvalidation, b"length:3");
    recorded.finalise(1);
    let mut missing = recorded.clone();
    missing.deterministic_witness = Default::default();
    let (output, report_written) = compare_replay_traces(&recorded, &missing, "strict");
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("deterministic witness mismatch"));
    assert!(!report_written);

    let mut malformed = missing.clone();
    malformed.deterministic_witness.digest ^= 1;
    for (recorded, candidate) in [(&malformed, &missing), (&missing, &malformed)] {
        let (output, report_written) = compare_replay_traces(recorded, candidate, "validate");
        assert_eq!(output.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid empty deterministic witness")
        );
        assert!(!report_written);
    }
}

/// Every file below `root` that contains one of `marks`.
fn files_with(root: &Path, marks: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).expect("list directory") {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let bytes = fs::read(&path).expect("read file");
            if marks.iter().any(|mark| {
                bytes
                    .windows(mark.len())
                    .any(|window| window == mark.as_bytes())
            }) {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Source, tokens and lowered code stay in memory. Only a report or artifact
/// that the user names may hold them, so whoever adds an on-disk store of
/// program text has to protect it (kbhh6.67).
#[test]
fn frankenctl_leaves_no_program_text_on_disk() {
    const MARKS: [&str; 3] = ["zqMarkerIdent7f31", "zq literal 9c22", "zqcomment51aa"];
    let program = "const zqMarkerIdent7f31 = 'zq literal 9c22'; // zqcomment51aa\n\
                   function f() { return zqMarkerIdent7f31.length; }\n\
                   exports.n = f();\n";
    let run = ["run", "--extension-id", "no-text", "--input"];
    // What onboard concludes is another test's subject.
    let cases: [(&str, Vec<&str>, Option<i32>); 8] = [
        ("run", [&run[..], &["dep.js"]].concat(), Some(0)),
        (
            "run a dependency",
            [&run[..], &["main.js"]].concat(),
            Some(0),
        ),
        (
            "run an ES module",
            [&run[..], &["main.mjs"]].concat(),
            Some(0),
        ),
        ("run a throw", [&run[..], &["throws.js"]].concat(), Some(2)),
        (
            "run a syntax error",
            [&run[..], &["broken.js"]].concat(),
            Some(2),
        ),
        (
            "run with a built-in module",
            [&run[..], &["builtin.js"]].concat(),
            Some(0),
        ),
        ("check", vec!["check", "dep.js"], Some(0)),
        ("onboard", vec!["onboard", "."], None),
    ];
    for (name, args, code) in cases {
        let project = tempfile::tempdir().expect("project");
        // The caches and temporary files of this run, and nobody else's.
        let state = tempfile::tempdir().expect("home");
        for (file, source) in [
            ("dep.js", program.to_string()),
            ("main.js", "require('./dep.js');\n".to_string()),
            (
                "dep.mjs",
                program.replace("exports.n =", "export const n ="),
            ),
            ("main.mjs", "import './dep.mjs';\n".to_string()),
            ("throws.js", format!("{program}throw new Error('x');\n")),
            ("broken.js", format!("{program}let = = ;\n")),
            (
                "builtin.js",
                format!("const path = require('path');\n{program}path.join('a');\n"),
            ),
            (
                "package.json",
                r#"{"name":"p","version":"1.0.0","main":"main.js"}"#.to_string(),
            ),
        ] {
            fs::write(project.path().join(file), source).expect("write program");
        }
        let before = files_with(project.path(), &MARKS);
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(&args)
            .current_dir(project.path())
            .env("HOME", state.path())
            .env("TMPDIR", state.path())
            .env_remove("XDG_CACHE_HOME")
            .env_remove("FRANKEN_NATIVE_CACHE_DIR")
            .output()
            .expect("run frankenctl");
        assert!(
            code.is_none() || code == output.status.code(),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(files_with(project.path(), &MARKS), before, "{name}");
        assert_eq!(
            files_with(state.path(), &MARKS),
            [] as [PathBuf; 0],
            "{name}"
        );
        if name == "run with a built-in module" {
            assert!(
                fs::read_dir(state.path().join(".cache")).is_ok(),
                "the cache of built-in modules should be in this home"
            );
        }
    }

    // The scan does find text that a user asked to have written.
    let project = tempfile::tempdir().expect("project");
    fs::write(project.path().join("dep.js"), program).expect("write program");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([&run[..], &["dep.js", "--out", "report.json"]].concat())
        .current_dir(project.path())
        .output()
        .expect("run frankenctl");
    assert!(output.status.success());
    assert_eq!(
        files_with(project.path(), &MARKS),
        ["dep.js", "report.json"].map(|file| project.path().join(file))
    );
}

#[test]
fn frankenctl_fleet_replay_consumes_validated_aggregate_and_preserves_node_commitments() {
    use frankenengine_engine::fleet_trace_total_order::{
        FleetTraceNode, assemble_fleet_trace, node_id_from_session,
    };

    let directory = tempfile::tempdir().expect("fleet replay directory");
    let fleet_dir = directory.path().join("nodes");
    fs::create_dir(&fleet_dir).expect("node directory");
    let anchor_path = fleet_dir.join("anchor.json");
    let peer_path = fleet_dir.join("peer.json");
    let comparison_path = directory.path().join("comparison.json");

    let mut anchor = NondeterminismTrace::new("alpha");
    anchor.capture_started_vts = 5;
    anchor.capture(NondeterminismSource::TimerRead, vec![1], 7, "a");
    anchor.capture(NondeterminismSource::TimerRead, vec![2], 7, "a");
    anchor.witness_deterministic(NondeterminismSource::PropertyResolution, b"a.x");
    anchor.finalise(8);
    let mut peer = NondeterminismTrace::new("beta");
    peer.capture_started_vts = 2;
    for (timestamp, value) in [(3, 3), (7, 4), (9, 5)] {
        peer.capture(NondeterminismSource::TimerRead, vec![value], timestamp, "b");
    }
    peer.witness_deterministic(NondeterminismSource::ArrayCacheInvalidation, b"length:1");
    peer.finalise(11);
    let nodes = [anchor.clone(), peer.clone()].map(|trace| {
        FleetTraceNode::new(
            node_id_from_session(&trace.session_id, "unused").unwrap(),
            trace,
        )
    });
    let comparison = assemble_fleet_trace("alpha", &nodes).expect("valid fleet");
    fs::write(&anchor_path, serde_json::to_vec(&anchor).unwrap()).unwrap();
    fs::write(&peer_path, serde_json::to_vec(&peer).unwrap()).unwrap();
    fs::write(
        &comparison_path,
        serde_json::to_vec(&comparison.trace).unwrap(),
    )
    .unwrap();
    let run = || {
        Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["replay", "run", "--trace"])
            .arg(&anchor_path)
            .arg("--fleet-trace")
            .arg(&fleet_dir)
            .arg("--compare-trace")
            .arg(&comparison_path)
            .args(["--mode", "strict"])
            .output()
            .expect("fleet replay executes")
    };

    // The anchor is also in the directory. Its events must appear exactly
    // once, equal local timestamps retain sequence order, and the peer's
    // wider capture window must be admitted by the aggregate.
    let output = run();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(report["event_count"], 5);
    assert_eq!(report["replayed_events"], 5);
    assert_eq!(report["divergence_count"], 0);
    assert_eq!(report["complete"], true);
    assert_eq!(
        report["fleet_nodes"],
        serde_json::to_value(&comparison.nodes).unwrap()
    );

    // Keep retained events unchanged but change the peer's folded decisions.
    peer.witness_deterministic(NondeterminismSource::PropertyResolution, b"changed");
    fs::write(&peer_path, serde_json::to_vec(&peer).unwrap()).unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("deterministic witness mismatch"));

    // A bad local sequence cannot be repaired by the global renumbering.
    peer.events[0].sequence = 4;
    fs::write(&peer_path, serde_json::to_vec(&peer).unwrap()).unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("non-contiguous trace"));

    // A second file claiming the anchor identity is different from finding
    // the actual anchor file in the directory and must be rejected.
    fs::write(&peer_path, serde_json::to_vec(&anchor).unwrap()).unwrap();
    let output = run();
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate fleet trace node id"));
}

#[test]
fn frankenctl_replay_unfinished_trace_fails_closed() {
    let trace_path = temp_path("frankenctl_replay_unfinished", "json");

    let mut trace = NondeterminismTrace::new("session-unfinished");
    trace.capture(
        NondeterminismSource::TimerRead,
        vec![1, 2, 3],
        1,
        "integration-test",
    );

    fs::write(&trace_path, serde_json::to_vec_pretty(&trace).unwrap())
        .expect("trace file should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "replay",
            "run",
            "--trace",
            trace_path.to_str().unwrap(),
            "--compare-trace",
            trace_path.to_str().unwrap(),
            "--mode",
            "strict",
        ])
        .output()
        .expect("replay unfinished trace should execute");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(stderr.contains("trace is not finalised"), "{stderr}");

    let _ = fs::remove_file(trace_path);
}

#[test]
fn frankenctl_benchmark_verify_missing_bundle_dir_fails() {
    let bundle_dir = temp_path("frankenctl_benchmark_verify_missing_bundle_dir", "bundle");
    let missing_results_path = bundle_dir.join("results.json");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "verify",
            "--bundle",
            bundle_dir
                .to_str()
                .expect("bundle dir path should be valid utf8"),
        ])
        .output()
        .expect("benchmark verify with missing bundle should execute");

    assert_eq!(
        output.status.code(),
        Some(2),
        "benchmark verify should fail for missing bundle dir"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=benchmark"),
        "stderr should include benchmark command label, got: {stderr}"
    );
    assert!(
        stderr.contains("benchmark verify requires --bundle <dir> containing"),
        "stderr should preserve missing-bundle failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            missing_results_path
                .to_str()
                .expect("missing results path should be valid utf8")
        ),
        "stderr should name the missing results path, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Validate benchmark subcommand args (run|score|verify), then rerun `frankenctl benchmark ...`."
        ),
        "stderr should include runtime remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_verify_missing_bundle_flag_fails_with_parse_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["benchmark", "verify", "--summary"])
        .output()
        .expect("benchmark verify parse failure should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("benchmark verify requires --bundle <dir>"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_verify_unknown_flag_fails_with_parse_remediation() {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "verify",
            "--bundle",
            "/tmp/frankenctl-benchmark-verify",
            "--bogus",
        ])
        .output()
        .expect("benchmark verify unknown flag should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=parse"),
        "stderr should include parse command label, got: {stderr}"
    );
    assert!(
        stderr.contains("unknown benchmark verify flag `--bogus`"),
        "stderr should preserve parse failure, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Run `frankenctl --help` for full command usage and required arguments."
        ),
        "stderr should include parse remediation, got: {stderr}"
    );
}

#[test]
fn frankenctl_benchmark_verify_incomplete_bundle_fails_with_runtime_remediation() {
    let bundle_dir = temp_dir("frankenctl_benchmark_verify_incomplete_bundle");
    fs::write(bundle_dir.join("env.json"), "{}\n").expect("env.json should write");

    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "benchmark",
            "verify",
            "--bundle",
            bundle_dir
                .to_str()
                .expect("bundle dir path should be valid utf8"),
        ])
        .output()
        .expect("benchmark verify incomplete bundle should execute");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("stderr should be utf8");
    assert!(
        stderr.contains("[frankenctl trace_id=frankenctl-"),
        "stderr should include trace id, got: {stderr}"
    );
    assert!(
        stderr.contains("command=benchmark"),
        "stderr should include benchmark command label, got: {stderr}"
    );
    assert!(
        stderr.contains("benchmark verify requires --bundle <dir> containing"),
        "stderr should preserve incomplete-bundle failure, got: {stderr}"
    );
    assert!(
        stderr.contains("results.json"),
        "stderr should identify the missing required bundle artifact, got: {stderr}"
    );
    assert!(
        stderr.contains(
            "remediation: Validate benchmark subcommand args (run|score|verify), then rerun `frankenctl benchmark ...`."
        ),
        "stderr should include runtime remediation, got: {stderr}"
    );

    let _ = fs::remove_dir_all(bundle_dir);
}

// These tests exercise the public CLI with complete source files. The tiny
// classic factory below observes emitted call semantics; it is not a React
// renderer and does not establish browser, SSR or hydration compatibility.
mod react_module_cli {
    use std::fs;
    use std::path::Path;
    use std::process::{Command, Output};

    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
    use frankenengine_engine::execution_orchestrator::{
        ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
    };
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};
    use serde_json::{Value, json};

    fn compile(input: &Path, source_form: &str, runtime: Option<&str>) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_frankenctl"));
        command
            .args(["react", "compile", "--input"])
            .arg(input)
            .args(["--source-form", source_form, "--sourcemap"]);
        if let Some(runtime) = runtime {
            command.args(["--runtime", runtime]);
        }
        command
            .output()
            .expect("execute public React compile command")
    }

    fn successful_report(output: &Output) -> Value {
        assert!(
            output.status.success(),
            "command failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("CLI emits a JSON report")
    }

    fn assert_compilation_identity(report: &Value, input: &Path, source: &str) {
        let compilation = &report["compilation"];
        let code = compilation["generated_code"]
            .as_str()
            .expect("generated code");
        let source_hash = ContentHash::compute(source.as_bytes()).to_hex();
        let code_hash = ContentHash::compute(code.as_bytes()).to_hex();
        assert_eq!(compilation["input_hash"], source_hash);
        assert_eq!(compilation["receipt"]["input_hash"], source_hash);
        assert_eq!(compilation["generated_code_hash"], code_hash);
        assert_eq!(compilation["receipt"]["output_hash"], code_hash);
        assert_eq!(
            compilation["config_hash"],
            compilation["receipt"]["config_hash"]
        );
        let map: Value = serde_json::from_str(
            compilation["source_map"]
                .as_str()
                .expect("requested source map"),
        )
        .expect("source-map JSON");
        assert_eq!(map["version"], 3);
        assert_eq!(map["sources"][0], input.display().to_string());
        assert_eq!(map["sourcesContent"][0], source);
        CanonicalEs2020Parser
            .parse(code, ParseGoal::Module)
            .expect("delivered code is a valid ECMAScript module");
    }

    fn execute_emitted_module(root: &Path, generated: &str) -> Vec<String> {
        let entry = root.join("compiled.mjs");
        fs::write(&entry, generated).expect("write delivered module");
        let package = ExtensionPackage {
            extension_id: "react-module-cli-execution".to_string(),
            source: generated.to_string(),
            source_file: Some(entry.display().to_string()),
            module_root: Some(root.display().to_string()),
            capabilities: vec!["builtin".to_string(), "module_load".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        ExecutionOrchestrator::new(OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            ..Default::default()
        })
        .execute(&package)
        .unwrap_or_else(|error| {
            panic!("CLI-emitted JavaScript did not execute: {error}\n{generated}")
        })
        .console_output
        .into_iter()
        .map(|line| line.message)
        .collect()
    }

    #[test]
    fn jsx_module_preserves_imports_exports_directives_and_executes_in_source_order() {
        let root = tempfile::tempdir().expect("module fixture");
        let input = root.path().join("Card.jsx");
        let source = r#""use client";
import { suffix } from "./suffix.mjs";
const calls = [];
const React = {
    createElement(type, props, ...children) {
        calls.push(type);
        return {type, props, children};
    }
};
export function Card(label) {
    return <article title={label}><b>{label + suffix}</b></article>;
}
export default Card;
console.log(JSON.stringify(Card("ready")));
console.log(calls.join(","));
"#;
        fs::write(&input, source).expect("write complete JSX module");
        fs::write(
            root.path().join("suffix.mjs"),
            "export const suffix = '!';\n",
        )
        .expect("write local dependency");

        let report = successful_report(&compile(&input, "jsx", Some("classic")));
        assert_compilation_identity(&report, &input, source);
        let code = report["compilation"]["generated_code"].as_str().unwrap();
        assert!(code.starts_with("\"use client\";"));
        assert!(code.contains("export default Card"));
        let lines = execute_emitted_module(root.path(), code);
        assert_eq!(lines.len(), 2);
        assert_eq!(
            serde_json::from_str::<Value>(&lines[0]).unwrap(),
            json!({
                "type": "article",
                "props": {"title": "ready"},
                "children": [{
                    "type": "b",
                    "props": null,
                    "children": ["ready!"]
                }]
            })
        );
        assert_eq!(lines[1], "b,article");
    }

    #[test]
    fn tsx_module_erases_types_and_keeps_runtime_and_original_file_identity() {
        let root = tempfile::tempdir().expect("module fixture");
        let input = root.path().join("TypedCard.tsx");
        let source = r#""use client";
import { label } from "./labels.mjs";
type Props = { value: string };
export default function Card(props: Props) {
    return <section>{label + props.value}</section>;
}
"#;
        fs::write(&input, source).expect("write complete TSX module");

        let first = successful_report(&compile(&input, "tsx", Some("jsx-dev")));
        assert_compilation_identity(&first, &input, source);
        let code = first["compilation"]["generated_code"].as_str().unwrap();
        assert!(code.starts_with("\"use client\";"));
        assert!(code.contains("jsxDEV"));
        assert!(code.contains("react/jsx-dev-runtime"));
        assert!(code.contains("./labels.mjs"));
        assert!(code.contains("export default function Card"));
        assert!(!code.contains("type Props"));
        assert!(!code.contains("props: Props"));
        assert_eq!(
            first,
            successful_report(&compile(&input, "tsx", Some("jsx-dev"))),
            "identical file bytes and options must produce identical receipts and maps"
        );
    }

    #[test]
    fn type_only_tsx_file_is_an_empty_executable_module() {
        let root = tempfile::tempdir().expect("module fixture");
        let input = root.path().join("types.tsx");
        let source = "export interface Props { title: string }\n";
        fs::write(&input, source).expect("write type-only module");

        let report = successful_report(&compile(&input, "tsx", Some("automatic")));
        assert_compilation_identity(&report, &input, source);
        let code = report["compilation"]["generated_code"].as_str().unwrap();
        assert!(!code.contains("interface"));
        assert!(!code.contains("react/jsx-runtime"));
        assert!(execute_emitted_module(root.path(), code).is_empty());
    }

    #[test]
    fn malformed_module_is_refused_before_an_existing_report_is_touched() {
        let root = tempfile::tempdir().expect("module fixture");
        let input = root.path().join("Broken.jsx");
        let report = root.path().join("compile.json");
        let previous = b"previous report must survive";
        fs::write(&report, previous).expect("existing report");
        for source in [
            "export const = <div/>;",
            "export default <div></span>;",
            "export default <div>{value +}</div>;",
        ] {
            fs::write(&input, source).expect("malformed module fixture");
            let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
                .args(["react", "compile", "--input"])
                .arg(&input)
                .args(["--source-form", "jsx", "--runtime", "automatic", "--out"])
                .arg(&report)
                .output()
                .expect("execute malformed compile");
            assert!(!output.status.success(), "{source}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("react compile failed"),
                "unexpected refusal for {source}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(fs::read(&report).unwrap().as_slice(), previous);
        }
    }

    #[test]
    fn explicit_fragment_form_retains_its_expression_boundary() {
        let root = tempfile::tempdir().expect("fragment fixture");
        let input = root.path().join("fragment.jsx");
        let source = "<><span>one</span><span>two</span></>";
        fs::write(&input, source).expect("fragment source");
        let report = successful_report(&compile(&input, "jsx-fragment", None));
        assert_compilation_identity(&report, &input, source);
        assert!(
            report["compilation"]["generated_code"]
                .as_str()
                .unwrap()
                .contains("Fragment")
        );

        fs::write(&input, "export default <span>whole module</span>;")
            .expect("module supplied to fragment API");
        assert!(
            !compile(&input, "jsx-fragment", None).status.success(),
            "fragment mode must not silently accept a complete module"
        );
    }

    #[test]
    fn doctor_accepts_complete_jsx_tsx_and_type_only_source_files() {
        let root = tempfile::tempdir().expect("doctor fixture");
        for (name, source) in [
            (
                "App.jsx",
                "import { label } from './labels.js'; export function App() { return <div>{label}</div>; }\n",
            ),
            (
                "Card.tsx",
                "type Props = { title: string };\nexport default function Card(props: Props) {\n    return <b>{props.title}</b>;\n}\n",
            ),
            ("labels.js", "export const label = 'ready';\n"),
            ("types.ts", "export interface Props { title: string }\n"),
        ] {
            fs::write(root.path().join(name), source).expect("doctor source file");
        }
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["react", "doctor", "--input"])
            .arg(root.path())
            .output()
            .expect("execute public React doctor");
        let report = successful_report(&output);
        assert_eq!(report["blocked"], false);
        assert_eq!(report["ready"], true);
        assert_eq!(report["entries_analyzed"], 0);
        assert_eq!(report["support_repro_index"]["entry_count"], 0);
    }

    #[test]
    fn doctor_retains_lowering_warnings_inside_module_expression_containers() {
        let root = tempfile::tempdir().expect("doctor fixture");
        let input = root.path().join("DuplicateKey.jsx");
        fs::write(
            &input,
            "export function App() { return <section>{[1].map(value => <span key=\"first\" key=\"last\">{value}</span>)}</section>; }\n",
        )
        .expect("module with nested JSX warning");
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["react", "doctor", "--input"])
            .arg(&input)
            .args(["--min-severity", "warning"])
            .output()
            .expect("execute doctor warning case");
        let report: Value =
            serde_json::from_slice(&output.stdout).expect("doctor emits its diagnostic report");
        let entries = report["support_repro_index"]["entries"]
            .as_array()
            .expect("diagnostic entries");
        assert!(
            entries.iter().any(|entry| {
                entry["severity"] == "warning"
                    && entry["tags"]
                        .as_array()
                        .is_some_and(|tags| tags.iter().any(|tag| tag == "FE-RJL-0010"))
            }),
            "the module compiler must retain duplicate-key lowering warnings: {report}"
        );
        assert!(
            entries.iter().all(|entry| !entry["entry_id"]
                .as_str()
                .unwrap()
                .starts_with("ast-compile-error")),
            "a valid module with a lowering warning is not a compile error: {report}"
        );
    }
}

mod conformal_drift_cli_tests {
    use super::*;
    use frankenengine_engine::conformal_calibration_operator::{
        ConformalDriftSnapshot, ConformalDriftThresholds, SequentialObservation,
        WARN_COVERAGE_BELOW_TARGET, WARN_SPLIT_LEAKAGE, WARN_STALE_CALIBRATION,
        WARN_VILLE_E_VALUE_CROSSED, WARN_WARMUP_OR_SATURATED,
    };
    use serde_json::Value;

    fn digest(seed: u8) -> ContentHash {
        ContentHash::from_bytes([seed; 32])
    }

    fn base_snapshot() -> ConformalDriftSnapshot {
        ConformalDriftSnapshot {
            trace_id: "trace-cli-gg5".to_string(),
            decision_id: "dec-cli-gg5".to_string(),
            alpha_millionths: 50_000,
            calibration_epoch: 10,
            decision_epoch: 12,
            max_staleness_epochs: 10,
            min_calibration_size: 20,
            calibration_scores_millionths: (1..=25).map(|i| i * 10_000).collect(),
            calibration_digests: (1..=25).map(digest).collect(),
            test_digests: vec![digest(220)],
            sequential_observations: (0..25)
                .map(|i| SequentialObservation {
                    epoch: 10 + (i % 3),
                    covered: true,
                })
                .collect(),
            thresholds: ConformalDriftThresholds::default(),
        }
    }

    fn write_snapshot(dir: &Path, name: &str, snapshot: &ConformalDriftSnapshot) -> PathBuf {
        let path = dir.join(name);
        let bytes = serde_json::to_vec_pretty(snapshot).expect("serialize conformal snapshot");
        fs::write(&path, bytes).expect("write conformal snapshot");
        path
    }

    #[test]
    fn frankenctl_runtime_conformal_drift_certified_exits_zero_and_writes_report() {
        let dir = tempfile::tempdir().expect("tempdir");
        let input = write_snapshot(dir.path(), "certified.json", &base_snapshot());
        let output_report = dir.path().join("out/drift_report.json");

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["runtime", "conformal-drift", "--input"])
            .arg(&input)
            .arg("--output")
            .arg(&output_report)
            .output()
            .expect("execute frankenctl runtime conformal-drift");

        assert_eq!(
            output.status.code(),
            Some(0),
            "certified snapshot must exit 0, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout_json: Value =
            serde_json::from_slice(&output.stdout).expect("parse conformal-drift stdout json");
        assert_eq!(stdout_json["action"].as_str(), Some("continue_certified"));
        assert_eq!(stdout_json["safe_mode_required"].as_bool(), Some(false));
        assert!(stdout_json["certified_bound"].is_object());
        assert!(output_report.exists(), "output report file must be written");
        let written_json: Value = serde_json::from_slice(
            &fs::read(&output_report).expect("read written conformal-drift report"),
        )
        .expect("parse written report");
        assert_eq!(written_json["report_hash"], stdout_json["report_hash"]);
    }

    #[test]
    fn frankenctl_runtime_conformal_drift_stale_exits_two_and_renders_summary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut snap = base_snapshot();
        snap.decision_epoch = 30; // lag=20 > max_staleness=10
        let input = write_snapshot(dir.path(), "stale.json", &snap);

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["runtime", "conformal-drift", "--input"])
            .arg(&input)
            .arg("--summary")
            .output()
            .expect("execute stale conformal-drift summary");

        assert_eq!(
            output.status.code(),
            Some(2),
            "stale calibration must fail closed with exit 2"
        );
        let summary = String::from_utf8_lossy(&output.stdout);
        assert!(summary.contains("RETRAIN_CALIBRATION"), "got: {summary}");
        assert!(summary.contains(WARN_STALE_CALIBRATION), "got: {summary}");
        assert!(summary.contains("retrain: required=true"), "got: {summary}");
    }

    #[test]
    fn frankenctl_runtime_conformal_drift_ville_and_coverage_drop_exits_two() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut snap = base_snapshot();
        snap.sequential_observations[23].covered = false;
        snap.sequential_observations[24].covered = false;
        let input = write_snapshot(dir.path(), "ville_drift.json", &snap);

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["runtime", "conformal-drift", "--input"])
            .arg(&input)
            .output()
            .expect("execute ville drift check");

        assert_eq!(output.status.code(), Some(2));
        let json: Value = serde_json::from_slice(&output.stdout).expect("parse json");
        assert_eq!(json["action"].as_str(), Some("retrain_calibration"));
        assert_eq!(json["retrain_decision"]["required"].as_bool(), Some(true));
        let codes: Vec<&str> = json["warnings"]
            .as_array()
            .expect("warnings array")
            .iter()
            .filter_map(|w| w["code"].as_str())
            .collect();
        assert!(codes.contains(&WARN_VILLE_E_VALUE_CROSSED));
        assert!(codes.contains(&WARN_COVERAGE_BELOW_TARGET));
    }

    #[test]
    fn frankenctl_runtime_conformal_drift_warmup_holds_without_purge() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut snap = base_snapshot();
        snap.calibration_scores_millionths.truncate(12);
        snap.calibration_digests.truncate(12);
        snap.sequential_observations.truncate(12);
        let input = write_snapshot(dir.path(), "warmup.json", &snap);

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["runtime", "conformal-drift", "--input"])
            .arg(&input)
            .output()
            .expect("execute warmup check");

        assert_eq!(output.status.code(), Some(2));
        let json: Value = serde_json::from_slice(&output.stdout).expect("parse json");
        assert_eq!(json["action"].as_str(), Some("hold_warmup_safe_mode"));
        assert_eq!(json["retrain_decision"]["required"].as_bool(), Some(false));
        assert_eq!(
            json["retrain_decision"]["must_purge_existing_calibration"].as_bool(),
            Some(false)
        );
        let codes: Vec<&str> = json["warnings"]
            .as_array()
            .expect("warnings array")
            .iter()
            .filter_map(|w| w["code"].as_str())
            .collect();
        assert!(codes.contains(&WARN_WARMUP_OR_SATURATED));
    }

    #[test]
    fn frankenctl_runtime_conformal_drift_split_leakage_quarantines_fail_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut snap = base_snapshot();
        snap.test_digests = vec![digest(3)]; // leaks calibration digest(3)
        let input = write_snapshot(dir.path(), "leak.json", &snap);

        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["runtime", "conformal-drift", "--input"])
            .arg(&input)
            .output()
            .expect("execute leakage check");

        assert_eq!(output.status.code(), Some(2));
        let json: Value = serde_json::from_slice(&output.stdout).expect("parse json");
        assert_eq!(json["action"].as_str(), Some("quarantine_split_leakage"));
        assert_eq!(
            json["retrain_decision"]["must_purge_existing_calibration"].as_bool(),
            Some(true)
        );
        assert!(json["certified_bound"].is_null());
        let codes: Vec<&str> = json["warnings"]
            .as_array()
            .expect("warnings array")
            .iter()
            .filter_map(|w| w["code"].as_str())
            .collect();
        assert!(codes.contains(&WARN_SPLIT_LEAKAGE));
    }
}
