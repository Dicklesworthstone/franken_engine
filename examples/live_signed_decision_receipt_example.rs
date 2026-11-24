#![forbid(unsafe_code)]
//! Live example of generating and cryptographically verifying an Ed25519-signed
//! decision receipt (bd-9vouw.20).
//!
//! Unlike placeholder/fixture demos, this example:
//!   - computes a real SHA-256 `evidence_hash_chain_root` via `ContentHash::compute`
//!   - generates a real Ed25519 keypair via `signature_preimage`
//!   - signs a canonical domain-separated preimage of the `ReceiptRecord` with Ed25519
//!   - writes `receipt.json`, `verification_key.json`, and `run_manifest.json`
//!   - reloads `receipt.json` from disk, cryptographically verifies the Ed25519
//!     signature, and confirms a tampered copy fails closed before exiting 0.
//!
//! Usage:
//!   cargo run -p frankenengine-engine --example live_signed_decision_receipt_example --no-default-features
//!   cargo run -p frankenengine-engine --example live_signed_decision_receipt_example --no-default-features -- --out-dir <dir>
//!   cargo run -p frankenengine-engine --example live_signed_decision_receipt_example --no-default-features -- --verify <receipt.json> [--expected-pubkey <hex>]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use frankenengine_engine::evidence_contract::{
    ActionType, DecisionAction, ExpectedLossEntry, PosteriorSnapshot, ReceiptRecord,
    SignatureAlgorithm, SignatureBundle, VerificationMetadata,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::{
    SIGNATURE_LEN, Signature, SigningKey, VERIFICATION_KEY_LEN, VerificationKey, generate_keypair,
    sign_preimage, verify_signature,
};

const RECEIPT_SIGNING_DOMAIN: &[u8] = b"franken-engine.signed-decision-receipt.ed25519.v1\0";

fn append_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn append_str(buf: &mut Vec<u8>, s: &str) {
    append_len_prefixed(buf, s.as_bytes());
}

fn append_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn append_u32(buf: &mut Vec<u8>, value: u32) {
    buf.extend_from_slice(&value.to_be_bytes());
}

fn append_f64_bits(buf: &mut Vec<u8>, value: f64) {
    let normalized = if value == 0.0 { 0.0 } else { value };
    buf.extend_from_slice(&normalized.to_bits().to_be_bytes());
}

/// Deterministic, domain-separated canonical signing preimage for a `ReceiptRecord`.
///
/// Binds every semantic field of the receipt, including the signer public key
/// and signature metadata, while omitting `signature_bundle.signature_hex`.
fn receipt_signing_preimage(receipt: &ReceiptRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(RECEIPT_SIGNING_DOMAIN);
    append_str(&mut buf, &receipt.schema_version);
    append_str(&mut buf, &receipt.receipt_id);
    append_str(&mut buf, &receipt.decision_id);
    append_str(&mut buf, &receipt.policy_id);
    append_str(&mut buf, &receipt.evidence_hash_chain_root);

    append_f64_bits(&mut buf, receipt.posterior_snapshot.mean_expected_loss);
    append_f64_bits(
        &mut buf,
        receipt.posterior_snapshot.confidence_interval_95_lower,
    );
    append_f64_bits(
        &mut buf,
        receipt.posterior_snapshot.confidence_interval_95_upper,
    );
    append_f64_bits(&mut buf, receipt.posterior_snapshot.posterior_mode);
    append_u32(&mut buf, receipt.posterior_snapshot.evaluation_count);

    append_u64(&mut buf, receipt.expected_loss_vector.len() as u64);
    for entry in &receipt.expected_loss_vector {
        append_str(&mut buf, &entry.scenario);
        append_f64_bits(&mut buf, entry.probability);
        append_f64_bits(&mut buf, entry.expected_loss);
    }

    let action_label = match receipt.action.action_type {
        ActionType::Allow => "allow",
        ActionType::Deny => "deny",
        ActionType::Escalate => "escalate",
        ActionType::Quarantine => "quarantine",
        ActionType::Monitor => "monitor",
    };
    append_str(&mut buf, action_label);
    append_u64(&mut buf, receipt.action.action_parameters.len() as u64);
    for (k, v) in &receipt.action.action_parameters {
        append_str(&mut buf, k);
        append_str(&mut buf, v);
    }
    append_u64(&mut buf, receipt.action.execution_timestamp);
    append_u64(&mut buf, receipt.timestamp);

    let alg_label = match receipt.signature_bundle.signature_algorithm {
        SignatureAlgorithm::Ed25519 => "ed25519",
        SignatureAlgorithm::EcdsaP256 => "ecdsa-p256",
        SignatureAlgorithm::RsaPssSha256 => "rsa-pss-sha256",
    };
    append_str(&mut buf, alg_label);
    append_str(&mut buf, &receipt.signature_bundle.public_key_hex);
    buf.push(u8::from(receipt.signature_bundle.threshold_signature));
    append_u32(&mut buf, receipt.signature_bundle.signer_count);
    append_u32(&mut buf, receipt.signature_bundle.threshold);

    match &receipt.verification_metadata {
        Some(meta) => {
            buf.push(1);
            append_str(&mut buf, &meta.generator_version);
            append_u64(&mut buf, meta.security_epoch);
            match &meta.trace_id {
                Some(trace_id) => {
                    buf.push(1);
                    append_str(&mut buf, trace_id);
                }
                None => buf.push(0),
            }
        }
        None => buf.push(0),
    }

    match &receipt.tee_attestation_binding {
        Some(tee) => {
            buf.push(1);
            append_str(&mut buf, &tee.quote_digest);
            append_str(&mut buf, &tee.measurement_id);
            append_str(&mut buf, &tee.attested_signer_key_id);
            append_str(&mut buf, &tee.nonce);
            append_str(&mut buf, &tee.validity_window.valid_from);
            append_str(&mut buf, &tee.validity_window.valid_until);
            append_str(&mut buf, &tee.tee_platform);
            append_str(&mut buf, &tee.quote_algorithm);
        }
        None => buf.push(0),
    }

    buf
}

fn compute_evidence_hash_chain_root(
    policy_id: &str,
    posterior: &PosteriorSnapshot,
    expected_loss_vector: &[ExpectedLossEntry],
    action: &DecisionAction,
    security_epoch: SecurityEpoch,
) -> String {
    let mut material = Vec::with_capacity(256);
    material.extend_from_slice(b"franken-engine.decision-evidence-root.v1\0");
    append_str(&mut material, policy_id);
    append_u64(&mut material, security_epoch.as_u64());
    append_f64_bits(&mut material, posterior.mean_expected_loss);
    append_f64_bits(&mut material, posterior.confidence_interval_95_lower);
    append_f64_bits(&mut material, posterior.confidence_interval_95_upper);
    append_f64_bits(&mut material, posterior.posterior_mode);
    append_u32(&mut material, posterior.evaluation_count);
    append_u64(&mut material, expected_loss_vector.len() as u64);
    for entry in expected_loss_vector {
        append_str(&mut material, &entry.scenario);
        append_f64_bits(&mut material, entry.probability);
        append_f64_bits(&mut material, entry.expected_loss);
    }
    let action_label = match action.action_type {
        ActionType::Allow => "allow",
        ActionType::Deny => "deny",
        ActionType::Escalate => "escalate",
        ActionType::Quarantine => "quarantine",
        ActionType::Monitor => "monitor",
    };
    append_str(&mut material, action_label);
    append_u64(&mut material, action.execution_timestamp);
    append_u64(&mut material, action.action_parameters.len() as u64);
    for (k, v) in &action.action_parameters {
        append_str(&mut material, k);
        append_str(&mut material, v);
    }
    ContentHash::compute(&material).to_hex()
}

fn generate_signed_receipt(
    signing_key: &SigningKey,
    timestamp_ms: u64,
    epoch: SecurityEpoch,
) -> Result<ReceiptRecord, String> {
    let policy_id = "policy-standard-risk-assessment.v2".to_string();

    let posterior_snapshot = PosteriorSnapshot {
        mean_expected_loss: 0.15,
        confidence_interval_95_lower: 0.08,
        confidence_interval_95_upper: 0.22,
        posterior_mode: 0.12,
        evaluation_count: 1000,
    };

    let expected_loss_vector = vec![
        ExpectedLossEntry {
            scenario: "benign_operation".to_string(),
            probability: 0.85,
            expected_loss: 0.05,
        },
        ExpectedLossEntry {
            scenario: "moderate_risk".to_string(),
            probability: 0.12,
            expected_loss: 0.8,
        },
        ExpectedLossEntry {
            scenario: "high_risk".to_string(),
            probability: 0.03,
            expected_loss: 2.5,
        },
    ];

    let mut action_parameters = BTreeMap::new();
    action_parameters.insert(
        "reason".to_string(),
        "expected_loss_below_threshold".to_string(),
    );
    action_parameters.insert("threshold".to_string(), "0.5".to_string());

    let action = DecisionAction {
        action_type: ActionType::Allow,
        action_parameters,
        execution_timestamp: timestamp_ms,
    };

    let evidence_hash_chain_root = compute_evidence_hash_chain_root(
        &policy_id,
        &posterior_snapshot,
        &expected_loss_vector,
        &action,
        epoch,
    );

    let verification_key = signing_key.verification_key();
    let signature_bundle = SignatureBundle {
        signature_algorithm: SignatureAlgorithm::Ed25519,
        signature_hex: String::new(),
        public_key_hex: verification_key.to_hex(),
        threshold_signature: false,
        signer_count: 1,
        threshold: 1,
    };

    let verification_metadata = VerificationMetadata {
        generator_version: env!("CARGO_PKG_VERSION").to_string(),
        security_epoch: epoch.as_u64(),
        trace_id: Some(format!("trace-{timestamp_ms}")),
    };

    let mut receipt = ReceiptRecord::new(
        format!("receipt-example-{timestamp_ms}"),
        format!("decision-{timestamp_ms}"),
        policy_id,
        evidence_hash_chain_root,
        posterior_snapshot,
        expected_loss_vector,
        action,
        signature_bundle,
    )
    .with_verification_metadata(verification_metadata);
    receipt.timestamp = timestamp_ms;

    let preimage = receipt_signing_preimage(&receipt);
    let signature = sign_preimage(signing_key, &preimage)
        .map_err(|e| format!("Ed25519 signing failed: {e}"))?;
    receipt.signature_bundle.signature_hex = hex::encode(signature.to_bytes());

    verify_receipt_signature(&receipt, Some(&verification_key.to_hex()))?;
    Ok(receipt)
}

fn verify_receipt_signature(
    receipt: &ReceiptRecord,
    expected_pubkey_hex: Option<&str>,
) -> Result<(), String> {
    if let Err(errors) = receipt.validate() {
        return Err(format!(
            "receipt structure validation failed: {}",
            errors.join("; ")
        ));
    }

    if receipt.signature_bundle.signature_algorithm != SignatureAlgorithm::Ed25519 {
        return Err(format!(
            "unsupported signature algorithm {:?} (expected Ed25519)",
            receipt.signature_bundle.signature_algorithm
        ));
    }

    if let Some(expected) = expected_pubkey_hex
        && !receipt
            .signature_bundle
            .public_key_hex
            .eq_ignore_ascii_case(expected)
    {
        return Err(format!(
            "receipt signer public_key_hex {} does not match expected key {}",
            receipt.signature_bundle.public_key_hex, expected
        ));
    }

    let pubkey_bytes = hex::decode(&receipt.signature_bundle.public_key_hex)
        .map_err(|e| format!("invalid public_key_hex: {e}"))?;
    let pubkey_array: [u8; VERIFICATION_KEY_LEN] = pubkey_bytes.try_into().map_err(|_| {
        format!("public_key_hex must decode to exactly {VERIFICATION_KEY_LEN} bytes")
    })?;
    let verification_key = VerificationKey::from_bytes(pubkey_array)
        .map_err(|e| format!("invalid Ed25519 verification key: {e}"))?;

    let sig_bytes = hex::decode(&receipt.signature_bundle.signature_hex)
        .map_err(|e| format!("invalid signature_hex: {e}"))?;
    let sig_array: [u8; SIGNATURE_LEN] = sig_bytes
        .try_into()
        .map_err(|_| format!("signature_hex must decode to exactly {SIGNATURE_LEN} bytes"))?;
    let signature = Signature::from_bytes(sig_array);

    let preimage = receipt_signing_preimage(receipt);
    verify_signature(&verification_key, &preimage, &signature)
        .map_err(|e| format!("Ed25519 receipt signature verification failed: {e}"))
}

fn run_verify_mode(receipt_path: &Path, expected_pubkey: Option<&str>) -> Result<(), String> {
    let raw = fs::read_to_string(receipt_path)
        .map_err(|e| format!("failed to read {}: {e}", receipt_path.display()))?;
    let receipt: ReceiptRecord = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "failed to parse receipt JSON {}: {e}",
            receipt_path.display()
        )
    })?;
    verify_receipt_signature(&receipt, expected_pubkey)?;
    println!(
        "VERIFIED: receipt_id={} algorithm=ed25519 signer={}",
        receipt.receipt_id, receipt.signature_bundle.public_key_hex
    );
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut out_dir_override: Option<PathBuf> = None;
    let mut verify_path: Option<PathBuf> = None;
    let mut expected_pubkey: Option<String> = None;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--out-dir" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or("--out-dir requires a directory path argument")?;
                out_dir_override = Some(PathBuf::from(value));
            }
            "--verify" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or("--verify requires a receipt JSON file path")?;
                verify_path = Some(PathBuf::from(value));
            }
            "--expected-pubkey" => {
                idx += 1;
                let value = args
                    .get(idx)
                    .ok_or("--expected-pubkey requires a 64-hex Ed25519 public key")?;
                expected_pubkey = Some(value.clone());
            }
            other => {
                return Err(format!("unknown argument `{other}`").into());
            }
        }
        idx += 1;
    }

    if let Some(path) = verify_path {
        if let Err(err) = run_verify_mode(&path, expected_pubkey.as_deref()) {
            eprintln!("VERIFICATION FAILED: {err}");
            std::process::exit(1);
        }
        return Ok(());
    }

    let now_since_epoch = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let timestamp_secs = now_since_epoch.as_secs();
    let timestamp_ms = u64::try_from(now_since_epoch.as_millis()).unwrap_or(u64::MAX);
    let epoch = SecurityEpoch::from_raw(1);

    let (signing_key, verification_key) = generate_keypair();
    let receipt = generate_signed_receipt(&signing_key, timestamp_ms, epoch)?;
    let receipt_json = serde_json::to_string_pretty(&receipt)?;

    let output_dir = out_dir_override.unwrap_or_else(|| {
        PathBuf::from(format!(
            "artifacts/signed_decision_receipt/{timestamp_secs}"
        ))
    });
    fs::create_dir_all(&output_dir)?;

    let receipt_path = output_dir.join("receipt.json");
    fs::write(&receipt_path, &receipt_json)?;

    let vkey_path = output_dir.join("verification_key.json");
    let vkey_doc = serde_json::json!({
        "signature_algorithm": "ed25519",
        "verification_key_hex": verification_key.to_hex(),
    });
    fs::write(&vkey_path, serde_json::to_string_pretty(&vkey_doc)?)?;

    // Re-read the written receipt from disk and verify its Ed25519 signature.
    let reloaded: ReceiptRecord = serde_json::from_str(&fs::read_to_string(&receipt_path)?)?;
    verify_receipt_signature(&reloaded, Some(&verification_key.to_hex()))?;

    // Self-drill: confirm mutating the signed payload breaks Ed25519 verification.
    let mut tampered = reloaded.clone();
    tampered.action.action_type = ActionType::Deny;
    if verify_receipt_signature(&tampered, Some(&verification_key.to_hex())).is_ok() {
        return Err("tamper self-drill failed: mutated receipt unexpectedly verified".into());
    }

    let manifest = serde_json::json!({
        "run_id": format!("receipt-example-{timestamp_ms}"),
        "timestamp_ms": timestamp_ms,
        "example": "live_signed_decision_receipt_example",
        "signature_algorithm": "ed25519",
        "verification_key_hex": verification_key.to_hex(),
        "disk_roundtrip_verified": true,
        "tamper_rejection_verified": true,
        "artifacts": [
            {
                "path": "receipt.json",
                "type": "signed_decision_receipt",
                "schema_version": "franken-engine.signed-decision-receipt.v1"
            },
            {
                "path": "verification_key.json",
                "type": "ed25519_verification_key"
            }
        ],
        "verification_command": format!(
            "cargo run -p frankenengine-engine --example live_signed_decision_receipt_example --no-default-features -- --verify {} --expected-pubkey {}",
            receipt_path.display(),
            verification_key.to_hex()
        )
    });
    let manifest_path = output_dir.join("run_manifest.json");
    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest)?)?;

    println!("{receipt_json}");
    eprintln!(
        "VERIFIED_ON_DISK: receipt_id={} path={} signer={} tamper_rejected=true",
        receipt.receipt_id,
        receipt_path.display(),
        verification_key.to_hex()
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_engine::signature_preimage::generate_keypair_from_seed;

    fn deterministic_signing_key() -> SigningKey {
        let seed = [0x3bu8; 32];
        let (sk, _) = generate_keypair_from_seed(&seed);
        sk
    }

    #[test]
    fn signed_receipt_passes_real_ed25519_verification() {
        let sk = deterministic_signing_key();
        let vk_hex = sk.verification_key().to_hex();
        let receipt = generate_signed_receipt(&sk, 1_700_000_000_000, SecurityEpoch::from_raw(3))
            .expect("Ed25519 signing and self-verification should pass");
        verify_receipt_signature(&receipt, Some(&vk_hex))
            .expect("explicit Ed25519 verification should pass");
    }

    #[test]
    fn tampered_receipt_fields_fail_ed25519_verification() {
        let sk = deterministic_signing_key();
        let vk_hex = sk.verification_key().to_hex();
        let base = generate_signed_receipt(&sk, 1_700_000_000_000, SecurityEpoch::from_raw(3))
            .expect("generate receipt");

        let mut bad_policy = base.clone();
        bad_policy.policy_id.push_str("-tampered");
        assert!(verify_receipt_signature(&bad_policy, Some(&vk_hex)).is_err());

        let mut bad_action = base.clone();
        bad_action.action.action_type = ActionType::Deny;
        assert!(verify_receipt_signature(&bad_action, Some(&vk_hex)).is_err());

        let mut bad_evidence = base.clone();
        bad_evidence.evidence_hash_chain_root = "0".repeat(64);
        assert!(verify_receipt_signature(&bad_evidence, Some(&vk_hex)).is_err());

        let mut bad_posterior = base.clone();
        bad_posterior.posterior_snapshot.mean_expected_loss += 0.01;
        assert!(verify_receipt_signature(&bad_posterior, Some(&vk_hex)).is_err());
    }

    #[test]
    fn flipped_signature_bit_and_wrong_pubkey_fail_verification() {
        let sk = deterministic_signing_key();
        let vk_hex = sk.verification_key().to_hex();
        let base = generate_signed_receipt(&sk, 1_700_000_000_000, SecurityEpoch::from_raw(3))
            .expect("generate receipt");

        let mut sig_bytes =
            hex::decode(&base.signature_bundle.signature_hex).expect("valid hex sig");
        sig_bytes[0] ^= 0x01;
        let mut flipped = base.clone();
        flipped.signature_bundle.signature_hex = hex::encode(sig_bytes);
        assert!(verify_receipt_signature(&flipped, Some(&vk_hex)).is_err());

        let (other_sk, other_vk) = generate_keypair_from_seed(&[0x5cu8; 32]);
        assert_ne!(other_sk.verification_key().to_hex(), vk_hex);
        assert!(verify_receipt_signature(&base, Some(&other_vk.to_hex())).is_err());

        let mut swapped_key = base;
        swapped_key.signature_bundle.public_key_hex = other_vk.to_hex();
        assert!(verify_receipt_signature(&swapped_key, None).is_err());
    }

    #[test]
    fn generated_receipt_contains_no_placeholder_hex_constants() {
        let sk = deterministic_signing_key();
        let receipt = generate_signed_receipt(&sk, 1_700_000_000_000, SecurityEpoch::from_raw(3))
            .expect("generate receipt");
        let serialized = serde_json::to_string(&receipt).expect("serialize receipt");
        assert!(
            !serialized
                .to_ascii_lowercase()
                .contains(concat!("dead", "beef"))
        );
        assert!(!serialized.contains("a1b2c3d4e5f67890"));
        assert!(!serialized.contains("1234567890abcdef1234567890abcdef"));
    }
}
