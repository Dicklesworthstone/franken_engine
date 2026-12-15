#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use frankenengine_engine::bayesian_posterior::Posterior;
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::expected_loss_selector::ContainmentAction;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::lowering_pipeline::AmbientAuthorityGrant;
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::signature_preimage::{
    Signature, VerificationKey, generate_keypair, sign_preimage, verify_signature,
};
use serde_json::json;

const EXTENSION_ID: &str = "demo:fishy";
const REPLAY_SEED: u64 = 0xDEC1_5105;
const SOURCE: &str = "let total = 0; for (let i = 0; i < 64; i++) { total += i; } total;";

fn decision_name(action: ContainmentAction) -> &'static str {
    match action {
        ContainmentAction::Allow => "allow",
        ContainmentAction::Challenge => "challenge",
        ContainmentAction::Sandbox => "sandbox",
        ContainmentAction::Suspend => "suspend",
        ContainmentAction::Terminate => "terminate",
        ContainmentAction::Quarantine => "quarantine",
    }
}

fn build_demo_package() -> ExtensionPackage {
    let broad_caps: Vec<String> = RuntimeCapability::ALL
        .iter()
        .take(11)
        .map(ToString::to_string)
        .collect();
    ExtensionPackage {
        extension_id: EXTENSION_ID.to_string(),
        source: SOURCE.to_string(),
        source_file: Some("fishy_demo.js".to_string()),
        module_root: None,
        capabilities: broad_caps,
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn run_live_signed_decision_demo() -> Result<serde_json::Value, String> {
    let package = build_demo_package();

    // Measure the real JS loop's exact instruction footprint first, then execute
    // under a tight budget (>70% utilization) so the live Bayesian guardplane
    // observes a genuine behavioral resource anomaly on the 11-capability package.
    let baseline_config = OrchestratorConfig::default();
    let baseline_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "franken-decision-demo.baseline",
        baseline_config.epoch,
        1,
        None,
    )
    .map_err(|err| format!("failed to initialize baseline runtime evidence authority: {err}"))?;
    let measured = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        baseline_config,
        RuntimeConfig::default(),
        AmbientAuthorityGrant::DenyAll,
        baseline_authority,
    )
    .map_err(|err| format!("failed to construct baseline orchestrator: {err}"))?
    .execute(&package)
    .map_err(|err| format!("failed to measure demo JS execution: {err}"))?;

    let tight_budget = measured.instructions_executed.saturating_add(1);
    let mut runtime_config = RuntimeConfig::default();
    runtime_config.execution.deterministic_budget = tight_budget;
    runtime_config.execution.throughput_budget = tight_budget;

    let run_config = OrchestratorConfig::default();
    let run_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        "franken-decision-demo.run",
        run_config.epoch,
        1,
        None,
    )
    .map_err(|err| format!("failed to initialize run runtime evidence authority: {err}"))?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        run_config,
        runtime_config,
        AmbientAuthorityGrant::DenyAll,
        run_authority,
    )
    .map_err(|err| format!("failed to construct tight-budget orchestrator: {err}"))?;

    let result = orchestrator
        .execute(&package)
        .map_err(|err| format!("live JS execution failed: {err}"))?;

    if result.instructions_executed == 0 {
        return Err("expected live JS execution to execute >0 instructions".to_string());
    }
    if result.containment_action == ContainmentAction::Allow {
        return Err(
            "expected broad-capability resource-anomaly JS run to escalate past Allow".to_string(),
        );
    }

    let prior = Posterior::default_prior();
    let posterior_after_millionths =
        (1_000_000i64 - result.posterior.p_benign).clamp(0, 1_000_000) as u32;
    let decision = decision_name(result.containment_action);
    let source_sha256 = ContentHash::compute(SOURCE.as_bytes()).to_hex();
    let guardplane_hook_scope = result
        .guardplane_hook_scope()
        .unwrap_or("unknown")
        .to_string();
    let rationale = format!(
        "Executed real JS ({} instructions, value={}) under tight budget ({}) on 11-capability package; benign posterior dropped from {} to {} millionths and triggered {}.",
        result.instructions_executed,
        result.execution_value,
        tight_budget,
        prior.p_benign,
        result.posterior.p_benign,
        decision
    );

    let signed_payload = json!({
        "extension_id": EXTENSION_ID,
        "source_sha256": source_sha256,
        "instructions_executed": result.instructions_executed,
        "execution_value": result.execution_value,
        "decision": decision,
        "rationale": rationale,
        "posterior_after_millionths": posterior_after_millionths,
        "guardplane_hook_scope": guardplane_hook_scope,
        "evidence_entry_count": result.evidence_entries.len(),
        "replay_seed": REPLAY_SEED,
    });
    let canonical_preimage = serde_json::to_string(&signed_payload)
        .map_err(|err| format!("failed to serialize signed payload: {err}"))?;

    // Fresh OS-entropy Ed25519 keypair per invocation (no hardcoded secret key).
    let (signing_key, verification_key) = generate_keypair();
    let signature = sign_preimage(&signing_key, canonical_preimage.as_bytes())
        .map_err(|err| format!("Ed25519 signing failed: {err}"))?;
    verify_signature(&verification_key, canonical_preimage.as_bytes(), &signature)
        .map_err(|err| format!("Ed25519 self-verification failed: {err}"))?;

    let ed25519_signature_hex = hex::encode(signature.to_bytes());
    let verification_key_hex = verification_key.to_hex();
    let signature_hex = ContentHash::compute(&signature.to_bytes()).to_hex();

    Ok(json!({
        "extension_id": EXTENSION_ID,
        "decision": decision,
        "rationale": rationale,
        "source_executed": SOURCE,
        "source_sha256": source_sha256,
        "instructions_executed": result.instructions_executed,
        "execution_value": result.execution_value,
        "guardplane_hook_scope": guardplane_hook_scope,
        "evidence_entry_count": result.evidence_entries.len(),
        "posterior_after_millionths": posterior_after_millionths,
        "signing_algorithm": "Ed25519",
        "signed_payload": signed_payload,
        "ed25519_signature_hex": ed25519_signature_hex,
        "verification_key_hex": verification_key_hex,
        "signature_verified": true,
        "signature_hex": signature_hex,
        "replay_seed": REPLAY_SEED,
    }))
}

fn verify_emitted_receipt(receipt: &serde_json::Value) -> Result<(), String> {
    let payload = receipt
        .get("signed_payload")
        .ok_or_else(|| "missing signed_payload".to_string())?;
    let canonical_preimage =
        serde_json::to_string(payload).map_err(|err| format!("serialize payload: {err}"))?;
    let sig_hex = receipt["ed25519_signature_hex"]
        .as_str()
        .ok_or_else(|| "missing ed25519_signature_hex".to_string())?;
    let vk_hex = receipt["verification_key_hex"]
        .as_str()
        .ok_or_else(|| "missing verification_key_hex".to_string())?;
    let sig_bytes = hex::decode(sig_hex).map_err(|err| format!("decode sig hex: {err}"))?;
    let vk_bytes = hex::decode(vk_hex).map_err(|err| format!("decode vk hex: {err}"))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "ed25519 signature must be 64 bytes".to_string())?;
    let vk_arr: [u8; 32] = vk_bytes
        .try_into()
        .map_err(|_| "ed25519 verification key must be 32 bytes".to_string())?;
    let signature = Signature::from_bytes(sig_arr);
    let verification_key = VerificationKey::from_bytes(vk_arr)
        .map_err(|err| format!("invalid verification key: {err}"))?;
    verify_signature(&verification_key, canonical_preimage.as_bytes(), &signature)
        .map_err(|err| format!("Ed25519 verification failed: {err}"))
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(payload) =
        frankenengine_engine::workspace_locator::maybe_handle_build_fingerprint_flag(
            "franken-decision-demo",
            &raw_args,
        )
    {
        println!("{payload}");
        return;
    }
    if raw_args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print_usage();
        return;
    }

    let receipt = match run_live_signed_decision_demo() {
        Ok(receipt) => receipt,
        Err(err) => {
            eprintln!("ERROR: {err}");
            std::process::exit(1);
        }
    };
    if let Err(err) = verify_emitted_receipt(&receipt) {
        eprintln!("ERROR: emitted receipt failed Ed25519 verification: {err}");
        std::process::exit(1);
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&receipt).expect("demo receipt should serialize")
    );
}

fn print_usage() {
    println!(
        "\
franken-decision-demo usage:

  franken-decision-demo [--help]

Runs the deterministic guardplane decision demo and prints a signed JSON receipt."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_decision_demo_executes_real_js_signs_with_fresh_ed25519_and_rejects_tamper() {
        let first = run_live_signed_decision_demo().expect("first live run");
        let second = run_live_signed_decision_demo().expect("second live run");

        verify_emitted_receipt(&first).expect("first receipt Ed25519 signature must verify");
        verify_emitted_receipt(&second).expect("second receipt Ed25519 signature must verify");

        assert!(first["instructions_executed"].as_u64().unwrap_or(0) > 0);
        assert_eq!(first["execution_value"].as_str(), Some("2016"));
        assert_ne!(first["decision"].as_str(), Some("allow"));
        assert_eq!(first["signing_algorithm"].as_str(), Some("Ed25519"));
        assert_eq!(first["signature_verified"].as_bool(), Some(true));
        assert!(first["evidence_entry_count"].as_u64().unwrap_or(0) >= 1);
        assert_ne!(
            first["verification_key_hex"], second["verification_key_hex"],
            "demo must generate a fresh OS-entropy Ed25519 keypair, not a hardcoded key"
        );

        let mut tampered = first.clone();
        tampered["signed_payload"]["decision"] = json!("allow");
        assert!(
            verify_emitted_receipt(&tampered).is_err(),
            "tampering signed_payload must fail Ed25519 verification"
        );
    }
}
