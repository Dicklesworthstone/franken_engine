#![forbid(unsafe_code)]

//! Automated execution & anti-fixture verification for `[RC-1210-7]`
//! (`bd-rc-2026-12-10-epic-jjbob.13` / `.14`):
//! 1. Live `franken-decision-demo` execution: parses and executes real JS under
//!    `ExecutionOrchestrator`, signs with a fresh OS-entropy Ed25519 keypair,
//!    verifies the Ed25519 signature independently, and rejects 1-byte tampering.
//! 2. All 8 live canonical impossible-by-default demos (`02`, `05`, `06`, `13`,
//!    `14`, `16`, `17`, `20`) invoke real compiled engine/CLI code and contain
//!    zero `"NOTE: fixture shape check"` placeholder banners.
//! 3. All 5 unshipped/in-memory-sim demos (`07`, `09`, `15`, `18`, `19`) carry
//!    explicit `IN_MEMORY_SIM_ONLY` / `SPEC_FIXTURE_ONLY` quarantine banners in
//!    their scripts, `examples/README.md`, and `README.md`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use frankenengine_engine::signature_preimage::{Signature, VerificationKey, verify_signature};

const DECISION_DEMO_BIN: &str = env!("CARGO_BIN_EXE_franken-decision-demo");

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn verify_decision_demo_receipt(receipt: &serde_json::Value) -> Result<(), String> {
    let payload = receipt
        .get("signed_payload")
        .ok_or_else(|| "missing signed_payload".to_string())?;
    let preimage =
        serde_json::to_string(payload).map_err(|err| format!("serialize payload: {err}"))?;
    let sig_hex = receipt["ed25519_signature_hex"]
        .as_str()
        .ok_or_else(|| "missing ed25519_signature_hex".to_string())?;
    let vk_hex = receipt["verification_key_hex"]
        .as_str()
        .ok_or_else(|| "missing verification_key_hex".to_string())?;
    let sig_bytes: [u8; 64] = hex::decode(sig_hex)
        .map_err(|err| format!("decode sig: {err}"))?
        .try_into()
        .map_err(|_| "signature must be 64 bytes".to_string())?;
    let vk_bytes: [u8; 32] = hex::decode(vk_hex)
        .map_err(|err| format!("decode vk: {err}"))?
        .try_into()
        .map_err(|_| "vk must be 32 bytes".to_string())?;
    let sig = Signature::from_bytes(sig_bytes);
    let vk = VerificationKey::from_bytes(vk_bytes).map_err(|err| format!("vk: {err}"))?;
    verify_signature(&vk, preimage.as_bytes(), &sig).map_err(|err| format!("verify: {err}"))
}

#[test]
fn decision_demo_executes_real_js_with_fresh_ed25519_signing_and_tamper_rejection() {
    let first_out = Command::new(DECISION_DEMO_BIN)
        .output()
        .expect("run franken-decision-demo #1");
    assert!(
        first_out.status.success(),
        "franken-decision-demo #1 failed: stderr={}",
        String::from_utf8_lossy(&first_out.stderr)
    );
    let second_out = Command::new(DECISION_DEMO_BIN)
        .output()
        .expect("run franken-decision-demo #2");
    assert!(
        second_out.status.success(),
        "franken-decision-demo #2 failed: stderr={}",
        String::from_utf8_lossy(&second_out.stderr)
    );

    let first: serde_json::Value =
        serde_json::from_slice(&first_out.stdout).expect("parse receipt #1");
    let second: serde_json::Value =
        serde_json::from_slice(&second_out.stdout).expect("parse receipt #2");

    // 1. Live JS execution facts.
    assert!(
        first["instructions_executed"].as_u64().unwrap_or(0) > 0,
        "demo must execute real JS instructions"
    );
    assert_eq!(first["trusted_run"]["execution_value"], "2016");
    assert_eq!(first["trusted_run"]["decision"], "allow");
    // The refused host call ended the other run before it had a value.
    assert_eq!(first["execution_value"].as_str(), Some("undefined"));
    assert_ne!(
        first["decision"].as_str(),
        Some("allow"),
        "a run with a refused host call must escalate past allow"
    );
    assert!(first["evidence_entry_count"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(first["signing_algorithm"].as_str(), Some("Ed25519"));
    assert_eq!(first["signature_verified"].as_bool(), Some(true));

    // 2. Cryptographic Ed25519 verification + non-hardcoded fresh key check.
    verify_decision_demo_receipt(&first).expect("first Ed25519 signature must verify");
    verify_decision_demo_receipt(&second).expect("second Ed25519 signature must verify");
    assert_ne!(
        first["verification_key_hex"], second["verification_key_hex"],
        "verification key must come from fresh OS entropy per run, never a constant key"
    );

    // 3. Negative tamper test: mutating a single field must fail Ed25519 verification.
    let mut tampered = first.clone();
    tampered["signed_payload"]["decision"] = serde_json::json!("allow");
    assert!(
        verify_decision_demo_receipt(&tampered).is_err(),
        "tampering decision must fail Ed25519 verification"
    );
}

#[test]
fn canonical_impossible_by_default_demos_enforce_live_vs_quarantined_contract() {
    let root = repo_root();

    // 8 live canonical demos must execute real engine/CLI code and have zero fixture banners.
    let live_demos: [(&str, &str); 8] = [
        (
            "examples/02_signed_decision_receipt/verify.sh",
            "franken-decision-demo",
        ),
        ("examples/05_replay_demo/verify.sh", "frankenctl"),
        ("examples/06_capability_typed/verify.sh", "frankenctl"),
        (
            "examples/13_resource_budget_demo/verify.sh",
            "franken_resource_budget_demo",
        ),
        (
            "examples/14_revocation_first_gate/verify.sh",
            "run_live_revocation_first_gate_example.sh",
        ),
        (
            "examples/16_self_replacement_lineage/verify.sh",
            "self_replacement_lineage_replay",
        ),
        (
            "examples/17_information_flow_confinement/verify.sh",
            "22_live_ifc_declassification",
        ),
        (
            "examples/20_signed_checkpoints/verify.sh",
            "policy_checkpoint_integration",
        ),
    ];
    for (rel_path, expected_runner) in live_demos {
        let body = fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        assert!(
            !body.contains("NOTE: fixture shape check"),
            "live demo {rel_path} must not retain a placeholder fixture-only banner"
        );
        assert!(
            body.contains(expected_runner),
            "live demo {rel_path} must invoke real engine/CLI target `{expected_runner}`"
        );
    }

    // 5 unshipped/in-memory-sim demos must be explicitly quarantined.
    let quarantined_demos: [(&str, &str); 5] = [
        ("examples/07_quarantine_mesh/demo.sh", "IN_MEMORY_SIM_ONLY"),
        (
            "examples/09_anti_entropy_trust_reconciliation/verify.sh",
            "SPEC_FIXTURE_ONLY",
        ),
        (
            "examples/15_proof_carrying_optimization/verify.sh",
            "SPEC_FIXTURE_ONLY",
        ),
        (
            "examples/18_proof_guided_specialization/verify.sh",
            "SPEC_FIXTURE_ONLY",
        ),
        (
            "examples/19_red_blue_coevolution/verify.sh",
            "SPEC_FIXTURE_ONLY",
        ),
    ];
    for (rel_path, expected_tag) in quarantined_demos {
        let body = fs::read_to_string(root.join(rel_path))
            .unwrap_or_else(|err| panic!("failed to read {rel_path}: {err}"));
        assert!(
            body.contains(expected_tag),
            "quarantined demo {rel_path} must carry explicit `{expected_tag}` banner"
        );
    }

    // Both examples/README.md and root README.md must agree on the 8 live + 5 quarantined split.
    for index_path in ["examples/README.md", "README.md"] {
        let index = fs::read_to_string(root.join(index_path)).expect("read demo index");
        assert!(
            index.contains("IN_MEMORY_SIM_ONLY"),
            "{index_path} must label 07_quarantine_mesh as IN_MEMORY_SIM_ONLY"
        );
        assert!(
            index.contains("SPEC_FIXTURE_ONLY"),
            "{index_path} must label unshipped fixture demos as SPEC_FIXTURE_ONLY"
        );
        assert!(
            !index.contains("examples/14_revocation_first_gate/verify.sh` *(fixture"),
            "{index_path} must reflect that 14_revocation_first_gate is now live"
        );
        assert!(
            !index.contains("examples/16_self_replacement_lineage/verify.sh` *(fixture"),
            "{index_path} must reflect that 16_self_replacement_lineage is now live"
        );
        assert!(
            !index.contains("examples/17_information_flow_confinement/verify.sh` *(fixture"),
            "{index_path} must reflect that 17_information_flow_confinement is now live"
        );
        assert!(
            !index.contains("examples/20_signed_checkpoints/verify.sh` *(fixture"),
            "{index_path} must reflect that 20_signed_checkpoints is now live"
        );
    }
}
