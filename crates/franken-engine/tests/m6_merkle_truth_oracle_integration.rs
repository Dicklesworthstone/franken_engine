//! Pillar 1 M6 Covered-Cone Merkle Recertification & Unified Truth Oracle tests
//! (`bd-rc-2026-12-14-bridge-kbhh6.5` & `bd-rc-2026-12-14-bridge-kbhh6.6`).
//!
//! Verifies:
//! 1. Determinism: computing H_cone(c) twice with shuffled path order produces bit-identical
//!    SHA-256 Merkle roots.
//! 2. Selective Invalidation: mutating a file inside FE-CLAIM-001's covered cone invalidates
//!    FE-CLAIM-001 (`STALE_CONE_DRIFT` citing the exact changed path) while leaving orthogonal
//!    FE-CLAIM-007 `FRESH_VERIFIED`.
//! 3. Fail-Closed Tamper Tests:
//!    - Flipping 1 byte in a primary artifact (reproducing FE-CLAIM-008 corruption) returns
//!      `FAIL_CLOSED_TAMPER` + exit code 2.
//!    - Corrupting or omitting `repro.lock` fails closed (`FAIL_CLOSED_TAMPER`).
//!    - Unified `evaluate_claim_matrix_truth` verdict and exit_code stay strictly consistent.

#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

use frankenengine_engine::claim_evidence_ledger::{
    ClaimRecertStatus, compute_covered_cone_merkle_root, evaluate_claim_covered_cone,
    evaluate_claim_matrix_truth,
};
use frankenengine_engine::evidence_manifest::sha256_hex;

fn write_claim_bundle(
    repo: &Path,
    claim_id: &str,
    primary_rel: &str,
    source_files: &[&str],
    recipe: &str,
    env_digest: &str,
    generated_at_utc: &str,
) {
    let primary_bytes = fs::read(repo.join(primary_rel)).expect("read primary");
    let primary_sha = sha256_hex(&primary_bytes);

    let mut cone_paths: Vec<String> = source_files.iter().map(|s| (*s).to_string()).collect();
    cone_paths.push(primary_rel.to_string());
    if repo.join("rust-toolchain.toml").is_file() {
        cone_paths.push("rust-toolchain.toml".to_string());
    }
    if repo.join("Cargo.lock").is_file() {
        cone_paths.push("Cargo.lock".to_string());
    }

    let (cone, missing) = compute_covered_cone_merkle_root(repo, &cone_paths, env_digest, recipe)
        .expect("compute cone");
    assert!(missing.is_empty(), "unexpected missing files: {missing:?}");

    let ev_dir = repo.join("docs/evidence").join(claim_id);
    fs::create_dir_all(&ev_dir).expect("mkdir evidence dir");

    let lock = serde_json::json!({
        "schema_version": "frankenengine.reproducibility.lock.v1",
        "generated_at_utc": generated_at_utc,
        "commands": { "verification": recipe },
        "inputs": {
            "primary_artifact": {
                "path": primary_rel,
                "hash": primary_sha,
                "size_bytes": primary_bytes.len()
            },
            "source_files": source_files,
            "dependencies": ["rust-toolchain.toml", "Cargo.lock"]
        },
        "covered_cone_merkle_root": cone.merkle_root,
        "covered_cone_file_hashes": cone.files,
    });
    let lock_bytes = serde_json::to_vec_pretty(&lock).expect("serialize lock");
    let lock_sha = sha256_hex(&lock_bytes);
    fs::write(ev_dir.join("repro.lock"), &lock_bytes).expect("write repro.lock");

    let manifest = serde_json::json!({
        "claim_id": claim_id,
        "generated_at_utc": generated_at_utc,
        "covered_cone_merkle_root": cone.merkle_root,
        "covered_file_count": cone.file_count,
        "primary_artifact_sha256": primary_sha,
        "repro_lock_sha256": lock_sha,
    });
    fs::write(
        ev_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    )
    .expect("write manifest.json");
}

fn setup_two_claim_repo() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("crates/franken-engine/src")).expect("mkdir src");
    fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    fs::write(
        root.join("rust-toolchain.toml"),
        "channel = \"nightly-2026-09-21\"\n",
    )
    .expect("tc");
    fs::write(root.join("Cargo.lock"), "version = 4\n").expect("lock");
    fs::write(
        root.join("crates/franken-engine/src/orchestrator.rs"),
        "pub fn run() -> u32 { 1 }\n",
    )
    .expect("orch");
    fs::write(
        root.join("crates/franken-engine/src/cli_docs.rs"),
        "pub fn help() -> &'static str { \"ok\" }\n",
    )
    .expect("cli_docs");
    fs::write(
        root.join("README.md"),
        "# FrankenEngine\nLicenseRef-MIT-OpenAI-Anthropic-Rider\n",
    )
    .expect("readme");

    let env_digest = "sha256:test-env-v1";
    let ts = "2026-12-14T12:00:00Z";
    write_claim_bundle(
        root,
        "FE-CLAIM-001",
        "crates/franken-engine/src/orchestrator.rs",
        &["crates/franken-engine/src/orchestrator.rs"],
        "cargo test orchestrator",
        env_digest,
        ts,
    );
    write_claim_bundle(
        root,
        "FE-CLAIM-007",
        "crates/franken-engine/src/cli_docs.rs",
        &["crates/franken-engine/src/cli_docs.rs"],
        "bash scripts/cli_docs.sh",
        env_digest,
        ts,
    );

    let matrix = serde_json::json!({
        "schema_version": "franken-engine.claim-to-proof-matrix.v1",
        "max_observed_freshness_days": 30,
        "claims": [
            { "claim_id": "FE-CLAIM-001", "allowed_state": "observed", "freshness_days": 30 },
            { "claim_id": "FE-CLAIM-007", "allowed_state": "observed", "freshness_days": 30 },
            { "claim_id": "FE-CLAIM-010", "allowed_state": "hypothesis", "freshness_days": 30 }
        ]
    });
    fs::write(
        root.join("docs/claim_to_proof_matrix_v1.json"),
        serde_json::to_vec_pretty(&matrix).expect("matrix json"),
    )
    .expect("write matrix");
    tmp
}

#[test]
fn m6_covered_cone_merkle_root_is_order_independent_and_deterministic() {
    let tmp = setup_two_claim_repo();
    let root = tmp.path();

    let order_a = vec![
        "Cargo.lock".to_string(),
        "README.md".to_string(),
        "crates/franken-engine/src/orchestrator.rs".to_string(),
        "rust-toolchain.toml".to_string(),
    ];
    let order_b = vec![
        "rust-toolchain.toml".to_string(),
        "crates/franken-engine/src/orchestrator.rs".to_string(),
        "Cargo.lock".to_string(),
        "README.md".to_string(),
        "README.md".to_string(), // duplicate must normalize identically
    ];

    let (cone_a, miss_a) =
        compute_covered_cone_merkle_root(root, &order_a, "sha256:env", "recipe-a").expect("a");
    let (cone_b, miss_b) =
        compute_covered_cone_merkle_root(root, &order_b, "sha256:env", "recipe-a").expect("b");
    assert!(miss_a.is_empty() && miss_b.is_empty());
    assert_eq!(cone_a.merkle_root, cone_b.merkle_root);
    assert_eq!(cone_a.file_count, 4);
    assert_eq!(cone_a.files, cone_b.files);
}

#[test]
fn m6_selective_invalidation_only_drifts_affected_claim_cone() {
    let tmp = setup_two_claim_repo();
    let root = tmp.path();
    let matrix_path = root.join("docs/claim_to_proof_matrix_v1.json");
    let env_digest = "sha256:test-env-v1";
    let as_of_unix = 1_797_256_800; // 2026-12-14T14:00:00Z

    // Baseline: both FE-CLAIM-001 and FE-CLAIM-007 are FRESH_VERIFIED.
    let baseline = evaluate_claim_matrix_truth(root, &matrix_path, "ci", as_of_unix, env_digest)
        .expect("eval");
    assert_eq!(baseline.verdict, "PASS");
    assert_eq!(baseline.exit_code, 0);
    assert_eq!(baseline.fresh_count, 2);
    assert_eq!(baseline.stale_count, 0);
    assert_eq!(baseline.tamper_count, 0);

    // Add a helper source file into FE-CLAIM-001's cone, stamp it, then mutate ONLY that helper
    // (keeping primary_artifact intact so this tests cone drift rather than primary tamper).
    fs::write(
        root.join("crates/franken-engine/src/helper.rs"),
        "pub const X: u32 = 1;\n",
    )
    .expect("helper");
    write_claim_bundle(
        root,
        "FE-CLAIM-001",
        "crates/franken-engine/src/orchestrator.rs",
        &[
            "crates/franken-engine/src/orchestrator.rs",
            "crates/franken-engine/src/helper.rs",
        ],
        "cargo test orchestrator",
        env_digest,
        "2026-12-14T12:00:00Z",
    );
    fs::write(
        root.join("crates/franken-engine/src/helper.rs"),
        "pub const X: u32 = 2;\n",
    )
    .expect("mutate helper");

    let after = evaluate_claim_matrix_truth(root, &matrix_path, "ci", as_of_unix, env_digest)
        .expect("eval");
    assert_eq!(after.verdict, "STALE_DRIFT");
    assert_eq!(after.exit_code, 1);
    assert_eq!(after.fresh_count, 1);
    assert_eq!(after.stale_count, 1);
    assert_eq!(after.tamper_count, 0);

    let c1 = after
        .claims
        .iter()
        .find(|c| c.claim_id == "FE-CLAIM-001")
        .expect("FE-CLAIM-001");
    match &c1.status {
        ClaimRecertStatus::StaleConeDrift { changed_paths, .. } => {
            assert!(
                changed_paths.contains(&"crates/franken-engine/src/helper.rs".to_string()),
                "expected exact changed path, got {changed_paths:?}"
            );
        }
        other => panic!("expected StaleConeDrift for FE-CLAIM-001, got {other:?}"),
    }

    let c7 = after
        .claims
        .iter()
        .find(|c| c.claim_id == "FE-CLAIM-007")
        .expect("FE-CLAIM-007");
    assert_eq!(c7.status, ClaimRecertStatus::FreshVerified);
}

#[test]
fn m6_fail_closed_tamper_catches_primary_artifact_and_corrupt_repro_lock() {
    let tmp = setup_two_claim_repo();
    let root = tmp.path();
    let matrix_path = root.join("docs/claim_to_proof_matrix_v1.json");
    let env_digest = "sha256:test-env-v1";
    let as_of_unix = 1_797_256_800;

    // 1. Flip 1 byte in FE-CLAIM-001's primary artifact (FE-CLAIM-008 defect class).
    fs::write(
        root.join("crates/franken-engine/src/orchestrator.rs"),
        "pub fn run() -> u32 { 2 }\n",
    )
    .expect("tamper primary");
    let eval1 =
        evaluate_claim_covered_cone(root, "FE-CLAIM-001", "observed", 30, as_of_unix, env_digest);
    assert!(
        matches!(eval1.status, ClaimRecertStatus::FailClosedTamper { .. }),
        "1-byte primary tamper must return FailClosedTamper, got {:?}",
        eval1.status
    );
    assert_eq!(eval1.exit_code, 2);

    let matrix_eval =
        evaluate_claim_matrix_truth(root, &matrix_path, "release", as_of_unix, env_digest)
            .expect("matrix eval");
    assert_eq!(matrix_eval.verdict, "FAIL_CLOSED_TAMPER");
    assert_eq!(matrix_eval.exit_code, 2);
    assert_eq!(matrix_eval.tamper_count, 1);

    // 2. Corrupt FE-CLAIM-007's repro.lock JSON -> also FAIL_CLOSED_TAMPER.
    fs::write(
        root.join("docs/evidence/FE-CLAIM-007/repro.lock"),
        "{not-valid-json",
    )
    .expect("corrupt");
    let eval7 =
        evaluate_claim_covered_cone(root, "FE-CLAIM-007", "observed", 30, as_of_unix, env_digest);
    assert!(matches!(
        eval7.status,
        ClaimRecertStatus::FailClosedTamper { .. }
    ));
    assert_eq!(eval7.exit_code, 2);
}
