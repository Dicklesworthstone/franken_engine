#![forbid(unsafe_code)]
//! Track-G proof bundle emitter (bd-cixqu.7.17.1 part 4).
//!
//! Proves the policy theorems about the shipped loss matrices and label algebra
//! with Z3, checks that the matrices also meet the finite condition the proof
//! rests on, and writes the per-claim `<FE-CLAIM-NNN>.proof.json` bundles that
//! `scripts/run_fe_claim_016_021_promotion_gate.sh` reads. Stdout has one JSON
//! line per theorem. `scripts/run_track_g_full_proof_bundle.sh` runs this and
//! rechecks every saved query with a separate Z3 process.
//!
//! Usage:
//!   cargo run --release -p frankenengine-engine --bin emit_track_g_proof_bundles
//!
//! Environment:
//!   TRACK_G_BUNDLE_DIR   override the output directory (default:
//!                        artifacts/rgc_theorem_backed_compiler_inputs)
//!
//! Exit codes:
//!   0   bundles emitted; rerun the promotion gate to consume them
//!   1   Z3 is not on PATH, or some theorem is not proven
//!   2   structural error (file write failed, etc.)

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

use frankenengine_engine::optimization_proof_carriers::{
    OptimizationVerificationStatus, build_verified_m5_optimization_carrier,
};
use frankenengine_engine::policy_theorem_engine::PolicyTheoremEngine;
use frankenengine_engine::workspace_locator::maybe_handle_build_fingerprint_flag;

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(payload) =
        maybe_handle_build_fingerprint_flag("emit_track_g_proof_bundles", &raw_args)
    {
        println!("{payload}");
        return ExitCode::SUCCESS;
    }

    let bundle_dir: PathBuf = std::env::var("TRACK_G_BUNDLE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("artifacts/rgc_theorem_backed_compiler_inputs"));

    eprintln!("[track-g] bundle dir: {}", bundle_dir.display());

    let mut engine = PolicyTheoremEngine::new();
    engine.add_capability_attenuation("Admin".to_string(), BTreeSet::from(["Read".to_string()]));
    let monotonicity = match engine.generate_monotonicity_theorems() {
        Ok(count) => count,
        Err(error) => {
            eprintln!("[track-g] {error}");
            return ExitCode::from(2);
        }
    };
    let non_interference = engine.generate_non_interference_theorems();
    let attenuation = engine.generate_attenuation_theorems();
    eprintln!(
        "[track-g] checking {monotonicity} monotonicity, {non_interference} non-interference and \
         {attenuation} attenuation theorems about tables {}",
        engine.policy_tables_hash()
    );

    let report = engine.verify_all_theorems();
    for theorem in &engine.theorems {
        let result = &engine.verification_cache[&theorem.theorem_id];
        println!(
            "{}",
            serde_json::json!({
                "theorem": theorem.theorem_id,
                "statement": theorem.statement,
                "result": theorem.verification_status,
                "counterexample": result.counterexample,
                "solver": result.verification_metadata,
                "milliseconds": result.proof_time_ms,
            })
        );
    }
    // The same property by exact arithmetic on the tables. The condition is
    // sufficient, so Z3 may prove a table that fails it, but not the reverse.
    let gaps: Vec<_> = engine
        .loss_matrices
        .iter()
        .filter_map(|matrix| Some((&matrix.matrix_id, matrix.monotonicity_gap()?)))
        .collect();
    if report.failed_theorems > 0 || !gaps.is_empty() {
        eprintln!(
            "[track-g] refusing to emit: not proven {:?}, tables with a monotonicity gap {gaps:?}",
            report.failed_theorem_ids
        );
        return ExitCode::from(1);
    }

    eprintln!("[track-g] emitting proof bundles...");
    let emitted = match engine.emit_proof_bundles(&bundle_dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[track-g] emit_proof_bundles failed: {e}");
            return ExitCode::from(2);
        }
    };
    for bundle in &emitted {
        eprintln!(
            "[track-g] emitted {} ({} theorems) -> {}",
            bundle.claim_id,
            bundle.theorem_count,
            bundle.path.display()
        );
    }

    // M5 QF_BV + IFC/capability lattice optimizer proof bundles (FE-CLAIM-019 & FE-CLAIM-020).
    let smt2_dir = bundle_dir.join("smt2");
    eprintln!(
        "[track-g] verifying M5 QF_BV optimization corpus with Z3 (smt2 dir: {})...",
        smt2_dir.display()
    );
    let (opt_carrier, opt_outcomes) = match build_verified_m5_optimization_carrier(Some(&smt2_dir))
    {
        Ok(res) => res,
        Err(e) => {
            eprintln!("[track-g] M5 optimization carrier verification failed: {e}");
            return ExitCode::from(2);
        }
    };
    for outcome in &opt_outcomes {
        eprintln!(
            "[track-g] m5 pair={} pass={} verdict={:?} z3={} cert={}",
            outcome.compiled.pair_id,
            outcome.compiled.pass_kind.as_str(),
            outcome.verdict,
            outcome.z3_outcome,
            outcome.compiled.certificate_id,
        );
    }
    if opt_carrier.verification_status != OptimizationVerificationStatus::FullyVerified {
        eprintln!(
            "[track-g] M5 optimization corpus did not reach FullyVerified ({:?}) — refusing to emit FE-CLAIM-019/020",
            opt_carrier.verification_status
        );
        return ExitCode::from(1);
    }
    let opt_emitted = match opt_carrier.emit_fe_claim_019_020_proof_bundles(&bundle_dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("[track-g] emit_fe_claim_019_020_proof_bundles failed: {e}");
            return ExitCode::from(2);
        }
    };
    if opt_emitted.len() != 2 {
        eprintln!(
            "[track-g] expected 2 optimization proof bundles (FE-CLAIM-019/020), emitted {}",
            opt_emitted.len()
        );
        return ExitCode::from(1);
    }
    for bundle in &opt_emitted {
        eprintln!(
            "[track-g] emitted {} ({} theorems) -> {}",
            bundle.claim_id,
            bundle.theorem_count,
            bundle.path.display()
        );
    }

    eprintln!(
        "[track-g] done. Recheck with: FE_CLAIM_016_021_PROOF_BUNDLE_DIR={} ./scripts/run_fe_claim_016_021_promotion_gate.sh ci",
        bundle_dir.display()
    );
    ExitCode::SUCCESS
}
