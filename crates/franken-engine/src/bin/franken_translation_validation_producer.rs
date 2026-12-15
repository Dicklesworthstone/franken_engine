#![forbid(unsafe_code)]

//! Operator CLI for the live FE-CLAIM-017 translation-validation proof producer
//! (`bd-performance-conformance-bridge-tu32j.1.10`).
//!
//! Runs real JS -> IR0 -> IR1 -> IR2 -> IR3 compiler lowering plus all six G.6
//! differential abstract-interpreter validators (positive equivalence +
//! negative semantics-breaking mutation rejection) and writes:
//! - the strict E6 `ProofProducerArtifact` JSON (`--out <path>`), and/or
//! - the G.9/G.10 `<bundle-dir>/FE-CLAIM-017.proof.json` + witness artifact
//!   (`--bundle-dir <dir>`).
//!
//! Exit codes:
//! - `0` — checker verdict `Passed`; all compiler lowerings, positive
//!   differential checks, and negative mutation controls succeeded.
//! - `4` — validation failed (fail-closed `Counterexample`/`Failed` or
//!   `Unavailable`); G.9 proof bundle is refused.
//! - `2` — usage or I/O error.

use std::path::PathBuf;
use std::{env, process};

use frankenengine_engine::proof_schema::ProofCheckerResult;
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::translation_validation_proof_carrier::live_producer::{
    LiveFeClaim017Config, write_live_fe_claim_017_artifacts,
};

fn main() {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if let Some(payload) =
        frankenengine_engine::workspace_locator::maybe_handle_build_fingerprint_flag(
            "franken_translation_validation_producer",
            &raw_args,
        )
    {
        println!("{payload}");
        return;
    }
    match run() {
        Ok(code) => process::exit(code),
        Err(err) => {
            eprintln!("franken_translation_validation_producer: {err}");
            process::exit(2);
        }
    }
}

fn print_usage() {
    println!(
        "Usage: franken_translation_validation_producer [OPTIONS]\n\
         \n\
         Options:\n\
         \x20 --out <path>         Output strict E6 ProofProducerArtifact JSON path\n\
         \x20 --bundle-dir <dir>   Output directory for witness + G.9 FE-CLAIM-017.proof.json\n\
         \x20 --zone <zone>        Validation zone label (default: fe-claim-017-live)\n\
         \x20 --ticks <n>          Deterministic replay timestamp ns (default: 0)\n\
         \x20 --epoch <n>          Security epoch (default: 1)\n\
         \x20 --help               Show this help"
    );
}

fn run() -> Result<i32, String> {
    let mut e6_out: Option<PathBuf> = None;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut config = LiveFeClaim017Config::default_corpus();

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut take = |name: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("missing value for {name}"))
        };
        match arg.as_str() {
            "--help" | "-h" => {
                print_usage();
                return Ok(0);
            }
            "--out" => e6_out = Some(PathBuf::from(take("--out")?)),
            "--bundle-dir" => bundle_dir = Some(PathBuf::from(take("--bundle-dir")?)),
            "--zone" => config.zone = take("--zone")?,
            "--ticks" => {
                config.timestamp_ns = take("--ticks")?
                    .parse()
                    .map_err(|e| format!("invalid --ticks: {e}"))?;
            }
            "--epoch" => {
                let raw: u64 = take("--epoch")?
                    .parse()
                    .map_err(|e| format!("invalid --epoch: {e}"))?;
                config.security_epoch = SecurityEpoch::from_raw(raw);
            }
            other => return Err(format!("unknown argument: {other} (see --help)")),
        }
    }

    let report =
        write_live_fe_claim_017_artifacts(&config, e6_out.as_deref(), bundle_dir.as_deref())
            .map_err(|err| err.to_string())?;

    let verdict = match &report.e6_artifact.checker_result {
        ProofCheckerResult::Passed => "passed",
        ProofCheckerResult::Failed { .. } => "failed",
        ProofCheckerResult::Unavailable { .. } => "unavailable",
        ProofCheckerResult::Inconclusive { .. } => "inconclusive",
        ProofCheckerResult::FixtureOnly { .. } => "fixture_only",
    };

    println!(
        "{}",
        serde_json::json!({
            "schema": "franken-engine.translation-validation-producer-summary.v1",
            "verdict": verdict,
            "claim_ids": report.e6_artifact.claim_ids,
            "validator_id": report.witness.validator_id,
            "compiler_lowerings_count": report.compiler_lowerings.len(),
            "validator_classes_count": report.validator_summaries.len(),
            "validation_summary": report.witness.validation_summary,
            "witness_content_hash": report.witness.content_hash,
            "e6_content_hash": report.e6_artifact.content_hash().to_hex(),
        })
    );

    if matches!(
        report.e6_artifact.checker_result,
        ProofCheckerResult::Passed
    ) {
        Ok(0)
    } else {
        Ok(4)
    }
}
