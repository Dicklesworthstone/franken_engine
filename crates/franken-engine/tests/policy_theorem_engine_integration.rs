#![forbid(unsafe_code)]

//! Runs the proof emitter as a process and rechecks what it saved.
//!
//! The theorems and their mutations are tested in `policy_theorem_engine`. Here
//! the shipped binary has to prove them, and has to refuse without a solver.

use std::path::Path;
use std::process::{Command, Output};

fn emit(directory: &Path, path_variable: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_emit_track_g_proof_bundles"));
    command.env("TRACK_G_BUNDLE_DIR", directory);
    if let Some(path) = path_variable {
        command.env("PATH", path);
    }
    command.output().expect("run the emitter")
}

#[test]
fn without_a_solver_nothing_is_proven_or_written() {
    let directory = tempfile::tempdir().unwrap();
    let bundles = directory.path().join("bundles");
    let output = emit(&bundles, Some(directory.path().to_str().unwrap()));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let lines = String::from_utf8(output.stdout).unwrap();
    assert_eq!(lines.lines().count(), 15, "{lines}");
    for line in lines.lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["result"], "Unknown", "{row}");
    }
    assert!(!bundles.exists(), "a bundle directory was written");
}

#[test]
fn the_emitter_proves_every_theorem_and_its_saved_queries_recheck() {
    if Command::new("z3").arg("--version").output().is_err() {
        eprintln!("z3 is not on PATH: this test checked nothing");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let output = emit(directory.path(), None);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    for line in String::from_utf8(output.stdout).unwrap().lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(row["result"], "Proven", "{row}");
    }
    for claim in ["FE-CLAIM-018", "FE-CLAIM-021"] {
        let bundle = directory.path().join(format!("{claim}.proof.json"));
        let bundle: serde_json::Value =
            serde_json::from_slice(&std::fs::read(bundle).unwrap()).unwrap();
        assert!(bundle["policy_tables_hash"].is_string(), "{bundle}");
    }

    let mut policy_queries = 0;
    for entry in std::fs::read_dir(directory.path().join("smt2")).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if !["monotonicity_", "noninterference_", "attenuation_"]
            .iter()
            .any(|family| name.starts_with(family))
        {
            continue;
        }
        policy_queries += 1;
        let recheck = Command::new("z3").arg("-smt2").arg(&path).output().unwrap();
        let verdict = String::from_utf8(recheck.stdout).unwrap();
        assert_eq!(verdict.lines().next(), Some("unsat"), "{name}: {verdict}");
    }
    // Three tables, ten label pairs, two halves of the join, one delegation.
    assert_eq!(policy_queries, 16);
}
