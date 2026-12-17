//! Conformance harness for swarm_execution_queue_runner mutation-free contract.
//!
//! Tests the documented invariants:
//! - Does not mutate live bead, reservation, Agent Mail, or worker state
//! - Runner artifacts use fixed schema versions and deterministic timestamp options
//! - Invalid normalized inputs fail closed
//! - Two runs with fixed epoch/timestamp match byte-for-byte after path normalization

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use frankenengine_engine::swarm_execution_queue_runner::{
    ExecutionQueueRunOptions, SWARM_EXECUTION_BOTTLENECK_REPORT_SCHEMA_VERSION,
    SWARM_EXECUTION_QUEUE_ARTIFACT_SCHEMA_VERSION, SWARM_EXECUTION_QUEUE_INPUT_SCHEMA_VERSION,
    SWARM_EXECUTION_QUEUE_RUNNER_SCHEMA_VERSION,
    SWARM_EXECUTION_RISK_BUDGET_RECEIPT_SCHEMA_VERSION, run_normalized_input_file,
};
use serde_json::{Value, json};

const HEALTHY: &str = include_str!("../scripts/testdata/swarm_execution_queue/healthy_input.json");
const CYCLIC: &str = include_str!("../scripts/testdata/swarm_execution_queue/cyclic_input.json");
const GOLDEN: &str =
    include_str!("../scripts/testdata/swarm_execution_queue/goldens/healthy_runner_golden.json");

fn outputs(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            assert!(entry.file_type().unwrap().is_file(), "{entry:?}");
            (
                entry.file_name().into_string().unwrap(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

fn run_cli(input: &Path, output: &Path, code: i32) -> String {
    let run = Command::new(env!("CARGO_BIN_EXE_franken_swarm_execution_queue"))
        .arg("--normalized-input-json")
        .arg(input)
        .arg("--output-dir")
        .arg(output)
        .args([
            "--queue-depth",
            "8",
            "--epoch",
            "7",
            "--timestamp-ns",
            "777",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8(run.stderr).unwrap();
    let stdout = String::from_utf8(run.stdout).unwrap();
    assert_eq!(run.status.code(), Some(code), "{stdout}\n{stderr}");
    if code == 0 {
        assert!(stderr.is_empty(), "{stderr}");
        for (field, name) in [
            ("run_manifest_json", "run_manifest.json"),
            (
                "execution_queue_artifact_json",
                "execution_queue_artifact.json",
            ),
            ("risk_budget_receipt_json", "risk_budget_receipt.json"),
            ("bottleneck_report_json", "bottleneck_report.json"),
            ("operator_summary_md", "operator_summary.md"),
        ] {
            let path = format!("{field}={}", output.join(name).display());
            assert!(stdout.lines().any(|line| line == path), "{stdout}");
        }
    } else {
        assert!(stdout.is_empty(), "{stdout}");
        assert!(!stderr.trim().is_empty());
    }
    stderr
}

fn assert_runner_contract(input: &str, code: i32, golden: Option<&str>) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("normalized_input.json");
    fs::write(&path, input).unwrap();
    for sentinel in [
        "sentinel_bead",
        "sentinel_reservation",
        "sentinel_agent_mail",
        "sentinel_worker_state",
    ] {
        fs::write(
            root.join(format!("{sentinel}.json")),
            format!(r#"{{"sentinel":"{sentinel}","timestamp":123456789}}"#),
        )
        .unwrap();
    }
    let before = outputs(root);
    let output = root.join("output");
    let stderr = run_cli(&path, &output, code);
    let golden = golden.map(|text| serde_json::from_str::<Value>(text).unwrap());
    if let Some(expected) = &golden {
        assert_eq!(expected["expected_exit_code"], code);
    }
    for (name, data) in &before {
        assert_eq!(&fs::read(root.join(name)).unwrap(), data, "{name}");
    }
    if code == 0 {
        assert_eq!(fs::read_dir(root).unwrap().count(), before.len() + 1);
        let files = outputs(&output);
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                "bottleneck_report.json",
                "commands.txt",
                "events.jsonl",
                "execution_queue_artifact.json",
                "operator_summary.md",
                "risk_budget_receipt.json",
                "run_manifest.json",
            ]
        );
        validate_schema_constants(&output);
        let golden = golden.expect("every accepted run has a checked-in reference");
        let expected = &golden["runner"];
        let json = |file: &str| serde_json::from_slice::<Value>(&files[file]).unwrap();
        let manifest = json("run_manifest.json");
        let queue = json("execution_queue_artifact.json");
        let risk = json("risk_budget_receipt.json");
        let bottlenecks = json("bottleneck_report.json");
        assert_eq!(
            manifest["schema_version"],
            SWARM_EXECUTION_QUEUE_RUNNER_SCHEMA_VERSION
        );
        for doc in [&manifest, &queue, &risk, &bottlenecks] {
            assert_eq!(
                doc["normalized_input_hash_hex"],
                expected["normalized_input_hash_hex"]
            );
        }
        assert_eq!(manifest["artifact_hash_hex"], expected["artifact_hash_hex"]);
        assert_eq!(queue["artifact_hash_hex"], expected["artifact_hash_hex"]);
        assert_eq!(risk["risk_budget"], expected["risk_budget"]);
        assert_eq!(
            bottlenecks["bottleneck_count"],
            expected["bottleneck_count"]
        );
        let entries = queue["queue_artifact"]["queue"].as_array().unwrap();
        let reference = expected["queue"].as_array().unwrap();
        assert_eq!(entries.len(), reference.len());
        for (entry, expected_entry) in entries.iter().zip(reference) {
            for (key, value) in expected_entry.as_object().unwrap() {
                assert_eq!(&entry[key], value, "{key}");
            }
        }
        assert_eq!(risk["conservative_mode"], expected["conservative_mode"]);
        let ids: Vec<_> = bottlenecks["bottlenecks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| &b["task_id"])
            .collect();
        assert_eq!(json!(ids), expected["bottleneck_ids"]);
        let other = root.join("second");
        run_cli(&path, &other, 0);
        let second = outputs(&other);
        assert_eq!(files.len(), second.len());
        for (name, data) in files {
            if matches!(name.as_str(), "commands.txt" | "run_manifest.json") {
                assert_eq!(
                    String::from_utf8(data)
                        .unwrap()
                        .replace(output.to_str().unwrap(), "<out>"),
                    String::from_utf8(second[&name].clone())
                        .unwrap()
                        .replace(other.to_str().unwrap(), "<out>")
                );
            } else {
                assert_eq!(data, second[&name], "{name}");
            }
        }
        for (name, data) in before {
            assert_eq!(fs::read(root.join(&name)).unwrap(), data, "{name}");
        }
    } else {
        if let Some(reference) = golden {
            let reason = reference["failure"]["stderr_contains"].as_str().unwrap();
            assert!(stderr.contains(reason), "{stderr}");
        }
        assert!(!output.exists());
        assert_eq!(outputs(root), before);
    }
}

fn validate_schema_constants(output_dir: &std::path::Path) {
    // Validate execution_queue_artifact.json schema
    let artifact_content = fs::read_to_string(output_dir.join("execution_queue_artifact.json"))
        .expect("Failed to read execution queue artifact");
    let artifact: serde_json::Value = serde_json::from_str(&artifact_content)
        .expect("Failed to parse execution queue artifact JSON");

    assert_eq!(
        artifact["schema_version"], SWARM_EXECUTION_QUEUE_ARTIFACT_SCHEMA_VERSION,
        "Execution queue artifact schema version mismatch"
    );
    assert_eq!(
        artifact["runner_schema_version"], SWARM_EXECUTION_QUEUE_RUNNER_SCHEMA_VERSION,
        "Runner schema version mismatch in artifact"
    );

    // Validate risk_budget_receipt.json schema
    let risk_content = fs::read_to_string(output_dir.join("risk_budget_receipt.json"))
        .expect("Failed to read risk budget receipt");
    let risk: serde_json::Value =
        serde_json::from_str(&risk_content).expect("Failed to parse risk budget receipt JSON");

    assert_eq!(
        risk["schema_version"], SWARM_EXECUTION_RISK_BUDGET_RECEIPT_SCHEMA_VERSION,
        "Risk budget receipt schema version mismatch"
    );
    assert_eq!(
        risk["runner_schema_version"], SWARM_EXECUTION_QUEUE_RUNNER_SCHEMA_VERSION,
        "Runner schema version mismatch in risk budget"
    );

    // Validate bottleneck_report.json schema
    let bottleneck_content = fs::read_to_string(output_dir.join("bottleneck_report.json"))
        .expect("Failed to read bottleneck report");
    let bottleneck: serde_json::Value =
        serde_json::from_str(&bottleneck_content).expect("Failed to parse bottleneck report JSON");

    assert_eq!(
        bottleneck["schema_version"], SWARM_EXECUTION_BOTTLENECK_REPORT_SCHEMA_VERSION,
        "Bottleneck report schema version mismatch"
    );
    assert_eq!(
        bottleneck["runner_schema_version"], SWARM_EXECUTION_QUEUE_RUNNER_SCHEMA_VERSION,
        "Runner schema version mismatch in bottleneck report"
    );
}

fn create_test_options() -> ExecutionQueueRunOptions {
    ExecutionQueueRunOptions {
        queue_depth: 10,
        epoch: 42,
        timestamp_ns: 1_234_567_890_000_000,
        include_gated_in_queue: false,
        command_line: vec!["fixed".to_owned(), "arguments".to_owned()],
    }
}

#[test]
fn valid_input_conforms_to_mutation_free_contract() {
    let value: Value = serde_json::from_str(HEALTHY).unwrap();
    assert_eq!(
        value["schema_version"],
        SWARM_EXECUTION_QUEUE_INPUT_SCHEMA_VERSION
    );
    for (input, expected) in [
        (HEALTHY, GOLDEN),
        (
            include_str!("../scripts/testdata/swarm_execution_queue/blocked_parent_input.json"),
            include_str!(
                "../scripts/testdata/swarm_execution_queue/goldens/blocked_parent_runner_golden.json"
            ),
        ),
        (
            include_str!("../scripts/testdata/swarm_execution_queue/proof_brownout_input.json"),
            include_str!(
                "../scripts/testdata/swarm_execution_queue/goldens/proof_brownout_runner_golden.json"
            ),
        ),
        (
            include_str!("../scripts/testdata/swarm_execution_queue/stale_owner_input.json"),
            include_str!(
                "../scripts/testdata/swarm_execution_queue/goldens/stale_owner_runner_golden.json"
            ),
        ),
    ] {
        assert_runner_contract(input, 0, Some(expected));
    }
}

#[test]
fn invalid_input_fails_closed_with_mutation_free_contract() {
    assert_runner_contract(
        r#"{"schema_version":"invalid-schema-version","malformed":"missing required fields"}"#,
        64,
        None,
    );
    let mut invalid: Value = serde_json::from_str(HEALTHY).unwrap();
    invalid["schema_version"] = json!("invalid-schema-version");
    assert_runner_contract(&invalid.to_string(), 42, None);
    assert_runner_contract(
        CYCLIC,
        42,
        Some(include_str!(
            "../scripts/testdata/swarm_execution_queue/goldens/cyclic_input_runner_golden.json"
        )),
    );
}

#[test]
fn empty_input_fails_closed_with_mutation_free_contract() {
    assert_runner_contract("", 64, None);
    let mut empty: Value = serde_json::from_str(HEALTHY).unwrap();
    empty["tasks"] = json!([]);
    assert_runner_contract(&empty.to_string(), 42, None);
}

#[test]
fn malformed_json_fails_closed_with_mutation_free_contract() {
    assert_runner_contract(r#"{"invalid": json syntax"#, 64, None);
}

#[test]
fn deterministic_behavior_across_multiple_runs() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    fs::write(&input, HEALTHY).unwrap();
    let out = dir.path().join("out");
    let run = || run_normalized_input_file(&input, &out, create_test_options()).unwrap();
    let first = run();
    let mut expected = outputs(&out);
    let events = expected["events.jsonl"].clone();
    let names = std::str::from_utf8(&events)
        .unwrap()
        .lines()
        .map(|line| {
            let value: Value = serde_json::from_str(line).unwrap();
            value["event_name"].as_str().unwrap().to_owned()
        })
        .collect::<Vec<_>>();
    assert_eq!(names, ["runner.started", "runner.completed"]);
    for _ in 1..3 {
        assert_eq!(run(), first);
        expected
            .get_mut("events.jsonl")
            .unwrap()
            .extend_from_slice(&events);
        assert_eq!(outputs(&out), expected);
    }
    assert_eq!(fs::read_to_string(input).unwrap(), HEALTHY);
}

#[test]
fn rejection_preserves_existing_artifacts_and_event_history() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("input.json");
    fs::write(&input, HEALTHY).unwrap();
    let out = dir.path().join("out");
    run_cli(&input, &out, 0);
    let before = outputs(&out);
    let bad = dir.path().join("bad.json");
    let mut missing: Value = serde_json::from_str(HEALTHY).unwrap();
    missing["tasks"][0]["depends_on"] = json!(["absent-task"]);
    let mut budget: Value = serde_json::from_str(HEALTHY).unwrap();
    budget["risk_budget"]["remaining_millionths"] = json!(1_000_001);
    for (bytes, problem) in [
        (CYCLIC.to_owned(), "cycle detected"),
        (missing.to_string(), "unknown absent-task"),
        (budget.to_string(), "risk_budget.remaining_millionths"),
    ] {
        fs::write(&bad, &bytes).unwrap();
        let stderr = run_cli(&bad, &out, 42);
        assert!(stderr.contains(problem), "{stderr}");
        assert_eq!(outputs(&out), before);
        assert_eq!(fs::read_to_string(&bad).unwrap(), bytes);
        let fresh = dir.path().join("fresh");
        let err = run_normalized_input_file(&bad, &fresh, create_test_options()).unwrap_err();
        assert_eq!(err.exit_code(), 42);
        assert!(err.to_string().contains(problem));
        assert!(!fresh.exists());
    }
}

#[test]
fn schema_version_consistency_across_artifacts() {
    let valid_input = HEALTHY;
    let options = create_test_options();

    let temp_dir = tempfile::tempdir().expect("Failed to create temp directory");
    let test_dir = temp_dir.path();

    let input_path = test_dir.join("input.json");
    fs::write(&input_path, valid_input).expect("Failed to write input file");

    let output_dir = test_dir.join("output");
    let _result =
        run_normalized_input_file(&input_path, &output_dir, options).expect("Run should succeed");

    validate_schema_constants(&output_dir);
}

#[test]
fn output_isolation_contract() {
    // Test that runner only writes to designated output directory
    let valid_input = HEALTHY;
    let options = create_test_options();

    let temp_dir = tempfile::tempdir().expect("Failed to create temp directory");
    let test_dir = temp_dir.path();

    let input_path = test_dir.join("input.json");
    fs::write(&input_path, valid_input).expect("Failed to write input file");

    // Create files that should NOT be modified
    let protected_file1 = test_dir.join("protected_bead_state.json");
    let protected_file2 = test_dir.join("protected_reservation.json");
    let protected_file3 = test_dir.join("other_data.txt");

    fs::write(&protected_file1, "original_bead_content").expect("Failed to write protected file 1");
    fs::write(&protected_file2, "original_reservation_content")
        .expect("Failed to write protected file 2");
    fs::write(&protected_file3, "other_important_data").expect("Failed to write protected file 3");

    let original_content1 = fs::read(&protected_file1).expect("Failed to read protected file 1");
    let original_content2 = fs::read(&protected_file2).expect("Failed to read protected file 2");
    let original_content3 = fs::read(&protected_file3).expect("Failed to read protected file 3");

    let output_dir = test_dir.join("isolated_output");
    let _result =
        run_normalized_input_file(&input_path, &output_dir, options).expect("Run should succeed");

    // Verify protected files were not modified
    let final_content1 = fs::read(&protected_file1).expect("Failed to read protected file 1");
    let final_content2 = fs::read(&protected_file2).expect("Failed to read protected file 2");
    let final_content3 = fs::read(&protected_file3).expect("Failed to read protected file 3");

    assert_eq!(
        original_content1, final_content1,
        "Protected bead state file was modified - violates isolation contract"
    );
    assert_eq!(
        original_content2, final_content2,
        "Protected reservation file was modified - violates isolation contract"
    );
    assert_eq!(
        original_content3, final_content3,
        "Protected data file was modified - violates isolation contract"
    );

    // Verify all outputs are contained within the designated output directory
    assert!(output_dir.exists(), "Output directory should exist");

    for entry in fs::read_dir(test_dir).expect("Failed to read test directory") {
        let entry = entry.expect("Failed to read directory entry");
        let path = entry.path();

        if path.is_file() && path != input_path && !path.starts_with(&output_dir) {
            // These should only be our protected test files
            let file_name = path.file_name().unwrap().to_string_lossy();
            assert!(
                file_name.starts_with("protected_") || file_name == "other_data.txt",
                "Unexpected file created outside output directory: {}",
                path.display()
            );
        }
    }
}
