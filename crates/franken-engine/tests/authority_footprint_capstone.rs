//! Capstone coverage for the E5 authority/intake analyzer (`bd-fqlfw.5.5`).
//!
//! This suite drives the shipped `frankenctl` binary across the file-level
//! checker and package-level intake paths. It ties together the unit-level
//! analyzer contracts, package aggregation, content-addressed bundles, and
//! bounded wording discipline without introducing a second authority model.
#![forbid(unsafe_code)]

use std::fs;
use std::process::{Command, Output};

use tempfile::tempdir;

fn run_frankenctl(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(args)
        .output()
        .expect("frankenctl should execute")
}

fn stdout_string(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_string(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_stdout_json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout_string(output)).unwrap_or_else(|error| {
        panic!(
            "stdout was not JSON: {error}\nstdout={}\nstderr={}",
            stdout_string(output),
            stderr_string(output)
        )
    })
}

fn assert_content_hash(value: &serde_json::Value, field: &str) {
    let hash = value[field].as_str().expect("hash field is a string");
    assert_eq!(hash.len(), 64, "{field} should be a SHA-256 hex digest");
    assert!(
        hash.chars().all(|ch| ch.is_ascii_hexdigit()),
        "{field} should be hex: {hash}"
    );
}

#[test]
fn check_corpus_reports_span_capability_bundle_and_bounded_wording() {
    let dir = tempdir().expect("tempdir");
    let source = dir.path().join("ambient.js");
    fs::write(
        &source,
        "const greeting = \"hello\";\nconst secret = process.env;\n",
    )
    .expect("write source");
    let bundle = dir.path().join("check-bundle");

    let output = run_frankenctl(&[
        "check",
        source.to_str().unwrap(),
        "--format",
        "json",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "ambient authority finding should exit 1\nstdout={}\nstderr={}",
        stdout_string(&output),
        stderr_string(&output)
    );
    let report = parse_stdout_json(&output);

    assert_eq!(
        report["schema_version"],
        "franken-engine.authority-footprint.v1"
    );
    assert_eq!(
        report["analysis_completeness"],
        "bounded_at_first_violation"
    );
    assert_eq!(report["analyzable"], true);
    assert!(
        report["disclaimer"]
            .as_str()
            .unwrap()
            .contains("inferred authority footprint for SUPPORTED syntax"),
        "disclaimer must keep the bounded supported-syntax wording"
    );
    assert!(
        report["disclaimer"]
            .as_str()
            .unwrap()
            .contains("not a proof of noninterference"),
        "disclaimer must explicitly deny a noninterference proof claim"
    );
    assert_content_hash(&report, "report_sha256");

    let findings = report["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding["error_code"], "FE-CAP-0001");
    assert_eq!(finding["accessor"], "process.env");
    assert_eq!(finding["implied_capability"], "EnvRead");
    assert_eq!(finding["confidence"], "definite");
    assert_eq!(finding["location"]["start_line"], 2);

    let caps = report["required_capabilities"]
        .as_array()
        .expect("required_capabilities array");
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0]["capability"], "EnvRead");
    assert_eq!(caps[0]["capability_tag"], "env_read");

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(bundle.join("run_manifest.json")).unwrap())
            .expect("run_manifest.json parses");
    assert_eq!(manifest["report_sha256"], report["report_sha256"]);
    let events = fs::read_to_string(bundle.join("events.jsonl")).expect("events.jsonl exists");
    let event_lines: Vec<&str> = events.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(event_lines.len(), 1);
    let event: serde_json::Value = serde_json::from_str(event_lines[0]).expect("event json");
    assert_eq!(event["error_code"], "FE-CAP-0001");
}

#[test]
fn check_surfaces_supported_declassification_obligation_as_ifc_finding() {
    let dir = tempdir().expect("tempdir");
    let source = dir.path().join("declass.js");
    fs::write(
        &source,
        "const token = \"secret_token\";\nhostcall<\"declassify.audit\">(token);\n",
    )
    .expect("write source");

    let output = run_frankenctl(&["check", source.to_str().unwrap(), "--format", "json"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "required declassification should be a finding\nstdout={}\nstderr={}",
        stdout_string(&output),
        stderr_string(&output)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(report["analyzable"], true);
    assert_eq!(report["analysis_completeness"], "complete");

    let findings = report["findings"].as_array().expect("findings array");
    let declass = findings
        .iter()
        .find(|finding| finding["error_code"] == "FE-CAP-0003")
        .expect("declassification finding is surfaced");
    assert!(
        declass["message"]
            .as_str()
            .unwrap()
            .contains("signed declassification receipt"),
        "finding should name the required receipt: {declass}"
    );

    let caps = report["required_capabilities"]
        .as_array()
        .expect("required_capabilities array");
    assert!(
        caps.iter()
            .any(|cap| cap["capability_tag"] == "declassify.audit"),
        "raw declassification capability tag should remain in the footprint: {caps:?}"
    );
}

#[test]
fn onboard_static_package_aggregates_reports_and_bundle_events() {
    let dir = tempdir().expect("tempdir");
    let root = dir.path().join("pkg");
    fs::create_dir_all(&root).expect("package root");
    fs::write(
        root.join("index.js"),
        "import { cfg } from \"./config.js\";\nimport { send } from \"./sink\";\nimport pad from \"left-pad\";\nexport const out = send(cfg, pad);\n",
    )
    .expect("write index");
    fs::write(root.join("config.js"), "export const cfg = process.env;\n").expect("write config");
    fs::write(
        root.join("sink.js"),
        "export const send = hostcall<\"declassify.audit\">(\"secret_token\");\n",
    )
    .expect("write sink");
    let bundle = dir.path().join("onboard-bundle");

    let output = run_frankenctl(&[
        "onboard",
        root.to_str().unwrap(),
        "--format",
        "json",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "bounded package intake should exit 1\nstdout={}\nstderr={}",
        stdout_string(&output),
        stderr_string(&output)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(report["schema_version"], "franken-engine.package-intake.v1");
    assert_eq!(report["analyzable"], true);
    assert_eq!(report["completeness"], "bounded");
    assert_content_hash(&report, "report_sha256");

    assert_eq!(report["manifest_proposal"]["module_count"], 3);
    assert!(
        report["manifest_proposal"]["modules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|module| module == "config.js")
    );
    assert!(
        report["external_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|dep| dep["specifier"] == "left-pad"),
        "external dependencies are reported, not silently analyzed"
    );
    assert_eq!(
        report["module_resolution_report"]["divergent_edge_count"], 1,
        "extensionless ./sink edge should diverge by compatibility mode"
    );

    let denied = report["denied_ambient_authority"]
        .as_array()
        .expect("denied array");
    assert!(denied.iter().any(|entry| {
        entry["module"] == "config.js"
            && entry["accessor"] == "process.env"
            && entry["implied_capability"] == "EnvRead"
            && entry["location"].is_object()
    }));

    let declass = report["ifc_flow_inventory"]["required_declassifications"]
        .as_array()
        .expect("declass array");
    assert!(
        declass.iter().any(|entry| entry["module"] == "sink.js"
            && entry["message"]
                .as_str()
                .unwrap()
                .contains("signed declassification receipt")),
        "sink.js declassification obligation should be aggregated"
    );

    let caps = report["capability_profile_proposal"]["capabilities"]
        .as_array()
        .expect("capabilities array");
    assert!(caps.iter().any(|entry| {
        entry["capability_tag"] == "env_read"
            && entry["sites"]
                .as_array()
                .unwrap()
                .iter()
                .any(|site| site["module"] == "config.js")
    }));
    assert!(
        caps.iter()
            .any(|entry| entry["capability_tag"] == "declassify.audit"),
        "raw declassify capability tag should be retained"
    );

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(bundle.join("run_manifest.json")).unwrap())
            .expect("run_manifest.json parses");
    assert_eq!(manifest["report_sha256"], report["report_sha256"]);
    let events = fs::read_to_string(bundle.join("events.jsonl")).expect("events.jsonl exists");
    assert!(
        events.contains("\"event\":\"onboard.denied_ambient_authority\""),
        "bundle events should include denied ambient authority"
    );
    assert!(
        events.contains("\"event\":\"onboard.required_declassification\""),
        "bundle events should include declassification obligations"
    );
    assert!(
        events.contains("\"event\":\"onboard.resolution_divergence\""),
        "bundle events should include mode divergence"
    );
}

#[test]
fn diff_behavior_reports_added_authority_ifc_and_boundary_signal() {
    let dir = tempdir().expect("tempdir");
    let before_root = dir.path().join("pkg-v1");
    let after_root = dir.path().join("pkg-v2");
    fs::create_dir_all(&before_root).expect("before root");
    fs::create_dir_all(&after_root).expect("after root");

    fs::write(
        before_root.join("index.js"),
        "import { value } from \"./pure.js\";\nexport const out = value;\n",
    )
    .expect("write before index");
    fs::write(before_root.join("pure.js"), "export const value = 1;\n").expect("write before pure");

    fs::write(
        after_root.join("index.js"),
        "import { exfil } from \"./net.js\";\nimport { secret } from \"./env.js\";\nexport const out = [exfil, secret];\n",
    )
    .expect("write after index");
    fs::write(
        after_root.join("net.js"),
        "export const exfil = hostcall<\"network_egress\">(\"https://example.test\");\n",
    )
    .expect("write after net");
    fs::write(
        after_root.join("env.js"),
        "export const secret = process.env;\n",
    )
    .expect("write after env");
    let bundle = dir.path().join("diff-bundle");

    let output = run_frankenctl(&[
        "diff-behavior",
        before_root.to_str().unwrap(),
        after_root.to_str().unwrap(),
        "--before-label",
        "pkg@1.0.0",
        "--after-label",
        "pkg@1.0.1",
        "--format",
        "json",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "authority delta should exit 1\nstdout={}\nstderr={}",
        stdout_string(&output),
        stderr_string(&output)
    );
    let report = parse_stdout_json(&output);
    assert_eq!(
        report["schema_version"],
        "franken-engine.behavioral-diff.v1"
    );
    assert_eq!(report["before"]["label"], "pkg@1.0.0");
    assert_eq!(report["after"]["label"], "pkg@1.0.1");
    assert_eq!(report["severity"], "critical");
    assert!(
        report["disclaimer"]
            .as_str()
            .unwrap()
            .contains("not a proof of package safety"),
        "diff report must preserve bounded signal wording"
    );
    assert_content_hash(&report, "report_sha256");

    let added_caps = report["capability_delta"]["added"]
        .as_array()
        .expect("added capabilities");
    assert!(
        added_caps
            .iter()
            .any(|cap| cap["capability_tag"] == "network_egress"
                && cap["capability"] == "NetworkEgress"),
        "network egress addition should be reported: {added_caps:?}"
    );
    assert!(
        added_caps
            .iter()
            .any(|cap| cap["capability_tag"] == "env_read" && cap["capability"] == "EnvRead"),
        "env read addition should be reported: {added_caps:?}"
    );

    let ambient_added = report["ambient_authority_delta"]["added"]
        .as_array()
        .expect("ambient added");
    assert!(
        ambient_added
            .iter()
            .any(|entry| entry["module"] == "env.js" && entry["accessor"] == "process.env"),
        "ambient process.env access should be reported: {ambient_added:?}"
    );
    assert_eq!(report["boundary_delta"]["boundary_grew"], true);

    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(bundle.join("run_manifest.json")).unwrap())
            .expect("run_manifest.json parses");
    assert_eq!(manifest["report_sha256"], report["report_sha256"]);
    assert!(bundle.join("behavior_diff_report.json").is_file());
    assert!(bundle.join("before_intake_report.json").is_file());
    assert!(bundle.join("after_intake_report.json").is_file());
    let events = fs::read_to_string(bundle.join("events.jsonl")).expect("events.jsonl exists");
    assert!(
        events.contains("\"event\":\"diff_behavior.capability_added\""),
        "bundle events should include capability additions"
    );
    assert!(
        events.contains("\"event\":\"diff_behavior.ambient_authority_added\""),
        "bundle events should include ambient-authority additions"
    );
}

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Run both renderers against real packages and check the on-disk report
/// before inspecting individual events. Each comparison gets a fresh bundle.
fn compare_packages(
    before: &std::path::Path,
    after: &std::path::Path,
    exit: i32,
) -> TestResult<(serde_json::Value, Vec<serde_json::Value>, String)> {
    let bundle = tempdir()?;
    let mut args = vec![
        "diff-behavior",
        before.to_str().ok_or("non-UTF-8 base path")?,
        after.to_str().ok_or("non-UTF-8 candidate path")?,
    ];
    let human = run_frankenctl(&args);
    assert_eq!(human.status.code(), Some(exit), "{}", stderr_string(&human));
    args.extend([
        "--format",
        "json",
        "--out",
        bundle.path().to_str().ok_or("non-UTF-8 output path")?,
    ]);
    let output = run_frankenctl(&args);
    assert_eq!(
        output.status.code(),
        Some(exit),
        "{}",
        stderr_string(&output)
    );
    let report = parse_stdout_json(&output);
    let read = |file: &str| -> TestResult<serde_json::Value> {
        Ok(serde_json::from_slice(&fs::read(
            bundle.path().join(file),
        )?)?)
    };
    assert_eq!(read("behavior_diff_report.json")?, report);
    for side in ["before", "after"] {
        let intake = read(&format!("{side}_intake_report.json"))?;
        assert_content_hash(&intake, "report_sha256");
        assert_eq!(intake["report_sha256"], report[side]["report_sha256"]);
    }
    let events = fs::read_to_string(bundle.path().join("events.jsonl"))?
        .lines()
        .map(serde_json::from_str)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((report, events, stdout_string(&human)))
}

#[test]
fn diff_behavior_explains_medium_requirements_and_records_removals() -> TestResult {
    let dir = tempdir()?;
    let plain = dir.path().join("plain.js");
    let reader = dir.path().join("reader.js");
    fs::write(&plain, "export const label = \"demo\";\n")?;
    fs::write(
        &reader,
        "export const label = hostcall<\"fs_read\">(\"label.txt\");\n",
    )?;
    let (report, added, human) = compare_packages(&plain, &reader, 1)?;
    assert_eq!(report["severity"], "medium");
    assert_eq!(report["delta_count"], 1);
    assert!(
        report["severity_rationale"][0]
            .as_str()
            .is_some_and(|reason| reason.contains("fs_read"))
    );
    assert!(!human.contains("no behavioral delta"));
    assert_eq!(added.len(), 1);
    assert_eq!(added[0]["event"], "diff_behavior.capability_added");
    assert_eq!(added[0]["capability_tag"], "fs_read");
    assert_eq!(added[0]["sites"], serde_json::json!(["reader.js@L1:22"]));
    let (_, removed, _) = compare_packages(&reader, &plain, 1)?;
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0]["event"], "diff_behavior.capability_removed");
    assert_eq!(removed[0]["sites"], added[0]["sites"]);
    Ok(())
}

#[test]
fn diff_behavior_preserves_the_removed_declassification_site() -> TestResult {
    let dir = tempdir()?;
    let plain = dir.path().join("plain.js");
    let audit = dir.path().join("audit.js");
    fs::write(&plain, "const token = \"secret_token\";\n")?;
    fs::write(
        &audit,
        "const token = \"secret_token\";\nhostcall<\"declassify.audit\">(token);\n",
    )?;
    let (report, events, human) = compare_packages(&audit, &plain, 1)?;
    assert_eq!(report["delta_count"], 2);
    assert_eq!(events.len(), 2);
    assert!(human.contains("removed declassification: audit.js"));
    let finding = events
        .iter()
        .find(|e| e["event"] == "diff_behavior.required_declassification_removed")
        .ok_or("missing declassification removal alongside the capability removal")?;
    assert_eq!(finding["module"], "audit.js");
    assert_eq!(finding["location"]["start_line"], 2);
    assert_eq!(
        finding["location"],
        report["ifc_delta"]["removed_required_declassifications"][0]["location"]
    );
    Ok(())
}

#[test]
fn diff_behavior_uses_coverage_and_analyzability_even_without_item_deltas() -> TestResult {
    let dir = tempdir()?;
    let full = dir.path().join("full");
    let missing = dir.path().join("missing");
    for root in [&full, &missing] {
        fs::create_dir(root)?;
        fs::write(
            root.join("index.js"),
            "import { label } from \"./label.js\";\nexport const title = label;\n",
        )?;
    }
    fs::write(full.join("label.js"), "export const label = \"demo\";\n")?;
    for (before, after, from, to, severity) in [
        (&full, &missing, "complete", "bounded", "medium"),
        (&missing, &full, "bounded", "complete", "low"),
    ] {
        let (report, events, human) = compare_packages(before, after, 1)?;
        assert_eq!(report["delta_count"], 0);
        assert_eq!(report["boundary_delta"]["completeness_changed"], true);
        assert_eq!(report["severity"], severity);
        assert!(!human.contains("no behavioral delta"));
        assert_eq!(
            events,
            vec![serde_json::json!({
                "event": "diff_behavior.completeness_changed", "before": from, "after": to,
            })]
        );
    }

    let unreadable = dir.path().join("invalid.js");
    fs::write(&unreadable, [0xff, 0xfe])?;
    let (failed, events, _) = compare_packages(&unreadable, &unreadable, 2)?;
    assert_eq!(failed["delta_count"], 0);
    assert_eq!(failed["severity"], "high");
    assert_eq!(
        events,
        vec![serde_json::json!({
            "event": "diff_behavior.unanalyzable", "before_analyzable": false, "after_analyzable": false,
        })]
    );

    let (same, events, _) = compare_packages(&full, &full, 0)?;
    assert_eq!(same["severity"], "none");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "diff_behavior.unchanged");
    assert_eq!(events[0]["before"], same["before"]["report_sha256"]);
    assert_eq!(events[0]["after"], same["after"]["report_sha256"]);
    Ok(())
}

#[test]
fn diff_behavior_reports_a_removed_external_dependency_without_other_deltas() -> TestResult {
    let dir = tempdir()?;
    let external = dir.path().join("external");
    let local = dir.path().join("local");
    fs::create_dir(&external)?;
    fs::create_dir(&local)?;
    fs::write(
        external.join("index.js"),
        "import { label } from \"tags\";\nexport const title = label;\n",
    )?;
    fs::write(
        local.join("index.js"),
        "import { label } from \"./label.js\";\nexport const title = label;\n",
    )?;
    fs::write(local.join("label.js"), "export const label = \"demo\";\n")?;
    let (report, events, human) = compare_packages(&external, &local, 1)?;
    assert_eq!(report["delta_count"], 1);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0]["event"],
        "diff_behavior.external_dependency_removed"
    );
    assert_eq!(events[0]["specifier"], "tags");
    assert!(human.contains("removed external dependency: tags"));
    Ok(())
}
