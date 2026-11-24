#![forbid(unsafe_code)]
#![allow(
    clippy::assertions_on_constants,
    clippy::field_reassign_with_default,
    clippy::needless_borrows_for_generic_args,
    clippy::useless_vec
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use frankenengine_engine::engine_product_blocker_ledger::{
    BEAD_ID as LEDGER_BEAD_ID, BlockerLedger, COMPONENT as LEDGER_COMPONENT, GateReport,
};
use frankenengine_engine::hash_tiers::ContentHash;
use serde::Deserialize;

#[allow(dead_code)]
#[path = "../src/bin/franken_engine_product_blocker_ledger.rs"]
mod blocker_ledger_bin;

const CONTRACT_SCHEMA_VERSION: &str = "franken-engine.rgc-engine-product-blocker-ledger.v1";
const CONTRACT_JSON: &str = include_str!("../../../docs/engine_product_blocker_ledger_v1.json");

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Contract {
    schema_version: String,
    contract_version: String,
    bead_id: String,
    policy_id: String,
    generated_by: String,
    generated_at_utc: String,
    source_inputs: Vec<String>,
    input_resolution: InputResolution,
    required_log_keys: Vec<String>,
    required_artifacts: Vec<String>,
    failure_conditions: Vec<String>,
    gate_runner: GateRunner,
    operator_verification: Vec<String>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct InputResolution {
    support_surface_contract_path: String,
    bead_snapshot_command: String,
    stale_after_hours: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct GateRunner {
    script: String,
    replay_wrapper: String,
    strict_mode: String,
    manifest_schema_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct OwnerRoutingReport {
    orphaned_unresolved_count: usize,
    routes: Vec<OwnerRoutingEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct OwnerRoutingEntry {
    blocker_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct CohortRollupArtifact {
    cohort_rollups: Vec<CohortRollupArtifactRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct CohortRollupArtifactRow {
    cohort_name: String,
    blocker_ids: Vec<String>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_to_string(path: &Path) -> String {
    fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn parse_contract() -> Contract {
    serde_json::from_str(CONTRACT_JSON).expect("blocker ledger contract must parse")
}

fn load_runner_script() -> String {
    let path = repo_root().join("scripts/run_rgc_engine_product_blocker_ledger.sh");
    read_to_string(&path)
}

fn load_replay_script() -> String {
    let path = repo_root().join("scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh");
    read_to_string(&path)
}

fn fresh_temp_dir(label: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time should be after epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "franken_engine_product_blocker_ledger_{label}_{}_{}",
        std::process::id(),
        unique
    ));
    fs::create_dir_all(&path)
        .unwrap_or_else(|err| panic!("failed to create temp dir {}: {err}", path.display()));
    path
}

#[test]
fn rgc_408b_doc_contains_required_sections() {
    let path = repo_root().join("docs/RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_V1.md");
    let doc = read_to_string(&path);

    for section in [
        "# RGC Engine-Product Blocker Ledger V1",
        "## Purpose",
        "## Inputs",
        "## Bundle Artifacts",
        "## Gate Runner",
        "## Failure Semantics",
        "## Operator Verification",
        "## Replay Workflow",
    ] {
        assert!(
            doc.contains(section),
            "missing section in {}: {section}",
            path.display()
        );
    }
}

#[test]
fn rgc_408b_contract_is_versioned_and_declares_required_outputs() {
    let contract = parse_contract();

    assert_eq!(contract.schema_version, CONTRACT_SCHEMA_VERSION);
    assert_eq!(contract.contract_version, "1.0.0");
    assert_eq!(contract.bead_id, "bd-1lsy.5.10.2");
    assert_eq!(
        contract.policy_id,
        "policy-rgc-engine-product-blocker-ledger-v1"
    );
    assert_eq!(contract.generated_by, "bd-1lsy.5.10.2");
    assert!(contract.generated_at_utc.ends_with('Z'));
    assert_eq!(
        contract.input_resolution.support_surface_contract_path,
        "docs/support_surface_contract.json"
    );
    assert_eq!(
        contract.input_resolution.bead_snapshot_command,
        "br list --all --json"
    );
    assert_eq!(contract.input_resolution.stale_after_hours, 720);

    for artifact in [
        "run_manifest.json",
        "events.jsonl",
        "commands.txt",
        "trace_ids.json",
        "engine_product_blocker_ledger.json",
        "cohort_readiness_rollup.json",
        "owner_routing_report.json",
        "gate_report.json",
        "support_surface_contract.json",
        "beads_snapshot.json",
        "step_logs/step_*.log",
    ] {
        assert!(
            contract
                .required_artifacts
                .iter()
                .any(|value| value == artifact),
            "missing required artifact {artifact}"
        );
    }

    for condition in [
        "missing_support_surface_contract",
        "invalid_support_surface_contract",
        "contradictory_support_contract_readiness_metadata",
        "missing_tracking_bead_in_snapshot",
        "unresolved_blocker_without_owner_or_bead",
        "stale_support_surface_contract",
        "missing_required_bundle_artifacts",
    ] {
        assert!(
            contract
                .failure_conditions
                .iter()
                .any(|value| value == condition),
            "missing failure condition {condition}"
        );
    }

    assert_eq!(
        contract.gate_runner.script,
        "scripts/run_rgc_engine_product_blocker_ledger.sh"
    );
    assert_eq!(
        contract.gate_runner.replay_wrapper,
        "scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh"
    );
    assert_eq!(contract.gate_runner.strict_mode, "ci");
}

#[test]
fn rgc_408b_runner_script_uses_rch_and_live_bead_snapshot() {
    let script = load_runner_script();

    for needle in [
        "br list --all --json --limit 0",
        "normalize_bead_snapshot()",
        "(.issues | type) == \"array\"",
        "failed to capture/normalize bead snapshot via br list --all --json --limit 0",
        "run_emit_bundle_step()",
        "cargo run -p frankenengine-engine --features governance-surfaces --bin franken_engine_product_blocker_ledger",
        "--corpus-results-json",
        "--engine-commit-timestamp-utc",
        "--emit-local-bundle-json",
        "cargo check -p frankenengine-engine --features governance-surfaces --bin franken_engine_product_blocker_ledger --test engine_product_blocker_ledger",
        "cargo test -p frankenengine-engine --features governance-surfaces --test engine_product_blocker_ledger",
        "cargo clippy -p frankenengine-engine --features governance-surfaces --bin franken_engine_product_blocker_ledger --test engine_product_blocker_ledger -- -D warnings",
        "target_rch_rgc_engine_product_blocker_ledger_",
        "support-surface contract does not expose delegated franken-node handoff readiness metadata",
        "engine_product_blocker_ledger.json",
        "cohort_readiness_rollup.json",
        "owner_routing_report.json",
        "gate_report.json",
    ] {
        assert!(
            script.contains(needle),
            "runner missing required text: {needle}"
        );
    }
}

#[test]
fn rgc_408b_runner_namespaces_artifact_run_dir_per_invocation() {
    let script = load_runner_script();

    assert!(
        script.contains("run_dir=\"${artifact_root}/${timestamp}_${target_namespace}\""),
        "runner script must namespace artifact run_dir by target_namespace to avoid same-second collisions"
    );
    assert!(
        !script.contains("run_dir=\"${artifact_root}/${timestamp}\""),
        "runner script must not use a timestamp-only artifact run_dir"
    );
}

#[test]
fn rgc_408b_runner_emits_bundle_for_all_successful_modes() {
    let script = load_runner_script();
    assert_eq!(
        script
            .matches("run_emit_bundle_step || mode_exit=$?")
            .count(),
        5,
        "bundle/check/test/clippy/ci should all emit the blocker-ledger bundle"
    );
}

#[test]
fn rgc_408b_runner_writes_lane_metadata_before_artifact_assertion() {
    let script = load_runner_script();
    assert!(
        script.contains(
            "if [[ \"${error_code_json}\" == \"null\" ]]; then\n  write_commands\n  write_trace_ids\n  write_events \"pass\" \"pass\" \"null\"\n  write_manifest \"pass\" \"null\"\n  if ! assert_required_artifacts; then"
        ),
        "success path must materialize commands/trace ids/events/manifest before checking for required artifacts"
    );
}

#[test]
fn rgc_408b_replay_wrapper_requires_complete_bundle() {
    let script = load_replay_script();

    assert!(
        script.contains("artifact_dirs_by_mtime_desc()"),
        "replay wrapper should centralize newest-first directory enumeration"
    );
    assert!(
        script.contains("find \"${search_root}\" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\\n' | sort -nr | cut -d' ' -f2-"),
        "replay wrapper should select newest artifact directories by mtime rather than lexical path order"
    );
    assert!(
        script.contains("latest_complete_run_dir()"),
        "replay wrapper should locate the latest complete artifact directory"
    );
    assert!(
        script.contains("RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_REPLAY_RUN_DIR"),
        "replay wrapper should support exact-run-dir targeting for preserved bundles"
    );
    assert!(
        script.contains("run_dir_is_complete()"),
        "replay wrapper should centralize complete-bundle checks"
    );
    assert!(
        script.contains("warn_about_failed_gate_replay_source()"),
        "replay wrapper should centralize failed-gate replay warnings"
    );
    assert!(
        script.contains("pre_run_latest_artifact_dir_path"),
        "replay wrapper should remember the pre-run latest artifact directory so failed reruns can distinguish previous bundles from current output"
    );
    assert!(
        script.contains("if [[ -z \"${explicit_run_dir}\" && \"${mode}\" != \"show\" ]]; then"),
        "replay wrapper should skip rerunning the gate when an exact run directory is provided or show mode is requested"
    );
    assert!(
        script.contains("explicit run directory is incomplete"),
        "replay wrapper should fail closed on incomplete exact-run-dir targets"
    );
    assert!(
        script.contains("newest directory ${latest_artifact_dir_path} is incomplete"),
        "replay wrapper should warn when it skips an incomplete newest directory"
    );
    assert!(
        script.contains("done < <(artifact_dirs_by_mtime_desc \"${artifact_root}\")"),
        "replay wrapper should report the newest artifact directory using newest-first mtime ordering"
    );
    assert!(
        script.contains("replay output reflects latest complete run directory"),
        "replay wrapper should warn when it falls back to an older latest-complete bundle after a failed rerun"
    );
    assert!(
        script.contains("replay output reflects previous latest complete run directory"),
        "replay wrapper should distinguish failed reruns that never produced a new bundle from the current-run case"
    );
    assert!(
        script.contains("replay output reflects current run directory"),
        "replay wrapper should distinguish failed reruns that still produced the current complete bundle"
    );
    for needle in [
        "run_manifest.json",
        "trace_ids.json",
        "engine_product_blocker_ledger.json",
        "cohort_readiness_rollup.json",
        "owner_routing_report.json",
        "gate_report.json",
        "latest owner routing report",
    ] {
        assert!(script.contains(needle), "replay wrapper missing {needle}");
    }
}

#[test]
fn rgc_408b_doc_describes_replay_modes_and_exact_run_dir() {
    let path = repo_root().join("docs/RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_V1.md");
    let doc = read_to_string(&path);

    for needle in [
        "./scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh show",
        "./scripts/e2e/rgc_engine_product_blocker_ledger_replay.sh ci",
        "RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_REPLAY_RUN_DIR=artifacts/rgc_engine_product_blocker_ledger/<timestamp>",
        "successful `check`, `test`,",
        "fails closed on incomplete explicit run directories",
        "previous latest complete bundle",
    ] {
        assert!(doc.contains(needle), "replay workflow doc missing {needle}");
    }
}

fn write_sample_compat_corpus(path: &Path) -> Vec<u8> {
    let bytes = serde_json::to_vec_pretty(&serde_json::json!({
        "corpus": {
            "corpus_version": "compat-corpus-v2-7b86e9d21758c6d06b8ae0cbc4d79c1b",
            "generated_at_utc": "2026-11-18T17:10:22.324477969+00:00",
            "result_digest": "sha256:13d09f2a39ca3bd267db4485621e6086d7ef9754638f2f944a2d72bcc098b29b"
        },
        "run_provenance": {
            "franken_node_build_git_sha": "7d507dbeb71e",
            "binary_sha256": "sha256:84381b79c79bec8ea5a354e63e697eab81e47f9e5c1aa955967ab7f4deb0c556"
        },
        "totals": {
            "total_test_cases": 560,
            "passed_test_cases": 554,
            "failed_test_cases": 6,
            "errored_test_cases": 0
        },
        "bands": [
            { "band": "core", "total": 254, "passed": 251 },
            { "band": "edge", "total": 56, "passed": 56 },
            { "band": "high-value", "total": 250, "passed": 247 }
        ],
        "per_test_results": [
            { "test_id": "tc::cluster::0012", "api_family": "cluster", "band": "core", "risk_band": "medium", "status": "fail" },
            { "test_id": "tc::cluster::0015", "api_family": "cluster", "band": "high-value", "risk_band": "critical", "status": "fail" },
            { "test_id": "tc::crypto::0022", "api_family": "crypto", "band": "core", "risk_band": "critical", "status": "fail" },
            { "test_id": "tc::crypto::0024", "api_family": "crypto", "band": "core", "risk_band": "high", "status": "fail" },
            { "test_id": "tc::stream::0023", "api_family": "stream", "band": "high-value", "risk_band": "high", "status": "fail" },
            { "test_id": "tc::url::0024", "api_family": "url", "band": "high-value", "risk_band": "medium", "status": "fail" }
        ],
        "failing_tests_tracking": [
            {
                "test_id": "tc::cluster::0012",
                "api_family": "cluster",
                "failure_class": "engine_crash",
                "reason": "lowering: ambient authority violation: access to 'cluster instanceof unauthenticated constructor' requires effect 'fs.read'",
                "investigation_bead_id": "bd-zyp0c",
                "investigation_status": "open"
            },
            {
                "test_id": "tc::cluster::0015",
                "api_family": "cluster",
                "failure_class": "engine_crash",
                "reason": "interpreter: capability denied: process_spawn (cluster.fork/Worker unavailable in hermetic primary facade)",
                "investigation_bead_id": "bd-zyp0c",
                "investigation_status": "open"
            },
            {
                "test_id": "tc::crypto::0022",
                "api_family": "crypto",
                "failure_class": "engine_crash",
                "reason": "interpreter: capability denied: console:log:confidentiality",
                "investigation_bead_id": "bd-y4t2i",
                "investigation_status": "open"
            },
            {
                "test_id": "tc::crypto::0024",
                "api_family": "crypto",
                "failure_class": "engine_crash",
                "reason": "interpreter: capability denied: console:log:confidentiality",
                "investigation_bead_id": "bd-y4t2i",
                "investigation_status": "open"
            },
            {
                "test_id": "tc::stream::0023",
                "api_family": "stream",
                "failure_class": "output_mismatch",
                "reason": "lockstep divergence: output mismatch vs bun reference (r1,r2 vs r1r2)",
                "investigation_bead_id": "bd-m8vaa.1",
                "investigation_status": "open"
            },
            {
                "test_id": "tc::url::0024",
                "api_family": "url",
                "failure_class": "reference_disagree",
                "reason": "lockstep divergence: node and bun reference legs disagree",
                "investigation_bead_id": "bd-4awsz",
                "investigation_status": "open"
            }
        ]
    }))
    .expect("sample compat corpus JSON should encode");
    fs::write(path, &bytes).expect("sample compat corpus JSON should write");
    bytes
}

#[test]
fn rgc_408b_emitter_binary_never_references_build_seed_ledger() {
    let source = read_to_string(
        &repo_root().join("crates/franken-engine/src/bin/franken_engine_product_blocker_ledger.rs"),
    );
    assert!(
        !source.contains("build_seed_ledger"),
        "production blocker-ledger emitter binary must never import or call build_seed_ledger() (bd-9vouw.22)"
    );
    assert!(
        source.contains("derive_ledger_from_compat_corpus_bytes"),
        "production blocker-ledger emitter binary must derive rows from franken_node compatibility corpus results"
    );
}

#[test]
fn rgc_408b_emit_bundle_enriches_owners_from_bead_snapshot() {
    let root = fresh_temp_dir("emit_ok");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");
    let corpus_results_path = root.join("compatibility_corpus_results.json");
    let corpus_bytes = write_sample_compat_corpus(&corpus_results_path);

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-dspwz",
                "status": "open",
                "assignee": "GentleDog",
                "title": "Cluster facade EventEmitter prototype identity (node cluster fixture 0012)"
            },
            {
                "id": "bd-x85a7",
                "status": "blocked",
                "assignee": "OliveCanyon",
                "title": "Signed ProcessSpawn foundation for cluster.fork (cluster fixtures 0015/0016)"
            },
            {
                "id": "bd-9vouw.198",
                "status": "in_progress",
                "assignee": "PearlTower",
                "title": "crypto results are TopSecret even for public inputs"
            },
            {
                "id": "bd-305gi.2",
                "status": "closed",
                "assignee": "BronzeGlen",
                "title": "stream facade native kernel parity"
            },
            {
                "id": "bd-4awsz",
                "status": "closed",
                "assignee": "FuchsiaHarbor",
                "title": "Legacy require('url') compatibility"
            },
            {
                "id": "bd-1lsy.5.10.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-408B] Handoff product-ready support contract to franken_node"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported", "candidate"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir: artifact_dir.clone(),
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: corpus_results_path,
        engine_commit_timestamp_utc: Some("2026-11-18T12:00:00Z".to_string()),
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-11-18T18:00:00Z".to_string(),
    };

    let report = blocker_ledger_bin::emit_bundle(&config).expect("bundle emission should succeed");
    assert!(Path::new(&report.ledger_path).exists());
    assert!(Path::new(&report.cohort_rollup_path).exists());
    assert!(Path::new(&report.owner_routing_report_path).exists());
    assert!(Path::new(&report.gate_report_path).exists());

    let ledger: BlockerLedger = serde_json::from_str(&read_to_string(
        &artifact_dir.join("engine_product_blocker_ledger.json"),
    ))
    .expect("ledger JSON should parse");
    assert_eq!(
        ledger.version,
        "franken-engine.engine-product-blocker-ledger.v1"
    );
    assert_eq!(ledger.blockers.len(), 6);
    assert!(
        !ledger
            .blockers
            .iter()
            .any(|blocker| blocker.id.starts_with("blk_")),
        "derived ledger must never emit hard-coded sample blk_* rows"
    );

    let provenance = ledger
        .corpus_provenance
        .as_ref()
        .expect("corpus_provenance must be recorded in emitted ledger");
    assert_eq!(provenance.franken_node_git_sha, "7d507dbeb71e");
    assert_eq!(
        provenance.corpus_artifact_sha256,
        ContentHash::compute(&corpus_bytes)
    );
    assert_eq!(provenance.failure_clusters.get("ifc_refusal"), Some(&2));

    let crypto_ifc = ledger
        .blockers
        .iter()
        .find(|blocker| blocker.id == "tc::crypto::0022")
        .expect("crypto IFC blocker must exist");
    assert_eq!(crypto_ifc.owner.as_deref(), Some("PearlTower"));
    assert_eq!(crypto_ifc.tracking_bead.as_deref(), Some("bd-9vouw.198"));
    assert_eq!(crypto_ifc.remediation.as_str(), "in_progress");
    assert!(crypto_ifc.tags.contains("failure_cluster:ifc_refusal"));
    assert!(crypto_ifc.tags.contains("cluster_case_count:2"));

    // Even if an engine bead is closed, a live failing corpus case must remain
    // unresolved (fix_landed, not verified) until the corpus passes.
    let stream_blocker = ledger
        .blockers
        .iter()
        .find(|blocker| blocker.id == "tc::stream::0023")
        .expect("stream blocker must exist");
    assert_eq!(stream_blocker.owner.as_deref(), Some("BronzeGlen"));
    assert_eq!(stream_blocker.remediation.as_str(), "fix_landed");

    let gate_report: GateReport =
        serde_json::from_str(&read_to_string(&artifact_dir.join("gate_report.json")))
            .expect("gate report should parse");
    assert_eq!(gate_report.component, LEDGER_COMPONENT);
    assert_eq!(gate_report.bead_id, LEDGER_BEAD_ID);
    assert_eq!(gate_report.total_blockers, 6);
    assert!(!gate_report.verdict.is_pass());

    let owner_routing: OwnerRoutingReport = serde_json::from_str(&read_to_string(
        &artifact_dir.join("owner_routing_report.json"),
    ))
    .expect("owner routing report should parse");
    assert_eq!(owner_routing.orphaned_unresolved_count, 0);
    let route_ids = owner_routing
        .routes
        .iter()
        .map(|route| route.blocker_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(
        route_ids,
        vec![
            "tc::cluster::0012",
            "tc::cluster::0015",
            "tc::crypto::0022",
            "tc::crypto::0024",
            "tc::stream::0023",
            "tc::url::0024",
        ]
    );

    let cohort_rollup_artifact: CohortRollupArtifact = serde_json::from_str(&read_to_string(
        &artifact_dir.join("cohort_readiness_rollup.json"),
    ))
    .expect("cohort rollup artifact should parse");
    let ifc_cluster_rollup = cohort_rollup_artifact
        .cohort_rollups
        .iter()
        .find(|rollup| rollup.cohort_name == "cluster:ifc_refusal")
        .expect("cluster:ifc_refusal rollup must exist");
    assert_eq!(
        ifc_cluster_rollup.blocker_ids,
        vec!["tc::crypto::0022", "tc::crypto::0024"]
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_when_corpus_missing() {
    let root = fresh_temp_dir("emit_fail_missing_corpus");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");
    let missing_corpus_path = root.join("does_not_exist_corpus.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.10.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-408B] Handoff product-ready support contract to franken_node"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported", "candidate"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: missing_corpus_path,
        engine_commit_timestamp_utc: Some("2026-11-18T12:00:00Z".to_string()),
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-11-18T18:00:00Z".to_string(),
    };

    let error =
        blocker_ledger_bin::emit_bundle(&config).expect_err("missing corpus must fail closed");
    assert!(
        error.contains("failed to read compatibility corpus results"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_when_corpus_older_than_engine_commit() {
    let root = fresh_temp_dir("emit_fail_stale_corpus");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");
    let corpus_results_path = root.join("compatibility_corpus_results.json");
    let _ = write_sample_compat_corpus(&corpus_results_path);

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.10.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-408B] Handoff product-ready support contract to franken_node"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported", "candidate"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: corpus_results_path,
        engine_commit_timestamp_utc: Some("2026-11-23T18:05:31-05:00".to_string()),
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-11-23T23:30:00Z".to_string(),
    };

    let error =
        blocker_ledger_bin::emit_bundle(&config).expect_err("stale corpus must fail closed");
    assert!(
        error.contains("older than engine commit under test"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_matches_live_franken_node_corpus_when_present() {
    let live_corpus_path =
        repo_root().join("../franken_node/artifacts/13/compatibility_corpus_results.json");
    if !live_corpus_path.exists() {
        return;
    }

    let root = fresh_temp_dir("emit_live_corpus");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = repo_root().join("docs/support_surface_contract.json");
    let raw_bytes = fs::read(&live_corpus_path).expect("live corpus should read");

    // Populate live engine beads referenced by the current corpus mapping.
    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            { "id": "bd-dspwz", "status": "open", "assignee": null, "title": "Cluster EventEmitter" },
            { "id": "bd-x85a7", "status": "blocked", "assignee": "OliveCanyon", "title": "ProcessSpawn" },
            { "id": "bd-9vouw.198", "status": "open", "assignee": null, "title": "Crypto IFC" },
            { "id": "bd-9vouw.100", "status": "open", "assignee": null, "title": "Crypto compat" },
            { "id": "bd-53l89", "status": "open", "assignee": null, "title": "Crypto asymmetric" },
            { "id": "bd-305gi", "status": "open", "assignee": null, "title": "Net runtime" },
            { "id": "bd-305gi.2", "status": "open", "assignee": "codex", "title": "Stream kernel" },
            { "id": "bd-4awsz", "status": "closed", "assignee": "FuchsiaHarbor", "title": "URL compat" },
            { "id": "bd-cx8gb", "status": "in_progress", "assignee": "GrayBarn", "title": "IFC lowering" },
            { "id": "bd-9vouw.8", "status": "in_progress", "assignee": null, "title": "IFC defense" },
            { "id": "bd-9vouw.3", "status": "open", "assignee": null, "title": "Engine suite" },
            { "id": "bd-1lsy.5.10.2", "status": "closed", "assignee": "PearlTower", "title": "Handoff" }
        ]))
        .expect("beads JSON should encode"),
    )
    .expect("beads JSON should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir: artifact_dir.clone(),
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: live_corpus_path,
        engine_commit_timestamp_utc: None,
        trace_id: "trace-live".to_string(),
        decision_id: "decision-live".to_string(),
        policy_id: "policy-live".to_string(),
        generated_at_utc: "2026-11-23T23:00:00Z".to_string(),
    };

    let _report = blocker_ledger_bin::emit_bundle(&config)
        .expect("live sibling franken_node corpus derivation must succeed");
    let ledger: BlockerLedger = serde_json::from_str(&read_to_string(
        &artifact_dir.join("engine_product_blocker_ledger.json"),
    ))
    .expect("ledger JSON should parse");
    let provenance = ledger
        .corpus_provenance
        .as_ref()
        .expect("live ledger must record corpus provenance");
    assert_eq!(
        provenance.corpus_artifact_sha256,
        ContentHash::compute(&raw_bytes)
    );
    assert!(!provenance.franken_node_git_sha.is_empty());
    assert_eq!(ledger.blockers.len(), provenance.failed_test_cases);
    assert!(
        !ledger
            .blockers
            .iter()
            .any(|blocker| blocker.id.starts_with("blk_")),
        "live ledger must contain real corpus case IDs, never sample blk_* entries"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_when_tracking_beads_are_missing() {
    let root = fresh_temp_dir("emit_fail_missing_bead");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");
    let corpus_results_path = root.join("compatibility_corpus_results.json");
    let _ = write_sample_compat_corpus(&corpus_results_path);

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-dspwz",
                "status": "open",
                "assignee": "GentleDog",
                "title": "Cluster facade EventEmitter prototype identity"
            },
            {
                "id": "bd-1lsy.5.10.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-408B] Handoff product-ready support contract to franken_node"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported", "candidate"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: corpus_results_path,
        engine_commit_timestamp_utc: Some("2026-11-18T12:00:00Z".to_string()),
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-11-18T18:00:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("tracking beads missing from snapshot"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_bad_support_contract() {
    let root = fresh_temp_dir("emit_fail_support_contract");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            },
            {
                "id": "bd-1lsy.5.7.2",
                "status": "open",
                "assignee": "PearlTower",
                "title": "[RGC-405B] Verify SSR and client-entry React module graphs with deterministic receipts"
            },
            {
                "id": "bd-1lsy.5.9.2",
                "status": "open",
                "assignee": "BronzeGlen",
                "title": "[RGC-407B] Implement the native-addon safety membrane and fast-path routing"
            },
            {
                "id": "bd-1lsy.4.12.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-312B] Implement deterministic RegExp compilation, automata caches, and tail-risk guards"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": [],
                "product_ready_state": "product_ready_here",
                "product_ready_owner_repo": "franken_engine",
                "product_ready_handoff_bead_id": "",
                "operator_rule_summary": "bad contract"
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("product_ready_state must be delegated_to_franken_node_handoff"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_contradictory_support_statuses() {
    let root = fresh_temp_dir("emit_fail_contradictory_support_contract");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            },
            {
                "id": "bd-1lsy.5.7.2",
                "status": "open",
                "assignee": "PearlTower",
                "title": "[RGC-405B] Verify SSR and client-entry React module graphs with deterministic receipts"
            },
            {
                "id": "bd-1lsy.5.9.2",
                "status": "open",
                "assignee": "BronzeGlen",
                "title": "[RGC-407B] Implement the native-addon safety membrane and fast-path routing"
            },
            {
                "id": "bd-1lsy.4.12.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-312B] Implement deterministic RegExp compilation, automata caches, and tail-risk guards"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped", "candidate"],
                "engine_blocked_when_support_status_in": ["deferred", "candidate"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("contradictory readiness statuses: candidate"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_blank_only_blocked_support_statuses() {
    let root = fresh_temp_dir("emit_fail_blank_blocked_support_contract");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            },
            {
                "id": "bd-1lsy.5.7.2",
                "status": "open",
                "assignee": "PearlTower",
                "title": "[RGC-405B] Verify SSR and client-entry React module graphs with deterministic receipts"
            },
            {
                "id": "bd-1lsy.5.9.2",
                "status": "open",
                "assignee": "BronzeGlen",
                "title": "[RGC-407B] Implement the native-addon safety membrane and fast-path routing"
            },
            {
                "id": "bd-1lsy.4.12.2",
                "status": "closed",
                "assignee": "PearlTower",
                "title": "[RGC-312B] Implement deterministic RegExp compilation, automata caches, and tail-risk guards"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["   ", "\t\n", ""],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("must expose at least one engine-blocked support status"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_unknown_ready_statuses() {
    let root = fresh_temp_dir("emit_fail_unknown_ready_status");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped", "ga_ready"],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("unknown ready statuses not in allowed vocabulary: ga_ready"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_unknown_blocked_statuses() {
    let root = fresh_temp_dir("emit_fail_unknown_blocked_status");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "not_real"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("unknown blocked statuses not in allowed vocabulary: not_real"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_blank_ready_statuses() {
    let root = fresh_temp_dir("emit_fail_blank_ready_status");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped", "  "],
                "engine_blocked_when_support_status_in": ["deferred", "unsupported"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("blank ready status"),
        "unexpected error: {error}"
    );
}

#[test]
fn rgc_408b_emit_bundle_fails_closed_on_blank_blocked_statuses() {
    let root = fresh_temp_dir("emit_fail_blank_blocked_status");
    let artifact_dir = root.join("bundle");
    let beads_path = root.join("beads.json");
    let support_contract_path = root.join("support_surface_contract.json");

    fs::write(
        &beads_path,
        serde_json::to_string_pretty(&serde_json::json!([
            {
                "id": "bd-1lsy.5.2",
                "status": "in_progress",
                "assignee": "GentleDog",
                "title": "[RGC-402] Implement CJS loader and ESM<->CJS interop behavior"
            }
        ]))
        .expect("bead snapshot JSON should encode"),
    )
    .expect("bead snapshot should write");

    fs::write(
        &support_contract_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "allowed_support_statuses": ["shipped", "deferred", "unsupported", "candidate"],
            "readiness_answer_contract": {
                "engine_ready_when_support_status_in": ["shipped"],
                "engine_blocked_when_support_status_in": ["deferred", "\t\n"],
                "product_ready_state": "delegated_to_franken_node_handoff",
                "product_ready_owner_repo": "franken_node",
                "product_ready_handoff_bead_id": "bd-1lsy.5.10.2",
                "operator_rule_summary": "Engine-ready rows are shipped; product-ready remains delegated downstream."
            },
            "surface_rows": []
        }))
        .expect("support contract JSON should encode"),
    )
    .expect("support contract should write");

    let config = blocker_ledger_bin::EmitConfig {
        artifact_dir,
        beads_json: beads_path,
        support_contract_json: support_contract_path,
        corpus_results_json: root.join("unused_corpus.json"),
        engine_commit_timestamp_utc: None,
        trace_id: "trace-test".to_string(),
        decision_id: "decision-test".to_string(),
        policy_id: "policy-test".to_string(),
        generated_at_utc: "2026-03-21T21:45:00Z".to_string(),
    };

    let error = blocker_ledger_bin::emit_bundle(&config).expect_err("bundle must fail closed");
    assert!(
        error.contains("blank blocked status"),
        "unexpected error: {error}"
    );
}
