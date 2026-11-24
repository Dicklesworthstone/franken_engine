#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use frankenengine_engine::engine_product_blocker_ledger::{
    BEAD_ID, BlockerLedger, BlockerLedgerGate, BlockerSeverity, COMPONENT, RemediationStatus,
    derive_ledger_from_compat_corpus_bytes,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct EmitConfig {
    pub artifact_dir: PathBuf,
    pub beads_json: PathBuf,
    pub support_contract_json: PathBuf,
    pub corpus_results_json: PathBuf,
    pub engine_commit_timestamp_utc: Option<String>,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub generated_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmitReport {
    pub artifact_dir: String,
    pub ledger_path: String,
    pub cohort_rollup_path: String,
    pub owner_routing_report_path: String,
    pub gate_report_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct BeadSnapshotEntry {
    id: String,
    status: String,
    assignee: Option<String>,
    title: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SupportSurfaceContract {
    allowed_support_statuses: Vec<String>,
    readiness_answer_contract: ReadinessAnswerContract,
    surface_rows: Vec<SurfaceRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SurfaceRow {
    surface_id: String,
    area: String,
    entry_surface: String,
    support_status: String,
    claim_language_state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ReadinessAnswerContract {
    engine_ready_when_support_status_in: Vec<String>,
    engine_blocked_when_support_status_in: Vec<String>,
    product_ready_state: String,
    product_ready_owner_repo: String,
    product_ready_handoff_bead_id: String,
    operator_rule_summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CohortRollupArtifact {
    schema_version: String,
    bead_id: String,
    component: String,
    generated_at_utc: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    total_cohorts: usize,
    ready_or_advisory_count: usize,
    blocked_or_partial_count: usize,
    cohort_rollups: Vec<CohortRollupRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CohortRollupRow {
    cohort_name: String,
    readiness: String,
    blocker_count: usize,
    blocking_count: usize,
    degraded_count: usize,
    resolved_count: usize,
    readiness_rate_millionths: u64,
    blocker_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct OwnerRoutingReport {
    schema_version: String,
    bead_id: String,
    component: String,
    generated_at_utc: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    downstream_product_ready_state: String,
    downstream_product_ready_owner_repo: String,
    downstream_product_ready_handoff_bead_id: String,
    operator_rule_summary: String,
    orphaned_unresolved_count: usize,
    routes: Vec<OwnerRoutingEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct OwnerRoutingEntry {
    blocker_id: String,
    surface: String,
    severity: String,
    remediation: String,
    tracking_bead: Option<String>,
    tracking_status: Option<String>,
    tracking_title: Option<String>,
    owner: Option<String>,
    owner_repo: String,
    route_status: String,
    recommended_next_action: String,
}

const COHORT_SCHEMA_VERSION: &str = "franken-engine.engine-product-blocker-ledger.cohort-rollup.v1";
const OWNER_ROUTING_SCHEMA_VERSION: &str =
    "franken-engine.engine-product-blocker-ledger.owner-routing.v1";
const LOCAL_BUNDLE_JSON_BEGIN: &str = "__RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_BUNDLE_JSON_BEGIN__";
const LOCAL_BUNDLE_JSON_END: &str = "__RGC_ENGINE_PRODUCT_BLOCKER_LEDGER_BUNDLE_JSON_END__";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LocalBundleFile {
    relative_path: String,
    contents: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LocalBundlePayload {
    artifact_dir: String,
    files: Vec<LocalBundleFile>,
}

fn main() {
    if let Err(error) = run(std::env::args().skip(1).collect()) {
        eprintln!("{error}");
        std::process::exit(2);
    }
}

pub fn run(args: Vec<String>) -> Result<(), String> {
    let (config, emit_local_bundle_json) = parse_args(args)?;
    let report = emit_bundle(&config)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report)
            .map_err(|error| format!("failed to encode emit report: {error}"))?
    );
    if emit_local_bundle_json {
        let payload = build_local_bundle_payload(&report)?;
        println!("{LOCAL_BUNDLE_JSON_BEGIN}");
        println!(
            "{}",
            serde_json::to_string(&payload)
                .map_err(|error| format!("failed to encode local bundle payload: {error}"))?
        );
        println!("{LOCAL_BUNDLE_JSON_END}");
    }
    Ok(())
}

pub fn emit_bundle(config: &EmitConfig) -> Result<EmitReport, String> {
    let support_contract = read_support_contract(&config.support_contract_json)?;
    validate_support_contract(&support_contract)?;

    let beads = read_bead_snapshot(&config.beads_json)?;
    let bead_index = beads
        .into_iter()
        .map(|entry| (entry.id.clone(), entry))
        .collect::<BTreeMap<_, _>>();

    // Validate downstream handoff bead exists and is completed before proceeding
    validate_downstream_handoff_bead(&support_contract, &bead_index)?;

    let corpus_bytes = fs::read(&config.corpus_results_json).map_err(|error| {
        format!(
            "failed to read compatibility corpus results {}: {error}",
            config.corpus_results_json.display()
        )
    })?;
    let mut ledger = derive_ledger_from_compat_corpus_bytes(
        &corpus_bytes,
        config.engine_commit_timestamp_utc.as_deref(),
    )?;
    enrich_ledger(&mut ledger, &bead_index)?;

    let gate_report = BlockerLedgerGate::with_defaults().evaluate(&ledger);
    let cohort_artifact = build_cohort_rollup_artifact(&ledger, config);
    let owner_routing_report =
        build_owner_routing_report(&ledger, &bead_index, &support_contract, config);

    fs::create_dir_all(&config.artifact_dir).map_err(|error| {
        format!(
            "failed to create artifact dir {}: {error}",
            config.artifact_dir.display()
        )
    })?;

    let ledger_path = config
        .artifact_dir
        .join("engine_product_blocker_ledger.json");
    let cohort_rollup_path = config.artifact_dir.join("cohort_readiness_rollup.json");
    let owner_routing_report_path = config.artifact_dir.join("owner_routing_report.json");
    let gate_report_path = config.artifact_dir.join("gate_report.json");

    write_json(&ledger_path, &ledger)?;
    write_json(&cohort_rollup_path, &cohort_artifact)?;
    write_json(&owner_routing_report_path, &owner_routing_report)?;
    write_json(&gate_report_path, &gate_report)?;

    Ok(EmitReport {
        artifact_dir: config.artifact_dir.display().to_string(),
        ledger_path: ledger_path.display().to_string(),
        cohort_rollup_path: cohort_rollup_path.display().to_string(),
        owner_routing_report_path: owner_routing_report_path.display().to_string(),
        gate_report_path: gate_report_path.display().to_string(),
    })
}

fn parse_args(args: Vec<String>) -> Result<(EmitConfig, bool), String> {
    if args.is_empty() {
        return Err(usage());
    }

    let mut artifact_dir = None;
    let mut beads_json = None;
    let mut support_contract_json = None;
    let mut corpus_results_json = None;
    let mut engine_commit_timestamp_utc = None;
    let mut trace_id = None;
    let mut decision_id = None;
    let mut policy_id = None;
    let mut generated_at_utc = None;
    let mut emit_local_bundle_json = false;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--artifact-dir" => {
                index += 1;
                artifact_dir = Some(path_arg(&args, index, "--artifact-dir")?);
            }
            "--beads-json" => {
                index += 1;
                beads_json = Some(path_arg(&args, index, "--beads-json")?);
            }
            "--support-contract-json" => {
                index += 1;
                support_contract_json = Some(path_arg(&args, index, "--support-contract-json")?);
            }
            "--corpus-results-json" => {
                index += 1;
                corpus_results_json = Some(path_arg(&args, index, "--corpus-results-json")?);
            }
            "--engine-commit-timestamp-utc" => {
                index += 1;
                engine_commit_timestamp_utc =
                    Some(string_arg(&args, index, "--engine-commit-timestamp-utc")?);
            }
            "--trace-id" => {
                index += 1;
                trace_id = Some(string_arg(&args, index, "--trace-id")?);
            }
            "--decision-id" => {
                index += 1;
                decision_id = Some(string_arg(&args, index, "--decision-id")?);
            }
            "--policy-id" => {
                index += 1;
                policy_id = Some(string_arg(&args, index, "--policy-id")?);
            }
            "--generated-at-utc" => {
                index += 1;
                generated_at_utc = Some(string_arg(&args, index, "--generated-at-utc")?);
            }
            "--emit-local-bundle-json" => {
                emit_local_bundle_json = true;
            }
            "help" | "--help" | "-h" => {
                println!("{}", usage());
                std::process::exit(0);
            }
            flag => {
                return Err(format!("unknown flag '{flag}'\n\n{}", usage()));
            }
        }
        index += 1;
    }

    Ok((
        EmitConfig {
            artifact_dir: artifact_dir
                .ok_or_else(|| "missing required --artifact-dir <path>".to_string())?,
            beads_json: beads_json
                .ok_or_else(|| "missing required --beads-json <path>".to_string())?,
            support_contract_json: support_contract_json
                .ok_or_else(|| "missing required --support-contract-json <path>".to_string())?,
            corpus_results_json: corpus_results_json
                .ok_or_else(|| "missing required --corpus-results-json <path>".to_string())?,
            engine_commit_timestamp_utc,
            trace_id: trace_id
                .unwrap_or_else(|| "trace-rgc-engine-product-blocker-ledger-local".to_string()),
            decision_id: decision_id
                .unwrap_or_else(|| "decision-rgc-engine-product-blocker-ledger-local".to_string()),
            policy_id: policy_id
                .unwrap_or_else(|| "policy-rgc-engine-product-blocker-ledger-v1".to_string()),
            generated_at_utc: generated_at_utc
                .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string()),
        },
        emit_local_bundle_json,
    ))
}

fn path_arg(args: &[String], index: usize, flag: &str) -> Result<PathBuf, String> {
    Ok(PathBuf::from(string_arg(args, index, flag)?))
}

fn string_arg(args: &[String], index: usize, flag: &str) -> Result<String, String> {
    args.get(index)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn usage() -> String {
    [
        "franken_engine_product_blocker_ledger usage:",
        "  cargo run -p frankenengine-engine --features governance-surfaces --bin franken_engine_product_blocker_ledger -- \\",
        "      --artifact-dir <path> --beads-json <path> --support-contract-json <path> \\",
        "      --corpus-results-json <path> [--engine-commit-timestamp-utc <rfc3339>] \\",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>] \\",
        "      [--generated-at-utc <rfc3339>] [--emit-local-bundle-json]",
    ]
    .join("\n")
}

fn build_local_bundle_payload(report: &EmitReport) -> Result<LocalBundlePayload, String> {
    let artifact_dir = PathBuf::from(&report.artifact_dir);
    let output_paths = [
        PathBuf::from(&report.ledger_path),
        PathBuf::from(&report.cohort_rollup_path),
        PathBuf::from(&report.owner_routing_report_path),
        PathBuf::from(&report.gate_report_path),
    ];

    let files = output_paths
        .iter()
        .map(|absolute_path| {
            let contents = fs::read_to_string(absolute_path).map_err(|error| {
                format!(
                    "failed to read emitted artifact {}: {error}",
                    absolute_path.display()
                )
            })?;
            let relative_path = absolute_path
                .strip_prefix(&artifact_dir)
                .map_err(|error| {
                    format!(
                        "failed to relativize artifact {} against {}: {error}",
                        absolute_path.display(),
                        artifact_dir.display()
                    )
                })?
                .display()
                .to_string();
            Ok(LocalBundleFile {
                relative_path,
                contents,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;

    Ok(LocalBundlePayload {
        artifact_dir: report.artifact_dir.clone(),
        files,
    })
}

fn read_support_contract(path: &Path) -> Result<SupportSurfaceContract, String> {
    let contents = fs::read_to_string(path).map_err(|error| {
        format!(
            "failed to read support contract {}: {error}",
            path.display()
        )
    })?;
    serde_json::from_str(&contents).map_err(|error| {
        format!(
            "failed to parse support contract {}: {error}",
            path.display()
        )
    })
}

fn read_bead_snapshot(path: &Path) -> Result<Vec<BeadSnapshotEntry>, String> {
    let contents = fs::read_to_string(path)
        .map_err(|error| format!("failed to read bead snapshot {}: {error}", path.display()))?;
    serde_json::from_str(&contents)
        .map_err(|error| format!("failed to parse bead snapshot {}: {error}", path.display()))
}

fn validate_support_contract(contract: &SupportSurfaceContract) -> Result<(), String> {
    let readiness = &contract.readiness_answer_contract;
    if readiness.product_ready_state != "delegated_to_franken_node_handoff" {
        return Err(format!(
            "support contract product_ready_state must be delegated_to_franken_node_handoff, got {}",
            readiness.product_ready_state
        ));
    }
    if readiness.product_ready_owner_repo != "franken_node" {
        return Err(format!(
            "support contract product_ready_owner_repo must be franken_node, got {}",
            readiness.product_ready_owner_repo
        ));
    }
    if readiness.product_ready_handoff_bead_id.trim().is_empty() {
        return Err("support contract product_ready_handoff_bead_id must be non-empty".to_string());
    }
    let ready_statuses = readiness
        .engine_ready_when_support_status_in
        .iter()
        .map(|status| status.trim())
        .filter(|status| !status.is_empty())
        .collect::<BTreeSet<_>>();
    let blocked_statuses = readiness
        .engine_blocked_when_support_status_in
        .iter()
        .map(|status| status.trim())
        .filter(|status| !status.is_empty())
        .collect::<BTreeSet<_>>();
    if !ready_statuses.contains("shipped") {
        return Err(
            "support contract must treat at least support_status=shipped as engine-ready"
                .to_string(),
        );
    }
    if blocked_statuses.is_empty() {
        return Err(
            "support contract must expose at least one engine-blocked support status".to_string(),
        );
    }
    let contradictions = ready_statuses
        .intersection(&blocked_statuses)
        .copied()
        .collect::<Vec<_>>();
    if !contradictions.is_empty() {
        return Err(format!(
            "support contract has contradictory readiness statuses: {}",
            contradictions.join(", ")
        ));
    }

    // Validate that all readiness statuses are allowed by the support surface vocabulary
    let allowed_statuses = contract
        .allowed_support_statuses
        .iter()
        .map(|status| status.trim())
        .filter(|status| !status.is_empty())
        .collect::<BTreeSet<_>>();

    // Check for unknown ready statuses
    let unknown_ready_statuses = ready_statuses
        .difference(&allowed_statuses)
        .copied()
        .collect::<Vec<_>>();
    if !unknown_ready_statuses.is_empty() {
        return Err(format!(
            "support contract has unknown ready statuses not in allowed vocabulary: {}",
            unknown_ready_statuses.join(", ")
        ));
    }

    // Check for unknown blocked statuses
    let unknown_blocked_statuses = blocked_statuses
        .difference(&allowed_statuses)
        .copied()
        .collect::<Vec<_>>();
    if !unknown_blocked_statuses.is_empty() {
        return Err(format!(
            "support contract has unknown blocked statuses not in allowed vocabulary: {}",
            unknown_blocked_statuses.join(", ")
        ));
    }

    // Validate that all readiness statuses are non-blank
    for status in &readiness.engine_ready_when_support_status_in {
        if status.trim().is_empty() {
            return Err("support contract has blank ready status".to_string());
        }
    }
    for status in &readiness.engine_blocked_when_support_status_in {
        if status.trim().is_empty() {
            return Err("support contract has blank blocked status".to_string());
        }
    }

    Ok(())
}

fn validate_downstream_handoff_bead(
    support_contract: &SupportSurfaceContract,
    bead_index: &BTreeMap<String, BeadSnapshotEntry>,
) -> Result<(), String> {
    let handoff_bead_id = &support_contract
        .readiness_answer_contract
        .product_ready_handoff_bead_id;

    // Check if the handoff bead exists in the bead snapshot
    let handoff_bead = bead_index.get(handoff_bead_id).ok_or_else(|| {
        format!(
            "downstream handoff bead '{}' not found in bead snapshot - cannot validate owner routing delegation",
            handoff_bead_id
        )
    })?;

    // Check if the handoff bead is completed (closed status)
    if handoff_bead.status != "closed" {
        return Err(format!(
            "downstream handoff bead '{}' has status '{}' but must be 'closed' to enable owner routing delegation - found bead is not actionable",
            handoff_bead_id, handoff_bead.status
        ));
    }

    // Optional: Validate basic bead integrity (has title for traceability)
    if handoff_bead
        .title
        .as_ref()
        .is_none_or(|t| t.trim().is_empty())
    {
        return Err(format!(
            "downstream handoff bead '{}' has empty or missing title - invalid bead state for delegation",
            handoff_bead_id
        ));
    }

    Ok(())
}

fn enrich_ledger(
    ledger: &mut BlockerLedger,
    bead_index: &BTreeMap<String, BeadSnapshotEntry>,
) -> Result<(), String> {
    let mut missing_tracking_beads = Vec::new();

    for blocker in &mut ledger.blockers {
        if let Some(tracking_bead) = blocker.tracking_bead.as_ref() {
            match bead_index.get(tracking_bead) {
                Some(bead) => {
                    blocker.owner = bead.assignee.clone().or_else(|| blocker.owner.clone());
                    blocker.remediation = remediation_from_bead(bead, blocker.remediation);
                }
                None if is_unresolved_release_relevant(blocker.severity, blocker.remediation) => {
                    missing_tracking_beads.push(tracking_bead.clone());
                }
                None => {}
            }
        }
    }

    if !missing_tracking_beads.is_empty() {
        missing_tracking_beads.sort();
        missing_tracking_beads.dedup();
        return Err(format!(
            "tracking beads missing from snapshot: {}",
            missing_tracking_beads.join(", ")
        ));
    }

    let orphaned = ledger
        .blockers
        .iter()
        .filter(|blocker| is_unresolved_release_relevant(blocker.severity, blocker.remediation))
        .filter(|blocker| blocker.tracking_bead.is_none() && blocker.owner.is_none())
        .map(|blocker| blocker.id.clone())
        .collect::<Vec<_>>();
    if !orphaned.is_empty() {
        return Err(format!(
            "unresolved blocking/degraded blockers missing both tracking bead and owner: {}",
            orphaned.join(", ")
        ));
    }

    Ok(())
}

fn remediation_from_bead(
    bead: &BeadSnapshotEntry,
    existing: RemediationStatus,
) -> RemediationStatus {
    match bead.status.as_str() {
        // A failing corpus case cannot be marked Verified solely from bead
        // status while the compatibility corpus itself still fails it.
        "closed" => RemediationStatus::FixLanded,
        "in_progress" => RemediationStatus::InProgress,
        "blocked" => RemediationStatus::Investigating,
        "open" => {
            if bead.assignee.is_some() {
                RemediationStatus::Investigating
            } else {
                RemediationStatus::Unowned
            }
        }
        _ => existing,
    }
}

fn is_unresolved_release_relevant(
    severity: BlockerSeverity,
    remediation: RemediationStatus,
) -> bool {
    matches!(
        severity,
        BlockerSeverity::Blocking | BlockerSeverity::Degraded
    ) && !remediation.is_resolved()
}

fn build_cohort_rollup_artifact(
    ledger: &BlockerLedger,
    config: &EmitConfig,
) -> CohortRollupArtifact {
    let ready_or_advisory_count = ledger
        .cohort_rollups
        .iter()
        .filter(|rollup| rollup.readiness.permits_release())
        .count();
    let blocked_or_partial_count = ledger.cohort_rollups.len() - ready_or_advisory_count;
    let mut cohort_rollups = ledger
        .cohort_rollups
        .iter()
        .map(|rollup| {
            let mut blocker_ids = rollup.blocker_ids.clone();
            blocker_ids.sort();
            CohortRollupRow {
                cohort_name: rollup.cohort_name.clone(),
                readiness: rollup.readiness.as_str().to_string(),
                blocker_count: rollup.blocker_count,
                blocking_count: rollup.blocking_count,
                degraded_count: rollup.degraded_count,
                resolved_count: rollup.resolved_count,
                readiness_rate_millionths: rollup.readiness_rate_millionths,
                blocker_ids,
            }
        })
        .collect::<Vec<_>>();
    cohort_rollups.sort_by(|left, right| left.cohort_name.cmp(&right.cohort_name));

    CohortRollupArtifact {
        schema_version: COHORT_SCHEMA_VERSION.to_string(),
        bead_id: BEAD_ID.to_string(),
        component: COMPONENT.to_string(),
        generated_at_utc: config.generated_at_utc.clone(),
        trace_id: config.trace_id.clone(),
        decision_id: config.decision_id.clone(),
        policy_id: config.policy_id.clone(),
        total_cohorts: ledger.cohort_rollups.len(),
        ready_or_advisory_count,
        blocked_or_partial_count,
        cohort_rollups,
    }
}

fn build_owner_routing_report(
    ledger: &BlockerLedger,
    bead_index: &BTreeMap<String, BeadSnapshotEntry>,
    support_contract: &SupportSurfaceContract,
    config: &EmitConfig,
) -> OwnerRoutingReport {
    let mut routes = ledger
        .blockers
        .iter()
        .map(|blocker| {
            let bead = blocker
                .tracking_bead
                .as_ref()
                .and_then(|tracking_bead| bead_index.get(tracking_bead));

            let route_status = if blocker.owner.is_some() {
                "owned"
            } else if blocker.tracking_bead.is_some() {
                "bead_only"
            } else if is_unresolved_release_relevant(blocker.severity, blocker.remediation) {
                "orphaned"
            } else {
                "informational"
            };

            let recommended_next_action = match route_status {
                "owned" => format!(
                    "route through {} in {}",
                    blocker.owner.as_deref().unwrap_or("unassigned"),
                    blocker.tracking_bead.as_deref().unwrap_or(BEAD_ID)
                ),
                "bead_only" => format!(
                    "claim or continue {} from the blocker ledger queue",
                    blocker.tracking_bead.as_deref().unwrap_or(BEAD_ID)
                ),
                "orphaned" => format!(
                    "attach a tracking bead or owner before downstream {} handoff claims",
                    support_contract
                        .readiness_answer_contract
                        .product_ready_owner_repo
                ),
                _ => "no immediate routing action required".to_string(),
            };

            OwnerRoutingEntry {
                blocker_id: blocker.id.clone(),
                surface: blocker.surface.as_str().to_string(),
                severity: blocker.severity.as_str().to_string(),
                remediation: blocker.remediation.as_str().to_string(),
                tracking_bead: blocker.tracking_bead.clone(),
                tracking_status: bead.map(|entry| entry.status.clone()),
                tracking_title: bead.and_then(|entry| entry.title.clone()),
                owner: blocker.owner.clone(),
                owner_repo: "franken_engine".to_string(),
                route_status: route_status.to_string(),
                recommended_next_action,
            }
        })
        .collect::<Vec<_>>();
    routes.sort_by(|left, right| left.blocker_id.cmp(&right.blocker_id));

    let orphaned_unresolved_count = routes
        .iter()
        .filter(|entry| entry.route_status == "orphaned")
        .count();

    OwnerRoutingReport {
        schema_version: OWNER_ROUTING_SCHEMA_VERSION.to_string(),
        bead_id: BEAD_ID.to_string(),
        component: COMPONENT.to_string(),
        generated_at_utc: config.generated_at_utc.clone(),
        trace_id: config.trace_id.clone(),
        decision_id: config.decision_id.clone(),
        policy_id: config.policy_id.clone(),
        downstream_product_ready_state: support_contract
            .readiness_answer_contract
            .product_ready_state
            .clone(),
        downstream_product_ready_owner_repo: support_contract
            .readiness_answer_contract
            .product_ready_owner_repo
            .clone(),
        downstream_product_ready_handoff_bead_id: support_contract
            .readiness_answer_contract
            .product_ready_handoff_bead_id
            .clone(),
        operator_rule_summary: support_contract
            .readiness_answer_contract
            .operator_rule_summary
            .clone(),
        orphaned_unresolved_count,
        routes,
    }
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let contents = serde_json::to_string_pretty(value)
        .map_err(|error| format!("failed to encode {}: {error}", path.display()))?;
    fs::write(path, contents)
        .map_err(|error| format!("failed to write {}: {error}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_corpus_json_bytes() -> Vec<u8> {
        serde_json::to_vec_pretty(&serde_json::json!({
            "corpus": {
                "corpus_version": "compat-corpus-v2-test",
                "generated_at_utc": "2026-11-18T17:10:22.324477969+00:00",
                "result_digest": "sha256:test-result-digest"
            },
            "run_provenance": {
                "franken_node_build_git_sha": "7d507dbeb71e",
                "binary_sha256": "sha256:test-binary"
            },
            "totals": {
                "total_test_cases": 10,
                "passed_test_cases": 7,
                "failed_test_cases": 3,
                "errored_test_cases": 0
            },
            "bands": [
                { "band": "core", "total": 6, "passed": 4 },
                { "band": "edge", "total": 2, "passed": 2 },
                { "band": "high-value", "total": 2, "passed": 1 }
            ],
            "per_test_results": [
                { "test_id": "tc::crypto::0022", "api_family": "crypto", "band": "core", "risk_band": "critical", "status": "fail" },
                { "test_id": "tc::cluster::0012", "api_family": "cluster", "band": "core", "risk_band": "medium", "status": "fail" },
                { "test_id": "tc::stream::0023", "api_family": "stream", "band": "high-value", "risk_band": "high", "status": "fail" }
            ],
            "failing_tests_tracking": [
                {
                    "test_id": "tc::crypto::0022",
                    "api_family": "crypto",
                    "failure_class": "engine_crash",
                    "reason": "Native execution failed: interpreter: capability denied: console:log:confidentiality",
                    "investigation_bead_id": "bd-y4t2i",
                    "investigation_status": "open"
                },
                {
                    "test_id": "tc::cluster::0012",
                    "api_family": "cluster",
                    "failure_class": "engine_crash",
                    "reason": "lowering: ambient authority violation: access to 'cluster instanceof unauthenticated constructor'",
                    "investigation_bead_id": "bd-zyp0c",
                    "investigation_status": "open"
                },
                {
                    "test_id": "tc::stream::0023",
                    "api_family": "stream",
                    "failure_class": "output_mismatch",
                    "reason": "output mismatch vs bun reference (r1,r2 vs r1r2)",
                    "investigation_bead_id": "bd-m8vaa.1",
                    "investigation_status": "open"
                }
            ]
        }))
        .expect("sample corpus JSON must serialize")
    }

    fn test_emit_config() -> EmitConfig {
        EmitConfig {
            artifact_dir: PathBuf::from("/tmp/rgc_engine_product_blocker_ledger_tests"),
            beads_json: PathBuf::from("/tmp/unused_beads.json"),
            support_contract_json: PathBuf::from("/tmp/unused_support_surface_contract.json"),
            corpus_results_json: PathBuf::from("/tmp/unused_corpus_results.json"),
            engine_commit_timestamp_utc: Some("2026-11-18T12:00:00Z".to_string()),
            trace_id: "trace-test".to_string(),
            decision_id: "decision-test".to_string(),
            policy_id: "policy-test".to_string(),
            generated_at_utc: "2026-11-18T18:00:00Z".to_string(),
        }
    }

    fn test_support_contract() -> SupportSurfaceContract {
        SupportSurfaceContract {
            allowed_support_statuses: vec![
                "shipped".to_string(),
                "candidate".to_string(),
                "deferred".to_string(),
                "unsupported".to_string(),
            ],
            readiness_answer_contract: ReadinessAnswerContract {
                engine_ready_when_support_status_in: vec!["shipped".to_string()],
                engine_blocked_when_support_status_in: vec![
                    "candidate".to_string(),
                    "deferred".to_string(),
                    "unsupported".to_string(),
                ],
                product_ready_state: "delegated_to_franken_node_handoff".to_string(),
                product_ready_owner_repo: "franken_node".to_string(),
                product_ready_handoff_bead_id: "bd-1lsy.5.10.3".to_string(),
                operator_rule_summary: "engine-ready rows are shipped".to_string(),
            },
            surface_rows: Vec::new(),
        }
    }

    #[test]
    fn cohort_rollup_artifact_sorts_rows_and_blocker_ids() {
        let mut ledger = derive_ledger_from_compat_corpus_bytes(
            &sample_corpus_json_bytes(),
            Some("2026-11-18T12:00:00Z"),
        )
        .expect("corpus derivation should succeed");
        ledger.cohort_rollups.reverse();
        let core_band = ledger
            .cohort_rollups
            .iter_mut()
            .find(|rollup| rollup.cohort_name == "band:core")
            .expect("band:core rollup must exist");
        core_band.blocker_ids.reverse();

        let artifact = build_cohort_rollup_artifact(&ledger, &test_emit_config());
        let cohort_names = artifact
            .cohort_rollups
            .iter()
            .map(|rollup| rollup.cohort_name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            cohort_names,
            vec![
                "band:core",
                "band:edge",
                "band:high-value",
                "cluster:ambient_authority_lowering",
                "cluster:ifc_refusal",
                "cluster:output_mismatch",
            ]
        );

        let core_band = artifact
            .cohort_rollups
            .iter()
            .find(|rollup| rollup.cohort_name == "band:core")
            .expect("band:core rollup must exist");
        assert_eq!(
            core_band.blocker_ids,
            vec!["tc::cluster::0012", "tc::crypto::0022"]
        );
    }

    #[test]
    fn owner_routing_report_sorts_routes_by_blocker_id() {
        let mut ledger = derive_ledger_from_compat_corpus_bytes(
            &sample_corpus_json_bytes(),
            Some("2026-11-18T12:00:00Z"),
        )
        .expect("corpus derivation should succeed");
        ledger.blockers.reverse();

        let report = build_owner_routing_report(
            &ledger,
            &BTreeMap::new(),
            &test_support_contract(),
            &test_emit_config(),
        );
        let route_ids = report
            .routes
            .iter()
            .map(|route| route.blocker_id.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            route_ids,
            vec!["tc::cluster::0012", "tc::crypto::0022", "tc::stream::0023"]
        );
    }

    #[test]
    fn parse_args_requires_corpus_results_json() {
        let err = parse_args(vec![
            "--artifact-dir".to_string(),
            "/tmp/out".to_string(),
            "--beads-json".to_string(),
            "/tmp/beads.json".to_string(),
            "--support-contract-json".to_string(),
            "/tmp/support.json".to_string(),
        ])
        .expect_err("missing --corpus-results-json must fail closed");
        assert!(err.contains("--corpus-results-json"));
    }

    #[test]
    fn validate_downstream_handoff_bead_missing_bead_fails() {
        let support_contract = test_support_contract();
        let bead_index = BTreeMap::new(); // Empty index - handoff bead missing

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_err());
        let error_msg = result.unwrap_err();
        assert!(error_msg.contains("bd-1lsy.5.10.3"));
        assert!(error_msg.contains("not found in bead snapshot"));
        assert!(error_msg.contains("cannot validate owner routing delegation"));
    }

    #[test]
    fn validate_downstream_handoff_bead_open_bead_fails() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add handoff bead with "open" status
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "open".to_string(),
                assignee: Some("TestAgent".to_string()),
                title: Some("Handoff task for product ready".to_string()),
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_err());
        let error_msg = result.unwrap_err();
        assert!(error_msg.contains("bd-1lsy.5.10.3"));
        assert!(error_msg.contains("has status 'open'"));
        assert!(error_msg.contains("must be 'closed'"));
        assert!(error_msg.contains("not actionable"));
    }

    #[test]
    fn validate_downstream_handoff_bead_in_progress_bead_fails() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add handoff bead with "in_progress" status
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "in_progress".to_string(),
                assignee: Some("TestAgent".to_string()),
                title: Some("Handoff task for product ready".to_string()),
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_err());
        let error_msg = result.unwrap_err();
        assert!(error_msg.contains("bd-1lsy.5.10.3"));
        assert!(error_msg.contains("has status 'in_progress'"));
        assert!(error_msg.contains("must be 'closed'"));
    }

    #[test]
    fn validate_downstream_handoff_bead_empty_title_fails() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add handoff bead with "closed" status but empty title
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "closed".to_string(),
                assignee: Some("TestAgent".to_string()),
                title: Some("".to_string()), // Empty title
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_err());
        let error_msg = result.unwrap_err();
        assert!(error_msg.contains("bd-1lsy.5.10.3"));
        assert!(error_msg.contains("empty or missing title"));
        assert!(error_msg.contains("invalid bead state"));
    }

    #[test]
    fn validate_downstream_handoff_bead_missing_title_fails() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add handoff bead with "closed" status but no title
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "closed".to_string(),
                assignee: Some("TestAgent".to_string()),
                title: None, // Missing title
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_err());
        let error_msg = result.unwrap_err();
        assert!(error_msg.contains("empty or missing title"));
    }

    #[test]
    fn validate_downstream_handoff_bead_closed_with_title_succeeds() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add properly completed handoff bead
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "closed".to_string(),
                assignee: Some("TestAgent".to_string()),
                title: Some("Handoff task for product ready - completed".to_string()),
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_ok());
    }

    #[test]
    fn validate_downstream_handoff_bead_closed_no_assignee_succeeds() {
        let support_contract = test_support_contract();
        let mut bead_index = BTreeMap::new();

        // Add completed handoff bead without assignee (assignee optional for closed beads)
        bead_index.insert(
            "bd-1lsy.5.10.3".to_string(),
            BeadSnapshotEntry {
                id: "bd-1lsy.5.10.3".to_string(),
                status: "closed".to_string(),
                assignee: None,
                title: Some("Handoff task for product ready - completed".to_string()),
            },
        );

        let result = validate_downstream_handoff_bead(&support_contract, &bead_index);

        assert!(result.is_ok());
    }
}
