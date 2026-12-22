#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::evidence_ledger::LabEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineOutput, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParseEventIr, ParserOptions};
use frankenengine_engine::rgc_test_harness::{
    DeterministicTestContext, EventInput, HarnessLane, HarnessRunManifest, write_artifact_triad,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::shipped_path_matrix::{
    ArtifactKind, CapturedArtifact, ClassifiedMismatch, MatrixCell, MatrixConfig, MatrixReport,
    MismatchClass, MismatchSeverity, Surface, WorkloadClass, compare_artifacts,
    compute_cell_verdict, evaluate_matrix,
};
use frankenengine_engine::ts_normalization::{
    SourceIngestionSummary, SourceLanguage, prepare_source_entry_for_public_entrypoints,
};
use serde::{Deserialize, Serialize};

const PARITY_SCHEMA_VERSION: &str = "franken-engine.shipped-path-parity.v1";
const PARITY_TRACE_IDS_SCHEMA_VERSION: &str = "franken-engine.shipped-path-parity.trace-ids.v1";
const PARITY_MISMATCH_CATALOG_SCHEMA_VERSION: &str =
    "franken-engine.shipped-path-parity.mismatch-catalog.v1";
const PARITY_OPERATOR_SUMMARY_SCHEMA_VERSION: &str =
    "franken-engine.shipped-path-parity.operator-summary.v1";
const PARITY_COMPONENT: &str = "shipped_path_parity";
const PARITY_SCENARIO_ID: &str = "rgc-204c-shipped-path-parity";
const PARITY_FIXTURE_ID: &str = "js-ts-library-frankenctl";
const DEFAULT_OUTPUT_ROOT: &str = "artifacts/franken_shipped_path_parity";
const DEFAULT_SEED: u64 = 204_053;
const MISMATCH_ERROR_CODE: &str = "FE-RGC-204C-PARITY-0001";

#[derive(Debug)]
struct CliArgs {
    frankenctl_bin: PathBuf,
    out_dir: PathBuf,
    fail_on_mismatch: bool,
    seed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParityCommandFamily {
    Compile,
    Run,
    VerifyCompileArtifact,
}

impl ParityCommandFamily {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Compile => "compile",
            Self::Run => "run",
            Self::VerifyCompileArtifact => "verify_compile_artifact",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ExpectedOutcome {
    Success,
    Failure,
}

impl ExpectedOutcome {
    const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ParityVerdict {
    Match,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MismatchKind {
    UnexpectedOutcome,
    ExitCode,
    FailureClass,
    ErrorDetail,
    ParseGoal,
    SourceIngestion,
    Hashes,
    LoweringCounts,
    ExecutionValue,
    Lane,
    ContainmentAction,
    VerificationPassed,
    VerificationErrors,
    ArtifactMissing,
}

impl MismatchKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::UnexpectedOutcome => "unexpected_outcome",
            Self::ExitCode => "exit_code",
            Self::FailureClass => "failure_class",
            Self::ErrorDetail => "error_detail",
            Self::ParseGoal => "parse_goal",
            Self::SourceIngestion => "source_ingestion",
            Self::Hashes => "hashes",
            Self::LoweringCounts => "lowering_counts",
            Self::ExecutionValue => "execution_value",
            Self::Lane => "lane",
            Self::ContainmentAction => "containment_action",
            Self::VerificationPassed => "verification_passed",
            Self::VerificationErrors => "verification_errors",
            Self::ArtifactMissing => "artifact_missing",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum FailureClass {
    SourceIngestion,
    Parse,
    Lowering,
    Runtime,
    Io,
    Infrastructure,
    Unknown,
}

#[derive(Debug, Clone)]
struct ParitySpecimen {
    specimen_id: &'static str,
    description: &'static str,
    command_family: ParityCommandFamily,
    source_file_name: &'static str,
    source: &'static str,
    parse_goal: ParseGoal,
    expected_outcome: ExpectedOutcome,
    artifact_mutation: Option<ArtifactMutation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactMutation {
    Ir3HashMismatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ComparableCompileHashes {
    parse_event_ir: String,
    ir0: String,
    ir1: String,
    ir2: String,
    ir3: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CompileComparable {
    parse_goal: String,
    source_ingestion: SourceIngestionSummary,
    hashes: ComparableCompileHashes,
    lowering_event_count: u64,
    lowering_witness_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RunComparable {
    source_ingestion: SourceIngestionSummary,
    lane: String,
    lane_reason: String,
    containment_action: String,
    execution_value: String,
    expected_loss_millionths: i64,
    instructions_executed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct VerifyCompileArtifactComparable {
    passed: bool,
    errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct InvocationRecord {
    entrypoint: String,
    success: bool,
    exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_class: Option<FailureClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    compile: Option<CompileComparable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run: Option<RunComparable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_compile_artifact: Option<VerifyCompileArtifactComparable>,
    #[serde(skip_serializing_if = "Option::is_none")]
    artifact_path: Option<String>,
}

impl InvocationRecord {
    fn success_compile(
        entrypoint: &str,
        compile: CompileComparable,
        artifact_path: Option<&Path>,
    ) -> Self {
        Self {
            entrypoint: entrypoint.to_string(),
            success: true,
            exit_code: 0,
            failure_class: None,
            error_detail: None,
            compile: Some(compile),
            run: None,
            verify_compile_artifact: None,
            artifact_path: artifact_path.map(|path| path.display().to_string()),
        }
    }

    fn success_run(entrypoint: &str, run: RunComparable, artifact_path: Option<&Path>) -> Self {
        Self {
            entrypoint: entrypoint.to_string(),
            success: true,
            exit_code: 0,
            failure_class: None,
            error_detail: None,
            compile: None,
            run: Some(run),
            verify_compile_artifact: None,
            artifact_path: artifact_path.map(|path| path.display().to_string()),
        }
    }

    fn success_verify_compile_artifact(
        entrypoint: &str,
        verify_compile_artifact: VerifyCompileArtifactComparable,
        exit_code: i32,
        artifact_path: Option<&Path>,
    ) -> Self {
        Self {
            entrypoint: entrypoint.to_string(),
            success: true,
            exit_code,
            failure_class: None,
            error_detail: None,
            compile: None,
            run: None,
            verify_compile_artifact: Some(verify_compile_artifact),
            artifact_path: artifact_path.map(|path| path.display().to_string()),
        }
    }

    fn failure(
        entrypoint: &str,
        exit_code: i32,
        failure_class: FailureClass,
        error_detail: impl Into<String>,
        artifact_path: Option<&Path>,
    ) -> Self {
        Self {
            entrypoint: entrypoint.to_string(),
            success: false,
            exit_code,
            failure_class: Some(failure_class),
            error_detail: Some(error_detail.into()),
            compile: None,
            run: None,
            verify_compile_artifact: None,
            artifact_path: artifact_path.map(|path| path.display().to_string()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SpecimenParityRecord {
    specimen_id: String,
    description: String,
    command_family: String,
    source_language: SourceLanguage,
    expected_outcome: ExpectedOutcome,
    verdict: ParityVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    mismatch_kind: Option<MismatchKind>,
    library: InvocationRecord,
    cli: InvocationRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ParityReport {
    schema_version: String,
    component: String,
    scenario_id: String,
    fixture_id: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    specimen_count: u64,
    match_count: u64,
    mismatch_count: u64,
    js_specimen_count: u64,
    ts_specimen_count: u64,
    contract_satisfied: bool,
    specimens: Vec<SpecimenParityRecord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TraceIds {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MismatchCatalogEntry {
    specimen_id: String,
    description: String,
    command_family: String,
    source_language: SourceLanguage,
    mismatch_kind: String,
    triage_category: String,
    owner_route: String,
    expected_outcome: ExpectedOutcome,
    library_entrypoint: String,
    cli_entrypoint: String,
    library_exit_code: i32,
    cli_exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    library_failure_class: Option<FailureClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_failure_class: Option<FailureClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    library_error_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_error_detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    library_artifact_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_artifact_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct MismatchCatalog {
    schema_version: String,
    component: String,
    scenario_id: String,
    fixture_id: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    mismatch_count: u64,
    mismatches: Vec<MismatchCatalogEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct OperatorSummary {
    schema_version: String,
    component: String,
    scenario_id: String,
    fixture_id: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    contract_satisfied: bool,
    specimen_count: u64,
    match_count: u64,
    mismatch_count: u64,
    mismatch_kind_counts: BTreeMap<String, u64>,
    triage_category_counts: BTreeMap<String, u64>,
    owner_route_counts: BTreeMap<String, u64>,
    mismatched_command_families: BTreeMap<String, u64>,
    mismatched_source_languages: BTreeMap<String, u64>,
    blocking_specimens: Vec<String>,
    summary_lines: Vec<String>,
    recommended_action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CliOutputSummary {
    schema_version: String,
    run_dir: String,
    parity_report_path: String,
    trace_ids_path: String,
    mismatch_catalog_path: String,
    operator_summary_path: String,
    matrix_report_path: String,
    specimen_count: u64,
    match_count: u64,
    mismatch_count: u64,
    contract_satisfied: bool,
}

#[derive(Debug, Deserialize)]
struct CliCompileStdout {
    lowering_event_count: u64,
    lowering_witness_count: u64,
}

#[derive(Debug, Deserialize)]
struct CliCompileArtifact {
    parse_goal: String,
    source_ingestion: SourceIngestionSummary,
    hashes: ComparableCompileHashes,
}

#[derive(Debug, Deserialize)]
struct CliRunOutput {
    source_ingestion: SourceIngestionSummary,
    lane: String,
    lane_reason: String,
    containment_action: String,
    execution_value: String,
    expected_loss_millionths: i64,
    instructions_executed: u64,
}

#[derive(Debug, Deserialize)]
struct CliCompileArtifactVerificationOutput {
    passed: bool,
    errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifiableCompileArtifact {
    schema_version: String,
    generated_unix_ns: u64,
    source_path: String,
    parse_goal: String,
    #[serde(default)]
    source_ingestion: SourceIngestionSummary,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    hashes: ComparableCompileHashes,
    parse_event_ir: ParseEventIr,
    ir0: Ir0Module,
    lowering: LoweringPipelineOutput,
}

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32, String> {
    let args = parse_args(std::env::args().skip(1))?;
    let summary = execute_parity(&args)?;
    print_json(&summary)?;
    if args.fail_on_mismatch && !summary.contract_satisfied {
        Ok(2)
    } else {
        Ok(0)
    }
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<CliArgs, String> {
    let mut frankenctl_bin = default_frankenctl_bin()?;
    let mut out_dir = PathBuf::from(DEFAULT_OUTPUT_ROOT);
    let mut fail_on_mismatch = false;
    let mut seed = DEFAULT_SEED;

    let collected: Vec<String> = args.collect();
    let mut index = 0usize;
    while index < collected.len() {
        match collected[index].as_str() {
            "--frankenctl-bin" => {
                index += 1;
                let value = collected
                    .get(index)
                    .ok_or_else(|| "--frankenctl-bin requires a value".to_string())?;
                frankenctl_bin = PathBuf::from(value);
            }
            "--out-dir" => {
                index += 1;
                let value = collected
                    .get(index)
                    .ok_or_else(|| "--out-dir requires a value".to_string())?;
                out_dir = PathBuf::from(value);
            }
            "--seed" => {
                index += 1;
                let value = collected
                    .get(index)
                    .ok_or_else(|| "--seed requires a value".to_string())?;
                seed = value
                    .parse::<u64>()
                    .map_err(|error| format!("invalid --seed value `{value}`: {error}"))?;
            }
            "--fail-on-mismatch" => fail_on_mismatch = true,
            "--help" | "-h" => {
                return Err(
                    "usage: franken_shipped_path_parity [--frankenctl-bin <path>] [--out-dir <path>] [--seed <u64>] [--fail-on-mismatch]"
                        .to_string(),
                );
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        index += 1;
    }

    Ok(CliArgs {
        frankenctl_bin,
        out_dir,
        fail_on_mismatch,
        seed,
    })
}

fn default_frankenctl_bin() -> Result<PathBuf, String> {
    let current_exe = std::env::current_exe()
        .map_err(|error| format!("failed to resolve current executable: {error}"))?;
    let bin_dir = current_exe
        .parent()
        .ok_or_else(|| "current executable has no parent directory".to_string())?;
    let frankenctl_name = format!("frankenctl{}", std::env::consts::EXE_SUFFIX);
    Ok(bin_dir.join(frankenctl_name))
}

fn replay_run_dir_command(run_dir: &Path) -> String {
    format!(
        "FRANKEN_SHIPPED_PATH_PARITY_REPLAY_RUN_DIR={} ./scripts/e2e/franken_shipped_path_parity_replay.sh",
        run_dir.display()
    )
}

fn execute_parity(args: &CliArgs) -> Result<CliOutputSummary, String> {
    let context = DeterministicTestContext::new(
        PARITY_SCENARIO_ID,
        PARITY_FIXTURE_ID,
        HarnessLane::E2e,
        args.seed,
    );
    let run_id = context.default_run_id();
    let run_dir = args.out_dir.join(&run_id);
    let specimen_root = run_dir.join("specimens");
    fs::create_dir_all(&specimen_root).map_err(|error| {
        format!(
            "failed to create specimen directory `{}`: {error}",
            specimen_root.display()
        )
    })?;

    let mut events = vec![context.event(EventInput {
        sequence: 1,
        component: PARITY_COMPONENT,
        event: "shipped_path_parity_started",
        outcome: "started",
        error_code: None,
        timing_us: 0,
        timestamp_unix_ms: current_unix_ms(),
    })];
    let mut commands = Vec::new();
    let mut specimens = Vec::new();

    for (index, specimen) in specimen_corpus().iter().enumerate() {
        let record = run_specimen(
            args,
            &context,
            &run_dir,
            &specimen_root,
            specimen,
            &mut commands,
        )?;
        let verdict_label = match record.verdict {
            ParityVerdict::Match => "match",
            ParityVerdict::Mismatch => "mismatch",
        };
        events.push(context.event(EventInput {
            sequence: (index as u64) + 2,
            component: PARITY_COMPONENT,
            event: "shipped_path_specimen_evaluated",
            outcome: verdict_label,
            error_code: if record.verdict == ParityVerdict::Mismatch {
                Some(MISMATCH_ERROR_CODE)
            } else {
                None
            },
            timing_us: 0,
            timestamp_unix_ms: current_unix_ms(),
        }));
        specimens.push(record);
    }

    let match_count = specimens
        .iter()
        .filter(|record| record.verdict == ParityVerdict::Match)
        .count() as u64;
    let mismatch_count = specimens.len() as u64 - match_count;
    let js_specimen_count = specimens
        .iter()
        .filter(|record| record.source_language == SourceLanguage::JavaScript)
        .count() as u64;
    let ts_specimen_count = specimens
        .iter()
        .filter(|record| record.source_language == SourceLanguage::TypeScript)
        .count() as u64;
    let contract_satisfied = mismatch_count == 0;

    // Generate matrix report using matrix infrastructure
    let matrix_report = create_parity_matrix_report(&specimens)?;
    let matrix_report_path = run_dir.join("parity_matrix_report.json");
    write_json_file(&matrix_report_path, &matrix_report)?;

    events.push(context.event(EventInput {
        sequence: (specimens.len() as u64) + 2,
        component: PARITY_COMPONENT,
        event: "shipped_path_parity_completed",
        outcome: if contract_satisfied { "pass" } else { "fail" },
        error_code: if contract_satisfied {
            None
        } else {
            Some(MISMATCH_ERROR_CODE)
        },
        timing_us: 0,
        timestamp_unix_ms: current_unix_ms(),
    }));

    let report = ParityReport {
        schema_version: PARITY_SCHEMA_VERSION.to_string(),
        component: PARITY_COMPONENT.to_string(),
        scenario_id: context.scenario_id.clone(),
        fixture_id: context.fixture_id.clone(),
        trace_id: context.trace_id.clone(),
        decision_id: context.decision_id.clone(),
        policy_id: context.policy_id.clone(),
        specimen_count: specimens.len() as u64,
        match_count,
        mismatch_count,
        js_specimen_count,
        ts_specimen_count,
        contract_satisfied,
        specimens,
    };

    let parity_report_path = run_dir.join("parity_report.json");
    write_json_file(&parity_report_path, &report)?;
    let mismatch_catalog = build_mismatch_catalog(&report);
    let mismatch_catalog_path = run_dir.join("shipped_path_mismatch_catalog.json");
    write_json_file(&mismatch_catalog_path, &mismatch_catalog)?;
    let operator_summary = build_operator_summary(&report, &mismatch_catalog);
    let operator_summary_path = run_dir.join("shipped_path_operator_summary.json");
    write_json_file(&operator_summary_path, &operator_summary)?;
    let trace_ids_path = run_dir.join("trace_ids.json");
    write_json_file(
        &trace_ids_path,
        &TraceIds {
            schema_version: PARITY_TRACE_IDS_SCHEMA_VERSION.to_string(),
            trace_id: context.trace_id.clone(),
            decision_id: context.decision_id.clone(),
            policy_id: context.policy_id.clone(),
        },
    )?;

    let replay_command = replay_run_dir_command(&run_dir);
    commands.push(replay_command.clone());
    let manifest = HarnessRunManifest::from_context(
        &context,
        run_id.clone(),
        events.len(),
        commands.len(),
        replay_command,
        current_unix_ms(),
    );
    write_artifact_triad(&args.out_dir, &manifest, &events, &commands)
        .map_err(|error| format!("failed to write artifact triad: {error}"))?;

    Ok(CliOutputSummary {
        schema_version: PARITY_SCHEMA_VERSION.to_string(),
        run_dir: run_dir.display().to_string(),
        parity_report_path: parity_report_path.display().to_string(),
        trace_ids_path: trace_ids_path.display().to_string(),
        mismatch_catalog_path: mismatch_catalog_path.display().to_string(),
        operator_summary_path: operator_summary_path.display().to_string(),
        matrix_report_path: matrix_report_path.display().to_string(),
        specimen_count: report.specimen_count,
        match_count: report.match_count,
        mismatch_count: report.mismatch_count,
        contract_satisfied: report.contract_satisfied,
    })
}

fn build_mismatch_catalog(report: &ParityReport) -> MismatchCatalog {
    let mismatches = report
        .specimens
        .iter()
        .filter(|specimen| specimen.verdict == ParityVerdict::Mismatch)
        .map(|specimen| {
            let route = classify_mismatch_route(specimen);
            MismatchCatalogEntry {
                specimen_id: specimen.specimen_id.clone(),
                description: specimen.description.clone(),
                command_family: specimen.command_family.clone(),
                source_language: specimen.source_language,
                mismatch_kind: specimen
                    .mismatch_kind
                    .map(MismatchKind::as_str)
                    .unwrap_or("unclassified")
                    .to_string(),
                triage_category: route.triage_category.to_string(),
                owner_route: route.owner_route.to_string(),
                expected_outcome: specimen.expected_outcome,
                library_entrypoint: specimen.library.entrypoint.clone(),
                cli_entrypoint: specimen.cli.entrypoint.clone(),
                library_exit_code: specimen.library.exit_code,
                cli_exit_code: specimen.cli.exit_code,
                library_failure_class: specimen.library.failure_class,
                cli_failure_class: specimen.cli.failure_class,
                library_error_detail: specimen.library.error_detail.clone(),
                cli_error_detail: specimen.cli.error_detail.clone(),
                library_artifact_path: specimen.library.artifact_path.clone(),
                cli_artifact_path: specimen.cli.artifact_path.clone(),
            }
        })
        .collect::<Vec<_>>();

    MismatchCatalog {
        schema_version: PARITY_MISMATCH_CATALOG_SCHEMA_VERSION.to_string(),
        component: report.component.clone(),
        scenario_id: report.scenario_id.clone(),
        fixture_id: report.fixture_id.clone(),
        trace_id: report.trace_id.clone(),
        decision_id: report.decision_id.clone(),
        policy_id: report.policy_id.clone(),
        mismatch_count: mismatches.len() as u64,
        mismatches,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MismatchRoute {
    triage_category: &'static str,
    owner_route: &'static str,
}

fn classify_mismatch_route(specimen: &SpecimenParityRecord) -> MismatchRoute {
    let failure_classes = [specimen.library.failure_class, specimen.cli.failure_class];
    let has_failure_class = |target: FailureClass| {
        failure_classes
            .iter()
            .flatten()
            .any(|failure_class| *failure_class == target)
    };

    if specimen.mismatch_kind == Some(MismatchKind::ArtifactMissing)
        || has_failure_class(FailureClass::Infrastructure)
        || has_failure_class(FailureClass::Io)
    {
        return route_for_category("infrastructure");
    }

    if specimen.mismatch_kind == Some(MismatchKind::VerificationPassed)
        || specimen.mismatch_kind == Some(MismatchKind::VerificationErrors)
        || specimen.command_family == ParityCommandFamily::VerifyCompileArtifact.as_str()
    {
        return route_for_category("docs_ux");
    }

    if specimen.mismatch_kind == Some(MismatchKind::SourceIngestion)
        || has_failure_class(FailureClass::SourceIngestion)
        || (specimen.source_language == SourceLanguage::TypeScript
            && specimen.command_family == ParityCommandFamily::Compile.as_str())
    {
        return route_for_category("ts_lane");
    }

    if specimen.command_family == ParityCommandFamily::Run.as_str()
        || specimen.mismatch_kind == Some(MismatchKind::ExecutionValue)
        || specimen.mismatch_kind == Some(MismatchKind::Lane)
        || specimen.mismatch_kind == Some(MismatchKind::ContainmentAction)
        || has_failure_class(FailureClass::Runtime)
    {
        return route_for_category("runtime");
    }

    if specimen.command_family == ParityCommandFamily::Compile.as_str()
        || specimen.mismatch_kind == Some(MismatchKind::ParseGoal)
        || specimen.mismatch_kind == Some(MismatchKind::Hashes)
        || specimen.mismatch_kind == Some(MismatchKind::LoweringCounts)
        || has_failure_class(FailureClass::Parse)
        || has_failure_class(FailureClass::Lowering)
    {
        return route_for_category("module");
    }

    route_for_category("infrastructure")
}

fn route_for_category(triage_category: &'static str) -> MismatchRoute {
    let owner_route = match triage_category {
        "ts_lane" => "typescript_normalization_owner",
        "module" => "module_semantics_owner",
        "runtime" => "runtime_execution_owner",
        "docs_ux" => "operator_docs_ux_owner",
        "infrastructure" => "parity_infrastructure_owner",
        _ => "parity_infrastructure_owner",
    };
    MismatchRoute {
        triage_category,
        owner_route,
    }
}

fn increment_count(counts: &mut BTreeMap<String, u64>, key: impl Into<String>) {
    *counts.entry(key.into()).or_insert(0) += 1;
}

fn render_count_map(counts: &BTreeMap<String, u64>) -> String {
    counts
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn build_operator_summary(
    report: &ParityReport,
    mismatch_catalog: &MismatchCatalog,
) -> OperatorSummary {
    let mut mismatch_kind_counts = BTreeMap::new();
    let mut triage_category_counts = BTreeMap::new();
    let mut owner_route_counts = BTreeMap::new();
    let mut mismatched_command_families = BTreeMap::new();
    let mut mismatched_source_languages = BTreeMap::new();
    let mut blocking_specimens = Vec::new();

    for mismatch in &mismatch_catalog.mismatches {
        increment_count(&mut mismatch_kind_counts, mismatch.mismatch_kind.clone());
        increment_count(
            &mut triage_category_counts,
            mismatch.triage_category.clone(),
        );
        increment_count(&mut owner_route_counts, mismatch.owner_route.clone());
        increment_count(
            &mut mismatched_command_families,
            mismatch.command_family.clone(),
        );
        increment_count(
            &mut mismatched_source_languages,
            mismatch.source_language.as_str().to_string(),
        );
        blocking_specimens.push(mismatch.specimen_id.clone());
    }

    let status = if report.contract_satisfied {
        "pass"
    } else {
        "fail_closed"
    };

    let mut summary_lines = vec![
        format!(
            "specimens evaluated: {} (javascript={}, typescript={})",
            report.specimen_count, report.js_specimen_count, report.ts_specimen_count
        ),
        format!(
            "parity verdict: {status} (matches={}, mismatches={})",
            report.match_count, report.mismatch_count
        ),
    ];

    if report.contract_satisfied {
        summary_lines.push(
            "no shipped-path mismatches detected across library and frankenctl entrypoints"
                .to_string(),
        );
    } else {
        summary_lines.push(format!(
            "mismatch kinds: {}",
            render_count_map(&mismatch_kind_counts)
        ));
        summary_lines.push(format!(
            "triage categories: {}",
            render_count_map(&triage_category_counts)
        ));
        summary_lines.push(format!(
            "owner routes: {}",
            render_count_map(&owner_route_counts)
        ));
        summary_lines.push(format!(
            "mismatched command families: {}",
            render_count_map(&mismatched_command_families)
        ));
        summary_lines.push(format!(
            "blocking specimens: {}",
            blocking_specimens.join(", ")
        ));
    }

    let recommended_action = if report.contract_satisfied {
        "No shipped-path mismatches detected; downstream docs, support-surface, and GA consumers can rely on this parity bundle.".to_string()
    } else {
        "Treat shipped-path parity as fail-closed; replay the emitted bundle and triage the blocking specimens before promoting downstream consumers.".to_string()
    };

    OperatorSummary {
        schema_version: PARITY_OPERATOR_SUMMARY_SCHEMA_VERSION.to_string(),
        component: report.component.clone(),
        scenario_id: report.scenario_id.clone(),
        fixture_id: report.fixture_id.clone(),
        trace_id: report.trace_id.clone(),
        decision_id: report.decision_id.clone(),
        policy_id: report.policy_id.clone(),
        status: status.to_string(),
        error_code: if report.contract_satisfied {
            None
        } else {
            Some(MISMATCH_ERROR_CODE.to_string())
        },
        contract_satisfied: report.contract_satisfied,
        specimen_count: report.specimen_count,
        match_count: report.match_count,
        mismatch_count: report.mismatch_count,
        mismatch_kind_counts,
        triage_category_counts,
        owner_route_counts,
        mismatched_command_families,
        mismatched_source_languages,
        blocking_specimens,
        summary_lines,
        recommended_action,
    }
}

fn run_specimen(
    args: &CliArgs,
    context: &DeterministicTestContext,
    run_dir: &Path,
    specimen_root: &Path,
    specimen: &ParitySpecimen,
    commands: &mut Vec<String>,
) -> Result<SpecimenParityRecord, String> {
    let source_path = specimen_root.join(specimen.source_file_name);
    fs::write(&source_path, specimen.source).map_err(|error| {
        format!(
            "failed to write specimen source `{}`: {error}",
            source_path.display()
        )
    })?;

    let source_language = infer_source_language(specimen.source_file_name);
    let (library, cli) = match specimen.command_family {
        ParityCommandFamily::Compile => {
            let artifact_path =
                run_dir.join(format!("{}-compile-artifact.json", specimen.specimen_id));
            (
                run_library_compile(specimen, context),
                run_cli_compile(args, specimen, &source_path, &artifact_path, commands)?,
            )
        }
        ParityCommandFamily::Run => {
            let report_path = run_dir.join(format!("{}-run-report.json", specimen.specimen_id));
            (
                run_library_run(specimen, &source_path),
                run_cli_run(args, specimen, &source_path, &report_path, commands)?,
            )
        }
        ParityCommandFamily::VerifyCompileArtifact => {
            let artifact_path =
                run_dir.join(format!("{}-verify-artifact.json", specimen.specimen_id));
            prepare_verify_compile_artifact_input(
                args,
                specimen,
                &source_path,
                &artifact_path,
                commands,
            )?;
            (
                run_library_verify_compile_artifact(&artifact_path),
                run_cli_verify_compile_artifact(args, &artifact_path, commands)?,
            )
        }
    };

    let (verdict, mismatch_kind) = compare_records(
        specimen.command_family,
        specimen.expected_outcome,
        &library,
        &cli,
    );
    Ok(SpecimenParityRecord {
        specimen_id: specimen.specimen_id.to_string(),
        description: specimen.description.to_string(),
        command_family: specimen.command_family.as_str().to_string(),
        source_language,
        expected_outcome: specimen.expected_outcome,
        verdict,
        mismatch_kind,
        library,
        cli,
    })
}

fn run_library_compile(
    specimen: &ParitySpecimen,
    context: &DeterministicTestContext,
) -> InvocationRecord {
    let prepared = match prepare_source_entry_for_public_entrypoints(
        specimen.source,
        specimen.source_file_name,
        context.trace_id.as_str(),
        context.decision_id.as_str(),
        context.policy_id.as_str(),
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return InvocationRecord::failure(
                "library_compile",
                1,
                FailureClass::SourceIngestion,
                error.to_string(),
                None,
            );
        }
    };

    let parser = CanonicalEs2020Parser;
    let (parse_result, parse_event_ir) = parser.parse_with_event_ir(
        prepared.prepared_source.as_str(),
        specimen.parse_goal,
        &ParserOptions::default(),
    );
    let syntax_tree = match parse_result {
        Ok(tree) => tree,
        Err(error) => {
            return InvocationRecord::failure(
                "library_compile",
                1,
                FailureClass::Parse,
                error.to_string(),
                None,
            );
        }
    };

    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        specimen.source_file_name,
        &prepared.prepared_source,
    );
    let lowering = match lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new(
            context.trace_id.clone(),
            context.decision_id.clone(),
            context.policy_id.clone(),
        ),
    ) {
        Ok(lowering) => lowering,
        Err(error) => {
            return InvocationRecord::failure(
                "library_compile",
                1,
                FailureClass::Lowering,
                error.to_string(),
                None,
            );
        }
    };

    InvocationRecord::success_compile(
        "library_compile",
        CompileComparable {
            parse_goal: specimen.parse_goal.as_str().to_string(),
            source_ingestion: prepared.source_ingestion,
            hashes: ComparableCompileHashes {
                parse_event_ir: parse_event_ir.canonical_hash(),
                ir0: ir0.content_hash().to_string(),
                ir1: lowering.ir1.content_hash().to_string(),
                ir2: lowering.ir2.content_hash().to_string(),
                ir3: lowering.ir3.content_hash().to_string(),
            },
            lowering_event_count: lowering.events.len() as u64,
            lowering_witness_count: lowering.witnesses.len() as u64,
        },
        None,
    )
}

fn run_library_run(specimen: &ParitySpecimen, source_path: &Path) -> InvocationRecord {
    let source = specimen.source;
    let source_label = source_path.display().to_string();
    let (trace_id, decision_id, policy_id) = source_ingestion_ids("run", source);
    let prepared = match prepare_source_entry_for_public_entrypoints(
        source,
        source_label.as_str(),
        trace_id.as_str(),
        decision_id.as_str(),
        policy_id.as_str(),
    ) {
        Ok(prepared) => prepared,
        Err(error) => {
            return InvocationRecord::failure(
                "library_run",
                1,
                FailureClass::SourceIngestion,
                error.to_string(),
                None,
            );
        }
    };

    let mut metadata = source_ingestion_metadata(&prepared.source_ingestion);
    metadata.insert("source_ingestion.source_path".to_string(), source_label);
    let package = ExtensionPackage {
        extension_id: format!("{}-library", specimen.specimen_id),
        source: prepared.prepared_source,
        source_file: None,
        module_root: None,
        capabilities: Vec::new(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        metadata,
    };
    let signing_identity = LabEvidenceAuthority::deterministic_fixture(
        "franken-engine.lab.shipped-path-parity",
        PARITY_SCENARIO_ID,
        SecurityEpoch::GENESIS,
    )
    .expect("shipped-path parity lab identity must be derivable");
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_authority(
        OrchestratorConfig {
            parse_goal: specimen.parse_goal,
            ..OrchestratorConfig::default()
        },
        signing_identity,
    )
    .expect("shipped-path parity lab orchestrator configuration must be valid");
    let result = match orchestrator.execute(&package) {
        Ok(result) => result,
        Err(error) => {
            return InvocationRecord::failure(
                "library_run",
                1,
                classify_orchestrator_error(&error),
                error.to_string(),
                None,
            );
        }
    };

    InvocationRecord::success_run(
        "library_run",
        RunComparable {
            source_ingestion: prepared.source_ingestion,
            lane: result.lane.to_string(),
            lane_reason: result.lane_reason.to_string(),
            containment_action: result.containment_action.to_string(),
            execution_value: result.execution_value,
            expected_loss_millionths: result.expected_loss_millionths,
            instructions_executed: result.instructions_executed,
        },
        None,
    )
}

fn run_cli_compile(
    args: &CliArgs,
    specimen: &ParitySpecimen,
    source_path: &Path,
    artifact_path: &Path,
    commands: &mut Vec<String>,
) -> Result<InvocationRecord, String> {
    let command = vec![
        args.frankenctl_bin.display().to_string(),
        "compile".to_string(),
        "--input".to_string(),
        source_path.display().to_string(),
        "--out".to_string(),
        artifact_path.display().to_string(),
        "--goal".to_string(),
        specimen.parse_goal.as_str().to_string(),
        "--trace-id".to_string(),
        format!("cli-{}-trace", specimen.specimen_id),
        "--decision-id".to_string(),
        format!("cli-{}-decision", specimen.specimen_id),
        "--policy-id".to_string(),
        format!("cli-{}-policy", specimen.specimen_id),
    ];
    commands.push(command.join(" "));
    let output = run_command(command.as_slice())?;

    if !output.status.success() {
        let detail = stderr_or_fallback(&output);
        return Ok(InvocationRecord::failure(
            "frankenctl_compile",
            output.status.code().unwrap_or(1),
            classify_failure_detail(&detail),
            detail,
            artifact_path.exists().then_some(artifact_path),
        ));
    }

    let stdout_json: CliCompileStdout =
        parse_json_bytes(&output.stdout, "frankenctl compile stdout")?;
    let artifact_json: CliCompileArtifact =
        parse_json_file(artifact_path, "frankenctl compile artifact")?;
    Ok(InvocationRecord::success_compile(
        "frankenctl_compile",
        CompileComparable {
            parse_goal: artifact_json.parse_goal,
            source_ingestion: artifact_json.source_ingestion,
            hashes: artifact_json.hashes,
            lowering_event_count: stdout_json.lowering_event_count,
            lowering_witness_count: stdout_json.lowering_witness_count,
        },
        Some(artifact_path),
    ))
}

fn run_cli_run(
    args: &CliArgs,
    specimen: &ParitySpecimen,
    source_path: &Path,
    report_path: &Path,
    commands: &mut Vec<String>,
) -> Result<InvocationRecord, String> {
    let command = vec![
        args.frankenctl_bin.display().to_string(),
        "run".to_string(),
        "--input".to_string(),
        source_path.display().to_string(),
        "--extension-id".to_string(),
        format!("{}-cli", specimen.specimen_id),
        "--out".to_string(),
        report_path.display().to_string(),
    ];
    commands.push(command.join(" "));
    let output = run_command(command.as_slice())?;

    if !output.status.success() {
        let detail = stderr_or_fallback(&output);
        return Ok(InvocationRecord::failure(
            "frankenctl_run",
            output.status.code().unwrap_or(1),
            classify_failure_detail(&detail),
            detail,
            report_path.exists().then_some(report_path),
        ));
    }

    let report_json: CliRunOutput = parse_json_file(report_path, "frankenctl run report")?;
    Ok(InvocationRecord::success_run(
        "frankenctl_run",
        RunComparable {
            source_ingestion: report_json.source_ingestion,
            lane: report_json.lane,
            lane_reason: report_json.lane_reason,
            containment_action: report_json.containment_action,
            execution_value: report_json.execution_value,
            expected_loss_millionths: report_json.expected_loss_millionths,
            instructions_executed: report_json.instructions_executed,
        },
        Some(report_path),
    ))
}

fn run_command(command: &[String]) -> Result<Output, String> {
    if command.is_empty() {
        return Err("empty command".to_string());
    }
    let mut process = Command::new(&command[0]);
    process.args(&command[1..]);
    process
        .output()
        .map_err(|error| format!("failed to execute `{}`: {error}", command.join(" ")))
}

fn compare_records(
    command_family: ParityCommandFamily,
    expected_outcome: ExpectedOutcome,
    library: &InvocationRecord,
    cli: &InvocationRecord,
) -> (ParityVerdict, Option<MismatchKind>) {
    let expected_success = expected_outcome.is_success();
    if library.success != expected_success || cli.success != expected_success {
        return (
            ParityVerdict::Mismatch,
            Some(MismatchKind::UnexpectedOutcome),
        );
    }
    if library.exit_code != cli.exit_code {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ExitCode));
    }
    if !library.success && !cli.success {
        if library.failure_class != cli.failure_class {
            return (ParityVerdict::Mismatch, Some(MismatchKind::FailureClass));
        }
        // Same failure class - check error detail drift for deterministic classification
        if library.error_detail != cli.error_detail {
            return (ParityVerdict::Mismatch, Some(MismatchKind::ErrorDetail));
        }
        return (ParityVerdict::Match, None);
    }
    if library.success != cli.success {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ExitCode));
    }

    match command_family {
        ParityCommandFamily::Compile => compare_compile_records(library, cli),
        ParityCommandFamily::Run => compare_run_records(library, cli),
        ParityCommandFamily::VerifyCompileArtifact => {
            compare_verify_compile_artifact_records(library, cli)
        }
    }
}

fn compare_compile_records(
    library: &InvocationRecord,
    cli: &InvocationRecord,
) -> (ParityVerdict, Option<MismatchKind>) {
    let Some(library_compile) = library.compile.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };
    let Some(cli_compile) = cli.compile.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };

    if library_compile.parse_goal != cli_compile.parse_goal {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ParseGoal));
    }
    if library_compile.source_ingestion != cli_compile.source_ingestion {
        return (ParityVerdict::Mismatch, Some(MismatchKind::SourceIngestion));
    }
    if library_compile.hashes != cli_compile.hashes {
        return (ParityVerdict::Mismatch, Some(MismatchKind::Hashes));
    }
    if library_compile.lowering_event_count != cli_compile.lowering_event_count
        || library_compile.lowering_witness_count != cli_compile.lowering_witness_count
    {
        return (ParityVerdict::Mismatch, Some(MismatchKind::LoweringCounts));
    }
    (ParityVerdict::Match, None)
}

fn compare_run_records(
    library: &InvocationRecord,
    cli: &InvocationRecord,
) -> (ParityVerdict, Option<MismatchKind>) {
    let Some(library_run) = library.run.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };
    let Some(cli_run) = cli.run.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };

    if library_run.source_ingestion != cli_run.source_ingestion {
        return (ParityVerdict::Mismatch, Some(MismatchKind::SourceIngestion));
    }
    if library_run.lane != cli_run.lane || library_run.lane_reason != cli_run.lane_reason {
        return (ParityVerdict::Mismatch, Some(MismatchKind::Lane));
    }
    if library_run.containment_action != cli_run.containment_action {
        return (
            ParityVerdict::Mismatch,
            Some(MismatchKind::ContainmentAction),
        );
    }
    if library_run.execution_value != cli_run.execution_value
        || library_run.expected_loss_millionths != cli_run.expected_loss_millionths
        || library_run.instructions_executed != cli_run.instructions_executed
    {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ExecutionValue));
    }
    (ParityVerdict::Match, None)
}

fn compare_verify_compile_artifact_records(
    library: &InvocationRecord,
    cli: &InvocationRecord,
) -> (ParityVerdict, Option<MismatchKind>) {
    let Some(library_verify) = library.verify_compile_artifact.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };
    let Some(cli_verify) = cli.verify_compile_artifact.as_ref() else {
        return (ParityVerdict::Mismatch, Some(MismatchKind::ArtifactMissing));
    };

    if library_verify.passed != cli_verify.passed {
        return (
            ParityVerdict::Mismatch,
            Some(MismatchKind::VerificationPassed),
        );
    }
    if library_verify.errors != cli_verify.errors {
        return (
            ParityVerdict::Mismatch,
            Some(MismatchKind::VerificationErrors),
        );
    }
    (ParityVerdict::Match, None)
}

fn classify_orchestrator_error(error: &OrchestratorError) -> FailureClass {
    match error.primary_error() {
        OrchestratorError::Parse(_) | OrchestratorError::EmptySource => FailureClass::Parse,
        OrchestratorError::Lowering(_) => FailureClass::Lowering,
        OrchestratorError::TsNormalization(_) => FailureClass::SourceIngestion,
        OrchestratorError::Interpreter(_)
        | OrchestratorError::WorkBudget(_)
        | OrchestratorError::Ledger(_)
        | OrchestratorError::Saga(_)
        | OrchestratorError::Cell(_)
        | OrchestratorError::Containment(_)
        | OrchestratorError::IfcRuntimeGuardBlocked { .. }
        | OrchestratorError::ScheduleCostGraph { .. }
        | OrchestratorError::ScheduleCostOptimization { .. }
        | OrchestratorError::EvidenceCompressionCoder { .. }
        | OrchestratorError::EvidenceCompressionEncode { .. }
        | OrchestratorError::EvidenceCompressionKraft { .. }
        | OrchestratorError::AdaptiveRoutingDecisionInvalid { .. }
        | OrchestratorError::InvalidConcurrencyEnvelope { .. }
        | OrchestratorError::WitnessSealing { .. }
        | OrchestratorError::CapabilityWitnessRejected { .. }
        | OrchestratorError::ResourceCertificateRejected { .. }
        | OrchestratorError::InvalidModuleRoot { .. }
        | OrchestratorError::InvalidModuleConditions { .. }
        | OrchestratorError::EmptyExtensionId
        | OrchestratorError::PackageRefused(_)
        | OrchestratorError::ProcessSpawnAttempt(_)
        | OrchestratorError::ResolvedEntryRejected { .. }
        | OrchestratorError::PreparedExecutionContextMismatch { .. } => FailureClass::Runtime,
        OrchestratorError::PostCellFailure(_) => {
            unreachable!("primary_error recursively unwraps post-cell failures")
        }
    }
}

fn classify_failure_detail(detail: &str) -> FailureClass {
    if detail.contains("source ingestion failed") || detail.contains("ts normalization") {
        FailureClass::SourceIngestion
    } else if detail.contains("parse failed") || detail.contains("parse:") {
        FailureClass::Parse
    } else if detail.contains("lowering failed") || detail.contains("lowering:") {
        FailureClass::Lowering
    } else if detail.contains("failed to read source") {
        FailureClass::Io
    } else if detail.contains("run failed")
        || detail.contains("interpreter:")
        || detail.contains("containment:")
        || detail.contains("runtime:")
    {
        FailureClass::Runtime
    } else if detail.contains("failed to execute") || detail.contains("No such file") {
        FailureClass::Infrastructure
    } else {
        FailureClass::Unknown
    }
}

fn source_ingestion_ids(command: &str, source: &str) -> (String, String, String) {
    let source_hash = ContentHash::compute(source.as_bytes()).to_hex();
    let trace_suffix = &source_hash[..16];
    (
        format!("frankenctl-{command}-source-{trace_suffix}"),
        format!("frankenctl-{command}-decision-{trace_suffix}"),
        format!("frankenctl-{command}.ts-ingestion.v1"),
    )
}

fn source_ingestion_metadata(
    source_ingestion: &SourceIngestionSummary,
) -> BTreeMap<String, String> {
    let mut metadata = BTreeMap::new();
    metadata.insert(
        "source_ingestion.source_language".to_string(),
        source_ingestion.source_language.as_str().to_string(),
    );
    metadata.insert(
        "source_ingestion.normalization_applied".to_string(),
        source_ingestion.normalization_applied.to_string(),
    );
    metadata.insert(
        "source_ingestion.original_source_hash".to_string(),
        source_ingestion.original_source_hash.clone(),
    );
    metadata.insert(
        "source_ingestion.normalized_source_hash".to_string(),
        source_ingestion.normalized_source_hash.clone(),
    );
    metadata.insert(
        "source_ingestion.ts_decision_count".to_string(),
        source_ingestion.ts_decision_count.to_string(),
    );
    metadata.insert(
        "source_ingestion.ts_capability_intent_count".to_string(),
        source_ingestion.ts_capability_intent_count.to_string(),
    );
    metadata
}

fn prepare_verify_compile_artifact_input(
    args: &CliArgs,
    specimen: &ParitySpecimen,
    source_path: &Path,
    artifact_path: &Path,
    commands: &mut Vec<String>,
) -> Result<(), String> {
    let compile_record = run_cli_compile(args, specimen, source_path, artifact_path, commands)?;
    if !compile_record.success {
        return Err(format!(
            "failed to prepare verify input artifact for `{}`: {}",
            specimen.specimen_id,
            compile_record
                .error_detail
                .unwrap_or_else(|| "compile preparation failed".to_string())
        ));
    }
    if let Some(mutation) = specimen.artifact_mutation {
        apply_artifact_mutation(artifact_path, mutation)?;
    }
    Ok(())
}

fn apply_artifact_mutation(path: &Path, mutation: ArtifactMutation) -> Result<(), String> {
    let mut artifact: VerifiableCompileArtifact =
        parse_json_file(path, "compile artifact mutation input")?;
    match mutation {
        ArtifactMutation::Ir3HashMismatch => {
            artifact.hashes.ir3 = "sha256:deadbeef".to_string();
        }
    }
    write_json_file(path, &artifact)
}

fn run_library_verify_compile_artifact(artifact_path: &Path) -> InvocationRecord {
    let artifact = match parse_json_file::<VerifiableCompileArtifact>(
        artifact_path,
        "library verify compile artifact input",
    ) {
        Ok(artifact) => artifact,
        Err(error) => {
            return InvocationRecord::failure(
                "library_verify_compile_artifact",
                1,
                FailureClass::Io,
                error,
                Some(artifact_path),
            );
        }
    };
    let errors = validate_compile_artifact_contract(&artifact);
    let passed = errors.is_empty();
    InvocationRecord::success_verify_compile_artifact(
        "library_verify_compile_artifact",
        VerifyCompileArtifactComparable { passed, errors },
        if passed { 0 } else { 25 },
        Some(artifact_path),
    )
}

fn run_cli_verify_compile_artifact(
    args: &CliArgs,
    artifact_path: &Path,
    commands: &mut Vec<String>,
) -> Result<InvocationRecord, String> {
    let command = vec![
        args.frankenctl_bin.display().to_string(),
        "verify".to_string(),
        "compile-artifact".to_string(),
        "--input".to_string(),
        artifact_path.display().to_string(),
    ];
    commands.push(command.join(" "));
    let output = run_command(command.as_slice())?;

    match parse_json_bytes::<CliCompileArtifactVerificationOutput>(
        &output.stdout,
        "frankenctl verify compile-artifact stdout",
    ) {
        Ok(stdout_json) => Ok(InvocationRecord::success_verify_compile_artifact(
            "frankenctl_verify_compile_artifact",
            VerifyCompileArtifactComparable {
                passed: stdout_json.passed,
                errors: stdout_json.errors,
            },
            output.status.code().unwrap_or(1),
            Some(artifact_path),
        )),
        Err(parse_error) => {
            let detail = stderr_or_fallback(&output);
            Ok(InvocationRecord::failure(
                "frankenctl_verify_compile_artifact",
                output.status.code().unwrap_or(1),
                if output.stdout.is_empty() {
                    classify_failure_detail(&detail)
                } else {
                    FailureClass::Infrastructure
                },
                format!("{detail}; {parse_error}"),
                Some(artifact_path),
            ))
        }
    }
}

fn validate_compile_artifact_contract(artifact: &VerifiableCompileArtifact) -> Vec<String> {
    let mut errors = Vec::new();

    let expected_parse_hash = artifact.parse_event_ir.canonical_hash();
    if artifact.hashes.parse_event_ir != expected_parse_hash {
        errors.push(format!(
            "parse_event_ir hash mismatch: expected `{expected_parse_hash}`, got `{}`",
            artifact.hashes.parse_event_ir
        ));
    }

    let expected_ir0_hash = artifact.ir0.content_hash().to_string();
    if artifact.hashes.ir0 != expected_ir0_hash {
        errors.push(format!(
            "ir0 hash mismatch: expected `{expected_ir0_hash}`, got `{}`",
            artifact.hashes.ir0
        ));
    }

    let expected_ir1_hash = artifact.lowering.ir1.content_hash().to_string();
    if artifact.hashes.ir1 != expected_ir1_hash {
        errors.push(format!(
            "ir1 hash mismatch: expected `{expected_ir1_hash}`, got `{}`",
            artifact.hashes.ir1
        ));
    }

    let expected_ir2_hash = artifact.lowering.ir2.content_hash().to_string();
    if artifact.hashes.ir2 != expected_ir2_hash {
        errors.push(format!(
            "ir2 hash mismatch: expected `{expected_ir2_hash}`, got `{}`",
            artifact.hashes.ir2
        ));
    }

    let expected_ir3_hash = artifact.lowering.ir3.content_hash().to_string();
    if artifact.hashes.ir3 != expected_ir3_hash {
        errors.push(format!(
            "ir3 hash mismatch: expected `{expected_ir3_hash}`, got `{}`",
            artifact.hashes.ir3
        ));
    }

    for event in &artifact.parse_event_ir.events {
        if event.trace_id.trim().is_empty()
            || event.decision_id.trim().is_empty()
            || event.policy_id.trim().is_empty()
            || event.component.trim().is_empty()
            || event.outcome.trim().is_empty()
        {
            errors.push("parse_event_ir contains event with missing structured fields".to_string());
            break;
        }
    }

    for event in &artifact.lowering.events {
        if event.trace_id.trim().is_empty()
            || event.decision_id.trim().is_empty()
            || event.policy_id.trim().is_empty()
            || event.component.trim().is_empty()
            || event.event.trim().is_empty()
            || event.outcome.trim().is_empty()
        {
            errors.push("lowering event contains missing structured fields".to_string());
            break;
        }
    }

    errors
}

fn specimen_corpus() -> Vec<ParitySpecimen> {
    vec![
        ParitySpecimen {
            specimen_id: "compile_js_success",
            description: "compile path preserves JavaScript ingestion metadata and hashes",
            command_family: ParityCommandFamily::Compile,
            source_file_name: "compile_js_success.js",
            source: "const answer = 40 + 2;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "compile_ts_success",
            description: "compile path normalizes TypeScript consistently",
            command_family: ParityCommandFamily::Compile,
            source_file_name: "compile_ts_success.ts",
            source: "const answer: number = 40 + 2;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "compile_parse_failure",
            description: "compile path classifies parse failures consistently",
            command_family: ParityCommandFamily::Compile,
            source_file_name: "compile_parse_failure.js",
            source: "const broken = ;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Failure,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "run_js_success",
            description: "run path executes JavaScript consistently",
            command_family: ParityCommandFamily::Run,
            source_file_name: "run_js_success.js",
            source: "let value = 2 + 3;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "run_ts_success",
            description: "run path normalizes TypeScript before execution",
            command_family: ParityCommandFamily::Run,
            source_file_name: "run_ts_success.ts",
            source: "const value: number = 2 + 3;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "run_parse_failure",
            description: "run path classifies parse failures consistently",
            command_family: ParityCommandFamily::Run,
            source_file_name: "run_parse_failure.js",
            source: "let broken = ;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Failure,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "verify_compile_js_success",
            description: "verify compile-artifact accepts valid JavaScript compile artifacts",
            command_family: ParityCommandFamily::VerifyCompileArtifact,
            source_file_name: "verify_compile_js_success.js",
            source: "const answer = 40 + 2;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "verify_compile_ts_success",
            description: "verify compile-artifact accepts valid TypeScript compile artifacts",
            command_family: ParityCommandFamily::VerifyCompileArtifact,
            source_file_name: "verify_compile_ts_success.ts",
            source: "const answer: number = 40 + 2;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: None,
        },
        ParitySpecimen {
            specimen_id: "verify_compile_hash_mismatch",
            description: "verify compile-artifact classifies tampered artifact hashes consistently",
            command_family: ParityCommandFamily::VerifyCompileArtifact,
            source_file_name: "verify_compile_hash_mismatch.js",
            source: "const answer = 40 + 2;\n",
            parse_goal: ParseGoal::Script,
            expected_outcome: ExpectedOutcome::Success,
            artifact_mutation: Some(ArtifactMutation::Ir3HashMismatch),
        },
    ]
}

fn infer_source_language(file_name: &str) -> SourceLanguage {
    if file_name.ends_with(".ts") || file_name.ends_with(".tsx") {
        SourceLanguage::TypeScript
    } else {
        SourceLanguage::JavaScript
    }
}

fn stderr_or_fallback(output: &Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if stderr.is_empty() {
        format!("command exited with status {:?}", output.status.code())
    } else {
        stderr
    }
}

fn parse_json_bytes<T: for<'de> Deserialize<'de>>(bytes: &[u8], label: &str) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|error| format!("failed to parse {label}: {error}"))
}

fn parse_json_file<T: for<'de> Deserialize<'de>>(path: &Path, label: &str) -> Result<T, String> {
    let bytes = fs::read(path)
        .map_err(|error| format!("failed to read {label} `{}`: {error}", path.display()))?;
    parse_json_bytes(&bytes, label)
}

fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            format!(
                "failed to create parent directory `{}`: {error}",
                parent.display()
            )
        })?;
    }
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|error| format!("failed to serialize `{}`: {error}", path.display()))?;
    fs::write(path, bytes).map_err(|error| format!("failed to write `{}`: {error}", path.display()))
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let rendered = serde_json::to_string_pretty(value)
        .map_err(|error| format!("json render failed: {error}"))?;
    println!("{rendered}");
    Ok(())
}

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time should be after unix epoch")
        .as_millis() as u64
}

#[derive(Serialize)]
struct MatrixArtifactPayload<'a> {
    specimen_id: &'a str,
    command_family: &'a str,
    expected_outcome: ExpectedOutcome,
    success: bool,
    exit_code: i32,
    failure_class: Option<FailureClass>,
    compile: Option<&'a CompileComparable>,
    run: Option<&'a RunComparable>,
    verify_compile_artifact: Option<&'a VerifyCompileArtifactComparable>,
}

#[derive(Default)]
struct MatrixCellParts {
    artifacts_a: Vec<CapturedArtifact>,
    artifacts_b: Vec<CapturedArtifact>,
    semantic_mismatches: Vec<ClassifiedMismatch>,
}

fn create_parity_matrix_report(specimens: &[SpecimenParityRecord]) -> Result<MatrixReport, String> {
    let config = parity_matrix_config();
    let mut cell_parts = BTreeMap::<WorkloadClass, MatrixCellParts>::new();

    for specimen in specimens {
        let workload_class = matrix_workload_class(specimen.source_language);
        let artifact_kind = matrix_artifact_kind(specimen.command_family.as_str());
        let library_payload = matrix_artifact_payload(specimen, &specimen.library)?;
        let cli_payload = matrix_artifact_payload(specimen, &specimen.cli)?;
        let parts = cell_parts.entry(workload_class).or_default();

        parts.artifacts_a.push(CapturedArtifact::new(
            artifact_kind,
            Surface::Library,
            &library_payload,
            workload_class,
        ));
        parts.artifacts_b.push(CapturedArtifact::new(
            artifact_kind,
            Surface::Cli,
            &cli_payload,
            workload_class,
        ));

        if specimen.verdict == ParityVerdict::Mismatch {
            parts.semantic_mismatches.push(matrix_semantic_mismatch(
                specimen,
                artifact_kind,
                workload_class,
            ));
        }
    }

    let cells = cell_parts
        .into_iter()
        .map(|(workload_class, parts)| {
            let mut mismatches = compare_artifacts(&parts.artifacts_a, &parts.artifacts_b, &config);
            mismatches.extend(parts.semantic_mismatches);
            let verdict = compute_cell_verdict(&mismatches, &config);
            MatrixCell::new(
                workload_class,
                parts.artifacts_a,
                parts.artifacts_b,
                mismatches,
                verdict,
            )
        })
        .collect::<Vec<_>>();

    let security_epoch = SecurityEpoch::from_raw(1);
    let timestamp = current_unix_ms();
    evaluate_matrix(&cells, &config, &security_epoch, timestamp)
        .map_err(|error| format!("failed to evaluate shipped-path parity matrix: {error}"))
}

fn parity_matrix_config() -> MatrixConfig {
    MatrixConfig {
        required_workload_classes: [WorkloadClass::PureJs, WorkloadClass::PureTs]
            .into_iter()
            .collect(),
        max_size_divergence_millionths: 100_000,
        require_source_maps: false,
        require_binding_traces: false,
        severity_threshold: MismatchSeverity::Major,
    }
}

const fn matrix_workload_class(source_language: SourceLanguage) -> WorkloadClass {
    match source_language {
        SourceLanguage::JavaScript => WorkloadClass::PureJs,
        SourceLanguage::TypeScript => WorkloadClass::PureTs,
    }
}

fn matrix_artifact_kind(command_family: &str) -> ArtifactKind {
    match command_family {
        "compile" => ArtifactKind::CompiledOutput,
        "run" => ArtifactKind::BindingTrace,
        "verify_compile_artifact" => ArtifactKind::Diagnostic,
        _ => ArtifactKind::Diagnostic,
    }
}

fn matrix_artifact_payload(
    specimen: &SpecimenParityRecord,
    invocation: &InvocationRecord,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&MatrixArtifactPayload {
        specimen_id: specimen.specimen_id.as_str(),
        command_family: specimen.command_family.as_str(),
        expected_outcome: specimen.expected_outcome,
        success: invocation.success,
        exit_code: invocation.exit_code,
        failure_class: invocation.failure_class,
        compile: invocation.compile.as_ref(),
        run: invocation.run.as_ref(),
        verify_compile_artifact: invocation.verify_compile_artifact.as_ref(),
    })
    .map_err(|error| {
        format!(
            "failed to serialize parity matrix payload for `{}`: {error}",
            specimen.specimen_id
        )
    })
}

fn matrix_semantic_mismatch(
    specimen: &SpecimenParityRecord,
    artifact_kind: ArtifactKind,
    workload_class: WorkloadClass,
) -> ClassifiedMismatch {
    ClassifiedMismatch {
        class: MismatchClass::SemanticDivergence,
        severity: MismatchSeverity::Major,
        surface: Surface::Cli,
        artifact_kind,
        workload_class,
        detail: format!(
            "specimen `{}` diverged for {}: {}",
            specimen.specimen_id,
            specimen.command_family,
            specimen
                .mismatch_kind
                .map(MismatchKind::as_str)
                .unwrap_or("unclassified")
        ),
        content_hash_a: None,
        content_hash_b: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_record_with_hash(hash: &str) -> InvocationRecord {
        InvocationRecord::success_compile(
            "library_compile",
            CompileComparable {
                parse_goal: "script".to_string(),
                source_ingestion: SourceIngestionSummary::default(),
                hashes: ComparableCompileHashes {
                    parse_event_ir: hash.to_string(),
                    ir0: hash.to_string(),
                    ir1: hash.to_string(),
                    ir2: hash.to_string(),
                    ir3: hash.to_string(),
                },
                lowering_event_count: 1,
                lowering_witness_count: 1,
            },
            None,
        )
    }

    fn run_record_with_value(value: &str) -> InvocationRecord {
        InvocationRecord::success_run(
            "library_run",
            RunComparable {
                source_ingestion: SourceIngestionSummary::default(),
                lane: "baseline_deterministic_profile".to_string(),
                lane_reason: "default_deterministic_profile".to_string(),
                containment_action: "allow".to_string(),
                execution_value: value.to_string(),
                expected_loss_millionths: 0,
                instructions_executed: 1,
            },
            None,
        )
    }

    fn verify_record(passed: bool, errors: &[&str]) -> InvocationRecord {
        InvocationRecord::success_verify_compile_artifact(
            "library_verify_compile_artifact",
            VerifyCompileArtifactComparable {
                passed,
                errors: errors.iter().map(|error| (*error).to_string()).collect(),
            },
            if passed { 0 } else { 25 },
            None,
        )
    }

    fn failure_record(failure_class: FailureClass) -> InvocationRecord {
        InvocationRecord::failure(
            "library_failure",
            1,
            failure_class,
            "expected failure",
            None,
        )
    }

    #[test]
    fn corpus_covers_js_and_ts_inputs() {
        let corpus = specimen_corpus();
        assert!(
            corpus
                .iter()
                .any(|specimen| infer_source_language(specimen.source_file_name)
                    == SourceLanguage::JavaScript)
        );
        assert!(
            corpus
                .iter()
                .any(|specimen| infer_source_language(specimen.source_file_name)
                    == SourceLanguage::TypeScript)
        );
    }

    #[test]
    fn failure_classification_maps_known_messages() {
        assert_eq!(
            classify_failure_detail("source ingestion failed for `demo.ts`: bad input"),
            FailureClass::SourceIngestion
        );
        assert_eq!(
            classify_failure_detail("parse failed: unexpected token"),
            FailureClass::Parse
        );
        assert_eq!(
            classify_failure_detail("lowering failed: unsupported syntax"),
            FailureClass::Lowering
        );
        assert_eq!(
            classify_failure_detail("failed to read source `/tmp/demo.js`: missing"),
            FailureClass::Io
        );
    }

    #[test]
    fn compile_comparison_detects_hash_mismatch() {
        let library = compile_record_with_hash("aaa");
        let cli = compile_record_with_hash("bbb");
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Success,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (ParityVerdict::Mismatch, Some(MismatchKind::Hashes))
        );
    }

    #[test]
    fn run_comparison_detects_execution_value_mismatch() {
        let library = run_record_with_value("5");
        let cli = run_record_with_value("6");
        let comparison = compare_records(
            ParityCommandFamily::Run,
            ExpectedOutcome::Success,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (ParityVerdict::Mismatch, Some(MismatchKind::ExecutionValue))
        );
    }

    #[test]
    fn verify_comparison_detects_error_mismatch() {
        let library = verify_record(false, &["ir3 hash mismatch"]);
        let cli = verify_record(false, &["ir2 hash mismatch"]);
        let comparison = compare_records(
            ParityCommandFamily::VerifyCompileArtifact,
            ExpectedOutcome::Success,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (
                ParityVerdict::Mismatch,
                Some(MismatchKind::VerificationErrors)
            )
        );
    }

    fn specimen_record(
        specimen_id: &str,
        verdict: ParityVerdict,
        mismatch_kind: Option<MismatchKind>,
        command_family: ParityCommandFamily,
        source_language: SourceLanguage,
    ) -> SpecimenParityRecord {
        parity_matrix_specimen_record(
            specimen_id,
            verdict,
            mismatch_kind,
            command_family,
            source_language,
            compile_record_with_hash("library"),
            compile_record_with_hash("cli"),
        )
    }

    fn parity_matrix_specimen_record(
        specimen_id: &str,
        verdict: ParityVerdict,
        mismatch_kind: Option<MismatchKind>,
        command_family: ParityCommandFamily,
        source_language: SourceLanguage,
        library: InvocationRecord,
        cli: InvocationRecord,
    ) -> SpecimenParityRecord {
        SpecimenParityRecord {
            specimen_id: specimen_id.to_string(),
            description: format!("specimen {specimen_id}"),
            command_family: command_family.as_str().to_string(),
            source_language,
            expected_outcome: ExpectedOutcome::Success,
            verdict,
            mismatch_kind,
            library,
            cli,
        }
    }

    fn parity_report_with_specimens(specimens: Vec<SpecimenParityRecord>) -> ParityReport {
        let match_count = specimens
            .iter()
            .filter(|specimen| specimen.verdict == ParityVerdict::Match)
            .count() as u64;
        let mismatch_count = specimens.len() as u64 - match_count;
        let js_specimen_count = specimens
            .iter()
            .filter(|specimen| specimen.source_language == SourceLanguage::JavaScript)
            .count() as u64;
        let ts_specimen_count = specimens
            .iter()
            .filter(|specimen| specimen.source_language == SourceLanguage::TypeScript)
            .count() as u64;
        let contract_satisfied = mismatch_count == 0;

        ParityReport {
            schema_version: PARITY_SCHEMA_VERSION.to_string(),
            component: PARITY_COMPONENT.to_string(),
            scenario_id: PARITY_SCENARIO_ID.to_string(),
            fixture_id: PARITY_FIXTURE_ID.to_string(),
            trace_id: "trace-test".to_string(),
            decision_id: "decision-test".to_string(),
            policy_id: "policy-test".to_string(),
            specimen_count: specimens.len() as u64,
            match_count,
            mismatch_count,
            js_specimen_count,
            ts_specimen_count,
            contract_satisfied,
            specimens,
        }
    }

    #[test]
    fn mismatch_catalog_only_emits_mismatched_specimens() {
        let report = parity_report_with_specimens(vec![
            specimen_record(
                "js-match",
                ParityVerdict::Match,
                None,
                ParityCommandFamily::Compile,
                SourceLanguage::JavaScript,
            ),
            specimen_record(
                "ts-mismatch",
                ParityVerdict::Mismatch,
                Some(MismatchKind::ExecutionValue),
                ParityCommandFamily::Run,
                SourceLanguage::TypeScript,
            ),
        ]);

        let catalog = build_mismatch_catalog(&report);
        assert_eq!(catalog.mismatch_count, 1);
        assert_eq!(catalog.mismatches.len(), 1);
        assert_eq!(catalog.mismatches[0].specimen_id, "ts-mismatch");
        assert_eq!(catalog.mismatches[0].mismatch_kind, "execution_value");
        assert_eq!(catalog.mismatches[0].triage_category, "runtime");
        assert_eq!(catalog.mismatches[0].owner_route, "runtime_execution_owner");
        assert_eq!(catalog.mismatches[0].command_family, "run");
    }

    #[test]
    fn mismatch_route_classifier_covers_required_categories() {
        let ts_lane = specimen_record(
            "ts-compile",
            ParityVerdict::Mismatch,
            Some(MismatchKind::Hashes),
            ParityCommandFamily::Compile,
            SourceLanguage::TypeScript,
        );
        let module = specimen_record(
            "js-module",
            ParityVerdict::Mismatch,
            Some(MismatchKind::Hashes),
            ParityCommandFamily::Compile,
            SourceLanguage::JavaScript,
        );
        let runtime = specimen_record(
            "js-runtime",
            ParityVerdict::Mismatch,
            Some(MismatchKind::ExecutionValue),
            ParityCommandFamily::Run,
            SourceLanguage::JavaScript,
        );
        let docs_ux = specimen_record(
            "docs-ux",
            ParityVerdict::Mismatch,
            Some(MismatchKind::VerificationErrors),
            ParityCommandFamily::VerifyCompileArtifact,
            SourceLanguage::JavaScript,
        );
        let infrastructure = parity_matrix_specimen_record(
            "infra",
            ParityVerdict::Mismatch,
            Some(MismatchKind::ExitCode),
            ParityCommandFamily::Compile,
            SourceLanguage::JavaScript,
            failure_record(FailureClass::Infrastructure),
            compile_record_with_hash("cli"),
        );

        let routes = [
            classify_mismatch_route(&ts_lane),
            classify_mismatch_route(&module),
            classify_mismatch_route(&runtime),
            classify_mismatch_route(&docs_ux),
            classify_mismatch_route(&infrastructure),
        ];
        let categories: Vec<_> = routes.iter().map(|route| route.triage_category).collect();
        let owner_routes: Vec<_> = routes.iter().map(|route| route.owner_route).collect();

        assert_eq!(
            categories,
            vec!["ts_lane", "module", "runtime", "docs_ux", "infrastructure"]
        );
        assert_eq!(
            owner_routes,
            vec![
                "typescript_normalization_owner",
                "module_semantics_owner",
                "runtime_execution_owner",
                "operator_docs_ux_owner",
                "parity_infrastructure_owner",
            ]
        );
    }

    #[test]
    fn operator_summary_counts_kinds_and_lists_blocking_specimens() {
        let report = parity_report_with_specimens(vec![
            specimen_record(
                "compile-exit",
                ParityVerdict::Mismatch,
                Some(MismatchKind::ExitCode),
                ParityCommandFamily::Compile,
                SourceLanguage::JavaScript,
            ),
            specimen_record(
                "run-execution",
                ParityVerdict::Mismatch,
                Some(MismatchKind::ExecutionValue),
                ParityCommandFamily::Run,
                SourceLanguage::TypeScript,
            ),
            specimen_record(
                "verify-match",
                ParityVerdict::Match,
                None,
                ParityCommandFamily::VerifyCompileArtifact,
                SourceLanguage::JavaScript,
            ),
        ]);

        let catalog = build_mismatch_catalog(&report);
        let summary = build_operator_summary(&report, &catalog);
        assert_eq!(summary.status, "fail_closed");
        assert_eq!(summary.error_code.as_deref(), Some(MISMATCH_ERROR_CODE));
        assert_eq!(summary.mismatch_kind_counts.get("exit_code"), Some(&1));
        assert_eq!(
            summary.mismatch_kind_counts.get("execution_value"),
            Some(&1)
        );
        assert_eq!(summary.triage_category_counts.get("module"), Some(&1));
        assert_eq!(summary.triage_category_counts.get("runtime"), Some(&1));
        assert_eq!(
            summary.owner_route_counts.get("module_semantics_owner"),
            Some(&1)
        );
        assert_eq!(
            summary.owner_route_counts.get("runtime_execution_owner"),
            Some(&1)
        );
        assert_eq!(summary.mismatched_command_families.get("compile"), Some(&1));
        assert_eq!(summary.mismatched_command_families.get("run"), Some(&1));
        assert_eq!(
            summary.mismatched_source_languages.get("javascript"),
            Some(&1)
        );
        assert_eq!(
            summary.mismatched_source_languages.get("typescript"),
            Some(&1)
        );
        assert_eq!(
            summary.blocking_specimens,
            vec!["compile-exit", "run-execution"]
        );
        assert!(
            summary
                .summary_lines
                .iter()
                .any(|line| line.contains("blocking specimens")),
            "summary should include blocking specimen guidance"
        );
    }

    #[test]
    fn shared_failure_is_rejected_when_success_is_expected() {
        let library = failure_record(FailureClass::Parse);
        let cli = failure_record(FailureClass::Parse);
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Success,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (
                ParityVerdict::Mismatch,
                Some(MismatchKind::UnexpectedOutcome)
            )
        );
    }

    #[test]
    fn shared_success_is_rejected_when_failure_is_expected() {
        let library = compile_record_with_hash("aaa");
        let cli = compile_record_with_hash("aaa");
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Failure,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (
                ParityVerdict::Mismatch,
                Some(MismatchKind::UnexpectedOutcome)
            )
        );
    }

    #[test]
    fn parity_matrix_report_passes_matching_core_command_families() {
        use frankenengine_engine::shipped_path_matrix::CellVerdict;

        let report = create_parity_matrix_report(&[
            parity_matrix_specimen_record(
                "compile-js",
                ParityVerdict::Match,
                None,
                ParityCommandFamily::Compile,
                SourceLanguage::JavaScript,
                compile_record_with_hash("same"),
                compile_record_with_hash("same"),
            ),
            parity_matrix_specimen_record(
                "run-ts",
                ParityVerdict::Match,
                None,
                ParityCommandFamily::Run,
                SourceLanguage::TypeScript,
                run_record_with_value("5"),
                run_record_with_value("5"),
            ),
        ])
        .expect("matching specimens should produce a matrix report");

        assert_eq!(report.overall_verdict, CellVerdict::Pass);
        assert_eq!(report.total_mismatches, 0);
        assert_eq!(report.cells.len(), 2);
        assert!(report.cells.iter().any(|cell| {
            cell.workload_class == WorkloadClass::PureJs
                && cell
                    .artifacts_a
                    .iter()
                    .any(|artifact| artifact.kind == ArtifactKind::CompiledOutput)
        }));
        assert!(report.cells.iter().any(|cell| {
            cell.workload_class == WorkloadClass::PureTs
                && cell
                    .artifacts_b
                    .iter()
                    .any(|artifact| artifact.kind == ArtifactKind::BindingTrace)
        }));
    }

    #[test]
    fn parity_matrix_report_classifies_semantic_mismatches() {
        use frankenengine_engine::shipped_path_matrix::CellVerdict;

        let report = create_parity_matrix_report(&[
            parity_matrix_specimen_record(
                "compile-js-unexpected",
                ParityVerdict::Mismatch,
                Some(MismatchKind::UnexpectedOutcome),
                ParityCommandFamily::Compile,
                SourceLanguage::JavaScript,
                compile_record_with_hash("same"),
                compile_record_with_hash("same"),
            ),
            parity_matrix_specimen_record(
                "run-ts-match",
                ParityVerdict::Match,
                None,
                ParityCommandFamily::Run,
                SourceLanguage::TypeScript,
                run_record_with_value("5"),
                run_record_with_value("5"),
            ),
        ])
        .expect("semantic mismatches should still produce a matrix report");

        assert_eq!(report.overall_verdict, CellVerdict::Fail);
        assert_eq!(report.total_mismatches, 1);
        let js_cell = report
            .cells
            .iter()
            .find(|cell| cell.workload_class == WorkloadClass::PureJs)
            .expect("javascript cell should exist");
        assert_eq!(js_cell.verdict, CellVerdict::Fail);
        assert!(js_cell.mismatches.iter().any(|mismatch| {
            mismatch.class == MismatchClass::SemanticDivergence
                && mismatch.detail.contains("compile-js-unexpected")
                && mismatch.detail.contains("unexpected_outcome")
        }));
    }

    // Test cases for bd-1lsy.9.6.2.1: shared failure details comparison fix

    #[test]
    fn shared_failure_class_and_error_detail_produces_match() {
        let library = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Parse,
            "Parse error at line 5: unexpected token",
            None,
        );
        let cli = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Parse,
            "Parse error at line 5: unexpected token",
            None,
        );
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Failure,
            &library,
            &cli,
        );
        assert_eq!(comparison, (ParityVerdict::Match, None));
    }

    #[test]
    fn shared_failure_class_different_error_detail_produces_error_detail_mismatch() {
        let library = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Parse,
            "Parse error at line 5: unexpected token",
            None,
        );
        let cli = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Parse,
            "Parse error at line 5: syntax error",
            None,
        );
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Failure,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (ParityVerdict::Mismatch, Some(MismatchKind::ErrorDetail))
        );
    }

    #[test]
    fn different_failure_class_produces_failure_class_mismatch() {
        let library = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Parse,
            "Parse error at line 5",
            None,
        );
        let cli = InvocationRecord::failure(
            "test_entry",
            1,
            FailureClass::Runtime,
            "Runtime error: undefined variable",
            None,
        );
        let comparison = compare_records(
            ParityCommandFamily::Compile,
            ExpectedOutcome::Failure,
            &library,
            &cli,
        );
        assert_eq!(
            comparison,
            (ParityVerdict::Mismatch, Some(MismatchKind::FailureClass))
        );
    }

    #[test]
    fn adaptive_routing_decision_failure_is_classified_as_runtime_bd_wftp1() {
        let error = OrchestratorError::AdaptiveRoutingDecisionInvalid {
            detail: "decision digest mismatch".to_string(),
        };

        assert_eq!(classify_orchestrator_error(&error), FailureClass::Runtime);
    }

    #[test]
    fn work_scope_refusals_are_classified_as_runtime_failures() {
        use frankenengine_engine::execution_orchestrator::WorkBudgetError;
        for refusal in [
            WorkBudgetError::Revoked,
            WorkBudgetError::Exhausted {
                requested: 128,
                remaining: 0,
            },
        ] {
            let error = OrchestratorError::WorkBudget(refusal);
            assert_eq!(classify_orchestrator_error(&error), FailureClass::Runtime);
        }
    }

    #[test]
    fn resolved_entry_rejection_preserves_failure_class_parity() {
        let error = OrchestratorError::ResolvedEntryRejected {
            detail: "dependency-bearing graph requires the runtime resolver".to_string(),
        };
        let detail = error.to_string();
        let library_class = classify_orchestrator_error(&error);
        let cli_class = classify_failure_detail(&format!("run failed: {error}"));
        assert_eq!(library_class, FailureClass::Runtime);
        assert_eq!(cli_class, FailureClass::Runtime);
        let library = InvocationRecord::failure("library_run", 1, library_class, &detail, None);
        let cli = InvocationRecord::failure("frankenctl_run", 1, cli_class, &detail, None);
        assert_eq!(
            compare_records(
                ParityCommandFamily::Run,
                ExpectedOutcome::Failure,
                &library,
                &cli,
            ),
            (ParityVerdict::Match, None)
        );
        let misclassified = InvocationRecord::failure(
            "frankenctl_run",
            1,
            FailureClass::SourceIngestion,
            &detail,
            None,
        );
        assert_eq!(
            compare_records(
                ParityCommandFamily::Run,
                ExpectedOutcome::Failure,
                &library,
                &misclassified,
            ),
            (ParityVerdict::Mismatch, Some(MismatchKind::FailureClass))
        );
    }

    #[test]
    fn process_spawn_attempt_failure_is_classified_as_runtime_bd_x85a7_1() {
        let error = OrchestratorError::ProcessSpawnAttempt(
            frankenengine_engine::execution_orchestrator::ProcessSpawnAttemptError::Revoked,
        );

        assert_eq!(classify_orchestrator_error(&error), FailureClass::Runtime);
    }
}
