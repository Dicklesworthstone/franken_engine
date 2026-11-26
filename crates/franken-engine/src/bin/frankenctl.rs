#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use frankenengine_engine::ast::{self, ParseGoal};
use frankenengine_engine::authority_footprint::{
    AuthorityFootprintReport, CheckOutcome, analyze_authority_footprint,
};
use frankenengine_engine::baseline_interpreter::{
    ConsoleEntry, InterpreterConfig, InterpreterError,
};
use frankenengine_engine::behavioral_diff::{BehavioralDiffReport, diff_package_behavior};
use frankenengine_engine::benchmark_denominator::{
    PublicationContext, PublicationGateInput, evaluate_publication_gate,
};
use frankenengine_engine::benchmark_e2e::{
    BENCHMARK_E2E_JS_RUNTIME_EXECUTION_INCLUDED, BENCHMARK_E2E_MEASURED_SURFACE,
    BenchmarkComparisonManifest, BenchmarkFamily, BenchmarkSuiteConfig, ScaleProfile,
    run_benchmark_comparison_suite, run_benchmark_suite, write_benchmark_comparison_artifacts,
    write_evidence_artifacts,
};
use std::sync::Arc;

use frankenengine_engine::agent_sandbox::{
    AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION, AgentSandboxManifest, AgentSandboxReport,
};
use frankenengine_engine::capability::{CapabilityProfile, RuntimeCapability};
use frankenengine_engine::capability_witness::native_observation::{
    NATIVE_OBSERVATION_MAX_CORPUS_BYTES, NATIVE_OBSERVATION_MAX_SOURCE_BYTES,
    NativeObservationConfig, NativeObservationCorpus, observe_native_witness,
};
use frankenengine_engine::capability_witness::{
    CapabilityWitness, CapabilityWitnessTrustRoot, ConfidenceInterval, LifecycleState,
    PromotionTheoremInput, PromotionTheoremReport, ProofKind, ProofObligation, WitnessBuilder,
    WitnessSchemaVersion, WitnessValidator,
};
use frankenengine_engine::data_contract::{
    DEFAULT_DATA_CONTRACT_PURPOSE, DataContract, DataContractIfcIngress, DataContractRunBinding,
    E8_REFUSAL_LEDGER_SCHEMA_VERSION, E8RefusalLedgerReceipt,
};
use frankenengine_engine::deterministic_replay::{NondeterminismTrace, ReplayEngine, ReplayMode};
use frankenengine_engine::differential_oracle::{
    DifferentialBackend, DifferentialBackendStatus, DifferentialComparisonVerdict,
    DifferentialOracleInput, DifferentialOracleReport, default_backend_selection,
    run_differential_oracle,
};
use frankenengine_engine::differential_oracle_perf::{
    PerfArmConfig, TierControlConfig, load_runtime_comparison_corpus, run_differential_perf,
    run_tier_control_perf,
};
use frankenengine_engine::e8_analyzed_subset::{E8AnalyzedSubsetScan, scan_source};
use frankenengine_engine::engine_object_id::{ObjectDomain, SchemaId, derive_id};
use frankenengine_engine::evidence_ledger::{
    EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION, EvidenceChainArtifact, EvidenceSignatureEnvelope,
    EvidenceTrustSnapshot, EvidenceVerificationIdentity, RuntimeEvidenceAuthority,
    derive_runtime_evidence_ledger_id,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, FailedExecutionReplayContext, OrchestratorConfig,
    OrchestratorError, OrchestratorResult, UncommittedEvidenceChainEvidence,
};
use frankenengine_engine::fleet_trace_total_order::{
    FleetNodeProvenance, FleetTraceNode, assemble_fleet_trace, node_id_from_session,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ir_contract::{Ir0Module, Ir4Module};
use frankenengine_engine::jsx_tsx_parser::JsxRuntimeMode;
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, LoweringPipelineError, LoweringPipelineOutput,
    lower_ir0_to_ir3,
};
use frankenengine_engine::module_compatibility_matrix::CompatibilityScenarioReport;
use frankenengine_engine::non_use_certificate::{
    CertificateStatus, CertifierInputs, E8_CERTIFIER_PRODUCER_ID,
    emit_certificate_bundle_with_runtime_authority,
};
use frankenengine_engine::package_intake::{PackageIntakeReport, onboard_package};
use frankenengine_engine::parser::{
    CanonicalEs2020Parser, ParseBudgetKind, ParseEventIr, ParserOptions,
};
use frankenengine_engine::parser_oracle::{
    DEFAULT_FIXTURE_CATALOG_PATH, OracleGateMode, OraclePartition, ParserOracleConfig,
    run_parser_oracle,
};
use frankenengine_engine::policy_theorem_compiler::Capability as PolicyCapability;
use frankenengine_engine::profiling::{ProfilingConfig, ProfilingReport};
use frankenengine_engine::react_client_build::{
    ReactClientBuild, ReactClientBuildConfig, ReactHydrationBuild, ReactSsrBuild,
    build_react_client, build_react_hydration, build_react_ssr,
};
use frankenengine_engine::react_compilation_pipeline::{
    ReactCompileConfig, ReactCompileEvidence, ReactCompileMetadata,
    ReactInputLanguage as ReactPipelineInputLanguage, compile_react_module, compile_react_source,
    generate_compilation_evidence, generate_module_compilation_evidence,
};
use frankenengine_engine::react_doctor_preflight::{
    DoctorConfig as ReactDoctorConfig, DoctorReport as ReactDoctorReport,
    PreflightResult as ReactPreflightResult, SupportBundle as ReactSupportBundle,
    build_support_bundle as build_react_support_bundle, is_react_ready as react_report_is_ready,
    run_doctor as run_react_doctor, run_preflight as run_react_preflight,
};
use frankenengine_engine::react_jsx_lowering::{
    BuildMode as ReactBuildMode, LoweringDiagnosticSeverity,
};
use frankenengine_engine::react_mismatch_catalog::{
    ComparisonTarget as ReactComparisonTarget, MismatchCatalog, MismatchDomain, MismatchEntry,
    MismatchSeverity as ReactMismatchSeverity, RemediationStatus as ReactRemediationStatus,
};
use frankenengine_engine::receipt_verifier_pipeline::{
    ReceiptVerifierCliInput, UnifiedReceiptVerificationVerdict, render_verdict_summary,
    verify_receipt_by_id,
};
use frankenengine_engine::replay_time_travel::{TimeTravelConfig, TimeTravelCursor};
use frankenengine_engine::runtime_config::RuntimeConfig;
use frankenengine_engine::runtime_diagnostics_cli::{
    CompatibilityAdvisoryInput, CompatibilityAdvisoryOutput, EvidenceExportFilter,
    OnboardingReadinessClass, OnboardingScorecardInput, OnboardingScorecardOutput,
    OnboardingScorecardSignal, PreflightDoctorOutput, RolloutDecisionArtifactInput,
    RolloutDecisionArtifactOutput, RolloutRecommendation, RuntimeDiagnosticsCliInput,
    SupportBundleFile, SupportBundleOutput, SupportBundleRedactionPolicy,
    build_compatibility_advisories, build_onboarding_owner_routing, build_onboarding_scorecard,
    build_platform_risk_matrix, build_rollout_decision_artifact, parse_decision_type,
    parse_evidence_severity, render_onboarding_scorecard_markdown,
    render_rollout_decision_artifact_summary, run_preflight_doctor,
};
use frankenengine_engine::runtime_explain_bundle::{
    RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY, RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
    RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY, RuntimeArtifactKind, RuntimeArtifactRef,
    RuntimeExplainBundle, RuntimeExplainBundleBuilder, RuntimeExplainLink, RuntimeExplainRelation,
    RuntimeExplainRole, StableArtifactRef,
};
use frankenengine_engine::runtime_explain_views::{
    EXPLAIN_META_CHOSEN_ACTION, EXPLAIN_META_EXPECTED_LOSS, EXPLAIN_META_LANE,
    EXPLAIN_META_LANE_REASON, build_explain_bundle,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use frankenengine_engine::signature_preimage::{SIGNING_KEY_LEN, SigningKey, VerificationKey};
use frankenengine_engine::third_party_verifier::{
    BenchmarkClaimBundle, ClaimedBenchmarkOutcome, THIRD_PARTY_VERIFIER_COMPONENT,
    ThirdPartyVerificationReport, VerificationCheckResult, VerificationVerdict, VerifierEvent,
    render_report_summary, verify_benchmark_claim,
};
use frankenengine_engine::time_travel_debugger::{
    DebuggerEvent, InterpreterStateSnapshot, ReplayStateProducer, RobotSession, TimeTravelDebugger,
};
use frankenengine_engine::ts_normalization::{
    SourceIngestionSummary, prepare_source_entry_for_public_entrypoints,
};
use frankenengine_extension_host::host_io::{
    DenyAllHostIo, HostIoCapability, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
    HostIoProvider, HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript,
};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

const FRANKENCTL_SCHEMA_VERSION: &str = "franken-engine.frankenctl.v1";
const RUN_COMMAND_SCHEMA_VERSION: &str = "franken-engine.frankenctl.run.v2";
const RUN_REPLAY_INPUT_SIGNATURE_DOMAIN: &str = "franken-engine.frankenctl.run-replay-input.v1";
const AGENT_SANDBOX_COMMAND_SCHEMA_VERSION: &str = "franken-engine.frankenctl.agent-sandbox.v2";
const ORCHESTRATION_FAILURE_SCHEMA_VERSION: &str =
    "franken-engine.frankenctl.orchestration-failure.v1";
const FAILED_RUN_REPLAY_INPUT_SIGNATURE_DOMAIN: &str =
    "franken-engine.frankenctl.failed-run-replay-input.v1";
const LOWERING_REJECTION_SCHEMA_VERSION: &str = "franken-engine.frankenctl.lowering-rejection.v1";
const COMPILE_ARTIFACT_SCHEMA_VERSION: &str = "franken-engine.frankenctl.compile-artifact.v1";
const RUN_REPORT_SCHEMA_VERSION: &str = RUN_COMMAND_SCHEMA_VERSION;
const RUN_SOURCE_SCHEMA_VERSION: &str = "franken-engine.frankenctl.run-source.v1";
const RUN_ACTION_DECISION_SCHEMA_VERSION: &str = "franken-engine.frankenctl.run-action-decision.v1";
const RUN_POSTERIOR_SCHEMA_VERSION: &str = "franken-engine.frankenctl.run-posterior.v1";
const RUN_CONTAINMENT_RECEIPT_SCHEMA_VERSION: &str =
    "franken-engine.frankenctl.run-containment-receipt.v1";
const CLAIM_EXPLAINER_SCHEMA_VERSION: &str = "franken-engine.external-trust-claim-explainer.v1";
const CLAIM_MATRIX_SCHEMA_VERSION: &str = "franken-engine.claim-to-proof-matrix.v1";
const DEFAULT_CLAIM_MATRIX_PATH: &str = "docs/claim_to_proof_matrix_v1.json";
const DEFAULT_BEADS_JSONL_PATH: &str = ".beads/issues.jsonl";
const REACT_CLI_CONTRACT_SCHEMA_VERSION: &str = "franken-engine.frankenctl.react-cli-contract.v1";
const REACT_CLI_REPORT_SCHEMA_VERSION: &str = "franken-engine.frankenctl.react-cli-report.v1";
const REACT_DOCTOR_REPORT_SCHEMA_VERSION: &str = "franken-engine.frankenctl.react-doctor.v1";
const REACT_DOCTOR_REPRO_INDEX_SCHEMA_VERSION: &str =
    "franken-engine.frankenctl.react-doctor-repro-index.v1";
const REACT_CAPABILITY_CONTRACT_POLICY_ID: &str = "policy-rgc-react-capability-contract-v1";
const REACT_CAPABILITY_CONTRACT_JSON: &str =
    include_str!("../../../../docs/rgc_react_capability_contract_v1.json");
const CODE_BUNDLE_MISSING_FILE: &str = "FE-TPV-BUNDLE-0001";
const CODE_BUNDLE_PARSE_ERROR: &str = "FE-TPV-BUNDLE-0002";
const CODE_BUNDLE_CONTEXT_MISMATCH: &str = "FE-TPV-BUNDLE-0003";
const CODE_BUNDLE_REMOTE_EXEC: &str = "FE-TPV-BUNDLE-0004";
const CODE_BUNDLE_DIGEST_MISMATCH: &str = "FE-TPV-BUNDLE-0005";
const CODE_BUNDLE_SCHEMA_MISMATCH: &str = "FE-TPV-BUNDLE-0006";
const BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION: &str = "franken-engine.env.v1";
const BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION: &str = "franken-engine.manifest.v1";
const BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION: &str = "franken-engine.repro-lock.v1";
const BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION: &str =
    "franken-engine.benchmark-invocation-manifest.v1";
const COMMAND_MODE_RECEIPT_SCHEMA_VERSION: &str = "franken-engine.command-mode-receipt.v1";
const BENCHMARK_BUNDLE_COMPONENT: &str = "frankenctl_benchmark_bundle";
const BENCHMARK_BUNDLE_CLAIM_ID: &str = "bd-20xc";
const BENCHMARK_BUNDLE_REPO_URL: &str = "https://github.com/Dicklesworthstone/franken_engine";

/// Safely convert a Path to &str, returning an error instead of panicking
fn path_to_str(path: &Path) -> Result<&str, String> {
    path.to_str()
        .ok_or_else(|| format!("Path contains invalid UTF-8 characters: {}", path.display()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CommandSpec {
    Version,
    Help,
    HelpTopic(HelpTopic),
    Compile(CompileArgs),
    Check(CheckArgs),
    Witness(WitnessArgs),
    Onboard(OnboardArgs),
    DiffBehavior(DiffBehaviorArgs),
    Run(Box<RunArgs>),
    EvidenceInit(EvidenceInitArgs),
    AgentSandbox(Box<AgentSandboxArgs>),
    Explain(ExplainArgs),
    Claims(ClaimsArgs),
    Doctor(Box<DoctorArgs>),
    Verify(VerifyArgs),
    Benchmark(BenchmarkArgs),
    Replay(ReplayArgs),
    ReplayDebug(ReplayDebugArgs),
    DifferentialOracle(DifferentialOracleArgs),
    Oracle(OracleArgs),
    React(ReactArgs),
    Gates(GatesArgs),
    Reports(ReportsArgs),
    Test(TestArgs),
    Synth(SynthArgs),
    Orchestrate(OrchestrateArgs),
    Runtime(RuntimeArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelpTopic {
    Compile,
    Check,
    Witness,
    Onboard,
    DiffBehavior,
    Run,
    Evidence,
    AgentSandbox,
    Explain,
    Claims,
    ClaimsExplain,
    Doctor,
    Verify,
    VerifyCompileArtifact,
    VerifyReceipt,
    Benchmark,
    BenchmarkRun,
    BenchmarkCompare,
    BenchmarkScore,
    BenchmarkVerify,
    Replay,
    ReplayRun,
    ReplayDebug,
    DifferentialOracle,
    DifferentialOracleRun,
    DifferentialOraclePerf,
    Oracle,
    OracleRun,
    OracleReport,
    React,
    ReactCompile,
    ReactBuild,
    ReactDoctor,
    ReactContract,
    Gates,
    Reports,
    Test,
    Synth,
    Orchestrate,
    Runtime,
}

impl HelpTopic {
    fn render(self) -> String {
        match self {
            Self::Compile => compile_usage(),
            Self::Check => check_usage(),
            Self::Witness => witness_usage(),
            Self::Onboard => onboard_usage(),
            Self::DiffBehavior => diff_behavior_usage(),
            Self::Run => run_usage(),
            Self::Evidence => evidence_usage(),
            Self::AgentSandbox => agent_sandbox_usage(),
            Self::Explain => explain_usage(),
            Self::Claims => claims_usage(),
            Self::ClaimsExplain => claims_explain_usage(),
            Self::Doctor => doctor_usage(),
            Self::Verify => verify_usage(),
            Self::VerifyCompileArtifact => verify_compile_artifact_usage(),
            Self::VerifyReceipt => verify_receipt_usage(),
            Self::Benchmark => benchmark_usage(),
            Self::BenchmarkRun => benchmark_run_usage(),
            Self::BenchmarkCompare => benchmark_compare_usage(),
            Self::BenchmarkScore => benchmark_score_usage(),
            Self::BenchmarkVerify => benchmark_verify_usage(),
            Self::Replay => replay_usage(),
            Self::ReplayRun => replay_run_usage(),
            Self::ReplayDebug => replay_debug_usage(),
            Self::DifferentialOracle => differential_oracle_usage(),
            Self::DifferentialOracleRun => differential_oracle_run_usage(),
            Self::DifferentialOraclePerf => differential_oracle_perf_usage(),
            Self::Oracle => oracle_usage(),
            Self::OracleRun => oracle_run_usage(),
            Self::OracleReport => oracle_report_usage(),
            Self::React => react_usage(),
            Self::ReactCompile => react_compile_usage(),
            Self::ReactBuild => react_build_usage(),
            Self::ReactDoctor => react_doctor_usage(),
            Self::ReactContract => react_contract_usage(),
            Self::Gates => gates_usage(),
            Self::Reports => reports_usage(),
            Self::Test => test_usage(),
            Self::Synth => synth_usage(),
            Self::Orchestrate => orchestrate_usage(),
            Self::Runtime => runtime_usage(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CompileArgs {
    input: PathBuf,
    out: PathBuf,
    parse_goal: ParseGoal,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    generated_unix_ns: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckOutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckArgs {
    input: PathBuf,
    parse_goal: ParseGoal,
    format: CheckOutputFormat,
    /// Optional bundle directory for `run_manifest.json` + `events.jsonl`.
    out: Option<PathBuf>,
    /// Optional signed Draft PLAS witness for subsequent independent promotion.
    emit_witness: Option<PathBuf>,
    witness_signing_key: Option<PathBuf>,
    witness_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WitnessArgs {
    TrustRoot {
        synthesizer_keys: Vec<String>,
        promotion_keys: Vec<String>,
        quorum: usize,
        out: PathBuf,
    },
    Observe {
        witness: PathBuf,
        input: PathBuf,
        corpus: PathBuf,
        signing_key: PathBuf,
        trust: WitnessTrustArgs,
        candidate_capabilities: Option<BTreeSet<PolicyCapability>>,
        allow_process_shape_reads: bool,
        instruction_budget: Option<u64>,
        max_executions: Option<u64>,
        observations_out: PathBuf,
        out: PathBuf,
    },
    Evaluate {
        witness: PathBuf,
        theorem_input: PathBuf,
        signing_key: PathBuf,
        trust: WitnessTrustArgs,
        out: PathBuf,
    },
    Approve {
        witness: PathBuf,
        theorem_report: PathBuf,
        approval_keys: Vec<PathBuf>,
        trust: WitnessTrustArgs,
        out: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OnboardArgs {
    /// Package directory (entry auto-detected) or an explicit entry file.
    target: PathBuf,
    /// Optional package root override (defaults: dir target → itself; file
    /// target → the file's parent directory).
    root: Option<PathBuf>,
    parse_goal: ParseGoal,
    format: CheckOutputFormat,
    /// Optional bundle directory for `run_manifest.json` + `events.jsonl`.
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffBehaviorArgs {
    before: PathBuf,
    after: PathBuf,
    before_root: Option<PathBuf>,
    after_root: Option<PathBuf>,
    before_label: Option<String>,
    after_label: Option<String>,
    parse_goal: ParseGoal,
    format: CheckOutputFormat,
    /// Optional bundle directory for diff + per-side intake reports.
    out: Option<PathBuf>,
}

const MAX_JS_DATE_EPOCH_MS: i64 = 8_640_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockEpochSelection {
    FixedMs(i64),
    Now,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunArgs {
    input: PathBuf,
    extension_id: String,
    parse_goal: ParseGoal,
    /// `--goal commonjs`: run the entry as a CommonJS module, as Node runs a
    /// `.js` entry outside a "type": "module" package (bd-rff5g): lexical
    /// `require`, `module`, `exports`, `__filename` and `__dirname`, and
    /// relative requires through the authenticated loader.
    commonjs_entry: bool,
    /// `--module-root <dir>`: the directory module loads may not leave
    /// (default: the entry's directory).
    module_root: Option<PathBuf>,
    out: Option<PathBuf>,
    explain: bool,
    explain_out: Option<PathBuf>,
    /// Write the run's recorded nondeterminism trace here (bd-9mr8o), the
    /// exact input `frankenctl replay debug --trace` consumes.
    emit_trace: Option<PathBuf>,
    /// Write the run's unsigned guardplane signal-to-action latency report
    /// here (`bd-9vouw.7` / `FE-CLAIM-012`), keeping wall-clock telemetry
    /// outside the deterministic run report.
    emit_guardplane_latency: Option<PathBuf>,
    /// Collect canonical Tier-R opcode/allocation telemetry in a separate
    /// unsigned file. The selected dispatch mode is retained for replay.
    emit_profile: Option<PathBuf>,
    /// Optional starting virtual wall-clock epoch override (`bd-9vouw.59`).
    clock_epoch: Option<ClockEpochSelection>,
    /// Export public verification material for an operator to retain and pin
    /// separately from the untrusted run report. This does not enroll a key.
    emit_evidence_trust: Option<PathBuf>,
    /// Explicit persistent private key plus an independently pinned public
    /// registry. Arguments retain paths and public coordinates, never seeds.
    evidence_authority: Option<RunEvidenceAuthorityArgs>,
    data_contract: Option<PathBuf>,
    data_contract_purpose: String,
    /// Directory for the E8 certificate bundle (bd-fqlfw.8.3); requires
    /// `--data-contract`.
    certificate_out: Option<PathBuf>,
    /// Optional durable FrankenSQLite control-plane database (`g2vrp.13`).
    state_db: Option<PathBuf>,
    /// Optional signed PLAS `CapabilityWitness` JSON input path (`g2vrp.13`).
    witness: Option<PathBuf>,
    /// Operator-pinned promotion authorities and epoch, never read from a witness.
    witness_trust: Option<WitnessTrustArgs>,
    /// Override the execution-cell close budget for policy testing.
    cell_close_budget_ms: Option<u64>,
    /// Override the interpreter instruction budget (bd-9vouw.6). The
    /// containment default (`ExecutionConfig::deterministic_budget`, 100k)
    /// cannot run ordinary programs; the override is bounded by
    /// [`MAX_RUN_INSTRUCTION_BUDGET`] and recorded for exact replay.
    instruction_budget: Option<u64>,
    /// Override the parser token budget (bd-9vouw.58). The default (65,536)
    /// is below what ordinary packages need (lodash 4.17.21: 121,349
    /// tokens); the override is bounded by [`MAX_RUN_PARSER_TOKEN_COUNT`],
    /// applies to required modules too, and is recorded for exact replay.
    parser_max_token_count: Option<u64>,
    /// Heap, console, and parser limit overrides (bd-9vouw.58).
    limits: ExecutionLimitOverrides,
}

/// Upper bound for `frankenctl run --parser-max-tokens`. The source-byte
/// budget still applies, so this only keeps an operator typo from removing
/// the bound.
const MAX_RUN_PARSER_TOKEN_COUNT: u64 = 1 << 24;

/// Upper bound for `frankenctl run --instruction-budget`. Budget exhaustion
/// stays a typed fail-closed error at any value; this bound only keeps an
/// operator typo from turning a containment budget into an unbounded run.
const MAX_RUN_INSTRUCTION_BUDGET: u64 = 10_000_000_000;
/// Upper bound for `--max-heap-bytes` (64 GiB): a typo guard, like
/// [`MAX_RUN_INSTRUCTION_BUDGET`].
const MAX_RUN_HEAP_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Upper bound for `--max-console-entries`.
const MAX_RUN_CONSOLE_ENTRIES: u64 = 100_000_000;
/// Upper bound for `--max-source-bytes` (256 MiB).
const MAX_RUN_SOURCE_BYTES: u64 = 256 * 1024 * 1024;

/// Resource-limit overrides shared by `run`, `agent-sandbox`, and strict
/// replay (bd-9vouw.58). `None` keeps the containment default. `run` records
/// every override in the report's replay input, so strict replay re-executes
/// under the limits the run had; unset overrides serialize to nothing and
/// earlier reports keep their exact bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ExecutionLimitOverrides {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_heap_objects: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_heap_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_console_entries: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_source_bytes: Option<u64>,
}

impl ExecutionLimitOverrides {
    /// Consume the limit flag at `args[*index]` (and its value). Returns
    /// `Ok(false)` when the flag is not a limit flag.
    fn parse_flag(&mut self, args: &[String], index: &mut usize) -> Result<bool, String> {
        let flag = args[*index].as_str();
        let bounded = |value: u64, max: u64| {
            if value > max {
                Err(format!("{flag} must be at most {max}"))
            } else {
                Ok(value)
            }
        };
        match flag {
            "--max-heap-objects" => {
                let value = parse_positive_u64(&next_arg(args, index, flag)?, flag)?;
                let value = bounded(value, u64::from(u32::MAX))?;
                self.max_heap_objects = Some(u32::try_from(value).unwrap_or(u32::MAX));
            }
            "--max-heap-bytes" => {
                let value = parse_positive_u64(&next_arg(args, index, flag)?, flag)?;
                self.max_heap_bytes = Some(bounded(value, MAX_RUN_HEAP_BYTES)?);
            }
            "--max-console-entries" => {
                let value = parse_positive_u64(&next_arg(args, index, flag)?, flag)?;
                let value = bounded(value, MAX_RUN_CONSOLE_ENTRIES)?;
                self.max_console_entries = Some(usize::try_from(value).unwrap_or(usize::MAX));
            }
            "--max-source-bytes" => {
                let value = parse_positive_u64(&next_arg(args, index, flag)?, flag)?;
                self.max_source_bytes = Some(bounded(value, MAX_RUN_SOURCE_BYTES)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn apply_to_runtime_config(&self, runtime_config: &mut RuntimeConfig) {
        runtime_config.execution.max_heap_objects = self.max_heap_objects;
        runtime_config.execution.max_total_memory_bytes = self.max_heap_bytes;
        runtime_config.execution.max_console_entries = self.max_console_entries;
    }

    /// Parser options for a CLI execution: the library defaults with the
    /// `--max-source-bytes` override. The token budget keeps its default;
    /// `run --parser-max-tokens` raises it.
    fn parser_options(&self) -> ParserOptions {
        let mut options = ParserOptions::default();
        if let Some(max_source_bytes) = self.max_source_bytes {
            options.budget.max_source_bytes = max_source_bytes;
        }
        options
    }
}

/// `frankenctl agent-sandbox` (bd-fqlfw.8.5): run agent-generated code under
/// a manifest-declared tool authority and hand back the certificate bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AgentSandboxArgs {
    manifest: PathBuf,
    input: PathBuf,
    parse_goal: ParseGoal,
    out: Option<PathBuf>,
    /// Export the runtime's public replay trust anchor, including failed runs.
    emit_evidence_trust: Option<PathBuf>,
    data_contract: Option<PathBuf>,
    /// Purpose override; falls back to the manifest purpose, then the
    /// data-contract default purpose.
    purpose: Option<String>,
    /// Directory for the E8 certificate bundle; requires `--data-contract`.
    certificate_out: Option<PathBuf>,
    /// Override the execution-cell close budget for policy testing.
    cell_close_budget_ms: Option<u64>,
    /// Interpreter instruction budget override (bd-9vouw.58); same bound and
    /// semantics as `run --instruction-budget`.
    instruction_budget: Option<u64>,
    /// Heap, console, and parser limit overrides (bd-9vouw.58).
    limits: ExecutionLimitOverrides,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExplainOutputFormat {
    Summary,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExplainArgs {
    input: PathBuf,
    format: ExplainOutputFormat,
    out: Option<PathBuf>,
    /// Directory to emit the full derived view bundle (E3.T4): explain.md,
    /// evidence_graph.json, replay.json, counterfactuals.json, commands.txt,
    /// repro.lock, plus a copy of the index (explain.json).
    emit_bundle: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimsArgs {
    mode: ClaimsMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClaimsMode {
    Explain(ClaimsExplainArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimsExplainArgs {
    claim_id: String,
    matrix: PathBuf,
    beads_jsonl: Option<PathBuf>,
    format: CheckOutputFormat,
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DoctorArgs {
    input: Option<PathBuf>,
    artifact_dir: Option<PathBuf>,
    summary: bool,
    out_dir: Option<PathBuf>,
    workload_id: Option<String>,
    package_name: Option<String>,
    target_platforms: Vec<String>,
    signals: Option<PathBuf>,
    advisories: Option<PathBuf>,
    scenario_report: Option<PathBuf>,
    platform_signals: Option<PathBuf>,
    filter: EvidenceExportFilter,
    redact_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum VerifyArgs {
    CompileArtifact {
        input: PathBuf,
        output: Option<PathBuf>,
    },
    Receipt {
        input: PathBuf,
        receipt_id: String,
        summary: bool,
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkArgs {
    mode: BenchmarkMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BenchmarkMode {
    Run(BenchmarkRunArgs),
    Compare(BenchmarkCompareArgs),
    Score(BenchmarkScoreArgs),
    Verify(BenchmarkVerifyArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkRunArgs {
    run_id: String,
    run_date: String,
    seed: u64,
    out_dir: PathBuf,
    profiles: Vec<ScaleProfile>,
    families: Vec<BenchmarkFamily>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkCompareArgs {
    manifest: PathBuf,
    out_dir: PathBuf,
    run_id: String,
    run_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkScoreArgs {
    input: PathBuf,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    output: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BenchmarkVerifyArgs {
    bundle: PathBuf,
    output: Option<PathBuf>,
    summary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplayArgs {
    trace: PathBuf,
    compare_trace: Option<PathBuf>,
    mode: ReplayMode,
    out: Option<PathBuf>,
    fleet_trace: Option<PathBuf>,
    evidence_trust: Option<ReplayEvidenceTrustArgs>,
    witness_trust: Option<WitnessTrustArgs>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WitnessTrustArgs {
    root: PathBuf,
    expected_digest: String,
    epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplayEvidenceTrustArgs {
    snapshot: PathBuf,
    expected_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RunEvidenceAuthorityArgs {
    key_file: PathBuf,
    producer_id: String,
    trust: ReplayEvidenceTrustArgs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct EvidenceInitArgs {
    producer_id: String,
    key_out: PathBuf,
    trust_out: PathBuf,
    epoch: u64,
}

// This value is private runtime state, not a serializable run configuration.
struct LoadedRunEvidenceAuthority {
    authority: RuntimeEvidenceAuthority,
    snapshot: EvidenceTrustSnapshot,
    digest: String,
}

#[derive(Debug, Serialize)]
struct EvidenceInitOutput {
    schema_version: String,
    producer_id: String,
    key_id: String,
    epoch: u64,
    private_key_path: String,
    trust_snapshot_path: String,
    evidence_trust_snapshot_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReplayDebugArgs {
    trace: PathBuf,
    script: Option<PathBuf>,
    events: Option<PathBuf>,
    state_snapshots: Option<PathBuf>,
    /// Source file to re-execute for on-demand interpreter-state inspection
    /// (bd-fqlfw.3.5.5 / E3.T5d). When set, `inspect` requests for ticks
    /// without a pre-supplied snapshot replay the real interpreter.
    input: Option<PathBuf>,
    /// Parse goal for `--input` (default `script`).
    input_goal: ParseGoal,
    checkpoint_interval: u64,
    mode: ReplayMode,
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DifferentialOracleArgs {
    mode: DifferentialOracleMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DifferentialOracleMode {
    Run(DifferentialOracleRunArgs),
    Perf(DifferentialOraclePerfArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DifferentialOracleRunArgs {
    input: PathBuf,
    case_id: Option<String>,
    timeout_ms: u64,
    out: Option<PathBuf>,
    engine_budget: Option<u64>,
    engine_memory_budget: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DifferentialOraclePerfArgs {
    manifest: PathBuf,
    out: Option<PathBuf>,
    events: Option<PathBuf>,
    warmup: u32,
    samples: u32,
    case_timeout_ms: u64,
    case_timeout_explicit: bool,
    engine_budget: Option<u64>,
    node_bin: Option<String>,
    bun_bin: Option<String>,
    case_filter: Vec<String>,
    tier_control: bool,
}

/// User-facing wrapper over the differential oracle. Where `differential-oracle`
/// is the CI-gate-shaped surface, `oracle` is the operator/frontier-facing
/// surface: it selects engines, emits a content-addressed bundle, renders it,
/// and reports documented exit codes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleArgs {
    mode: OracleMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OracleMode {
    Run(OracleRunArgs),
    Report(OracleReportArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleRunArgs {
    input: PathBuf,
    /// Resolved, deduplicated, canonically-ordered engine selection.
    engines: Vec<DifferentialBackend>,
    case_id: Option<String>,
    timeout_ms: u64,
    engine_budget: Option<u64>,
    engine_memory_budget: Option<u64>,
    node_bin: Option<String>,
    bun_bin: Option<String>,
    /// When set, write a content-addressed oracle-run bundle to this directory.
    bundle: Option<PathBuf>,
    /// When set, also write the raw `DifferentialOracleReport` JSON here.
    out: Option<PathBuf>,
    format: CheckOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OracleReportArgs {
    /// A bundle directory, or a path to its `manifest.json`/`report.json`.
    bundle: PathBuf,
    format: CheckOutputFormat,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReactArgs {
    Compile(ReactCompileArgs),
    Build(ReactBuildArgs),
    Doctor(ReactDoctorArgs),
    Contract(ReactContractArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReactCompileArgs {
    input: PathBuf,
    source_form: ReactSourceForm,
    runtime_mode: Option<ReactRuntimeMode>,
    build_mode: Option<ReactBuildMode>,
    sourcemap: bool,
    out: Option<PathBuf>,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReactBuildArgs {
    entry: PathBuf,
    target: ReactBuildTarget,
    root: Option<PathBuf>,
    out_dir: Option<PathBuf>,
    runtime_mode: ReactRuntimeMode,
    externals: BTreeMap<String, String>,
    out: Option<PathBuf>,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReactDoctorArgs {
    catalog: Option<PathBuf>,
    input: Option<PathBuf>,
    out: Option<PathBuf>,
    summary: bool,
    current_epoch: Option<u64>,
    min_severity: ReactMismatchSeverity,
    include_resolved: bool,
    targets: Vec<ReactComparisonTarget>,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReactContractArgs {
    out: Option<PathBuf>,
    trace_id: String,
    decision_id: String,
    policy_id: String,
}

// New consolidated subcommand groups
#[derive(Debug, Clone, PartialEq, Eq)]
struct GatesArgs {
    mode: GatesMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GatesMode {
    ZeroPlaceholder {
        out_dir: PathBuf,
        waivers: Option<PathBuf>,
    },
    SignatureDrift {
        out_dir: PathBuf,
        config: Option<PathBuf>,
    },
    CompoundingRedTeam {
        out_dir: PathBuf,
        config: Option<PathBuf>,
    },
    ErasureBandwidth {
        out_dir: PathBuf,
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReportsArgs {
    mode: ReportsMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReportsMode {
    ParserOracle {
        partition: OraclePartition,
        gate_mode: OracleGateMode,
        seed: u64,
        fixture_catalog: PathBuf,
        trace_id: Option<String>,
        decision_id: Option<String>,
        policy_id: Option<String>,
        out: Option<PathBuf>,
    },
    LoweringGap {
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TestArgs {
    mode: TestMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TestMode {
    Test262 {
        out_dir: PathBuf,
        suite_path: Option<PathBuf>,
    },
    Lockstep {
        config: Option<PathBuf>,
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SynthArgs {
    mode: SynthMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SynthMode {
    KernelContract { out_dir: PathBuf },
    LawMining { out: Option<PathBuf> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrchestrateArgs {
    mode: OrchestrateMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OrchestrateMode {
    ContextRefactor { out: Option<PathBuf> },
    TailLatency { out_dir: PathBuf },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RuntimeArgs {
    mode: RuntimeMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RuntimeMode {
    Diagnostics {
        input: PathBuf,
        out_dir: Option<PathBuf>,
        summary: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReactSourceForm {
    Jsx,
    Tsx,
    JsxFragment,
}

impl ReactSourceForm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Jsx => "jsx",
            Self::Tsx => "tsx",
            Self::JsxFragment => "jsx-fragment",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReactRuntimeMode {
    Classic,
    Automatic,
    JsxDev,
}

impl ReactRuntimeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Automatic => "automatic",
            Self::JsxDev => "jsx-dev",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReactBuildTarget {
    Ssr,
    Client,
    Hydration,
}

impl ReactBuildTarget {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ssr => "ssr",
            Self::Client => "client",
            Self::Hydration => "hydration",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompileArtifactHashes {
    parse_event_ir: String,
    ir0: String,
    ir1: String,
    ir2: String,
    ir3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompileArtifact {
    schema_version: String,
    generated_unix_ns: u64,
    source_path: String,
    parse_goal: String,
    #[serde(default)]
    source_ingestion: SourceIngestionSummary,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    hashes: CompileArtifactHashes,
    parse_event_ir: ParseEventIr,
    ir0: Ir0Module,
    lowering: LoweringPipelineOutput,
}

#[derive(Debug, Clone, Serialize)]
struct CompileCommandOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    artifact_path: String,
    parse_goal: String,
    source_ingestion: SourceIngestionSummary,
    hashes: CompileArtifactHashes,
    lowering_event_count: usize,
    lowering_witness_count: usize,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct RunCommandOutput {
    schema_version: String,
    extension_id: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    parse_goal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    explain_bundle_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_contract: Option<DataContractRunBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    e8_preflight_receipt: Option<E8RefusalLedgerReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_bundle: Option<CertificateBundleSummary>,
    source_ingestion: SourceIngestionSummary,
    lane: String,
    lane_reason: String,
    containment_action: String,
    execution_value: String,
    expected_loss_millionths: i64,
    instructions_executed: u64,
    evidence_entries: usize,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    evidence_chain_artifact: EvidenceChainArtifact,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    // bd-drb55: the sealed post-execution IR4 witness and its content hash.
    // The hash is also bound into the signed evidence chain (meta key
    // `ir4_witness_hash`), so report-level witness tampering is detectable
    // against the receipt path.
    ir4_witness_hash: String,
    ir4_witness: Ir4Module,
    replay_input: RunReplayInput,
    replay_input_signature: EvidenceSignatureEnvelope,
    console_output: Vec<ConsoleEntry>,
    #[serde(default)]
    dropped_console_entries: u64,
    observability_mode: ObservabilityModeOutput,
}

/// Optional wall-clock telemetry, separate from signed deterministic output.
#[derive(Debug, Serialize)]
struct RunProfileOutput<'a> {
    schema_version: &'static str,
    execution_tier: &'static str,
    execution_status: &'static str,
    extension_id: &'a str,
    trace_id: Option<&'a str>,
    profile: ProfilingReport,
}

/// Deterministic material needed to reproduce a successful `frankenctl run`.
/// The original run signs these bytes in a separate detached envelope; a
/// replay owns a fresh signing key, so the signature is excluded from input
/// comparison. Imported module files are retained separately by the caller.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunReplayInput {
    source: String,
    source_label: String,
    extension_id: String,
    parse_goal: String,
    policy_id: String,
    policy_epoch: u64,
    cell_close_budget_ms: u64,
    /// Preserve the actual authority, including a witness-narrowed run profile.
    /// Older run reports reconstruct the historical CLI profile when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capability_witness: Option<CapabilityWitness>,
    /// Reinstall the original IFC boundary instead of replaying unlabelled input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_contract_ingress: Option<DataContractIfcIngress>,
    /// The sandbox manifest reconstructs both tool grants and guardplane metadata.
    /// Its host root is never opened during replay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_sandbox_manifest: Option<AgentSandboxManifest>,
    /// `--instruction-budget` override used by the run (bd-9vouw.6). Absent
    /// for default-budget runs, so earlier reports keep their exact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instruction_budget: Option<u64>,
    /// `--clock-epoch` override used by the run (`bd-9vouw.59`). Absent when
    /// using the default fixed epoch, so default reports stay byte-identical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_epoch_ms: Option<i64>,
    /// `--parser-max-tokens` override used by the run (bd-9vouw.58); absent
    /// for default-budget runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parser_max_token_count: Option<u64>,
    /// Limit overrides used by the run (bd-9vouw.58); absent when unset.
    #[serde(flatten)]
    limits: ExecutionLimitOverrides,
    /// `--goal commonjs` (bd-rff5g); absent for script and module runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    commonjs_entry: bool,
    /// Profiling executes canonical Tier R. Bind that deterministic choice
    /// without signing wall-clock telemetry or the operator's output path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    profile_execution: bool,
    /// `--module-root` (bd-rff5g); absent when unset. Files the run loaded
    /// are read again on replay, not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    module_root: Option<String>,
    /// Content hashes of consumed module sources and package manifests.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    imported_module_hashes: BTreeMap<String, String>,
    /// New reports commit to the bytes read by the loader, including an empty
    /// dependency set. Historical reports used a whole-directory snapshot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    module_hashes_exact: bool,
    /// Recorded host I/O transcript for deterministic side-effect-free replay
    /// (`[RC-C2]` / `g2vrp.9`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    host_effect_transcript: Vec<(HostIoRequest, HostIoOutcome)>,
    /// Original lowering provenance, bound to the signed input. Restoration is
    /// confined to the CLI's no-live-I/O replay adapter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_io_exception_provenance: Option<HostIoExceptionProvenance>,
    ir3_hash: String,
    randomness_transcript: NondeterminismTrace,
    unsigned_execution_content: UnsignedExecutionContent,
}

impl RunReplayInput {
    fn command_schema_version(&self) -> &'static str {
        if self.agent_sandbox_manifest.is_some() {
            AGENT_SANDBOX_COMMAND_SCHEMA_VERSION
        } else {
            RUN_COMMAND_SCHEMA_VERSION
        }
    }

    fn trace_id_prefix(&self) -> &'static str {
        if self.agent_sandbox_manifest.is_some() {
            "frankenctl-agent-sandbox"
        } else {
            "frankenctl-run"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UnsignedExecutionContent {
    ir4_witness_hash: String,
    ir4_witness: Ir4Module,
    execution_value: String,
    instructions_executed: u64,
    console_output: Vec<ConsoleEntry>,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    dropped_console_entries: u64,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplayableRunReport {
    schema_version: String,
    extension_id: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    parse_goal: String,
    ir4_witness_hash: String,
    ir4_witness: Ir4Module,
    execution_value: String,
    instructions_executed: u64,
    console_output: Vec<ConsoleEntry>,
    #[serde(default)]
    dropped_console_entries: u64,
    replay_input: RunReplayInput,
    // Older reports still support unauthenticated deterministic re-execution,
    // but authenticated replay requires the complete signed input envelope.
    #[serde(default)]
    replay_input_signature: Option<EvidenceSignatureEnvelope>,
    // Decision artifacts, re-derived by re-execution (bd-mpu1z).
    lane: String,
    lane_reason: String,
    containment_action: String,
    expected_loss_millionths: i64,
    evidence_entries: usize,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    // Preserve the exact signed entries and receipt. Authentication must not
    // deserialize a lossy decision-only projection of the recorded evidence.
    evidence_chain_artifact: EvidenceChainArtifact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FailedRunReplayInput {
    source: String,
    source_label: String,
    extension_id: String,
    parse_goal: String,
    policy_id: String,
    policy_epoch: u64,
    cell_close_budget_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    instruction_budget: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    clock_epoch_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parser_max_token_count: Option<u64>,
    #[serde(flatten)]
    limits: ExecutionLimitOverrides,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    commonjs_entry: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    profile_execution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    module_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    denied_capability: Option<String>,
    /// Exact authority and failed execution prefix. Optional fields preserve
    /// the signed encoding of historical capability-denial reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capability_witness: Option<CapabilityWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    data_contract_ingress: Option<DataContractIfcIngress>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_sandbox_manifest: Option<AgentSandboxManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_io_exception_provenance: Option<HostIoExceptionProvenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    execution: Option<FailedExecutionReplayContext>,
}

impl FailedRunReplayInput {
    fn command(&self) -> &'static str {
        if self.agent_sandbox_manifest.is_some() {
            "agent-sandbox"
        } else {
            "run"
        }
    }

    fn trace_id_prefix(&self) -> &'static str {
        if self.agent_sandbox_manifest.is_some() {
            "frankenctl-agent-sandbox"
        } else {
            "frankenctl-run"
        }
    }

    fn outcome(&self) -> Result<&'static str, String> {
        match self.execution.as_ref() {
            Some(execution) => {
                if self.capabilities.is_none() {
                    return Err("failed-run replay is missing its recorded authority".to_string());
                }
                let denied = match &execution.error {
                    InterpreterError::CapabilityDenied { capability } => Some(capability),
                    _ => None,
                };
                if self.denied_capability.as_ref() != denied {
                    return Err("failed-run denial differs from its terminal error".to_string());
                }
                Ok(execution.outcome())
            }
            None if self.denied_capability.is_some() && self.agent_sandbox_manifest.is_none() => {
                Ok("capability_denied")
            }
            None => Err("failed-run replay requires an exact execution prefix".to_string()),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ReplayableFailedRunReport {
    schema_version: String,
    command: String,
    trace_id: String,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(default)]
    classification: Option<String>,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    #[serde(default)]
    evidence_chain_head: Option<String>,
    #[serde(default)]
    committed_evidence_chain: Option<EvidenceChainArtifact>,
    #[serde(default)]
    replay_input: Option<FailedRunReplayInput>,
    #[serde(default)]
    replay_input_signature: Option<EvidenceSignatureEnvelope>,
}

#[derive(Debug, Clone, Serialize)]
struct OrchestrationFailureOutput {
    schema_version: String,
    command: String,
    input_path: String,
    trace_id: String,
    exit_code: i32,
    error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classification: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_write_error: Option<String>,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_next_sequence: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_chain_head: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    committed_evidence_chain: Option<EvidenceChainArtifact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uncommitted_evidence_chain: Option<UncommittedEvidenceChainEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_input: Option<FailedRunReplayInput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_input_signature: Option<EvidenceSignatureEnvelope>,
    observability_mode: ObservabilityModeOutput,
}

/// bd-9vouw.61: `frankenctl run` refused the program while lowering it (an
/// ambient-authority access or an unauthorized information flow), before any
/// execution cell existed. The report records `outcome: rejected_at_lowering`,
/// the violated effect and span, and a signed, hash-chained `SecurityAction`
/// decision artifact anchored in the run's runtime authority.
#[derive(Debug, Clone, Serialize)]
struct LoweringRejectionOutput {
    schema_version: String,
    command: String,
    input_path: String,
    trace_id: String,
    exit_code: i32,
    error: String,
    outcome: String,
    classification: String,
    rejection: LoweringRejection,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    evidence_chain_artifact: EvidenceChainArtifact,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_write_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum LoweringRejection {
    AmbientAuthority {
        accessor: String,
        required_effect: String,
        caller_profile: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        span: Option<frankenengine_engine::ast::SourceSpan>,
    },
    UnauthorizedFlow {
        op_index: usize,
        source_label: String,
        sink_clearance: String,
        detail: String,
    },
}

/// Summary of an emitted E8 certificate bundle (bd-fqlfw.8.3) in the run
/// report: where it landed, its status, and per-file digests.
#[derive(Debug, Clone, Serialize)]
struct CertificateBundleSummary {
    path: String,
    certificate_status: CertificateStatus,
    bundle_content_hash_hex: String,
    evidence_verification_identity: EvidenceVerificationIdentity,
    files: Vec<CertificateBundleFileSummary>,
}

#[derive(Debug, Clone, Serialize)]
struct CertificateBundleFileSummary {
    name: String,
    sha256_hex: String,
}

#[derive(Debug, Clone, Serialize)]
struct CompileArtifactVerificationOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    artifact_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    passed: bool,
    errors: Vec<String>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct ReceiptVerificationCommandOutput {
    #[serde(flatten)]
    verdict: UnifiedReceiptVerificationVerdict,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkCommandOutput {
    schema_version: String,
    measured_surface: String,
    js_runtime_execution_included: bool,
    run_id: String,
    run_date: String,
    seed: u64,
    blocked: bool,
    total_operations: u64,
    total_duration_us: u64,
    invariant_violations: u64,
    profiles: Vec<String>,
    families: Vec<String>,
    artifacts: BenchmarkArtifactPaths,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkCompareCommandOutput {
    schema_version: String,
    run_id: String,
    run_date: String,
    case_count: usize,
    runtime_result_count: usize,
    artifacts: BenchmarkArtifactPaths,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkScoreCommandOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    score_vs_node: f64,
    score_vs_bun: f64,
    publish_allowed: bool,
    blockers: Vec<String>,
    output: Option<String>,
    bundle: Option<String>,
    bundle_env_path: Option<String>,
    benchmark_invocation_manifest_path: Option<String>,
    command_mode_receipt_path: Option<String>,
    runtime: BenchmarkBundleRuntime,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkVerificationCommandOutput {
    #[serde(flatten)]
    report: ThirdPartyVerificationReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct BenchmarkArtifactPaths {
    run_manifest: String,
    evidence_jsonl: String,
    events_jsonl: String,
    commands_txt: String,
    benchmark_env_manifest: String,
    raw_results_archive: String,
    summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleEnv {
    schema_version: String,
    schema_hash: String,
    captured_at_utc: String,
    project: BenchmarkBundleProject,
    host: BenchmarkBundleHost,
    toolchain: BenchmarkBundleToolchain,
    runtime: BenchmarkBundleRuntime,
    policy: BenchmarkBundlePolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleProject {
    name: String,
    repo_url: String,
    commit: String,
    dirty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleHost {
    os: String,
    kernel: String,
    arch: String,
    cpu_model: String,
    cpu_cores_logical: u64,
    memory_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleToolchain {
    rustup_toolchain: String,
    rustc: String,
    cargo: String,
    llvm: String,
    target_triple: String,
    profile: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleRuntime {
    mode: String,
    lane: String,
    safe_mode_enabled: bool,
    feature_flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ObservabilityModeOutput {
    mode_id: String,
    capture_semantics: String,
    lossless: bool,
}

fn benchmark_bundle_runtime() -> BenchmarkBundleRuntime {
    BenchmarkBundleRuntime {
        mode: "deterministic-score".to_string(),
        lane: "publication_gate".to_string(),
        safe_mode_enabled: true,
        feature_flags: vec!["benchmark-score-cli".to_string()],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundlePolicy {
    policy_id: String,
    policy_digest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkInvocationManifest {
    schema_version: String,
    schema_hash: String,
    invocation_id: String,
    generated_at_utc: String,
    command: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    input_path: String,
    requested_output_path: String,
    bundle_root: String,
    artifacts: BenchmarkInvocationArtifacts,
    runtime: BenchmarkBundleRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkInvocationArtifacts {
    canonical_results: String,
    env: String,
    bundle_manifest: String,
    commands_transcript: String,
    repro_lock: String,
    command_mode_receipt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandModeReceipt {
    schema_version: String,
    schema_hash: String,
    receipt_id: String,
    generated_at_utc: String,
    command: String,
    command_family: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    bundle_root: String,
    env_path: String,
    manifest_id: String,
    runtime: BenchmarkBundleRuntime,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleManifest {
    schema_version: String,
    schema_hash: String,
    manifest_id: String,
    generated_at_utc: String,
    claim: BenchmarkBundleClaimMetadata,
    source_revision: BenchmarkBundleSourceRevision,
    provenance: BenchmarkBundleProvenance,
    artifacts: BenchmarkBundleArtifactsCatalog,
    inputs: Vec<BenchmarkBundleArtifactDigest>,
    outputs: Vec<BenchmarkBundleArtifactDigest>,
    canonicalization: BenchmarkBundleCanonicalization,
    validation: BenchmarkBundleValidation,
    retention: BenchmarkBundleRetention,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleClaimMetadata {
    claim_id: String,
    #[serde(rename = "class")]
    claim_class: String,
    statement: String,
    status: String,
    bundle_root: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleSourceRevision {
    repo: String,
    branch: String,
    commit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleProvenance {
    trace_id: String,
    decision_id: String,
    policy_id: String,
    replay_pointer: String,
    evidence_pointer: String,
    #[serde(default)]
    receipt_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleArtifactsCatalog {
    env: BenchmarkBundleArtifactDigest,
    lock: BenchmarkBundleArtifactDigest,
    commands: BenchmarkBundleArtifactDigest,
    results: BenchmarkBundleArtifactDigest,
    benchmark_invocation_manifest: BenchmarkBundleArtifactDigest,
    command_mode_receipt: BenchmarkBundleArtifactDigest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleArtifactDigest {
    path: String,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleCanonicalization {
    format: String,
    key_order: String,
    newline: String,
    hash_algorithm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleValidation {
    validator: String,
    error_taxonomy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleRetention {
    min_days: u64,
    high_impact_min_days: u64,
    rotation_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleReproLock {
    schema_version: String,
    schema_hash: String,
    generated_at_utc: String,
    lock_id: String,
    manifest_id: String,
    source_commit: String,
    determinism: BenchmarkBundleDeterminism,
    commands: Vec<String>,
    inputs: Vec<BenchmarkBundleMaterializedFile>,
    expected_outputs: Vec<BenchmarkBundleMaterializedFile>,
    replay: BenchmarkBundleReplay,
    verification: BenchmarkBundleVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleDeterminism {
    allow_network: bool,
    allow_wall_clock: bool,
    allow_randomness: bool,
    max_clock_skew_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleMaterializedFile {
    path: String,
    sha256: String,
    bytes: u64,
    kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleReplay {
    trace_id: String,
    decision_id: String,
    policy_id: String,
    replay_pointer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BenchmarkBundleVerification {
    command: String,
    expected_verdict: String,
}

#[derive(Debug, Clone)]
struct BenchmarkBundleRepoState {
    branch: String,
    commit: String,
    dirty: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ReplayCommandOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    trace_path: String,
    mode: String,
    session_id: String,
    event_count: usize,
    replayed_events: u64,
    divergence_count: usize,
    critical_divergences: usize,
    complete: bool,
    replay_kind: String,
    /// True only after verification against the independently pinned runtime
    /// trust snapshot. Deterministic re-execution alone does not authenticate.
    evidence_authenticated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ir3_hash_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsigned_execution_content_match: Option<bool>,
    /// Exact terminal error and observed prefix; a failed execution does not
    /// produce or certify a successful IR4 witness.
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_execution_content_match: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    randomness_transcript_match: Option<bool>,
    /// Re-executed decisions equal the reported ones (bd-mpu1z).
    #[serde(skip_serializing_if = "Option::is_none")]
    decisions_match: Option<bool>,
    /// Original per-node trace identities and witnesses bound by fleet replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_nodes: Option<Vec<FleetNodeProvenance>>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct DoctorSignalCounts {
    external_signals: usize,
    compatibility_signals: usize,
    platform_signals: usize,
}

#[derive(Debug, Clone, Serialize)]
struct DoctorCommandOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    input_path: String,
    workload_id: String,
    package_name: String,
    target_platforms: Vec<String>,
    preflight_verdict: String,
    readiness: String,
    remediation_effort: String,
    rollout_recommendation: String,
    blocked: bool,
    signal_counts: DoctorSignalCounts,
    output_dir: Option<String>,
    preflight: PreflightDoctorOutput,
    onboarding_scorecard: OnboardingScorecardOutput,
    rollout_decision: RolloutDecisionArtifactOutput,
    artifact_bundle: Option<DoctorArtifactBundleStatus>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct DoctorArtifactBundleStatus {
    bundle_dir: String,
    input_path: Option<String>,
    manifest_path: String,
    manifest_present: bool,
    manifest_valid_json: bool,
    manifest_schema_version: Option<String>,
    artifact_paths: BTreeMap<String, Vec<String>>,
    events_path: String,
    events_present: bool,
    events_valid_jsonl: bool,
    event_count: usize,
    step_logs_dir: String,
    step_logs_present: bool,
    step_log_count: usize,
    complete: bool,
    diagnostics: Vec<DoctorArtifactBundleDiagnostic>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
struct DoctorArtifactBundleDiagnostic {
    severity: String,
    code: String,
    path: String,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ReactCapabilityContract {
    schema_version: String,
    bead_id: String,
    policy_id: String,
    product_surfaces: Vec<ReactProductSurface>,
    capability_rows: Vec<ReactCapabilityRow>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReactProductSurface {
    surface_bead: String,
    name: String,
    ship_status: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ReactCapabilityRow {
    capability_id: String,
    source_form: String,
    runtime_mode: String,
    entry_surface: String,
    support_status: String,
    owning_implementation_bead: String,
    parity_gate_bead: String,
    product_surface_bead: String,
    verification_lane: String,
    required_artifacts: Vec<String>,
    user_visible_diagnostic: ReactUserVisibleDiagnostic,
    unsupported_surface_policy: ReactUnsupportedSurfacePolicy,
}

#[derive(Debug, Clone, Deserialize)]
struct ReactUserVisibleDiagnostic {
    error_code: String,
    diagnostic_surface: String,
    message_template: String,
    remediation_bead: String,
}

#[derive(Debug, Clone, Deserialize)]
struct ReactUnsupportedSurfacePolicy {
    fallback_mode: String,
    waiver_required: bool,
    max_waiver_age_hours: u64,
    user_visible_diagnostics_required: bool,
    target_milestone: String,
    claim_language_state: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliContractOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    capability_contract_schema_version: String,
    capability_contract_bead: String,
    capability_contract_policy_id: String,
    commands: Vec<ReactCliCommandContract>,
    compile_capabilities: Vec<ReactCliCapabilitySummary>,
    build_capabilities: Vec<ReactCliCapabilitySummary>,
    product_surfaces: Vec<ReactCliProductSurface>,
    output: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliCommandContract {
    name: String,
    output_schema_version: String,
    behavior: String,
    usage: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliCapabilitySummary {
    capability_id: String,
    support_status: String,
    source_form: Option<String>,
    runtime_mode: Option<String>,
    build_target: Option<String>,
    error_code: String,
    diagnostic_surface: String,
    message_template: String,
    fallback_mode: String,
    claim_language_state: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliProductSurface {
    surface_bead: String,
    name: String,
    ship_status: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliReportOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    command: String,
    support_status: String,
    shipped: bool,
    blocked: bool,
    capability_id: String,
    request: ReactCliRequest,
    diagnostic: ReactCliDiagnostic,
    required_artifacts: Vec<String>,
    compilation: Option<ReactCliCompilationOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    build: Option<ReactClientBuild>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssr_build: Option<ReactSsrBuild>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hydration_build: Option<ReactHydrationBuild>,
    #[serde(skip_serializing_if = "Option::is_none")]
    build_directory: Option<String>,
    output: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliCompilationOutput {
    language: String,
    runtime_mode: String,
    generated_code: String,
    source_map: Option<String>,
    input_hash: String,
    generated_code_hash: String,
    config_hash: String,
    feature_families: Vec<String>,
    transform_counts: BTreeMap<String, u32>,
    receipt: ReactCliCompilationReceiptOutput,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliCompilationReceiptOutput {
    schema_version: String,
    component: String,
    input_hash: String,
    output_hash: String,
    config_hash: String,
    process_hash: String,
}

#[derive(Debug, Clone, Serialize)]
struct ReactDoctorCommandOutput {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    command: String,
    input_catalog_path: String,
    catalog_schema_version: String,
    catalog_bead_id: String,
    catalog_policy_id: String,
    catalog_hash: ContentHash,
    catalog_epoch: SecurityEpoch,
    entries_analyzed: usize,
    blocked: bool,
    ready: bool,
    report: ReactDoctorReport,
    preflight: ReactPreflightResult,
    support_bundle: ReactSupportBundle,
    support_repro_index: ReactDoctorReproIndex,
    output: Option<String>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct ReactDoctorReproIndex {
    schema_version: String,
    trace_id: String,
    decision_id: String,
    policy_id: String,
    entry_count: usize,
    entries: Vec<ReactDoctorReproEntry>,
}

#[derive(Debug, Clone, Serialize)]
struct ReactDoctorReproEntry {
    entry_id: String,
    domain: String,
    severity: String,
    target: String,
    remediation_status: String,
    reproduction: String,
    advisory: String,
    verified_epoch: u64,
    tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliRequest {
    input_path: String,
    source_form: Option<String>,
    runtime_mode: Option<String>,
    build_target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ReactCliDiagnostic {
    error_code: String,
    diagnostic_surface: String,
    message: String,
    remediation_bead: String,
    fallback_mode: String,
    waiver_required: bool,
    max_waiver_age_hours: u64,
    user_visible_diagnostics_required: bool,
    target_milestone: String,
    claim_language_state: String,
    owning_implementation_bead: String,
    parity_gate_bead: String,
    product_surface_bead: String,
    verification_lane: String,
}

fn main() {
    let code = match run(env::args().skip(1).collect()) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            2
        }
    };
    std::process::exit(code);
}

fn run(raw_args: Vec<String>) -> Result<i32, String> {
    let invocation_trace_id = default_run_id("frankenctl");
    let command = parse_command(&raw_args).map_err(|error| {
        format_cli_error(
            invocation_trace_id.as_str(),
            "parse",
            error.as_str(),
            "Run `frankenctl --help` for full command usage and required arguments.",
        )
    })?;
    let command_name = command_label(&command);
    let remediation = command_remediation(command_name);

    let outcome = match command {
        CommandSpec::Version => {
            println!("frankenctl {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        CommandSpec::Help => {
            println!("{}", usage());
            Ok(0)
        }
        CommandSpec::HelpTopic(topic) => {
            println!("{}", topic.render());
            Ok(0)
        }
        CommandSpec::Compile(args) => execute_compile(args),
        CommandSpec::Check(args) => execute_check(args),
        CommandSpec::Witness(args) => execute_witness(args),
        CommandSpec::Onboard(args) => execute_onboard(args),
        CommandSpec::DiffBehavior(args) => execute_diff_behavior(args),
        CommandSpec::Run(args) => execute_run(*args),
        CommandSpec::EvidenceInit(args) => execute_evidence_init(args),
        CommandSpec::AgentSandbox(args) => execute_agent_sandbox(*args),
        CommandSpec::Explain(args) => execute_explain(args),
        CommandSpec::Claims(args) => execute_claims(args),
        CommandSpec::Doctor(args) => execute_doctor(*args),
        CommandSpec::Verify(args) => execute_verify(args),
        CommandSpec::Benchmark(args) => execute_benchmark(args),
        CommandSpec::Replay(args) => execute_replay(args),
        CommandSpec::ReplayDebug(args) => execute_replay_debug(args),
        CommandSpec::DifferentialOracle(args) => execute_differential_oracle(args),
        CommandSpec::Oracle(args) => execute_oracle(args),
        CommandSpec::React(args) => execute_react(args),
        CommandSpec::Gates(args) => execute_gates(args),
        CommandSpec::Reports(args) => execute_reports(args),
        CommandSpec::Test(args) => execute_test(args),
        CommandSpec::Synth(args) => execute_synth(args),
        CommandSpec::Orchestrate(args) => execute_orchestrate(args),
        CommandSpec::Runtime(args) => execute_runtime(args),
    };

    outcome.map_err(|error| {
        format_cli_error(
            invocation_trace_id.as_str(),
            command_name,
            error.as_str(),
            remediation,
        )
    })
}

fn parse_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::Help);
    }
    match args[0].as_str() {
        "help" => parse_help_command(&args[1..]),
        "--help" | "-h" => Ok(CommandSpec::Help),
        "version" => Ok(CommandSpec::Version),
        "compile" => parse_compile_command(&args[1..]),
        "check" => parse_check_command(&args[1..]),
        "witness" => parse_witness_command(&args[1..]),
        "onboard" => parse_onboard_command(&args[1..]),
        "diff-behavior" => parse_diff_behavior_command(&args[1..]),
        "run" => parse_run_command(&args[1..]),
        "evidence" => parse_evidence_command(&args[1..]),
        "agent-sandbox" => parse_agent_sandbox_command(&args[1..]),
        "explain" => parse_explain_command(&args[1..]),
        "claims" => parse_claims_command(&args[1..]),
        "doctor" => parse_doctor_command(&args[1..]),
        "verify" => parse_verify_command(&args[1..]),
        "benchmark" => parse_benchmark_command(&args[1..]),
        "replay" => parse_replay_command(&args[1..]),
        "differential-oracle" => parse_differential_oracle_command(&args[1..]),
        "oracle" => parse_oracle_command(&args[1..]),
        "react" => parse_react_command(&args[1..]),
        "gates" => parse_gates_command(&args[1..]),
        "reports" => parse_reports_command(&args[1..]),
        "test" => parse_test_command(&args[1..]),
        "synth" => parse_synth_command(&args[1..]),
        "orchestrate" => parse_orchestrate_command(&args[1..]),
        "runtime" => parse_runtime_command(&args[1..]),
        other => Err(format!("unknown command `{other}`\n\n{}", usage())),
    }
}

fn parse_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::Help);
    }

    match args[0].as_str() {
        "compile" => parse_leaf_help_topic("compile", HelpTopic::Compile, &args[1..]),
        "check" => parse_leaf_help_topic("check", HelpTopic::Check, &args[1..]),
        "witness" => {
            let rest = if args.get(1).is_some_and(|value| {
                matches!(value.as_str(), "trust-root" | "evaluate" | "approve")
            }) {
                &args[2..]
            } else {
                &args[1..]
            };
            parse_leaf_help_topic("witness", HelpTopic::Witness, rest)
        }
        "onboard" => parse_leaf_help_topic("onboard", HelpTopic::Onboard, &args[1..]),
        "diff-behavior" => {
            parse_leaf_help_topic("diff-behavior", HelpTopic::DiffBehavior, &args[1..])
        }
        "run" => parse_leaf_help_topic("run", HelpTopic::Run, &args[1..]),
        "evidence" => {
            let rest = if args.get(1).is_some_and(|value| value == "init") {
                &args[2..]
            } else {
                &args[1..]
            };
            parse_leaf_help_topic("evidence init", HelpTopic::Evidence, rest)
        }
        "agent-sandbox" => {
            parse_leaf_help_topic("agent-sandbox", HelpTopic::AgentSandbox, &args[1..])
        }
        "explain" => parse_leaf_help_topic("explain", HelpTopic::Explain, &args[1..]),
        "claims" => parse_claims_help_command(&args[1..]),
        "doctor" => parse_leaf_help_topic("doctor", HelpTopic::Doctor, &args[1..]),
        "verify" => parse_verify_help_command(&args[1..]),
        "benchmark" => parse_benchmark_help_command(&args[1..]),
        "replay" => parse_replay_help_command(&args[1..]),
        "differential-oracle" => parse_differential_oracle_help_command(&args[1..]),
        "oracle" => parse_oracle_help_command(&args[1..]),
        "react" => parse_react_help_command(&args[1..]),
        "gates" => parse_leaf_help_topic("gates", HelpTopic::Gates, &args[1..]),
        "reports" => parse_leaf_help_topic("reports", HelpTopic::Reports, &args[1..]),
        "test" => parse_leaf_help_topic("test", HelpTopic::Test, &args[1..]),
        "synth" => parse_leaf_help_topic("synth", HelpTopic::Synth, &args[1..]),
        "orchestrate" => parse_leaf_help_topic("orchestrate", HelpTopic::Orchestrate, &args[1..]),
        "runtime" => parse_leaf_help_topic("runtime", HelpTopic::Runtime, &args[1..]),
        other => Err(format!(
            "unknown help topic `{other}` (expected compile|check|witness|onboard|diff-behavior|run|evidence|agent-sandbox|explain|claims|doctor|verify|benchmark|replay|differential-oracle|oracle|react|gates|reports|test|synth|orchestrate|runtime)"
        )),
    }
}

fn parse_claims_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Claims));
    }
    match args[0].as_str() {
        "explain" => parse_leaf_help_topic("claims explain", HelpTopic::ClaimsExplain, &args[1..]),
        other => Err(format!("unknown claims help topic `{other}`")),
    }
}

fn parse_leaf_help_topic(
    command: &str,
    topic: HelpTopic,
    args: &[String],
) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(topic));
    }

    Err(format!(
        "`help {command}` does not accept subtopic `{}`",
        args[0]
    ))
}

fn parse_verify_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Verify));
    }

    match args[0].as_str() {
        "compile-artifact" => parse_leaf_help_topic(
            "verify compile-artifact",
            HelpTopic::VerifyCompileArtifact,
            &args[1..],
        ),
        "receipt" => parse_leaf_help_topic("verify receipt", HelpTopic::VerifyReceipt, &args[1..]),
        other => Err(format!(
            "unknown verify help topic `{other}` (expected compile-artifact|receipt)"
        )),
    }
}

fn parse_benchmark_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Benchmark));
    }

    match args[0].as_str() {
        "run" => parse_leaf_help_topic("benchmark run", HelpTopic::BenchmarkRun, &args[1..]),
        "compare" => {
            parse_leaf_help_topic("benchmark compare", HelpTopic::BenchmarkCompare, &args[1..])
        }
        "score" => parse_leaf_help_topic("benchmark score", HelpTopic::BenchmarkScore, &args[1..]),
        "verify" => {
            parse_leaf_help_topic("benchmark verify", HelpTopic::BenchmarkVerify, &args[1..])
        }
        other => Err(format!(
            "unknown benchmark help topic `{other}` (expected run|compare|score|verify)"
        )),
    }
}

fn parse_replay_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Replay));
    }

    match args[0].as_str() {
        "run" => parse_leaf_help_topic("replay run", HelpTopic::ReplayRun, &args[1..]),
        "debug" => parse_leaf_help_topic("replay debug", HelpTopic::ReplayDebug, &args[1..]),
        other => Err(format!(
            "unknown replay help topic `{other}` (expected run|debug)"
        )),
    }
}

fn parse_differential_oracle_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOracle));
    }

    match args[0].as_str() {
        "run" => parse_leaf_help_topic(
            "differential-oracle run",
            HelpTopic::DifferentialOracleRun,
            &args[1..],
        ),
        "perf" => parse_leaf_help_topic(
            "differential-oracle perf",
            HelpTopic::DifferentialOraclePerf,
            &args[1..],
        ),
        other => Err(format!(
            "unknown differential-oracle help topic `{other}` (expected run|perf)"
        )),
    }
}

fn parse_oracle_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Oracle));
    }

    match args[0].as_str() {
        "run" => parse_leaf_help_topic("oracle run", HelpTopic::OracleRun, &args[1..]),
        "report" => parse_leaf_help_topic("oracle report", HelpTopic::OracleReport, &args[1..]),
        other => Err(format!(
            "unknown oracle help topic `{other}` (expected run|report)"
        )),
    }
}

fn parse_react_help_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h") {
        return Ok(CommandSpec::HelpTopic(HelpTopic::React));
    }

    match args[0].as_str() {
        "compile" => parse_leaf_help_topic("react compile", HelpTopic::ReactCompile, &args[1..]),
        "build" => parse_leaf_help_topic("react build", HelpTopic::ReactBuild, &args[1..]),
        "doctor" => parse_leaf_help_topic("react doctor", HelpTopic::ReactDoctor, &args[1..]),
        "contract" => parse_leaf_help_topic("react contract", HelpTopic::ReactContract, &args[1..]),
        other => Err(format!(
            "unknown react help topic `{other}` (expected compile|build|doctor|contract)"
        )),
    }
}

fn parse_compile_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Compile));
    }

    let mut input: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut goal = ParseGoal::Script;
    let mut trace_id = "trace-frankenctl-compile".to_string();
    let mut decision_id = "decision-frankenctl-compile".to_string();
    let mut policy_id = "frankenctl.compile.v1".to_string();
    let mut generated_unix_ns = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--goal" => goal = parse_goal(&next_arg(args, &mut index, "--goal")?)?,
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            "--generated-unix-ns" => {
                generated_unix_ns = Some(parse_u64(
                    &next_arg(args, &mut index, "--generated-unix-ns")?,
                    "--generated-unix-ns",
                )?)
            }
            flag => return Err(format!("unknown compile flag `{flag}`")),
        }
        index += 1;
    }

    let input = input.ok_or_else(|| "compile requires --input <path>".to_string())?;
    let out = out.ok_or_else(|| "compile requires --out <path>".to_string())?;

    Ok(CommandSpec::Compile(CompileArgs {
        input,
        out,
        parse_goal: goal,
        trace_id,
        decision_id,
        policy_id,
        generated_unix_ns,
    }))
}

fn parse_witness_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Witness));
    }
    let subcommand = args[0].as_str();
    if !matches!(
        subcommand,
        "trust-root" | "observe" | "evaluate" | "approve"
    ) {
        return Err(format!("unknown witness command `{subcommand}`"));
    }
    let mut synthesizer_keys = Vec::new();
    let mut promotion_keys = Vec::new();
    let mut quorum = None;
    let mut witness = None;
    let mut input = None;
    let mut corpus = None;
    let mut candidate_capabilities: Option<BTreeSet<PolicyCapability>> = None;
    let mut allow_process_shape_reads = false;
    let mut instruction_budget = None;
    let mut max_executions = None;
    let mut observations_out = None;
    let mut theorem_input = None;
    let mut theorem_report = None;
    let mut signing_key = None;
    let mut approval_keys = Vec::new();
    let mut root = None;
    let mut expected_digest = None;
    let mut epoch = None;
    let mut out = None;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--synthesizer-key" if subcommand == "trust-root" => {
                synthesizer_keys.push(next_arg(args, &mut index, "--synthesizer-key")?);
            }
            "--promotion-key" if subcommand == "trust-root" => {
                promotion_keys.push(next_arg(args, &mut index, "--promotion-key")?);
            }
            "--quorum" if subcommand == "trust-root" => {
                let value =
                    parse_positive_u64(&next_arg(args, &mut index, "--quorum")?, "--quorum")?;
                quorum = Some(usize::try_from(value).map_err(|_| "--quorum is too large")?);
            }
            "--witness" if subcommand != "trust-root" => {
                witness = Some(PathBuf::from(next_arg(args, &mut index, "--witness")?));
            }
            "--input" if subcommand == "observe" => {
                input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?));
            }
            "--corpus" if subcommand == "observe" => {
                corpus = Some(PathBuf::from(next_arg(args, &mut index, "--corpus")?));
            }
            "--candidate-capability" if subcommand == "observe" => {
                let tag = next_arg(args, &mut index, "--candidate-capability")?;
                if !RuntimeCapability::ALL
                    .iter()
                    .any(|capability| capability.to_string() == tag)
                {
                    return Err(format!("unknown canonical runtime capability `{tag}`"));
                }
                candidate_capabilities
                    .get_or_insert_with(BTreeSet::new)
                    .insert(PolicyCapability::new(tag));
            }
            "--allow-process-shape-reads" if subcommand == "observe" => {
                allow_process_shape_reads = true;
            }
            "--instruction-budget" if subcommand == "observe" => {
                instruction_budget = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--instruction-budget")?,
                    "--instruction-budget",
                )?);
            }
            "--max-executions" if subcommand == "observe" => {
                max_executions = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--max-executions")?,
                    "--max-executions",
                )?);
            }
            "--observations-out" if subcommand == "observe" => {
                observations_out = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--observations-out",
                )?));
            }
            "--theorem-input" if subcommand == "evaluate" => {
                theorem_input = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--theorem-input",
                )?));
            }
            "--theorem-report" if subcommand == "approve" => {
                theorem_report = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--theorem-report",
                )?));
            }
            "--signing-key" if matches!(subcommand, "observe" | "evaluate") => {
                signing_key = Some(PathBuf::from(next_arg(args, &mut index, "--signing-key")?));
            }
            "--approval-key" if subcommand == "approve" => {
                approval_keys.push(PathBuf::from(next_arg(args, &mut index, "--approval-key")?));
            }
            "--witness-trust-root" if subcommand != "trust-root" => {
                root = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--witness-trust-root",
                )?));
            }
            "--expected-witness-trust-digest" if subcommand != "trust-root" => {
                expected_digest = Some(parse_expected_trust_digest(&next_arg(
                    args,
                    &mut index,
                    "--expected-witness-trust-digest",
                )?)?);
            }
            "--witness-epoch" if subcommand != "trust-root" => {
                epoch = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--witness-epoch")?,
                    "--witness-epoch",
                )?);
            }
            "--out" => {
                out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?));
            }
            flag => return Err(format!("unknown witness {subcommand} flag `{flag}`")),
        }
        index += 1;
    }
    let out = out.ok_or_else(|| "witness commands require --out <new-file.json>".to_string())?;
    if subcommand == "trust-root" {
        if synthesizer_keys.is_empty() || promotion_keys.is_empty() {
            return Err(
                "trust-root requires explicit --synthesizer-key and --promotion-key public keys"
                    .to_string(),
            );
        }
        return Ok(CommandSpec::Witness(WitnessArgs::TrustRoot {
            synthesizer_keys,
            promotion_keys,
            quorum: quorum.ok_or_else(|| "trust-root requires --quorum <n>".to_string())?,
            out,
        }));
    }
    let witness =
        witness.ok_or_else(|| "witness command requires --witness <candidate.json>".to_string())?;
    let trust = parse_witness_trust_args(root, expected_digest, epoch)?.ok_or_else(|| {
        "witness command requires the independently pinned root and epoch flags".to_string()
    })?;
    let command = if subcommand == "observe" {
        let observations_out = observations_out.ok_or_else(|| {
            "observe requires --observations-out <new-transcript.json>".to_string()
        })?;
        if observations_out == out {
            return Err(
                "observe requires distinct witness and observation output paths".to_string(),
            );
        }
        WitnessArgs::Observe {
            witness,
            input: input.ok_or_else(|| "observe requires --input <source.js>".to_string())?,
            corpus: corpus.ok_or_else(|| "observe requires --corpus <cases.json>".to_string())?,
            signing_key: signing_key
                .ok_or_else(|| "observe requires --signing-key <private.seed>".to_string())?,
            trust,
            candidate_capabilities,
            allow_process_shape_reads,
            instruction_budget,
            max_executions,
            observations_out,
            out,
        }
    } else if subcommand == "evaluate" {
        WitnessArgs::Evaluate {
            witness,
            theorem_input: theorem_input
                .ok_or_else(|| "evaluate requires --theorem-input <model.json>".to_string())?,
            signing_key: signing_key
                .ok_or_else(|| "evaluate requires --signing-key <private.seed>".to_string())?,
            trust,
            out,
        }
    } else {
        if approval_keys.is_empty() {
            return Err(
                "approve requires at least one explicit --approval-key <private.seed>".to_string(),
            );
        }
        WitnessArgs::Approve {
            witness,
            theorem_report: theorem_report.ok_or_else(|| {
                "approve requires --theorem-report <signed-report.json>".to_string()
            })?,
            approval_keys,
            trust,
            out,
        }
    };
    Ok(CommandSpec::Witness(command))
}

fn parse_check_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Check));
    }

    let mut input: Option<PathBuf> = None;
    let mut goal = ParseGoal::Script;
    let mut format = CheckOutputFormat::Human;
    let mut out: Option<PathBuf> = None;
    let mut emit_witness: Option<PathBuf> = None;
    let mut witness_signing_key: Option<PathBuf> = None;
    let mut witness_epoch: Option<u64> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--goal" => goal = parse_goal(&next_arg(args, &mut index, "--goal")?)?,
            "--format" => {
                format = parse_check_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--emit-witness" => {
                emit_witness = Some(PathBuf::from(next_arg(args, &mut index, "--emit-witness")?))
            }
            "--witness-signing-key" => {
                witness_signing_key = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--witness-signing-key",
                )?));
            }
            "--witness-epoch" => {
                witness_epoch = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--witness-epoch")?,
                    "--witness-epoch",
                )?);
            }
            value if !value.starts_with("--") && input.is_none() => {
                input = Some(PathBuf::from(value));
            }
            flag => return Err(format!("unknown check flag `{flag}`")),
        }
        index += 1;
    }

    let input = input.ok_or_else(|| "check requires <file> or --input <path>".to_string())?;
    if emit_witness.is_some() != witness_signing_key.is_some()
        || emit_witness.is_some() != witness_epoch.is_some()
    {
        return Err("witness synthesis requires --emit-witness, --witness-signing-key, and --witness-epoch together; the result is a Draft requiring independent promotion".to_string());
    }

    Ok(CommandSpec::Check(CheckArgs {
        input,
        parse_goal: goal,
        format,
        out,
        emit_witness,
        witness_signing_key,
        witness_epoch,
    }))
}

fn parse_check_output_format(value: &str) -> Result<CheckOutputFormat, String> {
    match value {
        "human" | "text" => Ok(CheckOutputFormat::Human),
        "json" => Ok(CheckOutputFormat::Json),
        other => Err(format!(
            "unknown check --format `{other}` (expected human|json)"
        )),
    }
}

fn parse_onboard_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Onboard));
    }

    let mut target: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    // Packages are ES-module graphs; default the analysis goal to `module`.
    let mut goal = ParseGoal::Module;
    let mut format = CheckOutputFormat::Human;
    let mut out: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--target" => target = Some(PathBuf::from(next_arg(args, &mut index, "--target")?)),
            "--root" => root = Some(PathBuf::from(next_arg(args, &mut index, "--root")?)),
            "--goal" => goal = parse_goal(&next_arg(args, &mut index, "--goal")?)?,
            "--format" => {
                format = parse_check_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            value if !value.starts_with("--") && target.is_none() => {
                target = Some(PathBuf::from(value));
            }
            flag => return Err(format!("unknown onboard flag `{flag}`")),
        }
        index += 1;
    }

    let target = target
        .ok_or_else(|| "onboard requires <pkg-dir|entry-file> or --target <path>".to_string())?;

    Ok(CommandSpec::Onboard(OnboardArgs {
        target,
        root,
        parse_goal: goal,
        format,
        out,
    }))
}

fn parse_diff_behavior_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::DiffBehavior));
    }

    let mut before: Option<PathBuf> = None;
    let mut after: Option<PathBuf> = None;
    let mut before_root: Option<PathBuf> = None;
    let mut after_root: Option<PathBuf> = None;
    let mut before_label: Option<String> = None;
    let mut after_label: Option<String> = None;
    let mut goal = ParseGoal::Module;
    let mut format = CheckOutputFormat::Human;
    let mut out: Option<PathBuf> = None;
    let mut positionals: Vec<PathBuf> = Vec::new();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--before" => before = Some(PathBuf::from(next_arg(args, &mut index, "--before")?)),
            "--after" => after = Some(PathBuf::from(next_arg(args, &mut index, "--after")?)),
            "--before-root" => {
                before_root = Some(PathBuf::from(next_arg(args, &mut index, "--before-root")?))
            }
            "--after-root" => {
                after_root = Some(PathBuf::from(next_arg(args, &mut index, "--after-root")?))
            }
            "--before-label" => before_label = Some(next_arg(args, &mut index, "--before-label")?),
            "--after-label" => after_label = Some(next_arg(args, &mut index, "--after-label")?),
            "--goal" => goal = parse_goal(&next_arg(args, &mut index, "--goal")?)?,
            "--format" => {
                format = parse_check_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            value if !value.starts_with("--") => positionals.push(PathBuf::from(value)),
            flag => return Err(format!("unknown diff-behavior flag `{flag}`")),
        }
        index += 1;
    }

    if before.is_none() {
        before = positionals.first().cloned();
    }
    if after.is_none() {
        after = positionals.get(1).cloned();
    }
    if positionals.len() > 2 {
        return Err(
            "diff-behavior accepts at most two positional paths: <before> <after>".to_string(),
        );
    }

    let before =
        before.ok_or_else(|| "diff-behavior requires a before package/path".to_string())?;
    let after = after.ok_or_else(|| "diff-behavior requires an after package/path".to_string())?;

    Ok(CommandSpec::DiffBehavior(DiffBehaviorArgs {
        before,
        after,
        before_root,
        after_root,
        before_label,
        after_label,
        parse_goal: goal,
        format,
        out,
    }))
}

fn onboard_usage() -> String {
    [
        "onboard usage:",
        "  frankenctl onboard <pkg-dir|entry.js> [--root <dir>] [--goal module|script]",
        "      [--format human|json] [--out <bundle-dir>]",
        "  frankenctl onboard --target <pkg-dir|entry.js> [--root <dir>] [--format json]",
        "",
        "  Walks the static ES-module graph reachable from the entry and reports,",
        "  with module + source-span citations:",
        "    - a normalized manifest proposal (entry, local modules, external deps),",
        "    - a capability-profile proposal (each capability + the exact span(s)",
        "      and owning module that require it),",
        "    - a denied-ambient-authority report (error[FE-CAP-0001] across modules),",
        "    - an IFC flow inventory (required declassifications / runtime checkpoints,",
        "      unsupported flows, and unanalyzable modules),",
        "    - a per-mode module-resolution report (Native/NodeCompat/BunCompat",
        "      differences + extension-probe sequences).",
        "",
        "  v1 is a compiler, not a wizard: only ES `import` declarations are followed",
        "  as graph edges; CommonJS `require`/dynamic `import()` and external (bare)",
        "  specifiers are reported, never silently covered. This is the inferred",
        "  authority footprint for SUPPORTED syntax — not a proof of noninterference",
        "  for arbitrary JS/TS. Most real npm packages honestly report bounded",
        "  coverage until language support rises.",
        "",
        "  If <target> is a directory, the entry is auto-detected from package.json",
        "  (`module` then `main`) and then index.{js,mjs,cjs,ts,jsx,tsx}.",
        "",
        "  exit codes: 0 = clean, 1 = findings present, 2 = unanalyzable (fail-closed)",
        "  --out <dir> writes a content-addressed run_manifest.json + events.jsonl bundle.",
    ]
    .join("\n")
}

fn diff_behavior_usage() -> String {
    [
        "diff-behavior usage:",
        "  frankenctl diff-behavior <before-pkg|entry.js> <after-pkg|entry.js> [--goal module|script]",
        "      [--before-root <dir>] [--after-root <dir>] [--before-label <label>] [--after-label <label>]",
        "      [--format human|json] [--out <bundle-dir>]",
        "  frankenctl diff-behavior --before <pkg> --after <pkg> [--format json]",
        "",
        "  Reuses `frankenctl onboard` package intake for both versions, then emits",
        "  a content-addressed behavioral delta over the supported analyzable subset:",
        "    - added/removed capability and hostcall tags,",
        "    - new denied ambient-authority accesses,",
        "    - new IFC declassification obligations or denied flows,",
        "    - external dependency, mode-divergence, and unanalyzable-surface growth,",
        "    - severity ranking (ProcessSpawn or NetworkEgress additions are critical).",
        "",
        "  This is a supply-chain signal for the supported subset, not a proof of",
        "  package safety. External packages, dynamic import/require, native addons,",
        "  and unanalyzable modules are listed as boundary growth instead of covered.",
        "",
        "  exit codes: 0 = unchanged, 1 = deltas present, 2 = unanalyzable (fail-closed)",
        "  --out <dir> writes behavior_diff_report.json, before/after intake reports,",
        "  run_manifest.json, and events.jsonl.",
    ]
    .join("\n")
}

fn parse_evidence_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Evidence));
    }
    if args[0] != "init" {
        return Err(format!(
            "unknown evidence subcommand `{}` (expected init)",
            args[0]
        ));
    }
    let mut producer_id = None;
    let mut key_out = None;
    let mut trust_out = None;
    let mut epoch = 1;
    let mut index = 1;
    while index < args.len() {
        match args[index].as_str() {
            "--producer-id" => producer_id = Some(next_arg(args, &mut index, "--producer-id")?),
            "--key-out" => key_out = Some(PathBuf::from(next_arg(args, &mut index, "--key-out")?)),
            "--trust-out" => {
                trust_out = Some(PathBuf::from(next_arg(args, &mut index, "--trust-out")?))
            }
            "--epoch" => epoch = parse_u64(&next_arg(args, &mut index, "--epoch")?, "--epoch")?,
            flag => return Err(format!("unknown evidence init flag `{flag}`")),
        }
        index += 1;
    }
    let args = EvidenceInitArgs {
        producer_id: producer_id
            .ok_or_else(|| "evidence init requires --producer-id <id>".to_string())?,
        key_out: key_out
            .ok_or_else(|| "evidence init requires --key-out <private.seed>".to_string())?,
        trust_out: trust_out
            .ok_or_else(|| "evidence init requires --trust-out <public.json>".to_string())?,
        epoch,
    };
    validate_evidence_init_args(&args)?;
    Ok(CommandSpec::EvidenceInit(args))
}

fn validate_evidence_init_args(args: &EvidenceInitArgs) -> Result<(), String> {
    if args.producer_id.trim().is_empty() {
        return Err("evidence init requires a nonempty producer id".to_string());
    }
    if args.key_out == args.trust_out {
        return Err("private key and public trust snapshot destinations must differ".to_string());
    }
    if args.key_out.file_name().is_none() || args.trust_out.file_name().is_none() {
        return Err("evidence init destinations must name files".to_string());
    }
    // Catch ordinary aliases and missing parents before reserving either file.
    // Exclusive descriptor creation remains authoritative if paths change.
    let parent = |path: &Path| -> Result<PathBuf, String> {
        let path = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let canonical = path.canonicalize().map_err(|error| {
            format!(
                "evidence destination parent `{}` is unavailable: {error}",
                path.display()
            )
        })?;
        if !canonical.is_dir() {
            return Err(format!(
                "evidence destination parent `{}` is not a directory",
                path.display()
            ));
        }
        Ok(canonical)
    };
    if parent(&args.key_out)? == parent(&args.trust_out)?
        && args.key_out.file_name() == args.trust_out.file_name()
    {
        return Err("private key and public trust snapshot destinations must differ".to_string());
    }
    Ok(())
}

fn parse_expected_trust_digest(value: &str) -> Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("--expected-trust-digest requires exactly 64 hexadecimal digits".to_string());
    }
    Ok(value.to_ascii_lowercase())
}

fn parse_run_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Run));
    }

    let mut input: Option<PathBuf> = None;
    let mut extension_id: Option<String> = None;
    let mut goal = ParseGoal::Script;
    let mut commonjs_entry = false;
    let mut goal_given = false;
    let mut module_root: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut explain = false;
    let mut explain_out: Option<PathBuf> = None;
    let mut emit_trace: Option<PathBuf> = None;
    let mut emit_guardplane_latency: Option<PathBuf> = None;
    let mut emit_profile: Option<PathBuf> = None;
    let mut clock_epoch: Option<ClockEpochSelection> = None;
    let mut emit_evidence_trust: Option<PathBuf> = None;
    let mut evidence_key_file = None;
    let mut evidence_producer_id = None;
    let mut trust_snapshot = None;
    let mut expected_trust_digest = None;
    let mut data_contract: Option<PathBuf> = None;
    let mut data_contract_purpose = DEFAULT_DATA_CONTRACT_PURPOSE.to_string();
    let mut certificate_out: Option<PathBuf> = None;
    let mut state_db: Option<PathBuf> = None;
    let mut witness: Option<PathBuf> = None;
    let mut witness_trust_root: Option<PathBuf> = None;
    let mut expected_witness_trust_digest: Option<String> = None;
    let mut witness_epoch: Option<u64> = None;
    let mut cell_close_budget_ms: Option<u64> = None;
    let mut instruction_budget: Option<u64> = None;
    let mut parser_max_token_count: Option<u64> = None;
    let mut limits = ExecutionLimitOverrides::default();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--extension-id" => extension_id = Some(next_arg(args, &mut index, "--extension-id")?),
            "--goal" => {
                let value = next_arg(args, &mut index, "--goal")?;
                goal_given = true;
                commonjs_entry = value == "commonjs";
                goal = if commonjs_entry {
                    ParseGoal::Script
                } else {
                    parse_goal(&value)?
                };
            }
            "--module-root" => {
                module_root = Some(PathBuf::from(next_arg(args, &mut index, "--module-root")?));
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--instruction-budget" => {
                instruction_budget = Some(parse_instruction_budget_flag(args, &mut index)?);
            }
            "--parser-max-tokens" => {
                let tokens = parse_positive_u64(
                    &next_arg(args, &mut index, "--parser-max-tokens")?,
                    "--parser-max-tokens",
                )?;
                if tokens > MAX_RUN_PARSER_TOKEN_COUNT {
                    return Err(format!(
                        "--parser-max-tokens must be at most {MAX_RUN_PARSER_TOKEN_COUNT}"
                    ));
                }
                parser_max_token_count = Some(tokens);
            }
            "--data-contract" => {
                data_contract = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--data-contract",
                )?));
            }
            "--purpose" => {
                data_contract_purpose = next_arg(args, &mut index, "--purpose")?;
            }
            "--certificate-out" => {
                certificate_out = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--certificate-out",
                )?));
            }
            "--state-db" => {
                state_db = Some(PathBuf::from(next_arg(args, &mut index, "--state-db")?));
            }
            "--witness" => {
                witness = Some(PathBuf::from(next_arg(args, &mut index, "--witness")?));
            }
            "--witness-trust-root" => {
                witness_trust_root = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--witness-trust-root",
                )?));
            }
            "--expected-witness-trust-digest" => {
                expected_witness_trust_digest = Some(parse_expected_trust_digest(&next_arg(
                    args,
                    &mut index,
                    "--expected-witness-trust-digest",
                )?)?);
            }
            "--witness-epoch" => {
                witness_epoch = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--witness-epoch")?,
                    "--witness-epoch",
                )?);
            }
            "--cell-close-budget-ms" => {
                cell_close_budget_ms = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--cell-close-budget-ms")?,
                    "--cell-close-budget-ms",
                )?);
            }
            "--explain" => {
                explain = true;
                if let Some(candidate) = args.get(index + 1)
                    && !candidate.starts_with("--")
                {
                    index += 1;
                    explain_out = Some(PathBuf::from(candidate.as_str()));
                }
            }
            "--explain-out" => {
                explain = true;
                explain_out = Some(PathBuf::from(next_arg(args, &mut index, "--explain-out")?));
            }
            "--emit-trace" => {
                emit_trace = Some(PathBuf::from(next_arg(args, &mut index, "--emit-trace")?));
            }
            "--emit-guardplane-latency" => {
                emit_guardplane_latency = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--emit-guardplane-latency",
                )?));
            }
            "--emit-profile" => {
                emit_profile = Some(PathBuf::from(next_arg(args, &mut index, "--emit-profile")?));
            }
            "--clock-epoch" => {
                clock_epoch = Some(parse_clock_epoch_flag(&next_arg(
                    args,
                    &mut index,
                    "--clock-epoch",
                )?)?);
            }
            "--emit-evidence-trust" => {
                emit_evidence_trust = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--emit-evidence-trust",
                )?));
            }
            "--evidence-key-file" => {
                evidence_key_file = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--evidence-key-file",
                )?));
            }
            "--evidence-producer-id" => {
                let producer = next_arg(args, &mut index, "--evidence-producer-id")?;
                if producer.trim().is_empty() {
                    return Err("--evidence-producer-id must not be empty".to_string());
                }
                evidence_producer_id = Some(producer);
            }
            "--trust-snapshot" => {
                trust_snapshot = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--trust-snapshot",
                )?));
            }
            "--expected-trust-digest" => {
                expected_trust_digest = Some(parse_expected_trust_digest(&next_arg(
                    args,
                    &mut index,
                    "--expected-trust-digest",
                )?)?);
            }
            flag => {
                if !limits.parse_flag(args, &mut index)? {
                    return Err(format!("unknown run flag `{flag}`"));
                }
            }
        }
        index += 1;
    }

    let input = input.ok_or_else(|| "run requires --input <path>".to_string())?;
    let extension_id =
        extension_id.ok_or_else(|| "run requires --extension-id <id>".to_string())?;
    let witness_trust = parse_witness_trust_args(
        witness_trust_root,
        expected_witness_trust_digest,
        witness_epoch,
    )?;
    if witness.is_some() != witness_trust.is_some() {
        return Err("--witness requires --witness-trust-root, --expected-witness-trust-digest, and --witness-epoch together".to_string());
    }
    let evidence_authority = match (evidence_key_file, evidence_producer_id, trust_snapshot, expected_trust_digest) {
        (None, None, None, None) => None,
        (Some(key_file), Some(producer_id), Some(snapshot), Some(expected_digest)) => {
            Some(RunEvidenceAuthorityArgs {
                key_file,
                producer_id,
                trust: ReplayEvidenceTrustArgs { snapshot, expected_digest },
            })
        }
        _ => return Err("configured evidence signing requires --evidence-key-file, --evidence-producer-id, --trust-snapshot, and --expected-trust-digest together".to_string()),
    };
    // Without --goal, the extension decides as Node's does: `.mjs` / `.mts`
    // is an ES module and `.cjs` / `.cts` a CommonJS module (bd-9vouw.415);
    // a `.js` / `.ts` file is an ES module in a `"type": "module"` package
    // (bd-9vouw.419); anything else stays a script.
    if !goal_given {
        match input.extension().and_then(|extension| extension.to_str()) {
            Some("mjs" | "mts") => goal = ParseGoal::Module,
            Some("cjs" | "cts") => commonjs_entry = true,
            Some("js" | "ts") if package_scope_is_module(&input) => goal = ParseGoal::Module,
            _ => {}
        }
    }
    // Fail closed: a certificate bundle is meaningless without the data
    // contract that declares the claims it certifies.
    if certificate_out.is_some() && data_contract.is_none() {
        return Err("--certificate-out requires --data-contract <contract.json>".to_string());
    }

    Ok(CommandSpec::Run(Box::new(RunArgs {
        input,
        extension_id,
        parse_goal: goal,
        commonjs_entry,
        module_root,
        out,
        explain,
        explain_out,
        emit_trace,
        emit_guardplane_latency,
        emit_profile,
        clock_epoch,
        emit_evidence_trust,
        evidence_authority,
        data_contract,
        data_contract_purpose,
        certificate_out,
        state_db,
        witness,
        witness_trust,
        cell_close_budget_ms,
        instruction_budget,
        parser_max_token_count,
        limits,
    })))
}

/// Runtime configuration for `frankenctl run` and its strict replay. Both
/// execution profiles receive the same override so adaptive lane selection
/// cannot change the effective budget between a run and its replay.
fn run_runtime_config(
    instruction_budget: Option<u64>,
    limits: &ExecutionLimitOverrides,
) -> RuntimeConfig {
    let mut runtime_config = RuntimeConfig::default();
    if let Some(budget) = instruction_budget {
        runtime_config.execution.deterministic_budget = budget;
        runtime_config.execution.throughput_budget = budget;
    }
    limits.apply_to_runtime_config(&mut runtime_config);
    runtime_config
}

fn parse_agent_sandbox_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::AgentSandbox));
    }

    let mut manifest: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut goal = ParseGoal::Script;
    let mut out: Option<PathBuf> = None;
    let mut emit_evidence_trust: Option<PathBuf> = None;
    let mut data_contract: Option<PathBuf> = None;
    let mut purpose: Option<String> = None;
    let mut certificate_out: Option<PathBuf> = None;
    let mut cell_close_budget_ms: Option<u64> = None;
    let mut instruction_budget: Option<u64> = None;
    let mut limits = ExecutionLimitOverrides::default();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--manifest" => {
                manifest = Some(PathBuf::from(next_arg(args, &mut index, "--manifest")?));
            }
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--goal" => goal = parse_goal(&next_arg(args, &mut index, "--goal")?)?,
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--emit-evidence-trust" => {
                emit_evidence_trust = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--emit-evidence-trust",
                )?));
            }
            "--data-contract" => {
                data_contract = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--data-contract",
                )?));
            }
            "--purpose" => purpose = Some(next_arg(args, &mut index, "--purpose")?),
            "--certificate-out" => {
                certificate_out = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--certificate-out",
                )?));
            }
            "--cell-close-budget-ms" => {
                cell_close_budget_ms = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--cell-close-budget-ms")?,
                    "--cell-close-budget-ms",
                )?);
            }
            "--instruction-budget" => {
                instruction_budget = Some(parse_instruction_budget_flag(args, &mut index)?);
            }
            flag => {
                if !limits.parse_flag(args, &mut index)? {
                    return Err(format!("unknown agent-sandbox flag `{flag}`"));
                }
            }
        }
        index += 1;
    }

    let manifest =
        manifest.ok_or_else(|| "agent-sandbox requires --manifest <manifest.json>".to_string())?;
    let input = input.ok_or_else(|| "agent-sandbox requires --input <generated.js>".to_string())?;
    if certificate_out.is_some() && data_contract.is_none() {
        return Err("--certificate-out requires --data-contract <contract.json>".to_string());
    }

    Ok(CommandSpec::AgentSandbox(Box::new(AgentSandboxArgs {
        manifest,
        input,
        parse_goal: goal,
        out,
        emit_evidence_trust,
        data_contract,
        purpose,
        certificate_out,
        cell_close_budget_ms,
        instruction_budget,
        limits,
    })))
}

/// Parse the value of `--instruction-budget` at `args[*index]`, bounded by
/// [`MAX_RUN_INSTRUCTION_BUDGET`].
fn parse_instruction_budget_flag(args: &[String], index: &mut usize) -> Result<u64, String> {
    let budget = parse_positive_u64(
        &next_arg(args, index, "--instruction-budget")?,
        "--instruction-budget",
    )?;
    if budget > MAX_RUN_INSTRUCTION_BUDGET {
        return Err(format!(
            "--instruction-budget must be at most {MAX_RUN_INSTRUCTION_BUDGET}"
        ));
    }
    Ok(budget)
}

fn parse_clock_epoch_flag(raw: &str) -> Result<ClockEpochSelection, String> {
    if raw == "now" {
        return Ok(ClockEpochSelection::Now);
    }
    let millis = raw.parse::<i64>().map_err(|_| {
        format!("--clock-epoch expects `now` or an integer epoch millisecond value, got `{raw}`")
    })?;
    if !(-MAX_JS_DATE_EPOCH_MS..=MAX_JS_DATE_EPOCH_MS).contains(&millis) {
        return Err(format!(
            "--clock-epoch millisecond value `{millis}` exceeds ECMAScript Date TimeClip bounds (+/-{MAX_JS_DATE_EPOCH_MS})"
        ));
    }
    Ok(ClockEpochSelection::FixedMs(millis))
}

fn resolve_clock_epoch_selection(
    selection: Option<ClockEpochSelection>,
) -> Result<Option<i64>, String> {
    match selection {
        None => Ok(None),
        Some(ClockEpochSelection::FixedMs(ms)) => Ok(Some(ms)),
        Some(ClockEpochSelection::Now) => {
            let duration = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| format!("system clock predates UNIX_EPOCH: {error}"))?;
            let millis = i64::try_from(duration.as_millis())
                .map_err(|_| "system clock milliseconds overflow i64".to_string())?;
            if !(-MAX_JS_DATE_EPOCH_MS..=MAX_JS_DATE_EPOCH_MS).contains(&millis) {
                return Err(format!(
                    "resolved `--clock-epoch now` ({millis}) exceeds ECMAScript Date TimeClip bounds"
                ));
            }
            Ok(Some(millis))
        }
    }
}

fn parse_explain_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Explain));
    }

    let mut input: Option<PathBuf> = None;
    let mut format = ExplainOutputFormat::Summary;
    let mut out: Option<PathBuf> = None;
    let mut emit_bundle: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--format" => {
                format = parse_explain_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--emit-bundle" => {
                emit_bundle = Some(PathBuf::from(next_arg(args, &mut index, "--emit-bundle")?))
            }
            value if !value.starts_with("--") && input.is_none() => {
                input = Some(PathBuf::from(value));
            }
            flag => return Err(format!("unknown explain flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Explain(ExplainArgs {
        input: input
            .ok_or_else(|| "explain requires <bundle.json> or --input <bundle.json>".to_string())?,
        format,
        out,
        emit_bundle,
    }))
}

fn parse_claims_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Claims));
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Claims)),
        "explain" => parse_claims_explain_command(&args[1..]),
        other => Err(format!("unknown claims subcommand `{other}`")),
    }
}

fn parse_claims_explain_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ClaimsExplain));
    }

    let mut claim_id: Option<String> = None;
    let mut matrix = PathBuf::from(DEFAULT_CLAIM_MATRIX_PATH);
    let mut beads_jsonl = Some(PathBuf::from(DEFAULT_BEADS_JSONL_PATH));
    let mut format = CheckOutputFormat::Human;
    let mut out: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--claim-id" => claim_id = Some(next_arg(args, &mut index, "--claim-id")?),
            "--matrix" => matrix = PathBuf::from(next_arg(args, &mut index, "--matrix")?),
            "--beads-jsonl" => {
                beads_jsonl = Some(PathBuf::from(next_arg(args, &mut index, "--beads-jsonl")?))
            }
            "--no-beads" => beads_jsonl = None,
            "--format" => {
                format = parse_check_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            value if !value.starts_with("--") && claim_id.is_none() => {
                claim_id = Some(value.to_string());
            }
            flag => return Err(format!("unknown claims explain flag `{flag}`")),
        }
        index += 1;
    }

    let claim_id = claim_id
        .ok_or_else(|| "claims explain requires <claim-id> or --claim-id <id>".to_string())?;
    Ok(CommandSpec::Claims(ClaimsArgs {
        mode: ClaimsMode::Explain(ClaimsExplainArgs {
            claim_id,
            matrix,
            beads_jsonl,
            format,
            out,
        }),
    }))
}

fn parse_doctor_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Doctor));
    }

    let mut input: Option<PathBuf> = None;
    let mut artifact_dir: Option<PathBuf> = None;
    let mut summary = false;
    let mut out_dir: Option<PathBuf> = None;
    let mut workload_id: Option<String> = None;
    let mut package_name: Option<String> = None;
    let mut target_platforms = Vec::<String>::new();
    let mut signals: Option<PathBuf> = None;
    let mut advisories: Option<PathBuf> = None;
    let mut scenario_report: Option<PathBuf> = None;
    let mut platform_signals: Option<PathBuf> = None;
    let mut filter = EvidenceExportFilter::default();
    let mut redact_keys = Vec::<String>::new();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--artifact-dir" => {
                artifact_dir = Some(PathBuf::from(next_arg(args, &mut index, "--artifact-dir")?))
            }
            "--summary" => summary = true,
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?)),
            "--workload-id" => workload_id = Some(next_arg(args, &mut index, "--workload-id")?),
            "--package-name" => package_name = Some(next_arg(args, &mut index, "--package-name")?),
            "--target-platform" => {
                target_platforms.push(next_arg(args, &mut index, "--target-platform")?)
            }
            "--signals" => signals = Some(PathBuf::from(next_arg(args, &mut index, "--signals")?)),
            "--advisories" => {
                advisories = Some(PathBuf::from(next_arg(args, &mut index, "--advisories")?))
            }
            "--scenario-report" => {
                scenario_report = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--scenario-report",
                )?))
            }
            "--platform-signals" => {
                platform_signals = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--platform-signals",
                )?))
            }
            "--extension-id" => {
                filter.extension_id = Some(next_arg(args, &mut index, "--extension-id")?)
            }
            "--trace-id" => filter.trace_id = Some(next_arg(args, &mut index, "--trace-id")?),
            "--start-ns" => {
                filter.start_timestamp_ns = Some(parse_u64(
                    &next_arg(args, &mut index, "--start-ns")?,
                    "--start-ns",
                )?)
            }
            "--end-ns" => {
                filter.end_timestamp_ns = Some(parse_u64(
                    &next_arg(args, &mut index, "--end-ns")?,
                    "--end-ns",
                )?)
            }
            "--severity" => {
                let value = next_arg(args, &mut index, "--severity")?;
                filter.severity =
                    Some(parse_evidence_severity(value.as_str()).ok_or_else(|| {
                        format!("invalid --severity `{value}` (expected info|warning|critical)")
                    })?);
            }
            "--decision-type" => {
                let value = next_arg(args, &mut index, "--decision-type")?;
                filter.decision_type = Some(
                    parse_decision_type(value.as_str())
                        .ok_or_else(|| format!("invalid --decision-type `{value}`"))?,
                );
            }
            "--redact-key" => redact_keys.push(next_arg(args, &mut index, "--redact-key")?),
            flag => return Err(format!("unknown doctor flag `{flag}`")),
        }
        index += 1;
    }

    if input.is_none() && artifact_dir.is_none() {
        return Err(
            "doctor requires --input <runtime_input.json> or --artifact-dir <bundle>".to_string(),
        );
    }

    Ok(CommandSpec::Doctor(Box::new(DoctorArgs {
        input,
        artifact_dir,
        summary,
        out_dir,
        workload_id,
        package_name,
        target_platforms,
        signals,
        advisories,
        scenario_report,
        platform_signals,
        filter,
        redact_keys,
    })))
}

fn parse_verify_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Err("verify requires a subcommand: compile-artifact | receipt".to_string());
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Verify)),
        "compile-artifact" => parse_verify_compile_artifact_command(&args[1..]),
        "receipt" => parse_verify_receipt_command(&args[1..]),
        other => Err(format!(
            "unknown verify subcommand `{other}` (expected compile-artifact | receipt)"
        )),
    }
}

fn parse_verify_compile_artifact_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::VerifyCompileArtifact));
    }

    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut index, "--output")?)),
            flag => return Err(format!("unknown verify compile-artifact flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Verify(VerifyArgs::CompileArtifact {
        input: input.ok_or_else(|| {
            "verify compile-artifact requires --input <artifact.json>".to_string()
        })?,
        output,
    }))
}

fn parse_verify_receipt_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::VerifyReceipt));
    }

    let mut input: Option<PathBuf> = None;
    let mut receipt_id: Option<String> = None;
    let mut summary = false;
    let mut output: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--receipt-id" => receipt_id = Some(next_arg(args, &mut index, "--receipt-id")?),
            "--summary" => summary = true,
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut index, "--output")?)),
            flag => return Err(format!("unknown verify receipt flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Verify(VerifyArgs::Receipt {
        input: input.ok_or_else(|| "verify receipt requires --input <path>".to_string())?,
        receipt_id: receipt_id
            .ok_or_else(|| "verify receipt requires --receipt-id <id>".to_string())?,
        summary,
        output,
    }))
}

fn parse_benchmark_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Err("benchmark requires a subcommand: run | compare | score | verify".to_string());
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Benchmark)),
        "run" => parse_benchmark_run_command(&args[1..]),
        "compare" => parse_benchmark_compare_command(&args[1..]),
        "score" => parse_benchmark_score_command(&args[1..]),
        "verify" => parse_benchmark_verify_command(&args[1..]),
        other => Err(format!(
            "unknown benchmark subcommand `{other}` (expected run | compare | score | verify)"
        )),
    }
}

fn parse_benchmark_run_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::BenchmarkRun));
    }

    let mut run_id = default_run_id("benchmark");
    let mut run_date = "1970-01-01".to_string();
    let mut seed = 42_u64;
    let mut out_dir: Option<PathBuf> = None;
    let mut profiles: Vec<ScaleProfile> = Vec::new();
    let mut families: Vec<BenchmarkFamily> = Vec::new();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--run-id" => run_id = next_arg(args, &mut index, "--run-id")?,
            "--run-date" => {
                let value = next_arg(args, &mut index, "--run-date")?;
                run_date = parse_real_yyyy_mm_dd(value.as_str(), "--run-date")?;
            }
            "--seed" => seed = parse_u64(&next_arg(args, &mut index, "--seed")?, "--seed")?,
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?)),
            "--profile" => profiles.push(parse_profile(&next_arg(args, &mut index, "--profile")?)?),
            "--family" => families.push(parse_family(&next_arg(args, &mut index, "--family")?)?),
            flag => return Err(format!("unknown benchmark run flag `{flag}`")),
        }
        index += 1;
    }

    let out_dir = out_dir.unwrap_or_else(|| default_benchmark_out_dir(&run_id));

    if profiles.is_empty() {
        profiles = vec![
            ScaleProfile::Small,
            ScaleProfile::Medium,
            ScaleProfile::Large,
        ];
    }
    if families.is_empty() {
        families = BenchmarkFamily::all().to_vec();
    }

    Ok(CommandSpec::Benchmark(BenchmarkArgs {
        mode: BenchmarkMode::Run(BenchmarkRunArgs {
            run_id,
            run_date,
            seed,
            out_dir,
            profiles,
            families,
        }),
    }))
}

fn parse_benchmark_compare_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::BenchmarkCompare));
    }

    let mut manifest: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut run_id = default_run_id("benchmark-compare");
    let mut run_date = "1970-01-01".to_string();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--manifest" => {
                manifest = Some(PathBuf::from(next_arg(args, &mut index, "--manifest")?))
            }
            "--out-dir" => out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?)),
            "--run-id" => run_id = next_arg(args, &mut index, "--run-id")?,
            "--run-date" => {
                let value = next_arg(args, &mut index, "--run-date")?;
                run_date = parse_real_yyyy_mm_dd(value.as_str(), "--run-date")?;
            }
            flag => return Err(format!("unknown benchmark compare flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Benchmark(BenchmarkArgs {
        mode: BenchmarkMode::Compare(BenchmarkCompareArgs {
            manifest: manifest
                .ok_or_else(|| "benchmark compare requires --manifest <path>".to_string())?,
            out_dir: out_dir.unwrap_or_else(|| default_benchmark_out_dir(&run_id)),
            run_id,
            run_date,
        }),
    }))
}

fn parse_benchmark_score_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::BenchmarkScore));
    }

    let mut input: Option<PathBuf> = None;
    let mut trace_id = "trace-frankenctl-benchmark-score".to_string();
    let mut decision_id = "decision-frankenctl-benchmark-score".to_string();
    let mut policy_id = "frankenctl.benchmark.score.v1".to_string();
    let mut output: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut index, "--output")?)),
            flag => return Err(format!("unknown benchmark score flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Benchmark(BenchmarkArgs {
        mode: BenchmarkMode::Score(BenchmarkScoreArgs {
            input: input.ok_or_else(|| "benchmark score requires --input <path>".to_string())?,
            trace_id,
            decision_id,
            policy_id,
            output,
        }),
    }))
}

fn parse_benchmark_verify_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::BenchmarkVerify));
    }

    let mut bundle: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut summary = false;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut index, "--bundle")?)),
            "--output" => output = Some(PathBuf::from(next_arg(args, &mut index, "--output")?)),
            "--summary" => summary = true,
            flag => return Err(format!("unknown benchmark verify flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Benchmark(BenchmarkArgs {
        mode: BenchmarkMode::Verify(BenchmarkVerifyArgs {
            bundle: bundle.ok_or_else(|| "benchmark verify requires --bundle <dir>".to_string())?,
            output,
            summary,
        }),
    }))
}

fn parse_replay_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Err("replay requires subcommand `run` or `debug`".to_string());
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Replay)),
        "run" => parse_replay_run_command(&args[1..]),
        "debug" => parse_replay_debug_command(&args[1..]),
        other => Err(format!(
            "unknown replay subcommand `{other}` (expected run|debug)"
        )),
    }
}

fn parse_replay_run_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReplayRun));
    }

    let mut trace: Option<PathBuf> = None;
    let mut compare_trace: Option<PathBuf> = None;
    let mut mode = ReplayMode::Strict;
    let mut out: Option<PathBuf> = None;
    let mut fleet_trace: Option<PathBuf> = None;
    let mut trust_snapshot: Option<PathBuf> = None;
    let mut expected_trust_digest: Option<String> = None;
    let mut witness_trust_root: Option<PathBuf> = None;
    let mut expected_witness_trust_digest: Option<String> = None;
    let mut witness_epoch: Option<u64> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--trace" => trace = Some(PathBuf::from(next_arg(args, &mut index, "--trace")?)),
            "--compare-trace" => {
                compare_trace = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--compare-trace",
                )?))
            }
            "--mode" => mode = parse_replay_mode(&next_arg(args, &mut index, "--mode")?)?,
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--fleet-trace" => {
                fleet_trace = Some(PathBuf::from(next_arg(args, &mut index, "--fleet-trace")?))
            }
            "--trust-snapshot" => {
                trust_snapshot = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--trust-snapshot",
                )?));
            }
            "--expected-trust-digest" => {
                let digest = next_arg(args, &mut index, "--expected-trust-digest")?;
                expected_trust_digest = Some(parse_expected_trust_digest(&digest)?);
            }
            "--witness-trust-root" => {
                witness_trust_root = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--witness-trust-root",
                )?));
            }
            "--expected-witness-trust-digest" => {
                expected_witness_trust_digest = Some(parse_expected_trust_digest(&next_arg(
                    args,
                    &mut index,
                    "--expected-witness-trust-digest",
                )?)?);
            }
            "--witness-epoch" => {
                witness_epoch = Some(parse_positive_u64(
                    &next_arg(args, &mut index, "--witness-epoch")?,
                    "--witness-epoch",
                )?);
            }
            flag => return Err(format!("unknown replay run flag `{flag}`")),
        }
        index += 1;
    }

    let evidence_trust = match (trust_snapshot, expected_trust_digest) {
        (None, None) => None,
        (Some(snapshot), Some(expected_digest)) => {
            if compare_trace.is_some() || fleet_trace.is_some() {
                return Err(
                    "evidence authentication applies only to run-report re-execution; --trust-snapshot cannot be combined with --compare-trace or --fleet-trace"
                        .to_string(),
                );
            }
            Some(ReplayEvidenceTrustArgs {
                snapshot,
                expected_digest,
            })
        }
        _ => {
            return Err(
                "--trust-snapshot and --expected-trust-digest must be supplied together"
                    .to_string(),
            );
        }
    };

    let witness_trust = parse_witness_trust_args(
        witness_trust_root,
        expected_witness_trust_digest,
        witness_epoch,
    )?;
    if witness_trust.is_some() && (compare_trace.is_some() || fleet_trace.is_some()) {
        return Err("witness authentication applies only to run-report re-execution".to_string());
    }

    Ok(CommandSpec::Replay(ReplayArgs {
        trace: trace.ok_or_else(|| "replay run requires --trace <path>".to_string())?,
        compare_trace,
        mode,
        out,
        fleet_trace,
        evidence_trust,
        witness_trust,
    }))
}

fn parse_witness_trust_args(
    root: Option<PathBuf>,
    expected_digest: Option<String>,
    epoch: Option<u64>,
) -> Result<Option<WitnessTrustArgs>, String> {
    match (root, expected_digest, epoch) {
        (None, None, None) => Ok(None),
        (Some(root), Some(expected_digest), Some(epoch)) => Ok(Some(WitnessTrustArgs {
            root,
            expected_digest,
            epoch,
        })),
        _ => Err("witness authentication requires --witness-trust-root, --expected-witness-trust-digest, and --witness-epoch together".to_string()),
    }
}

fn parse_replay_debug_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReplayDebug));
    }

    let mut trace: Option<PathBuf> = None;
    let mut script: Option<PathBuf> = None;
    let mut events: Option<PathBuf> = None;
    let mut state_snapshots: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut input_goal = ParseGoal::Script;
    let mut checkpoint_interval: u64 = 64;
    let mut mode = ReplayMode::Strict;
    let mut out: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--trace" => trace = Some(PathBuf::from(next_arg(args, &mut index, "--trace")?)),
            "--script" => script = Some(PathBuf::from(next_arg(args, &mut index, "--script")?)),
            "--events" => events = Some(PathBuf::from(next_arg(args, &mut index, "--events")?)),
            "--state-snapshots" => {
                state_snapshots = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--state-snapshots",
                )?))
            }
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--input-goal" => {
                input_goal = parse_goal(&next_arg(args, &mut index, "--input-goal")?)?
            }
            "--checkpoint-interval" => {
                let raw = next_arg(args, &mut index, "--checkpoint-interval")?;
                checkpoint_interval = raw
                    .parse::<u64>()
                    .map_err(|error| format!("invalid --checkpoint-interval `{raw}`: {error}"))?;
            }
            "--mode" => mode = parse_replay_mode(&next_arg(args, &mut index, "--mode")?)?,
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            flag => return Err(format!("unknown replay debug flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::ReplayDebug(ReplayDebugArgs {
        trace: trace.ok_or_else(|| "replay debug requires --trace <path>".to_string())?,
        script,
        events,
        state_snapshots,
        input,
        input_goal,
        checkpoint_interval,
        mode,
        out,
    }))
}

fn parse_differential_oracle_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOracle));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => match args.get(1).map(String::as_str) {
            Some("run") => Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOracleRun)),
            Some("perf") => Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOraclePerf)),
            Some(other) => Err(format!(
                "unknown differential-oracle help topic `{other}` (expected run|perf)"
            )),
            None => Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOracle)),
        },
        "run" => parse_differential_oracle_run_command(&args[1..]),
        "perf" => parse_differential_oracle_perf_command(&args[1..]),
        other => Err(format!(
            "unknown differential-oracle subcommand `{other}` (expected run|perf)"
        )),
    }
}

fn parse_differential_oracle_run_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOracleRun));
    }

    let mut input: Option<PathBuf> = None;
    let mut case_id: Option<String> = None;
    let mut timeout_ms = 2_000_u64;
    let mut out: Option<PathBuf> = None;
    let mut engine_budget: Option<u64> = None;
    let mut engine_memory_budget: Option<u64> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--case-id" => case_id = Some(next_arg(args, &mut index, "--case-id")?),
            "--timeout-ms" => {
                timeout_ms =
                    parse_u64(&next_arg(args, &mut index, "--timeout-ms")?, "--timeout-ms")?.max(1)
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--engine-budget" => {
                engine_budget = Some(parse_u64(
                    &next_arg(args, &mut index, "--engine-budget")?,
                    "--engine-budget",
                )?)
            }
            "--engine-memory-budget" => {
                engine_memory_budget = Some(parse_u64(
                    &next_arg(args, &mut index, "--engine-memory-budget")?,
                    "--engine-memory-budget",
                )?)
            }
            flag => return Err(format!("unknown differential-oracle run flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::DifferentialOracle(DifferentialOracleArgs {
        mode: DifferentialOracleMode::Run(DifferentialOracleRunArgs {
            input: input.ok_or_else(|| {
                "differential-oracle run requires --input <source.js>".to_string()
            })?,
            case_id,
            timeout_ms,
            out,
            engine_budget,
            engine_memory_budget,
        }),
    }))
}

fn parse_differential_oracle_perf_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::DifferentialOraclePerf));
    }

    let mut manifest: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut events: Option<PathBuf> = None;
    let mut warmup = 3_u32;
    let mut samples = 30_u32;
    let mut case_timeout_ms = 120_000_u64;
    let mut case_timeout_explicit = false;
    let mut engine_budget: Option<u64> = None;
    let mut node_bin: Option<String> = None;
    let mut bun_bin: Option<String> = None;
    let mut case_filter: Vec<String> = Vec::new();
    let mut tier_control = false;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--manifest" => {
                manifest = Some(PathBuf::from(next_arg(args, &mut index, "--manifest")?))
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--events" => events = Some(PathBuf::from(next_arg(args, &mut index, "--events")?)),
            "--warmup" => {
                warmup = u32::try_from(parse_u64(
                    &next_arg(args, &mut index, "--warmup")?,
                    "--warmup",
                )?)
                .map_err(|_| "--warmup value does not fit in u32".to_string())?
            }
            "--samples" => {
                samples = u32::try_from(parse_u64(
                    &next_arg(args, &mut index, "--samples")?,
                    "--samples",
                )?)
                .map_err(|_| "--samples value does not fit in u32".to_string())?
            }
            "--case-timeout-ms" => {
                case_timeout_explicit = true;
                case_timeout_ms = parse_u64(
                    &next_arg(args, &mut index, "--case-timeout-ms")?,
                    "--case-timeout-ms",
                )?
                .max(1)
            }
            "--engine-budget" => {
                engine_budget = Some(parse_u64(
                    &next_arg(args, &mut index, "--engine-budget")?,
                    "--engine-budget",
                )?)
            }
            "--node-bin" => node_bin = Some(next_arg(args, &mut index, "--node-bin")?),
            "--bun-bin" => bun_bin = Some(next_arg(args, &mut index, "--bun-bin")?),
            "--case" => case_filter.push(next_arg(args, &mut index, "--case")?),
            "--tier-control" => tier_control = true,
            flag => return Err(format!("unknown differential-oracle perf flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::DifferentialOracle(DifferentialOracleArgs {
        mode: DifferentialOracleMode::Perf(DifferentialOraclePerfArgs {
            manifest: manifest.ok_or_else(|| {
                "differential-oracle perf requires --manifest <manifest.json>".to_string()
            })?,
            out,
            events,
            warmup,
            samples,
            case_timeout_ms,
            case_timeout_explicit,
            engine_budget,
            node_bin,
            bun_bin,
            case_filter,
            tier_control,
        }),
    }))
}

fn parse_oracle_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Oracle));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => match args.get(1).map(String::as_str) {
            Some("run") => Ok(CommandSpec::HelpTopic(HelpTopic::OracleRun)),
            Some("report") => Ok(CommandSpec::HelpTopic(HelpTopic::OracleReport)),
            Some(other) => Err(format!(
                "unknown oracle help topic `{other}` (expected run|report)"
            )),
            None => Ok(CommandSpec::HelpTopic(HelpTopic::Oracle)),
        },
        "run" => parse_oracle_run_command(&args[1..]),
        "report" => parse_oracle_report_command(&args[1..]),
        other => Err(format!(
            "unknown oracle subcommand `{other}` (expected run|report)"
        )),
    }
}

/// Resolve the `--engines` selection. Accepts a comma-separated list of engine
/// aliases; `None` (flag omitted) yields the full four-lane selection.
fn parse_engine_selection(raw: Option<&str>) -> Result<Vec<DifferentialBackend>, String> {
    let Some(raw) = raw else {
        return Ok(default_backend_selection());
    };
    let mut selection: Vec<DifferentialBackend> = Vec::new();
    for token in raw.split(',') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let backend = match token.to_ascii_lowercase().as_str() {
            "node" | "nodejs" | "node_lts" | "node-lts" => DifferentialBackend::NodeLts,
            "bun" | "bun_stable" | "bun-stable" => DifferentialBackend::BunStable,
            "franken" | "engine" | "franken_engine" | "franken-engine" => {
                DifferentialBackend::FrankenEngine
            }
            "core" | "franken_core" | "franken-core" => DifferentialBackend::FrankenCore,
            other => {
                return Err(format!(
                    "unknown engine `{other}` in --engines (expected comma-separated subset of: node, bun, franken, core)"
                ));
            }
        };
        if !selection.contains(&backend) {
            selection.push(backend);
        }
    }
    if selection.is_empty() {
        return Err(
            "--engines must select at least one engine (node, bun, franken, core)".to_string(),
        );
    }
    Ok(selection)
}

fn parse_oracle_run_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::OracleRun));
    }

    let mut input: Option<PathBuf> = None;
    let mut engines_raw: Option<String> = None;
    let mut case_id: Option<String> = None;
    let mut timeout_ms = 2_000_u64;
    let mut engine_budget: Option<u64> = None;
    let mut engine_memory_budget: Option<u64> = None;
    let mut node_bin: Option<String> = None;
    let mut bun_bin: Option<String> = None;
    let mut bundle: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut format = CheckOutputFormat::Human;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--engines" => engines_raw = Some(next_arg(args, &mut index, "--engines")?),
            "--case-id" => case_id = Some(next_arg(args, &mut index, "--case-id")?),
            "--timeout-ms" => {
                timeout_ms =
                    parse_u64(&next_arg(args, &mut index, "--timeout-ms")?, "--timeout-ms")?.max(1)
            }
            "--engine-budget" => {
                engine_budget = Some(parse_u64(
                    &next_arg(args, &mut index, "--engine-budget")?,
                    "--engine-budget",
                )?)
            }
            "--engine-memory-budget" => {
                engine_memory_budget = Some(parse_u64(
                    &next_arg(args, &mut index, "--engine-memory-budget")?,
                    "--engine-memory-budget",
                )?)
            }
            "--node-bin" => node_bin = Some(next_arg(args, &mut index, "--node-bin")?),
            "--bun-bin" => bun_bin = Some(next_arg(args, &mut index, "--bun-bin")?),
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut index, "--bundle")?)),
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--json" => format = CheckOutputFormat::Json,
            other if !other.starts_with("--") => {
                if input.is_some() {
                    return Err(format!(
                        "unexpected positional argument `{other}` (input already provided)"
                    ));
                }
                input = Some(PathBuf::from(other));
            }
            flag => return Err(format!("unknown oracle run flag `{flag}`")),
        }
        index += 1;
    }

    let engines = parse_engine_selection(engines_raw.as_deref())?;

    Ok(CommandSpec::Oracle(OracleArgs {
        mode: OracleMode::Run(OracleRunArgs {
            input: input.ok_or_else(|| {
                "oracle run requires <input.js> (positional or --input)".to_string()
            })?,
            engines,
            case_id,
            timeout_ms,
            engine_budget,
            engine_memory_budget,
            node_bin,
            bun_bin,
            bundle,
            out,
            format,
        }),
    }))
}

fn parse_oracle_report_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::OracleReport));
    }

    let mut bundle: Option<PathBuf> = None;
    let mut format = CheckOutputFormat::Human;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(next_arg(args, &mut index, "--bundle")?)),
            "--json" => format = CheckOutputFormat::Json,
            other if !other.starts_with("--") => {
                if bundle.is_some() {
                    return Err(format!(
                        "unexpected positional argument `{other}` (bundle already provided)"
                    ));
                }
                bundle = Some(PathBuf::from(other));
            }
            flag => return Err(format!("unknown oracle report flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Oracle(OracleArgs {
        mode: OracleMode::Report(OracleReportArgs {
            bundle: bundle
                .ok_or_else(|| "oracle report requires <bundle-dir|manifest.json>".to_string())?,
            format,
        }),
    }))
}

fn parse_react_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::React));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => match args.get(1).map(String::as_str) {
            Some("compile") => Ok(CommandSpec::HelpTopic(HelpTopic::ReactCompile)),
            Some("build") => Ok(CommandSpec::HelpTopic(HelpTopic::ReactBuild)),
            Some("doctor") => Ok(CommandSpec::HelpTopic(HelpTopic::ReactDoctor)),
            Some("contract") => Ok(CommandSpec::HelpTopic(HelpTopic::ReactContract)),
            Some(other) => Err(format!(
                "unknown react help topic `{other}` (expected compile|build|doctor|contract)"
            )),
            None => Ok(CommandSpec::HelpTopic(HelpTopic::React)),
        },
        "compile" => parse_react_compile_command(&args[1..]),
        "build" => parse_react_build_command(&args[1..]),
        "doctor" => parse_react_doctor_command(&args[1..]),
        "contract" => parse_react_contract_command(&args[1..]),
        other => Err(format!(
            "unknown react subcommand `{other}` (expected compile|build|doctor|contract)"
        )),
    }
}

fn parse_react_compile_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReactCompile));
    }

    let mut input: Option<PathBuf> = None;
    let mut source_form: Option<ReactSourceForm> = None;
    let mut runtime_mode: Option<ReactRuntimeMode> = None;
    let mut build_mode: Option<ReactBuildMode> = None;
    let mut sourcemap = false;
    let mut out: Option<PathBuf> = None;
    let mut trace_id = "trace-frankenctl-react-compile".to_string();
    let mut decision_id = "decision-frankenctl-react-compile".to_string();
    let mut policy_id = "frankenctl.react.compile.v1".to_string();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--source-form" => {
                source_form = Some(parse_react_source_form(&next_arg(
                    args,
                    &mut index,
                    "--source-form",
                )?)?)
            }
            "--runtime" => {
                runtime_mode = Some(parse_react_runtime_mode(&next_arg(
                    args,
                    &mut index,
                    "--runtime",
                )?)?)
            }
            "--mode" => {
                build_mode = Some(parse_react_build_mode(&next_arg(
                    args, &mut index, "--mode",
                )?)?)
            }
            "--sourcemap" => sourcemap = true,
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            flag => return Err(format!("unknown react compile flag `{flag}`")),
        }
        index += 1;
    }

    let source_form = source_form
        .ok_or_else(|| "react compile requires --source-form <jsx|tsx|jsx-fragment>".to_string())?;
    if source_form != ReactSourceForm::JsxFragment && runtime_mode.is_none() {
        return Err("react compile requires --runtime <classic|automatic|jsx-dev> unless --source-form jsx-fragment".to_string());
    }
    if source_form == ReactSourceForm::JsxFragment && runtime_mode.is_some() {
        return Err(
            "react compile does not accept --runtime when --source-form jsx-fragment".to_string(),
        );
    }

    Ok(CommandSpec::React(ReactArgs::Compile(ReactCompileArgs {
        input: input.ok_or_else(|| "react compile requires --input <path>".to_string())?,
        source_form,
        runtime_mode,
        build_mode,
        sourcemap,
        out,
        trace_id,
        decision_id,
        policy_id,
    })))
}

fn parse_react_build_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReactBuild));
    }

    let mut entry: Option<PathBuf> = None;
    let mut target: Option<ReactBuildTarget> = None;
    let mut root = None;
    let mut out_dir = None;
    let mut runtime_mode = ReactRuntimeMode::Automatic;
    let mut externals = BTreeMap::new();
    let mut out: Option<PathBuf> = None;
    let mut trace_id = "trace-frankenctl-react-build".to_string();
    let mut decision_id = "decision-frankenctl-react-build".to_string();
    let mut policy_id = "frankenctl.react.build.v1".to_string();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--entry" => entry = Some(PathBuf::from(next_arg(args, &mut index, "--entry")?)),
            "--target" => {
                target = Some(parse_react_build_target(&next_arg(
                    args, &mut index, "--target",
                )?)?)
            }
            "--root" => root = Some(PathBuf::from(next_arg(args, &mut index, "--root")?)),
            "--out-dir" => {
                out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?));
            }
            "--runtime" => {
                runtime_mode = parse_react_runtime_mode(&next_arg(args, &mut index, "--runtime")?)?;
            }
            "--external" => {
                let mapping = next_arg(args, &mut index, "--external")?;
                let (specifier, url) = mapping.split_once('=').ok_or_else(|| {
                    "react build --external requires <specifier>=<URL>".to_string()
                })?;
                if specifier.is_empty() || url.is_empty() {
                    return Err(
                        "react build --external requires a non-empty specifier and URL".to_string(),
                    );
                }
                if externals
                    .insert(specifier.to_string(), url.to_string())
                    .is_some()
                {
                    return Err(format!("duplicate react build external `{specifier}`"));
                }
            }
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            flag => return Err(format!("unknown react build flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::React(ReactArgs::Build(ReactBuildArgs {
        entry: entry.ok_or_else(|| "react build requires --entry <path>".to_string())?,
        target: target
            .ok_or_else(|| "react build requires --target <ssr|client|hydration>".to_string())?,
        root,
        out_dir,
        runtime_mode,
        externals,
        out,
        trace_id,
        decision_id,
        policy_id,
    })))
}

fn parse_react_doctor_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReactDoctor));
    }

    let mut catalog: Option<PathBuf> = None;
    let mut input: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut summary = false;
    let mut current_epoch: Option<u64> = None;
    let mut min_severity = ReactMismatchSeverity::Info;
    let mut include_resolved = false;
    let mut targets = Vec::<ReactComparisonTarget>::new();
    let mut trace_id = "trace-frankenctl-react-doctor".to_string();
    let mut decision_id = "decision-frankenctl-react-doctor".to_string();
    let mut policy_id = "frankenctl.react.doctor.v1".to_string();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--catalog" => catalog = Some(PathBuf::from(next_arg(args, &mut index, "--catalog")?)),
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--summary" => summary = true,
            "--current-epoch" => {
                current_epoch = Some(parse_u64(
                    &next_arg(args, &mut index, "--current-epoch")?,
                    "--current-epoch",
                )?)
            }
            "--min-severity" => {
                min_severity =
                    parse_react_mismatch_severity(&next_arg(args, &mut index, "--min-severity")?)?
            }
            "--include-resolved" => include_resolved = true,
            "--target" => targets.push(parse_react_comparison_target(&next_arg(
                args, &mut index, "--target",
            )?)?),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            flag => return Err(format!("unknown react doctor flag `{flag}`")),
        }
        index += 1;
    }

    if catalog.is_none() && input.is_none() {
        return Err("react doctor requires --catalog <path> or --input <file|dir>".to_string());
    }

    Ok(CommandSpec::React(ReactArgs::Doctor(ReactDoctorArgs {
        catalog,
        input,
        out,
        summary,
        current_epoch,
        min_severity,
        include_resolved,
        targets,
        trace_id,
        decision_id,
        policy_id,
    })))
}

fn parse_react_contract_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReactContract));
    }

    let mut out: Option<PathBuf> = None;
    let mut trace_id = "trace-frankenctl-react-contract".to_string();
    let mut decision_id = "decision-frankenctl-react-contract".to_string();
    let mut policy_id = "frankenctl.react.contract.v1".to_string();

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            flag => return Err(format!("unknown react contract flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::React(ReactArgs::Contract(ReactContractArgs {
        out,
        trace_id,
        decision_id,
        policy_id,
    })))
}

// New consolidated subcommand parsing functions
fn parse_gates_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Gates));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Gates)),
        "zero-placeholder" => {
            if args.len() == 1 {
                return Err("gates zero-placeholder requires --out-dir <dir>".to_string());
            }

            let mut out_dir: Option<PathBuf> = None;
            let mut waivers: Option<PathBuf> = None;

            let mut index = 1; // Skip "zero-placeholder"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--waivers" => {
                        waivers = Some(PathBuf::from(next_arg(args, &mut index, "--waivers")?))
                    }
                    flag => return Err(format!("unknown zero-placeholder flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates zero-placeholder requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::ZeroPlaceholder { out_dir, waivers },
            }))
        }
        "signature-drift" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut config: Option<PathBuf> = None;

            let mut index = 1; // Skip "signature-drift"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    flag => return Err(format!("unknown signature-drift flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates signature-drift requires --out-dir <dir>".to_string())?;
            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::SignatureDrift { out_dir, config },
            }))
        }
        "compounding-red-team" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut config: Option<PathBuf> = None;

            let mut index = 1; // Skip "compounding-red-team"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    flag => return Err(format!("unknown compounding-red-team flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates compounding-red-team requires --out-dir <dir>".to_string())?;
            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::CompoundingRedTeam { out_dir, config },
            }))
        }
        "erasure-bandwidth" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut config: Option<PathBuf> = None;

            let mut index = 1; // Skip "erasure-bandwidth"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    flag => return Err(format!("unknown erasure-bandwidth flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates erasure-bandwidth requires --out-dir <dir>".to_string())?;
            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::ErasureBandwidth { out_dir, config },
            }))
        }
        other => Err(format!("unknown gates subcommand `{other}`")),
    }
}

fn parse_reports_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Reports));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Reports)),
        "parser-oracle" => {
            let mut partition = OraclePartition::Smoke;
            let mut gate_mode = OracleGateMode::ReportOnly;
            let mut seed = 1u64;
            let mut fixture_catalog = PathBuf::from(DEFAULT_FIXTURE_CATALOG_PATH);
            let mut trace_id = None;
            let mut decision_id = None;
            let mut policy_id = None;
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "parser-oracle"
            while index < args.len() {
                match args[index].as_str() {
                    "--partition" => {
                        let value = next_arg(args, &mut index, "--partition")?;
                        partition = value.parse::<OraclePartition>()?;
                    }
                    "--gate-mode" => {
                        let value = next_arg(args, &mut index, "--gate-mode")?;
                        gate_mode = value.parse::<OracleGateMode>()?;
                    }
                    "--seed" => {
                        let value = next_arg(args, &mut index, "--seed")?;
                        seed = value
                            .parse::<u64>()
                            .map_err(|error| format!("invalid --seed `{value}`: {error}"))?;
                    }
                    "--fixture-catalog" => {
                        fixture_catalog =
                            PathBuf::from(next_arg(args, &mut index, "--fixture-catalog")?);
                    }
                    "--trace-id" => {
                        trace_id = Some(next_arg(args, &mut index, "--trace-id")?.to_string());
                    }
                    "--decision-id" => {
                        decision_id =
                            Some(next_arg(args, &mut index, "--decision-id")?.to_string());
                    }
                    "--policy-id" => {
                        policy_id = Some(next_arg(args, &mut index, "--policy-id")?.to_string());
                    }
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown parser-oracle flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Reports(ReportsArgs {
                mode: ReportsMode::ParserOracle {
                    partition,
                    gate_mode,
                    seed,
                    fixture_catalog,
                    trace_id,
                    decision_id,
                    policy_id,
                    out,
                },
            }))
        }
        "lowering-gap" => {
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "lowering-gap"
            while index < args.len() {
                match args[index].as_str() {
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown lowering-gap flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Reports(ReportsArgs {
                mode: ReportsMode::LoweringGap { out },
            }))
        }
        other => Err(format!("unknown reports subcommand `{other}`")),
    }
}

fn parse_test_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Test));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Test)),
        "test262" => {
            if args.len() == 1 {
                return Err("test test262 requires --out-dir <dir>".to_string());
            }

            let mut out_dir: Option<PathBuf> = None;
            let mut suite_path: Option<PathBuf> = None;

            let mut index = 1; // Skip "test262"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--suite-path" => {
                        suite_path =
                            Some(PathBuf::from(next_arg(args, &mut index, "--suite-path")?))
                    }
                    flag => return Err(format!("unknown test262 flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir =
                out_dir.ok_or_else(|| "test test262 requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Test(TestArgs {
                mode: TestMode::Test262 {
                    out_dir,
                    suite_path,
                },
            }))
        }
        "lockstep" => {
            let mut config: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "lockstep"
            while index < args.len() {
                match args[index].as_str() {
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown lockstep flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Test(TestArgs {
                mode: TestMode::Lockstep { config, out },
            }))
        }
        other => Err(format!("unknown test subcommand `{other}`")),
    }
}

fn parse_synth_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Synth));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Synth)),
        "kernel-contract" => {
            if args.len() == 1 {
                return Err("synth kernel-contract requires --out-dir <dir>".to_string());
            }

            let mut out_dir: Option<PathBuf> = None;

            let mut index = 1; // Skip "kernel-contract"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    flag => return Err(format!("unknown kernel-contract flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "synth kernel-contract requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Synth(SynthArgs {
                mode: SynthMode::KernelContract { out_dir },
            }))
        }
        "law-mining" => {
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "law-mining"
            while index < args.len() {
                match args[index].as_str() {
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown law-mining flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Synth(SynthArgs {
                mode: SynthMode::LawMining { out },
            }))
        }
        other => Err(format!("unknown synth subcommand `{other}`")),
    }
}

fn parse_orchestrate_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Orchestrate));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Orchestrate)),
        "context-refactor" => {
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "context-refactor"
            while index < args.len() {
                match args[index].as_str() {
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown context-refactor flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Orchestrate(OrchestrateArgs {
                mode: OrchestrateMode::ContextRefactor { out },
            }))
        }
        "tail-latency" => {
            if args.len() == 1 {
                return Err("orchestrate tail-latency requires --out-dir <dir>".to_string());
            }

            let mut out_dir: Option<PathBuf> = None;

            let mut index = 1; // Skip "tail-latency"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    flag => return Err(format!("unknown tail-latency flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "orchestrate tail-latency requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Orchestrate(OrchestrateArgs {
                mode: OrchestrateMode::TailLatency { out_dir },
            }))
        }
        other => Err(format!("unknown orchestrate subcommand `{other}`")),
    }
}

fn parse_runtime_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Runtime));
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Runtime)),
        "diagnostics" => {
            if args.len() == 1 {
                return Err("runtime diagnostics requires --input <file>".to_string());
            }

            let mut input: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut summary = false;

            let mut index = 1; // Skip "diagnostics"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--summary" => summary = true,
                    flag => return Err(format!("unknown diagnostics flag `{flag}`")),
                }
                index += 1;
            }

            let input =
                input.ok_or_else(|| "runtime diagnostics requires --input <file>".to_string())?;

            Ok(CommandSpec::Runtime(RuntimeArgs {
                mode: RuntimeMode::Diagnostics {
                    input,
                    out_dir,
                    summary,
                },
            }))
        }
        other => Err(format!("unknown runtime subcommand `{other}`")),
    }
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter()
        .any(|value| matches!(value.as_str(), "--help" | "-h"))
}

fn execute_compile(args: CompileArgs) -> Result<i32, String> {
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let source_label = args.input.display().to_string();
    let prepared = prepare_source_entry_for_public_entrypoints(
        source.as_str(),
        source_label.as_str(),
        args.trace_id.as_str(),
        args.decision_id.as_str(),
        args.policy_id.as_str(),
    )
    .map_err(|error| format!("source ingestion failed for `{source_label}`: {error}"))?;
    let parser_options = ParserOptions::default();
    let parser = CanonicalEs2020Parser;
    let (parse_result, parse_event_ir) = parser.parse_with_event_ir(
        prepared.prepared_source.as_str(),
        args.parse_goal,
        &parser_options,
    );
    let syntax_tree = parse_result.map_err(|error| format!("parse failed: {error}"))?;

    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        &source_label,
        &prepared.prepared_source,
    );
    let typed_hostcall_capabilities = prepared
        .normalization_output
        .as_ref()
        .map(|out| out.ordered_hostcall_capabilities.clone())
        .unwrap_or_default();
    let lowering = lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new(
            args.trace_id.clone(),
            args.decision_id.clone(),
            args.policy_id.clone(),
        )
        .with_typed_hostcall_capabilities(typed_hostcall_capabilities),
    )
    .map_err(|error| format!("lowering failed: {error}"))?;

    let hashes = CompileArtifactHashes {
        parse_event_ir: parse_event_ir.canonical_hash(),
        ir0: ir0.content_hash().to_string(),
        ir1: lowering.ir1.content_hash().to_string(),
        ir2: lowering.ir2.content_hash().to_string(),
        ir3: lowering.ir3.content_hash().to_string(),
    };

    let artifact = CompileArtifact {
        schema_version: COMPILE_ARTIFACT_SCHEMA_VERSION.to_string(),
        generated_unix_ns: args.generated_unix_ns.unwrap_or_else(current_unix_ns),
        source_path: source_label,
        parse_goal: args.parse_goal.as_str().to_string(),
        source_ingestion: prepared.source_ingestion.clone(),
        trace_id: args.trace_id,
        decision_id: args.decision_id,
        policy_id: args.policy_id,
        hashes: hashes.clone(),
        parse_event_ir,
        ir0,
        lowering,
    };

    write_json_file(&args.out, &artifact)?;

    let output = CompileCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id: artifact.trace_id.clone(),
        decision_id: artifact.decision_id.clone(),
        policy_id: artifact.policy_id.clone(),
        artifact_path: args.out.display().to_string(),
        parse_goal: artifact.parse_goal,
        source_ingestion: artifact.source_ingestion.clone(),
        hashes,
        lowering_event_count: artifact.lowering.events.len(),
        lowering_witness_count: artifact.lowering.witnesses.len(),
        observability_mode: default_capture_observability_mode(),
    };
    print_json(&output)?;
    Ok(0)
}

fn parse_witness_public_key(value: &str) -> Result<VerificationKey, String> {
    let bytes = hex::decode(value)
        .map_err(|_| "witness public keys must contain 64 hexadecimal characters".to_string())?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "witness public keys must contain exactly 32 bytes".to_string())?;
    VerificationKey::from_bytes(bytes)
        .map_err(|error| format!("invalid witness verification key: {error}"))
}

/// Preserve source witnesses, trust configuration, and private keys even if an
/// operator accidentally supplies an existing path as the output destination.
fn write_new_witness_artifact<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    use std::io::Write;
    let bytes = encode_json_value(value, "witness artifact")?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            format!(
                "cannot create new witness artifact `{}`: {error}",
                path.display()
            )
        })?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            format!(
                "failed to write witness artifact `{}`: {error}",
                path.display()
            )
        })
}

fn read_native_observation_input(path: &Path, max_bytes: usize) -> Result<String, String> {
    use std::io::Read;
    let file = fs::File::open(path)
        .map_err(|error| format!("failed to read `{}`: {error}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("failed to read `{}`: {error}", path.display()))?;
    if bytes.len() > max_bytes {
        return Err(format!(
            "native observation input `{}` exceeds {max_bytes} bytes",
            path.display(),
        ));
    }
    String::from_utf8(bytes).map_err(|error| {
        format!(
            "native observation input `{}` is not UTF-8: {error}",
            path.display()
        )
    })
}

fn load_authenticated_witness_candidate(
    path: &Path,
    trust: &WitnessTrustArgs,
) -> Result<(CapabilityWitness, CapabilityWitnessTrustRoot), String> {
    let witness: CapabilityWitness = load_json_file(path)?;
    let root =
        load_pinned_capability_witness_trust(Some(&witness), Some(trust), witness.epoch.as_u64())?
            .ok_or_else(|| "witness candidate requires an external trust root".to_string())?;
    if !WitnessSchemaVersion::CURRENT.is_compatible_with(&witness.schema_version) {
        return Err("witness candidate schema is incompatible".to_string());
    }
    if !matches!(
        witness.lifecycle_state,
        LifecycleState::Draft | LifecycleState::Validated | LifecycleState::Promoted
    ) {
        return Err("witness approval requires a Draft, Validated, or Promoted candidate; active and terminal artifacts are immutable".to_string());
    }
    if witness.required_capabilities.is_empty()
        || !witness
            .required_capabilities
            .is_disjoint(&witness.denied_capabilities)
    {
        return Err(
            "witness candidate has an empty or contradictory capability envelope".to_string(),
        );
    }
    witness
        .verify_integrity()
        .map_err(|error| format!("witness candidate integrity failed: {error}"))?;
    witness
        .verify_proof_coverage()
        .map_err(|error| format!("witness candidate proof coverage failed: {error}"))?;
    if !root
        .synthesizer_verification_keys
        .iter()
        .any(|key| witness.verify_synthesizer_signature(key).is_ok())
    {
        return Err(
            "witness candidate synthesis signer is not authorized by the pinned root".to_string(),
        );
    }
    let theorem_key = witness
        .metadata
        .get("trusted_synthesizer_verification_key")
        .ok_or_else(|| "witness candidate is missing its signed theorem authority".to_string())?;
    let theorem_key = parse_witness_public_key(theorem_key)?;
    if !root.synthesizer_verification_keys.contains(&theorem_key)
        || witness.verify_synthesizer_signature(&theorem_key).is_err()
    {
        return Err(
            "witness theorem authority must be the root-authorized candidate synthesizer"
                .to_string(),
        );
    }
    Ok((witness, root))
}

fn execute_witness(args: WitnessArgs) -> Result<i32, String> {
    match args {
        WitnessArgs::TrustRoot {
            synthesizer_keys,
            promotion_keys,
            quorum,
            out,
        } => {
            let synthesizer_keys = synthesizer_keys
                .iter()
                .map(|key| parse_witness_public_key(key))
                .collect::<Result<Vec<_>, _>>()?;
            let promotion_keys = promotion_keys
                .iter()
                .map(|key| parse_witness_public_key(key))
                .collect::<Result<Vec<_>, _>>()?;
            let root = CapabilityWitnessTrustRoot::new(synthesizer_keys, promotion_keys, quorum)
                .map_err(|error| format!("invalid witness trust configuration: {error}"))?;
            let digest = root
                .canonical_digest()
                .map_err(|error| error.to_string())?
                .to_hex();
            write_new_witness_artifact(&out, &root)?;
            print_json(&serde_json::json!({
                "command": "witness trust-root",
                "path": out,
                "canonical_digest": digest,
                "required_promotion_signatures": root.required_promotion_signatures,
                "synthesizer_keys": root.synthesizer_verification_keys.len(),
                "promotion_keys": root.promotion_verification_keys.len(),
            }))?;
            Ok(0)
        }
        WitnessArgs::Observe {
            witness,
            input,
            corpus,
            signing_key,
            trust,
            candidate_capabilities,
            allow_process_shape_reads,
            instruction_budget,
            max_executions,
            observations_out,
            out,
        } => {
            if observations_out == out {
                return Err(
                    "observe requires distinct witness and observation output paths".to_string(),
                );
            }
            let (candidate, root) = load_authenticated_witness_candidate(&witness, &trust)?;
            let key = read_private_evidence_signing_key(&signing_key)?;
            let source =
                read_native_observation_input(&input, NATIVE_OBSERVATION_MAX_SOURCE_BYTES)?;
            let corpus_json =
                read_native_observation_input(&corpus, NATIVE_OBSERVATION_MAX_CORPUS_BYTES)?;
            let corpus: NativeObservationCorpus = serde_json::from_str(&corpus_json)
                .map_err(|error| format!("failed to parse native observation corpus: {error}"))?;
            let mut config = NativeObservationConfig {
                expected_epoch: SecurityEpoch::from_raw(trust.epoch),
                timestamp_ns: current_unix_ns(),
                candidate_capabilities,
                allow_process_shape_reads,
                ..Default::default()
            };
            if let Some(instruction_budget) = instruction_budget {
                config.instruction_budget = instruction_budget;
            }
            if let Some(max_executions) = max_executions {
                config.max_executions = max_executions;
            }
            let observed =
                observe_native_witness(&candidate, &source, &corpus, &config, &root, &key)
                    .map_err(|error| format!("native witness observation failed: {error}"))?;
            // The signed execution record must be durable before its witness.
            // Divergence still produces an inspectable transcript, but cannot
            // publish a candidate claiming equivalent behavior.
            write_new_witness_artifact(&observations_out, &observed.transcript)?;
            let structural_errors = observed
                .witness
                .as_ref()
                .map(|witness| WitnessValidator::new().validate_structural(witness));
            let eligible_for_approval = structural_errors.as_ref().is_some_and(Vec::is_empty);
            if let Some(witness) = observed.witness.as_ref() {
                write_new_witness_artifact(&out, witness).map_err(|error| {
                    format!(
                        "{error}; signed observations were retained at `{}`",
                        observations_out.display()
                    )
                })?;
            }
            print_json(&serde_json::json!({
                "command": "witness observe",
                "witness_path": observed.witness.as_ref().map(|_| &out),
                "observations_path": observations_out,
                "witness_id": observed.witness.as_ref().map(|witness| &witness.witness_id),
                "lifecycle_state": observed.witness.as_ref().map(|witness| &witness.lifecycle_state),
                "candidate_matches_baseline": observed.transcript.body.candidate_matches_baseline,
                "baseline_executions": observed.transcript.body.baseline_executions,
                "candidate_executions": observed.transcript.body.candidate_executions,
                "ablation_executions": observed.transcript.body.ablation_executions,
                "ablation_breakages": observed.transcript.body.ablation_breakages,
                "confidence": observed.transcript.body.confidence,
                "eligible_for_approval": eligible_for_approval,
                "structural_errors": structural_errors,
                "failure": observed.transcript.body.failure,
            }))?;
            Ok(if eligible_for_approval { 0 } else { 3 })
        }
        WitnessArgs::Evaluate {
            witness,
            theorem_input,
            signing_key,
            trust,
            out,
        } => {
            let (candidate, root) = load_authenticated_witness_candidate(&witness, &trust)?;
            let key = read_private_evidence_signing_key(&signing_key)?;
            let public_key = key.verification_key();
            if !root.synthesizer_verification_keys.contains(&public_key)
                || candidate.verify_synthesizer_signature(&public_key).is_err()
                || candidate
                    .metadata
                    .get("trusted_synthesizer_verification_key")
                    != Some(&public_key.to_hex())
            {
                return Err("theorem evaluation key must match the authenticated candidate synthesizer and its signed theorem-key binding".to_string());
            }
            let input: PromotionTheoremInput = load_json_file(&theorem_input)?;
            let report = candidate
                .evaluate_promotion_theorems_signed_by(&input, &key)
                .map_err(|error| format!("witness theorem evaluation failed: {error}"))?;
            write_new_witness_artifact(&out, &report)?;
            print_json(&serde_json::json!({
                "command": "witness evaluate",
                "path": out,
                "witness_id": candidate.witness_id,
                "all_passed": report.all_passed,
                "checks": report.results.len(),
                "empirical_trials": candidate.confidence.n_trials,
            }))?;
            Ok(if report.all_passed { 0 } else { 3 })
        }
        WitnessArgs::Approve {
            witness,
            theorem_report,
            approval_keys,
            trust,
            out,
        } => {
            if approval_keys.is_empty() {
                return Err(
                    "witness approval requires an explicit private approval key".to_string()
                );
            }
            let (mut candidate, root) = load_authenticated_witness_candidate(&witness, &trust)?;
            let structural_errors = WitnessValidator::new().validate_structural(&candidate);
            if !structural_errors.is_empty() {
                return Err(format!(
                    "witness approval requires valid observed evidence under the existing confidence policy: {structural_errors:?}"
                ));
            }
            let report: PromotionTheoremReport = load_json_file(&theorem_report)?;
            candidate
                .apply_promotion_theorem_report(&report)
                .map_err(|error| {
                    format!("witness theorem report authentication failed: {error}")
                })?;
            if !report.all_passed {
                return Err("witness theorem report contains failed policy checks".to_string());
            }
            // Never discard earlier signatures when an altered theorem report
            // or candidate is presented to the next independent approver.
            let existing = candidate
                .verified_promotion_signers(&root)
                .map_err(|error| format!("collected witness approvals are invalid: {error}"))?;
            if candidate.lifecycle_state == LifecycleState::Promoted
                && existing.len() < root.required_promotion_signatures
            {
                return Err("promoted witness does not meet the pinned approval quorum".to_string());
            }
            if candidate.lifecycle_state == LifecycleState::Draft {
                candidate
                    .transition_to(LifecycleState::Validated)
                    .map_err(|error| error.to_string())?;
            }
            for path in approval_keys {
                let key = read_private_evidence_signing_key(&path)?;
                if !root
                    .promotion_verification_keys
                    .contains(&key.verification_key())
                {
                    return Err(
                        "approval key is not an authorized promotion signer in the pinned root"
                            .to_string(),
                    );
                }
                candidate
                    .add_promotion_signature(&key)
                    .map_err(|error| format!("witness approval failed: {error}"))?;
            }
            let signers = candidate
                .verified_promotion_signers(&root)
                .map_err(|error| format!("witness approval verification failed: {error}"))?;
            let quorum_met = signers.len() >= root.required_promotion_signatures;
            if quorum_met {
                if candidate.lifecycle_state == LifecycleState::Validated {
                    candidate
                        .transition_to_with_trust_root(LifecycleState::Promoted, &root)
                        .map_err(|error| format!("witness promotion failed: {error}"))?;
                }
                let errors = WitnessValidator::with_trust_root(root.clone())
                    .validate_for_security_decision(&candidate);
                if !errors.is_empty() {
                    return Err(format!("witness promotion validation failed: {errors:?}"));
                }
            }
            // The theorem model and explicit approvals do not create shadow
            // observations. Preserve the signed empirical evidence exactly;
            // this workflow never marks a candidate Active.
            write_new_witness_artifact(&out, &candidate)?;
            print_json(&serde_json::json!({
                "command": "witness approve",
                "path": out,
                "witness_id": candidate.witness_id,
                "lifecycle_state": candidate.lifecycle_state,
                "quorum_met": quorum_met,
                "approval_signers": signers.iter().map(VerificationKey::to_hex).collect::<Vec<_>>(),
                "required_promotion_signatures": root.required_promotion_signatures,
                "empirical_trials": candidate.confidence.n_trials,
            }))?;
            Ok(if quorum_met { 0 } else { 3 })
        }
    }
}

fn execute_check(args: CheckArgs) -> Result<i32, String> {
    if args.emit_witness.is_some() != args.witness_signing_key.is_some()
        || args.emit_witness.is_some() != args.witness_epoch.is_some()
    {
        return Err(
            "witness synthesis requires an explicit private signing key and epoch".to_string(),
        );
    }
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let source_label = args.input.display().to_string();
    let report = analyze_authority_footprint(&source, source_label.as_str(), args.parse_goal);

    if let Some(witness_path) = args.emit_witness.as_ref() {
        if report.outcome() != CheckOutcome::Clean {
            return Err(format!(
                "cannot emit PLAS capability witness for `{}`: authority check outcome is {:?} (must be Clean)",
                args.input.display(),
                report.outcome()
            ));
        }
        let signing_key =
            read_private_evidence_signing_key(args.witness_signing_key.as_deref().ok_or_else(
                || "--emit-witness requires --witness-signing-key <private.seed>".to_string(),
            )?)?;
        let epoch = args.witness_epoch.ok_or_else(|| {
            "--emit-witness requires --witness-epoch <positive integer>".to_string()
        })?;
        let witness = synthesize_check_capability_witness(
            &report,
            args.parse_goal,
            signing_key,
            SecurityEpoch::from_raw(epoch),
        )?;
        write_json_file(witness_path, &witness)?;
    }

    // Optional content-addressed bundle: run_manifest.json + events.jsonl.
    // The report carries no wall-clock/host facts, so the bundle is replay-stable.
    if let Some(out_dir) = args.out.as_ref() {
        write_json_file(&out_dir.join("run_manifest.json"), &report)?;
        write_bytes_file(
            &out_dir.join("events.jsonl"),
            render_check_events_jsonl(&report)?.as_bytes(),
        )?;
    }

    match args.format {
        CheckOutputFormat::Human => println!("{}", report.render_human()),
        CheckOutputFormat::Json => print_json(&report)?,
    }

    Ok(report.outcome().exit_code())
}

fn synthesize_check_capability_witness(
    report: &AuthorityFootprintReport,
    parse_goal: ParseGoal,
    signing_key: SigningKey,
    epoch: SecurityEpoch,
) -> Result<CapabilityWitness, String> {
    let schema_id = SchemaId::from_definition(b"frankenctl.check.plas-witness.v1");
    let extension_id = derive_id(
        ObjectDomain::Attestation,
        "frankenctl-check",
        &schema_id,
        report.source_sha256.as_bytes(),
    )
    .map_err(|error| format!("failed to derive witness extension id: {error}"))?;
    let policy_id = derive_id(
        ObjectDomain::Attestation,
        "frankenctl-check",
        &schema_id,
        b"frankenctl.check.v1",
    )
    .map_err(|error| format!("failed to derive witness policy id: {error}"))?;

    let mut required_tags: BTreeSet<String> = run_cli_capability_set(parse_goal, false)
        .into_iter()
        .map(|cap| cap.to_string())
        .collect();
    for req in &report.required_capabilities {
        required_tags.insert(req.capability_tag.clone());
    }

    let report_hash = ContentHash::compute(report.report_sha256.as_bytes());
    let synthesizer_verification_key = signing_key.verification_key().to_hex();
    let mut builder = WitnessBuilder::new(extension_id, policy_id, epoch, 0, signing_key)
        .transcript_hash(report_hash)
        // Static analysis does not execute ablation trials or approve promotion.
        .confidence(ConfidenceInterval::from_trials(0, 0))
        .meta("witness_purpose", "static_authority_draft")
        .meta(
            "trusted_synthesizer_verification_key",
            synthesizer_verification_key,
        )
        .meta("source_path", report.source_path.clone())
        .meta("source_sha256", report.source_sha256.clone())
        .meta("report_sha256", report.report_sha256.clone())
        .meta("parse_goal", report.parse_goal.clone());

    for tag in &required_tags {
        let cap = PolicyCapability::new(tag.as_str());
        let proof_artifact_id = derive_id(
            ObjectDomain::EvidenceRecord,
            "frankenctl-check",
            &schema_id,
            format!("{}:{tag}", report.report_sha256).as_bytes(),
        )
        .map_err(|error| format!("failed to derive witness proof id for `{tag}`: {error}"))?;
        builder = builder.require(cap.clone()).proof(ProofObligation {
            capability: cap,
            kind: ProofKind::StaticAnalysis,
            proof_artifact_id,
            justification: format!(
                "frankenctl check clean static authority footprint ({})",
                report.report_sha256
            ),
            artifact_hash: report_hash,
        });
    }

    for ambient_tag in [
        "env_read",
        "process_spawn",
        "network_egress",
        "fs_read",
        "fs_write",
    ] {
        if !required_tags.contains(ambient_tag) {
            builder = builder.deny(
                PolicyCapability::new(ambient_tag),
                "not present in clean static authority footprint",
            );
        }
    }

    builder
        .build()
        .map_err(|error| format!("failed to synthesize PLAS capability witness: {error}"))
}

/// The root and epoch come from operator configuration, separately from the
/// untrusted witness or replay report. A digest found inside either artifact
/// is never accepted as its own trust pin.
fn load_pinned_capability_witness_trust(
    witness: Option<&CapabilityWitness>,
    trust: Option<&WitnessTrustArgs>,
    execution_epoch: u64,
) -> Result<Option<CapabilityWitnessTrustRoot>, String> {
    match (witness, trust) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err("witness trust was supplied for an execution without a capability witness".to_string()),
        (Some(_), None) => Err("capability witness requires an independently pinned --witness-trust-root, --expected-witness-trust-digest, and --witness-epoch before execution".to_string()),
        (Some(_), Some(trust)) => {
            if trust.epoch != execution_epoch {
                return Err(format!(
                    "witness trust epoch {} differs from execution epoch {execution_epoch}",
                    trust.epoch,
                ));
            }
            let root: CapabilityWitnessTrustRoot = load_json_file(&trust.root)?;
            let digest = root
                .canonical_digest()
                .map_err(|error| format!("invalid capability witness trust root: {error}"))?
                .to_hex();
            if digest != trust.expected_digest {
                return Err("capability witness trust root differs from its independent pin".to_string());
            }
            Ok(Some(root))
        }
    }
}

/// One JSON object per finding, newline-delimited (`events.jsonl`). Deterministic
/// for a given report (struct field order is fixed; no wall-clock content).
fn render_check_events_jsonl(report: &AuthorityFootprintReport) -> Result<String, String> {
    let mut lines = String::new();
    for finding in &report.findings {
        let encoded = serde_json::to_string(finding)
            .map_err(|error| format!("failed to encode check finding: {error}"))?;
        lines.push_str(&encoded);
        lines.push('\n');
    }
    Ok(lines)
}

fn execute_onboard(args: OnboardArgs) -> Result<i32, String> {
    let (root_dir, entry_relative) = resolve_package_entry(&args.target, args.root.as_deref())?;
    let root_label = root_dir.display().to_string();
    let report = onboard_package(&root_dir, &entry_relative, &root_label, args.parse_goal);

    // Optional content-addressed bundle: run_manifest.json + events.jsonl.
    // The report carries no wall-clock/host facts beyond the root label, so the
    // bundle is replay-stable for a fixed package + invocation.
    if let Some(out_dir) = args.out.as_ref() {
        write_json_file(&out_dir.join("run_manifest.json"), &report)?;
        write_bytes_file(
            &out_dir.join("events.jsonl"),
            render_onboard_events_jsonl(&report)?.as_bytes(),
        )?;
    }

    match args.format {
        CheckOutputFormat::Human => println!("{}", report.render_human()),
        CheckOutputFormat::Json => print_json(&report)?,
    }

    Ok(report.outcome().exit_code())
}

fn execute_diff_behavior(args: DiffBehaviorArgs) -> Result<i32, String> {
    let (before_root, before_entry) =
        resolve_package_entry(&args.before, args.before_root.as_deref())?;
    let (after_root, after_entry) = resolve_package_entry(&args.after, args.after_root.as_deref())?;
    let before_label = args
        .before_label
        .unwrap_or_else(|| args.before.display().to_string());
    let after_label = args
        .after_label
        .unwrap_or_else(|| args.after.display().to_string());

    let before_report =
        onboard_package(&before_root, &before_entry, &before_label, args.parse_goal);
    let after_report = onboard_package(&after_root, &after_entry, &after_label, args.parse_goal);
    let report = diff_package_behavior(&before_label, &before_report, &after_label, &after_report);

    if let Some(out_dir) = args.out.as_ref() {
        write_json_file(&out_dir.join("run_manifest.json"), &report)?;
        write_json_file(&out_dir.join("behavior_diff_report.json"), &report)?;
        write_json_file(&out_dir.join("before_intake_report.json"), &before_report)?;
        write_json_file(&out_dir.join("after_intake_report.json"), &after_report)?;
        write_bytes_file(
            &out_dir.join("events.jsonl"),
            render_diff_behavior_events_jsonl(&report)?.as_bytes(),
        )?;
    }

    match args.format {
        CheckOutputFormat::Human => println!("{}", report.render_human()),
        CheckOutputFormat::Json => print_json(&report)?,
    }

    Ok(report.outcome().exit_code())
}

/// One JSON object per actionable item (denied ambient access, IFC finding,
/// unanalyzable module, mode-divergent edge), newline-delimited. Deterministic
/// for a given report (the report's vectors are pre-sorted; no wall-clock).
fn render_onboard_events_jsonl(report: &PackageIntakeReport) -> Result<String, String> {
    let mut lines = String::new();
    let mut push = |value: serde_json::Value| -> Result<(), String> {
        let encoded = serde_json::to_string(&value)
            .map_err(|error| format!("failed to encode onboard event: {error}"))?;
        lines.push_str(&encoded);
        lines.push('\n');
        Ok(())
    };
    for denied in &report.denied_ambient_authority {
        push(serde_json::json!({
            "event": "onboard.denied_ambient_authority",
            "module": denied.module,
            "accessor": denied.accessor,
            "message": denied.message,
        }))?;
    }
    for finding in &report.ifc_flow_inventory.required_declassifications {
        push(serde_json::json!({
            "event": "onboard.required_declassification",
            "module": finding.module,
            "message": finding.message,
        }))?;
    }
    for finding in &report.ifc_flow_inventory.unsupported_flows {
        push(serde_json::json!({
            "event": "onboard.unsupported_flow",
            "module": finding.module,
            "message": finding.message,
        }))?;
    }
    for module in &report.ifc_flow_inventory.unanalyzable_modules {
        push(serde_json::json!({
            "event": "onboard.unanalyzable_module",
            "module": module.module,
            "reason": module.reason,
        }))?;
    }
    for edge in &report.module_resolution_report.edges {
        if edge.modes_agree {
            continue;
        }
        push(serde_json::json!({
            "event": "onboard.resolution_divergence",
            "from_module": edge.from_module,
            "specifier": edge.specifier,
        }))?;
    }
    Ok(lines)
}

fn render_diff_behavior_events_jsonl(report: &BehavioralDiffReport) -> Result<String, String> {
    let mut lines = String::new();
    let mut push = |value: serde_json::Value| -> Result<(), String> {
        let encoded = serde_json::to_string(&value)
            .map_err(|error| format!("failed to encode diff-behavior event: {error}"))?;
        lines.push_str(&encoded);
        lines.push('\n');
        Ok(())
    };

    for capability in &report.capability_delta.added {
        push(serde_json::json!({
            "event": "diff_behavior.capability_added",
            "capability_tag": &capability.capability_tag,
            "capability": capability.capability,
            "sites": &capability.sites,
        }))?;
    }
    for capability in &report.capability_delta.removed {
        push(serde_json::json!({
            "event": "diff_behavior.capability_removed",
            "capability_tag": &capability.capability_tag,
            "capability": capability.capability,
        }))?;
    }
    for finding in &report.ambient_authority_delta.added {
        push(serde_json::json!({
            "event": "diff_behavior.ambient_authority_added",
            "module": &finding.module,
            "accessor": &finding.accessor,
            "implied_capability": finding.implied_capability,
            "message": &finding.message,
        }))?;
    }
    for finding in &report.ifc_delta.added_required_declassifications {
        push(serde_json::json!({
            "event": "diff_behavior.required_declassification_added",
            "module": &finding.module,
            "message": &finding.message,
        }))?;
    }
    for finding in &report.ifc_delta.added_unsupported_flows {
        push(serde_json::json!({
            "event": "diff_behavior.unsupported_flow_added",
            "module": &finding.module,
            "message": &finding.message,
        }))?;
    }
    for dep in &report.boundary_delta.added_external_dependencies {
        push(serde_json::json!({
            "event": "diff_behavior.external_dependency_added",
            "specifier": &dep.specifier,
            "sites": &dep.sites,
        }))?;
    }
    for module in &report.boundary_delta.added_unanalyzable_modules {
        push(serde_json::json!({
            "event": "diff_behavior.unanalyzable_module_added",
            "module": &module.module,
            "reason": &module.reason,
        }))?;
    }
    for edge in &report.boundary_delta.added_resolution_divergences {
        push(serde_json::json!({
            "event": "diff_behavior.resolution_divergence_added",
            "from_module": &edge.from_module,
            "specifier": &edge.specifier,
            "outcomes": &edge.outcomes,
        }))?;
    }
    if report.delta_count == 0 {
        push(serde_json::json!({
            "event": "diff_behavior.unchanged",
            "before": &report.before.report_sha256,
            "after": &report.after.report_sha256,
        }))?;
    }
    Ok(lines)
}

/// Resolve the onboard target into `(root_dir, entry-relative-forward-slash)`.
/// A directory target auto-detects its entry; a file target derives its root
/// from `--root` or the file's parent directory. Fail-closed: the entry must
/// exist and live under the root.
fn resolve_package_entry(
    target: &Path,
    root_override: Option<&Path>,
) -> Result<(PathBuf, String), String> {
    let metadata = fs::metadata(target)
        .map_err(|error| format!("cannot stat `{}`: {error}", target.display()))?;
    if metadata.is_dir() {
        let root = fs::canonicalize(target)
            .map_err(|error| format!("cannot canonicalize root `{}`: {error}", target.display()))?;
        let entry_abs = detect_package_entry(&root)?;
        let entry_relative = relative_within_root(&root, &entry_abs)?;
        Ok((root, entry_relative))
    } else {
        let entry_abs = fs::canonicalize(target).map_err(|error| {
            format!("cannot canonicalize entry `{}`: {error}", target.display())
        })?;
        let root = match root_override {
            Some(root) => fs::canonicalize(root).map_err(|error| {
                format!("cannot canonicalize root `{}`: {error}", root.display())
            })?,
            None => entry_abs
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| "entry file has no parent directory".to_string())?,
        };
        let entry_relative = relative_within_root(&root, &entry_abs)?;
        Ok((root, entry_relative))
    }
}

/// Detect the entry file of a package directory: package.json `module` then
/// `main`, else the first existing `index.{js,mjs,cjs,ts,jsx,tsx}`.
fn detect_package_entry(root: &Path) -> Result<PathBuf, String> {
    let package_json = root.join("package.json");
    if let Ok(contents) = fs::read_to_string(&package_json)
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&contents)
    {
        for key in ["module", "main"] {
            if let Some(rel) = value.get(key).and_then(|v| v.as_str()) {
                let candidate = root.join(rel);
                if candidate.is_file() {
                    return fs::canonicalize(&candidate).map_err(|error| {
                        format!(
                            "cannot canonicalize entry `{}`: {error}",
                            candidate.display()
                        )
                    });
                }
            }
        }
    }
    for name in [
        "index.js",
        "index.mjs",
        "index.cjs",
        "index.ts",
        "index.jsx",
        "index.tsx",
    ] {
        let candidate = root.join(name);
        if candidate.is_file() {
            return fs::canonicalize(&candidate).map_err(|error| {
                format!(
                    "cannot canonicalize entry `{}`: {error}",
                    candidate.display()
                )
            });
        }
    }
    Err(format!(
        "no entry detected in `{}` (no package.json main/module and no index.{{js,mjs,cjs,ts,jsx,tsx}})",
        root.display()
    ))
}

/// Strip `root` from `entry` and return a forward-slash relative path. Errors if
/// the entry is not under the root (fail-closed).
fn relative_within_root(root: &Path, entry: &Path) -> Result<String, String> {
    let relative = entry.strip_prefix(root).map_err(|_| {
        format!(
            "entry `{}` is not within the package root `{}`",
            entry.display(),
            root.display()
        )
    })?;
    let mut parts = Vec::new();
    for component in relative.components() {
        if let std::path::Component::Normal(part) = component {
            parts.push(part.to_string_lossy().to_string());
        }
    }
    if parts.is_empty() {
        return Err("entry resolved to the package root itself".to_string());
    }
    Ok(parts.join("/"))
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn read_private_evidence_signing_key(path: &Path) -> Result<SigningKey, String> {
    use rustix::fs::{Mode, OFlags, open};
    use std::os::unix::fs::PermissionsExt;
    use zeroize::Zeroizing;

    // NONBLOCK prevents a FIFO substituted at the pathname from blocking open.
    // Inspect and read the same held descriptor; never check then reopen.
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|error| {
        format!(
            "failed to securely open private evidence key `{}`: {error}",
            path.display()
        )
    })?;
    let file = fs::File::from(descriptor);
    let metadata = file
        .metadata()
        .map_err(|error| format!("failed to inspect private evidence key: {error}"))?;
    if !metadata.is_file() {
        return Err("private evidence key must be a regular file".to_string());
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err("private evidence key must not grant group or other permissions".to_string());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(SIGNING_KEY_LEN + 1));
    file.take((SIGNING_KEY_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("failed to read private evidence key: {error}"))?;
    if bytes.len() != SIGNING_KEY_LEN {
        return Err("private evidence key must contain exactly 32 raw seed bytes".to_string());
    }
    let mut seed = Zeroizing::new([0u8; SIGNING_KEY_LEN]);
    seed.copy_from_slice(&bytes);
    SigningKey::from_bytes(*seed).map_err(|_| "private evidence signing key is invalid".to_string())
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn read_private_evidence_signing_key(_path: &Path) -> Result<SigningKey, String> {
    Err("secure regular-file evidence key loading is unavailable on this platform".to_string())
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn create_new_evidence_file(path: &Path, private: bool) -> Result<fs::File, String> {
    use rustix::fs::{Mode, OFlags, open};
    let mode = if private {
        Mode::RUSR | Mode::WUSR
    } else {
        Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::ROTH
    };
    open(
        path,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NONBLOCK,
        mode,
    )
    .map(fs::File::from)
    .map_err(|error| {
        format!(
            "cannot exclusively create evidence file `{}`: {error}",
            path.display()
        )
    })
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn create_new_evidence_file(_path: &Path, _private: bool) -> Result<fs::File, String> {
    Err("secure evidence identity initialization is unavailable on this platform".to_string())
}

fn initialize_runtime_evidence(args: &EvidenceInitArgs) -> Result<EvidenceInitOutput, String> {
    use std::io::Write;
    use zeroize::Zeroizing;

    validate_evidence_init_args(args)?;
    let mut seed = Zeroizing::new([0u8; SIGNING_KEY_LEN]);
    rand::rngs::OsRng
        .try_fill_bytes(&mut *seed)
        .map_err(|_| "operating-system randomness unavailable for evidence identity".to_string())?;
    let key = SigningKey::from_bytes(*seed)
        .map_err(|_| "generated evidence signing key was invalid".to_string())?;
    let epoch = SecurityEpoch::from_raw(args.epoch);
    let authority =
        RuntimeEvidenceAuthority::from_signing_key(&args.producer_id, key, epoch, 1, None)
            .map_err(|error| format!("invalid evidence identity configuration: {error}"))?;
    let identity = authority.verification_identity();
    let key_id = identity.key_provenance.key_id.clone();
    let snapshot = EvidenceTrustSnapshot::from_runtime_identities(epoch, [identity])
        .map_err(|error| format!("failed to construct public evidence trust: {error}"))?;
    let digest = snapshot
        .canonical_digest()
        .map_err(|error| format!("failed to hash public evidence trust: {error}"))?
        .to_hex();
    let public_bytes = serde_json::to_vec_pretty(&snapshot)
        .map_err(|error| format!("failed to encode public evidence trust: {error}"))?;

    // Exclusive creation protects existing files. Both descriptors are held
    // before writing secret bytes. This is not an atomic two-file transaction;
    // failures retain any newly created files and describe the partial state.
    let mut key_file = create_new_evidence_file(&args.key_out, true)?;
    let mut trust_file = create_new_evidence_file(&args.trust_out, false).map_err(|error| {
        format!(
            "{error}; an empty private-key destination remains at `{}`; no key was written",
            args.key_out.display()
        )
    })?;
    key_file.write_all(&*seed).and_then(|()| key_file.sync_all()).map_err(|error| {
        format!("private evidence key write/sync failed: {error}; partial new files remain at `{}` and `{}`", args.key_out.display(), args.trust_out.display())
    })?;
    trust_file.write_all(&public_bytes).and_then(|()| trust_file.sync_all()).map_err(|error| {
        format!("public evidence snapshot write/sync failed: {error}; private key was retained at `{}` and public snapshot may be incomplete at `{}`", args.key_out.display(), args.trust_out.display())
    })?;
    Ok(EvidenceInitOutput {
        schema_version: "franken-engine.frankenctl.evidence-init.v1".to_string(),
        producer_id: args.producer_id.clone(),
        key_id,
        epoch: args.epoch,
        private_key_path: args.key_out.display().to_string(),
        trust_snapshot_path: args.trust_out.display().to_string(),
        evidence_trust_snapshot_digest: digest,
    })
}

fn execute_evidence_init(args: EvidenceInitArgs) -> Result<i32, String> {
    print_json(&initialize_runtime_evidence(&args)?)?;
    Ok(0)
}

fn load_pinned_runtime_snapshot(
    trust: &ReplayEvidenceTrustArgs,
) -> Result<(EvidenceTrustSnapshot, String), String> {
    let snapshot = load_json_file::<EvidenceTrustSnapshot>(&trust.snapshot)?;
    let digest = snapshot
        .canonical_digest()
        .map_err(|error| format!("invalid runtime trust snapshot: {error}"))?
        .to_hex();
    if digest != trust.expected_digest {
        return Err(
            "trust snapshot digest does not match the operator's independent pin".to_string(),
        );
    }
    Ok((snapshot, digest))
}

fn load_configured_run_evidence_authority(
    args: &RunEvidenceAuthorityArgs,
) -> Result<LoadedRunEvidenceAuthority, String> {
    let load = || -> Result<LoadedRunEvidenceAuthority, String> {
        let (snapshot, digest) = load_pinned_runtime_snapshot(&args.trust)?;
        let key = read_private_evidence_signing_key(&args.key_file)?;
        let authority = RuntimeEvidenceAuthority::from_trusted_snapshot(
            &args.producer_id,
            key,
            &snapshot,
        )
        .map_err(|error| {
            format!(
                "configured runtime signing identity is not active in the pinned registry: {error}"
            )
        })?;
        Ok(LoadedRunEvidenceAuthority {
            authority,
            snapshot,
            digest,
        })
    };
    load().map_err(|error| {
        format!("configured runtime evidence authority rejected before execution: {error}")
    })
}

#[cfg(all(test, unix, not(any(target_os = "redox", target_os = "espidf"))))]
mod configured_evidence_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn directory() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "frankenctl-configured-evidence-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir_all(&dir).expect("test directory");
        dir
    }

    fn initialize(dir: &Path) -> (EvidenceInitArgs, RunEvidenceAuthorityArgs) {
        let init = EvidenceInitArgs {
            producer_id: "operator-runtime".to_string(),
            key_out: dir.join("private.seed"),
            trust_out: dir.join("public.json"),
            epoch: 7,
        };
        let output = initialize_runtime_evidence(&init).expect("initialize real files");
        let configured = RunEvidenceAuthorityArgs {
            key_file: init.key_out.clone(),
            producer_id: init.producer_id.clone(),
            trust: ReplayEvidenceTrustArgs {
                snapshot: init.trust_out.clone(),
                expected_digest: output.evidence_trust_snapshot_digest,
            },
        };
        (init, configured)
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("private test fixture");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("private permissions");
    }

    #[test]
    fn initialized_private_identity_reopens_and_signs_against_one_public_pin() {
        let dir = directory();
        let (init, args) = initialize(&dir);
        assert_eq!(
            fs::metadata(&init.key_out)
                .expect("private metadata")
                .permissions()
                .mode()
                & 0o077,
            0
        );
        assert_eq!(
            fs::metadata(&init.key_out).expect("private metadata").len(),
            32
        );
        let first = load_configured_run_evidence_authority(&args).expect("first reopen");
        let second = load_configured_run_evidence_authority(&args).expect("independent reopen");
        assert_eq!(
            first.authority.verification_identity(),
            second.authority.verification_identity()
        );
        assert_eq!(first.digest, args.trust.expected_digest);
        assert_eq!(first.snapshot.current_epoch.as_u64(), 7);
        let registry = first
            .snapshot
            .to_runtime_registry()
            .expect("external public registry");
        for (authority, payload) in [
            (&first.authority, b"run-one".as_slice()),
            (&second.authority, b"run-two".as_slice()),
        ] {
            let envelope = authority
                .sign_detached(payload, first.snapshot.current_epoch)
                .expect("sign genuine payload");
            registry
                .verify_detached(&envelope, payload, first.snapshot.current_epoch)
                .expect("verify genuine signature");
        }
        let seed = fs::read(&init.key_out).expect("private fixture bytes");
        let public = fs::read_to_string(&init.trust_out).expect("public snapshot");
        assert!(!public.contains(&serde_json::to_string(&seed).expect("test seed representation")));
        assert!(!format!("{:?}", first.authority).contains(&hex::encode(&seed)));
    }

    #[test]
    fn evidence_initialization_never_overwrites_and_reports_partial_reservations() {
        let dir = directory();
        let (init, _) = initialize(&dir);
        let private = fs::read(&init.key_out).expect("private original");
        let public = fs::read(&init.trust_out).expect("public original");
        assert!(initialize_runtime_evidence(&init).is_err());
        assert_eq!(fs::read(&init.key_out).expect("private retained"), private);
        assert_eq!(fs::read(&init.trust_out).expect("public retained"), public);

        let mut partial = init.clone();
        partial.key_out = dir.join("unused-private.seed");
        let error = initialize_runtime_evidence(&partial).expect_err("public destination exists");
        assert!(error.contains("no key was written"), "{error}");
        assert_eq!(
            fs::metadata(&partial.key_out)
                .expect("reserved private file")
                .len(),
            0
        );
        assert_eq!(
            fs::read(&init.trust_out).expect("public still retained"),
            public
        );

        let conflicting = EvidenceInitArgs {
            key_out: dir.join("conflict"),
            trust_out: dir.join("conflict"),
            ..init.clone()
        };
        assert!(initialize_runtime_evidence(&conflicting).is_err());
        assert!(!conflicting.key_out.exists());
        let alias = EvidenceInitArgs {
            key_out: dir.join("alias"),
            trust_out: dir.join(".").join("alias"),
            ..init.clone()
        };
        assert!(initialize_runtime_evidence(&alias).is_err());
        assert!(!alias.key_out.exists());
        let invalid = EvidenceInitArgs {
            producer_id: "  ".to_string(),
            key_out: dir.join("blank-key"),
            trust_out: dir.join("blank-public"),
            ..init
        };
        assert!(initialize_runtime_evidence(&invalid).is_err());
        assert!(!invalid.key_out.exists());
        assert!(!invalid.trust_out.exists());
    }

    #[test]
    fn private_seed_reader_rejects_wrong_sizes_zero_keys_and_nonregular_paths() {
        let dir = directory();
        for size in [0, 1, 31, 33, 4096] {
            let path = dir.join(format!("size-{size}"));
            write_private(&path, &vec![0x41; size]);
            let error = read_private_evidence_signing_key(&path).expect_err("strict size");
            assert!(
                error.contains("exactly 32 raw seed bytes"),
                "{size}: {error}"
            );
        }
        let zeros = dir.join("zeros");
        write_private(&zeros, &[0u8; 32]);
        assert!(read_private_evidence_signing_key(&zeros).is_err());
        assert!(read_private_evidence_signing_key(&dir).is_err());
        let regular = dir.join("valid");
        write_private(&regular, &[0x42u8; 32]);
        assert!(read_private_evidence_signing_key(&regular).is_ok());
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o644))
            .expect("public permissions");
        let error =
            read_private_evidence_signing_key(&regular).expect_err("public private-key file");
        assert!(error.contains("group or other permissions"));
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o400))
            .expect("owner-read permissions");
        assert!(read_private_evidence_signing_key(&regular).is_ok());
        let symlink = dir.join("symlink");
        std::os::unix::fs::symlink(&regular, &symlink).expect("symlink fixture");
        assert!(read_private_evidence_signing_key(&symlink).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn private_seed_reader_refuses_fifo_without_waiting_for_a_writer() {
        use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
        use std::sync::mpsc;
        use std::time::Duration;
        let path = directory().join("fifo");
        mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).expect("FIFO fixture");
        let rescue_path = path.clone();
        let (finished, completion) = mpsc::channel();
        let watchdog = std::thread::spawn(move || {
            if completion.recv_timeout(Duration::from_secs(2)).is_ok() {
                return false;
            }
            // A missing NONBLOCK regression must fail instead of hanging the
            // test process. Linux permits this bounded rescue peer without a
            // partner; it is never opened on the successful no-peer path.
            let peer = open(
                &rescue_path,
                OFlags::RDWR
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC
                    | OFlags::NOFOLLOW
                    | OFlags::NOCTTY,
                Mode::empty(),
            )
            .expect("bounded FIFO rescue peer");
            let _ = completion.recv_timeout(Duration::from_secs(2));
            drop(peer);
            true
        });
        let result = read_private_evidence_signing_key(&path);
        let _ = finished.send(());
        let rescued = watchdog.join().expect("join FIFO watchdog");
        assert!(
            !rescued,
            "private key loader blocked until a rescue FIFO peer appeared"
        );
        let error = result.expect_err("FIFO is not a key file");
        assert!(error.contains("regular file"), "{error}");
    }

    #[test]
    fn configured_seed_and_public_pin_fail_closed_independently() {
        let dir = directory();
        let (_, args) = initialize(&dir);
        let mut wrong_pin = args.clone();
        wrong_pin.trust.expected_digest = "00".repeat(32);
        wrong_pin.key_file = dir.join("not-opened-before-pin-check");
        let error = load_configured_run_evidence_authority(&wrong_pin)
            .err()
            .expect("wrong pin");
        assert!(error.contains("independent pin"), "{error}");
        let mut wrong_producer = args.clone();
        wrong_producer.producer_id = "other-producer".to_string();
        let error = load_configured_run_evidence_authority(&wrong_producer)
            .err()
            .expect("wrong producer");
        assert!(error.contains("not registered"), "{error}");
        let mut wrong_key = args.clone();
        wrong_key.key_file = dir.join("wrong.seed");
        write_private(&wrong_key.key_file, &[0x62; 32]);
        let error = load_configured_run_evidence_authority(&wrong_key)
            .err()
            .expect("wrong key");
        assert!(error.contains("not registered"), "{error}");
        assert!(!error.contains(&hex::encode([0x62; 32])));

        let mut snapshot: EvidenceTrustSnapshot =
            load_json_file(&args.trust.snapshot).expect("public snapshot");
        snapshot.current_epoch = SecurityEpoch::from_raw(6);
        let mut future = args.clone();
        future.trust.snapshot = dir.join("future.json");
        future.trust.expected_digest = snapshot
            .canonical_digest()
            .expect("well-formed snapshot")
            .to_hex();
        fs::write(
            &future.trust.snapshot,
            serde_json::to_vec(&snapshot).expect("json"),
        )
        .expect("future snapshot");
        let error = load_configured_run_evidence_authority(&future)
            .err()
            .expect("inactive key");
        assert!(error.contains("after signed epoch"), "{error}");
        snapshot.producer_lineage_tips.clear();
        fs::write(
            &future.trust.snapshot,
            serde_json::to_vec(&snapshot).expect("json"),
        )
        .expect("invalid snapshot");
        let error = load_configured_run_evidence_authority(&future)
            .err()
            .expect("invalid snapshot");
        assert!(error.contains("invalid runtime trust snapshot"), "{error}");
    }
}

/// Keep the unsigned telemetry file separate from inputs and replay artifacts.
/// This must run before opening the state store or executing any guest code.
fn validate_run_profile_path(args: &RunArgs) -> Result<(), String> {
    let Some(profile) = args.emit_profile.as_deref() else {
        return Ok(());
    };
    let profile_identity = resolve_run_profile_path(profile, "--emit-profile")?;
    let explain = resolve_run_explain_path(args);
    let certificate_paths = args.certificate_out.as_ref().map(|directory| {
        use frankenengine_engine::non_use_certificate::{
            AUDIT_FILE, CAPABILITY_TRACE_FILE, DECLASSIFICATION_RECEIPTS_FILE,
            NON_USE_CERTIFICATE_FILE, REPRO_LOCK_FILE, USE_CERTIFICATE_FILE,
        };

        [
            NON_USE_CERTIFICATE_FILE,
            USE_CERTIFICATE_FILE,
            DECLASSIFICATION_RECEIPTS_FILE,
            CAPABILITY_TRACE_FILE,
            REPRO_LOCK_FILE,
            AUDIT_FILE,
        ]
        .map(|name| directory.join(name))
    });
    let mut protected = vec![("--input", args.input.as_path())];
    protected.extend(
        [
            ("--out", args.out.as_deref()),
            ("--emit-trace", args.emit_trace.as_deref()),
            (
                "--emit-guardplane-latency",
                args.emit_guardplane_latency.as_deref(),
            ),
            ("--emit-evidence-trust", args.emit_evidence_trust.as_deref()),
            ("--explain", explain.as_deref()),
            ("--data-contract", args.data_contract.as_deref()),
            ("--witness", args.witness.as_deref()),
            ("--state-db", args.state_db.as_deref()),
        ]
        .into_iter()
        .filter_map(|(flag, path)| path.map(|path| (flag, path))),
    );
    if let Some(authority) = args.evidence_authority.as_ref() {
        protected.push(("--evidence-key-file", authority.key_file.as_path()));
        protected.push(("--trust-snapshot", authority.trust.snapshot.as_path()));
    }
    if let Some(trust) = args.witness_trust.as_ref() {
        protected.push(("--witness-trust-root", trust.root.as_path()));
    }
    if let Some(paths) = certificate_paths.as_ref() {
        protected.extend(
            paths
                .iter()
                .map(|path| ("--certificate-out", path.as_path())),
        );
    }
    for (flag, path) in protected {
        let identity = resolve_run_profile_path(path, flag)?;
        let aliases = run_profile_paths_alias(&profile_identity, &identity)
            .map_err(|error| format!("failed to compare --emit-profile with {flag}: {error}"))?;
        if aliases {
            return Err(format!(
                "--emit-profile destination `{}` conflicts with {flag} path `{}`; choose a separate telemetry file",
                profile.display(),
                path.display()
            ));
        }
    }
    Ok(())
}

fn resolve_run_profile_path(path: &Path, flag: &str) -> Result<PathBuf, String> {
    let resolve = || -> std::io::Result<PathBuf> {
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir()?.join(path)
        };
        resolve_run_profile_components(&absolute, &mut 0)
    };
    resolve().map_err(|error| {
        format!(
            "failed to resolve {flag} path `{}` for --emit-profile: {error}",
            path.display()
        )
    })
}

/// Resolve symlinks before consuming `..`: normalizing first would give the
/// wrong identity for `symlink/../output`. Missing components remain lexical
/// so output directories need not exist, and dangling links are still followed.
fn resolve_run_profile_components(
    path: &Path,
    followed_links: &mut usize,
) -> std::io::Result<PathBuf> {
    use std::path::Component;

    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            Component::Normal(_) => {
                resolved.push(component.as_os_str());
                match fs::symlink_metadata(&resolved) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        if *followed_links >= 40 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                "too many symbolic links in output path",
                            ));
                        }
                        *followed_links += 1;
                        let target = fs::read_link(&resolved)?;
                        resolved.pop();
                        resolved =
                            resolve_run_profile_components(&resolved.join(target), followed_links)?;
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(resolved)
}

fn run_profile_paths_alias(left: &Path, right: &Path) -> std::io::Result<bool> {
    if left == right {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let metadata = |path: &Path| match fs::metadata(path) {
            Ok(metadata) => Ok(Some(metadata)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        };
        if let (Some(left), Some(right)) = (metadata(left)?, metadata(right)?) {
            return Ok(left.dev() == right.dev() && left.ino() == right.ino());
        }
    }
    Ok(false)
}

fn execute_run(args: RunArgs) -> Result<i32, String> {
    validate_run_profile_path(&args)?;
    let configured_evidence = args
        .evidence_authority
        .as_ref()
        .map(load_configured_run_evidence_authority)
        .transpose()?;
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let source_hash = ContentHash::compute(source.as_bytes());
    let bound_contract = load_and_bind_data_contract(&args, &source_hash)?;
    let data_contract = bound_contract.as_ref().map(|(_, binding)| binding.clone());

    let source_label = args.input.display().to_string();
    // bd-fqlfw.8.4: classify every construct of the run source against the
    // analyzed explicit-flow subset before execution consumes it; the E8
    // refusal ledger derives from this scan (unanalyzed construct =>
    // uncertified with span provenance, never a silent non-use claim).
    let e8_scan: Option<E8AnalyzedSubsetScan> = bound_contract
        .as_ref()
        .map(|_| scan_source(&source, &source_label, args.parse_goal));
    let loaded_witness = args
        .witness
        .as_ref()
        .map(|path| load_json_file::<CapabilityWitness>(path))
        .transpose()?;
    let mut capabilities = run_cli_capabilities(args.parse_goal, args.commonjs_entry);
    if let Some(witness) = loaded_witness.as_ref() {
        let allowed: BTreeSet<&str> = witness
            .required_capabilities
            .iter()
            .map(|cap| cap.as_str())
            .collect();
        capabilities.retain(|cap| allowed.contains(cap.as_str()));
    }
    let module_root = args
        .module_root
        .as_ref()
        .map(|root| root.display().to_string());
    let package = ExtensionPackage {
        extension_id: args.extension_id.clone(),
        source,
        source_file: Some(source_label.clone()),
        module_root: module_root.clone(),
        capabilities,
        version: env!("CARGO_PKG_VERSION").to_string(),
        metadata: BTreeMap::new(),
    };
    let policy_id = OrchestratorConfig::default().policy_id;
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal: args.parse_goal,
        commonjs_entry: args.commonjs_entry,
        auto_size_register_window: true,
        trace_id_prefix: "frankenctl-run".to_string(),
        parser_options: args.limits.parser_options(),
        ..OrchestratorConfig::default()
    };
    if let Some(cell_close_budget_ms) = args.cell_close_budget_ms {
        orchestrator_config.cell_close_budget_ms = cell_close_budget_ms;
    }
    if let Some(tokens) = args.parser_max_token_count {
        orchestrator_config.parser_options.budget.max_token_count = tokens;
    }
    if let Some(configured) = configured_evidence.as_ref() {
        orchestrator_config.epoch = configured.snapshot.current_epoch;
    }
    if let Some(trust) = args.witness_trust.as_ref() {
        if configured_evidence.is_some() && orchestrator_config.epoch.as_u64() != trust.epoch {
            return Err(
                "witness epoch differs from the configured runtime evidence epoch".to_string(),
            );
        }
        orchestrator_config.epoch = SecurityEpoch::from_raw(trust.epoch);
    }
    let witness_trust = load_pinned_capability_witness_trust(
        loaded_witness.as_ref(),
        args.witness_trust.as_ref(),
        orchestrator_config.epoch.as_u64(),
    )?;
    let replay_cell_close_budget_ms = orchestrator_config.cell_close_budget_ms;
    let run_epoch = orchestrator_config.epoch;
    let evidence_authority = if let Some(configured) = configured_evidence.as_ref() {
        configured.authority.clone()
    } else {
        RuntimeEvidenceAuthority::generate_runtime_owned(
            fresh_runtime_evidence_producer_id("frankenctl.run", &source_hash.to_hex())?,
            orchestrator_config.epoch,
            1,
            None,
        )
        .map_err(|error| format!("failed to initialize runtime evidence authority: {error}"))?
    };
    let mut orchestrator =
        ExecutionOrchestrator::try_new_with_runtime_config_authority_and_identities(
            orchestrator_config,
            run_runtime_config(args.instruction_budget, &args.limits),
            AmbientAuthorityGrant::DenyAll,
            evidence_authority.clone(),
            configured_evidence
                .as_ref()
                .map_or(&[], |configured| configured.snapshot.identities.as_slice()),
        )
        .map_err(|error| format!("failed to initialize execution orchestrator: {error}"))?;
    if args.emit_profile.is_some() {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if let Some(state_db) = args.state_db.as_ref() {
        orchestrator.open_state_db(state_db).map_err(|error| {
            format!(
                "failed to open durable control-plane database `{}`: {error}",
                state_db.display()
            )
        })?;
    }
    if let Some(witness) = loaded_witness.as_ref() {
        orchestrator.set_capability_witness(witness.clone());
    }
    if let Some(trust_root) = witness_trust {
        orchestrator.set_capability_witness_trust_root(trust_root);
    }
    let resolved_clock_epoch_ms = resolve_clock_epoch_selection(args.clock_epoch)?;
    orchestrator.set_clock_epoch_ms(resolved_clock_epoch_ms);
    // bd-fqlfw.8.2: the bound contract's ingress label + sink surface gates
    // execution fail-closed and records flow edges in the provenance index.
    let data_contract_ingress = bound_contract
        .as_ref()
        .map(|(contract, binding)| contract.ifc_ingress(binding))
        .transpose()
        .map_err(|error| format!("failed to derive data-contract IFC ingress binding: {error}"))?;
    if let Some(ingress) = data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    let result = match orchestrator.execute(&package) {
        Ok(result) => result,
        Err(error) => {
            let failed_ctx = FailedRunEmitContext {
                input: &args.input,
                out: args.out.as_deref(),
                parse_goal: args.parse_goal,
                instruction_budget: args.instruction_budget,
                parser_max_token_count: args.parser_max_token_count,
                limits: args.limits,
                commonjs_entry: args.commonjs_entry,
                profile_execution: args.emit_profile.is_some(),
                emit_evidence_trust: args.emit_evidence_trust.as_deref(),
                package: &package,
                source_label: &source_label,
                policy_id: &policy_id,
                epoch: run_epoch,
                replay_cell_close_budget_ms,
                clock_epoch_ms: resolved_clock_epoch_ms,
                evidence_authority: &evidence_authority,
                configured_evidence: configured_evidence.as_ref(),
                capability_witness: loaded_witness.as_ref(),
                data_contract_ingress: data_contract_ingress.as_ref(),
                agent_sandbox_manifest: None,
            };
            let emitted = if let Some(rejection) = lowering_rejection(&error) {
                emit_lowering_rejection("run", &failed_ctx, &mut orchestrator, &error, rejection)
            } else {
                emit_orchestration_failure(
                    "run",
                    &args.input,
                    args.out.as_deref(),
                    &orchestrator,
                    &error,
                    Some(&failed_ctx),
                )
            };
            if emitted.is_ok() {
                emit_run_profile(
                    args.emit_profile.as_deref(),
                    &orchestrator,
                    &args.extension_id,
                    &source_label,
                    orchestrator.last_failed_trace_id(),
                    false,
                )?;
            }
            return emitted;
        }
    };
    // Authenticate the exact emitted entries against the composition root's
    // in-memory trust anchor before any trace, certificate, explain bundle, or
    // report write becomes externally visible. The serialized report does not
    // carry this identity as a self-authenticating trust root; later verifiers
    // must resolve the receipt's signer through their own registry.
    let trusted_runtime_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_artifact = EvidenceChainArtifact::new(
        result.evidence_entries.clone(),
        result.evidence_chain_receipt.clone(),
    );
    evidence_chain_artifact
        .verify_genesis(
            &trusted_runtime_identity,
            &evidence_ledger_id,
            &result.trace_id,
        )
        .map_err(|error| {
            format!("generated run evidence chain failed exact verification: {error}")
        })?;
    let evidence_trust_snapshot_digest = if let Some(configured) = configured_evidence.as_ref() {
        if let Some(path) = args.emit_evidence_trust.as_ref() {
            // A rotated key alone is not a complete registry. Preserve every
            // externally pinned predecessor, successor, and declared tip.
            write_json_file(path, &configured.snapshot)?;
        }
        Some(configured.digest.clone())
    } else if let Some(path) = args.emit_evidence_trust.as_ref() {
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(
            result.epoch,
            [trusted_runtime_identity],
        )
        .map_err(|error| format!("failed to export runtime evidence trust: {error}"))?;
        let digest = snapshot
            .canonical_digest()
            .map_err(|error| format!("failed to hash runtime evidence trust: {error}"))?
            .to_hex();
        write_json_file(path, &snapshot)?;
        Some(digest)
    } else {
        None
    };
    // bd-9mr8o: hand operators the exact trace `frankenctl replay debug
    // --trace` consumes, enabling the end-to-end --input inspection loop.
    if let Some(path) = args.emit_trace.as_ref() {
        write_json_file(path, &result.nondeterminism_trace)?;
    }
    if let Some(path) = args.emit_guardplane_latency.as_ref() {
        write_json_file(path, &result.export_guardplane_latency_report(&policy_id))?;
    }
    emit_run_profile(
        args.emit_profile.as_deref(),
        &orchestrator,
        &args.extension_id,
        &source_label,
        Some(&result.trace_id),
        true,
    )?;
    let explain_bundle_path = resolve_run_explain_path(&args);

    let explain_bundle_path_string = explain_bundle_path
        .as_ref()
        .map(|path| path.display().to_string());
    let e8_preflight_receipt = data_contract.as_ref().map(|binding| {
        binding.preflight_receipt(
            &result.trace_id,
            explain_bundle_path_string.as_deref(),
            e8_scan.as_ref(),
            &[],
        )
    });

    // bd-fqlfw.8.3: assemble, sign, and write the E8 certificate bundle from
    // the run's recorded evidence (flow edges, host-effect transcript, refusal
    // receipt) before the report is built, so the report can bind its digests.
    let certificate_bundle = match (args.certificate_out.as_ref(), bound_contract.as_ref()) {
        (Some(dir), Some((contract, binding))) => {
            let receipt = e8_preflight_receipt
                .as_ref()
                .expect("data-contract runs always build a preflight receipt");
            let explicit_cert_authority = configured_evidence
                .as_ref()
                .map(|configured| &configured.authority)
                .filter(|authority| {
                    let producer_id = authority.producer_id();
                    producer_id == E8_CERTIFIER_PRODUCER_ID
                        || producer_id
                            .strip_prefix(E8_CERTIFIER_PRODUCER_ID)
                            .is_some_and(|suffix| suffix.starts_with(':') && suffix.len() > 1)
                });
            Some(write_certificate_bundle(
                dir,
                contract,
                binding,
                receipt,
                &orchestrator,
                &result,
                &policy_id,
                args.parse_goal,
                run_cli_capability_set(args.parse_goal, args.commonjs_entry),
                explicit_cert_authority,
            )?)
        }
        (Some(_), None) => {
            return Err("--certificate-out requires --data-contract <contract.json>".to_string());
        }
        _ => None,
    };

    let unsigned_execution_content = UnsignedExecutionContent {
        ir4_witness_hash: result.ir4_witness.content_hash().to_hex(),
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
    };
    let replay_input = RunReplayInput {
        source: package.source.clone(),
        source_label: source_label.clone(),
        extension_id: package.extension_id.clone(),
        parse_goal: args.parse_goal.as_str().to_string(),
        policy_id: policy_id.clone(),
        policy_epoch: result.epoch.as_u64(),
        cell_close_budget_ms: replay_cell_close_budget_ms,
        capabilities: Some(package.capabilities.clone()),
        capability_witness: loaded_witness,
        data_contract_ingress,
        agent_sandbox_manifest: None,
        instruction_budget: args.instruction_budget,
        clock_epoch_ms: resolved_clock_epoch_ms,
        parser_max_token_count: args.parser_max_token_count,
        limits: args.limits,
        commonjs_entry: args.commonjs_entry,
        profile_execution: args.emit_profile.is_some(),
        module_root,
        imported_module_hashes: result.imported_module_hashes.clone(),
        module_hashes_exact: true,
        host_effect_transcript: result.host_effect_transcript.clone(),
        host_io_exception_provenance: Some(HostIoExceptionProvenance::ProviderInternal),
        ir3_hash: result.ir4_witness.executed_ir3_hash.to_hex(),
        randomness_transcript: result.nondeterminism_trace.clone(),
        unsigned_execution_content,
    };
    let replay_input_signature = evidence_authority
        .sign_detached(
            &run_replay_input_preimage(
                &result.trace_id,
                &evidence_ledger_id,
                &result.evidence_chain_receipt.head_chain_hash,
                &replay_input,
            )?,
            result.epoch,
        )
        .map_err(|error| format!("failed to sign run replay input: {error}"))?;
    let output = RunCommandOutput {
        schema_version: RUN_COMMAND_SCHEMA_VERSION.to_string(),
        extension_id: result.extension_id.clone(),
        trace_id: result.trace_id.clone(),
        decision_id: result.decision_id.clone(),
        policy_id,
        parse_goal: args.parse_goal.as_str().to_string(),
        report_path: args.out.as_ref().map(|path| path.display().to_string()),
        explain_bundle_path: explain_bundle_path_string,
        data_contract,
        e8_preflight_receipt,
        certificate_bundle,
        source_ingestion: result.source_ingestion.clone(),
        lane: result.lane.to_string(),
        lane_reason: result.lane_reason.to_string(),
        containment_action: result.containment_action.to_string(),
        execution_value: result.execution_value.clone(),
        expected_loss_millionths: result.expected_loss_millionths,
        instructions_executed: result.instructions_executed,
        evidence_entries: result.evidence_entries.len(),
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact,
        evidence_trust_snapshot_digest,
        ir4_witness_hash: result.ir4_witness.content_hash().to_hex(),
        ir4_witness: result.ir4_witness.clone(),
        replay_input,
        replay_input_signature,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        observability_mode: default_capture_observability_mode(),
    };

    let output_bytes = encode_json_value(&output, "frankenctl run output")?;
    if let Some(path) = explain_bundle_path.as_ref() {
        let bundle = build_run_explain_bundle(&args, &result, &output, source_hash, &output_bytes)?;
        write_json_file(path, &bundle)?;
    }

    if let Some(path) = args.out.as_ref() {
        write_json_file(path, &output)?;
    }
    print_json(&output)?;

    Ok(0)
}

fn emit_run_profile(
    path: Option<&Path>,
    orchestrator: &ExecutionOrchestrator,
    extension_id: &str,
    source_label: &str,
    trace_id: Option<&str>,
    completed: bool,
) -> Result<(), String> {
    let Some(path) = path else {
        return Ok(());
    };
    let profiler = orchestrator
        .profiling_data()
        .ok_or_else(|| "requested execution profile was not collected".to_string())?;
    write_json_file(
        path,
        &RunProfileOutput {
            schema_version: "franken-engine.runtime-profile.v1",
            execution_tier: "canonical_tier_r",
            execution_status: if completed { "completed" } else { "failed" },
            extension_id,
            trace_id,
            profile: profiler.generate_report(source_label.to_string()),
        },
    )
}

#[cfg(test)]
mod run_profile_tests {
    use super::*;

    struct Fixture {
        directory: PathBuf,
        report: PathBuf,
        profile: PathBuf,
        trust: PathBuf,
        args: RunArgs,
    }

    fn fixture(source: &str, goal: &str) -> Fixture {
        let directory = std::env::temp_dir().join(format!(
            "frankenctl-profile-{}-{}",
            std::process::id(),
            current_unix_ns()
        ));
        fs::create_dir_all(&directory).unwrap();
        let input = directory.join("program.js");
        let report = directory.join("run.json");
        let profile = directory.join("profile.json");
        let trust = directory.join("trust.json");
        fs::write(&input, source).unwrap();
        let CommandSpec::Run(args) = parse_run_command(&[
            "--input".to_string(),
            input.display().to_string(),
            "--extension-id".to_string(),
            "profile-cli-test".to_string(),
            "--goal".to_string(),
            goal.to_string(),
            "--out".to_string(),
            report.display().to_string(),
            "--emit-profile".to_string(),
            profile.display().to_string(),
            "--emit-evidence-trust".to_string(),
            trust.display().to_string(),
        ])
        .unwrap() else {
            panic!("run arguments must parse");
        };
        Fixture {
            directory,
            report,
            profile,
            trust,
            args: *args,
        }
    }

    fn replay_args(fixture: &Fixture) -> ReplayArgs {
        let trust: EvidenceTrustSnapshot = load_json_file(&fixture.trust).unwrap();
        ReplayArgs {
            trace: fixture.report.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(fixture.directory.join("replay.json")),
            fleet_trace: None,
            evidence_trust: Some(ReplayEvidenceTrustArgs {
                snapshot: fixture.trust.clone(),
                expected_digest: trust.canonical_digest().unwrap().to_hex(),
            }),
            witness_trust: None,
        }
    }

    fn assert_mode_is_authenticated(fixture: &Fixture, mut report: serde_json::Value) {
        report["replay_input"]["profile_execution"] = false.into();
        let tampered = fixture.directory.join("changed-dispatch-mode.json");
        write_json_file(&tampered, &report).unwrap();
        let mut replay = replay_args(fixture);
        replay.trace = tampered;
        let error = execute_replay(replay).expect_err("dispatch mode must be authenticated");
        assert!(error.contains("signed replay input rejected"), "{error}");
    }

    #[test]
    fn run_profile_exports_real_counts_and_replays_all_entry_modes() {
        for goal in ["script", "module", "commonjs"] {
            let fixture = fixture(
                "const items = [1, 2, 3]; const o = {offset: 4}; let total = 0; for (let i = 0; i < 3; i++) total += items[i]; console.log(total + o.offset);",
                goal,
            );
            assert_eq!(execute_run(fixture.args.clone()).unwrap(), 0);
            let report: serde_json::Value = load_json_file(&fixture.report).unwrap();
            let profile: serde_json::Value = load_json_file(&fixture.profile).unwrap();
            assert_eq!(report["console_output"][0]["message"], "10");
            assert_eq!(report["replay_input"]["profile_execution"], true);
            assert_eq!(
                profile["schema_version"],
                "franken-engine.runtime-profile.v1"
            );
            assert_eq!(profile["execution_tier"], "canonical_tier_r");
            assert_eq!(profile["execution_status"], "completed");
            assert_eq!(profile["trace_id"], report["trace_id"]);
            assert!(
                profile["profile"]["instruction_stats"]["GetProperty"]["count"]
                    .as_u64()
                    .unwrap()
                    >= 3
            );
            assert!(
                profile["profile"]["memory_stats"]["arrays_allocated"]
                    .as_u64()
                    .unwrap()
                    >= 1
            );
            assert!(
                profile["profile"]["memory_stats"]["objects_allocated"]
                    .as_u64()
                    .unwrap()
                    >= 1
            );
            assert!(report.get("profile").is_none());
            assert!(
                report["replay_input"]
                    .get("total_execution_time_ns")
                    .is_none()
            );
            let telemetry = fs::read(&fixture.profile).unwrap();
            assert_eq!(execute_replay(replay_args(&fixture)).unwrap(), 0);
            assert_eq!(fs::read(&fixture.profile).unwrap(), telemetry);
            assert_mode_is_authenticated(&fixture, report);
        }
    }

    #[test]
    fn run_profile_retains_failed_prefix_and_its_authenticated_replay_mode() {
        let mut fixture = fixture("let n = 0; while (true) { n++; }", "script");
        fixture.args.instruction_budget = Some(40);
        assert_eq!(execute_run(fixture.args.clone()).unwrap(), 2);
        let report: serde_json::Value = load_json_file(&fixture.report).unwrap();
        let profile: serde_json::Value = load_json_file(&fixture.profile).unwrap();
        assert_eq!(profile["execution_status"], "failed");
        assert_eq!(profile["trace_id"], report["trace_id"]);
        assert_eq!(report["replay_input"]["profile_execution"], true);
        assert!(
            profile["profile"]["instruction_stats"]
                .as_object()
                .unwrap()
                .values()
                .any(|stats| stats["count"].as_u64().unwrap() > 0)
        );
        assert_eq!(execute_replay(replay_args(&fixture)).unwrap(), 0);
        assert_mode_is_authenticated(&fixture, report);
    }

    #[test]
    fn run_profile_is_opt_in_and_unprofiled_signed_inputs_keep_the_old_shape() {
        let mut fixture = fixture("console.log(7);", "script");
        fixture.args.emit_profile = None;
        assert_eq!(execute_run(fixture.args.clone()).unwrap(), 0);
        assert!(!fixture.profile.exists());
        let report: serde_json::Value = load_json_file(&fixture.report).unwrap();
        assert!(report["replay_input"].get("profile_execution").is_none());
        assert_eq!(execute_replay(replay_args(&fixture)).unwrap(), 0);
        let mut incomplete = vec![
            "--input".to_string(),
            "program.js".to_string(),
            "--extension-id".to_string(),
            "profile-cli-test".to_string(),
        ];
        let CommandSpec::Run(defaults) = parse_run_command(&incomplete).unwrap() else {
            panic!("default run");
        };
        assert!(defaults.emit_profile.is_none());
        incomplete.push("--emit-profile".to_string());
        assert!(parse_run_command(&incomplete).is_err());
    }

    fn assert_profile_collision(args: RunArgs, flag: &str) {
        let error = execute_run(args).expect_err("profile path must be rejected before execution");
        assert!(error.contains("--emit-profile destination"), "{error}");
        assert!(
            error.contains(&format!("conflicts with {flag} path")),
            "{error}"
        );
    }

    #[test]
    fn run_profile_refuses_report_collision_before_success_or_failure_changes_state() {
        for source in [
            "console.log('guest ran');",
            "console.log('guest ran'); throw new Error('guest failure');",
        ] {
            let mut fixture = fixture(source, "script");
            let state = fixture.directory.join("unopened-state.db");
            fixture.args.state_db = Some(state.clone());
            fixture.args.emit_profile = Some(fixture.report.clone());
            fs::write(&fixture.report, b"previous signed report").unwrap();
            fs::write(&fixture.trust, b"previous public trust").unwrap();

            assert_profile_collision(fixture.args, "--out");

            assert_eq!(
                fs::read(&fixture.report).unwrap(),
                b"previous signed report"
            );
            assert_eq!(fs::read(&fixture.trust).unwrap(), b"previous public trust");
            assert!(
                !state.exists(),
                "validation must precede opening the state store"
            );
            assert!(!fixture.profile.exists());
        }
    }

    #[test]
    fn run_profile_preserves_other_outputs_and_resolved_explain_destinations() {
        for destination in [
            "--emit-trace",
            "--emit-guardplane-latency",
            "--emit-evidence-trust",
            "--explain-out",
            "explain-from-report",
            "explain-from-input",
        ] {
            let mut fixture = fixture("console.log('guest ran');", "script");
            let explicit = fixture.directory.join("protected-output.json");
            let path = match destination {
                "--emit-trace" => {
                    fixture.args.emit_trace = Some(explicit.clone());
                    explicit
                }
                "--emit-guardplane-latency" => {
                    fixture.args.emit_guardplane_latency = Some(explicit.clone());
                    explicit
                }
                "--emit-evidence-trust" => fixture.trust.clone(),
                "--explain-out" => {
                    fixture.args.explain = true;
                    fixture.args.explain_out = Some(explicit.clone());
                    explicit
                }
                "explain-from-report" => {
                    fixture.args.explain = true;
                    fixture.report.with_extension("explain.json")
                }
                "explain-from-input" => {
                    fixture.args.explain = true;
                    fixture.args.out = None;
                    fixture.args.input.with_extension("explain.json")
                }
                _ => unreachable!(),
            };
            let input = fs::read(&fixture.args.input).unwrap();
            fs::write(&path, b"existing authenticated artifact").unwrap();
            fixture.args.emit_profile = Some(path.clone());
            let flag = if destination.contains("explain") {
                "--explain"
            } else {
                destination
            };

            assert_profile_collision(fixture.args.clone(), flag);

            assert_eq!(fs::read(&path).unwrap(), b"existing authenticated artifact");
            assert_eq!(fs::read(&fixture.args.input).unwrap(), input);
            assert!(!fixture.report.exists());
            assert!(!fixture.profile.exists());
        }
    }

    #[test]
    fn run_profile_preserves_configured_inputs_before_loading_them() {
        for flag in [
            "--input",
            "--data-contract",
            "--witness",
            "--state-db",
            "--evidence-key-file",
            "--trust-snapshot",
            "--witness-trust-root",
        ] {
            let mut fixture = fixture("console.log('guest ran');", "script");
            let path = fixture.directory.join("protected-input");
            match flag {
                "--input" => fixture.args.input = path.clone(),
                "--data-contract" => fixture.args.data_contract = Some(path.clone()),
                "--witness" => fixture.args.witness = Some(path.clone()),
                "--state-db" => fixture.args.state_db = Some(path.clone()),
                "--evidence-key-file" | "--trust-snapshot" => {
                    fixture.args.evidence_authority = Some(RunEvidenceAuthorityArgs {
                        key_file: if flag == "--evidence-key-file" {
                            path.clone()
                        } else {
                            fixture.directory.join("unread-private-key")
                        },
                        producer_id: "profile-collision-test".to_string(),
                        trust: ReplayEvidenceTrustArgs {
                            snapshot: if flag == "--trust-snapshot" {
                                path.clone()
                            } else {
                                fixture.directory.join("unread-trust-snapshot")
                            },
                            expected_digest: "0".repeat(64),
                        },
                    });
                }
                "--witness-trust-root" => {
                    fixture.args.witness_trust = Some(WitnessTrustArgs {
                        root: path.clone(),
                        expected_digest: "0".repeat(64),
                        epoch: 1,
                    });
                }
                _ => unreachable!(),
            }
            // Deliberately invalid as source, JSON, a key, or a state database:
            // the collision must be reported before any consumer opens it.
            fs::write(&path, b"preserve these input bytes").unwrap();
            fixture.args.emit_profile = Some(path.clone());

            assert_profile_collision(fixture.args, flag);

            assert_eq!(fs::read(&path).unwrap(), b"preserve these input bytes");
            assert!(!fixture.report.exists());
            assert!(!fixture.trust.exists());
            assert!(!fixture.profile.exists());
        }
    }

    #[test]
    fn run_profile_preserves_each_certificate_bundle_file() {
        use frankenengine_engine::non_use_certificate::{
            AUDIT_FILE, CAPABILITY_TRACE_FILE, DECLASSIFICATION_RECEIPTS_FILE,
            NON_USE_CERTIFICATE_FILE, REPRO_LOCK_FILE, USE_CERTIFICATE_FILE,
        };

        for name in [
            NON_USE_CERTIFICATE_FILE,
            USE_CERTIFICATE_FILE,
            DECLASSIFICATION_RECEIPTS_FILE,
            CAPABILITY_TRACE_FILE,
            REPRO_LOCK_FILE,
            AUDIT_FILE,
        ] {
            let mut fixture = fixture("console.log('guest ran');", "script");
            let directory = fixture.directory.join("certificates");
            fs::create_dir_all(&directory).unwrap();
            let path = directory.join(name);
            fs::write(&path, b"previous certificate bundle member").unwrap();
            fixture.args.certificate_out = Some(directory.clone());
            fixture.args.data_contract = Some(fixture.directory.join("unread-contract.json"));
            fixture.args.emit_profile = Some(path.clone());

            assert_profile_collision(fixture.args.clone(), "--certificate-out");

            assert_eq!(
                fs::read(&path).unwrap(),
                b"previous certificate bundle member"
            );
            assert!(!fixture.report.exists());
            fixture.args.emit_profile = Some(directory.join("profile.json"));
            validate_run_profile_path(&fixture.args).unwrap();
        }
    }

    #[test]
    fn run_profile_resolves_relative_parent_aliases_without_creating_directories() {
        let mut fixture = fixture("console.log('guest ran');", "script");
        let relative = PathBuf::from("target").join(fixture.directory.file_name().unwrap());
        assert!(!relative.exists());
        fixture.args.out = Some(env::current_dir().unwrap().join(&relative).join("run.json"));
        fixture.args.emit_profile = Some(relative.join("missing").join("..").join("run.json"));

        assert_profile_collision(fixture.args.clone(), "--out");

        assert!(!relative.exists());
        assert!(!fixture.trust.exists());
        fixture.args.emit_profile = Some(relative.join("missing").join("profile.json"));
        validate_run_profile_path(&fixture.args).unwrap();
        assert!(!relative.exists());
    }

    #[cfg(unix)]
    #[test]
    fn run_profile_resolves_symlink_parents_dangling_links_and_hard_links() {
        use std::os::unix::fs::symlink;

        for alias in ["file-link", "parent-link", "dangling-link", "hard-link"] {
            let mut fixture = fixture("console.log('guest ran');", "script");
            let destination = fixture.directory.join("profile-alias");
            if alias != "dangling-link" {
                fs::write(&fixture.report, b"preserved report bytes").unwrap();
            }
            match alias {
                "file-link" | "dangling-link" => {
                    symlink("run.json", &destination).unwrap();
                    fixture.args.emit_profile = Some(destination);
                }
                "parent-link" => {
                    symlink(&fixture.directory, &destination).unwrap();
                    fixture.args.emit_profile = Some(destination.join("run.json"));
                }
                "hard-link" => {
                    fs::hard_link(&fixture.report, &destination).unwrap();
                    fixture.args.emit_profile = Some(destination);
                }
                _ => unreachable!(),
            }

            assert_profile_collision(fixture.args, "--out");

            if alias == "dangling-link" {
                assert!(!fixture.report.exists());
            } else {
                assert_eq!(
                    fs::read(&fixture.report).unwrap(),
                    b"preserved report bytes"
                );
            }
            assert!(!fixture.trust.exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn run_profile_resolves_symlinks_before_parent_components_and_rejects_cycles() {
        use std::os::unix::fs::symlink;

        let mut fixture = fixture("console.log('guest ran');", "script");
        let real_parent = fixture.directory.join("actual");
        fs::create_dir_all(real_parent.join("child")).unwrap();
        let alias = fixture.directory.join("alias");
        symlink("actual/child", &alias).unwrap();
        fixture.args.out = Some(real_parent.join("run.json"));
        fixture.args.emit_profile = Some(alias.join("..").join("run.json"));
        assert_profile_collision(fixture.args.clone(), "--out");
        assert!(!real_parent.join("run.json").exists());

        // Lexically collapsing `alias/..` first would falsely identify this
        // distinct report destination as the telemetry file.
        fixture.args.out = Some(fixture.report.clone());
        validate_run_profile_path(&fixture.args).unwrap();

        let cycle = fixture.directory.join("cycle");
        symlink("cycle", &cycle).unwrap();
        fixture.args.emit_profile = Some(cycle);
        let error = execute_run(fixture.args.clone()).unwrap_err();
        assert!(error.contains("too many symbolic links"), "{error}");
        assert!(!fixture.report.exists());
        assert!(!fixture.trust.exists());
        fixture.args.emit_profile = None;
        validate_run_profile_path(&fixture.args).unwrap();
    }
}

fn load_and_bind_data_contract(
    args: &RunArgs,
    source_hash: &ContentHash,
) -> Result<Option<(DataContract, DataContractRunBinding)>, String> {
    let Some(path) = args.data_contract.as_ref() else {
        return Ok(None);
    };
    let contract: DataContract = load_json_file(path)?;
    let input_path = args.input.display().to_string();
    let binding = contract
        .bind_to_run(
            &args.extension_id,
            &input_path,
            &args.data_contract_purpose,
            Some(source_hash),
        )
        .map_err(|error| format!("failed to bind data contract `{}`: {error}", path.display()))?;
    Ok(Some((contract, binding)))
}

/// Assemble, sign, and write the E8 certificate bundle (bd-fqlfw.8.3) for a
/// completed data-contract run, returning the report summary.
#[allow(clippy::too_many_arguments)]
fn write_certificate_bundle(
    dir: &Path,
    contract: &DataContract,
    binding: &DataContractRunBinding,
    refusal_receipt: &E8RefusalLedgerReceipt,
    orchestrator: &ExecutionOrchestrator,
    result: &OrchestratorResult,
    policy_id: &str,
    parse_goal: ParseGoal,
    granted: BTreeSet<RuntimeCapability>,
    explicit_certificate_authority: Option<&RuntimeEvidenceAuthority>,
) -> Result<CertificateBundleSummary, String> {
    let replay_trace_hash =
        content_hash_for_json(&result.nondeterminism_trace, "nondeterminism trace")?.to_hex();
    let containment_action = result.containment_action.to_string();
    let inputs = CertifierInputs {
        contract,
        binding,
        flow_events: orchestrator.data_contract_flow_events(),
        host_effects: &result.host_effect_transcript,
        // v1: `frankenctl run` has no receipt-staging surface, so no
        // declassification receipts can have been consumed by the run.
        declassification_receipts: &[],
        refusal_receipt,
        runtime_granted_capabilities: &granted,
        policy_id,
        policy_epoch: result.epoch.as_u64(),
        parse_goal: parse_goal.as_str(),
        trace_id: &result.trace_id,
        decision_id: &result.decision_id,
        engine_version: env!("CARGO_PKG_VERSION"),
        containment_action: &containment_action,
        instructions_executed: result.instructions_executed,
        console_entry_count: result.console_output.len() as u64,
        execution_value: &result.execution_value,
        replay_trace_content_hash_hex: &replay_trace_hash,
    };
    let certificate_authority = match explicit_certificate_authority {
        Some(authority) => authority.clone(),
        None => RuntimeEvidenceAuthority::generate_runtime_owned(
            fresh_runtime_evidence_producer_id(E8_CERTIFIER_PRODUCER_ID, &result.trace_id)?,
            result.epoch,
            1,
            None,
        )
        .map_err(|error| format!("failed to initialize E8 certificate authority: {error}"))?,
    };
    let certificate_verification_identity = certificate_authority.verification_identity();
    let bundle = emit_certificate_bundle_with_runtime_authority(&inputs, &certificate_authority)
        .map_err(|error| format!("failed to emit E8 certificate bundle: {error}"))?;
    for file in &bundle.files {
        write_bytes_file(&dir.join(&file.name), &file.bytes)?;
    }
    Ok(CertificateBundleSummary {
        path: dir.display().to_string(),
        certificate_status: bundle.non_use_certificate.certificate_status,
        bundle_content_hash_hex: bundle.bundle_content_hash_hex.clone(),
        evidence_verification_identity: certificate_verification_identity,
        files: bundle
            .files
            .iter()
            .map(|file| CertificateBundleFileSummary {
                name: file.name.clone(),
                sha256_hex: ContentHash::compute(&file.bytes).to_hex(),
            })
            .collect(),
    })
}

/// Report emitted by `frankenctl agent-sandbox` (bd-fqlfw.8.5): the sandbox
/// run summary plus the E8 evidence artifacts the agent framework consumes.
#[derive(Debug, Clone, Serialize)]
struct AgentSandboxCommandOutput {
    schema_version: String,
    manifest_schema_version: String,
    report: AgentSandboxReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    data_contract: Option<DataContractRunBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    e8_preflight_receipt: Option<E8RefusalLedgerReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_bundle: Option<CertificateBundleSummary>,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    evidence_chain_artifact: EvidenceChainArtifact,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    /// Signed execution material consumed by `replay run`, without reopening
    /// the sandbox's filesystem root or performing live host effects.
    replay: ReplayableRunReport,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Deserialize)]
struct ReplayableAgentSandboxReport {
    schema_version: String,
    manifest_schema_version: String,
    report: AgentSandboxReport,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    evidence_chain_artifact: EvidenceChainArtifact,
    replay: ReplayableRunReport,
}

/// `frankenctl agent-sandbox` (bd-fqlfw.8.5, E8.T5): execute agent-generated
/// code under the manifest's tool authority, with the guardplane armed as a
/// behavior firewall, and hand the certificate bundle back on exit.
fn execute_agent_sandbox(args: AgentSandboxArgs) -> Result<i32, String> {
    let manifest: AgentSandboxManifest = load_json_file(&args.manifest)?;
    manifest.validate().map_err(|error| {
        format!(
            "invalid agent-sandbox manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;

    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let source_hash = ContentHash::compute(source.as_bytes());
    let module_goal = args.parse_goal == ParseGoal::Module;

    let purpose = args
        .purpose
        .clone()
        .or_else(|| manifest.purpose.clone())
        .unwrap_or_else(|| DEFAULT_DATA_CONTRACT_PURPOSE.to_string());
    let bound_contract: Option<(DataContract, DataContractRunBinding)> =
        match args.data_contract.as_ref() {
            Some(path) => {
                let contract: DataContract = load_json_file(path)?;
                let binding = contract
                    .bind_to_run(
                        &manifest.agent_id,
                        &args.input.display().to_string(),
                        &purpose,
                        Some(&source_hash),
                    )
                    .map_err(|error| {
                        format!("failed to bind data contract `{}`: {error}", path.display())
                    })?;
                Some((contract, binding))
            }
            None => None,
        };
    if args.certificate_out.is_some() && bound_contract.is_none() {
        return Err("--certificate-out requires --data-contract <contract.json>".to_string());
    }

    // bd-fqlfw.8.4: scan the agent's source against the analyzed
    // explicit-flow subset before the package consumes it. The sandbox has no
    // explain-bundle surface yet, so its receipts stay evidence-incomplete
    // (uncertified) even for a clean scan — honest until that surface lands.
    let e8_scan: Option<E8AnalyzedSubsetScan> = bound_contract
        .as_ref()
        .map(|_| scan_source(&source, &args.input.display().to_string(), args.parse_goal));
    let package = manifest
        .to_extension_package(
            source,
            Some(args.input.display().to_string()),
            env!("CARGO_PKG_VERSION"),
            module_goal,
        )
        .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))?;

    let policy_id = OrchestratorConfig::default().policy_id;
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal: args.parse_goal,
        trace_id_prefix: "frankenctl-agent-sandbox".to_string(),
        parser_options: args.limits.parser_options(),
        ..OrchestratorConfig::default()
    };
    if let Some(cell_close_budget_ms) = args.cell_close_budget_ms {
        orchestrator_config.cell_close_budget_ms = cell_close_budget_ms;
    }
    let replay_cell_close_budget_ms = orchestrator_config.cell_close_budget_ms;
    let run_epoch = orchestrator_config.epoch;
    let evidence_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        fresh_runtime_evidence_producer_id("frankenctl.agent-sandbox", &source_hash.to_hex())?,
        orchestrator_config.epoch,
        1,
        None,
    )
    .map_err(|error| format!("failed to initialize runtime evidence authority: {error}"))?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        orchestrator_config,
        run_runtime_config(args.instruction_budget, &args.limits),
        AmbientAuthorityGrant::DenyAll,
        evidence_authority.clone(),
    )
    .map_err(|error| format!("failed to initialize execution orchestrator: {error}"))?;
    let data_contract_ingress = bound_contract
        .as_ref()
        .map(|(contract, binding)| contract.ifc_ingress(binding))
        .transpose()
        .map_err(|error| format!("failed to derive data-contract IFC ingress binding: {error}"))?;
    if let Some(ingress) = data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    // Host I/O stays deny-all unless the manifest declares a sandbox root
    // (fail-closed default); the transcript recorder feeds the certificate's
    // capability trace.
    if let Some(provider) = manifest
        .build_host_io_provider()
        .map_err(|error| format!("failed to configure agent-sandbox host I/O: {error}"))?
    {
        orchestrator.set_host_io(
            provider,
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
    } else {
        // Capture the engine-owned constant denial without changing the
        // no-provider filesystem exception label used by source lowering.
        let denied = Arc::new(ReportHostIo::recording_denials());
        orchestrator.set_host_io(denied.clone(), Some(denied));
    }

    let result = match orchestrator.execute(&package) {
        Ok(result) => result,
        Err(error) => {
            let source_label = args.input.display().to_string();
            let failed_ctx = FailedRunEmitContext {
                input: &args.input,
                out: args.out.as_deref(),
                parse_goal: args.parse_goal,
                instruction_budget: args.instruction_budget,
                parser_max_token_count: None,
                limits: args.limits,
                commonjs_entry: false,
                profile_execution: false,
                emit_evidence_trust: args.emit_evidence_trust.as_deref(),
                package: &package,
                source_label: &source_label,
                policy_id: &policy_id,
                epoch: run_epoch,
                replay_cell_close_budget_ms,
                clock_epoch_ms: None,
                evidence_authority: &evidence_authority,
                configured_evidence: None,
                capability_witness: None,
                data_contract_ingress: data_contract_ingress.as_ref(),
                agent_sandbox_manifest: Some(&manifest),
            };
            if let Some(rejection) = lowering_rejection(&error) {
                return emit_lowering_rejection(
                    "agent-sandbox",
                    &failed_ctx,
                    &mut orchestrator,
                    &error,
                    rejection,
                );
            }
            return emit_orchestration_failure(
                "agent-sandbox",
                &args.input,
                args.out.as_deref(),
                &orchestrator,
                &error,
                Some(&failed_ctx),
            );
        }
    };
    let trusted_runtime_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_artifact = EvidenceChainArtifact::new(
        result.evidence_entries.clone(),
        result.evidence_chain_receipt.clone(),
    );
    evidence_chain_artifact
        .verify_genesis(
            &trusted_runtime_identity,
            &evidence_ledger_id,
            &result.trace_id,
        )
        .map_err(|error| {
            format!("generated agent-sandbox evidence chain failed exact verification: {error}")
        })?;
    let evidence_trust_snapshot_digest = export_run_evidence_trust_snapshot(
        args.emit_evidence_trust.as_deref(),
        None,
        result.epoch,
        trusted_runtime_identity,
    )?;

    let report = AgentSandboxReport::from_run(&manifest, &result, module_goal)
        .map_err(|error| format!("failed to build agent-sandbox report: {error}"))?;
    let e8_preflight_receipt = bound_contract.as_ref().map(|(_, binding)| {
        binding.preflight_receipt(&result.trace_id, None, e8_scan.as_ref(), &[])
    });

    let certificate_bundle = match (args.certificate_out.as_ref(), bound_contract.as_ref()) {
        (Some(dir), Some((contract, binding))) => {
            let receipt = e8_preflight_receipt
                .as_ref()
                .expect("data-contract sandbox runs always build a preflight receipt");
            // The certificate's runtime-granted set is the agent's effective
            // tool authority, not the fixed CLI profile.
            let granted = manifest
                .effective_runtime_capabilities(module_goal)
                .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))?;
            Some(write_certificate_bundle(
                dir,
                contract,
                binding,
                receipt,
                &orchestrator,
                &result,
                &policy_id,
                args.parse_goal,
                granted,
                None,
            )?)
        }
        _ => None,
    };

    let unsigned_execution_content = UnsignedExecutionContent {
        ir4_witness_hash: result.ir4_witness.content_hash().to_hex(),
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
    };
    let replay_input = RunReplayInput {
        source: package.source.clone(),
        source_label: args.input.display().to_string(),
        extension_id: package.extension_id.clone(),
        parse_goal: args.parse_goal.as_str().to_string(),
        policy_id: policy_id.clone(),
        policy_epoch: result.epoch.as_u64(),
        cell_close_budget_ms: replay_cell_close_budget_ms,
        capabilities: Some(package.capabilities.clone()),
        capability_witness: None,
        data_contract_ingress,
        agent_sandbox_manifest: Some(manifest),
        instruction_budget: args.instruction_budget,
        clock_epoch_ms: None,
        parser_max_token_count: None,
        limits: args.limits,
        commonjs_entry: false,
        profile_execution: false,
        module_root: package.module_root.clone(),
        imported_module_hashes: result.imported_module_hashes.clone(),
        module_hashes_exact: true,
        host_effect_transcript: result.host_effect_transcript.clone(),
        host_io_exception_provenance: Some(HostIoExceptionProvenance::ProviderInternal),
        ir3_hash: result.ir4_witness.executed_ir3_hash.to_hex(),
        randomness_transcript: result.nondeterminism_trace.clone(),
        unsigned_execution_content,
    };
    let replay_input_signature = evidence_authority
        .sign_detached(
            &run_replay_input_preimage(
                &result.trace_id,
                &evidence_ledger_id,
                &result.evidence_chain_receipt.head_chain_hash,
                &replay_input,
            )?,
            result.epoch,
        )
        .map_err(|error| format!("failed to sign sandbox replay input: {error}"))?;
    let replay = ReplayableRunReport {
        schema_version: AGENT_SANDBOX_COMMAND_SCHEMA_VERSION.to_string(),
        extension_id: result.extension_id.clone(),
        trace_id: result.trace_id.clone(),
        decision_id: result.decision_id.clone(),
        policy_id,
        parse_goal: args.parse_goal.as_str().to_string(),
        ir4_witness_hash: result.ir4_witness.content_hash().to_hex(),
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        replay_input,
        replay_input_signature: Some(replay_input_signature),
        lane: result.lane.to_string(),
        lane_reason: result.lane_reason.to_string(),
        containment_action: result.containment_action.to_string(),
        expected_loss_millionths: result.expected_loss_millionths,
        evidence_entries: result.evidence_entries.len(),
        evidence_chain_instance_id: evidence_chain_instance_id.clone(),
        evidence_ledger_id: evidence_ledger_id.clone(),
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact: evidence_chain_artifact.clone(),
    };
    let output = AgentSandboxCommandOutput {
        schema_version: AGENT_SANDBOX_COMMAND_SCHEMA_VERSION.to_string(),
        manifest_schema_version: AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION.to_string(),
        report,
        report_path: args.out.as_ref().map(|path| path.display().to_string()),
        data_contract: bound_contract.map(|(_, binding)| binding),
        e8_preflight_receipt,
        certificate_bundle,
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact,
        evidence_trust_snapshot_digest,
        replay,
        observability_mode: default_capture_observability_mode(),
    };
    if let Some(path) = args.out.as_ref() {
        write_json_file(path, &output)?;
    }
    print_json(&output)?;

    // A contained run must not look like a successful one to the agent
    // framework consuming this shim (bd-9vouw.60): the report is still
    // written, and the exit code says the guardplane stopped the agent.
    Ok(agent_sandbox_exit_code(
        result
            .evidence_entries
            .iter()
            .filter_map(|entry| entry.metadata.get("hook_requested_action"))
            .map(String::as_str),
    ))
}

/// `agent-sandbox` exit code for a run that produced a report: 0 when the
/// agent ran to completion, [`AGENT_SANDBOX_EXIT_CONTAINED`] when an in-flight
/// guardplane hook stopped it. Every non-allow hook action (challenge,
/// sandbox, suspend, terminate, quarantine) halts execution, and the run's
/// evidence records it as `hook_requested_action`; the run-level
/// `containment_action` alone cannot tell, because it is also computed for
/// runs that completed.
fn agent_sandbox_exit_code<'a>(hook_requested_actions: impl IntoIterator<Item = &'a str>) -> i32 {
    if hook_requested_actions
        .into_iter()
        .any(|action| !action.eq_ignore_ascii_case("allow"))
    {
        AGENT_SANDBOX_EXIT_CONTAINED
    } else {
        0
    }
}

/// Documented `agent-sandbox` exit code for a guardplane-contained run.
const AGENT_SANDBOX_EXIT_CONTAINED: i32 = 3;

fn resolve_run_explain_path(args: &RunArgs) -> Option<PathBuf> {
    if !args.explain {
        return None;
    }
    if let Some(path) = &args.explain_out {
        return Some(path.clone());
    }
    if let Some(path) = &args.out {
        return Some(path.with_extension("explain.json"));
    }
    Some(args.input.with_extension("explain.json"))
}

fn build_run_explain_bundle(
    args: &RunArgs,
    result: &OrchestratorResult,
    output: &RunCommandOutput,
    source_hash: ContentHash,
    output_bytes: &[u8],
) -> Result<RuntimeExplainBundle, String> {
    let mut builder = RuntimeExplainBundleBuilder::new(output.trace_id.clone())
        .with_source_revision(env!("CARGO_PKG_VERSION"))
        .with_metadata("command", "frankenctl run")
        .with_metadata("extension_id", output.extension_id.clone())
        .with_metadata("parse_goal", output.parse_goal.clone());

    let source_ref = RuntimeArtifactRef::new(
        "source",
        RuntimeArtifactKind::Other {
            schema_id: RUN_SOURCE_SCHEMA_VERSION.to_string(),
        },
        source_hash,
        StableArtifactRef::new("source_file", args.input.display().to_string()),
    )
    .with_schema_id(RUN_SOURCE_SCHEMA_VERSION)
    .with_producer("frankenctl")
    .with_metadata(RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY, "frankenctl")
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
        RUN_SOURCE_SCHEMA_VERSION,
    )
    .with_metadata(RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY, "source_file");
    builder = builder
        .add_artifact(source_ref)
        .map_err(|error| error.to_string())?;

    if let Some(binding) = output.data_contract.as_ref() {
        let contract_ref = RuntimeArtifactRef::new(
            "data-contract",
            RuntimeArtifactKind::Other {
                schema_id: binding.schema_version.clone(),
            },
            content_hash_for_json(binding, "data contract binding")?,
            StableArtifactRef::new("data_contract", binding.contract_id.clone())
                .with_revision(binding.contract_hash_hex.clone()),
        )
        .with_schema_id(binding.schema_version.clone())
        .with_producer("frankenctl")
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
            "frankenctl_run",
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
            binding.schema_version.clone(),
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
            "DataContractRunBinding",
        );
        builder = builder
            .add_artifact(contract_ref)
            .map_err(|error| error.to_string())?;
        builder = builder.add_link(RuntimeExplainLink::new(
            "data-contract-to-source",
            "data-contract",
            "source",
            RuntimeExplainRelation::DerivedFrom,
        ));
    }

    let report_stable_key = output
        .report_path
        .clone()
        .unwrap_or_else(|| "stdout".to_string());
    let run_report_ref = RuntimeArtifactRef::new(
        "run-report",
        RuntimeArtifactKind::Other {
            schema_id: RUN_REPORT_SCHEMA_VERSION.to_string(),
        },
        ContentHash::compute(output_bytes),
        StableArtifactRef::new("frankenctl_run", report_stable_key)
            .with_revision(output.trace_id.clone()),
    )
    .with_schema_id(RUN_REPORT_SCHEMA_VERSION)
    .with_producer("frankenctl")
    .with_roles([
        RuntimeExplainRole::ChosenAction,
        RuntimeExplainRole::ExpectedLoss,
        RuntimeExplainRole::ReplayStatus,
    ])
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
        "frankenctl_run",
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
        RUN_REPORT_SCHEMA_VERSION,
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
        "RunCommandOutput",
    );
    builder = builder
        .add_artifact(run_report_ref)
        .map_err(|error| error.to_string())?;

    if let Some(receipt) = output.e8_preflight_receipt.as_ref() {
        let receipt_ref = RuntimeArtifactRef::new(
            "e8-preflight-refusal-ledger",
            RuntimeArtifactKind::Other {
                schema_id: E8_REFUSAL_LEDGER_SCHEMA_VERSION.to_string(),
            },
            content_hash_for_json(receipt, "E8 preflight refusal ledger")?,
            StableArtifactRef::new("e8_refusal_ledger", receipt.ledger_id.clone())
                .with_revision(receipt.run_id.clone()),
        )
        .with_schema_id(E8_REFUSAL_LEDGER_SCHEMA_VERSION)
        .with_producer("frankenctl")
        .with_roles([RuntimeExplainRole::ReplayStatus])
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
            "frankenctl_run",
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
            E8_REFUSAL_LEDGER_SCHEMA_VERSION,
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
            "E8RefusalLedgerReceipt",
        );
        builder = builder
            .add_artifact(receipt_ref)
            .map_err(|error| error.to_string())?;
        if output.data_contract.is_some() {
            builder = builder.add_link(RuntimeExplainLink::new(
                "e8-preflight-from-data-contract",
                "e8-preflight-refusal-ledger",
                "data-contract",
                RuntimeExplainRelation::DerivedFrom,
            ));
        }
        builder = builder.add_link(RuntimeExplainLink::new(
            "e8-preflight-to-run-report",
            "e8-preflight-refusal-ledger",
            "run-report",
            RuntimeExplainRelation::DerivedFrom,
        ));
    }

    let action_hash = content_hash_for_json(&result.action_decision, "run action decision")?;
    let action_ref = RuntimeArtifactRef::new(
        "action-decision",
        RuntimeArtifactKind::ChosenAction,
        action_hash,
        StableArtifactRef::new("execution_orchestrator", result.decision_id.clone())
            .with_revision(result.trace_id.clone()),
    )
    .with_schema_id(RUN_ACTION_DECISION_SCHEMA_VERSION)
    .with_producer("execution_orchestrator")
    .with_roles([
        RuntimeExplainRole::ChosenAction,
        RuntimeExplainRole::ExpectedLoss,
    ])
    // Deterministic display metadata for the E3.T4 narrative views (ADR-0009:
    // metadata over the index, not a new authoritative schema).
    .with_metadata(
        EXPLAIN_META_CHOSEN_ACTION,
        output.containment_action.clone(),
    )
    .with_metadata(EXPLAIN_META_LANE, output.lane.clone())
    .with_metadata(EXPLAIN_META_LANE_REASON, output.lane_reason.clone())
    .with_metadata(
        EXPLAIN_META_EXPECTED_LOSS,
        output.expected_loss_millionths.to_string(),
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
        "execution_orchestrator",
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
        RUN_ACTION_DECISION_SCHEMA_VERSION,
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
        "ActionDecision",
    );
    builder = builder
        .add_artifact(action_ref)
        .map_err(|error| error.to_string())?;

    let posterior_hash = content_hash_for_json(&result.posterior, "run posterior")?;
    let posterior_ref = RuntimeArtifactRef::new(
        "guardplane-posterior",
        RuntimeArtifactKind::GuardplanePosterior,
        posterior_hash,
        StableArtifactRef::new("guardplane_adapter", result.decision_id.clone())
            .with_revision(result.trace_id.clone()),
    )
    .with_schema_id(RUN_POSTERIOR_SCHEMA_VERSION)
    .with_producer("guardplane_adapter")
    .with_role(RuntimeExplainRole::GuardplanePosterior)
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
        "guardplane_adapter",
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
        RUN_POSTERIOR_SCHEMA_VERSION,
    )
    .with_metadata(RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY, "Posterior");
    builder = builder
        .add_artifact(posterior_ref)
        .map_err(|error| error.to_string())?;

    builder = builder
        .add_link(RuntimeExplainLink::new(
            "source-to-action",
            "source",
            "action-decision",
            RuntimeExplainRelation::DerivedFrom,
        ))
        .add_link(RuntimeExplainLink::new(
            "posterior-to-action",
            "guardplane-posterior",
            "action-decision",
            RuntimeExplainRelation::SelectsAction,
        ))
        .add_link(RuntimeExplainLink::new(
            "action-to-run-report",
            "action-decision",
            "run-report",
            RuntimeExplainRelation::ObservedDuring,
        ));

    for (index, entry) in result.evidence_entries.iter().enumerate() {
        let artifact_id = format!("evidence-{index}");
        let evidence_ref = RuntimeArtifactRef::new(
            artifact_id.clone(),
            RuntimeArtifactKind::EvidenceEntry,
            content_hash_for_json(entry, "run evidence entry")?,
            StableArtifactRef::new("evidence_ledger", entry.entry_id.clone())
                .with_revision(result.trace_id.clone()),
        )
        .with_producer("evidence_ledger")
        .with_role(RuntimeExplainRole::EvidenceEntry)
        .with_logical_epoch(entry.epoch_id.as_u64())
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
            "evidence_ledger",
        )
        .with_metadata(RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY, "evidence_entry")
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
            "EvidenceEntry",
        );
        builder = builder
            .add_artifact(evidence_ref)
            .map_err(|error| error.to_string())?
            .add_link(RuntimeExplainLink::new(
                format!("action-to-{artifact_id}"),
                "action-decision",
                artifact_id,
                RuntimeExplainRelation::EmitsEvidence,
            ));
    }

    let evidence_chain_ref = RuntimeArtifactRef::new(
        "evidence-chain-receipt",
        RuntimeArtifactKind::Other {
            schema_id: EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION.to_string(),
        },
        content_hash_for_json(&result.evidence_chain_receipt, "run evidence chain receipt")?,
        StableArtifactRef::new(
            "evidence_ledger",
            result.evidence_chain_receipt.ledger_id.clone(),
        )
        .with_revision(result.evidence_chain_receipt.head_chain_hash.clone()),
    )
    .with_schema_id(EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION)
    .with_producer("evidence_ledger")
    .with_role(RuntimeExplainRole::EvidenceEntry)
    .with_logical_epoch(result.epoch.as_u64())
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
        "evidence_ledger",
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
        EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION,
    )
    .with_metadata(
        RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
        "EvidenceChainReceipt",
    );
    builder = builder
        .add_artifact(evidence_chain_ref)
        .map_err(|error| error.to_string())?
        .add_link(RuntimeExplainLink::new(
            "action-to-evidence-chain-receipt",
            "action-decision",
            "evidence-chain-receipt",
            RuntimeExplainRelation::EmitsEvidence,
        ));

    if let Some(receipt) = &result.containment_receipt {
        let containment_ref = RuntimeArtifactRef::new(
            "containment-receipt",
            RuntimeArtifactKind::ContainmentReceipt,
            content_hash_for_json(receipt, "run containment receipt")?,
            StableArtifactRef::new("containment_executor", result.decision_id.clone())
                .with_revision(result.trace_id.clone()),
        )
        .with_schema_id(RUN_CONTAINMENT_RECEIPT_SCHEMA_VERSION)
        .with_producer("containment_executor")
        .with_role(RuntimeExplainRole::ContainmentReceipt)
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SURFACE_METADATA_KEY,
            "containment_executor",
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_SCHEMA_METADATA_KEY,
            RUN_CONTAINMENT_RECEIPT_SCHEMA_VERSION,
        )
        .with_metadata(
            RUNTIME_EXPLAIN_ORIGIN_ARTIFACT_METADATA_KEY,
            "ContainmentReceipt",
        );
        builder = builder
            .add_artifact(containment_ref)
            .map_err(|error| error.to_string())?
            .add_link(RuntimeExplainLink::new(
                "action-to-containment",
                "action-decision",
                "containment-receipt",
                RuntimeExplainRelation::ProducesContainment,
            ));
    }

    Ok(builder.build())
}

fn fresh_runtime_evidence_producer_id(
    producer_prefix: &str,
    run_binding: &str,
) -> Result<String, String> {
    if producer_prefix.trim().is_empty() || run_binding.trim().is_empty() {
        return Err(
            "runtime evidence producer prefix and run binding must not be empty".to_string(),
        );
    }
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|error| format!("failed to generate runtime evidence producer nonce: {error}"))?;
    runtime_evidence_producer_id_from_nonce(producer_prefix, run_binding, &nonce)
}

fn runtime_evidence_producer_id_from_nonce(
    producer_prefix: &str,
    run_binding: &str,
    nonce: &[u8; 16],
) -> Result<String, String> {
    if producer_prefix.trim().is_empty() || run_binding.trim().is_empty() {
        return Err(
            "runtime evidence producer prefix and run binding must not be empty".to_string(),
        );
    }
    let mut nonce_preimage =
        Vec::with_capacity(producer_prefix.len() + run_binding.len() + nonce.len() + 24);
    nonce_preimage.extend_from_slice(b"frankenctl-runtime-evidence-producer-v1");
    nonce_preimage.extend_from_slice(&(producer_prefix.len() as u64).to_be_bytes());
    nonce_preimage.extend_from_slice(producer_prefix.as_bytes());
    nonce_preimage.extend_from_slice(&(run_binding.len() as u64).to_be_bytes());
    nonce_preimage.extend_from_slice(run_binding.as_bytes());
    nonce_preimage.extend_from_slice(nonce);
    Ok(format!(
        "{producer_prefix}:{run_binding}:{}",
        ContentHash::compute(&nonce_preimage).to_hex()
    ))
}

fn content_hash_for_json<T: Serialize>(value: &T, target: &str) -> Result<ContentHash, String> {
    serde_json::to_vec(value)
        .map(|bytes| ContentHash::compute(&bytes))
        .map_err(|error| format!("failed to encode JSON for {target}: {error}"))
}

fn execute_explain(args: ExplainArgs) -> Result<i32, String> {
    let bundle: RuntimeExplainBundle = load_json_file(&args.input)?;

    // E3.T4: emit the full derived view bundle (explain.md + evidence_graph.json
    // + replay.json + counterfactuals.json + commands.txt + repro.lock + a copy
    // of the index) to a directory. All views are pure projections over the
    // index, so the directory is byte-deterministic and repro.lock-addressed.
    if let Some(dir) = args.emit_bundle.as_ref() {
        let views = build_explain_bundle(&bundle);
        write_bytes_file(&dir.join("explain.md"), views.explain_md.as_bytes())?;
        write_json_file(&dir.join("evidence_graph.json"), &views.evidence_graph)?;
        write_json_file(&dir.join("replay.json"), &views.replay)?;
        write_json_file(&dir.join("counterfactuals.json"), &views.counterfactuals)?;
        write_bytes_file(&dir.join("commands.txt"), views.commands_txt.as_bytes())?;
        write_json_file(&dir.join("repro.lock"), &views.repro_lock)?;
        // Preserve the index alongside its views so the bundle is self-contained.
        write_json_file(&dir.join("explain.json"), &bundle)?;
    }

    match args.format {
        ExplainOutputFormat::Json => {
            if let Some(path) = args.out.as_ref() {
                write_json_file(path, &bundle)?;
            } else if args.emit_bundle.is_none() {
                print_json(&bundle)?;
            }
        }
        ExplainOutputFormat::Summary => {
            let summary = render_runtime_explain_summary(&bundle, &args.input);
            if let Some(path) = args.out.as_ref() {
                write_bytes_file(path, summary.as_bytes())?;
            } else if args.emit_bundle.is_none() {
                println!("{summary}");
            }
        }
    }
    Ok(0)
}

fn render_runtime_explain_summary(bundle: &RuntimeExplainBundle, input: &Path) -> String {
    let mut kind_counts = BTreeMap::<String, usize>::new();
    for artifact in bundle.artifacts.values() {
        *kind_counts.entry(artifact.kind.to_string()).or_default() += 1;
    }
    let kind_summary = kind_counts
        .iter()
        .map(|(kind, count)| format!("{kind}={count}"))
        .collect::<Vec<_>>()
        .join(", ");
    [
        "runtime explain bundle:".to_string(),
        format!("  path: {}", input.display()),
        format!("  run_id: {}", bundle.run_id),
        format!("  schema_version: {}", bundle.schema_version),
        format!("  content_hash: {}", bundle.content_hash()),
        format!("  artifacts: {}", bundle.artifacts.len()),
        format!("  links: {}", bundle.links.len()),
        format!(
            "  required_roles: {}",
            bundle
                .required_roles
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        format!("  artifact_kinds: {kind_summary}"),
    ]
    .join("\n")
}

fn execute_claims(args: ClaimsArgs) -> Result<i32, String> {
    match args.mode {
        ClaimsMode::Explain(args) => execute_claims_explain(args),
    }
}

#[derive(Debug, Clone, Deserialize)]
struct ClaimMatrixDocument {
    max_observed_freshness_days: Option<u64>,
    max_authored_freshness_days: Option<u64>,
    stale_threshold_days: Option<u64>,
    #[serde(default)]
    freshness_tier_policy: Option<ClaimFreshnessTierPolicy>,
    claims: Vec<ClaimMatrixRow>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct ClaimFreshnessTierPolicy {
    #[serde(default)]
    tiers: BTreeMap<String, ClaimFreshnessTierSpec>,
}

#[derive(Debug, Clone, Deserialize)]
struct ClaimFreshnessTierSpec {
    days: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct ClaimMatrixRow {
    actual_wording_state: String,
    allowed_state: String,
    artifact_path: Option<String>,
    claim_id: String,
    claim_scope: String,
    claim_text: String,
    decision: String,
    downgrade_text: Option<String>,
    #[serde(
        default,
        alias = "artifact_hash",
        alias = "artifact_sha256",
        alias = "content_hash",
        alias = "expected_content_hash"
    )]
    expected_hash: Option<String>,
    freshness_days: Option<u64>,
    #[serde(default)]
    freshness_tier: Option<String>,
    owning_bead: String,
    reason: String,
    source_path: String,
    source_span: Option<ClaimSourceSpan>,
    verification_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClaimSourceSpan {
    start_line: u64,
    end_line: u64,
    must_contain: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationOutput {
    schema_version: String,
    receipt_id: String,
    claim_id: String,
    decision: String,
    reason_codes: Vec<String>,
    matrix_path: String,
    matrix_schema_version: String,
    claim: Option<ClaimExplanationClaim>,
    artifact: Option<ClaimExplanationArtifact>,
    bead: Option<ClaimExplanationBead>,
    mock_status: String,
    local_fallback_status: String,
    replay_commands: Vec<String>,
    remediation: Vec<String>,
    source_line_refs: Vec<ClaimExplanationSourceRef>,
    mutation_policy: ClaimExplanationMutationPolicy,
    renderer_boundary: ClaimExplanationRendererBoundary,
}

impl ClaimExplanationOutput {
    fn exit_code(&self) -> i32 {
        match self.decision.as_str() {
            "supported" => 0,
            "degraded" | "not_promotable" | "unsupported" => 1,
            _ => 2,
        }
    }

    fn render_human(&self) -> String {
        let mut lines = vec![
            "claim explanation:".to_string(),
            format!("  claim_id: {}", self.claim_id),
            format!("  decision: {}", self.decision),
            format!("  reason_codes: {}", self.reason_codes.join(", ")),
            format!("  receipt_id: {}", self.receipt_id),
            format!("  matrix: {}", self.matrix_path),
        ];
        if let Some(claim) = self.claim.as_ref() {
            lines.push(format!("  allowed_state: {}", claim.allowed_state));
            lines.push(format!(
                "  actual_wording_state: {}",
                claim.actual_wording_state
            ));
            lines.push(format!("  owning_bead: {}", claim.owning_bead));
            lines.push(format!("  artifact_path: {}", claim.artifact_path));
        }
        if let Some(artifact) = self.artifact.as_ref() {
            lines.push(format!("  artifact_present: {}", artifact.present));
            lines.push(format!(
                "  artifact_hash: {}",
                artifact.content_hash.as_deref().unwrap_or("unavailable")
            ));
            lines.push(format!(
                "  expected_hash: {}",
                artifact.expected_hash.as_deref().unwrap_or("unasserted")
            ));
            lines.push(format!("  hash_status: {}", artifact.hash_status));
            lines.push(format!("  freshness_status: {}", artifact.freshness_status));
            if let Some(days) = artifact.actual_freshness_days {
                lines.push(format!("  actual_freshness_days: {days}"));
            }
        }
        if let Some(bead) = self.bead.as_ref() {
            lines.push(format!("  bead_status: {}", bead.status));
            if let Some(assignee) = bead.assignee.as_ref() {
                lines.push(format!("  bead_assignee: {assignee}"));
            }
        }
        lines.push(format!("  mock_status: {}", self.mock_status));
        lines.push(format!(
            "  local_fallback_status: {}",
            self.local_fallback_status
        ));
        if !self.remediation.is_empty() {
            lines.push("  remediation:".to_string());
            lines.extend(self.remediation.iter().map(|item| format!("    - {item}")));
        }
        lines.join("\n")
    }
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationClaim {
    claim_scope: String,
    claim_text: String,
    allowed_state: String,
    actual_wording_state: String,
    decision: String,
    reason: String,
    downgrade_text: Option<String>,
    freshness_days: Option<u64>,
    owning_bead: String,
    verification_command: String,
    artifact_path: String,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationArtifact {
    path: String,
    present: bool,
    kind: String,
    content_hash: Option<String>,
    expected_hash: Option<String>,
    hash_status: String,
    required_for_supported: bool,
    actual_freshness_days: Option<u64>,
    freshness_status: String,
    stale_threshold_days: u64,
    max_observed_freshness_days: u64,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationBead {
    bead_id: String,
    status: String,
    assignee: Option<String>,
    source: String,
    found: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationSourceRef {
    source_path: String,
    start_line: Option<u64>,
    end_line: Option<u64>,
    must_contain: Option<String>,
    status: String,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationMutationPolicy {
    mutates_br: bool,
    mutates_agent_mail: bool,
    mutates_file_reservations: bool,
    mutates_remote_workers: bool,
    mutates_evidence_bundles: bool,
    mutates_claim_matrix: bool,
    mutates_git: bool,
    runs_cargo: bool,
    runs_rch: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimExplanationRendererBoundary {
    future_rich_renderer_provider: String,
    local_rich_renderer_shipped: bool,
}

fn execute_claims_explain(args: ClaimsExplainArgs) -> Result<i32, String> {
    let output = build_claim_explanation(
        args.claim_id.as_str(),
        &args.matrix,
        args.beads_jsonl.as_deref(),
    )?;
    match args.format {
        CheckOutputFormat::Human => {
            let rendered = output.render_human();
            if let Some(path) = args.out.as_ref() {
                write_bytes_file(path, rendered.as_bytes())?;
            } else {
                println!("{rendered}");
            }
        }
        CheckOutputFormat::Json => {
            if let Some(path) = args.out.as_ref() {
                write_json_file(path, &output)?;
            } else {
                print_json(&output)?;
            }
        }
    }
    Ok(output.exit_code())
}

fn build_claim_explanation(
    claim_id: &str,
    matrix_path: &Path,
    beads_jsonl: Option<&Path>,
) -> Result<ClaimExplanationOutput, String> {
    let matrix_value: serde_json::Value = match load_json_file(matrix_path) {
        Ok(value) => value,
        Err(error) => {
            return Ok(claim_explanation_fail_closed(
                claim_id,
                matrix_path,
                "unavailable".to_string(),
                "unreadable_matrix",
                format!(
                    "Read or regenerate the claim-to-proof matrix, then rerun the claim gate: {error}"
                ),
            ));
        }
    };
    let matrix_schema_version = matrix_value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("missing")
        .to_string();
    if matrix_schema_version != CLAIM_MATRIX_SCHEMA_VERSION {
        return Ok(claim_explanation_fail_closed(
            claim_id,
            matrix_path,
            matrix_schema_version,
            "invalid_matrix_schema",
            "Regenerate or fix the claim-to-proof matrix and rerun the claim gate.",
        ));
    }

    let matrix: ClaimMatrixDocument = match serde_json::from_value(matrix_value) {
        Ok(matrix) => matrix,
        Err(error) => {
            return Ok(claim_explanation_fail_closed(
                claim_id,
                matrix_path,
                matrix_schema_version,
                "missing_required_field",
                format!("Fix required claim matrix fields before explaining this claim: {error}"),
            ));
        }
    };
    let max_observed_freshness_days = matrix.max_observed_freshness_days.unwrap_or(30);
    let max_authored_freshness_days = matrix
        .max_authored_freshness_days
        .unwrap_or(max_observed_freshness_days);
    let stale_threshold_days = matrix
        .stale_threshold_days
        .unwrap_or(max_observed_freshness_days);
    let freshness_tiers = matrix
        .freshness_tier_policy
        .map(|policy| policy.tiers)
        .unwrap_or_default();
    let mut matching_claim_rows = matrix
        .claims
        .into_iter()
        .filter(|row| row.claim_id == claim_id);
    let Some(row) = matching_claim_rows.next() else {
        return Ok(claim_explanation_fail_closed(
            claim_id,
            matrix_path,
            matrix_schema_version,
            "missing_claim_row",
            "Add or correct the matrix row before explaining the claim.",
        ));
    };
    if matching_claim_rows.next().is_some() {
        return Ok(claim_explanation_fail_closed(
            claim_id,
            matrix_path,
            matrix_schema_version,
            "duplicate_claim_row",
            "Deduplicate the claim-to-proof matrix row before explaining the claim.",
        ));
    }

    let bead = load_bead_status(beads_jsonl, row.owning_bead.as_str())?;
    let freshness_policy = ClaimFreshnessPolicy {
        stale_threshold_days,
        max_observed_freshness_days,
        max_authored_freshness_days,
        tiers: &freshness_tiers,
    };
    Ok(explain_claim_row(
        claim_id,
        matrix_path,
        matrix_schema_version,
        row,
        bead,
        freshness_policy,
    ))
}

struct ClaimFreshnessPolicy<'a> {
    stale_threshold_days: u64,
    max_observed_freshness_days: u64,
    max_authored_freshness_days: u64,
    tiers: &'a BTreeMap<String, ClaimFreshnessTierSpec>,
}

fn explain_claim_row(
    claim_id: &str,
    matrix_path: &Path,
    matrix_schema_version: String,
    row: ClaimMatrixRow,
    bead: Option<ClaimExplanationBead>,
    freshness_policy: ClaimFreshnessPolicy<'_>,
) -> ClaimExplanationOutput {
    let mut reason_codes = Vec::new();
    let mut remediation = Vec::new();
    let artifact_path = row.artifact_path.clone().unwrap_or_default();
    let resolved_artifact_path = resolve_claim_artifact_path(matrix_path, &artifact_path);
    let effective_stale_threshold_days = row
        .freshness_days
        .unwrap_or(freshness_policy.stale_threshold_days);
    let artifact = explain_claim_artifact(
        &artifact_path,
        &resolved_artifact_path,
        row.allowed_state.as_str(),
        row.expected_hash.as_deref(),
        effective_stale_threshold_days,
        freshness_policy.max_observed_freshness_days,
    );

    let missing_fields = claim_row_missing_required_fields(&row);
    if !missing_fields.is_empty() {
        let fix = format!(
            "Fill required matrix fields before this claim can be explained: {}.",
            missing_fields.join(", ")
        );
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "missing_required_field",
            &fix,
        );
    }

    if !claim_state_is_known(row.allowed_state.as_str())
        || !claim_state_is_known(row.actual_wording_state.as_str())
    {
        let mut invalid_fields = Vec::new();
        if !claim_state_is_known(row.allowed_state.as_str()) {
            invalid_fields.push("allowed_state");
        }
        if !claim_state_is_known(row.actual_wording_state.as_str()) {
            invalid_fields.push("actual_wording_state");
        }
        let fix = format!(
            "Use one of hypothesis, target, or observed for {}.",
            invalid_fields.join(", ")
        );
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "invalid_wording_state",
            &fix,
        );
    }

    if state_rank(row.actual_wording_state.as_str()) > state_rank(row.allowed_state.as_str()) {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "wording_stronger_than_allowed",
            "Downgrade the claim wording or promote the matrix row only after upstream proof gates pass.",
        );
    }
    if row.allowed_state != "observed" {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "claim_not_observed",
            "Keep the explanation degraded/not-promotable until observed proof artifacts are linked.",
        );
    }
    if row.allowed_state == "observed" && !artifact.present {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "absent_artifact",
            "Produce or attach the upstream proof artifact before treating the claim as supported.",
        );
    }
    if row.allowed_state == "observed"
        && row
            .freshness_days
            .is_some_and(|days| days > freshness_policy.max_authored_freshness_days)
    {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "stale_artifact",
            "Declared claim freshness exceeds the matrix max_authored_freshness_days budget.",
        );
    }
    if row.allowed_state == "observed"
        && let Some(tier) = row
            .freshness_tier
            .as_deref()
            .map(str::trim)
            .filter(|tier| !tier.is_empty())
    {
        match freshness_policy.tiers.get(tier) {
            None => {
                let fix = format!(
                    "Declare freshness_tier `{tier}` in freshness_tier_policy.tiers or use a defined tier."
                );
                push_reason(
                    &mut reason_codes,
                    &mut remediation,
                    "invalid_freshness_tier",
                    &fix,
                );
            }
            Some(spec) if row.freshness_days.is_some_and(|days| days != spec.days) => {
                let declared = row.freshness_days.unwrap_or_default();
                let fix = format!(
                    "Align freshness_days ({declared}) with freshness_tier `{tier}` ({}d).",
                    spec.days
                );
                push_reason(
                    &mut reason_codes,
                    &mut remediation,
                    "freshness_tier_mismatch",
                    &fix,
                );
            }
            Some(_) => {}
        }
    }
    if row.allowed_state == "observed"
        && matches!(artifact.freshness_status.as_str(), "stale" | "unknown")
    {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "stale_artifact",
            "Refresh the observed proof artifact or downgrade the claim before treating it as supported.",
        );
    }
    if row.allowed_state == "observed"
        && artifact.present
        && !claim_artifact_has_reproducibility_bundle(&resolved_artifact_path)
    {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "missing_reproducibility_bundle",
            "Add a repro.lock beside or under the observed proof artifact before treating the claim as supported.",
        );
    }
    if artifact.hash_status == "invalid_expected_hash" {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "invalid_expected_hash",
            "Replace the expected artifact hash with a sha256:<64-hex> value or omit it until an authority source exists.",
        );
    } else if artifact.hash_status == "mismatch" {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "artifact_hash_mismatch",
            "Regenerate the artifact from the recorded replay command or correct the matrix hash authority.",
        );
    }

    let mock_contaminated = claim_row_contains_mock_contamination(&row)
        || claim_artifact_contains_mock_contamination(&resolved_artifact_path);
    let local_fallback_contaminated = claim_row_contains_local_fallback(&row)
        || claim_artifact_contains_local_fallback(&resolved_artifact_path);
    if mock_contaminated {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "mock_contaminated",
            "Replace mock or simulation evidence with a live/preserved non-mock proof artifact.",
        );
    }
    if local_fallback_contaminated {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "local_fallback_contaminated",
            "Replace local-fallback transport evidence with a remote-only preserved proof artifact.",
        );
    }

    let source_check = validate_claim_source_ref(matrix_path, &row);
    if let Some(reason_code) = source_check.reason_code.as_deref() {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            reason_code,
            source_check
                .remediation
                .as_deref()
                .unwrap_or("Repair the matrix source_path/source_span and rerun the claim gate."),
        );
    }

    if let Some(bead_ref) = bead.as_ref()
        && row.allowed_state == "observed"
        && bead_ref.found
        && bead_ref.status != "closed"
    {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "contradictory_bead_status",
            "Resolve tracker status or downgrade the claim before treating it as supported.",
        );
    }
    if let Some(bead_ref) = bead.as_ref()
        && row.allowed_state == "observed"
        && !bead_ref.found
    {
        push_reason(
            &mut reason_codes,
            &mut remediation,
            "stale_tracker_state",
            "Refresh the Beads JSONL snapshot or pass --no-beads only for an explicit artifact-only review.",
        );
    }

    let decision = claim_explanation_decision(row.allowed_state.as_str(), &reason_codes);
    let source_ref = ClaimExplanationSourceRef {
        source_path: row.source_path.clone(),
        start_line: row.source_span.as_ref().map(|span| span.start_line),
        end_line: row.source_span.as_ref().map(|span| span.end_line),
        must_contain: row
            .source_span
            .as_ref()
            .and_then(|span| span.must_contain.clone()),
        status: source_check.status,
    };
    let replay_commands = if row.verification_command.trim().is_empty() {
        Vec::new()
    } else {
        vec![row.verification_command.clone()]
    };
    let claim = ClaimExplanationClaim {
        claim_scope: row.claim_scope,
        claim_text: row.claim_text,
        allowed_state: row.allowed_state,
        actual_wording_state: row.actual_wording_state,
        decision: row.decision,
        reason: row.reason,
        downgrade_text: row.downgrade_text,
        freshness_days: row.freshness_days,
        owning_bead: row.owning_bead,
        verification_command: row.verification_command,
        artifact_path,
    };
    let mock_status = if mock_contaminated {
        "present_fail_closed"
    } else {
        "absent"
    };
    let local_fallback_status = if local_fallback_contaminated {
        "present_fail_closed"
    } else {
        "absent"
    };
    let mut output = ClaimExplanationOutput {
        schema_version: CLAIM_EXPLAINER_SCHEMA_VERSION.to_string(),
        receipt_id: String::new(),
        claim_id: claim_id.to_string(),
        decision,
        reason_codes,
        matrix_path: matrix_path.display().to_string(),
        matrix_schema_version,
        claim: Some(claim),
        artifact: Some(artifact),
        bead,
        mock_status: mock_status.to_string(),
        local_fallback_status: local_fallback_status.to_string(),
        replay_commands,
        remediation,
        source_line_refs: vec![source_ref],
        mutation_policy: claim_explanation_mutation_policy(),
        renderer_boundary: claim_explanation_renderer_boundary(),
    };
    output.receipt_id = derive_claim_explanation_receipt_id(&output);
    output
}

fn claim_explanation_fail_closed(
    claim_id: &str,
    matrix_path: &Path,
    matrix_schema_version: String,
    reason_code: &str,
    remediation: impl Into<String>,
) -> ClaimExplanationOutput {
    let mut output = ClaimExplanationOutput {
        schema_version: CLAIM_EXPLAINER_SCHEMA_VERSION.to_string(),
        receipt_id: String::new(),
        claim_id: claim_id.to_string(),
        decision: "fail_closed".to_string(),
        reason_codes: vec![reason_code.to_string()],
        matrix_path: matrix_path.display().to_string(),
        matrix_schema_version,
        claim: None,
        artifact: None,
        bead: None,
        mock_status: "unknown_fail_closed".to_string(),
        local_fallback_status: "unknown_fail_closed".to_string(),
        replay_commands: Vec::new(),
        remediation: vec![remediation.into()],
        source_line_refs: Vec::new(),
        mutation_policy: claim_explanation_mutation_policy(),
        renderer_boundary: claim_explanation_renderer_boundary(),
    };
    output.receipt_id = derive_claim_explanation_receipt_id(&output);
    output
}

fn explain_claim_artifact(
    path: &str,
    resolved_path: &Path,
    allowed_state: &str,
    expected_hash: Option<&str>,
    stale_threshold_days: u64,
    max_observed_freshness_days: u64,
) -> ClaimExplanationArtifact {
    let present = !path.is_empty() && resolved_path.exists();
    let kind = if path.is_empty() {
        "missing".to_string()
    } else if resolved_path.is_dir() {
        "directory".to_string()
    } else if resolved_path.is_file() {
        "file".to_string()
    } else {
        "missing".to_string()
    };
    let content_hash = compute_artifact_content_hash(resolved_path);
    let expected_hash = expected_hash
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let expected_hash_normalized = expected_hash
        .as_deref()
        .and_then(normalize_claim_expected_hash);
    let hash_status = match (&content_hash, &expected_hash, &expected_hash_normalized) {
        (_, None, _) => "unasserted",
        (_, Some(_), None) => "invalid_expected_hash",
        (None, Some(_), Some(_)) => "unavailable",
        (Some(actual), Some(_), Some(expected)) if actual == expected => "matched",
        (Some(_), Some(_), Some(_)) => "mismatch",
    };
    let actual_freshness_days = if allowed_state == "observed" && present {
        derive_artifact_freshness_days(resolved_path)
    } else {
        None
    };
    let freshness_status = if allowed_state != "observed" {
        "not_required"
    } else {
        match actual_freshness_days {
            Some(days) if days > stale_threshold_days => "stale",
            Some(_) => "fresh",
            None => "unknown",
        }
    };
    ClaimExplanationArtifact {
        path: if path.is_empty() {
            String::new()
        } else {
            resolved_path.display().to_string()
        },
        present,
        kind,
        content_hash,
        expected_hash,
        hash_status: hash_status.to_string(),
        required_for_supported: allowed_state == "observed",
        actual_freshness_days,
        freshness_status: freshness_status.to_string(),
        stale_threshold_days,
        max_observed_freshness_days,
    }
}

fn resolve_claim_artifact_path(matrix_path: &Path, artifact_path: &str) -> PathBuf {
    let path = Path::new(artifact_path);
    if artifact_path.trim().is_empty() || path.is_absolute() {
        return path.to_path_buf();
    }
    if let Some(matrix_relative) = matrix_path
        .parent()
        .map(|parent| parent.join(path))
        .filter(|candidate| candidate.exists())
    {
        return matrix_relative;
    }
    if let Some(repo_relative) = matrix_path
        .parent()
        .and_then(Path::parent)
        .map(|parent| parent.join(path))
        .filter(|candidate| candidate.exists())
    {
        return repo_relative;
    }
    if path.exists() {
        return path.to_path_buf();
    }
    path.to_path_buf()
}

fn claim_row_missing_required_fields(row: &ClaimMatrixRow) -> Vec<&'static str> {
    let mut missing = Vec::new();
    if row.claim_id.trim().is_empty() {
        missing.push("claim_id");
    }
    if row.claim_scope.trim().is_empty() {
        missing.push("claim_scope");
    }
    if row.claim_text.trim().is_empty() {
        missing.push("claim_text");
    }
    if row.source_path.trim().is_empty() {
        missing.push("source_path");
    }
    if row.source_span.is_none() {
        missing.push("source_span");
    } else if row
        .source_span
        .as_ref()
        .and_then(|span| span.must_contain.as_deref())
        .is_none_or(|must_contain| must_contain.trim().is_empty())
    {
        missing.push("source_span.must_contain");
    }
    if row.allowed_state.trim().is_empty() {
        missing.push("allowed_state");
    }
    if row.actual_wording_state.trim().is_empty() {
        missing.push("actual_wording_state");
    }
    if row.decision.trim().is_empty() {
        missing.push("decision");
    }
    if row.reason.trim().is_empty() {
        missing.push("reason");
    }
    if row.owning_bead.trim().is_empty() {
        missing.push("owning_bead");
    }
    if row.allowed_state == "observed" {
        if row
            .artifact_path
            .as_deref()
            .is_none_or(|path| path.trim().is_empty())
        {
            missing.push("artifact_path");
        }
        if row.verification_command.trim().is_empty() {
            missing.push("verification_command");
        }
        if row.freshness_days.is_none() {
            missing.push("freshness_days");
        }
    } else if row
        .downgrade_text
        .as_deref()
        .is_none_or(|text| text.trim().is_empty())
    {
        missing.push("downgrade_text");
    }
    missing
}

fn compute_artifact_content_hash(path: &Path) -> Option<String> {
    if path.is_file() {
        return fs::read(path)
            .ok()
            .map(|bytes| ContentHash::compute(&bytes).to_hex());
    }
    if !path.is_dir() {
        return None;
    }

    let mut files = Vec::new();
    collect_artifact_files(path, &mut files).ok()?;
    files.sort();
    let mut preimage = Vec::new();
    append_claim_hash_field(
        &mut preimage,
        b"franken-engine.claim-artifact-directory-hash.v1",
    );
    for file in files {
        let relative = file.strip_prefix(path).ok()?;
        let bytes = fs::read(&file).ok()?;
        append_claim_hash_field(&mut preimage, relative.to_string_lossy().as_bytes());
        append_claim_hash_field(
            &mut preimage,
            ContentHash::compute(&bytes).to_hex().as_bytes(),
        );
    }
    Some(ContentHash::compute(&preimage).to_hex())
}

fn append_claim_hash_field(preimage: &mut Vec<u8>, bytes: &[u8]) {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(bytes);
}

fn collect_artifact_files(dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in
        fs::read_dir(dir).map_err(|error| format!("read dir `{}`: {error}", dir.display()))?
    {
        let entry =
            entry.map_err(|error| format!("read dir entry `{}`: {error}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| format!("read file type `{}`: {error}", path.display()))?;
        if file_type.is_dir() {
            collect_artifact_files(&path, files)?;
        } else if file_type.is_file() {
            files.push(path);
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ClaimSourceValidation {
    status: String,
    reason_code: Option<String>,
    remediation: Option<String>,
}

impl ClaimSourceValidation {
    fn ok(status: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            reason_code: None,
            remediation: None,
        }
    }

    fn fail(
        status: impl Into<String>,
        reason_code: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Self {
        Self {
            status: status.into(),
            reason_code: Some(reason_code.into()),
            remediation: Some(remediation.into()),
        }
    }
}

fn validate_claim_source_ref(matrix_path: &Path, row: &ClaimMatrixRow) -> ClaimSourceValidation {
    let Some(span) = row.source_span.as_ref() else {
        return ClaimSourceValidation::ok("missing_required_field");
    };
    if row.source_path.trim().is_empty() {
        return ClaimSourceValidation::ok("missing_required_field");
    }
    let Some(must_contain) = span
        .must_contain
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return ClaimSourceValidation::ok("missing_required_field");
    };

    if span.start_line == 0 || span.end_line < span.start_line {
        return ClaimSourceValidation::fail(
            "invalid_span",
            "invalid_source_span",
            "Use one-based source_span line numbers with start_line <= end_line.",
        );
    }

    let resolved_path = resolve_claim_source_path(matrix_path, row.source_path.as_str());
    if !resolved_path.is_file() {
        return ClaimSourceValidation::fail(
            "missing_source",
            "source_path_missing",
            format!(
                "Restore `{}` or update the matrix source_path before treating this claim as supported.",
                row.source_path
            ),
        );
    }

    let Ok(contents) = fs::read_to_string(&resolved_path) else {
        return ClaimSourceValidation::fail(
            "unreadable_source",
            "source_path_unreadable",
            format!(
                "Make `{}` readable or update the matrix source_path before explaining this claim.",
                resolved_path.display()
            ),
        );
    };
    let span_text = select_claim_source_span_text(&contents, span.start_line, span.end_line);
    if !span_text.contains(must_contain) {
        return ClaimSourceValidation::fail(
            "span_mismatch",
            "source_span_mismatch",
            "Update the matrix source_span/must_contain or downgrade the claim until the source text matches.",
        );
    }

    ClaimSourceValidation::ok("matched")
}

fn resolve_claim_source_path(matrix_path: &Path, source_path: &str) -> PathBuf {
    let path = Path::new(source_path);
    if source_path.trim().is_empty() || path.is_absolute() {
        return path.to_path_buf();
    }
    if let Some(matrix_relative) = matrix_path
        .parent()
        .map(|parent| parent.join(path))
        .filter(|candidate| candidate.exists())
    {
        return matrix_relative;
    }
    if let Some(repo_relative) = matrix_path
        .parent()
        .and_then(Path::parent)
        .map(|parent| parent.join(path))
        .filter(|candidate| candidate.exists())
    {
        return repo_relative;
    }
    if path.exists() {
        return path.to_path_buf();
    }
    path.to_path_buf()
}

fn select_claim_source_span_text(contents: &str, start_line: u64, end_line: u64) -> String {
    contents
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let line_number = u64::try_from(index).ok()?.saturating_add(1);
            if (start_line..=end_line).contains(&line_number) {
                Some(line)
            } else {
                None
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn normalize_claim_expected_hash(value: &str) -> Option<String> {
    let normalized = value
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| value.trim().strip_prefix("content:"))
        .unwrap_or_else(|| value.trim())
        .to_ascii_lowercase();
    if normalized.len() == 64 && normalized.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(normalized)
    } else {
        None
    }
}

enum ManifestFreshness {
    Days(u64),
    Missing,
    Malformed,
}

fn derive_artifact_freshness_days(path: &Path) -> Option<u64> {
    if path.is_file() {
        return fs::metadata(path)
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .and_then(freshness_days_since);
    }

    if path.is_dir() {
        let mut manifests = Vec::new();
        collect_artifact_manifest_candidates(path, &mut manifests).ok()?;
        let mut canonical = Vec::new();
        let mut specific = Vec::new();
        for manifest in manifests {
            let mtime = fs::metadata(&manifest)
                .ok()
                .and_then(|metadata| metadata.modified().ok());
            let is_canonical = manifest
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "manifest.json");
            if is_canonical {
                canonical.push((mtime, manifest));
            } else {
                specific.push((mtime, manifest));
            }
        }
        // Match scripts/run_claim_to_proof_matrix_gate.sh: canonical manifest.json
        // precedes *_manifest.json, with newest filesystem mtime first in each group.
        let sort_newest_first = |items: &mut Vec<(Option<SystemTime>, PathBuf)>| {
            items.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        };
        sort_newest_first(&mut canonical);
        sort_newest_first(&mut specific);

        for (_, manifest) in canonical.into_iter().chain(specific) {
            let Ok(contents) = fs::read_to_string(&manifest) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&contents) else {
                continue;
            };
            match freshness_days_from_manifest(&value) {
                ManifestFreshness::Days(days) => return Some(days),
                // A malformed timestamp on the selected receipt stays unknown/fail-closed
                // instead of falling through to an older manifest.
                ManifestFreshness::Malformed => return None,
                ManifestFreshness::Missing => continue,
            }
        }
    }

    None
}

fn collect_artifact_manifest_candidates(
    dir: &Path,
    manifests: &mut Vec<PathBuf>,
) -> Result<(), String> {
    for entry in
        fs::read_dir(dir).map_err(|error| format!("read dir `{}`: {error}", dir.display()))?
    {
        let entry =
            entry.map_err(|error| format!("read dir entry `{}`: {error}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .map_err(|error| format!("read file type `{}`: {error}", path.display()))?;
        if file_type.is_dir() {
            collect_artifact_manifest_candidates(&path, manifests)?;
        } else if file_type.is_file()
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name == "manifest.json" || name.ends_with("_manifest.json"))
        {
            manifests.push(path);
        }
    }
    Ok(())
}

fn freshness_days_from_manifest(value: &serde_json::Value) -> ManifestFreshness {
    let raw = [
        value.pointer("/freshness/generated_utc"),
        value.get("generated_utc"),
        value.get("generated_at_utc"),
    ]
    .into_iter()
    .flatten()
    .find(|candidate| !candidate.is_null() && candidate.as_bool() != Some(false));
    let Some(raw_value) = raw else {
        return ManifestFreshness::Missing;
    };
    let Some(generated_utc) = raw_value.as_str() else {
        return ManifestFreshness::Malformed;
    };
    if generated_utc.is_empty() || generated_utc == "null" {
        return ManifestFreshness::Missing;
    }
    let Some(generated_epoch) = parse_claim_artifact_timestamp_epoch(generated_utc) else {
        return ManifestFreshness::Malformed;
    };
    let now_epoch = Utc::now().timestamp();
    if now_epoch <= generated_epoch {
        return ManifestFreshness::Days(0);
    }
    ManifestFreshness::Days(((now_epoch - generated_epoch) as u64) / 86_400)
}

fn parse_claim_artifact_timestamp_epoch(value: &str) -> Option<i64> {
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(value) {
        return Some(parsed.timestamp());
    }
    NaiveDateTime::parse_from_str(value, "%Y%m%dT%H%M%SZ")
        .ok()
        .map(|parsed| parsed.and_utc().timestamp())
}

fn freshness_days_since(time: SystemTime) -> Option<u64> {
    SystemTime::now()
        .duration_since(time)
        .ok()
        .map(|duration| duration.as_secs() / 86_400)
}

fn claim_artifact_has_reproducibility_bundle(path: &Path) -> bool {
    if path.is_file() {
        return path
            .parent()
            .is_some_and(|parent| parent.join("repro.lock").is_file());
    }
    if path.is_dir() {
        return directory_contains_repro_lock(path, 0, 4);
    }
    false
}

fn directory_contains_repro_lock(dir: &Path, depth: usize, max_depth: usize) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let entry_depth = depth.saturating_add(1);
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name == "repro.lock")
            && path.is_file()
            && entry_depth <= max_depth
        {
            return true;
        }
        if entry_depth < max_depth
            && path.is_dir()
            && directory_contains_repro_lock(&path, entry_depth, max_depth)
        {
            return true;
        }
    }
    false
}

fn load_bead_status(
    beads_jsonl: Option<&Path>,
    bead_id: &str,
) -> Result<Option<ClaimExplanationBead>, String> {
    let Some(path) = beads_jsonl else {
        return Ok(None);
    };
    let Ok(contents) = fs::read_to_string(path) else {
        return Ok(Some(ClaimExplanationBead {
            bead_id: bead_id.to_string(),
            status: "unavailable".to_string(),
            assignee: None,
            source: path.display().to_string(),
            found: false,
        }));
    };
    for line in contents.lines() {
        if !line.contains(bead_id) {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            return Ok(Some(ClaimExplanationBead {
                bead_id: bead_id.to_string(),
                status: "unreadable".to_string(),
                assignee: None,
                source: path.display().to_string(),
                found: false,
            }));
        };
        if value
            .get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| id == bead_id)
        {
            return Ok(Some(ClaimExplanationBead {
                bead_id: bead_id.to_string(),
                status: value
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_string(),
                assignee: value
                    .get("assignee")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string),
                source: path.display().to_string(),
                found: true,
            }));
        }
    }
    Ok(Some(ClaimExplanationBead {
        bead_id: bead_id.to_string(),
        status: "not_found".to_string(),
        assignee: None,
        source: path.display().to_string(),
        found: false,
    }))
}

fn claim_row_contains_mock_contamination(row: &ClaimMatrixRow) -> bool {
    claim_row_text_fields(row)
        .iter()
        .any(|value| contains_claim_mock_marker(value))
}

fn claim_row_contains_local_fallback(row: &ClaimMatrixRow) -> bool {
    claim_row_text_fields(row)
        .iter()
        .any(|value| contains_claim_local_fallback_marker(value))
}

fn claim_row_text_fields(row: &ClaimMatrixRow) -> [&str; 5] {
    [
        row.artifact_path.as_deref().unwrap_or_default(),
        row.claim_text.as_str(),
        row.decision.as_str(),
        row.reason.as_str(),
        row.downgrade_text.as_deref().unwrap_or_default(),
    ]
}

fn claim_artifact_contains_mock_contamination(path: &Path) -> bool {
    claim_artifact_contains_marker(path, contains_claim_mock_marker)
}

fn claim_artifact_contains_local_fallback(path: &Path) -> bool {
    claim_artifact_contains_marker(path, contains_claim_local_fallback_marker)
}

fn claim_artifact_contains_marker(path: &Path, contains_marker: fn(&str) -> bool) -> bool {
    if path.is_file() {
        return artifact_file_contains_marker(path, contains_marker);
    }
    if !path.is_dir() {
        return false;
    }

    let mut files = Vec::new();
    if collect_artifact_files(path, &mut files).is_err() {
        return false;
    }
    files
        .iter()
        .any(|file| artifact_file_contains_marker(file, contains_marker))
}

fn artifact_file_contains_marker(path: &Path, contains_marker: fn(&str) -> bool) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let contents = String::from_utf8_lossy(&bytes);
    contains_marker(contents.as_ref())
}

fn contains_claim_mock_marker(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.contains("mockcertificate")
        || value.contains("mock_certificate")
        || value.contains("mock-certificate")
        || value.contains("hot_paths_simulation")
}

fn contains_claim_local_fallback_marker(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.contains("localfallback")
        || value.contains("local_fallback_contaminated")
        || value.contains("local_fallback_observed")
        || value.contains("local-fallback-contaminated")
        || value.contains("local fallback was used")
        || value.contains("local fallback observed")
        || value.contains("falling back to local")
        || value.contains("fallback to local")
        || value.contains("ran locally instead of rch")
        || value.contains("running locally")
}

fn claim_explanation_decision(allowed_state: &str, reason_codes: &[String]) -> String {
    if reason_codes.iter().any(|code| {
        matches!(
            code.as_str(),
            "absent_artifact"
                | "artifact_hash_mismatch"
                | "contradictory_bead_status"
                | "duplicate_claim_row"
                | "freshness_tier_mismatch"
                | "invalid_freshness_tier"
                | "invalid_matrix_schema"
                | "invalid_expected_hash"
                | "invalid_wording_state"
                | "local_fallback_contaminated"
                | "missing_reproducibility_bundle"
                | "missing_claim_row"
                | "missing_required_field"
                | "mock_contaminated"
                | "invalid_source_span"
                | "stale_artifact"
                | "stale_tracker_state"
                | "source_path_missing"
                | "source_path_unreadable"
                | "source_span_mismatch"
                | "wording_stronger_than_allowed"
        )
    }) {
        return "fail_closed".to_string();
    }
    match allowed_state {
        "observed" => "supported".to_string(),
        "target" | "hypothesis" => "not_promotable".to_string(),
        _ => "unsupported".to_string(),
    }
}

fn push_reason(
    reason_codes: &mut Vec<String>,
    remediation: &mut Vec<String>,
    reason: &str,
    fix: &str,
) {
    if !reason_codes.iter().any(|existing| existing == reason) {
        reason_codes.push(reason.to_string());
        remediation.push(format!("{reason}: {fix}"));
    }
}

fn state_rank(state: &str) -> u8 {
    match state {
        "hypothesis" => 0,
        "target" => 1,
        "observed" => 2,
        _ => 3,
    }
}

fn claim_state_is_known(state: &str) -> bool {
    matches!(state, "hypothesis" | "target" | "observed")
}

fn claim_explanation_mutation_policy() -> ClaimExplanationMutationPolicy {
    ClaimExplanationMutationPolicy {
        mutates_br: false,
        mutates_agent_mail: false,
        mutates_file_reservations: false,
        mutates_remote_workers: false,
        mutates_evidence_bundles: false,
        mutates_claim_matrix: false,
        mutates_git: false,
        runs_cargo: false,
        runs_rch: false,
    }
}

fn claim_explanation_renderer_boundary() -> ClaimExplanationRendererBoundary {
    ClaimExplanationRendererBoundary {
        future_rich_renderer_provider: "/dp/frankentui".to_string(),
        local_rich_renderer_shipped: false,
    }
}

fn derive_claim_explanation_receipt_id(output: &ClaimExplanationOutput) -> String {
    let mut value = serde_json::to_value(output).expect("claim explanation serializes");
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "receipt_id".to_string(),
            serde_json::Value::String(String::new()),
        );
    }
    let encoded = serde_json::to_vec(&value).expect("claim explanation JSON serializes");
    format!("claim-explain-{}", ContentHash::compute(&encoded).to_hex())
}

struct FailedRunEmitContext<'a> {
    input: &'a Path,
    out: Option<&'a Path>,
    parse_goal: ParseGoal,
    instruction_budget: Option<u64>,
    parser_max_token_count: Option<u64>,
    limits: ExecutionLimitOverrides,
    commonjs_entry: bool,
    profile_execution: bool,
    emit_evidence_trust: Option<&'a Path>,
    package: &'a ExtensionPackage,
    source_label: &'a str,
    policy_id: &'a str,
    epoch: SecurityEpoch,
    replay_cell_close_budget_ms: u64,
    clock_epoch_ms: Option<i64>,
    evidence_authority: &'a RuntimeEvidenceAuthority,
    configured_evidence: Option<&'a LoadedRunEvidenceAuthority>,
    capability_witness: Option<&'a CapabilityWitness>,
    data_contract_ingress: Option<&'a DataContractIfcIngress>,
    agent_sandbox_manifest: Option<&'a AgentSandboxManifest>,
}

fn export_run_evidence_trust_snapshot(
    emit_evidence_trust: Option<&Path>,
    configured_evidence: Option<&LoadedRunEvidenceAuthority>,
    epoch: SecurityEpoch,
    trusted_identity: EvidenceVerificationIdentity,
) -> Result<Option<String>, String> {
    if let Some(configured) = configured_evidence {
        if let Some(path) = emit_evidence_trust {
            write_json_file(path, &configured.snapshot)?;
        }
        Ok(Some(configured.digest.clone()))
    } else if let Some(path) = emit_evidence_trust {
        let snapshot = EvidenceTrustSnapshot::from_runtime_identities(epoch, [trusted_identity])
            .map_err(|error| format!("failed to export runtime evidence trust: {error}"))?;
        let digest = snapshot
            .canonical_digest()
            .map_err(|error| format!("failed to hash runtime evidence trust: {error}"))?
            .to_hex();
        write_json_file(path, &snapshot)?;
        Ok(Some(digest))
    } else {
        Ok(None)
    }
}

fn failed_run_replay_input_preimage(
    trace_id: &str,
    ledger_id: &str,
    chain_head: &str,
    input: &FailedRunReplayInput,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(
        FAILED_RUN_REPLAY_INPUT_SIGNATURE_DOMAIN,
        ORCHESTRATION_FAILURE_SCHEMA_VERSION,
        trace_id,
        ledger_id,
        chain_head,
        input,
    ))
    .map_err(|error| format!("failed to encode signed failed-run replay input: {error}"))
}

#[cfg(test)]
mod failed_run_input_compatibility_tests {
    use super::*;

    #[test]
    fn historical_capability_denial_preserves_signed_input_bytes() {
        // This is the original struct field order and encoding, before exact
        // failed-execution context and sandbox authority were introduced.
        let historical = concat!(
            "{\"source\":\"fetch('https://example.test')\",",
            "\"source_label\":\"denied.js\",\"extension_id\":\"legacy\",",
            "\"parse_goal\":\"script\",\"policy_id\":\"policy\",",
            "\"policy_epoch\":1,\"cell_close_budget_ms\":1000,",
            "\"denied_capability\":\"net:request\"}"
        );
        let input: FailedRunReplayInput = serde_json::from_str(historical).expect("old input");
        assert_eq!(
            serde_json::to_string(&input).expect("signed encoding"),
            historical
        );
        assert_eq!(input.outcome().expect("old denial"), "capability_denied");
        assert!(input.execution.is_none());
        let expected = format!(
            "[\"{FAILED_RUN_REPLAY_INPUT_SIGNATURE_DOMAIN}\",\"{ORCHESTRATION_FAILURE_SCHEMA_VERSION}\",\"trace\",\"ledger\",\"head\",{historical}]"
        );
        assert_eq!(
            failed_run_replay_input_preimage("trace", "ledger", "head", &input).expect("preimage"),
            expected.as_bytes()
        );
    }
}

fn emit_orchestration_failure(
    command: &str,
    input: &Path,
    out: Option<&Path>,
    orchestrator: &ExecutionOrchestrator,
    error: &OrchestratorError,
    run_ctx: Option<&FailedRunEmitContext<'_>>,
) -> Result<i32, String> {
    let lifecycle = error
        .post_cell_failure()
        .ok_or_else(|| format_orchestration_error(command, input, error))?;
    let trusted_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_next_sequence = orchestrator.ledger().evidence_chain_next_sequence();
    let evidence_chain_head = orchestrator
        .ledger()
        .evidence_chain_head()
        .map(str::to_string);

    let (committed_evidence_chain, uncommitted_evidence_chain) = if let Some(committed) =
        lifecycle.committed_evidence_chain.as_ref()
    {
        committed
                .verify_genesis(
                    &trusted_identity,
                    &evidence_ledger_id,
                    &lifecycle.cleanup.trace_id,
                )
                .map_err(|verification_error| {
                    format!(
                        "{}; refusing to emit unverified committed failure evidence: {verification_error}",
                        format_orchestration_error(command, input, error)
                    )
                })?;
        (Some(committed.clone()), None)
    } else {
        let uncommitted = error
            .uncommitted_evidence_chain()
            .ok_or_else(|| format_orchestration_error(command, input, error))?;
        uncommitted
            .verify_with_context(
                &trusted_identity,
                &evidence_chain_instance_id,
                &evidence_ledger_id,
                &lifecycle.cleanup.trace_id,
                evidence_chain_next_sequence,
                evidence_chain_head.as_deref(),
            )
            .map_err(|verification_error| {
                format!(
                    "{}; refusing to emit unverified failure evidence: {verification_error}",
                    format_orchestration_error(command, input, error)
                )
            })?;
        (None, Some(uncommitted.clone()))
    };

    let classification = orchestrator
        .last_failed_execution_replay_context()
        .map(FailedExecutionReplayContext::outcome)
        .or_else(|| classify_run_error(error))
        .map(str::to_string);
    let outcome = classification.clone();
    let (evidence_trust_snapshot_digest, replay_input, replay_input_signature) =
        if let Some(ctx) = run_ctx {
            let epoch = ctx.epoch;
            let digest = export_run_evidence_trust_snapshot(
                ctx.emit_evidence_trust,
                ctx.configured_evidence,
                epoch,
                trusted_identity,
            )?;
            if let (Some(execution), Some(committed)) = (
                orchestrator.last_failed_execution_replay_context(),
                committed_evidence_chain.as_ref(),
            ) {
                let denied_capability = match &execution.error {
                    InterpreterError::CapabilityDenied { capability } => Some(capability.clone()),
                    _ => None,
                };
                let input_payload = FailedRunReplayInput {
                    source: ctx.package.source.clone(),
                    source_label: ctx.source_label.to_string(),
                    extension_id: ctx.package.extension_id.clone(),
                    parse_goal: ctx.parse_goal.as_str().to_string(),
                    policy_id: ctx.policy_id.to_string(),
                    policy_epoch: epoch.as_u64(),
                    cell_close_budget_ms: ctx.replay_cell_close_budget_ms,
                    instruction_budget: ctx.instruction_budget,
                    clock_epoch_ms: ctx.clock_epoch_ms,
                    parser_max_token_count: ctx.parser_max_token_count,
                    limits: ctx.limits,
                    commonjs_entry: ctx.commonjs_entry,
                    profile_execution: ctx.profile_execution,
                    module_root: ctx.package.module_root.clone(),
                    denied_capability,
                    capabilities: Some(ctx.package.capabilities.clone()),
                    capability_witness: ctx.capability_witness.cloned(),
                    data_contract_ingress: ctx.data_contract_ingress.cloned(),
                    agent_sandbox_manifest: ctx.agent_sandbox_manifest.cloned(),
                    host_io_exception_provenance: Some(HostIoExceptionProvenance::ProviderInternal),
                    execution: Some(execution.clone()),
                };
                let sig = ctx
                    .evidence_authority
                    .sign_detached(
                        &failed_run_replay_input_preimage(
                            &lifecycle.cleanup.trace_id,
                            &evidence_ledger_id,
                            &committed.receipt.head_chain_hash,
                            &input_payload,
                        )?,
                        epoch,
                    )
                    .map_err(|sign_err| {
                        format!("failed to sign failed-run replay input: {sign_err}")
                    })?;
                (digest, Some(input_payload), Some(sig))
            } else {
                (digest, None, None)
            }
        } else {
            (None, None, None)
        };

    let error_message = format_orchestration_error(command, input, error);
    let mut output = OrchestrationFailureOutput {
        schema_version: ORCHESTRATION_FAILURE_SCHEMA_VERSION.to_string(),
        command: command.to_string(),
        input_path: input.display().to_string(),
        trace_id: lifecycle.cleanup.trace_id.clone(),
        exit_code: 2,
        error: error_message.clone(),
        outcome,
        classification,
        report_path: out.map(|path| path.display().to_string()),
        report_write_error: None,
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_next_sequence,
        evidence_chain_head,
        evidence_trust_snapshot_digest,
        committed_evidence_chain,
        uncommitted_evidence_chain,
        replay_input,
        replay_input_signature,
        observability_mode: default_capture_observability_mode(),
    };
    if let Some(path) = out
        && let Err(write_error) = write_json_file(path, &output)
    {
        output.report_path = None;
        output.report_write_error = Some(write_error);
    }
    print_json(&output)?;
    eprintln!("{error_message}");
    if let Some(write_error) = output.report_write_error.as_deref() {
        eprintln!("failure report file was not written: {write_error}");
    }
    Ok(output.exit_code)
}

fn format_orchestration_error(command: &str, input: &Path, error: &OrchestratorError) -> String {
    let mut detail = format!("{command} failed for `{}`: {error}", input.display());
    if let Some(classification) = classify_run_error(error) {
        detail.push_str(format!("\nclassification: {classification}").as_str());
    }
    if command == "run"
        && let OrchestratorError::Parse(parse_error) = error.primary_error()
        && let Some(witness) = parse_error.witness.as_deref()
        && witness.budget_kind == Some(ParseBudgetKind::TokenCount)
    {
        detail.push_str(
            format!(
                "\nhint: the parser token budget is {}; raise it with --parser-max-tokens <n> \
                 (at most {MAX_RUN_PARSER_TOKEN_COUNT})",
                witness.max_token_count
            )
            .as_str(),
        );
    }
    detail
}

fn classify_run_error(error: &OrchestratorError) -> Option<&'static str> {
    match error.primary_error() {
        OrchestratorError::Interpreter(
            InterpreterError::ModuleResolutionFailed { .. }
            | InterpreterError::ModuleReadFailed { .. }
            | InterpreterError::ModuleParseFailed { .. }
            | InterpreterError::ModuleLoweringFailed { .. }
            | InterpreterError::ModuleEvaluationFailed { .. },
        ) => Some("unsupported_runtime_module_resolution"),
        // bd-9vouw.61: the capability membrane terminated the run; the failure
        // report carries the signed denial evidence.
        OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { .. }) => {
            Some("capability_denied")
        }
        OrchestratorError::CapabilityWitnessRejected { .. } => Some("capability_witness_rejected"),
        OrchestratorError::Lowering(lowering) => match lowering.as_ref() {
            LoweringPipelineError::AmbientAuthorityViolation { .. }
            | LoweringPipelineError::UnauthorizedFlow { .. } => Some("rejected_at_lowering"),
            _ => None,
        },
        _ => None,
    }
}

/// bd-9vouw.61: the security refusal a lowering error records, if it is one.
fn lowering_rejection(error: &OrchestratorError) -> Option<LoweringRejection> {
    let OrchestratorError::Lowering(lowering) = error.primary_error() else {
        return None;
    };
    match lowering.as_ref() {
        LoweringPipelineError::AmbientAuthorityViolation {
            required_effect,
            caller_profile,
            accessor,
            span,
        } => Some(LoweringRejection::AmbientAuthority {
            accessor: accessor.clone(),
            required_effect: required_effect.to_string(),
            caller_profile: caller_profile.to_string(),
            span: *span,
        }),
        LoweringPipelineError::UnauthorizedFlow {
            op_index,
            source_label,
            sink_clearance,
            detail,
        } => Some(LoweringRejection::UnauthorizedFlow {
            op_index: *op_index,
            source_label: source_label.to_string(),
            sink_clearance: sink_clearance.to_string(),
            detail: detail.clone(),
        }),
        _ => None,
    }
}

/// bd-9vouw.61: write the refusal report (stdout and `--out`) for a program
/// rejected while lowering, including a signed, hash-chained `SecurityAction`
/// decision record anchored in the run's runtime authority; exit 2 as before.
fn emit_lowering_rejection(
    command: &str,
    run_ctx: &FailedRunEmitContext<'_>,
    orchestrator: &mut ExecutionOrchestrator,
    error: &OrchestratorError,
    rejection: LoweringRejection,
) -> Result<i32, String> {
    let input = run_ctx.input;
    let out = run_ctx.out;
    let error_message = format_orchestration_error(command, input, error);
    let (trace_id, evidence_chain_artifact) = orchestrator
        .record_lowering_rejection_evidence(&run_ctx.package.extension_id, error)
        .map_err(|evidence_err| {
            format!("{error_message}; failed to record lowering rejection evidence: {evidence_err}")
        })?
        .ok_or_else(|| {
            format!("{error_message}; lowering error did not produce a rejection decision")
        })?;
    let trusted_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    evidence_chain_artifact
        .verify_genesis(&trusted_identity, &evidence_ledger_id, &trace_id)
        .map_err(|verify_err| {
            format!("{error_message}; refusing to emit unverified lowering rejection evidence: {verify_err}")
        })?;
    let evidence_trust_snapshot_digest = export_run_evidence_trust_snapshot(
        run_ctx.emit_evidence_trust,
        run_ctx.configured_evidence,
        run_ctx.epoch,
        trusted_identity,
    )?;
    let evidence_chain_head = evidence_chain_artifact.receipt.head_chain_hash.clone();
    let mut output = LoweringRejectionOutput {
        schema_version: LOWERING_REJECTION_SCHEMA_VERSION.to_string(),
        command: command.to_string(),
        input_path: input.display().to_string(),
        trace_id,
        exit_code: 2,
        error: error_message.clone(),
        outcome: "rejected_at_lowering".to_string(),
        classification: "rejected_at_lowering".to_string(),
        rejection,
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_head,
        evidence_trust_snapshot_digest,
        evidence_chain_artifact,
        report_path: out.map(|path| path.display().to_string()),
        report_write_error: None,
    };
    if let Some(path) = out
        && let Err(write_error) = write_json_file(path, &output)
    {
        output.report_path = None;
        output.report_write_error = Some(write_error);
    }
    print_json(&output)?;
    eprintln!("{error_message}");
    if let Some(write_error) = output.report_write_error.as_deref() {
        eprintln!("rejection report file was not written: {write_error}");
    }
    Ok(output.exit_code)
}

/// The typed capability profile a `frankenctl run` grants (the certifier's
/// runtime-granted set; bd-fqlfw.8.3).
fn run_cli_capability_set(
    parse_goal: ParseGoal,
    commonjs_entry: bool,
) -> BTreeSet<RuntimeCapability> {
    let mut capabilities = CapabilityProfile::engine_core().capabilities().clone();
    if parse_goal == ParseGoal::Module || commonjs_entry {
        capabilities.insert(RuntimeCapability::ModuleLoad);
    }
    capabilities
}

fn run_cli_capabilities(parse_goal: ParseGoal, commonjs_entry: bool) -> Vec<String> {
    run_cli_capability_set(parse_goal, commonjs_entry)
        .into_iter()
        .map(|capability| capability.to_string())
        .collect()
}

fn execute_doctor(args: DoctorArgs) -> Result<i32, String> {
    // The doctor consumes either a bare runtime_input.json (`--input`) or a full
    // artifact bundle directory (`--artifact-dir <dir>`) emitted under
    // artifacts/<gate>/<ts>/, which carries run_manifest.json, events.jsonl,
    // step_logs/, and (by convention) the runtime_input.json that drove the run.
    let input_path = resolve_doctor_input_path(&args)?;
    let input = load_json_file::<RuntimeDiagnosticsCliInput>(&input_path)?;
    let artifact_bundle = args
        .artifact_dir
        .as_ref()
        .map(|dir| inspect_artifact_bundle(dir, &input_path));
    let redaction_policy = if args.redact_keys.is_empty() {
        SupportBundleRedactionPolicy::default()
    } else {
        SupportBundleRedactionPolicy::with_additional_fragments(args.redact_keys.clone())
    };

    let preflight = run_preflight_doctor(&input, args.filter.clone(), redaction_policy);

    let mut external_signals = match &args.signals {
        Some(path) => load_onboarding_signals(path)?,
        None => Vec::new(),
    };
    sort_and_dedup_signals(&mut external_signals);

    let mut compatibility_signals = match &args.advisories {
        Some(path) => load_onboarding_signals(path)?,
        None => Vec::new(),
    };
    if let Some(path) = &args.scenario_report {
        let scenario_report = load_json_file::<CompatibilityScenarioReport>(path)?;
        let advisory_output = build_compatibility_advisories(&CompatibilityAdvisoryInput {
            source_report: path.display().to_string(),
            scenario_report,
        });
        compatibility_signals.extend(advisory_output.signals);
    }
    sort_and_dedup_signals(&mut compatibility_signals);

    let mut platform_signals = match &args.platform_signals {
        Some(path) => load_onboarding_signals(path)?,
        None => Vec::new(),
    };
    sort_and_dedup_signals(&mut platform_signals);

    let workload_id = args
        .workload_id
        .clone()
        .unwrap_or_else(|| input.trace_id.clone());
    let package_name = args
        .package_name
        .clone()
        .unwrap_or_else(|| workload_id.clone());
    let onboarding_scorecard = build_onboarding_scorecard(&OnboardingScorecardInput {
        workload_id,
        package_name,
        target_platforms: args.target_platforms.clone(),
        preflight: preflight.clone(),
        external_signals: external_signals.clone(),
    });
    let rollout_decision = build_rollout_decision_artifact(&RolloutDecisionArtifactInput {
        onboarding_scorecard: onboarding_scorecard.clone(),
        compatibility_advisories: compatibility_signals.clone(),
        platform_matrix_signals: platform_signals.clone(),
    });

    let blocked = onboarding_scorecard.readiness == OnboardingReadinessClass::Blocked
        || !rollout_decision.pilot_gate_consumable
        || matches!(
            rollout_decision.recommendation,
            RolloutRecommendation::Rollback | RolloutRecommendation::Defer
        );

    let output = DoctorCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id: input.trace_id.clone(),
        decision_id: input.decision_id.clone(),
        policy_id: input.policy_id.clone(),
        input_path: input_path.display().to_string(),
        workload_id: onboarding_scorecard.workload_id.clone(),
        package_name: onboarding_scorecard.package_name.clone(),
        target_platforms: onboarding_scorecard.target_platforms.clone(),
        preflight_verdict: preflight.verdict.to_string(),
        readiness: onboarding_scorecard.readiness.to_string(),
        remediation_effort: onboarding_scorecard.remediation_effort.to_string(),
        rollout_recommendation: rollout_decision.recommendation.to_string(),
        blocked,
        signal_counts: DoctorSignalCounts {
            external_signals: external_signals.len(),
            compatibility_signals: compatibility_signals.len(),
            platform_signals: platform_signals.len(),
        },
        output_dir: args.out_dir.as_ref().map(|path| path.display().to_string()),
        preflight,
        onboarding_scorecard,
        rollout_decision,
        artifact_bundle,
        observability_mode: if args.out_dir.is_some() {
            support_bundle_export_observability_mode()
        } else {
            default_capture_observability_mode()
        },
    };

    if let Some(out_dir) = &args.out_dir {
        write_support_bundle_files(&output.preflight.support_bundle, out_dir)?;
        write_json_file(
            &out_dir.join("support_bundle/preflight_report.json"),
            &output.preflight,
        )?;
        write_json_file(
            &out_dir.join("support_bundle/onboarding_scorecard.json"),
            &output.onboarding_scorecard,
        )?;
        write_bytes_file(
            &out_dir.join("support_bundle/onboarding_scorecard_summary.md"),
            render_onboarding_scorecard_markdown(&output.onboarding_scorecard).as_bytes(),
        )?;
        write_json_file(
            &out_dir.join("support_bundle/owner_routing.json"),
            &build_onboarding_owner_routing(&output.onboarding_scorecard),
        )?;
        write_rollout_decision_reports(out_dir, &output.rollout_decision)?;
        write_json_file(
            &out_dir.join("support_bundle/frankenctl_doctor_report.json"),
            &output,
        )?;
    }

    if args.summary {
        println!("{}", render_doctor_summary(&output));
    } else {
        print_json(&output)?;
    }

    if blocked { Ok(25) } else { Ok(0) }
}

/// Resolve the runtime input the doctor should analyze. An explicit `--input`
/// wins; otherwise the conventional `runtime_input.json` inside the artifact
/// bundle directory is used.
fn resolve_doctor_input_path(args: &DoctorArgs) -> Result<PathBuf, String> {
    if let Some(path) = &args.input {
        return Ok(path.clone());
    }
    if let Some(dir) = &args.artifact_dir {
        let candidate = dir.join("runtime_input.json");
        if candidate.is_file() {
            return Ok(candidate);
        }
        return Err(format!(
            "artifact bundle `{}` has no runtime_input.json; pass --input <runtime_input.json> explicitly",
            dir.display()
        ));
    }
    Err("doctor requires --input <runtime_input.json> or --artifact-dir <bundle>".to_string())
}

/// Inspect a full artifact bundle directory (`artifacts/<gate>/<ts>/`) and report
/// on the presence/validity of `run_manifest.json`, `events.jsonl`, and
/// `step_logs/`, plus a categorized inventory of every file the bundle carries.
fn inspect_artifact_bundle(bundle_dir: &Path, resolved_input: &Path) -> DoctorArtifactBundleStatus {
    let mut diagnostics = Vec::new();

    let manifest_path = bundle_dir.join("run_manifest.json");
    let events_path = bundle_dir.join("events.jsonl");
    let step_logs_dir = bundle_dir.join("step_logs");

    // run_manifest.json: must exist, parse as JSON, and (ideally) carry a schema_version.
    let manifest_present = manifest_path.is_file();
    let mut manifest_valid_json = false;
    let mut manifest_schema_version = None;
    if manifest_present {
        match fs::read_to_string(&manifest_path) {
            Ok(content) => match serde_json::from_str::<serde_json::Value>(&content) {
                Ok(value) => {
                    manifest_valid_json = true;
                    manifest_schema_version = value
                        .get("schema_version")
                        .and_then(|field| field.as_str())
                        .map(|version| version.to_string());
                    if manifest_schema_version.is_none() {
                        diagnostics.push(DoctorArtifactBundleDiagnostic {
                            severity: "warning".to_string(),
                            code: "manifest_no_schema_version".to_string(),
                            path: manifest_path.display().to_string(),
                            message: "run_manifest.json has no schema_version field".to_string(),
                        });
                    }
                }
                Err(error) => diagnostics.push(DoctorArtifactBundleDiagnostic {
                    severity: "critical".to_string(),
                    code: "manifest_invalid_json".to_string(),
                    path: manifest_path.display().to_string(),
                    message: format!("run_manifest.json is not valid JSON: {error}"),
                }),
            },
            Err(error) => diagnostics.push(DoctorArtifactBundleDiagnostic {
                severity: "critical".to_string(),
                code: "manifest_unreadable".to_string(),
                path: manifest_path.display().to_string(),
                message: format!("failed to read run_manifest.json: {error}"),
            }),
        }
    } else {
        diagnostics.push(DoctorArtifactBundleDiagnostic {
            severity: "critical".to_string(),
            code: "manifest_missing".to_string(),
            path: manifest_path.display().to_string(),
            message: "run_manifest.json missing from artifact bundle".to_string(),
        });
    }

    // events.jsonl: must exist and every non-empty line must parse as JSON.
    let events_present = events_path.is_file();
    let mut events_valid_jsonl = false;
    let mut event_count = 0usize;
    if events_present {
        match fs::read_to_string(&events_path) {
            Ok(content) => {
                let mut all_valid = true;
                for (index, line) in content.lines().enumerate() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<serde_json::Value>(line) {
                        Ok(_) => event_count += 1,
                        Err(error) => {
                            all_valid = false;
                            diagnostics.push(DoctorArtifactBundleDiagnostic {
                                severity: "warning".to_string(),
                                code: "events_invalid_line".to_string(),
                                path: events_path.display().to_string(),
                                message: format!(
                                    "events.jsonl line {} is not valid JSON: {error}",
                                    index + 1
                                ),
                            });
                        }
                    }
                }
                events_valid_jsonl = all_valid;
            }
            Err(error) => diagnostics.push(DoctorArtifactBundleDiagnostic {
                severity: "critical".to_string(),
                code: "events_unreadable".to_string(),
                path: events_path.display().to_string(),
                message: format!("failed to read events.jsonl: {error}"),
            }),
        }
    } else {
        diagnostics.push(DoctorArtifactBundleDiagnostic {
            severity: "warning".to_string(),
            code: "events_missing".to_string(),
            path: events_path.display().to_string(),
            message: "events.jsonl missing from artifact bundle".to_string(),
        });
    }

    // step_logs/: directory of per-step capture; present + non-empty is ideal.
    let step_logs_present = step_logs_dir.is_dir();
    let mut step_log_count = 0usize;
    if step_logs_present {
        let mut step_files = Vec::new();
        collect_bundle_files(&step_logs_dir, &step_logs_dir, &mut step_files);
        step_log_count = step_files.len();
        if step_log_count == 0 {
            diagnostics.push(DoctorArtifactBundleDiagnostic {
                severity: "info".to_string(),
                code: "step_logs_empty".to_string(),
                path: step_logs_dir.display().to_string(),
                message: "step_logs/ directory is present but empty".to_string(),
            });
        }
    } else {
        diagnostics.push(DoctorArtifactBundleDiagnostic {
            severity: "warning".to_string(),
            code: "step_logs_missing".to_string(),
            path: step_logs_dir.display().to_string(),
            message: "step_logs/ directory missing from artifact bundle".to_string(),
        });
    }

    // Categorized inventory of every file in the bundle.
    let mut all_files = Vec::new();
    collect_bundle_files(bundle_dir, bundle_dir, &mut all_files);
    if all_files.is_empty() {
        diagnostics.push(DoctorArtifactBundleDiagnostic {
            severity: "critical".to_string(),
            code: "bundle_empty".to_string(),
            path: bundle_dir.display().to_string(),
            message: "artifact bundle directory contains no files".to_string(),
        });
    }
    let mut artifact_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for relative in &all_files {
        artifact_paths
            .entry(categorize_bundle_path(relative).to_string())
            .or_default()
            .push(relative.clone());
    }
    for paths in artifact_paths.values_mut() {
        paths.sort();
        paths.dedup();
    }

    let complete = manifest_present
        && manifest_valid_json
        && events_present
        && events_valid_jsonl
        && step_logs_present;

    DoctorArtifactBundleStatus {
        bundle_dir: bundle_dir.display().to_string(),
        input_path: Some(resolved_input.display().to_string()),
        manifest_path: manifest_path.display().to_string(),
        manifest_present,
        manifest_valid_json,
        manifest_schema_version,
        artifact_paths,
        events_path: events_path.display().to_string(),
        events_present,
        events_valid_jsonl,
        event_count,
        step_logs_dir: step_logs_dir.display().to_string(),
        step_logs_present,
        step_log_count,
        complete,
        diagnostics,
    }
}

/// Recursively collect files under `dir`, returning each path relative to `root`
/// with forward-slash separators for deterministic, platform-stable categorization.
fn collect_bundle_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_bundle_files(root, &path, out);
        } else if let Ok(relative) = path.strip_prefix(root) {
            out.push(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Classify a bundle-relative path into a coarse artifact category for the inventory.
fn categorize_bundle_path(relative: &str) -> &'static str {
    if relative == "run_manifest.json" {
        "manifest"
    } else if relative == "events.jsonl" {
        "events"
    } else if relative == "runtime_input.json" {
        "runtime_input"
    } else if relative.starts_with("step_logs/") {
        "step_logs"
    } else if relative.ends_with(".jsonl") {
        "event_streams"
    } else if relative.ends_with(".json") {
        "reports"
    } else if relative.ends_with(".md") {
        "summaries"
    } else {
        "other"
    }
}

fn execute_verify(args: VerifyArgs) -> Result<i32, String> {
    match args {
        VerifyArgs::CompileArtifact {
            input,
            output: output_path,
        } => {
            let artifact = load_json_file::<CompileArtifact>(&input)?;
            let errors = validate_compile_artifact(&artifact);
            let report = CompileArtifactVerificationOutput {
                schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
                trace_id: artifact.trace_id.clone(),
                decision_id: artifact.decision_id.clone(),
                policy_id: artifact.policy_id.clone(),
                artifact_path: input.display().to_string(),
                report_path: output_path.as_ref().map(|path| path.display().to_string()),
                passed: errors.is_empty(),
                errors,
                observability_mode: default_capture_observability_mode(),
            };
            if let Some(path) = &output_path {
                write_json_file(path, &report)?;
            }
            print_json(&report)?;
            if report.passed { Ok(0) } else { Ok(25) }
        }
        VerifyArgs::Receipt {
            input,
            receipt_id,
            summary,
            output,
        } => {
            let verifier_input = load_json_file::<ReceiptVerifierCliInput>(&input)?;
            let verdict = verify_receipt_by_id(&verifier_input, &receipt_id)
                .map_err(|error| format!("receipt verification failed: {error}"))?;
            let output_payload = ReceiptVerificationCommandOutput {
                verdict,
                report_path: output.as_ref().map(|path| path.display().to_string()),
                observability_mode: default_capture_observability_mode(),
            };
            if let Some(path) = &output {
                write_json_file(path, &output_payload)?;
            }
            if summary {
                println!("{}", render_verdict_summary(&output_payload.verdict));
            } else {
                print_json(&output_payload)?;
            }
            Ok(output_payload.verdict.exit_code)
        }
    }
}

fn execute_benchmark(args: BenchmarkArgs) -> Result<i32, String> {
    match args.mode {
        BenchmarkMode::Run(run_args) => execute_benchmark_run(run_args),
        BenchmarkMode::Compare(compare_args) => execute_benchmark_compare(compare_args),
        BenchmarkMode::Score(score_args) => execute_benchmark_score(score_args),
        BenchmarkMode::Verify(verify_args) => execute_benchmark_verify(verify_args),
    }
}

fn execute_benchmark_run(args: BenchmarkRunArgs) -> Result<i32, String> {
    let config = BenchmarkSuiteConfig {
        seed: args.seed,
        profiles: args.profiles.clone(),
        families: args.families.clone(),
        run_id: args.run_id.clone(),
        run_date: args.run_date.clone(),
        ..BenchmarkSuiteConfig::default()
    };

    let result = run_benchmark_suite(&config);
    let artifacts = write_evidence_artifacts(&result, &args.out_dir).map_err(|error| {
        format!(
            "failed to write benchmark artifacts to `{}`: {error}",
            args.out_dir.display()
        )
    })?;

    let output = BenchmarkCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        measured_surface: BENCHMARK_E2E_MEASURED_SURFACE.to_string(),
        js_runtime_execution_included: BENCHMARK_E2E_JS_RUNTIME_EXECUTION_INCLUDED,
        run_id: config.run_id.clone(),
        run_date: config.run_date.clone(),
        seed: config.seed,
        blocked: result.blocked,
        total_operations: result.total_operations,
        total_duration_us: result.total_duration_us,
        invariant_violations: result.invariant_violations,
        profiles: config
            .profiles
            .iter()
            .map(|profile| profile.as_str().to_string())
            .collect(),
        families: config
            .families
            .iter()
            .map(|family| family.as_str().to_string())
            .collect(),
        artifacts: BenchmarkArtifactPaths {
            run_manifest: artifacts.run_manifest_path.display().to_string(),
            evidence_jsonl: artifacts.evidence_path.display().to_string(),
            events_jsonl: artifacts.events_path.display().to_string(),
            commands_txt: artifacts.commands_path.display().to_string(),
            benchmark_env_manifest: artifacts.benchmark_env_manifest_path.display().to_string(),
            raw_results_archive: artifacts.raw_results_archive_path.display().to_string(),
            summary: artifacts.summary_path.display().to_string(),
        },
        observability_mode: default_capture_observability_mode(),
    };

    print_json(&output)?;
    if result.blocked { Ok(25) } else { Ok(0) }
}

fn execute_benchmark_compare(args: BenchmarkCompareArgs) -> Result<i32, String> {
    let manifest = load_json_file::<BenchmarkComparisonManifest>(&args.manifest)?;
    let manifest_root = args
        .manifest
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let result = run_benchmark_comparison_suite(
        &manifest,
        &manifest_root,
        args.run_id.clone(),
        args.run_date.clone(),
    )
    .map_err(|error| format!("benchmark compare execution failed: {error}"))?;
    let artifacts =
        write_benchmark_comparison_artifacts(&result, &args.out_dir).map_err(|error| {
            format!(
                "failed to write benchmark comparison artifacts to `{}`: {error}",
                args.out_dir.display()
            )
        })?;
    let output = BenchmarkCompareCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        run_id: args.run_id,
        run_date: args.run_date,
        case_count: result.manifest.cases.len(),
        runtime_result_count: result.results.len(),
        artifacts: BenchmarkArtifactPaths {
            run_manifest: artifacts.run_manifest_path.display().to_string(),
            evidence_jsonl: artifacts.evidence_path.display().to_string(),
            events_jsonl: artifacts.events_path.display().to_string(),
            commands_txt: artifacts.commands_path.display().to_string(),
            benchmark_env_manifest: artifacts.benchmark_env_manifest_path.display().to_string(),
            raw_results_archive: artifacts.raw_results_archive_path.display().to_string(),
            summary: artifacts.summary_path.display().to_string(),
        },
        observability_mode: default_capture_observability_mode(),
    };
    print_json(&output)?;
    Ok(0)
}

fn execute_benchmark_score(args: BenchmarkScoreArgs) -> Result<i32, String> {
    let input = load_json_file::<PublicationGateInput>(&args.input)?;
    let ctx = PublicationContext::new(
        args.trace_id.clone(),
        args.decision_id.clone(),
        args.policy_id.clone(),
    );
    let decision = evaluate_publication_gate(&input, &ctx)
        .map_err(|error| format!("benchmark score evaluation failed: {error}"))?;

    let claim_bundle = BenchmarkClaimBundle {
        trace_id: ctx.trace_id.clone(),
        decision_id: ctx.decision_id.clone(),
        policy_id: ctx.policy_id.clone(),
        input,
        claimed: ClaimedBenchmarkOutcome {
            score_vs_node: decision.score_vs_node,
            score_vs_bun: decision.score_vs_bun,
            publish_allowed: decision.publish_allowed,
            blockers: decision.blockers.clone(),
        },
    };

    let bundle_dir = write_benchmark_score_output(&args, &claim_bundle)?;

    let runtime = benchmark_bundle_runtime();
    let bundle = bundle_dir.as_ref().map(|path| path.display().to_string());
    let bundle_env_path = bundle_dir
        .as_ref()
        .map(|path| path.join("env.json").display().to_string());
    let benchmark_invocation_manifest_path = bundle_dir.as_ref().map(|path| {
        path.join("benchmark_invocation_manifest.json")
            .display()
            .to_string()
    });
    let command_mode_receipt_path = bundle_dir
        .as_ref()
        .map(|path| path.join("command_mode_receipt.json").display().to_string());
    let output = BenchmarkScoreCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id: ctx.trace_id,
        decision_id: ctx.decision_id,
        policy_id: ctx.policy_id,
        score_vs_node: claim_bundle.claimed.score_vs_node,
        score_vs_bun: claim_bundle.claimed.score_vs_bun,
        publish_allowed: claim_bundle.claimed.publish_allowed,
        blockers: claim_bundle.claimed.blockers,
        output: args.output.as_ref().map(|path| path.display().to_string()),
        bundle,
        bundle_env_path,
        benchmark_invocation_manifest_path,
        command_mode_receipt_path,
        runtime,
        observability_mode: default_capture_observability_mode(),
    };

    print_json(&output)?;
    if output.publish_allowed {
        Ok(0)
    } else {
        Ok(25)
    }
}

fn write_benchmark_score_output(
    args: &BenchmarkScoreArgs,
    claim_bundle: &BenchmarkClaimBundle,
) -> Result<Option<PathBuf>, String> {
    let Some(output_path) = &args.output else {
        return Ok(None);
    };

    let bundle_dir = benchmark_bundle_dir(output_path);
    let canonical_results_output =
        output_path.file_name().and_then(|name| name.to_str()) == Some("results.json");
    let bundle_results_path = if canonical_results_output {
        output_path.clone()
    } else {
        bundle_dir.join("results.json")
    };
    let output_copy_path = (!canonical_results_output).then_some(output_path.as_path());
    materialize_benchmark_score_bundle(
        &bundle_dir,
        &bundle_results_path,
        output_copy_path,
        args,
        claim_bundle,
    )?;
    Ok(Some(bundle_dir))
}

fn materialize_benchmark_score_bundle(
    bundle_dir: &Path,
    results_path: &Path,
    output_copy_path: Option<&Path>,
    args: &BenchmarkScoreArgs,
    claim_bundle: &BenchmarkClaimBundle,
) -> Result<(), String> {
    let generated_at_utc = current_utc_timestamp();
    let repo_state = current_benchmark_bundle_repo_state();
    let input_bytes = encode_json_value(
        &claim_bundle.input,
        "embedded benchmark publication gate input",
    )?;
    let input_artifact = BenchmarkBundleArtifactDigest {
        path: args.input.display().to_string(),
        sha256: sha256_prefixed(&input_bytes),
    };
    let input_materialized = BenchmarkBundleMaterializedFile {
        path: args.input.display().to_string(),
        sha256: input_artifact.sha256.clone(),
        bytes: u64::try_from(input_bytes.len()).unwrap_or(u64::MAX),
        kind: "input".to_string(),
    };

    let results_bytes = encode_json_value(
        claim_bundle,
        format!("benchmark score output `{}`", results_path.display()).as_str(),
    )?;
    let results_artifact = bundle_artifact_digest("results.json", &results_bytes);
    let results_materialized = bundle_materialized_file("results.json", &results_bytes, "output");

    let rustc_verbose = command_stdout("rustc", &["-Vv"]);
    let rustc_version = command_stdout("rustc", &["-V"]).unwrap_or_else(|| "unknown".to_string());
    let cargo_version = command_stdout("cargo", &["-V"]).unwrap_or_else(|| "unknown".to_string());
    let runtime = benchmark_bundle_runtime();
    let env_artifact_path = bundle_dir.join("env.json");
    let env_artifact = BenchmarkBundleEnv {
        schema_version: BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION.to_string(),
        schema_hash: schema_hash(BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION),
        captured_at_utc: generated_at_utc.clone(),
        project: BenchmarkBundleProject {
            name: "franken_engine".to_string(),
            repo_url: BENCHMARK_BUNDLE_REPO_URL.to_string(),
            commit: repo_state.commit.clone(),
            dirty: repo_state.dirty,
        },
        host: BenchmarkBundleHost {
            os: env::consts::OS.to_string(),
            kernel: command_stdout("uname", &["-r"]).unwrap_or_else(|| "unknown".to_string()),
            arch: env::consts::ARCH.to_string(),
            cpu_model: "unknown".to_string(),
            cpu_cores_logical: std::thread::available_parallelism()
                .map(|count| u64::try_from(count.get()).unwrap_or(u64::MAX))
                .unwrap_or(0),
            memory_bytes: 0,
        },
        toolchain: BenchmarkBundleToolchain {
            rustup_toolchain: env::var("RUSTUP_TOOLCHAIN")
                .unwrap_or_else(|_| "unknown".to_string()),
            rustc: rustc_version,
            cargo: cargo_version,
            llvm: rustc_verbose_field(rustc_verbose.as_deref(), "LLVM version")
                .unwrap_or_else(|| "unknown".to_string()),
            target_triple: rustc_verbose_field(rustc_verbose.as_deref(), "host")
                .unwrap_or_else(|| "unknown".to_string()),
            profile: env::var("PROFILE").unwrap_or_else(|_| "dev".to_string()),
        },
        runtime: runtime.clone(),
        policy: BenchmarkBundlePolicy {
            policy_id: claim_bundle.policy_id.clone(),
            policy_digest_sha256: sha256_prefixed(claim_bundle.policy_id.as_bytes()),
        },
    };
    let env_bytes = encode_json_value(
        &env_artifact,
        format!("benchmark bundle env `{}`", env_artifact_path.display()).as_str(),
    )?;
    let env_digest = bundle_artifact_digest("env.json", &env_bytes);
    let env_materialized = bundle_materialized_file("env.json", &env_bytes, "output");

    let score_output_argument: &Path = args.output.as_deref().unwrap_or(results_path);
    let score_command = format!(
        "rch exec -- cargo run -p frankenengine-engine --bin frankenctl -- benchmark score --input {} --trace-id {} --decision-id {} --policy-id {} --output {}",
        args.input.display(),
        claim_bundle.trace_id,
        claim_bundle.decision_id,
        claim_bundle.policy_id,
        score_output_argument.display()
    );
    let verify_report_path = bundle_dir.join("verify_report.json");
    let verify_command = format!(
        "rch exec -- cargo run -p frankenengine-engine --bin frankenctl -- benchmark verify --bundle {} --output {}",
        bundle_dir.display(),
        verify_report_path.display()
    );
    let commands = vec![score_command, verify_command];
    let commands_text = format!("{}\n", commands.join("\n"));
    let commands_bytes = commands_text.into_bytes();
    let commands_digest = bundle_artifact_digest("commands.txt", &commands_bytes);
    let commands_materialized = bundle_materialized_file("commands.txt", &commands_bytes, "output");

    let bundle_id = format!(
        "frankenctl-benchmark-{}",
        &ContentHash::compute(
            format!(
                "{}:{}:{}:{}",
                claim_bundle.trace_id,
                claim_bundle.decision_id,
                claim_bundle.policy_id,
                results_artifact.sha256
            )
            .as_bytes()
        )
        .to_hex()[..16]
    );
    let manifest_id = format!("{BENCHMARK_BUNDLE_COMPONENT}-{bundle_id}");
    let command_mode_receipt = CommandModeReceipt {
        schema_version: COMMAND_MODE_RECEIPT_SCHEMA_VERSION.to_string(),
        schema_hash: schema_hash(COMMAND_MODE_RECEIPT_SCHEMA_VERSION),
        receipt_id: format!("{manifest_id}-command-mode"),
        generated_at_utc: generated_at_utc.clone(),
        command: "frankenctl benchmark score".to_string(),
        command_family: "benchmark".to_string(),
        trace_id: claim_bundle.trace_id.clone(),
        decision_id: claim_bundle.decision_id.clone(),
        policy_id: claim_bundle.policy_id.clone(),
        bundle_root: bundle_dir.display().to_string(),
        env_path: "env.json".to_string(),
        manifest_id: manifest_id.clone(),
        runtime: runtime.clone(),
    };
    let command_mode_receipt_bytes = encode_json_value(
        &command_mode_receipt,
        format!(
            "benchmark bundle command mode receipt `{}`",
            bundle_dir.join("command_mode_receipt.json").display()
        )
        .as_str(),
    )?;
    let command_mode_receipt_digest =
        bundle_artifact_digest("command_mode_receipt.json", &command_mode_receipt_bytes);
    let command_mode_receipt_materialized = bundle_materialized_file(
        "command_mode_receipt.json",
        &command_mode_receipt_bytes,
        "output",
    );

    let benchmark_invocation_manifest = BenchmarkInvocationManifest {
        schema_version: BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION.to_string(),
        schema_hash: schema_hash(BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION),
        invocation_id: format!("{manifest_id}-invocation"),
        generated_at_utc: generated_at_utc.clone(),
        command: "frankenctl benchmark score".to_string(),
        trace_id: claim_bundle.trace_id.clone(),
        decision_id: claim_bundle.decision_id.clone(),
        policy_id: claim_bundle.policy_id.clone(),
        input_path: args.input.display().to_string(),
        requested_output_path: score_output_argument.display().to_string(),
        bundle_root: bundle_dir.display().to_string(),
        artifacts: BenchmarkInvocationArtifacts {
            canonical_results: "results.json".to_string(),
            env: "env.json".to_string(),
            bundle_manifest: "manifest.json".to_string(),
            commands_transcript: "commands.txt".to_string(),
            repro_lock: "repro.lock".to_string(),
            command_mode_receipt: "command_mode_receipt.json".to_string(),
        },
        runtime: runtime.clone(),
    };
    let benchmark_invocation_manifest_bytes = encode_json_value(
        &benchmark_invocation_manifest,
        format!(
            "benchmark invocation manifest `{}`",
            bundle_dir
                .join("benchmark_invocation_manifest.json")
                .display()
        )
        .as_str(),
    )?;
    let benchmark_invocation_manifest_digest = bundle_artifact_digest(
        "benchmark_invocation_manifest.json",
        &benchmark_invocation_manifest_bytes,
    );
    let benchmark_invocation_manifest_materialized = bundle_materialized_file(
        "benchmark_invocation_manifest.json",
        &benchmark_invocation_manifest_bytes,
        "output",
    );

    let repro_artifact = BenchmarkBundleReproLock {
        schema_version: BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION.to_string(),
        schema_hash: schema_hash(BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION),
        generated_at_utc: generated_at_utc.clone(),
        lock_id: format!("{manifest_id}-lock"),
        manifest_id: manifest_id.clone(),
        source_commit: repo_state.commit.clone(),
        determinism: BenchmarkBundleDeterminism {
            allow_network: false,
            allow_wall_clock: false,
            allow_randomness: false,
            max_clock_skew_seconds: 0,
        },
        commands: commands.clone(),
        inputs: vec![input_materialized.clone()],
        expected_outputs: vec![
            env_materialized.clone(),
            commands_materialized.clone(),
            results_materialized.clone(),
            benchmark_invocation_manifest_materialized.clone(),
            command_mode_receipt_materialized.clone(),
        ],
        replay: BenchmarkBundleReplay {
            trace_id: claim_bundle.trace_id.clone(),
            decision_id: claim_bundle.decision_id.clone(),
            policy_id: claim_bundle.policy_id.clone(),
            replay_pointer: format!("file://{}/commands.txt", bundle_dir.display()),
        },
        verification: BenchmarkBundleVerification {
            command: format!(
                "frankenctl benchmark verify --bundle {} --output {}",
                bundle_dir.display(),
                verify_report_path.display()
            ),
            expected_verdict: "verified".to_string(),
        },
    };
    let repro_bytes = encode_json_value(
        &repro_artifact,
        format!(
            "benchmark bundle repro lock `{}`",
            bundle_dir.join("repro.lock").display()
        )
        .as_str(),
    )?;
    let repro_digest = bundle_artifact_digest("repro.lock", &repro_bytes);

    let manifest_artifact = BenchmarkBundleManifest {
        schema_version: BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION.to_string(),
        schema_hash: schema_hash(BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION),
        manifest_id: manifest_id.clone(),
        generated_at_utc: generated_at_utc.clone(),
        claim: BenchmarkBundleClaimMetadata {
            claim_id: BENCHMARK_BUNDLE_CLAIM_ID.to_string(),
            claim_class: "performance".to_string(),
            statement: "Benchmark publication gate evidence bundle generated by frankenctl benchmark score."
                .to_string(),
            status: "observed".to_string(),
            bundle_root: bundle_dir.display().to_string(),
        },
        source_revision: BenchmarkBundleSourceRevision {
            repo: "franken_engine".to_string(),
            branch: repo_state.branch.clone(),
            commit: repo_state.commit.clone(),
        },
        provenance: BenchmarkBundleProvenance {
            trace_id: claim_bundle.trace_id.clone(),
            decision_id: claim_bundle.decision_id.clone(),
            policy_id: claim_bundle.policy_id.clone(),
            replay_pointer: format!("file://{}/commands.txt", bundle_dir.display()),
            evidence_pointer: format!("file://{}/results.json", bundle_dir.display()),
            receipt_ids: vec![command_mode_receipt.receipt_id.clone()],
        },
        artifacts: BenchmarkBundleArtifactsCatalog {
            env: env_digest.clone(),
            lock: repro_digest.clone(),
            commands: commands_digest.clone(),
            results: results_artifact.clone(),
            benchmark_invocation_manifest: benchmark_invocation_manifest_digest.clone(),
            command_mode_receipt: command_mode_receipt_digest.clone(),
        },
        inputs: vec![input_artifact],
        outputs: vec![results_artifact.clone()],
        canonicalization: BenchmarkBundleCanonicalization {
            format: "json".to_string(),
            key_order: "struct-declaration-order".to_string(),
            newline: "lf".to_string(),
            hash_algorithm: "sha256".to_string(),
        },
        validation: BenchmarkBundleValidation {
            validator: "frankenctl benchmark verify".to_string(),
            error_taxonomy: "FE-TPV-BUNDLE-0001..FE-TPV-BUNDLE-0006".to_string(),
        },
        retention: BenchmarkBundleRetention {
            min_days: 365,
            high_impact_min_days: 730,
            rotation_policy: "archive-with-addressable-retrieval".to_string(),
        },
    };
    let manifest_bytes = encode_json_value(
        &manifest_artifact,
        format!(
            "benchmark bundle manifest `{}`",
            bundle_dir.join("manifest.json").display()
        )
        .as_str(),
    )?;

    write_bytes_file(results_path, &results_bytes)?;
    if let Some(output_copy_path) = output_copy_path {
        write_bytes_file(output_copy_path, &results_bytes)?;
    }
    write_bytes_file(&bundle_dir.join("env.json"), &env_bytes)?;
    write_bytes_file(&bundle_dir.join("commands.txt"), &commands_bytes)?;
    write_bytes_file(&bundle_dir.join("repro.lock"), &repro_bytes)?;
    write_bytes_file(&bundle_dir.join("manifest.json"), &manifest_bytes)?;
    write_bytes_file(
        &bundle_dir.join("benchmark_invocation_manifest.json"),
        &benchmark_invocation_manifest_bytes,
    )?;
    write_bytes_file(
        &bundle_dir.join("command_mode_receipt.json"),
        &command_mode_receipt_bytes,
    )?;
    Ok(())
}

fn execute_benchmark_verify(args: BenchmarkVerifyArgs) -> Result<i32, String> {
    let results_path = args.bundle.join("results.json");
    if !results_path.is_file() {
        return Err(format!(
            "benchmark verify requires --bundle <dir> containing env.json, manifest.json, repro.lock, commands.txt, results.json, benchmark_invocation_manifest.json, and command_mode_receipt.json (missing `{}`)",
            results_path.display()
        ));
    }

    let input = load_json_file::<BenchmarkClaimBundle>(&results_path)?;
    let mut report = verify_benchmark_claim(&input);
    validate_benchmark_bundle_contract(&args.bundle, &input, &mut report);
    let output_payload = BenchmarkVerificationCommandOutput {
        report,
        report_path: args.output.as_ref().map(|path| path.display().to_string()),
        observability_mode: default_capture_observability_mode(),
    };

    if let Some(path) = &args.output {
        write_json_file(path, &output_payload)?;
    }
    if args.summary {
        println!("{}", render_report_summary(&output_payload.report));
    } else {
        print_json(&output_payload)?;
    }
    Ok(output_payload.report.exit_code())
}

fn validate_benchmark_bundle_contract(
    bundle_dir: &Path,
    input: &BenchmarkClaimBundle,
    report: &mut ThirdPartyVerificationReport,
) {
    let required_files = [
        "env.json",
        "manifest.json",
        "repro.lock",
        "commands.txt",
        "results.json",
        "benchmark_invocation_manifest.json",
        "command_mode_receipt.json",
    ];

    let mut bundle_violations = false;
    let mut bundle_bytes = BTreeMap::new();
    for file in required_files {
        let path = bundle_dir.join(file);
        let present = path.is_file();
        append_benchmark_bundle_check(
            report,
            format!("bundle_file_{file}_present"),
            present,
            CODE_BUNDLE_MISSING_FILE,
            if present {
                format!("required bundle file present: {}", path.display())
            } else {
                format!("required bundle file missing: {}", path.display())
            },
        );
        if present {
            match fs::read(&path) {
                Ok(bytes) => {
                    bundle_bytes.insert(file.to_string(), bytes);
                }
                Err(error) => {
                    append_benchmark_bundle_check(
                        report,
                        format!("bundle_file_{file}_readable"),
                        false,
                        CODE_BUNDLE_PARSE_ERROR,
                        format!(
                            "failed to read required bundle file '{}': {error}",
                            path.display()
                        ),
                    );
                    bundle_violations = true;
                }
            }
        } else {
            bundle_violations = true;
        }
    }

    let actual_digests = bundle_bytes
        .iter()
        .map(|(file, bytes)| (file.clone(), sha256_prefixed(bytes)))
        .collect::<BTreeMap<_, _>>();
    let embedded_input_digest =
        match encode_json_value(&input.input, "embedded benchmark publication gate input") {
            Ok(bytes) => Some(sha256_prefixed(&bytes)),
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_embedded_input_digest_recomputes".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error,
                );
                bundle_violations = true;
                None
            }
        };

    let manifest = if let Some(manifest_bytes) = bundle_bytes.get("manifest.json") {
        match serde_json::from_slice::<BenchmarkBundleManifest>(manifest_bytes) {
            Ok(manifest) => {
                let schema_ok = manifest.schema_version == BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION
                    && manifest.schema_hash
                        == schema_hash(BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION);
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_schema_matches".to_string(),
                    schema_ok,
                    CODE_BUNDLE_SCHEMA_MISMATCH,
                    if schema_ok {
                        format!(
                            "bundle manifest schema matches {}",
                            BENCHMARK_BUNDLE_MANIFEST_SCHEMA_VERSION
                        )
                    } else {
                        format!(
                            "bundle manifest schema mismatch: schema_version={} schema_hash={}",
                            manifest.schema_version, manifest.schema_hash
                        )
                    },
                );
                if !schema_ok {
                    bundle_violations = true;
                }

                let context_matches = manifest.provenance.trace_id == input.trace_id
                    && manifest.provenance.decision_id == input.decision_id
                    && manifest.provenance.policy_id == input.policy_id;
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_context_matches_claim".to_string(),
                    context_matches,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if context_matches {
                        "bundle manifest trace/decision/policy context matches results.json claim"
                            .to_string()
                    } else {
                        format!(
                            "bundle manifest context mismatch: manifest=({}, {}, {}), results=({}, {}, {})",
                            manifest.provenance.trace_id,
                            manifest.provenance.decision_id,
                            manifest.provenance.policy_id,
                            input.trace_id,
                            input.decision_id,
                            input.policy_id
                        )
                    },
                );
                if !context_matches {
                    bundle_violations = true;
                }

                let claim_ok = manifest.claim.claim_id == BENCHMARK_BUNDLE_CLAIM_ID
                    && manifest.claim.claim_class == "performance"
                    && manifest.claim.status == "observed"
                    && !manifest.claim.bundle_root.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_claim_metadata_present".to_string(),
                    claim_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if claim_ok {
                        format!(
                            "bundle manifest claim metadata references {} and observed performance status",
                            BENCHMARK_BUNDLE_CLAIM_ID
                        )
                    } else {
                        format!(
                            "bundle manifest claim metadata invalid: claim_id={} class={} status={} bundle_root={}",
                            manifest.claim.claim_id,
                            manifest.claim.claim_class,
                            manifest.claim.status,
                            manifest.claim.bundle_root
                        )
                    },
                );
                if !claim_ok {
                    bundle_violations = true;
                }

                let source_ok = manifest.source_revision.repo == "franken_engine"
                    && !manifest.source_revision.branch.trim().is_empty()
                    && !manifest.source_revision.commit.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_source_revision_present".to_string(),
                    source_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if source_ok {
                        format!(
                            "bundle manifest source revision recorded for branch={} commit={}",
                            manifest.source_revision.branch, manifest.source_revision.commit
                        )
                    } else {
                        format!(
                            "bundle manifest source revision invalid: repo={} branch={} commit={}",
                            manifest.source_revision.repo,
                            manifest.source_revision.branch,
                            manifest.source_revision.commit
                        )
                    },
                );
                if !source_ok {
                    bundle_violations = true;
                }

                let validator_ok = manifest.validation.validator == "frankenctl benchmark verify"
                    && !manifest.validation.error_taxonomy.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_validation_contract_present".to_string(),
                    validator_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if validator_ok {
                        "bundle manifest declares frankenctl benchmark verify as the validation command".to_string()
                    } else {
                        format!(
                            "bundle manifest validation block invalid: validator={} taxonomy={}",
                            manifest.validation.validator, manifest.validation.error_taxonomy
                        )
                    },
                );
                if !validator_ok {
                    bundle_violations = true;
                }

                for (label, artifact, file_name) in [
                    ("env", &manifest.artifacts.env, "env.json"),
                    ("lock", &manifest.artifacts.lock, "repro.lock"),
                    ("commands", &manifest.artifacts.commands, "commands.txt"),
                    ("results", &manifest.artifacts.results, "results.json"),
                    (
                        "benchmark_invocation_manifest",
                        &manifest.artifacts.benchmark_invocation_manifest,
                        "benchmark_invocation_manifest.json",
                    ),
                    (
                        "command_mode_receipt",
                        &manifest.artifacts.command_mode_receipt,
                        "command_mode_receipt.json",
                    ),
                ] {
                    let path_matches = artifact.path == file_name;
                    append_benchmark_bundle_check(
                        report,
                        format!("bundle_manifest_{label}_path_matches"),
                        path_matches,
                        CODE_BUNDLE_PARSE_ERROR,
                        if path_matches {
                            format!("bundle manifest {label} path matches {file_name}")
                        } else {
                            format!(
                                "bundle manifest {label} path mismatch: expected {} but found {}",
                                file_name, artifact.path
                            )
                        },
                    );
                    if !path_matches {
                        bundle_violations = true;
                    }

                    let digest_matches = actual_digests
                        .get(file_name)
                        .is_some_and(|actual| actual == &artifact.sha256);
                    append_benchmark_bundle_check(
                        report,
                        format!("bundle_manifest_{label}_digest_matches"),
                        digest_matches,
                        CODE_BUNDLE_DIGEST_MISMATCH,
                        if digest_matches {
                            format!("bundle manifest {label} digest matches {file_name}")
                        } else {
                            format!(
                                "bundle manifest {label} digest mismatch: declared={} actual={}",
                                artifact.sha256,
                                actual_digests
                                    .get(file_name)
                                    .cloned()
                                    .unwrap_or_else(|| "missing".to_string())
                            )
                        },
                    );
                    if !digest_matches {
                        bundle_violations = true;
                    }
                }

                let manifest_input_ok = embedded_input_digest.as_ref().is_some_and(|digest| {
                    manifest.inputs.iter().any(|artifact| {
                        artifact.sha256 == *digest && !artifact.path.trim().is_empty()
                    })
                });
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_inputs_include_embedded_input".to_string(),
                    manifest_input_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if manifest_input_ok {
                        "bundle manifest inputs include the embedded publication gate input digest"
                            .to_string()
                    } else {
                        "bundle manifest inputs must include the embedded publication gate input digest"
                            .to_string()
                    },
                );
                if !manifest_input_ok {
                    bundle_violations = true;
                }

                let manifest_output_ok = manifest.outputs.iter().any(|artifact| {
                    artifact.path == "results.json"
                        && actual_digests
                            .get("results.json")
                            .is_some_and(|actual| actual == &artifact.sha256)
                });
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_outputs_include_results_digest".to_string(),
                    manifest_output_ok,
                    CODE_BUNDLE_DIGEST_MISMATCH,
                    if manifest_output_ok {
                        "bundle manifest outputs include the results.json digest".to_string()
                    } else {
                        "bundle manifest outputs must include the results.json digest".to_string()
                    },
                );
                if !manifest_output_ok {
                    bundle_violations = true;
                }

                Some(manifest)
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_manifest_parses".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error.to_string(),
                );
                bundle_violations = true;
                None
            }
        }
    } else {
        None
    };

    if let Some(env_bytes) = bundle_bytes.get("env.json") {
        match serde_json::from_slice::<BenchmarkBundleEnv>(env_bytes) {
            Ok(env_artifact) => {
                let schema_ok = env_artifact.schema_version == BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION
                    && env_artifact.schema_hash == schema_hash(BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION);
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_schema_matches".to_string(),
                    schema_ok,
                    CODE_BUNDLE_SCHEMA_MISMATCH,
                    if schema_ok {
                        format!(
                            "env.json schema matches {}",
                            BENCHMARK_BUNDLE_ENV_SCHEMA_VERSION
                        )
                    } else {
                        format!(
                            "env.json schema mismatch: schema_version={} schema_hash={}",
                            env_artifact.schema_version, env_artifact.schema_hash
                        )
                    },
                );
                if !schema_ok {
                    bundle_violations = true;
                }

                let env_ok = !env_artifact.host.os.trim().is_empty()
                    && !env_artifact.host.arch.trim().is_empty()
                    && !env_artifact.toolchain.rustup_toolchain.trim().is_empty()
                    && !env_artifact.toolchain.rustc.trim().is_empty()
                    && !env_artifact.toolchain.cargo.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_has_core_fields".to_string(),
                    env_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if env_ok {
                        "env.json includes host os/arch and toolchain fingerprints".to_string()
                    } else {
                        "env.json must include non-empty host os/arch and toolchain fingerprints"
                            .to_string()
                    },
                );
                if !env_ok {
                    bundle_violations = true;
                }

                let policy_ok = env_artifact.policy.policy_id == input.policy_id
                    && env_artifact.policy.policy_digest_sha256
                        == sha256_prefixed(input.policy_id.as_bytes());
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_policy_matches_claim".to_string(),
                    policy_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if policy_ok {
                        "env.json policy block matches the benchmark claim policy context"
                            .to_string()
                    } else {
                        format!(
                            "env.json policy mismatch: policy_id={} policy_digest_sha256={}",
                            env_artifact.policy.policy_id, env_artifact.policy.policy_digest_sha256
                        )
                    },
                );
                if !policy_ok {
                    bundle_violations = true;
                }

                let runtime_contract_ok = env_artifact.runtime.mode == "deterministic-score"
                    && env_artifact.runtime.lane == "publication_gate"
                    && env_artifact.runtime.safe_mode_enabled;
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_runtime_contract_matches".to_string(),
                    runtime_contract_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if runtime_contract_ok {
                        "env.json runtime block pins deterministic-score/publication_gate with safe mode enabled"
                            .to_string()
                    } else {
                        format!(
                            "env.json runtime contract mismatch: mode={} lane={} safe_mode_enabled={}",
                            env_artifact.runtime.mode,
                            env_artifact.runtime.lane,
                            env_artifact.runtime.safe_mode_enabled
                        )
                    },
                );
                if !runtime_contract_ok {
                    bundle_violations = true;
                }

                let feature_flag_ok = env_artifact
                    .runtime
                    .feature_flags
                    .iter()
                    .any(|flag| flag == "benchmark-score-cli");
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_runtime_feature_flag_present".to_string(),
                    feature_flag_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if feature_flag_ok {
                        "env.json runtime feature_flags include benchmark-score-cli".to_string()
                    } else {
                        "env.json runtime feature_flags must include benchmark-score-cli"
                            .to_string()
                    },
                );
                if !feature_flag_ok {
                    bundle_violations = true;
                }
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_env_parses".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error.to_string(),
                );
                bundle_violations = true;
            }
        }
    }

    let command_mode_receipt = if let Some(receipt_bytes) =
        bundle_bytes.get("command_mode_receipt.json")
    {
        match serde_json::from_slice::<CommandModeReceipt>(receipt_bytes) {
            Ok(receipt) => {
                let schema_ok = receipt.schema_version == COMMAND_MODE_RECEIPT_SCHEMA_VERSION
                    && receipt.schema_hash == schema_hash(COMMAND_MODE_RECEIPT_SCHEMA_VERSION);
                append_benchmark_bundle_check(
                    report,
                    "bundle_command_mode_receipt_schema_matches".to_string(),
                    schema_ok,
                    CODE_BUNDLE_SCHEMA_MISMATCH,
                    if schema_ok {
                        format!(
                            "command_mode_receipt.json schema matches {}",
                            COMMAND_MODE_RECEIPT_SCHEMA_VERSION
                        )
                    } else {
                        format!(
                            "command_mode_receipt.json schema mismatch: schema_version={} schema_hash={}",
                            receipt.schema_version, receipt.schema_hash
                        )
                    },
                );
                if !schema_ok {
                    bundle_violations = true;
                }

                let context_matches = receipt.trace_id == input.trace_id
                    && receipt.decision_id == input.decision_id
                    && receipt.policy_id == input.policy_id;
                append_benchmark_bundle_check(
                    report,
                    "bundle_command_mode_receipt_context_matches_claim".to_string(),
                    context_matches,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if context_matches {
                        "command_mode_receipt.json matches trace/decision/policy context"
                            .to_string()
                    } else {
                        format!(
                            "command_mode_receipt.json context mismatch: receipt=({}, {}, {}), results=({}, {}, {})",
                            receipt.trace_id,
                            receipt.decision_id,
                            receipt.policy_id,
                            input.trace_id,
                            input.decision_id,
                            input.policy_id
                        )
                    },
                );
                if !context_matches {
                    bundle_violations = true;
                }

                let command_ok = receipt.command == "frankenctl benchmark score"
                    && receipt.command_family == "benchmark"
                    && receipt.bundle_root == bundle_dir.display().to_string()
                    && receipt.env_path == "env.json";
                append_benchmark_bundle_check(
                    report,
                    "bundle_command_mode_receipt_command_contract_present".to_string(),
                    command_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if command_ok {
                        "command_mode_receipt.json records benchmark score command metadata"
                            .to_string()
                    } else {
                        format!(
                            "command_mode_receipt.json contract invalid: command={} family={} bundle_root={} env_path={}",
                            receipt.command,
                            receipt.command_family,
                            receipt.bundle_root,
                            receipt.env_path
                        )
                    },
                );
                if !command_ok {
                    bundle_violations = true;
                }

                let runtime_contract_ok = receipt.runtime.mode == "deterministic-score"
                    && receipt.runtime.lane == "publication_gate"
                    && receipt.runtime.safe_mode_enabled
                    && receipt
                        .runtime
                        .feature_flags
                        .iter()
                        .any(|flag| flag == "benchmark-score-cli");
                append_benchmark_bundle_check(
                    report,
                    "bundle_command_mode_receipt_runtime_contract_matches".to_string(),
                    runtime_contract_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if runtime_contract_ok {
                        "command_mode_receipt.json pins deterministic-score/publication_gate with benchmark-score-cli enabled".to_string()
                    } else {
                        format!(
                            "command_mode_receipt.json runtime contract mismatch: mode={} lane={} safe_mode_enabled={} feature_flags={:?}",
                            receipt.runtime.mode,
                            receipt.runtime.lane,
                            receipt.runtime.safe_mode_enabled,
                            receipt.runtime.feature_flags
                        )
                    },
                );
                if !runtime_contract_ok {
                    bundle_violations = true;
                }

                Some(receipt)
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_command_mode_receipt_parses".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error.to_string(),
                );
                bundle_violations = true;
                None
            }
        }
    } else {
        None
    };

    if let Some(invocation_bytes) = bundle_bytes.get("benchmark_invocation_manifest.json") {
        match serde_json::from_slice::<BenchmarkInvocationManifest>(invocation_bytes) {
            Ok(invocation_manifest) => {
                let schema_ok = invocation_manifest.schema_version
                    == BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION
                    && invocation_manifest.schema_hash
                        == schema_hash(BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION);
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_schema_matches".to_string(),
                    schema_ok,
                    CODE_BUNDLE_SCHEMA_MISMATCH,
                    if schema_ok {
                        format!(
                            "benchmark_invocation_manifest.json schema matches {}",
                            BENCHMARK_INVOCATION_MANIFEST_SCHEMA_VERSION
                        )
                    } else {
                        format!(
                            "benchmark_invocation_manifest.json schema mismatch: schema_version={} schema_hash={}",
                            invocation_manifest.schema_version, invocation_manifest.schema_hash
                        )
                    },
                );
                if !schema_ok {
                    bundle_violations = true;
                }

                let context_matches = invocation_manifest.trace_id == input.trace_id
                    && invocation_manifest.decision_id == input.decision_id
                    && invocation_manifest.policy_id == input.policy_id;
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_context_matches_claim".to_string(),
                    context_matches,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if context_matches {
                        "benchmark_invocation_manifest.json matches trace/decision/policy context"
                            .to_string()
                    } else {
                        format!(
                            "benchmark_invocation_manifest.json context mismatch: manifest=({}, {}, {}), results=({}, {}, {})",
                            invocation_manifest.trace_id,
                            invocation_manifest.decision_id,
                            invocation_manifest.policy_id,
                            input.trace_id,
                            input.decision_id,
                            input.policy_id
                        )
                    },
                );
                if !context_matches {
                    bundle_violations = true;
                }

                let artifact_contract_ok = invocation_manifest.command
                    == "frankenctl benchmark score"
                    && invocation_manifest.bundle_root == bundle_dir.display().to_string()
                    && invocation_manifest.artifacts.canonical_results == "results.json"
                    && invocation_manifest.artifacts.env == "env.json"
                    && invocation_manifest.artifacts.bundle_manifest == "manifest.json"
                    && invocation_manifest.artifacts.commands_transcript == "commands.txt"
                    && invocation_manifest.artifacts.repro_lock == "repro.lock"
                    && invocation_manifest.artifacts.command_mode_receipt
                        == "command_mode_receipt.json";
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_artifact_contract_present".to_string(),
                    artifact_contract_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if artifact_contract_ok {
                        "benchmark_invocation_manifest.json records the canonical benchmark bundle artifact layout".to_string()
                    } else {
                        format!(
                            "benchmark_invocation_manifest.json artifact contract invalid: command={} bundle_root={} artifacts={:?}",
                            invocation_manifest.command,
                            invocation_manifest.bundle_root,
                            invocation_manifest.artifacts
                        )
                    },
                );
                if !artifact_contract_ok {
                    bundle_violations = true;
                }

                let runtime_contract_ok = invocation_manifest.runtime.mode == "deterministic-score"
                    && invocation_manifest.runtime.lane == "publication_gate"
                    && invocation_manifest.runtime.safe_mode_enabled
                    && invocation_manifest
                        .runtime
                        .feature_flags
                        .iter()
                        .any(|flag| flag == "benchmark-score-cli");
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_runtime_contract_matches".to_string(),
                    runtime_contract_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if runtime_contract_ok {
                        "benchmark_invocation_manifest.json pins deterministic-score/publication_gate with benchmark-score-cli enabled".to_string()
                    } else {
                        format!(
                            "benchmark_invocation_manifest.json runtime contract mismatch: mode={} lane={} safe_mode_enabled={} feature_flags={:?}",
                            invocation_manifest.runtime.mode,
                            invocation_manifest.runtime.lane,
                            invocation_manifest.runtime.safe_mode_enabled,
                            invocation_manifest.runtime.feature_flags
                        )
                    },
                );
                if !runtime_contract_ok {
                    bundle_violations = true;
                }

                let path_recording_ok = !invocation_manifest.input_path.trim().is_empty()
                    && !invocation_manifest.requested_output_path.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_records_requested_paths".to_string(),
                    path_recording_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if path_recording_ok {
                        "benchmark_invocation_manifest.json records input and requested output paths".to_string()
                    } else {
                        "benchmark_invocation_manifest.json must record non-empty input and requested output paths".to_string()
                    },
                );
                if !path_recording_ok {
                    bundle_violations = true;
                }

                let receipt_matches = command_mode_receipt.as_ref().is_some_and(|receipt| {
                    receipt.bundle_root == invocation_manifest.bundle_root
                        && invocation_manifest.artifacts.command_mode_receipt
                            == "command_mode_receipt.json"
                });
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_references_command_mode_receipt"
                        .to_string(),
                    receipt_matches,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if receipt_matches {
                        "benchmark_invocation_manifest.json references the command mode receipt artifact".to_string()
                    } else {
                        "benchmark_invocation_manifest.json must reference a valid command mode receipt artifact".to_string()
                    },
                );
                if !receipt_matches {
                    bundle_violations = true;
                }
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_benchmark_invocation_manifest_parses".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error.to_string(),
                );
                bundle_violations = true;
            }
        }
    }

    let command_lines = if let Some(command_bytes) = bundle_bytes.get("commands.txt") {
        match String::from_utf8(command_bytes.clone()) {
            Ok(content) => {
                let non_empty = !content.trim().is_empty();
                append_benchmark_bundle_check(
                    report,
                    "bundle_commands_non_empty".to_string(),
                    non_empty,
                    CODE_BUNDLE_PARSE_ERROR,
                    if non_empty {
                        format!(
                            "commands.txt contains command transcript: {}",
                            bundle_dir.join("commands.txt").display()
                        )
                    } else {
                        format!(
                            "commands.txt is empty: {}",
                            bundle_dir.join("commands.txt").display()
                        )
                    },
                );
                if !non_empty {
                    bundle_violations = true;
                }

                let remote_only = content.lines().any(|line| line.contains("rch exec --"));
                append_benchmark_bundle_check(
                    report,
                    "bundle_commands_include_rch_exec".to_string(),
                    remote_only,
                    CODE_BUNDLE_REMOTE_EXEC,
                    if remote_only {
                        "commands.txt includes rch-wrapped execution evidence".to_string()
                    } else {
                        "commands.txt must include at least one `rch exec --` command".to_string()
                    },
                );
                if !remote_only {
                    bundle_violations = true;
                }

                Some(content.lines().map(str::to_string).collect::<Vec<_>>())
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_commands_utf8".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    format!("commands.txt must be valid UTF-8: {error}"),
                );
                bundle_violations = true;
                None
            }
        }
    } else {
        None
    };

    if let Some(repro_bytes) = bundle_bytes.get("repro.lock") {
        match serde_json::from_slice::<BenchmarkBundleReproLock>(repro_bytes) {
            Ok(repro_lock) => {
                let schema_ok = repro_lock.schema_version
                    == BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION
                    && repro_lock.schema_hash
                        == schema_hash(BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION);
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_schema_matches".to_string(),
                    schema_ok,
                    CODE_BUNDLE_SCHEMA_MISMATCH,
                    if schema_ok {
                        format!(
                            "repro.lock schema matches {}",
                            BENCHMARK_BUNDLE_REPRO_LOCK_SCHEMA_VERSION
                        )
                    } else {
                        format!(
                            "repro.lock schema mismatch: schema_version={} schema_hash={}",
                            repro_lock.schema_version, repro_lock.schema_hash
                        )
                    },
                );
                if !schema_ok {
                    bundle_violations = true;
                }

                let manifest_id_ok = manifest.as_ref().is_some_and(|bundle_manifest| {
                    repro_lock.manifest_id == bundle_manifest.manifest_id
                });
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_manifest_id_matches".to_string(),
                    manifest_id_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if manifest_id_ok {
                        "repro.lock manifest_id matches manifest.json".to_string()
                    } else {
                        format!(
                            "repro.lock manifest_id mismatch: {}",
                            repro_lock.manifest_id
                        )
                    },
                );
                if !manifest_id_ok {
                    bundle_violations = true;
                }

                let determinism_ok = !repro_lock.determinism.allow_network
                    && !repro_lock.determinism.allow_wall_clock
                    && !repro_lock.determinism.allow_randomness
                    && repro_lock.determinism.max_clock_skew_seconds == 0;
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_is_fail_closed".to_string(),
                    determinism_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if determinism_ok {
                        "repro.lock disables network, wall clock, randomness, and clock skew"
                            .to_string()
                    } else {
                        "repro.lock must disable network, wall clock, randomness, and clock skew"
                            .to_string()
                    },
                );
                if !determinism_ok {
                    bundle_violations = true;
                }

                let replay_ok = repro_lock.replay.trace_id == input.trace_id
                    && repro_lock.replay.decision_id == input.decision_id
                    && repro_lock.replay.policy_id == input.policy_id;
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_replay_context_matches".to_string(),
                    replay_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if replay_ok {
                        "repro.lock replay block matches trace/decision/policy context".to_string()
                    } else {
                        format!(
                            "repro.lock replay context mismatch: replay=({}, {}, {}), claim=({}, {}, {})",
                            repro_lock.replay.trace_id,
                            repro_lock.replay.decision_id,
                            repro_lock.replay.policy_id,
                            input.trace_id,
                            input.decision_id,
                            input.policy_id
                        )
                    },
                );
                if !replay_ok {
                    bundle_violations = true;
                }

                let verification_ok = repro_lock
                    .verification
                    .command
                    .contains("frankenctl benchmark verify --bundle")
                    && repro_lock
                        .verification
                        .command
                        .contains(&bundle_dir.display().to_string())
                    && repro_lock.verification.expected_verdict == "verified";
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_verification_contract_present".to_string(),
                    verification_ok,
                    CODE_BUNDLE_PARSE_ERROR,
                    if verification_ok {
                        "repro.lock includes a benchmark verify command for this bundle".to_string()
                    } else {
                        format!(
                            "repro.lock verification block invalid: command={} expected_verdict={}",
                            repro_lock.verification.command,
                            repro_lock.verification.expected_verdict
                        )
                    },
                );
                if !verification_ok {
                    bundle_violations = true;
                }

                let command_contract_ok = command_lines
                    .as_ref()
                    .is_some_and(|lines| repro_lock.commands == *lines);
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_commands_match_transcript".to_string(),
                    command_contract_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if command_contract_ok {
                        "repro.lock commands exactly match commands.txt".to_string()
                    } else {
                        "repro.lock commands must exactly match commands.txt".to_string()
                    },
                );
                if !command_contract_ok {
                    bundle_violations = true;
                }

                let input_contract_ok = embedded_input_digest.as_ref().is_some_and(|digest| {
                    repro_lock.inputs.iter().any(|artifact| {
                        artifact.kind == "input"
                            && artifact.sha256 == *digest
                            && !artifact.path.trim().is_empty()
                    })
                });
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_inputs_include_embedded_input".to_string(),
                    input_contract_ok,
                    CODE_BUNDLE_CONTEXT_MISMATCH,
                    if input_contract_ok {
                        "repro.lock inputs include the embedded publication gate input digest"
                            .to_string()
                    } else {
                        "repro.lock inputs must include the embedded publication gate input digest"
                            .to_string()
                    },
                );
                if !input_contract_ok {
                    bundle_violations = true;
                }

                for file_name in [
                    "env.json",
                    "commands.txt",
                    "results.json",
                    "benchmark_invocation_manifest.json",
                    "command_mode_receipt.json",
                ] {
                    let output_ok = repro_lock.expected_outputs.iter().any(|artifact| {
                        artifact.path == file_name
                            && artifact.kind == "output"
                            && actual_digests
                                .get(file_name)
                                .is_some_and(|actual| actual == &artifact.sha256)
                    });
                    append_benchmark_bundle_check(
                        report,
                        format!(
                            "bundle_repro_lock_expected_output_{}_matches",
                            file_name.replace('.', "_")
                        ),
                        output_ok,
                        CODE_BUNDLE_DIGEST_MISMATCH,
                        if output_ok {
                            format!(
                                "repro.lock expected_outputs includes the current digest for {file_name}"
                            )
                        } else {
                            format!(
                                "repro.lock expected_outputs must include the current digest for {file_name}"
                            )
                        },
                    );
                    if !output_ok {
                        bundle_violations = true;
                    }
                }
            }
            Err(error) => {
                append_benchmark_bundle_check(
                    report,
                    "bundle_repro_lock_parses".to_string(),
                    false,
                    CODE_BUNDLE_PARSE_ERROR,
                    error.to_string(),
                );
                bundle_violations = true;
            }
        }
    }

    if let Some(repro_bytes) = bundle_bytes.get("repro.lock") {
        let repro_ok = !repro_bytes.is_empty();
        append_benchmark_bundle_check(
            report,
            "bundle_repro_lock_present_and_non_empty".to_string(),
            repro_ok,
            CODE_BUNDLE_PARSE_ERROR,
            if repro_ok {
                format!(
                    "repro.lock is present and parseable: {}",
                    bundle_dir.join("repro.lock").display()
                )
            } else {
                format!(
                    "repro.lock is missing or invalid: {}",
                    bundle_dir.join("repro.lock").display()
                )
            },
        );
        if !repro_ok {
            bundle_violations = true;
        }
    }

    let scope = if let Some(manifest) = manifest {
        format!(
            "bundle={} schema={} manifest_id={} trace={} decision={} policy={}",
            bundle_dir.display(),
            manifest.schema_version,
            manifest.manifest_id,
            manifest.provenance.trace_id,
            manifest.provenance.decision_id,
            manifest.provenance.policy_id
        )
    } else {
        format!("bundle={}", bundle_dir.display())
    };
    report.events.push(VerifierEvent {
        trace_id: report.trace_id.clone(),
        decision_id: report.decision_id.clone(),
        policy_id: report.policy_id.clone(),
        component: THIRD_PARTY_VERIFIER_COMPONENT.to_string(),
        event: "benchmark_bundle_contract_checked".to_string(),
        outcome: if bundle_violations {
            "fail".to_string()
        } else {
            "pass".to_string()
        },
        error_code: if bundle_violations {
            Some(CODE_BUNDLE_PARSE_ERROR.to_string())
        } else {
            None
        },
    });

    if bundle_violations {
        report.verdict = VerificationVerdict::Failed;
        report.confidence_statement =
            "verification failed: benchmark bundle contract violations detected".to_string();
        report.scope_limitations.push(scope);
    } else if report.confidence_statement.trim().is_empty() {
        report.confidence_statement =
            "bundle contract checks passed alongside benchmark claim recomputation".to_string();
    }
}

fn append_benchmark_bundle_check(
    report: &mut ThirdPartyVerificationReport,
    name: String,
    passed: bool,
    error_code: &'static str,
    detail: String,
) {
    report.checks.push(VerificationCheckResult {
        name,
        passed,
        error_code: if passed {
            None
        } else {
            Some(error_code.to_string())
        },
        detail,
    });
}

/// Load one per-node fleet trace, validate it for replay, and derive its
/// `NodeId` (trace `session_id`, falling back to the file stem when the
/// session id is blank). Helper for the `--fleet-trace` merge path.
fn load_fleet_node(path: &std::path::Path) -> Result<FleetTraceNode, String> {
    let node_trace = load_json_file::<NondeterminismTrace>(path)?;
    node_trace.validate_for_replay().map_err(|error| {
        format!(
            "fleet trace validation failed for {}: {error}",
            path.display()
        )
    })?;
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("fleet-node");
    let node_id = node_id_from_session(&node_trace.session_id, stem).map_err(|error| {
        format!(
            "fleet replay: invalid node id for {}: {error}",
            path.display()
        )
    })?;
    Ok(FleetTraceNode::new(node_id, node_trace))
}

fn execute_replay(args: ReplayArgs) -> Result<i32, String> {
    if args.evidence_trust.is_some() && (args.compare_trace.is_some() || args.fleet_trace.is_some())
    {
        return Err("evidence authentication applies only to run-report re-execution".to_string());
    }
    if args.witness_trust.is_some() && (args.compare_trace.is_some() || args.fleet_trace.is_some())
    {
        return Err("witness authentication applies only to run-report re-execution".to_string());
    }
    if args.compare_trace.is_none() {
        if args.fleet_trace.is_some() {
            return Err(
                "re-execution replay does not accept --fleet-trace; use --compare-trace for explicit trace comparison"
                    .to_string(),
            );
        }
        return execute_run_report_replay(args);
    }

    let mut trace = load_json_file::<NondeterminismTrace>(&args.trace)?;
    trace
        .validate_for_replay()
        .map_err(|error| format!("replay failed before sequence 0: {error}"))?;

    // If a fleet trace is provided, stitch every per-node trace into ONE
    // globally-consistent replay order via the Lamport total-order merger
    // (DD.1/DD.2), rather than a node-blind per-node-`sequence` sort. The
    // primary `--trace` is the anchor node; `--fleet-trace` may point at a
    // directory of per-node traces (one file == one node) or a single
    // additional per-node trace file. See bd-cixqu.30.4 (DD.4).
    let mut fleet_nodes = None;
    if let Some(fleet_trace_path) = &args.fleet_trace {
        let mut nodes: Vec<FleetTraceNode> = Vec::new();

        let anchor_id = node_id_from_session(&trace.session_id, "anchor")
            .map_err(|error| format!("fleet replay: invalid anchor node id: {error}"))?;
        nodes.push(FleetTraceNode::new(anchor_id, trace.clone()));

        if fleet_trace_path.is_dir() {
            // Directory of per-node traces: enumerate `*.json` files in a
            // deterministic order. An unreadable entry must not silently
            // disappear from the set of participating nodes.
            let mut node_files: Vec<PathBuf> = std::fs::read_dir(fleet_trace_path)
                .map_err(|error| {
                    format!(
                        "fleet replay: cannot read directory {}: {error}",
                        fleet_trace_path.display()
                    )
                })?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("fleet replay: cannot enumerate node traces: {error}"))?
                .into_iter()
                .map(|entry| entry.path())
                .filter(|path| path.extension().and_then(|s| s.to_str()) == Some("json"))
                .collect();
            node_files.sort();

            let anchor_path = args.trace.canonicalize().map_err(|error| {
                format!("fleet replay: cannot resolve anchor trace path: {error}")
            })?;
            for path in node_files {
                let source_path = path.canonicalize().map_err(|error| {
                    format!(
                        "fleet replay: cannot resolve node trace {}: {error}",
                        path.display()
                    )
                })?;
                // The anchor may live in the fleet directory. Include that
                // same file once, while still rejecting distinct files that
                // claim the same node identity in the checked assembler.
                if source_path == anchor_path {
                    continue;
                }
                nodes.push(load_fleet_node(&path)?);
            }
        } else {
            nodes.push(load_fleet_node(fleet_trace_path)?);
        }

        let assembled = assemble_fleet_trace(trace.session_id.clone(), &nodes)
            .map_err(|error| format!("fleet replay assembly failed: {error}"))?;
        trace = assembled.trace;
        fleet_nodes = Some(assembled.nodes);
    }
    let (trace_id, decision_id, policy_id) = cli_replay_ids(&trace.session_id, args.mode);
    let session_id = trace.session_id.clone();
    let event_count = trace.events.len();
    let compare_path = args
        .compare_trace
        .as_ref()
        .expect("explicit trace comparison checked above");
    let compare_trace = load_json_file::<NondeterminismTrace>(compare_path)?;
    compare_trace
        .validate_for_replay()
        .map_err(|error| format!("replay comparison failed before sequence 0: {error}"))?;
    let replay_witness = compare_trace.deterministic_witness;
    let replay_events = compare_trace.events;

    let mut engine = ReplayEngine::new(trace, args.mode);
    for event in replay_events {
        engine
            .replay_next(event.source.clone(), &event.value)
            .map_err(|error| format!("replay failed at sequence {}: {error:?}", event.sequence))?;
    }
    if args.compare_trace.is_some() && !engine.is_complete() {
        return Err(format!(
            "replay comparison ended early after {} of {} captured events",
            engine.replayed_events, event_count
        ));
    }
    engine
        .verify_deterministic_witness(&replay_witness)
        .map_err(|error| format!("replay comparison failed after captured events: {error}"))?;

    let output = ReplayCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id,
        decision_id,
        policy_id,
        trace_path: args.trace.display().to_string(),
        mode: replay_mode_name(args.mode).to_string(),
        session_id,
        event_count,
        replayed_events: engine.replayed_events,
        divergence_count: engine.divergence_count(),
        critical_divergences: engine.critical_divergences(),
        complete: engine.is_complete(),
        replay_kind: "trace_compare".to_string(),
        evidence_authenticated: false,
        evidence_trust_snapshot_digest: None,
        ir3_hash_match: None,
        unsigned_execution_content_match: None,
        failed_execution_content_match: None,
        randomness_transcript_match: None,
        decisions_match: None,
        fleet_nodes,
        observability_mode: default_capture_observability_mode(),
    };

    if let Some(path) = args.out {
        write_json_file(&path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

/// A private CLI composition with no live host effects. During replay the
/// exact recorder is the only outcome source; during denial recording the
/// provider emits the engine's constant deny response. This is deliberately
/// not a public provenance override for arbitrary replay recorders.
///
/// Without a pinned trust snapshot this reproduces claimant input semantics
/// only; the replay output remains unauthenticated and exports no signed
/// execution receipt or non-use certificate.
#[derive(Debug)]
struct ReportHostIo {
    transcript: InMemoryHostIoTranscript,
    provenance: HostIoExceptionProvenance,
}

impl ReportHostIo {
    fn recording_denials() -> Self {
        Self {
            transcript: InMemoryHostIoTranscript::recording(),
            provenance: HostIoExceptionProvenance::ProviderInternal,
        }
    }

    fn replaying(
        entries: Vec<(HostIoRequest, HostIoOutcome)>,
        provenance: HostIoExceptionProvenance,
    ) -> Self {
        Self {
            transcript: InMemoryHostIoTranscript::replaying(entries),
            provenance,
        }
    }
}

impl HostIoProvider for ReportHostIo {
    fn name(&self) -> &str {
        "report-only-host-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provenance
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        DenyAllHostIo.perform(request, granted)
    }
}

impl HostIoRecorder for ReportHostIo {
    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provenance
    }

    fn begin_execution(&self) -> Result<(), HostIoError> {
        self.transcript.begin_execution()
    }

    fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
        self.transcript.replay(request)
    }

    fn record(&self, request: &HostIoRequest, outcome: &HostIoOutcome) {
        self.transcript.record(request, outcome);
    }

    fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
        self.transcript.finish_execution()
    }

    fn recorded_entries(&self) -> Vec<(HostIoRequest, HostIoOutcome)> {
        self.transcript.recorded_entries()
    }
}

fn snapshot_module_root_hashes(root: &Path) -> Result<BTreeMap<String, String>, String> {
    fn visit_dir(
        base: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, String>,
    ) -> Result<(), String> {
        let mut entries = fs::read_dir(dir)
            .map_err(|err| format!("failed to read module root `{}`: {err}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("failed to read module entry in `{}`: {err}", dir.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let file_type = entry.file_type().map_err(|err| {
                format!(
                    "failed to stat module entry `{}`: {err}",
                    entry.path().display()
                )
            })?;
            let path = entry.path();
            if file_type.is_dir() {
                if entry.file_name() != ".git" && entry.file_name() != "node_modules" {
                    visit_dir(base, &path, out)?;
                }
            } else if file_type.is_file() {
                let is_module_ext =
                    path.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| {
                            matches!(
                                ext,
                                "js" | "mjs"
                                    | "cjs"
                                    | "json"
                                    | "ts"
                                    | "tsx"
                                    | "jsx"
                                    | "mts"
                                    | "cts"
                            )
                        });
                if is_module_ext {
                    let bytes = fs::read(&path).map_err(|err| {
                        format!("failed to read module `{}`: {err}", path.display())
                    })?;
                    let rel = path
                        .strip_prefix(base)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.insert(rel, ContentHash::compute(&bytes).to_hex());
                }
            }
        }
        Ok(())
    }

    let mut hashes = BTreeMap::new();
    if root.is_dir() {
        visit_dir(root, root, &mut hashes)?;
    }
    Ok(hashes)
}

fn execute_run_report_replay(args: ReplayArgs) -> Result<i32, String> {
    let raw_value = load_json_file::<serde_json::Value>(&args.trace).map_err(|error| {
        format!(
            "replay without --compare-trace requires a replayable frankenctl run report: {error}"
        )
    })?;
    if raw_value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some(ORCHESTRATION_FAILURE_SCHEMA_VERSION)
    {
        let failed_report: ReplayableFailedRunReport =
            serde_json::from_value(raw_value).map_err(|error| {
                format!("failed to parse replayable orchestration failure report: {error}")
            })?;
        return execute_failed_run_report_replay(args, failed_report);
    }
    let (report, sandbox_summary) = if raw_value
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        == Some(AGENT_SANDBOX_COMMAND_SCHEMA_VERSION)
    {
        let sandbox: ReplayableAgentSandboxReport = serde_json::from_value(raw_value)
            .map_err(|error| format!("agent-sandbox report lacks replay material: {error}"))?;
        if sandbox.manifest_schema_version != AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION
            || sandbox.replay.schema_version != sandbox.schema_version
        {
            return Err("agent-sandbox replay schema mismatch".to_string());
        }
        if sandbox.evidence_chain_instance_id != sandbox.replay.evidence_chain_instance_id
            || sandbox.evidence_ledger_id != sandbox.replay.evidence_ledger_id
            || sandbox.evidence_chain_head != sandbox.replay.evidence_chain_head
            || sandbox.evidence_chain_artifact != sandbox.replay.evidence_chain_artifact
        {
            return Err("agent-sandbox replay evidence differs from the outer report".to_string());
        }
        let identity = &sandbox.report.evidence_verification_identity;
        let signer = sandbox.evidence_chain_artifact.receipt.signed_envelope();
        if identity.producer_id != signer.producer_id
            || identity.key_provenance != signer.key_provenance
            || identity.verification_key != signer.verification_key
        {
            return Err("agent-sandbox summary signer differs from its evidence chain".to_string());
        }
        (sandbox.replay, Some(sandbox.report))
    } else {
        let report: ReplayableRunReport = serde_json::from_value(raw_value).map_err(|error| {
            format!(
                "replay without --compare-trace requires a replayable frankenctl run or agent-sandbox report: {error}"
            )
        })?;
        (report, None)
    };
    if report.schema_version != report.replay_input.command_schema_version() {
        return Err(format!(
            "replayable run report schema mismatch: expected `{}`, got `{}`",
            report.replay_input.command_schema_version(),
            report.schema_version
        ));
    }

    // This preflight precedes source preparation and every execution effect.
    // No identity or digest embedded in the claimant report is a trust input.
    let evidence_trust_snapshot_digest = args
        .evidence_trust
        .as_ref()
        .map(|trust| authenticate_run_report_evidence(&report, trust))
        .transpose()?;

    let input = &report.replay_input;
    let witness_trust = load_pinned_capability_witness_trust(
        input.capability_witness.as_ref(),
        args.witness_trust.as_ref(),
        input.policy_epoch,
    )?;
    let expected_unsigned = UnsignedExecutionContent {
        ir4_witness_hash: report.ir4_witness_hash.clone(),
        ir4_witness: report.ir4_witness.clone(),
        execution_value: report.execution_value.clone(),
        instructions_executed: report.instructions_executed,
        console_output: report.console_output.clone(),
        dropped_console_entries: report.dropped_console_entries,
    };
    let mut divergences = Vec::new();
    if report.extension_id != input.extension_id {
        divergences.push("extension_id differs between report and replay input".to_string());
    }
    if report.parse_goal != input.parse_goal {
        divergences.push("parse_goal differs between report and replay input".to_string());
    }
    if report.policy_id != input.policy_id {
        divergences.push("policy_id differs between report and replay input".to_string());
    }
    if input.ir3_hash != report.ir4_witness.executed_ir3_hash.to_hex() {
        divergences.push("recorded IR3 hash does not link to the report IR4 witness".to_string());
    }
    if input.unsigned_execution_content != expected_unsigned {
        divergences
            .push("unsigned execution content differs between report and replay input".to_string());
    }
    input
        .randomness_transcript
        .validate_for_replay()
        .map_err(|error| format!("run report randomness transcript is invalid: {error}"))?;

    if args.mode == ReplayMode::Strict
        && let Some(divergence) = divergences.first()
    {
        return Err(format!("strict re-execution divergence: {divergence}"));
    }

    let parse_goal = parse_goal(&input.parse_goal)?;
    let package = if let Some(manifest) = input.agent_sandbox_manifest.as_ref() {
        if input.commonjs_entry || input.module_root.is_some() || input.capability_witness.is_some()
        {
            return Err(
                "sandbox replay contains unsupported execution authority overrides".to_string(),
            );
        }
        let package = manifest
            .to_extension_package(
                input.source.clone(),
                Some(input.source_label.clone()),
                env!("CARGO_PKG_VERSION"),
                parse_goal == ParseGoal::Module,
            )
            .map_err(|error| format!("sandbox replay manifest rejected: {error}"))?;
        if package.extension_id != input.extension_id
            || input
                .capabilities
                .as_ref()
                .is_some_and(|caps| caps != &package.capabilities)
        {
            return Err("sandbox replay authority differs from the recorded manifest".to_string());
        }
        package
    } else {
        ExtensionPackage {
            extension_id: input.extension_id.clone(),
            source: input.source.clone(),
            source_file: Some(input.source_label.clone()),
            module_root: input.module_root.clone(),
            capabilities: input
                .capabilities
                .clone()
                .unwrap_or_else(|| run_cli_capabilities(parse_goal, input.commonjs_entry)),
            version: env!("CARGO_PKG_VERSION").to_string(),
            metadata: BTreeMap::new(),
        }
    };
    let source_hash = ContentHash::compute(input.source.as_bytes());
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal,
        commonjs_entry: input.commonjs_entry,
        auto_size_register_window: input.agent_sandbox_manifest.is_none(),
        trace_id_prefix: input.trace_id_prefix().to_string(),
        policy_id: input.policy_id.clone(),
        epoch: SecurityEpoch::from_raw(input.policy_epoch),
        cell_close_budget_ms: input.cell_close_budget_ms,
        parser_options: input.limits.parser_options(),
        ..OrchestratorConfig::default()
    };
    if let Some(tokens) = input.parser_max_token_count {
        orchestrator_config.parser_options.budget.max_token_count = tokens;
    }
    let evidence_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        fresh_runtime_evidence_producer_id("frankenctl.replay", &source_hash.to_hex())?,
        orchestrator_config.epoch,
        1,
        None,
    )
    .map_err(|error| format!("failed to initialize replay evidence authority: {error}"))?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        orchestrator_config,
        run_runtime_config(input.instruction_budget, &input.limits),
        AmbientAuthorityGrant::DenyAll,
        evidence_authority,
    )
    .map_err(|error| format!("failed to initialize replay execution orchestrator: {error}"))?;
    if input.profile_execution {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if let Some(witness) = input.capability_witness.as_ref() {
        orchestrator.set_capability_witness(witness.clone());
    }
    if let Some(trust_root) = witness_trust {
        orchestrator.set_capability_witness_trust_root(trust_root);
    }
    orchestrator.set_clock_epoch_ms(input.clock_epoch_ms);
    if let Some(ingress) = input.data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    if input.module_hashes_exact {
        orchestrator.set_expected_imported_module_hashes(input.imported_module_hashes.clone());
    } else if !input.imported_module_hashes.is_empty() {
        if let Some(root) = input.module_root.as_deref() {
            let current_hashes = snapshot_module_root_hashes(Path::new(root))?;
            if current_hashes != input.imported_module_hashes {
                let detail =
                    "imported module files under module_root drifted from recorded content hashes"
                        .to_string();
                if args.mode == ReplayMode::Strict {
                    return Err(format!("strict re-execution divergence: {detail}"));
                }
                divergences.push(detail);
            }
        } else {
            let detail = "recorded imported_module_hashes present without module_root".to_string();
            if args.mode == ReplayMode::Strict {
                return Err(format!("strict re-execution divergence: {detail}"));
            }
            divergences.push(detail);
        }
    }
    // An empty recording is still an exact boundary: unexpected effects must
    // fail, and replay must never reopen a live provider as a fallback.
    let provenance = match input.host_io_exception_provenance {
        Some(HostIoExceptionProvenance::ProviderInternal) => {
            HostIoExceptionProvenance::ProviderInternal
        }
        Some(HostIoExceptionProvenance::Unknown) => {
            return Err(
                "recorded filesystem exception provenance differs from the CLI composition"
                    .to_string(),
            );
        }
        // Historical ordinary run reports had no host provider. Their empty
        // transcript therefore has the same bounded, engine-owned failures.
        None => {
            if input.agent_sandbox_manifest.is_none() && input.host_effect_transcript.is_empty() {
                HostIoExceptionProvenance::ProviderInternal
            } else {
                HostIoExceptionProvenance::Unknown
            }
        }
    };
    let replay_io = Arc::new(ReportHostIo::replaying(
        input.host_effect_transcript.clone(),
        provenance,
    ));
    orchestrator.set_host_io(replay_io.clone(), Some(replay_io));
    let replayed = orchestrator
        .execute(&package)
        .map_err(|error| format!("re-execution failed: {error}"))?;

    let actual_unsigned = UnsignedExecutionContent {
        ir4_witness_hash: replayed.ir4_witness.content_hash().to_hex(),
        ir4_witness: replayed.ir4_witness.clone(),
        execution_value: replayed.execution_value.clone(),
        instructions_executed: replayed.instructions_executed,
        console_output: replayed.console_output.clone(),
        dropped_console_entries: replayed.dropped_console_entries,
    };
    let ir3_hash_match = input.ir3_hash == replayed.ir4_witness.executed_ir3_hash.to_hex();
    let unsigned_execution_content_match = input.unsigned_execution_content == actual_unsigned;
    let randomness_transcript_match = input.randomness_transcript == replayed.nondeterminism_trace;
    if !ir3_hash_match {
        divergences.push("re-executed IR3 hash differs from the recorded IR3 hash".to_string());
    }
    if !unsigned_execution_content_match {
        divergences.push("re-executed unsigned execution content differs".to_string());
    }
    if !randomness_transcript_match {
        divergences.push("re-executed randomness transcript differs".to_string());
    }
    let decision_divergences = run_report_decision_divergences(&report, &replayed);
    let mut decisions_match = decision_divergences.is_empty();
    divergences.extend(decision_divergences);
    if let (Some(summary), Some(manifest)) = (
        sandbox_summary.as_ref(),
        input.agent_sandbox_manifest.as_ref(),
    ) {
        let mut actual =
            AgentSandboxReport::from_run(manifest, &replayed, parse_goal == ParseGoal::Module)
                .map_err(|error| format!("failed to reconstruct sandbox report: {error}"))?;
        // The replay has its own runtime signer. Authenticate the original
        // signer through the pinned trust snapshot, never through this summary.
        actual.evidence_verification_identity = summary.evidence_verification_identity.clone();
        if &actual != summary {
            divergences
                .push("re-executed sandbox authority or guardplane summary differs".to_string());
            decisions_match = false;
        }
    }
    if args.mode == ReplayMode::Strict
        && let Some(divergence) = divergences.first()
    {
        return Err(format!("strict re-execution divergence: {divergence}"));
    }

    let session_id = input.randomness_transcript.session_id.clone();
    let (trace_id, decision_id, policy_id) = cli_replay_ids(&session_id, args.mode);
    let output = ReplayCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id,
        decision_id,
        policy_id,
        trace_path: args.trace.display().to_string(),
        mode: replay_mode_name(args.mode).to_string(),
        session_id,
        event_count: input.randomness_transcript.events.len(),
        replayed_events: replayed.nondeterminism_trace.events.len() as u64,
        divergence_count: divergences.len(),
        critical_divergences: if args.mode == ReplayMode::Strict {
            divergences.len()
        } else {
            0
        },
        complete: divergences.is_empty(),
        replay_kind: "reexecution".to_string(),
        evidence_authenticated: evidence_trust_snapshot_digest.is_some(),
        evidence_trust_snapshot_digest,
        ir3_hash_match: Some(ir3_hash_match),
        unsigned_execution_content_match: Some(unsigned_execution_content_match),
        failed_execution_content_match: None,
        randomness_transcript_match: Some(randomness_transcript_match),
        decisions_match: Some(decisions_match),
        fleet_nodes: None,
        observability_mode: default_capture_observability_mode(),
    };
    if let Some(path) = args.out {
        write_json_file(&path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

/// Canonical typed input bytes bound to the exact signed run/ledger/head.
/// Signatures are detached from deterministic input comparison, allowing a
/// replay to use a fresh runtime identity without changing the program input.
fn run_replay_input_preimage(
    trace_id: &str,
    ledger_id: &str,
    chain_head: &str,
    input: &RunReplayInput,
) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(
        RUN_REPLAY_INPUT_SIGNATURE_DOMAIN,
        input.command_schema_version(),
        trace_id,
        ledger_id,
        chain_head,
        input,
    ))
    .map_err(|error| format!("failed to encode signed run replay input: {error}"))
}

/// Authenticate the original batch and replay inputs independently of
/// re-execution, which has a fresh runtime signing identity.
fn authenticate_run_report_evidence(
    report: &ReplayableRunReport,
    trust: &ReplayEvidenceTrustArgs,
) -> Result<String, String> {
    let verify = || -> Result<String, String> {
        let (snapshot, digest) = load_pinned_runtime_snapshot(trust)?;
        let registry = snapshot
            .to_runtime_registry()
            .map_err(|error| format!("invalid runtime trust registry: {error}"))?;
        let artifact = &report.evidence_chain_artifact;
        registry
            .verify_chain_artifact(
                artifact,
                &report.evidence_ledger_id,
                &report.trace_id,
                0,
                None,
            )
            .map_err(|error| format!("signed evidence chain rejected: {error}"))?;

        if report.evidence_entries != artifact.entries.len() {
            return Err("reported evidence count differs from the authenticated batch".to_string());
        }
        if report.evidence_chain_head != artifact.receipt.head_chain_hash {
            return Err("reported evidence head differs from the authenticated chain".to_string());
        }
        let input = &report.replay_input;
        let epoch = SecurityEpoch::from_raw(input.policy_epoch);
        if report.policy_id != input.policy_id || report.extension_id != input.extension_id {
            return Err("report policy/extension differs from the replay input".to_string());
        }
        for entry in &artifact.entries {
            if entry.policy_id != report.policy_id || entry.epoch_id != epoch {
                return Err(
                    "report policy/epoch differs from the authenticated evidence".to_string(),
                );
            }
            if entry.metadata.get("extension_id") != Some(&report.extension_id) {
                return Err("report extension differs from the authenticated evidence".to_string());
            }
        }

        let signer = artifact.receipt.signed_envelope();
        let input_signature = report.replay_input_signature.as_ref().ok_or_else(|| {
            "authenticated replay requires a signed replay input; this older report supports unauthenticated re-execution only"
                .to_string()
        })?;
        if input_signature.producer_id != signer.producer_id
            || input_signature.key_provenance != signer.key_provenance
            || input_signature.verification_key != signer.verification_key
        {
            return Err(
                "replay input and evidence chain must have the same runtime signer".to_string(),
            );
        }
        registry
            .verify_detached(
                input_signature,
                &run_replay_input_preimage(
                    &report.trace_id,
                    &report.evidence_ledger_id,
                    &report.evidence_chain_head,
                    input,
                )?,
                epoch,
            )
            .map_err(|error| format!("signed replay input rejected: {error}"))?;
        // Selection uses the claimant's coordinates, but the returned key and
        // provenance come only from the externally pinned, validated snapshot.
        let identity = snapshot
            .identities
            .iter()
            .find(|identity| {
                identity.producer_id == signer.producer_id
                    && identity.key_provenance.key_id == signer.key_provenance.key_id
            })
            .ok_or_else(|| "authenticated signer is absent from the trust snapshot".to_string())?;
        let expected_ledger = derive_runtime_evidence_ledger_id(
            &report.policy_id,
            epoch,
            input.trace_id_prefix(),
            identity,
            &report.evidence_chain_instance_id,
        )
        .map_err(|error| format!("invalid evidence chain instance: {error}"))?;
        if report.evidence_ledger_id != expected_ledger {
            return Err(
                "reported chain instance does not derive the authenticated ledger".to_string(),
            );
        }

        let primary = artifact
            .entries
            .first()
            .ok_or_else(|| "empty authenticated batch".to_string())?;
        if primary.decision_id != report.decision_id {
            return Err(
                "reported decision id differs from the authenticated primary decision".to_string(),
            );
        }
        if primary.metadata.get("ir4_witness_hash") != Some(&report.ir4_witness_hash)
            || report.ir4_witness.content_hash().to_hex() != report.ir4_witness_hash
            || report.ir4_witness.instructions_executed != report.instructions_executed
        {
            return Err(
                "report IR4 witness differs from the authenticated execution commitment"
                    .to_string(),
            );
        }
        Ok(digest)
    };
    verify()
        .map_err(|error| format!("run evidence authentication failed before re-execution: {error}"))
}

fn execute_failed_run_report_replay(
    args: ReplayArgs,
    report: ReplayableFailedRunReport,
) -> Result<i32, String> {
    let artifact = report.committed_evidence_chain.as_ref().ok_or_else(|| {
        "failed-run replay requires a committed_evidence_chain artifact".to_string()
    })?;
    let input = report
        .replay_input
        .as_ref()
        .ok_or_else(|| "failed-run replay requires a replay_input payload".to_string())?;
    let witness_trust = load_pinned_capability_witness_trust(
        input.capability_witness.as_ref(),
        args.witness_trust.as_ref(),
        input.policy_epoch,
    )?;
    if report.command != input.command() {
        return Err("failed-run command differs from the signed replay authority".to_string());
    }
    let expected_outcome = input.outcome()?;
    if report
        .outcome
        .as_deref()
        .or(report.classification.as_deref())
        != Some(expected_outcome)
        || report
            .classification
            .as_deref()
            .is_some_and(|classification| classification != expected_outcome)
    {
        return Err("failed-run outcome differs from the recorded terminal error".to_string());
    }
    if report.evidence_chain_head.as_deref() != Some(artifact.receipt.head_chain_hash.as_str()) {
        return Err(
            "reported evidence_chain_head differs from committed_evidence_chain receipt head"
                .to_string(),
        );
    }

    let evidence_trust_snapshot_digest = args
        .evidence_trust
        .as_ref()
        .map(|trust| authenticate_failed_run_report_evidence(&report, artifact, input, trust))
        .transpose()?;

    let mut divergences = failed_run_evidence_divergences(artifact, input)?;
    if let Some(execution) = input.execution.as_ref() {
        execution
            .randomness_transcript
            .validate_for_replay()
            .map_err(|error| format!("failed-run randomness transcript is invalid: {error}"))?;
    }
    if args.mode == ReplayMode::Strict
        && let Some(divergence) = divergences.first()
    {
        return Err(format!("strict re-execution divergence: {divergence}"));
    }

    let parse_goal = parse_goal(&input.parse_goal)?;
    let package = if let Some(manifest) = input.agent_sandbox_manifest.as_ref() {
        if input.commonjs_entry || input.module_root.is_some() || input.capability_witness.is_some()
        {
            return Err(
                "sandbox replay contains unsupported execution authority overrides".to_string(),
            );
        }
        let package = manifest
            .to_extension_package(
                input.source.clone(),
                Some(input.source_label.clone()),
                env!("CARGO_PKG_VERSION"),
                parse_goal == ParseGoal::Module,
            )
            .map_err(|error| format!("sandbox replay manifest rejected: {error}"))?;
        if package.extension_id != input.extension_id
            || input.capabilities.as_ref() != Some(&package.capabilities)
        {
            return Err("sandbox replay authority differs from the recorded manifest".to_string());
        }
        package
    } else {
        ExtensionPackage {
            extension_id: input.extension_id.clone(),
            source: input.source.clone(),
            source_file: Some(input.source_label.clone()),
            module_root: input.module_root.clone(),
            capabilities: input
                .capabilities
                .clone()
                .unwrap_or_else(|| run_cli_capabilities(parse_goal, input.commonjs_entry)),
            version: env!("CARGO_PKG_VERSION").to_string(),
            metadata: BTreeMap::new(),
        }
    };
    let source_hash = ContentHash::compute(input.source.as_bytes());
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal,
        commonjs_entry: input.commonjs_entry,
        auto_size_register_window: input.agent_sandbox_manifest.is_none(),
        trace_id_prefix: input.trace_id_prefix().to_string(),
        policy_id: input.policy_id.clone(),
        epoch: SecurityEpoch::from_raw(input.policy_epoch),
        cell_close_budget_ms: input.cell_close_budget_ms,
        parser_options: input.limits.parser_options(),
        ..OrchestratorConfig::default()
    };
    if let Some(tokens) = input.parser_max_token_count {
        orchestrator_config.parser_options.budget.max_token_count = tokens;
    }
    let evidence_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        fresh_runtime_evidence_producer_id("frankenctl.replay", &source_hash.to_hex())?,
        orchestrator_config.epoch,
        1,
        None,
    )
    .map_err(|error| format!("failed to initialize replay evidence authority: {error}"))?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        orchestrator_config,
        run_runtime_config(input.instruction_budget, &input.limits),
        AmbientAuthorityGrant::DenyAll,
        evidence_authority,
    )
    .map_err(|error| format!("failed to initialize replay execution orchestrator: {error}"))?;
    if let Some(witness) = input.capability_witness.as_ref() {
        orchestrator.set_capability_witness(witness.clone());
    }
    if input.profile_execution {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if let Some(trust_root) = witness_trust {
        orchestrator.set_capability_witness_trust_root(trust_root);
    }
    orchestrator.set_clock_epoch_ms(input.clock_epoch_ms);
    if let Some(ingress) = input.data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    if let Some(execution) = input.execution.as_ref() {
        orchestrator.set_expected_imported_module_hashes(execution.imported_module_hashes.clone());
        if input.host_io_exception_provenance != Some(HostIoExceptionProvenance::ProviderInternal) {
            return Err("failed-run filesystem exception provenance is not replayable".to_string());
        }
    }
    // Every failed replay uses an exact recording, even when it is empty.
    // Neither the manifest's root nor its budgeted live provider is reopened.
    let replay_io = Arc::new(ReportHostIo::replaying(
        input
            .execution
            .as_ref()
            .map(|execution| execution.host_effect_transcript.clone())
            .unwrap_or_default(),
        HostIoExceptionProvenance::ProviderInternal,
    ));
    orchestrator.set_host_io(replay_io.clone(), Some(replay_io));

    let mut ir3_hash_match = input.execution.as_ref().map(|_| false);
    let mut execution_content_match = input.execution.as_ref().map(|_| false);
    let mut randomness_transcript_match = input.execution.as_ref().map(|_| false);
    let mut replayed_events = 0;

    match orchestrator.execute(&package) {
        Ok(_) => {
            divergences.push(format!(
                "expected {expected_outcome}, but re-execution completed without failure"
            ));
        }
        Err(replayed_error) => {
            if let Some(expected) = input.execution.as_ref() {
                match orchestrator.last_failed_execution_replay_context() {
                    Some(actual) => {
                        ir3_hash_match = Some(actual.ir3_hash == expected.ir3_hash);
                        randomness_transcript_match =
                            Some(actual.randomness_transcript == expected.randomness_transcript);
                        execution_content_match = Some(actual == expected);
                        replayed_events = actual.randomness_transcript.events.len() as u64;
                        if actual != expected {
                            divergences.push(
                                "re-executed failure prefix differs from the recorded error, instructions, console, randomness, modules or host effects".to_string(),
                            );
                        }
                    }
                    None => divergences.push(format!(
                        "re-execution did not produce a committed exact failure prefix: {replayed_error}"
                    )),
                }
                if !matches!(replayed_error.primary_error(),
                    OrchestratorError::Interpreter(error) if error == &expected.error)
                {
                    divergences.push("re-executed terminal error differs".to_string());
                }
            } else {
                // Historical reports captured only a capability denial. Keep
                // that comparison without claiming exact prefix coverage.
                match replayed_error.primary_error() {
                    OrchestratorError::Interpreter(InterpreterError::CapabilityDenied {
                        capability,
                    }) if Some(capability) == input.denied_capability.as_ref() => {}
                    other => {
                        divergences.push(format!(
                            "re-executed terminal error `{other}` differs from the recorded capability denial"
                        ));
                    }
                }
            }
            let replayed_committed = replayed_error
                .post_cell_failure()
                .and_then(|lc| lc.committed_evidence_chain.as_ref());
            if let Some(actual_artifact) = replayed_committed {
                divergences.extend(failed_run_evidence_divergences(actual_artifact, input)?);
                for (reported, actual) in artifact.entries.iter().zip(&actual_artifact.entries) {
                    if reported.decision_type != actual.decision_type
                        || reported.candidates != actual.candidates
                        || reported.constraints != actual.constraints
                        || reported.chosen_action != actual.chosen_action
                        || reported.witnesses != actual.witnesses
                    {
                        divergences.push(
                            "re-executed terminal decision differs from its evidence".to_string(),
                        );
                    }
                }
                if input.execution.is_none() {
                    replayed_events = actual_artifact.entries.len() as u64;
                }
            } else {
                divergences
                    .push("re-executed failure did not commit its evidence chain".to_string());
            }
        }
    }

    if args.mode == ReplayMode::Strict
        && let Some(divergence) = divergences.first()
    {
        return Err(format!("strict re-execution divergence: {divergence}"));
    }

    let decisions_match = divergences.is_empty();
    let session_id = input.execution.as_ref().map_or_else(
        || format!("{}:capability-denied", report.trace_id),
        |execution| execution.randomness_transcript.session_id.clone(),
    );
    let (trace_id, decision_id, policy_id) = cli_replay_ids(&session_id, args.mode);
    let output = ReplayCommandOutput {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id,
        decision_id,
        policy_id,
        trace_path: args.trace.display().to_string(),
        mode: replay_mode_name(args.mode).to_string(),
        session_id,
        event_count: input
            .execution
            .as_ref()
            .map_or(artifact.entries.len(), |execution| {
                execution.randomness_transcript.events.len()
            }),
        replayed_events,
        divergence_count: divergences.len(),
        critical_divergences: if args.mode == ReplayMode::Strict {
            divergences.len()
        } else {
            0
        },
        complete: divergences.is_empty(),
        replay_kind: "reexecution".to_string(),
        evidence_authenticated: evidence_trust_snapshot_digest.is_some(),
        evidence_trust_snapshot_digest,
        ir3_hash_match,
        unsigned_execution_content_match: None,
        failed_execution_content_match: execution_content_match,
        randomness_transcript_match,
        decisions_match: Some(decisions_match),
        fleet_nodes: None,
        observability_mode: default_capture_observability_mode(),
    };
    if let Some(path) = args.out {
        write_json_file(&path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

fn failed_run_evidence_divergences(
    artifact: &EvidenceChainArtifact,
    input: &FailedRunReplayInput,
) -> Result<Vec<String>, String> {
    let mut divergences = Vec::new();
    let expected_outcome = input.outcome()?;
    if artifact.entries.len() != 1 {
        divergences.push("failed-run evidence must contain one terminal decision".to_string());
    }
    let terminal_entry = artifact
        .entries
        .iter()
        .find(|entry| entry.metadata.get("outcome").map(String::as_str) == Some(expected_outcome));
    let Some(entry) = terminal_entry else {
        divergences.push("committed evidence lacks the recorded terminal decision".to_string());
        return Ok(divergences);
    };
    if entry.chosen_action.action_name != "terminate" {
        divergences.push("failed-run evidence does not terminate the execution".to_string());
    }
    if entry.metadata.get("denied_capability") != input.denied_capability.as_ref() {
        divergences.push("denied capability differs between evidence and replay input".to_string());
    }
    if entry.metadata.get("extension_id") != Some(&input.extension_id) {
        divergences.push("extension differs between evidence and replay input".to_string());
    }
    if entry.policy_id != input.policy_id
        || entry.epoch_id != SecurityEpoch::from_raw(input.policy_epoch)
    {
        divergences.push("policy or epoch differs between evidence and replay input".to_string());
    }
    if let Some(execution) = input.execution.as_ref() {
        let context_hash = execution
            .content_hash()
            .map_err(|error| format!("failed to hash terminal execution prefix: {error}"))?
            .to_hex();
        let encoded_error = serde_json::to_string(&execution.error)
            .map_err(|error| format!("failed to encode terminal interpreter error: {error}"))?;
        if entry.metadata.get("failed_execution_context_hash") != Some(&context_hash)
            || entry.metadata.get("ir3_hash") != Some(&execution.ir3_hash.to_hex())
            || entry.metadata.get("interpreter_error") != Some(&encoded_error)
            || entry.trace_id != execution.randomness_transcript.session_id
        {
            divergences
                .push("failed execution prefix differs from its evidence commitment".to_string());
        }
    }
    Ok(divergences)
}

fn authenticate_failed_run_report_evidence(
    report: &ReplayableFailedRunReport,
    artifact: &EvidenceChainArtifact,
    input: &FailedRunReplayInput,
    trust: &ReplayEvidenceTrustArgs,
) -> Result<String, String> {
    let verify = || -> Result<String, String> {
        if report.schema_version != ORCHESTRATION_FAILURE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported failed-run report schema_version `{}`",
                report.schema_version
            ));
        }
        let (snapshot, digest) = load_pinned_runtime_snapshot(trust)?;
        let registry = snapshot
            .to_runtime_registry()
            .map_err(|error| format!("invalid runtime trust registry: {error}"))?;
        registry
            .verify_chain_artifact(
                artifact,
                &report.evidence_ledger_id,
                &report.trace_id,
                0,
                None,
            )
            .map_err(|error| format!("signed evidence chain rejected: {error}"))?;
        let epoch = SecurityEpoch::from_raw(input.policy_epoch);
        for entry in &artifact.entries {
            if entry.policy_id != input.policy_id || entry.epoch_id != epoch {
                return Err(
                    "report policy/epoch differs from the authenticated evidence".to_string(),
                );
            }
            if entry.metadata.get("extension_id") != Some(&input.extension_id) {
                return Err("report extension differs from the authenticated evidence".to_string());
            }
        }
        let signer = artifact.receipt.signed_envelope();
        let input_signature = report
            .replay_input_signature
            .as_ref()
            .ok_or_else(|| "authenticated replay requires a signed replay input".to_string())?;
        if input_signature.producer_id != signer.producer_id
            || input_signature.key_provenance != signer.key_provenance
            || input_signature.verification_key != signer.verification_key
        {
            return Err(
                "replay input and evidence chain must have the same runtime signer".to_string(),
            );
        }
        registry
            .verify_detached(
                input_signature,
                &failed_run_replay_input_preimage(
                    &report.trace_id,
                    &report.evidence_ledger_id,
                    &artifact.receipt.head_chain_hash,
                    input,
                )?,
                epoch,
            )
            .map_err(|error| format!("signed replay input rejected: {error}"))?;
        let identity = snapshot
            .identities
            .iter()
            .find(|identity| {
                identity.producer_id == signer.producer_id
                    && identity.key_provenance.key_id == signer.key_provenance.key_id
            })
            .ok_or_else(|| "authenticated signer is absent from the trust snapshot".to_string())?;
        let expected_ledger = derive_runtime_evidence_ledger_id(
            &input.policy_id,
            epoch,
            input.trace_id_prefix(),
            identity,
            &report.evidence_chain_instance_id,
        )
        .map_err(|error| format!("invalid evidence chain instance: {error}"))?;
        if report.evidence_ledger_id != expected_ledger {
            return Err(
                "reported chain instance does not derive the authenticated ledger".to_string(),
            );
        }
        Ok(digest)
    };
    verify()
        .map_err(|error| format!("run evidence authentication failed before re-execution: {error}"))
}

/// `frankenctl replay debug`: drive the evidence-aware time-travel debugger
/// over a captured nondeterminism trace via the JSON-line robot protocol
/// (bd-fqlfw.3.5.3 / E3.T5c). Commands come from `--script` (one JSON
/// object per line; blank lines and `#` comment lines are skipped) or from
/// stdin; every command line yields exactly one JSON response line on
/// stdout, and `--out` additionally captures the full transcript. Identical
/// trace + script input produces a byte-identical transcript. Protocol-level
/// failures (malformed lines, out-of-range ticks) are fail-closed
/// `{"ok":false,...}` RESPONSES, not process errors.
/// Compile `--input` through the real lowering pipeline and pair it with the
/// loaded trace as an on-demand interpreter-state producer for `inspect`
/// (bd-fqlfw.3.5.5 / E3.T5d). The interpreter config mirrors the direct
/// `InterpreterCore` execution surface (quickjs defaults + VmDispatch +
/// HeapAllocate); when the module/config does not correspond to the trace,
/// the producer's re-execution consistency check fails closed at inspect
/// time rather than serving state from the wrong program.
fn build_replay_debug_state_producer(
    input: &Path,
    goal: ParseGoal,
    trace_path: &Path,
) -> Result<ReplayStateProducer, String> {
    let source = fs::read_to_string(input)
        .map_err(|error| format!("failed to read --input `{}`: {error}", input.display()))?;
    let source_label = input.display().to_string();
    let prepared = prepare_source_entry_for_public_entrypoints(
        source.as_str(),
        source_label.as_str(),
        "replay-debug",
        "replay-debug",
        "replay-debug",
    )
    .map_err(|error| format!("source ingestion failed for `{source_label}`: {error}"))?;
    let parser = CanonicalEs2020Parser;
    let syntax_tree = parser
        .parse_with_options(
            prepared.prepared_source.as_str(),
            goal,
            &ParserOptions::default(),
        )
        .map_err(|error| format!("parse failed for `{source_label}`: {error}"))?;
    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        &source_label,
        &prepared.prepared_source,
    );
    let typed_hostcall_capabilities = prepared
        .normalization_output
        .as_ref()
        .map(|out| out.ordered_hostcall_capabilities.clone())
        .unwrap_or_default();
    let lowering = lower_ir0_to_ir3(
        &ir0,
        &LoweringContext::new(
            "replay-debug".to_string(),
            "replay-debug".to_string(),
            "replay-debug".to_string(),
        )
        .with_typed_hostcall_capabilities(typed_hostcall_capabilities),
    )
    .map_err(|error| format!("lowering failed for `{source_label}`: {error}"))?;

    let expected_trace = load_json_file::<NondeterminismTrace>(trace_path)?;
    let mut config = InterpreterConfig::quickjs_defaults();
    // Console mirrors the orchestrated run path (`frankenctl run` grants the
    // engine-core profile, and the orchestrator default-grants Console): a
    // trace recorded from a console-logging program must not diverge at
    // replay-debug time with a CapabilityDenied the original run never hit
    // (bd-lduxz).
    config.granted_capabilities = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Console,
    ]);
    Ok(ReplayStateProducer::new(
        lowering.ir3,
        config,
        expected_trace,
    ))
}

fn execute_replay_debug(args: ReplayDebugArgs) -> Result<i32, String> {
    let trace = load_json_file::<NondeterminismTrace>(&args.trace)?;
    let cursor = TimeTravelCursor::new(
        trace,
        args.mode,
        TimeTravelConfig {
            checkpoint_interval: args.checkpoint_interval,
        },
    )
    .map_err(|error| format!("replay debug failed to open trace: {error}"))?;

    let debugger_events: Vec<DebuggerEvent> = match args.events.as_ref() {
        Some(path) => load_json_file::<Vec<DebuggerEvent>>(path)?,
        None => Vec::new(),
    };
    let state_snapshots: Vec<InterpreterStateSnapshot> = match args.state_snapshots.as_ref() {
        Some(path) => load_json_file::<Vec<InterpreterStateSnapshot>>(path)?,
        None => Vec::new(),
    };
    let debugger =
        TimeTravelDebugger::new_with_state_snapshots(cursor, debugger_events, state_snapshots);
    let mut session = match args.input.as_ref() {
        Some(input) => {
            let producer = build_replay_debug_state_producer(input, args.input_goal, &args.trace)?;
            RobotSession::new_with_producer(debugger, producer)
        }
        None => RobotSession::new(debugger),
    };

    let command_lines: Vec<String> = match args.script.as_ref() {
        Some(path) => fs::read_to_string(path)
            .map_err(|error| format!("failed to read script `{}`: {error}", path.display()))?
            .lines()
            .map(str::to_string)
            .collect(),
        None => {
            let mut buffer = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer)
                .map_err(|error| format!("failed to read robot commands from stdin: {error}"))?;
            buffer.lines().map(str::to_string).collect()
        }
    };

    let mut transcript: Vec<String> = Vec::new();
    for line in command_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let response = session.handle_line(trimmed);
        println!("{response}");
        transcript.push(response);
    }

    if let Some(path) = args.out.as_ref() {
        let mut body = transcript.join("\n");
        body.push('\n');
        fs::write(path, body)
            .map_err(|error| format!("failed to write transcript `{}`: {error}", path.display()))?;
    }
    Ok(0)
}

fn execute_differential_oracle(args: DifferentialOracleArgs) -> Result<i32, String> {
    match args.mode {
        DifferentialOracleMode::Run(args) => execute_differential_oracle_run(args),
        DifferentialOracleMode::Perf(args) => execute_differential_oracle_perf(args),
    }
}

fn execute_differential_oracle_perf(args: DifferentialOraclePerfArgs) -> Result<i32, String> {
    let mut corpus = load_runtime_comparison_corpus(&args.manifest)?;
    if !args.case_filter.is_empty() {
        for requested_case_id in &args.case_filter {
            if !corpus.iter().any(|case| case.case_id == *requested_case_id) {
                return Err(format!(
                    "--case `{requested_case_id}` does not exist in the benchmark manifest"
                ));
            }
        }
        corpus.retain(|case| args.case_filter.iter().any(|id| id == &case.case_id));
    }

    if args.tier_control {
        if args.node_bin.is_some() || args.bun_bin.is_some() {
            return Err(
                "--node-bin/--bun-bin do not apply to the same-binary --tier-control experiment"
                    .to_string(),
            );
        }
        if args.case_timeout_explicit {
            return Err(
                "--case-timeout-ms is not supported by --tier-control; use the deterministic --engine-budget bound"
                    .to_string(),
            );
        }
        let mut config = TierControlConfig {
            warmup_iterations: args.warmup,
            measured_iterations: args.samples,
            ..TierControlConfig::default()
        };
        if let Some(engine_budget) = args.engine_budget {
            config.engine_instruction_budget = engine_budget;
        }
        let (report, iteration_events) = run_tier_control_perf(&corpus, &config);
        if let Some(path) = &args.events {
            let mut lines = String::new();
            for event in &iteration_events {
                let line = serde_json::to_string(event)
                    .map_err(|error| format!("failed to serialize tier-control event: {error}"))?;
                lines.push_str(&line);
                lines.push('\n');
            }
            fs::write(path, lines)
                .map_err(|error| format!("failed to write events `{}`: {error}", path.display()))?;
        }
        if let Some(path) = &args.out {
            write_json_file(path, &report)?;
        }
        print_json(&report)?;
        return Ok(0);
    }

    let mut config = PerfArmConfig {
        warmup_iterations: args.warmup,
        measured_iterations: args.samples,
        case_timeout_ms: args.case_timeout_ms,
        ..PerfArmConfig::default()
    };
    if let Some(engine_budget) = args.engine_budget {
        config.engine_instruction_budget = engine_budget;
    }
    if let Some(node_bin) = args.node_bin {
        config.node.program = node_bin;
    }
    if let Some(bun_bin) = args.bun_bin {
        config.bun.program = bun_bin;
    }

    let (report, iteration_events) = run_differential_perf(&corpus, &config);

    if let Some(path) = &args.events {
        let mut lines = String::new();
        for event in &iteration_events {
            let line = serde_json::to_string(event)
                .map_err(|error| format!("failed to serialize iteration event: {error}"))?;
            lines.push_str(&line);
            lines.push('\n');
        }
        fs::write(path, lines)
            .map_err(|error| format!("failed to write events `{}`: {error}", path.display()))?;
    }
    if let Some(path) = &args.out {
        write_json_file(path, &report)?;
    }

    // stdout gets a compact operator summary; raw per-iteration data lives in
    // the --out report and --events stream.
    let summary = serde_json::json!({
        "schema_version": report.schema_version,
        "fairness": report.fairness,
        "case_count": report.cases.len(),
        "admitted_case_ids": report
            .cases
            .iter()
            .filter(|case| case.admitted)
            .map(|case| case.case_id.clone())
            .collect::<Vec<_>>(),
        "node_denominator": report.node_denominator,
        "bun_denominator": report.bun_denominator,
    });
    print_json(&summary)?;
    Ok(0)
}

fn execute_differential_oracle_run(args: DifferentialOracleRunArgs) -> Result<i32, String> {
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let case_id = args.case_id.unwrap_or_else(|| {
        args.input
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("differential-oracle-case")
            .to_string()
    });
    let mut input = DifferentialOracleInput::new(case_id, source)
        .with_source_path(args.input.display().to_string())
        .with_timeout_ms(args.timeout_ms);
    if let Some(budget) = args.engine_budget {
        input = input.with_engine_instruction_budget(budget);
    }
    if let Some(memory_budget) = args.engine_memory_budget {
        input = input.with_engine_memory_budget(memory_budget);
    }
    let report = run_differential_oracle(&input);

    if let Some(path) = args.out {
        write_json_file(&path, &report)?;
    }
    print_json(&report)?;
    let degraded = !oracle_external_degradations(&report).is_empty();
    Ok(oracle_exit_for_report(&report, degraded))
}

// ── oracle (operator-facing differential oracle) ───────────────────────────

/// Schema id for the content-addressed bundle emitted by `oracle run --bundle`.
const ORACLE_RUN_BUNDLE_SCHEMA_VERSION: &str = "franken-engine.oracle-run-bundle.v1";
const ORACLE_RUN_DEGRADED_RECEIPT_SCHEMA_VERSION: &str =
    "franken-engine.oracle-run-degraded-receipt.v1";
const ORACLE_RUN_SUMMARY_SCHEMA_VERSION: &str = "franken-engine.oracle-run-summary.v1";
const ORACLE_REPRO_LOCK_SCHEMA_VERSION: &str = "franken-engine.repro-lock.v1";

/// Documented `oracle` exit codes (part of the CLI contract; see `oracle_usage`).
const ORACLE_EXIT_CONSENSUS: i32 = 0;
const ORACLE_EXIT_DIVERGENCE: i32 = 3;
const ORACLE_EXIT_INSUFFICIENT: i32 = 4;

/// A summary handle returned by [`emit_oracle_run_bundle`] for display.
struct OracleBundleSummary {
    dir: PathBuf,
    bundle_id: String,
    degraded: bool,
}

fn oracle_verdict_label(verdict: DifferentialComparisonVerdict) -> &'static str {
    match verdict {
        DifferentialComparisonVerdict::Consensus => "consensus",
        DifferentialComparisonVerdict::Divergence => "divergence",
        DifferentialComparisonVerdict::InsufficientData => "insufficient_data",
    }
}

/// Map a backend to its short `--engines` alias (the reproducible CLI token).
fn oracle_engine_alias(backend: DifferentialBackend) -> &'static str {
    match backend {
        DifferentialBackend::NodeLts => "node",
        DifferentialBackend::BunStable => "bun",
        DifferentialBackend::FrankenEngine => "franken",
        DifferentialBackend::FrankenCore => "core",
    }
}

fn oracle_engines_csv(report: &DifferentialOracleReport) -> String {
    report
        .backends
        .iter()
        .map(|receipt| oracle_engine_alias(receipt.backend))
        .collect::<Vec<_>>()
        .join(",")
}

/// Reasons a selected reference runtime (Node/Bun) failed to produce a
/// comparable runtime result.
/// Non-empty ⇒ the run is degraded: the engine output is unverified against at
/// least one requested reference runtime.
fn oracle_external_degradations(report: &DifferentialOracleReport) -> Vec<String> {
    report
        .backends
        .iter()
        .filter_map(|receipt| {
            if !matches!(
                receipt.backend,
                DifferentialBackend::NodeLts | DifferentialBackend::BunStable
            ) {
                return None;
            }
            let status = report
                .canonicalization
                .observations
                .iter()
                .find(|observation| observation.backend == receipt.backend)
                .map(|observation| observation.status)
                .unwrap_or(DifferentialBackendStatus::Degraded);
            matches!(
                status,
                DifferentialBackendStatus::Unavailable
                    | DifferentialBackendStatus::Timeout
                    | DifferentialBackendStatus::Degraded
            )
            .then_some((receipt.backend, status))
        })
        .map(|(backend, status)| {
            format!(
                "{} is {} and was excluded from cross-runtime consensus",
                backend,
                status.stable_label()
            )
        })
        .collect()
}

/// Derive the documented exit code from the recorded verdict. A consensus only
/// counts as a pass (`0`) when no requested reference runtime was unavailable,
/// timed out, or infrastructure-degraded;
/// otherwise it is downgraded to insufficient-data (`4`). A divergence is always
/// surfaced (`3`).
fn oracle_exit_for_report(report: &DifferentialOracleReport, degraded: bool) -> i32 {
    match report.canonicalization.semantic_verdict {
        DifferentialComparisonVerdict::Divergence => ORACLE_EXIT_DIVERGENCE,
        DifferentialComparisonVerdict::Consensus => {
            if degraded {
                ORACLE_EXIT_INSUFFICIENT
            } else {
                ORACLE_EXIT_CONSENSUS
            }
        }
        DifferentialComparisonVerdict::InsufficientData => ORACLE_EXIT_INSUFFICIENT,
    }
}

/// Sort object keys recursively and pretty-print with a trailing newline, so the
/// bytes are independent of serde_json's `preserve_order` feature and stable for
/// content addressing.
fn oracle_canonical_json_bytes(value: &serde_json::Value) -> String {
    let sorted = frankenengine_engine::evidence_manifest::sort_value_keys(value);
    let mut text = serde_json::to_string_pretty(&sorted).expect("json value pretty-prints");
    text.push('\n');
    text
}

fn oracle_repro_lock_value(report: &DifferentialOracleReport) -> serde_json::Value {
    let selected = report
        .backends
        .iter()
        .map(|receipt| receipt.backend.to_string())
        .collect::<Vec<_>>();
    let verdict_label = oracle_verdict_label(report.canonicalization.semantic_verdict);
    serde_json::json!({
        "schema_version": ORACLE_REPRO_LOCK_SCHEMA_VERSION,
        "case_id": report.case_id,
        "source_sha256": format!("sha256:{}", report.source_sha256),
        "selected_backends": selected,
        "commands": [
            format!(
                "frankenctl oracle run <input.js> --engines {} --bundle <dir>",
                oracle_engines_csv(report)
            ),
        ],
        "determinism": {
            "allow_network": false,
            "allow_randomness": false,
            "allow_wall_clock": true,
            "note": "per-backend wall-clock timing is non-deterministic; the reproducible assertion is the semantic verdict over canonical structured values and exception classes, not raw stdout timing",
            "reproducible_assertion": "semantic_verdict",
        },
        "expected_outputs": [
            {
                "kind": "semantic_verdict",
                "path": "report.json#canonicalization.semantic_verdict",
                "value": verdict_label,
            },
        ],
        "verification": {
            "command": "frankenctl oracle report <dir>",
            "expected_verdict": verdict_label,
        },
    })
}

fn oracle_degraded_receipt_value(report: &DifferentialOracleReport) -> Option<serde_json::Value> {
    let degradations = oracle_external_degradations(report);
    (!degradations.is_empty()).then(|| {
        serde_json::json!({
            "schema_version": ORACLE_RUN_DEGRADED_RECEIPT_SCHEMA_VERSION,
            "error_code": "FE-REPRO-0007",
            "verdict": "degraded",
            "case_id": report.case_id,
            "reasons": degradations,
            "policy": "Degraded oracle runs do not assert cross-runtime consensus: a requested reference runtime (Node/Bun) was unavailable, timed out, or infrastructure-degraded, so the engine output is unverified against it.",
        })
    })
}

fn execute_oracle(args: OracleArgs) -> Result<i32, String> {
    match args.mode {
        OracleMode::Run(args) => execute_oracle_run(args),
        OracleMode::Report(args) => execute_oracle_report(args),
    }
}

/// Resolve an explicit `--node-bin`/`--bun-bin` override, falling back to the
/// `$NODE`/`$BUN` environment variable, so an operator on a host where `node` is
/// a Bun shim can point the oracle at a genuine binary.
fn oracle_runtime_program(explicit: Option<&str>, env_var: &str) -> Option<String> {
    if let Some(value) = explicit {
        return Some(value.to_string());
    }
    env::var(env_var)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn execute_oracle_run(args: OracleRunArgs) -> Result<i32, String> {
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read input `{}`: {error}", args.input.display()))?;
    let case_id = args.case_id.clone().unwrap_or_else(|| {
        args.input
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or("oracle-case")
            .to_string()
    });

    let mut input = DifferentialOracleInput::new(case_id, source)
        .with_source_path(args.input.display().to_string())
        .with_timeout_ms(args.timeout_ms)
        .with_selected_backends(args.engines.iter().copied());
    if let Some(budget) = args.engine_budget {
        input = input.with_engine_instruction_budget(budget);
    }
    if let Some(memory_budget) = args.engine_memory_budget {
        input = input.with_engine_memory_budget(memory_budget);
    }
    if let Some(program) = oracle_runtime_program(args.node_bin.as_deref(), "NODE") {
        input.node.program = program;
    }
    if let Some(program) = oracle_runtime_program(args.bun_bin.as_deref(), "BUN") {
        input.bun.program = program;
    }

    let report = run_differential_oracle(&input);

    if let Some(path) = &args.out {
        write_json_file(path, &report)?;
    }

    let bundle_summary = match &args.bundle {
        Some(dir) => Some(emit_oracle_run_bundle(dir, &report)?),
        None => None,
    };

    let degraded = bundle_summary
        .as_ref()
        .map(|summary| summary.degraded)
        .unwrap_or_else(|| !oracle_external_degradations(&report).is_empty());
    let exit_code = oracle_exit_for_report(&report, degraded);

    match args.format {
        CheckOutputFormat::Json => {
            let payload =
                oracle_run_json_summary(&report, bundle_summary.as_ref(), degraded, exit_code);
            print_json(&payload)?;
        }
        CheckOutputFormat::Human => {
            println!(
                "{}",
                render_oracle_run_human(&report, bundle_summary.as_ref(), degraded, exit_code)
            );
        }
    }
    Ok(exit_code)
}

/// Write a content-addressed oracle-run bundle: `report.json` (the full report),
/// `repro.lock` (re-run recipe + the reproducible semantic-verdict assertion),
/// `manifest.json` (sha256-indexed artifact set + `bundle_id`), and, when a
/// requested reference runtime was unavailable, timed out, or
/// infrastructure-degraded, `degraded_receipt.json`.
fn emit_oracle_run_bundle(
    dir: &Path,
    report: &DifferentialOracleReport,
) -> Result<OracleBundleSummary, String> {
    let dir_handle = create_oracle_bundle_dir(dir)?;

    let report_value = serde_json::to_value(report)
        .map_err(|error| format!("failed to encode oracle report: {error}"))?;
    let report_bytes = oracle_canonical_json_bytes(&report_value);
    let report_sha = sha256_prefixed(report_bytes.as_bytes());
    write_oracle_bundle_file(
        &dir_handle,
        "report.json",
        "report",
        report_bytes.as_bytes(),
    )?;

    let selected: Vec<String> = report
        .backends
        .iter()
        .map(|receipt| receipt.backend.to_string())
        .collect();
    let verdict_label = oracle_verdict_label(report.canonicalization.semantic_verdict);

    let lock_value = oracle_repro_lock_value(report);
    let lock_bytes = oracle_canonical_json_bytes(&lock_value);
    let lock_sha = sha256_prefixed(lock_bytes.as_bytes());
    write_oracle_bundle_file(
        &dir_handle,
        "repro.lock",
        "reproduction lock",
        lock_bytes.as_bytes(),
    )?;

    let degraded_receipt_value = oracle_degraded_receipt_value(report);
    let degraded = degraded_receipt_value.is_some();
    let degraded_receipt_bytes = degraded_receipt_value
        .as_ref()
        .map(oracle_canonical_json_bytes);
    let mut artifacts = serde_json::json!({
        "report": { "path": "report.json", "sha256": report_sha },
        "lock": { "path": "repro.lock", "sha256": lock_sha },
    });
    if let (Some(artifacts), Some(receipt_bytes)) =
        (artifacts.as_object_mut(), degraded_receipt_bytes.as_ref())
    {
        artifacts.insert(
            "degraded_receipt".to_string(),
            serde_json::json!({
                "path": "degraded_receipt.json",
                "sha256": sha256_prefixed(receipt_bytes.as_bytes()),
            }),
        );
    }

    let mut manifest = serde_json::json!({
        "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
        "case_id": report.case_id,
        "source_sha256": format!("sha256:{}", report.source_sha256),
        "semantic_verdict": verdict_label,
        "divergence_count": report.divergence_taxonomy.findings.len(),
        "degraded": degraded,
        "selected_backends": selected,
        "host": {
            "os": report.host.os,
            "arch": report.host.arch,
            "franken_engine_version": report.host.franken_engine_version,
        },
        "artifacts": artifacts,
        "validation": {
            "command": "frankenctl oracle report <bundle-dir>",
            "exit_codes": "0 consensus | 3 divergence | 4 insufficient-data/degraded",
        },
    });
    // Inject the u128 timestamp by copying the already-serialized report field,
    // sidestepping any `json!` integer-width edge case.
    if let Some(object) = manifest.as_object_mut() {
        object.insert(
            "generated_unix_ns".to_string(),
            report_value
                .get("generated_unix_ns")
                .cloned()
                .unwrap_or(serde_json::Value::Null),
        );
    }

    // bundle_id content-addresses the manifest body (excluding its own id).
    let manifest_preimage = oracle_canonical_json_bytes(&manifest);
    let bundle_id = sha256_prefixed(manifest_preimage.as_bytes());
    if let Some(object) = manifest.as_object_mut() {
        object.insert(
            "bundle_id".to_string(),
            serde_json::Value::String(bundle_id.clone()),
        );
    }
    let manifest_bytes = oracle_canonical_json_bytes(&manifest);

    if let Some(receipt_bytes) = degraded_receipt_bytes.as_ref() {
        write_oracle_bundle_file(
            &dir_handle,
            "degraded_receipt.json",
            "degraded receipt",
            receipt_bytes.as_bytes(),
        )?;
    }
    dir_handle.sync_all().map_err(|error| {
        format!(
            "failed to sync bundle artifacts in `{}`: {error}",
            dir.display()
        )
    })?;

    // The manifest is the publication marker. Emit it only after every indexed
    // artifact was created, written, and synced through the pinned directory.
    write_oracle_bundle_file(
        &dir_handle,
        "manifest.json",
        "manifest",
        manifest_bytes.as_bytes(),
    )?;
    dir_handle.sync_all().map_err(|error| {
        format!(
            "failed to publish bundle manifest in `{}`: {error}",
            dir.display()
        )
    })?;

    Ok(OracleBundleSummary {
        dir: dir.to_path_buf(),
        bundle_id,
        degraded,
    })
}

fn oracle_run_json_summary(
    report: &DifferentialOracleReport,
    bundle: Option<&OracleBundleSummary>,
    degraded: bool,
    exit_code: i32,
) -> serde_json::Value {
    let bundle_value = match bundle {
        Some(summary) => serde_json::json!({
            "dir": summary.dir.display().to_string(),
            "bundle_id": summary.bundle_id,
        }),
        None => serde_json::Value::Null,
    };
    let backends_value = serde_json::to_value(&report.backends).unwrap_or(serde_json::Value::Null);
    let divergences_value = serde_json::to_value(&report.divergence_taxonomy.findings)
        .unwrap_or(serde_json::Value::Null);
    let engines: Vec<String> = report
        .backends
        .iter()
        .map(|receipt| receipt.backend.to_string())
        .collect();

    serde_json::json!({
        "schema_version": ORACLE_RUN_SUMMARY_SCHEMA_VERSION,
        "case_id": report.case_id,
        "source_path": report.source_path,
        "engines": engines,
        "semantic_verdict": oracle_verdict_label(report.canonicalization.semantic_verdict),
        "divergence_count": report.divergence_taxonomy.findings.len(),
        "degraded": degraded,
        "exit_code": exit_code,
        "backends": backends_value,
        "divergences": divergences_value,
        "bundle": bundle_value,
    })
}

/// Render untrusted oracle text without allowing it to alter terminal state or
/// the visual ordering of the surrounding audit record.
///
/// Ordinary Unicode remains readable. Terminal controls, line separators, and
/// Unicode bidirectional formatting controls are rendered as visible escapes.
fn escape_oracle_human_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            character
                if character.is_control()
                    || matches!(character, '\u{2028}' | '\u{2029}')
                    || is_unicode_directional_control(character) =>
            {
                escaped.extend(character.escape_unicode());
            }
            character => escaped.push(character),
        }
    }
    escaped
}

fn is_unicode_directional_control(character: char) -> bool {
    matches!(
        character,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

fn render_oracle_run_human(
    report: &DifferentialOracleReport,
    bundle: Option<&OracleBundleSummary>,
    degraded: bool,
    exit_code: i32,
) -> String {
    let mut lines = vec![
        format!("oracle run: {}", escape_oracle_human_text(&report.case_id)),
        format!(
            "  source: {} (sha256:{})",
            escape_oracle_human_text(report.source_path.as_deref().unwrap_or("<inline>")),
            report.source_sha256
        ),
        format!(
            "  verdict: {} (exit {exit_code})",
            oracle_verdict_label(report.canonicalization.semantic_verdict)
        ),
    ];
    lines.push("  backends:".to_string());
    for receipt in &report.backends {
        let value = escape_oracle_human_text(receipt.value.as_deref().unwrap_or("-"));
        let version = escape_oracle_human_text(receipt.version.as_deref().unwrap_or("n/a"));
        lines.push(format!(
            "    {:<16} {:<11} value={value} ({version}, {}us)",
            receipt.backend.to_string(),
            receipt.status.stable_label(),
            receipt.duration_micros
        ));
    }
    if report.divergence_taxonomy.findings.is_empty() {
        lines.push("  divergences: none".to_string());
    } else {
        lines.push(format!(
            "  divergences: {}",
            report.divergence_taxonomy.findings.len()
        ));
        for finding in &report.divergence_taxonomy.findings {
            lines.push(format!(
                "    [{}] {}",
                finding.class.stable_label(),
                escape_oracle_human_text(&finding.message)
            ));
        }
    }
    if degraded {
        for reason in oracle_external_degradations(report) {
            lines.push(format!("  degraded: {}", escape_oracle_human_text(&reason)));
        }
    }
    if let Some(summary) = bundle {
        lines.push(format!(
            "  bundle: {} ({})",
            escape_oracle_human_text(&summary.dir.display().to_string()),
            escape_oracle_human_text(&summary.bundle_id)
        ));
    }
    lines.join("\n")
}

/// Resolve a `report` argument to `(bundle_dir, manifest_path)`. Accepts a
/// directory containing `manifest.json`, or a direct path to a `manifest.json`.
fn resolve_oracle_bundle(path: &Path) -> Result<(PathBuf, PathBuf), String> {
    if path.is_dir() {
        let manifest = path.join("manifest.json");
        if !manifest.is_file() {
            return Err(format!(
                "no manifest.json found in bundle dir `{}`",
                path.display()
            ));
        }
        return Ok((path.to_path_buf(), manifest));
    }
    if path.is_file() {
        if path.file_name().and_then(|name| name.to_str()) == Some("manifest.json") {
            let dir = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            return Ok((dir, path.to_path_buf()));
        }
        return Err(format!(
            "`{}` is not a bundle directory or a manifest.json",
            path.display()
        ));
    }
    Err(format!("bundle path `{}` does not exist", path.display()))
}

fn is_canonical_sha256(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sha256:") else {
        return false;
    };
    is_canonical_sha256_hex(hex)
}

fn is_canonical_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn create_oracle_bundle_dir(dir: &Path) -> Result<fs::File, String> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};

    let name = dir.file_name().ok_or_else(|| {
        format!(
            "oracle bundle output must name a new child directory (`{}`)",
            dir.display()
        )
    })?;
    let parent = dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_fd = open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        format!(
            "failed to securely open oracle bundle parent `{}`: {error}",
            parent.display()
        )
    })?;
    mkdirat(&parent_fd, name, Mode::RWXU).map_err(|error| {
        format!(
            "oracle bundle output must be a new directory under an existing trusted parent (`{}`): {error}",
            dir.display()
        )
    })?;
    let fd = openat(
        &parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        format!(
            "failed to securely pin new oracle bundle dir `{}`: {error}",
            dir.display()
        )
    })?;
    let file = fs::File::from(fd);
    if !file
        .metadata()
        .map_err(|error| {
            format!(
                "failed to inspect new bundle dir `{}`: {error}",
                dir.display()
            )
        })?
        .is_dir()
    {
        return Err(format!(
            "new bundle path `{}` is not a directory",
            dir.display()
        ));
    }
    Ok(file)
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn create_oracle_bundle_dir(dir: &Path) -> Result<fs::File, String> {
    Err(format!(
        "secure no-follow oracle bundle writes are unavailable on this platform: `{}`",
        dir.display()
    ))
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn write_oracle_bundle_file(
    dir: &fs::File,
    relative: &str,
    label: &str,
    bytes: &[u8],
) -> Result<(), String> {
    use rustix::fs::{Mode, OFlags, openat};

    let fd = openat(
        dir,
        relative,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|error| format!("failed to securely create bundle {label} `{relative}`: {error}"))?;
    let mut file = fs::File::from(fd);
    file.write_all(bytes)
        .map_err(|error| format!("failed to write bundle {label} `{relative}`: {error}"))?;
    file.sync_all()
        .map_err(|error| format!("failed to sync bundle {label} `{relative}`: {error}"))?;
    Ok(())
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn write_oracle_bundle_file(
    _dir: &fs::File,
    relative: &str,
    label: &str,
    _bytes: &[u8],
) -> Result<(), String> {
    Err(format!(
        "secure no-follow oracle bundle writes are unavailable for {label} `{relative}` on this platform"
    ))
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn open_oracle_bundle_dir(dir: &Path) -> Result<fs::File, String> {
    use rustix::fs::{Mode, OFlags, open};

    let fd = open(
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        format!(
            "failed to securely open bundle dir `{}`: {error}",
            dir.display()
        )
    })?;
    let file = fs::File::from(fd);
    if !file
        .metadata()
        .map_err(|error| format!("failed to inspect bundle dir `{}`: {error}", dir.display()))?
        .is_dir()
    {
        return Err(format!(
            "bundle path `{}` is not a directory",
            dir.display()
        ));
    }
    Ok(file)
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn open_oracle_bundle_dir(dir: &Path) -> Result<fs::File, String> {
    Err(format!(
        "secure no-follow oracle bundle reads are unavailable on this platform: `{}`",
        dir.display()
    ))
}

#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
fn read_oracle_bundle_file(dir: &fs::File, relative: &str, label: &str) -> Result<Vec<u8>, String> {
    use rustix::fs::{Mode, OFlags, openat};

    let fd = openat(
        dir,
        relative,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|error| format!("failed to securely open bundle {label} `{relative}`: {error}"))?;
    let mut file = fs::File::from(fd);
    if !file
        .metadata()
        .map_err(|error| format!("failed to inspect bundle {label} `{relative}`: {error}"))?
        .is_file()
    {
        return Err(format!("bundle {label} `{relative}` is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| format!("failed to read bundle {label} `{relative}`: {error}"))?;
    Ok(bytes)
}

#[cfg(not(all(unix, not(any(target_os = "redox", target_os = "espidf")))))]
fn read_oracle_bundle_file(
    _dir: &fs::File,
    relative: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    Err(format!(
        "secure no-follow oracle bundle reads are unavailable for {label} `{relative}` on this platform"
    ))
}

fn validate_oracle_bundle_manifest(
    manifest: &serde_json::Map<String, serde_json::Value>,
) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
    let schema_version = manifest
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manifest is missing `schema_version`".to_string())?;
    if schema_version != ORACLE_RUN_BUNDLE_SCHEMA_VERSION {
        return Err(format!(
            "unsupported oracle bundle schema `{schema_version}`"
        ));
    }
    let bundle_id = manifest
        .get("bundle_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manifest is missing required `bundle_id`".to_string())?;
    if !is_canonical_sha256(bundle_id) {
        return Err("manifest `bundle_id` is not a sha256 content address".to_string());
    }
    let source_sha256 = manifest
        .get("source_sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manifest is missing required `source_sha256`".to_string())?;
    if !is_canonical_sha256(source_sha256) {
        return Err("manifest `source_sha256` is not a canonical content address".to_string());
    }

    let artifacts = manifest
        .get("artifacts")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "manifest is missing the `artifacts` object".to_string())?;
    let degraded = manifest
        .get("degraded")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| "manifest is missing boolean `degraded`".to_string())?;
    let required: &[(&str, &str)] = if degraded {
        &[
            ("report", "report.json"),
            ("lock", "repro.lock"),
            ("degraded_receipt", "degraded_receipt.json"),
        ]
    } else {
        &[("report", "report.json"), ("lock", "repro.lock")]
    };
    if artifacts.len() != required.len() {
        return Err(format!(
            "manifest artifact set is not canonical for degraded={degraded}"
        ));
    }
    for &(required, expected_path) in required {
        let entry = artifacts
            .get(required)
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| format!("manifest is missing required `{required}` artifact"))?;
        let path = entry
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("artifact `{required}` is missing `path`"))?;
        if path != expected_path {
            return Err(format!(
                "artifact `{required}` path `{path}` is not canonical `{expected_path}`"
            ));
        }
        let sha256 = entry
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("artifact `{required}` is missing `sha256`"))?;
        if !is_canonical_sha256(sha256) {
            return Err(format!(
                "artifact `{required}` sha256 is not a canonical content address"
            ));
        }
    }
    Ok(artifacts)
}

fn validate_oracle_bundle_semantics(
    manifest: &serde_json::Map<String, serde_json::Value>,
    lock: &serde_json::Value,
    degraded_receipt: Option<&serde_json::Value>,
    report: &DifferentialOracleReport,
) -> Result<(), String> {
    if !is_canonical_sha256_hex(&report.source_sha256) {
        return Err("report `source_sha256` is not canonical lowercase sha256 hex".to_string());
    }
    if report.backends.is_empty()
        || report
            .backends
            .windows(2)
            .any(|pair| pair[0].backend >= pair[1].backend)
    {
        return Err("report backends are empty, duplicated, or not in canonical order".to_string());
    }
    for receipt in &report.backends {
        let stdout_sha256 = hex::encode(Sha256::digest(receipt.stdout.as_bytes()));
        let stderr_sha256 = hex::encode(Sha256::digest(receipt.stderr.as_bytes()));
        if receipt.stdout_sha256 != stdout_sha256 || receipt.stderr_sha256 != stderr_sha256 {
            return Err(format!(
                "report receipt stream hash mismatch for {}",
                receipt.backend
            ));
        }
    }

    let selected_backends = report
        .backends
        .iter()
        .map(|receipt| receipt.backend.to_string())
        .collect::<Vec<_>>();
    let verdict = oracle_verdict_label(report.canonicalization.semantic_verdict);
    let expected_degraded_receipt = oracle_degraded_receipt_value(report);
    let degraded = expected_degraded_receipt.is_some();
    let source_sha256 = format!("sha256:{}", report.source_sha256);
    let manifest_expectations = [
        ("case_id", serde_json::json!(report.case_id)),
        ("source_sha256", serde_json::json!(source_sha256)),
        ("semantic_verdict", serde_json::json!(verdict)),
        (
            "divergence_count",
            serde_json::json!(report.divergence_taxonomy.findings.len()),
        ),
        ("degraded", serde_json::json!(degraded)),
        ("selected_backends", serde_json::json!(selected_backends)),
        (
            "generated_unix_ns",
            serde_json::to_value(report.generated_unix_ns)
                .map_err(|error| format!("failed to encode report timestamp: {error}"))?,
        ),
        (
            "host",
            serde_json::json!({
                "os": report.host.os,
                "arch": report.host.arch,
                "franken_engine_version": report.host.franken_engine_version,
            }),
        ),
        (
            "validation",
            serde_json::json!({
                "command": "frankenctl oracle report <bundle-dir>",
                "exit_codes": "0 consensus | 3 divergence | 4 insufficient-data/degraded",
            }),
        ),
    ];
    for (field, expected) in manifest_expectations {
        if manifest.get(field) != Some(&expected) {
            return Err(format!("manifest `{field}` does not match verified report"));
        }
    }

    let lock_expected = oracle_repro_lock_value(report);
    if lock != &lock_expected {
        return Err("repro.lock does not match the verified report contract".to_string());
    }

    if degraded_receipt != expected_degraded_receipt.as_ref() {
        return Err(
            "degraded receipt presence or contents do not match the verified report".to_string(),
        );
    }
    Ok(())
}

fn validate_oracle_bundle_stored_verdict(
    manifest: &serde_json::Map<String, serde_json::Value>,
    lock: &serde_json::Value,
    stored_report: &serde_json::Value,
) -> Result<(), String> {
    // Preserve the literal assertion carried by report.json before typed
    // deserialization migrates canonicalization v1 to the effective v2
    // verdict. Otherwise a re-authored manifest/lock could assert the migrated
    // value while its documented JSON pointer still names a different stored
    // value.
    let stored_verdict = stored_report
        .pointer("/canonicalization/semantic_verdict")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "stored report is missing canonicalization.semantic_verdict".to_string())?;
    let manifest_verdict = manifest
        .get("semantic_verdict")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manifest is missing string `semantic_verdict`".to_string())?;
    if manifest_verdict != stored_verdict {
        return Err(
            "manifest semantic_verdict does not match the literal stored report verdict"
                .to_string(),
        );
    }

    let lock_verdict = lock
        .pointer("/verification/expected_verdict")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "repro.lock is missing verification.expected_verdict".to_string())?;
    if lock_verdict != stored_verdict {
        return Err(
            "repro.lock expected_verdict does not match the literal stored report verdict"
                .to_string(),
        );
    }
    let assertion = lock
        .get("expected_outputs")
        .and_then(serde_json::Value::as_array)
        .and_then(|outputs| {
            outputs.iter().find(|output| {
                output.get("kind").and_then(serde_json::Value::as_str) == Some("semantic_verdict")
            })
        })
        .ok_or_else(|| "repro.lock is missing the semantic_verdict assertion".to_string())?;
    if assertion.get("path").and_then(serde_json::Value::as_str)
        != Some("report.json#canonicalization.semantic_verdict")
        || assertion.get("value").and_then(serde_json::Value::as_str) != Some(stored_verdict)
    {
        return Err(
            "repro.lock semantic_verdict assertion does not match its literal report.json path"
                .to_string(),
        );
    }
    Ok(())
}

fn execute_oracle_report(args: OracleReportArgs) -> Result<i32, String> {
    let (dir, _) = resolve_oracle_bundle(&args.bundle)?;
    let dir_handle = open_oracle_bundle_dir(&dir)?;

    let manifest_bytes = read_oracle_bundle_file(&dir_handle, "manifest.json", "manifest")?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| format!("failed to parse bundle manifest.json: {error}"))?;
    let manifest_obj = manifest.as_object().ok_or_else(|| {
        format!(
            "manifest `{}/manifest.json` is not a JSON object",
            dir.display()
        )
    })?;

    let artifacts = validate_oracle_bundle_manifest(manifest_obj)?;

    // Open each exact schema-v1 artifact once through the pinned directory fd,
    // retain its bytes, and use those same bytes for hashing and parsing.
    let mut artifact_bytes = BTreeMap::new();
    for (label, entry) in artifacts {
        let rel = entry
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("artifact `{label}` is missing a `path`"))?;
        let expected = entry
            .get("sha256")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("artifact `{label}` is missing a `sha256`"))?;
        let bytes = read_oracle_bundle_file(&dir_handle, rel, label)?;
        let actual = sha256_prefixed(&bytes);
        if actual != expected {
            return Err(format!(
                "bundle integrity failure: `{rel}` sha256 {actual} != manifest {expected}"
            ));
        }
        artifact_bytes.insert(label.as_str(), bytes);
    }

    // Integrity: recompute the manifest's own content address.
    let expected_id = manifest_obj
        .get("bundle_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "manifest is missing required `bundle_id`".to_string())?;
    let mut preimage = manifest.clone();
    if let Some(object) = preimage.as_object_mut() {
        object.remove("bundle_id");
    }
    let actual_id = sha256_prefixed(oracle_canonical_json_bytes(&preimage).as_bytes());
    if actual_id != expected_id {
        return Err(format!(
            "bundle integrity failure: recomputed bundle_id {actual_id} != manifest {expected_id}"
        ));
    }

    let report_bytes = artifact_bytes
        .get("report")
        .ok_or_else(|| "verified report bytes are missing".to_string())?;
    let stored_report: serde_json::Value = serde_json::from_slice(report_bytes)
        .map_err(|error| format!("failed to parse verified report.json: {error}"))?;
    let report: DifferentialOracleReport = serde_json::from_slice(report_bytes)
        .map_err(|error| format!("failed to parse verified report.json: {error}"))?;
    let lock: serde_json::Value = serde_json::from_slice(
        artifact_bytes
            .get("lock")
            .ok_or_else(|| "verified repro.lock bytes are missing".to_string())?,
    )
    .map_err(|error| format!("failed to parse verified repro.lock: {error}"))?;
    let degraded_receipt = artifact_bytes
        .get("degraded_receipt")
        .map(|bytes| {
            serde_json::from_slice::<serde_json::Value>(bytes)
                .map_err(|error| format!("failed to parse verified degraded receipt: {error}"))
        })
        .transpose()?;
    validate_oracle_bundle_stored_verdict(manifest_obj, &lock, &stored_report)?;
    validate_oracle_bundle_semantics(manifest_obj, &lock, degraded_receipt.as_ref(), &report)?;

    let degradations = oracle_external_degradations(&report);
    let degraded = !degradations.is_empty();
    let exit_code = oracle_exit_for_report(&report, degraded);

    match args.format {
        CheckOutputFormat::Json => {
            let bundle_id = manifest_obj
                .get("bundle_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            let payload = serde_json::json!({
                "schema_version": ORACLE_RUN_SUMMARY_SCHEMA_VERSION,
                "bundle_dir": dir.display().to_string(),
                "bundle_id": bundle_id,
                "integrity": "verified",
                "taxonomy_provenance": "recomputed_from_receipts_without_live_authority",
                "case_id": report.case_id,
                "semantic_verdict": oracle_verdict_label(report.canonicalization.semantic_verdict),
                "divergence_count": report.divergence_taxonomy.findings.len(),
                "degraded": degraded,
                "exit_code": exit_code,
                "backends": serde_json::to_value(&report.backends).unwrap_or(serde_json::Value::Null),
                "divergences": serde_json::to_value(&report.divergence_taxonomy.findings)
                    .unwrap_or(serde_json::Value::Null),
            });
            print_json(&payload)?;
        }
        CheckOutputFormat::Human => {
            let mut lines = vec![
                format!(
                    "oracle bundle: {}",
                    escape_oracle_human_text(&dir.display().to_string())
                ),
                "  integrity: verified (sha256 artifacts + bundle_id)".to_string(),
                "  taxonomy: recomputed from receipts; stored classes and waivers are non-authoritative".to_string(),
            ];
            lines.push(render_oracle_run_human(&report, None, degraded, exit_code));
            println!("{}", lines.join("\n"));
        }
    }
    Ok(exit_code)
}

fn execute_react(args: ReactArgs) -> Result<i32, String> {
    match args {
        ReactArgs::Compile(args) => execute_react_compile(args),
        ReactArgs::Build(args) => execute_react_build(args),
        ReactArgs::Doctor(args) => execute_react_doctor(args),
        ReactArgs::Contract(args) => execute_react_contract(args),
    }
}

fn execute_react_compile(args: ReactCompileArgs) -> Result<i32, String> {
    if !args.input.is_file() {
        return Err(format!(
            "react compile requires an existing --input <path> (missing `{}`)",
            args.input.display()
        ));
    }
    let source = fs::read_to_string(&args.input).map_err(|error| {
        format!(
            "failed to read React input `{}`: {error}",
            args.input.display()
        )
    })?;
    let contract = parse_react_capability_contract()?;
    let row = select_react_compile_row(&contract, args.source_form, args.runtime_mode)?;
    let mut output = build_react_cli_report(
        &args.trace_id,
        &args.decision_id,
        &args.policy_id,
        "react-compile",
        ReactCliRequest {
            input_path: args.input.display().to_string(),
            source_form: Some(args.source_form.as_str().to_string()),
            runtime_mode: args.runtime_mode.map(|mode| mode.as_str().to_string()),
            build_target: None,
        },
        row,
        args.out.as_ref(),
    );
    if output.shipped {
        let language = react_pipeline_language(args.source_form)?;
        let mut config = react_compile_config(
            args.source_form,
            args.runtime_mode,
            args.build_mode,
            args.sourcemap,
        );
        config.lowering_config.source_file = Some(args.input.display().to_string());
        output.compilation = Some(match args.source_form {
            ReactSourceForm::JsxFragment => {
                let result = compile_react_source(&source, language, &config).map_err(|error| {
                    format!(
                        "react compile failed for `{}`: {error}",
                        args.input.display()
                    )
                })?;
                let evidence =
                    generate_compilation_evidence(&result, &config, language).map_err(|error| {
                        format!("react compile evidence generation failed: {error}")
                    })?;
                build_react_cli_compilation_output(
                    &result.generated_code,
                    result.source_map.as_deref(),
                    &result.metadata,
                    &evidence,
                    language,
                    args.runtime_mode,
                )
            }
            ReactSourceForm::Jsx | ReactSourceForm::Tsx => {
                let result = compile_react_module(&source, language, &config).map_err(|error| {
                    format!(
                        "react compile failed for `{}`: {error}",
                        args.input.display()
                    )
                })?;
                let evidence = generate_module_compilation_evidence(&result, &config, language)
                    .map_err(|error| {
                        format!("react compile evidence generation failed: {error}")
                    })?;
                build_react_cli_compilation_output(
                    &result.generated_code,
                    result.source_map.as_deref(),
                    &result.metadata,
                    &evidence,
                    language,
                    args.runtime_mode,
                )
            }
        });
    }

    if let Some(path) = &args.out {
        write_json_file(path, &output)?;
    }
    print_json(&output)?;
    if output.blocked { Ok(25) } else { Ok(0) }
}

fn execute_react_build(args: ReactBuildArgs) -> Result<i32, String> {
    if !args.entry.exists() {
        return Err(format!(
            "react build requires an existing --entry <path> (missing `{}`)",
            args.entry.display()
        ));
    }
    let contract = parse_react_capability_contract()?;
    let row = select_react_build_row(&contract, args.target)?;
    let mut output = build_react_cli_report(
        &args.trace_id,
        &args.decision_id,
        &args.policy_id,
        "react-build",
        ReactCliRequest {
            input_path: args.entry.display().to_string(),
            source_form: None,
            runtime_mode: None,
            build_target: Some(args.target.as_str().to_string()),
        },
        row,
        args.out.as_ref(),
    );

    if output.shipped || row.support_status == "gated_preview" {
        let mut compile =
            react_compile_config(ReactSourceForm::Jsx, Some(args.runtime_mode), None, true);
        compile.generate_source_maps = true;
        let config = ReactClientBuildConfig {
            project_root: args.root.unwrap_or_else(|| {
                args.entry
                    .parent()
                    .filter(|path| !path.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf()
            }),
            entry: args.entry,
            externals: args.externals,
            compile,
            ..ReactClientBuildConfig::default()
        };
        match args.target {
            ReactBuildTarget::Client => {
                let build = build_react_client(&config)
                    .map_err(|error| format!("react client build failed: {error}"))?;
                if let Some(out_dir) = &args.out_dir {
                    output.build_directory = Some(
                        publish_react_client_build(&build, out_dir)?
                            .display()
                            .to_string(),
                    );
                }
                output.diagnostic.message = format!(
                    "Built {} ES modules; entry `{}`. This is the bounded client-build preview; external runtime providers are declared in the import map.",
                    build.modules.len(),
                    build.entry_asset,
                );
                output.build = Some(build);
            }
            ReactBuildTarget::Ssr => {
                let build = build_react_ssr(&config)
                    .map_err(|error| format!("react ssr build failed: {error}"))?;
                if let Some(out_dir) = &args.out_dir {
                    output.build_directory = Some(
                        publish_react_ssr_build(&build, out_dir)?
                            .display()
                            .to_string(),
                    );
                }
                output.diagnostic.message = format!(
                    "Built {} ES modules and rendered {} SSR HTML bytes ({} element(s), root={}); entry `{}`. This is the bounded synchronous SSR-build preview.",
                    build.modules.len(),
                    build.rendered_html.len(),
                    build.rendered_element_count,
                    build.rendered_root_kind,
                    build.entry_asset,
                );
                output.ssr_build = Some(build);
            }
            ReactBuildTarget::Hydration => {
                let build = build_react_hydration(&config)
                    .map_err(|error| format!("react hydration build failed: {error}"))?;
                if let Some(out_dir) = &args.out_dir {
                    output.build_directory = Some(
                        publish_react_hydration_build(&build, out_dir)?
                            .display()
                            .to_string(),
                    );
                }
                output.diagnostic.message = format!(
                    "Built {} paired client/SSR ES modules with hydration handoff `{}` ({} SSR HTML bytes); entry `{}`. This is the bounded hydration-build preview.",
                    build.client.modules.len(),
                    build.hydration_hash.to_hex(),
                    build.ssr.rendered_html.len(),
                    build.entry_asset,
                );
                output.hydration_build = Some(build);
            }
        }
        output.request.runtime_mode = Some(args.runtime_mode.as_str().to_string());
        output.blocked = false;
        output.diagnostic.error_code = "OK".to_string();
        output.diagnostic.fallback_mode = "execute_native_react_pipeline".to_string();
        output.diagnostic.claim_language_state = row.support_status.clone();
        output.diagnostic.waiver_required = false;
        output.diagnostic.max_waiver_age_hours = 0;
    }

    if let Some(path) = &args.out {
        write_json_file(path, &output)?;
    }
    print_json(&output)?;
    if output.blocked { Ok(25) } else { Ok(0) }
}

fn collect_react_module_assets(
    modules: &[frankenengine_engine::react_client_build::ReactClientModuleAsset],
    entry_asset: &str,
) -> Result<BTreeMap<PathBuf, Vec<u8>>, String> {
    let mut assets = BTreeMap::<PathBuf, Vec<u8>>::new();
    for module in modules {
        let path = PathBuf::from(&module.asset_path);
        if path
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
            || path.as_os_str().is_empty()
        {
            return Err(format!(
                "invalid React output asset path `{}`",
                path.display()
            ));
        }
        if ContentHash::compute(module.code.as_bytes()) != module.output_hash {
            return Err(format!(
                "React output hash mismatch for `{}`",
                path.display()
            ));
        }
        if assets
            .insert(path.clone(), module.code.as_bytes().to_vec())
            .is_some()
        {
            return Err(format!("duplicate React output asset `{}`", path.display()));
        }
        if let Some(source_map) = &module.source_map {
            let map_path = PathBuf::from(format!("{}.map", module.asset_path));
            if assets
                .insert(map_path.clone(), source_map.as_bytes().to_vec())
                .is_some()
            {
                return Err(format!(
                    "duplicate React source map `{}`",
                    map_path.display()
                ));
            }
        }
    }
    if !assets.contains_key(Path::new(entry_asset)) {
        return Err("React build entry is not present in its assets".to_string());
    }
    Ok(assets)
}

fn publish_react_assets_atomically(
    assets: &BTreeMap<PathBuf, Vec<u8>>,
    out_dir: &Path,
    content_hash_hex: &str,
) -> Result<PathBuf, String> {
    fs::create_dir_all(out_dir).map_err(|error| {
        format!(
            "failed to create React output directory `{}`: {error}",
            out_dir.display()
        )
    })?;
    let destination = out_dir.join(content_hash_hex);
    match fs::symlink_metadata(&destination) {
        Ok(_) => {
            verify_react_client_assets(&destination, assets)?;
            return Ok(destination);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("failed to inspect React output: {error}")),
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("failed to allocate React staging directory: {error}"))?
        .as_nanos();
    let staging = out_dir.join(format!(".react-build-{}-{nonce}", std::process::id()));
    fs::create_dir(&staging).map_err(|error| {
        format!(
            "failed to create React staging directory `{}`: {error}",
            staging.display()
        )
    })?;
    for (relative, bytes) in assets {
        let path = staging.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                format!(
                    "failed to prepare React asset directory `{}`: {error}",
                    parent.display()
                )
            })?;
        }
        // create_new is intentional: a source asset must never overwrite a map
        // or any other already prepared file, even if the graph is malformed.
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|error| {
                format!("failed to create React asset `{}`: {error}", path.display())
            })?;
        std::io::Write::write_all(&mut file, bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| {
                format!("failed to write React asset `{}`: {error}", path.display())
            })?;
    }
    if let Err(error) = fs::rename(&staging, &destination) {
        // Concurrent identical builds may publish first. Accept only their
        // exact bytes; a corrupt or unrelated directory stays untouched.
        verify_react_client_assets(&destination, assets).map_err(|verification| {
            format!("failed to publish React build: {error}; {verification}")
        })?;
    }
    Ok(destination)
}

/// Publish a complete build under its content identity. Preparing the entire
/// directory before renaming it keeps a failed build from becoming a runnable
/// partial application and never replaces a previous build's assets.
fn publish_react_client_build(build: &ReactClientBuild, out_dir: &Path) -> Result<PathBuf, String> {
    build
        .verify_integrity()
        .map_err(|error| format!("invalid React build: {error}"))?;
    let mut assets = collect_react_module_assets(&build.modules, &build.entry_asset)?;
    let import_map = serde_json::to_string_pretty(&serde_json::json!({
        "imports": build.import_map,
    }))
    .map_err(|error| format!("failed to serialize React import map: {error}"))?;
    // An import URL can contain HTML delimiters. JSON escaping alone does not
    // stop </script> from ending the HTML raw-text element.
    let inline_map = import_map
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e");
    let entry_url = build
        .entry_asset
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let index = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>FrankenEngine React app</title>\n<script type=\"importmap\">{inline_map}</script>\n</head>\n<body>\n<div id=\"root\"></div>\n<script type=\"module\" src=\"./{entry_url}\"></script>\n</body>\n</html>\n"
    );
    for (name, content) in [("import-map.json", import_map), ("index.html", index)] {
        if assets
            .insert(PathBuf::from(name), content.into_bytes())
            .is_some()
        {
            return Err(format!(
                "React module collides with reserved asset `{name}`"
            ));
        }
    }
    publish_react_assets_atomically(&assets, out_dir, &build.graph_hash.to_hex())
}

/// Publish a content-addressed SSR build: compiled server ESM modules,
/// source maps, `ssr-output.html`, and `ssr-manifest.json`.
fn publish_react_ssr_build(build: &ReactSsrBuild, out_dir: &Path) -> Result<PathBuf, String> {
    build
        .verify_integrity()
        .map_err(|error| format!("invalid React SSR build: {error}"))?;
    let mut assets = collect_react_module_assets(&build.modules, &build.entry_asset)?;
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": build.schema_version,
        "entry_asset": build.entry_asset,
        "config_hash": build.config_hash.to_hex(),
        "graph_hash": build.graph_hash.to_hex(),
        "html_hash": build.html_hash.to_hex(),
        "rendered_root_kind": build.rendered_root_kind,
        "rendered_element_count": build.rendered_element_count,
        "runtime_builtins": build.runtime_builtins,
        "module_count": build.modules.len(),
    }))
    .map_err(|error| format!("failed to serialize React SSR manifest: {error}"))?;
    for (name, content) in [
        ("ssr-output.html", build.rendered_html.clone()),
        ("ssr-manifest.json", manifest),
    ] {
        if assets
            .insert(PathBuf::from(name), content.into_bytes())
            .is_some()
        {
            return Err(format!(
                "React SSR module collides with reserved asset `{name}`"
            ));
        }
    }
    publish_react_assets_atomically(&assets, out_dir, &build.graph_hash.to_hex())
}

/// Publish a content-addressed hydration handoff build: compiled client ESM
/// modules, source maps, `import-map.json`, `index.html` (with embedded SSR
/// HTML and hydration payload), `hydration-bootstrap.mjs`, `ssr-output.html`,
/// and `hydration-manifest.json`.
fn publish_react_hydration_build(
    build: &ReactHydrationBuild,
    out_dir: &Path,
) -> Result<PathBuf, String> {
    build
        .verify_integrity()
        .map_err(|error| format!("invalid React hydration build: {error}"))?;
    let mut assets = collect_react_module_assets(&build.client.modules, &build.entry_asset)?;
    let import_map = serde_json::to_string_pretty(&serde_json::json!({
        "imports": build.client.import_map,
    }))
    .map_err(|error| format!("failed to serialize React hydration import map: {error}"))?;
    let manifest = serde_json::to_string_pretty(&serde_json::json!({
        "schema_version": build.schema_version,
        "container_id": build.container_id,
        "entry_asset": build.entry_asset,
        "bootstrap_asset": build.bootstrap_asset,
        "client_graph_hash": build.client_graph_hash.to_hex(),
        "ssr_graph_hash": build.ssr_graph_hash.to_hex(),
        "html_hash": build.html_hash.to_hex(),
        "bootstrap_hash": build.bootstrap_hash.to_hex(),
        "index_html_hash": build.index_html_hash.to_hex(),
        "hydration_hash": build.hydration_hash.to_hex(),
        "module_count": build.client.modules.len(),
        "rendered_root_kind": build.ssr.rendered_root_kind,
        "rendered_element_count": build.ssr.rendered_element_count,
    }))
    .map_err(|error| format!("failed to serialize React hydration manifest: {error}"))?;
    for (name, content) in [
        ("import-map.json", import_map),
        ("index.html", build.index_html.clone()),
        (build.bootstrap_asset.as_str(), build.bootstrap_code.clone()),
        ("ssr-output.html", build.ssr.rendered_html.clone()),
        ("hydration-manifest.json", manifest),
    ] {
        if assets
            .insert(PathBuf::from(name), content.into_bytes())
            .is_some()
        {
            return Err(format!(
                "React hydration module collides with reserved asset `{name}`"
            ));
        }
    }
    publish_react_assets_atomically(&assets, out_dir, &build.hydration_hash.to_hex())
}

fn verify_react_client_assets(
    directory: &Path,
    expected: &BTreeMap<PathBuf, Vec<u8>>,
) -> Result<(), String> {
    let mut pending = vec![PathBuf::new()];
    let mut actual = BTreeSet::new();
    while let Some(relative) = pending.pop() {
        let path = directory.join(&relative);
        let metadata = fs::symlink_metadata(&path).map_err(|error| {
            format!(
                "failed to inspect React asset `{}`: {error}",
                path.display()
            )
        })?;
        if metadata.file_type().is_symlink() {
            return Err(format!(
                "React build asset must not be a symlink: `{}`",
                path.display()
            ));
        }
        if metadata.is_dir() {
            for entry in fs::read_dir(&path)
                .map_err(|error| format!("failed to read React asset directory: {error}"))?
            {
                let entry =
                    entry.map_err(|error| format!("failed to read React asset: {error}"))?;
                let child = relative.join(entry.file_name());
                if !expected.keys().any(|asset| asset.starts_with(&child)) {
                    return Err(format!(
                        "unexpected file in React build: `{}`",
                        child.display()
                    ));
                }
                pending.push(child);
            }
        } else if metadata.is_file() {
            let bytes = expected
                .get(&relative)
                .ok_or_else(|| format!("unexpected React asset `{}`", relative.display()))?;
            if metadata.len() != bytes.len() as u64
                || fs::read(&path).map_err(|error| {
                    format!("failed to read React asset `{}`: {error}", path.display())
                })? != *bytes
            {
                return Err(format!(
                    "existing React asset does not match this build: `{}`",
                    path.display()
                ));
            }
            actual.insert(relative);
        } else {
            return Err(format!(
                "React build asset is not a regular file: `{}`",
                path.display()
            ));
        }
    }
    if actual.len() != expected.len() {
        return Err(format!(
            "existing React build `{}` is incomplete",
            directory.display()
        ));
    }
    Ok(())
}

fn execute_react_doctor(args: ReactDoctorArgs) -> Result<i32, String> {
    let default_epoch = SecurityEpoch::from_raw(args.current_epoch.unwrap_or(1));
    let (mut catalog, input_catalog_label) = match (&args.catalog, &args.input) {
        (Some(catalog_path), maybe_input) => {
            if !catalog_path.is_file() {
                return Err(format!(
                    "react doctor requires an existing --catalog <path> (missing `{}`)",
                    catalog_path.display()
                ));
            }
            let loaded = load_json_file::<MismatchCatalog>(catalog_path)?;
            let label = match maybe_input {
                Some(input_path) => format!("{}+{}", catalog_path.display(), input_path.display()),
                None => catalog_path.display().to_string(),
            };
            (loaded, label)
        }
        (None, Some(input_path)) => (
            MismatchCatalog::new(default_epoch),
            input_path.display().to_string(),
        ),
        (None, None) => {
            return Err("react doctor requires --catalog <path> or --input <file|dir>".to_string());
        }
    };

    if let Some(input_path) = &args.input {
        analyze_react_doctor_input_path(input_path, catalog.epoch, &mut catalog)?;
    }

    let mut config = ReactDoctorConfig {
        min_mismatch_severity: args.min_severity,
        include_resolved: args.include_resolved,
        current_epoch: SecurityEpoch::from_raw(
            args.current_epoch.unwrap_or(catalog.epoch.as_u64()),
        ),
        ..ReactDoctorConfig::default()
    };
    if !args.targets.is_empty() {
        config.focus_targets = args.targets.iter().copied().collect::<BTreeSet<_>>();
    }

    let report = run_react_doctor(&config, catalog.entries())
        .map_err(|error| format!("react doctor failed to assemble report: {error}"))?;
    let preflight = run_react_preflight(&config, catalog.entries())
        .map_err(|error| format!("react doctor failed to evaluate preflight: {error}"))?;
    let support_bundle = build_react_support_bundle(&report)
        .map_err(|error| format!("react doctor failed to build support bundle: {error}"))?;
    let repro_entries = catalog
        .entries()
        .iter()
        .filter(|entry| config.is_entry_relevant(entry))
        .map(|entry| ReactDoctorReproEntry {
            entry_id: entry.entry_id.clone(),
            domain: entry.domain.as_str().to_string(),
            severity: entry.severity.as_str().to_string(),
            target: entry.target.as_str().to_string(),
            remediation_status: entry.remediation.as_str().to_string(),
            reproduction: entry.reproduction.clone(),
            advisory: entry.advisory.clone(),
            verified_epoch: entry.verified_epoch.as_u64(),
            tags: entry.tags.iter().cloned().collect(),
        })
        .collect::<Vec<_>>();
    let repro_index = ReactDoctorReproIndex {
        schema_version: REACT_DOCTOR_REPRO_INDEX_SCHEMA_VERSION.to_string(),
        trace_id: args.trace_id.clone(),
        decision_id: args.decision_id.clone(),
        policy_id: args.policy_id.clone(),
        entry_count: repro_entries.len(),
        entries: repro_entries,
    };
    let output = ReactDoctorCommandOutput {
        schema_version: REACT_DOCTOR_REPORT_SCHEMA_VERSION.to_string(),
        trace_id: args.trace_id,
        decision_id: args.decision_id,
        policy_id: args.policy_id,
        command: "react-doctor".to_string(),
        input_catalog_path: input_catalog_label,
        catalog_schema_version: catalog.schema_version.clone(),
        catalog_bead_id: catalog.bead_id.clone(),
        catalog_policy_id: catalog.policy_id.clone(),
        catalog_hash: catalog.catalog_hash,
        catalog_epoch: catalog.epoch,
        entries_analyzed: catalog.entries().len(),
        blocked: !preflight.passed,
        ready: react_report_is_ready(&report) && preflight.passed,
        report,
        preflight,
        support_bundle,
        support_repro_index: repro_index,
        output: args.out.as_ref().map(|path| path.display().to_string()),
        observability_mode: default_capture_observability_mode(),
    };

    if let Some(path) = &args.out {
        write_json_file(path, &output)?;
    }
    if args.summary {
        println!("{}", render_react_doctor_summary(&output));
    } else {
        print_json(&output)?;
    }
    if output.blocked { Ok(25) } else { Ok(0) }
}

fn collect_react_doctor_sources(root: &Path, out: &mut BTreeSet<PathBuf>) -> Result<(), String> {
    if root.is_file() {
        out.insert(root.to_path_buf());
        return Ok(());
    }
    if !root.is_dir() {
        return Err(format!(
            "react doctor --input `{}` does not exist",
            root.display()
        ));
    }
    for entry in fs::read_dir(root)
        .map_err(|err| format!("failed to read directory `{}`: {err}", root.display()))?
    {
        let entry = entry.map_err(|err| format!("failed to read directory entry: {err}"))?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "node_modules" || n.starts_with('.'))
        {
            continue;
        }
        let ft = entry
            .file_type()
            .map_err(|err| format!("failed to inspect `{}`: {err}", path.display()))?;
        if ft.is_dir() {
            collect_react_doctor_sources(&path, out)?;
        } else if ft.is_file()
            && matches!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("jsx" | "tsx" | "js" | "ts" | "mjs" | "mts" | "cjs" | "cts")
            )
        {
            out.insert(path);
        }
    }
    Ok(())
}

fn analyze_react_doctor_input_path(
    input_path: &Path,
    epoch: SecurityEpoch,
    catalog: &mut MismatchCatalog,
) -> Result<(), String> {
    if !input_path.exists() {
        return Err(format!(
            "react doctor requires an existing --input <file|dir> (missing `{}`)",
            input_path.display()
        ));
    }
    let mut files = BTreeSet::new();
    collect_react_doctor_sources(input_path, &mut files)?;
    for (idx, file_path) in files.iter().enumerate() {
        let source = fs::read_to_string(file_path).map_err(|err| {
            format!(
                "failed to read React source `{}`: {err}",
                file_path.display()
            )
        })?;
        let ext = file_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("jsx");
        let (source_form, language) = match ext {
            "tsx" | "ts" | "mts" | "cts" => (ReactSourceForm::Tsx, ReactPipelineInputLanguage::Tsx),
            _ => (ReactSourceForm::Jsx, ReactPipelineInputLanguage::Jsx),
        };
        let mut config = react_compile_config(
            source_form,
            Some(ReactRuntimeMode::JsxDev),
            Some(ReactBuildMode::Development),
            true,
        );
        config.lowering_config.source_file = Some(file_path.display().to_string());

        let mut hazards = ReactDoctorSourceHazards::default();
        match compile_react_module(&source, language, &config) {
            Ok(compiled) => {
                // Inspect the same normalized TS / lowered JSX program that
                // the compiler validated. Source text searches mistake prose
                // for code and let one unrelated effect hide an entire file.
                let tree = CanonicalEs2020Parser
                    .parse_with_options(
                        compiled.generated_code.as_str(),
                        ParseGoal::Module,
                        &ParserOptions::default(),
                    )
                    .map_err(|error| {
                        format!(
                            "failed to analyze compiled React source `{}`: {error}",
                            file_path.display()
                        )
                    })?;
                hazards = ReactDoctorSourceAnalysis::analyze(&tree);
                hazards.nondeterministic_render &= compiled.jsx_elements > 0;
                for (diag_idx, diag) in compiled.diagnostics.iter().enumerate() {
                    let severity = match diag.severity {
                        LoweringDiagnosticSeverity::Info => continue,
                        LoweringDiagnosticSeverity::Warning => ReactMismatchSeverity::Warning,
                        LoweringDiagnosticSeverity::Error => ReactMismatchSeverity::Error,
                    };
                    let entry_id = format!("ast-compile-diag-{idx}-{diag_idx}");
                    let _ = catalog.add_entry(MismatchEntry {
                        entry_id: entry_id.clone(),
                        domain: MismatchDomain::Diagnostics,
                        severity,
                        target: ReactComparisonTarget::NodeJs,
                        summary: format!("{}: {}", file_path.display(), diag.message),
                        expected_behavior: "Clean React JSX/TSX lowering without diagnostic warnings"
                            .to_string(),
                        actual_behavior: diag.message.clone(),
                        reproduction: format!(
                            "frankenctl react compile --input {} --source-form {} --runtime jsx-dev --sourcemap",
                            file_path.display(),
                            source_form.as_str()
                        ),
                        remediation: ReactRemediationStatus::Workaround,
                        advisory: format!("Diagnostic code `{}` surfaced during native JSX lowering.", diag.code),
                        react_version_range: ">=18".to_string(),
                        evidence_hash: ContentHash::compute(entry_id.as_bytes()),
                        detected_epoch: epoch,
                        verified_epoch: epoch,
                        tags: BTreeSet::from([
                            "react".to_string(),
                            "jsx-lowering".to_string(),
                            diag.code.code_str().to_string(),
                        ]),
                    });
                }
            }
            Err(compile_err) => {
                let entry_id = format!("ast-compile-error-{idx}");
                let _ = catalog.add_entry(MismatchEntry {
                    entry_id: entry_id.clone(),
                    domain: MismatchDomain::CompileOutput,
                    severity: ReactMismatchSeverity::Error,
                    target: ReactComparisonTarget::NodeJs,
                    summary: format!(
                        "React compile/parse failure in `{}`: {compile_err}",
                        file_path.display()
                    ),
                    expected_behavior: "Valid JSX/TSX module compiling cleanly under jsx-dev"
                        .to_string(),
                    actual_behavior: compile_err.to_string(),
                    reproduction: format!(
                        "frankenctl react compile --input {} --source-form {} --runtime jsx-dev",
                        file_path.display(),
                        source_form.as_str()
                    ),
                    remediation: ReactRemediationStatus::None,
                    advisory: "Fix syntax or unsupported JSX/TSX construct before building."
                        .to_string(),
                    react_version_range: ">=18".to_string(),
                    evidence_hash: ContentHash::compute(source.as_bytes()),
                    detected_epoch: epoch,
                    verified_epoch: epoch,
                    tags: BTreeSet::from(["react".to_string(), "compile-error".to_string()]),
                });
            }
        }

        if hazards.browser_global {
            let entry_id = format!("ast-ssr-dom-boundary-{idx}");
            let _ = catalog.add_entry(MismatchEntry {
                entry_id: entry_id.clone(),
                domain: MismatchDomain::ServerSideRender,
                severity: ReactMismatchSeverity::Error,
                target: ReactComparisonTarget::NodeJs,
                summary: format!(
                    "Potential SSR browser-global access in `{}` outside a recognized effect or availability guard",
                    file_path.display()
                ),
                expected_behavior:
                    "Render body must remain pure of window/document/localStorage for SSR parity"
                        .to_string(),
                actual_behavior:
                    "Browser-global expression outside a React effect callback or the matching typeof-guarded branch"
                        .to_string(),
                reproduction: format!("frankenctl react doctor --input {}", file_path.display()),
                remediation: ReactRemediationStatus::Workaround,
                advisory:
                    "Move browser global reads into useEffect or guard with `typeof window !== 'undefined'`."
                        .to_string(),
                react_version_range: ">=18".to_string(),
                evidence_hash: ContentHash::compute(source.as_bytes()),
                detected_epoch: epoch,
                verified_epoch: epoch,
                tags: BTreeSet::from(["react".to_string(), "ssr".to_string(), "dom".to_string()]),
            });
        }

        if hazards.nondeterministic_render {
            let entry_id = format!("ast-hydration-nondet-{idx}");
            let _ = catalog.add_entry(MismatchEntry {
                entry_id: entry_id.clone(),
                domain: MismatchDomain::ClientEntry,
                severity: ReactMismatchSeverity::Error,
                target: ReactComparisonTarget::NodeJs,
                summary: format!(
                    "Potential hydration mismatch from a clock or PRNG call in `{}` outside a React effect callback",
                    file_path.display()
                ),
                expected_behavior:
                    "Deterministic server/client initial render output across hydration boundary"
                        .to_string(),
                actual_behavior:
                    "Date.now or Math.random call observed in the JSX module AST outside a recognized deferred effect"
                        .to_string(),
                reproduction: format!("frankenctl react doctor --input {}", file_path.display()),
                remediation: ReactRemediationStatus::Workaround,
                advisory:
                    "Pass deterministic props/seeds or defer clock/random values to a post-mount useEffect."
                        .to_string(),
                react_version_range: ">=18".to_string(),
                evidence_hash: ContentHash::compute(source.as_bytes()),
                detected_epoch: epoch,
                verified_epoch: epoch,
                tags: BTreeSet::from([
                    "react".to_string(),
                    "hydration".to_string(),
                    "nondeterminism".to_string(),
                ]),
            });
        }

        if matches!(ext, "cjs" | "cts") || hazards.common_js {
            let entry_id = format!("ast-cjs-module-graph-{idx}");
            let _ = catalog.add_entry(MismatchEntry {
                entry_id: entry_id.clone(),
                domain: MismatchDomain::ModuleGraph,
                severity: ReactMismatchSeverity::Warning,
                target: ReactComparisonTarget::NodeJs,
                summary: format!(
                    "CommonJS construct in `{}` is rejected by the native React ES-module client builder",
                    file_path.display()
                ),
                expected_behavior: "Static ES-module imports/exports for React client builds"
                    .to_string(),
                actual_behavior: "CommonJS require/module.exports detected".to_string(),
                reproduction: format!(
                    "frankenctl react build --entry {} --target client",
                    file_path.display()
                ),
                remediation: ReactRemediationStatus::Workaround,
                advisory: "Convert React component modules to ESM (`import`/`export`) and map external runtime providers via `--external`."
                    .to_string(),
                react_version_range: ">=18".to_string(),
                evidence_hash: ContentHash::compute(source.as_bytes()),
                detected_epoch: epoch,
                verified_epoch: epoch,
                tags: BTreeSet::from(["react".to_string(), "cjs".to_string(), "esm".to_string()]),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReactDoctorSourceHazards {
    browser_global: bool,
    nondeterministic_render: bool,
    common_js: bool,
}

#[derive(Clone, Copy)]
enum ReactDoctorBinding {
    Local,
    Effect,
    ReactNamespace,
}

#[derive(Clone, Copy, Default)]
struct ReactDoctorExpressionContext {
    available_browser_globals: u8,
    deferred: bool,
}

/// A conservative source diagnostic, not a whole-program execution proof.
/// Only an imported React effect's inline callback is known to be deferred;
/// dependency expressions and other callbacks still receive normal analysis.
/// Availability facts belong to their control-flow branch, never to a file.
#[derive(Default)]
struct ReactDoctorSourceAnalysis {
    hazards: ReactDoctorSourceHazards,
    scopes: Vec<BTreeMap<String, ReactDoctorBinding>>,
    // AST nodes have one lexical owner and remain borrowed for this analysis.
    // Addresses are identity keys only; no pointer is ever dereferenced.
    // Memoization keeps flat logical chains linear rather than repeatedly
    // rediscovering every preceding guard at each short-circuit expression.
    guard_cache: std::cell::RefCell<BTreeMap<*const ast::Expression, (u8, u8)>>,
}

impl ReactDoctorSourceAnalysis {
    fn analyze(tree: &ast::SyntaxTree) -> ReactDoctorSourceHazards {
        let mut analysis = Self::default();
        let mut scope = BTreeMap::new();
        for statement in &tree.body {
            Self::hoisted_vars(statement, &mut scope);
        }
        analysis.scopes.push(scope);
        analysis.body(&tree.body, ReactDoctorExpressionContext::default());
        analysis.hazards
    }

    fn binding(&self, name: &str) -> Option<ReactDoctorBinding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name).copied())
    }

    fn bind_pattern(
        pattern: &ast::BindingPattern,
        scope: &mut BTreeMap<String, ReactDoctorBinding>,
    ) {
        for name in pattern.binding_names() {
            scope.insert(name.to_string(), ReactDoctorBinding::Local);
        }
    }

    fn statement_bindings(
        statement: &ast::Statement,
        scope: &mut BTreeMap<String, ReactDoctorBinding>,
    ) {
        use ast::{ImportClause, Statement};
        match statement {
            Statement::VariableDeclaration(declaration) => {
                for declarator in &declaration.declarations {
                    Self::bind_pattern(&declarator.pattern, scope);
                }
            }
            Statement::FunctionDeclaration(function) => {
                if let Some(name) = &function.name {
                    scope.insert(name.clone(), ReactDoctorBinding::Local);
                }
            }
            Statement::ClassDeclaration(class) => {
                if let Some(name) = &class.name {
                    scope.insert(name.clone(), ReactDoctorBinding::Local);
                }
            }
            Statement::Import(import) => {
                for name in import.clause.binding_names() {
                    scope.insert(name.to_string(), ReactDoctorBinding::Local);
                }
                if import.source.as_str() != Some("react") {
                    return;
                }
                match &import.clause {
                    ImportClause::Default { local } | ImportClause::Namespace { local } => {
                        scope.insert(local.clone(), ReactDoctorBinding::ReactNamespace);
                    }
                    ImportClause::DefaultAndNamespace { default, namespace } => {
                        for name in [default, namespace] {
                            scope.insert(name.clone(), ReactDoctorBinding::ReactNamespace);
                        }
                    }
                    ImportClause::Named { specifiers }
                    | ImportClause::DefaultAndNamed { specifiers, .. } => {
                        if let ImportClause::DefaultAndNamed { default, .. } = &import.clause {
                            scope.insert(default.clone(), ReactDoctorBinding::ReactNamespace);
                        }
                        for specifier in specifiers {
                            if matches!(
                                specifier.import_name.as_str(),
                                "useEffect" | "useLayoutEffect"
                            ) {
                                scope.insert(
                                    specifier.local_name.clone(),
                                    ReactDoctorBinding::Effect,
                                );
                            }
                        }
                    }
                    ImportClause::SideEffect => {}
                }
            }
            _ => {}
        }
    }

    // var declarations are function-scoped even inside a nested branch.
    // Do not descend into nested function or class execution contexts.
    fn hoisted_vars(statement: &ast::Statement, scope: &mut BTreeMap<String, ReactDoctorBinding>) {
        use ast::{Statement, VariableDeclarationKind};
        match statement {
            Statement::VariableDeclaration(declaration)
                if declaration.kind == VariableDeclarationKind::Var =>
            {
                Self::statement_bindings(statement, scope);
            }
            Statement::Block(block) => {
                for statement in &block.body {
                    Self::hoisted_vars(statement, scope);
                }
            }
            Statement::If(statement) => {
                Self::hoisted_vars(&statement.consequent, scope);
                if let Some(alternate) = &statement.alternate {
                    Self::hoisted_vars(alternate, scope);
                }
            }
            Statement::For(statement) => {
                if let Some(init) = &statement.init {
                    Self::hoisted_vars(init, scope);
                }
                Self::hoisted_vars(&statement.body, scope);
            }
            Statement::ForIn(statement) => {
                if statement.binding_kind == Some(VariableDeclarationKind::Var) {
                    Self::bind_pattern(&statement.binding, scope);
                }
                Self::hoisted_vars(&statement.body, scope);
            }
            Statement::ForOf(statement) => {
                if statement.binding_kind == Some(VariableDeclarationKind::Var) {
                    Self::bind_pattern(&statement.binding, scope);
                }
                Self::hoisted_vars(&statement.body, scope);
            }
            Statement::While(statement) => Self::hoisted_vars(&statement.body, scope),
            Statement::DoWhile(statement) => Self::hoisted_vars(&statement.body, scope),
            Statement::With(statement) => Self::hoisted_vars(&statement.body, scope),
            Statement::Labeled(statement) => Self::hoisted_vars(&statement.body, scope),
            Statement::TryCatch(statement) => {
                for statement in &statement.block.body {
                    Self::hoisted_vars(statement, scope);
                }
                if let Some(handler) = &statement.handler {
                    for statement in &handler.body.body {
                        Self::hoisted_vars(statement, scope);
                    }
                }
                if let Some(finalizer) = &statement.finalizer {
                    for statement in &finalizer.body {
                        Self::hoisted_vars(statement, scope);
                    }
                }
            }
            Statement::Switch(statement) => {
                for case in &statement.cases {
                    for statement in &case.consequent {
                        Self::hoisted_vars(statement, scope);
                    }
                }
            }
            _ => {}
        }
    }

    fn body(&mut self, statements: &[ast::Statement], mut context: ReactDoctorExpressionContext) {
        let mut scope = BTreeMap::new();
        for statement in statements {
            Self::statement_bindings(statement, &mut scope);
        }
        self.scopes.push(scope);
        let declaration_context = context;
        for statement in statements {
            // A declaration can be called before its source position. Later
            // early-return guards must not protect its hoisted function body.
            let statement_context = if matches!(statement, ast::Statement::FunctionDeclaration(_)) {
                declaration_context
            } else {
                context
            };
            self.statement(statement, statement_context);
            if let ast::Statement::If(branch) = statement {
                if Self::exits(&branch.consequent) {
                    context = self.guarded(context, &branch.condition, false);
                }
                if branch.alternate.as_deref().is_some_and(Self::exits) {
                    context = self.guarded(context, &branch.condition, true);
                }
            }
        }
        self.scopes.pop();
    }

    fn exits(statement: &ast::Statement) -> bool {
        match statement {
            ast::Statement::Return(_) | ast::Statement::Throw(_) => true,
            ast::Statement::Block(block) => {
                for statement in &block.body {
                    if Self::exits(statement) {
                        return true;
                    }
                    // A break, continue, or nested control transfer can skip a
                    // later return. Only simple preceding statements establish
                    // the early-exit fact without a full control-flow graph.
                    if !matches!(
                        statement,
                        ast::Statement::Expression(_)
                            | ast::Statement::VariableDeclaration(_)
                            | ast::Statement::FunctionDeclaration(_)
                            | ast::Statement::ClassDeclaration(_)
                    ) {
                        return false;
                    }
                }
                false
            }
            ast::Statement::If(branch) => {
                Self::exits(&branch.consequent)
                    && branch.alternate.as_deref().is_some_and(Self::exits)
            }
            _ => false,
        }
    }

    fn function_scope(&mut self, params: &[ast::FunctionParam], name: Option<&str>) {
        let mut scope = BTreeMap::new();
        if let Some(name) = name {
            scope.insert(name.to_string(), ReactDoctorBinding::Local);
        }
        for parameter in params {
            Self::bind_pattern(&parameter.pattern, &mut scope);
        }
        self.scopes.push(scope);
    }

    fn function(
        &mut self,
        params: &[ast::FunctionParam],
        body: &ast::BlockStatement,
        name: Option<&str>,
        context: ReactDoctorExpressionContext,
    ) {
        self.function_scope(params, name);
        for parameter in params {
            self.pattern(&parameter.pattern, context);
        }
        // Default initializers execute in the parameter environment. Body
        // var declarations must not hide globals referenced by those defaults.
        let mut vars = BTreeMap::new();
        for statement in &body.body {
            Self::hoisted_vars(statement, &mut vars);
        }
        self.scopes.push(vars);
        self.body(&body.body, context);
        self.scopes.pop();
        self.scopes.pop();
    }

    fn pattern(&mut self, pattern: &ast::BindingPattern, context: ReactDoctorExpressionContext) {
        use ast::BindingPattern;
        match pattern {
            BindingPattern::Identifier(_) => {}
            BindingPattern::ObjectPattern(properties) => {
                for property in properties {
                    if property.computed {
                        self.expression(&property.key, context);
                    }
                    self.pattern(&property.value, context);
                }
            }
            BindingPattern::ArrayPattern(elements) => {
                for element in elements.iter().flatten() {
                    self.pattern(element, context);
                }
            }
            BindingPattern::Rest(inner) => self.pattern(inner, context),
            BindingPattern::AssignmentPattern { left, right } => {
                self.pattern(left, context);
                self.expression(right, context);
            }
        }
    }

    fn statement(&mut self, statement: &ast::Statement, context: ReactDoctorExpressionContext) {
        use ast::{ExportKind, Statement};
        match statement {
            Statement::Import(_) | Statement::Break(_) | Statement::Continue(_) => {}
            Statement::Export(export) => {
                if let ExportKind::Default(expression) = &export.kind {
                    self.expression(expression, context);
                }
            }
            Statement::VariableDeclaration(declaration) => {
                for declarator in &declaration.declarations {
                    self.pattern(&declarator.pattern, context);
                    if let Some(initializer) = &declarator.initializer {
                        self.expression(initializer, context);
                    }
                }
            }
            Statement::Expression(statement) => self.expression(&statement.expression, context),
            Statement::Block(block) => self.body(&block.body, context),
            Statement::If(statement) => {
                self.expression(&statement.condition, context);
                self.statement(
                    &statement.consequent,
                    self.guarded(context, &statement.condition, true),
                );
                if let Some(alternate) = &statement.alternate {
                    self.statement(
                        alternate,
                        self.guarded(context, &statement.condition, false),
                    );
                }
            }
            Statement::For(statement) => {
                let mut scope = BTreeMap::new();
                if let Some(init) = &statement.init {
                    Self::statement_bindings(init, &mut scope);
                }
                self.scopes.push(scope);
                if let Some(init) = &statement.init {
                    self.statement(init, context);
                }
                let mut iteration = context;
                if let Some(condition) = &statement.condition {
                    self.expression(condition, context);
                    iteration = self.guarded(context, condition, true);
                }
                self.statement(&statement.body, iteration);
                if let Some(update) = &statement.update {
                    self.expression(update, iteration);
                }
                self.scopes.pop();
            }
            Statement::ForIn(statement) => {
                self.expression(&statement.object, context);
                let mut scope = BTreeMap::new();
                if statement.binding_kind.is_some() {
                    Self::bind_pattern(&statement.binding, &mut scope);
                }
                self.scopes.push(scope);
                self.pattern(&statement.binding, context);
                self.statement(&statement.body, context);
                self.scopes.pop();
            }
            Statement::ForOf(statement) => {
                self.expression(&statement.iterable, context);
                let mut scope = BTreeMap::new();
                if statement.binding_kind.is_some() {
                    Self::bind_pattern(&statement.binding, &mut scope);
                }
                self.scopes.push(scope);
                self.pattern(&statement.binding, context);
                self.statement(&statement.body, context);
                self.scopes.pop();
            }
            Statement::While(statement) => {
                self.expression(&statement.condition, context);
                self.statement(
                    &statement.body,
                    self.guarded(context, &statement.condition, true),
                );
            }
            Statement::DoWhile(statement) => {
                self.statement(&statement.body, context);
                self.expression(&statement.condition, context);
            }
            Statement::With(statement) => {
                self.expression(&statement.object, context);
                self.statement(&statement.body, context);
            }
            Statement::Return(statement) => {
                if let Some(argument) = &statement.argument {
                    self.expression(argument, context);
                }
            }
            Statement::Throw(statement) => self.expression(&statement.argument, context),
            Statement::TryCatch(statement) => {
                self.body(&statement.block.body, context);
                if let Some(handler) = &statement.handler {
                    let mut scope = BTreeMap::new();
                    if let Some(parameter) = &handler.parameter {
                        scope.insert(parameter.clone(), ReactDoctorBinding::Local);
                    }
                    self.scopes.push(scope);
                    self.body(&handler.body.body, context);
                    self.scopes.pop();
                }
                if let Some(finalizer) = &statement.finalizer {
                    self.body(&finalizer.body, context);
                }
            }
            Statement::Switch(statement) => {
                self.expression(&statement.discriminant, context);
                let mut scope = BTreeMap::new();
                for case in &statement.cases {
                    for statement in &case.consequent {
                        Self::statement_bindings(statement, &mut scope);
                    }
                }
                self.scopes.push(scope);
                for case in &statement.cases {
                    if let Some(test) = &case.test {
                        self.expression(test, context);
                    }
                    self.body(&case.consequent, context);
                }
                self.scopes.pop();
            }
            Statement::FunctionDeclaration(function) => {
                self.function(
                    &function.params,
                    &function.body,
                    function.name.as_deref(),
                    context,
                );
            }
            Statement::ClassDeclaration(class) => {
                self.class(
                    class.name.as_deref(),
                    class.super_class.as_deref(),
                    &class.body,
                    context,
                );
            }
            Statement::Labeled(statement) => self.statement(&statement.body, context),
        }
    }

    fn class(
        &mut self,
        name: Option<&str>,
        super_class: Option<&ast::Expression>,
        methods: &[ast::MethodDefinition],
        context: ReactDoctorExpressionContext,
    ) {
        let mut scope = BTreeMap::new();
        if let Some(name) = name {
            scope.insert(name.to_string(), ReactDoctorBinding::Local);
        }
        self.scopes.push(scope);
        if let Some(super_class) = super_class {
            self.expression(super_class, context);
        }
        for method in methods {
            if method.computed {
                self.expression(&method.key, context);
            }
            self.function(&method.params, &method.body, None, context);
        }
        self.scopes.pop();
    }

    fn member(expression: &ast::Expression) -> Option<(&ast::Expression, &str)> {
        use ast::Expression;
        let (Expression::Member {
            object,
            property,
            computed,
            ..
        }
        | Expression::OptionalMember {
            object,
            property,
            computed,
            ..
        }) = expression
        else {
            return None;
        };
        let property = match property.as_ref() {
            Expression::Identifier(name) if !computed => name.as_str(),
            Expression::StringLiteral(name) if *computed => name.as_str()?,
            _ => return None,
        };
        Some((object, property))
    }

    fn global_name<'a>(&self, expression: &'a ast::Expression) -> Option<&'a str> {
        use ast::Expression;
        match expression {
            Expression::Identifier(name) if self.binding(name).is_none() => Some(name.as_str()),
            _ => match Self::member(expression) {
                Some((Expression::Identifier(global), name))
                    if global == "globalThis" && self.binding(global).is_none() =>
                {
                    Some(name)
                }
                _ => None,
            },
        }
    }

    fn browser_global(&self, expression: &ast::Expression) -> u8 {
        match self.global_name(expression) {
            Some("window") => 1,
            Some("document") => 2,
            Some("localStorage") => 4,
            _ => 0,
        }
    }

    fn effect(&self, expression: &ast::Expression) -> bool {
        use ast::Expression;
        match expression {
            Expression::Identifier(name) => {
                matches!(self.binding(name), Some(ReactDoctorBinding::Effect))
            }
            _ => {
                matches!(Self::member(expression), Some((Expression::Identifier(name), "useEffect" | "useLayoutEffect")) if matches!(self.binding(name), Some(ReactDoctorBinding::ReactNamespace)))
            }
        }
    }

    fn branch_guards(&self, expression: &ast::Expression) -> (u8, u8) {
        use ast::{BinaryOperator, Expression, UnaryOperator};
        let mut cache = self.guard_cache.borrow_mut();
        let mut work = vec![(expression, false)];
        while let Some((expression, expanded)) = work.pop() {
            let key = std::ptr::from_ref(expression);
            if cache.contains_key(&key) {
                continue;
            }
            let guards = match expression {
                Expression::Unary {
                    operator: UnaryOperator::LogicalNot,
                    argument,
                } => {
                    if !expanded {
                        work.push((expression, true));
                        work.push((argument, false));
                        continue;
                    }
                    let (yes, no) = cache[&std::ptr::from_ref(argument.as_ref())];
                    (no, yes)
                }
                Expression::Binary {
                    operator: operator @ (BinaryOperator::LogicalAnd | BinaryOperator::LogicalOr),
                    left,
                    right,
                } => {
                    if !expanded {
                        work.push((expression, true));
                        work.push((right, false));
                        work.push((left, false));
                        continue;
                    }
                    let (left_yes, left_no) = cache[&std::ptr::from_ref(left.as_ref())];
                    let (right_yes, right_no) = cache[&std::ptr::from_ref(right.as_ref())];
                    if *operator == BinaryOperator::LogicalAnd {
                        (left_yes | right_yes, left_no & right_no)
                    } else {
                        (left_yes & right_yes, left_no | right_no)
                    }
                }
                Expression::Binary {
                    operator:
                        operator @ (BinaryOperator::Equal
                        | BinaryOperator::StrictEqual
                        | BinaryOperator::NotEqual
                        | BinaryOperator::StrictNotEqual),
                    left,
                    right,
                } => {
                    let operand = match (left.as_ref(), right.as_ref()) {
                        (
                            Expression::Unary {
                                operator: UnaryOperator::Typeof,
                                argument,
                            },
                            Expression::StringLiteral(value),
                        )
                        | (
                            Expression::StringLiteral(value),
                            Expression::Unary {
                                operator: UnaryOperator::Typeof,
                                argument,
                            },
                        ) if value.as_str() == Some("undefined") => Some(argument),
                        _ => None,
                    };
                    let available = operand.map_or(0, |operand| self.browser_global(operand));
                    // window availability is the conventional browser-environment
                    // check. Other checks establish only their named global.
                    let available = if available == 1 { 7 } else { available };
                    if matches!(
                        operator,
                        BinaryOperator::NotEqual | BinaryOperator::StrictNotEqual
                    ) {
                        (available, 0)
                    } else {
                        (0, available)
                    }
                }
                _ => (0, 0),
            };
            cache.insert(key, guards);
        }
        cache[&std::ptr::from_ref(expression)]
    }

    fn guarded(
        &self,
        mut context: ReactDoctorExpressionContext,
        condition: &ast::Expression,
        truthy: bool,
    ) -> ReactDoctorExpressionContext {
        let (yes, no) = self.branch_guards(condition);
        context.available_browser_globals |= if truthy { yes } else { no };
        context
    }

    fn expression(&mut self, expression: &ast::Expression, context: ReactDoctorExpressionContext) {
        use ast::{ArrowBody, BinaryOperator, Expression, UnaryOperator};
        // Flat expression chains can be much deeper than the parser's nesting
        // budget. Walk them iteratively rather than consuming the host stack.
        let mut work = vec![(expression, context)];
        while let Some((expression, context)) = work.pop() {
            if !context.deferred
                && self.browser_global(expression) & !context.available_browser_globals != 0
            {
                self.hazards.browser_global = true;
            }
            if matches!(
                self.global_name(expression),
                Some("require" | "module" | "exports")
            ) {
                self.hazards.common_js = true;
            }
            match expression {
                Expression::Identifier(_) => {}
                Expression::Unary {
                    operator: UnaryOperator::Typeof,
                    argument,
                } if self.browser_global(argument) != 0 => {}
                Expression::Unary { argument, .. }
                | Expression::Await(argument)
                | Expression::SpreadElement(argument) => work.push((argument, context)),
                Expression::Yield { argument, .. } => {
                    if let Some(argument) = argument {
                        work.push((argument, context));
                    }
                }
                Expression::Binary {
                    operator,
                    left,
                    right,
                } => {
                    let rhs = match operator {
                        BinaryOperator::LogicalAnd => self.guarded(context, left, true),
                        BinaryOperator::LogicalOr => self.guarded(context, left, false),
                        _ => context,
                    };
                    work.push((right, rhs));
                    work.push((left, context));
                }
                Expression::Assignment { left, right, .. } => {
                    work.push((right, context));
                    work.push((left, context));
                }
                Expression::Conditional {
                    test,
                    consequent,
                    alternate,
                } => {
                    work.push((alternate, self.guarded(context, test, false)));
                    work.push((consequent, self.guarded(context, test, true)));
                    work.push((test, context));
                }
                Expression::Call {
                    callee, arguments, ..
                }
                | Expression::OptionalCall {
                    callee, arguments, ..
                } => {
                    if !context.deferred
                        && matches!(Self::member(callee), Some((object, member)) if matches!((self.global_name(object), member), (Some("Date"), "now") | (Some("Math"), "random")))
                    {
                        self.hazards.nondeterministic_render = true;
                    }
                    let effect = self.effect(callee);
                    for (index, argument) in arguments.iter().enumerate().rev() {
                        let mut argument_context = context;
                        if effect
                            && index == 0
                            && matches!(
                                argument,
                                Expression::Function { .. } | Expression::ArrowFunction { .. }
                            )
                        {
                            argument_context.deferred = true;
                        }
                        work.push((argument, argument_context));
                    }
                    work.push((callee, context));
                }
                Expression::New { callee, arguments } => {
                    for argument in arguments.iter().rev() {
                        work.push((argument, context));
                    }
                    work.push((callee, context));
                }
                Expression::Member {
                    object,
                    property,
                    computed,
                    ..
                }
                | Expression::OptionalMember {
                    object,
                    property,
                    computed,
                    ..
                } => {
                    if *computed {
                        work.push((property, context));
                    }
                    work.push((object, context));
                }
                Expression::ArrayLiteral(elements) => {
                    for element in elements.iter().rev().flatten() {
                        work.push((element, context));
                    }
                }
                Expression::ObjectLiteral(properties) => {
                    for property in properties.iter().rev() {
                        work.push((&property.value, context));
                        if property.computed {
                            work.push((&property.key, context));
                        }
                    }
                }
                Expression::TemplateLiteral { expressions, .. } => {
                    for expression in expressions.iter().rev() {
                        work.push((expression, context));
                    }
                }
                Expression::ArrowFunction { params, body, .. } => match body {
                    ArrowBody::Block(body) => self.function(params, body, None, context),
                    ArrowBody::Expression(body) => {
                        self.function_scope(params, None);
                        for parameter in params {
                            self.pattern(&parameter.pattern, context);
                        }
                        self.expression(body, context);
                        self.scopes.pop();
                    }
                },
                Expression::Function {
                    name, params, body, ..
                } => self.function(params, body, name.as_deref(), context),
                Expression::ClassExpression {
                    name,
                    super_class,
                    body,
                    ..
                } => self.class(name.as_deref(), super_class.as_deref(), body, context),
                Expression::StringLiteral(_)
                | Expression::NumericLiteral(_)
                | Expression::BigIntLiteral(_)
                | Expression::FloatLiteral(_)
                | Expression::BooleanLiteral(_)
                | Expression::NullLiteral
                | Expression::UndefinedLiteral
                | Expression::This
                | Expression::SloppyThis
                | Expression::NewTarget
                | Expression::ImportMeta
                | Expression::Raw(_)
                | Expression::RegExpLiteral { .. }
                | Expression::Super => {}
            }
        }
    }
}

fn execute_react_contract(args: ReactContractArgs) -> Result<i32, String> {
    let contract = parse_react_capability_contract()?;
    let compile_capabilities = contract
        .capability_rows
        .iter()
        .filter(|row| row.entry_surface == "compile_contract")
        .map(|row| ReactCliCapabilitySummary {
            capability_id: row.capability_id.clone(),
            support_status: row.support_status.clone(),
            source_form: Some(row.source_form.clone()),
            runtime_mode: Some(row.runtime_mode.clone()),
            build_target: None,
            error_code: row.user_visible_diagnostic.error_code.clone(),
            diagnostic_surface: row.user_visible_diagnostic.diagnostic_surface.clone(),
            message_template: row.user_visible_diagnostic.message_template.clone(),
            fallback_mode: row.unsupported_surface_policy.fallback_mode.clone(),
            claim_language_state: row.unsupported_surface_policy.claim_language_state.clone(),
        })
        .collect();
    let build_capabilities = contract
        .capability_rows
        .iter()
        .filter_map(|row| {
            let build_target = match row.entry_surface.as_str() {
                "ssr_entry" => Some("ssr".to_string()),
                "client_entry_preparation" => Some("client".to_string()),
                "hydration_artifacts" => Some("hydration".to_string()),
                _ => None,
            }?;
            Some(ReactCliCapabilitySummary {
                capability_id: row.capability_id.clone(),
                support_status: row.support_status.clone(),
                source_form: None,
                runtime_mode: None,
                build_target: Some(build_target),
                error_code: row.user_visible_diagnostic.error_code.clone(),
                diagnostic_surface: row.user_visible_diagnostic.diagnostic_surface.clone(),
                message_template: row.user_visible_diagnostic.message_template.clone(),
                fallback_mode: row.unsupported_surface_policy.fallback_mode.clone(),
                claim_language_state: row.unsupported_surface_policy.claim_language_state.clone(),
            })
        })
        .collect();
    let output = ReactCliContractOutput {
        schema_version: REACT_CLI_CONTRACT_SCHEMA_VERSION.to_string(),
        trace_id: args.trace_id,
        decision_id: args.decision_id,
        policy_id: args.policy_id,
        capability_contract_schema_version: contract.schema_version,
        capability_contract_bead: contract.bead_id,
        capability_contract_policy_id: contract.policy_id,
        commands: vec![
            ReactCliCommandContract {
                name: "react compile".to_string(),
                output_schema_version: REACT_CLI_REPORT_SCHEMA_VERSION.to_string(),
                behavior: "execute_shipped_compile_rows_else_fail_closed".to_string(),
                usage: "frankenctl react compile --input <path> --source-form <jsx|tsx|jsx-fragment> [--runtime <classic|automatic>] [--out <report.json>]".to_string(),
            },
            ReactCliCommandContract {
                name: "react build".to_string(),
                output_schema_version: REACT_CLI_REPORT_SCHEMA_VERSION.to_string(),
                behavior: "build_closed_esm_client_graph_else_fail_closed".to_string(),
                usage: "frankenctl react build --entry <path> --target <ssr|client|hydration> [--root <project>] [--runtime <classic|automatic>] [--external <specifier>=<URL>] [--out-dir <assets>] [--out <report.json>]".to_string(),
            },
            ReactCliCommandContract {
                name: "react doctor".to_string(),
                output_schema_version: REACT_DOCTOR_REPORT_SCHEMA_VERSION.to_string(),
                behavior: "consume_react_mismatch_catalog_and_emit_doctor_bundle".to_string(),
                usage: "frankenctl react doctor --catalog <react_mismatch_catalog.json> [--summary] [--min-severity <info|warning|error|critical>] [--include-resolved] [--target <nodejs|bun|deno|v8_reference>] [--current-epoch <n>] [--out <react_doctor_report.json>]".to_string(),
            },
            ReactCliCommandContract {
                name: "react contract".to_string(),
                output_schema_version: REACT_CLI_CONTRACT_SCHEMA_VERSION.to_string(),
                behavior: "emit_machine_readable_contract".to_string(),
                usage: "frankenctl react contract [--out <react_cli_contract.json>]".to_string(),
            },
        ],
        compile_capabilities,
        build_capabilities,
        product_surfaces: contract
            .product_surfaces
            .into_iter()
            .map(|surface| ReactCliProductSurface {
                surface_bead: surface.surface_bead,
                name: surface.name,
                ship_status: surface.ship_status,
            })
            .collect(),
        output: args.out.as_ref().map(|path| path.display().to_string()),
    };

    if let Some(path) = &args.out {
        write_json_file(path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

// New consolidated subcommand execution functions
fn execute_gates(args: GatesArgs) -> Result<i32, String> {
    match args.mode {
        GatesMode::ZeroPlaceholder { out_dir, waivers } => {
            let binary = resolve_sibling_binary("franken_zero_placeholder_gate")?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let mut cmd = Command::new(&binary);
            cmd.arg("--out-dir")
                .arg(path_to_str(&out_dir)?)
                .arg("--epoch")
                .arg("100");

            if let Some(waivers_path) = &waivers {
                cmd.arg("--waivers").arg(path_to_str(waivers_path)?);
            }

            let status = cmd
                .status()
                .map_err(|e| format!("Failed to execute {}: {e}", binary.display()))?;

            if status.success() {
                println!("✅ Zero-placeholder gate completed successfully");
                println!("📁 Output directory: {}", out_dir.display());
                Ok(0)
            } else {
                let code = status.code().unwrap_or(-1);
                Err(format!(
                    "Zero-placeholder gate failed with exit code: {code}"
                ))
            }
        }
        GatesMode::SignatureDrift { out_dir, config } => {
            use frankenengine_engine::signature_drift_gate::DriftGateConfig;

            if let Some(config_path) = &config {
                let raw = std::fs::read_to_string(config_path).map_err(|e| {
                    format!(
                        "failed to read signature-drift --config {}: {e}",
                        config_path.display()
                    )
                })?;
                let _: DriftGateConfig = serde_json::from_str(&raw).map_err(|e| {
                    format!(
                        "invalid signature-drift --config {} (expected DriftGateConfig JSON): {e}",
                        config_path.display()
                    )
                })?;
            }

            // Delegate to the canonical RGC gate binary (same crate, built
            // alongside frankenctl) so there is exactly one implementation.
            let binary = resolve_sibling_binary("franken_signature_drift_gate")?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;
            let mut cmd = Command::new(&binary);
            cmd.arg("--out-dir").arg(path_to_str(&out_dir)?);
            if let Some(config_path) = &config {
                cmd.arg("--config").arg(path_to_str(config_path)?);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("Failed to execute {}: {e}", binary.display()))?;
            if status.success() {
                println!("✅ Signature drift gate completed successfully");
                println!("📁 Output directory: {}", out_dir.display());
                Ok(0)
            } else {
                let code = status.code().unwrap_or(-1);
                Err(format!(
                    "Signature drift gate failed with exit code: {code}"
                ))
            }
        }
        GatesMode::CompoundingRedTeam { out_dir, config } => {
            use frankenengine_engine::compounding_red_team_campaign::{
                CampaignConfig, engine_containment_oracle, run_campaign, write_bundle,
            };
            use frankenengine_engine::corpus_promotion::PromotedLedger;

            let campaign_config = match &config {
                Some(path) => {
                    let text = std::fs::read_to_string(path).map_err(|e| {
                        format!("failed to read campaign config {}: {e}", path.display())
                    })?;
                    CampaignConfig::from_toml(&text)
                        .map_err(|e| format!("invalid campaign config: {e}"))?
                }
                None => CampaignConfig::default(),
            };

            let ledger = PromotedLedger::new();
            let bundle = run_campaign(&campaign_config, &ledger, engine_containment_oracle)
                .map_err(|e| format!("compounding red-team campaign failed: {e}"))?;
            let artifacts = write_bundle(&bundle, &out_dir)
                .map_err(|e| format!("failed to write campaign bundle: {e}"))?;

            println!("✅ Compounding red-team campaign completed");
            println!("📁 Bundle directory: {}", out_dir.display());
            println!("🔖 Bundle digest: {}", bundle.bundle_digest);
            println!(
                "📊 explored {} / promoted {} / rejected {} ({} artifacts)",
                bundle.statistics.candidates_explored,
                bundle.statistics.promoted,
                bundle.statistics.rejected,
                artifacts.len(),
            );
            Ok(0)
        }
        GatesMode::ErasureBandwidth { out_dir, config } => {
            use frankenengine_engine::erasure_bandwidth_accounting::{
                BandwidthComparisonConfig, build_signed_report,
            };

            let comparison_config = match &config {
                Some(path) => {
                    let text = std::fs::read_to_string(path).map_err(|e| {
                        format!("failed to read bandwidth config {}: {e}", path.display())
                    })?;
                    let parsed: BandwidthComparisonConfig = serde_json::from_str(&text)
                        .map_err(|e| format!("invalid bandwidth config (expected JSON): {e}"))?;
                    parsed.validate().map_err(|e| e.to_string())?;
                    parsed
                }
                None => BandwidthComparisonConfig::default(),
            };

            let signed = build_signed_report(&comparison_config)
                .map_err(|e| format!("bandwidth report failed: {e}"))?;

            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("failed to create output directory: {e}"))?;

            let report_json = serde_json::to_string_pretty(&signed)
                .map_err(|e| format!("failed to serialize bandwidth report: {e}"))?;
            std::fs::write(
                out_dir.join("bandwidth_efficiency_report.json"),
                &report_json,
            )
            .map_err(|e| format!("failed to write bandwidth report: {e}"))?;

            let cell_count = signed.report.cells.len();
            let overhead_dominated = signed
                .report
                .cells
                .iter()
                .filter(|c| c.overhead_exceeds_savings)
                .count();

            let run_manifest = serde_json::json!({
                "schema_version": "franken-engine.erasure-bandwidth-gate.v1",
                "bead": "bd-cixqu.35.3",
                "outcome": "pass",
                "coding_scheme": signed.report.coding_scheme,
                "scheme_fault_tolerance_erasures": signed.report.scheme_fault_tolerance_erasures,
                "report_hash": signed.report_hash,
                "cells": cell_count,
                "overhead_dominated_cells": overhead_dominated,
            });
            std::fs::write(
                out_dir.join("run_manifest.json"),
                serde_json::to_string_pretty(&run_manifest)
                    .map_err(|e| format!("failed to serialize run manifest: {e}"))?,
            )
            .map_err(|e| format!("failed to write run manifest: {e}"))?;

            let mut summary = String::new();
            summary.push_str("# Erasure vs Full-Replication Bandwidth Gate\n\n");
            summary.push_str(&format!(
                "- coding scheme: `{}` (fault tolerance: {} erasure)\n",
                signed.report.coding_scheme, signed.report.scheme_fault_tolerance_erasures
            ));
            summary.push_str(&format!("- report hash: `{}`\n", signed.report_hash));
            summary.push_str(&format!("- cells: `{cell_count}`\n"));
            summary.push_str(&format!(
                "- overhead-dominated cells: `{overhead_dominated}`\n\n"
            ));
            summary.push_str(
                "Honest note: the shipped scheme is XOR single-parity; the \
                 fault-tolerance-normalized savings ceiling is (k-1)/(2k) (~50%), \
                 not the 60-70% attributed to tunable Reed-Solomon.\n\n",
            );
            summary.push_str("| fleet | payload | k | savings (millionths) | overhead>savings |\n");
            summary.push_str("| --- | --- | --- | --- | --- |\n");
            for cell in &signed.report.cells {
                summary.push_str(&format!(
                    "| {} | {} | {} | {} | {} |\n",
                    cell.fleet_size,
                    cell.payload_bytes,
                    cell.data_shards,
                    cell.savings_ratio_millionths,
                    cell.overhead_exceeds_savings,
                ));
            }
            std::fs::write(out_dir.join("summary.md"), summary)
                .map_err(|e| format!("failed to write summary: {e}"))?;

            println!("✅ Erasure-bandwidth report completed");
            println!("📁 Bundle directory: {}", out_dir.display());
            println!("🔖 Report hash: {}", signed.report_hash);
            println!(
                "📊 {cell_count} cells / {overhead_dominated} overhead-dominated (scheme: {})",
                signed.report.coding_scheme
            );
            Ok(0)
        }
    }
}

fn execute_reports(args: ReportsArgs) -> Result<i32, String> {
    match args.mode {
        ReportsMode::ParserOracle {
            partition,
            gate_mode,
            seed,
            fixture_catalog,
            trace_id,
            decision_id,
            policy_id,
            out,
        } => {
            let mut config = ParserOracleConfig::with_defaults(partition, gate_mode, seed);
            config.fixture_catalog_path = fixture_catalog;
            if let Some(value) = trace_id {
                config.trace_id = value;
            }
            if let Some(value) = decision_id {
                config.decision_id = value;
            }
            if let Some(value) = policy_id {
                config.policy_id = value;
            }

            let report = run_parser_oracle(&config)
                .map_err(|error| format!("parser oracle report failed: {error}"))?;
            if let Some(path) = &out {
                write_json_file(path, &report)?;
            }
            print_json(&report)?;

            if gate_mode == OracleGateMode::FailClosed && report.decision.promotion_blocked {
                Ok(2)
            } else {
                Ok(0)
            }
        }
        ReportsMode::LoweringGap { out } => {
            use frankenengine_engine::lowering_gap_inventory::write_lowering_gap_inventory_bundle;

            // Same lib entry point as the `franken_lowering_gap_inventory`
            // operator binary, so the CLI surface and the RGC bundle stay
            // compatible with the replay wrapper contract.
            let out_dir = out.unwrap_or_else(|| {
                let timestamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
                PathBuf::from("artifacts")
                    .join("lowering_gap_inventory")
                    .join(timestamp)
            });
            let command_lines = vec![
                "frankenctl reports lowering-gap".to_string(),
                "CARGO_TARGET_DIR=<TARGET_DIR> CARGO_INCREMENTAL=0 cargo run -p \
                 frankenengine-engine --bin franken_lowering_gap_inventory -- --out-dir <DIR>"
                    .to_string(),
            ];
            let artifacts = write_lowering_gap_inventory_bundle(&out_dir, &command_lines)
                .map_err(|e| e.to_string())?;
            println!("✅ Lowering-gap inventory bundle written");
            println!("📁 Bundle directory: {}", artifacts.out_dir.display());
            println!("📄 Inventory: {}", artifacts.inventory_path.display());
            println!("🔖 Inventory hash: {}", artifacts.inventory_hash);
            println!("📊 Sites: {}", artifacts.site_count);
            Ok(0)
        }
    }
}

fn execute_test(args: TestArgs) -> Result<i32, String> {
    match args.mode {
        TestMode::Test262 {
            out_dir,
            suite_path,
        } => {
            let binary = resolve_sibling_binary("franken_test262_runner")?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let mut cmd = Command::new(&binary);
            cmd.arg("--output-root").arg(path_to_str(&out_dir)?);

            if let Some(suite) = &suite_path {
                cmd.arg("--suite-path").arg(path_to_str(suite)?);
            }

            let status = cmd
                .status()
                .map_err(|e| format!("Failed to execute {}: {e}", binary.display()))?;

            if status.success() {
                println!("✅ Test262 conformance testing completed successfully");
                println!("📁 Results in: {}", out_dir.display());
                Ok(0)
            } else {
                let code = status.code().unwrap_or(-1);
                Err(format!("Test262 runner failed with exit code: {code}"))
            }
        }
        TestMode::Lockstep { config, out } => {
            // Delegate to the canonical lockstep harness binary (same
            // crate) so there is exactly one lockstep implementation;
            // `--config` maps to the runner's primary `--runtime-specs`
            // input.
            let binary = resolve_sibling_binary("franken_lockstep_runner")?;
            let mut cmd = Command::new(&binary);
            if let Some(config_path) = &config {
                cmd.arg("--runtime-specs").arg(path_to_str(config_path)?);
            }
            if let Some(out_path) = &out {
                cmd.arg("--out").arg(path_to_str(out_path)?);
            }
            let status = cmd
                .status()
                .map_err(|e| format!("Failed to execute {}: {e}", binary.display()))?;
            if status.success() {
                println!("✅ Lockstep differential harness completed");
                Ok(0)
            } else {
                let code = status.code().unwrap_or(-1);
                Err(format!("Lockstep harness failed with exit code: {code}"))
            }
        }
    }
}

/// Resolve an internal operator binary that ships in the same crate as
/// `frankenctl`. Prefers a sibling of the running executable (the cargo
/// target layout), then falls back to `PATH` lookup. The error names the
/// build command so an operator can fix the environment instead of
/// receiving a silent placeholder.
fn resolve_sibling_binary(name: &str) -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && let Some(path) = sibling_in_dir(dir, name)
    {
        return Ok(path);
    }
    if which_on_path(name) {
        return Ok(PathBuf::from(name));
    }
    Err(format!(
        "required operator binary `{name}` was not found next to frankenctl or on PATH; \
         build it with: cargo build --release -p frankenengine-engine --bin {name}"
    ))
}

/// Find `name` directly inside `dir`, if it is a regular file.
fn sibling_in_dir(dir: &Path, name: &str) -> Option<PathBuf> {
    let candidate = dir.join(name);
    candidate.is_file().then_some(candidate)
}

/// `PATH`-only lookup for an executable name (no current-dir fallback).
fn which_on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths)
                .filter(|dir| !dir.as_os_str().is_empty())
                .any(|dir| dir.join(name).is_file())
        })
        .unwrap_or(false)
}

fn execute_synth(args: SynthArgs) -> Result<i32, String> {
    match args.mode {
        SynthMode::KernelContract { out_dir } => {
            use frankenengine_engine::kernel_synthesis_contract::{
                build_synthesis_envelope, mine_canonical_kernels, run_kernel_synth_evidence,
            };

            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let corpus = mine_canonical_kernels();
            let envelope = build_synthesis_envelope(&corpus.schemas);
            let manifest = run_kernel_synth_evidence();

            let contract_path = out_dir.join("kernel_contract.json");
            write_json_file(&contract_path, &manifest)?;

            let corpus_path = out_dir.join("kernel_corpus.json");
            write_json_file(&corpus_path, &corpus)?;

            let envelope_path = out_dir.join("synthesis_envelope.json");
            write_json_file(&envelope_path, &envelope)?;

            println!("✅ Kernel contract synthesis completed");
            println!("📄 Evidence manifest: {}", contract_path.display());
            println!("📄 Kernel corpus: {}", corpus_path.display());
            println!("📄 Synthesis envelope: {}", envelope_path.display());
            println!(
                "📊 Evaluated {} kernels (eligible={}, forbidden={}, deferred={})",
                manifest.kernels_evaluated,
                manifest.eligible_count,
                manifest.forbidden_count,
                manifest.deferred_count
            );
            Ok(0)
        }
        SynthMode::LawMining { out } => {
            use frankenengine_engine::law_mining::{LawMiningCatalog, default_fixture};

            let fixture = default_fixture();
            let catalog = LawMiningCatalog::from_sources(
                fixture.generated_epoch,
                &fixture.counterexamples,
                &fixture.evidence_entries,
            );

            if let Some(path) = out {
                write_json_file(&path, &catalog)?;
                println!("✅ Law mining catalog written to: {}", path.display());
            } else {
                print_json(&catalog)?;
            }
            Ok(0)
        }
    }
}

fn execute_orchestrate(args: OrchestrateArgs) -> Result<i32, String> {
    match args.mode {
        OrchestrateMode::ContextRefactor { out } => {
            use frankenengine_engine::control_plane_mock_inventory::{
                evaluate_orchestrator_context_refactor, orchestrator_context_refactor_exit_code,
            };

            let (contract, report) = evaluate_orchestrator_context_refactor()
                .map_err(|e| format!("context refactor evaluation failed: {e}"))?;
            let exit_code = orchestrator_context_refactor_exit_code(&report);
            let bundle = serde_json::json!({
                "schema_version": report.schema_version,
                "contract": contract,
                "report": report,
            });

            if let Some(path) = out {
                write_json_file(&path, &bundle)?;
                println!(
                    "✅ Context refactor analysis written to: {}",
                    path.display()
                );
            } else {
                print_json(&bundle)?;
            }
            Ok(exit_code)
        }
        OrchestrateMode::TailLatency { out_dir } => {
            use frankenengine_engine::tail_latency_control_plane::{
                StressProfile, write_tail_latency_control_plane_bundle,
            };

            let command_lines = vec![format!(
                "frankenctl orchestrate tail-latency --out-dir {}",
                out_dir.display()
            )];
            let artifacts = write_tail_latency_control_plane_bundle(
                &out_dir,
                StressProfile::Balanced,
                1,
                &command_lines,
            )
            .map_err(|e| format!("tail latency control-plane bundle failed: {e}"))?;

            let report_bytes = fs::read(&artifacts.report_path)
                .map_err(|e| format!("failed to read tail latency report: {e}"))?;
            let report_hash = ContentHash::compute(&report_bytes).to_hex();
            println!("✅ Tail latency control-plane bundle completed");
            println!("📄 Report written to: {}", artifacts.report_path.display());
            println!("🔖 Report hash: {report_hash}");
            println!("📁 Output directory: {}", artifacts.out_dir.display());
            Ok(0)
        }
    }
}

fn execute_runtime(args: RuntimeArgs) -> Result<i32, String> {
    match args.mode {
        RuntimeMode::Diagnostics {
            input,
            out_dir,
            summary,
        } => {
            // Load the input data
            let runtime_input = load_json_file::<RuntimeDiagnosticsCliInput>(&input)?;

            // Run the preflight doctor
            let redaction_policy = SupportBundleRedactionPolicy::default();
            let filter = EvidenceExportFilter::default();
            let preflight = run_preflight_doctor(&runtime_input, filter, redaction_policy);

            if summary {
                // Print summary view
                println!("🏥 Runtime Diagnostics Summary");
                println!("===============================");
                println!("Input: {}", input.display());
                println!("Trace ID: {}", preflight.trace_id);
                println!("Decision ID: {}", preflight.decision_id);

                // Check verdict for success status
                println!("Verdict: {:?}", preflight.verdict);

                if !preflight.blockers.is_empty() {
                    println!("Blockers: {} found", preflight.blockers.len());
                    for blocker in &preflight.blockers {
                        println!("  - {:?}", blocker);
                    }
                }
            }

            if let Some(dir) = out_dir {
                std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("Failed to create output directory: {e}"))?;

                // Write the preflight report to output directory
                let report_path = dir.join("preflight_report.json");
                write_json_file(&report_path, &preflight)?;

                println!("📄 Diagnostics written to: {}", report_path.display());
                println!("📁 Output directory: {}", dir.display());
            } else if !summary {
                // Print full JSON report if no output directory and not summary mode
                print_json(&preflight)?;
            }

            // Return 0 for success, 1 if there are blockers
            Ok(if preflight.blockers.is_empty() { 0 } else { 1 })
        }
    }
}

fn parse_react_capability_contract() -> Result<ReactCapabilityContract, String> {
    let contract: ReactCapabilityContract = serde_json::from_str(REACT_CAPABILITY_CONTRACT_JSON)
        .map_err(|error| format!("failed to parse embedded React capability contract: {error}"))?;
    if contract.policy_id.trim().is_empty() {
        return Err("embedded React capability contract is missing policy_id".to_string());
    }
    if contract.policy_id != REACT_CAPABILITY_CONTRACT_POLICY_ID {
        return Err(format!(
            "embedded React capability contract policy_id `{}` does not match expected `{}`",
            contract.policy_id, REACT_CAPABILITY_CONTRACT_POLICY_ID
        ));
    }
    Ok(contract)
}

fn select_react_compile_row(
    contract: &ReactCapabilityContract,
    source_form: ReactSourceForm,
    runtime_mode: Option<ReactRuntimeMode>,
) -> Result<&ReactCapabilityRow, String> {
    let capability_id = match (source_form, runtime_mode) {
        (ReactSourceForm::Jsx, Some(ReactRuntimeMode::Classic)) => "jsx-classic-runtime-compile",
        (ReactSourceForm::Tsx, Some(ReactRuntimeMode::Classic)) => "tsx-classic-runtime-compile",
        (ReactSourceForm::JsxFragment, None) => "fragment-lowering-contract",
        (ReactSourceForm::Jsx, Some(ReactRuntimeMode::Automatic)) => {
            "jsx-automatic-runtime-compile"
        }
        (ReactSourceForm::Tsx, Some(ReactRuntimeMode::Automatic)) => {
            "tsx-automatic-runtime-compile"
        }
        (ReactSourceForm::Jsx, Some(ReactRuntimeMode::JsxDev)) => "jsx-dev-runtime-diagnostics",
        (ReactSourceForm::Tsx, Some(ReactRuntimeMode::JsxDev)) => "tsx-dev-runtime-diagnostics",
        _ => {
            return Err(
                "react compile request did not map to a declared capability contract row"
                    .to_string(),
            );
        }
    };
    contract
        .capability_rows
        .iter()
        .find(|row| row.capability_id == capability_id)
        .ok_or_else(|| format!("missing React capability contract row `{capability_id}`"))
}

fn select_react_build_row(
    contract: &ReactCapabilityContract,
    target: ReactBuildTarget,
) -> Result<&ReactCapabilityRow, String> {
    let capability_id = match target {
        ReactBuildTarget::Ssr => "react-ssr-entrypoint",
        ReactBuildTarget::Client => "react-client-entry-preparation",
        ReactBuildTarget::Hydration => "react-hydration-handoff-artifacts",
    };
    contract
        .capability_rows
        .iter()
        .find(|row| row.capability_id == capability_id)
        .ok_or_else(|| format!("missing React capability contract row `{capability_id}`"))
}

fn build_react_cli_report(
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    command: &str,
    request: ReactCliRequest,
    row: &ReactCapabilityRow,
    out: Option<&PathBuf>,
) -> ReactCliReportOutput {
    let shipped = row.support_status == "shipped";
    ReactCliReportOutput {
        schema_version: REACT_CLI_REPORT_SCHEMA_VERSION.to_string(),
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        command: command.to_string(),
        support_status: row.support_status.clone(),
        shipped,
        blocked: !shipped,
        capability_id: row.capability_id.clone(),
        request,
        diagnostic: build_react_cli_diagnostic(row, shipped),
        required_artifacts: row.required_artifacts.clone(),
        compilation: None,
        build: None,
        ssr_build: None,
        hydration_build: None,
        build_directory: None,
        output: out.map(|path| path.display().to_string()),
    }
}

fn build_react_cli_diagnostic(row: &ReactCapabilityRow, shipped: bool) -> ReactCliDiagnostic {
    if shipped {
        return ReactCliDiagnostic {
            error_code: "OK".to_string(),
            diagnostic_surface: row.user_visible_diagnostic.diagnostic_surface.clone(),
            message: format!(
                "React capability `{}` is shipped; the request executed through the native React compilation pipeline.",
                row.capability_id
            ),
            remediation_bead: row.user_visible_diagnostic.remediation_bead.clone(),
            fallback_mode: "execute_native_react_pipeline".to_string(),
            waiver_required: false,
            max_waiver_age_hours: 0,
            user_visible_diagnostics_required: false,
            target_milestone: row.unsupported_surface_policy.target_milestone.clone(),
            claim_language_state: "shipped".to_string(),
            owning_implementation_bead: row.owning_implementation_bead.clone(),
            parity_gate_bead: row.parity_gate_bead.clone(),
            product_surface_bead: row.product_surface_bead.clone(),
            verification_lane: row.verification_lane.clone(),
        };
    }

    ReactCliDiagnostic {
        error_code: row.user_visible_diagnostic.error_code.clone(),
        diagnostic_surface: row.user_visible_diagnostic.diagnostic_surface.clone(),
        message: row.user_visible_diagnostic.message_template.clone(),
        remediation_bead: row.user_visible_diagnostic.remediation_bead.clone(),
        fallback_mode: row.unsupported_surface_policy.fallback_mode.clone(),
        waiver_required: row.unsupported_surface_policy.waiver_required,
        max_waiver_age_hours: row.unsupported_surface_policy.max_waiver_age_hours,
        user_visible_diagnostics_required: row
            .unsupported_surface_policy
            .user_visible_diagnostics_required,
        target_milestone: row.unsupported_surface_policy.target_milestone.clone(),
        claim_language_state: row.unsupported_surface_policy.claim_language_state.clone(),
        owning_implementation_bead: row.owning_implementation_bead.clone(),
        parity_gate_bead: row.parity_gate_bead.clone(),
        product_surface_bead: row.product_surface_bead.clone(),
        verification_lane: row.verification_lane.clone(),
    }
}

fn react_pipeline_language(
    source_form: ReactSourceForm,
) -> Result<ReactPipelineInputLanguage, String> {
    match source_form {
        ReactSourceForm::Jsx | ReactSourceForm::JsxFragment => Ok(ReactPipelineInputLanguage::Jsx),
        ReactSourceForm::Tsx => Ok(ReactPipelineInputLanguage::Tsx),
    }
}

fn react_compile_config(
    source_form: ReactSourceForm,
    runtime_mode: Option<ReactRuntimeMode>,
    build_mode: Option<ReactBuildMode>,
    sourcemap: bool,
) -> ReactCompileConfig {
    let mut config = ReactCompileConfig::default();
    config.lowering_config.runtime_mode = match runtime_mode {
        Some(ReactRuntimeMode::Classic) => JsxRuntimeMode::Classic,
        Some(ReactRuntimeMode::Automatic | ReactRuntimeMode::JsxDev) | None => {
            JsxRuntimeMode::Automatic
        }
    };
    let effective_build_mode = build_mode.unwrap_or(match runtime_mode {
        Some(ReactRuntimeMode::JsxDev) => ReactBuildMode::Development,
        _ => ReactBuildMode::Production,
    });
    config.lowering_config.build_mode = effective_build_mode;
    config.lowering_config.emit_self = effective_build_mode == ReactBuildMode::Development;
    config.lowering_config.emit_source = effective_build_mode == ReactBuildMode::Development;
    config.lowering_config.source_file = Some(source_form.as_str().to_string());
    config.generate_source_maps = sourcemap;
    config.include_debug_info = sourcemap || effective_build_mode == ReactBuildMode::Development;
    config
}

fn build_react_cli_compilation_output(
    generated_code: &str,
    source_map: Option<&str>,
    metadata: &ReactCompileMetadata,
    evidence: &ReactCompileEvidence,
    language: ReactPipelineInputLanguage,
    runtime_mode: Option<ReactRuntimeMode>,
) -> ReactCliCompilationOutput {
    ReactCliCompilationOutput {
        language: language.as_str().to_string(),
        runtime_mode: runtime_mode
            .map(|mode| mode.as_str().to_string())
            .unwrap_or_else(|| "automatic".to_string()),
        generated_code: generated_code.to_string(),
        source_map: source_map.map(str::to_string),
        input_hash: evidence.input_spec.source_hash.to_hex(),
        generated_code_hash: evidence.output_spec.code_hash.to_hex(),
        config_hash: metadata.config_hash.to_hex(),
        feature_families: metadata.feature_families.clone(),
        transform_counts: metadata.transform_counts.clone(),
        receipt: ReactCliCompilationReceiptOutput {
            schema_version: evidence.compile_receipt.schema_version.clone(),
            component: evidence.compile_receipt.component.clone(),
            input_hash: evidence.compile_receipt.input_hash.to_hex(),
            output_hash: evidence.compile_receipt.output_hash.to_hex(),
            config_hash: evidence.compile_receipt.config_hash.to_hex(),
            process_hash: evidence.compile_receipt.process_hash.to_hex(),
        },
    }
}

fn validate_compile_artifact(artifact: &CompileArtifact) -> Vec<String> {
    let mut errors = Vec::new();

    if artifact.schema_version != COMPILE_ARTIFACT_SCHEMA_VERSION {
        errors.push(format!(
            "schema_version mismatch: expected `{COMPILE_ARTIFACT_SCHEMA_VERSION}`, got `{}`",
            artifact.schema_version
        ));
    }

    if !matches!(artifact.parse_goal.as_str(), "script" | "module") {
        errors.push(format!(
            "parse_goal must be `script` or `module`, got `{}`",
            artifact.parse_goal
        ));
    }

    if artifact.source_path.trim().is_empty() {
        errors.push("source_path must not be empty".to_string());
    }

    for (field, value) in [
        ("trace_id", artifact.trace_id.as_str()),
        ("decision_id", artifact.decision_id.as_str()),
        ("policy_id", artifact.policy_id.as_str()),
    ] {
        if value.trim().is_empty() {
            errors.push(format!("{field} must not be empty"));
        }
    }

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

fn parse_goal(value: &str) -> Result<ParseGoal, String> {
    match value {
        "script" => Ok(ParseGoal::Script),
        "module" => Ok(ParseGoal::Module),
        other => Err(format!(
            "invalid parse goal `{other}` (expected script|module)"
        )),
    }
}

fn parse_react_source_form(value: &str) -> Result<ReactSourceForm, String> {
    match value {
        "jsx" => Ok(ReactSourceForm::Jsx),
        "tsx" => Ok(ReactSourceForm::Tsx),
        "jsx-fragment" => Ok(ReactSourceForm::JsxFragment),
        other => Err(format!(
            "invalid react source form `{other}` (expected jsx|tsx|jsx-fragment)"
        )),
    }
}

fn parse_react_comparison_target(value: &str) -> Result<ReactComparisonTarget, String> {
    match value {
        "nodejs" => Ok(ReactComparisonTarget::NodeJs),
        "bun" => Ok(ReactComparisonTarget::Bun),
        "deno" => Ok(ReactComparisonTarget::Deno),
        "v8_reference" => Ok(ReactComparisonTarget::V8Reference),
        other => Err(format!(
            "invalid react comparison target `{other}` (expected nodejs|bun|deno|v8_reference)"
        )),
    }
}

fn parse_react_mismatch_severity(value: &str) -> Result<ReactMismatchSeverity, String> {
    match value {
        "info" => Ok(ReactMismatchSeverity::Info),
        "warning" => Ok(ReactMismatchSeverity::Warning),
        "error" => Ok(ReactMismatchSeverity::Error),
        "critical" => Ok(ReactMismatchSeverity::Critical),
        other => Err(format!(
            "invalid react mismatch severity `{other}` (expected info|warning|error|critical)"
        )),
    }
}

fn parse_react_runtime_mode(value: &str) -> Result<ReactRuntimeMode, String> {
    match value {
        "classic" => Ok(ReactRuntimeMode::Classic),
        "automatic" => Ok(ReactRuntimeMode::Automatic),
        "jsx-dev" | "jsx_dev" => Ok(ReactRuntimeMode::JsxDev),
        other => Err(format!(
            "invalid react runtime `{other}` (expected classic|automatic|jsx-dev)"
        )),
    }
}

fn parse_react_build_mode(value: &str) -> Result<ReactBuildMode, String> {
    match value {
        "development" | "dev" => Ok(ReactBuildMode::Development),
        "production" | "prod" => Ok(ReactBuildMode::Production),
        other => Err(format!(
            "invalid react compile --mode `{other}` (expected development|production)"
        )),
    }
}

fn parse_react_build_target(value: &str) -> Result<ReactBuildTarget, String> {
    match value {
        "ssr" => Ok(ReactBuildTarget::Ssr),
        "client" => Ok(ReactBuildTarget::Client),
        "hydration" => Ok(ReactBuildTarget::Hydration),
        other => Err(format!(
            "invalid react build target `{other}` (expected ssr|client|hydration)"
        )),
    }
}

fn parse_profile(value: &str) -> Result<ScaleProfile, String> {
    match value {
        "small" | "S" => Ok(ScaleProfile::Small),
        "medium" | "M" => Ok(ScaleProfile::Medium),
        "large" | "L" => Ok(ScaleProfile::Large),
        other => Err(format!(
            "invalid benchmark profile `{other}` (expected small|medium|large)"
        )),
    }
}

fn parse_family(value: &str) -> Result<BenchmarkFamily, String> {
    match value {
        "boot-storm" => Ok(BenchmarkFamily::BootStorm),
        "capability-churn" => Ok(BenchmarkFamily::CapabilityChurn),
        "mixed-cpu-io-agent-mesh" => Ok(BenchmarkFamily::MixedCpuIoAgentMesh),
        "reload-revoke-churn" => Ok(BenchmarkFamily::ReloadRevokeChurn),
        "adversarial-noise-under-load" => Ok(BenchmarkFamily::AdversarialNoiseUnderLoad),
        other => Err(format!("invalid benchmark family `{other}`")),
    }
}

fn parse_replay_mode(value: &str) -> Result<ReplayMode, String> {
    match value {
        "strict" => Ok(ReplayMode::Strict),
        "best-effort" => Ok(ReplayMode::BestEffort),
        "validate" => Ok(ReplayMode::Validate),
        other => Err(format!(
            "invalid replay mode `{other}` (expected strict|best-effort|validate)"
        )),
    }
}

fn parse_explain_output_format(value: &str) -> Result<ExplainOutputFormat, String> {
    match value {
        "summary" => Ok(ExplainOutputFormat::Summary),
        "json" => Ok(ExplainOutputFormat::Json),
        other => Err(format!(
            "invalid explain format `{other}` (expected summary|json)"
        )),
    }
}

fn replay_mode_name(mode: ReplayMode) -> &'static str {
    match mode {
        ReplayMode::Strict => "strict",
        ReplayMode::BestEffort => "best-effort",
        ReplayMode::Validate => "validate",
    }
}

fn parse_u64(value: &str, flag: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .map_err(|error| format!("invalid {flag} value `{value}`: {error}"))
}

fn parse_positive_u64(value: &str, flag: &str) -> Result<u64, String> {
    let parsed = parse_u64(value, flag)?;
    if parsed == 0 {
        return Err(format!("{flag} must be at least 1"));
    }
    Ok(parsed)
}

fn parse_real_yyyy_mm_dd(value: &str, flag: &str) -> Result<String, String> {
    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map(|_| value.to_string())
        .map_err(|_| format!("invalid {flag} `{value}` (expected a real YYYY-MM-DD date)"))
}

fn next_arg(args: &[String], index: &mut usize, flag: &str) -> Result<String, String> {
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn default_run_id(prefix: &str) -> String {
    format!("{prefix}-{}", current_unix_ns())
}

fn cli_replay_ids(session_id: &str, mode: ReplayMode) -> (String, String, String) {
    (
        format!("frankenctl-replay-trace-{session_id}"),
        format!("frankenctl-replay-decision-{session_id}"),
        format!(
            "frankenctl.replay.{}.v1",
            replay_mode_name(mode).replace('-', "_")
        ),
    )
}

fn default_capture_observability_mode() -> ObservabilityModeOutput {
    ObservabilityModeOutput {
        mode_id: "default_capture".to_string(),
        capture_semantics: "default_mixed_capture".to_string(),
        lossless: false,
    }
}

fn support_bundle_export_observability_mode() -> ObservabilityModeOutput {
    ObservabilityModeOutput {
        mode_id: "support_bundle_export".to_string(),
        capture_semantics: "lossless_support_bundle_export".to_string(),
        lossless: true,
    }
}

fn default_benchmark_out_dir(run_id: &str) -> PathBuf {
    PathBuf::from(format!("artifacts/frankenctl_benchmark/{run_id}"))
}

fn benchmark_bundle_dir(output_path: &Path) -> PathBuf {
    let parent = output_path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if output_path.file_name().and_then(|name| name.to_str()) == Some("results.json") {
        return parent;
    }

    let stem = output_path
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_string())
        .filter(|stem| !stem.is_empty())
        .unwrap_or_else(|| "benchmark_score".to_string());
    let candidate = parent.join(format!("{stem}.bundle"));
    if candidate == output_path {
        parent.join(format!("{stem}.bundle.dir"))
    } else {
        candidate
    }
}

fn current_utc_timestamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn schema_hash(schema_version: &str) -> String {
    sha256_prefixed(schema_version.as_bytes())
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

fn bundle_artifact_digest(path: &str, bytes: &[u8]) -> BenchmarkBundleArtifactDigest {
    BenchmarkBundleArtifactDigest {
        path: path.to_string(),
        sha256: sha256_prefixed(bytes),
    }
}

fn bundle_materialized_file(
    path: &str,
    bytes: &[u8],
    kind: &str,
) -> BenchmarkBundleMaterializedFile {
    BenchmarkBundleMaterializedFile {
        path: path.to_string(),
        sha256: sha256_prefixed(bytes),
        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        kind: kind.to_string(),
    }
}

fn current_benchmark_bundle_repo_state() -> BenchmarkBundleRepoState {
    let branch = command_stdout("git", &["rev-parse", "--abbrev-ref", "HEAD"])
        .unwrap_or_else(|| "main".to_string());
    let commit =
        command_stdout("git", &["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".to_string());
    let dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .ok()
        .is_some_and(|output| output.status.success() && !output.stdout.is_empty());
    BenchmarkBundleRepoState {
        branch,
        commit,
        dirty,
    }
}

fn command_stdout(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn rustc_verbose_field(verbose: Option<&str>, field: &str) -> Option<String> {
    let prefix = format!("{field}:");
    verbose?
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()).map(str::trim))
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn current_unix_ns() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("operation should succeed for valid inputs")
        .as_nanos();
    u64::try_from(nanos).unwrap_or(u64::MAX)
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let encoded = serde_json::to_string_pretty(value)
        .map_err(|error| format!("failed to encode JSON output: {error}"))?;
    println!("{encoded}");
    Ok(())
}

fn encode_json_value<T: Serialize>(value: &T, target: &str) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(value)
        .map_err(|error| format!("failed to encode JSON for {target}: {error}"))
}

fn write_bytes_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|error| format!("failed to create `{}`: {error}", parent.display()))?;
    }
    fs::write(path, bytes).map_err(|error| format!("failed to write `{}`: {error}", path.display()))
}

fn write_json_file<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let encoded = encode_json_value(value, format!("`{}`", path.display()).as_str())?;
    write_bytes_file(path, &encoded)
}

fn load_json_file<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let content = fs::read_to_string(path)
        .map_err(|error| format!("failed to read `{}`: {error}", path.display()))?;
    serde_json::from_str::<T>(&content)
        .map_err(|error| format!("failed to parse JSON `{}`: {error}", path.display()))
}

fn load_onboarding_signals(path: &Path) -> Result<Vec<OnboardingScorecardSignal>, String> {
    let content = fs::read_to_string(path)
        .map_err(|error| format!("failed to read signal file `{}`: {error}", path.display()))?;
    if let Ok(signals) = serde_json::from_str::<Vec<OnboardingScorecardSignal>>(&content) {
        return Ok(signals);
    }
    if let Ok(bundle) = serde_json::from_str::<CompatibilityAdvisoryOutput>(&content) {
        return Ok(bundle.signals);
    }
    Err(format!(
        "failed to parse signal file `{}` as JSON array or compatibility advisory bundle",
        path.display()
    ))
}

fn sort_and_dedup_signals(signals: &mut Vec<OnboardingScorecardSignal>) {
    signals.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then(left.signal_id.cmp(&right.signal_id))
            .then(left.source.cmp(&right.source))
            .then(left.summary.cmp(&right.summary))
            .then(left.remediation.cmp(&right.remediation))
            .then(left.reproducible_command.cmp(&right.reproducible_command))
            .then(left.evidence_links.cmp(&right.evidence_links))
            .then(left.owner_hint.cmp(&right.owner_hint))
    });
    signals.dedup();
}

fn write_materialized_files(files: &[SupportBundleFile], out_dir: &Path) -> Result<(), String> {
    for file in files {
        let destination = out_dir.join(&file.path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("failed to create `{}`: {error}", parent.display()))?;
        }
        fs::write(&destination, file.content.as_bytes())
            .map_err(|error| format!("failed to write `{}`: {error}", destination.display()))?;
    }
    Ok(())
}

fn write_support_bundle_files(output: &SupportBundleOutput, out_dir: &Path) -> Result<(), String> {
    write_materialized_files(&output.files, out_dir)
}

fn write_rollout_decision_reports(
    out_dir: &Path,
    artifact: &RolloutDecisionArtifactOutput,
) -> Result<(), String> {
    write_json_file(
        &out_dir.join("support_bundle/rollout_decision_artifact.json"),
        artifact,
    )?;
    write_json_file(
        &out_dir.join("support_bundle/rollout_decision_packet.json"),
        artifact,
    )?;
    write_bytes_file(
        &out_dir.join("support_bundle/rollout_decision_summary.md"),
        render_rollout_decision_artifact_summary(artifact).as_bytes(),
    )?;
    write_json_file(
        &out_dir.join("support_bundle/platform_risk_matrix.json"),
        &build_platform_risk_matrix(artifact),
    )
}

fn render_doctor_summary(output: &DoctorCommandOutput) -> String {
    let mut lines = vec![
        format!("schema_version: {}", output.schema_version),
        format!("workload_id: {}", output.workload_id),
        format!("package_name: {}", output.package_name),
        format!("preflight_verdict: {}", output.preflight_verdict),
        format!("readiness: {}", output.readiness),
        format!("remediation_effort: {}", output.remediation_effort),
        format!("recommendation: {}", output.rollout_recommendation),
        format!("blocked: {}", output.blocked),
        format!(
            "signal_counts: external={} compatibility={} platform={}",
            output.signal_counts.external_signals,
            output.signal_counts.compatibility_signals,
            output.signal_counts.platform_signals
        ),
        format!(
            "mandatory_fields_valid: {}",
            output.rollout_decision.mandatory_field_status.valid
        ),
        format!(
            "next_steps: {}",
            output.onboarding_scorecard.next_steps.len()
        ),
    ];

    for step in &output.onboarding_scorecard.next_steps {
        lines.push(format!(
            "  - [{}] {} owner={} cmd={}",
            step.severity, step.step_id, step.owner, step.reproducible_command
        ));
    }

    lines.push("reproducible_commands:".to_string());
    for command in &output.rollout_decision.reproducible_commands {
        lines.push(format!("  - {command}"));
    }

    if let Some(bundle) = &output.artifact_bundle {
        lines.push(format!("artifact_bundle: {}", bundle.bundle_dir));
        lines.push(format!(
            "  manifest: present={} valid_json={} schema_version={}",
            bundle.manifest_present,
            bundle.manifest_valid_json,
            bundle
                .manifest_schema_version
                .as_deref()
                .unwrap_or("<none>")
        ));
        lines.push(format!(
            "  events: present={} valid_jsonl={} count={}",
            bundle.events_present, bundle.events_valid_jsonl, bundle.event_count
        ));
        lines.push(format!(
            "  step_logs: present={} count={}",
            bundle.step_logs_present, bundle.step_log_count
        ));
        lines.push(format!("  complete: {}", bundle.complete));
        for (category, paths) in &bundle.artifact_paths {
            lines.push(format!("  {} ({}):", category, paths.len()));
            for path in paths {
                lines.push(format!("    - {path}"));
            }
        }
        for diagnostic in &bundle.diagnostics {
            lines.push(format!(
                "  [{}] {} ({}): {}",
                diagnostic.severity, diagnostic.code, diagnostic.path, diagnostic.message
            ));
        }
    }

    lines.join("\n")
}

fn usage() -> String {
    [
        "frankenctl usage:",
        "",
        "PRODUCTION-READY SURFACES:",
        "  frankenctl version",
        "  frankenctl help [command]",
        "  frankenctl compile --input <source.js> --out <artifact.json> [--goal script|module]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "  frankenctl check <source.js> [--goal script|module] [--format human|json] [--out <bundle-dir>]",
        "      # inferred per-span authority footprint + ambient-authority/IFC findings",
        "  frankenctl onboard <pkg-dir|entry.js> [--root <dir>] [--goal module|script] [--format human|json] [--out <bundle-dir>]",
        "      # package-level intake: manifest + capability-profile + denied-ambient + IFC + per-mode resolution",
        "  frankenctl diff-behavior <before-pkg|entry.js> <after-pkg|entry.js> [--format human|json] [--out <bundle-dir>]",
        "      # supply-chain behavioral delta over package authority/IFC intake reports",
        "  frankenctl run --input <source.js> --extension-id <id> [--goal script|module] [--out <report.json>]",
        "      [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <bundle-dir>]",
        "      [--explain [bundle.json]] [--explain-out <bundle.json>]",
        "      [--emit-profile <profile.json>]",
        "  frankenctl evidence init --producer-id <id> --key-out <private.seed> --trust-out <public.json> [--epoch <u64>]",
        "  frankenctl agent-sandbox --manifest <manifest.json> --input <generated.js> [--goal script|module]",
        "      [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <bundle-dir>] [--out <report.json>]",
        "      # run agent-generated code under manifest-declared tool authority; certificate bundle on exit",
        "  frankenctl explain <bundle.json> [--format summary|json] [--out <path>] [--emit-bundle <dir>]",
        "      # --emit-bundle: explain.md + evidence_graph/replay/counterfactuals.json + commands.txt + repro.lock",
        "  frankenctl claims explain <FE-CLAIM-NNN> [--format human|json] [--out <path>]",
        "      # advisory claim-to-proof matrix explainer; never promotes claims or mutates evidence",
        "  frankenctl doctor (--input <runtime_input.json> | --artifact-dir <artifacts/<gate>/<ts>>)",
        "      [--summary] [--out-dir <path>]",
        "      [--workload-id <id>] [--package-name <name>] [--target-platform <value>]...",
        "      [--signals <signals.json>] [--advisories <signals_or_bundle.json>]",
        "      [--scenario-report <compatibility_scenario_report.json>] [--platform-signals <signals.json>]",
        "      [--extension-id <id>] [--trace-id <id>] [--start-ns <u64>] [--end-ns <u64>]",
        "      [--severity info|warning|critical] [--decision-type <snake_case_decision_type>]",
        "      [--redact-key <key_fragment>]...",
        "  frankenctl verify compile-artifact --input <artifact.json> [--output <report.json>]",
        "  frankenctl verify receipt --input <verifier_input.json> --receipt-id <id> [--summary] [--output <report.json>]",
        "  frankenctl benchmark run [--seed <u64>] [--run-id <id>] [--run-date <YYYY-MM-DD>]",
        "      [--profile small|medium|large]... [--family <name>]... [--out-dir <path>]",
        "      # synthetic control-plane lifecycle suite (js_runtime_execution_included=false)",
        "  frankenctl benchmark compare --manifest <comparison-manifest.json>",
        "      [--run-id <id>] [--run-date <YYYY-MM-DD>] [--out-dir <path>]",
        "  frankenctl benchmark score --input <publication_gate_input.json>",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>] [--output <path>]",
        "  frankenctl benchmark verify --bundle <dir> [--summary] [--output <report.json>]",
        "  frankenctl replay run --trace <trace.json> [--compare-trace <trace.json>]",
        "      [--mode strict|best-effort|validate] [--out <report.json>]",
        "  frankenctl replay debug --trace <trace.json> [--script <commands.jsonl>] [--out <transcript.jsonl>]",
        "  frankenctl differential-oracle run --input <source.js>",
        "      [--case-id <id>] [--timeout-ms <u64>] [--out <report.json>]",
        "  frankenctl differential-oracle perf --manifest <manifest.json>",
        "      [--out <report.json>] [--events <events.jsonl>] [--warmup <u32>] [--samples <u32>]",
        "      [--tier-control]  # same-binary Tier-I vs Tier-R keep/kill/inconclusive arm",
        "  frankenctl oracle run <input.js> [--engines franken,node,bun,core] [--bundle <dir>]",
        "      [--case-id <id>] [--timeout-ms <u64>] [--engine-budget <u64>]",
        "      [--node-bin <path>] [--bun-bin <path>] [--out <report.json>] [--json]",
        "      # operator-facing differential oracle; emits a content-addressed bundle",
        "      # exit codes: 0 consensus · 3 divergence · 4 insufficient-data/degraded",
        "  frankenctl oracle report <bundle-dir|manifest.json> [--json]",
        "      # validates bundle integrity (sha256) and renders the recorded verdict",
        "  frankenctl react compile|build|doctor|contract [options]  # React integration surfaces",
        "",
        "OPERATOR/DEVELOPMENT SURFACES (unsupported in production):",
        "  frankenctl witness trust-root|evaluate|approve [options]  # explicit policy assessment and independent approvals",
        "  frankenctl gates <gate-type> [options]  # validation gates - use for dev/CI only",
        "  frankenctl reports <report-type> [options]  # analysis reports - use for dev/CI only",
        "  frankenctl test <test-type> [options]  # testing tools - use for dev/CI only",
        "  frankenctl synth <synth-type> [options]  # synthesis tools - experimental",
        "  frankenctl orchestrate <orchestrate-type> [options]  # orchestration tools - experimental",
        "  frankenctl runtime <runtime-type> [options]  # runtime diagnostics - experimental",
        "",
        "IMPORTANT: Operator/development surfaces may change without notice.",
        "Production use should rely only on the documented production-ready surfaces.",
        "Submit issues with reproduction bundles following docs/templates/ for support.",
        "",
        "benchmark families:",
        "  boot-storm",
        "  capability-churn",
        "  mixed-cpu-io-agent-mesh",
        "  reload-revoke-churn",
        "  adversarial-noise-under-load",
    ]
    .join("\n")
}

fn command_label(command: &CommandSpec) -> &'static str {
    match command {
        CommandSpec::Version => "version",
        CommandSpec::Help => "help",
        CommandSpec::HelpTopic(_) => "help",
        CommandSpec::Compile(_) => "compile",
        CommandSpec::Check(_) => "check",
        CommandSpec::Witness(_) => "witness",
        CommandSpec::Onboard(_) => "onboard",
        CommandSpec::DiffBehavior(_) => "diff-behavior",
        CommandSpec::Run(_) => "run",
        CommandSpec::EvidenceInit(_) => "evidence-init",
        CommandSpec::Explain(_) => "explain",
        CommandSpec::Claims(ClaimsArgs {
            mode: ClaimsMode::Explain(_),
        }) => "claims-explain",
        CommandSpec::Doctor(_) => "doctor",
        CommandSpec::Verify(_) => "verify",
        CommandSpec::Benchmark(_) => "benchmark",
        CommandSpec::Replay(_) => "replay",
        CommandSpec::ReplayDebug(_) => "replay-debug",
        CommandSpec::DifferentialOracle(_) => "differential-oracle",
        CommandSpec::Oracle(OracleArgs {
            mode: OracleMode::Run(_),
        }) => "oracle-run",
        CommandSpec::Oracle(OracleArgs {
            mode: OracleMode::Report(_),
        }) => "oracle-report",
        CommandSpec::React(ReactArgs::Compile(_)) => "react-compile",
        CommandSpec::React(ReactArgs::Build(_)) => "react-build",
        CommandSpec::React(ReactArgs::Doctor(_)) => "react-doctor",
        CommandSpec::React(ReactArgs::Contract(_)) => "react-contract",
        CommandSpec::Gates(_) => "gates",
        CommandSpec::Reports(_) => "reports",
        CommandSpec::Test(_) => "test",
        CommandSpec::Synth(_) => "synth",
        CommandSpec::Orchestrate(_) => "orchestrate",
        CommandSpec::Runtime(_) => "runtime",
        CommandSpec::AgentSandbox(_) => "agent-sandbox",
    }
}

fn render_react_doctor_summary(output: &ReactDoctorCommandOutput) -> String {
    let summary = &output.support_bundle.summary;
    [
        "react doctor summary:".to_string(),
        format!("  ready: {}", output.ready),
        format!("  blocked: {}", output.blocked),
        format!("  entries analyzed: {}", output.entries_analyzed),
        format!("  blockers: {}", output.preflight.blocker_count()),
        format!("  advisories: {}", output.preflight.advisory_count()),
        format!(
            "  repro entries: {}",
            output.support_repro_index.entry_count
        ),
        format!("  aggregate score: {}", summary.aggregate_score),
    ]
    .join("\n")
}

fn command_remediation(command: &str) -> &'static str {
    match command {
        "compile" => "Verify --input/--out paths and parse goal, then rerun `frankenctl compile`.",
        "check" => {
            "Verify the source path and parse goal (try --goal module for files with imports), then rerun `frankenctl check`."
        }
        "run" => "Verify extension source path and `--extension-id`, then rerun `frankenctl run`.",
        "witness" => {
            "Verify the independently pinned root, epoch, signed candidate/report, private key permissions, and unused output path; see `frankenctl witness --help`."
        }
        "evidence-init" => {
            "Choose unused key/snapshot paths in existing directories; retain the private seed and independently pin the public snapshot digest."
        }
        "explain" => "Verify the explain bundle path, then rerun `frankenctl explain`.",
        "claims-explain" => {
            "Verify the claim id, matrix path, artifact paths, and optional Beads JSONL snapshot, then rerun `frankenctl claims explain`."
        }
        "doctor" => {
            "Verify runtime diagnostics input, optional signal paths, and then rerun `frankenctl doctor`."
        }
        "verify" => "Inspect input artifact/receipt payload and rerun `frankenctl verify ...`.",
        "benchmark" => {
            "Validate benchmark subcommand args (run|score|verify), then rerun `frankenctl benchmark ...`."
        }
        "replay" => "Validate trace JSON and mode, then rerun `frankenctl replay run`.",
        "differential-oracle" => {
            "Validate the JS fixture path and timeout, then rerun `frankenctl differential-oracle run`."
        }
        "oracle-run" => {
            "Validate the JS input path, --engines selection, and optional --bundle dir, then rerun `frankenctl oracle run`."
        }
        "oracle-report" => {
            "Point the argument at an oracle-run bundle directory (or its manifest.json/report.json), then rerun `frankenctl oracle report`."
        }
        "react-compile" | "react-build" => {
            "Inspect `frankenctl react contract` and rerun with a declared source-form/runtime/target combination."
        }
        "react-doctor" => {
            "Validate the mismatch catalog path and optional filtering flags, then rerun `frankenctl react doctor`."
        }
        "react-contract" => {
            "Rerun `frankenctl react contract` to inspect the current machine-readable React CLI contract."
        }
        _ => "Run `frankenctl --help` for command usage details.",
    }
}

fn format_cli_error(trace_id: &str, command: &str, error: &str, remediation: &str) -> String {
    format!(
        "[frankenctl trace_id={trace_id} command={command}] {error}\nremediation: {remediation}"
    )
}

fn compile_usage() -> String {
    [
        "compile usage:",
        "  frankenctl compile --input <source.js> --out <artifact.json> [--goal script|module]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "      [--generated-unix-ns <u64>]  # fixed clock input for byte-identical proof runs",
    ]
    .join("\n")
}

fn check_usage() -> String {
    [
        "check usage:",
        "  frankenctl check <file> [--goal script|module] [--format human|json] [--out <bundle-dir>]",
        "      [--emit-witness <draft.json> --witness-signing-key <private.seed> --witness-epoch <n>]",
        "  frankenctl check --input <file> [--format json] [--out <bundle-dir>]",
        "",
        "  Parses + lowers <file> to IR2 and reports, projected onto source spans:",
        "    - the minimal capability footprint required by its SUPPORTED syntax,",
        "    - each ambient-authority access rejected at the lowering boundary",
        "      (error[FE-CAP-0001], with the implied RuntimeCapability + span),",
        "    - IFC findings (denied flow error[FE-CAP-0002]; declassification",
        "      obligation error[FE-CAP-0003]),",
        "    - a least-authority suggestion.",
        "  This is the inferred authority footprint for SUPPORTED syntax — not a proof",
        "  of noninterference for arbitrary JS/TS. Unanalyzable constructs fail closed.",
        "",
        "  exit codes: 0 = clean, 1 = findings present, 2 = unanalyzable (fail-closed)",
        "  --out <dir> writes a content-addressed run_manifest.json + events.jsonl bundle.",
        "  Witness emission requires all three witness flags. The private key is an exact",
        "  32-byte seed in an owner-only regular file on supported Unix platforms.",
        "  The signed result is Draft, records zero empirical trials, and does not",
        "  authorize execution. A policy authority must independently evaluate and sign",
        "  promotion evidence before a pinned trust root can admit it as Active.",
    ]
    .join("\n")
}

/// Shared help text for the limit flags of `run` and `agent-sandbox`
/// (bd-9vouw.58).
const EXECUTION_LIMITS_HELP: &str =
    "  Limit flags (all optional, all recorded in the report's replay input):
  --max-heap-objects caps live heap objects (default 100000 on the
  deterministic profile, 1000000 on the throughput profile).
  --max-heap-bytes caps estimated memory (default 64 MiB / 512 MiB).
  --max-console-entries sizes the console transcript (default 100000 /
  1000000; past it the run fails closed). --max-source-bytes caps the
  source size (default 1 MiB).";

fn witness_usage() -> String {
    [
        "witness usage:",
        "  frankenctl witness trust-root --synthesizer-key <public-key-hex>...",
        "      --promotion-key <public-key-hex>... --quorum <n> --out <new-root.json>",
        "  frankenctl witness observe --witness <signed-draft.json> --input <source.js>",
        "      --corpus <cases.json> --signing-key <private.seed> <trust-flags>",
        "      --observations-out <new-transcript.json> --out <new-observed-draft.json>",
        "      [--candidate-capability <canonical-runtime-tag>...]",
        "      [--instruction-budget <n>] [--max-executions <n>] [--allow-process-shape-reads]",
        "  frankenctl witness evaluate --witness <candidate.json> --theorem-input <model.json>",
        "      --signing-key <private.seed> --out <new-theorem-report.json> <trust-flags>",
        "  frankenctl witness approve --witness <candidate-or-partial.json>",
        "      --theorem-report <signed-report.json> --approval-key <private.seed>...",
        "      --out <new-candidate.json> <trust-flags>",
        "",
        "trust-flags (all required for observe, evaluate, and approve):",
        "  --witness-trust-root <root.json> --expected-witness-trust-digest <digest> --witness-epoch <n>",
        "",
        "notes:",
        "  trust-root accepts explicit 32-byte Ed25519 PUBLIC keys encoded as 64 hex characters.",
        "  It prints the canonical role/quorum digest to pin independently for run/replay.",
        "  Obtain each key through the corresponding authority's trusted channel; the",
        "  command validates the configuration but does not establish the owners' identities.",
        "  observe authenticates the source-bound draft and executes each corpus case",
        "  under the baseline and proposed subset, then removes one authority at a time.",
        "  Without --candidate-capability the original envelope is preserved. Repeated",
        "  flags select retained authorities and their signed operation tags; they",
        "  cannot add authority absent from the authenticated predecessor envelope.",
        "  The corpus schema is frankenengine.native-observation-corpus.v1, with cases:",
        "    {\"case_id\":\"case-1\",\"clock_epoch_ms\":0,\"process_argv\":[],\"host_effects\":[]}",
        "  Each case must have a distinct input context. Host effects come only from",
        "  an exact recorded tape; observation never performs live external effects.",
        "  Source is limited to 1 MiB and corpus JSON to 16 MiB. Process shape reads",
        "  require the explicit flag; module loading, spawning, and declassification",
        "  require authority layers this native observation command does not provide.",
        "  A divergence writes a signed transcript and exits 3 without a witness.",
        "  Matching behavior writes a fresh Draft; insufficient observed confidence",
        "  also exits 3. Exit 0 means the Draft meets the structural approval floor.",
        "  Corpus evidence does not establish production coverage or burn-in duration.",
        "  evaluate authenticates the candidate and signs checks of the supplied",
        "  PromotionTheoremInput model with the candidate synthesizer's private key.",
        "  The signed report records failed checks too (exit 3); these cannot be approved.",
        "  Model checks do not create shadow observations or establish source completeness.",
        "  approve authenticates the report and preserves the existing empirical evidence.",
        "  Zero-trial check drafts and candidates below the validator's confidence floor",
        "  require real observed evidence from the synthesizer before approval is permitted.",
        "  Each operator can add their own approval without disclosing private keys to peers.",
        "  Incomplete quorum writes a Validated candidate and exits 3; the next operator",
        "  supplies that candidate and the same report. Quorum writes Promoted and exits 0.",
        "  Duplicate keys cannot increase quorum; altered or unknown earlier approvals fail.",
        "  No command marks a witness Active. Activation still requires real shadow",
        "  validation and a trusted host; a Promoted file cannot authorize frankenctl run.",
        "  Private key files contain exactly 32 raw seed bytes with private Unix permissions.",
        "  Output paths must be new files in existing directories; input artifacts and",
        "  existing output files are never overwritten by these commands.",
    ]
    .join("\n")
}

fn evidence_usage() -> String {
    [
        "evidence usage:",
        "  frankenctl evidence init --producer-id <id> --key-out <private.seed>",
        "      --trust-out <public.json> [--epoch <u64>]",
        "",
        "  Provision an initial runtime signing identity (rotation 1; epoch defaults to 1).",
        "  The OS generates the 32-byte private seed. It is written only to --key-out",
        "  with private Unix permissions; stdout contains public coordinates and paths.",
        "  Both destinations are created exclusively and must not already exist.",
        "  Parent directories must exist. Completed writes are synced. This is not an",
        "  atomic two-file transaction: errors identify retained partial files.",
        "  Retain the private seed outside run reports. Independently retain/enroll the",
        "  public snapshot digest before using it as an authenticated replay anchor.",
        "  Initialization and private seed-file loading require supported Unix systems.",
    ]
    .join("\n")
}

fn run_usage() -> String {
    [
        "run usage:",
        "  frankenctl run --input <source.js> --extension-id <id> [--goal script|module|commonjs]",
        "      [--module-root <dir>] [--out <report.json>] [--state-db <state.db>] [--witness <witness.json>]",
        "      [--witness-trust-root <root.json> --expected-witness-trust-digest <64-hex-digest> --witness-epoch <n>]",
        "      [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <bundle-dir>]",
        "      [--explain [bundle.json]] [--explain-out <bundle.json>]",
        "      [--emit-trace <trace.json>] [--emit-guardplane-latency <latency.json>]",
        "      [--emit-profile <profile.json>]",
        "      [--clock-epoch <ms|now>] [--cell-close-budget-ms <n>]",
        "      [--emit-evidence-trust <public-trust.json>]",
        "      [--evidence-key-file <private.seed> --evidence-producer-id <id>",
        "       --trust-snapshot <public.json> --expected-trust-digest <64-hex-digest>]",
        "      [--instruction-budget <n>] [--parser-max-tokens <n>] [--max-heap-objects <n>]",
        "      [--max-heap-bytes <n>] [--max-console-entries <n>] [--max-source-bytes <n>]",
        "",
        "  --goal commonjs runs the entry as a CommonJS module, as Node runs a .js",
        "  entry outside a \"type\": \"module\" package: require, module, exports,",
        "  __filename and __dirname are defined and relative requires load files.",
        "  Module loads stay inside --module-root (default: the entry's directory).",
        "  Without --goal, .mjs/.mts run as ES modules and .cjs/.cts as CommonJS;",
        "  a .js/.ts entry runs as an ES module when its nearest package.json says",
        "  \"type\": \"module\"; anything else runs as a script.",
        "",
        "  --instruction-budget overrides the interpreter instruction budget (default",
        "  100000, at most 10000000000). Exhaustion still fails closed; the value is",
        "  recorded in the report's replay input so strict replay reuses it.",
        "",
        "  --parser-max-tokens overrides the parser token budget for the entry file",
        "  and required modules (default 65536, at most 16777216; lodash.js needs",
        "  121349). Exhaustion still fails closed; the value is recorded in the",
        "  report's replay input so strict replay reuses it.",
        "",
        EXECUTION_LIMITS_HELP,
        "",
        "  --emit-trace writes the run's recorded nondeterminism trace — the",
        "  exact input `frankenctl replay debug --trace` consumes, enabling",
        "  end-to-end interpreter-state inspection with `--input <source>`.",
        "",
        "  --emit-profile writes unsigned opcode counts, handler timing samples,",
        "  hotspots, and object/array allocation counters to a separate JSON file.",
        "  It selects canonical Tier R and includes instrumentation overhead;",
        "  these timings do not measure compact Tier-I performance. The signed",
        "  replay input retains the dispatch choice, but never the timing data.",
        "  Verified interpreter failures also export their collected prefix.",
        "",
        "  --emit-evidence-trust exports only the run signer's public runtime",
        "  trust snapshot; the report prints its evidence_trust_snapshot_digest.",
        "  This is the canonical semantic snapshot digest, not the file's SHA256.",
        "  Retain and pin that digest through a trusted channel at run time for",
        "  authenticated replay. Export alone does not enroll a trusted runtime.",
        "",
        "  All four configured-signing flags are required together. The private seed",
        "  must be an exact 32-byte regular file; symlinks and special files are refused.",
        "  Its Unix permissions must exclude all group/other access (0600 or 0400).",
        "  The independent pin authenticates the complete public snapshot; its epoch",
        "  becomes the run epoch. The selected producer/key must be active there.",
        "  Repeated invocations retain that identity and pin. --emit-evidence-trust",
        "  preserves the complete pinned lineage, including keys for other producers.",
        "  Use `frankenctl evidence init --help` to provision a new initial identity.",
        "  Configured key-file loading requires supported Unix systems. Without these",
        "  flags each run continues to create a fresh runtime identity.",
        "",
        "  --witness requires all three witness-trust flags. Only Active witnesses",
        "  signed by the independently pinned synthesis/promotion authorities are",
        "  accepted at the explicit current epoch. This epoch must agree with any",
        "  configured evidence authority. Declared source and parse-goal bindings are enforced.",
        "  Pin CapabilityWitnessTrustRoot::canonical_digest(), not the JSON file hash",
        "  or any digest supplied by a witness/report. Drafts from check need separate",
        "  promotion; old synthesis-only promotion signatures must be reapproved.",
        "",
        "  --certificate-out <bundle-dir> (requires --data-contract) writes the",
        "  signed E8 certificate bundle assembled from the run's recorded",
        "  evidence: non_use_certificate.json, use_certificate.json,",
        "  declassification_receipts.jsonl, capability_trace.jsonl, repro.lock,",
        "  and audit.md. Negative claims are evaluated fail-closed within the",
        "  explicit-flow analyzed scope; the certificate status stays",
        "  `uncertified` while the E8 refusal ledger blocks certification.",
        "",
        "  A post-evidence lifecycle failure exits 2 and emits a structured",
        "  orchestration-failure report containing the verified exact batch",
        "  explicitly marked uncommitted. --out receives the same report.",
        "  A terminal interpreter failure whose recorder, module checks and cell",
        "  cleanup finish successfully instead commits its failure decision and",
        "  signed execution prefix. replay run verifies the exact failure without",
        "  repeating live host effects. This prefix is not a successful IR4 witness.",
    ]
    .join("\n")
}

fn agent_sandbox_usage() -> String {
    [
        "agent-sandbox usage:",
        "  frankenctl agent-sandbox --manifest <agent_sandbox_manifest.json> --input <generated.js>",
        "      [--goal script|module] [--out <report.json>]",
        "      [--emit-evidence-trust <public-trust.json>]",
        "      [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <bundle-dir>]",
        "      [--cell-close-budget-ms <n>] [--instruction-budget <n>] [--max-heap-objects <n>]",
        "      [--max-heap-bytes <n>] [--max-console-entries <n>] [--max-source-bytes <n>]",
        "",
        "  Runs AI-agent-generated code under the tool authority the manifest",
        "  declares (franken-engine.agent-sandbox-manifest.v1): each tool grant",
        "  maps to an engine capability tag (unknown tags are refused",
        "  fail-closed), tool calls route through the capability-typed hostcall",
        "  membrane, and the guardplane watches agent actions as a behavior",
        "  firewall (allow -> challenge -> sandbox -> suspend -> terminate ->",
        "  quarantine) that cannot be opted out of.",
        "",
        "  Host I/O stays deny-all unless the manifest declares host_io_root;",
        "  network tool grants additionally require network_allowlist (exact",
        "  numeric IP:port destinations), or acknowledge_unfiltered_network:",
        "  true for public-Internet-only egress. An allowlist takes precedence;",
        "  [] denies all connections. Every DNS candidate must be approved.",
        "",
        "  With --data-contract and --certificate-out, the signed E8",
        "  certificate bundle is written on exit with the agent's effective",
        "  tool authority as its runtime-granted capability set — this is the",
        "  tool-runner shim contract an agent framework consumes.",
        "",
        "  A post-evidence lifecycle failure exits 2 and emits the same",
        "  structured, explicitly uncommitted exact-chain failure report as run.",
        "  Terminal interpreter failures, including host I/O budget exhaustion,",
        "  commit signed failure evidence after successful recorder/module/cell",
        "  finalization. replay run restores the manifest and recorded prefix",
        "  without opening host_io_root or dispatching live writes or network I/O.",
        "  --emit-evidence-trust exports the public signer snapshot and prints",
        "  its canonical digest; retain and pin it independently for authenticated",
        "  replay of successful or failed sandbox runs.",
        "",
        "  exit codes: 0 = the agent ran to completion (allow/challenge/sandbox),",
        "  3 = the guardplane contained it (suspend/terminate/quarantine; the",
        "  report is still written), 2 = refused or failed closed.",
        "",
        "  --instruction-budget overrides the interpreter instruction budget",
        "  (default 100000, at most 10000000000).",
        EXECUTION_LIMITS_HELP,
    ]
    .join("\n")
}

fn explain_usage() -> String {
    [
        "explain usage:",
        "  frankenctl explain <bundle.json> [--format summary|json] [--out <path>] [--emit-bundle <dir>]",
        "  frankenctl explain --input <bundle.json> [--format summary|json] [--out <path>]",
        "",
        "  --emit-bundle <dir> writes the full derived view bundle over the index:",
        "    explain.md          human-readable allow/deny/.../quarantine \"why\" story",
        "                        with per-decision source links,",
        "    evidence_graph.json source/IR/decision/receipt/evidence/replay/claim nodes + edges,",
        "    replay.json         strict/validate modes + divergence classification,",
        "    counterfactuals.json indexed counterfactual pointers,",
        "    commands.txt        operator-verification commands,",
        "    repro.lock          deterministic content-address over every indexed artifact,",
        "    explain.json        a copy of the index itself.",
        "  Every view is a pure projection over the index — never a second truth model.",
    ]
    .join("\n")
}

fn claims_usage() -> String {
    [
        "claims usage:",
        "  frankenctl claims explain <FE-CLAIM-NNN> [--matrix <matrix.json>]",
        "      [--beads-jsonl <issues.jsonl>|--no-beads] [--format human|json] [--out <path>]",
        "",
        "  The claims surface is an advisory proof-reader over existing claim matrix",
        "  and artifact state. It does not promote claim wording, run replay, mutate",
        "  Beads, or change evidence bundles.",
    ]
    .join("\n")
}

fn claims_explain_usage() -> String {
    [
        "claims explain usage:",
        "  frankenctl claims explain <FE-CLAIM-NNN> [--matrix docs/claim_to_proof_matrix_v1.json]",
        "      [--beads-jsonl .beads/issues.jsonl|--no-beads]",
        "      [--format human|json] [--out <path>]",
        "",
        "  Decisions: supported, not_promotable, degraded, unsupported, fail_closed.",
        "  Observed claims fail closed when required artifacts are absent, mock-",
        "  contaminated, or contradicted by owning Beads state.",
    ]
    .join("\n")
}

fn doctor_usage() -> String {
    [
        "doctor usage:",
        "  frankenctl doctor (--input <runtime_input.json> | --artifact-dir <artifacts/<gate>/<ts>>)",
        "      [--summary] [--out-dir <path>]",
        "      [--workload-id <id>] [--package-name <name>] [--target-platform <value>]...",
        "      [--signals <signals.json>] [--advisories <signals_or_bundle.json>]",
        "      [--scenario-report <compatibility_scenario_report.json>] [--platform-signals <signals.json>]",
        "      [--extension-id <id>] [--trace-id <id>] [--start-ns <u64>] [--end-ns <u64>]",
        "      [--severity info|warning|critical] [--decision-type <snake_case_decision_type>]",
        "      [--redact-key <key_fragment>]...",
    ]
    .join("\n")
}

fn verify_usage() -> String {
    [
        "verify usage:",
        "  frankenctl verify compile-artifact --input <artifact.json> [--output <report.json>]",
        "  frankenctl verify receipt --input <verifier_input.json> --receipt-id <id> [--summary] [--output <report.json>]",
    ]
    .join("\n")
}

fn verify_compile_artifact_usage() -> String {
    [
        "verify compile-artifact usage:",
        "  frankenctl verify compile-artifact --input <artifact.json> [--output <report.json>]",
    ]
    .join("\n")
}

fn verify_receipt_usage() -> String {
    [
        "verify receipt usage:",
        "  frankenctl verify receipt --input <verifier_input.json> --receipt-id <id> [--summary] [--output <report.json>]",
    ]
    .join("\n")
}

fn benchmark_usage() -> String {
    [
        "benchmark usage:",
        "  frankenctl benchmark run [--seed <u64>] [--run-id <id>] [--run-date <YYYY-MM-DD>]",
        "      [--profile small|medium|large]... [--family <name>]... [--out-dir <path>]",
        "  frankenctl benchmark compare --manifest <comparison-manifest.json>",
        "      [--run-id <id>] [--run-date <YYYY-MM-DD>] [--out-dir <path>]",
        "  frankenctl benchmark score --input <publication_gate_input.json>",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>] [--output <path>]",
        "  frankenctl benchmark verify --bundle <dir> [--summary] [--output <report.json>]",
    ]
    .join("\n")
}

fn benchmark_run_usage() -> String {
    [
        "benchmark run usage:",
        "  frankenctl benchmark run [--seed <u64>] [--run-id <id>] [--run-date <YYYY-MM-DD>]",
        "      [--profile small|medium|large]... [--family <name>]... [--out-dir <path>]",
        "",
        "notes:",
        "  measures synthetic extension_lifecycle_control_plane transitions",
        "  (js_runtime_execution_included=false); use `benchmark compare` or",
        "  `differential-oracle perf` for live JS execution benchmarks.",
    ]
    .join("\n")
}

fn benchmark_compare_usage() -> String {
    [
        "benchmark compare usage:",
        "  frankenctl benchmark compare --manifest <comparison-manifest.json>",
        "      [--run-id <id>] [--run-date <YYYY-MM-DD>] [--out-dir <path>]",
    ]
    .join("\n")
}

fn benchmark_score_usage() -> String {
    [
        "benchmark score usage:",
        "  frankenctl benchmark score --input <publication_gate_input.json>",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>] [--output <path>]",
    ]
    .join("\n")
}

fn benchmark_verify_usage() -> String {
    [
        "benchmark verify usage:",
        "  frankenctl benchmark verify --bundle <dir> [--summary] [--output <report.json>]",
    ]
    .join("\n")
}

fn replay_usage() -> String {
    [
        "replay usage:",
        "  frankenctl replay run --trace <trace.json> [--mode strict|best-effort|validate] [--out <report.json>]",
        "  frankenctl replay debug --trace <trace.json> [--script <commands.jsonl>] [--out <transcript.jsonl>]",
    ]
    .join("\n")
}

fn replay_debug_usage() -> String {
    [
        "replay debug usage:",
        "  frankenctl replay debug --trace <trace.json>",
        "      [--script <commands.jsonl>] [--events <debugger_events.json>]",
        "      [--state-snapshots <interpreter_state_snapshots.json>]",
        "      [--input <source.js>] [--input-goal script|module]",
        "      [--checkpoint-interval <ticks>] [--mode strict|best-effort|validate]",
        "      [--out <transcript.jsonl>]",
        "",
        "notes:",
        "  Drives the evidence-aware time-travel debugger over a captured",
        "  nondeterminism trace through the JSON-line robot protocol. Commands",
        "  are read from --script (one JSON object per line; blank lines and",
        "  `#` comments skipped) or stdin; every command yields exactly one",
        "  JSON response line on stdout. Identical trace + script input gives",
        "  a byte-identical transcript.",
        "",
        "  commands: {\"cmd\":\"state\"} | {\"cmd\":\"step\"} | {\"cmd\":\"back\"} |",
        "    {\"cmd\":\"goto\",\"tick\":N} | {\"cmd\":\"run_until_break\"} |",
        "    {\"cmd\":\"inspect\"} | {\"cmd\":\"inspect\",\"tick\":N} |",
        "    {\"cmd\":\"add_breakpoint\",\"breakpoint\":{...}} |",
        "    {\"cmd\":\"remove_breakpoint\",\"id\":N} | {\"cmd\":\"list_breakpoints\"} |",
        "    {\"cmd\":\"why\",\"tick\":N} | {\"cmd\":\"events_at\",\"tick\":N}",
        "",
        "  --events supplies a normalized DebuggerEvent JSON array (IFC label",
        "  levels, capability outcomes, posterior observations) so breakpoints",
        "  like label_level_at_least / capability_denied /",
        "  malicious_posterior_above and `why` have evidence to bind to.",
        "  --state-snapshots supplies InterpreterStateSnapshot JSON captured",
        "  by the real interpreter replay path; inspect fails closed when the",
        "  selected tick has no supplied snapshot.",
        "  --input supplies the program source itself: inspect requests for",
        "  ticks without a supplied snapshot then re-execute the REAL",
        "  interpreter (deterministically, with a state capture armed at the",
        "  tick) and serve registers, heap values, and IFC labels from that",
        "  run. The re-execution's nondeterminism trace must match the loaded",
        "  --trace event-for-event or the inspect fails closed (the module",
        "  does not correspond to the trace). --input-goal sets its parse",
        "  goal (default script).",
    ]
    .join("\n")
}

/// bd-mpu1z: where the re-executed decisions differ from the ones a run
/// report claims (containment action, lane, expected loss and every evidence
/// entry's candidates and chosen action).
fn run_report_decision_divergences(
    report: &ReplayableRunReport,
    replayed: &OrchestratorResult,
) -> Vec<String> {
    let mut divergences = Vec::new();
    let reported_and_actual = [
        (
            "containment action",
            report.containment_action.clone(),
            replayed.containment_action.to_string(),
        ),
        ("lane", report.lane.clone(), replayed.lane.to_string()),
        (
            "lane reason",
            report.lane_reason.clone(),
            replayed.lane_reason.to_string(),
        ),
        (
            "expected loss (millionths)",
            report.expected_loss_millionths.to_string(),
            replayed.expected_loss_millionths.to_string(),
        ),
    ];
    for (field, reported, actual) in reported_and_actual {
        if reported != actual {
            divergences.push(format!(
                "re-executed {field} `{actual}` differs from the reported `{reported}`"
            ));
        }
    }
    let reported_entries = &report.evidence_chain_artifact.entries;
    if report.evidence_entries != reported_entries.len()
        || reported_entries.len() != replayed.evidence_entries.len()
    {
        divergences.push(format!(
            "re-execution produced {} evidence entries; the report claims {} and carries {}",
            replayed.evidence_entries.len(),
            report.evidence_entries,
            reported_entries.len()
        ));
        return divergences;
    }
    for (index, (reported, actual)) in reported_entries
        .iter()
        .zip(&replayed.evidence_entries)
        .enumerate()
    {
        // Signatures, timestamps and producer identities differ on a fresh
        // replay. The original batch is authenticated separately when trust
        // inputs are supplied; the deterministic decisions still compare.
        if reported.decision_type != actual.decision_type
            || reported.candidates != actual.candidates
            || reported.chosen_action != actual.chosen_action
        {
            divergences.push(format!(
                "evidence entry {index}: re-executed decision `{}` differs from the reported `{}`",
                actual.chosen_action.action_name, reported.chosen_action.action_name
            ));
        }
    }
    divergences
}

fn replay_run_usage() -> String {
    [
        "replay run usage:",
        "  frankenctl replay run --trace <trace.json> [--compare-trace <trace.json>]",
        "      [--mode strict|best-effort|validate] [--out <report.json>]",
        "      [--fleet-trace <dir|trace.json>]",
        "      [--trust-snapshot <public-trust.json> --expected-trust-digest <sha256>]",
        "      [--witness-trust-root <root.json> --expected-witness-trust-digest <sha256> --witness-epoch <n>]",
        "",
        "notes:",
        "  Without --compare-trace, --trace must be a frankenctl run or agent-sandbox report;",
        "  replay re-parses, re-lowers, and re-executes its embedded source and",
        "  compares the IR3 hash, unsigned IR4 execution content, and recorded",
        "  nondeterminism transcript. Synthetic trace self-comparison is refused.",
        "  Without trust flags, this checks reproducibility and reports",
        "  evidence_authenticated=false; it does not authenticate runtime origin.",
        "  Supply both trust flags to authenticate the exact signed evidence",
        "  batch and signed replay input before executing any source, in every",
        "  replay mode. The pin is the canonical semantic trust-snapshot digest,",
        "  not a hash of the JSON file bytes. Pin the",
        "  snapshot digest independently of the report being checked. A digest",
        "  copied from an untrusted report is not a trust anchor. Runtime-only",
        "  key provenance and rotation windows are checked by the trust registry.",
        "  Older reports without signed inputs cannot use authenticated replay.",
        "  A report carrying a capability witness additionally requires all three",
        "  witness-trust flags, even in best-effort mode. Supply the root pin and",
        "  accepted epoch independently; trust is never inherited from a report.",
        "  The accepted epoch must match the recorded execution epoch. Witness",
        "  signatures, lifecycle, source binding and capability limits are rechecked.",
        "  New reports sign the exact imported sources and package-manifest hashes;",
        "  retain those files separately. Replay checks their bytes at each load.",
        "  Sandbox replay restores the recorded tool authority and guardplane policy,",
        "  consumes host-I/O recordings, and never opens the original live host root.",
        "  Committed terminal-failure reports replay the exact error and observed",
        "  prefix, including quotas, console and consumed effects. They report",
        "  failed_execution_content_match and do not claim successful IR4 content.",
        "  Trust flags cannot be combined with --compare-trace or --fleet-trace.",
        "  --compare-trace explicitly compares two nondeterminism trace files.",
        "  --fleet-trace stitches per-node traces into one globally-consistent",
        "  replay order (clock asc, node id, original local sequence), with",
        "  contiguous global sequences. Pass a directory (one file per node)",
        "  or a single additional trace file; --trace is the anchor",
        "  node and may also be in the directory. Duplicate node IDs fail.",
        "  Fleet comparison traces must come from assemble_fleet_trace; its",
        "  witness binds per-node source hashes and folded-decision summaries.",
        "  The fleet_nodes report preserves those original node commitments.",
    ]
    .join("\n")
}

fn differential_oracle_usage() -> String {
    [
        "differential-oracle usage:",
        "  frankenctl differential-oracle run --input <source.js>",
        "      [--case-id <id>] [--timeout-ms <u64>] [--out <report.json>]",
        "  frankenctl differential-oracle perf --manifest <manifest.json>",
        "      [--out <report.json>] [--events <events.jsonl>]",
        "      [--warmup <u32>] [--samples <u32>] [--case-timeout-ms <u64>]",
        "      [--engine-budget <u64>] [--node-bin <path>] [--bun-bin <path>] [--case <id>]...",
        "      [--tier-control]",
        "",
        "behavior:",
        "  run: executes one JS fixture across Node, Bun, franken-engine, and the franken-core-compatible baseline lane.",
        "  perf: measures steady-state throughput over a corpus and emits the Node/Bun denominator",
        "        with fairness enforcement (degraded receipt when rules are unmet).",
        "  perf --tier-control: prepares each case once, alternates production Tier-I and forced",
        "        Tier-R on fresh identical routers/cores, and emits a separate v1 matched-control report.",
        "  missing external runtimes produce unavailable backend receipts instead of failing the run.",
    ]
    .join("\n")
}

fn differential_oracle_run_usage() -> String {
    [
        "differential-oracle run usage:",
        "  frankenctl differential-oracle run --input <source.js>",
        "      [--case-id <id>] [--timeout-ms <u64>] [--out <report.json>]",
        "      [--engine-budget <u64>] [--engine-memory-budget <u64>]",
        "",
        "  --engine-budget overrides the in-process engine instruction budget so",
        "  long-running corpus programs can execute (the containment default is",
        "  intentionally small); node/bun have no analogous cap.",
        "  --engine-memory-budget overrides the engine heap-object ceiling (default",
        "  100k; the byte ceiling scales with it) so object-allocating corpus loops",
        "  can execute. The engine heap is append-only (no live-object reclamation),",
        "  so the count is total allocations; node/bun reclaim via GC instead.",
    ]
    .join("\n")
}

fn differential_oracle_perf_usage() -> String {
    [
        "differential-oracle perf usage:",
        "  frankenctl differential-oracle perf --manifest <manifest.json>",
        "      [--out <report.json>] [--events <events.jsonl>]",
        "      [--warmup <u32>] [--samples <u32>] [--case-timeout-ms <u64>]",
        "      [--engine-budget <u64>] [--node-bin <path>] [--bun-bin <path>] [--case <id>]...",
        "      [--tier-control]",
        "",
        "behavior:",
        "  measures warm steady-state throughput of every corpus case under Node, Bun, and the",
        "  native engine; cases enter the denominator only when the correctness arm reports",
        "  structured-value consensus. per-iteration timings stream to --events so diagnostic",
        "  ratios can be re-derived from raw data. v3 always records the fresh-engine/shared-realm",
        "  lifecycle asymmetry as a fairness violation and degrades rather than publishing a number.",
        "  --tier-control does not execute Node/Bun or alter v3; it emits the separate",
        "  franken-engine.tier-control-perf.v1 treatment/control report. A keep or kill verdict",
        "  requires the exact ordered source corpus and 3/30 protocol, a release-perf binary,",
        "  single-CPU Linux affinity, every case admitted, and a paired 95% interval wholly on",
        "  one side of the 1.05x floor; an overlapping interval is explicitly inconclusive.",
        "  Exit 0 means report generation succeeded; consumers must inspect summary.decision.",
        "  --case-timeout-ms is rejected in this mode; --engine-budget is its deterministic bound.",
    ]
    .join("\n")
}

fn oracle_usage() -> String {
    [
        "oracle usage (operator-facing differential oracle):",
        "  frankenctl oracle run <input.js> [--engines franken,node,bun,core] [--bundle <dir>]",
        "      [--case-id <id>] [--timeout-ms <u64>] [--engine-budget <u64>]",
        "      [--node-bin <path>] [--bun-bin <path>] [--out <report.json>] [--json]",
        "  frankenctl oracle report <bundle-dir|manifest.json> [--json]",
        "",
        "behavior:",
        "  run: executes one JS input across the selected engines, classifies any cross-runtime",
        "       divergence, and (with --bundle) writes a content-addressed bundle into a new",
        "       directory (a trusted/sticky parent must exist; the bundle path must not) that",
        "       `oracle report` can re-render and integrity-check.",
        "  report: validates a bundle's sha256 artifact set and bundle_id, then renders the",
        "          recorded backends, verdict, and any divergences.",
        "",
        "exit codes (run and report):",
        "  0  consensus across the selected engines",
        "  3  semantic divergence detected",
        "  4  insufficient data (selected status mismatch or requested reference unavailable / timed out / degraded)",
        "  2  usage or I/O error (e.g. bundle integrity failure)",
    ]
    .join("\n")
}

fn oracle_run_usage() -> String {
    [
        "oracle run usage:",
        "  frankenctl oracle run <input.js> [--engines franken,node,bun,core] [--bundle <dir>]",
        "      [--case-id <id>] [--timeout-ms <u64>] [--engine-budget <u64>]",
        "      [--engine-memory-budget <u64>] [--node-bin <path>] [--bun-bin <path>]",
        "      [--out <report.json>] [--json]",
        "",
        "  --engines  comma-separated subset of {node, bun, franken, core}; default is all four.",
        "             only the selected engines are executed and compared.",
        "  --bundle   write a content-addressed bundle (manifest.json + report.json + repro.lock,",
        "             plus degraded_receipt.json when a reference runtime is unavailable).",
        "             a trusted/sticky parent must exist; the bundle path must not; existing paths are refused.",
        "  --node-bin / --bun-bin  override the external binaries; otherwise $NODE / $BUN, then",
        "             `node` / `bun` on PATH (point --node-bin at genuine Node where `node` is a shim).",
        "  --engine-budget  raise the in-process engine instruction budget for long programs.",
        "  --engine-memory-budget  raise the engine heap-object ceiling (default 100k) for",
        "             object-allocating programs; the byte ceiling scales with it. The engine",
        "             heap is append-only (no GC), so this counts total allocations.",
        "  --out      additionally write the raw DifferentialOracleReport JSON to this path.",
        "  --json     emit a machine-parseable summary (robot mode) instead of the human view.",
        "",
        "  missing external runtimes produce unavailable backend receipts rather than failing the run.",
    ]
    .join("\n")
}

fn oracle_report_usage() -> String {
    [
        "oracle report usage:",
        "  frankenctl oracle report <bundle-dir|manifest.json> [--json]",
        "",
        "  validates the bundle's artifact sha256 set and its bundle_id content address, then",
        "  renders the recorded case, per-backend receipts, semantic verdict, and divergences.",
        "  a mismatched hash is a hard error (exit 2). --json emits the parseable summary.",
    ]
    .join("\n")
}

fn react_usage() -> String {
    [
        "react usage:",
        "  frankenctl react compile --input <path> --source-form <jsx|tsx|jsx-fragment>",
        "      [--runtime <classic|automatic>] [--out <report.json>]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "  frankenctl react build --entry <path> --target <ssr|client|hydration>",
        "      [--root <project>] [--runtime <classic|automatic>] [--external <specifier>=<URL>]",
        "      [--out-dir <assets>]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "  frankenctl react doctor --catalog <react_mismatch_catalog.json> [--summary]",
        "      [--min-severity <info|warning|error|critical>] [--include-resolved]",
        "      [--target <nodejs|bun|deno|v8_reference>] [--current-epoch <n>]",
        "      [--out <react_doctor_report.json>] [--trace-id <id>] [--decision-id <id>]",
        "      [--policy-id <id>]",
        "  frankenctl react contract [--out <react_cli_contract.json>]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "notes:",
        "  react compile executes shipped JSX/TSX capability rows and emits native pipeline output;",
        "  react build --target client compiles a bounded local ES-module graph to browser assets;",
        "  external runtime providers require explicit --external mappings. SSR/hydration fail closed.",
        "  react doctor consumes a machine-readable mismatch catalog and emits support guidance",
        "  for unsupported React product surfaces.",
    ]
    .join("\n")
}

fn react_compile_usage() -> String {
    [
        "react compile usage:",
        "  frankenctl react compile --input <path> --source-form <jsx|tsx|jsx-fragment>",
        "      [--runtime <classic|automatic|jsx-dev>] [--mode <development|production>] [--sourcemap]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "behavior:",
        "  emits a deterministic react-cli report tied to the embedded React capability contract",
        "  and includes generated code, optional V3 source maps, and receipt metadata.",
        "  jsx/tsx compile complete modules, preserving imports, exports and directive prologues.",
        "  jsx-fragment accepts a single JSX expression and does not accept --runtime.",
    ]
    .join("\n")
}

fn react_build_usage() -> String {
    [
        "react build usage:",
        "  frankenctl react build --entry <path> --target <ssr|client|hydration>",
        "      [--root <project>] [--runtime <classic|automatic>] [--external <specifier>=<URL>]",
        "      [--out-dir <assets>]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "behavior:",
        "  client preview: compiles local JS/JSX/TS/TSX ES modules with source maps and preserved imports.",
        "  --root bounds source access (default: entry directory); --external is repeatable.",
        "  --out-dir publishes index.html, import-map.json and modules under the graph hash.",
        "  Without --out-dir, the JSON report contains all generated assets.",
        "  Literal import('./module') calls join the bounded graph and retain lazy ESM execution.",
        "  Computed imports, import options and CommonJS are rejected; SSR and hydration remain unsupported.",
    ]
    .join("\n")
}

fn react_doctor_usage() -> String {
    [
        "react doctor usage:",
        "  frankenctl react doctor [--catalog <react_mismatch_catalog.json>] [--input <file|dir>] [--summary]",
        "      [--min-severity <info|warning|error|critical>] [--include-resolved]",
        "      [--target <nodejs|bun|deno|v8_reference>] [--current-epoch <n>]",
        "      [--out <react_doctor_report.json>] [--trace-id <id>] [--decision-id <id>]",
        "      [--policy-id <id>]",
        "",
        "behavior:",
        "  analyzes React JSX/TSX source files/trees (--input) and/or a deterministic React mismatch",
        "  catalog (--catalog), runs React-aware doctor/preflight analysis, and emits support-bundle",
        "  plus repro-index data in one machine-readable report.",
    ]
    .join("\n")
}

fn react_contract_usage() -> String {
    [
        "react contract usage:",
        "  frankenctl react contract [--out <react_cli_contract.json>]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "behavior:",
        "  prints the machine-readable React compile/build CLI contract synthesized from",
        "  docs/rgc_react_capability_contract_v1.json.",
    ]
    .join("\n")
}

// New consolidated subcommand group usage functions
fn gates_usage() -> String {
    [
        "gates usage:",
        "  frankenctl gates zero-placeholder --out-dir <dir> [--waivers <file>]",
        "  frankenctl gates signature-drift --out-dir <dir> [--config <file>]",
        "  frankenctl gates compounding-red-team --out-dir <dir> [--config <file>]",
        "  frankenctl gates erasure-bandwidth --out-dir <dir> [--config <file>]",
        "",
        "behavior:",
        "  validation gates for quality assurance and release gating.",
    ]
    .join("\n")
}

fn reports_usage() -> String {
    [
        "reports usage:",
        "  frankenctl reports parser-oracle [--partition <smoke|full|nightly>] [--gate-mode <report_only|fail_closed>] [--seed <u64>] [--fixture-catalog <path>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>] [--out <path>]",
        "  frankenctl reports lowering-gap [--out <file>]",
        "",
        "behavior:",
        "  generate analysis reports and evidence artifacts.",
    ]
    .join("\n")
}

fn test_usage() -> String {
    [
        "test usage:",
        "  frankenctl test test262 --out-dir <dir> [--suite-path <path>]",
        "  frankenctl test lockstep [--config <file>] [--out <file>]",
        "",
        "behavior:",
        "  testing and verification tools for correctness validation.",
    ]
    .join("\n")
}

fn synth_usage() -> String {
    [
        "synth usage:",
        "  frankenctl synth kernel-contract --out-dir <dir>",
        "  frankenctl synth law-mining [--out <file>]",
        "",
        "behavior:",
        "  synthesis and generation tools for runtime artifacts.",
    ]
    .join("\n")
}

fn orchestrate_usage() -> String {
    [
        "orchestrate usage:",
        "  frankenctl orchestrate context-refactor [--out <file>]",
        "  frankenctl orchestrate tail-latency --out-dir <dir>",
        "",
        "behavior:",
        "  orchestration and execution management tools.",
    ]
    .join("\n")
}

fn runtime_usage() -> String {
    [
        "runtime usage:",
        "  frankenctl runtime diagnostics --input <file> [--out-dir <dir>] [--summary]",
        "",
        "behavior:",
        "  runtime diagnostic and analysis tools.",
    ]
    .join("\n")
}

/// Node's package scope lookup for a `.js` (or type-stripped `.ts`) file
/// (bd-9vouw.419): the nearest package.json at or above the file's
/// directory decides, and `"type": "module"` makes the file an ES module.
/// The lookup stops at that package.json whatever it says. A file that
/// does not exist, or a package.json that is not a JSON object, keeps the
/// default goal.
fn package_scope_is_module(input: &Path) -> bool {
    let Ok(file) = std::fs::canonicalize(input) else {
        return false;
    };
    let mut directory = file.parent();
    while let Some(current) = directory {
        if let Ok(text) = std::fs::read_to_string(current.join("package.json")) {
            return serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|manifest| {
                    manifest
                        .get("type")
                        .and_then(serde_json::Value::as_str)
                        .map(|kind| kind == "module")
                })
                .unwrap_or(false);
        }
        directory = current.parent();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_engine::differential_oracle::{
        DifferentialComparisonMode, DifferentialDivergenceClass, DifferentialDivergenceFinding,
    };
    use frankenengine_engine::receipt_verifier_pipeline::VerifierLogEvent;
    use frankenengine_engine::runtime_diagnostics_cli::EvidenceSeverity;

    #[test]
    fn runtime_evidence_producer_ids_bind_each_fresh_run() {
        let first =
            runtime_evidence_producer_id_from_nonce("frankenctl.run", "source-hash", &[0x11; 16])
                .expect("first producer id");
        let second =
            runtime_evidence_producer_id_from_nonce("frankenctl.run", "source-hash", &[0x22; 16])
                .expect("second producer id");

        assert_ne!(first, second);
        assert!(first.starts_with("frankenctl.run:source-hash:"));
        assert!(second.starts_with("frankenctl.run:source-hash:"));
    }

    #[test]
    fn parse_version_command() {
        let args = vec!["version".to_string()];
        let parsed = parse_command(&args).expect("version command should parse");
        assert_eq!(parsed, CommandSpec::Version);
    }

    #[test]
    fn parse_compile_command() {
        let args = vec![
            "compile".to_string(),
            "--input".to_string(),
            "demo.js".to_string(),
            "--out".to_string(),
            "out.json".to_string(),
            "--goal".to_string(),
            "module".to_string(),
        ];
        let parsed = parse_command(&args).expect("compile command should parse");
        match parsed {
            CommandSpec::Compile(spec) => {
                assert_eq!(spec.input, PathBuf::from("demo.js"));
                assert_eq!(spec.out, PathBuf::from("out.json"));
                assert_eq!(spec.parse_goal, ParseGoal::Module);
            }
            other => panic!("expected compile command, got {other:?}"),
        }
    }

    #[test]
    fn parse_run_help_command() {
        let args = vec!["run".to_string(), "--help".to_string()];
        let parsed = parse_command(&args).expect("run --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Run));
    }

    /// bd-9vouw.415: without --goal, `.mjs` / `.mts` run as ES modules and
    /// `.cjs` / `.cts` as CommonJS modules, as Node runs them; other files
    /// stay scripts, and an explicit --goal wins.
    #[test]
    fn run_goal_defaults_from_the_input_extension_bd_9vouw_415() {
        let parse = |input: &str, goal: Option<&str>| {
            let mut args = vec![
                "run".to_string(),
                "--input".to_string(),
                input.to_string(),
                "--extension-id".to_string(),
                "ext".to_string(),
            ];
            if let Some(goal) = goal {
                args.push("--goal".to_string());
                args.push(goal.to_string());
            }
            match parse_command(&args).expect("run command should parse") {
                CommandSpec::Run(spec) => (spec.parse_goal, spec.commonjs_entry),
                other => panic!("expected run command, got {other:?}"),
            }
        };
        assert_eq!(parse("app.mjs", None), (ParseGoal::Module, false));
        assert_eq!(parse("app.mts", None), (ParseGoal::Module, false));
        assert_eq!(parse("app.cjs", None), (ParseGoal::Script, true));
        assert_eq!(parse("app.cts", None), (ParseGoal::Script, true));
        assert_eq!(parse("app.js", None), (ParseGoal::Script, false));
        assert_eq!(parse("app.ts", None), (ParseGoal::Script, false));
        assert_eq!(parse("app.mjs", Some("script")), (ParseGoal::Script, false));
        assert_eq!(parse("app.js", Some("commonjs")), (ParseGoal::Script, true));
    }

    /// bd-9vouw.419: a `.js` or `.ts` file whose nearest package.json says
    /// `"type": "module"` runs as an ES module without --goal; the nearest
    /// package.json decides even without a type; an explicit --goal wins.
    #[test]
    fn run_goal_follows_the_package_type_bd_9vouw_419() {
        let root = tempfile::tempdir().expect("temp dir");
        let esm = root.path().join("esm");
        let nested = esm.join("nested");
        let cjs = root.path().join("cjs");
        for directory in [&nested, &cjs] {
            std::fs::create_dir_all(directory).expect("create package directory");
        }
        std::fs::write(esm.join("package.json"), r#"{"type": "module"}"#).expect("write");
        std::fs::write(nested.join("package.json"), r#"{"name": "inner"}"#).expect("write");
        std::fs::write(cjs.join("package.json"), r#"{"type": "commonjs"}"#).expect("write");
        for file in [
            esm.join("app.js"),
            esm.join("app.ts"),
            nested.join("app.js"),
            cjs.join("app.js"),
        ] {
            std::fs::write(&file, "export {};").expect("write entry");
        }
        let parse = |input: &Path, goal: Option<&str>| {
            let mut args = vec![
                "run".to_string(),
                "--input".to_string(),
                input.display().to_string(),
                "--extension-id".to_string(),
                "ext".to_string(),
            ];
            if let Some(goal) = goal {
                args.push("--goal".to_string());
                args.push(goal.to_string());
            }
            match parse_command(&args).expect("run command should parse") {
                CommandSpec::Run(spec) => (spec.parse_goal, spec.commonjs_entry),
                other => panic!("expected run command, got {other:?}"),
            }
        };
        assert_eq!(parse(&esm.join("app.js"), None), (ParseGoal::Module, false));
        assert_eq!(parse(&esm.join("app.ts"), None), (ParseGoal::Module, false));
        assert_eq!(
            parse(&nested.join("app.js"), None),
            (ParseGoal::Script, false)
        );
        assert_eq!(parse(&cjs.join("app.js"), None), (ParseGoal::Script, false));
        assert_eq!(
            parse(&esm.join("app.js"), Some("script")),
            (ParseGoal::Script, false)
        );
    }

    #[test]
    fn parse_run_command_requires_flags_and_preserves_goal() {
        let args = vec![
            "run".to_string(),
            "--input".to_string(),
            "demo.js".to_string(),
            "--extension-id".to_string(),
            "ext-demo".to_string(),
            "--goal".to_string(),
            "module".to_string(),
            "--out".to_string(),
            "run.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("run command should parse");
        match parsed {
            CommandSpec::Run(spec) => {
                assert_eq!(spec.input, PathBuf::from("demo.js"));
                assert_eq!(spec.extension_id, "ext-demo");
                assert_eq!(spec.parse_goal, ParseGoal::Module);
                assert_eq!(spec.out, Some(PathBuf::from("run.json")));
                assert!(!spec.explain);
                assert_eq!(spec.explain_out, None);
                assert_eq!(spec.data_contract, None);
                assert_eq!(spec.data_contract_purpose, DEFAULT_DATA_CONTRACT_PURPOSE);
            }
            other => panic!("expected run command, got {other:?}"),
        }

        let missing_extension_id = vec![
            "run".to_string(),
            "--input".to_string(),
            "demo.js".to_string(),
        ];
        let error = parse_command(&missing_extension_id)
            .expect_err("run without extension-id should fail closed");
        assert_eq!(error, "run requires --extension-id <id>");
    }

    #[test]
    #[cfg(feature = "sibling-persistence")]
    fn parse_run_command_accepts_state_db_and_persists_replay_index_record() {
        use frankenengine_engine::storage_adapter::{
            DurableFrankensqliteStorageAdapter, EventContext, StorageAdapter, StoreKind, StoreQuery,
        };

        let dir = tempfile::tempdir().expect("tempdir");
        let src_path = dir.path().join("app.js");
        let db_path = dir.path().join("control_plane.db");
        let report_path = dir.path().join("report.json");
        fs::write(&src_path, "const x = 6 * 7; x;").expect("write source");

        let raw_args = vec![
            "run".to_string(),
            "--input".to_string(),
            src_path.display().to_string(),
            "--extension-id".to_string(),
            "ext-state-db".to_string(),
            "--state-db".to_string(),
            db_path.display().to_string(),
            "--out".to_string(),
            report_path.display().to_string(),
        ];
        let spec = match parse_command(&raw_args).expect("parse run --state-db") {
            CommandSpec::Run(spec) => *spec,
            other => panic!("expected Run, got {other:?}"),
        };
        assert_eq!(spec.state_db, Some(db_path.clone()));
        let code = execute_run(spec).expect("execute_run with --state-db");
        assert_eq!(code, 0);

        let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&db_path)
            .expect("reopen durable state-db");
        let ctx = EventContext::new("verify-trace", "verify-decision", "verify-policy")
            .expect("event ctx");
        let rows = adapter
            .query(
                StoreKind::ReplayIndex,
                &StoreQuery {
                    key_prefix: Some("runs/".to_string()),
                    metadata_filters: BTreeMap::new(),
                    limit: None,
                },
                &ctx,
            )
            .expect("query replay_index");
        assert_eq!(rows.len(), 1, "expected 1 durable replay_index run record");
        assert_eq!(
            rows[0].metadata.get("extension_id"),
            Some(&"ext-state-db".to_string())
        );
    }

    #[test]
    fn parse_run_command_accepts_explain_bundle_path() {
        let args = vec![
            "run".to_string(),
            "--input".to_string(),
            "demo.js".to_string(),
            "--extension-id".to_string(),
            "ext-demo".to_string(),
            "--explain".to_string(),
            "explain.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("run --explain command should parse");
        match parsed {
            CommandSpec::Run(spec) => {
                assert!(spec.explain);
                assert_eq!(spec.explain_out, Some(PathBuf::from("explain.json")));
            }
            other => panic!("expected run command, got {other:?}"),
        }
    }

    #[test]
    fn parse_run_command_accepts_data_contract() {
        let args = vec![
            "run".to_string(),
            "--input".to_string(),
            "agent.js".to_string(),
            "--extension-id".to_string(),
            "ext-e8".to_string(),
            "--data-contract".to_string(),
            "contract.json".to_string(),
            "--purpose".to_string(),
            "agent_sandbox".to_string(),
        ];
        let parsed = parse_command(&args).expect("run with data contract should parse");
        match parsed {
            CommandSpec::Run(spec) => {
                assert_eq!(spec.data_contract, Some(PathBuf::from("contract.json")));
                assert_eq!(spec.data_contract_purpose, "agent_sandbox");
                assert_eq!(spec.certificate_out, None);
            }
            other => panic!("expected run command, got {other:?}"),
        }
    }

    #[test]
    fn parse_run_command_accepts_certificate_out_with_data_contract() {
        let args = vec![
            "run".to_string(),
            "--input".to_string(),
            "agent.js".to_string(),
            "--extension-id".to_string(),
            "ext-e8".to_string(),
            "--data-contract".to_string(),
            "contract.json".to_string(),
            "--certificate-out".to_string(),
            "cert-bundle".to_string(),
        ];
        let parsed = parse_command(&args).expect("run with certificate out should parse");
        match parsed {
            CommandSpec::Run(spec) => {
                assert_eq!(spec.certificate_out, Some(PathBuf::from("cert-bundle")));
            }
            other => panic!("expected run command, got {other:?}"),
        }
    }

    #[test]
    fn parse_run_command_rejects_certificate_out_without_data_contract() {
        let args = vec![
            "run".to_string(),
            "--input".to_string(),
            "agent.js".to_string(),
            "--extension-id".to_string(),
            "ext-e8".to_string(),
            "--certificate-out".to_string(),
            "cert-bundle".to_string(),
        ];
        let error = parse_command(&args)
            .expect_err("certificate out without data contract must fail closed");
        assert!(error.contains("--certificate-out requires --data-contract"));
    }

    fn strings(args: &[&str]) -> Vec<String> {
        args.iter().map(|arg| (*arg).to_string()).collect()
    }

    #[test]
    fn parse_run_command_accepts_execution_limit_flags() {
        let args = strings(&[
            "run",
            "--input",
            "big.js",
            "--extension-id",
            "ext",
            "--max-heap-objects",
            "2000000",
            "--max-heap-bytes",
            "1073741824",
            "--max-console-entries",
            "50000",
            "--max-source-bytes",
            "4194304",
            "--parser-max-tokens",
            "300000",
        ]);
        match parse_command(&args).expect("limit flags should parse") {
            CommandSpec::Run(spec) => {
                assert_eq!(
                    spec.limits,
                    ExecutionLimitOverrides {
                        max_heap_objects: Some(2_000_000),
                        max_heap_bytes: Some(1_073_741_824),
                        max_console_entries: Some(50_000),
                        max_source_bytes: Some(4_194_304),
                    }
                );
                assert_eq!(spec.parser_max_token_count, Some(300_000));
                let mut runtime_config = RuntimeConfig::default();
                spec.limits.apply_to_runtime_config(&mut runtime_config);
                assert_eq!(runtime_config.execution.max_heap_objects, Some(2_000_000));
                assert_eq!(
                    runtime_config.execution.max_total_memory_bytes,
                    Some(1_073_741_824)
                );
                assert_eq!(runtime_config.execution.max_console_entries, Some(50_000));
                let options = spec.limits.parser_options();
                assert_eq!(options.budget.max_source_bytes, 4_194_304);
                assert_eq!(
                    options.budget.max_token_count,
                    ParserOptions::default().budget.max_token_count
                );
            }
            other => panic!("expected run command, got {other:?}"),
        }
    }

    #[test]
    fn execution_limit_flags_reject_zero_and_out_of_range_values() {
        for (flag, value) in [
            ("--max-heap-objects", "0"),
            ("--max-heap-objects", "4294967296"),
            ("--max-heap-bytes", "0"),
            ("--max-heap-bytes", "68719476737"),
            ("--max-console-entries", "0"),
            ("--max-source-bytes", "0"),
        ] {
            let args = strings(&[
                "run",
                "--input",
                "a.js",
                "--extension-id",
                "ext",
                flag,
                value,
            ]);
            let error =
                parse_command(&args).expect_err("zero or out-of-range limit must be rejected");
            assert!(error.contains(flag), "{flag}={value}: {error}");
        }
    }

    #[test]
    fn cli_parser_options_raise_only_the_byte_budget() {
        // --max-source-bytes raises the byte cap alone; the token budget keeps
        // the library default, which `run --parser-max-tokens` raises.
        let defaults = ParserOptions::default();
        let options = ExecutionLimitOverrides::default().parser_options();
        assert_eq!(
            options.budget.max_source_bytes,
            defaults.budget.max_source_bytes
        );
        assert_eq!(
            options.budget.max_token_count,
            defaults.budget.max_token_count
        );
        let raised = ExecutionLimitOverrides {
            max_source_bytes: Some(8 << 20),
            ..ExecutionLimitOverrides::default()
        }
        .parser_options();
        assert_eq!(raised.budget.max_source_bytes, 8 << 20);
        assert_eq!(
            raised.budget.max_token_count,
            defaults.budget.max_token_count
        );
    }

    #[test]
    fn execution_limit_overrides_stay_off_the_replay_wire_when_unset() {
        let json = serde_json::to_string(&ExecutionLimitOverrides::default()).expect("serialize");
        assert_eq!(json, "{}");
        let decoded: ExecutionLimitOverrides =
            serde_json::from_str(r#"{"max_heap_objects":7}"#).expect("deserialize");
        assert_eq!(decoded.max_heap_objects, Some(7));
        assert_eq!(decoded.max_source_bytes, None);
    }

    #[test]
    fn parse_agent_sandbox_command_accepts_budget_and_limit_flags() {
        let args = strings(&[
            "agent-sandbox",
            "--manifest",
            "manifest.json",
            "--input",
            "generated.js",
            "--instruction-budget",
            "5000000",
            "--max-heap-objects",
            "500000",
        ]);
        match parse_command(&args).expect("agent-sandbox limit flags should parse") {
            CommandSpec::AgentSandbox(spec) => {
                assert_eq!(spec.instruction_budget, Some(5_000_000));
                assert_eq!(spec.limits.max_heap_objects, Some(500_000));
            }
            other => panic!("expected agent-sandbox command, got {other:?}"),
        }
    }

    #[test]
    fn parse_agent_sandbox_command_accepts_full_flag_set() {
        let args = vec![
            "agent-sandbox".to_string(),
            "--manifest".to_string(),
            "manifest.json".to_string(),
            "--input".to_string(),
            "generated.js".to_string(),
            "--goal".to_string(),
            "module".to_string(),
            "--data-contract".to_string(),
            "contract.json".to_string(),
            "--purpose".to_string(),
            "agent_sandbox".to_string(),
            "--certificate-out".to_string(),
            "cert-bundle".to_string(),
            "--out".to_string(),
            "report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("agent-sandbox should parse");
        match parsed {
            CommandSpec::AgentSandbox(spec) => {
                assert_eq!(spec.manifest, PathBuf::from("manifest.json"));
                assert_eq!(spec.input, PathBuf::from("generated.js"));
                assert_eq!(spec.parse_goal, ParseGoal::Module);
                assert_eq!(spec.data_contract, Some(PathBuf::from("contract.json")));
                assert_eq!(spec.purpose, Some("agent_sandbox".to_string()));
                assert_eq!(spec.certificate_out, Some(PathBuf::from("cert-bundle")));
                assert_eq!(spec.out, Some(PathBuf::from("report.json")));
            }
            other => panic!("expected agent-sandbox command, got {other:?}"),
        }
    }

    #[test]
    fn agent_sandbox_exit_code_separates_contained_from_completed_runs() {
        assert_eq!(agent_sandbox_exit_code([]), 0, "no hook stop");
        assert_eq!(agent_sandbox_exit_code(["allow"]), 0);
        for contained in ["challenge", "sandbox", "suspend", "terminate", "quarantine"] {
            assert_eq!(
                agent_sandbox_exit_code([contained]),
                AGENT_SANDBOX_EXIT_CONTAINED,
                "{contained}"
            );
        }
        assert_ne!(
            AGENT_SANDBOX_EXIT_CONTAINED, 2,
            "2 means refused/failed closed"
        );
    }

    #[test]
    fn parse_agent_sandbox_command_requires_manifest_and_input() {
        let missing_manifest = vec![
            "agent-sandbox".to_string(),
            "--input".to_string(),
            "generated.js".to_string(),
        ];
        assert!(
            parse_command(&missing_manifest)
                .expect_err("missing manifest must fail")
                .contains("--manifest")
        );

        let missing_input = vec![
            "agent-sandbox".to_string(),
            "--manifest".to_string(),
            "manifest.json".to_string(),
        ];
        assert!(
            parse_command(&missing_input)
                .expect_err("missing input must fail")
                .contains("--input")
        );
    }

    #[test]
    fn parse_agent_sandbox_command_rejects_certificate_out_without_contract() {
        let args = vec![
            "agent-sandbox".to_string(),
            "--manifest".to_string(),
            "manifest.json".to_string(),
            "--input".to_string(),
            "generated.js".to_string(),
            "--certificate-out".to_string(),
            "cert-bundle".to_string(),
        ];
        let error = parse_command(&args)
            .expect_err("certificate out without data contract must fail closed");
        assert!(error.contains("--certificate-out requires --data-contract"));
    }

    #[test]
    fn agent_sandbox_help_topic_renders() {
        let args = vec!["help".to_string(), "agent-sandbox".to_string()];
        let parsed = parse_command(&args).expect("help topic parses");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::AgentSandbox));
        assert!(agent_sandbox_usage().contains("--manifest"));
        assert!(agent_sandbox_usage().contains("behavior"));
    }

    #[test]
    fn parse_claims_explain_command_accepts_defaults_and_json_format() {
        let args = vec![
            "claims".to_string(),
            "explain".to_string(),
            "FE-CLAIM-001".to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--out".to_string(),
            "claim.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("claims explain command should parse");
        match parsed {
            CommandSpec::Claims(ClaimsArgs {
                mode: ClaimsMode::Explain(spec),
            }) => {
                assert_eq!(spec.claim_id, "FE-CLAIM-001");
                assert_eq!(spec.matrix, PathBuf::from(DEFAULT_CLAIM_MATRIX_PATH));
                assert_eq!(
                    spec.beads_jsonl,
                    Some(PathBuf::from(DEFAULT_BEADS_JSONL_PATH))
                );
                assert_eq!(spec.format, CheckOutputFormat::Json);
                assert_eq!(spec.out, Some(PathBuf::from("claim.json")));
            }
            other => panic!("expected claims explain command, got {other:?}"),
        }
    }

    #[test]
    fn claim_explainer_supports_observed_fixture() {
        let dir = frankenctl_test_temp_dir("claim-supported");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        write_repro_lock_next_to_file(&artifact_path);
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-TEST",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-test"
            )]),
        );
        let beads_path = dir.join("issues.jsonl");
        fs::write(
            &beads_path,
            serde_json::json!({"id":"bd-test","status":"closed","assignee":"EmeraldPine"})
                .to_string(),
        )
        .expect("write beads fixture");

        let output = build_claim_explanation("FE-CLAIM-TEST", &matrix_path, Some(&beads_path))
            .expect("claim should explain");
        assert_eq!(output.decision, "supported");
        assert_eq!(output.exit_code(), 0);
        assert!(output.reason_codes.is_empty());
        assert_eq!(output.mock_status, "absent");
        assert!(output.artifact.as_ref().expect("artifact").present);
        assert_eq!(output.bead.as_ref().expect("bead").status, "closed");
        assert!(output.receipt_id.starts_with("claim-explain-"));
    }

    #[test]
    fn claim_explainer_missing_requested_bead_snapshot_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-missing-bead-snapshot");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-BEAD-MISSING",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-missing"
            )]),
        );
        let missing_beads_path = dir.join("missing-issues.jsonl");

        let output = build_claim_explanation(
            "FE-CLAIM-BEAD-MISSING",
            &matrix_path,
            Some(&missing_beads_path),
        )
        .expect("missing Beads snapshot should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"stale_tracker_state".to_string())
        );
        assert!(!output.bead.as_ref().expect("bead").found);
    }

    #[test]
    fn claim_explainer_corrupt_requested_bead_snapshot_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-corrupt-bead-snapshot");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-BEAD-CORRUPT",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-corrupt"
            )]),
        );
        let beads_path = dir.join("issues.jsonl");
        fs::write(&beads_path, "{not-json-for bd-corrupt\n").expect("write corrupt beads fixture");

        let output =
            build_claim_explanation("FE-CLAIM-BEAD-CORRUPT", &matrix_path, Some(&beads_path))
                .expect("corrupt Beads snapshot should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"stale_tracker_state".to_string())
        );
        let bead = output.bead.as_ref().expect("bead");
        assert!(!bead.found);
        assert_eq!(bead.status, "unreadable");
    }

    #[test]
    fn claim_explainer_keeps_target_claim_not_promotable() {
        let dir = frankenctl_test_temp_dir("claim-target");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-TARGET",
                "target",
                "target",
                "missing-target-artifact.json",
                "bd-target"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-TARGET", &matrix_path, None)
            .expect("target claim should explain");
        assert_eq!(output.decision, "not_promotable");
        assert_eq!(output.exit_code(), 1);
        assert!(
            output
                .reason_codes
                .contains(&"claim_not_observed".to_string())
        );
        assert!(
            !output
                .artifact
                .as_ref()
                .expect("artifact")
                .required_for_supported
        );
    }

    #[test]
    fn claim_explainer_resolves_matrix_local_relative_artifact_path() {
        let dir = frankenctl_test_temp_dir("claim-matrix-local-artifact");
        let bundle_dir = dir.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("create fixture dir");
        fs::write(bundle_dir.join("artifact.json"), b"{\"ok\":true}\n").expect("write artifact");
        fs::write(bundle_dir.join("repro.lock"), b"fixture repro lock\n")
            .expect("write repro lock");
        let matrix_path = bundle_dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-RELATIVE",
                "observed",
                "observed",
                "artifact.json",
                "bd-relative"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-RELATIVE", &matrix_path, None)
            .expect("matrix-local relative artifact should explain");
        assert_eq!(output.decision, "supported");
        let artifact = output.artifact.as_ref().expect("artifact");
        assert!(artifact.present);
        assert_eq!(artifact.kind, "file");
        assert_eq!(
            artifact.path,
            bundle_dir.join("artifact.json").display().to_string()
        );
    }

    #[test]
    fn claim_explainer_prefers_matrix_local_artifact_over_cwd_match() {
        let dir = frankenctl_test_temp_dir("claim-matrix-local-precedence");
        let bundle_dir = dir.join("bundle");
        fs::create_dir_all(&bundle_dir).expect("create fixture dir");
        fs::write(bundle_dir.join("Cargo.toml"), b"matrix-local artifact\n")
            .expect("write artifact matching repo-root file name");

        let resolved = resolve_claim_artifact_path(&bundle_dir.join("matrix.json"), "Cargo.toml");

        assert_eq!(resolved, bundle_dir.join("Cargo.toml"));
    }

    #[test]
    fn claim_explainer_resolves_repo_relative_artifact_from_absolute_matrix_path() {
        let dir = frankenctl_test_temp_dir("claim-repo-relative-artifact");
        let docs_dir = dir.join("docs");
        let artifact_path = dir
            .join("artifacts")
            .join("claim-explainer-repo-relative")
            .join("artifact.json");
        fs::create_dir_all(&docs_dir).expect("create docs fixture dir");
        fs::create_dir_all(artifact_path.parent().expect("artifact parent"))
            .expect("create artifact fixture dir");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact fixture");

        let resolved = resolve_claim_artifact_path(
            &docs_dir.join("matrix.json"),
            "artifacts/claim-explainer-repo-relative/artifact.json",
        );

        assert_eq!(resolved, artifact_path);
    }

    #[test]
    fn claim_explainer_invalid_wording_state_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-invalid-state");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-INVALID-STATE",
                "verified",
                "observed",
                artifact_path.display().to_string(),
                "bd-invalid-state"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-INVALID-STATE", &matrix_path, None)
            .expect("invalid state should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"invalid_wording_state".to_string())
        );
    }

    #[test]
    fn claim_explainer_missing_claim_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-missing");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([]));

        let output = build_claim_explanation("FE-CLAIM-MISSING", &matrix_path, None)
            .expect("missing claim should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert_eq!(output.reason_codes, vec!["missing_claim_row"]);
        assert!(output.claim.is_none());
    }

    #[test]
    fn claim_explainer_duplicate_claim_rows_fail_closed() {
        let dir = frankenctl_test_temp_dir("claim-duplicate-row");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([
                claim_row_fixture(
                    "FE-CLAIM-DUPLICATE",
                    "observed",
                    "observed",
                    artifact_path.display().to_string(),
                    "bd-duplicate-a"
                ),
                claim_row_fixture(
                    "FE-CLAIM-DUPLICATE",
                    "target",
                    "target",
                    "missing-target-artifact.json",
                    "bd-duplicate-b"
                )
            ]),
        );

        let output = build_claim_explanation("FE-CLAIM-DUPLICATE", &matrix_path, None)
            .expect("duplicate claim rows should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert_eq!(output.reason_codes, vec!["duplicate_claim_row"]);
        assert!(output.claim.is_none());
    }

    #[test]
    fn claim_explainer_missing_matrix_fails_closed_with_receipt() {
        let dir = frankenctl_test_temp_dir("claim-missing-matrix");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("missing-matrix.json");

        let output = build_claim_explanation("FE-CLAIM-MATRIX-MISSING", &matrix_path, None)
            .expect("missing matrix should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert_eq!(output.reason_codes, vec!["unreadable_matrix"]);
        assert_eq!(output.matrix_schema_version, "unavailable");
        assert!(output.claim.is_none());
    }

    #[test]
    fn claim_explainer_invalid_matrix_schema_fails_closed_with_receipt() {
        let dir = frankenctl_test_temp_dir("claim-invalid-matrix-schema");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("matrix.json");
        fs::write(
            &matrix_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": "franken-engine.claim-to-proof-matrix.v0",
                "claims": []
            }))
            .expect("matrix JSON serializes"),
        )
        .expect("write matrix fixture");

        let output = build_claim_explanation("FE-CLAIM-SCHEMA", &matrix_path, None)
            .expect("invalid schema should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert_eq!(output.reason_codes, vec!["invalid_matrix_schema"]);
        assert_eq!(
            output.matrix_schema_version,
            "franken-engine.claim-to-proof-matrix.v0"
        );
    }

    #[test]
    fn claim_explainer_source_span_mismatch_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-source-span-mismatch");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let source_path = dir.join("source.md");
        fs::write(&source_path, "Documented claim text changed.\n").expect("write source");
        let mut row = claim_row_fixture(
            "FE-CLAIM-SOURCE",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-source",
        );
        row["source_path"] = serde_json::Value::String(source_path.display().to_string());
        row["source_span"]["must_contain"] =
            serde_json::Value::String("Original claim text".to_string());
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

        let output = build_claim_explanation("FE-CLAIM-SOURCE", &matrix_path, None)
            .expect("stale source span should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"source_span_mismatch".to_string())
        );
        assert_eq!(output.source_line_refs[0].status, "span_mismatch");
    }

    #[test]
    fn claim_explainer_missing_observed_artifact_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-absent-artifact");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-ABSENT",
                "observed",
                "observed",
                dir.join("missing-artifact.json").display().to_string(),
                "bd-absent"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-ABSENT", &matrix_path, None)
            .expect("absent artifact should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(output.reason_codes.contains(&"absent_artifact".to_string()));
        assert!(!output.artifact.as_ref().expect("artifact").present);
    }

    #[test]
    fn claim_explainer_missing_repro_lock_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-missing-repro-lock");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-NO-REPRO",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-no-repro"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-NO-REPRO", &matrix_path, None)
            .expect("missing repro lock should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"missing_reproducibility_bundle".to_string())
        );
    }

    #[test]
    fn claim_explainer_stale_observed_artifact_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-stale-artifact");
        let artifact_dir = dir.join("artifact");
        fs::create_dir_all(&artifact_dir).expect("create fixture dir");
        fs::write(
            artifact_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": "franken-engine.proof-artifact-manifest.v1",
                "freshness": {
                    "generated_utc": "2026-01-01T00:00:00Z"
                }
            }))
            .expect("manifest JSON serializes"),
        )
        .expect("write stale manifest");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-STALE",
                "observed",
                "observed",
                artifact_dir.display().to_string(),
                "bd-stale"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-STALE", &matrix_path, None)
            .expect("stale artifact should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(output.reason_codes.contains(&"stale_artifact".to_string()));
        assert_eq!(
            output.artifact.as_ref().expect("artifact").freshness_status,
            "stale"
        );
    }

    #[test]
    fn claim_explainer_prefers_canonical_manifest_over_stale_evidence_manifest() {
        let dir = frankenctl_test_temp_dir("claim-canonical-manifest-precedence");
        let artifact_dir = dir.join("artifact");
        fs::create_dir_all(&artifact_dir).expect("create fixture dir");
        fs::write(
            artifact_dir.join("evidence_manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "generated_at_utc": "2026-01-01T00:00:00Z"
            }))
            .expect("stale specific manifest JSON serializes"),
        )
        .expect("write stale evidence_manifest.json");
        let recent_utc = (Utc::now() - chrono::Duration::days(10)).to_rfc3339();
        fs::write(
            artifact_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "generated_at_utc": recent_utc
            }))
            .expect("canonical manifest JSON serializes"),
        )
        .expect("write canonical manifest.json");
        fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n")
            .expect("write repro lock");

        let mut row = claim_row_fixture(
            "FE-CLAIM-CANONICAL",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-canonical",
        );
        row["freshness_days"] = serde_json::json!(30);
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

        let output = build_claim_explanation("FE-CLAIM-CANONICAL", &matrix_path, None)
            .expect("canonical manifest should explain");
        assert_eq!(output.decision, "supported");
        let artifact = output.artifact.as_ref().expect("artifact");
        assert_eq!(artifact.freshness_status, "fresh");
        assert_eq!(artifact.actual_freshness_days, Some(10));
    }

    #[test]
    fn claim_explainer_honors_per_claim_adr0012_freshness_tier_and_rejects_mismatch() {
        let dir = frankenctl_test_temp_dir("claim-adr0012-tier");
        let artifact_dir = dir.join("artifact");
        fs::create_dir_all(&artifact_dir).expect("create fixture dir");
        let age_60d_utc = (Utc::now() - chrono::Duration::days(60)).to_rfc3339();
        fs::write(
            artifact_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "generated_at_utc": age_60d_utc
            }))
            .expect("manifest JSON serializes"),
        )
        .expect("write 60d manifest");
        fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n")
            .expect("write repro lock");

        let mut standard_row = claim_row_fixture(
            "FE-CLAIM-STD",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-std",
        );
        standard_row["freshness_days"] = serde_json::json!(90);
        standard_row["freshness_tier"] = serde_json::json!("standard");

        let mut mismatched_row = claim_row_fixture(
            "FE-CLAIM-MISMATCH",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-mismatch",
        );
        mismatched_row["freshness_days"] = serde_json::json!(90);
        mismatched_row["freshness_tier"] = serde_json::json!("volatile");

        let mut over_cap_row = claim_row_fixture(
            "FE-CLAIM-OVER-CAP",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-overcap",
        );
        over_cap_row["freshness_days"] = serde_json::json!(365);

        let matrix_path = dir.join("matrix.json");
        let matrix = serde_json::json!({
            "schema_version": CLAIM_MATRIX_SCHEMA_VERSION,
            "max_observed_freshness_days": 30,
            "max_authored_freshness_days": 180,
            "freshness_tier_policy": {
                "tiers": {
                    "volatile": { "days": 30 },
                    "standard": { "days": 90 },
                    "frozen": { "days": 180 }
                }
            },
            "claims": [standard_row, mismatched_row, over_cap_row],
        });
        fs::write(
            &matrix_path,
            serde_json::to_vec_pretty(&matrix).expect("matrix JSON serializes"),
        )
        .expect("write matrix");

        let std_out = build_claim_explanation("FE-CLAIM-STD", &matrix_path, None)
            .expect("standard-tier claim should explain");
        assert_eq!(std_out.decision, "supported");
        assert_eq!(std_out.exit_code(), 0);
        let std_art = std_out.artifact.as_ref().expect("artifact");
        assert_eq!(std_art.freshness_status, "fresh");
        assert_eq!(std_art.stale_threshold_days, 90);
        assert_eq!(std_art.actual_freshness_days, Some(60));

        let mismatch_out = build_claim_explanation("FE-CLAIM-MISMATCH", &matrix_path, None)
            .expect("tier mismatch should render fail-closed receipt");
        assert_eq!(mismatch_out.decision, "fail_closed");
        assert!(
            mismatch_out
                .reason_codes
                .contains(&"freshness_tier_mismatch".to_string())
        );

        let over_cap_out = build_claim_explanation("FE-CLAIM-OVER-CAP", &matrix_path, None)
            .expect("over-cap freshness should render fail-closed receipt");
        assert_eq!(over_cap_out.decision, "fail_closed");
        assert!(
            over_cap_out
                .reason_codes
                .contains(&"stale_artifact".to_string())
        );
    }

    #[test]
    fn claim_explainer_malformed_canonical_timestamp_fails_closed_without_fallback() {
        let dir = frankenctl_test_temp_dir("claim-malformed-canonical-ts");
        let artifact_dir = dir.join("artifact");
        fs::create_dir_all(&artifact_dir).expect("create fixture dir");
        let fresh_utc = Utc::now().to_rfc3339();
        fs::write(
            artifact_dir.join("evidence_manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "generated_at_utc": fresh_utc
            }))
            .expect("specific manifest JSON serializes"),
        )
        .expect("write fresh evidence_manifest.json");
        fs::write(
            artifact_dir.join("manifest.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "generated_at_utc": "not-a-timestamp"
            }))
            .expect("malformed manifest JSON serializes"),
        )
        .expect("write malformed manifest.json");
        fs::write(artifact_dir.join("repro.lock"), b"fixture repro lock\n")
            .expect("write repro lock");

        let mut row = claim_row_fixture(
            "FE-CLAIM-MALFORMED-TS",
            "observed",
            "observed",
            artifact_dir.display().to_string(),
            "bd-malformed-ts",
        );
        row["freshness_days"] = serde_json::json!(30);
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

        let output = build_claim_explanation("FE-CLAIM-MALFORMED-TS", &matrix_path, None)
            .expect("malformed canonical timestamp should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert!(output.reason_codes.contains(&"stale_artifact".to_string()));
        assert_eq!(
            output.artifact.as_ref().expect("artifact").freshness_status,
            "unknown"
        );
    }

    #[test]
    fn claim_explainer_hash_mismatch_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-hash-mismatch");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let mut row = claim_row_fixture(
            "FE-CLAIM-HASH",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-hash",
        );
        row["expected_hash"] = serde_json::Value::String(format!("sha256:{}", "0".repeat(64)));
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

        let output = build_claim_explanation("FE-CLAIM-HASH", &matrix_path, None)
            .expect("hash mismatch should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"artifact_hash_mismatch".to_string())
        );
        assert_eq!(
            output.artifact.as_ref().expect("artifact").hash_status,
            "mismatch"
        );
    }

    #[test]
    fn claim_explainer_explicit_mock_marker_fails_closed_case_insensitive() {
        let dir = frankenctl_test_temp_dir("claim-mock-marker");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        let mut row = claim_row_fixture(
            "FE-CLAIM-MOCK",
            "observed",
            "observed",
            artifact_path.display().to_string(),
            "bd-mock",
        );
        row["claim_text"] =
            serde_json::Value::String("Fixture uses mock_certificate evidence.".to_string());
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(&matrix_path, serde_json::json!([row]));

        let output = build_claim_explanation("FE-CLAIM-MOCK", &matrix_path, None)
            .expect("mock marker should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"mock_contaminated".to_string())
        );
        assert_eq!(output.mock_status, "present_fail_closed");
    }

    #[test]
    fn claim_explainer_artifact_mock_marker_fails_closed_case_insensitive() {
        let dir = frankenctl_test_temp_dir("claim-artifact-mock-marker");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"producer\":\"MockCertificate\"}\n")
            .expect("write mock artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-ARTIFACT-MOCK",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-artifact-mock"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-ARTIFACT-MOCK", &matrix_path, None)
            .expect("artifact mock marker should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"mock_contaminated".to_string())
        );
        assert_eq!(output.mock_status, "present_fail_closed");
    }

    #[test]
    fn claim_explainer_local_fallback_marker_fails_closed_case_insensitive() {
        let dir = frankenctl_test_temp_dir("claim-local-fallback-marker");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(
            &artifact_path,
            b"{\"transport\":\"local fallback was used\"}\n",
        )
        .expect("write local-fallback artifact");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-LOCAL-FALLBACK",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-local-fallback"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-LOCAL-FALLBACK", &matrix_path, None)
            .expect("local-fallback marker should render fail-closed receipt");

        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"local_fallback_contaminated".to_string())
        );
        assert_eq!(output.local_fallback_status, "present_fail_closed");
    }

    #[test]
    fn claim_explainer_refused_local_fallback_marker_is_not_contamination() {
        let dir = frankenctl_test_temp_dir("claim-local-fallback-refused");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(
            &artifact_path,
            b"{\"transport\":\"Refusing local fallback\"}\n",
        )
        .expect("write local-fallback refusal artifact");
        write_repro_lock_next_to_file(&artifact_path);
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-LOCAL-FALLBACK-REFUSED",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-local-fallback-refused"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-LOCAL-FALLBACK-REFUSED", &matrix_path, None)
            .expect("local-fallback refusal marker should explain");

        assert_eq!(output.decision, "supported");
        assert_eq!(output.exit_code(), 0);
        assert!(
            !output
                .reason_codes
                .contains(&"local_fallback_contaminated".to_string())
        );
        assert_eq!(output.local_fallback_status, "absent");
    }

    #[test]
    fn claim_explainer_directory_hash_uses_length_prefixed_fields() {
        let dir = frankenctl_test_temp_dir("claim-dir-hash");
        let nested = dir.join("nested");
        fs::create_dir_all(&nested).expect("create fixture dir");
        fs::write(dir.join("a.json"), b"{\"a\":true}\n").expect("write first artifact");
        fs::write(nested.join("b.json"), b"{\"b\":true}\n").expect("write second artifact");

        let mut files = Vec::new();
        collect_artifact_files(&dir, &mut files).expect("collect artifact files");
        files.sort();

        let mut expected_preimage = Vec::new();
        append_claim_hash_field(
            &mut expected_preimage,
            b"franken-engine.claim-artifact-directory-hash.v1",
        );
        let mut legacy_preimage = Vec::new();
        for file in files {
            let relative = file.strip_prefix(&dir).expect("relative path");
            let bytes = fs::read(&file).expect("read artifact file");
            let digest = ContentHash::compute(&bytes).to_hex();
            append_claim_hash_field(
                &mut expected_preimage,
                relative.to_string_lossy().as_bytes(),
            );
            append_claim_hash_field(&mut expected_preimage, digest.as_bytes());

            legacy_preimage.extend_from_slice(relative.to_string_lossy().as_bytes());
            legacy_preimage.push(0);
            legacy_preimage.extend_from_slice(digest.as_bytes());
            legacy_preimage.push(b'\n');
        }

        let actual = compute_artifact_content_hash(&dir).expect("directory hash");
        assert_eq!(actual, ContentHash::compute(&expected_preimage).to_hex());
        assert_ne!(actual, ContentHash::compute(&legacy_preimage).to_hex());
    }

    #[test]
    fn claim_explainer_owning_bead_open_status_mismatch_fails_closed() {
        let dir = frankenctl_test_temp_dir("claim-owning-bead-mismatch");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let artifact_path = dir.join("artifact.json");
        fs::write(&artifact_path, b"{\"ok\":true}\n").expect("write artifact");
        write_repro_lock_next_to_file(&artifact_path);
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-BEAD-OPEN",
                "observed",
                "observed",
                artifact_path.display().to_string(),
                "bd-still-open"
            )]),
        );
        let beads_path = dir.join("issues.jsonl");
        fs::write(
            &beads_path,
            serde_json::json!({"id":"bd-still-open","status":"open","assignee":"ubuntu"})
                .to_string(),
        )
        .expect("write beads fixture");

        let output = build_claim_explanation("FE-CLAIM-BEAD-OPEN", &matrix_path, Some(&beads_path))
            .expect("open owning bead should render fail-closed receipt");
        assert_eq!(output.decision, "fail_closed");
        assert_eq!(output.exit_code(), 2);
        assert!(
            output
                .reason_codes
                .contains(&"contradictory_bead_status".to_string()),
            "expected contradictory_bead_status in {:?}",
            output.reason_codes
        );
        assert_eq!(output.bead.as_ref().expect("bead").status, "open");
    }

    #[test]
    fn claim_explainer_hypothesis_claim_stays_not_promotable() {
        let dir = frankenctl_test_temp_dir("claim-hypothesis");
        fs::create_dir_all(&dir).expect("create fixture dir");
        let matrix_path = dir.join("matrix.json");
        write_claim_matrix_fixture(
            &matrix_path,
            serde_json::json!([claim_row_fixture(
                "FE-CLAIM-HYPOTHESIS",
                "hypothesis",
                "hypothesis",
                "missing-hypothesis-artifact.json",
                "bd-hypothesis"
            )]),
        );

        let output = build_claim_explanation("FE-CLAIM-HYPOTHESIS", &matrix_path, None)
            .expect("hypothesis claim should explain");
        assert_eq!(output.decision, "not_promotable");
        assert_eq!(output.exit_code(), 1);
        assert!(
            output
                .reason_codes
                .contains(&"claim_not_observed".to_string())
        );
    }

    #[test]
    fn parse_differential_oracle_run_command() {
        let args = vec![
            "differential-oracle".to_string(),
            "run".to_string(),
            "--input".to_string(),
            "fixture.js".to_string(),
            "--case-id".to_string(),
            "case-001".to_string(),
            "--timeout-ms".to_string(),
            "750".to_string(),
            "--out".to_string(),
            "oracle.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("differential oracle command should parse");
        match parsed {
            CommandSpec::DifferentialOracle(DifferentialOracleArgs {
                mode: DifferentialOracleMode::Run(spec),
            }) => {
                assert_eq!(spec.input, PathBuf::from("fixture.js"));
                assert_eq!(spec.case_id.as_deref(), Some("case-001"));
                assert_eq!(spec.timeout_ms, 750);
                assert_eq!(spec.out, Some(PathBuf::from("oracle.json")));
            }
            other => panic!("expected differential-oracle command, got {other:?}"),
        }
    }

    fn frankenctl_test_temp_dir(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "frankenctl-{label}-{}-{}",
            std::process::id(),
            current_unix_ns()
        ))
    }

    fn write_claim_matrix_fixture(path: &Path, claims: serde_json::Value) {
        let matrix = serde_json::json!({
            "schema_version": CLAIM_MATRIX_SCHEMA_VERSION,
            "claims": claims,
        });
        fs::write(
            path,
            serde_json::to_vec_pretty(&matrix).expect("matrix JSON serializes"),
        )
        .expect("write matrix fixture");
    }

    fn write_repro_lock_next_to_file(path: &Path) {
        let parent = path.parent().expect("artifact parent");
        fs::write(parent.join("repro.lock"), b"fixture repro lock\n").expect("write repro lock");
    }

    fn claim_row_fixture(
        claim_id: &str,
        allowed_state: &str,
        actual_wording_state: &str,
        artifact_path: impl Into<String>,
        owning_bead: &str,
    ) -> serde_json::Value {
        serde_json::json!({
            "actual_wording_state": actual_wording_state,
            "allowed_state": allowed_state,
            "artifact_path": artifact_path.into(),
            "claim_id": claim_id,
            "claim_scope": "evidence",
            "claim_text": "Fixture claim text.",
            "decision": "fixture decision",
            "downgrade_text": "Fixture downgrade text.",
            "freshness_days": 0,
            "owning_bead": owning_bead,
            "reason": "Fixture reason.",
            "source_path": concat!(env!("CARGO_MANIFEST_DIR"), "/src/bin/frankenctl.rs"),
            "source_span": {
                "start_line": 1,
                "end_line": 1,
                "must_contain": "#![forbid(unsafe_code)]"
            },
            "verification_command": "rch exec -- env CARGO_TARGET_DIR=/tmp/rch_target_fixture cargo test -p frankenengine-engine fixture"
        })
    }

    #[test]
    fn parse_explain_command_accepts_positional_input_and_json_format() {
        let args = vec![
            "explain".to_string(),
            "bundle.json".to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--out".to_string(),
            "rendered.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("explain command should parse");
        match parsed {
            CommandSpec::Explain(spec) => {
                assert_eq!(spec.input, PathBuf::from("bundle.json"));
                assert_eq!(spec.format, ExplainOutputFormat::Json);
                assert_eq!(spec.out, Some(PathBuf::from("rendered.json")));
            }
            other => panic!("expected explain command, got {other:?}"),
        }
    }

    #[test]
    fn parse_top_level_help_topics() {
        let compile = vec!["help".to_string(), "compile".to_string()];
        let parsed = parse_command(&compile).expect("help compile should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Compile));

        let verify_receipt = vec![
            "help".to_string(),
            "verify".to_string(),
            "receipt".to_string(),
        ];
        let parsed = parse_command(&verify_receipt).expect("help verify receipt should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::VerifyReceipt));

        let benchmark_score = vec![
            "help".to_string(),
            "benchmark".to_string(),
            "score".to_string(),
        ];
        let parsed = parse_command(&benchmark_score).expect("help benchmark score should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkScore));

        for (command, topic) in [
            ("gates", HelpTopic::Gates),
            ("reports", HelpTopic::Reports),
            ("test", HelpTopic::Test),
            ("synth", HelpTopic::Synth),
            ("orchestrate", HelpTopic::Orchestrate),
            ("runtime", HelpTopic::Runtime),
        ] {
            let args = vec!["help".to_string(), command.to_string()];
            let parsed = parse_command(&args).expect("operator help topic should parse");
            assert_eq!(parsed, CommandSpec::HelpTopic(topic));
        }
    }

    #[test]
    fn parse_top_level_help_rejects_unknown_subtopics() {
        let args = vec![
            "help".to_string(),
            "compile".to_string(),
            "unexpected".to_string(),
        ];
        let error = parse_command(&args).expect_err("help compile unexpected should fail");
        assert!(error.contains("does not accept subtopic `unexpected`"));
    }

    #[test]
    fn parse_verify_help_commands() {
        let top_level = vec!["verify".to_string(), "--help".to_string()];
        let parsed = parse_command(&top_level).expect("verify --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::Verify));

        let receipt = vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--help".to_string(),
        ];
        let parsed = parse_command(&receipt).expect("verify receipt --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::VerifyReceipt));
    }

    #[test]
    fn parse_benchmark_and_replay_help_commands() {
        let benchmark = vec![
            "benchmark".to_string(),
            "run".to_string(),
            "--help".to_string(),
        ];
        let parsed = parse_command(&benchmark).expect("benchmark run --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkRun));

        for args in [
            vec![
                "help".to_string(),
                "benchmark".to_string(),
                "compare".to_string(),
            ],
            vec![
                "benchmark".to_string(),
                "compare".to_string(),
                "--help".to_string(),
            ],
        ] {
            let parsed = parse_command(&args).expect("benchmark compare help should parse");
            assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::BenchmarkCompare));
        }

        for (args, expected) in [
            (
                vec!["help".to_string(), "evidence".to_string()],
                HelpTopic::Evidence,
            ),
            (
                vec![
                    "help".to_string(),
                    "evidence".to_string(),
                    "init".to_string(),
                ],
                HelpTopic::Evidence,
            ),
            (
                vec!["help".to_string(), "claims".to_string()],
                HelpTopic::Claims,
            ),
            (
                vec![
                    "help".to_string(),
                    "claims".to_string(),
                    "explain".to_string(),
                ],
                HelpTopic::ClaimsExplain,
            ),
            (
                vec![
                    "help".to_string(),
                    "replay".to_string(),
                    "debug".to_string(),
                ],
                HelpTopic::ReplayDebug,
            ),
        ] {
            let parsed = parse_command(&args).expect("nested help topic should parse");
            assert_eq!(parsed, CommandSpec::HelpTopic(expected));
        }

        let replay = vec![
            "replay".to_string(),
            "run".to_string(),
            "--help".to_string(),
        ];
        let parsed = parse_command(&replay).expect("replay run --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayRun));

        let top_usage = usage();
        assert!(top_usage.contains("frankenctl help [command]"));
        assert!(top_usage.contains("frankenctl benchmark compare --manifest"));
        assert!(top_usage.contains("frankenctl replay debug --trace"));
        assert!(top_usage.contains("js_runtime_execution_included=false"));

        for phantom in [
            "adversarial-campaign",
            "parser-phase0",
            "multi-engine-parser",
            "shape-lattice",
            "react-cohort",
        ] {
            assert!(
                !gates_usage().contains(phantom)
                    && !reports_usage().contains(phantom)
                    && !test_usage().contains(phantom)
                    && !synth_usage().contains(phantom)
                    && !orchestrate_usage().contains(phantom),
                "operator usage must not advertise unimplemented subcommand `{phantom}`"
            );
        }
    }

    #[test]
    fn parse_replay_run_command_accepts_compare_trace() {
        let args = vec![
            "replay".to_string(),
            "run".to_string(),
            "--trace".to_string(),
            "expected.json".to_string(),
            "--compare-trace".to_string(),
            "candidate.json".to_string(),
            "--mode".to_string(),
            "validate".to_string(),
        ];
        let parsed = parse_command(&args).expect("replay run should parse compare trace");
        assert_eq!(
            parsed,
            CommandSpec::Replay(ReplayArgs {
                trace: PathBuf::from("expected.json"),
                compare_trace: Some(PathBuf::from("candidate.json")),
                mode: ReplayMode::Validate,
                out: None,
                fleet_trace: None,
                evidence_trust: None,
                witness_trust: None,
            })
        );
    }

    #[test]
    fn parse_replay_run_authentication_requires_paired_applicable_flags() {
        let base = vec!["--trace".to_string(), "run.json".to_string()];
        let digest = "ab".repeat(32);
        let mut valid = base.clone();
        valid.extend([
            "--trust-snapshot".to_string(),
            "trusted.json".to_string(),
            "--expected-trust-digest".to_string(),
            digest.to_ascii_uppercase(),
        ]);
        let CommandSpec::Replay(parsed) = parse_replay_run_command(&valid).expect("paired trust")
        else {
            panic!("expected replay");
        };
        assert_eq!(
            parsed.evidence_trust,
            Some(ReplayEvidenceTrustArgs {
                snapshot: PathBuf::from("trusted.json"),
                expected_digest: digest.clone(),
            })
        );

        for flags in [
            vec!["--trust-snapshot", "trusted.json"],
            vec!["--expected-trust-digest", digest.as_str()],
            vec![
                "--trust-snapshot",
                "trusted.json",
                "--expected-trust-digest",
                "not-a-digest",
            ],
        ] {
            let mut incomplete = base.clone();
            incomplete.extend(flags.into_iter().map(str::to_string));
            assert!(parse_replay_run_command(&incomplete).is_err());
        }
        for incompatible in ["--compare-trace", "--fleet-trace"] {
            let mut combined = valid.clone();
            combined.extend([incompatible.to_string(), "other.json".to_string()]);
            let error =
                parse_replay_run_command(&combined).expect_err("trust only applies to reports");
            assert!(error.contains("only to run-report re-execution"));
        }
    }

    #[test]
    fn parse_run_command_accepts_separate_public_evidence_trust_export() {
        let args = [
            "--input",
            "program.js",
            "--extension-id",
            "trust-export",
            "--emit-evidence-trust",
            "public.json",
        ]
        .map(str::to_string);
        let CommandSpec::Run(parsed) = parse_run_command(&args).expect("public trust export")
        else {
            panic!("expected run");
        };
        assert_eq!(
            parsed.emit_evidence_trust,
            Some(PathBuf::from("public.json"))
        );
    }

    #[test]
    fn parse_replay_debug_command_accepts_all_flags() {
        let args = vec![
            "replay".to_string(),
            "debug".to_string(),
            "--trace".to_string(),
            "trace.json".to_string(),
            "--script".to_string(),
            "commands.jsonl".to_string(),
            "--events".to_string(),
            "events.json".to_string(),
            "--state-snapshots".to_string(),
            "state.json".to_string(),
            "--input".to_string(),
            "program.js".to_string(),
            "--input-goal".to_string(),
            "module".to_string(),
            "--checkpoint-interval".to_string(),
            "8".to_string(),
            "--mode".to_string(),
            "best-effort".to_string(),
            "--out".to_string(),
            "transcript.jsonl".to_string(),
        ];
        let parsed = parse_command(&args).expect("replay debug should parse all flags");
        assert_eq!(
            parsed,
            CommandSpec::ReplayDebug(ReplayDebugArgs {
                trace: PathBuf::from("trace.json"),
                script: Some(PathBuf::from("commands.jsonl")),
                events: Some(PathBuf::from("events.json")),
                state_snapshots: Some(PathBuf::from("state.json")),
                input: Some(PathBuf::from("program.js")),
                input_goal: ParseGoal::Module,
                checkpoint_interval: 8,
                mode: ReplayMode::BestEffort,
                out: Some(PathBuf::from("transcript.jsonl")),
            })
        );
    }

    #[test]
    fn parse_replay_debug_command_applies_defaults() {
        let args = vec![
            "replay".to_string(),
            "debug".to_string(),
            "--trace".to_string(),
            "trace.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("replay debug should parse with defaults");
        assert_eq!(
            parsed,
            CommandSpec::ReplayDebug(ReplayDebugArgs {
                trace: PathBuf::from("trace.json"),
                script: None,
                events: None,
                state_snapshots: None,
                input: None,
                input_goal: ParseGoal::Script,
                checkpoint_interval: 64,
                mode: ReplayMode::Strict,
                out: None,
            })
        );
    }

    #[test]
    fn parse_replay_debug_command_fails_closed_on_bad_input() {
        let missing_trace = vec!["replay".to_string(), "debug".to_string()];
        let error = parse_command(&missing_trace).expect_err("missing --trace should fail");
        assert!(error.contains("requires --trace"));

        let unknown_flag = vec![
            "replay".to_string(),
            "debug".to_string(),
            "--trace".to_string(),
            "trace.json".to_string(),
            "--bogus".to_string(),
        ];
        let error = parse_command(&unknown_flag).expect_err("unknown flag should fail");
        assert!(error.contains("unknown replay debug flag"));

        let bad_interval = vec![
            "replay".to_string(),
            "debug".to_string(),
            "--trace".to_string(),
            "trace.json".to_string(),
            "--checkpoint-interval".to_string(),
            "zero?".to_string(),
        ];
        let error = parse_command(&bad_interval).expect_err("bad interval should fail");
        assert!(error.contains("invalid --checkpoint-interval"));
    }

    #[test]
    fn parse_replay_debug_help_topic() {
        let flag_form = vec![
            "replay".to_string(),
            "debug".to_string(),
            "--help".to_string(),
        ];
        let parsed = parse_command(&flag_form).expect("replay debug --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayDebug));

        let topic_form = vec![
            "help".to_string(),
            "replay".to_string(),
            "debug".to_string(),
        ];
        let parsed = parse_command(&topic_form).expect("help replay debug should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReplayDebug));

        assert!(replay_debug_usage().contains("run_until_break"));
    }

    #[test]
    fn execute_replay_debug_script_round_trip_is_deterministic() {
        use frankenengine_engine::deterministic_replay::NondeterminismSource;

        let temp_dir =
            std::env::temp_dir().join(format!("frankenctl-replay-debug-{}", current_unix_ns()));
        fs::create_dir_all(&temp_dir).expect("temp dir should be created");

        let mut trace = NondeterminismTrace::new("replay-debug-cli-test");
        for index in 0..6u64 {
            trace.capture(
                NondeterminismSource::TimerRead,
                vec![index as u8],
                index + 1,
                "cli-test",
            );
        }
        trace.finalise(6);
        let trace_path = temp_dir.join("trace.json");
        fs::write(
            &trace_path,
            serde_json::to_string(&trace).expect("trace should serialize"),
        )
        .expect("trace file should write");

        let script_path = temp_dir.join("commands.jsonl");
        fs::write(
            &script_path,
            concat!(
                "# agent session\n",
                "{\"cmd\":\"state\"}\n",
                "{\"cmd\":\"goto\",\"tick\":4}\n",
                "{\"cmd\":\"inspect\"}\n",
                "{\"cmd\":\"back\"}\n",
                "\n",
                "{\"cmd\":\"goto\",\"tick\":99}\n",
                "not json\n",
            ),
        )
        .expect("script file should write");
        let state_snapshot_path = temp_dir.join("state.json");
        fs::write(
            &state_snapshot_path,
            concat!(
                "[",
                "{\"tick\":4,",
                "\"registers\":[{\"register\":0,\"value\":{\"Int\":42},\"label\":\"Secret\"}],",
                "\"heap\":[]}",
                "]",
            ),
        )
        .expect("state snapshot file should write");

        let run = |out_name: &str| -> String {
            let out_path = temp_dir.join(out_name);
            let exit = execute_replay_debug(ReplayDebugArgs {
                trace: trace_path.clone(),
                script: Some(script_path.clone()),
                events: None,
                state_snapshots: Some(state_snapshot_path.clone()),
                input: None,
                input_goal: ParseGoal::Script,
                checkpoint_interval: 2,
                mode: ReplayMode::Strict,
                out: Some(out_path.clone()),
            })
            .expect("replay debug should execute");
            assert_eq!(exit, 0);
            fs::read_to_string(&out_path).expect("transcript should be readable")
        };

        let first = run("transcript_a.jsonl");
        let second = run("transcript_b.jsonl");
        assert_eq!(first, second, "transcripts must be byte-identical");

        let lines: Vec<&str> = first.lines().collect();
        // 6 command lines (comment + blank skipped) -> 6 response lines.
        assert_eq!(lines.len(), 6);
        assert!(lines[0].contains("\"tick\":0"));
        assert!(lines[1].contains("\"tick\":4"));
        assert!(lines[2].contains("inspection"));
        assert!(lines[2].contains("\"register\":0"));
        assert!(lines[2].contains("Secret"));
        assert!(lines[3].contains("\"tick\":3"));
        assert!(lines[4].contains("\"ok\":false"));
        assert!(lines[4].contains("out of range"));
        assert!(lines[5].contains("\"ok\":false"));
        assert!(lines[5].contains("bad request"));
        for line in &lines {
            assert!(
                serde_json::from_str::<serde_json::Value>(line).is_ok(),
                "every transcript line must be one JSON object: {line}"
            );
        }
    }

    #[test]
    fn parse_react_help_commands() {
        let top_level = vec!["react".to_string(), "--help".to_string()];
        let parsed = parse_command(&top_level).expect("react --help should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::React));

        let compile = vec![
            "react".to_string(),
            "help".to_string(),
            "compile".to_string(),
        ];
        let parsed = parse_command(&compile).expect("react help compile should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactCompile));

        let doctor = vec![
            "react".to_string(),
            "help".to_string(),
            "doctor".to_string(),
        ];
        let parsed = parse_command(&doctor).expect("react help doctor should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactDoctor));

        let top_level = vec![
            "help".to_string(),
            "react".to_string(),
            "contract".to_string(),
        ];
        let parsed = parse_command(&top_level).expect("help react contract should parse");
        assert_eq!(parsed, CommandSpec::HelpTopic(HelpTopic::ReactContract));
    }

    #[test]
    fn parse_react_compile_command() {
        let args = vec![
            "react".to_string(),
            "compile".to_string(),
            "--input".to_string(),
            "demo.tsx".to_string(),
            "--source-form".to_string(),
            "tsx".to_string(),
            "--runtime".to_string(),
            "automatic".to_string(),
            "--out".to_string(),
            "react-report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("react compile should parse");
        match parsed {
            CommandSpec::React(ReactArgs::Compile(spec)) => {
                assert_eq!(spec.input, PathBuf::from("demo.tsx"));
                assert_eq!(spec.source_form, ReactSourceForm::Tsx);
                assert_eq!(spec.runtime_mode, Some(ReactRuntimeMode::Automatic));
                assert_eq!(spec.out, Some(PathBuf::from("react-report.json")));
            }
            other => panic!("expected react compile command, got {other:?}"),
        }
    }

    #[test]
    fn parse_react_build_command() {
        let args = vec![
            "react".to_string(),
            "build".to_string(),
            "--entry".to_string(),
            "app.jsx".to_string(),
            "--target".to_string(),
            "ssr".to_string(),
            "--out".to_string(),
            "build-report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("react build should parse");
        match parsed {
            CommandSpec::React(ReactArgs::Build(spec)) => {
                assert_eq!(spec.entry, PathBuf::from("app.jsx"));
                assert_eq!(spec.target, ReactBuildTarget::Ssr);
                assert_eq!(spec.out, Some(PathBuf::from("build-report.json")));
            }
            other => panic!("expected react build command, got {other:?}"),
        }
    }

    #[test]
    fn parse_react_doctor_command() {
        let args = vec![
            "react".to_string(),
            "doctor".to_string(),
            "--catalog".to_string(),
            "react_mismatch_catalog.json".to_string(),
            "--summary".to_string(),
            "--min-severity".to_string(),
            "warning".to_string(),
            "--include-resolved".to_string(),
            "--target".to_string(),
            "nodejs".to_string(),
            "--target".to_string(),
            "bun".to_string(),
            "--current-epoch".to_string(),
            "42".to_string(),
            "--out".to_string(),
            "react-doctor-report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("react doctor should parse");
        match parsed {
            CommandSpec::React(ReactArgs::Doctor(spec)) => {
                assert_eq!(
                    spec.catalog,
                    Some(PathBuf::from("react_mismatch_catalog.json"))
                );
                assert_eq!(spec.input, None);
                assert!(spec.summary);
                assert_eq!(spec.current_epoch, Some(42));
                assert_eq!(spec.min_severity, ReactMismatchSeverity::Warning);
                assert!(spec.include_resolved);
                assert_eq!(spec.targets.len(), 2);
                assert_eq!(spec.out, Some(PathBuf::from("react-doctor-report.json")));
            }
            other => panic!("expected react doctor command, got {other:?}"),
        }
    }

    #[test]
    fn parse_react_contract_command() {
        let args = vec![
            "react".to_string(),
            "contract".to_string(),
            "--out".to_string(),
            "react-cli-contract.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("react contract should parse");
        match parsed {
            CommandSpec::React(ReactArgs::Contract(spec)) => {
                assert_eq!(spec.out, Some(PathBuf::from("react-cli-contract.json")));
            }
            other => panic!("expected react contract command, got {other:?}"),
        }
    }

    #[test]
    fn embedded_react_contract_policy_id_is_pinned() {
        let contract = parse_react_capability_contract()
            .expect("embedded react capability contract should parse");
        assert_eq!(contract.policy_id, REACT_CAPABILITY_CONTRACT_POLICY_ID);
    }

    #[test]
    fn execute_react_contract_emits_embedded_capability_contract_policy_id() {
        let out = std::env::temp_dir().join(format!(
            "frankenctl-react-contract-{}.json",
            current_unix_ns()
        ));
        let exit_code = execute_react_contract(ReactContractArgs {
            out: Some(out.clone()),
            trace_id: "trace-react-contract".to_string(),
            decision_id: "decision-react-contract".to_string(),
            policy_id: "policy-react-cli-invocation".to_string(),
        })
        .expect("react contract execution should succeed");

        assert_eq!(exit_code, 0);
        let output: serde_json::Value =
            load_json_file(&out).expect("react contract output should parse");
        assert_eq!(
            output["policy_id"].as_str(),
            Some("policy-react-cli-invocation")
        );
        assert_eq!(
            output["capability_contract_policy_id"].as_str(),
            Some(REACT_CAPABILITY_CONTRACT_POLICY_ID)
        );
        let command_names = output["commands"]
            .as_array()
            .expect("commands should be an array")
            .iter()
            .filter_map(|value| value["name"].as_str())
            .collect::<Vec<_>>();
        assert!(command_names.contains(&"react doctor"));
    }

    #[test]
    fn execute_react_doctor_emits_machine_readable_support_report() {
        let temp_dir =
            std::env::temp_dir().join(format!("frankenctl-react-doctor-{}", current_unix_ns()));
        fs::create_dir_all(&temp_dir).expect("temp dir should be created");

        let catalog_path = temp_dir.join("react_mismatch_catalog.json");
        let out = temp_dir.join("react_doctor_report.json");

        let mut catalog = MismatchCatalog::new(SecurityEpoch::from_raw(7));
        catalog
            .add_entry(frankenengine_engine::react_mismatch_catalog::MismatchEntry {
                entry_id: "react-ssr-open".to_string(),
                domain: frankenengine_engine::react_mismatch_catalog::MismatchDomain::ServerSideRender,
                severity: ReactMismatchSeverity::Error,
                target: ReactComparisonTarget::NodeJs,
                summary: "SSR entry mismatch".to_string(),
                expected_behavior: "render should match".to_string(),
                actual_behavior: "render diverged".to_string(),
                reproduction: "cargo test -- react_ssr_case".to_string(),
                remediation: frankenengine_engine::react_mismatch_catalog::RemediationStatus::InProgress,
                advisory: "Switch to the documented SSR compatibility path.".to_string(),
                react_version_range: ">=18".to_string(),
                evidence_hash: ContentHash::compute(b"react-ssr-open"),
                detected_epoch: SecurityEpoch::from_raw(4),
                verified_epoch: SecurityEpoch::from_raw(7),
                tags: ["react", "ssr"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            })
            .expect("catalog entry should be added");
        write_json_file(&catalog_path, &catalog)
            .expect("operation should succeed for valid inputs");

        let exit_code = execute_react_doctor(ReactDoctorArgs {
            catalog: Some(catalog_path.clone()),
            input: None,
            out: Some(out.clone()),
            summary: false,
            current_epoch: None,
            min_severity: ReactMismatchSeverity::Info,
            include_resolved: false,
            targets: vec![ReactComparisonTarget::NodeJs],
            trace_id: "trace-react-doctor".to_string(),
            decision_id: "decision-react-doctor".to_string(),
            policy_id: "policy-react-doctor".to_string(),
        })
        .expect("react doctor should execute");
        assert_eq!(exit_code, 25);

        let output: serde_json::Value =
            load_json_file(&out).expect("react doctor output should parse");
        assert_eq!(
            output["schema_version"].as_str(),
            Some(REACT_DOCTOR_REPORT_SCHEMA_VERSION)
        );
        assert_eq!(output["blocked"].as_bool(), Some(true));
        assert_eq!(output["ready"].as_bool(), Some(false));
        assert_eq!(
            output["support_repro_index"]["entry_count"].as_u64(),
            Some(1)
        );
        assert_eq!(
            output["support_repro_index"]["entries"][0]["entry_id"].as_str(),
            Some("react-ssr-open")
        );
    }

    #[test]
    fn execute_react_compile_emits_native_pipeline_output_for_shipped_capability() {
        let input = std::env::temp_dir().join(format!(
            "frankenctl-react-compile-{}.tsx",
            current_unix_ns()
        ));
        let out = std::env::temp_dir().join(format!(
            "frankenctl-react-compile-report-{}.json",
            current_unix_ns()
        ));
        fs::write(&input, "<div>Hello</div>\n").expect("react compile fixture should write");

        let exit_code = execute_react_compile(ReactCompileArgs {
            input: input.clone(),
            source_form: ReactSourceForm::Tsx,
            runtime_mode: Some(ReactRuntimeMode::Automatic),
            build_mode: None,
            sourcemap: false,
            out: Some(out.clone()),
            trace_id: "trace-react-compile".to_string(),
            decision_id: "decision-react-compile".to_string(),
            policy_id: "policy-react-compile".to_string(),
        })
        .expect("react compile execution should succeed");

        assert_eq!(exit_code, 0);
        let output: serde_json::Value =
            load_json_file(&out).expect("react compile output should parse");
        assert_eq!(output["support_status"].as_str(), Some("shipped"));
        assert_eq!(output["blocked"].as_bool(), Some(false));
        assert_eq!(output["diagnostic"]["error_code"].as_str(), Some("OK"));
        assert_eq!(output["compilation"]["language"].as_str(), Some("tsx"));
        assert!(
            output["compilation"]["generated_code"]
                .as_str()
                .expect("generated code should be present")
                .contains("div")
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(out);
    }

    #[test]
    fn execute_react_compile_supports_jsx_fragment_source_form() {
        let input = std::env::temp_dir().join(format!(
            "frankenctl-react-fragment-{}.jsx",
            current_unix_ns()
        ));
        let out = std::env::temp_dir().join(format!(
            "frankenctl-react-fragment-report-{}.json",
            current_unix_ns()
        ));
        fs::write(&input, "<><span>Alpha</span><span>Beta</span></>\n")
            .expect("react fragment fixture should write");

        let exit_code = execute_react_compile(ReactCompileArgs {
            input: input.clone(),
            source_form: ReactSourceForm::JsxFragment,
            runtime_mode: None,
            build_mode: None,
            sourcemap: false,
            out: Some(out.clone()),
            trace_id: "trace-react-fragment".to_string(),
            decision_id: "decision-react-fragment".to_string(),
            policy_id: "policy-react-fragment".to_string(),
        })
        .expect("react fragment compile execution should succeed");

        assert_eq!(exit_code, 0);
        let output: serde_json::Value =
            load_json_file(&out).expect("react fragment compile output should parse");
        assert_eq!(output["support_status"].as_str(), Some("shipped"));
        assert_eq!(output["blocked"].as_bool(), Some(false));
        assert_eq!(output["diagnostic"]["error_code"].as_str(), Some("OK"));
        assert_eq!(output["compilation"]["language"].as_str(), Some("jsx"));
        assert!(
            output["compilation"]["generated_code"]
                .as_str()
                .expect("generated code should be present")
                .contains("Fragment")
        );

        let _ = fs::remove_file(input);
        let _ = fs::remove_file(out);
    }

    #[test]
    fn execute_react_compile_supports_jsx_dev_runtime_and_sourcemaps_rc_b3() {
        let input = std::env::temp_dir().join(format!(
            "frankenctl-react-jsx-dev-{}.tsx",
            current_unix_ns()
        ));
        let out = std::env::temp_dir().join(format!(
            "frankenctl-react-jsx-dev-report-{}.json",
            current_unix_ns()
        ));
        fs::write(
            &input,
            "<section className=\"card\"><span>Dev</span></section>\n",
        )
        .expect("jsx-dev fixture should write");

        let exit_code = execute_react_compile(ReactCompileArgs {
            input: input.clone(),
            source_form: ReactSourceForm::Tsx,
            runtime_mode: Some(ReactRuntimeMode::JsxDev),
            build_mode: Some(ReactBuildMode::Development),
            sourcemap: true,
            out: Some(out.clone()),
            trace_id: "trace-react-jsx-dev".to_string(),
            decision_id: "decision-react-jsx-dev".to_string(),
            policy_id: "policy-react-jsx-dev".to_string(),
        })
        .expect("jsx-dev compile execution should succeed");

        assert_eq!(exit_code, 0);
        let output: serde_json::Value =
            load_json_file(&out).expect("jsx-dev compile output should parse");
        assert_eq!(output["support_status"].as_str(), Some("shipped"));
        assert_eq!(output["blocked"].as_bool(), Some(false));
        assert_eq!(
            output["compilation"]["runtime_mode"].as_str(),
            Some("jsx-dev")
        );
        assert!(
            output["compilation"]["generated_code"]
                .as_str()
                .expect("generated code should be present")
                .contains("jsxDEV")
        );
        assert!(
            output["compilation"]["source_map"]
                .as_str()
                .is_some_and(|map| map.contains("\"version\":3") || map.contains("\"version\": 3")),
            "expected V3 source map in compilation output"
        );
    }

    #[test]
    fn execute_react_doctor_input_scans_jsx_ssr_and_hydration_hazards_rc_b3() {
        let temp_dir = std::env::temp_dir().join(format!(
            "frankenctl-react-doctor-input-{}",
            current_unix_ns()
        ));
        fs::create_dir_all(&temp_dir).expect("temp dir should be created");
        let clean_file = temp_dir.join("CleanCard.tsx");
        fs::write(
            &clean_file,
            "// Date.now() Math.random() window.location require('fs')\n<div><span>window.location Date.now() Math.random() module.exports</span></div>\n",
        )
        .expect("clean component should write");
        let clean_out = temp_dir.join("clean_doctor.json");

        let clean_exit = execute_react_doctor(ReactDoctorArgs {
            catalog: None,
            input: Some(clean_file),
            out: Some(clean_out.clone()),
            summary: false,
            current_epoch: Some(3),
            min_severity: ReactMismatchSeverity::Info,
            include_resolved: false,
            targets: vec![],
            trace_id: "trace-react-doctor-clean".to_string(),
            decision_id: "decision-react-doctor-clean".to_string(),
            policy_id: "policy-react-doctor-clean".to_string(),
        })
        .expect("clean react doctor input scan should succeed");
        assert_eq!(clean_exit, 0);

        let hazard_file = temp_dir.join("HydrationHazard.jsx");
        fs::write(
            &hazard_file,
            "import { useEffect } from 'react';\nexport function Card() { useEffect(() => {}, []); return <div>{window.location.href}<span>{Date.now()}</span></div>; }\n",
        )
        .expect("hazard component should write");
        let hazard_out = temp_dir.join("hazard_doctor.json");
        let hazard_exit = execute_react_doctor(ReactDoctorArgs {
            catalog: None,
            input: Some(hazard_file),
            out: Some(hazard_out.clone()),
            summary: false,
            current_epoch: Some(3),
            min_severity: ReactMismatchSeverity::Info,
            include_resolved: false,
            targets: vec![],
            trace_id: "trace-react-doctor-hazard".to_string(),
            decision_id: "decision-react-doctor-hazard".to_string(),
            policy_id: "policy-react-doctor-hazard".to_string(),
        })
        .expect("hazard react doctor input scan should succeed");
        assert_eq!(hazard_exit, 25);
        let hazard_json: serde_json::Value =
            load_json_file(&hazard_out).expect("hazard doctor output should parse");
        assert_eq!(hazard_json["blocked"].as_bool(), Some(true));
        assert!(
            hazard_json["entries_analyzed"]
                .as_u64()
                .is_some_and(|n| n >= 2),
            "expected SSR + hydration entries in doctor scan"
        );
    }

    fn react_doctor_source_hazards(
        source: &str,
        language: ReactPipelineInputLanguage,
    ) -> ReactDoctorSourceHazards {
        let config = react_compile_config(
            ReactSourceForm::Tsx,
            Some(ReactRuntimeMode::JsxDev),
            Some(ReactBuildMode::Development),
            true,
        );
        let compiled = compile_react_module(source, language, &config)
            .expect("doctor fixture must compile through the production JSX/TS pipeline");
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                compiled.generated_code.as_str(),
                ParseGoal::Module,
                &ParserOptions::default(),
            )
            .expect("compiled doctor fixture must parse");
        let mut hazards = ReactDoctorSourceAnalysis::analyze(&tree);
        hazards.nondeterministic_render &= compiled.jsx_elements > 0;
        hazards
    }

    #[test]
    fn react_doctor_ast_ignores_comments_literals_jsx_text_and_types() {
        let hazards = react_doctor_source_hazards(
            r#"
            type Props = { label: string };
            // window.location Date.now() Math.random() require('fs') module.exports
            const prose = "window.location Date.now() Math.random() require('fs') module.exports";
            const template = `document.title Date.now() Math.random()`;
            export function Card(props: Props) {
                return <div title={prose}>{props.label}{template}window.location Date.now() Math.random() require('fs') module.exports</div>;
            }
            "#,
            ReactPipelineInputLanguage::Tsx,
        );
        assert_eq!(hazards, ReactDoctorSourceHazards::default());
    }

    #[test]
    fn react_doctor_ast_detects_computed_and_trivia_separated_operations() {
        let hazards = react_doctor_source_hazards(
            r#"
            const dependency = require /* load */ ('package');
            export function Card() {
                return <div>{window /* browser */ ['location']['href']}{Date['now'] /* clock */ ()}{Math /* rng */ . random ( )}{dependency}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(hazards.browser_global);
        assert!(hazards.nondeterministic_render);
        assert!(hazards.common_js);

        let qualified = react_doctor_source_hazards(
            r#"
            const dependency = globalThis['require']('package');
            export function Card() {
                return <div>{globalThis['window'].location.href}{globalThis.Date['now']()}{globalThis.Math.random()}{dependency}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(qualified.browser_global);
        assert!(qualified.nondeterministic_render);
        assert!(qualified.common_js);
    }

    #[test]
    fn react_doctor_ast_unrelated_effect_and_typeof_do_not_hide_render_hazards() {
        let hazards = react_doctor_source_hazards(
            r#"
            import { useEffect } from 'react';
            function isBrowser() { return typeof window !== 'undefined'; }
            export function Card() {
                useEffect(() => {}, []);
                return <div>{window.location.href}{Date.now()}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(hazards.browser_global);
        assert!(hazards.nondeterministic_render);
        assert!(!hazards.common_js);
    }

    #[test]
    fn react_doctor_ast_imported_effect_callbacks_are_deferred() {
        let hazards = react_doctor_source_hazards(
            r#"
            import React, { useEffect as afterPaint } from 'react';
            export function Card() {
                afterPaint(() => {
                    window.document.title = String(Date.now() + Math.random());
                }, []);
                React['useLayoutEffect'](function () { document.title = 'mounted'; }, []);
                return <div>Stable</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert_eq!(hazards, ReactDoctorSourceHazards::default());
    }

    #[test]
    fn react_doctor_ast_effect_dependencies_and_common_js_remain_checked() {
        let hazards = react_doctor_source_hazards(
            r#"
            import { useEffect } from 'react';
            export function Card() {
                useEffect(() => { require('browser-helper'); }, [window.location.href, Date.now()]);
                return <div>Stable</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(hazards.browser_global);
        assert!(hazards.nondeterministic_render);
        assert!(hazards.common_js);
    }

    #[test]
    fn react_doctor_ast_guards_apply_only_to_the_protected_branch() {
        let clean = react_doctor_source_hazards(
            r#"
            export function Card() {
                const title = typeof window !== 'undefined' ? document.title : 'server';
                const available = typeof window === 'undefined' || window.location.href;
                if ('undefined' !== typeof localStorage) { localStorage.getItem('key'); }
                return <div>{title}{available}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert_eq!(clean, ReactDoctorSourceHazards::default());

        let early_return = react_doctor_source_hazards(
            r#"
            export function Card() {
                if (typeof window === 'undefined') return null;
                return <div>{document.title}{window.location.href}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert_eq!(early_return, ReactDoctorSourceHazards::default());

        for source in [
            "export function Card() { if (typeof window === 'undefined') { return <div>{window.location.href}</div>; } return null; }",
            "export function Card() { return <div>{typeof window !== 'undefined' || window.location.href}</div>; }",
            "export function Card() { typeof window; return <div>{window.location.href}</div>; }",
            "export function Card() { if (typeof window !== 'undefined') { window.location.href; } return <div>{window.location.href}</div>; }",
            "export function Card() { return render(); function render() { return <div>{window.location.href}</div>; } }",
            "export function Card() { const title = readTitle(); if (typeof window === 'undefined') return null; function readTitle() { return window.location.href; } return <div>{title}</div>; }",
        ] {
            assert!(
                react_doctor_source_hazards(source, ReactPipelineInputLanguage::Jsx).browser_global,
                "unguarded branch must be diagnosed: {source}"
            );
        }
    }

    #[test]
    fn react_doctor_ast_handles_long_logical_guard_chains() {
        for (operator, literal, expected_hazard) in [("&&", "true", false), ("||", "false", true)] {
            let mut condition = "typeof window !== 'undefined'".to_string();
            for _ in 0..512 {
                condition.push_str(&format!(" {operator} {literal}"));
            }
            condition.push_str(&format!(" {operator} window.location.href"));
            let source = format!(
                "export function Card() {{ const title = {condition}; return <div>{{title}}</div>; }}"
            );
            assert_eq!(
                react_doctor_source_hazards(&source, ReactPipelineInputLanguage::Jsx)
                    .browser_global,
                expected_hazard,
                "long {operator} chains preserve guard polarity"
            );
        }
    }

    #[test]
    fn react_doctor_ast_local_bindings_do_not_impersonate_globals_or_react_effects() {
        let clean = react_doctor_source_hazards(
            r#"
            export function Card(window, document, localStorage, Date, Math, require, module, globalThis) {
                return <div>{window.title}{document.title}{localStorage.value}{Date.now()}{Math.random()}{require('value')}{module.exports}{globalThis.window.title}{globalThis.Date.now()}{globalThis.require('value')}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert_eq!(clean, ReactDoctorSourceHazards::default());

        for source in [
            "export function Card(useEffect) { useEffect(() => window.location.href); return <div/>; }",
            "import { useEffect } from 'another-library'; export function Card() { useEffect(() => window.location.href); return <div/>; }",
            "import { useEffect } from 'react'; export function Card(useEffect) { useEffect(() => window.location.href); return <div/>; }",
            "import React from 'react'; export function Card(React) { React.useEffect(() => window.location.href); return <div/>; }",
        ] {
            assert!(
                react_doctor_source_hazards(source, ReactPipelineInputLanguage::Jsx).browser_global,
                "only the actual imported React effect can defer a callback: {source}"
            );
        }
    }

    #[test]
    fn react_doctor_ast_template_interpolations_and_destructuring_defaults_are_code() {
        let hazards = react_doctor_source_hazards(
            r#"
            export function Card({ title = document.title } = {}) {
                const message = `rendered at ${Date.now()}`;
                return <div>{title}{message}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(hazards.browser_global);
        assert!(hazards.nondeterministic_render);
        assert!(!hazards.common_js);
    }

    #[test]
    fn react_doctor_ast_parameter_defaults_cannot_see_body_var_bindings() {
        let hazards = react_doctor_source_hazards(
            r#"
            export function Card(title = window.location.href, stamp = Date.now(), data = require('data')) {
                var window = { location: { href: 'local' } };
                var Date = { now: () => 123 };
                var require = () => 'local';
                return <div>{title}{stamp}{data}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert!(hazards.browser_global);
        assert!(hazards.nondeterministic_render);
        assert!(hazards.common_js);

        let body = react_doctor_source_hazards(
            r#"
            export function Card() {
                var window = { location: { href: 'local' } };
                var Date = { now: () => 123 };
                var require = () => 'local';
                return <div>{window.location.href}{Date.now()}{require('data')}</div>;
            }
            "#,
            ReactPipelineInputLanguage::Jsx,
        );
        assert_eq!(body, ReactDoctorSourceHazards::default());
    }

    #[test]
    fn witness_operator_commands_require_explicit_roles_and_trust() {
        let parse = |args: &[&str]| {
            parse_command(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(
            parse(&["witness", "--help"]).unwrap(),
            CommandSpec::HelpTopic(HelpTopic::Witness)
        );
        assert_eq!(
            parse(&["help", "witness", "approve"]).unwrap(),
            CommandSpec::HelpTopic(HelpTopic::Witness)
        );
        assert!(parse(&["witness", "activate"]).is_err());
        assert!(
            parse(&[
                "witness",
                "trust-root",
                "--synthesizer-key",
                "aa",
                "--out",
                "root.json",
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "witness",
                "evaluate",
                "--witness",
                "draft.json",
                "--out",
                "report.json",
            ])
            .is_err()
        );
        let digest = "ab".repeat(32);
        let base = [
            "witness",
            "approve",
            "--witness",
            "partial.json",
            "--theorem-report",
            "report.json",
            "--witness-trust-root",
            "root.json",
            "--expected-witness-trust-digest",
            digest.as_str(),
            "--witness-epoch",
            "3",
            "--out",
            "next.json",
        ];
        assert!(parse(&base).is_err(), "approval key must be explicit");
        let mut complete = base.to_vec();
        complete.extend(["--approval-key", "operator.seed"]);
        assert!(matches!(
            parse(&complete).unwrap(),
            CommandSpec::Witness(WitnessArgs::Approve { .. })
        ));
        complete.extend(["--theorem-input", "unreviewed.json"]);
        assert!(
            parse(&complete).is_err(),
            "approval consumes an authenticated report"
        );
    }

    #[test]
    fn witness_observe_requires_a_real_corpus_and_explicit_authority() {
        let parse = |args: &[&str]| {
            parse_command(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
        };
        let digest = "ab".repeat(32);
        let mut args = vec![
            "witness",
            "observe",
            "--witness",
            "draft.json",
            "--input",
            "source.js",
            "--corpus",
            "cases.json",
            "--signing-key",
            "synth.seed",
            "--out",
            "observed.json",
            "--observations-out",
            "transcript.json",
        ];
        assert!(
            parse(&args).is_err(),
            "the source draft cannot establish its own trust"
        );
        args.extend([
            "--witness-trust-root",
            "root.json",
            "--expected-witness-trust-digest",
            digest.as_str(),
            "--witness-epoch",
            "3",
            "--candidate-capability",
            "vm_dispatch",
            "--instruction-budget",
            "10000",
            "--max-executions",
            "200",
        ]);
        let parsed = parse(&args).unwrap();
        let CommandSpec::Witness(WitnessArgs::Observe {
            candidate_capabilities,
            instruction_budget,
            max_executions,
            ..
        }) = parsed
        else {
            panic!("expected the native observation command");
        };
        assert_eq!(
            candidate_capabilities,
            Some(BTreeSet::from([PolicyCapability::new("vm_dispatch"),]))
        );
        assert_eq!(instruction_budget, Some(10000));
        assert_eq!(max_executions, Some(200));
        let mut counters = args.clone();
        counters.extend(["--successes", "100"]);
        assert!(
            parse(&counters).is_err(),
            "observations must come from native execution"
        );
        let mut unknown = args.clone();
        unknown.extend(["--candidate-capability", "unrestricted"]);
        assert!(parse(&unknown).is_err());
        args.extend(["--observations-out", "observed.json"]);
        assert!(parse(&args).unwrap_err().contains("distinct"));
    }

    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    struct WitnessApprovalFixture {
        directory: PathBuf,
        candidate: PathBuf,
        static_draft: PathBuf,
        theorem_input: PathBuf,
        theorem_report: PathBuf,
        synthesizer_key: PathBuf,
        first_key: PathBuf,
        second_key: PathBuf,
        trust: WitnessTrustArgs,
    }

    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_approval_fixture() -> WitnessApprovalFixture {
        witness_approval_fixture_with_theorem_authority(None)
    }

    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_approval_fixture_with_theorem_authority(
        theorem_authority: Option<VerificationKey>,
    ) -> WitnessApprovalFixture {
        use frankenengine_engine::capability_witness::SourceCapabilitySet;
        use std::os::unix::fs::OpenOptionsExt;

        let directory =
            std::env::temp_dir().join(format!("frankenctl-witness-approval-{}", current_unix_ns()));
        fs::create_dir_all(&directory).unwrap();
        let seeds = [[0x65; 32], [0x66; 32], [0x67; 32]];
        let paths = [
            directory.join("synth.seed"),
            directory.join("first.seed"),
            directory.join("second.seed"),
        ];
        for (path, seed) in paths.iter().zip(&seeds) {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut file, seed).unwrap();
        }
        let signer = SigningKey::from_bytes(seeds[0]).unwrap();
        let first = SigningKey::from_bytes(seeds[1]).unwrap();
        let second = SigningKey::from_bytes(seeds[2]).unwrap();
        let root = CapabilityWitnessTrustRoot::new(
            [signer.verification_key()],
            [first.verification_key(), second.verification_key()],
            2,
        )
        .unwrap();
        let root_path = directory.join("root.json");
        assert_eq!(
            execute_witness(WitnessArgs::TrustRoot {
                synthesizer_keys: vec![signer.verification_key().to_hex()],
                promotion_keys: vec![
                    second.verification_key().to_hex(),
                    first.verification_key().to_hex(),
                ],
                quorum: 2,
                out: root_path.clone(),
            })
            .unwrap(),
            0
        );
        assert_eq!(
            load_json_file::<CapabilityWitnessTrustRoot>(&root_path).unwrap(),
            root
        );
        let report =
            analyze_authority_footprint("1 + 2;", "approval-fixture.js", ParseGoal::Script);
        let draft = synthesize_check_capability_witness(
            &report,
            ParseGoal::Script,
            signer.clone(),
            SecurityEpoch::from_raw(3),
        )
        .unwrap();
        let static_draft = directory.join("static-draft.json");
        write_json_file(&static_draft, &draft).unwrap();
        // A signed unit-test attestation exercises the pre-existing empirical
        // policy. These fixture counts are not a claim of live shadow execution.
        let mut builder = WitnessBuilder::new(
            draft.extension_id.clone(),
            draft.policy_id.clone(),
            draft.epoch,
            0,
            signer,
        )
        .confidence(ConfidenceInterval::from_trials(100, 100))
        .transcript_hash(ContentHash::compute(b"unit-test-observation-fixture"));
        for capability in &draft.required_capabilities {
            builder = builder.require(capability.clone());
        }
        for proof in &draft.proof_obligations {
            builder = builder.proof(proof.clone());
        }
        for (key, value) in &draft.metadata {
            builder = builder.meta(key.clone(), value.clone());
        }
        builder = builder.meta("witness_purpose", "unit_test_observation_fixture");
        if let Some(theorem_authority) = theorem_authority {
            builder = builder.meta(
                "trusted_synthesizer_verification_key",
                theorem_authority.to_hex(),
            );
        }
        let candidate = builder.build().unwrap();
        let candidate_path = directory.join("observed-candidate.json");
        write_json_file(&candidate_path, &candidate).unwrap();
        let theorem_input = directory.join("model.json");
        write_json_file(
            &theorem_input,
            &PromotionTheoremInput {
                source_capability_sets: vec![SourceCapabilitySet {
                    source_id: "unit-test-model".to_string(),
                    capabilities: candidate.required_capabilities.clone(),
                }],
                manifest_capabilities: candidate.required_capabilities.clone(),
                capability_lattice: BTreeMap::new(),
                non_interference_dependencies: BTreeMap::new(),
                custom_extensions: Vec::new(),
            },
        )
        .unwrap();
        WitnessApprovalFixture {
            candidate: candidate_path,
            static_draft,
            theorem_input,
            theorem_report: directory.join("theorem.json"),
            synthesizer_key: paths[0].clone(),
            first_key: paths[1].clone(),
            second_key: paths[2].clone(),
            trust: WitnessTrustArgs {
                root: root_path,
                expected_digest: root.canonical_digest().unwrap().to_hex(),
                epoch: 3,
            },
            directory,
        }
    }

    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn native_witness_observation_fixture() -> (WitnessApprovalFixture, WitnessArgs) {
        use frankenengine_engine::capability_witness::native_observation::NATIVE_OBSERVATION_CORPUS_SCHEMA;

        // Reuse only the fixture's explicitly configured operator authorities.
        // This path starts with a new zero-trial check draft; no hand-authored
        // confidence counts enter the native observation workflow.
        let f = witness_approval_fixture();
        let input = f.directory.join("native-observation.js");
        fs::write(&input, "console.log(Date.now());").unwrap();
        let draft = f.directory.join("native-static-draft.json");
        assert_eq!(
            execute_check(CheckArgs {
                input: input.clone(),
                parse_goal: ParseGoal::Script,
                format: CheckOutputFormat::Json,
                out: None,
                emit_witness: Some(draft.clone()),
                witness_signing_key: Some(f.synthesizer_key.clone()),
                witness_epoch: Some(f.trust.epoch),
            })
            .unwrap(),
            0
        );
        assert_eq!(
            load_json_file::<CapabilityWitness>(&draft)
                .unwrap()
                .confidence
                .n_trials,
            0
        );
        let corpus = f.directory.join("native-cases.json");
        let cases: Vec<_> = (0..40)
            .map(|index| {
                serde_json::json!({
                    "case_id": format!("clock-{index}"),
                    "clock_epoch_ms": 1_000 + index,
                })
            })
            .collect();
        write_json_file(
            &corpus,
            &serde_json::json!({
                "schema_version": NATIVE_OBSERVATION_CORPUS_SCHEMA,
                "cases": cases,
            }),
        )
        .unwrap();
        let args = WitnessArgs::Observe {
            witness: draft,
            input,
            corpus,
            signing_key: f.synthesizer_key.clone(),
            trust: f.trust.clone(),
            candidate_capabilities: Some(BTreeSet::from([
                PolicyCapability::new("vm_dispatch"),
                PolicyCapability::new("heap_allocate"),
                PolicyCapability::new("builtin"),
                PolicyCapability::new("console"),
            ])),
            allow_process_shape_reads: false,
            instruction_budget: Some(10_000),
            max_executions: Some(240),
            observations_out: f.directory.join("native-transcript.json"),
            out: f.directory.join("native-observed-draft.json"),
        };
        (f, args)
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_observes_native_executions_before_independent_approval() {
        use frankenengine_engine::capability_witness::SourceCapabilitySet;
        use frankenengine_engine::capability_witness::native_observation::SignedNativeObservationTranscript;

        let (f, args) = native_witness_observation_fixture();
        let WitnessArgs::Observe {
            witness,
            observations_out,
            out,
            ..
        } = &args
        else {
            unreachable!();
        };
        let original = fs::read(witness).unwrap();
        assert_eq!(execute_witness(args.clone()).unwrap(), 0);
        let observed: CapabilityWitness = load_json_file(out).unwrap();
        let transcript: SignedNativeObservationTranscript =
            load_json_file(observations_out).unwrap();
        let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
        transcript
            .verify_witness(&observed, &root, SecurityEpoch::from_raw(f.trust.epoch))
            .unwrap();
        assert!(transcript.body.candidate_matches_baseline);
        assert_eq!(transcript.body.baseline_executions, 40);
        assert_eq!(transcript.body.candidate_executions, 40);
        assert_eq!(transcript.body.ablation_executions, 160);
        assert_eq!(transcript.body.ablation_breakages, 160);
        assert_eq!(
            observed.confidence,
            ConfidenceInterval::from_trials(160, 160)
        );
        assert_eq!(observed.lifecycle_state, LifecycleState::Draft);
        assert!(observed.promotion_signatures.is_empty());
        for tag in ["builtin:DateNow", "console:log"] {
            let capability = PolicyCapability::new(tag);
            assert!(
                observed.required_capabilities.contains(&capability),
                "the observed witness must retain exact operation tag {tag} for runtime admission"
            );
            assert!(!observed.denied_capabilities.contains(&capability));
        }
        assert_eq!(fs::read(witness).unwrap(), original);

        let model = f.directory.join("native-model.json");
        write_json_file(
            &model,
            &PromotionTheoremInput {
                source_capability_sets: vec![SourceCapabilitySet {
                    source_id: "native-observation-corpus".to_string(),
                    capabilities: observed.required_capabilities.clone(),
                }],
                manifest_capabilities: observed.required_capabilities.clone(),
                capability_lattice: BTreeMap::new(),
                non_interference_dependencies: BTreeMap::new(),
                custom_extensions: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(
            execute_witness(WitnessArgs::Evaluate {
                witness: out.clone(),
                theorem_input: model,
                signing_key: f.synthesizer_key,
                trust: f.trust.clone(),
                out: f.theorem_report.clone(),
            })
            .unwrap(),
            0
        );
        let approved = f.directory.join("native-promoted.json");
        assert_eq!(
            execute_witness(WitnessArgs::Approve {
                witness: out.clone(),
                theorem_report: f.theorem_report,
                approval_keys: vec![f.first_key, f.second_key],
                trust: f.trust,
                out: approved.clone(),
            })
            .unwrap(),
            0
        );
        let approved: CapabilityWitness = load_json_file(&approved).unwrap();
        assert_eq!(approved.lifecycle_state, LifecycleState::Promoted);
        assert_eq!(approved.confidence, observed.confidence);
        assert_eq!(approved.transcript_hash, observed.transcript_hash);
        assert!(
            WitnessValidator::with_trust_root(root)
                .validate_for_security_decision(&approved)
                .is_empty()
        );
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_retains_native_divergence_without_publishing_a_candidate() {
        use frankenengine_engine::capability_witness::native_observation::SignedNativeObservationTranscript;

        let (f, mut args) = native_witness_observation_fixture();
        if let WitnessArgs::Observe {
            candidate_capabilities,
            ..
        } = &mut args
        {
            *candidate_capabilities = Some(BTreeSet::from([
                PolicyCapability::new("vm_dispatch"),
                PolicyCapability::new("heap_allocate"),
                PolicyCapability::new("builtin"),
            ]));
        }
        assert_eq!(execute_witness(args.clone()).unwrap(), 3);
        let WitnessArgs::Observe {
            observations_out,
            out,
            ..
        } = args
        else {
            unreachable!();
        };
        assert!(
            !out.exists(),
            "a console denial cannot be signed as equivalent behavior"
        );
        let transcript: SignedNativeObservationTranscript =
            load_json_file(&observations_out).unwrap();
        let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
        transcript
            .verify(&root, SecurityEpoch::from_raw(f.trust.epoch))
            .unwrap();
        assert!(!transcript.body.candidate_matches_baseline);
        assert!(transcript.body.failure.is_some());
        assert_eq!(transcript.body.ablation_executions, 0);
        let original = fs::read(&observations_out).unwrap();
        assert!(write_new_witness_artifact(&observations_out, &transcript).is_err());
        assert_eq!(fs::read(observations_out).unwrap(), original);
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_authenticates_native_observation_inputs_before_writing_evidence() {
        let (f, args) = native_witness_observation_fixture();
        let WitnessArgs::Observe {
            input,
            observations_out,
            out,
            ..
        } = &args
        else {
            unreachable!();
        };
        let mut wrong_key = args.clone();
        if let WitnessArgs::Observe { signing_key, .. } = &mut wrong_key {
            *signing_key = f.first_key;
        }
        assert!(execute_witness(wrong_key).is_err());
        let mut wrong_pin = args.clone();
        if let WitnessArgs::Observe { trust, .. } = &mut wrong_pin {
            trust.expected_digest = "00".repeat(32);
        }
        assert!(
            execute_witness(wrong_pin)
                .unwrap_err()
                .contains("independent pin")
        );
        let mut impossible_budget = args.clone();
        if let WitnessArgs::Observe { max_executions, .. } = &mut impossible_budget {
            *max_executions = Some(1);
        }
        assert!(execute_witness(impossible_budget).is_err());
        fs::write(input, "console.log('substituted source');").unwrap();
        assert!(execute_witness(args.clone()).is_err());
        assert!(!observations_out.exists());
        assert!(!out.exists());
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_collects_independent_approvals_without_activating_or_changing_evidence() {
        let f = witness_approval_fixture();
        let original: CapabilityWitness = load_json_file(&f.candidate).unwrap();
        assert_eq!(
            execute_witness(WitnessArgs::Evaluate {
                witness: f.candidate.clone(),
                theorem_input: f.theorem_input.clone(),
                signing_key: f.synthesizer_key.clone(),
                trust: f.trust.clone(),
                out: f.theorem_report.clone(),
            })
            .unwrap(),
            0
        );
        let partial_path = f.directory.join("partial.json");
        let approve = |input: PathBuf, key: PathBuf, output: PathBuf| WitnessArgs::Approve {
            witness: input,
            theorem_report: f.theorem_report.clone(),
            approval_keys: vec![key],
            trust: f.trust.clone(),
            out: output,
        };
        assert_eq!(
            execute_witness(approve(
                f.candidate.clone(),
                f.first_key.clone(),
                partial_path.clone()
            ))
            .unwrap(),
            3
        );
        let partial: CapabilityWitness = load_json_file(&partial_path).unwrap();
        assert_eq!(partial.lifecycle_state, LifecycleState::Validated);
        assert_eq!(partial.promotion_signatures.len(), 1);
        let duplicate_path = f.directory.join("same-signer.json");
        assert_eq!(
            execute_witness(approve(
                partial_path.clone(),
                f.first_key.clone(),
                duplicate_path.clone()
            ))
            .unwrap(),
            3
        );
        assert_eq!(
            load_json_file::<CapabilityWitness>(&duplicate_path)
                .unwrap()
                .promotion_signatures
                .len(),
            1
        );
        let promoted_path = f.directory.join("promoted.json");
        assert_eq!(
            execute_witness(approve(
                partial_path.clone(),
                f.second_key.clone(),
                promoted_path.clone()
            ))
            .unwrap(),
            0
        );
        let promoted: CapabilityWitness = load_json_file(&promoted_path).unwrap();
        let root: CapabilityWitnessTrustRoot = load_json_file(&f.trust.root).unwrap();
        assert_eq!(promoted.lifecycle_state, LifecycleState::Promoted);
        assert!(!promoted.lifecycle_state.is_active());
        assert_eq!(promoted.verified_promotion_signers(&root).unwrap().len(), 2);
        assert!(
            WitnessValidator::with_trust_root(root)
                .validate_for_security_decision(&promoted)
                .is_empty()
        );
        assert_eq!(promoted.confidence, original.confidence);
        assert_eq!(promoted.content_hash, original.content_hash);
        assert_eq!(
            promoted.synthesizer_signature,
            original.synthesizer_signature
        );
        assert_eq!(
            load_json_file::<CapabilityWitness>(&f.candidate).unwrap(),
            original
        );
        let before = fs::read(&promoted_path).unwrap();
        assert!(
            execute_witness(approve(partial_path, f.second_key, promoted_path.clone()))
                .unwrap_err()
                .contains("cannot create new witness artifact")
        );
        assert_eq!(fs::read(promoted_path).unwrap(), before);
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_refuses_static_trials_role_confusion_and_tampered_approval_inputs() {
        let f = witness_approval_fixture();
        assert_eq!(
            execute_witness(WitnessArgs::Evaluate {
                witness: f.candidate.clone(),
                theorem_input: f.theorem_input.clone(),
                signing_key: f.synthesizer_key.clone(),
                trust: f.trust.clone(),
                out: f.theorem_report.clone(),
            })
            .unwrap(),
            0
        );
        let output = f.directory.join("must-not-publish.json");
        let base = WitnessArgs::Approve {
            witness: f.candidate.clone(),
            theorem_report: f.theorem_report.clone(),
            approval_keys: vec![f.first_key.clone()],
            trust: f.trust.clone(),
            out: output.clone(),
        };
        let mut static_args = base.clone();
        if let WitnessArgs::Approve { witness, .. } = &mut static_args {
            *witness = f.static_draft.clone();
        }
        assert!(
            execute_witness(static_args)
                .unwrap_err()
                .contains("observed evidence")
        );
        let mut wrong_role = base.clone();
        if let WitnessArgs::Approve { approval_keys, .. } = &mut wrong_role {
            *approval_keys = vec![f.synthesizer_key.clone()];
        }
        assert!(
            execute_witness(wrong_role)
                .unwrap_err()
                .contains("not an authorized promotion signer")
        );
        let mut wrong_pin = base.clone();
        if let WitnessArgs::Approve { trust, .. } = &mut wrong_pin {
            trust.expected_digest = "00".repeat(32);
        }
        assert!(
            execute_witness(wrong_pin)
                .unwrap_err()
                .contains("independent pin")
        );
        let mut wrong_epoch = base.clone();
        if let WitnessArgs::Approve { trust, .. } = &mut wrong_epoch {
            trust.epoch = 4;
        }
        assert!(
            execute_witness(wrong_epoch)
                .unwrap_err()
                .contains("differs from execution epoch")
        );
        let mut report: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
        report.signature[0] ^= 1;
        let tampered_report = f.directory.join("tampered-theorem.json");
        write_json_file(&tampered_report, &report).unwrap();
        let mut bad_report = base.clone();
        if let WitnessArgs::Approve { theorem_report, .. } = &mut bad_report {
            *theorem_report = tampered_report;
        }
        assert!(
            execute_witness(bad_report)
                .unwrap_err()
                .contains("report authentication failed")
        );
        for mutation in ["report-hash", "report-id", "description", "counterexample"] {
            let mut altered: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
            match mutation {
                "report-hash" => {
                    altered.report_artifact_hash = ContentHash::compute(b"substituted-report");
                }
                "report-id" => {
                    altered.report_artifact_id = altered.results[0].proof_artifact_id.clone();
                }
                "description" => altered.results[0].detail.push_str(" (altered)"),
                "counterexample" => {
                    altered.results[0].counterexample = Some("invented evidence".to_string());
                }
                _ => unreachable!(),
            }
            let altered_path = f.directory.join(format!("altered-{mutation}.json"));
            write_json_file(&altered_path, &altered).unwrap();
            let mut altered_args = base.clone();
            if let WitnessArgs::Approve { theorem_report, .. } = &mut altered_args {
                *theorem_report = altered_path;
            }
            assert!(
                execute_witness(altered_args)
                    .unwrap_err()
                    .contains("report authentication failed"),
                "modified {mutation} must be refused before the first approval"
            );
            assert!(!output.exists());
        }
        assert!(
            !output.exists(),
            "no rejected operation publishes a candidate"
        );
        let partial_path = f.directory.join("partial.json");
        let mut partial_args = base;
        if let WitnessArgs::Approve { out, .. } = &mut partial_args {
            *out = partial_path.clone();
        }
        assert_eq!(execute_witness(partial_args).unwrap(), 3);
        let mut partial: CapabilityWitness = load_json_file(&partial_path).unwrap();
        partial.promotion_signatures[0][0] ^= 1;
        let corrupt_path = f.directory.join("corrupt-partial.json");
        write_json_file(&corrupt_path, &partial).unwrap();
        assert!(
            execute_witness(WitnessArgs::Approve {
                witness: corrupt_path,
                theorem_report: f.theorem_report,
                approval_keys: vec![f.second_key],
                trust: f.trust,
                out: output.clone(),
            })
            .unwrap_err()
            .contains("collected witness approvals are invalid")
        );
        assert!(!output.exists());
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_requires_theorem_authority_to_match_authenticated_synthesis() {
        let delegated = SigningKey::from_bytes([0x66; 32]).unwrap();
        let f = witness_approval_fixture_with_theorem_authority(Some(delegated.verification_key()));
        let candidate: CapabilityWitness = load_json_file(&f.candidate).unwrap();
        let synthesizer = SigningKey::from_bytes([0x65; 32]).unwrap();
        candidate
            .verify_synthesizer_signature(&synthesizer.verification_key())
            .unwrap();
        let input: PromotionTheoremInput = load_json_file(&f.theorem_input).unwrap();
        let report = candidate
            .evaluate_promotion_theorems_signed_by(&input, &delegated)
            .unwrap();
        assert!(report.all_passed);
        write_json_file(&f.theorem_report, &report).unwrap();

        let assessed = f.directory.join("must-not-assess.json");
        assert!(
            execute_witness(WitnessArgs::Evaluate {
                witness: f.candidate.clone(),
                theorem_input: f.theorem_input,
                signing_key: f.first_key.clone(),
                trust: f.trust.clone(),
                out: assessed.clone(),
            })
            .unwrap_err()
            .contains("theorem authority must be the root-authorized candidate synthesizer")
        );
        assert!(!assessed.exists());
        let approved = f.directory.join("must-not-approve.json");
        assert!(
            execute_witness(WitnessArgs::Approve {
                witness: f.candidate,
                theorem_report: f.theorem_report,
                approval_keys: vec![f.first_key, f.second_key],
                trust: f.trust,
                out: approved.clone(),
            })
            .unwrap_err()
            .contains("theorem authority must be the root-authorized candidate synthesizer")
        );
        assert!(!approved.exists());
    }

    #[test]
    #[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
    fn witness_cli_keeps_failed_model_checks_and_zero_trial_assessments_honest() {
        let f = witness_approval_fixture();
        let static_report = f.directory.join("static-theorem.json");
        assert_eq!(
            execute_witness(WitnessArgs::Evaluate {
                witness: f.static_draft.clone(),
                theorem_input: f.theorem_input.clone(),
                signing_key: f.synthesizer_key.clone(),
                trust: f.trust.clone(),
                out: static_report.clone(),
            })
            .unwrap(),
            0
        );
        assert_eq!(
            load_json_file::<CapabilityWitness>(&f.static_draft)
                .unwrap()
                .confidence
                .n_trials,
            0
        );
        let output = f.directory.join("must-not-promote.json");
        assert!(
            execute_witness(WitnessArgs::Approve {
                witness: f.static_draft,
                theorem_report: static_report,
                approval_keys: vec![f.first_key.clone(), f.second_key],
                trust: f.trust.clone(),
                out: output.clone(),
            })
            .unwrap_err()
            .contains("zero ablation trials")
        );
        let mut input: PromotionTheoremInput = load_json_file(&f.theorem_input).unwrap();
        input.manifest_capabilities.clear();
        let invalid_model = f.directory.join("excess-authority-model.json");
        write_json_file(&invalid_model, &input).unwrap();
        assert_eq!(
            execute_witness(WitnessArgs::Evaluate {
                witness: f.candidate.clone(),
                theorem_input: invalid_model,
                signing_key: f.synthesizer_key,
                trust: f.trust.clone(),
                out: f.theorem_report.clone(),
            })
            .unwrap(),
            3
        );
        let report: PromotionTheoremReport = load_json_file(&f.theorem_report).unwrap();
        assert!(!report.all_passed);
        assert_eq!(report.signature.len(), 64);
        assert!(
            execute_witness(WitnessArgs::Approve {
                witness: f.candidate,
                theorem_report: f.theorem_report,
                approval_keys: vec![f.first_key],
                trust: f.trust,
                out: output.clone(),
            })
            .unwrap_err()
            .contains("failed policy checks")
        );
        assert!(!output.exists());
    }

    #[test]
    fn witness_cli_trust_configuration_rejects_duplicate_quorum_and_preserves_output() {
        let directory =
            std::env::temp_dir().join(format!("frankenctl-witness-root-{}", current_unix_ns()));
        fs::create_dir_all(&directory).unwrap();
        let key = SigningKey::from_bytes([0x68; 32])
            .unwrap()
            .verification_key()
            .to_hex();
        let output = directory.join("existing.json");
        fs::write(&output, b"preserve existing artifact").unwrap();
        let mut args = WitnessArgs::TrustRoot {
            synthesizer_keys: vec![key.clone()],
            promotion_keys: vec![key.clone(), key],
            quorum: 2,
            out: output.clone(),
        };
        assert!(
            execute_witness(args.clone())
                .unwrap_err()
                .contains("exceeds authorized key count")
        );
        if let WitnessArgs::TrustRoot { quorum, .. } = &mut args {
            *quorum = 1;
        }
        assert!(
            execute_witness(args)
                .unwrap_err()
                .contains("cannot create new witness artifact")
        );
        assert_eq!(fs::read(output).unwrap(), b"preserve existing artifact");
        assert!(parse_witness_public_key(&"00".repeat(32)).is_err());
    }

    #[test]
    fn witness_cli_flags_require_explicit_signing_and_pinned_trust() {
        let strings = |values: &[&str]| {
            values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
        };
        for flags in [
            vec!["input.js", "--emit-witness", "draft.json"],
            vec!["input.js", "--witness-signing-key", "private.seed"],
            vec![
                "input.js",
                "--emit-witness",
                "draft.json",
                "--witness-signing-key",
                "private.seed",
            ],
        ] {
            assert!(parse_check_command(&strings(&flags)).is_err());
        }
        assert!(
            parse_check_command(&strings(&[
                "input.js",
                "--emit-witness",
                "draft.json",
                "--witness-signing-key",
                "private.seed",
                "--witness-epoch",
                "3",
            ]))
            .is_ok()
        );
        assert!(
            parse_run_command(&strings(&[
                "--input",
                "input.js",
                "--extension-id",
                "test",
                "--witness",
                "witness.json",
            ]))
            .is_err()
        );
        let digest = "ab".repeat(32);
        let trust_flags = [
            "--witness-trust-root",
            "root.json",
            "--expected-witness-trust-digest",
            digest.as_str(),
            "--witness-epoch",
            "3",
        ];
        let mut replay = strings(&["--trace", "report.json"]);
        for count in [2, 4] {
            let mut incomplete = replay.clone();
            incomplete.extend(strings(&trust_flags[..count]));
            assert!(parse_replay_run_command(&incomplete).is_err());
        }
        replay.extend(strings(&trust_flags));
        assert!(parse_replay_run_command(&replay).is_ok());
        replay.extend(strings(&["--compare-trace", "other.json"]));
        assert!(parse_replay_run_command(&replay).is_err());
    }

    #[test]
    fn witness_synthesis_uses_private_key_and_reports_no_unperformed_trials() {
        use frankenengine_engine::capability_witness::LifecycleState;
        let report = analyze_authority_footprint("1 + 2;", "pure.js", ParseGoal::Script);
        assert_eq!(report.outcome(), CheckOutcome::Clean);
        let first_key = SigningKey::from_bytes([0x43; 32]).unwrap();
        let second_key = SigningKey::from_bytes([0x44; 32]).unwrap();
        let build = |key| {
            synthesize_check_capability_witness(
                &report,
                ParseGoal::Script,
                key,
                SecurityEpoch::from_raw(3),
            )
            .expect("signed static draft")
        };
        let first = build(first_key.clone());
        let second = build(second_key.clone());
        assert_eq!(
            first,
            build(first_key.clone()),
            "same inputs remain deterministic"
        );
        first
            .verify_synthesizer_signature(&first_key.verification_key())
            .unwrap();
        second
            .verify_synthesizer_signature(&second_key.verification_key())
            .unwrap();
        assert!(
            first
                .verify_synthesizer_signature(&second_key.verification_key())
                .is_err()
        );
        let public_seed: [u8; 32] = Sha256::digest(
            format!("frankenctl.check.witness.seed.v1:{}", report.report_sha256).as_bytes(),
        )
        .into();
        let old_public_key = SigningKey::from_bytes(public_seed)
            .unwrap()
            .verification_key();
        assert!(first.verify_synthesizer_signature(&old_public_key).is_err());
        assert_eq!(first.lifecycle_state, LifecycleState::Draft);
        assert!(first.promotion_signatures.is_empty());
        assert_eq!(
            (first.confidence.n_trials, first.confidence.n_successes),
            (0, 0)
        );
        assert_eq!(first.epoch, SecurityEpoch::from_raw(3));
    }

    #[test]
    fn witness_trust_loader_rejects_report_supplied_authority_and_wrong_pin() {
        let report = analyze_authority_footprint("1 + 2;", "pure.js", ParseGoal::Script);
        let key = SigningKey::from_bytes([0x45; 32]).unwrap();
        let witness = synthesize_check_capability_witness(
            &report,
            ParseGoal::Script,
            key.clone(),
            SecurityEpoch::from_raw(3),
        )
        .unwrap();
        let root = CapabilityWitnessTrustRoot::single_authority(key.verification_key());
        let directory =
            std::env::temp_dir().join(format!("frankenctl-witness-pin-{}", current_unix_ns()));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("root.json");
        write_json_file(&path, &root).unwrap();
        let mut trust = WitnessTrustArgs {
            root: path,
            expected_digest: root.canonical_digest().unwrap().to_hex(),
            epoch: 3,
        };
        assert_eq!(
            load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 3).unwrap(),
            Some(root)
        );
        assert!(load_pinned_capability_witness_trust(Some(&witness), None, 3).is_err());
        assert!(load_pinned_capability_witness_trust(None, Some(&trust), 3).is_err());
        assert!(load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 4).is_err());
        trust.expected_digest = "00".repeat(32);
        let error =
            load_pinned_capability_witness_trust(Some(&witness), Some(&trust), 3).unwrap_err();
        assert!(error.contains("independent pin"), "{error}");
    }

    #[test]
    #[cfg(all(
        feature = "sibling-persistence",
        unix,
        not(any(target_os = "redox", target_os = "espidf"))
    ))]
    fn check_emit_witness_and_run_witness_enforce_plas_envelope_rc_d2() {
        use frankenengine_engine::capability_witness::{
            LifecycleState, PromotionTheoremInput, SourceCapabilitySet,
        };
        use frankenengine_engine::storage_adapter::{
            DurableFrankensqliteStorageAdapter, EventContext, StoreQuery,
        };
        use frankenengine_engine::typed_persistence_models::{
            PlasWitnessEntry, TypedStorageAdapterExt,
        };
        use std::os::unix::fs::OpenOptionsExt;

        let temp_dir =
            std::env::temp_dir().join(format!("frankenctl-plas-witness-{}", current_unix_ns()));
        fs::create_dir_all(&temp_dir).expect("temp dir should be created");
        let src_path = temp_dir.join("pure.js");
        let witness_path = temp_dir.join("pure.witness.json");
        let key_path = temp_dir.join("private.seed");
        let root_path = temp_dir.join("witness-root.json");
        let state_db = temp_dir.join("state.db");
        let report_out = temp_dir.join("run_report.json");
        fs::write(&src_path, "const answer = 20 + 22;\nanswer;\n").expect("source should write");
        let mut key_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
            .expect("private test key");
        std::io::Write::write_all(&mut key_file, &[0x42; 32]).expect("private test seed");
        let signer = SigningKey::from_bytes([0x42; 32]).expect("test signer");
        let trust_root = CapabilityWitnessTrustRoot::single_authority(signer.verification_key());
        write_json_file(&root_path, &trust_root).expect("public trust root");
        let root_digest = trust_root.canonical_digest().expect("root digest").to_hex();

        let check_spec = parse_command(&[
            "check".to_string(),
            src_path.display().to_string(),
            "--format".to_string(),
            "json".to_string(),
            "--emit-witness".to_string(),
            witness_path.display().to_string(),
            "--witness-signing-key".to_string(),
            key_path.display().to_string(),
            "--witness-epoch".to_string(),
            "1".to_string(),
        ])
        .expect("check --emit-witness should parse");
        let CommandSpec::Check(check_args) = check_spec else {
            panic!("expected Check command");
        };
        let check_exit = execute_check(check_args).expect("clean check --emit-witness succeeds");
        assert_eq!(check_exit, 0);
        let emitted: CapabilityWitness =
            load_json_file(&witness_path).expect("witness json must deserialize");
        emitted
            .verify_integrity()
            .expect("emitted witness integrity");
        emitted
            .verify_synthesizer_signature(&signer.verification_key())
            .expect("actual private key signed the draft");
        assert_eq!(emitted.lifecycle_state, LifecycleState::Draft);
        assert_eq!(emitted.confidence.n_trials, 0);
        assert_eq!(emitted.confidence.n_successes, 0);
        assert!(emitted.promotion_signatures.is_empty());

        let run_spec = parse_command(&[
            "run".to_string(),
            "--input".to_string(),
            src_path.display().to_string(),
            "--extension-id".to_string(),
            "ext-plas-cli".to_string(),
            "--witness".to_string(),
            witness_path.display().to_string(),
            "--witness-trust-root".to_string(),
            root_path.display().to_string(),
            "--expected-witness-trust-digest".to_string(),
            root_digest.clone(),
            "--witness-epoch".to_string(),
            "1".to_string(),
            "--state-db".to_string(),
            state_db.display().to_string(),
            "--out".to_string(),
            report_out.display().to_string(),
        ])
        .expect("run --witness --state-db should parse");
        let CommandSpec::Run(run_args) = run_spec else {
            panic!("expected Run command");
        };
        let draft_error = execute_run(*run_args.clone()).expect_err("draft is not authorization");
        assert!(
            draft_error.contains("capability_witness_rejected"),
            "{draft_error}"
        );
        assert!(!report_out.exists());

        // Keep the emitted zero-trial Draft honest. Positive runtime/replay
        // coverage uses a separately synthesized and signed test artifact:
        // these counts are synthetic policy inputs, not observed shadow runs.
        let mut fixture_builder = WitnessBuilder::new(
            emitted.extension_id.clone(),
            emitted.policy_id.clone(),
            emitted.epoch,
            emitted.timestamp_ns,
            signer.clone(),
        )
        .require_all(emitted.required_capabilities.clone())
        .confidence(ConfidenceInterval::from_trials(200, 195))
        .replay_seed(emitted.replay_seed)
        .transcript_hash(ContentHash::compute(b"synthetic-cli-runtime-test-evidence"));
        for proof in &emitted.proof_obligations {
            fixture_builder = fixture_builder.proof(proof.clone());
        }
        for denial in &emitted.denial_records {
            fixture_builder =
                fixture_builder.deny(denial.capability.clone(), denial.reason.clone());
        }
        for (key, value) in &emitted.metadata {
            fixture_builder = fixture_builder.meta(key.clone(), value.clone());
        }
        let mut emitted = fixture_builder
            .meta("witness_purpose", "synthetic_runtime_validation_fixture")
            .meta("fixture_evidence_kind", "synthetic-test-inputs")
            .build()
            .expect("new signed synthetic runtime fixture");

        // An explicit test authority approves this small capability model.
        // The check command itself never performs promotion or activation.
        let theorem_input = PromotionTheoremInput {
            source_capability_sets: vec![SourceCapabilitySet {
                source_id: "pure-arithmetic-cli-fixture".to_string(),
                capabilities: emitted.required_capabilities.clone(),
            }],
            manifest_capabilities: emitted.required_capabilities.clone(),
            capability_lattice: BTreeMap::new(),
            non_interference_dependencies: BTreeMap::new(),
            custom_extensions: Vec::new(),
        };
        let theorem_report = emitted
            .evaluate_promotion_theorems_signed_by(&theorem_input, &signer)
            .expect("evaluate fixture policy");
        assert!(theorem_report.all_passed);
        emitted
            .apply_promotion_theorem_report(&theorem_report)
            .expect("signed theorem report");
        emitted
            .transition_to(LifecycleState::Validated)
            .expect("validated fixture");
        emitted
            .add_promotion_signature(&signer)
            .expect("explicit authority approval");
        emitted
            .transition_to_with_trust_root(LifecycleState::Promoted, &trust_root)
            .expect("trusted promotion");
        emitted
            .transition_to_with_trust_root(LifecycleState::Active, &trust_root)
            .expect("trusted activation");
        write_json_file(&witness_path, &emitted).expect("approved witness");
        let mut budget_args = (*run_args).clone();
        let mut changed_source_args = (*run_args).clone();
        let run_exit = execute_run(*run_args).expect("authorized run --witness succeeds");
        assert_eq!(run_exit, 0);

        let mut adapter = DurableFrankensqliteStorageAdapter::open_durable_file(&state_db)
            .expect("reopen durable state.db");
        let ctx = EventContext::new("trace-verify", "decision-verify", "policy-verify").unwrap();
        let query = StoreQuery {
            key_prefix: Some("typed/plas_witness/".to_string()),
            ..StoreQuery::default()
        };
        let rows = adapter
            .query_typed::<PlasWitnessEntry>(&query, &ctx)
            .expect("typed query succeeds");
        assert_eq!(
            rows.len(),
            1,
            "PlasWitnessEntry must be persisted to state.db"
        );
        assert_eq!(rows[0].content_hash, emitted.content_hash.to_hex());

        let failure_path = temp_dir.join("budget_failure.json");
        budget_args.out = Some(failure_path.clone());
        budget_args.state_db = None;
        budget_args.instruction_budget = Some(1);
        assert_eq!(
            execute_run(budget_args).expect("authenticated budget failure"),
            2
        );
        let failed: ReplayableFailedRunReport = load_json_file(&failure_path).unwrap();
        assert!(
            failed
                .replay_input
                .as_ref()
                .unwrap()
                .capability_witness
                .is_some()
        );
        assert!(failed.replay_input_signature.is_some());
        let mut failed_replay = ReplayArgs {
            trace: failure_path,
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: None,
            fleet_trace: None,
            evidence_trust: None,
            witness_trust: None,
        };
        let missing_root =
            execute_replay(failed_replay.clone()).expect_err("failed report cannot self-authorize");
        assert!(
            missing_root.contains("independently pinned"),
            "{missing_root}"
        );
        failed_replay.witness_trust = Some(WitnessTrustArgs {
            root: root_path.clone(),
            expected_digest: root_digest.clone(),
            epoch: 1,
        });
        assert_eq!(
            execute_replay(failed_replay.clone()).expect("authenticated failure replay"),
            0
        );
        failed_replay
            .witness_trust
            .as_mut()
            .unwrap()
            .expected_digest = "00".repeat(32);
        let wrong_pin = execute_replay(failed_replay).expect_err("wrong pin before failed replay");
        assert!(wrong_pin.contains("independent pin"), "{wrong_pin}");

        let replay_args = ReplayArgs {
            trace: report_out.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: None,
            fleet_trace: None,
            evidence_trust: None,
            witness_trust: None,
        };
        let missing_root =
            execute_replay(replay_args.clone()).expect_err("report cannot self-authorize");
        assert!(
            missing_root.contains("independently pinned"),
            "{missing_root}"
        );
        let mut replay_args = replay_args;
        replay_args.witness_trust = Some(WitnessTrustArgs {
            root: root_path.clone(),
            expected_digest: root_digest.clone(),
            epoch: 1,
        });
        assert_eq!(
            execute_replay(replay_args.clone()).expect("authenticated witness replay"),
            0
        );
        replay_args.witness_trust.as_mut().unwrap().epoch = 2;
        let stale =
            execute_replay(replay_args).expect_err("recorded epoch cannot override current trust");
        assert!(stale.contains("differs from execution epoch"), "{stale}");

        let original_source = fs::read(&src_path).unwrap();
        fs::write(&src_path, "const answer = 1 + 2; answer;").unwrap();
        changed_source_args.out = Some(temp_dir.join("changed-source.json"));
        changed_source_args.state_db = None;
        let changed_source =
            execute_run(changed_source_args).expect_err("source binding is authenticated");
        assert!(
            changed_source.contains("capability_witness_rejected"),
            "{changed_source}"
        );
        fs::write(&src_path, original_source).unwrap();

        // Tampered witness must fail closed with capability_witness_rejected.
        let tampered_path = temp_dir.join("tampered.witness.json");
        let mut tampered = emitted;
        tampered.replay_seed = 777;
        write_json_file(&tampered_path, &tampered).expect("write tampered witness");
        let tampered_report = temp_dir.join("tampered_report.json");
        let tampered_spec = parse_command(&[
            "run".to_string(),
            "--input".to_string(),
            src_path.display().to_string(),
            "--extension-id".to_string(),
            "ext-plas-tampered".to_string(),
            "--witness".to_string(),
            tampered_path.display().to_string(),
            "--witness-trust-root".to_string(),
            root_path.display().to_string(),
            "--expected-witness-trust-digest".to_string(),
            root_digest,
            "--witness-epoch".to_string(),
            "1".to_string(),
            "--out".to_string(),
            tampered_report.display().to_string(),
        ])
        .expect("tampered run command parses");
        let CommandSpec::Run(tampered_args) = tampered_spec else {
            panic!("expected Run command");
        };
        let tampered_err =
            execute_run(*tampered_args).expect_err("tampered witness emits structured refusal");
        assert!(
            tampered_err.contains("classification: capability_witness_rejected"),
            "unexpected error: {tampered_err}"
        );
        assert!(
            !tampered_report.exists(),
            "rejected witness must fail closed before writing an output report"
        );
    }

    #[test]
    fn execute_react_build_returns_blocked_exit_code_for_unshipped_target() {
        let entry =
            std::env::temp_dir().join(format!("frankenctl-react-build-{}.jsx", current_unix_ns()));
        let out = std::env::temp_dir().join(format!(
            "frankenctl-react-build-report-{}.json",
            current_unix_ns()
        ));
        fs::write(
            &entry,
            "export default function App() { return <main />; }\n",
        )
        .expect("react build fixture should write");

        let exit_code = execute_react_build(ReactBuildArgs {
            entry: entry.clone(),
            target: ReactBuildTarget::Ssr,
            root: None,
            out_dir: None,
            runtime_mode: ReactRuntimeMode::Automatic,
            externals: BTreeMap::new(),
            out: Some(out.clone()),
            trace_id: "trace-react-build".to_string(),
            decision_id: "decision-react-build".to_string(),
            policy_id: "policy-react-build".to_string(),
        })
        .expect("react build execution should succeed");

        assert_eq!(exit_code, 25);
        let output: serde_json::Value =
            load_json_file(&out).expect("react build output should parse");
        assert_eq!(output["support_status"].as_str(), Some("unsupported"));
        assert_eq!(output["blocked"].as_bool(), Some(true));

        let _ = fs::remove_file(entry);
        let _ = fs::remove_file(out);
    }

    #[test]
    fn parse_verify_compile_artifact_command_with_output() {
        let args = vec![
            "verify".to_string(),
            "compile-artifact".to_string(),
            "--input".to_string(),
            "artifact.json".to_string(),
            "--output".to_string(),
            "artifacts/verify_report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("verify compile-artifact should parse");
        match parsed {
            CommandSpec::Verify(VerifyArgs::CompileArtifact { input, output }) => {
                assert_eq!(input, PathBuf::from("artifact.json"));
                assert_eq!(output, Some(PathBuf::from("artifacts/verify_report.json")));
            }
            other => panic!("expected verify compile-artifact command, got {other:?}"),
        }
    }

    #[test]
    fn parse_verify_compile_artifact_command_rejects_unknown_flag() {
        let args = vec![
            "verify".to_string(),
            "compile-artifact".to_string(),
            "--input".to_string(),
            "artifact.json".to_string(),
            "--bogus".to_string(),
        ];
        let error = parse_command(&args).expect_err("unknown flag should fail");
        assert_eq!(error, "unknown verify compile-artifact flag `--bogus`");
    }

    #[test]
    fn validate_compile_artifact_rejects_schema_and_context_drift() {
        let source = std::env::temp_dir().join(format!(
            "frankenctl-compile-artifact-drift-{}.js",
            current_unix_ns()
        ));
        let artifact_path = std::env::temp_dir().join(format!(
            "frankenctl-compile-artifact-drift-{}.json",
            current_unix_ns()
        ));
        fs::write(&source, "const answer = 40 + 2;\n").expect("source fixture should write");

        execute_compile(CompileArgs {
            input: source.clone(),
            out: artifact_path.clone(),
            parse_goal: ParseGoal::Script,
            trace_id: "trace-compile-artifact-drift".to_string(),
            decision_id: "decision-compile-artifact-drift".to_string(),
            policy_id: "policy-compile-artifact-drift".to_string(),
            generated_unix_ns: None,
        })
        .expect("compile should succeed");

        let mut artifact =
            load_json_file::<CompileArtifact>(&artifact_path).expect("artifact should load");
        artifact.schema_version = "franken-engine.frankenctl.compile-artifact.v0".to_string();
        artifact.parse_goal = "bogus".to_string();
        artifact.trace_id.clear();
        artifact.source_path.clear();

        let errors = validate_compile_artifact(&artifact);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("schema_version mismatch")),
            "expected schema mismatch error, got {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("parse_goal must be")),
            "expected parse_goal validation error, got {errors:?}"
        );
        assert!(
            errors.iter().any(|error| error.contains("trace_id")),
            "expected trace_id validation error, got {errors:?}"
        );
        assert!(
            errors
                .iter()
                .any(|error| error.contains("source_path must not be empty")),
            "expected source_path validation error, got {errors:?}"
        );

        let _ = fs::remove_file(source);
        let _ = fs::remove_file(artifact_path);
    }

    #[test]
    fn parse_verify_receipt_command() {
        let args = vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--input".to_string(),
            "receipts.json".to_string(),
            "--receipt-id".to_string(),
            "rcpt-1".to_string(),
            "--summary".to_string(),
            "--output".to_string(),
            "artifacts/receipt_verdict.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("verify receipt should parse");
        match parsed {
            CommandSpec::Verify(VerifyArgs::Receipt {
                input,
                receipt_id,
                summary,
                output,
            }) => {
                assert_eq!(input, PathBuf::from("receipts.json"));
                assert_eq!(receipt_id, "rcpt-1");
                assert!(summary);
                assert_eq!(
                    output,
                    Some(PathBuf::from("artifacts/receipt_verdict.json"))
                );
            }
            other => panic!("expected verify receipt command, got {other:?}"),
        }
    }

    #[test]
    fn parse_verify_receipt_command_requires_input() {
        let args = vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--receipt-id".to_string(),
            "rcpt-1".to_string(),
        ];
        let error = parse_command(&args).expect_err("missing input should fail");
        assert_eq!(error, "verify receipt requires --input <path>");
    }

    #[test]
    fn parse_verify_receipt_command_requires_receipt_id() {
        let args = vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--input".to_string(),
            "receipts.json".to_string(),
        ];
        let error = parse_command(&args).expect_err("missing receipt id should fail");
        assert_eq!(error, "verify receipt requires --receipt-id <id>");
    }

    #[test]
    fn parse_verify_receipt_command_rejects_unknown_flag() {
        let args = vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--input".to_string(),
            "receipts.json".to_string(),
            "--receipt-id".to_string(),
            "rcpt-1".to_string(),
            "--bogus".to_string(),
        ];
        let error = parse_command(&args).expect_err("unknown flag should fail");
        assert_eq!(error, "unknown verify receipt flag `--bogus`");
    }

    #[test]
    fn run_verify_receipt_parse_failure_includes_parse_remediation() {
        let error = run(vec![
            "verify".to_string(),
            "receipt".to_string(),
            "--input".to_string(),
            "receipts.json".to_string(),
        ])
        .expect_err("missing receipt id should surface parse remediation");
        assert!(
            error.contains("[frankenctl trace_id=frankenctl-"),
            "error should include trace id, got: {error}"
        );
        assert!(
            error.contains("command=parse"),
            "error should identify parse command, got: {error}"
        );
        assert!(
            error.contains("verify receipt requires --receipt-id <id>"),
            "error should preserve parse failure, got: {error}"
        );
        assert!(
            error.contains(
                "remediation: Run `frankenctl --help` for full command usage and required arguments."
            ),
            "error should include parse remediation, got: {error}"
        );
    }

    #[test]
    fn execute_verify_compile_artifact_writes_output_file() {
        let temp_dir =
            std::env::temp_dir().join(format!("frankenctl-verify-compile-{}", current_unix_ns()));
        fs::create_dir_all(&temp_dir).expect("temp dir should be created");

        let input_path = temp_dir.join("demo.js");
        fs::write(&input_path, "const answer = 40 + 2;\n").expect("source fixture should write");

        let artifact_path = temp_dir.join("demo.compile.json");
        let compile_exit = execute_compile(CompileArgs {
            input: input_path,
            out: artifact_path.clone(),
            parse_goal: ParseGoal::Script,
            trace_id: "trace-verify-output".to_string(),
            decision_id: "decision-verify-output".to_string(),
            policy_id: "policy-verify-output".to_string(),
            generated_unix_ns: None,
        })
        .expect("compile should succeed");
        assert_eq!(compile_exit, 0);

        let report_path = temp_dir.join("reports/verify_report.json");
        let verify_exit = execute_verify(VerifyArgs::CompileArtifact {
            input: artifact_path.clone(),
            output: Some(report_path.clone()),
        })
        .expect("verify should succeed");

        assert_eq!(verify_exit, 0);
        let report: serde_json::Value =
            load_json_file(&report_path).expect("verify report should parse");
        let expected_artifact_path = artifact_path.display().to_string();
        let expected_report_path = report_path.display().to_string();
        assert_eq!(
            report["artifact_path"].as_str(),
            Some(expected_artifact_path.as_str())
        );
        assert_eq!(
            report["report_path"].as_str(),
            Some(expected_report_path.as_str())
        );
        assert_eq!(report["passed"].as_bool(), Some(true));
    }

    #[test]
    fn receipt_verification_command_output_flattens_verdict_and_observability_mode() {
        let output = ReceiptVerificationCommandOutput {
            verdict: UnifiedReceiptVerificationVerdict {
                receipt_id: "rcpt-1".to_string(),
                trace_id: "trace-verify-01".to_string(),
                decision_id: "decision-verify-01".to_string(),
                policy_id: "policy-verify-01".to_string(),
                verification_timestamp_ns: 7,
                passed: true,
                failure_class: None,
                exit_code: 0,
                signature: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                    passed: true,
                    error_code: None,
                    checks: Vec::new(),
                },
                transparency: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                    passed: true,
                    error_code: None,
                    checks: Vec::new(),
                },
                attestation: frankenengine_engine::receipt_verifier_pipeline::LayerResult {
                    passed: true,
                    error_code: None,
                    checks: Vec::new(),
                },
                warnings: Vec::new(),
                logs: vec![VerifierLogEvent {
                    trace_id: "trace-verify-01".to_string(),
                    decision_id: "decision-verify-01".to_string(),
                    policy_id: "policy-verify-01".to_string(),
                    component: "receipt_verifier_pipeline".to_string(),
                    event: "verification_complete".to_string(),
                    outcome: "pass".to_string(),
                    error_code: None,
                }],
            },
            report_path: Some("artifacts/verify_report.json".to_string()),
            observability_mode: default_capture_observability_mode(),
        };

        let json = serde_json::to_value(&output).expect("serialization should succeed");
        assert_eq!(json["receipt_id"].as_str(), Some("rcpt-1"));
        assert_eq!(json["trace_id"].as_str(), Some("trace-verify-01"));
        assert_eq!(
            json["report_path"].as_str(),
            Some("artifacts/verify_report.json")
        );
        assert_eq!(
            json["observability_mode"]["mode_id"].as_str(),
            Some("default_capture")
        );
        assert_eq!(
            json["observability_mode"]["capture_semantics"].as_str(),
            Some("default_mixed_capture")
        );
        assert_eq!(
            json["observability_mode"]["lossless"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn benchmark_verification_command_output_flattens_report_and_observability_mode() {
        let output = BenchmarkVerificationCommandOutput {
            report: ThirdPartyVerificationReport {
                claim_type: "benchmark".to_string(),
                trace_id: "trace-bench-verify-01".to_string(),
                decision_id: "decision-bench-verify-01".to_string(),
                policy_id: "policy-bench-verify-01".to_string(),
                component: THIRD_PARTY_VERIFIER_COMPONENT.to_string(),
                verdict: VerificationVerdict::Verified,
                confidence_statement: "bundle is reproducible".to_string(),
                scope_limitations: Vec::new(),
                checks: vec![VerificationCheckResult {
                    name: "bundle_present".to_string(),
                    passed: true,
                    error_code: None,
                    detail: "bundle exists".to_string(),
                }],
                events: vec![VerifierEvent {
                    trace_id: "trace-bench-verify-01".to_string(),
                    decision_id: "decision-bench-verify-01".to_string(),
                    policy_id: "policy-bench-verify-01".to_string(),
                    component: THIRD_PARTY_VERIFIER_COMPONENT.to_string(),
                    event: "benchmark_verification_complete".to_string(),
                    outcome: "pass".to_string(),
                    error_code: None,
                }],
            },
            report_path: Some("artifacts/benchmark_verify_report.json".to_string()),
            observability_mode: default_capture_observability_mode(),
        };

        let json = serde_json::to_value(&output).expect("serialization should succeed");
        assert_eq!(json["claim_type"].as_str(), Some("benchmark"));
        assert_eq!(
            json["report_path"].as_str(),
            Some("artifacts/benchmark_verify_report.json")
        );
        assert_eq!(
            json["component"].as_str(),
            Some(THIRD_PARTY_VERIFIER_COMPONENT)
        );
        assert_eq!(
            json["observability_mode"]["mode_id"].as_str(),
            Some("default_capture")
        );
        assert_eq!(
            json["observability_mode"]["capture_semantics"].as_str(),
            Some("default_mixed_capture")
        );
        assert_eq!(
            json["observability_mode"]["lossless"].as_bool(),
            Some(false)
        );
    }

    #[test]
    fn parse_doctor_command() {
        let args = vec![
            "doctor".to_string(),
            "--input".to_string(),
            "runtime_input.json".to_string(),
            "--summary".to_string(),
            "--out-dir".to_string(),
            "artifacts/doctor".to_string(),
            "--workload-id".to_string(),
            "demo-workload".to_string(),
            "--package-name".to_string(),
            "demo-package".to_string(),
            "--target-platform".to_string(),
            "linux-x86_64".to_string(),
            "--scenario-report".to_string(),
            "compatibility_report.json".to_string(),
            "--severity".to_string(),
            "warning".to_string(),
        ];
        let parsed = parse_command(&args).expect("doctor command should parse");
        match parsed {
            CommandSpec::Doctor(spec) => {
                assert_eq!(spec.input, Some(PathBuf::from("runtime_input.json")));
                assert_eq!(spec.artifact_dir, None);
                assert!(spec.summary);
                assert_eq!(spec.out_dir, Some(PathBuf::from("artifacts/doctor")));
                assert_eq!(spec.workload_id.as_deref(), Some("demo-workload"));
                assert_eq!(spec.package_name.as_deref(), Some("demo-package"));
                assert_eq!(spec.target_platforms, vec!["linux-x86_64".to_string()]);
                assert_eq!(
                    spec.scenario_report,
                    Some(PathBuf::from("compatibility_report.json"))
                );
                assert_eq!(spec.filter.severity, parse_evidence_severity("warning"));
            }
            other => panic!("expected doctor command, got {other:?}"),
        }
    }

    #[test]
    fn parse_doctor_command_accepts_artifact_dir() {
        let args = vec![
            "doctor".to_string(),
            "--artifact-dir".to_string(),
            "artifacts/gate/2026-05-24T00-00-00Z".to_string(),
            "--summary".to_string(),
        ];
        let parsed = parse_command(&args).expect("doctor command should parse with --artifact-dir");
        match parsed {
            CommandSpec::Doctor(spec) => {
                assert_eq!(spec.input, None);
                assert_eq!(
                    spec.artifact_dir,
                    Some(PathBuf::from("artifacts/gate/2026-05-24T00-00-00Z"))
                );
                assert!(spec.summary);
            }
            other => panic!("expected doctor command, got {other:?}"),
        }
    }

    #[test]
    fn parse_doctor_command_requires_input_or_artifact_dir() {
        let args = vec!["doctor".to_string(), "--summary".to_string()];
        let error = parse_command(&args).expect_err("doctor without input or bundle must fail");
        assert!(
            error.contains("--input") && error.contains("--artifact-dir"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn resolve_doctor_input_path_prefers_explicit_input() {
        let args = DoctorArgs {
            input: Some(PathBuf::from("explicit/runtime_input.json")),
            artifact_dir: Some(PathBuf::from("artifacts/gate/ts")),
            summary: false,
            out_dir: None,
            workload_id: None,
            package_name: None,
            target_platforms: Vec::new(),
            signals: None,
            advisories: None,
            scenario_report: None,
            platform_signals: None,
            filter: EvidenceExportFilter::default(),
            redact_keys: Vec::new(),
        };
        let resolved = resolve_doctor_input_path(&args).expect("explicit input resolves");
        assert_eq!(resolved, PathBuf::from("explicit/runtime_input.json"));
    }

    #[test]
    fn inspect_artifact_bundle_reports_complete_bundle() {
        let bundle_dir =
            std::env::temp_dir().join(format!("frankenctl-bundle-complete-{}", current_unix_ns()));
        fs::create_dir_all(bundle_dir.join("step_logs")).expect("create bundle dirs");
        fs::write(
            bundle_dir.join("run_manifest.json"),
            "{\"schema_version\":\"franken-engine.run-manifest.v1\"}",
        )
        .expect("write manifest");
        fs::write(
            bundle_dir.join("events.jsonl"),
            "{\"event\":\"start\"}\n{\"event\":\"finish\"}\n",
        )
        .expect("write events");
        fs::write(bundle_dir.join("runtime_input.json"), "{}").expect("write input");
        fs::write(bundle_dir.join("step_logs/step_0.log"), "ok").expect("write step log");

        let input_path = bundle_dir.join("runtime_input.json");
        let status = inspect_artifact_bundle(&bundle_dir, &input_path);

        assert!(status.manifest_present);
        assert!(status.manifest_valid_json);
        assert_eq!(
            status.manifest_schema_version.as_deref(),
            Some("franken-engine.run-manifest.v1")
        );
        assert!(status.events_present);
        assert!(status.events_valid_jsonl);
        assert_eq!(status.event_count, 2);
        assert!(status.step_logs_present);
        assert_eq!(status.step_log_count, 1);
        assert!(status.complete);
        assert!(
            status.diagnostics.is_empty(),
            "expected no diagnostics, got {:?}",
            status.diagnostics
        );
        assert!(status.artifact_paths.contains_key("manifest"));
        assert!(status.artifact_paths.contains_key("events"));
        assert!(status.artifact_paths.contains_key("step_logs"));
        assert!(status.artifact_paths.contains_key("runtime_input"));

        fs::remove_dir_all(&bundle_dir).ok();
    }

    #[test]
    fn inspect_artifact_bundle_flags_missing_and_invalid_artifacts() {
        let bundle_dir =
            std::env::temp_dir().join(format!("frankenctl-bundle-broken-{}", current_unix_ns()));
        fs::create_dir_all(&bundle_dir).expect("create bundle dir");
        // Invalid manifest JSON, one malformed events line, no step_logs/ directory.
        fs::write(bundle_dir.join("run_manifest.json"), "{not json").expect("write manifest");
        fs::write(bundle_dir.join("events.jsonl"), "{\"ok\":true}\nnot-json\n")
            .expect("write events");

        let input_path = bundle_dir.join("runtime_input.json");
        let status = inspect_artifact_bundle(&bundle_dir, &input_path);

        assert!(status.manifest_present);
        assert!(!status.manifest_valid_json);
        assert!(status.events_present);
        assert!(!status.events_valid_jsonl);
        assert_eq!(status.event_count, 1);
        assert!(!status.step_logs_present);
        assert!(!status.complete);
        let codes: Vec<&str> = status.diagnostics.iter().map(|d| d.code.as_str()).collect();
        assert!(codes.contains(&"manifest_invalid_json"), "codes: {codes:?}");
        assert!(codes.contains(&"events_invalid_line"), "codes: {codes:?}");
        assert!(codes.contains(&"step_logs_missing"), "codes: {codes:?}");

        fs::remove_dir_all(&bundle_dir).ok();
    }

    #[test]
    fn sort_and_dedup_signals_removes_exact_duplicates_with_same_key_variants_present() {
        let duplicate = OnboardingScorecardSignal {
            signal_id: "dup-signal".to_string(),
            source: "compatibility".to_string(),
            severity: EvidenceSeverity::Warning,
            summary: "duplicate summary".to_string(),
            remediation: "rerun duplicate remediation".to_string(),
            reproducible_command: "frankenctl doctor --input dup.json".to_string(),
            evidence_links: vec!["support_bundle/index.json".to_string()],
            owner_hint: Some("ops".to_string()),
        };
        let variant = OnboardingScorecardSignal {
            signal_id: "dup-signal".to_string(),
            source: "compatibility".to_string(),
            severity: EvidenceSeverity::Warning,
            summary: "variant summary".to_string(),
            remediation: "rerun variant remediation".to_string(),
            reproducible_command: "frankenctl doctor --input variant.json".to_string(),
            evidence_links: vec!["support_bundle/runtime_diagnostics.json".to_string()],
            owner_hint: None,
        };

        let mut signals = vec![duplicate.clone(), variant.clone(), duplicate.clone()];
        sort_and_dedup_signals(&mut signals);

        assert_eq!(signals, vec![duplicate, variant]);
    }

    #[test]
    fn parse_benchmark_with_filters() {
        let args = vec![
            "benchmark".to_string(),
            "run".to_string(),
            "--run-date".to_string(),
            "2026-03-29".to_string(),
            "--seed".to_string(),
            "123".to_string(),
            "--profile".to_string(),
            "small".to_string(),
            "--profile".to_string(),
            "large".to_string(),
            "--family".to_string(),
            "boot-storm".to_string(),
            "--family".to_string(),
            "reload-revoke-churn".to_string(),
            "--out-dir".to_string(),
            "artifacts/custom".to_string(),
        ];
        let parsed = parse_command(&args).expect("benchmark command should parse");
        match parsed {
            CommandSpec::Benchmark(BenchmarkArgs {
                mode: BenchmarkMode::Run(spec),
            }) => {
                assert_eq!(spec.run_date, "2026-03-29");
                assert_eq!(spec.seed, 123);
                assert_eq!(
                    spec.profiles,
                    vec![ScaleProfile::Small, ScaleProfile::Large]
                );
                assert_eq!(
                    spec.families,
                    vec![
                        BenchmarkFamily::BootStorm,
                        BenchmarkFamily::ReloadRevokeChurn
                    ]
                );
                assert_eq!(spec.out_dir, PathBuf::from("artifacts/custom"));
            }
            other => panic!("expected benchmark command, got {other:?}"),
        }
    }

    #[test]
    fn parse_benchmark_compare_command() {
        let args = vec![
            "benchmark".to_string(),
            "compare".to_string(),
            "--manifest".to_string(),
            "artifacts/compare_manifest.json".to_string(),
            "--run-id".to_string(),
            "compare-run".to_string(),
            "--run-date".to_string(),
            "2026-04-07".to_string(),
            "--out-dir".to_string(),
            "artifacts/compare".to_string(),
        ];
        let parsed = parse_command(&args).expect("benchmark compare should parse");
        match parsed {
            CommandSpec::Benchmark(BenchmarkArgs {
                mode: BenchmarkMode::Compare(spec),
            }) => {
                assert_eq!(
                    spec.manifest,
                    PathBuf::from("artifacts/compare_manifest.json")
                );
                assert_eq!(spec.run_id, "compare-run");
                assert_eq!(spec.run_date, "2026-04-07");
                assert_eq!(spec.out_dir, PathBuf::from("artifacts/compare"));
            }
            other => panic!("expected benchmark compare command, got {other:?}"),
        }
    }

    #[test]
    fn parse_benchmark_run_command_rejects_invalid_run_date() {
        let args = vec![
            "benchmark".to_string(),
            "run".to_string(),
            "--run-date".to_string(),
            "2026-02-30".to_string(),
        ];
        let error = parse_command(&args).expect_err("invalid benchmark run date should fail");
        assert_eq!(
            error,
            "invalid --run-date `2026-02-30` (expected a real YYYY-MM-DD date)"
        );
    }

    #[test]
    fn benchmark_usage_mentions_compare_subcommand() {
        let usage = benchmark_usage();
        assert!(usage.contains("benchmark compare"));
        assert!(benchmark_compare_usage().contains("--manifest <comparison-manifest.json>"));
    }

    #[test]
    fn parse_benchmark_score_command() {
        let args = vec![
            "benchmark".to_string(),
            "score".to_string(),
            "--input".to_string(),
            "artifacts/input.json".to_string(),
            "--trace-id".to_string(),
            "trace-score".to_string(),
            "--decision-id".to_string(),
            "decision-score".to_string(),
            "--policy-id".to_string(),
            "policy-score".to_string(),
            "--output".to_string(),
            "artifacts/benchmark_score.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("benchmark score should parse");
        match parsed {
            CommandSpec::Benchmark(BenchmarkArgs {
                mode: BenchmarkMode::Score(spec),
            }) => {
                assert_eq!(spec.input, PathBuf::from("artifacts/input.json"));
                assert_eq!(spec.trace_id, "trace-score");
                assert_eq!(spec.decision_id, "decision-score");
                assert_eq!(spec.policy_id, "policy-score");
                assert_eq!(
                    spec.output,
                    Some(PathBuf::from("artifacts/benchmark_score.json"))
                );
            }
            other => panic!("expected benchmark score command, got {other:?}"),
        }
    }

    #[test]
    fn parse_benchmark_verify_command() {
        let args = vec![
            "benchmark".to_string(),
            "verify".to_string(),
            "--bundle".to_string(),
            "artifacts/bundle".to_string(),
            "--summary".to_string(),
            "--output".to_string(),
            "artifacts/verify_report.json".to_string(),
        ];
        let parsed = parse_command(&args).expect("benchmark verify should parse");
        match parsed {
            CommandSpec::Benchmark(BenchmarkArgs {
                mode: BenchmarkMode::Verify(spec),
            }) => {
                assert_eq!(spec.bundle, PathBuf::from("artifacts/bundle"));
                assert_eq!(
                    spec.output,
                    Some(PathBuf::from("artifacts/verify_report.json"))
                );
                assert!(spec.summary);
            }
            other => panic!("expected benchmark verify command, got {other:?}"),
        }
    }

    #[test]
    fn parse_benchmark_verify_command_requires_bundle() {
        let args = vec!["benchmark".to_string(), "verify".to_string()];
        let error = parse_command(&args).expect_err("missing bundle should fail");
        assert_eq!(error, "benchmark verify requires --bundle <dir>");
    }

    #[test]
    fn parse_benchmark_verify_command_rejects_unknown_flag() {
        let args = vec![
            "benchmark".to_string(),
            "verify".to_string(),
            "--bundle".to_string(),
            "artifacts/bundle".to_string(),
            "--bogus".to_string(),
        ];
        let error = parse_command(&args).expect_err("unknown flag should fail");
        assert_eq!(error, "unknown benchmark verify flag `--bogus`");
    }

    #[test]
    fn run_benchmark_verify_parse_failure_includes_parse_remediation() {
        let error = run(vec!["benchmark".to_string(), "verify".to_string()])
            .expect_err("missing bundle should surface parse remediation");
        assert!(
            error.contains("[frankenctl trace_id=frankenctl-"),
            "error should include trace id, got: {error}"
        );
        assert!(
            error.contains("command=parse"),
            "error should identify parse command, got: {error}"
        );
        assert!(
            error.contains("benchmark verify requires --bundle <dir>"),
            "error should preserve parse failure, got: {error}"
        );
        assert!(
            error.contains(
                "remediation: Run `frankenctl --help` for full command usage and required arguments."
            ),
            "error should include parse remediation, got: {error}"
        );
    }

    // Tests for bd-1lsy.10.1.2: Regression tests proving advertised flags reach execution

    #[test]
    fn parse_gates_zero_placeholder_command_parses_advertised_flags() {
        let args = vec![
            "gates".to_string(),
            "zero-placeholder".to_string(),
            "--out-dir".to_string(),
            "test/gates/out".to_string(),
            "--waivers".to_string(),
            "waivers.json".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid gates command");
        if let CommandSpec::Gates(gates_args) = result {
            if let GatesMode::ZeroPlaceholder { out_dir, waivers } = gates_args.mode {
                assert_eq!(out_dir, PathBuf::from("test/gates/out"));
                assert_eq!(waivers, Some(PathBuf::from("waivers.json")));
            } else {
                panic!("expected ZeroPlaceholder mode");
            }
        } else {
            panic!("expected Gates command");
        }
    }

    #[test]
    fn parse_gates_signature_drift_command_parses_advertised_flags() {
        let args = vec![
            "gates".to_string(),
            "signature-drift".to_string(),
            "--out-dir".to_string(),
            "test/gates/signature".to_string(),
            "--config".to_string(),
            "signature-drift.json".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid signature-drift command");
        if let CommandSpec::Gates(gates_args) = result {
            if let GatesMode::SignatureDrift { out_dir, config } = gates_args.mode {
                assert_eq!(out_dir, PathBuf::from("test/gates/signature"));
                assert_eq!(config, Some(PathBuf::from("signature-drift.json")));
            } else {
                panic!("expected SignatureDrift mode");
            }
        } else {
            panic!("expected Gates command");
        }
    }

    #[test]
    fn parse_gates_signature_drift_command_requires_out_dir() {
        let args = vec!["gates".to_string(), "signature-drift".to_string()];
        let error = parse_command(&args).expect_err("missing out-dir should fail");
        assert_eq!(error, "gates signature-drift requires --out-dir <dir>");
    }

    #[test]
    fn parse_gates_compounding_red_team_command_parses_advertised_flags() {
        let args = vec![
            "gates".to_string(),
            "compounding-red-team".to_string(),
            "--out-dir".to_string(),
            "test/gates/compounding".to_string(),
            "--config".to_string(),
            "campaign.toml".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid compounding-red-team command");
        if let CommandSpec::Gates(gates_args) = result {
            if let GatesMode::CompoundingRedTeam { out_dir, config } = gates_args.mode {
                assert_eq!(out_dir, PathBuf::from("test/gates/compounding"));
                assert_eq!(config, Some(PathBuf::from("campaign.toml")));
            } else {
                panic!("expected CompoundingRedTeam mode");
            }
        } else {
            panic!("expected Gates command");
        }
    }

    #[test]
    fn parse_gates_compounding_red_team_command_requires_out_dir() {
        let args = vec!["gates".to_string(), "compounding-red-team".to_string()];
        let error = parse_command(&args).expect_err("missing out-dir should fail");
        assert_eq!(error, "gates compounding-red-team requires --out-dir <dir>");
    }

    #[test]
    fn signature_drift_validates_config_before_touching_the_filesystem() {
        let temp_root = std::env::temp_dir().join(format!(
            "frankenctl-signature-drift-config-{}",
            current_unix_ns()
        ));
        let out_dir = temp_root.join("signature");
        let config = temp_root.join("signature-config.json");

        let error = execute_gates(GatesArgs {
            mode: GatesMode::SignatureDrift {
                out_dir: out_dir.clone(),
                config: Some(config.clone()),
            },
        })
        .expect_err("missing --config must be refused before creating out_dir");

        assert!(error.contains("--config"));
        assert!(!out_dir.exists(), "refusal must not create the out dir");

        std::fs::create_dir_all(&temp_root).expect("temp_root");
        std::fs::write(&config, b"{invalid-json").expect("write invalid json");
        let malformed_err = execute_gates(GatesArgs {
            mode: GatesMode::SignatureDrift {
                out_dir: out_dir.clone(),
                config: Some(config),
            },
        })
        .expect_err("malformed --config JSON must fail closed");
        assert!(malformed_err.contains("DriftGateConfig"));
        assert!(
            !out_dir.exists(),
            "malformed --config must not create out_dir"
        );
    }

    #[test]
    fn synth_and_orchestrate_commands_execute_real_library_pipelines() {
        let temp_root = std::env::temp_dir().join(format!(
            "frankenctl-synth-orchestrate-{}",
            current_unix_ns()
        ));
        let kernel_dir = temp_root.join("kernel");
        let law_path = temp_root.join("law_catalog.json");
        let latency_dir = temp_root.join("tail_latency");

        let exit_kernel = execute_synth(SynthArgs {
            mode: SynthMode::KernelContract {
                out_dir: kernel_dir.clone(),
            },
        })
        .expect("kernel-contract must execute real kernel_synthesis_contract");
        assert_eq!(exit_kernel, 0);
        let manifest_json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(kernel_dir.join("kernel_contract.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            manifest_json["schema_version"],
            "franken-engine.kernel-synthesis-contract.v1"
        );
        assert!(manifest_json["kernels_evaluated"].as_u64().unwrap() >= 10);
        assert!(kernel_dir.join("kernel_corpus.json").is_file());
        assert!(kernel_dir.join("synthesis_envelope.json").is_file());

        let exit_law = execute_synth(SynthArgs {
            mode: SynthMode::LawMining {
                out: Some(law_path.clone()),
            },
        })
        .expect("law-mining must execute real LawMiningCatalog::from_sources");
        assert_eq!(exit_law, 0);
        let law_json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&law_path).unwrap()).unwrap();
        assert_eq!(law_json["schema_version"], "franken-engine.law-mining.v1");
        assert!(!law_json["candidates"].as_array().unwrap().is_empty());

        let exit_latency = execute_orchestrate(OrchestrateArgs {
            mode: OrchestrateMode::TailLatency {
                out_dir: latency_dir.clone(),
            },
        })
        .expect("tail-latency must emit real control-plane bundle");
        assert_eq!(exit_latency, 0);
        assert!(
            latency_dir
                .join("latency_control_plane_report.json")
                .is_file()
        );
        assert!(
            latency_dir
                .join("admission_publication_bundle.json")
                .is_file()
        );
        assert!(latency_dir.join("run_manifest.json").is_file());
    }

    #[test]
    fn lowering_gap_emits_a_real_inventory_bundle() {
        let out_dir =
            std::env::temp_dir().join(format!("frankenctl-lowering-gap-{}", current_unix_ns()));

        let exit = execute_reports(ReportsArgs {
            mode: ReportsMode::LoweringGap {
                out: Some(out_dir.clone()),
            },
        })
        .expect("lowering-gap must execute the real inventory writer");
        assert_eq!(exit, 0);

        // The bundle must satisfy the shared artifact contract: inventory,
        // manifest, events, transcript, and trace ids all present.
        assert!(out_dir.join("lowering_gap_inventory.json").is_file());
        assert!(out_dir.join("run_manifest.json").is_file());
        assert!(out_dir.join("events.jsonl").is_file());
        assert!(out_dir.join("commands.txt").is_file());
        assert!(out_dir.join("trace_ids.json").is_file());
        assert!(out_dir.join("step_logs").is_dir());

        let manifest_text =
            std::fs::read_to_string(out_dir.join("run_manifest.json")).expect("manifest read");
        let manifest: serde_json::Value =
            serde_json::from_str(&manifest_text).expect("manifest json");
        assert!(manifest.is_object(), "run manifest must be a JSON object");
    }

    #[test]
    fn sibling_resolution_helpers_are_fail_closed() {
        let temp = std::env::temp_dir().join(format!(
            "frankenctl-sibling-resolution-{}",
            current_unix_ns()
        ));
        std::fs::create_dir_all(&temp).expect("temp dir");

        assert!(
            sibling_in_dir(&temp, "franken_lockstep_runner").is_none(),
            "empty dir must not resolve a sibling"
        );

        let fake = temp.join("franken_lockstep_runner");
        std::fs::write(&fake, b"#!/bin/sh\n").expect("write fake binary");
        assert_eq!(
            sibling_in_dir(&temp, "franken_lockstep_runner"),
            Some(fake.clone()),
            "existing sibling file must resolve"
        );

        assert!(
            !which_on_path("franken_no_such_operator_binary_zzz"),
            "absent binary must not resolve on PATH"
        );

        let error = resolve_sibling_binary("franken_no_such_operator_binary_zzz")
            .expect_err("unresolvable binary must fail with build guidance");
        assert!(
            error.contains("cargo build --release"),
            "resolution failure must name the build command, got: {error}"
        );
    }

    #[test]
    fn parse_reports_parser_oracle_command_parses_advertised_flags() {
        let args = vec![
            "reports".to_string(),
            "parser-oracle".to_string(),
            "--partition".to_string(),
            "nightly".to_string(),
            "--gate-mode".to_string(),
            "fail_closed".to_string(),
            "--seed".to_string(),
            "42".to_string(),
            "--fixture-catalog".to_string(),
            "fixtures.json".to_string(),
            "--trace-id".to_string(),
            "trace-42".to_string(),
            "--decision-id".to_string(),
            "decision-42".to_string(),
            "--policy-id".to_string(),
            "policy-42".to_string(),
            "--out".to_string(),
            "report.json".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid reports command");
        if let CommandSpec::Reports(reports_args) = result {
            if let ReportsMode::ParserOracle {
                partition,
                gate_mode,
                seed,
                fixture_catalog,
                trace_id,
                decision_id,
                policy_id,
                out,
            } = reports_args.mode
            {
                assert_eq!(partition, OraclePartition::Nightly);
                assert_eq!(gate_mode, OracleGateMode::FailClosed);
                assert_eq!(seed, 42);
                assert_eq!(fixture_catalog, PathBuf::from("fixtures.json"));
                assert_eq!(trace_id.as_deref(), Some("trace-42"));
                assert_eq!(decision_id.as_deref(), Some("decision-42"));
                assert_eq!(policy_id.as_deref(), Some("policy-42"));
                assert_eq!(out, Some(PathBuf::from("report.json")));
            } else {
                panic!("expected ParserOracle mode");
            }
        } else {
            panic!("expected Reports command");
        }
    }

    #[test]
    fn parse_reports_parser_oracle_rejects_undefined_config_flag() {
        let args = vec![
            "reports".to_string(),
            "parser-oracle".to_string(),
            "--config".to_string(),
            "oracle.json".to_string(),
        ];

        let error = parse_command(&args).expect_err("undefined config schema must not be accepted");

        assert_eq!(error, "unknown parser-oracle flag `--config`");
    }

    #[test]
    fn parse_test_test262_command_parses_advertised_flags() {
        let args = vec![
            "test".to_string(),
            "test262".to_string(),
            "--out-dir".to_string(),
            "test/262/out".to_string(),
            "--suite-path".to_string(),
            "test262/suite".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid test command");
        if let CommandSpec::Test(test_args) = result {
            if let TestMode::Test262 {
                out_dir,
                suite_path,
            } = test_args.mode
            {
                assert_eq!(out_dir, PathBuf::from("test/262/out"));
                assert_eq!(suite_path, Some(PathBuf::from("test262/suite")));
            } else {
                panic!("expected Test262 mode");
            }
        } else {
            panic!("expected Test command");
        }
    }

    #[test]
    fn parse_synth_kernel_contract_command_parses_advertised_flags() {
        let args = vec![
            "synth".to_string(),
            "kernel-contract".to_string(),
            "--out-dir".to_string(),
            "synth/kernel/out".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid synth command");
        if let CommandSpec::Synth(synth_args) = result {
            if let SynthMode::KernelContract { out_dir } = synth_args.mode {
                assert_eq!(out_dir, PathBuf::from("synth/kernel/out"));
            } else {
                panic!("expected KernelContract mode");
            }
        } else {
            panic!("expected Synth command");
        }
    }

    #[test]
    fn parse_orchestrate_tail_latency_command_parses_advertised_flags() {
        let args = vec![
            "orchestrate".to_string(),
            "tail-latency".to_string(),
            "--out-dir".to_string(),
            "orchestrate/latency/out".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid orchestrate command");
        if let CommandSpec::Orchestrate(orchestrate_args) = result {
            if let OrchestrateMode::TailLatency { out_dir } = orchestrate_args.mode {
                assert_eq!(out_dir, PathBuf::from("orchestrate/latency/out"));
            } else {
                panic!("expected TailLatency mode");
            }
        } else {
            panic!("expected Orchestrate command");
        }
    }

    #[test]
    fn parse_runtime_diagnostics_command_parses_advertised_flags() {
        let args = vec![
            "runtime".to_string(),
            "diagnostics".to_string(),
            "--input".to_string(),
            "runtime.json".to_string(),
            "--out-dir".to_string(),
            "runtime/out".to_string(),
            "--summary".to_string(),
        ];
        let result = parse_command(&args).expect("should parse valid runtime command");
        if let CommandSpec::Runtime(runtime_args) = result {
            let RuntimeMode::Diagnostics {
                input,
                out_dir,
                summary,
            } = runtime_args.mode;
            assert_eq!(input, PathBuf::from("runtime.json"));
            assert_eq!(out_dir, Some(PathBuf::from("runtime/out")));
            assert!(summary);
        } else {
            panic!("expected Runtime command");
        }
    }

    #[test]
    fn parse_gates_zero_placeholder_command_rejects_unknown_flag() {
        let args = vec![
            "gates".to_string(),
            "zero-placeholder".to_string(),
            "--out-dir".to_string(),
            "test/out".to_string(),
            "--unknown-flag".to_string(),
        ];
        let result = parse_command(&args);
        assert!(result.is_err());
        let error = result.expect_err("operation should return an error");
        assert!(error.contains("unknown zero-placeholder flag `--unknown-flag`"));
    }

    #[test]
    fn parse_runtime_diagnostics_command_requires_input_flag() {
        let args = vec![
            "runtime".to_string(),
            "diagnostics".to_string(),
            "--out-dir".to_string(),
            "out".to_string(),
        ];
        let result = parse_command(&args);
        assert!(result.is_err());
        let error = result.expect_err("operation should return an error");
        assert!(error.contains("runtime diagnostics requires --input <file>"));
    }

    #[test]
    fn oracle_report_manifest_requires_content_addressed_report_and_lock() {
        let valid = serde_json::json!({
            "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
            "bundle_id": format!("sha256:{}", "a".repeat(64)),
            "source_sha256": format!("sha256:{}", "d".repeat(64)),
            "degraded": false,
            "artifacts": {
                "report": {"path": "report.json", "sha256": format!("sha256:{}", "b".repeat(64))},
                "lock": {"path": "repro.lock", "sha256": format!("sha256:{}", "c".repeat(64))},
            },
        });
        assert!(validate_oracle_bundle_manifest(valid.as_object().expect("object")).is_ok());

        let mut missing_id = valid.clone();
        missing_id
            .as_object_mut()
            .expect("object")
            .remove("bundle_id");
        assert!(validate_oracle_bundle_manifest(missing_id.as_object().expect("object")).is_err());

        let mut missing_report = valid;
        missing_report["artifacts"]
            .as_object_mut()
            .expect("artifacts object")
            .remove("report");
        assert!(
            validate_oracle_bundle_manifest(missing_report.as_object().expect("object")).is_err()
        );
    }

    #[test]
    fn oracle_report_rejects_noncanonical_artifact_paths_and_hashes() {
        let mut manifest = serde_json::json!({
            "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
            "bundle_id": format!("sha256:{}", "a".repeat(64)),
            "source_sha256": format!("sha256:{}", "d".repeat(64)),
            "degraded": false,
            "artifacts": {
                "report": {"path": "../report.json", "sha256": format!("sha256:{}", "b".repeat(64))},
                "lock": {"path": "repro.lock", "sha256": format!("sha256:{}", "c".repeat(64))},
            },
        });
        assert!(validate_oracle_bundle_manifest(manifest.as_object().expect("object")).is_err());
        manifest["artifacts"]["report"]["path"] =
            serde_json::Value::String("report.json".to_string());
        manifest["artifacts"]["report"]["sha256"] =
            serde_json::Value::String(format!("sha256:{}", "B".repeat(64)));
        assert!(validate_oracle_bundle_manifest(manifest.as_object().expect("object")).is_err());
    }

    fn oracle_semantic_test_report(degraded: bool) -> DifferentialOracleReport {
        let selected_backends = if degraded {
            [
                DifferentialBackend::NodeLts,
                DifferentialBackend::FrankenEngine,
            ]
        } else {
            [
                DifferentialBackend::FrankenEngine,
                DifferentialBackend::FrankenCore,
            ]
        };
        let mut input = DifferentialOracleInput::new("oracle-semantic-fixture", "1 + 1;")
            .with_selected_backends(selected_backends);
        if degraded {
            input.node.program = "/nonexistent/frankenctl-oracle-semantic-node".to_string();
        }
        run_differential_oracle(&input)
    }

    fn oracle_semantic_test_manifest(report: &DifferentialOracleReport) -> serde_json::Value {
        let degraded = oracle_degraded_receipt_value(report).is_some();
        let mut artifacts = serde_json::json!({
            "report": {
                "path": "report.json",
                "sha256": format!("sha256:{}", "a".repeat(64)),
            },
            "lock": {
                "path": "repro.lock",
                "sha256": format!("sha256:{}", "b".repeat(64)),
            },
        });
        if degraded {
            artifacts.as_object_mut().expect("artifacts object").insert(
                "degraded_receipt".to_string(),
                serde_json::json!({
                    "path": "degraded_receipt.json",
                    "sha256": format!("sha256:{}", "c".repeat(64)),
                }),
            );
        }
        serde_json::json!({
            "schema_version": ORACLE_RUN_BUNDLE_SCHEMA_VERSION,
            "bundle_id": format!("sha256:{}", "d".repeat(64)),
            "case_id": report.case_id,
            "source_sha256": format!("sha256:{}", report.source_sha256),
            "semantic_verdict": oracle_verdict_label(report.canonicalization.semantic_verdict),
            "divergence_count": report.divergence_taxonomy.findings.len(),
            "degraded": degraded,
            "selected_backends": report
                .backends
                .iter()
                .map(|receipt| receipt.backend.to_string())
                .collect::<Vec<_>>(),
            "generated_unix_ns": report.generated_unix_ns,
            "host": {
                "os": report.host.os,
                "arch": report.host.arch,
                "franken_engine_version": report.host.franken_engine_version,
            },
            "artifacts": artifacts,
            "validation": {
                "command": "frankenctl oracle report <bundle-dir>",
                "exit_codes": "0 consensus | 3 divergence | 4 insufficient-data/degraded",
            },
        })
    }

    #[test]
    fn bd_drrka_oracle_human_escape_preserves_unicode_and_neutralizes_controls() {
        let unsafe_text = concat!(
            "readable café 雪 🙂 ",
            "\u{001b}[31mred\u{001b}[0m ",
            "\u{001b}]8;;https://example.invalid\u{0007}link\u{001b}]8;;\u{0007}",
            "\n\r\t\u{009b}31m\u{009d}title\u{009c}",
            "\u{2028}\u{2029}\u{061c}\u{200e}\u{200f}\u{202e}\u{2066}"
        );

        assert_eq!(
            escape_oracle_human_text(unsafe_text),
            concat!(
                "readable café 雪 🙂 ",
                "\\u{1b}[31mred\\u{1b}[0m ",
                "\\u{1b}]8;;https://example.invalid\\u{7}link",
                "\\u{1b}]8;;\\u{7}",
                "\\n\\r\\t\\u{9b}31m\\u{9d}title\\u{9c}",
                "\\u{2028}\\u{2029}\\u{61c}\\u{200e}\\u{200f}",
                "\\u{202e}\\u{2066}"
            )
        );
    }

    #[test]
    fn bd_drrka_oracle_human_renderer_is_safe_while_json_is_lossless() {
        let mut report = oracle_semantic_test_report(false);
        let unsafe_text = "readable café 雪 🙂\u{001b}[2J\u{001b}]0;forged\u{0007}\nnext\rline\u{202e}txt\u{2066}";
        report.case_id = unsafe_text.to_string();
        report.source_path = Some(unsafe_text.to_string());
        report.backends[0].value = Some(unsafe_text.to_string());
        report.backends[0].version = Some(unsafe_text.to_string());
        let finding_index = report.divergence_taxonomy.findings.len();
        report
            .divergence_taxonomy
            .findings
            .push(DifferentialDivergenceFinding {
                class: DifferentialDivergenceClass::Runtime,
                comparison_mode: DifferentialComparisonMode::ExactStdout,
                message: unsafe_text.to_string(),
                affected_backends: vec![report.backends[0].backend],
                reference_backends: Vec::new(),
                evidence_group_hashes: Vec::new(),
                remediation_hint: "fixture".to_string(),
                waiver_id: None,
            });
        let bundle = OracleBundleSummary {
            dir: PathBuf::from(unsafe_text),
            bundle_id: unsafe_text.to_string(),
            degraded: false,
        };

        let human = render_oracle_run_human(&report, Some(&bundle), false, 3);
        let expected_line_count =
            3 + 1 + report.backends.len() + 1 + report.divergence_taxonomy.findings.len() + 1;
        assert_eq!(human.lines().count(), expected_line_count);
        assert!(human.contains("readable café 雪 🙂"));
        assert!(human.contains("\\u{1b}[2J"));
        assert!(human.contains("\\u{1b}]0;forged\\u{7}"));
        assert!(human.contains("\\nnext\\rline\\u{202e}txt\\u{2066}"));
        assert!(human.chars().all(|character| {
            character == '\n'
                || (!character.is_control()
                    && !matches!(character, '\u{2028}' | '\u{2029}')
                    && !is_unicode_directional_control(character))
        }));

        let json = oracle_run_json_summary(&report, Some(&bundle), false, 3);
        assert_eq!(json["case_id"].as_str(), Some(unsafe_text));
        assert_eq!(json["source_path"].as_str(), Some(unsafe_text));
        assert_eq!(json["backends"][0]["value"].as_str(), Some(unsafe_text));
        assert_eq!(json["backends"][0]["version"].as_str(), Some(unsafe_text));
        assert_eq!(
            json["divergences"][finding_index]["message"].as_str(),
            Some(unsafe_text)
        );
        assert_eq!(json["bundle"]["dir"].as_str(), Some(unsafe_text));
        assert_eq!(json["bundle"]["bundle_id"].as_str(), Some(unsafe_text));
    }

    #[test]
    fn oracle_report_binds_manifest_and_lock_to_literal_stored_verdict() {
        let report = oracle_semantic_test_report(false);
        let stored_report = serde_json::to_value(&report).expect("report should serialize");
        let manifest = oracle_semantic_test_manifest(&report);
        let lock = oracle_repro_lock_value(&report);
        assert!(
            validate_oracle_bundle_stored_verdict(
                manifest.as_object().expect("manifest object"),
                &lock,
                &stored_report,
            )
            .is_ok()
        );

        // Model a fully re-addressed legacy bundle whose literal report still
        // says consensus while both outer artifacts assert the migrated value.
        // Content hashes alone cannot make that false JSON-pointer assertion
        // true, so the raw stored-verdict check must reject it.
        let mut reauthored_manifest = manifest;
        reauthored_manifest["semantic_verdict"] =
            serde_json::Value::String("insufficient_data".to_string());
        let mut reauthored_lock = lock;
        reauthored_lock["verification"]["expected_verdict"] =
            serde_json::Value::String("insufficient_data".to_string());
        reauthored_lock["expected_outputs"][0]["value"] =
            serde_json::Value::String("insufficient_data".to_string());
        assert!(
            validate_oracle_bundle_stored_verdict(
                reauthored_manifest.as_object().expect("manifest object"),
                &reauthored_lock,
                &stored_report,
            )
            .is_err()
        );
    }

    #[test]
    fn oracle_report_semantics_reject_cross_file_and_stream_mismatches() {
        let report = oracle_semantic_test_report(false);
        let mut manifest = oracle_semantic_test_manifest(&report);
        let lock = oracle_repro_lock_value(&report);
        assert!(
            validate_oracle_bundle_manifest(manifest.as_object().expect("manifest object")).is_ok()
        );
        assert!(
            validate_oracle_bundle_semantics(
                manifest.as_object().expect("manifest object"),
                &lock,
                None,
                &report,
            )
            .is_ok()
        );

        manifest["case_id"] = serde_json::Value::String("forged-case".to_string());
        assert!(
            validate_oracle_bundle_semantics(
                manifest.as_object().expect("manifest object"),
                &lock,
                None,
                &report,
            )
            .is_err()
        );

        let mut forged_lock = lock.clone();
        forged_lock["verification"]["expected_verdict"] =
            serde_json::Value::String("forged-verdict".to_string());
        let valid_manifest = oracle_semantic_test_manifest(&report);
        assert!(
            validate_oracle_bundle_semantics(
                valid_manifest.as_object().expect("manifest object"),
                &forged_lock,
                None,
                &report,
            )
            .is_err()
        );

        let mut validation_forgery = valid_manifest;
        validation_forgery["validation"]["command"] =
            serde_json::Value::String("attacker-controlled command".to_string());
        assert!(
            validate_oracle_bundle_semantics(
                validation_forgery.as_object().expect("manifest object"),
                &lock,
                None,
                &report,
            )
            .is_err()
        );

        let mut stream_forgery = report.clone();
        stream_forgery.backends[0].stdout.push_str("forged");
        let stream_manifest = oracle_semantic_test_manifest(&stream_forgery);
        assert!(
            validate_oracle_bundle_semantics(
                stream_manifest.as_object().expect("manifest object"),
                &oracle_repro_lock_value(&stream_forgery),
                None,
                &stream_forgery,
            )
            .is_err()
        );

        let mut duplicate_backend = report.clone();
        let duplicate = duplicate_backend.backends[0].clone();
        duplicate_backend.backends.push(duplicate);
        let duplicate_manifest = oracle_semantic_test_manifest(&duplicate_backend);
        assert!(
            validate_oracle_bundle_semantics(
                duplicate_manifest.as_object().expect("manifest object"),
                &oracle_repro_lock_value(&duplicate_backend),
                None,
                &duplicate_backend,
            )
            .is_err()
        );

        let mut source_forgery = report;
        source_forgery.source_sha256 = "garbage".to_string();
        let source_manifest = oracle_semantic_test_manifest(&source_forgery);
        assert!(
            validate_oracle_bundle_semantics(
                source_manifest.as_object().expect("manifest object"),
                &oracle_repro_lock_value(&source_forgery),
                None,
                &source_forgery,
            )
            .is_err()
        );
    }

    #[test]
    fn oracle_report_degraded_receipt_is_required_and_semantically_bound() {
        let report = oracle_semantic_test_report(true);
        let manifest = oracle_semantic_test_manifest(&report);
        let lock = oracle_repro_lock_value(&report);
        let receipt = oracle_degraded_receipt_value(&report).expect("degraded receipt");
        assert!(
            validate_oracle_bundle_manifest(manifest.as_object().expect("manifest object")).is_ok()
        );
        assert!(
            validate_oracle_bundle_semantics(
                manifest.as_object().expect("manifest object"),
                &lock,
                Some(&receipt),
                &report,
            )
            .is_ok()
        );
        assert!(
            validate_oracle_bundle_semantics(
                manifest.as_object().expect("manifest object"),
                &lock,
                None,
                &report,
            )
            .is_err()
        );

        let mut forged_receipt = receipt;
        forged_receipt["case_id"] = serde_json::Value::String("forged-case".to_string());
        assert!(
            validate_oracle_bundle_semantics(
                manifest.as_object().expect("manifest object"),
                &lock,
                Some(&forged_receipt),
                &report,
            )
            .is_err()
        );

        let mut legacy_unindexed = manifest;
        legacy_unindexed["artifacts"]
            .as_object_mut()
            .expect("artifacts object")
            .remove("degraded_receipt");
        assert!(
            validate_oracle_bundle_manifest(legacy_unindexed.as_object().expect("manifest object"))
                .is_err()
        );
    }
}
