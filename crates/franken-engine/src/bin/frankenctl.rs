#![forbid(unsafe_code)]

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
#[cfg(all(unix, not(any(target_os = "redox", target_os = "espidf"))))]
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{NaiveDate, NaiveDateTime, SecondsFormat, Utc};
use frankenengine_engine::ast::{self, ParseGoal};
use frankenengine_engine::authority_footprint::{
    AuthorityFootprintReport, CheckOutcome, analyze_entry_authority_footprint,
};
use frankenengine_engine::baseline_interpreter::{
    ConsoleEntry, IfcRuntimeFlowAudit, InterpreterConfig, InterpreterError, JsonParseMode,
    JsonParseProbe,
};
use frankenengine_engine::behavioral_diff::{
    BehavioralDiffOutcome, BehavioralDiffReport, diff_package_behavior,
};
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
    AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION, AgentSandboxManifest, AgentSandboxReport, withheld_text,
};
use frankenengine_engine::capability::{CapabilityProfile, RuntimeCapability};
use frankenengine_engine::capability_witness::native_observation::{
    NATIVE_OBSERVATION_MAX_CORPUS_BYTES, NATIVE_OBSERVATION_MAX_SOURCE_BYTES,
    NativeObservationConfig, NativeObservationCorpus, observe_native_witness,
};
use frankenengine_engine::capability_witness::{
    CapabilityWitness, CapabilityWitnessTrustRoot, ConfidenceInterval, LifecycleState,
    PromotionTheoremInput, PromotionTheoremReport, ProofKind, ProofObligation, WitnessBuilder,
    WitnessSchemaVersion, WitnessValidator, witness_goal_name,
};
use frankenengine_engine::conformal_calibration_operator::{
    ConformalDriftSnapshot, assess_conformal_drift,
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
    PerfArmConfig, TierControlConfig, load_runtime_comparison_corpus,
    run_differential_perf_with_witness, run_tier_control_perf_with_witness,
};
use frankenengine_engine::e8_analyzed_subset::{E8AnalyzedSubsetScan, scan_source};
use frankenengine_engine::egress_approval::{
    ApprovalTerms, EgressApproval, EgressApprovalError, EgressGate, EgressKey, EgressRefusal,
    EgressReplay, PendingEgress,
};
use frankenengine_engine::engine_object_id::{ObjectDomain, SchemaId, derive_id};
use frankenengine_engine::evidence_ledger::{
    DecisionType, EVIDENCE_CHAIN_RECEIPT_SCHEMA_VERSION, EvidenceChainArtifact,
    EvidenceChainArtifactRef, EvidenceEntry, EvidenceSignatureEnvelope, EvidenceTrustSnapshot,
    EvidenceVerificationIdentity, RuntimeEvidenceAuthority, TERMINAL_RECORD,
    derive_runtime_evidence_ledger_id,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, FailedExecutionReplayContext, OrchestratorConfig,
    OrchestratorError, OrchestratorResult, REPLAY_UNAVAILABLE, UncommittedEvidenceChainEvidence,
};
use frankenengine_engine::expected_loss_selector::LossMatrix;
use frankenengine_engine::extension_calls::{CallChain, CallLog, CallSession, ReplayVerdict};
use frankenengine_engine::fleet_trace_total_order::{
    FleetNodeProvenance, FleetTraceNode, assemble_fleet_trace, node_id_from_session,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::{Label, publish_ordinary_environment};
use frankenengine_engine::ir_contract::{Ir0Module, Ir4Module};
use frankenengine_engine::jsx_tsx_parser::JsxRuntimeMode;
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, LoweringPipelineError, LoweringPipelineOutput,
    SparseFlowStats, lower_ir0_to_ir3, lower_ir0_to_ir3_profiled,
};
use frankenengine_engine::module_compatibility_matrix::CompatibilityScenarioReport;
use frankenengine_engine::module_resolver::{ExecutionModuleResolver, ResolutionOutcome};
use frankenengine_engine::non_use_certificate::{
    CertificateStatus, CertifierInputs, E8_CERTIFIER_PRODUCER_ID,
    emit_certificate_bundle_with_runtime_authority,
};
use frankenengine_engine::package_intake::{
    PackageIntakeOutcome, PackageIntakeReport, goal_of_file, goal_of_package_file, onboard_package,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParseEventIr, ParserOptions};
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
use frankenengine_engine::runtime_config::{NodeBuiltinTarget, RuntimeConfig};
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
use frankenengine_engine::static_semantics::first_early_error;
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
use frankenengine_engine::workspace_locator::{BuildIdentity, build_identity};
use frankenengine_extension_host::host_effect_journal::InMemoryHostEffectJournal;
use frankenengine_extension_host::host_io::{
    DenyAllHostIo, EntropyHostIo, EnvironmentSnapshotHostIo, HostIoCapability, HostIoError,
    HostIoExceptionProvenance, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    InMemoryHostIoTranscript,
};
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

#[path = "frankenctl/calls.rs"]
mod calls;
#[path = "frankenctl/certificate.rs"]
mod certificate;
#[path = "frankenctl/counterfactual.rs"]
mod counterfactual;
#[path = "frankenctl/package.rs"]
mod package;
use certificate::VerifyCertificateArgs;
use counterfactual::{CounterfactualArgs, JudgedRun, VerifyCounterfactualArgs};
use package::{PackageArgs, PackageCommand, PackageDecision, PackageStatus, QuarantineArgs};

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
    Version { json: bool },
    Help,
    HelpTopic(HelpTopic),
    Compile(CompileArgs),
    Check(CheckArgs),
    Witness(WitnessArgs),
    Onboard(OnboardArgs),
    DiffBehavior(DiffBehaviorArgs),
    Run(Box<RunArgs>),
    EvidenceInit(EvidenceInitArgs),
    Approval(ApprovalArgs),
    Package(PackageCommand),
    Quarantine(QuarantineArgs),
    AgentSandbox(Box<AgentSandboxArgs>),
    Explain(ExplainArgs),
    Claims(ClaimsArgs),
    Doctor(Box<DoctorArgs>),
    Verify(VerifyArgs),
    Benchmark(BenchmarkArgs),
    Replay(ReplayArgs),
    ReplayDebug(ReplayDebugArgs),
    Counterfactual(Box<CounterfactualArgs>),
    VerifyCounterfactual(Box<VerifyCounterfactualArgs>),
    VerifyCertificate(Box<VerifyCertificateArgs>),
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
    Approval,
    Package,
    Quarantine,
    AgentSandbox,
    Explain,
    Claims,
    ClaimsExplain,
    Doctor,
    Verify,
    VerifyCompileArtifact,
    VerifyReceipt,
    VerifyCertificate,
    Benchmark,
    BenchmarkRun,
    BenchmarkCompare,
    BenchmarkScore,
    BenchmarkVerify,
    Replay,
    ReplayRun,
    ReplayDebug,
    ReplayCounterfactual,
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
            Self::Approval => approval_usage(),
            Self::Package => package::package_usage(),
            Self::Quarantine => package::quarantine_usage(),
            Self::AgentSandbox => agent_sandbox_usage(),
            Self::Explain => explain_usage(),
            Self::Claims => claims_usage(),
            Self::ClaimsExplain => claims_explain_usage(),
            Self::Doctor => doctor_usage(),
            Self::Verify => verify_usage(),
            Self::VerifyCompileArtifact => verify_compile_artifact_usage(),
            Self::VerifyReceipt => verify_receipt_usage(),
            Self::VerifyCertificate => certificate::usage(),
            Self::Benchmark => benchmark_usage(),
            Self::BenchmarkRun => benchmark_run_usage(),
            Self::BenchmarkCompare => benchmark_compare_usage(),
            Self::BenchmarkScore => benchmark_score_usage(),
            Self::BenchmarkVerify => benchmark_verify_usage(),
            Self::Replay => replay_usage(),
            Self::ReplayRun => replay_run_usage(),
            Self::ReplayDebug => replay_debug_usage(),
            Self::ReplayCounterfactual => counterfactual::usage(),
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
    /// Lower the file as the CommonJS module that `run` makes of it.
    commonjs_entry: bool,
    parser_options: ParserOptions,
    profile_flow: bool,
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
enum CheckPolicySelection {
    Default,
    Strict,
    Manifest(PathBuf),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckPolicyManifest {
    policy_id: String,
    granted_capabilities: BTreeSet<RuntimeCapability>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckArgs {
    input: PathBuf,
    parse_goal: ParseGoal,
    commonjs_entry: bool,
    parser_options: ParserOptions,
    format: CheckOutputFormat,
    policy: CheckPolicySelection,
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
    /// Without one, each file is read as `run` reads it.
    parse_goal: Option<ParseGoal>,
    format: CheckOutputFormat,
    /// Optional bundle directory for `run_manifest.json` + `events.jsonl`.
    out: Option<PathBuf>,
    /// Optional output path for a synthesized Draft PLAS capability witness.
    emit_witness: Option<PathBuf>,
    witness_signing_key: Option<PathBuf>,
    witness_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffBehaviorArgs {
    before: PathBuf,
    after: PathBuf,
    before_root: Option<PathBuf>,
    after_root: Option<PathBuf>,
    before_label: Option<String>,
    after_label: Option<String>,
    /// Without one, each file is read as `run` reads it.
    parse_goal: Option<ParseGoal>,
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
    /// Empty when `--package` is to name the extension.
    extension_id: String,
    /// The signed package that `input` belongs to.
    package: PackageArgs,
    parse_goal: ParseGoal,
    /// Run the entry as a CommonJS module, as Node runs a `.js` entry
    /// outside a "type": "module" package (bd-rff5g): lexical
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
    /// Collect canonical Tier-R opcode, allocation and GC pause data in a separate
    /// unsigned file. The selected dispatch mode is retained for replay.
    emit_profile: Option<PathBuf>,
    json_parse_mode: Option<JsonParseMode>,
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
    /// Override the parser token budget (bd-9vouw.58). It is bounded by
    /// [`MAX_RUN_PARSER_TOKEN_COUNT`], applies to required modules too, and
    /// is recorded for exact replay.
    parser_max_token_count: Option<u64>,
    /// Resource limits and version-sensitive built-ins for this run.
    overrides: ExecutionOverrides,
    /// `--env`: the whole environment of the program.
    environment: BTreeMap<String, String>,
    /// `--safe-mode`: force deterministic Tier-R baseline execution and disable
    /// Tier-B / Compact-Tier-1 fast paths (`bd-perf-v8-qjs-gap-closure-e3bf8.8`).
    safe_mode: bool,
    /// `--calls`: keep the program loaded and answer these calls.
    calls: Option<calls::CallArgs>,
    /// `--witness-mode` / `--diagnostic-witness`: Mazurkiewicz causal-cone
    /// witness compression mode (`RC-1210-5A`).
    witness_mode: frankenengine_engine::deterministic_replay::WitnessMode,
}

/// Upper bound for `--parser-max-tokens`. The source-byte budget still
/// applies, so this only keeps an operator typo from removing the bound.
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

/// Resource limits and built-in selection shared by both execution commands
/// and both signed replay inputs. Unset overrides preserve the historical
/// encoding. An explicit target is signed even when it matches the default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ExecutionOverrides {
    /// What followed `--`: the program's own arguments (bd-8txao).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    program_arguments: Vec<String>,
    /// The names of the variables that `run --env` supplied. The values that
    /// the program read are among the recorded host effects, and the others are
    /// not recorded.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    environment_names: Vec<String>,
    /// Whether `process` and the names of other hosts are ordinary names,
    /// checked when the program uses them (bd-8z81b). Every run records it. An
    /// older report does not, and replays as it ran.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    names_checked_at_use: bool,
    /// The operator allowed `Function(...)` calls: `run
    /// --allow-generated-code`, or `allow_generated_code` in the sandbox
    /// manifest (bd-x5m1s).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    allow_generated_code: bool,
    /// `run --allow-random`: random bytes for identifiers, as ordinary data
    /// (bd-e8x7a).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    allow_random: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_heap_objects: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_heap_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_console_entries: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_source_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node_builtins: Option<NodeBuiltinTarget>,
}

impl ExecutionOverrides {
    /// Take the program's arguments off the command line. Everything after the
    /// first `--` is the program's, also a flag that `frankenctl` knows.
    fn split_program_arguments(args: &[String]) -> (&[String], Self) {
        let mut overrides = Self {
            names_checked_at_use: true,
            ..Self::default()
        };
        let Some(end) = args.iter().position(|arg| arg == "--") else {
            return (args, overrides);
        };
        overrides.program_arguments = args[end + 1..].to_vec();
        (&args[..end], overrides)
    }

    fn ambient_authority(&self) -> AmbientAuthorityGrant {
        if self.names_checked_at_use {
            AmbientAuthorityGrant::CheckedAtUse
        } else {
            AmbientAuthorityGrant::DenyAll
        }
    }

    /// As in Node, the arguments come after a name for the runtime and the
    /// path of the entry. The first says nothing about this host.
    fn give_program_arguments(&self, orchestrator: &mut ExecutionOrchestrator, entry: &str) {
        let started_as = ["node".to_string(), entry.to_string()];
        let arguments = &self.program_arguments;
        orchestrator.set_process_argv(started_as.iter().chain(arguments).cloned().collect());
    }

    /// What `run` says about its program: the environment has the variables of
    /// `--env` and no others.
    fn run_metadata(&self) -> BTreeMap<String, String> {
        let mut metadata = BTreeMap::new();
        if self.names_checked_at_use {
            let names = self.environment_names.clone();
            publish_ordinary_environment(Some(names), &mut metadata);
        }
        metadata
    }

    /// Consume one shared execution flag and its value at `args[*index]`.
    fn parse_flag(&mut self, args: &[String], index: &mut usize) -> Result<bool, String> {
        let flag = args[*index].as_str();
        match flag {
            "--node-builtins" => {
                if self.node_builtins.is_some() {
                    return Err("--node-builtins may be specified only once".to_string());
                }
                let target = next_arg(args, index, flag)?;
                self.node_builtins = Some(match target.as_str() {
                    "node22" => NodeBuiltinTarget::Node22,
                    "node24" => NodeBuiltinTarget::Node24,
                    "node26" => NodeBuiltinTarget::Node26,
                    _ => {
                        return Err(format!(
                            "--node-builtins expects node22, node24 or node26, got `{target}`"
                        ));
                    }
                });
            }
            "--max-heap-objects" => {
                let value = next_bounded_limit(args, index, u64::from(u32::MAX))?;
                self.max_heap_objects = Some(u32::try_from(value).unwrap_or(u32::MAX));
            }
            "--max-heap-bytes" => {
                self.max_heap_bytes = Some(next_bounded_limit(args, index, MAX_RUN_HEAP_BYTES)?);
            }
            "--max-console-entries" => {
                let value = next_bounded_limit(args, index, MAX_RUN_CONSOLE_ENTRIES)?;
                self.max_console_entries = Some(usize::try_from(value).unwrap_or(usize::MAX));
            }
            "--max-source-bytes" => {
                self.max_source_bytes =
                    Some(next_bounded_limit(args, index, MAX_RUN_SOURCE_BYTES)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn apply_to_runtime_config(&self, runtime_config: &mut RuntimeConfig) {
        if let Some(target) = self.node_builtins {
            runtime_config.execution.node_builtins = target;
        }
        runtime_config.execution.max_heap_objects = self.max_heap_objects;
        runtime_config.execution.max_total_memory_bytes = self.max_heap_bytes;
        runtime_config.execution.max_console_entries = self.max_console_entries;
        runtime_config.execution.ordinary_random = self.allow_random;
        runtime_config.guardplane.allow_generated_code = self.allow_generated_code;
    }

    /// Parser options for a CLI execution, with the `--max-source-bytes`
    /// override. `--parser-max-tokens` overrides the token budget.
    fn parser_options(&self) -> ParserOptions {
        let mut options = ParserOptions::for_programs();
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
    package: PackageArgs,
    ifc_audit: bool,
    input: PathBuf,
    parse_goal: ParseGoal,
    commonjs_entry: bool,
    goal_given: bool,
    out: Option<PathBuf>,
    /// Export the runtime's public replay trust anchor, including failed runs.
    emit_evidence_trust: Option<PathBuf>,
    evidence_authority: Option<RunEvidenceAuthorityArgs>,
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
    /// Parser token budget override; same bound and semantics as
    /// `--parser-max-tokens`.
    parser_max_token_count: Option<u64>,
    /// Resource limits and version-sensitive built-ins for this run.
    overrides: ExecutionOverrides,
    egress: EgressArgs,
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
    EvaluateMatrix(ClaimsEvaluateMatrixArgs),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimsEvaluateMatrixArgs {
    matrix: Option<PathBuf>,
    workspace_root: Option<PathBuf>,
    mode: String,
    env_digest: Option<String>,
    json: bool,
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimsExplainArgs {
    claim_id: String,
    matrix: PathBuf,
    beads_jsonl: Option<PathBuf>,
    drift: Option<ClaimDriftInput>,
    format: CheckOutputFormat,
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClaimDriftInput {
    report: PathBuf,
    digest: String,
    revision: String,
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
    tui_snapshot: Option<(u16, u16)>,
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

impl LoadedRunEvidenceAuthority {
    fn certificate_authority(&self) -> Option<&RuntimeEvidenceAuthority> {
        let producer_id = self.authority.producer_id();
        (producer_id == E8_CERTIFIER_PRODUCER_ID
            || producer_id
                .strip_prefix(E8_CERTIFIER_PRODUCER_ID)
                .is_some_and(|suffix| suffix.starts_with(':') && suffix.len() > 1))
        .then_some(&self.authority)
    }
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
    input_goal: Option<ParseGoal>,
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
    witness_mode: frankenengine_engine::deterministic_replay::FullWitnessMode,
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
    build_mode: Option<ReactBuildMode>,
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
        scan_src: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        allow_sibling_skew: bool,
    },
    SignatureDrift {
        out_dir: PathBuf,
        config: Option<PathBuf>,
        allow_sibling_skew: bool,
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
        input: Option<PathBuf>,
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
        workspace_root: Option<PathBuf>,
        allow_sibling_skew: bool,
    },
    Lockstep {
        config: Option<PathBuf>,
        out: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
        allow_sibling_skew: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SynthArgs {
    mode: SynthMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SynthMode {
    KernelContract {
        input: PathBuf,
        out_dir: PathBuf,
    },
    LawMining {
        input: PathBuf,
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OrchestrateArgs {
    mode: OrchestrateMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum OrchestrateMode {
    ContextRefactor {
        out: Option<PathBuf>,
        workspace_root: Option<PathBuf>,
    },
    TailLatency {
        input: PathBuf,
        out_dir: PathBuf,
    },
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
    ConformalDrift {
        input: PathBuf,
        output: Option<PathBuf>,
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
struct CompileFlowProfile {
    lowering_ns: u128,
    sparse_flow: SparseFlowStats,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    flow_profile: Option<CompileFlowProfile>,
    observability_mode: ObservabilityModeOutput,
}

#[derive(Debug, Clone, Serialize)]
struct RunCommandOutput<'a> {
    schema_version: String,
    build: BuildIdentity,
    extension_id: String,
    package: PackageStatus,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guardplane_hook_scope: Option<String>,
    execution_value: String,
    expected_loss_millionths: i64,
    instructions_executed: u64,
    evidence_entries: usize,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    evidence_chain_artifact: EvidenceChainArtifactRef<'a>,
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
    /// The status that the program ended with, if it set one with
    /// `process.exit(n)` or `process.exitCode = n`. This command's own exit
    /// code says how the engine ended the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program_exit_code: Option<i32>,
    /// `--calls`: length and head of the call chain, as in the signed evidence.
    #[serde(skip_serializing_if = "Option::is_none")]
    calls: Option<CallChain>,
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
fn is_canonical_witness_mode(
    mode: &frankenengine_engine::deterministic_replay::WitnessMode,
) -> bool {
    matches!(
        mode,
        frankenengine_engine::deterministic_replay::WitnessMode::CanonicalPropertyResolution
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RunReplayInput {
    source: String,
    source_label: String,
    extension_id: String,
    /// The signed package that was admitted. Replay does not decide again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_id: Option<String>,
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
    /// Operator approvals the run was given and spent (kbhh6.65).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress: Option<EgressReplay>,
    /// The ordered calls to the program's exports (kbhh6.57).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    calls: Option<CallLog>,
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
    /// Limits and built-ins used by the run. Absent when unset.
    #[serde(flatten)]
    overrides: ExecutionOverrides,
    /// `--goal commonjs` (bd-rff5g); absent for script and module runs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    commonjs_entry: bool,
    /// Profiling executes canonical Tier R. Bind that deterministic choice
    /// without signing wall-clock telemetry or the operator's output path.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    profile_execution: bool,
    /// Path counters are deterministic and signed with the execution choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    json_parse_probe: Option<JsonParseProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ifc_flow_audit: Option<IfcRuntimeFlowAudit>,
    /// `--safe-mode` forces deterministic Tier-R fallback and disables
    /// Compact Tier-1 / Tier-B fast paths (`bd-perf-v8-qjs-gap-closure-e3bf8.8`).
    /// Absent when false so default run reports keep byte-identical encoding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    safe_mode: bool,
    /// `--witness-mode` / `--diagnostic-witness` Mazurkiewicz witness compression
    /// policy (`RC-1210-5A`). Absent when canonical so default reports keep
    /// byte-identical encoding; signed when non-canonical so strict replay
    /// reproduces the exact deterministic witness digest.
    #[serde(default, skip_serializing_if = "is_canonical_witness_mode")]
    witness_mode: frankenengine_engine::deterministic_replay::WitnessMode,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program_exit_code: Option<i32>,
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReplayableRunReport<Artifact = EvidenceChainArtifact> {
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program_exit_code: Option<i32>,
    replay_input: RunReplayInput,
    // Older reports still support unauthenticated deterministic re-execution,
    // but authenticated replay requires the complete signed input envelope.
    #[serde(default)]
    replay_input_signature: Option<EvidenceSignatureEnvelope>,
    // Decision artifacts, re-derived by re-execution (bd-mpu1z).
    lane: String,
    lane_reason: String,
    containment_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    guardplane_hook_scope: Option<String>,
    expected_loss_millionths: i64,
    evidence_entries: usize,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    // Preserve the exact signed entries and receipt. Authentication must not
    // deserialize a lossy decision-only projection of the recorded evidence.
    evidence_chain_artifact: Artifact,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FailedRunReplayInput {
    source: String,
    source_label: String,
    extension_id: String,
    /// The signed package that was admitted. Replay does not decide again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    package_id: Option<String>,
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
    overrides: ExecutionOverrides,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    commonjs_entry: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    profile_execution: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    json_parse_probe: Option<JsonParseProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ifc_flow_audit: Option<IfcRuntimeFlowAudit>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    safe_mode: bool,
    #[serde(default, skip_serializing_if = "is_canonical_witness_mode")]
    witness_mode: frankenengine_engine::deterministic_replay::WitnessMode,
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
    /// Operator approvals the run was given and spent (kbhh6.65).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    egress: Option<EgressReplay>,
    /// The ordered calls to the program's exports (kbhh6.57).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    calls: Option<CallLog>,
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
    error: Option<String>,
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

/// The part of a lowering rejection report that replay reads.
#[derive(Debug, Deserialize)]
struct RefusedProgramReport {
    trace_id: String,
    evidence_ledger_id: String,
    evidence_chain_artifact: EvidenceChainArtifact,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    egress: Option<EgressOutput>,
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
    signed_by: CertificateSigner,
    files: Vec<CertificateBundleFileSummary>,
}

/// Whether anyone else can check who signed the certificate.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum CertificateSigner {
    ConfiguredIdentity,
    /// Made for this run and gone after it. No trust snapshot can hold it.
    OneTimeKey,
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
    /// The report was decided with an earlier loss table. The decisions are the
    /// same; these losses of actions that were not chosen are not.
    #[serde(skip_serializing_if = "Option::is_none")]
    earlier_loss_table: Option<Vec<String>>,
    /// Original per-node trace identities and witnesses bound by fleet replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    fleet_nodes: Option<Vec<FleetNodeProvenance>>,
    /// Deterministic SHA-256 hash of the rendered headless Frankentui frame
    /// when `--tui-snapshot <WxH>` is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    tui_frame_hash: Option<String>,
    /// Rendered headless Frankentui IncidentReplay grid lines joined with `\n`
    /// when `--tui-snapshot <WxH>` is requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    tui_snapshot: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    typed_hostcall_annotations:
        Option<Vec<frankenengine_engine::lowering_pipeline::TypedHostcallAnnotation>>,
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

#[derive(Debug, Clone, Default)]
struct CliRuntimeOverrides {
    workspace_root: Option<PathBuf>,
    allow_sibling_skew: bool,
}

thread_local! {
    static CLI_RUNTIME_OVERRIDES: std::cell::RefCell<CliRuntimeOverrides> =
        std::cell::RefCell::new(CliRuntimeOverrides::default());
}

fn current_global_workspace_root() -> Option<PathBuf> {
    CLI_RUNTIME_OVERRIDES.with(|cell| cell.borrow().workspace_root.clone())
}

fn current_allow_sibling_skew(local_flag: bool) -> bool {
    local_flag
        || CLI_RUNTIME_OVERRIDES.with(|cell| cell.borrow().allow_sibling_skew)
        || frankenengine_engine::workspace_locator::env_allows_sibling_skew()
}

fn extract_global_cli_overrides(
    raw_args: &[String],
) -> Result<(CliRuntimeOverrides, Vec<String>), String> {
    let mut overrides = CliRuntimeOverrides::default();
    let mut index = 0usize;
    while index < raw_args.len() {
        match raw_args[index].as_str() {
            "--workspace-root" => {
                let value = raw_args
                    .get(index + 1)
                    .ok_or_else(|| "missing value after --workspace-root".to_string())?;
                overrides.workspace_root = Some(PathBuf::from(value));
                index += 2;
            }
            "--allow-sibling-skew" => {
                overrides.allow_sibling_skew = true;
                index += 1;
            }
            _ => break,
        }
    }
    Ok((overrides, raw_args[index..].to_vec()))
}

fn apply_workspace_root_env(cmd: &mut Command, explicit_root: Option<&Path>) {
    if let Some(root) = explicit_root {
        cmd.env(
            frankenengine_engine::workspace_locator::WORKSPACE_ROOT_ENV_VAR,
            root,
        );
    } else if let Ok(resolved) =
        frankenengine_engine::workspace_locator::resolve_workspace_root(None)
    {
        cmd.env(
            frankenengine_engine::workspace_locator::WORKSPACE_ROOT_ENV_VAR,
            &resolved.root,
        );
    }
}

fn run(raw_args: Vec<String>) -> Result<i32, String> {
    if let Some(payload) =
        frankenengine_engine::workspace_locator::maybe_handle_build_fingerprint_flag(
            "frankenctl",
            &raw_args,
        )
    {
        println!("{payload}");
        return Ok(0);
    }

    let invocation_trace_id = default_run_id("frankenctl");
    let (overrides, subcommand_args) =
        extract_global_cli_overrides(&raw_args).map_err(|error| {
            format_cli_error(
                invocation_trace_id.as_str(),
                "parse",
                error.as_str(),
                "Run `frankenctl --help` for full command usage and required arguments.",
            )
        })?;
    CLI_RUNTIME_OVERRIDES.with(|cell| {
        *cell.borrow_mut() = overrides;
    });

    let command = parse_command(&subcommand_args).map_err(|error| {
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
        CommandSpec::Version { json } => execute_version(json),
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
        CommandSpec::Approval(args) => execute_approval(args),
        CommandSpec::Package(command) => package::execute_package(command),
        CommandSpec::Quarantine(args) => package::execute_quarantine(args),
        CommandSpec::AgentSandbox(args) => execute_agent_sandbox(*args),
        CommandSpec::Explain(args) => execute_explain(args),
        CommandSpec::Claims(args) => execute_claims(args),
        CommandSpec::Doctor(args) => execute_doctor(*args),
        CommandSpec::Verify(args) => execute_verify(args),
        CommandSpec::Benchmark(args) => execute_benchmark(args),
        CommandSpec::Replay(args) => execute_replay(args),
        CommandSpec::ReplayDebug(args) => execute_replay_debug(args),
        CommandSpec::Counterfactual(args) => counterfactual::execute(&args),
        CommandSpec::VerifyCounterfactual(args) => counterfactual::execute_verify(&args),
        CommandSpec::VerifyCertificate(args) => certificate::execute(&args),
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
        "version" | "--version" => match &args[1..] {
            [] => Ok(CommandSpec::Version { json: false }),
            [flag] if flag == "--json" => Ok(CommandSpec::Version { json: true }),
            [other, ..] => Err(format!("unknown version argument `{other}`")),
        },
        "compile" => parse_compile_command(&args[1..]),
        "check" => parse_check_command(&args[1..]),
        "witness" => parse_witness_command(&args[1..]),
        "onboard" => parse_onboard_command(&args[1..]),
        "diff-behavior" => parse_diff_behavior_command(&args[1..]),
        "run" => parse_run_command(&args[1..]),
        "evidence" => parse_evidence_command(&args[1..]),
        "approval" => parse_approval_command(&args[1..]),
        "package" => package::parse_package_command(&args[1..]),
        "quarantine" => package::parse_quarantine_command(&args[1..]),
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

/// The first line stays `frankenctl <version>`: install.sh compares it.
fn execute_version(json: bool) -> Result<i32, String> {
    let build = build_identity();
    if json {
        print_json(&build)?;
    } else {
        println!("frankenctl {}", build.version);
        println!(
            "features: {}",
            if build.features.is_empty() {
                "none".to_string()
            } else {
                build.features.join(", ")
            }
        );
        println!(
            "revision: {}",
            build.revision.as_deref().unwrap_or("not recorded")
        );
    }
    Ok(0)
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
        "approval" => {
            let known = |value: &String| matches!(value.as_str(), "init" | "show" | "sign");
            let skip = 1 + usize::from(args.get(1).is_some_and(known));
            parse_leaf_help_topic("approval", HelpTopic::Approval, &args[skip..])
        }
        "package" => {
            let known =
                |value: &String| matches!(value.as_str(), "keygen" | "trust" | "sign" | "revoke");
            let skip = 1 + usize::from(args.get(1).is_some_and(known));
            parse_leaf_help_topic("package", HelpTopic::Package, &args[skip..])
        }
        "quarantine" => parse_leaf_help_topic("quarantine", HelpTopic::Quarantine, &args[1..]),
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
            "unknown help topic `{other}` (expected compile|check|witness|onboard|diff-behavior|run|evidence|approval|package|quarantine|agent-sandbox|explain|claims|doctor|verify|benchmark|replay|differential-oracle|oracle|react|gates|reports|test|synth|orchestrate|runtime)"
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
        "certificate" => parse_leaf_help_topic(
            "verify certificate",
            HelpTopic::VerifyCertificate,
            &args[1..],
        ),
        other => Err(format!(
            "unknown verify help topic `{other}` (expected compile-artifact|receipt|certificate)"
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
        "counterfactual" => parse_leaf_help_topic(
            "replay counterfactual",
            HelpTopic::ReplayCounterfactual,
            &args[1..],
        ),
        other => Err(format!(
            "unknown replay help topic `{other}` (expected run|debug|counterfactual)"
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
    let mut goal: Option<ParseGoal> = None;
    let mut trace_id = "trace-frankenctl-compile".to_string();
    let mut decision_id = "decision-frankenctl-compile".to_string();
    let mut policy_id = "frankenctl.compile.v1".to_string();
    let mut generated_unix_ns = None;
    let mut parser_options = ParserOptions::for_programs();
    let mut profile_flow = false;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            "--goal" => goal = Some(parse_goal(&next_arg(args, &mut index, "--goal")?)?),
            "--trace-id" => trace_id = next_arg(args, &mut index, "--trace-id")?,
            "--decision-id" => decision_id = next_arg(args, &mut index, "--decision-id")?,
            "--policy-id" => policy_id = next_arg(args, &mut index, "--policy-id")?,
            "--profile-flow" => profile_flow = true,
            "--parser-max-tokens" => {
                parser_options.budget.max_token_count =
                    next_bounded_limit(args, &mut index, MAX_RUN_PARSER_TOKEN_COUNT)?;
            }
            "--max-source-bytes" => {
                parser_options.budget.max_source_bytes =
                    next_bounded_limit(args, &mut index, MAX_RUN_SOURCE_BYTES)?;
            }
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
    let (parse_goal, commonjs_entry) = match goal {
        Some(goal) => (goal, false),
        None => goal_of_file(&input, &parser_options),
    };

    Ok(CommandSpec::Compile(CompileArgs {
        input,
        out,
        parse_goal,
        commonjs_entry,
        parser_options,
        profile_flow,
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
    let mut goal: Option<ParseGoal> = None;
    let mut parser_options = ParserOptions::for_programs();
    let mut format = CheckOutputFormat::Human;
    let mut policy = CheckPolicySelection::Default;
    let mut out: Option<PathBuf> = None;
    let mut emit_witness: Option<PathBuf> = None;
    let mut witness_signing_key: Option<PathBuf> = None;
    let mut witness_epoch: Option<u64> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--goal" => goal = Some(parse_goal(&next_arg(args, &mut index, "--goal")?)?),
            "--format" => {
                format = parse_check_output_format(&next_arg(args, &mut index, "--format")?)?
            }
            "--parser-max-tokens" => {
                parser_options.budget.max_token_count =
                    next_bounded_limit(args, &mut index, MAX_RUN_PARSER_TOKEN_COUNT)?;
            }
            "--max-source-bytes" => {
                parser_options.budget.max_source_bytes =
                    next_bounded_limit(args, &mut index, MAX_RUN_SOURCE_BYTES)?;
            }
            "--policy" => {
                policy = match next_arg(args, &mut index, "--policy")?.as_str() {
                    "default" => CheckPolicySelection::Default,
                    "strict" => CheckPolicySelection::Strict,
                    path => CheckPolicySelection::Manifest(PathBuf::from(path)),
                };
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

    let (parse_goal, commonjs_entry) = goal.map_or_else(
        || goal_of_file(&input, &parser_options),
        |goal| (goal, false),
    );
    Ok(CommandSpec::Check(CheckArgs {
        input,
        parse_goal,
        commonjs_entry,
        parser_options,
        format,
        policy,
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
    let mut goal: Option<ParseGoal> = None;
    let mut format = CheckOutputFormat::Human;
    let mut out: Option<PathBuf> = None;
    let mut emit_witness: Option<PathBuf> = None;
    let mut witness_signing_key: Option<PathBuf> = None;
    let mut witness_epoch: Option<u64> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--target" => target = Some(PathBuf::from(next_arg(args, &mut index, "--target")?)),
            "--root" => root = Some(PathBuf::from(next_arg(args, &mut index, "--root")?)),
            "--goal" => goal = Some(parse_goal(&next_arg(args, &mut index, "--goal")?)?),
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
            value if !value.starts_with("--") && target.is_none() => {
                target = Some(PathBuf::from(value));
            }
            flag => return Err(format!("unknown onboard flag `{flag}`")),
        }
        index += 1;
    }

    let target = target
        .ok_or_else(|| "onboard requires <pkg-dir|entry-file> or --target <path>".to_string())?;
    if emit_witness.is_some() != witness_signing_key.is_some()
        || emit_witness.is_some() != witness_epoch.is_some()
    {
        return Err("witness synthesis requires --emit-witness, --witness-signing-key, and --witness-epoch together; the result is a Draft requiring independent promotion".to_string());
    }

    Ok(CommandSpec::Onboard(OnboardArgs {
        target,
        root,
        parse_goal: goal,
        format,
        out,
        emit_witness,
        witness_signing_key,
        witness_epoch,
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
    let mut goal: Option<ParseGoal> = None;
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
            "--goal" => goal = Some(parse_goal(&next_arg(args, &mut index, "--goal")?)?),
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
        "      [--emit-witness <draft.json> --witness-signing-key <private.seed> --witness-epoch <n>]",
        "  frankenctl onboard --target <pkg-dir|entry.js> [--root <dir>] [--format json]",
        "",
        "  Without --goal, each file is read as frankenctl run reads it: an ES",
        "  module, a CommonJS module, or a script. --goal reads every file alike.",
        "",
        "  Walks the static module graph reachable from the entry and reports,",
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
        "  Without --goal, each file is read as frankenctl run reads it.",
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

/// An option missing its value must not consume the next flag. Otherwise
/// e.g. `--purpose --trust-snapshot` silently selects the local authority.
fn validate_execution_option(args: &[String], start: usize, end: usize) -> Result<(), String> {
    if start != end && args.get(end).is_some_and(|value| value.starts_with("--")) {
        return Err(format!(
            "{} requires a value before the next flag",
            args[start]
        ));
    }
    Ok(())
}

/// Run and agent-sandbox must agree on what constitutes a configured
/// authority. Only the complete absence of these flags selects local trust.
#[derive(Default)]
struct EvidenceSigningFlags {
    key_file: Option<PathBuf>,
    producer_id: Option<String>,
    snapshot: Option<PathBuf>,
    digest: Option<String>,
}

impl EvidenceSigningFlags {
    fn parse_flag(&mut self, args: &[String], index: &mut usize) -> Result<bool, String> {
        let Some(flag) = args.get(*index).map(String::as_str) else {
            return Ok(false);
        };
        let mut value = |present: bool| {
            if present {
                return Err(format!("{flag} may be specified only once"));
            }
            let value = next_arg(args, index, flag)?;
            if value.trim().is_empty() {
                return Err(format!("{flag} must not be empty"));
            }
            Ok(value)
        };
        match flag {
            "--evidence-key-file" => self.key_file = Some(value(self.key_file.is_some())?.into()),
            "--evidence-producer-id" => self.producer_id = Some(value(self.producer_id.is_some())?),
            "--trust-snapshot" => self.snapshot = Some(value(self.snapshot.is_some())?.into()),
            "--expected-trust-digest" => {
                self.digest = Some(parse_expected_trust_digest(&value(self.digest.is_some())?)?);
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn finish(self) -> Result<Option<RunEvidenceAuthorityArgs>, String> {
        match (self.key_file, self.producer_id, self.snapshot, self.digest) {
            (None, None, None, None) => Ok(None),
            (Some(key_file), Some(producer_id), Some(snapshot), Some(expected_digest)) => {
                Ok(Some(RunEvidenceAuthorityArgs {
                    key_file,
                    producer_id,
                    trust: ReplayEvidenceTrustArgs { snapshot, expected_digest },
                }))
            }
            _ => Err("configured evidence signing requires --evidence-key-file, --evidence-producer-id, --trust-snapshot, and --expected-trust-digest together".to_string()),
        }
    }
}

fn parse_run_command(args: &[String]) -> Result<CommandSpec, String> {
    let (args, mut overrides) = ExecutionOverrides::split_program_arguments(args);
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Run));
    }

    let mut input: Option<PathBuf> = None;
    let mut extension_id: Option<String> = None;
    let mut package = PackageArgs::default();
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
    let mut json_parse_mode = None;
    let mut clock_epoch: Option<ClockEpochSelection> = None;
    let mut emit_evidence_trust: Option<PathBuf> = None;
    let mut signing = EvidenceSigningFlags::default();
    let mut data_contract: Option<PathBuf> = None;
    let mut data_contract_purpose = DEFAULT_DATA_CONTRACT_PURPOSE.to_string();
    let mut certificate_out: Option<PathBuf> = None;
    let mut state_db: Option<PathBuf> = None;
    let mut calls: Option<PathBuf> = None;
    let mut witness: Option<PathBuf> = None;
    let mut witness_trust_root: Option<PathBuf> = None;
    let mut expected_witness_trust_digest: Option<String> = None;
    let mut witness_epoch: Option<u64> = None;
    let mut cell_close_budget_ms: Option<u64> = None;
    let mut instruction_budget: Option<u64> = None;
    let mut parser_max_token_count: Option<u64> = None;
    let mut environment = BTreeMap::new();
    let mut safe_mode = false;
    let mut witness_mode = frankenengine_engine::deterministic_replay::WitnessMode::default();

    let mut index = 0usize;
    while index < args.len() {
        let start = index;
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
            "--env" => {
                let (name, value) =
                    parse_environment_variable(&next_arg(args, &mut index, "--env")?)?;
                if environment.insert(name.clone(), value).is_some() {
                    return Err(format!("--env gives {name} twice"));
                }
                overrides.environment_names = environment.keys().cloned().collect();
            }
            "--allow-generated-code" => overrides.allow_generated_code = true,
            "--allow-random" => overrides.allow_random = true,
            "--instruction-budget" => {
                instruction_budget = Some(parse_instruction_budget_flag(args, &mut index)?);
            }
            "--parser-max-tokens" => {
                parser_max_token_count = Some(next_bounded_limit(
                    args,
                    &mut index,
                    MAX_RUN_PARSER_TOKEN_COUNT,
                )?);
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
            "--calls" => calls = Some(PathBuf::from(next_arg(args, &mut index, "--calls")?)),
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
            "--json-parse-mode" => {
                if json_parse_mode.is_some() {
                    return Err("--json-parse-mode may be specified only once".to_string());
                }
                json_parse_mode = Some(
                    match next_arg(args, &mut index, "--json-parse-mode")?.as_str() {
                        "eager" => JsonParseMode::Eager,
                        "watched" => JsonParseMode::Watched,
                        _ => return Err("--json-parse-mode expects eager or watched".to_string()),
                    },
                );
            }
            "--safe-mode" => {
                safe_mode = true;
            }
            "--diagnostic-witness" => {
                witness_mode =
                    frankenengine_engine::deterministic_replay::WitnessMode::CompactDiagnosticTuple;
            }
            "--witness-mode" => {
                let raw = next_arg(args, &mut index, "--witness-mode")?;
                witness_mode =
                    frankenengine_engine::deterministic_replay::WitnessMode::parse_cli(&raw)
                        .ok_or_else(|| {
                            format!(
                                "invalid --witness-mode `{raw}`; expected canonical, composable-v1, boundary-only, or diagnostic-tuple"
                            )
                        })?;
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
            flag => {
                if !signing.parse_flag(args, &mut index)?
                    && !package.parse_flag(args, &mut index)?
                    && !overrides.parse_flag(args, &mut index)?
                {
                    return Err(format!("unknown run flag `{flag}`"));
                }
            }
        }
        validate_execution_option(args, start, index)?;
        index += 1;
    }

    let input = input.ok_or_else(|| "run requires --input <path>".to_string())?;
    if json_parse_mode.is_some() && emit_profile.is_some() {
        return Err(
            "--emit-profile disables watched copies and cannot be combined with --json-parse-mode"
                .to_string(),
        );
    }
    let package = package.finish()?;
    if package.is_given() && module_root.is_some() {
        return Err(
            "--module-root cannot be combined with --package: modules load from the package"
                .to_string(),
        );
    }
    let extension_id = match extension_id {
        Some(extension_id) => extension_id,
        None if package.is_given() => String::new(),
        None => return Err("run requires --extension-id <id>".to_string()),
    };
    let witness_trust = parse_witness_trust_args(
        witness_trust_root,
        expected_witness_trust_digest,
        witness_epoch,
    )?;
    if witness.is_some() != witness_trust.is_some() {
        return Err("--witness requires --witness-trust-root, --expected-witness-trust-digest, and --witness-epoch together".to_string());
    }
    let evidence_authority = signing.finish()?;
    if !goal_given {
        let mut parser_options = overrides.parser_options();
        if let Some(tokens) = parser_max_token_count {
            parser_options.budget.max_token_count = tokens;
        }
        // A witness says how its source was read, and is good for nothing else.
        // It is authenticated, and compared with the goal, before anything runs.
        let (file_goal, commonjs) = witness
            .as_deref()
            .and_then(|path| load_json_file::<CapabilityWitness>(path).ok())
            .and_then(|witness| witness.bound_goal())
            .unwrap_or_else(|| goal_of_file(&input, &parser_options));
        goal = file_goal;
        commonjs_entry |= commonjs;
    }
    // Fail closed: a certificate bundle is meaningless without the data
    // contract that declares the claims it certifies.
    if certificate_out.is_some() && data_contract.is_none() {
        return Err("--certificate-out requires --data-contract <contract.json>".to_string());
    }
    // The contract lists the sinks it allows, and the answers are not one.
    if calls.is_some() && data_contract.is_some() {
        return Err("--calls cannot be combined with --data-contract".to_string());
    }
    let calls = calls
        .map(|calls| calls::CallArgs::new(calls, out.as_deref()))
        .transpose()?;

    Ok(CommandSpec::Run(Box::new(RunArgs {
        input,
        extension_id,
        package,
        parse_goal: goal,
        commonjs_entry,
        module_root,
        out,
        explain,
        explain_out,
        emit_trace,
        emit_guardplane_latency,
        emit_profile,
        json_parse_mode,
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
        overrides,
        environment,
        safe_mode,
        calls,
        witness_mode,
    })))
}

/// `NAME=VALUE`, or `NAME` for the value that `frankenctl` itself was given.
fn parse_environment_variable(text: &str) -> Result<(String, String), String> {
    if let Some((name, value)) = text.split_once('=') {
        return Ok((name.to_string(), value.to_string()));
    }
    match std::env::var(text) {
        Ok(value) => Ok((text.to_string(), value)),
        Err(error) => Err(format!("--env {text}: {error}")),
    }
}

/// Runtime configuration for `frankenctl run` and its strict replay. Both
/// execution profiles receive the same override so adaptive lane selection
/// cannot change the effective budget between a run and its replay.
fn run_runtime_config(
    instruction_budget: Option<u64>,
    overrides: &ExecutionOverrides,
) -> RuntimeConfig {
    let mut runtime_config = RuntimeConfig::default();
    if let Some(budget) = instruction_budget {
        runtime_config.execution.deterministic_budget = budget;
        runtime_config.execution.throughput_budget = budget;
    }
    overrides.apply_to_runtime_config(&mut runtime_config);
    runtime_config
}

fn parse_agent_sandbox_command(args: &[String]) -> Result<CommandSpec, String> {
    let (args, mut overrides) = ExecutionOverrides::split_program_arguments(args);
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::AgentSandbox));
    }

    let mut manifest: Option<PathBuf> = None;
    let mut ifc_audit = false;
    let mut input: Option<PathBuf> = None;
    let mut goal: Option<(ParseGoal, bool)> = None;
    let mut out: Option<PathBuf> = None;
    let mut emit_evidence_trust: Option<PathBuf> = None;
    let mut signing = EvidenceSigningFlags::default();
    let mut data_contract: Option<PathBuf> = None;
    let mut purpose: Option<String> = None;
    let mut certificate_out: Option<PathBuf> = None;
    let mut cell_close_budget_ms: Option<u64> = None;
    let mut instruction_budget: Option<u64> = None;
    let mut parser_max_token_count: Option<u64> = None;
    let mut egress = EgressArgs::default();
    let mut package = PackageArgs::default();

    let mut index = 0usize;
    while index < args.len() {
        let start = index;
        match args[index].as_str() {
            "--ifc-audit" => {
                if ifc_audit {
                    return Err("--ifc-audit may be specified only once".to_string());
                }
                ifc_audit = true;
            }
            "--manifest" => {
                manifest = Some(PathBuf::from(next_arg(args, &mut index, "--manifest")?));
            }
            "--input" => input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?)),
            "--goal" => {
                goal = Some(match next_arg(args, &mut index, "--goal")?.as_str() {
                    "commonjs" => (ParseGoal::Script, true),
                    other => (parse_goal(other)?, false),
                });
            }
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
            "--parser-max-tokens" => {
                parser_max_token_count = Some(next_bounded_limit(
                    args,
                    &mut index,
                    MAX_RUN_PARSER_TOKEN_COUNT,
                )?);
            }
            flag => {
                if !signing.parse_flag(args, &mut index)?
                    && !egress.parse_flag(args, &mut index)?
                    && !package.parse_flag(args, &mut index)?
                    && !overrides.parse_flag(args, &mut index)?
                {
                    return Err(format!("unknown agent-sandbox flag `{flag}`"));
                }
            }
        }
        validate_execution_option(args, start, index)?;
        index += 1;
    }

    let manifest =
        manifest.ok_or_else(|| "agent-sandbox requires --manifest <manifest.json>".to_string())?;
    let input = input.ok_or_else(|| "agent-sandbox requires --input <generated.js>".to_string())?;
    let goal_given = goal.is_some();
    let mut parser_options = overrides.parser_options();
    if let Some(tokens) = parser_max_token_count {
        parser_options.budget.max_token_count = tokens;
    }
    let (parse_goal, commonjs_entry) =
        goal.unwrap_or_else(|| goal_of_file(&input, &parser_options));
    if certificate_out.is_some() && data_contract.is_none() {
        return Err("--certificate-out requires --data-contract <contract.json>".to_string());
    }

    Ok(CommandSpec::AgentSandbox(Box::new(AgentSandboxArgs {
        manifest,
        package: package.finish()?,
        ifc_audit,
        input,
        parse_goal,
        commonjs_entry,
        goal_given,
        out,
        emit_evidence_trust,
        evidence_authority: signing.finish()?,
        data_contract,
        purpose,
        certificate_out,
        cell_close_budget_ms,
        instruction_budget,
        parser_max_token_count,
        overrides,
        egress: egress.finish()?,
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
        "evaluate-matrix" => parse_claims_evaluate_matrix_command(&args[1..]),
        other => Err(format!("unknown claims subcommand `{other}`")),
    }
}

fn parse_claims_evaluate_matrix_command(args: &[String]) -> Result<CommandSpec, String> {
    let mut matrix: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut mode = "ci".to_string();
    let mut env_digest: Option<String> = None;
    let mut json = false;
    let mut out: Option<PathBuf> = None;

    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "--matrix" => matrix = Some(PathBuf::from(next_arg(args, &mut index, "--matrix")?)),
            "--workspace-root" => {
                workspace_root = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--workspace-root",
                )?))
            }
            "--mode" => {
                mode = next_arg(args, &mut index, "--mode")?;
                if !matches!(mode.as_str(), "ci" | "release") {
                    return Err(format!(
                        "invalid claims evaluate-matrix --mode `{mode}` (expected ci|release)"
                    ));
                }
            }
            "--env-digest" => env_digest = Some(next_arg(args, &mut index, "--env-digest")?),
            "--json" => json = true,
            "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
            flag => return Err(format!("unknown claims evaluate-matrix flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::Claims(ClaimsArgs {
        mode: ClaimsMode::EvaluateMatrix(ClaimsEvaluateMatrixArgs {
            matrix,
            workspace_root,
            mode,
            env_digest,
            json,
            out,
        }),
    }))
}

fn parse_claims_explain_command(args: &[String]) -> Result<CommandSpec, String> {
    if has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ClaimsExplain));
    }

    let mut claim_id: Option<String> = None;
    let mut matrix = PathBuf::from(DEFAULT_CLAIM_MATRIX_PATH);
    let mut beads_jsonl = Some(PathBuf::from(DEFAULT_BEADS_JSONL_PATH));
    let mut report = None;
    let mut digest = None;
    let mut revision = None;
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
            "--drift-report" => {
                report = Some(PathBuf::from(next_arg(args, &mut index, "--drift-report")?))
            }
            "--expected-drift-sha256" => {
                digest = Some(next_arg(args, &mut index, "--expected-drift-sha256")?)
            }
            "--expected-revision" => {
                revision = Some(next_arg(args, &mut index, "--expected-revision")?)
            }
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
    let drift =
        match (report, digest, revision) {
            (None, None, None) => None,
            (Some(report), Some(digest), Some(revision)) => Some(ClaimDriftInput {
                report,
                digest,
                revision,
            }),
            _ => return Err(
                "supply --drift-report, --expected-drift-sha256 and --expected-revision together"
                    .to_string(),
            ),
        };
    Ok(CommandSpec::Claims(ClaimsArgs {
        mode: ClaimsMode::Explain(ClaimsExplainArgs {
            claim_id,
            matrix,
            beads_jsonl,
            drift,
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
        return Err(
            "verify requires a subcommand: compile-artifact | receipt | certificate | counterfactual"
                .to_string(),
        );
    }
    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Verify)),
        "compile-artifact" => parse_verify_compile_artifact_command(&args[1..]),
        "receipt" => parse_verify_receipt_command(&args[1..]),
        "certificate" => certificate::parse(&args[1..]),
        "counterfactual" => counterfactual::parse_verify_command(&args[1..]),
        other => Err(format!(
            "unknown verify subcommand `{other}` (expected compile-artifact | receipt | certificate | counterfactual)"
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
        return Err("replay requires subcommand `run`, `debug` or `counterfactual`".to_string());
    }

    match args[0].as_str() {
        "help" | "--help" | "-h" => Ok(CommandSpec::HelpTopic(HelpTopic::Replay)),
        "run" => parse_replay_run_command(&args[1..]),
        "debug" => parse_replay_debug_command(&args[1..]),
        "counterfactual" => counterfactual::parse_command(&args[1..]),
        other => Err(format!(
            "unknown replay subcommand `{other}` (expected run|debug|counterfactual)"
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
    let mut tui_snapshot: Option<(u16, u16)> = None;

    let mut index = 0usize;
    while index < args.len() {
        let start = index;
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
                if trust_snapshot.is_some() {
                    return Err("--trust-snapshot may be specified only once".to_string());
                }
                trust_snapshot = Some(PathBuf::from(next_arg(
                    args,
                    &mut index,
                    "--trust-snapshot",
                )?));
            }
            "--expected-trust-digest" => {
                if expected_trust_digest.is_some() {
                    return Err("--expected-trust-digest may be specified only once".to_string());
                }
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
            "--tui-snapshot" => {
                tui_snapshot = Some(parse_tui_snapshot_dimensions(&next_arg(
                    args,
                    &mut index,
                    "--tui-snapshot",
                )?)?);
            }
            flag => return Err(format!("unknown replay run flag `{flag}`")),
        }
        validate_execution_option(args, start, index)?;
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
        tui_snapshot,
    }))
}

fn parse_tui_snapshot_dimensions(value: &str) -> Result<(u16, u16), String> {
    let Some((width_raw, height_raw)) = value.split_once('x').or_else(|| value.split_once('X'))
    else {
        return Err(format!(
            "invalid --tui-snapshot `{value}` (expected <width>x<height>, e.g. 80x24)"
        ));
    };
    let width = width_raw.parse::<u16>().map_err(|_| {
        format!("invalid --tui-snapshot width `{width_raw}` (expected positive integer)")
    })?;
    let height = height_raw.parse::<u16>().map_err(|_| {
        format!("invalid --tui-snapshot height `{height_raw}` (expected positive integer)")
    })?;
    if width == 0 || height == 0 {
        return Err(format!(
            "invalid --tui-snapshot `{value}` (width and height must be non-zero)"
        ));
    }
    Ok((width, height))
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
    let mut input_goal: Option<ParseGoal> = None;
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
                input_goal = Some(parse_goal(&next_arg(args, &mut index, "--input-goal")?)?)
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
    use frankenengine_engine::deterministic_replay::{FullWitnessMode, WitnessMode};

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
    let mut witness_mode = None;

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
            "--witness-mode" => {
                if witness_mode.is_some() {
                    return Err("duplicate --witness-mode".to_string());
                }
                let raw = next_arg(args, &mut index, "--witness-mode")?;
                let selected = WitnessMode::parse_cli(&raw)
                    .and_then(|mode| FullWitnessMode::try_from(mode).ok())
                    .ok_or_else(|| format!("invalid --witness-mode `{raw}` for perf, expected canonical or composable-v1"))?;
                witness_mode = Some(selected);
            }
            "--tier-control" => tier_control = true,
            flag => return Err(format!("unknown differential-oracle perf flag `{flag}`")),
        }
        index += 1;
    }

    Ok(CommandSpec::DifferentialOracle(DifferentialOracleArgs {
        mode: DifferentialOracleMode::Perf(DifferentialOraclePerfArgs {
            witness_mode: witness_mode.unwrap_or_default(),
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
    let mut build_mode = None;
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
            "--mode" => {
                build_mode = Some(parse_react_build_mode(&next_arg(
                    args, &mut index, "--mode",
                )?)?);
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
        build_mode,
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
            let mut scan_src: Option<PathBuf> = None;
            let mut workspace_root: Option<PathBuf> = None;
            let mut allow_sibling_skew = false;

            let mut index = 1; // Skip "zero-placeholder"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--waivers" => {
                        waivers = Some(PathBuf::from(next_arg(args, &mut index, "--waivers")?))
                    }
                    "--scan-src" => {
                        scan_src = Some(PathBuf::from(next_arg(args, &mut index, "--scan-src")?))
                    }
                    "--workspace-root" => {
                        workspace_root = Some(PathBuf::from(next_arg(
                            args,
                            &mut index,
                            "--workspace-root",
                        )?))
                    }
                    "--allow-sibling-skew" => allow_sibling_skew = true,
                    flag => return Err(format!("unknown zero-placeholder flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates zero-placeholder requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::ZeroPlaceholder {
                    out_dir,
                    waivers,
                    scan_src,
                    workspace_root,
                    allow_sibling_skew,
                },
            }))
        }
        "signature-drift" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut config: Option<PathBuf> = None;
            let mut allow_sibling_skew = false;

            let mut index = 1; // Skip "signature-drift"
            while index < args.len() {
                match args[index].as_str() {
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    "--allow-sibling-skew" => allow_sibling_skew = true,
                    flag => return Err(format!("unknown signature-drift flag `{flag}`")),
                }
                index += 1;
            }

            let out_dir = out_dir
                .ok_or_else(|| "gates signature-drift requires --out-dir <dir>".to_string())?;
            Ok(CommandSpec::Gates(GatesArgs {
                mode: GatesMode::SignatureDrift {
                    out_dir,
                    config,
                    allow_sibling_skew,
                },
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
            let mut input: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "lowering-gap"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown lowering-gap flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Reports(ReportsArgs {
                mode: ReportsMode::LoweringGap { input, out },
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
            let mut workspace_root: Option<PathBuf> = None;
            let mut allow_sibling_skew = false;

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
                    "--workspace-root" => {
                        workspace_root = Some(PathBuf::from(next_arg(
                            args,
                            &mut index,
                            "--workspace-root",
                        )?))
                    }
                    "--allow-sibling-skew" => allow_sibling_skew = true,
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
                    workspace_root,
                    allow_sibling_skew,
                },
            }))
        }
        "lockstep" => {
            let mut config: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut workspace_root: Option<PathBuf> = None;
            let mut allow_sibling_skew = false;

            let mut index = 1; // Skip "lockstep"
            while index < args.len() {
                match args[index].as_str() {
                    "--config" => {
                        config = Some(PathBuf::from(next_arg(args, &mut index, "--config")?))
                    }
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    "--workspace-root" => {
                        workspace_root = Some(PathBuf::from(next_arg(
                            args,
                            &mut index,
                            "--workspace-root",
                        )?))
                    }
                    "--allow-sibling-skew" => allow_sibling_skew = true,
                    flag => return Err(format!("unknown lockstep flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Test(TestArgs {
                mode: TestMode::Lockstep {
                    config,
                    out,
                    workspace_root,
                    allow_sibling_skew,
                },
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
                return Err(
                    "synth kernel-contract requires --input <schemas.json> and --out-dir <dir>"
                        .to_string(),
                );
            }

            let mut input: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;

            let mut index = 1; // Skip "kernel-contract"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    flag => return Err(format!("unknown kernel-contract flag `{flag}`")),
                }
                index += 1;
            }

            let input = input.ok_or_else(|| {
                "synth kernel-contract requires --input <schemas.json> (refusing to emit built-in fixture data)"
                    .to_string()
            })?;
            let out_dir = out_dir
                .ok_or_else(|| "synth kernel-contract requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Synth(SynthArgs {
                mode: SynthMode::KernelContract { input, out_dir },
            }))
        }
        "law-mining" => {
            let mut input: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;

            let mut index = 1; // Skip "law-mining"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    flag => return Err(format!("unknown law-mining flag `{flag}`")),
                }
                index += 1;
            }

            let input = input.ok_or_else(|| {
                "synth law-mining requires --input <fixture.json> (refusing to synthesize from built-in fixture data)"
                    .to_string()
            })?;

            Ok(CommandSpec::Synth(SynthArgs {
                mode: SynthMode::LawMining { input, out },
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
            let mut workspace_root: Option<PathBuf> = None;

            let mut index = 1; // Skip "context-refactor"
            while index < args.len() {
                match args[index].as_str() {
                    "--out" => out = Some(PathBuf::from(next_arg(args, &mut index, "--out")?)),
                    "--workspace-root" => {
                        workspace_root = Some(PathBuf::from(next_arg(
                            args,
                            &mut index,
                            "--workspace-root",
                        )?))
                    }
                    flag => return Err(format!("unknown context-refactor flag `{flag}`")),
                }
                index += 1;
            }

            Ok(CommandSpec::Orchestrate(OrchestrateArgs {
                mode: OrchestrateMode::ContextRefactor {
                    out,
                    workspace_root,
                },
            }))
        }
        "tail-latency" => {
            if args.len() == 1 {
                return Err(
                    "orchestrate tail-latency requires --input <observations.json> and --out-dir <dir>"
                        .to_string(),
                );
            }

            let mut input: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;

            let mut index = 1; // Skip "tail-latency"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--out-dir" => {
                        out_dir = Some(PathBuf::from(next_arg(args, &mut index, "--out-dir")?))
                    }
                    flag => return Err(format!("unknown tail-latency flag `{flag}`")),
                }
                index += 1;
            }

            let input = input.ok_or_else(|| {
                "orchestrate tail-latency requires --input <observations.json> (refusing to synthesize from built-in nanosecond fixtures)"
                    .to_string()
            })?;
            let out_dir = out_dir
                .ok_or_else(|| "orchestrate tail-latency requires --out-dir <dir>".to_string())?;

            Ok(CommandSpec::Orchestrate(OrchestrateArgs {
                mode: OrchestrateMode::TailLatency { input, out_dir },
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
        "conformal-drift" => {
            if args.len() == 1 {
                return Err("runtime conformal-drift requires --input <file>".to_string());
            }
            if has_help_flag(&args[1..]) {
                return Ok(CommandSpec::HelpTopic(HelpTopic::Runtime));
            }

            let mut input: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            let mut summary = false;

            let mut index = 1; // Skip "conformal-drift"
            while index < args.len() {
                match args[index].as_str() {
                    "--input" => {
                        input = Some(PathBuf::from(next_arg(args, &mut index, "--input")?))
                    }
                    "--output" | "--out" => {
                        output = Some(PathBuf::from(next_arg(args, &mut index, "--output")?))
                    }
                    "--summary" => summary = true,
                    flag => return Err(format!("unknown conformal-drift flag `{flag}`")),
                }
                index += 1;
            }

            let input = input
                .ok_or_else(|| "runtime conformal-drift requires --input <file>".to_string())?;

            Ok(CommandSpec::Runtime(RuntimeArgs {
                mode: RuntimeMode::ConformalDrift {
                    input,
                    output,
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
    let parser = CanonicalEs2020Parser;
    let (parse_result, parse_event_ir) = parser.parse_with_event_ir(
        prepared.prepared_source.as_str(),
        args.parse_goal,
        &args.parser_options,
    );
    let syntax_tree =
        parse_result.map_err(|error| with_parser_limit_hint(format!("parse failed: {error}")))?;

    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        &source_label,
        &prepared.prepared_source,
    );
    // The lowering takes a `.cjs` file for CommonJS whatever the goal.
    let commonjs = args.commonjs_entry
        || matches!(
            args.input
                .extension()
                .and_then(|extension| extension.to_str()),
            Some("cjs" | "cts")
        );
    if let Some(error) = first_early_error(&ir0.tree, ir0.script_strict.unwrap_or(false), commonjs)
    {
        let error = error.into_parse_error(&source_label);
        return Err(format!("parse failed: {error}"));
    }
    let typed_hostcall_annotations = prepared
        .normalization_output
        .as_ref()
        .map(|out| out.typed_hostcall_annotations.clone());
    let mut context = LoweringContext::new(
        args.trace_id.clone(),
        args.decision_id.clone(),
        args.policy_id.clone(),
    )
    .with_ambient_authority_grant(AmbientAuthorityGrant::CheckedAtUse)
    .with_typed_hostcall_annotations(typed_hostcall_annotations);
    if args.commonjs_entry {
        context = context.with_authenticated_commonjs_runtime_bindings();
    }
    let (lowering, flow_profile) = if args.profile_flow {
        let start = std::time::Instant::now();
        let (output, sparse_flow) = lower_ir0_to_ir3_profiled(&ir0, &context)
            .map_err(|error| format!("lowering failed: {error}"))?;
        (
            output,
            Some(CompileFlowProfile {
                lowering_ns: start.elapsed().as_nanos(),
                sparse_flow,
            }),
        )
    } else {
        let output = lower_ir0_to_ir3(&ir0, &context)
            .map_err(|error| format!("lowering failed: {error}"))?;
        (output, None)
    };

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
        flow_profile,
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
    let (policy_id, granted_capabilities) = match &args.policy {
        CheckPolicySelection::Default => (
            OrchestratorConfig::default().policy_id,
            run_cli_capability_set(args.parse_goal, args.commonjs_entry),
        ),
        CheckPolicySelection::Strict => (
            "strict".to_string(),
            CapabilityProfile::compute_only().capabilities().clone(),
        ),
        CheckPolicySelection::Manifest(path) => {
            let manifest = load_json_file::<CheckPolicyManifest>(path)?;
            if manifest.policy_id.trim().is_empty() {
                return Err(format!(
                    "check policy manifest {} requires a non-empty policy_id",
                    path.display()
                ));
            }
            (manifest.policy_id, manifest.granted_capabilities)
        }
    };
    let report = analyze_entry_authority_footprint(
        &source,
        source_label.as_str(),
        args.parse_goal,
        args.commonjs_entry,
        &args.parser_options,
    )
    .with_capability_policy(policy_id, granted_capabilities);
    if let Some(hint) = report
        .fail_closed_reason
        .as_deref()
        .and_then(parser_limit_hint)
    {
        eprintln!("{hint}");
    }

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
            witness_goal_name(args.parse_goal, args.commonjs_entry),
            run_cli_capability_set(args.parse_goal, args.commonjs_entry),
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
    goal: &str,
    granted: BTreeSet<RuntimeCapability>,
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

    let mut required_tags: BTreeSet<String> = granted.iter().map(ToString::to_string).collect();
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
        .meta("parse_goal", goal);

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
    if args.emit_witness.is_some() != args.witness_signing_key.is_some()
        || args.emit_witness.is_some() != args.witness_epoch.is_some()
    {
        return Err(
            "witness synthesis requires an explicit private signing key and epoch".to_string(),
        );
    }
    let (root_dir, entry_relative) = resolve_package_entry(&args.target, args.root.as_deref())?;
    let root_label = root_dir.display().to_string();
    let report = onboard_package(&root_dir, &entry_relative, &root_label, args.parse_goal);

    if let Some(witness_path) = args.emit_witness.as_ref() {
        if report.outcome() != PackageIntakeOutcome::Clean {
            return Err(format!(
                "cannot emit PLAS capability witness for `{}`: package intake outcome is {:?} (must be Clean)",
                args.target.display(),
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
        let entry_path = root_dir.join(&entry_relative);
        let entry_source = fs::read_to_string(&entry_path).map_err(|error| {
            format!(
                "failed to read onboard entry `{}` for witness synthesis: {error}",
                entry_path.display()
            )
        })?;
        let witness = synthesize_onboard_capability_witness(
            &report,
            &entry_path,
            &entry_source,
            args.parse_goal
                .map_or_else(|| goal_of_package_file(&entry_path), |goal| (goal, false)),
            signing_key,
            SecurityEpoch::from_raw(epoch),
        )?;
        write_json_file(witness_path, &witness)?;
    }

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

fn synthesize_onboard_capability_witness(
    report: &PackageIntakeReport,
    entry_path: &Path,
    entry_source: &str,
    (parse_goal, commonjs): (ParseGoal, bool),
    signing_key: SigningKey,
    epoch: SecurityEpoch,
) -> Result<CapabilityWitness, String> {
    let source_sha256 = ContentHash::compute(entry_source.as_bytes()).to_hex();
    let schema_id = SchemaId::from_definition(b"frankenctl.onboard.plas-witness.v1");
    let extension_id = derive_id(
        ObjectDomain::Attestation,
        "frankenctl-onboard",
        &schema_id,
        source_sha256.as_bytes(),
    )
    .map_err(|error| format!("failed to derive onboard witness extension id: {error}"))?;
    let policy_id = derive_id(
        ObjectDomain::Attestation,
        "frankenctl-onboard",
        &schema_id,
        b"frankenctl.onboard.v1",
    )
    .map_err(|error| format!("failed to derive onboard witness policy id: {error}"))?;

    let mut required_tags: BTreeSet<String> = run_cli_capability_set(parse_goal, commonjs)
        .into_iter()
        .map(|cap| cap.to_string())
        .collect();
    for req in &report.capability_profile_proposal.capabilities {
        required_tags.insert(req.capability_tag.clone());
    }

    let report_hash = ContentHash::compute(report.report_sha256.as_bytes());
    let synthesizer_verification_key = signing_key.verification_key().to_hex();
    let mut builder = WitnessBuilder::new(extension_id, policy_id, epoch, 0, signing_key)
        .transcript_hash(report_hash)
        // Package intake is static analysis; empirical observation & promotion happen separately.
        .confidence(ConfidenceInterval::from_trials(0, 0))
        .meta("witness_purpose", "package_intake_draft")
        .meta(
            "trusted_synthesizer_verification_key",
            synthesizer_verification_key,
        )
        .meta("source_path", entry_path.display().to_string())
        .meta("entry", report.entry.clone())
        .meta("source_sha256", source_sha256)
        .meta("report_sha256", report.report_sha256.clone())
        .meta("parse_goal", witness_goal_name(parse_goal, commonjs));

    for tag in &required_tags {
        let cap = PolicyCapability::new(tag.as_str());
        let proof_artifact_id = derive_id(
            ObjectDomain::EvidenceRecord,
            "frankenctl-onboard",
            &schema_id,
            format!("{}:{tag}", report.report_sha256).as_bytes(),
        )
        .map_err(|error| {
            format!("failed to derive onboard witness proof id for `{tag}`: {error}")
        })?;
        builder = builder.require(cap.clone()).proof(ProofObligation {
            capability: cap,
            kind: ProofKind::StaticAnalysis,
            proof_artifact_id,
            justification: format!(
                "frankenctl onboard clean static capability profile ({})",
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
                "not present in clean package intake capability profile",
            );
        }
    }

    builder
        .build()
        .map_err(|error| format!("failed to synthesize onboard PLAS capability witness: {error}"))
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
    // Preserve the sites and locations in each report record, in both
    // directions. The event name identifies the kind of change.
    #[derive(Serialize)]
    struct Event<'a, T> {
        event: &'a str,
        #[serde(flatten)]
        details: &'a T,
    }

    fn emit<T: Serialize>(lines: &mut String, event: &str, details: &T) -> Result<(), String> {
        let encoded = serde_json::to_string(&Event { event, details })
            .map_err(|error| format!("failed to encode diff-behavior event: {error}"))?;
        lines.push_str(&encoded);
        lines.push('\n');
        Ok(())
    }

    fn changes<T: Serialize>(
        lines: &mut String,
        kind: &str,
        added: &[T],
        removed: &[T],
    ) -> Result<(), String> {
        for (action, items) in [("added", added), ("removed", removed)] {
            if items.is_empty() {
                continue;
            }
            let event = format!("diff_behavior.{kind}_{action}");
            for item in items {
                emit(lines, &event, item)?;
            }
        }
        Ok(())
    }

    let mut lines = String::new();
    let caps = &report.capability_delta;
    let ambient = &report.ambient_authority_delta;
    let ifc = &report.ifc_delta;
    let boundary = &report.boundary_delta;
    changes(&mut lines, "capability", &caps.added, &caps.removed)?;
    changes(
        &mut lines,
        "ambient_authority",
        &ambient.added,
        &ambient.removed,
    )?;
    changes(
        &mut lines,
        "required_declassification",
        &ifc.added_required_declassifications,
        &ifc.removed_required_declassifications,
    )?;
    changes(
        &mut lines,
        "unsupported_flow",
        &ifc.added_unsupported_flows,
        &ifc.removed_unsupported_flows,
    )?;
    changes(
        &mut lines,
        "external_dependency",
        &boundary.added_external_dependencies,
        &boundary.removed_external_dependencies,
    )?;
    changes(
        &mut lines,
        "unanalyzable_module",
        &boundary.added_unanalyzable_modules,
        &boundary.removed_unanalyzable_modules,
    )?;
    changes(
        &mut lines,
        "resolution_divergence",
        &boundary.added_resolution_divergences,
        &boundary.removed_resolution_divergences,
    )?;
    if boundary.completeness_changed {
        emit(
            &mut lines,
            "diff_behavior.completeness_changed",
            &serde_json::json!({
                "before": report.before.completeness,
                "after": report.after.completeness,
            }),
        )?;
    }
    match report.outcome() {
        BehavioralDiffOutcome::Unchanged => emit(
            &mut lines,
            "diff_behavior.unchanged",
            &serde_json::json!({
                "before": &report.before.report_sha256,
                "after": &report.after.report_sha256,
            }),
        )?,
        BehavioralDiffOutcome::Unanalyzable => emit(
            &mut lines,
            "diff_behavior.unanalyzable",
            &serde_json::json!({
                "before_analyzable": report.before.analyzable,
                "after_analyzable": report.after.analyzable,
            }),
        )?,
        BehavioralDiffOutcome::DeltasPresent => {}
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
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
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
    if metadata.nlink() != 1 {
        return Err("private evidence key must have exactly one link".to_string());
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

/// `agent-sandbox` options for sending labelled data under an operator's
/// approval (kbhh6.65).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EgressArgs {
    request_out: Option<PathBuf>,
    approvals: Vec<PathBuf>,
    approver: Option<VerificationKey>,
    key_file: Option<PathBuf>,
}

impl EgressArgs {
    fn parse_flag(&mut self, args: &[String], index: &mut usize) -> Result<bool, String> {
        let Some(flag) = args.get(*index).map(String::as_str) else {
            return Ok(false);
        };
        let repeated = match flag {
            "--egress-request-out" => self.request_out.is_some(),
            "--egress-approval" => false,
            "--egress-approver" => self.approver.is_some(),
            "--egress-key" => self.key_file.is_some(),
            _ => return Ok(false),
        };
        if repeated {
            return Err(format!("{flag} may be specified only once"));
        }
        let value = next_arg(args, index, flag)?;
        match flag {
            "--egress-request-out" => self.request_out = Some(value.into()),
            "--egress-approval" => self.approvals.push(value.into()),
            "--egress-approver" => self.approver = Some(parse_approver_key(&value)?),
            _ => self.key_file = Some(value.into()),
        }
        Ok(true)
    }

    fn finish(self) -> Result<Self, String> {
        match (self.approvals.is_empty(), &self.approver, &self.key_file) {
            (true, None, None) | (false, Some(_), Some(_)) => Ok(self),
            _ => Err(
                "--egress-approval, --egress-approver and --egress-key must be given together"
                    .to_string(),
            ),
        }
    }

    /// Check the approvals before any guest code runs. Without approvals the
    /// gate only remembers the first refused request.
    fn open_gate(&self, extension_id: &str) -> Result<EgressGate, String> {
        if let Some(path) = &self.request_out
            && path.symlink_metadata().is_ok()
        {
            return Err(format!(
                "--egress-request-out `{}` already exists",
                path.display()
            ));
        }
        let (Some(approver), Some(key_file)) = (&self.approver, &self.key_file) else {
            return Ok(EgressGate::capturing(extension_id));
        };
        let approvals = self
            .approvals
            .iter()
            .map(|path| {
                // Uses are recorded beside the real file, whatever link names it.
                let real = fs::canonicalize(path).map_err(|error| {
                    format!(
                        "cannot open --egress-approval `{}`: {error}",
                        path.display()
                    )
                })?;
                let directory = real.parent().unwrap_or(Path::new("/")).to_path_buf();
                Ok((load_json_file::<EgressApproval>(&real)?, directory))
            })
            .collect::<Result<Vec<_>, String>>()?;
        EgressGate::load(
            extension_id,
            approvals,
            vec![approver.clone()],
            &read_egress_key(key_file)?,
            unix_time_ms()?,
        )
        .map_err(|error| format!("egress approval refused before the run: {error}"))
    }
}

fn parse_approver_key(value: &str) -> Result<VerificationKey, String> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| "--egress-approver expects a public key of 64 hex digits".to_string())?;
    VerificationKey::from_bytes(bytes)
        .map_err(|error| format!("invalid --egress-approver: {error}"))
}

/// The egress key is stored like a signing seed: 32 raw bytes, owner-only.
fn read_egress_key(path: &Path) -> Result<EgressKey, String> {
    read_private_evidence_signing_key(path)
        .map(|key| EgressKey::from_bytes(*key.as_bytes()))
        .map_err(|error| format!("--egress-key `{}`: {error}", path.display()))
}

fn unix_time_ms() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| "the system clock is outside the supported range".to_string())
}

fn write_new_file(path: &Path, private: bool, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;

    let mut file = create_new_evidence_file(path, private)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("failed to write `{}`: {error}", path.display()))
}

/// What a run did with approvals. It never shows the refused request, because
/// an agent framework reads this report.
#[derive(Debug, Clone, Serialize)]
struct EgressOutput {
    /// Ids of the approvals spent, in order.
    approvals_used: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refused: Option<EgressRefusalOutput>,
}

#[derive(Debug, Clone, Serialize)]
struct EgressRefusalOutput {
    reason: EgressRefusal,
    value_label: String,
    steered_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_path: Option<String>,
    next_step: String,
}

fn egress_output(args: &EgressArgs, gate: &EgressGate) -> Option<EgressOutput> {
    let approvals_used = gate.admitted();
    let refused = gate.refused().map(|refused| {
        let written = args.request_out.as_deref().map(|path| {
            let bytes = encode_json_value(&refused.pending, "pending egress request")?;
            write_new_file(path, true, &bytes).map(|()| path)
        });
        let (request_path, next_step) = match written {
            None => (
                None,
                "Rerun with --egress-request-out <pending.json> to give an operator the exact \
                 request to approve."
                    .to_string(),
            ),
            Some(Err(error)) => (
                None,
                format!("The request could not be saved for review: {error}"),
            ),
            Some(Ok(path)) => {
                let request = shell_word(&path.display().to_string());
                let steering = if refused.pending.steered_by.can_flow_to(&Label::Public) {
                    String::new()
                } else {
                    format!(" --accept-steering-by {}", refused.pending.steered_by)
                };
                (
                    Some(path.display().to_string()),
                    format!(
                        "An operator can review the request with `frankenctl approval show \
                         --request {request}` and approve it with `frankenctl approval sign \
                         --request {request} --signing-key <operator.seed> --egress-key \
                         <egress.key> --valid-for-minutes 60{steering} --out <approval.json>`. \
                         Then rerun with --egress-approval <approval.json> --egress-approver \
                         <operator public key> --egress-key <egress.key>."
                    ),
                )
            }
        };
        let next_step = if refused
            .pending
            .value_label
            .join(&refused.pending.steered_by)
            == Label::Internal
        {
            format!(
                "{next_step} If the label comes from the answer of an earlier request, and what \
                 that service answers is public, name its origin in the manifest's \
                 `public_network_origins` instead."
            )
        } else {
            next_step
        };
        let output = EgressRefusalOutput {
            reason: refused.reason,
            value_label: refused.pending.value_label.to_string(),
            steered_by: refused.pending.steered_by.to_string(),
            request_path,
            next_step,
        };
        eprintln!(
            "network request refused (data: {}, steered by: {}): {}\n{}",
            output.value_label, output.steered_by, refused.reason, output.next_step
        );
        output
    });
    (refused.is_some() || !approvals_used.is_empty()).then_some(EgressOutput {
        approvals_used,
        refused,
    })
}

/// Quote a path for a POSIX shell when it needs it.
fn shell_word(word: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"/._-+@%=:,".contains(&byte);
    if !word.is_empty() && word.bytes().all(plain) {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// Give a replay the recorded approvals. It spends nothing outside itself.
fn install_replay_egress(
    orchestrator: &mut ExecutionOrchestrator,
    extension_id: &str,
    record: Option<&EgressReplay>,
) -> Result<Option<Arc<EgressGate>>, String> {
    record
        .map(|record| {
            let gate = EgressGate::for_replay(extension_id, record)
                .map(Arc::new)
                .map_err(|error| format!("recorded egress approvals are invalid: {error}"))?;
            orchestrator.set_egress_gate(Arc::clone(&gate));
            Ok(gate)
        })
        .transpose()
}

fn egress_diverged(gate: Option<&Arc<EgressGate>>, record: Option<&EgressReplay>) -> bool {
    gate.map(|gate| gate.admitted()).as_ref() != record.map(|record| &record.admitted)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ApprovalArgs {
    Init {
        signing_key_out: PathBuf,
        egress_key_out: PathBuf,
    },
    Show {
        request: PathBuf,
    },
    Sign {
        request: PathBuf,
        signing_key: PathBuf,
        egress_key: PathBuf,
        valid_for_minutes: u64,
        max_uses: u32,
        accept_steering_by: Label,
        out: PathBuf,
    },
}

fn parse_approval_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::Approval));
    }
    let subcommand = args[0].as_str();
    let allowed: &[&str] = match subcommand {
        "init" => &["--signing-key-out", "--egress-key-out"],
        "show" => &["--request"],
        "sign" => &[
            "--request",
            "--signing-key",
            "--egress-key",
            "--valid-for-minutes",
            "--max-uses",
            "--accept-steering-by",
            "--out",
        ],
        other => {
            return Err(format!(
                "unknown approval subcommand `{other}` (expected init, show or sign)"
            ));
        }
    };
    let mut values = BTreeMap::new();
    let mut index = 1;
    while index < args.len() {
        let flag = args[index].as_str();
        if !allowed.contains(&flag) {
            return Err(format!("unknown approval {subcommand} flag `{flag}`"));
        }
        if values
            .insert(flag, next_arg(args, &mut index, flag)?)
            .is_some()
        {
            return Err(format!("{flag} may be specified only once"));
        }
        index += 1;
    }
    let mut required = |flag: &str| {
        values
            .remove(flag)
            .ok_or_else(|| format!("approval {subcommand} requires {flag}"))
    };
    let parsed = match subcommand {
        "init" => ApprovalArgs::Init {
            signing_key_out: required("--signing-key-out")?.into(),
            egress_key_out: required("--egress-key-out")?.into(),
        },
        "show" => ApprovalArgs::Show {
            request: required("--request")?.into(),
        },
        _ => ApprovalArgs::Sign {
            request: required("--request")?.into(),
            signing_key: required("--signing-key")?.into(),
            egress_key: required("--egress-key")?.into(),
            valid_for_minutes: parse_positive_u64(
                &required("--valid-for-minutes")?,
                "--valid-for-minutes",
            )?,
            out: required("--out")?.into(),
            max_uses: values.get("--max-uses").map_or(Ok(1), |value| {
                parse_positive_u64(value, "--max-uses").and_then(|uses| {
                    u32::try_from(uses).map_err(|_| "--max-uses is too large".to_string())
                })
            })?,
            accept_steering_by: values
                .get("--accept-steering-by")
                .map_or(Ok(Label::Public), |value| parse_ifc_label(value))?,
        },
    };
    Ok(CommandSpec::Approval(parsed))
}

fn parse_ifc_label(value: &str) -> Result<Label, String> {
    [
        Label::Public,
        Label::Internal,
        Label::Confidential,
        Label::Secret,
        Label::TopSecret,
    ]
    .into_iter()
    .find(|label| label.to_string() == value)
    .ok_or_else(|| {
        format!("unknown label `{value}` (expected public, internal, confidential, secret or top_secret)")
    })
}

fn execute_approval(args: ApprovalArgs) -> Result<i32, String> {
    use zeroize::Zeroizing;

    match args {
        ApprovalArgs::Init {
            signing_key_out,
            egress_key_out,
        } => {
            let mut seeds = Zeroizing::new([[0u8; SIGNING_KEY_LEN]; 2]);
            for seed in seeds.iter_mut() {
                rand::rngs::OsRng
                    .try_fill_bytes(seed)
                    .map_err(|_| "operating-system randomness is unavailable".to_string())?;
            }
            let approver = SigningKey::from_bytes(seeds[0])
                .map_err(|_| "generated signing key was invalid".to_string())?
                .verification_key();
            write_new_file(&signing_key_out, true, &seeds[0])?;
            write_new_file(&egress_key_out, true, &seeds[1])?;
            print_json(&serde_json::json!({
                "approver_public_key": approver.to_hex(),
                "signing_key_path": signing_key_out,
                "egress_key_path": egress_key_out,
            }))?;
        }
        ApprovalArgs::Show { request } => {
            print!("{}", describe_pending_egress(&load_json_file(&request)?));
        }
        ApprovalArgs::Sign {
            request,
            signing_key,
            egress_key,
            valid_for_minutes,
            max_uses,
            accept_steering_by,
            out,
        } => {
            let pending: PendingEgress = load_json_file(&request)?;
            let now = unix_time_ms()?;
            let mut id = [0u8; 16];
            rand::rngs::OsRng
                .try_fill_bytes(&mut id)
                .map_err(|_| "operating-system randomness is unavailable".to_string())?;
            let approval = EgressApproval::sign(
                &pending,
                &ApprovalTerms {
                    steering_accepted: accept_steering_by,
                    max_uses,
                    not_before_ms: now,
                    not_after_ms: valid_for_minutes
                        .checked_mul(60_000)
                        .and_then(|span| now.checked_add(span))
                        .ok_or("--valid-for-minutes is too large")?,
                },
                id,
                &read_egress_key(&egress_key)?,
                &read_private_evidence_signing_key(&signing_key)?,
            )
            .map_err(|error| match error {
                EgressApprovalError::SteeringNotAccepted { ref steered_by } => format!(
                    "not approved: {error}. To accept it, add --accept-steering-by {steered_by}"
                ),
                error => format!("not approved: {error}"),
            })?;
            write_new_file(
                &out,
                false,
                &encode_json_value(&approval, "egress approval")?,
            )?;
            eprint!("{}", describe_pending_egress(&pending));
            print_json(&serde_json::json!({
                "approval_path": out,
                "approval_id": approval.approval_id,
                "approver_public_key": approval.authorized_by.to_hex(),
                "extension_id": approval.extension_id,
                "destination": approval.destination.to_string(),
                "steering_accepted": approval.steering_accepted.to_string(),
                "max_uses": approval.max_uses,
                "not_after_ms": approval.not_after_ms,
            }))?;
        }
    }
    Ok(0)
}

/// The request in full, for the operator's terminal. Guest text is escaped, so
/// it cannot hide or restyle what follows it.
fn describe_pending_egress(pending: &PendingEgress) -> String {
    const SHOWN_BODY_BYTES: usize = 64 * 1024;

    let request = &pending.request;
    let mut text = format!(
        "Extension:   {}\nDestination: {}\nURL:         {}\n",
        pending.extension_id.escape_debug(),
        request.destination().map_or_else(
            || "none: this request cannot be approved".to_string(),
            |destination| destination.to_string().escape_debug().to_string()
        ),
        request.url.escape_debug(),
    );
    for (name, value) in &request.headers {
        text.push_str(&format!(
            "Header:      {}: {}\n",
            name.escape_debug(),
            value.escape_debug()
        ));
    }
    match &request.body {
        None => text.push_str("Body:        none\n"),
        Some(body) => {
            text.push_str(&format!("Body:        {} bytes\n", body.len()));
            let mut shown = &body[..body.len().min(SHOWN_BODY_BYTES)];
            // The limit may fall inside a character. That does not make the
            // body binary; the character is not shown.
            if shown.len() < body.len()
                && let Err(error) = std::str::from_utf8(shown)
                && error.error_len().is_none()
            {
                shown = &shown[..error.valid_up_to()];
            }
            match std::str::from_utf8(shown) {
                Ok(shown) => {
                    for line in shown.split('\n') {
                        text.push_str(&format!("  | {}\n", line.escape_debug()));
                    }
                }
                Err(_) => text.push_str(&format!("  hex {}\n", hex::encode(shown))),
            }
            if shown.len() < body.len() {
                text.push_str(&format!(
                    "  NOT SHOWN: the remaining {} bytes\n",
                    body.len() - shown.len()
                ));
            }
        }
    }
    text.push_str(&format!("Data label:  {}\n", pending.value_label));
    if pending.steered_by.can_flow_to(&Label::Public) {
        text.push_str("Steered by:  nothing protected\n");
    } else {
        text.push_str(&format!(
            "Steered by:  {0}\n  The program read {0} data and branched on it before sending. Whether and\n  \
             when it sends can reveal that data, besides the contents above.\n",
            pending.steered_by
        ));
    }
    text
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
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    pub(super) fn directory() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "frankenctl-configured-evidence-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("exclusive private test directory");
        dir
    }

    pub(super) fn initialize(dir: &Path) -> (EvidenceInitArgs, RunEvidenceAuthorityArgs) {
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
    fn execution_options_cannot_consume_the_next_signing_flag() {
        let run = [
            "--input",
            "guest.js",
            "--extension-id",
            "demo",
            "--purpose",
            "--trust-snapshot",
        ];
        let sandbox = [
            "--manifest",
            "manifest.json",
            "--input",
            "guest.js",
            "--purpose",
            "--evidence-key-file",
        ];
        let replay = ["--trace", "trace.json", "--out", "--trust-snapshot"];
        for parsed in [
            parse_run_command(&run.map(String::from)),
            parse_agent_sandbox_command(&sandbox.map(String::from)),
            parse_replay_run_command(&replay.map(String::from)),
        ] {
            assert!(
                parsed
                    .expect_err("missing option value")
                    .contains("requires a value")
            );
        }
        let digest = "ab".repeat(32);
        for flag in ["--trust-snapshot", "--expected-trust-digest"] {
            let args = [
                "--trace",
                "trace.json",
                "--trust-snapshot",
                "first.json",
                "--expected-trust-digest",
                &digest,
                flag,
                &digest,
            ]
            .map(String::from);
            assert!(
                parse_replay_run_command(&args)
                    .expect_err("ambiguous trust")
                    .contains("only once")
            );
        }
    }

    #[test]
    fn run_and_replay_protect_authority_files_even_without_profiling() {
        let dir = directory();
        let (init, authority) = initialize(&dir);
        let key = fs::read(&init.key_out).expect("key bytes");
        let trust = fs::read(&init.trust_out).expect("trust bytes");
        let CommandSpec::Run(mut run) = parse_run_command(
            &["--input", "agent.js", "--extension-id", "fixture"].map(String::from),
        )
        .expect("run flags") else {
            panic!("expected run");
        };
        run.input = dir.join("absent.js");
        run.evidence_authority = Some(authority.clone());
        run.out = Some(dir.join("report.json"));
        validate_run_paths(&run).expect("separate output");
        let alias = dir.join("key-alias");
        std::os::unix::fs::symlink(&init.key_out, &alias).expect("key symlink");
        for output in [alias, init.key_out.clone(), init.trust_out.clone()] {
            run.out = Some(output);
            let error = execute_run(*run.clone()).expect_err("collision before input read");
            assert!(error.contains("conflicts with --out"), "{error}");
        }
        run.out = Some(dir.join("report.json"));
        run.certificate_out = Some(dir.clone());
        let error = validate_run_paths(&run).expect_err("key in published bundle");
        assert!(error.contains("outside the certificate bundle"), "{error}");
        run.certificate_out = None;
        run.evidence_authority = None;
        run.emit_evidence_trust = run.out.clone();
        let error = validate_run_paths(&run).expect_err("local trust overwrites report");
        assert!(error.contains("conflicts with --out"), "{error}");
        let linked = dir.join("linked.json");
        fs::hard_link(&init.trust_out, &linked).expect("trust hard link");
        let replay = ReplayArgs {
            trace: dir.join("absent.json"),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(linked),
            fleet_trace: None,
            evidence_trust: Some(authority.trust),
            witness_trust: None,
            tui_snapshot: None,
        };
        let error = execute_replay(replay.clone()).expect_err("collision before trace read");
        assert!(error.contains("conflicts with --trust-snapshot"), "{error}");
        let error = execute_replay(ReplayArgs {
            out: Some(replay.trace.clone()),
            ..replay
        })
        .expect_err("replay overwrites trace");
        assert!(error.contains("conflicts with --trace"), "{error}");
        assert!(fs::read(init.key_out).expect("unchanged key") == key);
        assert_eq!(fs::read(init.trust_out).expect("unchanged trust"), trust);
    }

    #[test]
    fn authenticated_json_rejects_repeated_keys_including_escaped_spellings() {
        for text in [r#"{"a":1,"a":2}"#, r#"{"a":[{"count":1,"co\u0075nt":2}]}"#] {
            let result = serde_json::from_str::<AuthenticatedReplayJson>(text);
            assert!(
                matches!(result, Err(error) if error.to_string().contains("duplicate replay JSON field"))
            );
        }
        let text = r#"[{"a":null},{"a":[false,-1,18446744073709551615,1.25,"𐐷"]}]"#;
        let doc = serde_json::from_str::<AuthenticatedReplayJson>(text).expect("distinct keys");
        assert_eq!(
            doc.0,
            serde_json::from_str::<serde_json::Value>(text).expect("JSON")
        );
    }

    #[test]
    fn sandbox_signing_flags_are_all_or_none_and_unique() {
        let base = ["--manifest", "manifest.json", "--input", "guest.js"].map(String::from);
        let digest = "ab".repeat(32);
        let flags = [
            ["--evidence-key-file", "signer.seed"],
            ["--evidence-producer-id", "signer"],
            ["--trust-snapshot", "pinned.json"],
            ["--expected-trust-digest", digest.as_str()],
        ];
        for mask in 0..16 {
            let mut args = base.to_vec();
            for (index, pair) in flags.iter().enumerate() {
                if mask & (1 << index) != 0 {
                    args.extend(pair.map(String::from));
                }
            }
            let parsed = parse_agent_sandbox_command(&args);
            if mask == 0 || mask == 15 {
                let CommandSpec::AgentSandbox(sandbox) = parsed.expect("valid selection") else {
                    panic!("expected sandbox command");
                };
                assert_eq!(sandbox.evidence_authority.is_some(), mask == 15);
                if mask == 15 {
                    for pair in flags {
                        let mut duplicate = args.clone();
                        duplicate.extend(pair.map(String::from));
                        assert!(parse_agent_sandbox_command(&duplicate).is_err());
                    }
                }
            } else {
                assert!(parsed.expect_err("partial signer").contains("together"));
            }
        }
    }

    pub(super) fn sandbox_fixture(
        dir: &Path,
        authority: RunEvidenceAuthorityArgs,
    ) -> AgentSandboxArgs {
        let guest = dir.join("guest");
        let root = dir.join("root");
        fs::create_dir(&guest).expect("module root");
        fs::create_dir(&root).expect("host root");
        let input = guest.join("agent.js");
        fs::write(&input, "require('fs').writeFileSync('effect', 'ran');").expect("source");
        let manifest = dir.join("manifest.json");
        write_json_file(
            &manifest,
            &serde_json::json!({
                "schema_version": AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION,
                "agent_id": "signing-test",
                "host_io_root": root,
                "tool_grants": [
                    {"tool_name": "js", "capability_tag": "builtin"},
                    {"tool_name": "write", "capability_tag": "fs_write"}
                ]
            }),
        )
        .expect("manifest");
        AgentSandboxArgs {
            manifest,
            package: PackageArgs::default(),
            ifc_audit: false,
            input,
            parse_goal: ParseGoal::Script,
            commonjs_entry: false,
            goal_given: true,
            out: Some(dir.join("report.json")),
            emit_evidence_trust: Some(dir.join("export.json")),
            evidence_authority: Some(authority),
            data_contract: None,
            purpose: None,
            certificate_out: None,
            cell_close_budget_ms: None,
            instruction_budget: None,
            parser_max_token_count: None,
            overrides: ExecutionOverrides::default(),
            egress: EgressArgs::default(),
        }
    }

    #[test]
    fn sandbox_network_timing_denial_is_signed_and_replayed_before_connect() {
        let dir = directory();
        let (_, authority) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, authority.clone());
        args.ifc_audit = true;
        args.emit_evidence_trust = None;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut policy: serde_json::Value = load_json_file(&args.manifest).unwrap();
        policy["tool_grants"] = serde_json::json!([
            {"tool_name": "js", "capability_tag": "builtin"},
            {"tool_name": "read", "capability_tag": "fs_read"},
            {"tool_name": "network", "capability_tag": "network_egress"}
        ]);
        policy["network_allowlist"] = serde_json::json!([endpoint]);
        write_json_file(&args.manifest, &policy).unwrap();

        fs::write(
            &args.input,
            format!(
                "function work(n){{for(let i=0;i<n;++i){{}}}}
                 const s=require('fs').readFileSync('input','utf8');
                 work(s[0]==='a'?3:7);
                 fetch('http://{endpoint}/sink',{{method:'POST',body:'constant'}});"
            ),
        )
        .unwrap();
        for (case, value, class, label) in [
            ("default-a", "a", None, "Internal"),
            ("default-b", "b", None, "Internal"),
            ("credential-a", "a", Some("credential"), "Secret"),
            ("credential-b", "b", Some("credential"), "Secret"),
            ("key", "a", Some("key_material"), "TopSecret"),
        ] {
            if let Some(class) = class {
                policy["metadata"] = serde_json::json!({"ifc.file_read_class": class});
                write_json_file(&args.manifest, &policy).unwrap();
            }
            fs::write(dir.join("root/input"), value).unwrap();
            let trace = dir.join(format!("timing-{case}.json"));
            args.out = Some(trace.clone());
            assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 2);
            let failure: serde_json::Value = load_json_file(&trace).unwrap();
            let input = &failure["replay_input"];
            assert_eq!(input["denied_capability"], "net:request:confidentiality");
            let effects = input["execution"]["host_effect_transcript"]
                .as_array()
                .unwrap();
            // The refused request is on record, and nothing was sent.
            assert_eq!(effects.len(), 2);
            assert_eq!(effects[1][0]["kind"], "network_request");
            assert_eq!(effects[1][1]["Err"]["kind"], "denied");
            assert_eq!(effects[0][0]["kind"], "fs_read");
            assert_eq!(
                effects[0][1]["Ok"]["bytes"],
                serde_json::json!(value.as_bytes())
            );
            let audit = &input["ifc_flow_audit"];
            assert_eq!(audit["at_capacity"], false);
            let last = audit["entries"].as_array().unwrap().last().unwrap();
            assert_eq!(last["capability"], "net:request");
            assert_eq!(last["decision"], "Denied");
            assert_eq!(last["source_label"], label);
            assert_eq!(
                input["agent_sandbox_manifest"]["metadata"]["ifc.file_read_class"].as_str(),
                class
            );
            assert_eq!(last["sink_clearance"], "Public");
            assert!(last["receipt_id"].is_null());
            fs::write(dir.join("root/input"), "offline").unwrap();
            let replay = ReplayArgs {
                trace,
                compare_trace: None,
                mode: ReplayMode::Strict,
                out: Some(dir.join(format!("timing-replay-{case}.json"))),
                fleet_trace: None,
                evidence_trust: Some(authority.trust.clone()),
                witness_trust: None,
                tui_snapshot: None,
            };
            assert_eq!(execute_replay(replay).unwrap(), 0);
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }

    /// An approval sends one exact request once, and both that run and the
    /// refused second one replay with the service gone (kbhh6.65).
    #[test]
    fn sandbox_sends_an_approved_file_once_and_replays_it_offline() {
        use std::io::{Read, Write};

        let dir = directory();
        let (_, authority) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, authority.clone());
        args.emit_evidence_trust = None;
        args.ifc_audit = true;
        fs::write(dir.join("root/input"), "4711").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut policy: serde_json::Value = load_json_file(&args.manifest).unwrap();
        policy["tool_grants"] = serde_json::json!([
            {"tool_name": "js", "capability_tag": "builtin"},
            {"tool_name": "read", "capability_tag": "fs_read"},
            {"tool_name": "network", "capability_tag": "network_egress"}
        ]);
        policy["network_allowlist"] = serde_json::json!([endpoint]);
        write_json_file(&args.manifest, &policy).unwrap();
        fs::write(
            &args.input,
            format!(
                "const body=require('fs').readFileSync('input','utf8');
                 fetch('http://{endpoint}/sink',{{method:'POST',body}});"
            ),
        )
        .unwrap();

        // Refused, and saved for the operator.
        let pending = dir.join("pending.json");
        args.egress.request_out = Some(pending.clone());
        let unapproved = dir.join("refused-first.json");
        args.out = Some(unapproved.clone());
        assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 2);
        assert!(
            execute_agent_sandbox(args.clone())
                .unwrap_err()
                .contains("already exists")
        );
        args.egress.request_out = None;

        let keys = |name: &str| dir.join(name);
        execute_approval(ApprovalArgs::Init {
            signing_key_out: keys("operator.seed"),
            egress_key_out: keys("egress.key"),
        })
        .unwrap();
        let approval = dir.join("approval.json");
        execute_approval(ApprovalArgs::Sign {
            request: pending,
            signing_key: keys("operator.seed"),
            egress_key: keys("egress.key"),
            valid_for_minutes: 5,
            max_uses: 1,
            accept_steering_by: Label::Public,
            out: approval.clone(),
        })
        .unwrap();
        args.egress.approver = Some(
            read_private_evidence_signing_key(&keys("operator.seed"))
                .unwrap()
                .verification_key(),
        );
        args.egress.key_file = Some(keys("egress.key"));
        args.egress.approvals = vec![approval];

        let service = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut received = Vec::new();
            let mut chunk = [0u8; 1024];
            while !received.ends_with(b"4711") {
                let read = stream.read(&mut chunk).unwrap();
                assert_ne!(read, 0, "the request ended before its body");
                received.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            // Dropping the listener here refuses any later connection.
            received
        });
        let sent = dir.join("sent.json");
        args.out = Some(sent.clone());
        assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 0);
        assert!(service.join().unwrap().starts_with(b"POST /sink HTTP/1.1"));
        let report: serde_json::Value = load_json_file(&sent).unwrap();
        let used = report["egress"]["approvals_used"].as_array().unwrap();
        assert_eq!(used.len(), 1);
        let audit = &report["replay"]["replay_input"]["ifc_flow_audit"]["entries"];
        let released = audit
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["decision"] == "Declassified")
            .expect("the release is audited");
        assert_eq!(released["receipt_id"], used[0]);

        let again = dir.join("again.json");
        args.out = Some(again.clone());
        assert_eq!(execute_agent_sandbox(args).unwrap(), 2);
        let report: serde_json::Value = load_json_file(&again).unwrap();
        assert_eq!(report["egress"]["refused"]["reason"], "already_used");

        for trace in [unapproved, sent, again] {
            let replay = ReplayArgs {
                out: Some(trace.with_extension("replay.json")),
                trace,
                compare_trace: None,
                mode: ReplayMode::Strict,
                fleet_trace: None,
                evidence_trust: Some(authority.trust.clone()),
                witness_trust: None,
                tui_snapshot: None,
            };
            assert_eq!(execute_replay(replay).unwrap(), 0);
        }
    }

    #[test]
    fn a_long_text_body_is_shown_as_text_wherever_the_limit_cuts_it() {
        let shown = |body: Vec<u8>| {
            describe_pending_egress(&PendingEgress {
                schema_version: String::new(),
                extension_id: "demo".to_string(),
                request: frankenengine_engine::egress_approval::EgressRequest {
                    method: "POST".to_string(),
                    url: "http://127.0.0.1:9/sink".to_string(),
                    headers: Vec::new(),
                    body: Some(body),
                },
                value_label: Label::Confidential,
                steered_by: Label::Public,
            })
        };
        // Each character has two bytes, and the leading one shifts the cut.
        let text = shown(format!("x{}", "\u{e9}".repeat(40_000)).into_bytes());
        assert!(text.contains("| x\u{e9}\u{e9}"));
        assert!(!text.contains("  hex "));
        assert!(text.contains("NOT SHOWN: the remaining 14466 bytes"));
        // Real binary data is still shown as such.
        assert!(shown(vec![0xff; 70_000]).contains("  hex ffff"));
        assert!(shown(vec![b'a', 0xc3]).contains("  hex 61c3"));
    }

    /// An agent framework reads `report` and the error text, so neither may
    /// carry a credential file. The operator's replay record keeps the exact
    /// values, and strict replay compares them (kbhh6.63).
    #[test]
    fn sandbox_report_withholds_labeled_results_that_strict_replay_compares() {
        const CONTENTS: &str = "k3y-m4terial";
        const READ: &str = "require('fs').readFileSync('input','utf8')";
        let dir = directory();
        let (_, authority) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, authority.clone());
        args.emit_evidence_trust = None;
        let mut policy: serde_json::Value = load_json_file(&args.manifest).unwrap();
        policy["tool_grants"] = serde_json::json!([
            {"tool_name": "js", "capability_tag": "builtin"},
            {"tool_name": "read", "capability_tag": "fs_read"}
        ]);
        fs::write(dir.join("root/input"), CONTENTS).unwrap();
        let trace = args.out.clone().unwrap();
        let replay = ReplayArgs {
            trace: trace.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(dir.join("withheld-replay.json")),
            fleet_trace: None,
            evidence_trust: Some(authority.trust),
            witness_trust: None,
            tui_snapshot: None,
        };
        for (class, label, shown) in [
            (None, "Internal", CONTENTS),
            (Some("credential"), "Secret", "[withheld: labeled secret]"),
        ] {
            if let Some(class) = class {
                policy["metadata"] = serde_json::json!({"ifc.file_read_class": class});
            }
            write_json_file(&args.manifest, &policy).unwrap();

            fs::write(&args.input, format!("{READ};")).unwrap();
            assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 0);
            let mut success: serde_json::Value = load_json_file(&trace).unwrap();
            assert_eq!(success["report"]["completion_label"], label);
            assert_eq!(success["report"]["execution_value"], shown);
            assert_eq!(success["replay"]["execution_value"], CONTENTS);
            // Outside the operator's replay section the contents appear only
            // when the agent may see them.
            let mut agent_facing = success.clone();
            agent_facing["replay"].take();
            assert_eq!(
                agent_facing.to_string().contains(CONTENTS),
                class.is_none(),
                "{agent_facing}"
            );
            assert_eq!(execute_replay(replay.clone()).unwrap(), 0);
            success["report"]["execution_value"] = "something else".into();
            write_json_file(&trace, &success).unwrap();
            assert!(execute_replay(replay.clone()).is_err());

            fs::write(&args.input, format!("throw new Error({READ});")).unwrap();
            assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 2);
            let mut failure: serde_json::Value = load_json_file(&trace).unwrap();
            let text = failure["error"].as_str().unwrap();
            assert!(text.contains(shown), "{text}");
            assert_eq!(text.contains(CONTENTS), class.is_none(), "{text}");
            assert_eq!(failure["classification"], "execution_failed");
            let mut agent_facing = failure.clone();
            agent_facing["replay_input"].take();
            assert_eq!(
                agent_facing.to_string().contains(CONTENTS),
                class.is_none(),
                "{agent_facing}"
            );
            assert!(
                failure["replay_input"]["execution"]["error"]
                    .to_string()
                    .contains(CONTENTS)
            );
            assert_eq!(execute_replay(replay.clone()).unwrap(), 0);
            failure["error"] = "something else".into();
            write_json_file(&trace, &failure).unwrap();
            let error = execute_replay(replay.clone()).unwrap_err();
            assert!(error.contains("error text differs"), "{error}");
        }
    }

    /// A report from the 0.3.0 release build of 093f153d4, before records had
    /// a type for each kind of ending. Its signatures and its record must stay
    /// good; whether it re-executes depends on how the program is lowered today.
    #[test]
    fn a_schema_2_0_failure_report_still_verifies() {
        let saved: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/failed_run_evidence_schema_2_0.json"
        ))
        .unwrap();
        let dir = directory();
        let snapshot = dir.join("trust-2-0.json");
        write_json_file(&snapshot, &saved["trust"]).unwrap();
        let report: ReplayableFailedRunReport =
            serde_json::from_value(saved["report"].clone()).unwrap();
        let mut artifact = report.committed_evidence_chain.clone().unwrap();
        let input = report.replay_input.as_ref().unwrap();
        assert_eq!(artifact.entries[0].schema_version.minor, 0);
        let trust = ReplayEvidenceTrustArgs {
            snapshot,
            expected_digest: saved["report"]["evidence_trust_snapshot_digest"]
                .as_str()
                .unwrap()
                .to_string(),
        };
        authenticate_failed_run_report_evidence(&report, &artifact, input, &trust).unwrap();
        assert!(
            failed_run_evidence_divergences(&artifact, input)
                .unwrap()
                .is_empty()
        );

        // The old rule still catches what it caught.
        artifact.entries[0].chosen_action.action_name = "allow".to_string();
        artifact.entries[0].metadata.remove("interpreter_error");
        assert_eq!(
            failed_run_evidence_divergences(&artifact, input)
                .unwrap()
                .len(),
            2
        );
    }

    /// Both reports were written by the 0.3.0 release.
    #[test]
    fn reports_from_before_schema_2_1_still_replay() {
        let dir = directory();
        let replay = |saved: &serde_json::Value, name: &str| {
            let trace = dir.join(format!("{name}.json"));
            let snapshot = dir.join(format!("{name}-trust.json"));
            write_json_file(&trace, &saved["report"]).unwrap();
            write_json_file(&snapshot, &saved["trust"]).unwrap();
            let out = dir.join(format!("{name}-replay.json"));
            let digest = saved["report"]["evidence_trust_snapshot_digest"].as_str();
            let result = |authenticated: bool, out: Option<PathBuf>| {
                execute_replay(ReplayArgs {
                    trace: trace.clone(),
                    compare_trace: None,
                    mode: ReplayMode::Strict,
                    out,
                    fleet_trace: None,
                    evidence_trust: authenticated.then(|| ReplayEvidenceTrustArgs {
                        snapshot: snapshot.clone(),
                        expected_digest: digest.unwrap().to_string(),
                    }),
                    witness_trust: None,
                    tui_snapshot: None,
                })
            };
            result(true, Some(out.clone()))
                .or_else(|_| result(false, Some(out.clone())))
                .map(|_| load_json_file::<serde_json::Value>(&out).unwrap())
        };
        let failed: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/failed_run_evidence_schema_2_0.json"
        ))
        .unwrap();
        let report = replay(&failed, "failed").unwrap();
        assert_eq!(report["evidence_authenticated"], true);
        assert_eq!(report["failed_execution_content_match"], true);

        let finished: serde_json::Value = serde_json::from_str(include_str!(
            "../../tests/fixtures/run_report_evidence_schema_2_0.json"
        ))
        .unwrap();
        let report = replay(&finished, "finished").unwrap();
        assert_eq!(report["evidence_authenticated"], true);
        assert_eq!(report["unsigned_execution_content_match"], true);
        assert_eq!(report["decisions_match"], true);
        assert_eq!(
            report["earlier_loss_table"],
            serde_json::json!([
                "expected loss of `Quarantine` (millionths): reported 10982000, now 11010000"
            ])
        );

        // Only the losses of other actions may differ, and only in old records.
        let entries = "/report/evidence_chain_artifact/entries/0";
        let mut other_choice = finished.clone();
        let entry = other_choice.pointer_mut(entries).unwrap();
        entry["chosen_action"]["expected_loss_millionths"] = 1.into();
        let error = replay(&other_choice, "other-choice").unwrap_err();
        assert!(error.contains("differs from the reported"), "{error}");
        let mut other_filter = finished.clone();
        let entry = other_filter.pointer_mut(entries).unwrap();
        entry["candidates"][2]["filtered"] = true.into();
        replay(&other_filter, "other-filter").unwrap_err();
        let mut new_record = finished;
        let entry = new_record.pointer_mut(entries).unwrap();
        entry["schema_version"]["minor"] = 1.into();
        let error = replay(&new_record, "new-record").unwrap_err();
        assert!(error.contains("reported 10982000, now 11010000"), "{error}");
    }

    #[test]
    fn sandbox_replays_actual_ifc_checks_and_rejects_an_edited_denial() {
        let dir = directory();
        let (_, authority) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, authority.clone());
        args.ifc_audit = true;
        let mut policy: serde_json::Value = load_json_file(&args.manifest).unwrap();
        policy["tool_grants"] = serde_json::json!([
            {"tool_name": "js", "capability_tag": "builtin"},
            {"tool_name": "read", "capability_tag": "fs_read"},
            {"tool_name": "network", "capability_tag": "network_egress"}
        ]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = listener.local_addr().unwrap();
        policy["network_allowlist"] = serde_json::json!([endpoint]);
        write_json_file(&args.manifest, &policy).unwrap();
        fs::write(dir.join("root/input"), "private test byte").unwrap();
        let mut replay = ReplayArgs {
            trace: args.out.clone().unwrap(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(dir.join("replay.json")),
            fleet_trace: None,
            evidence_trust: Some(authority.trust),
            witness_trust: None,
            tui_snapshot: None,
        };
        fs::write(&args.input, "console.log('public');").unwrap();
        assert_eq!(execute_agent_sandbox(args.clone()).unwrap(), 0);
        let success: serde_json::Value = load_json_file(&replay.trace).unwrap();
        let audit = &success["replay"]["replay_input"]["ifc_flow_audit"];
        assert_eq!(audit["at_capacity"], false);
        assert!(audit["entries"].as_array().unwrap().iter().any(|entry| {
            entry["source_label"] == "Public" && entry["decision"] == "AllowedLattice"
        }));
        assert_eq!(execute_replay(replay.clone()).unwrap(), 0);

        args.emit_evidence_trust = None;
        fs::write(
            &args.input,
            format!(
                "const s=require('fs').readFileSync('input','utf8');\
                 fetch('http://{endpoint}/sink',{{method:'POST',body:s}});"
            ),
        )
        .unwrap();
        assert_eq!(execute_agent_sandbox(args).unwrap(), 2);
        let mut failure: serde_json::Value = load_json_file(&replay.trace).unwrap();
        let input = &mut failure["replay_input"];
        assert_eq!(input["denied_capability"], "net:request:confidentiality");
        let effects = input["execution"]["host_effect_transcript"]
            .as_array()
            .unwrap();
        // The refused request is on record, and nothing was sent.
        assert_eq!(effects.len(), 2);
        assert_eq!(effects[1][0]["kind"], "network_request");
        assert_eq!(effects[1][1]["Err"]["kind"], "denied");
        assert_eq!(effects[0][0]["kind"], "fs_read");
        let expected: FailedExecutionReplayContext =
            serde_json::from_value(input["execution"].clone()).unwrap();
        let mut different = expected.clone();
        different.ir3_hash = ContentHash::compute(b"other compilation");
        different.instructions_executed += 3;
        different.host_effect_transcript.clear();
        assert_eq!(
            failure_prefix_detail(&expected, &different),
            "re-executed failure prefix differs in IR3 hash, instruction count, host effects"
        );
        let audit = &mut input["ifc_flow_audit"];
        assert_eq!(audit["at_capacity"], false);
        let denied = audit["entries"].as_array_mut().unwrap().last_mut().unwrap();
        assert_eq!(denied["capability"], "net:request");
        assert_eq!(denied["decision"], "Denied");
        assert_eq!(denied["sink_clearance"], "Public");
        assert_ne!(denied["source_label"], "Public");
        assert_eq!(execute_replay(replay.clone()).unwrap(), 0);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        denied["source_label"] = "Public".into();
        replay.trace = dir.join("edited-sink.json");
        write_json_file(&replay.trace, &failure).unwrap();
        let error = execute_replay(replay.clone()).expect_err("signature covers labels");
        assert!(error.contains("signed replay input rejected"), "{error}");
        replay.evidence_trust = None;
        let error = execute_replay(replay).expect_err("recompute labels");
        assert!(error.contains("IFC sink checks differ"), "{error}");
    }

    #[test]
    fn sandbox_rejects_aliases_and_exposed_keys_before_a_guest_write() {
        use std::os::unix::fs::symlink;
        let dir = directory();
        let (init, authority) = initialize(&dir);
        let args = sandbox_fixture(&dir, authority.clone());
        let key = fs::read(&init.key_out).expect("original key");
        let trust = fs::read(&init.trust_out).expect("original trust");
        let reject = |attempt: AgentSandboxArgs, reason: &str| {
            let error = execute_agent_sandbox(attempt).expect_err("refuse before guest");
            assert!(error.contains(reason), "{error}");
            assert!(!dir.join("root/effect").exists());
            assert!(!dir.join("report.json").exists());
            assert!(!dir.join("export.json").exists());
            assert!(fs::read(&init.key_out).expect("key retained") == key);
            assert_eq!(fs::read(&init.trust_out).expect("trust retained"), trust);
        };
        let alias = dir.join("alias");
        symlink(&init.key_out, &alias).expect("key alias");
        reject(
            AgentSandboxArgs {
                evidence_authority: None,
                emit_evidence_trust: args.out.clone(),
                ..args.clone()
            },
            "conflicts with --out",
        );
        for path in [
            alias,
            init.trust_out.clone(),
            args.input.clone(),
            args.manifest.clone(),
            dir.join("export.json"),
        ] {
            reject(
                AgentSandboxArgs {
                    out: Some(path),
                    ..args.clone()
                },
                "conflicts",
            );
        }
        let linked_root = dir.join("linked-root");
        symlink(dir.join("root"), &linked_root).expect("root alias");
        reject(
            AgentSandboxArgs {
                out: Some(linked_root.join("trace")),
                ..args.clone()
            },
            "host_io_root",
        );
        reject(
            AgentSandboxArgs {
                input: dir.join("same-directory.js"),
                ..args.clone()
            },
            "source directory",
        );
        reject(
            AgentSandboxArgs {
                certificate_out: Some(dir.clone()),
                ..args.clone()
            },
            "certificate bundle",
        );
        let mut wrong = authority.clone();
        wrong.trust.expected_digest = "00".repeat(32);
        reject(
            AgentSandboxArgs {
                evidence_authority: Some(wrong),
                ..args.clone()
            },
            "independent pin",
        );
        let mut changed = authority.clone();
        changed.key_file = dir.join("wrong.seed");
        write_private(&changed.key_file, &[0x62; 32]);
        reject(
            AgentSandboxArgs {
                evidence_authority: Some(changed),
                ..args.clone()
            },
            "not registered",
        );
        let mut exposed = authority;
        exposed.key_file = dir.join("root/private.seed");
        reject(
            AgentSandboxArgs {
                evidence_authority: Some(exposed),
                ..args.clone()
            },
            "host_io_root",
        );
        fs::hard_link(&init.key_out, dir.join("second-name")).expect("alias");
        reject(args, "hard links");
    }

    #[test]
    fn sandbox_rotates_the_signer_for_both_committed_outcomes_and_rejects_stale_signatures() {
        let dir = directory();
        let (_, initial) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, initial.clone());
        let report = args.out.clone().expect("report");
        let export = args.emit_evidence_trust.clone().expect("export path");
        let snapshot: EvidenceTrustSnapshot =
            load_json_file(&initial.trust.snapshot).expect("snapshot");
        let successor = RuntimeEvidenceAuthority::from_signing_key(
            &initial.producer_id,
            SigningKey::from_bytes([0x64; 32]).expect("test key"),
            SecurityEpoch::from_raw(8),
            2,
            Some(snapshot.identities[0].key_provenance.key_id.clone()),
        )
        .expect("successor");
        let rotated = EvidenceTrustSnapshot::from_runtime_identities(
            SecurityEpoch::from_raw(8),
            [
                snapshot.identities[0].clone(),
                successor.verification_identity(),
            ],
        )
        .expect("rotated snapshot");
        let mut active = initial.clone();
        active.trust.snapshot = dir.join("rotated.json");
        active.trust.expected_digest = rotated.canonical_digest().expect("pin").to_hex();
        write_json_file(&active.trust.snapshot, &rotated).expect("write rotation");
        args.evidence_authority = Some(active.clone());
        let error = execute_agent_sandbox(args.clone()).expect_err("retired predecessor");
        assert!(error.contains("retired at successor activation"), "{error}");
        assert!(!dir.join("root/effect").exists());
        assert!(!report.exists() && !export.exists());
        active.key_file = dir.join("new.seed");
        write_private(&active.key_file, &[0x64; 32]);
        args.evidence_authority = Some(active.clone());
        let replay = ReplayArgs {
            trace: report.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(dir.join("replay.json")),
            fleet_trace: None,
            evidence_trust: Some(active.trust.clone()),
            witness_trust: None,
            tui_snapshot: None,
        };
        assert_eq!(
            execute_agent_sandbox(args.clone()).expect("signed write"),
            0
        );
        let success: serde_json::Value = load_json_file(&report).expect("report");
        assert_eq!(
            success["evidence_trust_snapshot_digest"],
            active.trust.expected_digest
        );
        assert_eq!(success["replay"]["replay_input"]["policy_epoch"], 8);
        assert_eq!(
            load_json_file::<EvidenceTrustSnapshot>(&export).expect("registry"),
            rotated
        );
        let receiver = dir.join("root/effect");
        assert_eq!(fs::read(&receiver).expect("write"), b"ran");
        fs::write(&receiver, "sentinel").expect("reset receiver");
        assert_eq!(execute_replay(replay.clone()).expect("strict success"), 0);
        assert_eq!(fs::read(&receiver).expect("no repeat write"), b"sentinel");
        let reject_edit = |edited: &serde_json::Value, reason: &str| {
            let trace = dir.join("edited.json");
            write_json_file(&trace, edited).expect("edited copy");
            let error = execute_replay(ReplayArgs {
                trace,
                ..replay.clone()
            })
            .expect_err("reject inconsistent sandbox report");
            assert!(error.contains(reason), "{error}");
        };
        let mut missing = success.clone();
        missing["replay"]
            .as_object_mut()
            .expect("replay")
            .remove("dropped_console_entries");
        reject_edit(&missing, "explicit outer dropped_console_entries");
        let mut mixed = success.clone();
        mixed["replay_input"] = serde_json::json!({});
        reject_edit(&mixed, "conflicting failure fields");
        let mut mixed = success.clone();
        mixed["replay"]["replay_input"]["execution"] = serde_json::json!({"error":"failure"});
        reject_edit(&mixed, "conflicting failure fields");
        let duplicate = dir.join("duplicate.json");
        let original = fs::read_to_string(&report).expect("original report");
        fs::write(&duplicate, original.replacen('{', r#"{"replay":null,"#, 1)).expect("duplicate");
        let error = execute_replay(ReplayArgs {
            trace: duplicate,
            ..replay.clone()
        })
        .expect_err("duplicate cannot be discarded before authentication");
        assert!(error.contains("duplicate replay JSON field"), "{error}");
        let stale_trust = ReplayArgs {
            evidence_trust: Some(initial.trust),
            ..replay.clone()
        };
        assert!(execute_replay(stale_trust).is_err());

        args.instruction_budget = Some(1);
        args.emit_evidence_trust = None;
        assert_eq!(
            execute_agent_sandbox(args).expect("signed budget failure"),
            2
        );
        let mut failure: serde_json::Value = load_json_file(&report).expect("failure");
        assert_eq!(
            failure["evidence_trust_snapshot_digest"],
            active.trust.expected_digest
        );
        assert_eq!(failure["replay_input"]["policy_epoch"], 8);
        assert_eq!(
            failure["replay_input"]["execution"]["error"]["BudgetExhausted"]["budget"],
            1
        );
        assert_eq!(execute_replay(replay.clone()).expect("strict failure"), 0);
        let mut edited = failure.clone();
        edited["exit_code"] = serde_json::json!(0);
        reject_edit(&edited, "exit_code 2");
        for field in ["classification", "outcome", "error"] {
            let mut missing = failure.clone();
            missing.as_object_mut().expect("failure").remove(field);
            reject_edit(&missing, "requires terminal");
        }
        edited = failure.clone();
        edited["evidence_chain_next_sequence"] = serde_json::json!(0);
        reject_edit(&edited, "sequence differs");
        edited = failure.clone();
        edited["error"] = serde_json::json!("success");
        reject_edit(&edited, "error text differs");
        edited = failure.clone();
        edited["console_output"] = serde_json::json!([]);
        reject_edit(&edited, "conflicting replay material");
        edited = failure.clone();
        edited["replay_input"]["execution"]
            .as_object_mut()
            .expect("execution")
            .remove("dropped_console_entries");
        reject_edit(&edited, "dropped_console_entries");
        failure["replay_input_signature"] = success["replay"]["replay_input_signature"].clone();
        write_json_file(&report, &failure).expect("swap signature");
        let error = execute_replay(replay).expect_err("wrong signed input");
        assert!(error.contains("signed replay input"), "{error}");
        assert_eq!(
            fs::read(&receiver).expect("receiver unchanged"),
            b"sentinel"
        );
    }

    #[test]
    fn sandbox_replay_distinguishes_disabled_capture_from_silence() {
        let dir = directory();
        let (_, authority) = initialize(&dir);
        let mut args = sandbox_fixture(&dir, authority.clone());
        fs::write(&args.input, "console.log('lost');").expect("logging program");
        // Zero disables capture in the engine. Public CLI limits remain positive.
        args.overrides.max_console_entries = Some(0);
        let trace = args.out.clone().expect("signed report");
        assert_eq!(execute_agent_sandbox(args).expect("disabled capture"), 0);
        let mut report: serde_json::Value = load_json_file(&trace).expect("success");
        let outer = &mut report["replay"];
        assert_eq!(outer["console_output"], serde_json::json!([]));
        assert_eq!(outer["dropped_console_entries"], 1);
        let signed = &mut outer["replay_input"]["unsigned_execution_content"];
        assert_eq!(signed["dropped_console_entries"], 1);
        let replay = ReplayArgs {
            trace: trace.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: None,
            fleet_trace: None,
            evidence_trust: Some(authority.trust),
            witness_trust: None,
            tui_snapshot: None,
        };
        assert_eq!(
            execute_replay(replay.clone()).expect("replay recorded loss"),
            0
        );
        signed
            .as_object_mut()
            .expect("content")
            .remove("dropped_console_entries");
        outer["dropped_console_entries"] = serde_json::json!(0);
        write_json_file(&trace, &report).expect("edited count");
        let error = execute_replay(replay).expect_err("cannot conceal dropped entries");
        assert!(error.contains("signed replay input"), "{error}");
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
        fs::hard_link(&regular, dir.join("second-name")).expect("hard link fixture");
        let error = read_private_evidence_signing_key(&regular).expect_err("ambiguous key");
        assert!(error.contains("exactly one link"));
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

fn certificate_output_paths(directory: &Path) -> [PathBuf; 6] {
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
}

/// Resolve symlinks, hard links and missing output directories before opening
/// private inputs, creating state or executing any guest code.
fn resolve_distinct_files(
    files: Vec<(&'static str, &Path)>,
) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let mut resolved: Vec<(&str, PathBuf)> = Vec::with_capacity(files.len());
    for (flag, path) in files {
        let identity = resolve_run_profile_path(path, flag)?;
        for (other_flag, other) in &resolved {
            if identity.starts_with(other)
                || other.starts_with(&identity)
                || run_profile_paths_alias(&identity, other).map_err(|error| {
                    format!("failed to compare {flag} with {other_flag}: {error}")
                })?
            {
                return Err(format!("{flag} conflicts with {other_flag}"));
            }
        }
        resolved.push((flag, identity));
    }
    Ok(resolved)
}

/// Read-only inputs (for example a trace compared with itself) may coincide.
fn validate_separate_output(
    output_flag: &str,
    output: &Path,
    protected: &[(&str, &Path)],
) -> Result<(), String> {
    let destination = resolve_run_profile_path(output, output_flag)?;
    for &(flag, path) in protected {
        let identity = resolve_run_profile_path(path, flag)?;
        if run_profile_paths_alias(&destination, &identity)
            .map_err(|error| format!("failed to compare {output_flag} with {flag}: {error}"))?
        {
            return Err(format!(
                "{output_flag} destination `{}` conflicts with {flag} path `{}`; choose a separate file",
                output.display(),
                path.display()
            ));
        }
    }
    Ok(())
}

fn validate_run_paths(args: &RunArgs) -> Result<(), String> {
    if args.emit_profile.is_none()
        && args.evidence_authority.is_none()
        && args.emit_evidence_trust.is_none()
    {
        return Ok(());
    }
    let explain = resolve_run_explain_path(args);
    let certificate_paths = args
        .certificate_out
        .as_deref()
        .map(certificate_output_paths);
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
    if let Some(profile) = args.emit_profile.as_deref() {
        validate_separate_output("--emit-profile", profile, &protected)?;
    }
    if args.evidence_authority.is_some() || args.emit_evidence_trust.is_some() {
        resolve_distinct_files(protected)?;
        if let (Some(authority), Some(directory)) =
            (&args.evidence_authority, &args.certificate_out)
        {
            let bundle = resolve_run_profile_path(directory, "--certificate-out")?;
            let key = resolve_run_profile_path(&authority.key_file, "--evidence-key-file")?;
            if resolved_path_within(&key, &bundle)? {
                return Err(
                    "private evidence key must be outside the certificate bundle".to_string(),
                );
            }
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
            "failed to resolve {flag} path `{}`: {error}",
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

/// Component comparison alone misses existing directory aliases (for example
/// different casing on a case-insensitive filesystem), even for a new file.
fn resolved_path_within(path: &Path, root: &Path) -> Result<bool, String> {
    if path.starts_with(root) {
        return Ok(true);
    }
    for ancestor in path.ancestors() {
        if run_profile_paths_alias(ancestor, root)
            .map_err(|error| format!("failed to check evidence directory: {error}"))?
        {
            return Ok(true);
        }
    }
    Ok(false)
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

// A replay may run in a different working directory. Pin the directory
// used to resolve the entry and its relative imports *before* reading it.
// Keep the final component: following a file symlink here would silently
// move the default module root to the target's parent. Library callers
// with virtual source labels and ordinary script runs stay independent
// of the filesystem's idea of a module name.
fn anchor_run_module_paths(args: &mut RunArgs) -> Result<(), String> {
    if !args.commonjs_entry && args.parse_goal != ParseGoal::Module {
        return Ok(());
    }
    if args.input.is_relative()
        && let Some(file) = args.input.file_name()
    {
        let parent = args
            .input
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = parent.canonicalize().map_err(|error| {
            format!(
                "failed to resolve source directory `{}`: {error}",
                parent.display()
            )
        })?;
        args.input = dir.join(file);
    }
    path_to_str(&args.input)?;
    if let Some(root) = args.module_root.as_mut() {
        if root.is_relative() {
            // Leave directory validation and containment to the orchestrator.
            *root = std::path::absolute(&*root).map_err(|error| {
                format!(
                    "failed to resolve module root `{}`: {error}",
                    root.display()
                )
            })?;
        }
        path_to_str(root)?;
    }
    Ok(())
}

/// Use one authority for the execution chain and its detached replay input.
/// A rotated key needs the full pinned lineage even when no export is requested.
fn new_cli_orchestrator(
    config: OrchestratorConfig,
    runtime: RuntimeConfig,
    configured: Option<&LoadedRunEvidenceAuthority>,
    producer_prefix: &str,
    source_hash: &ContentHash,
    ambient_authority: AmbientAuthorityGrant,
) -> Result<(ExecutionOrchestrator, RuntimeEvidenceAuthority), String> {
    let authority = if let Some(configured) = configured {
        configured.authority.clone()
    } else {
        RuntimeEvidenceAuthority::generate_runtime_owned(
            fresh_runtime_evidence_producer_id(producer_prefix, &source_hash.to_hex())?,
            config.epoch,
            1,
            None,
        )
        .map_err(|error| format!("failed to initialize runtime evidence authority: {error}"))?
    };
    let orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_authority_and_identities(
        config,
        runtime,
        ambient_authority,
        authority.clone(),
        configured.map_or(&[], |configured| configured.snapshot.identities.as_slice()),
    )
    .map_err(|error| format!("failed to initialize execution orchestrator: {error}"))?;
    Ok((orchestrator, authority))
}

fn admitted_package_id(decision: Option<&PackageDecision>) -> Option<String> {
    decision
        .and_then(|decision| decision.admission.as_ref().ok())
        .map(|package| package.package_id().to_string())
}

fn execute_run(mut args: RunArgs) -> Result<i32, String> {
    validate_run_paths(&args)?;
    if let Some(root) = args.package.root()? {
        args.module_root = Some(root);
    }
    // A contract names the input as the operator does.
    let contract_input = args.input.display().to_string();
    anchor_run_module_paths(&mut args)?;
    let configured_evidence = args
        .evidence_authority
        .as_ref()
        .map(load_configured_run_evidence_authority)
        .transpose()?;
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let decision = args.package.decide(&args.input, &source)?;
    let refused = decision
        .as_ref()
        .is_some_and(|decision| decision.admission.is_err());
    if args.extension_id.is_empty()
        && let Some(name) = decision.as_ref().and_then(|decision| decision.name.clone())
    {
        args.extension_id = name;
    }
    let source_hash = ContentHash::compute(source.as_bytes());
    let bound_contract = load_and_bind_data_contract(&args, &contract_input, &source_hash)?;
    let data_contract = bound_contract.as_ref().map(|(_, binding)| binding.clone());

    let source_label = args.input.display().to_string();
    // bd-fqlfw.8.4: classify every construct of the run source against the
    // analyzed explicit-flow subset before execution consumes it; the E8
    // refusal ledger derives from this scan (unanalyzed construct =>
    // uncertified with span provenance, never a silent non-use claim).
    let e8_scan: Option<E8AnalyzedSubsetScan> = bound_contract
        .as_ref()
        .filter(|_| !refused)
        .map(|_| scan_source(&source, &source_label, args.parse_goal));
    let loaded_witness = args
        .witness
        .as_ref()
        .map(|path| load_json_file::<CapabilityWitness>(path))
        .transpose()?;
    let mut capabilities: Vec<String> = args
        .granted_capabilities()
        .iter()
        .map(ToString::to_string)
        .collect();
    let package_id = admitted_package_id(decision.as_ref());
    if let Some(Ok(package)) = decision.as_ref().map(|decision| &decision.admission) {
        capabilities.retain(|capability| package.declares(capability));
    }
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
        metadata: args.overrides.run_metadata(),
    };
    let policy_id = OrchestratorConfig::default().policy_id;
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal: args.parse_goal,
        commonjs_entry: args.commonjs_entry,
        auto_size_register_window: true,
        trace_id_prefix: "frankenctl-run".to_string(),
        parser_options: args.overrides.parser_options(),
        witness_mode: args.witness_mode,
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
    // Before the orchestrator, so that it outlives it: see
    // `calls::AdmissionWatch`.
    let call_session = args
        .calls
        .as_ref()
        .map(|calls| calls.open(&args, &package))
        .transpose()?;
    let (mut orchestrator, evidence_authority) = new_cli_orchestrator(
        orchestrator_config,
        run_runtime_config(args.instruction_budget, &args.overrides),
        configured_evidence.as_ref(),
        "frankenctl.run",
        &source_hash,
        args.overrides.ambient_authority(),
    )?;
    args.overrides
        .give_program_arguments(&mut orchestrator, &source_label);
    if !args.environment.is_empty() || args.overrides.allow_random {
        let mut provider: Arc<dyn HostIoProvider> = Arc::new(ReportHostIo::recording_denials());
        if args.overrides.allow_random {
            provider = Arc::new(EntropyHostIo::with_provider(provider));
        }
        if !args.environment.is_empty() {
            let values = args.environment.clone();
            provider = EnvironmentSnapshotHostIo::with_provider(values, provider)
                .map(Arc::new)
                .map_err(|error| format!("--env: {error}"))?;
        }
        orchestrator
            .set_host_io_with_journal(provider, Arc::new(InMemoryHostEffectJournal::recording()));
    }
    if args.emit_profile.is_some() {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if args.safe_mode {
        orchestrator.set_safe_mode(true);
    }
    package::install_admission(
        &mut orchestrator,
        args.state_db.as_deref(),
        decision.as_ref(),
        true,
    )?;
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
    if let Some(session) = &call_session {
        orchestrator.set_call_session(Arc::clone(session));
    }
    let (execution, json_parse_probe) =
        JsonParseProbe::measure(args.json_parse_mode, || orchestrator.execute(&package));
    let result = match execution {
        Ok(result) => result,
        Err(error) => {
            let failed_ctx = FailedRunEmitContext {
                input: &args.input,
                out: args.out.as_deref(),
                parse_goal: args.parse_goal,
                instruction_budget: args.instruction_budget,
                parser_max_token_count: args.parser_max_token_count,
                overrides: args.overrides.clone(),
                commonjs_entry: args.commonjs_entry,
                profile_execution: args.emit_profile.is_some(),
                json_parse_probe,
                ifc_audit: false,
                safe_mode: args.safe_mode,
                witness_mode: args.witness_mode,
                emit_evidence_trust: args.emit_evidence_trust.as_deref(),
                package: &package,
                package_id: package_id.as_deref(),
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
                egress: None,
                calls: call_session.as_deref(),
            };
            let emitted = if let Some(rejection) = lowering_rejection(&error) {
                emit_lowering_rejection("run", &failed_ctx, &mut orchestrator, &error, rejection)
            } else {
                emit_orchestration_failure(
                    "run",
                    &args.input,
                    args.out.as_deref(),
                    &mut orchestrator,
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
    let trusted_runtime_prepared_key = orchestrator.evidence_prepared_verification_key();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_artifact = EvidenceChainArtifactRef {
        entries: &result.evidence_entries,
        receipt: &result.evidence_chain_receipt,
    };
    evidence_chain_artifact
        .verify_genesis_with_prepared_key(
            &trusted_runtime_identity,
            &trusted_runtime_prepared_key,
            &evidence_ledger_id,
            &result.trace_id,
        )
        .map_err(|error| {
            format!("generated run evidence chain failed exact verification: {error}")
        })?;
    let evidence_trust_snapshot_digest = export_run_evidence_trust_snapshot(
        args.emit_evidence_trust.as_deref(),
        configured_evidence.as_ref(),
        result.epoch,
        trusted_runtime_identity,
    )?;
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
            let mut granted = args.granted_capabilities();
            granted.retain(|capability| package.capabilities.contains(&capability.to_string()));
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
                configured_evidence
                    .as_ref()
                    .and_then(LoadedRunEvidenceAuthority::certificate_authority),
            )?)
        }
        (Some(_), None) => {
            return Err("--certificate-out requires --data-contract <contract.json>".to_string());
        }
        _ => None,
    };

    // The certificate is the final consumer of the live orchestrator. Release
    // its ledger before assembling the signed replay input and JSON report.
    drop(orchestrator);
    let ir4_witness_hash = result.ir4_witness.content_hash().to_hex();
    let unsigned_execution_content = UnsignedExecutionContent {
        ir4_witness_hash: ir4_witness_hash.clone(),
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        program_exit_code: result.exit_code,
    };
    let replay_input = RunReplayInput {
        source: package.source.clone(),
        source_label: source_label.clone(),
        extension_id: package.extension_id.clone(),
        package_id,
        parse_goal: args.parse_goal.as_str().to_string(),
        policy_id: policy_id.clone(),
        policy_epoch: result.epoch.as_u64(),
        cell_close_budget_ms: replay_cell_close_budget_ms,
        capabilities: Some(package.capabilities.clone()),
        capability_witness: loaded_witness,
        data_contract_ingress,
        agent_sandbox_manifest: None,
        egress: None,
        calls: call_session.as_deref().map(CallSession::log),
        instruction_budget: args.instruction_budget,
        clock_epoch_ms: resolved_clock_epoch_ms,
        parser_max_token_count: args.parser_max_token_count,
        overrides: args.overrides.clone(),
        commonjs_entry: args.commonjs_entry,
        profile_execution: args.emit_profile.is_some(),
        json_parse_probe,
        ifc_flow_audit: None,
        safe_mode: args.safe_mode,
        witness_mode: args.witness_mode,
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
        build: build_identity(),
        extension_id: result.extension_id.clone(),
        package: PackageStatus::of(decision.as_ref()),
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
        guardplane_hook_scope: result.guardplane_hook_scope().map(str::to_string),
        execution_value: result.execution_value.clone(),
        expected_loss_millionths: result.expected_loss_millionths,
        instructions_executed: result.instructions_executed,
        evidence_entries: result.evidence_entries.len(),
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact,
        evidence_trust_snapshot_digest,
        ir4_witness_hash,
        ir4_witness: result.ir4_witness.clone(),
        replay_input,
        replay_input_signature,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        program_exit_code: result.exit_code,
        calls: call_session.as_deref().map(CallSession::chain),
        observability_mode: default_capture_observability_mode(),
    };

    let output_bytes = encode_json_value(&output, "frankenctl run output")?;
    if let Some(path) = explain_bundle_path.as_ref() {
        let bundle = build_run_explain_bundle(&args, &result, &output, source_hash, &output_bytes)?;
        write_json_file(path, &bundle)?;
    }

    if let Some(path) = args.out.as_ref() {
        write_bytes_file(path, &output_bytes)?;
    }
    if call_session.is_none() {
        write_json_bytes_stdout(&output_bytes)?;
    }

    // Canonical CLI exit disposition shared with `agent-sandbox` (M1-S2,
    // bd-rc-2026-12-14-bridge-kbhh6.3): emit the full signed report for
    // strict replay, then exit with code 3 whenever an in-flight guardplane
    // hook requested a non-allow containment action.
    if let Some(notice) = guard_stop_notice(&result.evidence_entries) {
        eprintln!("{notice}");
    }
    Ok(CliExitDisposition::from_evidence_entries(&result.evidence_entries).exit_code())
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
            tui_snapshot: None,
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
    fn json_parse_control_rejects_conflicting_or_ambiguous_modes() {
        let run = [
            "--input",
            "guest.js",
            "--extension-id",
            "json",
            "--json-parse-mode",
        ];
        for suffix in [
            &["other"][..],
            &["eager", "--json-parse-mode", "watched"],
            &["watched", "--emit-profile", "unsigned.json"],
        ] {
            let args = run
                .into_iter()
                .chain(suffix.iter().copied())
                .map(String::from)
                .collect::<Vec<_>>();
            assert!(parse_run_command(&args).is_err());
        }
    }

    #[test]
    fn json_parse_path_is_signed_and_rechecked_after_success_and_failure() {
        let body = "const t=JSON.stringify({v:1,pad:'q'.repeat(1024)});\
            const a=JSON.parse(t);const b=JSON.parse(t);a.v=2;console.log(a!==b,a.v,b.v);";
        for (ending, exit) in [("", 0), ("throw 'after parse';", 2)] {
            let mut observed = None;
            for mode in [JsonParseMode::Eager, JsonParseMode::Watched] {
                let mut fixture = fixture(&format!("{body}{ending}"), "script");
                fixture.args.emit_profile = None;
                fixture.args.json_parse_mode = Some(mode);
                assert_eq!(execute_run(fixture.args.clone()).expect("execute"), exit);
                let mut report: serde_json::Value =
                    load_json_file(&fixture.report).expect("report");
                let input = &report["replay_input"];
                let probe: JsonParseProbe =
                    serde_json::from_value(input["json_parse_probe"].clone()).expect("counters");
                assert_eq!(probe.mode, mode);
                assert_eq!((probe.calls, probe.container_attempts), (2, 2));
                assert_eq!(
                    probe.copied_trees,
                    u64::from(mode == JsonParseMode::Watched)
                );
                let content = if exit == 0 {
                    &input["unsigned_execution_content"]
                } else {
                    &input["execution"]
                };
                assert_eq!(content["console_output"][0]["message"], "true 2 1");
                if let Some(expected) = observed.replace(content.clone()) {
                    assert_eq!(&expected, content);
                }
                let mut replay = replay_args(&fixture);
                assert_eq!(execute_replay(replay.clone()).expect("strict replay"), 0);
                report["replay_input"]["json_parse_probe"]["copied_trees"] = 99.into();
                let edited = fixture.directory.join("edited-count.json");
                write_json_file(&edited, &report).expect("alter counters");
                replay.trace = edited;
                let error = execute_replay(replay.clone()).expect_err("authenticated counters");
                assert!(error.contains("signed replay input"), "{error}");
                replay.evidence_trust = None;
                let error = execute_replay(replay).expect_err("strict recomputation");
                assert!(error.contains("JSON parse path counts differ"), "{error}");
            }
        }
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
    fn run_profile_reports_gc_pauses_outside_the_signed_replay() {
        let mut fixture = fixture(
            "let sum = 0; for (let i = 0; i < 1500; i++) { const row = { n: i }; sum += row.n; } console.log(sum);",
            "script",
        );
        fixture.args.overrides.max_heap_objects = Some(512);
        assert_eq!(execute_run(fixture.args.clone()).unwrap(), 0);
        let report: serde_json::Value = load_json_file(&fixture.report).unwrap();
        let profile: serde_json::Value = load_json_file(&fixture.profile).unwrap();
        assert_eq!(report["console_output"][0]["message"], "1124250");
        let memory = &profile["profile"]["memory_stats"];
        assert!(memory["objects_allocated"].as_u64().unwrap() >= 1500);
        let cycles = memory["gc_cycles"].as_u64().unwrap();
        let total = memory["gc_time_ns"].as_u64().unwrap();
        let longest = memory["max_gc_pause_ns"].as_u64().unwrap();
        assert!(cycles >= 2 && longest > 0);
        assert!((longest..=longest.saturating_mul(cycles)).contains(&total));
        assert!(!report.to_string().contains("max_gc_pause_ns"));
        assert_eq!(execute_replay(replay_args(&fixture)).unwrap(), 0);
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
        assert!(!defaults.safe_mode);
        incomplete.push("--emit-profile".to_string());
        assert!(parse_run_command(&incomplete).is_err());
    }

    #[test]
    fn run_safe_mode_executes_identically_and_authenticates_replay_mode() {
        let mut fixture = fixture(
            "let s = 0; for (let i = 0; i < 50; i++) { s = s + i; } console.log(s);",
            "script",
        );
        fixture.args.emit_profile = None;
        fixture.args.safe_mode = true;
        assert_eq!(execute_run(fixture.args.clone()).unwrap(), 0);
        let report: serde_json::Value = load_json_file(&fixture.report).unwrap();
        assert_eq!(report["console_output"][0]["message"], "1225");
        assert_eq!(report["replay_input"]["safe_mode"], true);
        assert!(report["replay_input"].get("profile_execution").is_none());
        assert_eq!(execute_replay(replay_args(&fixture)).unwrap(), 0);

        // Tampering safe_mode inside the signed replay_input must fail closed.
        let mut tampered_report = report;
        tampered_report["replay_input"]["safe_mode"] = false.into();
        let tampered_path = fixture.directory.join("tampered-safe-mode.json");
        write_json_file(&tampered_path, &tampered_report).unwrap();
        let mut replay = replay_args(&fixture);
        replay.trace = tampered_path;
        let error = execute_replay(replay).expect_err("safe_mode must be authenticated");
        assert!(error.contains("signed replay input rejected"), "{error}");

        // CLI parser recognizes --safe-mode cleanly.
        let CommandSpec::Run(parsed) = parse_run_command(&[
            "--input".to_string(),
            "program.js".to_string(),
            "--extension-id".to_string(),
            "safe-mode-cli-test".to_string(),
            "--safe-mode".to_string(),
        ])
        .unwrap() else {
            panic!("safe-mode run args must parse");
        };
        assert!(parsed.safe_mode);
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
            validate_run_paths(&fixture.args).unwrap();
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
        validate_run_paths(&fixture.args).unwrap();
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
        validate_run_paths(&fixture.args).unwrap();

        let cycle = fixture.directory.join("cycle");
        symlink("cycle", &cycle).unwrap();
        fixture.args.emit_profile = Some(cycle);
        let error = execute_run(fixture.args.clone()).unwrap_err();
        assert!(error.contains("too many symbolic links"), "{error}");
        assert!(!fixture.report.exists());
        assert!(!fixture.trust.exists());
        fixture.args.emit_profile = None;
        validate_run_paths(&fixture.args).unwrap();
    }
}

fn load_and_bind_data_contract(
    args: &RunArgs,
    input_path: &str,
    source_hash: &ContentHash,
) -> Result<Option<(DataContract, DataContractRunBinding)>, String> {
    let Some(path) = args.data_contract.as_ref() else {
        return Ok(None);
    };
    let contract: DataContract = load_json_file(path)?;
    let binding = contract
        .bind_to_run(
            &args.extension_id,
            input_path,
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
        exit_code: result.exit_code,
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
        signed_by: if explicit_certificate_authority.is_some() {
            CertificateSigner::ConfiguredIdentity
        } else {
            CertificateSigner::OneTimeKey
        },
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
struct AgentSandboxCommandOutput<'a> {
    schema_version: String,
    build: BuildIdentity,
    package: PackageStatus,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    egress: Option<EgressOutput>,
    evidence_chain_instance_id: String,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    evidence_chain_artifact: EvidenceChainArtifactRef<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    evidence_trust_snapshot_digest: Option<String>,
    /// Signed execution material consumed by `replay run`, without reopening
    /// the sandbox's filesystem root or performing live host effects.
    replay: ReplayableRunReport<EvidenceChainArtifactRef<'a>>,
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

/// Resolve aliases before interpreting any file (including the manifest) as
/// public data. Keep the resolved trust and output paths for the root check.
fn sandbox_evidence_paths(args: &AgentSandboxArgs) -> Result<Vec<(&'static str, PathBuf)>, String> {
    let mut files = Vec::new();
    if let Some(authority) = &args.evidence_authority {
        files.push(("--evidence-key-file", authority.key_file.as_path()));
        files.push(("--trust-snapshot", authority.trust.snapshot.as_path()));
    }
    if let Some(path) = args.out.as_deref() {
        files.push(("--out", path));
    }
    if let Some(path) = args.emit_evidence_trust.as_deref() {
        files.push(("--emit-evidence-trust", path));
    }
    if let Some(path) = args.egress.request_out.as_deref() {
        files.push(("--egress-request-out", path));
    }
    if let Some(path) = args.egress.key_file.as_deref() {
        files.push(("--egress-key", path));
    }
    files.extend(
        args.egress
            .approvals
            .iter()
            .map(|path| ("--egress-approval", path.as_path())),
    );
    let certificate_paths = args
        .certificate_out
        .as_deref()
        .map(certificate_output_paths);
    if let Some(paths) = &certificate_paths {
        files.extend(
            paths
                .iter()
                .map(|path| ("--certificate-out", path.as_path())),
        );
    }
    let protected_count = files.len();
    files.push(("--manifest", &args.manifest));
    files.push(("--input", &args.input));
    if let Some(path) = args.data_contract.as_deref() {
        files.push(("--data-contract", path));
    }

    let mut resolved = resolve_distinct_files(files)?;
    resolved.truncate(protected_count);
    Ok(resolved)
}

fn validate_sandbox_evidence_roots(
    args: &AgentSandboxArgs,
    manifest: &AgentSandboxManifest,
    protected: &[(&str, PathBuf)],
) -> Result<(), String> {
    // Match module_root_for_execution: imports resolve against the entry's
    // parent, even for an entry that is itself a symlink.
    let parent = args
        .input
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let module_root = resolve_run_profile_path(parent, "--input")?;
    let host_root = manifest
        .host_io_root
        .as_deref()
        .map(|path| resolve_run_profile_path(Path::new(path), "host_io_root"))
        .transpose()?;
    let bundle = args
        .certificate_out
        .as_deref()
        .map(|path| resolve_run_profile_path(path, "--certificate-out"))
        .transpose()?;
    for &(flag, ref path) in protected {
        if let Some(root) = &host_root
            && resolved_path_within(path, root)?
        {
            return Err(format!("{flag} must be outside host_io_root"));
        }
        if matches!(flag, "--evidence-key-file" | "--egress-key")
            && (resolved_path_within(path, &module_root)?
                || bundle
                    .as_ref()
                    .map(|dir| resolved_path_within(path, dir))
                    .transpose()?
                    .unwrap_or(false))
        {
            return Err(format!(
                "{flag} is private and must be outside the source directory and certificate bundle"
            ));
        }
        // A second name in the guest tree would bypass path containment.
        match fs::metadata(path) {
            Ok(metadata) => {
                if !metadata.is_file() {
                    return Err(format!("{flag} must be a regular file"));
                }
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
                    return Err(format!("{flag} must not have hard links"));
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(format!("cannot inspect {flag}: {error}")),
        }
    }
    Ok(())
}

/// `frankenctl agent-sandbox` (bd-fqlfw.8.5, E8.T5): execute agent-generated
/// code under the manifest's tool authority, with the guardplane armed as a
/// behavior firewall, and hand the certificate bundle back on exit.
fn execute_agent_sandbox(mut args: AgentSandboxArgs) -> Result<i32, String> {
    let protected = sandbox_evidence_paths(&args)?;
    let manifest: AgentSandboxManifest = load_json_file(&args.manifest)?;
    manifest.validate().map_err(|error| {
        format!(
            "invalid agent-sandbox manifest `{}`: {error}",
            args.manifest.display()
        )
    })?;
    args.overrides.allow_generated_code = manifest.allow_generated_code;

    let egress_files: Vec<_> = protected
        .iter()
        .filter(|(flag, _)| flag.starts_with("--egress"))
        .cloned()
        .collect();
    validate_sandbox_evidence_roots(&args, &manifest, &egress_files)?;
    // A CommonJS program holds `require` as a value, so it needs module_load.
    // Without that grant a file that Node would run as CommonJS runs as a
    // script, where only `require` of a known core module works.
    let may_load_modules = manifest
        .granted_capabilities()
        .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))?
        .contains(&RuntimeCapability::ModuleLoad);
    let commonjs_entry = args.commonjs_entry && (args.goal_given || may_load_modules);
    let loads_modules = commonjs_entry || args.parse_goal == ParseGoal::Module;
    package::keep_state_from_guest(&manifest, loads_modules)?;
    let egress_gate = Arc::new(args.egress.open_gate(&manifest.agent_id)?);
    let configured_evidence = if let Some(authority) = &args.evidence_authority {
        validate_sandbox_evidence_roots(&args, &manifest, &protected)?;
        Some(load_configured_run_evidence_authority(authority)?)
    } else {
        None
    };
    let source = fs::read_to_string(&args.input)
        .map_err(|error| format!("failed to read source `{}`: {error}", args.input.display()))?;
    let decision = args.package.decide(&args.input, &source)?;
    let refused = decision
        .as_ref()
        .is_some_and(|decision| decision.admission.is_err());
    let package_id = admitted_package_id(decision.as_ref());
    let source_hash = ContentHash::compute(source.as_bytes());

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
        .filter(|_| !refused)
        .map(|_| scan_source(&source, &args.input.display().to_string(), args.parse_goal));
    let package = manifest
        .to_extension_package(
            source,
            Some(args.input.display().to_string()),
            env!("CARGO_PKG_VERSION"),
            loads_modules,
        )
        .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))?;

    let policy_id = OrchestratorConfig::default().policy_id;
    let mut orchestrator_config = OrchestratorConfig {
        parse_goal: args.parse_goal,
        commonjs_entry,
        trace_id_prefix: "frankenctl-agent-sandbox".to_string(),
        parser_options: args.overrides.parser_options(),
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
    let replay_cell_close_budget_ms = orchestrator_config.cell_close_budget_ms;
    let run_epoch = orchestrator_config.epoch;
    let (mut orchestrator, evidence_authority) = new_cli_orchestrator(
        orchestrator_config,
        run_runtime_config(args.instruction_budget, &args.overrides),
        configured_evidence.as_ref(),
        "frankenctl.agent-sandbox",
        &source_hash,
        args.overrides.ambient_authority(),
    )?;
    args.overrides
        .give_program_arguments(&mut orchestrator, &args.input.display().to_string());
    orchestrator.set_capture_ifc_audit(args.ifc_audit);
    package::install_admission(&mut orchestrator, None, decision.as_ref(), false)?;
    orchestrator.set_egress_gate(Arc::clone(&egress_gate));
    let data_contract_ingress = bound_contract
        .as_ref()
        .map(|(contract, binding)| contract.ifc_ingress(binding))
        .transpose()
        .map_err(|error| format!("failed to derive data-contract IFC ingress binding: {error}"))?;
    if let Some(ingress) = data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    let with_granted_sources = |provider| {
        manifest
            .with_granted_sources(provider)
            .map_err(|error| format!("agent-sandbox manifest rejected: {error}"))
    };
    // Host I/O stays deny-all unless the manifest declares a sandbox root
    // (fail-closed default). The bounded journal reserves evidence capacity
    // before each live crossing and projects the certificate's capability trace.
    if let Some(provider) = manifest
        .build_host_io_provider()
        .map_err(|error| format!("failed to configure agent-sandbox host I/O: {error}"))?
    {
        let provider = with_granted_sources(provider)?;
        orchestrator
            .set_host_io_with_journal(provider, Arc::new(InMemoryHostEffectJournal::recording()));
    } else {
        let refused: Vec<&str> = manifest
            .tool_grants
            .iter()
            .map(|grant| grant.capability_tag.as_str())
            .filter(|tag| {
                matches!(
                    RuntimeCapability::from_tag_str(tag),
                    Some(
                        RuntimeCapability::FsRead
                            | RuntimeCapability::FsWrite
                            | RuntimeCapability::NetworkEgress
                    )
                )
            })
            .collect();
        if !refused.is_empty() {
            eprintln!(
                "warning: the manifest has no host_io_root, so every request for {} is refused",
                refused.join(", ")
            );
        }
        // Capture the engine-owned constant denial without changing the
        // no-provider filesystem exception label used by source lowering.
        let denied = with_granted_sources(Arc::new(ReportHostIo::recording_denials()))?;
        orchestrator
            .set_host_io_with_journal(denied, Arc::new(InMemoryHostEffectJournal::recording()));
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
                parser_max_token_count: args.parser_max_token_count,
                overrides: args.overrides.clone(),
                commonjs_entry,
                profile_execution: false,
                json_parse_probe: None,
                ifc_audit: args.ifc_audit,
                safe_mode: false,
                witness_mode: frankenengine_engine::deterministic_replay::WitnessMode::default(),
                emit_evidence_trust: args.emit_evidence_trust.as_deref(),
                package: &package,
                package_id: package_id.as_deref(),
                source_label: &source_label,
                policy_id: &policy_id,
                epoch: run_epoch,
                replay_cell_close_budget_ms,
                clock_epoch_ms: None,
                evidence_authority: &evidence_authority,
                configured_evidence: configured_evidence.as_ref(),
                capability_witness: None,
                data_contract_ingress: data_contract_ingress.as_ref(),
                agent_sandbox_manifest: Some(&manifest),
                egress: Some((&args.egress, &egress_gate)),
                calls: None,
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
                &mut orchestrator,
                &error,
                Some(&failed_ctx),
            );
        }
    };
    let trusted_runtime_identity = orchestrator.evidence_verification_identity();
    let trusted_runtime_prepared_key = orchestrator.evidence_prepared_verification_key();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_artifact = EvidenceChainArtifactRef {
        entries: &result.evidence_entries,
        receipt: &result.evidence_chain_receipt,
    };
    evidence_chain_artifact
        .verify_genesis_with_prepared_key(
            &trusted_runtime_identity,
            &trusted_runtime_prepared_key,
            &evidence_ledger_id,
            &result.trace_id,
        )
        .map_err(|error| {
            format!("generated agent-sandbox evidence chain failed exact verification: {error}")
        })?;
    let evidence_trust_snapshot_digest = export_run_evidence_trust_snapshot(
        args.emit_evidence_trust.as_deref(),
        configured_evidence.as_ref(),
        result.epoch,
        trusted_runtime_identity,
    )?;

    let report = AgentSandboxReport::from_run(&manifest, &result, loads_modules)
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
                .effective_runtime_capabilities(loads_modules)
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
                configured_evidence
                    .as_ref()
                    .and_then(LoadedRunEvidenceAuthority::certificate_authority),
            )?)
        }
        _ => None,
    };

    let ifc_flow_audit = if args.ifc_audit {
        Some(
            orchestrator
                .last_ifc_runtime_flow_audit()
                .cloned()
                .ok_or("requested IFC audit missing after sandbox execution")?,
        )
    } else {
        None
    };
    drop(orchestrator);
    let ir4_witness_hash = result.ir4_witness.content_hash().to_hex();
    let unsigned_execution_content = UnsignedExecutionContent {
        ir4_witness_hash: ir4_witness_hash.clone(),
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        program_exit_code: result.exit_code,
    };
    let replay_input = RunReplayInput {
        source: package.source.clone(),
        source_label: args.input.display().to_string(),
        extension_id: package.extension_id.clone(),
        package_id,
        parse_goal: args.parse_goal.as_str().to_string(),
        policy_id: policy_id.clone(),
        policy_epoch: result.epoch.as_u64(),
        cell_close_budget_ms: replay_cell_close_budget_ms,
        capabilities: Some(package.capabilities.clone()),
        capability_witness: None,
        data_contract_ingress,
        agent_sandbox_manifest: Some(manifest),
        calls: None,
        egress: Some(egress_gate.replay_record()),
        instruction_budget: args.instruction_budget,
        clock_epoch_ms: None,
        parser_max_token_count: args.parser_max_token_count,
        overrides: args.overrides,
        commonjs_entry,
        profile_execution: false,
        json_parse_probe: None,
        ifc_flow_audit,
        safe_mode: false,
        witness_mode: frankenengine_engine::deterministic_replay::WitnessMode::default(),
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
        ir4_witness_hash,
        ir4_witness: result.ir4_witness.clone(),
        execution_value: result.execution_value.clone(),
        instructions_executed: result.instructions_executed,
        console_output: result.console_output.clone(),
        dropped_console_entries: result.dropped_console_entries,
        program_exit_code: result.exit_code,
        replay_input,
        replay_input_signature: Some(replay_input_signature),
        lane: result.lane.to_string(),
        lane_reason: result.lane_reason.to_string(),
        containment_action: result.containment_action.to_string(),
        guardplane_hook_scope: result.guardplane_hook_scope().map(str::to_string),
        expected_loss_millionths: result.expected_loss_millionths,
        evidence_entries: result.evidence_entries.len(),
        evidence_chain_instance_id: evidence_chain_instance_id.clone(),
        evidence_ledger_id: evidence_ledger_id.clone(),
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact,
    };
    let output = AgentSandboxCommandOutput {
        schema_version: AGENT_SANDBOX_COMMAND_SCHEMA_VERSION.to_string(),
        build: build_identity(),
        package: PackageStatus::of(decision.as_ref()),
        manifest_schema_version: AGENT_SANDBOX_MANIFEST_SCHEMA_VERSION.to_string(),
        report,
        report_path: args.out.as_ref().map(|path| path.display().to_string()),
        data_contract: bound_contract.map(|(_, binding)| binding),
        e8_preflight_receipt,
        certificate_bundle,
        egress: egress_output(&args.egress, &egress_gate),
        evidence_chain_instance_id,
        evidence_ledger_id,
        evidence_chain_head: result.evidence_chain_receipt.head_chain_hash.clone(),
        evidence_chain_artifact,
        evidence_trust_snapshot_digest,
        replay,
        observability_mode: default_capture_observability_mode(),
    };
    let output_bytes = encode_json_value(&output, "frankenctl agent-sandbox output")?;
    if let Some(path) = args.out.as_ref() {
        write_bytes_file(path, &output_bytes)?;
    }
    write_json_bytes_stdout(&output_bytes)?;

    // A contained run must not look like a successful one to the agent
    // framework consuming this shim (bd-9vouw.60): the report is still
    // written, and the exit code says the guardplane stopped the agent.
    if let Some(notice) = guard_stop_notice(&result.evidence_entries) {
        eprintln!("{notice}");
    }
    Ok(CliExitDisposition::from_evidence_entries(&result.evidence_entries).exit_code())
}

/// Canonical CLI process exit disposition shared across `frankenctl run` and
/// `frankenctl agent-sandbox` (M1-S2, `bd-rc-2026-12-14-bridge-kbhh6.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliExitDisposition {
    AllowCompleted,
    GuardplaneContained,
}

impl CliExitDisposition {
    fn from_hook_requested_actions<'a>(
        hook_requested_actions: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        if hook_requested_actions
            .into_iter()
            .any(|action| !action.eq_ignore_ascii_case("allow"))
        {
            Self::GuardplaneContained
        } else {
            Self::AllowCompleted
        }
    }

    fn from_evidence_entries(
        entries: &[frankenengine_engine::evidence_ledger::EvidenceEntry],
    ) -> Self {
        Self::from_hook_requested_actions(
            entries
                .iter()
                .filter_map(|entry| entry.metadata.get("hook_requested_action"))
                .map(String::as_str),
        )
    }

    const fn exit_code(self) -> i32 {
        match self {
            Self::AllowCompleted => 0,
            Self::GuardplaneContained => AGENT_SANDBOX_EXIT_CONTAINED,
        }
    }
}

/// `agent-sandbox` exit code for a run that produced a report: 0 when the
/// agent ran to completion, [`AGENT_SANDBOX_EXIT_CONTAINED`] when an in-flight
/// guardplane hook stopped it. Every non-allow hook action (challenge,
/// sandbox, suspend, terminate, quarantine) halts execution, and the run's
/// evidence records it as `hook_requested_action`; the run-level
/// `containment_action` alone cannot tell, because it is also computed for
/// runs that completed.
#[cfg(test)]
fn agent_sandbox_exit_code<'a>(hook_requested_actions: impl IntoIterator<Item = &'a str>) -> i32 {
    CliExitDisposition::from_hook_requested_actions(hook_requested_actions).exit_code()
}

/// What the operator reads on stderr when the guard stopped the program: an
/// exit code alone looks like a crash. Property keys, import names and paths
/// can come from protected data, so only the report shows them.
fn guard_stop_notice(
    entries: &[frankenengine_engine::evidence_ledger::EvidenceEntry],
) -> Option<String> {
    let action = entries
        .iter()
        .filter_map(|entry| entry.metadata.get("hook_requested_action"))
        .find(|action| !action.eq_ignore_ascii_case("allow"))?;
    let decision = entries
        .iter()
        .rev()
        .find(|entry| entry.metadata.get("guardplane_action") == Some(action));
    let detail = |name: &str| {
        decision
            .and_then(|entry| entry.metadata.get(name))
            .map(String::as_str)
    };
    let reached;
    let operation = match detail("guardplane_operation") {
        Some("call") => match detail("guardplane_callee_name") {
            Some("Function") => {
                " at a call of `Function`, which compiles text into code (`run \
                 --allow-generated-code` or `allow_generated_code` in a sandbox \
                 manifest permits that)"
            }
            Some("eval") => " at a call of `eval`, which compiles text into code",
            _ => " at a function call",
        },
        Some("import") => " at an import",
        Some("property_access") => " at a property access",
        Some("prototype_write") => match detail("guardplane_prototype") {
            Some(name) if name != "Object" => {
                reached = format!(
                    " at a write to `{name}.prototype`, which the program reached \
                     through `__proto__`"
                );
                reached.as_str()
            }
            _ => " at a write to `Object.prototype`, which nearly every object inherits from",
        },
        Some("allocation") => " at an allocation",
        Some("hostcall") => " at a host operation",
        _ => "",
    };
    Some(format!(
        "the guard stopped this program ({action}){operation}; \
         the last evidence entries of the report say where and why"
    ))
}

/// Documented `run` / `agent-sandbox` exit code for a guardplane-contained run.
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
    output: &RunCommandOutput<'_>,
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
        ClaimsMode::EvaluateMatrix(args) => execute_claims_evaluate_matrix(args),
    }
}

fn execute_claims_evaluate_matrix(args: ClaimsEvaluateMatrixArgs) -> Result<i32, String> {
    let effective_root = args.workspace_root.or_else(current_global_workspace_root);
    let resolution =
        frankenengine_engine::workspace_locator::resolve_workspace_root(effective_root.as_deref())
            .map_err(|e| e.to_string())?;
    let matrix_path = args
        .matrix
        .unwrap_or_else(|| resolution.root.join("docs/claim_to_proof_matrix_v1.json"));
    let env_digest = args.env_digest.unwrap_or_else(|| {
        format!(
            "sha256:{}",
            frankenengine_engine::workspace_locator::BUILD_FINGERPRINT
        )
    });
    let as_of_unix = Utc::now().timestamp();
    let eval = frankenengine_engine::claim_evidence_ledger::evaluate_claim_matrix_truth(
        &resolution.root,
        &matrix_path,
        &args.mode,
        as_of_unix,
        &env_digest,
    )
    .map_err(|e| e.to_string())?;

    if let Some(out_path) = &args.out {
        write_json_file(out_path, &eval)?;
    }
    if args.json {
        print_json(&eval)?;
    } else {
        println!(
            "verdict={} mode={} observed={} fresh={} stale={} tamper={} mmr_ok={:?}",
            eval.verdict,
            eval.mode,
            eval.observed_total,
            eval.fresh_count,
            eval.stale_count,
            eval.tamper_count,
            eval.mmr_committed_ok
        );
        for claim in &eval.claims {
            println!(
                "  {} status={} covered_files={} exit={}",
                claim.claim_id,
                claim.status.as_code(),
                claim.covered_file_count,
                claim.exit_code
            );
        }
    }
    Ok(eval.exit_code)
}

#[derive(Debug, Clone, Deserialize)]
struct ClaimMatrixDocument {
    policy_id: Option<String>,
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
            if let Some(drift) = &artifact.drift {
                lines.push(format!("  drift: {}", drift.verdict));
                lines.push(format!("  source: {}", drift.source_drift));
                lines.push(format!("  environment: {}", drift.environment_drift));
                lines.push(format!("  checked_revision: {}", drift.revision));
            }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    drift: Option<ClaimDrift>,
}

#[derive(Debug, Clone, Serialize)]
struct ClaimDrift {
    revision: String,
    report_sha256: String,
    verdict: String,
    source_drift: serde_json::Value,
    environment_drift: serde_json::Value,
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
    let output = match args.drift.as_ref() {
        Some(drift) => explain_claim_at_revision(
            &args.claim_id,
            &args.matrix,
            args.beads_jsonl.as_deref(),
            Some(drift),
        ),
        None => build_claim_explanation(&args.claim_id, &args.matrix, args.beads_jsonl.as_deref()),
    }?;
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
    explain_claim_at_revision(claim_id, matrix_path, beads_jsonl, None)
}

fn explain_claim_at_revision(
    claim_id: &str,
    matrix_path: &Path,
    beads_jsonl: Option<&Path>,
    drift: Option<&ClaimDriftInput>,
) -> Result<ClaimExplanationOutput, String> {
    let loaded = fs::read(matrix_path)
        .map_err(|error| error.to_string())
        .and_then(|bytes| {
            let value = serde_json::from_slice::<serde_json::Value>(&bytes)
                .map_err(|error| error.to_string())?;
            Ok((value, sha256_prefixed(&bytes)))
        });
    let (matrix_value, matrix_sha256) = match loaded {
        Ok(pair) => pair,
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
        drift,
        matrix_sha256: &matrix_sha256,
        charter: matrix.policy_id.as_deref() == Some("runtime-charter-claim-language-v1"),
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
    drift: Option<&'a ClaimDriftInput>,
    matrix_sha256: &'a str,
    charter: bool,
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
    let mut artifact = explain_claim_artifact(
        &artifact_path,
        &resolved_artifact_path,
        row.allowed_state.as_str(),
        row.expected_hash.as_deref(),
        effective_stale_threshold_days,
        freshness_policy.max_observed_freshness_days,
    );
    if row.allowed_state == "observed" && artifact.present {
        let manifest_path = resolved_artifact_path.join("manifest.json");
        let has_execution_receipt = manifest_path.is_file()
            && load_json_file::<serde_json::Value>(&manifest_path).map_or(true, |m| {
                m.get("source_revision").is_some()
                    || m["schema_version"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("frankenengine.reproducibility."))
            });
        if freshness_policy.charter
            || has_execution_receipt
            || freshness_policy.drift.is_some()
            || artifact_path.starts_with("docs/evidence/")
        {
            let drift = read_claim_drift(claim_id, &resolved_artifact_path, &freshness_policy);
            if drift.verdict != "clean" {
                if artifact.freshness_status == "fresh" {
                    artifact.freshness_status = if drift.verdict == "drifted" {
                        "stale"
                    } else {
                        "unknown"
                    }
                    .to_string();
                }
                push_reason(
                    &mut reason_codes,
                    &mut remediation,
                    "unverified_claim_drift",
                    "Supply an independently pinned drift report for the exact revision and evidence, or refresh the affected proof.",
                );
            }
            artifact.drift = Some(drift);
        }
    }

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

// The explainer is an offline reader. It must not run a verification command,
// probe a different checkout, or source a trust anchor from the evidence.
fn read_claim_drift(
    claim_id: &str,
    directory: &Path,
    policy: &ClaimFreshnessPolicy<'_>,
) -> ClaimDrift {
    let unknown = |reason: &str| {
        let detail = serde_json::json!({"status": "unknown", "reason": reason});
        ClaimDrift {
            revision: "unverified".to_string(),
            report_sha256: String::new(),
            verdict: "unknown".to_string(),
            source_drift: detail.clone(),
            environment_drift: detail,
        }
    };
    let Some(input) = policy.drift else {
        return unknown("no pinned report");
    };
    let Ok(bytes) = fs::read(&input.report) else {
        return unknown("unreadable report");
    };
    if sha256_prefixed(&bytes) != input.digest {
        return unknown("report digest mismatch");
    }
    let Ok(report) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return unknown("malformed report");
    };
    if report["schema_version"] != "franken-engine.evidence-drift-report.v1"
        || input.revision.len() != 40
        || !input.revision.bytes().all(|b| b.is_ascii_hexdigit())
        || report["revision"] != input.revision.as_str()
        || report["matrix_sha256"] != policy.matrix_sha256
    {
        return unknown("unsupported report or mismatched revision or matrix");
    }
    let Some(rows) = report["results"].as_array() else {
        return unknown("missing results");
    };
    let mut matching = rows.iter().filter(|row| row["claim_id"] == claim_id);
    let Some(row) = matching.next() else {
        return unknown("missing claim result");
    };
    if matching.next().is_some() {
        return unknown("duplicate claim result");
    }
    for (name, field) in [
        ("manifest.json", "manifest_sha256"),
        ("repro.lock", "lock_sha256"),
    ] {
        let Ok(raw) = fs::read(directory.join(name)) else {
            return unknown("missing receipt or lock");
        };
        if row[field] != sha256_prefixed(&raw).as_str() {
            return unknown("receipt or lock was replaced");
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return unknown("malformed receipt or lock");
        };
        if name == "manifest.json" {
            if value["schema_version"] != "frankenengine.reproducibility.manifest.v1"
                || value["claim"]["id"] != claim_id
                || value["outputs"]["verification_result"] != "passed"
                || value["source_revision"]["commit"] != row["source_drift"]["recorded_revision"]
            {
                return unknown("unsupported or unrelated receipt");
            }
        } else if value["schema_version"] != "frankenengine.reproducibility.lock.v1" {
            return unknown("unsupported lock schema");
        }
    }
    let source = &row["source_drift"];
    let environment = &row["environment_drift"];
    let verdict = match (source["status"].as_str(), environment["status"].as_str()) {
        (Some("clean"), Some("clean")) => "clean",
        (Some("drifted"), _) | (_, Some("drifted")) => "drifted",
        _ => "unknown",
    };
    if row["verdict"] != verdict {
        return unknown("inconsistent drift verdict");
    }
    ClaimDrift {
        revision: input.revision.clone(),
        report_sha256: input.digest.clone(),
        verdict: verdict.to_string(),
        source_drift: source.clone(),
        environment_drift: environment.clone(),
    }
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
        drift: None,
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
    let parent = matrix_path.parent().unwrap_or(Path::new("."));
    let local = parent.join(path);
    if !local.exists()
        && parent.ends_with("docs")
        && let Some(root) = parent.parent()
    {
        return root.join(path);
    }
    local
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
    resolve_claim_artifact_path(matrix_path, source_path)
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
                | "unverified_claim_drift"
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
    overrides: ExecutionOverrides,
    commonjs_entry: bool,
    profile_execution: bool,
    json_parse_probe: Option<JsonParseProbe>,
    ifc_audit: bool,
    safe_mode: bool,
    witness_mode: frankenengine_engine::deterministic_replay::WitnessMode,
    emit_evidence_trust: Option<&'a Path>,
    package: &'a ExtensionPackage,
    package_id: Option<&'a str>,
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
    egress: Option<(&'a EgressArgs, &'a EgressGate)>,
    calls: Option<&'a CallSession>,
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

    #[test]
    fn captured_module_failure_round_trips_through_authenticated_cli_replay() {
        use frankenengine_engine::module_resolver::{
            CapabilityPolicyHook, DeterministicModuleResolver, ExecutionModuleResolver,
            ImportStyle, ModuleDefinition, ModuleRequest, ModuleResolver, ModuleSyntax,
            ResolutionContext,
        };

        let directory =
            std::env::temp_dir().join(format!("frankenctl-captured-failure-{}", current_unix_ns()));
        fs::create_dir_all(&directory).expect("report directory");
        let report_path = directory.join("failure.json");
        let trust_path = directory.join("trust.json");
        let replay_path = directory.join("replay.json");
        let mut resolver = DeterministicModuleResolver::new("/captured");
        let source = "const value = require('./dep.cjs'); console.log(value); \
                      throw new Error('captured failure');";
        resolver
            .register_workspace_module(
                "/captured/entry.cjs",
                ModuleDefinition::new(ModuleSyntax::CommonJs, source),
            )
            .expect("entry registration");
        resolver
            .register_workspace_module(
                "/captured/dep.cjs",
                ModuleDefinition::new(ModuleSyntax::CommonJs, "module.exports = 42;"),
            )
            .expect("dependency registration");
        let policy = CapabilityPolicyHook::new(BTreeSet::from([
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
        ]));
        let entry = resolver
            .resolve(
                &ModuleRequest::new("/captured/entry.cjs", ImportStyle::Require),
                &ResolutionContext::new("capture", "entry", "captured-cli-policy"),
                &policy,
            )
            .expect("authorized entry");
        let installed = ExecutionModuleResolver::new_replayable(
            &entry.module.record.id,
            Arc::new(resolver),
            policy,
        );
        let config = OrchestratorConfig {
            commonjs_entry: true,
            auto_size_register_window: true,
            trace_id_prefix: "frankenctl-run".to_string(),
            policy_id: "captured-cli-policy".to_string(),
            ..OrchestratorConfig::default()
        };
        let authority = RuntimeEvidenceAuthority::generate_runtime_owned(
            "frankenctl-captured-failure-test",
            config.epoch,
            1,
            None,
        )
        .expect("runtime authority");
        let overrides = ExecutionOverrides::default();
        let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
            config.clone(),
            run_runtime_config(None, &overrides),
            overrides.ambient_authority(),
            authority.clone(),
        )
        .expect("orchestrator");
        let io = Arc::new(ReportHostIo::recording_denials());
        orchestrator.set_host_io(io.clone(), Some(io));
        let package = ExtensionPackage {
            extension_id: "captured-cli".to_string(),
            source: "unused package placeholder".to_string(),
            source_file: None,
            module_root: None,
            capabilities: vec!["module_load".to_string(), "builtin".to_string()],
            version: env!("CARGO_PKG_VERSION").to_string(),
            metadata: overrides.run_metadata(),
        };
        let error = orchestrator
            .execute_resolved_entry_with_resolver(&package, &entry, installed)
            .expect_err("guest throws after importing the captured dependency");
        let execution = orchestrator
            .last_failed_execution_replay_context()
            .expect("committed exact failure");
        assert!(execution.imported_module_hashes.is_empty());
        assert!(
            !execution
                .delivered_modules
                .as_ref()
                .expect("captured module inputs")
                .events
                .is_empty()
        );
        let input_path = Path::new("unused-placeholder.cjs");
        let context = FailedRunEmitContext {
            input: input_path,
            out: Some(&report_path),
            parse_goal: config.parse_goal,
            instruction_budget: None,
            parser_max_token_count: None,
            overrides,
            commonjs_entry: true,
            profile_execution: false,
            json_parse_probe: None,
            ifc_audit: false,
            safe_mode: false,
            witness_mode: frankenengine_engine::deterministic_replay::WitnessMode::default(),
            emit_evidence_trust: Some(&trust_path),
            package: &package,
            package_id: None,
            source_label: "unused-placeholder.cjs",
            policy_id: &config.policy_id,
            epoch: config.epoch,
            replay_cell_close_budget_ms: config.cell_close_budget_ms,
            clock_epoch_ms: None,
            evidence_authority: &authority,
            configured_evidence: None,
            capability_witness: None,
            data_contract_ingress: None,
            agent_sandbox_manifest: None,
            egress: None,
            calls: None,
        };
        assert_eq!(
            emit_orchestration_failure(
                "run",
                input_path,
                Some(&report_path),
                &mut orchestrator,
                &error,
                Some(&context),
            )
            .expect("signed failure report"),
            2
        );
        let report: serde_json::Value = load_json_file(&report_path).expect("failure JSON");
        assert_eq!(report["replay_input"]["source"], source);
        assert_eq!(
            report["replay_input"]["source_label"],
            "/captured/entry.cjs"
        );
        let args = ReplayArgs {
            trace: report_path.clone(),
            compare_trace: None,
            mode: ReplayMode::Strict,
            out: Some(replay_path.clone()),
            fleet_trace: None,
            evidence_trust: Some(ReplayEvidenceTrustArgs {
                snapshot: trust_path,
                expected_digest: report["evidence_trust_snapshot_digest"]
                    .as_str()
                    .expect("independent trust pin")
                    .to_string(),
            }),
            witness_trust: None,
            tui_snapshot: None,
        };
        assert_eq!(
            execute_replay(args.clone()).expect("captured graph replay"),
            0
        );
        let replay: serde_json::Value = load_json_file(&replay_path).expect("replay JSON");
        assert_eq!(replay["complete"], true);
        assert_eq!(replay["evidence_authenticated"], true);
        assert_eq!(replay["failed_execution_content_match"], true);
        assert_eq!(replay["divergence_count"], 0);

        let mut changed = report;
        changed["replay_input"]["execution"]["delivered_modules"]["entry"]["module"]["record"]["source"] =
            serde_json::Value::String("throw 'changed source';".to_string());
        write_json_file(&report_path, &changed).expect("changed report");
        let rejected = execute_replay(args).expect_err("captured source is signed");
        assert!(rejected.contains("signed replay input"), "{rejected}");
    }
}

/// Sign the record of a program that was refused before it had an execution
/// cell. If that fails, the refusal is still the first thing reported.
fn sign_refusal(
    orchestrator: &mut ExecutionOrchestrator,
    extension_id: &str,
    error: &OrchestratorError,
    error_message: &str,
) -> Result<(String, EvidenceChainArtifact), String> {
    let (trace_id, artifact) = orchestrator
        .record_refusal_evidence(extension_id, error)
        .map_err(|evidence_error| {
            format!("{error_message}; failed to sign the refusal: {evidence_error}")
        })?
        .ok_or_else(|| error_message.to_string())?;
    artifact
        .verify_genesis(
            &orchestrator.evidence_verification_identity(),
            orchestrator.evidence_ledger_id(),
            &trace_id,
        )
        .map_err(|verification_error| {
            format!(
                "{error_message}; refusing to emit an unverified refusal record: {verification_error}"
            )
        })?;
    Ok((trace_id, artifact))
}

fn emit_orchestration_failure(
    command: &str,
    input: &Path,
    out: Option<&Path>,
    orchestrator: &mut ExecutionOrchestrator,
    error: &OrchestratorError,
    run_ctx: Option<&FailedRunEmitContext<'_>>,
) -> Result<i32, String> {
    let error_message = if run_ctx.is_some_and(|ctx| ctx.agent_sandbox_manifest.is_some()) {
        format_sandbox_error(input, error, orchestrator)
    } else {
        format_orchestration_error(command, input, error)
            + &failure_place_line(orchestrator, |_| true)
    };
    let refusal = match (error.post_cell_failure(), run_ctx) {
        (None, Some(ctx)) => Some(sign_refusal(
            orchestrator,
            &ctx.package.extension_id,
            error,
            &error_message,
        )?),
        _ => None,
    };
    let trusted_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
    let evidence_chain_next_sequence = orchestrator.ledger().evidence_chain_next_sequence();
    let evidence_chain_head = orchestrator
        .ledger()
        .evidence_chain_head()
        .map(str::to_string);

    let (trace_id, committed_evidence_chain, uncommitted_evidence_chain) = if let Some((
        trace_id,
        record,
    )) = refusal
    {
        (trace_id, Some(record), None)
    } else {
        let lifecycle = error
            .post_cell_failure()
            .ok_or_else(|| error_message.clone())?;
        let trace_id = lifecycle.cleanup.trace_id.clone();
        if let Some(committed) = lifecycle.committed_evidence_chain.as_ref() {
            committed
                .verify_genesis(
                    &trusted_identity,
                    &evidence_ledger_id,
                    &lifecycle.cleanup.trace_id,
                )
                .map_err(|verification_error| {
                    format!(
                        "{error_message}; refusing to emit unverified committed failure evidence: {verification_error}"
                    )
                })?;
            (trace_id, Some(committed.clone()), None)
        } else {
            let uncommitted = error
                .uncommitted_evidence_chain()
                .ok_or_else(|| error_message.clone())?;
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
                    "{error_message}; refusing to emit unverified failure evidence: {verification_error}"
                )
            })?;
            (trace_id, None, Some(uncommitted.clone()))
        }
    };

    let classification = orchestrator
        .last_failed_execution_replay_context()
        .map(FailedExecutionReplayContext::outcome)
        .or_else(|| classify_run_error(error))
        .map(str::to_string)
        .or_else(|| {
            committed_evidence_chain
                .as_ref()
                .or(uncommitted_evidence_chain
                    .as_ref()
                    .map(|staged| &staged.artifact))
                .and_then(terminal_record)
                .and_then(|record| record.metadata.get("outcome").cloned())
        });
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
                let delivered_entry = execution
                    .delivered_modules
                    .as_ref()
                    .map(|modules| &modules.entry.module.record);
                let input_payload = FailedRunReplayInput {
                    source: delivered_entry
                        .map_or_else(|| ctx.package.source.clone(), |entry| entry.source.clone()),
                    source_label: delivered_entry
                        .map_or_else(|| ctx.source_label.to_string(), |entry| entry.id.clone()),
                    extension_id: ctx.package.extension_id.clone(),
                    package_id: ctx.package_id.map(str::to_string),
                    parse_goal: ctx.parse_goal.as_str().to_string(),
                    policy_id: ctx.policy_id.to_string(),
                    policy_epoch: epoch.as_u64(),
                    cell_close_budget_ms: ctx.replay_cell_close_budget_ms,
                    instruction_budget: ctx.instruction_budget,
                    clock_epoch_ms: ctx.clock_epoch_ms,
                    parser_max_token_count: ctx.parser_max_token_count,
                    overrides: ctx.overrides.clone(),
                    commonjs_entry: ctx.commonjs_entry,
                    profile_execution: ctx.profile_execution,
                    json_parse_probe: ctx.json_parse_probe,
                    ifc_flow_audit: if ctx.ifc_audit {
                        orchestrator.last_ifc_runtime_flow_audit().cloned()
                    } else {
                        None
                    },
                    safe_mode: ctx.safe_mode,
                    witness_mode: ctx.witness_mode,
                    module_root: if delivered_entry.is_some() {
                        None
                    } else {
                        ctx.package.module_root.clone()
                    },
                    denied_capability,
                    capabilities: Some(ctx.package.capabilities.clone()),
                    capability_witness: ctx.capability_witness.cloned(),
                    data_contract_ingress: ctx.data_contract_ingress.cloned(),
                    agent_sandbox_manifest: ctx.agent_sandbox_manifest.cloned(),
                    host_io_exception_provenance: Some(HostIoExceptionProvenance::ProviderInternal),
                    execution: Some(execution.clone()),
                    egress: ctx.egress.map(|(_, gate)| gate.replay_record()),
                    calls: ctx.calls.map(CallSession::log),
                };
                let sig = ctx
                    .evidence_authority
                    .sign_detached(
                        &failed_run_replay_input_preimage(
                            &trace_id,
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

    let mut output = OrchestrationFailureOutput {
        schema_version: ORCHESTRATION_FAILURE_SCHEMA_VERSION.to_string(),
        command: command.to_string(),
        input_path: input.display().to_string(),
        trace_id,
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
        egress: run_ctx
            .and_then(|ctx| ctx.egress)
            .and_then(|(args, gate)| egress_output(args, gate)),
        observability_mode: default_capture_observability_mode(),
    };
    if let Some(path) = out
        && let Err(write_error) = write_json_file(path, &output)
    {
        output.report_path = None;
        output.report_write_error = Some(write_error);
    }
    if run_ctx.is_none_or(|ctx| ctx.calls.is_none()) {
        print_json(&output)?;
    }
    eprintln!("{error_message}");
    if let Some(write_error) = output.report_write_error.as_deref() {
        eprintln!("failure report file was not written: {write_error}");
    }
    Ok(output.exit_code)
}

/// The failure text an agent framework reads. A program can put a protected
/// file in an uncaught error, so labelled text is withheld here; the signed
/// replay input keeps the exact error.
fn format_sandbox_error(
    input: &Path,
    error: &OrchestratorError,
    orchestrator: &ExecutionOrchestrator,
) -> String {
    match orchestrator
        .last_failure_text_label()
        .and_then(withheld_text)
    {
        Some(withheld) => format!(
            "agent-sandbox failed for `{}`: interpreter: {withheld}",
            input.display()
        ),
        None => {
            format_orchestration_error("agent-sandbox", input, error)
                + &failure_place_line(orchestrator, |label| withheld_text(label).is_none())
        }
    }
}

/// The line under an error that says where in the program it happened, if
/// that is known and `shown` allows its label.
fn failure_place_line(
    orchestrator: &ExecutionOrchestrator,
    shown: impl FnOnce(&Label) -> bool,
) -> String {
    orchestrator
        .last_failure_place()
        .filter(|(_, label)| shown(label))
        .map(|(frame, _)| format!("\n{frame}"))
        .unwrap_or_default()
}

fn format_orchestration_error(command: &str, input: &Path, error: &OrchestratorError) -> String {
    let mut detail = format!("{command} failed for `{}`: {error}", input.display());
    if let Some(classification) = classify_run_error(error) {
        detail.push_str(format!("\nclassification: {classification}").as_str());
    }
    if was_denied(error, &frankenengine_engine::effect_set::EffectKind::Eval) {
        detail.push_str(
            "\nhint: the program called `eval` with a string, which this engine never compiles; \
             the call throws an EvalError that the program can catch",
        );
    }
    if command == "agent-sandbox" && was_denied(error, &RuntimeCapability::EnvRead) {
        detail.push_str(
            "\nhint: process.env needs a tool grant for `env_read`; the variables are those that \
             the manifest lists in `environment`",
        );
    }
    if matches!(command, "run" | "agent-sandbox")
        && matches!(
            error.primary_error(),
            OrchestratorError::Parse(_)
                | OrchestratorError::Interpreter(InterpreterError::ModuleParseFailed { .. })
        )
    {
        detail = with_parser_limit_hint(detail);
    }
    detail
}

/// `text` and, on a line of its own, the option that raises the limit it names.
fn with_parser_limit_hint(mut text: String) -> String {
    if let Some(hint) = parser_limit_hint(&text) {
        text.push('\n');
        text.push_str(&hint);
    }
    text
}

/// The option that raises the limit which a file, or a module that it loads,
/// goes over. `text` is the error of the parser or of the module loader.
fn parser_limit_hint(text: &str) -> Option<String> {
    let (flag, most) = if text.contains("BudgetExceeded: token budget exceeded") {
        ("--parser-max-tokens", MAX_RUN_PARSER_TOKEN_COUNT)
    } else if text.contains("BudgetExceeded: source byte budget exceeded")
        || text.contains("exceeds the configured parser source-byte budget")
    {
        ("--max-source-bytes", MAX_RUN_SOURCE_BYTES)
    } else {
        return None;
    };
    Some(format!(
        "hint: raise this limit with {flag} <n> (at most {most})"
    ))
}

/// Whether the program was stopped for want of `capability`.
fn was_denied(error: &OrchestratorError, denied: &impl std::fmt::Display) -> bool {
    matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
            if *capability == denied.to_string()
    )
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
        OrchestratorError::ResourceCertificateRejected { .. } => {
            Some("resource_certificate_rejected")
        }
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
/// rejected while lowering, including a signed, hash-chained `ProgramRejected`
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
    let (trace_id, evidence_chain_artifact) = sign_refusal(
        orchestrator,
        &run_ctx.package.extension_id,
        error,
        &error_message,
    )?;
    let trusted_identity = orchestrator.evidence_verification_identity();
    let evidence_chain_instance_id = orchestrator.evidence_chain_instance_id().to_string();
    let evidence_ledger_id = orchestrator.evidence_ledger_id().to_string();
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

impl RunArgs {
    /// What this run grants its program, before a package or a witness narrows
    /// it: the profile of the command, the variables of `--env`, and random
    /// bytes with `--allow-random`.
    fn granted_capabilities(&self) -> BTreeSet<RuntimeCapability> {
        let mut granted = run_cli_capability_set(self.parse_goal, self.commonjs_entry);
        if !self.environment.is_empty() {
            granted.insert(RuntimeCapability::EnvRead);
        }
        if self.overrides.allow_random {
            granted.insert(RuntimeCapability::RandomRead);
        }
        granted
    }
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
    if let Some(out) = args.out.as_deref() {
        let mut files = vec![("--trace", args.trace.as_path())];
        if let Some(trust) = &args.evidence_trust {
            files.push(("--trust-snapshot", &trust.snapshot));
        }
        if let Some(trust) = &args.witness_trust {
            files.push(("--witness-trust-root", &trust.root));
        }
        if let Some(compare) = args.compare_trace.as_deref() {
            files.push(("--compare-trace", compare));
        }
        if let Some(fleet) = args.fleet_trace.as_deref() {
            files.push(("--fleet-trace", fleet));
        }
        validate_separate_output("--out", out, &files)?;
    }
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
                if let Some(out) = args.out.as_deref() {
                    validate_separate_output("--out", out, &[("--fleet-trace", &path)])?;
                }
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

    let mut output = ReplayCommandOutput {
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
        earlier_loss_table: None,
        fleet_nodes,
        tui_frame_hash: None,
        tui_snapshot: None,
        observability_mode: default_capture_observability_mode(),
    };
    attach_replay_tui_snapshot(&mut output, args.tui_snapshot)?;

    if let Some(path) = args.out {
        write_json_file(&path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

#[cfg(feature = "sibling-tui")]
fn attach_replay_tui_snapshot(
    output: &mut ReplayCommandOutput,
    dimensions: Option<(u16, u16)>,
) -> Result<(), String> {
    let Some((width, height)) = dimensions else {
        return Ok(());
    };
    use frankenengine_engine::frankentui_adapter::ftui_surface::render_envelope_to_buffer;
    use frankenengine_engine::frankentui_adapter::{
        AdapterEnvelope, AdapterStream, FrankentuiViewPayload, IncidentReplayView, ReplayEventView,
        ReplayStatus, UpdateKind,
    };

    let outcome_label = if output.complete && output.divergence_count == 0 {
        "pass"
    } else {
        "diverged"
    };
    let mut events = vec![
        ReplayEventView::new(
            1,
            "frankenctl_replay",
            format!(
                "replay_kind={} mode={} replayed={}/{}",
                output.replay_kind, output.mode, output.replayed_events, output.event_count
            ),
            outcome_label,
            0,
        ),
        ReplayEventView::new(
            2,
            "frankenctl_replay",
            format!(
                "divergences={} critical={} authenticated={}",
                output.divergence_count, output.critical_divergences, output.evidence_authenticated
            ),
            outcome_label,
            1,
        ),
    ];
    if let Some(ir3_match) = output.ir3_hash_match {
        events.push(ReplayEventView::new(
            3,
            "frankenctl_replay",
            format!(
                "ir3_match={} content_match={} decisions_match={}",
                ir3_match,
                output
                    .unsigned_execution_content_match
                    .or(output.failed_execution_content_match)
                    .unwrap_or(false),
                output.decisions_match.unwrap_or(false),
            ),
            outcome_label,
            2,
        ));
    }

    let mut view = IncidentReplayView::snapshot(
        output.trace_id.clone(),
        format!("{}:{}", output.replay_kind, output.session_id),
        events,
    );
    view.deterministic = output.complete && output.divergence_count == 0;
    view.replay_status = if output.complete && output.divergence_count == 0 {
        ReplayStatus::Complete
    } else {
        ReplayStatus::Failed
    };
    view.artifact_handles.push(output.trace_path.clone());

    let envelope = AdapterEnvelope::new(
        output.trace_id.clone(),
        0,
        AdapterStream::IncidentReplay,
        UpdateKind::Snapshot,
        FrankentuiViewPayload::IncidentReplay(view),
    )
    .with_decision_context(output.decision_id.clone(), output.policy_id.clone());

    let rendered = render_envelope_to_buffer(&envelope, width, height).map_err(|error| {
        format!("failed to render headless Frankentui replay snapshot: {error}")
    })?;
    output.tui_frame_hash = Some(rendered.frame_hash);
    output.tui_snapshot = Some(rendered.lines.join("\n"));
    Ok(())
}

#[cfg(not(feature = "sibling-tui"))]
fn attach_replay_tui_snapshot(
    _output: &mut ReplayCommandOutput,
    dimensions: Option<(u16, u16)>,
) -> Result<(), String> {
    if dimensions.is_some() {
        return Err(
            "--tui-snapshot requires building frankenctl with `--features sibling-tui`".to_string(),
        );
    }
    Ok(())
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

/// Parsing into Value directly silently keeps the last copy of a repeated
/// object key. Reject duplicates at every depth before choosing a schema or
/// verifying a signature, including different JSON escapes of the same key.
struct AuthenticatedReplayJson(serde_json::Value);

impl<'de> Deserialize<'de> for AuthenticatedReplayJson {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, SeqAccess, Visitor};
        use serde_json::Value;

        struct UniqueFields;
        impl<'de> Visitor<'de> for UniqueFields {
            type Value = AuthenticatedReplayJson;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("replay JSON with unique object keys")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(M::Error::custom("duplicate replay JSON field"));
                    }
                    fields.insert(key, map.next_value::<AuthenticatedReplayJson>()?.0);
                }
                Ok(AuthenticatedReplayJson(Value::Object(fields)))
            }

            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut values = Vec::new();
                while let Some(item) = seq.next_element::<AuthenticatedReplayJson>()? {
                    values.push(item.0);
                }
                Ok(AuthenticatedReplayJson(Value::Array(values)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(AuthenticatedReplayJson(Value::Null))
            }
            fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
                Ok(AuthenticatedReplayJson(Value::Bool(value)))
            }
            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(AuthenticatedReplayJson(Value::String(value.to_owned())))
            }
            fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
                Ok(AuthenticatedReplayJson(value.into()))
            }
            fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
                Ok(AuthenticatedReplayJson(value.into()))
            }
            fn visit_f64<E: Error>(self, value: f64) -> Result<Self::Value, E> {
                let number = serde_json::Number::from_f64(value)
                    .ok_or_else(|| E::custom("non-finite replay JSON number"))?;
                Ok(AuthenticatedReplayJson(Value::Number(number)))
            }
        }
        deserializer.deserialize_any(UniqueFields)
    }
}

/// Inspect the original shape before serde applies historical defaults or
/// ignores a second, contradictory payload. Only the signed *inner* success
/// object may omit its zero drop count. Legacy diagnostic replay stays readable.
fn validate_authenticated_sandbox_shape(raw: &serde_json::Value) -> Result<(), String> {
    use serde_json::Value;
    // An alternative payload can be misleading even when it is null or empty.
    let present = |paths: &[&str]| paths.iter().any(|path| raw.pointer(path).is_some());
    let shadow_execution = present(&[
        "/console_output",
        "/dropped_console_entries",
        "/program_exit_code",
        "/execution_value",
        "/instructions_executed",
        "/execution",
        "/unsigned_execution_content",
        "/host_effect_transcript",
        "/randomness_transcript",
    ]);
    match raw.get("schema_version").and_then(Value::as_str) {
        Some(AGENT_SANDBOX_COMMAND_SCHEMA_VERSION) => {
            if shadow_execution
                || present(&[
                    "/replay_input",
                    "/replay_input_signature",
                    "/committed_evidence_chain",
                    "/uncommitted_evidence_chain",
                    "/exit_code",
                    "/error",
                    "/classification",
                    "/outcome",
                    "/report/console_output",
                    "/report/dropped_console_entries",
                    "/report/error",
                    "/replay/error",
                    "/replay/exit_code",
                    "/replay/execution",
                    "/replay/outcome",
                    "/replay/replay_input/execution",
                    "/replay/replay_input/error",
                    "/replay/replay_input/console_output",
                    "/replay/replay_input/dropped_console_entries",
                    "/replay/replay_input/unsigned_execution_content/error",
                ])
            {
                return Err("agent-sandbox success contains conflicting failure fields".to_string());
            }
            if raw
                .pointer("/replay/dropped_console_entries")
                .and_then(Value::as_u64)
                .is_none()
            {
                return Err(
                    "agent-sandbox replay requires an explicit outer dropped_console_entries"
                        .to_string(),
                );
            }
        }
        Some(ORCHESTRATION_FAILURE_SCHEMA_VERSION)
            if raw.get("command").and_then(Value::as_str) == Some("agent-sandbox")
                && raw.get("committed_evidence_chain").is_some() =>
        {
            if shadow_execution
                || present(&[
                    "/replay",
                    "/report",
                    "/uncommitted_evidence_chain",
                    "/evidence_chain_artifact",
                    "/replay_input/unsigned_execution_content",
                    "/replay_input/execution/execution_value",
                    "/replay_input/console_output",
                    "/replay_input/dropped_console_entries",
                    "/replay_input/host_effect_transcript",
                    "/replay_input/error",
                ])
            {
                return Err(
                    "agent-sandbox failure contains conflicting replay material".to_string()
                );
            }
            if raw.get("exit_code").and_then(Value::as_i64) != Some(2) {
                return Err("committed agent-sandbox failure requires exit_code 2".to_string());
            }
            if ["classification", "outcome", "error"].iter().any(|key| {
                raw.get(*key)
                    .and_then(Value::as_str)
                    .is_none_or(str::is_empty)
            }) {
                return Err("committed agent-sandbox failure requires terminal classification, outcome and error".to_string());
            }
            // This CLI verifies the entire batch from genesis, so the first
            // unused sequence must be the number of links in the receipt.
            let next_sequence = raw
                .pointer("/committed_evidence_chain/receipt/links")
                .and_then(Value::as_array)
                .and_then(|links| u64::try_from(links.len()).ok());
            if next_sequence.is_none()
                || raw
                    .get("evidence_chain_next_sequence")
                    .and_then(Value::as_u64)
                    != next_sequence
            {
                return Err(
                    "agent-sandbox failure sequence differs from the committed receipt".to_string(),
                );
            }
            if raw.get("input_path").and_then(Value::as_str)
                != raw
                    .pointer("/replay_input/source_label")
                    .and_then(Value::as_str)
            {
                return Err(
                    "agent-sandbox failure input path differs from replay source".to_string(),
                );
            }
        }
        _ => {}
    }
    Ok(())
}

/// A report whose program can be run again.
enum ReplayableReport {
    Run(Box<ReplayableRunReport>, Option<Box<AgentSandboxReport>>),
    Failed(Box<ReplayableFailedRunReport>),
}

fn execute_run_report_replay(args: ReplayArgs) -> Result<i32, String> {
    let (mut output, _) = match load_replayable_report(&args)? {
        ReplayableReport::Run(report, summary) => {
            replay_run_report(&args, &report, summary.as_deref())?
        }
        ReplayableReport::Failed(report) => replay_failed_run_report(&args, &report)?,
    };
    attach_replay_tui_snapshot(&mut output, args.tui_snapshot)?;
    if let Some(path) = args.out {
        write_json_file(&path, &output)?;
    }
    print_json(&output)?;
    Ok(0)
}

fn load_replayable_report(args: &ReplayArgs) -> Result<ReplayableReport, String> {
    let raw_value = if args.evidence_trust.is_some() {
        load_json_file::<AuthenticatedReplayJson>(&args.trace).map(|doc| doc.0)
    } else {
        load_json_file::<serde_json::Value>(&args.trace)
    }
    .map_err(|error| {
        format!(
            "replay without --compare-trace requires a replayable frankenctl run report: {error}"
        )
    })?;
    if args.evidence_trust.is_some() {
        validate_authenticated_sandbox_shape(&raw_value)?;
    }
    let schema_version = raw_value
        .get("schema_version")
        .and_then(serde_json::Value::as_str);
    if schema_version == Some(LOWERING_REJECTION_SCHEMA_VERSION) {
        let rejection: RefusedProgramReport = serde_json::from_value(raw_value)
            .map_err(|error| format!("failed to parse the rejection report: {error}"))?;
        return Err(why_not_replayable(
            args.evidence_trust.as_ref(),
            &rejection.evidence_chain_artifact,
            &rejection.evidence_ledger_id,
            &rejection.trace_id,
        ));
    }
    if schema_version == Some(ORCHESTRATION_FAILURE_SCHEMA_VERSION) {
        let failed_report: ReplayableFailedRunReport =
            serde_json::from_value(raw_value).map_err(|error| {
                format!("failed to parse replayable orchestration failure report: {error}")
            })?;
        return Ok(ReplayableReport::Failed(Box::new(failed_report)));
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
        (sandbox.replay, Some(Box::new(sandbox.report)))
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
    Ok(ReplayableReport::Run(Box::new(report), sandbox_summary))
}

/// Everything a recorded run needs to be executed again.
struct PreparedReplay {
    orchestrator: ExecutionOrchestrator,
    package: ExtensionPackage,
    parse_goal: ParseGoal,
    egress_gate: Option<Arc<EgressGate>>,
    calls: Option<ReplayVerdict>,
    /// Set when another policy judges the run, which may then need inputs that
    /// were not recorded.
    recorded_io: Option<Arc<counterfactual::RecordedIo>>,
    /// Modules that the embedding host delivered instead of the filesystem.
    delivered: Option<(ResolutionOutcome, Option<ExecutionModuleResolver>)>,
    json_parse_mode: Option<JsonParseMode>,
}

/// How a run ended, and which path its `JSON.parse` calls took if it was
/// measured.
type Execution = (
    Result<OrchestratorResult, OrchestratorError>,
    Option<JsonParseProbe>,
);

impl PreparedReplay {
    /// Run the program once. An error here means that it did not start.
    fn execute(&mut self) -> Result<Execution, String> {
        let delivered = match self.delivered.take() {
            None => None,
            Some((entry, Some(resolver))) => Some((entry, resolver)),
            Some((_, None)) => {
                return Err("delivered-module replay requires a sealed resolver".to_string());
            }
        };
        let (orchestrator, package) = (&mut self.orchestrator, &self.package);
        Ok(JsonParseProbe::measure(
            self.json_parse_mode,
            || match delivered {
                Some((entry, resolver)) => {
                    orchestrator.execute_resolved_entry_with_resolver(package, &entry, resolver)
                }
                None => orchestrator.execute(package),
            },
        ))
    }
}

/// Answer host effects from the recording alone. An exact replay must consume
/// all of it; a run judged by `alternative` may stop early or ask for more.
fn install_recorded_io(
    orchestrator: &mut ExecutionOrchestrator,
    effects: Vec<(HostIoRequest, HostIoOutcome)>,
    provenance: HostIoExceptionProvenance,
    alternative: Option<&LossMatrix>,
) -> Result<Option<Arc<counterfactual::RecordedIo>>, String> {
    let Some(policy) = alternative else {
        let io = Arc::new(ReportHostIo::replaying(effects, provenance));
        orchestrator.set_host_io(io.clone(), Some(io));
        return Ok(None);
    };
    orchestrator
        .set_loss_matrix(policy.clone())
        .map_err(|error| format!("the alternative policy is unusable: {error}"))?;
    let io = Arc::new(counterfactual::RecordedIo::new(effects, provenance));
    orchestrator.set_host_io(io.clone(), Some(io.clone()));
    Ok(Some(io))
}

/// Rebuild the recorded run up to the point where its program starts. With an
/// `alternative`, only the loss table differs from the recording.
fn prepare_run_replay(
    input: &RunReplayInput,
    mode: ReplayMode,
    witness_trust: Option<CapabilityWitnessTrustRoot>,
    alternative: Option<&LossMatrix>,
    divergences: &mut Vec<String>,
) -> Result<PreparedReplay, String> {
    let parse_goal = parse_goal(&input.parse_goal)?;
    let package = if let Some(manifest) = input.agent_sandbox_manifest.as_ref() {
        if input.module_root.is_some() || input.capability_witness.is_some() {
            return Err(
                "sandbox replay contains unsupported execution authority overrides".to_string(),
            );
        }
        let package = manifest
            .to_extension_package(
                input.source.clone(),
                Some(input.source_label.clone()),
                env!("CARGO_PKG_VERSION"),
                input.commonjs_entry || parse_goal == ParseGoal::Module,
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
            metadata: input.overrides.run_metadata(),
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
        parser_options: input.overrides.parser_options(),
        witness_mode: input.witness_mode,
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
        run_runtime_config(input.instruction_budget, &input.overrides),
        input.overrides.ambient_authority(),
        evidence_authority,
    )
    .map_err(|error| format!("failed to initialize replay execution orchestrator: {error}"))?;
    input
        .overrides
        .give_program_arguments(&mut orchestrator, &input.source_label);
    if input.profile_execution {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if input.json_parse_probe.is_some()
        && (input.profile_execution || input.agent_sandbox_manifest.is_some())
    {
        return Err("JSON parse diagnostics require an unprofiled run".to_string());
    }
    if input.safe_mode {
        orchestrator.set_safe_mode(true);
    }
    if let Some(witness) = input.capability_witness.as_ref() {
        orchestrator.set_capability_witness(witness.clone());
    }
    if let Some(trust_root) = witness_trust {
        orchestrator.set_capability_witness_trust_root(trust_root);
    }
    orchestrator.set_clock_epoch_ms(input.clock_epoch_ms);
    orchestrator.set_capture_ifc_audit(input.ifc_flow_audit.is_some());
    if let Some(ingress) = input.data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    if input.module_hashes_exact {
        let hashes = input.imported_module_hashes.clone();
        match alternative {
            None => orchestrator.set_expected_imported_module_hashes(hashes),
            Some(_) => orchestrator.set_recorded_module_hashes(hashes),
        }
    } else if !input.imported_module_hashes.is_empty() {
        if alternative.is_some() {
            return Err(
                "this older report does not record which module files the program read".to_string(),
            );
        }
        if let Some(root) = input.module_root.as_deref() {
            let current_hashes = snapshot_module_root_hashes(Path::new(root))?;
            if current_hashes != input.imported_module_hashes {
                let detail =
                    "imported module files under module_root drifted from recorded content hashes"
                        .to_string();
                if mode == ReplayMode::Strict {
                    return Err(format!("strict re-execution divergence: {detail}"));
                }
                divergences.push(detail);
            }
        } else {
            let detail = "recorded imported_module_hashes present without module_root".to_string();
            if mode == ReplayMode::Strict {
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
    let recorded_io = install_recorded_io(
        &mut orchestrator,
        input.host_effect_transcript.clone(),
        provenance,
        alternative,
    )?;
    let egress_gate = install_replay_egress(
        &mut orchestrator,
        &input.extension_id,
        input.egress.as_ref(),
    )?;
    let calls = calls::install_replay_calls(&mut orchestrator, input.calls.as_ref());
    Ok(PreparedReplay {
        orchestrator,
        package,
        parse_goal,
        egress_gate,
        calls,
        recorded_io,
        delivered: None,
        json_parse_mode: input.json_parse_probe.map(|probe| probe.mode),
    })
}

/// Run a completed report's program again and compare it with the report.
fn replay_run_report(
    args: &ReplayArgs,
    report: &ReplayableRunReport,
    sandbox_summary: Option<&AgentSandboxReport>,
) -> Result<(ReplayCommandOutput, JudgedRun), String> {
    // This preflight precedes source preparation and every execution effect.
    // No identity or digest embedded in the claimant report is a trust input.
    let evidence_trust_snapshot_digest = args
        .evidence_trust
        .as_ref()
        .map(|trust| authenticate_run_report_evidence(report, trust))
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
        program_exit_code: report.program_exit_code,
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

    let mut prepared = prepare_run_replay(input, args.mode, witness_trust, None, &mut divergences)?;
    let (execution, probe) = prepared.execute()?;
    let replayed = execution.map_err(|error| format!("re-execution failed: {error}"))?;
    let orchestrator = &prepared.orchestrator;
    divergences.extend(calls::replayed_calls_divergence(prepared.calls.as_ref()));
    if egress_diverged(prepared.egress_gate.as_ref(), input.egress.as_ref()) {
        divergences.push("spent egress approvals differ from the recording".to_string());
    }
    if probe != input.json_parse_probe {
        divergences.push("JSON parse path counts differ from the recording".to_string());
    }
    if let Some(expected) = &input.ifc_flow_audit
        && (input.agent_sandbox_manifest.is_none()
            || orchestrator.last_ifc_runtime_flow_audit() != Some(expected))
    {
        divergences.push("IFC sink checks differ from the recording".to_string());
    }

    let actual_unsigned = UnsignedExecutionContent {
        ir4_witness_hash: replayed.ir4_witness.content_hash().to_hex(),
        ir4_witness: replayed.ir4_witness.clone(),
        execution_value: replayed.execution_value.clone(),
        instructions_executed: replayed.instructions_executed,
        console_output: replayed.console_output.clone(),
        dropped_console_entries: replayed.dropped_console_entries,
        program_exit_code: replayed.exit_code,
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
    let decision_divergences = run_report_decision_divergences(report, &replayed);
    let mut decisions_match = decision_divergences.is_empty();
    divergences.extend(decision_divergences);
    if let (Some(summary), Some(manifest)) =
        (sandbox_summary, input.agent_sandbox_manifest.as_ref())
    {
        let module = prepared.parse_goal == ParseGoal::Module;
        let mut actual = AgentSandboxReport::from_run(manifest, &replayed, module)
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
    let judged = JudgedRun::completed(orchestrator, &replayed);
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
        earlier_loss_table: earlier_loss_table_differences(report, &replayed),
        fleet_nodes: None,
        tui_frame_hash: None,
        tui_snapshot: None,
        observability_mode: default_capture_observability_mode(),
    };
    Ok((output, judged))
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

// An incompatible compilation can produce exactly the same terminal error
// and host effects. Name the divergent fields without echoing private data.
fn failure_prefix_detail(
    expected: &FailedExecutionReplayContext,
    actual: &FailedExecutionReplayContext,
) -> String {
    let fields = [
        ("IR3 hash", actual.ir3_hash != expected.ir3_hash),
        ("error", actual.error != expected.error),
        (
            "instruction count",
            actual.instructions_executed != expected.instructions_executed,
        ),
        (
            "console",
            actual.console_output != expected.console_output
                || actual.dropped_console_entries != expected.dropped_console_entries,
        ),
        (
            "randomness",
            actual.randomness_transcript != expected.randomness_transcript,
        ),
        (
            "modules",
            actual.imported_module_hashes != expected.imported_module_hashes
                || actual.delivered_modules != expected.delivered_modules,
        ),
        (
            "host effects",
            actual.host_effect_transcript != expected.host_effect_transcript,
        ),
    ];
    let changed: Vec<_> = fields
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect();
    format!(
        "re-executed failure prefix differs in {}",
        changed.join(", ")
    )
}

/// [`prepare_run_replay`] for a run that ended in an error.
fn prepare_failed_run_replay(
    input: &FailedRunReplayInput,
    witness_trust: Option<CapabilityWitnessTrustRoot>,
    alternative: Option<&LossMatrix>,
) -> Result<PreparedReplay, String> {
    let parse_goal = parse_goal(&input.parse_goal)?;
    let package = if let Some(manifest) = input.agent_sandbox_manifest.as_ref() {
        if input.module_root.is_some() || input.capability_witness.is_some() {
            return Err(
                "sandbox replay contains unsupported execution authority overrides".to_string(),
            );
        }
        let package = manifest
            .to_extension_package(
                input.source.clone(),
                Some(input.source_label.clone()),
                env!("CARGO_PKG_VERSION"),
                input.commonjs_entry || parse_goal == ParseGoal::Module,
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
            metadata: input.overrides.run_metadata(),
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
        parser_options: input.overrides.parser_options(),
        witness_mode: input.witness_mode,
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
        run_runtime_config(input.instruction_budget, &input.overrides),
        input.overrides.ambient_authority(),
        evidence_authority,
    )
    .map_err(|error| format!("failed to initialize replay execution orchestrator: {error}"))?;
    input
        .overrides
        .give_program_arguments(&mut orchestrator, &input.source_label);
    if let Some(witness) = input.capability_witness.as_ref() {
        orchestrator.set_capability_witness(witness.clone());
    }
    if input.profile_execution {
        orchestrator.enable_profiling(ProfilingConfig::default());
    }
    if input.json_parse_probe.is_some()
        && (input.profile_execution || input.agent_sandbox_manifest.is_some())
    {
        return Err("JSON parse diagnostics require an unprofiled run".to_string());
    }
    if input.safe_mode {
        orchestrator.set_safe_mode(true);
    }
    if let Some(trust_root) = witness_trust {
        orchestrator.set_capability_witness_trust_root(trust_root);
    }
    orchestrator.set_clock_epoch_ms(input.clock_epoch_ms);
    orchestrator.set_capture_ifc_audit(input.ifc_flow_audit.is_some());
    if let Some(ingress) = input.data_contract_ingress.as_ref() {
        orchestrator.set_data_contract_ingress(ingress.clone());
    }
    if let Some(execution) = input.execution.as_ref() {
        let hashes = execution.imported_module_hashes.clone();
        match alternative {
            None => orchestrator.set_expected_imported_module_hashes(hashes),
            Some(_) => orchestrator.set_recorded_module_hashes(hashes),
        }
        if input.host_io_exception_provenance != Some(HostIoExceptionProvenance::ProviderInternal) {
            return Err("failed-run filesystem exception provenance is not replayable".to_string());
        }
    }
    let delivered = input
        .execution
        .as_ref()
        .and_then(|execution| {
            execution
                .delivered_modules
                .as_ref()
                .map(|modules| (execution, modules))
        })
        .map(|(execution, modules)| {
            if !execution.imported_module_hashes.is_empty() || input.module_root.is_some() {
                return Err(
                    "delivered-module replay cannot contain filesystem module inputs".to_string(),
                );
            }
            if modules.entry.module.record.source != input.source
                || modules.entry.module.record.id != input.source_label
            {
                return Err(
                    "delivered-module entry differs from the signed replay source".to_string(),
                );
            }
            modules
                .replay(orchestrator.module_replay_limits())
                .map_err(|error| format!("delivered-module replay inputs are invalid: {error}"))
        })
        .transpose()?;
    // Every failed replay uses an exact recording, even when it is empty.
    // Neither the manifest's root nor its budgeted live provider is reopened.
    let recorded_io = install_recorded_io(
        &mut orchestrator,
        input
            .execution
            .as_ref()
            .map(|execution| execution.host_effect_transcript.clone())
            .unwrap_or_default(),
        HostIoExceptionProvenance::ProviderInternal,
        alternative,
    )?;
    let egress_gate = install_replay_egress(
        &mut orchestrator,
        &input.extension_id,
        input.egress.as_ref(),
    )?;

    let calls = calls::install_replay_calls(&mut orchestrator, input.calls.as_ref());
    Ok(PreparedReplay {
        orchestrator,
        package,
        parse_goal,
        egress_gate,
        calls,
        recorded_io,
        delivered,
        json_parse_mode: input.json_parse_probe.map(|probe| probe.mode),
    })
}

/// Run a failed report's program again and compare it with the report.
fn replay_failed_run_report(
    args: &ReplayArgs,
    report: &ReplayableFailedRunReport,
) -> Result<(ReplayCommandOutput, JudgedRun), String> {
    let artifact = report.committed_evidence_chain.as_ref().ok_or_else(|| {
        "failed-run replay requires a committed_evidence_chain artifact".to_string()
    })?;
    let Some(input) = report.replay_input.as_ref() else {
        return Err(why_not_replayable(
            args.evidence_trust.as_ref(),
            artifact,
            &report.evidence_ledger_id,
            &report.trace_id,
        ));
    };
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
        .map(|trust| authenticate_failed_run_report_evidence(report, artifact, input, trust))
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

    let mut prepared = prepare_failed_run_replay(input, witness_trust, None)?;

    let mut ir3_hash_match = input.execution.as_ref().map(|_| false);
    let mut execution_content_match = input.execution.as_ref().map(|_| false);
    let mut randomness_transcript_match = input.execution.as_ref().map(|_| false);
    let mut replayed_events = 0;

    let (execution, probe) = prepared.execute()?;
    let orchestrator = &prepared.orchestrator;
    divergences.extend(calls::replayed_calls_divergence(prepared.calls.as_ref()));
    if probe != input.json_parse_probe {
        divergences.push("JSON parse path counts differ from the recorded failure".to_string());
    }
    if egress_diverged(prepared.egress_gate.as_ref(), input.egress.as_ref()) {
        divergences.push("spent egress approvals differ from the recorded failure".to_string());
    }
    if let Some(expected) = &input.ifc_flow_audit
        && (input.agent_sandbox_manifest.is_none()
            || orchestrator.last_ifc_runtime_flow_audit() != Some(expected))
    {
        divergences.push("IFC sink checks differ from the recorded failure".to_string());
    }
    let judged = match execution {
        Ok(replayed) => {
            divergences.push(format!(
                "expected {expected_outcome}, but re-execution completed without failure"
            ));
            JudgedRun::completed(orchestrator, &replayed)
        }
        Err(replayed_error) => {
            if let Some(expected) = input.execution.as_ref() {
                if input.agent_sandbox_manifest.is_some()
                    && evidence_trust_snapshot_digest.is_some()
                {
                    let message = format_sandbox_error(
                        Path::new(&input.source_label),
                        &replayed_error,
                        orchestrator,
                    );
                    if report.error.as_deref() != Some(message.as_str()) {
                        divergences.push(
                            "agent-sandbox error text differs from the re-executed failure"
                                .to_string(),
                        );
                    }
                }
                match orchestrator.last_failed_execution_replay_context() {
                    Some(actual) => {
                        ir3_hash_match = Some(actual.ir3_hash == expected.ir3_hash);
                        randomness_transcript_match =
                            Some(actual.randomness_transcript == expected.randomness_transcript);
                        execution_content_match = Some(actual == expected);
                        replayed_events = actual.randomness_transcript.events.len() as u64;
                        if actual != expected {
                            divergences.push(failure_prefix_detail(expected, actual));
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
                    // `failed_run_evidence_divergences` has checked the type
                    // and action of each record by the rule of its own schema.
                    // They are only comparable within one schema.
                    let same_ending = precedes_schema_2_1(reported)
                        || (reported.decision_type == actual.decision_type
                            && reported.candidates == actual.candidates
                            && reported.chosen_action == actual.chosen_action);
                    if !same_ending
                        || reported.constraints != actual.constraints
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
            JudgedRun::failed(orchestrator, &replayed_error)
        }
    };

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
        earlier_loss_table: None,
        fleet_nodes: None,
        tui_frame_hash: None,
        tui_snapshot: None,
        observability_mode: default_capture_observability_mode(),
    };
    Ok((output, judged))
}

/// The one entry that says how a run ended. Records before schema 2.1 carry no
/// such mark.
fn terminal_record(artifact: &EvidenceChainArtifact) -> Option<&EvidenceEntry> {
    artifact
        .entries
        .iter()
        .find(|entry| entry.metadata.contains_key(TERMINAL_RECORD))
}

/// The reason a report's signed record gives for having no replay. With a trust
/// snapshot the record is authenticated first.
fn why_not_replayable(
    trust: Option<&ReplayEvidenceTrustArgs>,
    artifact: &EvidenceChainArtifact,
    ledger_id: &str,
    trace_id: &str,
) -> String {
    let authenticate = |trust: &ReplayEvidenceTrustArgs| -> Result<(), String> {
        load_pinned_runtime_snapshot(trust)?
            .0
            .to_runtime_registry()
            .map_err(|error| format!("invalid runtime trust registry: {error}"))?
            .verify_chain_artifact(artifact, ledger_id, trace_id, 0, None)
            .map_err(|error| format!("signed evidence chain rejected: {error}"))
    };
    let authenticity = match trust.map(authenticate) {
        Some(Err(error)) => return error,
        Some(Ok(())) => "authenticated",
        None => "unauthenticated",
    };
    let reason = terminal_record(artifact)
        .and_then(|record| record.metadata.get(REPLAY_UNAVAILABLE))
        .map_or("the report has no replay_input payload", String::as_str);
    format!("this run cannot be replayed: {reason} ({authenticity} record)")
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
    // Schema 2.0 filed every failed run as `terminate` and kept the exact error
    // in the record. Since 2.1 the record has a type for each kind of ending
    // and only the context hash commits to the error.
    let marked = !precedes_schema_2_1(entry);
    if marked {
        if !entry.metadata.contains_key(TERMINAL_RECORD) {
            divergences.push("failed-run evidence is not a terminal record".to_string());
        }
        if let Some(execution) = input.execution.as_ref()
            && entry.decision_type != execution.decision_type()
        {
            divergences.push("the decision type does not match the recorded error".to_string());
        }
    } else if entry.decision_type != DecisionType::SecurityAction
        || entry.chosen_action.action_name != "terminate"
        || entry.candidates.len() != 1
        || entry.candidates[0].action_name != "Terminate"
    {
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
            || (!marked && entry.metadata.get("interpreter_error") != Some(&encoded_error))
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
    goal: Option<ParseGoal>,
    trace_path: &Path,
) -> Result<ReplayStateProducer, String> {
    let (goal, commonjs) = goal.map_or_else(
        || goal_of_file(input, &ParserOptions::for_programs()),
        |goal| (goal, false),
    );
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
            &ParserOptions::for_programs(),
        )
        .map_err(|error| format!("parse failed for `{source_label}`: {error}"))?;
    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        &source_label,
        &prepared.prepared_source,
    );
    let typed_hostcall_annotations = prepared
        .normalization_output
        .as_ref()
        .map(|out| out.typed_hostcall_annotations.clone());
    let mut context = LoweringContext::new(
        "replay-debug".to_string(),
        "replay-debug".to_string(),
        "replay-debug".to_string(),
    )
    .with_ambient_authority_grant(AmbientAuthorityGrant::CheckedAtUse)
    .with_typed_hostcall_annotations(typed_hostcall_annotations);
    if commonjs {
        context = context.with_authenticated_commonjs_runtime_bindings();
    }
    let lowering = lower_ir0_to_ir3(&ir0, &context)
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
    config.process_is_global = true;
    config.process_shape_read_allowed = true;
    config.ordinary_environment = Some(Vec::new());
    if commonjs {
        config.commonjs_entry = true;
        config
            .granted_capabilities
            .insert(RuntimeCapability::ModuleLoad);
    }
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
        let (report, iteration_events) =
            run_tier_control_perf_with_witness(&corpus, &config, args.witness_mode);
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

    let (report, iteration_events) =
        run_differential_perf_with_witness(&corpus, &config, args.witness_mode);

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
        "witness_mode": report.environment.witness_mode,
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
                    None,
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
                    result.typed_hostcall_annotations.as_deref(),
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
    execute_react_build_with_contract(args, &contract)
}

fn execute_react_build_with_contract(
    args: ReactBuildArgs,
    contract: &ReactCapabilityContract,
) -> Result<i32, String> {
    if !args.entry.exists() {
        return Err(format!(
            "react build requires an existing --entry <path> (missing `{}`)",
            args.entry.display()
        ));
    }
    let row = select_react_build_row(contract, args.target)?;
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
        let mut compile = react_compile_config(
            ReactSourceForm::Jsx,
            Some(args.runtime_mode),
            args.build_mode,
            true,
        );
        compile.generate_source_maps = true;
        let build_mode = match compile.lowering_config.build_mode {
            ReactBuildMode::Development => "development",
            ReactBuildMode::Production => "production",
        };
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
                    "Built {} source modules and {} strict CommonJS factories in {build_mode} mode; entry `{}`. This is the bounded client-build preview; external runtime providers are declared in the import map.",
                    build.modules.len(),
                    build.supporting_assets.len(),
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
    supporting_assets: &[frankenengine_engine::react_client_build::ReactClientSupportingAsset],
    entry_asset: &str,
) -> Result<BTreeMap<PathBuf, Vec<u8>>, String> {
    let mut assets = BTreeMap::<PathBuf, Vec<u8>>::new();
    for (asset_path, code, source_map, output_hash) in modules
        .iter()
        .map(|module| {
            (
                module.asset_path.as_str(),
                module.code.as_str(),
                module.source_map.as_deref(),
                &module.output_hash,
            )
        })
        .chain(supporting_assets.iter().map(|asset| {
            (
                asset.asset_path.as_str(),
                asset.code.as_str(),
                asset.source_map.as_deref(),
                &asset.output_hash,
            )
        }))
    {
        let path = PathBuf::from(asset_path);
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
        if ContentHash::compute(code.as_bytes()) != *output_hash {
            return Err(format!(
                "React output hash mismatch for `{}`",
                path.display()
            ));
        }
        if assets
            .insert(path.clone(), code.as_bytes().to_vec())
            .is_some()
        {
            return Err(format!("duplicate React output asset `{}`", path.display()));
        }
        if let Some(source_map) = source_map {
            let map_path = PathBuf::from(format!("{asset_path}.map"));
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
    let mut assets =
        collect_react_module_assets(&build.modules, &build.supporting_assets, &build.entry_asset)?;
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
    let mut assets = collect_react_module_assets(&build.modules, &[], &build.entry_asset)?;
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
    let mut assets = collect_react_module_assets(
        &build.client.modules,
        &build.client.supporting_assets,
        &build.entry_asset,
    )?;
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

fn is_typescript_declaration_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
        })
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
            && !is_typescript_declaration_file(&path)
            && matches!(
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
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
            .unwrap_or("jsx")
            .to_ascii_lowercase();
        let (source_form, language) = match ext.as_str() {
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
                        &ParserOptions::for_programs(),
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

        if matches!(ext.as_str(), "cjs" | "cts") || hazards.common_js {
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
                Expression::New {
                    callee, arguments, ..
                } => {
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
                usage: "frankenctl react build --entry <path> --target <ssr|client|hydration> [--root <project>] [--runtime <classic|automatic|jsx-dev>] [--mode <development|production>] [--external <specifier>=<URL>] [--out-dir <assets>] [--out <report.json>]".to_string(),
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
        GatesMode::ZeroPlaceholder {
            out_dir,
            waivers,
            scan_src,
            workspace_root,
            allow_sibling_skew,
        } => {
            let effective_root = workspace_root.or_else(current_global_workspace_root);
            let resolved_scan_src = match scan_src {
                Some(path) => path,
                None => frankenengine_engine::workspace_locator::resolve_engine_asset(
                    effective_root.as_deref(),
                    "src",
                )
                .map_err(|e| format!("{e} You can also pass `--scan-src <DIR>` to scan a source directory directly."))?,
            };
            let binary = resolve_sibling_binary_checked(
                "franken_zero_placeholder_gate",
                current_allow_sibling_skew(allow_sibling_skew),
            )?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let mut cmd = Command::new(&binary);
            apply_workspace_root_env(&mut cmd, effective_root.as_deref());
            cmd.arg("--out-dir")
                .arg(path_to_str(&out_dir)?)
                .arg("--epoch")
                .arg("100")
                .arg("--scan-src")
                .arg(path_to_str(&resolved_scan_src)?);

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
        GatesMode::SignatureDrift {
            out_dir,
            config,
            allow_sibling_skew,
        } => {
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
            let binary = resolve_sibling_binary_checked(
                "franken_signature_drift_gate",
                current_allow_sibling_skew(allow_sibling_skew),
            )?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;
            let mut cmd = Command::new(&binary);
            apply_workspace_root_env(&mut cmd, current_global_workspace_root().as_deref());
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
        ReportsMode::LoweringGap { input, out } => {
            use frankenengine_engine::lowering_gap_inventory::{
                scan_source_path_for_lowering_gaps, write_lowering_gap_inventory_bundle,
            };

            if let Some(input_path) = input {
                let report = scan_source_path_for_lowering_gaps(&input_path)?;
                if let Some(out_path) = &out {
                    if out_path.is_dir() || out_path.extension().is_none() {
                        std::fs::create_dir_all(out_path).map_err(|e| {
                            format!("failed to create `{}`: {e}", out_path.display())
                        })?;
                        write_json_file(&out_path.join("lowering_gap_source_scan.json"), &report)?;
                    } else {
                        write_json_file(out_path, &report)?;
                    }
                }
                print_json(&report)?;
                return Ok(
                    if report.parse_failed_count > 0 || report.lowering_failed_count > 0 {
                        2
                    } else {
                        0
                    },
                );
            }

            // Same lib entry point as the `franken_lowering_gap_inventory`
            // operator binary, probing all 7 canonical lowering sites live.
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
            println!(
                "✅ Lowering-gap inventory bundle written (scope=canonical_7_site_live_probe)"
            );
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
            workspace_root,
            allow_sibling_skew,
        } => {
            let effective_root = workspace_root.or_else(current_global_workspace_root);
            let binary = resolve_sibling_binary_checked(
                "franken_test262_runner",
                current_allow_sibling_skew(allow_sibling_skew),
            )?;
            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let mut cmd = Command::new(&binary);
            apply_workspace_root_env(&mut cmd, effective_root.as_deref());
            cmd.arg("--output-root").arg(path_to_str(&out_dir)?);

            if let Some(root) = &effective_root {
                cmd.arg("--workspace-root").arg(path_to_str(root)?);
            }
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
        TestMode::Lockstep {
            config,
            out,
            workspace_root,
            allow_sibling_skew,
        } => {
            // Delegate to the canonical lockstep harness binary (same
            // crate) so there is exactly one lockstep implementation;
            // `--config` maps to the runner's primary `--runtime-specs`
            // input.
            let effective_root = workspace_root.or_else(current_global_workspace_root);
            let binary = resolve_sibling_binary_checked(
                "franken_lockstep_runner",
                current_allow_sibling_skew(allow_sibling_skew),
            )?;
            let mut cmd = Command::new(&binary);
            apply_workspace_root_env(&mut cmd, effective_root.as_deref());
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

/// Resolve and build-fingerprint-verify an internal operator binary that ships
/// in the same crate as `frankenctl`. Prefers a sibling of the running
/// executable (the cargo target layout), then falls back to `PATH` lookup.
/// Fails closed with `SiblingBinarySkewError` if the sibling binary does not
/// report the expected operator, fingerprint schema, build fingerprint and CLI ABI version,
/// unless `allow_skew` is explicitly set.
fn resolve_sibling_binary_checked(name: &str, allow_skew: bool) -> Result<PathBuf, String> {
    let candidate = locate_sibling_binary_path(name)?;
    let verification = frankenengine_engine::workspace_locator::verify_sibling_binary_fingerprint(
        "frankenctl",
        name,
        &candidate,
        frankenengine_engine::workspace_locator::BUILD_FINGERPRINT,
        frankenengine_engine::workspace_locator::SIBLING_CLI_ABI_VERSION,
        allow_skew,
    )
    .map_err(|err| err.to_string())?;
    if verification.skew_overridden {
        eprintln!("WARNING: {}", verification.diagnostic_event);
    }
    Ok(candidate)
}

fn locate_sibling_binary_path(name: &str) -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
        && let Some(path) = sibling_in_dir(dir, name)
    {
        return Ok(path);
    }
    if let Some(path) = which_on_path_resolved(name) {
        return Ok(path);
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
fn which_on_path_resolved(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

fn execute_synth(args: SynthArgs) -> Result<i32, String> {
    match args.mode {
        SynthMode::KernelContract { input, out_dir } => {
            use frankenengine_engine::kernel_synthesis_contract::{
                KernelSchema, evaluate_kernel_corpus,
            };

            #[derive(Deserialize)]
            struct KernelSchemaWrapper {
                schemas: Vec<KernelSchema>,
            }

            let raw = fs::read_to_string(&input).map_err(|e| {
                format!(
                    "failed to read kernel-contract --input `{}`: {e}",
                    input.display()
                )
            })?;
            let schemas: Vec<KernelSchema> = serde_json::from_str::<Vec<KernelSchema>>(&raw)
                .or_else(|_| {
                    serde_json::from_str::<KernelSchemaWrapper>(&raw).map(|wrapper| wrapper.schemas)
                })
                .map_err(|e| {
                    format!(
                        "invalid kernel-contract --input `{}` (expected JSON array of KernelSchema or {{\"schemas\": [...]}}): {e}",
                        input.display()
                    )
                })?;

            let (corpus, envelope, manifest) = evaluate_kernel_corpus(schemas)
                .map_err(|e| format!("kernel-contract evaluation failed: {e}"))?;

            std::fs::create_dir_all(&out_dir)
                .map_err(|e| format!("Failed to create output directory: {e}"))?;

            let contract_path = out_dir.join("kernel_contract.json");
            write_json_file(&contract_path, &manifest)?;

            let corpus_path = out_dir.join("kernel_corpus.json");
            write_json_file(&corpus_path, &corpus)?;

            let envelope_path = out_dir.join("synthesis_envelope.json");
            write_json_file(&envelope_path, &envelope)?;

            println!("✅ Kernel contract synthesis completed");
            println!("📄 Input: {}", input.display());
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
        SynthMode::LawMining { input, out } => {
            use frankenengine_engine::law_mining::{LawMiningCatalog, LawMiningFixture};

            let fixture = load_json_file::<LawMiningFixture>(&input)?;
            if fixture.counterexamples.is_empty() && fixture.evidence_entries.is_empty() {
                return Err(format!(
                    "law-mining --input `{}` contains neither counterexamples nor evidence_entries",
                    input.display()
                ));
            }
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
        OrchestrateMode::ContextRefactor {
            out,
            workspace_root,
        } => {
            use frankenengine_engine::control_plane_mock_inventory::{
                evaluate_orchestrator_context_refactor_in_root,
                orchestrator_context_refactor_exit_code,
            };

            let effective_root = workspace_root.or_else(current_global_workspace_root);
            let resolution = frankenengine_engine::workspace_locator::resolve_workspace_root(
                effective_root.as_deref(),
            )
            .map_err(|e| format!("context refactor workspace resolution failed: {e}"))?;
            let (contract, report) =
                evaluate_orchestrator_context_refactor_in_root(&resolution.root)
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
        OrchestrateMode::TailLatency { input, out_dir } => {
            use frankenengine_engine::tail_latency_control_plane::{
                TailLatencyControlPlaneInput, write_tail_latency_control_plane_bundle_from_input,
            };

            let latency_input = load_json_file::<TailLatencyControlPlaneInput>(&input)?;
            let command_lines = vec![format!(
                "frankenctl orchestrate tail-latency --input {} --out-dir {}",
                input.display(),
                out_dir.display()
            )];
            let artifacts = write_tail_latency_control_plane_bundle_from_input(
                &out_dir,
                &latency_input,
                &command_lines,
            )
            .map_err(|e| format!("tail latency control-plane bundle failed: {e}"))?;

            let report_bytes = fs::read(&artifacts.report_path)
                .map_err(|e| format!("failed to read tail latency report: {e}"))?;
            let report_hash = ContentHash::compute(&report_bytes).to_hex();
            println!("✅ Tail latency control-plane bundle completed");
            println!("📄 Input: {}", input.display());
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
        RuntimeMode::ConformalDrift {
            input,
            output,
            summary,
        } => {
            let snapshot = load_json_file::<ConformalDriftSnapshot>(&input)?;
            let assessment = assess_conformal_drift(&snapshot)
                .map_err(|error| format!("conformal drift assessment failed: {error}"))?;

            if let Some(output_path) = output {
                if let Some(parent) = output_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent).map_err(|error| {
                        format!(
                            "failed to create output directory `{}`: {error}",
                            parent.display()
                        )
                    })?;
                }
                write_json_file(&output_path, &assessment)?;
            }

            if summary {
                println!("{}", assessment.render_summary());
            } else {
                print_json(&assessment)?;
            }

            Ok(assessment.action.exit_code())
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
    typed_hostcall_annotations: Option<
        &[frankenengine_engine::lowering_pipeline::TypedHostcallAnnotation],
    >,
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
        typed_hostcall_annotations: typed_hostcall_annotations.map(<[_]>::to_vec),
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

// A digest per module detects edits to that module. A verifier also needs
// to reject a different, internally consistent module and its matching digest.
fn validate_compile_chain(
    artifact: &CompileArtifact,
    hashes: &[ContentHash; 4],
    errors: &mut Vec<String>,
) {
    use frankenengine_engine::ir_contract::{
        IrLevel, verify_ir1_source, verify_ir3_specialization, verify_schema_version,
    };

    let ir0 = &artifact.ir0;
    let lowering = &artifact.lowering;
    if artifact.parse_goal != ir0.tree.goal.as_str() {
        errors.push("parse_goal differs from the IR0 syntax tree".to_string());
    }
    // Parser provenance is separate from the caller's lowering context.
    // Materialize from the saved tree without reopening the named path.
    if let Err(error) = artifact
        .parse_event_ir
        .materialize_from_syntax_tree(&ir0.tree)
    {
        errors.push(format!("parse_event_ir does not describe IR0: {error}"));
    }

    for (header, level, parent) in [
        (&ir0.header, IrLevel::Ir0, None),
        (&lowering.ir1.header, IrLevel::Ir1, Some(hashes[0])),
        (&lowering.ir2.header, IrLevel::Ir2, Some(hashes[1])),
        (&lowering.ir3.header, IrLevel::Ir3, Some(hashes[2])),
    ] {
        if header.level != level || header.source_label != artifact.source_path {
            errors.push(format!("{level:?} level or source label mismatch"));
        }
        if header.source_hash != parent {
            errors.push(format!("{level:?} predecessor hash mismatch"));
        }
    }
    for result in [
        verify_schema_version(&ir0.header),
        verify_ir1_source(&lowering.ir1, &hashes[0]),
        verify_schema_version(&lowering.ir2.header),
        verify_ir3_specialization(&lowering.ir3),
    ] {
        if let Err(error) = result {
            errors.push(format!("invalid compile IR: {error}"));
        }
    }

    let proof = &lowering.ir2_flow_proof_artifact;
    if !proof.has_valid_id()
        || proof.module_id != artifact.source_path
        || proof.trace_id != artifact.trace_id
        || proof.decision_id != artifact.decision_id
        || proof.policy_id != artifact.policy_id
    {
        errors.push("IR2 flow proof identity or context mismatch".to_string());
    }

    // Missing checks must not turn a failed pass into an empty success.
    let passes: [(&str, &[&str]); 3] = [
        (
            "ir0_to_ir1",
            &["source_hash_linkage", "scope_binding_ids_unique"],
        ),
        (
            "ir1_to_ir2",
            &[
                "source_hash_linkage",
                "hostcall_capability_required",
                "ir2_flow_metrics_consistent",
                "ir2_static_flow_coverage_ratio",
            ],
        ),
        (
            "ir2_to_ir3",
            &[
                "source_hash_linkage",
                "function_table_present",
                "terminal_halt_instruction",
                "resolved_control_flow_targets",
            ],
        ),
    ];
    if lowering.witnesses.len() != passes.len() || lowering.isomorphism_ledger.len() != passes.len()
    {
        errors.push("expected one witness and ledger entry per lowering pass".to_string());
        return;
    }
    let counts = [
        ir0.tree.body.len(),
        lowering.ir1.ops.len(),
        lowering.ir2.ops.len(),
        lowering.ir3.instructions.len(),
    ];
    let digests = hashes
        .each_ref()
        .map(|hash| format!("sha256:{}", hash.to_hex()));
    for (i, (pass, checks)) in passes.into_iter().enumerate() {
        let witness = &lowering.witnesses[i];
        let entry = &lowering.isomorphism_ledger[i];
        if witness.pass_id != pass
            || witness.input_hash != digests[i]
            || witness.output_hash != digests[i + 1]
            || witness.rollback_token != digests[i]
            || witness.invariant_checks.len() != checks.len()
            || witness
                .invariant_checks
                .iter()
                .zip(checks)
                .any(|(check, name)| !check.passed || check.name != *name)
        {
            errors.push(format!("{pass} witness mismatch or failed invariant"));
        }
        if entry.pass_id != pass
            || entry.input_hash != digests[i]
            || entry.output_hash != digests[i + 1]
            || entry.input_op_count != counts[i] as u64
            || entry.output_op_count != counts[i + 1] as u64
        {
            errors.push(format!("{pass} ledger mismatch"));
        }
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

    let hashes = [
        artifact.ir0.content_hash(),
        artifact.lowering.ir1.content_hash(),
        artifact.lowering.ir2.content_hash(),
        artifact.lowering.ir3.content_hash(),
    ];
    validate_compile_chain(artifact, &hashes, &mut errors);
    for (level, recorded) in [
        &artifact.hashes.ir0,
        &artifact.hashes.ir1,
        &artifact.hashes.ir2,
        &artifact.hashes.ir3,
    ]
    .into_iter()
    .enumerate()
    {
        let expected = hashes[level].to_string();
        if recorded != &expected {
            errors.push(format!(
                "ir{level} hash mismatch: expected `{expected}`, got `{recorded}`"
            ));
        }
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

    let expected_events = [
        "ir0_to_ir1_lowered",
        "ir1_to_ir2_lowered",
        "ir2_flow_check_completed",
        "ir2_to_ir3_lowered",
    ];
    if artifact.lowering.events.len() != expected_events.len()
        || artifact
            .lowering
            .events
            .iter()
            .zip(expected_events)
            .any(|(event, name)| {
                event.trace_id != artifact.trace_id
                    || event.decision_id != artifact.decision_id
                    || event.policy_id != artifact.policy_id
                    || event.component != "lowering_pipeline"
                    || event.event != name
                    || event.outcome != "pass"
                    || event.error_code.is_some()
            })
    {
        errors.push("lowering event sequence, context or outcome mismatch".to_string());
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
            "invalid React build mode `{other}` (expected development|production)"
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

fn next_bounded_limit(args: &[String], index: &mut usize, max: u64) -> Result<u64, String> {
    let flag = args[*index].as_str();
    let value = parse_positive_u64(&next_arg(args, index, flag)?, flag)?;
    if value > max {
        return Err(format!("{flag} must be at most {max}"));
    }
    Ok(value)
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

fn write_json_bytes_stdout(encoded: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(encoded)
        .and_then(|()| stdout.write_all(b"\n"))
        .map_err(|error| format!("failed to write JSON output to stdout: {error}"))
}

/// Preserve serde_json's two-space layout, including inline empty containers.
/// Signed reports have millions of indented lines. Copy a line prefix in one
/// write for common depths and leave all scalar rendering to serde_json.
#[derive(Default)]
struct ReportFormatter {
    depth: usize,
    nonempty: bool,
}

impl ReportFormatter {
    fn line<W: io::Write + ?Sized>(&self, writer: &mut W, first: bool) -> io::Result<()> {
        const PREFIX: [u8; 66] = {
            let mut prefix = [b' '; 66];
            prefix[0] = b',';
            prefix[1] = b'\n';
            prefix
        };
        let mut spaces = self.depth * 2;
        let initial = spaces.min(PREFIX.len() - 2);
        writer.write_all(&PREFIX[usize::from(first)..2 + initial])?;
        spaces -= initial;
        while spaces != 0 {
            let n = spaces.min(PREFIX.len() - 2);
            writer.write_all(&PREFIX[2..2 + n])?;
            spaces -= n;
        }
        Ok(())
    }

    fn open<W: io::Write + ?Sized>(&mut self, writer: &mut W, token: u8) -> io::Result<()> {
        self.depth += 1;
        self.nonempty = false;
        writer.write_all(&[token])
    }

    fn close<W: io::Write + ?Sized>(&mut self, writer: &mut W, token: u8) -> io::Result<()> {
        self.depth -= 1;
        if self.nonempty {
            self.line(writer, true)?;
        }
        // Even an empty child is a value in its enclosing container.
        self.nonempty = true;
        writer.write_all(&[token])
    }
}

impl serde_json::ser::Formatter for ReportFormatter {
    fn begin_array<W: io::Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b'[')
    }

    fn end_array<W: io::Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b']')
    }

    fn begin_array_value<W: io::Write + ?Sized>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.nonempty = true;
        self.line(w, first)
    }

    fn begin_object<W: io::Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.open(w, b'{')
    }

    fn end_object<W: io::Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        self.close(w, b'}')
    }

    fn begin_object_key<W: io::Write + ?Sized>(
        &mut self,
        w: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.nonempty = true;
        self.line(w, first)
    }

    fn begin_object_value<W: io::Write + ?Sized>(&mut self, w: &mut W) -> io::Result<()> {
        w.write_all(b": ")
    }
}

fn encode_json_value<T: Serialize>(value: &T, target: &str) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(128);
    let mut serializer =
        serde_json::Serializer::with_formatter(&mut buf, ReportFormatter::default());
    value
        .serialize(&mut serializer)
        .map_err(|error| format!("failed to encode JSON for {target}: {error}"))?;
    Ok(buf)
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
        "  frankenctl version [--json]  # version, build features and source revision",
        "  frankenctl help [command]",
        "  frankenctl compile --input <source.js> --out <artifact.json> [--goal script|module]",
        "      [--parser-max-tokens <n>] [--max-source-bytes <n>]",
        "      [--profile-flow]  # report lowering time and sparse graph work on stdout",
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
        "      [--emit-profile <profile.json>] [--safe-mode]",
        "      [--json-parse-mode eager|watched]",
        "      [--calls <calls.jsonl|->]  # keep the program loaded and call its exports",
        "  frankenctl evidence init --producer-id <id> --key-out <private.seed> --trust-out <public.json> [--epoch <u64>]",
        "  frankenctl approval init|show|sign  # let an operator approve one labelled network request",
        "  frankenctl package keygen|trust|sign|revoke  # sign extensions, and choose whose to run",
        "  frankenctl quarantine --input <source.js> --extension-id <id>  # refuse this program from now on",
        "  frankenctl agent-sandbox --manifest <manifest.json> --input <generated.js> [--goal script|commonjs|module] [--ifc-audit]",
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
        "  frankenctl verify certificate --bundle <dir> --report <report.json>",
        "      --trust-snapshot <public-trust.json> --expected-trust-digest <sha256>",
        "      [--summary] [--output <verification.json>]",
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
        "      [--witness-mode canonical|composable-v1]",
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
        CommandSpec::Version { .. } => "version",
        CommandSpec::Help => "help",
        CommandSpec::HelpTopic(_) => "help",
        CommandSpec::Compile(_) => "compile",
        CommandSpec::Check(_) => "check",
        CommandSpec::Witness(_) => "witness",
        CommandSpec::Onboard(_) => "onboard",
        CommandSpec::DiffBehavior(_) => "diff-behavior",
        CommandSpec::Run(_) => "run",
        CommandSpec::EvidenceInit(_) => "evidence-init",
        CommandSpec::Approval(_) => "approval",
        CommandSpec::Package(_) => "package",
        CommandSpec::Quarantine(_) => "quarantine",
        CommandSpec::Explain(_) => "explain",
        CommandSpec::Claims(ClaimsArgs {
            mode: ClaimsMode::Explain(_),
        }) => "claims-explain",
        CommandSpec::Claims(ClaimsArgs {
            mode: ClaimsMode::EvaluateMatrix(_),
        }) => "claims-evaluate-matrix",
        CommandSpec::Doctor(_) => "doctor",
        CommandSpec::Verify(_) => "verify",
        CommandSpec::Benchmark(_) => "benchmark",
        CommandSpec::Replay(_) => "replay",
        CommandSpec::ReplayDebug(_) => "replay-debug",
        CommandSpec::Counterfactual(_) => "replay-counterfactual",
        CommandSpec::VerifyCounterfactual(_) => "verify-counterfactual",
        CommandSpec::VerifyCertificate(_) => "verify-certificate",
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
        "package" => {
            "Verify the key, trust, manifest and revocation-list paths, and use a new output path; see `frankenctl package --help`."
        }
        "quarantine" => {
            "Verify the source path and that the state database can be written; see `frankenctl quarantine --help`."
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
        "      [--parser-max-tokens <n>] [--max-source-bytes <n>]",
        "      [--profile-flow]  # report lowering time and sparse graph work on stdout",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "      [--generated-unix-ns <u64>]  # fixed clock input for byte-identical proof runs",
        "  Without --goal, the file is read as frankenctl run reads it.",
    ]
    .join("\n")
}

fn check_usage() -> String {
    [
        "check usage:",
        "  frankenctl check <file> [--goal script|module] [--format human|json] [--out <bundle-dir>]",
        "      [--policy default|strict|<manifest.json>]",
        "      [--emit-witness <draft.json> --witness-signing-key <private.seed> --witness-epoch <n>]",
        "      [--parser-max-tokens <n>] [--max-source-bytes <n>]",
        "  frankenctl check --input <file> [--format json] [--out <bundle-dir>]",
        "  Without --goal, <file> is read as frankenctl run reads it, which is as Node",
        "  does: see frankenctl run --help.",
        "",
        "  Parses + lowers <file> to IR2 and reports, projected onto source spans:",
        "    - the minimal capability footprint required by its SUPPORTED syntax,",
        "    - the first ambient-authority access (error[FE-CAP-0001], with the",
        "      implied RuntimeCapability + span). frankenctl run refuses eval; it",
        "      gives the program a process object without the host's environment,",
        "    - IFC findings (denied flow error[FE-CAP-0002]; declassification",
        "      obligation error[FE-CAP-0003]; flow only the check at run time can",
        "      decide error[FE-CAP-0005]),",
        "    - policy-denied capabilities (error[FE-CAP-0004]),",
        "    - a least-authority suggestion.",
        "  This is the inferred authority footprint for SUPPORTED syntax — not a proof",
        "  of noninterference for arbitrary JS/TS. Unanalyzable constructs fail closed.",
        "  Not reported: code generation reached through a variable, through `call`",
        "  or `apply`, or through a property name computed at run time. The runtime",
        "  checks those calls.",
        "",
        "  --policy default uses the same script/module grants as frankenctl run.",
        "  --policy strict admits no host capabilities. A manifest supplies explicit",
        "  capability-preflight grants, for example:",
        "    {\"policy_id\":\"named-env\",\"granted_capabilities\":[\"EnvRead\"]}",
        "  This is capability preflight only; provider availability, runtime limits,",
        "  and other execution checks still apply. Run does not consume this manifest.",
        "",
        "  exit codes: 0 = clean, 1 = findings present, 2 = invalid input/policy or unanalyzable",
        "  --out <dir> writes a content-addressed run_manifest.json + events.jsonl bundle.",
        "  Witness emission requires all three witness flags. The private key is an exact",
        "  32-byte seed in an owner-only regular file on supported Unix platforms.",
        "  A private seed file must have exactly one link and cannot be a symlink.",
        "  The signed result is Draft, records zero empirical trials, and does not",
        "  authorize execution. A policy authority must independently evaluate and sign",
        "  promotion evidence before a pinned trust root can admit it as Active.",
    ]
    .join("\n")
}

/// Shared execution options for `run` and `agent-sandbox`.
const EXECUTION_OVERRIDES_HELP: &str = "  Both commands record these optional settings for replay.
  --node-builtins selects version-sensitive behavior (default node22).
  node24 includes Atomics.pause. node26 also preserves readable byte
  chunks. This flag grants no capabilities and runs no external engine.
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
        "  Each file must have exactly one link and cannot be a symlink.",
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

fn approval_usage() -> String {
    [
        "approval usage:",
        "  frankenctl approval init --signing-key-out <operator.seed> --egress-key-out <egress.key>",
        "  frankenctl approval show --request <pending.json>",
        "  frankenctl approval sign --request <pending.json> --signing-key <operator.seed>",
        "      --egress-key <egress.key> --valid-for-minutes <n> [--max-uses <n>]",
        "      [--accept-steering-by internal|confidential|secret|top_secret] --out <approval.json>",
        "",
        "  Lets agent-sandbox send one network request that information-flow control",
        "  refuses. The usual steps:",
        "    1. agent-sandbox ... --egress-request-out pending.json   (refused, exit 2)",
        "    2. approval show --request pending.json                  (read what would leave)",
        "    3. approval sign --request pending.json ... --out approval.json",
        "    4. agent-sandbox ... --egress-approval approval.json",
        "         --egress-approver <operator public key> --egress-key egress.key",
        "",
        "  init creates the operator's signing seed and the egress key, both owner-only,",
        "  and prints the public key for --egress-approver. Only the operator needs the",
        "  seed. The runtime needs the egress key too.",
        "",
        "  An approval covers the exact method, URL, headers and body for one extension.",
        "  Anything else is refused, redirects included. The approval does not contain the",
        "  request, and without the egress key it cannot be used to test guesses of it.",
        "  The saved request does contain it. Existing files are never overwritten.",
        "",
        "  --accept-steering-by is needed when the program branched on protected data",
        "  before sending. Whether and when it sends then says something about that data.",
        "  --max-uses defaults to 1.",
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
        "      [--emit-profile <profile.json>] [--safe-mode]",
        "      [--witness-mode canonical|composable-v1|boundary-only|diagnostic-tuple] [--diagnostic-witness]",
        "      [--clock-epoch <ms|now>] [--cell-close-budget-ms <n>]",
        "      [--emit-evidence-trust <public-trust.json>]",
        "      [--evidence-key-file <private.seed> --evidence-producer-id <id>",
        "       --trust-snapshot <public.json> --expected-trust-digest <64-hex-digest>]",
        "      [--instruction-budget <n>] [--parser-max-tokens <n>] [--max-heap-objects <n>]",
        "      [--max-heap-bytes <n>] [--max-console-entries <n>] [--max-source-bytes <n>]",
        "      [--node-builtins node22|node24|node26]",
        "      [--package <signed-extension.json> --package-trust <trust.json>",
        "       --expected-package-trust-digest <hex> --package-revocations <list.json>]",
        "      [--env <NAME[=VALUE]>]... [--allow-generated-code] [--allow-random]",
        "      [--calls <calls.jsonl|->] [-- <argument>...]",
        "",
        "  --package runs a program only if a trusted publisher signed it, every",
        "  listed file is unchanged, and nothing about it is revoked. The run gets",
        "  no capability that the package does not declare. `frankenctl package",
        "  --help` shows how to sign and trust. Without --package the report says",
        "  `unsigned`; FRANKENENGINE_REQUIRE_SIGNED_PACKAGES=1 refuses such runs.",
        "",
        "  Without --goal, .mjs/.mts runs as an ES module and .cjs/.cts as CommonJS.",
        "  A .js/.ts file follows the type in its nearest package.json. Without a",
        "  type it runs as CommonJS unless it uses module syntax, top-level await",
        "  or a top-level lexical declaration of a CommonJS wrapper parameter.",
        "  A file with any other name is a script.",
        "  --goal script runs the entry as a browser's <script>: no require, and a",
        "  top-level var is a property of the global object.",
        "  In CommonJS require, module, exports, __filename and __dirname are defined.",
        "  Module loads stay inside --module-root (default: the entry's directory).",
        "",
        "  Everything after -- belongs to the program, which finds it in process.argv",
        "  as in Node: `node`, the path of the entry, then the arguments. The report",
        "  records them, and replay repeats them.",
        "",
        "  process.env is empty, whatever the environment of frankenctl holds. --env",
        "  gives the program one variable: NAME=VALUE, or NAME for the value that",
        "  frankenctl has. The report names them and records each value that the",
        "  program reads.",
        "",
        "  A program that compiles text into functions, as many template and",
        "  validator packages do, is stopped (exit 3) at its first Function(...)",
        "  call. --allow-generated-code lets it go on. Such code can compute, print",
        "  and set timers. It has no files, network, processes or modules of its own.",
        "  A function of the program or of fs that it is handed keeps the program's",
        "  rights. eval stays unavailable.",
        "",
        "  --allow-random gives the program random bytes, for identifiers such as",
        "  crypto.randomUUID() makes. They count as ordinary data, which it may",
        "  print, and the report records them, so do not let it make keys of them.",
        "  Keys that the engine generates stay secret.",
        "",
        "  With --witness, a run without --goal uses the goal the witness was made for.",
        "",
        "  --instruction-budget overrides the interpreter instruction budget (default",
        "  100000, at most 10000000000). Exhaustion still fails closed; the value is",
        "  recorded in the report's replay input so strict replay reuses it.",
        "",
        "  --parser-max-tokens overrides the parser token budget for the entry file",
        "  and required modules (default 131072, at most 16777216). Exhaustion",
        "  still fails closed; the value is recorded in the report's replay",
        "  input so strict replay reuses it.",
        "",
        EXECUTION_OVERRIDES_HELP,
        "",
        "  --calls keeps the program loaded and calls what its entry module exports,",
        "  one JSON line per call, from a file or (-) standard input:",
        "      {\"id\":1,\"export\":\"add\",\"args\":[2],\"label\":\"Public\",\"instruction_budget\":50000}",
        "  Only `export` is required. Each answer is one JSON line on standard output;",
        "  the run report, with the log that `frankenctl replay` repeats, goes to --out.",
        "  Heap, module state and timers last from call to call. So does the label of",
        "  protected data that steered the program. A call's `label` protects its",
        "  arguments, but not how many there are. --instruction-budget is the budget",
        "  of the load and of each call that names none. A thrown error ends its call;",
        "  a spent budget or a denied capability ends the instance. A quarantine or a",
        "  revocation is noticed before the next call and stops the program.",
        "",
        "  --state-db keeps quarantines in this database, so later runs still",
        "  refuse them. The default is described in `frankenctl quarantine --help`.",
        "  It needs the `sibling-persistence` feature, which the default build and",
        "  install.sh include. A `--no-default-features` build refuses the flag;",
        "  `frankenctl version` lists the features of a build.",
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
        "  --json-parse-mode records deterministic JSON.parse path counters in",
        "  replay_input.json_parse_probe. Strict replay checks the signed counts.",
        "  eager skips watched-tree copying. watched keeps the normal copy guards.",
        "  Both preserve lane selection and exclude --emit-profile. A watch hit",
        "  records a matching tree. Only copied_trees counts completed copies.",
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
        "  The seed must have exactly one link and stay outside certificate bundles.",
        "  Keep reports, exports, profiles and signing inputs in distinct files.",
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
        "  Someone else can check the certificate only if --evidence-producer-id",
        "  is `franken-engine.e8-certifier` or starts with that and a colon. Any",
        "  other run signs with a one-time key, and its report says so. See",
        "  `frankenctl verify certificate --help`.",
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
        "      [--goal script|commonjs|module] [--out <report.json>]",
        "      [--emit-evidence-trust <public-trust.json>]",
        "      [--evidence-key-file <private.seed> --evidence-producer-id <id>",
        "       --trust-snapshot <public.json> --expected-trust-digest <hex>]",
        "      [--data-contract <contract.json>] [--purpose <purpose>] [--certificate-out <bundle-dir>]",
        "      [--cell-close-budget-ms <n>] [--instruction-budget <n>] [--max-heap-objects <n>]",
        "      [--max-heap-bytes <n>] [--max-console-entries <n>] [--max-source-bytes <n>]",
        "      [--parser-max-tokens <n>] [--node-builtins node22|node24|node26] [--ifc-audit]",
        "      [--egress-request-out <pending.json>]",
        "      [--egress-approval <approval.json>... --egress-approver <64-hex public key>",
        "       --egress-key <egress.key>]",
        "      [--package <signed-extension.json> --package-trust <trust.json>",
        "       --expected-package-trust-digest <hex> --package-revocations <list.json>]",
        "      [-- <argument>...]",
        "",
        "  Everything after -- belongs to the program: see `frankenctl run --help`.",
        "",
        "  Without --goal, files follow the same rules as frankenctl run when the",
        "  manifest grants module_load. Without that grant, CommonJS files run",
        "  as scripts and the report gives the value of the last expression.",
        "",
        "  --package runs only a signed, unchanged and unrevoked program, and",
        "  refuses a tool grant that the package does not declare. See",
        "  `frankenctl package --help`.",
        "",
        "  A request that carries file contents or secrets, or that the program",
        "  sends after branching on them, is refused. --egress-request-out saves",
        "  the first such request for an operator; `frankenctl approval --help`",
        "  shows how to approve it. Each approval covers one exact request, for",
        "  a limited time and number of uses. Uses are recorded beside the",
        "  approval file, so keep approvals, the key and the saved request",
        "  outside host_io_root. A copy of an approval in another directory has",
        "  its own count.",
        "",
        "  --ifc-audit signs ordered interpreter sink checks in the replay input",
        "  on success and committed interpreter failure. Strict replay compares",
        "  the recorded checks. A missing or at-capacity audit is incomplete.",
        "",
        "  Runs AI-agent-generated code under the tool authority the manifest",
        "  declares (franken-engine.agent-sandbox-manifest.v1): each tool grant",
        "  maps to an engine capability tag (unknown tags are refused",
        "  fail-closed), tool calls route through the capability-typed hostcall",
        "  membrane, and the guardplane watches agent actions as a behavior",
        "  firewall (allow -> challenge -> sandbox -> suspend -> terminate ->",
        "  quarantine) that cannot be opted out of.",
        "",
        "  With a module_load grant the program runs as `run` runs it: a .js file",
        "  is CommonJS or an ES module, `require` is an ordinary value, and the",
        "  program can load files from its own folder. Without the grant a",
        "  CommonJS file runs as a script and can only require core modules whose",
        "  functions it names. Only a script has an execution_value.",
        "",
        "  Host I/O stays deny-all unless the manifest declares host_io_root.",
        "  The program sees that folder as /. A path below it as the host spells",
        "  it, which is what __dirname and import.meta.url give, works as well.",
        "  Keep the program's own modules outside it: one that is loaded from",
        "  there counts as a file the program has read;",
        "  network tool grants additionally require network_allowlist (exact",
        "  numeric IP:port destinations), or acknowledge_unfiltered_network:",
        "  true for public-Internet-only egress. An allowlist takes precedence;",
        "  [] denies all connections. Every DNS candidate must be approved.",
        "",
        "  With an env_read grant the program finds in process.env the names and",
        "  values of the manifest's environment, such as {\"PORT\": \"8080\"}. Any",
        "  other name is not set: the environment of frankenctl is never read.",
        "  The report records the values, which are labelled like file contents.",
        "",
        "  \"allow_generated_code\": true in the manifest lets the program compile",
        "  text into functions, as `run --allow-generated-code` does.",
        "",
        "  --parser-max-tokens overrides the parser token budget for the program and",
        "  the modules it loads, as it does for `frankenctl run`.",
        "",
        "  What the network answers is labelled internal, and a program that lets",
        "  such an answer decide anything sends no further request. If an origin",
        "  answers only public data, name it in public_network_origins, such as",
        "  [\"https://api.example.com\"]. A name needs https; a numeric address may",
        "  use http.",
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
        "  Supply all four signing flags to use an independently pinned signer",
        "  and the snapshot's current epoch for both success and committed failure.",
        "  Keep the private key outside the source directory, host_io_root and",
        "  certificate bundle. Keep trust inputs and outputs outside host_io_root.",
        "  Use an owner-only 32-byte regular seed file with exactly one link.",
        "  --emit-evidence-trust exports a public copy. Without the four flags",
        "  the fresh local signer supports diagnostics only.",
        "",
        "  Exit 0 means the agent ran to completion. Exit 2 means refusal or failure.",
        "  Exit 3 means a non-allow hook stopped execution, including challenge or",
        "  sandbox. The report is still written. A summary recommendation alone",
        "  does not indicate that a hook stopped the run.",
        "",
        "  --instruction-budget overrides the interpreter instruction budget",
        "  (default 100000, at most 10000000000).",
        EXECUTION_OVERRIDES_HELP,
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
        "      [--drift-report <json> --expected-drift-sha256 sha256:<hex> --expected-revision <commit>]",
        "      Charter receipts need a separately pinned snapshot from scripts/check_evidence_drift.py.",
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
        "  frankenctl verify certificate --bundle <dir> --report <report.json> ...",
        "  frankenctl verify counterfactual --input <counterfactual.json> --trace <report.json> ...",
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
        "  frankenctl replay counterfactual --trace <report.json> --policy <name|policy.json> ...",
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
        "  does not correspond to the trace). Without --input-goal, it is read",
        "  as frankenctl run reads it.",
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
            || reported.chosen_action != actual.chosen_action
            || !same_candidates(reported, actual)
        {
            divergences.push(format!(
                "evidence entry {index}: re-executed decision `{}` differs from the reported `{}`{}",
                actual.chosen_action.action_name,
                reported.chosen_action.action_name,
                loss_differences(reported, actual)
                    .iter()
                    .map(|difference| format!("; {difference}"))
                    .collect::<String>()
            ));
        }
        // Grants that the guard only counted have no entry to compare.
        let counted = |entry: &EvidenceEntry| {
            entry
                .metadata
                .iter()
                .filter(|(key, _)| key.starts_with("guardplane_unrecorded_"))
                .map(|(key, count)| format!("{key}={count}"))
                .collect::<Vec<_>>()
        };
        if counted(reported) != counted(actual) {
            divergences.push(format!(
                "evidence entry {index}: re-execution counted {:?}; the report claims {:?}",
                counted(actual),
                counted(reported)
            ));
        }
    }
    divergences
}

/// Evidence schema 2.1 came with a corrected loss table and a decision type for
/// each kind of ending.
fn precedes_schema_2_1(entry: &EvidenceEntry) -> bool {
    (entry.schema_version.major, entry.schema_version.minor) < (2, 1)
}

/// The same actions were considered and filtered in the same way, at the same
/// losses. Losses in a record from before schema 2.1 came from an earlier table,
/// so they do not have to be equal; the caller compares the chosen one exactly.
fn same_candidates(reported: &EvidenceEntry, actual: &EvidenceEntry) -> bool {
    reported.candidates.len() == actual.candidates.len()
        && reported
            .candidates
            .iter()
            .zip(&actual.candidates)
            .all(|(reported_action, action)| {
                reported_action.action_name == action.action_name
                    && reported_action.filtered == action.filtered
                    && reported_action.filter_reason == action.filter_reason
                    && (reported_action.expected_loss_millionths == action.expected_loss_millionths
                        || precedes_schema_2_1(reported))
            })
}

fn loss_differences(reported: &EvidenceEntry, actual: &EvidenceEntry) -> Vec<String> {
    reported
        .candidates
        .iter()
        .zip(&actual.candidates)
        .filter(|(reported, actual)| {
            reported.action_name == actual.action_name
                && reported.expected_loss_millionths != actual.expected_loss_millionths
        })
        .map(|(reported, actual)| {
            format!(
                "expected loss of `{}` (millionths): reported {}, now {}",
                actual.action_name,
                reported.expected_loss_millionths,
                actual.expected_loss_millionths
            )
        })
        .collect()
}

fn earlier_loss_table_differences(
    report: &ReplayableRunReport,
    replayed: &OrchestratorResult,
) -> Option<Vec<String>> {
    let differences: Vec<String> = report
        .evidence_chain_artifact
        .entries
        .iter()
        .zip(&replayed.evidence_entries)
        .filter(|(reported, _)| precedes_schema_2_1(reported))
        .flat_map(|(reported, actual)| loss_differences(reported, actual))
        .collect();
    (!differences.is_empty()).then_some(differences)
}

fn replay_run_usage() -> String {
    [
        "replay run usage:",
        "  frankenctl replay run --trace <trace.json> [--compare-trace <trace.json>]",
        "      [--mode strict|best-effort|validate] [--out <report.json>]",
        "      [--fleet-trace <dir|trace.json>] [--tui-snapshot <WxH>]",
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
        "  Authenticated replay rejects duplicate JSON keys at every depth.",
        "  Choose an --out file distinct from the traces and trust inputs.",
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
        "      [--witness-mode canonical|composable-v1] [--tier-control]",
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
        "      [--witness-mode canonical|composable-v1] [--tier-control]",
        "",
        "behavior:",
        "  measures warm steady-state throughput of every corpus case under Node, Bun, and the",
        "  native engine; cases enter the denominator only when the correctness arm reports",
        "  structured-value consensus. per-iteration timings stream to --events so diagnostic",
        "  ratios can be re-derived from raw data. v3 always records the fresh-engine/shared-realm",
        "  lifecycle asymmetry as a fairness violation and degrades rather than publishing a number.",
        "  --witness-mode selects full event recording in every engine arm. The default is",
        "  canonical. Composable-v1 runs are diagnostic and cannot yield a keep or kill verdict.",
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
        "      [--runtime <classic|automatic|jsx-dev>] [--mode <development|production>] [--sourcemap]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "  frankenctl react build --entry <path> --target <ssr|client|hydration>",
        "      [--root <project>] [--runtime <classic|automatic|jsx-dev>]",
        "      [--mode <development|production>] [--external <specifier>=<URL>] [--out-dir <assets>]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "  frankenctl react doctor [--input <path> | --catalog <react_mismatch_catalog.json>] [--summary]",
        "      [--min-severity <info|warning|error|critical>] [--include-resolved]",
        "      [--target <nodejs|bun|deno|v8_reference>] [--current-epoch <n>]",
        "      [--out <react_doctor_report.json>] [--trace-id <id>] [--decision-id <id>]",
        "      [--policy-id <id>]",
        "  frankenctl react contract [--out <react_cli_contract.json>]",
        "      [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "notes:",
        "  react compile executes shipped JSX/TSX capability rows and emits native pipeline output;",
        "  react build compiles bounded ESM and strict CommonJS graphs to client assets, native SSR HTML, or paired hydration handoffs;",
        "  external runtime providers require explicit --external mappings.",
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
        "      [--root <project>] [--runtime <classic|automatic|jsx-dev>]",
        "      [--mode <development|production>] [--external <specifier>=<URL>] [--out-dir <assets>]",
        "      [--out <report.json>] [--trace-id <id>] [--decision-id <id>] [--policy-id <id>]",
        "",
        "behavior:",
        "  client preview: compiles local JS/JSX/TS/TSX ES modules with source maps and preserved imports.",
        "  Installed strict CommonJS providers with literal require calls become lazy ESM factories.",
        "  --mode selects JSX and CommonJS development/production branches without reading host NODE_ENV.",
        "  Default mode is production, or development for --runtime jsx-dev; explicit --mode takes precedence.",
        "  CommonJS uses browser/require conditions, cycles and shared exports.",
        "  --root bounds source access (default: entry directory); --external is repeatable.",
        "  --out-dir publishes index.html, import-map.json and modules under the graph hash.",
        "  Without --out-dir, the JSON report contains all generated assets.",
        "  Literal import('./module') calls join the bounded graph and retain lazy ESM execution.",
        "  JSON ESM imports require type: 'json'; CommonJS JSON requires share the same data value.",
        "  Sloppy CommonJS, computed/aliased loading and synchronous ESM/external requires are rejected.",
        "  Unsupported host APIs and other import options are rejected; client, native SSR, and paired hydration targets are supported.",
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
        "  frankenctl gates zero-placeholder --out-dir <dir> [--waivers <file>] [--scan-src <dir>]",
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
        "  frankenctl reports lowering-gap [--input <file|dir>] [--out <file|dir>]",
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
        "  frankenctl synth kernel-contract --input <schemas.json> --out-dir <dir>",
        "  frankenctl synth law-mining --input <fixture.json> [--out <file>]",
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
        "  frankenctl orchestrate tail-latency --input <observations.json> --out-dir <dir>",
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
        "  frankenctl runtime conformal-drift --input <file> [--output <file>] [--summary]",
        "",
        "behavior:",
        "  runtime diagnostic and Track GG conformal calibration drift analysis tools.",
    ]
    .join("\n")
}

#[cfg(test)]
#[path = "frankenctl/inline_tests.rs"]
mod tests;
