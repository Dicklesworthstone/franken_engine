#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use chrono::{NaiveDate, Utc};
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{LaneChoice, Test262AsyncCompletion};
use frankenengine_engine::runtime_config::NodeBuiltinTarget;
use frankenengine_engine::test262_harness::{
    Test262ExecutionSources, Test262Harness, Test262HarnessError, Test262HarnessLayout,
    Test262Variant, restore_legacy_async_source,
};
use frankenengine_engine::test262_release_gate::{
    Test262EvidenceCollector, Test262GateRunner, Test262HighWaterMark, Test262ObservedResult,
    Test262Outcome, Test262PinSet, Test262Profile, Test262RunnerConfig, Test262WaiverSet,
    next_high_water_mark,
};
use frankenengine_engine::workspace_locator::{
    WorkspaceRootResolution, maybe_handle_build_fingerprint_flag, resolve_asset_in_resolution,
    resolve_workspace_root,
};
use frankenengine_engine::{
    EvalDiagnostic, EvalError, EvalErrorClass, HybridRouter, Test262HelperCache,
    validate_javascript,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const LIVE_HARNESS_VERSION: &str = "franken-engine.test262-live-harness.v2";
const FE_T262_EXPECTED_VALUE_MISMATCH: &str = "FE-T262-1011";
const FE_T262_UNEXPECTED_PASS: &str = "FE-T262-1012";
const FE_T262_CASE_VECTOR_INVALID: &str = "FE-T262-1013";
const FE_T262_ASYNC_COMPLETION: &str = "FE-T262-1014";
const TEST262_ORIGIN_URL_PREFIX: &str = "https://github.com/tc39/test262/blob/";
const DEVELOPMENT_SAMPLE_TEST_IDS: &[&str] = &[
    "language/expressions/arithmetic/addition.js",
    "language/statements/variable/var-declaration.js",
    "language/expressions/function/arrow-basic.js",
    "language/statements/for/basic-iteration.js",
    "built-ins/Array/prototype/map/basic.js",
    "language/expressions/optional-chaining/basic.js",
    "language/statements/const/basic-declaration.js",
    "language/expressions/template-literals/basic.js",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum CaseInput {
    Vectors(PathBuf),
    Suite(PathBuf),
    Precomputed(PathBuf),
}

#[derive(Debug, Clone)]
struct CliArgs {
    rerun_executable: PathBuf,
    pins_path: PathBuf,
    profile_path: PathBuf,
    waivers_path: PathBuf,
    input: CaseInput,
    /// Cap on the number of cases drawn from a live suite (deterministic prefix of
    /// the path-sorted profile-selected set). `None` runs the whole profile.
    sample_count: Option<usize>,
    node_builtins: NodeBuiltinTarget,
    single_test_id: Option<String>,
    output_root: PathBuf,
    high_water_mark_path: Option<PathBuf>,
    run_date: String,
    worker_count: usize,
    trace_prefix: String,
    policy_id: String,
    acknowledge_pass_regression: bool,
}

const DEFAULT_PINS_REL: &str = "tests/test262_conformance_pins.toml";
const DEFAULT_PROFILE_REL: &str = "tests/test262_es2020_profile.toml";
const DEFAULT_WAIVERS_REL: &str = "tests/test262_conformance_waivers.toml";
const DEFAULT_CASE_VECTORS_REL: &str = "tests/test262_case_vectors.jsonl";
const DEFAULT_OBSERVED_RESULTS_REL: &str = "tests/test262_observed_results.jsonl";

fn default_output_root() -> PathBuf {
    PathBuf::from("artifacts/test262_es2020_gate")
}

fn usage() -> &'static str {
    "usage: franken_test262_runner [--workspace-root <path>] [--pins <path>] [--profile <path>] [--waivers <path>] [--case-vectors <path>] [--suite-path <test262-checkout>] [--sample-count <n>] [--single-test-id <id>] [--node-builtins node22|node24|node26] [--observed-results <path> --allow-precomputed-observed] [--output-root <path>] [--high-water-mark <path>] [--run-date <YYYY-MM-DD>] [--worker-count <n>] [--trace-prefix <prefix>] [--policy-id <id>] [--acknowledge-pass-regression]"
}

fn parse_args() -> Result<CliArgs, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I>(raw_args: I) -> Result<CliArgs, String>
where
    I: IntoIterator<Item = String>,
{
    let mut workspace_root: Option<PathBuf> = None;
    let mut pins_path: Option<PathBuf> = None;
    let mut profile_path: Option<PathBuf> = None;
    let mut waivers_path: Option<PathBuf> = None;
    let mut case_vectors_path: Option<PathBuf> = None;
    let mut suite_path = None;
    let mut sample_count = None;
    let mut observed_results_path = None;
    let mut allow_precomputed_observed = false;
    let mut node_builtins = None;
    let mut single_test_id = None;
    let mut output_root = default_output_root();
    let mut high_water_mark_path = None;
    let mut run_date = Utc::now().format("%Y-%m-%d").to_string();
    let mut worker_count = 8usize;
    let mut trace_prefix = "trace-test262".to_string();
    let mut policy_id = "policy-test262-es2020".to_string();
    let mut acknowledge_pass_regression = false;

    let mut args = raw_args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--workspace-root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workspace-root requires a value".to_string())?;
                workspace_root = Some(PathBuf::from(value));
            }
            "--pins" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--pins requires a value".to_string())?;
                pins_path = Some(PathBuf::from(value));
            }
            "--profile" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--profile requires a value".to_string())?;
                profile_path = Some(PathBuf::from(value));
            }
            "--waivers" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--waivers requires a value".to_string())?;
                waivers_path = Some(PathBuf::from(value));
            }
            "--case-vectors" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--case-vectors requires a value".to_string())?;
                case_vectors_path = Some(PathBuf::from(value));
            }
            "--suite-path" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--suite-path requires a value".to_string())?;
                suite_path = Some(PathBuf::from(value));
            }
            "--sample-count" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--sample-count requires a value".to_string())?;
                let parsed: usize = value.parse().map_err(|_| {
                    format!("--sample-count must be a non-negative integer: {value}")
                })?;
                sample_count = Some(parsed);
            }
            "--node-builtins" => {
                if node_builtins.is_some() {
                    return Err("--node-builtins may be specified only once".into());
                }
                node_builtins = Some(match args.next().as_deref() {
                    Some("node22") => NodeBuiltinTarget::Node22,
                    Some("node24") => NodeBuiltinTarget::Node24,
                    Some("node26") => NodeBuiltinTarget::Node26,
                    _ => return Err("--node-builtins expects node22, node24 or node26".into()),
                });
            }
            "--single-test-id" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--single-test-id requires a value".to_string())?;
                single_test_id = Some(value);
            }
            "--observed-results" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--observed-results requires a value".to_string())?;
                observed_results_path = Some(PathBuf::from(value));
            }
            "--allow-precomputed-observed" => {
                allow_precomputed_observed = true;
            }
            "--output-root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--output-root requires a value".to_string())?;
                output_root = PathBuf::from(value);
            }
            "--high-water-mark" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--high-water-mark requires a value".to_string())?;
                high_water_mark_path = Some(PathBuf::from(value));
            }
            "--run-date" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--run-date requires a value".to_string())?;
                run_date = parse_run_date(value.as_str())?;
            }
            "--worker-count" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--worker-count requires a value".to_string())?;
                worker_count = value
                    .parse::<usize>()
                    .map_err(|_| "--worker-count must be a positive integer".to_string())?;
            }
            "--trace-prefix" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--trace-prefix requires a value".to_string())?;
                trace_prefix = value;
            }
            "--policy-id" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--policy-id requires a value".to_string())?;
                policy_id = value;
            }
            "--acknowledge-pass-regression" => {
                acknowledge_pass_regression = true;
            }
            "--help" | "-h" => {
                return Err(usage().to_string());
            }
            other => {
                return Err(format!(
                    "unknown argument: {other}. {usage}",
                    usage = usage()
                ));
            }
        }
    }

    if node_builtins.is_some() && allow_precomputed_observed {
        return Err("--node-builtins requires live execution".into());
    }
    let node_builtins = node_builtins.unwrap_or_default();
    if node_builtins != NodeBuiltinTarget::default() && high_water_mark_path.is_some() {
        return Err(
            "alternate built-in targets cannot update the canonical high-water mark".into(),
        );
    }
    if !allow_precomputed_observed && observed_results_path.is_some() {
        return Err(
            "--observed-results requires --allow-precomputed-observed (live case-vectors are the default gate authority)"
                .to_string(),
        );
    }

    if allow_precomputed_observed && (suite_path.is_some() || single_test_id.is_some()) {
        return Err("precomputed observations cannot select a live suite or test".into());
    }
    if sample_count.is_some() && (suite_path.is_none() || sample_count == Some(0)) {
        return Err("--sample-count requires --suite-path and a positive file count".into());
    }

    if let Some(test_id) = single_test_id.as_ref()
        && test_id.trim().is_empty()
    {
        return Err("--single-test-id must not be empty".to_string());
    }

    // Validate an explicit root even when all assets are supplied. Otherwise
    // discover a workspace only on first use of a default. In particular a
    // live suite outside a checkout needs no packaged case vectors.
    let mut resolved: Option<WorkspaceRootResolution> = workspace_root
        .as_deref()
        .map(|path| resolve_workspace_root(Some(path)))
        .transpose()
        .map_err(|err| err.to_string())?;
    let mut asset = |provided: Option<PathBuf>, relative: &str| -> Result<PathBuf, String> {
        if let Some(path) = provided {
            return Ok(path);
        }
        let workspace = match &mut resolved {
            Some(root) => root,
            None => resolved.insert(resolve_workspace_root(None).map_err(|err| err.to_string())?),
        };
        Ok(resolve_asset_in_resolution(workspace, Path::new(relative)))
    };
    let pins_path = asset(pins_path, DEFAULT_PINS_REL)?;
    let profile_path = asset(profile_path, DEFAULT_PROFILE_REL)?;
    let waivers_path = asset(waivers_path, DEFAULT_WAIVERS_REL)?;
    let input = if allow_precomputed_observed {
        CaseInput::Precomputed(asset(observed_results_path, DEFAULT_OBSERVED_RESULTS_REL)?)
    } else if let Some(suite) = suite_path {
        CaseInput::Suite(suite)
    } else {
        CaseInput::Vectors(asset(case_vectors_path, DEFAULT_CASE_VECTORS_REL)?)
    };
    Ok(CliArgs {
        rerun_executable: rerun_executable(std::env::current_exe().map_err(|e| e.to_string())?),
        pins_path,
        profile_path,
        waivers_path,
        input,
        sample_count,
        node_builtins,
        single_test_id,
        output_root,
        high_water_mark_path,
        run_date,
        worker_count,
        trace_prefix,
        policy_id,
        acknowledge_pass_regression,
    })
}

fn parse_run_date(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let has_canonical_shape = bytes.len() == 10
        && bytes[0..4].iter().all(|byte| byte.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|byte| byte.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|byte| byte.is_ascii_digit());
    if !has_canonical_shape {
        return Err(format!(
            "--run-date must be a real YYYY-MM-DD date, got `{value}`"
        ));
    }

    NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map(|_| value.to_string())
        .map_err(|_| format!("--run-date must be a real YYYY-MM-DD date, got `{value}`"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum RuntimeLane {
    QuickJs,
    V8,
    #[default]
    Hybrid,
}

impl RuntimeLane {
    fn as_str(self) -> &'static str {
        match self {
            Self::QuickJs => "quickjs",
            Self::V8 => "v8",
            Self::Hybrid => "hybrid",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Test262CaseVector {
    test_id: String,
    #[serde(default)]
    variant: Option<Test262Variant>,
    #[serde(default)]
    harness_layout: Option<Test262HarnessLayout>,
    es2020_clause: String,
    source: String,
    expected_value: String,
    #[serde(
        default,
        deserialize_with = "deserialize_async_flag",
        skip_serializing_if = "Option::is_none"
    )]
    async_test: Option<bool>,
    #[serde(default)]
    parse_goal: Option<ParseGoal>,
    #[serde(default)]
    runtime_lane: RuntimeLane,
    #[serde(default)]
    deterministic_seed: u64,
    #[serde(default)]
    origin_commit: Option<String>,
    #[serde(default)]
    origin_url: Option<String>,
}

impl Test262CaseVector {
    fn execution_sources(&self) -> Result<Test262ExecutionSources<'_>, &'static str> {
        match &self.harness_layout {
            Some(layout) => layout.split(&self.source),
            None => Ok(Test262ExecutionSources {
                setup: Vec::new(),
                test: self.source.as_str().into(),
            }),
        }
    }
}

/// A validated guest and its ordered, immutable setup Scripts. Share bytes
/// by content only. Names, scheduling and realm state belong to each case.
struct LiveCase {
    guest: Test262CaseVector,
    setup: Vec<(String, Arc<str>)>,
}

impl LiveCase {
    fn prepare(mut guest: Test262CaseVector, bodies: &mut BTreeSet<Arc<str>>) -> io::Result<Self> {
        let mut setup = Vec::new();
        if let Some(layout) = guest.harness_layout.take() {
            let parts = layout.split(&guest.source).map_err(io::Error::other)?;
            setup.reserve(parts.setup.len());
            for (name, body) in parts.setup {
                let shared = if let Some(existing) = bodies.get(body) {
                    Arc::clone(existing)
                } else {
                    let shared = Arc::<str>::from(body);
                    bodies.insert(Arc::clone(&shared));
                    shared
                };
                setup.push((name.to_owned(), shared));
            }
            // A borrowed suffix must also release the original allocation.
            guest.source = parts.test.into_owned();
        }
        Ok(Self { guest, setup })
    }

    fn sources(&self) -> Test262ExecutionSources<'_> {
        Test262ExecutionSources {
            setup: self
                .setup
                .iter()
                .map(|(name, body)| (name.as_str(), body.as_ref()))
                .collect(),
            test: self.guest.source.as_str().into(),
        }
    }

    fn execute(
        &self,
        args: &CliArgs,
        cache: &mut Test262HelperCache,
    ) -> (Test262ObservedResult, Test262CaseExecutionArtifact) {
        execute_case_with_builtins(
            &self.guest,
            rerun_command_for_case(args, &self.guest.test_id),
            args.node_builtins,
            Ok(self.sources()),
            Some(cache),
        )
    }
}

// An absent flag identifies a historical wire format. An explicit flag must be
// a boolean, including on legacy-shaped sources whose metadata says otherwise.
fn deserialize_async_flag<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize)]
struct Test262CaseExecutionArtifact {
    test_id: String,
    variant: Option<Test262Variant>,
    original_source_sha256: Option<String>,
    guest_source_sha256: Option<String>,
    expected_value: String,
    observed_phase: &'static str,
    observed_exception: Option<&'static str>,
    waiver_id: Option<String>,
    es2020_clause: String,
    runtime_lane: String,
    node_builtins: NodeBuiltinTarget,
    deterministic_seed: u64,
    harness_version: String,
    outcome: String,
    duration_us: u64,
    observed_value: Option<String>,
    error_class: Option<String>,
    error_code: Option<String>,
    error_detail: Option<String>,
    rerun_command: String,
}

fn parse_observed_results(content: &str) -> io::Result<Vec<Test262ObservedResult>> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observed results are empty",
        ));
    }

    if trimmed.starts_with('[') {
        let observed: Vec<Test262ObservedResult> = serde_json::from_str(trimmed)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        if observed.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "observed results must include at least one test",
            ));
        }
        return Ok(observed);
    }

    let mut observed = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let result: Test262ObservedResult = serde_json::from_str(line).map_err(|err| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("observed results line {line_no} parse error: {err}"),
            )
        })?;
        observed.push(result);
    }

    if observed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "observed results must include at least one test",
        ));
    }

    Ok(observed)
}

fn load_observed_results(path: &Path) -> io::Result<Vec<Test262ObservedResult>> {
    let bytes = fs::read_to_string(path)?;
    parse_observed_results(&bytes)
}

fn parse_case_vectors(content: &str) -> io::Result<Vec<Test262CaseVector>> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "case vectors are empty",
        ));
    }

    if trimmed.starts_with('[') {
        let vectors: Vec<Test262CaseVector> = serde_json::from_str(trimmed)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        validate_case_vectors(vectors)
    } else {
        let mut vectors = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let vector: Test262CaseVector = serde_json::from_str(line).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("case vectors line {line_no} parse error: {err}"),
                )
            })?;
            vectors.push(vector);
        }
        validate_case_vectors(vectors)
    }
}

fn validate_case_vectors(
    mut vectors: Vec<Test262CaseVector>,
) -> io::Result<Vec<Test262CaseVector>> {
    validate_case_batch(&mut vectors, &mut BTreeSet::new())?;
    Ok(vectors)
}

fn validate_case_batch(
    vectors: &mut [Test262CaseVector],
    seen: &mut BTreeSet<String>,
) -> io::Result<()> {
    if vectors.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "case vectors must include at least one test",
        ));
    }

    for vector in vectors {
        if let Some(layout) = &vector.harness_layout {
            vector.execution_sources().map_err(|detail| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{FE_T262_CASE_VECTOR_INVALID}: {}: {detail}",
                        vector.test_id
                    ),
                )
            })?;
            let expected = vector.expected_value.trim();
            if expected == "PARSE_ERROR"
                || expected.starts_with("NEGATIVE:parse:")
                || expected.starts_with("NEGATIVE:early:")
                || vector.variant == Some(Test262Variant::Raw)
                || vector.variant.is_some_and(|variant| {
                    (variant == Test262Variant::Strict) != layout.strict_prefix
                })
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{FE_T262_CASE_VECTOR_INVALID}: {}: incompatible harness layout",
                        vector.test_id
                    ),
                ));
            }
        } else if vector.async_test.is_none() {
            vector.async_test = Some(restore_legacy_async_source(&mut vector.source));
        }
        if vector.test_id.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{FE_T262_CASE_VECTOR_INVALID}: case vector missing test_id"),
            ));
        }
        if is_development_sample_test_id(&vector.test_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` is a development sample, not an official Test262-derived vector",
                    vector.test_id
                ),
            ));
        }
        if vector.es2020_clause.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` missing es2020_clause",
                    vector.test_id
                ),
            ));
        }
        if vector.source.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` missing source",
                    vector.test_id
                ),
            ));
        }
        if vector.expected_value.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` missing expected_value",
                    vector.test_id
                ),
            ));
        }
        if !seen.insert(vector.test_id.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: duplicate case vector test_id `{}`",
                    vector.test_id
                ),
            ));
        }
        if let Some(origin_commit) = vector.origin_commit.as_deref()
            && !is_full_git_sha(origin_commit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` has invalid origin_commit `{}`",
                    vector.test_id, origin_commit
                ),
            ));
        }
        if let Some(origin_url) = vector.origin_url.as_deref()
            && !origin_url.starts_with(TEST262_ORIGIN_URL_PREFIX)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{FE_T262_CASE_VECTOR_INVALID}: case vector `{}` has non-Test262 origin_url `{}`",
                    vector.test_id, origin_url
                ),
            ));
        }
    }
    Ok(())
}

fn is_development_sample_test_id(test_id: &str) -> bool {
    DEVELOPMENT_SAMPLE_TEST_IDS.contains(&test_id)
}

fn is_full_git_sha(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn load_case_vectors(path: &Path) -> io::Result<Vec<Test262CaseVector>> {
    let bytes = fs::read_to_string(path)?;
    parse_case_vectors(&bytes)
}

fn shell_quote(value: &str) -> String {
    if value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':'))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

fn rerun_executable(executable: PathBuf) -> PathBuf {
    // Installed binaries sit under libexec. Go through the same launcher
    // again to recheck the package, including its resource digests.
    if let Some(dir) = executable.parent()
        && dir.ends_with("libexec")
        && let Some(base) = dir.parent()
        && base.join("resources.sha256").is_file()
    {
        return base.join("franken_test262_runner");
    }
    executable
}

fn alternate_target(target: NodeBuiltinTarget) -> Option<&'static str> {
    match target {
        NodeBuiltinTarget::Node22 => None,
        NodeBuiltinTarget::Node24 => Some("node24"),
        NodeBuiltinTarget::Node26 => Some("node26"),
    }
}

fn rerun_command_for_case(args: &CliArgs, test_id: &str) -> String {
    let live = |flag: &str, path: &Path| {
        format!(
            "{flag} {} --single-test-id {}",
            shell_quote(&path.display().to_string()),
            shell_quote(test_id)
        )
    };
    let input = match &args.input {
        CaseInput::Vectors(path) => live("--case-vectors", path),
        CaseInput::Suite(path) => live("--suite-path", path),
        CaseInput::Precomputed(path) => format!(
            "--allow-precomputed-observed --observed-results {}",
            shell_quote(&path.display().to_string())
        ),
    };
    let target = alternate_target(args.node_builtins)
        .map_or_else(String::new, |name| format!(" --node-builtins {name}"));
    format!(
        "out=$(mktemp -d {}) && {} --pins {} --profile {} --waivers {} {input} --output-root \"$out\" --run-date {} --worker-count {} --trace-prefix {} --policy-id {}{target}",
        shell_quote(
            &args
                .output_root
                .join("rerun.XXXXXXXX")
                .display()
                .to_string()
        ),
        shell_quote(&args.rerun_executable.display().to_string()),
        shell_quote(&args.pins_path.display().to_string()),
        shell_quote(&args.profile_path.display().to_string()),
        shell_quote(&args.waivers_path.display().to_string()),
        shell_quote(&args.run_date),
        args.worker_count,
        shell_quote(&args.trace_prefix),
        shell_quote(&args.policy_id),
    )
}

#[derive(Debug)]
enum CaseCompletion {
    Parsed,
    Returned(String),
    AsyncFailure(&'static str),
}

fn evaluate_case_vector(
    case: &Test262CaseVector,
    sources: &Test262ExecutionSources<'_>,
    node_builtins: NodeBuiltinTarget,
    cache: Option<&mut Test262HelperCache>,
) -> Result<CaseCompletion, Box<EvalDiagnostic>> {
    let lane = match case.runtime_lane {
        RuntimeLane::Hybrid => None,
        RuntimeLane::QuickJs => Some(LaneChoice::QuickJs),
        RuntimeLane::V8 => Some(LaneChoice::V8),
    };
    let asynchronous = case.async_test == Some(true);
    let evaluation = HybridRouter::with_node_builtins(node_builtins).eval_test262_with_setup_cache(
        sources,
        case.parse_goal,
        lane,
        asynchronous,
        cache,
    );
    if asynchronous {
        let (result, completion) = match evaluation {
            Ok((outcome, completion)) => (
                Ok(outcome),
                completion.unwrap_or(Test262AsyncCompletion::Pending),
            ),
            Err(diagnostic) => {
                let completion = diagnostic
                    .test262_async_completion
                    .unwrap_or(Test262AsyncCompletion::Pending);
                (Err(diagnostic), completion)
            }
        };
        return match completion {
            Test262AsyncCompletion::Complete => {
                result.map(|outcome| CaseCompletion::Returned(outcome.value))
            }
            Test262AsyncCompletion::Pending => {
                result.map(|_| CaseCompletion::AsyncFailure("$DONE was never called"))
            }
            Test262AsyncCompletion::Failed => {
                Ok(CaseCompletion::AsyncFailure("$DONE reported a failure"))
            }
            Test262AsyncCompletion::Duplicate => Ok(CaseCompletion::AsyncFailure(
                "$DONE was called more than once",
            )),
        };
    }
    evaluation.map(|(outcome, _)| CaseCompletion::Returned(outcome.value))
}

fn negative_error_matches(
    diagnostic: &EvalDiagnostic,
    expected_phase: Option<&str>,
    expected_error_type: &str,
) -> bool {
    if expected_error_type.is_empty() || diagnostic.exception_name != Some(expected_error_type) {
        return false;
    }
    let class = diagnostic.error.class();
    match expected_phase {
        Some("parse" | "early") => class == EvalErrorClass::Parse,
        Some("resolution") => class == EvalErrorClass::Resolution,
        Some("runtime") => class == EvalErrorClass::Runtime,
        None => matches!(
            class,
            EvalErrorClass::Parse | EvalErrorClass::Resolution | EvalErrorClass::Runtime
        ),
        Some(_) => false,
    }
}

fn execute_case_with_builtins(
    case: &Test262CaseVector,
    rerun_command: String,
    node_builtins: NodeBuiltinTarget,
    sources: Result<Test262ExecutionSources<'_>, &'static str>,
    cache: Option<&mut Test262HelperCache>,
) -> (Test262ObservedResult, Test262CaseExecutionArtifact) {
    let start = Instant::now();
    let expected = case.expected_value.trim();
    let negative = if expected == "PARSE_ERROR" {
        Some((Some("parse"), "SyntaxError"))
    } else if let Some(rest) = expected.strip_prefix("NEGATIVE:") {
        // A malformed negative stays a negative and can never match a throw.
        let (phase, name) = rest.split_once(':').unwrap_or((rest, ""));
        Some((Some(phase), name))
    } else {
        expected.strip_prefix("THROW:").map(|name| (None, name))
    };
    let eval_result = match &sources {
        Err(detail) => Err(EvalError::invariant_violation(*detail).into()),
        Ok(parts) if matches!(negative, Some((Some("parse" | "early"), _))) => {
            validate_javascript(&parts.test, case.parse_goal).map(|()| CaseCompletion::Parsed)
        }
        Ok(parts) => evaluate_case_vector(case, parts, node_builtins, cache),
    };
    let elapsed_us = start.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;

    let (observed_phase, observed_exception) = match &eval_result {
        Ok(CaseCompletion::Parsed) => ("parse", None),
        Ok(CaseCompletion::AsyncFailure(_)) => ("async_completion", None),
        Ok(CaseCompletion::Returned(_)) => ("runtime", None),
        Err(failure)
            if failure
                .error
                .stack_frames
                .iter()
                .any(|frame| frame.stage == "test262_setup") =>
        {
            ("setup", None)
        }
        Err(failure) => (failure.error.class().stable_label(), failure.exception_name),
    };
    let (outcome, observed_value, error_class, error_code, error_detail) = match eval_result {
        Ok(CaseCompletion::Parsed) => (
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail,
            None,
            Some("unexpected_completion".to_string()),
            Some(FE_T262_UNEXPECTED_PASS.to_string()),
            Some(format!(
                "{FE_T262_UNEXPECTED_PASS}: expected negative `{expected}`, source passed frontend validation"
            )),
        ),
        Ok(CaseCompletion::AsyncFailure(reason)) => (
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail,
            None,
            Some("async_completion".to_string()),
            Some(FE_T262_ASYNC_COMPLETION.to_string()),
            Some(format!("{FE_T262_ASYNC_COMPLETION}: {reason}")),
        ),
        Ok(CaseCompletion::Returned(value)) => {
            let trimmed_observed = value.trim().to_string();
            if negative.is_some() {
                (
                    frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail,
                    Some(trimmed_observed.clone()),
                    Some("unexpected_completion".to_string()),
                    Some(FE_T262_UNEXPECTED_PASS.to_string()),
                    Some(format!(
                        "{FE_T262_UNEXPECTED_PASS}: expected negative `{expected}`, observed normal completion `{trimmed_observed}`",
                    )),
                )
            } else if expected == "TEST262_PASS" || trimmed_observed == expected {
                (
                    frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Pass,
                    Some(trimmed_observed),
                    None,
                    None,
                    None,
                )
            } else {
                (
                    frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail,
                    Some(trimmed_observed.clone()),
                    Some("assertion_mismatch".to_string()),
                    Some(FE_T262_EXPECTED_VALUE_MISMATCH.to_string()),
                    Some(format!(
                        "{FE_T262_EXPECTED_VALUE_MISMATCH}: expected `{expected}`, observed `{trimmed_observed}`",
                    )),
                )
            }
        }
        Err(err) => {
            if negative.is_some_and(|(phase, name)| negative_error_matches(&err, phase, name)) {
                (
                    frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Pass,
                    Some(expected.to_string()),
                    None,
                    None,
                    None,
                )
            } else {
                (
                    frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail,
                    None,
                    Some(err.error.class().stable_label().to_string()),
                    Some(err.error.stable_namespace().to_string()),
                    Some(if negative.is_some() {
                        format!(
                            "expected {expected}, observed {} / {}: {}",
                            err.error.class().stable_label(),
                            err.exception_name
                                .unwrap_or("no identified JavaScript error"),
                            err.error.diagnostic_summary()
                        )
                    } else {
                        err.error.diagnostic_summary()
                    }),
                )
            }
        }
    };

    let observed = Test262ObservedResult {
        test_id: case.test_id.clone(),
        es2020_clause: case.es2020_clause.clone(),
        outcome,
        duration_us: elapsed_us,
        error_code: error_code.clone(),
        error_detail: error_detail.clone(),
    };

    // The guest input excludes all helpers. Reduced historical vectors do
    // not carry enough information to reconstruct the upstream file.
    let guest: Option<&str> = sources.as_ref().ok().map(|parts| parts.test.as_ref());
    let original = match case.variant {
        Some(Test262Variant::Strict) => {
            guest.and_then(|text| text.strip_prefix("\"use strict\";\n"))
        }
        Some(_) => guest,
        None => None,
    };
    let digest = |text: &str| format!("{:x}", Sha256::digest(text.as_bytes()));
    let artifact = Test262CaseExecutionArtifact {
        test_id: case.test_id.clone(),
        variant: case.variant,
        original_source_sha256: original.map(digest),
        guest_source_sha256: guest.map(digest),
        expected_value: case.expected_value.clone(),
        observed_phase,
        observed_exception,
        waiver_id: None,
        es2020_clause: case.es2020_clause.clone(),
        runtime_lane: case.runtime_lane.as_str().to_string(),
        node_builtins,
        deterministic_seed: case.deterministic_seed,
        harness_version: LIVE_HARNESS_VERSION.to_string(),
        outcome: match observed.outcome {
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Pass => "pass",
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Fail => "fail",
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Timeout => {
                "timeout"
            }
            frankenengine_engine::test262_release_gate::Test262ObservedOutcome::Crash => "crash",
        }
        .to_string(),
        duration_us: elapsed_us,
        observed_value,
        error_class,
        error_code,
        error_detail,
        rerun_command,
    };

    (observed, artifact)
}

/// Generate runner case vectors live from a real tc39/test262 checkout via
/// `Test262Harness` (the `--suite-path` path). This is what turns the provisional
/// curated smoke into a real-corpus denominator: the harness walks the pinned
/// checkout, filters by the ES2020 profile, and the (deterministically sorted)
/// prefix of `sample_count` cases is run. Validate the entire selection
/// before running any guest, including duplicates across variant batches.
fn vectors_from_suite(suite: &Path, args: &CliArgs) -> io::Result<Vec<LiveCase>> {
    let pins = Test262PinSet::load_toml(&args.pins_path)?;
    let profile = Test262Profile::load_toml(&args.profile_path)?;
    let harness = Test262Harness::new(suite.to_path_buf(), pins.clone(), profile);
    let cases = harness
        .extract_selected_cases(args.sample_count, args.single_test_id.as_deref())
        .map_err(|err| io::Error::other(format!("test262 suite extraction failed: {err}")))?;
    let mut vectors = Vec::with_capacity(cases.len().saturating_mul(2));
    let mut seen = BTreeSet::new();
    let mut bodies = BTreeSet::new();
    harness
        .visit_case_vectors(&cases, |_, v| {
            let mut vector = Test262CaseVector {
                test_id: v.test_id,
                variant: v.variant,
                harness_layout: v.harness_layout,
                es2020_clause: v.es2020_clause,
                source: v.source,
                expected_value: v.expected_value,
                async_test: Some(v.async_test),
                parse_goal: v.parse_goal,
                // The harness emits a free-form lane string; the runner picks the lane
                // by its own default (hybrid) and the gate records it per case.
                runtime_lane: RuntimeLane::default(),
                deterministic_seed: v.deterministic_seed,
                origin_commit: Some(pins.test262_commit.clone()),
                origin_url: None,
            };
            let case = validate_case_batch(std::slice::from_mut(&mut vector), &mut seen)
                .and_then(|()| LiveCase::prepare(vector, &mut bodies))
                .map_err(|error| Test262HarnessError::ParseError(error.to_string()))?;
            vectors.push(case);
            Ok(())
        })
        .map_err(io::Error::other)?;
    if vectors.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "case vectors must include at least one test",
        ));
    }
    Ok(vectors)
}

fn execute_live_case_vectors(
    args: &CliArgs,
) -> io::Result<(
    Vec<Test262ObservedResult>,
    Vec<Test262CaseExecutionArtifact>,
)> {
    let all_vectors = match &args.input {
        CaseInput::Suite(suite) => vectors_from_suite(suite, args)?,
        CaseInput::Vectors(path) => {
            let mut bodies = BTreeSet::new();
            load_case_vectors(path)?
                .into_iter()
                .map(|case| LiveCase::prepare(case, &mut bodies))
                .collect::<io::Result<_>>()?
        }
        CaseInput::Precomputed(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "precomputed observations are not live cases",
            ));
        }
    };
    let selected: Vec<LiveCase> = match args.single_test_id.as_ref() {
        Some(single) => all_vectors
            .into_iter()
            .filter(|case| case.guest.test_id == *single)
            .collect(),
        None => all_vectors,
    };

    if selected.is_empty() {
        let selection = args
            .single_test_id
            .as_deref()
            .unwrap_or("<none>")
            .to_string();
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no live test262 case vectors selected (single_test_id={selection})"),
        ));
    }

    let worker_count = args.worker_count.max(1).min(selected.len());
    let (observed_results, case_artifacts) = if worker_count == 1 {
        let mut observed_results = Vec::with_capacity(selected.len());
        let mut case_artifacts = Vec::with_capacity(selected.len());
        let mut cache = Test262HelperCache::default();
        for case in selected {
            let (observed, artifact) = case.execute(args, &mut cache);
            observed_results.push(observed);
            case_artifacts.push(artifact);
        }
        (observed_results, case_artifacts)
    } else {
        // Deterministic indexed parallel execution honoring `--worker-count`
        // (`tu32j.13.2`): results are merged back in exact `selected` index order.
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let slots: std::sync::Mutex<
            Vec<Option<(Test262ObservedResult, Test262CaseExecutionArtifact)>>,
        > = std::sync::Mutex::new(vec![None; selected.len()]);
        std::thread::scope(|scope| {
            for _ in 0..worker_count {
                scope.spawn(|| {
                    let mut cache = Test262HelperCache::default();
                    loop {
                        let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if idx >= selected.len() {
                            break;
                        }
                        let result = selected[idx].execute(args, &mut cache);
                        let mut guard = slots.lock().unwrap_or_else(|e| e.into_inner());
                        guard[idx] = Some(result);
                    }
                });
            }
        });
        let finished = slots.into_inner().unwrap_or_else(|e| e.into_inner());
        let mut observed_results = Vec::with_capacity(selected.len());
        let mut case_artifacts = Vec::with_capacity(selected.len());
        for slot in finished {
            let (observed, artifact) = slot.expect("every indexed test262 vector must be executed");
            observed_results.push(observed);
            case_artifacts.push(artifact);
        }
        (observed_results, case_artifacts)
    };

    Ok((observed_results, case_artifacts))
}

fn write_case_execution_artifacts(
    run_manifest_path: &Path,
    artifacts: &[Test262CaseExecutionArtifact],
) -> io::Result<Option<PathBuf>> {
    if artifacts.is_empty() {
        return Ok(None);
    }
    let run_root = run_manifest_path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "run_manifest_path has no parent directory",
        )
    })?;
    let case_execution_path = run_root.join("test262_case_execution.jsonl");
    let mut lines = String::new();
    for artifact in artifacts {
        let line = serde_json::to_string(artifact)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
        lines.push_str(&line);
        lines.push('\n');
    }
    fs::write(&case_execution_path, lines.as_bytes())?;
    Ok(Some(case_execution_path))
}

fn run_extract_metadata_jsonl(suite_root: &Path) -> Result<(), Box<dyn Error>> {
    let test_root = if suite_root.join("test").is_dir() {
        suite_root.join("test")
    } else {
        suite_root.to_path_buf()
    };
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    fn collect_js(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf)>) -> io::Result<()> {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_dir() {
                collect_js(&path, base, out)?;
            } else if ft.is_file() && path.extension().is_some_and(|e| e == "js") {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if rel.contains("_FIXTURE") {
                    continue;
                }
                out.push((rel, path));
            }
        }
        Ok(())
    }
    collect_js(&test_root, &test_root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let stdout = io::stdout();
    let mut handle = io::BufWriter::new(stdout.lock());
    use std::io::Write as _;
    for (rel, path) in files {
        match Test262Harness::parse_test_file_with_esid(&path, rel.clone()) {
            Ok((tc, esid)) => {
                let record = serde_json::json!({
                    "test_id": tc.file_path,
                    "esid": esid,
                    "source_sha256": format!("{:x}", Sha256::digest(tc.source.as_bytes())),
                    "flags": tc.flags,
                    "features": tc.features,
                    "includes": tc.includes,
                    "negative_phase": tc.negative.as_ref().map(|n| n.phase.as_str()),
                    "negative_type": tc.negative.as_ref().map(|n| n.error_type.as_str()),
                    "parse_error": serde_json::Value::Null,
                });
                writeln!(handle, "{record}")?;
            }
            Err(err) => {
                let record = serde_json::json!({
                    "test_id": rel,
                    "parse_error": err.to_string(),
                });
                writeln!(handle, "{record}")?;
            }
        }
    }
    handle.flush()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(payload) = maybe_handle_build_fingerprint_flag("franken_test262_runner", &raw_args)
    {
        println!("{payload}");
        return Ok(());
    }
    if raw_args.len() == 2 && raw_args[0] == "--extract-metadata-jsonl" {
        return run_extract_metadata_jsonl(Path::new(&raw_args[1]));
    }
    let args =
        parse_args().map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;

    let pins = Test262PinSet::load_toml(&args.pins_path)?;
    let profile = Test262Profile::load_toml(&args.profile_path)?;
    let waivers = Test262WaiverSet::load_toml(&args.waivers_path)?;
    let (observed, execution_mode, mut case_execution_artifacts) =
        if let CaseInput::Precomputed(observed_path) = &args.input {
            (
                load_observed_results(observed_path)?,
                "precomputed_observed_results",
                Vec::new(),
            )
        } else {
            let (observed, case_artifacts) = execute_live_case_vectors(&args)?;
            let mode = if alternate_target(args.node_builtins).is_some() {
                "live_alternate_builtins"
            } else {
                "live_case_vectors"
            };
            (observed, mode, case_artifacts)
        };

    let previous_hwm = match args.high_water_mark_path.as_ref() {
        Some(path) => Test262HighWaterMark::load_json(path)?,
        None => None,
    };

    let runner = Test262GateRunner {
        config: Test262RunnerConfig {
            trace_prefix: args.trace_prefix,
            policy_id: args.policy_id,
            run_date: args.run_date,
            worker_count: args.worker_count,
            locale: "C".to_string(),
            timezone: "UTC".to_string(),
            gc_schedule: "deterministic".to_string(),
            acknowledge_pass_regression: args.acknowledge_pass_regression,
        },
    };

    let run = runner.run(&pins, &profile, &waivers, &observed, previous_hwm.as_ref())?;
    // The gate sorts and applies the profile. Join by ID, never by row order.
    let waived: BTreeSet<_> = run
        .logs
        .iter()
        .filter(|log| log.outcome == Test262Outcome::Waived)
        .map(|log| log.test_id.as_str())
        .collect();
    for case in &mut case_execution_artifacts {
        if waived.contains(case.test_id.as_str()) {
            let waiver = waivers
                .find_active(&case.test_id, &runner.config.run_date)
                .ok_or_else(|| io::Error::other("waived result without a matching waiver"))?;
            case.waiver_id = Some(waiver.tracking_bead.clone());
        }
    }

    let next_hwm = next_high_water_mark(&run, previous_hwm.as_ref());
    // The pinned run ID is a function of date, pins, profile and waivers.
    // Separate alternate targets so they cannot overwrite canonical evidence.
    let root = alternate_target(args.node_builtins).map_or_else(
        || args.output_root.clone(),
        |name| args.output_root.join(name),
    );
    let collector = Test262EvidenceCollector::new(&root)?;
    let artifacts = collector.collect(&run, &next_hwm)?;
    let case_execution_path =
        write_case_execution_artifacts(&artifacts.run_manifest_path, &case_execution_artifacts)?;

    if let Some(path) = args.high_water_mark_path.as_ref() {
        next_hwm.write_json(path)?;
        println!("test262 canonical_high_water_mark={}", path.display());
    }

    println!("test262 run_id={}", run.run_id);
    println!("test262 execution_mode={execution_mode}");
    if !matches!(args.input, CaseInput::Precomputed(_)) {
        println!(
            "test262 node_builtins={}",
            alternate_target(args.node_builtins).unwrap_or("node22")
        );
    }
    println!(
        "test262 total_profile_tests={}",
        run.summary.total_profile_tests
    );
    println!("test262 passed={}", run.summary.passed);
    println!("test262 failed={}", run.summary.failed);
    println!("test262 waived={}", run.summary.waived);
    println!("test262 timed_out={}", run.summary.timed_out);
    println!("test262 crashed={}", run.summary.crashed);
    println!("test262 blocked_failures={}", run.summary.blocked_failures);
    println!("test262 blocked={}", run.blocked);
    println!("test262 profile_hash={}", run.summary.profile_hash);
    println!("test262 waiver_hash={}", run.summary.waiver_hash);
    println!("test262 pin_hash={}", run.summary.pin_hash);
    println!("test262 env_fingerprint={}", run.summary.env_fingerprint);
    println!(
        "test262 run_manifest={}",
        artifacts.run_manifest_path.display()
    );
    println!("test262 evidence={}", artifacts.evidence_path.display());
    println!(
        "test262 high_water_mark={}",
        artifacts.high_water_mark_path.display()
    );
    if let Some(path) = case_execution_path.as_ref() {
        println!("test262 case_execution={}", path.display());
    }

    if run.blocked {
        return Err(io::Error::other(format!(
            "FE-T262-1005: test262 release gate blocked with {} blocking outcome(s)",
            run.summary.blocked_failures
        ))
        .into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use frankenengine_engine::test262_release_gate::Test262ObservedOutcome;

    fn execute_case_vector(
        case: &Test262CaseVector,
        rerun_command: String,
    ) -> (Test262ObservedResult, Test262CaseExecutionArtifact) {
        execute_case_with_builtins(
            case,
            rerun_command,
            NodeBuiltinTarget::default(),
            case.execution_sources(),
            None,
        )
    }

    fn sample_line(test_id: &str, outcome: Test262ObservedOutcome) -> String {
        serde_json::json!({
            "test_id": test_id,
            "es2020_clause": "13.3.1",
            "outcome": outcome,
            "duration_us": 42,
            "error_code": null,
            "error_detail": null,
        })
        .to_string()
    }

    fn sample_case_line(test_id: &str, expected_value: &str) -> String {
        serde_json::json!({
            "test_id": test_id,
            "es2020_clause": "13.3.1",
            "source": "1 + 1;",
            "expected_value": expected_value,
            "runtime_lane": "hybrid",
            "deterministic_seed": 7
        })
        .to_string()
    }

    fn parse_cli_args(args: &[&str]) -> Result<CliArgs, String> {
        parse_args_from(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn parse_jsonl_observed_results() {
        let content = format!(
            "# test262 sample\n\n{}\n{}\n",
            sample_line(
                "language/expressions/optional-chaining/pass.js",
                Test262ObservedOutcome::Pass
            ),
            sample_line(
                "built-ins/Array/prototype/map/basic.js",
                Test262ObservedOutcome::Pass
            )
        );

        let observed = parse_observed_results(&content).expect("parse jsonl");
        assert_eq!(observed.len(), 2);
        assert_eq!(
            observed[0].test_id,
            "language/expressions/optional-chaining/pass.js"
        );
    }

    #[test]
    fn parse_json_array_observed_results() {
        let content = format!(
            "[{},{}]",
            sample_line("language/a.js", Test262ObservedOutcome::Pass),
            sample_line("language/b.js", Test262ObservedOutcome::Fail)
        );

        let observed = parse_observed_results(&content).expect("parse array");
        assert_eq!(observed.len(), 2);
        assert_eq!(observed[1].test_id, "language/b.js");
    }

    #[test]
    fn parse_observed_results_rejects_empty_input() {
        let err = parse_observed_results("\n  \n").expect_err("empty must fail");
        assert!(err.to_string().contains("observed results are empty"));
    }

    #[test]
    fn parse_observed_results_reports_line_number() {
        let content = format!(
            "{}\nnot-json\n",
            sample_line("language/a.js", Test262ObservedOutcome::Pass)
        );
        let err = parse_observed_results(&content).expect_err("invalid line must fail");
        assert!(err.to_string().contains("line 2"));
    }

    #[test]
    fn parse_jsonl_case_vectors() {
        let content = format!(
            "# live vectors\n\n{}\n{}\n",
            sample_case_line("language/a.js", "2"),
            sample_case_line("built-ins/b.js", "2")
        );
        let vectors = parse_case_vectors(&content).expect("parse case vectors");
        assert_eq!(vectors.len(), 2);
        assert_eq!(vectors[0].test_id, "language/a.js");
        assert_eq!(vectors[0].runtime_lane, RuntimeLane::Hybrid);
    }

    #[test]
    fn parse_case_vectors_rejects_empty_input() {
        let err = parse_case_vectors("\n \n").expect_err("empty must fail");
        assert!(err.to_string().contains("case vectors are empty"));
    }

    #[test]
    fn parse_case_vectors_reports_line_number() {
        let content = format!("{}\nnot-json\n", sample_case_line("language/a.js", "2"));
        let err = parse_case_vectors(&content).expect_err("invalid line must fail");
        assert!(err.to_string().contains("line 2"));
    }

    #[test]
    fn parse_case_vectors_rejects_duplicate_test_ids() {
        let content = format!(
            "{}\n{}\n",
            sample_case_line("language/a.js", "2"),
            sample_case_line("language/a.js", "2")
        );
        let err = parse_case_vectors(&content).expect_err("duplicate test ids must fail");
        assert!(err.to_string().contains("duplicate case vector test_id"));
    }

    #[test]
    fn parse_case_vectors_rejects_missing_expected_value() {
        let content = serde_json::json!({
            "test_id": "language/a.js",
            "es2020_clause": "13.3.1",
            "source": "1 + 1;",
            "expected_value": "   ",
            "runtime_lane": "hybrid",
            "deterministic_seed": 7
        })
        .to_string();
        let err = parse_case_vectors(&content).expect_err("missing expected value must fail");
        assert!(err.to_string().contains("missing expected_value"));
    }

    #[test]
    fn parse_case_vectors_rejects_development_sample_ids() {
        let err = parse_case_vectors(&sample_case_line(
            "language/expressions/arithmetic/addition.js",
            "5",
        ))
        .expect_err("sample-only test ids must fail");
        assert!(err.to_string().contains("development sample"));
    }

    #[test]
    fn parse_case_vectors_rejects_invalid_origin_commit() {
        let content = serde_json::json!({
            "test_id": "language/expressions/addition/S11.6.1_A3.1_T1.1.js",
            "es2020_clause": "11.6.1_A3.1_T1.1",
            "source": "true + true;",
            "expected_value": "2",
            "origin_commit": "not-a-sha",
            "origin_url": "https://github.com/tc39/test262/blob/d0c1b4555b03dd404873fd6422a4b5da00136500/test/language/expressions/addition/S11.6.1_A3.1_T1.1.js"
        })
        .to_string();
        let err = parse_case_vectors(&content).expect_err("invalid origin commit must fail");
        assert!(err.to_string().contains("invalid origin_commit"));
    }

    #[test]
    fn checked_in_case_vectors_are_provenanced_test262_vectors() {
        let content = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/test262_case_vectors.jsonl"
        ));
        let vectors = parse_case_vectors(content).expect("checked-in case vectors parse");
        assert!(
            !vectors.is_empty(),
            "checked-in case vectors must not be empty"
        );

        for vector in vectors {
            assert!(
                vector.origin_commit.as_deref().is_some_and(is_full_git_sha),
                "{} missing valid origin_commit",
                vector.test_id
            );
            assert!(
                vector
                    .origin_url
                    .as_deref()
                    .is_some_and(|url| url.starts_with(TEST262_ORIGIN_URL_PREFIX)),
                "{} missing valid origin_url",
                vector.test_id
            );
            assert!(
                !is_development_sample_test_id(&vector.test_id),
                "{} must not be a development sample",
                vector.test_id
            );
        }
    }

    #[test]
    fn parse_args_rejects_observed_without_allow_flag() {
        let err = parse_cli_args(&["--observed-results", "/tmp/observed.jsonl"])
            .expect_err("observed path without allow flag must fail");
        assert!(err.contains("--observed-results requires --allow-precomputed-observed"));
    }

    #[test]
    fn parse_args_defaults_observed_results_path_when_allowed() {
        let args = parse_cli_args(&["--allow-precomputed-observed"]).expect("args parse");
        let observed = resolve_workspace_root(None)
            .unwrap()
            .crate_dir
            .join("tests/test262_observed_results.jsonl");
        assert!(observed.is_file());
        assert_eq!(args.input, CaseInput::Precomputed(observed));
        assert!(matches!(
            execute_live_case_vectors(&args),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput
        ));
        let command = rerun_command_for_case(&args, "unused");
        assert!(command.contains("--allow-precomputed-observed --observed-results "));
        assert!(!command.contains("--single-test-id"));
    }

    #[test]
    fn explicit_live_suite_overrides_packaged_vectors_but_still_checks_an_explicit_root() {
        let mut flags = vec![
            "--pins",
            "pins",
            "--profile",
            "profile",
            "--waivers",
            "waivers",
            "--case-vectors",
            "packaged.jsonl",
        ];
        let vectors = parse_cli_args(&flags).unwrap();
        assert_eq!(vectors.input, CaseInput::Vectors("packaged.jsonl".into()));
        flags.extend(["--suite-path", "suite dir"]);
        let args = parse_cli_args(&flags).unwrap();
        assert_eq!(args.input, CaseInput::Suite("suite dir".into()));
        let command = rerun_command_for_case(&args, "test.js");
        assert!(command.contains("--suite-path 'suite dir' --single-test-id 'test.js'"));
        assert!(!command.contains("packaged.jsonl"));
        let empty = tempfile::tempdir().unwrap();
        flags.extend(["--workspace-root", empty.path().to_str().unwrap()]);
        assert!(parse_cli_args(&flags).is_err());
    }

    #[test]
    fn parse_args_rejects_empty_single_test_id() {
        let err = parse_cli_args(&["--single-test-id", "   "])
            .expect_err("empty single-test-id must fail");
        assert!(err.contains("--single-test-id must not be empty"));
    }

    #[test]
    fn parse_args_rejects_impossible_run_date() {
        let err = parse_cli_args(&["--run-date", "2026-02-30"])
            .expect_err("impossible run date must fail");
        assert_eq!(
            err,
            "--run-date must be a real YYYY-MM-DD date, got `2026-02-30`"
        );
    }

    #[test]
    fn parse_args_rejects_non_canonical_run_date_shape() {
        for value in ["2026-2-03", "2026-02-3", "2026-2-3"] {
            let err = parse_cli_args(&["--run-date", value])
                .expect_err("non-canonical run date must fail");
            assert_eq!(
                err,
                format!("--run-date must be a real YYYY-MM-DD date, got `{value}`")
            );
        }
    }

    #[test]
    fn rerun_command_quotes_single_test_id_with_apostrophe() {
        let args = parse_cli_args(&[]).expect("default args");
        let cmd = rerun_command_for_case(&args, "language/foo'bar.js");
        assert!(cmd.contains("--single-test-id 'language/foo'\"'\"'bar.js'"));
        assert!(cmd.contains("--case-vectors "));
        let suite = parse_cli_args(&["--suite-path", "test suite", "--sample-count", "3"]).unwrap();
        let cmd = rerun_command_for_case(&suite, "language/a.js#strict");
        assert!(cmd.contains("rerun.XXXXXXXX) && "));
        assert!(!cmd.contains("cargo run"));
        assert!(cmd.contains("--output-root \"$out\""));
        assert!(cmd.contains("--suite-path 'test suite' --single-test-id 'language/a.js#strict'"));
        assert!(!cmd.contains("--case-vectors"));
        assert!(
            parse_cli_args(&["--suite-path", "suite", "--allow-precomputed-observed"]).is_err()
        );
        assert!(
            parse_cli_args(&["--single-test-id", "id", "--allow-precomputed-observed"]).is_err()
        );
        assert!(parse_cli_args(&["--sample-count", "1"]).is_err());
        assert!(parse_cli_args(&["--suite-path", "suite", "--sample-count", "0"]).is_err());
    }

    fn setup_vector(helpers: &[&str], body: &str, strict: bool) -> Test262CaseVector {
        let mut source = if strict {
            "\"use strict\";\n".to_string()
        } else {
            String::new()
        };
        let mut scripts = Vec::new();
        for (index, helper) in helpers.iter().enumerate() {
            scripts.push(
                serde_json::json!({"name": format!("helper-{index}.js"), "byte_len": helper.len()}),
            );
            source.push_str(helper);
            source.push('\n');
        }
        source.push_str(body);
        let json = serde_json::json!({
            "test_id":"language/setup.js", "es2020_clause":"sec-scripts",
            "source":source, "expected_value":"TEST262_PASS", "parse_goal":"Script",
            "variant": if strict { "strict" } else { "non_strict" },
            "harness_layout":{"strict_prefix":strict, "scripts":scripts},
        });
        parse_case_vectors(&json.to_string())
            .unwrap()
            .pop()
            .unwrap()
    }

    #[test]
    fn live_cases_share_only_exact_setup_text_and_execute_in_fresh_realms() {
        let args = parse_cli_args(&["--suite-path", "suite"]).unwrap();
        let mut bodies = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut cases = Vec::new();
        let mut cache = Test262HelperCache::default();
        let first = "var count = (globalThis.count || 0) + 1; // π\r\n";
        let next = "if(count !== 1) throw new RangeError(); count++;";
        for (index, strict) in [false, true].into_iter().enumerate() {
            let mut wire = setup_vector(
                &[first, next, "// empty helper"],
                "if (count !== 2) throw new Error(); count = 9;",
                strict,
            );
            wire.test_id = format!("language/shared-{index}.js");
            validate_case_batch(std::slice::from_mut(&mut wire), &mut seen).unwrap();
            let case = LiveCase::prepare(wire.clone(), &mut bodies).unwrap();
            let before = wire.execution_sources().unwrap();
            let actual = case.sources();
            assert_eq!(before.setup, actual.setup);
            assert_eq!(before.test, actual.test);
            assert_eq!(actual.setup[0].1, first);
            assert!(!case.guest.source.contains(first));
            let (_, original) =
                execute_case_vector(&wire, rerun_command_for_case(&args, &wire.test_id));
            for _ in 0..2 {
                let (outcome, compact) = case.execute(&args, &mut cache);
                assert_eq!(outcome.outcome, Test262ObservedOutcome::Pass);
                let without_time = |artifact: &Test262CaseExecutionArtifact| {
                    let mut row = serde_json::to_value(artifact).unwrap();
                    row.as_object_mut().unwrap().remove("duration_us");
                    row
                };
                assert_eq!(without_time(&original), without_time(&compact));
            }
            cases.push(case);
        }
        assert_eq!(bodies.len(), 3);
        assert!(Arc::ptr_eq(&cases[0].setup[0].1, &cases[1].setup[0].1));
        let variant = setup_vector(&[&first.replace('π', "λ"), next], "1;", false);
        let other = LiveCase::prepare(variant, &mut bodies).unwrap();
        assert!(!Arc::ptr_eq(&cases[0].setup[0].1, &other.setup[0].1));
        assert!(Arc::ptr_eq(&cases[0].setup[1].1, &other.setup[1].1));
        assert_eq!(bodies.len(), 4);
    }

    #[test]
    fn live_cases_reject_duplicate_ids_across_batches_and_malformed_boundaries() {
        let mut seen = BTreeSet::new();
        let mut first = setup_vector(&["var n = 1;"], "n;", false);
        validate_case_batch(std::slice::from_mut(&mut first), &mut seen).unwrap();
        let mut duplicate = setup_vector(&["var n = 2;"], "n;", false);
        let error =
            validate_case_batch(std::slice::from_mut(&mut duplicate), &mut seen).unwrap_err();
        assert!(error.to_string().contains("duplicate case vector"));
        let mut broken = setup_vector(&["// π"], "0;", true);
        broken.harness_layout.as_mut().unwrap().scripts[0].byte_len -= 1;
        assert!(LiveCase::prepare(broken, &mut BTreeSet::new()).is_err());
    }

    #[test]
    fn node_builtins_are_shared_by_setup_and_guest_and_retained_in_reruns() {
        for invalid in [
            &["--node-builtins"][..],
            &["--node-builtins", "node25"],
            &["--node-builtins", "node24", "--node-builtins", "node22"],
            &["--node-builtins", "node26", "--allow-precomputed-observed"],
            &[
                "--node-builtins",
                "node24",
                "--high-water-mark",
                "canonical.json",
            ],
        ] {
            assert!(parse_cli_args(invalid).is_err(), "{invalid:?}");
        }
        for name in ["node22", "node24", "node26"] {
            let args = parse_cli_args(&["--node-builtins", name]).unwrap();
            let expected = if name == "node22" {
                "undefined"
            } else {
                "function"
            };
            let mut case = setup_vector(
                &["const probe = typeof Atomics.pause;"],
                &format!(
                    "if (probe !== '{expected}' || probe !== typeof Atomics.pause) throw new Error(probe);"
                ),
                true,
            );
            for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
                case.runtime_lane = lane;
                let command = rerun_command_for_case(&args, &case.test_id);
                assert_eq!(
                    command.contains(&format!("--node-builtins {name}")),
                    name != "node22"
                );
                let (result, artifact) = execute_case_with_builtins(
                    &case,
                    command,
                    args.node_builtins,
                    case.execution_sources(),
                    None,
                );
                assert_eq!(result.outcome, Test262ObservedOutcome::Pass, "{artifact:?}");
                assert_eq!(artifact.node_builtins, args.node_builtins);
                if name != "node22" {
                    let (baseline, _) = execute_case_vector(&case, String::new());
                    assert_eq!(baseline.outcome, Test262ObservedOutcome::Fail);
                }
            }
        }
    }

    #[test]
    fn packaged_rerun_uses_the_launcher_and_quotes_its_path() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("an installed build");
        fs::create_dir_all(base.join("libexec")).unwrap();
        fs::write(base.join("resources.sha256"), "").unwrap();
        let mut args = parse_cli_args(&[]).unwrap();
        args.rerun_executable = rerun_executable(base.join("libexec/franken_test262_runner"));
        let command = rerun_command_for_case(&args, "language/test.js");
        assert!(command.contains("an installed build/franken_test262_runner' --pins"));
        assert!(!command.contains("/libexec/"));
    }

    #[test]
    fn generated_vectors_execute_in_helper_order_without_guest_hoisting() {
        use frankenengine_engine::test262_harness::{Test262ExpectedOutcome, Test262TestCase};

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("harness");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("assert.js"), "var order = typeof guest;").unwrap();
        fs::write(dir.join("sta.js"), "order += ':sta';").unwrap();
        fs::write(dir.join("extra.js"), "order += ':é'; // no newline").unwrap();
        let defaults = parse_cli_args(&[]).unwrap();
        let harness = Test262Harness::new(
            tmp.path().to_owned(),
            Test262PinSet::load_toml(&defaults.pins_path).unwrap(),
            Test262Profile::load_toml(&defaults.profile_path).unwrap(),
        );
        let test = Test262TestCase {
            file_path: "language/order.js".into(),
            es_clause: "sec-scripts".into(),
            description: "Cross-script order".into(),
            source: "function guest() {} if (order !== 'undefined:sta:é') throw order;".into(),
            expected_outcome: Test262ExpectedOutcome::Pass,
            features: vec![],
            flags: vec![],
            includes: vec!["extra.js".into()],
            negative: None,
        };
        let original = test.source.clone();
        let generated = harness.generate_case_vectors(&[test]).unwrap();
        let cases = parse_case_vectors(&serde_json::to_string(&generated).unwrap()).unwrap();
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].variant, Some(Test262Variant::NonStrict));
        assert_eq!(cases[1].variant, Some(Test262Variant::Strict));
        for case in cases {
            let (result, artifact) = execute_case_vector(&case, "rerun".into());
            assert_eq!(result.outcome, Test262ObservedOutcome::Pass, "{artifact:?}");
            let body = if case.variant == Some(Test262Variant::Strict) {
                format!("\"use strict\";\n{original}")
            } else {
                original.clone()
            };
            assert_eq!(
                artifact.original_source_sha256.unwrap(),
                format!("{:x}", Sha256::digest(original.as_bytes()))
            );
            assert_eq!(
                artifact.guest_source_sha256.unwrap(),
                format!("{:x}", Sha256::digest(body.as_bytes()))
            );
        }
    }

    #[test]
    fn separate_setup_preserves_hoisting_directives_cells_and_fresh_realms() {
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            for mut case in [
                setup_vector(
                    &["var seen = typeof guest;"],
                    "function guest() {} if (seen !== 'undefined') throw 'hoisted';",
                    false,
                ),
                setup_vector(
                    &["with ({}) {} var name = 'café';"],
                    "if (name !== 'café') throw 'text';",
                    true,
                ),
                setup_vector(
                    &["var x = 1;"],
                    "\"use strict\"; if ((function(){ return this; })() !== undefined) throw 'sloppy';",
                    false,
                ),
                setup_vector(
                    &["let n = 1; function inc() { n++; }", "inc();"],
                    "if (n !== 2 || 'n' in globalThis) throw 'lexical';",
                    false,
                ),
            ] {
                case.runtime_lane = lane;
                for _ in 0..2 {
                    let (result, artifact) = execute_case_vector(&case, "rerun".into());
                    assert_eq!(
                        result.outcome,
                        Test262ObservedOutcome::Pass,
                        "{lane:?} {artifact:?}"
                    );
                    assert_eq!(artifact.variant, case.variant);
                    assert_eq!(artifact.observed_phase, "runtime");
                }
            }
            let mut module = setup_vector(
                &["let value = 5; function read() { return value; }"],
                "let value = 4; if (read() !== 5 || value !== 4) throw 'shadow';",
                false,
            );
            module.parse_goal = Some(ParseGoal::Module);
            module.variant = Some(Test262Variant::Module);
            module.runtime_lane = lane;
            assert_eq!(
                execute_case_vector(&module, "rerun".into()).0.outcome,
                Test262ObservedOutcome::Pass
            );
        }
    }

    #[test]
    fn test262_comment_only_helpers_preserve_setup_order_and_guest_failures() {
        let helpers = [
            "let seen = 1;",
            "// deprecated helper\n/*---\ndescription: names defined elsewhere\n---*/",
            "seen += 2;",
        ];
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            for strict in [false, true] {
                for (body, expected) in [
                    ("if (seen !== 3) throw 1;", Test262ObservedOutcome::Pass),
                    (
                        "if (seen === 3) throw new RangeError();",
                        Test262ObservedOutcome::Fail,
                    ),
                ] {
                    let mut case = setup_vector(&helpers, body, strict);
                    case.runtime_lane = lane;
                    let (result, artifact) = execute_case_vector(&case, "rerun".into());
                    assert_eq!(result.outcome, expected, "{artifact:?}");
                    if expected == Test262ObservedOutcome::Fail {
                        assert_eq!(artifact.observed_exception, Some("RangeError"));
                        assert_eq!(artifact.observed_phase, "runtime");
                    }
                }
                let mut malformed = setup_vector(&["/* ok */", "/*"], "throw 1;", strict);
                malformed.runtime_lane = lane;
                let (result, artifact) = execute_case_vector(&malformed, "rerun".into());
                assert_eq!(result.outcome, Test262ObservedOutcome::Fail);
                assert_eq!(artifact.observed_phase, "setup");
                assert!(artifact.error_detail.unwrap().contains("helper-1.js"));
            }
        }
    }

    #[test]
    fn setup_never_satisfies_a_guest_throw_or_async_completion() {
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            for helper in ["throw new TypeError('setup');", "let x; let x;", "$DONE();"] {
                let mut case = setup_vector(&[helper], "throw new TypeError('guest');", false);
                case.runtime_lane = lane;
                case.async_test = Some(helper == "$DONE();");
                case.expected_value = if helper.starts_with("let") {
                    "THROW:SyntaxError".into()
                } else {
                    "NEGATIVE:runtime:TypeError".into()
                };
                let (result, artifact) = execute_case_vector(&case, "rerun".into());
                assert_eq!(result.outcome, Test262ObservedOutcome::Fail, "{artifact:?}");
                assert_eq!(artifact.observed_exception, None);
                assert_eq!(artifact.observed_phase, "setup");
                assert!(artifact.error_detail.unwrap().contains("helper-0.js"));
            }
            let mut guest = setup_vector(&["var x = 1;"], "throw new TypeError('guest');", false);
            guest.runtime_lane = lane;
            guest.expected_value = "NEGATIVE:runtime:TypeError".into();
            let (result, artifact) = execute_case_vector(&guest, "rerun".into());
            assert_eq!(result.outcome, Test262ObservedOutcome::Pass);
            assert_eq!(artifact.observed_exception, Some("TypeError"));
            assert_eq!(artifact.observed_phase, "runtime");
            guest.expected_value = "NEGATIVE:runtime:RangeError".into();
            assert_eq!(
                execute_case_vector(&guest, "rerun".into()).0.outcome,
                Test262ObservedOutcome::Fail
            );
            let mut asynchronous =
                setup_vector(&["function finish() { $DONE(); }"], "finish();", false);
            asynchronous.async_test = Some(true);
            asynchronous.runtime_lane = lane;
            assert_eq!(
                execute_case_vector(&asynchronous, "rerun".into()).0.outcome,
                Test262ObservedOutcome::Pass
            );
        }
    }

    #[test]
    fn malformed_layout_is_not_treated_as_a_guest_syntax_error() {
        let mut case = setup_vector(&["var x='é';"], "1;", false);
        case.expected_value = "NEGATIVE:parse:SyntaxError".into();
        assert!(validate_case_vectors(vec![case.clone()]).is_err());
        case.expected_value = "TEST262_PASS".into();
        case.harness_layout.as_mut().unwrap().scripts[0].byte_len = 8;
        assert!(
            validate_case_vectors(vec![case])
                .unwrap_err()
                .to_string()
                .contains("UTF-8")
        );
    }

    #[test]
    fn declared_goal_controls_all_lanes_and_legacy_vectors_keep_inference() {
        let mut case: Test262CaseVector = serde_json::from_str(
            r#"{"test_id":"goal","es2020_clause":"test","source":"with ({}) {} 42;","expected_value":"42"}"#,
        ).unwrap();
        assert_eq!(case.parse_goal, None);
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            case.runtime_lane = lane;
            for goal in [None, Some(ParseGoal::Script)] {
                case.parse_goal = goal;
                assert!(matches!(
                    evaluate_case_vector(&case, &case.execution_sources().unwrap(), NodeBuiltinTarget::default(), None).unwrap(),
                    CaseCompletion::Returned(value) if value == "42"
                ));
            }
            case.parse_goal = Some(ParseGoal::Module);
            assert_eq!(
                evaluate_case_vector(
                    &case,
                    &case.execution_sources().unwrap(),
                    NodeBuiltinTarget::default(),
                    None,
                )
                .unwrap_err()
                .error
                .class(),
                EvalErrorClass::Parse
            );
        }
        case.source = "export default 42;".into();
        case.parse_goal = Some(ParseGoal::Script);
        assert_eq!(
            evaluate_case_vector(
                &case,
                &case.execution_sources().unwrap(),
                NodeBuiltinTarget::default(),
                None,
            )
            .unwrap_err()
            .error
            .class(),
            EvalErrorClass::Parse
        );
    }

    #[test]
    fn execute_case_vector_passes_when_expected_value_matches() {
        let case = Test262CaseVector {
            test_id: "language/pass.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "13.1".to_string(),
            source: "1 + 1;".to_string(),
            expected_value: "2".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 7,
            origin_commit: None,
            origin_url: None,
        };
        let (observed, artifact) = execute_case_vector(&case, "rerun-cmd".to_string());
        assert_eq!(observed.outcome, Test262ObservedOutcome::Pass);
        assert_eq!(artifact.outcome, "pass");
        assert_eq!(artifact.rerun_command, "rerun-cmd");
    }

    #[test]
    fn execute_case_vector_fails_on_expected_value_mismatch() {
        let case = Test262CaseVector {
            test_id: "language/fail.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "13.1".to_string(),
            source: "1 + 1;".to_string(),
            expected_value: "5".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 7,
            origin_commit: None,
            origin_url: None,
        };
        let (observed, artifact) = execute_case_vector(&case, "rerun-cmd".to_string());
        assert_eq!(observed.outcome, Test262ObservedOutcome::Fail);
        assert_eq!(
            observed.error_code.as_deref(),
            Some(FE_T262_EXPECTED_VALUE_MISMATCH)
        );
        assert_eq!(artifact.outcome, "fail");
    }

    #[test]
    fn returning_a_negative_marker_is_an_unexpected_completion() {
        let vector = Test262CaseVector {
            test_id: "language/negative-marker.js".into(),
            variant: None,
            harness_layout: None,
            es2020_clause: "test".into(),
            source: "'NEGATIVE:runtime:TypeError';".into(),
            expected_value: "NEGATIVE:runtime:TypeError".into(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 1,
            origin_commit: None,
            origin_url: None,
        };
        let (observed, artifact) = execute_case_vector(&vector, "rerun".into());
        assert_eq!(observed.outcome, Test262ObservedOutcome::Fail);
        assert_eq!(
            artifact.error_code.as_deref(),
            Some(FE_T262_UNEXPECTED_PASS)
        );
    }

    #[test]
    fn negative_expectations_require_exact_phase_and_exception_identity() {
        use frankenengine_engine::EvalError;

        let errors = [
            (
                EvalError::parse_failure("TypeError"),
                Some("SyntaxError"),
                Some("parse"),
            ),
            (
                EvalError::resolution_failure("TypeError"),
                Some("SyntaxError"),
                Some("resolution"),
            ),
            (
                EvalError::runtime_fault("TypeError"),
                Some("Error"),
                Some("runtime"),
            ),
            (
                EvalError::runtime_fault("TypeError"),
                Some("TypeError"),
                Some("runtime"),
            ),
            (EvalError::runtime_fault("TypeError"), None, None),
            (EvalError::parse_failure("SyntaxError"), None, None),
            (EvalError::resolution_failure("SyntaxError"), None, None),
            (EvalError::policy_denied("TypeError"), None, None),
            (EvalError::capability_denied("TypeError"), None, None),
            (EvalError::hostcall_fault("TypeError"), None, None),
            (EvalError::invariant_violation("TypeError"), None, None),
        ];
        for (error, exception_name, observed_phase) in errors {
            let diagnostic = EvalDiagnostic {
                error,
                exception_name,
                test262_async_completion: None,
            };
            for expected_type in ["SyntaxError", "TypeError", "Error", ""] {
                for phase in [
                    None,
                    Some("parse"),
                    Some("early"),
                    Some("resolution"),
                    Some("runtime"),
                    Some("unknown"),
                ] {
                    let canonical_phase = if phase == Some("early") {
                        Some("parse")
                    } else {
                        phase
                    };
                    let expected = Some(expected_type) == exception_name
                        && (phase.is_none() || canonical_phase == observed_phase);
                    assert_eq!(
                        negative_error_matches(&diagnostic, phase, expected_type),
                        expected,
                        "observed {observed_phase:?}/{exception_name:?}, expected {phase:?}/{expected_type}"
                    );
                }
            }
        }
    }

    #[test]
    fn valid_frontend_negatives_stop_before_guest_execution() {
        let mut case: Test262CaseVector = serde_json::from_str(
            r#"{"test_id":"parse-negative","es2020_clause":"test","source":"throw new SyntaxError('body ran');","expected_value":"PARSE_ERROR"}"#,
        ).unwrap();
        for expected in [
            "PARSE_ERROR",
            "NEGATIVE:parse:SyntaxError",
            "NEGATIVE:early:SyntaxError",
        ] {
            case.expected_value = expected.into();
            let (observed, artifact) = execute_case_vector(&case, "rerun".into());
            assert_eq!(observed.outcome, Test262ObservedOutcome::Fail);
            assert_eq!(
                artifact.error_code.as_deref(),
                Some(FE_T262_UNEXPECTED_PASS)
            );
            assert!(artifact.observed_value.is_none());
        }
    }

    #[test]
    fn loading_legacy_async_vectors_recovers_the_harness_callback() {
        let fixture = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/test262_legacy_async_vector.jsonl"
        ));
        let mut record: serde_json::Value = serde_json::from_str(fixture).unwrap();
        let original = record["source"].as_str().unwrap().to_owned();
        let tail = &original[original.find("// legacy fixture helper").unwrap()..];
        for (prefix, suffix, outcome) in [
            ("", "", Test262ObservedOutcome::Fail),
            (
                "\"use strict\";\n",
                "Promise.resolve().then(() => $DONE());",
                Test262ObservedOutcome::Pass,
            ),
            (
                "",
                "function $DONE() { console.log('Test262:AsyncTestComplete'); }\n$DONE();",
                Test262ObservedOutcome::Fail,
            ),
        ] {
            record["source"] = format!("{prefix}{original}{suffix}").into();
            let case = parse_case_vectors(&record.to_string()).unwrap().remove(0);
            assert_eq!(case.async_test, Some(true));
            assert!(case.source.starts_with(&format!("{prefix}var $262 = ")));
            assert!(case.source.ends_with(&format!("{tail}{suffix}")));
            assert!(!case.source.contains("__franken_t262_done"));
            assert_eq!(
                execute_case_vector(&case, "rerun".into()).0.outcome,
                outcome
            );
        }

        // Source that mentions the old callback in another position, or a
        // persisted explicit flag, is authoritative and stays byte-for-byte.
        for source in [
            format!("// guest preface\n{original}"),
            "/*---\nflags: [raw]\n---*/\r\nfunction $DONE() {}\r\n".into(),
        ] {
            record["source"] = source.clone().into();
            let case = parse_case_vectors(&format!("[{record}]"))
                .unwrap()
                .remove(0);
            assert_eq!(case.async_test, Some(false));
            assert_eq!(case.source, source);
        }
        record["source"] = original.clone().into();
        record["async_test"] = false.into();
        let case = parse_case_vectors(&record.to_string()).unwrap().remove(0);
        assert_eq!(case.async_test, Some(false));
        assert_eq!(case.source, original);
        record["async_test"] = serde_json::Value::Null;
        assert!(parse_case_vectors(&record.to_string()).is_err());
    }

    #[test]
    fn async_cases_require_exactly_one_successful_callback_on_all_lanes() {
        let mut case: Test262CaseVector = serde_json::from_str(
            r#"{"test_id":"async","es2020_clause":"test","source":"0;","expected_value":"TEST262_PASS"}"#,
        ).unwrap();
        assert!(case.async_test.is_none());
        assert_eq!(
            execute_case_vector(&case, "rerun".into()).0.outcome,
            Test262ObservedOutcome::Pass
        );
        case.async_test = Some(true);
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            case.runtime_lane = lane;
            case.expected_value = "TEST262_PASS".into();
            for (source, failure) in [
                ("0;", Some("never called")),
                (
                    "var __franken_t262_done = { called: 1 };",
                    Some("never called"),
                ),
                ("$DONE();", None),
                (
                    "const done = $DONE; Promise.resolve().then(() => done());",
                    None,
                ),
                ("$DONE(new Error('failed'));", Some("reported a failure")),
                (
                    "$DONE(); Promise.resolve().then(() => $DONE(new Error('late')));",
                    Some("more than once"),
                ),
            ] {
                case.source = source.into();
                let (observed, artifact) = execute_case_vector(&case, "rerun".into());
                if let Some(detail) = failure {
                    assert_eq!(
                        observed.outcome,
                        Test262ObservedOutcome::Fail,
                        "{lane:?}: {source}"
                    );
                    assert_eq!(
                        artifact.error_code.as_deref(),
                        Some(FE_T262_ASYNC_COMPLETION)
                    );
                    assert!(artifact.error_detail.as_deref().unwrap().contains(detail));
                } else {
                    assert_eq!(
                        observed.outcome,
                        Test262ObservedOutcome::Pass,
                        "{lane:?}: {source}"
                    );
                }
            }
            for expected in ["NEGATIVE:runtime:TypeError", "THROW:TypeError"] {
                case.expected_value = expected.into();
                case.source = "$DONE(new TypeError('failed'));".into();
                let (observed, artifact) = execute_case_vector(&case, "rerun".into());
                assert_eq!(observed.outcome, Test262ObservedOutcome::Fail);
                assert_eq!(
                    artifact.error_code.as_deref(),
                    Some(FE_T262_ASYNC_COMPLETION)
                );
                case.source = "throw new TypeError('thrown');".into();
                assert_eq!(
                    execute_case_vector(&case, "rerun".into()).0.outcome,
                    Test262ObservedOutcome::Pass
                );
            }
        }
    }

    #[test]
    fn a_later_expected_throw_preserves_an_async_failure() {
        let mut case: Test262CaseVector = serde_json::from_str(
            r#"{"test_id":"async-throw","es2020_clause":"test","source":"","expected_value":"NEGATIVE:runtime:TypeError","async_test":true}"#,
        ).unwrap();
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            case.runtime_lane = lane;
            for expected in ["NEGATIVE:runtime:TypeError", "THROW:TypeError"] {
                case.expected_value = expected.into();
                for (callback, reason) in [
                    ("$DONE('failure');", Some("reported a failure")),
                    ("$DONE(); $DONE();", Some("more than once")),
                    ("$DONE();", None),
                    ("", None),
                ] {
                    case.source = format!("{callback} throw new TypeError();");
                    let (observed, artifact) = execute_case_vector(&case, "rerun".into());
                    if let Some(reason) = reason {
                        assert_eq!(
                            observed.outcome,
                            Test262ObservedOutcome::Fail,
                            "{lane:?}: {callback}"
                        );
                        assert_eq!(
                            artifact.error_code.as_deref(),
                            Some(FE_T262_ASYNC_COMPLETION)
                        );
                        assert!(artifact.error_detail.as_deref().unwrap().contains(reason));
                    } else {
                        assert_eq!(
                            observed.outcome,
                            Test262ObservedOutcome::Pass,
                            "{lane:?}: {callback}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn runtime_negatives_distinguish_error_objects_from_descriptions_on_all_lanes() {
        let mut case: Test262CaseVector = serde_json::from_str(
            r#"{"test_id":"negative","es2020_clause":"test","source":"","expected_value":"NEGATIVE:runtime:TypeError"}"#,
        ).unwrap();
        for lane in [RuntimeLane::Hybrid, RuntimeLane::QuickJs, RuntimeLane::V8] {
            case.runtime_lane = lane;
            for (source, expected) in [
                (
                    "throw new TypeError('ordinary message');",
                    Test262ObservedOutcome::Pass,
                ),
                (
                    "throw new Error('TypeError');",
                    Test262ObservedOutcome::Fail,
                ),
                (
                    "throw 'TypeError: ordinary message';",
                    Test262ObservedOutcome::Fail,
                ),
                (
                    "throw { name: 'TypeError', message: 'ordinary message' };",
                    Test262ObservedOutcome::Fail,
                ),
                (
                    "throw Object.create(TypeError.prototype);",
                    Test262ObservedOutcome::Fail,
                ),
            ] {
                case.source = source.into();
                let (observed, _) = execute_case_vector(&case, "rerun".into());
                assert_eq!(observed.outcome, expected, "{lane:?}: {source}");
            }
        }
    }

    #[test]
    fn execute_case_vector_matches_suite_pass_and_negative_syntax_and_runtime_errors() {
        let suite_pass = Test262CaseVector {
            test_id: "language/suite_pass.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "12.8.3".to_string(),
            source: "const x = 40 + 2; x;".to_string(),
            expected_value: "TEST262_PASS".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 1,
            origin_commit: None,
            origin_url: None,
        };
        let (obs_pass, _) = execute_case_vector(&suite_pass, "rerun".to_string());
        assert_eq!(obs_pass.outcome, Test262ObservedOutcome::Pass);

        let neg_parse = Test262CaseVector {
            test_id: "language/neg_parse.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "13.3.1.1".to_string(),
            source: "let x = 1; let x = 2;".to_string(),
            expected_value: "NEGATIVE:parse:SyntaxError".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 2,
            origin_commit: None,
            origin_url: None,
        };
        let (obs_neg_parse, _) = execute_case_vector(&neg_parse, "rerun".to_string());
        assert_eq!(obs_neg_parse.outcome, Test262ObservedOutcome::Pass);

        let neg_runtime = Test262CaseVector {
            test_id: "language/neg_runtime.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "13.3.1.4".to_string(),
            source: "const c = 1; c = 2;".to_string(),
            expected_value: "NEGATIVE:runtime:TypeError".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 3,
            origin_commit: None,
            origin_url: None,
        };
        let (obs_neg_runtime, _) = execute_case_vector(&neg_runtime, "rerun".to_string());
        assert_eq!(obs_neg_runtime.outcome, Test262ObservedOutcome::Pass);

        // `NEGATIVE:runtime:Error` must NOT wildcard-match a `TypeError` (`tu32j.13.2`).
        let neg_error_mismatch = Test262CaseVector {
            test_id: "language/neg_error_not_typeerror.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "13.3.1.4".to_string(),
            source: "const c = 1; c = 2;".to_string(),
            expected_value: "NEGATIVE:runtime:Error".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 4,
            origin_commit: None,
            origin_url: None,
        };
        let (obs_mismatch, _) = execute_case_vector(&neg_error_mismatch, "rerun".to_string());
        assert_eq!(
            obs_mismatch.outcome,
            Test262ObservedOutcome::Fail,
            "TypeError must not satisfy NEGATIVE:runtime:Error"
        );

        // Conversely, a genuine `Error` whose message mentions `"TypeError"` MUST
        // still satisfy `NEGATIVE:runtime:Error`.
        let neg_error_exact = Test262CaseVector {
            test_id: "language/neg_error_exact_message.js".to_string(),
            variant: None,
            harness_layout: None,
            es2020_clause: "19.5.1".to_string(),
            source: "throw new Error('expected TypeError message');".to_string(),
            expected_value: "NEGATIVE:runtime:Error".to_string(),
            async_test: Some(false),
            parse_goal: None,
            runtime_lane: RuntimeLane::Hybrid,
            deterministic_seed: 5,
            origin_commit: None,
            origin_url: None,
        };
        let (obs_exact, _) = execute_case_vector(&neg_error_exact, "rerun".to_string());
        assert_eq!(
            obs_exact.outcome,
            Test262ObservedOutcome::Pass,
            "genuine Error with subclass name in message must satisfy NEGATIVE:runtime:Error"
        );
    }
}
