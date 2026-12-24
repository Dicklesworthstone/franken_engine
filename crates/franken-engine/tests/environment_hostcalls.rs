//! Explicit environment reads use the ordinary capability, IFC, provider and
//! replay boundaries. No test reads or changes the test process environment.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::authority_footprint::{
    AnalysisCompleteness, CheckOutcome, SourceLocation, analyze_authority_footprint,
};
use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError, Value,
};
use frankenengine_engine::capability::{ENVIRONMENT_MODE_NAMES, RuntimeCapability};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig, OrchestratorError, OrchestratorResult,
};
use frankenengine_engine::hostcall_telemetry::HostcallType;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{
    CapabilityTag, Ir0Module, Ir3Instruction, Ir3Module, RegRange,
};
use frankenengine_engine::lowering_pipeline::{
    AmbientAuthorityGrant, LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_extension_host::host_io::{
    DenyAllHostIo, ENVIRONMENT_NAME_MAX_BYTES, ENVIRONMENT_VALUE_MAX_BYTES,
    EnvironmentSnapshotHostIo, HostIoCapability, HostIoControl, HostIoOutcome, HostIoProvider,
    HostIoRecorder, HostIoRequest, HostIoResponse, InMemoryHostIoTranscript,
};

#[derive(Debug)]
struct CountedProvider {
    inner: Arc<dyn HostIoProvider>,
    calls: AtomicUsize,
}

impl CountedProvider {
    fn snapshot() -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(
                EnvironmentSnapshotHostIo::new(
                    [
                        ("NODE_ENV".to_string(), "production".to_string()),
                        ("EMPTY".to_string(), String::new()),
                        (
                            "PRIVATE_KEY".to_string(),
                            "sensitive-fixture-value".to_string(),
                        ),
                    ]
                    .into_iter()
                    .collect(),
                )
                .expect("bounded explicit environment"),
            ),
            calls: AtomicUsize::new(0),
        })
    }
}

impl HostIoProvider for CountedProvider {
    fn name(&self) -> &str {
        "counted-explicit-environment"
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.perform(request, granted)
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.perform_controlled(request, granted, control)
    }
}

fn package(source: &str, env_read: bool) -> ExtensionPackage {
    let mut capabilities = ["vm_dispatch", "heap_allocate", "builtin", "console"]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
    if env_read {
        capabilities.push("env_read".to_string());
    }
    ExtensionPackage {
        extension_id: "explicit-environment-bd-omckp".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities,
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn execute(
    source: &str,
    env_read: bool,
    provider: Arc<dyn HostIoProvider>,
    recorder: Arc<dyn HostIoRecorder>,
) -> Result<OrchestratorResult, OrchestratorError> {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider, Some(recorder));
    orchestrator.execute(&package(source, env_read))
}

/// `execute` for a sandbox whose operator wrote the environment into the
/// manifest, which publishes this metadata.
fn execute_with_settings(source: &str) -> Result<OrchestratorResult, OrchestratorError> {
    let mut package = package(source, true);
    package
        .metadata
        .insert("ifc.ordinary_environment".to_string(), "[]".to_string());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(
        CountedProvider::snapshot(),
        Some(Arc::new(InMemoryHostIoTranscript::recording())),
    );
    orchestrator.execute(&package)
}

fn lower(source: &str) -> Result<Ir3Module, LoweringPipelineError> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "environment-hostcalls.js".to_string(),
                text: source.to_string(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("source parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "environment-hostcalls.js"),
        &LoweringContext::new("env-trace", "env-decision", "env-policy")
            .with_ambient_authority_grant(AmbientAuthorityGrant::DenyAll),
    )
    .map(|output| output.ir3)
}

#[test]
fn named_environment_reads_remain_in_the_authority_footprint_bd_omckp() {
    for (expression, tag, end_column) in [
        ("process.env.SECRET_KEY", "env:read", Some(38)),
        ("process.env['SECRET_KEY']", "env:read", Some(41)),
        ("'SECRET_KEY' in process.env", "env:has", None),
    ] {
        let source = format!("const greeting = \"hello\";\nconst secret = {expression};\n");
        let report =
            analyze_authority_footprint(&source, "environment-footprint.js", ParseGoal::Script);
        assert!(report.analyzable, "{expression}: {report:?}");
        assert_eq!(report.analysis_completeness, AnalysisCompleteness::Complete);
        assert_eq!(report.outcome(), CheckOutcome::Clean);
        assert!(report.findings.is_empty());
        assert_eq!(report.required_capabilities.len(), 1);
        let requirement = &report.required_capabilities[0];
        assert_eq!(requirement.capability, Some(RuntimeCapability::EnvRead));
        assert_eq!(requirement.capability_tag, tag);
        if let Some(end_column) = end_column {
            // The parser currently gives initializer Member nodes their
            // enclosing declaration span, excluding its semicolon. The
            // mediated hostcall must retain that exact original span.
            assert_eq!(
                requirement.call_sites,
                vec![SourceLocation {
                    start_line: 2,
                    start_column: 1,
                    end_line: 2,
                    end_column,
                }],
                "a mediated named read retains its original declaration span"
            );
        }

        // A clean static report is not an execution grant. The same source
        // still fails before any provider call without runtime EnvRead.
        let provider = CountedProvider::snapshot();
        let error = execute(
            &source,
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .expect_err("authority inference cannot grant the required capability");
        assert!(matches!(
            error.primary_error(),
            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                if capability == "env_read"
        ));
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn environment_reads_and_presence_have_exact_results_and_secret_provenance_bd_omckp() {
    assert_eq!(
        HostcallType::from_capability_tag("env:read"),
        HostcallType::EnvRead
    );
    assert_eq!(
        HostcallType::from_capability_tag("env:has"),
        HostcallType::EnvRead
    );
    for (source, expected, name, value) in [
        (
            "process.env.NODE_ENV;",
            "production",
            "NODE_ENV",
            Some("production"),
        ),
        (
            "process.env['NODE_ENV'];",
            "production",
            "NODE_ENV",
            Some("production"),
        ),
        ("process.env.EMPTY;", "", "EMPTY", Some("")),
        ("process.env.ABSENT;", "undefined", "ABSENT", None),
        ("typeof process.env.ABSENT;", "undefined", "ABSENT", None),
        (
            "'NODE_ENV' in process.env;",
            "true",
            "NODE_ENV",
            Some("production"),
        ),
        ("'EMPTY' in process.env;", "true", "EMPTY", Some("")),
        ("'ABSENT' in process.env;", "false", "ABSENT", None),
        (
            "function read() { return process.env.NODE_ENV; } read();",
            "production",
            "NODE_ENV",
            Some("production"),
        ),
        (
            "process.env ? process.env.NODE_ENV : undefined;",
            "production",
            "NODE_ENV",
            Some("production"),
        ),
    ] {
        let provider = CountedProvider::snapshot();
        let result = execute(
            source,
            true,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(result.execution_value, expected, "{source}");
        assert_eq!(result.completion_label, Label::Secret, "{source}");
        assert_eq!(provider.calls.load(Ordering::Relaxed), 1, "{source}");
        assert_eq!(
            result.host_effect_transcript,
            vec![(
                HostIoRequest::EnvRead {
                    name: name.to_string()
                },
                Ok(HostIoResponse::EnvRead {
                    value: value.map(str::to_string)
                }),
            )],
            "{source}"
        );
        assert!(
            result
                .ir4_witness
                .hostcall_decisions
                .iter()
                .any(|decision| { decision.capability.0 == "env_read" && decision.allowed })
        );
    }
}

#[test]
fn environment_conditions_consume_the_object_without_a_snapshot_or_alias() {
    for (source, expected) in [
        ("process.env ? 'available' : 'absent';", "available"),
        ("!process.env ? 1 : 0;", "0"),
        ("let n=0; while(process.env && n<3) ++n; n;", "3"),
        ("let n=0; for(;process.env && n<3;) ++n; n;", "3"),
        ("let n=0; do {++n;} while(process.env && n<3); n;", "3"),
        (
            "let n=0; function f(process){if(process.env) return 9;return n;}
             f({get env(){++n;return null;}});",
            "1",
        ),
    ] {
        let provider = CountedProvider::snapshot();
        let result = execute(
            source,
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(result.execution_value, expected, "{source}");
        assert_eq!(result.completion_label, Label::Public, "{source}");
        assert!(result.host_effect_transcript.is_empty());
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    }

    for source in [
        "if (process.env) {} process.env;",
        "const x=process.env ? process.env : null;",
        "const x=process.env || null;",
        "const x=true && process.env;",
        "if (process['env']) {}",
        "if (Object.keys(process.env)) {}",
        "if (process.env()) {}",
        "if (process) {}",
    ] {
        assert!(
            matches!(
                lower(source),
                Err(LoweringPipelineError::AmbientAuthorityViolation { .. })
            ),
            "{source}"
        );
    }
}

#[test]
fn environment_conditions_preserve_short_circuit_order_and_named_host_calls() {
    for (source, calls) in [
        (
            "if (false && process.env && process.env.NODE_ENV) {} 42;",
            0,
        ),
        ("if (process.env && process.env.NODE_ENV) {} 42;", 1),
        ("if (process.env && 'NODE_ENV' in process.env) {} 42;", 1),
        (
            "if (typeof process === 'object' && process.env) {
                 const current = process.env.NODE_ENV;
                 const verbose = process.env.NODE_ENV === 'production' ? 1 : 0;
             } 42;",
            2,
        ),
    ] {
        let provider = CountedProvider::snapshot();
        let result = execute(
            source,
            true,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(result.execution_value, "42", "{source}");
        assert_eq!(provider.calls.load(Ordering::Relaxed), calls);
        assert_eq!(result.host_effect_transcript.len(), calls);
        for (request, _) in &result.host_effect_transcript {
            assert!(matches!(request, HostIoRequest::EnvRead { name } if name == "NODE_ENV"));
        }
    }

    // The presence guard is public. Once a secret value controls whether
    // a second crossing happens, the env:read sink must refuse it before
    // dispatch. The first read must still be recorded exactly once.
    let provider = CountedProvider::snapshot();
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    let error = execute(
        "const verbose = typeof process === 'object' && process.env &&
         process.env.NODE_ENV && process.env.NODE_ENV === 'production' ? 1 : 0; 42;",
        true,
        provider.clone(),
        recorder.clone(),
    )
    .expect_err("conditional second access would reveal the first secret");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
            if capability == "env:read:confidentiality"
    ));
    assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        recorder.entries(),
        [(
            HostIoRequest::EnvRead {
                name: "NODE_ENV".to_string()
            },
            Ok(HostIoResponse::EnvRead {
                value: Some("production".to_string())
            }),
        )]
    );
}

#[test]
fn environment_reads_require_runtime_capability_and_explicit_provider_bd_omckp() {
    for source in [
        "process.env.PRIVATE_KEY;",
        "process.env['PRIVATE_KEY'];",
        "'PRIVATE_KEY' in process.env;",
        "if (process.env && process.env.PRIVATE_KEY) {}",
        "if (process.env && 'PRIVATE_KEY' in process.env) {}",
        "process.env ? process.env.PRIVATE_KEY : undefined;",
    ] {
        let provider = CountedProvider::snapshot();
        let error = execute(
            source,
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .expect_err("ungranted EnvRead must fail before the provider");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability == "env_read"
            ),
            "{error:?}"
        );
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    }
    let error = execute(
        "process.env.NODE_ENV;",
        true,
        Arc::new(DenyAllHostIo),
        Arc::new(InMemoryHostIoTranscript::recording()),
    )
    .expect_err("the EnvRead grant alone cannot read the host environment");
    assert!(matches!(
        error.primary_error(),
        OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
            if capability == "env_read"
    ));
}

/// Libraries test switches such as NODE_ENV while they load. Without the
/// grant they learn only that nobody set them, whatever the host holds.
#[test]
fn mode_switches_read_as_not_set_without_the_env_read_grant_bd_9vouw_200() {
    let mut cases: Vec<(String, &str)> = ENVIRONMENT_MODE_NAMES
        .iter()
        .flat_map(|name| {
            [
                (format!("process.env.{name};"), "undefined"),
                (format!("process.env['{name}'];"), "undefined"),
                (format!("'{name}' in process.env;"), "false"),
            ]
        })
        .collect();
    cases.extend(
        [
            ("typeof process.env.NODE_ENV;", "undefined"),
            (
                "process.env.NODE_ENV === 'production' ? 'min' : 'development';",
                "development",
            ),
            (
                "let build; if (process.env.NODE_ENV === 'production') { build = 1; }
                 else { build = 2; } build;",
                "2",
            ),
            (
                "typeof process === 'object' && process.env && process.env.NODE_DEBUG &&
                 /\\bsemver\\b/i.test(process.env.NODE_DEBUG) ? 1 : 0;",
                "0",
            ),
        ]
        .map(|(source, expected)| (source.to_string(), expected)),
    );
    for (source, expected) in cases {
        let provider = CountedProvider::snapshot();
        let result = execute(
            &source,
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(result.execution_value, expected, "{source}");
        assert_eq!(result.completion_label, Label::Public, "{source}");
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0, "{source}");
        assert!(result.host_effect_transcript.is_empty(), "{source}");
    }

    // Any other name can hold data, so its absence is never invented.
    for name in ["HOME", "PATH", "node_env", "NODE_ENV_FILE", "DEBUG_TOKEN"] {
        let provider = CountedProvider::snapshot();
        let error = execute(
            &format!("process.env.{name};"),
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .expect_err("a name outside the switches needs the grant");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability == "env_read"
            ),
            "{name}: {error:?}"
        );
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    }

    let report = analyze_authority_footprint(
        "if (process.env.NODE_ENV === 'production') { console.log('min'); }",
        "mode-switch.js",
        ParseGoal::Script,
    );
    assert_eq!(report.outcome(), CheckOutcome::Clean, "{report:?}");
    assert!(
        report
            .required_capabilities
            .iter()
            .all(|requirement| requirement.capability != Some(RuntimeCapability::EnvRead)),
        "{report:?}"
    );
}

/// The compiler no longer refuses these flows, because it cannot know the
/// grant. With it the value is Secret, so the run must stop at the sink.
#[test]
fn a_granted_mode_switch_cannot_reach_the_console_bd_9vouw_200() {
    for source in [
        "console.log(process.env.NODE_ENV);",
        "console.log('NODE_ENV' in process.env);",
        "if (process.env.NODE_ENV === 'production') { console.log('min'); }",
        "const seen = {}; seen[process.env.NODE_ENV] = 1; console.log(Object.keys(seen)[0]);",
        "function mode() { return process.env.NODE_ENV; } console.log(mode().length);",
    ] {
        let provider = CountedProvider::snapshot();
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
        orchestrator.set_host_io(
            provider.clone(),
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
        let error = orchestrator
            .execute(&package(source, true))
            .expect_err("a secret environment value must not be printed");
        assert!(
            matches!(
                error.primary_error(),
                OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                    if capability.starts_with("console:log")
            ),
            "{source}: {error:?}"
        );
        assert!(
            orchestrator.last_failed_console_output().is_empty(),
            "{source}"
        );
        assert_eq!(provider.calls.load(Ordering::Relaxed), 1, "{source}");
    }
}

/// `os.platform()` returns the same constants to every program, and the Node
/// major is the one the embedder selected. The rest of `process` stays gated.
#[test]
fn engine_fixed_process_members_need_no_grant_bd_9vouw_200() {
    for (source, expected) in [
        ("process.platform;", "linux"),
        ("process.arch;", "x64"),
        ("process.version;", "v22.0.0"),
        ("process.versions.node;", "22.0.0"),
        ("Object.keys(process.versions).join();", "node"),
        (
            "Number(process.version.slice(1).split('.')[0]) >= 18;",
            "true",
        ),
        (
            "typeof process.versions + typeof process.platform;",
            "objectstring",
        ),
        (
            "typeof process !== 'undefined' && process.platform === 'win32' ? 'win' : 'posix';",
            "posix",
        ),
        (
            "const os = require('os');
             os.platform() === process.platform && os.arch() === process.arch;",
            "true",
        ),
        ("process ??= {}; process.platform;", "linux"),
        (
            "(function (process) { return process.platform; })({ platform: 'mine' });",
            "mine",
        ),
    ] {
        let provider = CountedProvider::snapshot();
        let result = execute(
            source,
            false,
            provider.clone(),
            Arc::new(InMemoryHostIoTranscript::recording()),
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(result.execution_value, expected, "{source}");
        assert_eq!(result.completion_label, Label::Public, "{source}");
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0, "{source}");
    }
    for source in [
        "process.argv;",
        "process.pid;",
        "process.execPath;",
        "process.title;",
        "process['platform'];",
        "const { platform } = process;",
        "process.platform = 'win32';",
        "process.versions = {};",
        "delete process.platform;",
        "globalThis.process.platform;",
        // Once the program replaces `process`, its members are not the engine's.
        "process = { platform: 'mine' }; process.platform;",
        "process = { env: { NODE_ENV: 'mine' } }; process.env.NODE_ENV;",
        "function replace() { process = {}; } replace(); process.arch;",
        "({ process } = { process: {} }); process.version;",
        "({ a: process = {} } = {}); process.version;",
        "[process] = [{}]; process.platform;",
        "for (process of [{}]) process.platform;",
        "for (process in { a: 1 }) process.platform;",
        "globalThis.process = {}; process.platform;",
        "global['process'] = {}; process.platform;",
    ] {
        assert!(
            matches!(
                lower(source),
                Err(LoweringPipelineError::AmbientAuthorityViolation { .. })
            ),
            "{source}"
        );
    }
}

#[test]
fn environment_replay_uses_exact_recorded_names_and_values_without_live_reads_bd_omckp() {
    let source = "process.env.EMPTY; process.env.NODE_ENV;";
    let recorded = execute(
        source,
        true,
        CountedProvider::snapshot(),
        Arc::new(InMemoryHostIoTranscript::recording()),
    )
    .expect("recorded execution");
    let unavailable = Arc::new(CountedProvider {
        inner: Arc::new(DenyAllHostIo),
        calls: AtomicUsize::new(0),
    });
    let replayed = execute(
        source,
        true,
        unavailable.clone(),
        Arc::new(InMemoryHostIoTranscript::replaying(
            recorded.host_effect_transcript.clone(),
        )),
    )
    .expect("replay uses recorded environment, not current provider state");
    assert_eq!(replayed.execution_value, "production");
    assert_eq!(replayed.completion_label, Label::Secret);
    assert_eq!(
        replayed.host_effect_transcript,
        recorded.host_effect_transcript
    );
    assert_eq!(unavailable.calls.load(Ordering::Relaxed), 0);

    let diverged = execute(
        "process.env.NODE_ENV; process.env.EMPTY;",
        true,
        unavailable.clone(),
        Arc::new(InMemoryHostIoTranscript::replaying(
            recorded.host_effect_transcript,
        )),
    );
    assert!(
        diverged.is_err(),
        "a reordered environment transcript must not replay"
    );
    assert_eq!(unavailable.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn environment_request_and_replay_response_limits_fail_closed_bd_omckp() {
    let provider = CountedProvider::snapshot();
    let source = format!(
        "process.env['{}'];",
        "X".repeat(ENVIRONMENT_NAME_MAX_BYTES + 1)
    );
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    assert!(execute(&source, true, provider.clone(), recorder.clone()).is_err());
    assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    assert!(recorder.recorded_entries().is_empty());

    for response in [
        HostIoResponse::RandomRead { bytes: vec![7] },
        HostIoResponse::EnvRead {
            value: Some("X".repeat(ENVIRONMENT_VALUE_MAX_BYTES + 1)),
        },
        HostIoResponse::EnvRead {
            value: Some("invalid\0environment".to_string()),
        },
    ] {
        let replay = InMemoryHostIoTranscript::replaying(vec![(
            HostIoRequest::EnvRead {
                name: "NODE_ENV".to_string(),
            },
            Ok(response),
        )]);
        assert!(
            execute(
                "process.env.NODE_ENV;",
                true,
                provider.clone(),
                Arc::new(replay),
            )
            .is_err(),
            "malformed environment outcomes must not be trusted by replay"
        );
        assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
    }
}

#[test]
fn environment_values_respect_the_interpreter_string_limit_bd_omckp() {
    let provider = Arc::new(
        EnvironmentSnapshotHostIo::new(
            [("K".to_string(), "long-environment-value".to_string())]
                .into_iter()
                .collect(),
        )
        .unwrap(),
    );
    for capability in ["env:read", "env:has"] {
        let mut module = lower("0;").unwrap();
        module.instructions = vec![
            Ir3Instruction::HostCall {
                capability: CapabilityTag(capability.to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 1,
            },
            Ir3Instruction::Return { value: 1 },
        ];
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_string_size = 8;
        config.granted_capabilities.extend([
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::EnvRead,
        ]);
        let mut interpreter = InterpreterCore::new(config, "environment-string-budget");
        interpreter.set_host_io(provider.clone(), None);
        interpreter.seed_register(0, Value::str("K")).unwrap();
        let result = interpreter.execute(&module);
        if capability == "env:read" {
            assert!(matches!(
                result,
                Err(InterpreterError::StringLimitExceeded { length: 22, max: 8 })
            ));
        } else {
            let result = result.expect("presence does not materialize a guest string");
            assert_eq!(result.value, Value::Bool(true));
            assert_eq!(interpreter.get_register_label(1).unwrap(), &Label::Secret);
        }
    }
}

/// An operator's settings are ordinary data: a program may print and branch on
/// them. The label is `Internal`, so they still do not leave by the network.
#[test]
fn settings_of_the_operator_are_ordinary_data_bd_8txao() {
    for (source, printed) in [
        ("console.log(process.env.NODE_ENV);", "production"),
        (
            "console.log(process.env.PRIVATE_KEY);",
            "sensitive-fixture-value",
        ),
        ("console.log(process.env.PORT || 3000);", "3000"),
        (
            "console.log('EMPTY' in process.env, 'PORT' in process.env);",
            "true false",
        ),
        (
            "function mode() { return process.env.NODE_ENV; } console.log(mode().length);",
            "10",
        ),
        (
            "if (process.env.NODE_ENV === 'production') { console.log('min'); }",
            "min",
        ),
    ] {
        let result =
            execute_with_settings(source).unwrap_or_else(|error| panic!("{source}: {error}"));
        let lines: Vec<&str> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(lines, [printed], "{source}");
    }
    for source in ["process.env.PRIVATE_KEY;", "'PRIVATE_KEY' in process.env;"] {
        let result = execute_with_settings(source).expect("a setting can be read");
        assert_eq!(result.completion_label, Label::Internal, "{source}");
    }
}

/// The tag that reads a setting is not a way to a lower label: the interpreter
/// decides by whose environment it is, not by the tag that a program names.
#[test]
fn naming_the_setting_read_does_not_lower_a_label_bd_8txao() {
    for (tag, ordinary, expected) in [
        ("env:setting_read", false, Label::Secret),
        ("env:setting_has", false, Label::Secret),
        ("env:read", false, Label::Secret),
        ("env:has", false, Label::Secret),
        ("env:setting_read", true, Label::Internal),
        ("env:setting_has", true, Label::Internal),
        ("env:read", true, Label::Internal),
        ("env:has", true, Label::Internal),
    ] {
        let mut module = lower("0;").unwrap();
        module.instructions = vec![
            Ir3Instruction::HostCall {
                capability: CapabilityTag(tag.to_string()),
                args: RegRange { start: 0, count: 1 },
                dst: 1,
            },
            Ir3Instruction::Return { value: 1 },
        ];
        let run = |granted: bool| {
            let mut config = InterpreterConfig::quickjs_defaults();
            config.ordinary_environment = ordinary.then(|| vec!["PRIVATE_KEY".to_string()]);
            config.granted_capabilities.extend([
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
            ]);
            if granted {
                config
                    .granted_capabilities
                    .insert(RuntimeCapability::EnvRead);
            }
            let mut interpreter = InterpreterCore::new(config, "environment-setting-label");
            interpreter.set_host_io(CountedProvider::snapshot(), None);
            interpreter
                .seed_register(0, Value::str("PRIVATE_KEY"))
                .unwrap();
            let result = interpreter.execute(&module);
            (result, interpreter.get_register_label(1).ok().cloned())
        };
        let (result, label) = run(true);
        result.unwrap_or_else(|error| panic!("{tag}: {error}"));
        assert_eq!(label, Some(expected), "{tag}, {ordinary}");
        let (result, _) = run(false);
        assert!(
            matches!(&result, Err(InterpreterError::CapabilityDenied { capability })
                if capability == "env_read"),
            "{tag}: {result:?}"
        );
    }
}

#[test]
fn environment_read_lowering_does_not_broaden_ambient_authority_bd_omckp() {
    for source in [
        "process.env;",
        "const env = process.env; env.NODE_ENV;",
        "Object.keys(process.env);",
        "process.exit;",
        "process.kill(1);",
        "process.env.NODE_ENV = 'changed';",
        "const key = 'NODE_ENV'; process.env[key];",
    ] {
        assert!(
            matches!(
                lower(source),
                Err(LoweringPipelineError::AmbientAuthorityViolation { .. })
            ),
            "ambient possession or mutation must remain denied: {source}"
        );
    }
    let provider = CountedProvider::snapshot();
    let result = execute(
        "const process = { env: { NODE_ENV: 'local' } }; process.env.NODE_ENV;",
        false,
        provider.clone(),
        Arc::new(InMemoryHostIoTranscript::recording()),
    )
    .expect("lexical shadows are ordinary user data");
    assert_eq!(result.execution_value, "local");
    assert_eq!(result.completion_label, Label::Public);
    assert_eq!(provider.calls.load(Ordering::Relaxed), 0);
}

#[test]
fn environment_values_and_presence_cannot_flow_to_console_bd_omckp() {
    for source in [
        "console.log(process.env.PRIVATE_KEY);",
        "console.log('PRIVATE_KEY' in process.env);",
        "console.log(typeof process.env.PRIVATE_KEY);",
    ] {
        assert!(
            matches!(
                lower(source),
                Err(LoweringPipelineError::UnauthorizedFlow { .. })
            ),
            "a secret-derived observation must not reach console: {source}"
        );
    }

    // Bypass static inference deliberately: the real EnvRead result must
    // still retain Secret at the interpreter's independent sink boundary.
    let mut module = lower("0;").unwrap();
    module.instructions = vec![
        Ir3Instruction::HostCall {
            capability: CapabilityTag("env:read".to_string()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
        Ir3Instruction::HostCall {
            capability: CapabilityTag("console:log".to_string()),
            args: RegRange { start: 1, count: 1 },
            dst: 2,
        },
        Ir3Instruction::Return { value: 1 },
    ];
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities.extend([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::EnvRead,
        RuntimeCapability::Console,
    ]);
    let mut interpreter = InterpreterCore::new(config, "runtime-environment-ifc");
    let provider = CountedProvider::snapshot();
    interpreter.set_host_io(provider.clone(), None);
    interpreter
        .seed_register(0, Value::str("PRIVATE_KEY"))
        .unwrap();
    let error = interpreter
        .execute(&module)
        .expect_err("runtime sink refuses secret data");
    assert!(
        matches!(error, InterpreterError::CapabilityDenied { capability }
        if capability.contains("confidentiality"))
    );
    assert_eq!(provider.calls.load(Ordering::Relaxed), 1);
    assert_eq!(interpreter.get_register_label(1).unwrap(), &Label::Secret);
}

/// `require('process')` hands out one object, and every member keeps the grant
/// and the sink of its direct form (bd-zfara). Each row says which grants the
/// program has besides those of `package`, what it prints, where it is refused
/// and how often it read the host's environment.
#[test]
fn the_process_module_checks_each_member_where_it_is_used_bd_zfara() {
    type Row = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
        Option<&'static str>,
        usize,
    );
    let rows: [Row; 13] = [
        // Nothing is asked for when the module is loaded.
        (
            "console.log(p.env.NODE_ENV === undefined, 'CI' in p.env); p.env.PRIVATE_KEY;",
            &["module_load"],
            &["true false"],
            Some("env_read"),
            0,
        ),
        (
            "p.env.PRIVATE_KEY = 'mine'; console.log(p.env.PRIVATE_KEY);",
            &["module_load"],
            &["mine"],
            None,
            0,
        ),
        // The callback of a write reads no clock, so it needs no timer grant.
        (
            "p.stdout.write('a\\n'); p.stdout.write('b\\n', () => console.log('c'));",
            &["module_load"],
            &["a", "b", "c"],
            None,
            0,
        ),
        (
            "console.log(p.platform, typeof p.kill, typeof p.binding, typeof p.pid);",
            &["module_load"],
            &["linux undefined undefined undefined"],
            None,
            0,
        ),
        // A value of the host is Secret and stops at every way out.
        (
            "p.stdout.write('first\\n'); p.stdout.write(p.env.PRIVATE_KEY);",
            &["module_load", "env_read"],
            &["first"],
            Some("console:write_stdout:confidentiality"),
            1,
        ),
        (
            "p.stderr.write(`${p.env.PRIVATE_KEY}\\n`);",
            &["module_load", "env_read"],
            &[],
            Some("console:write_stderr:confidentiality"),
            1,
        ),
        (
            "console.log(p.env.PRIVATE_KEY);",
            &["module_load", "env_read"],
            &[],
            Some("console:log:confidentiality"),
            1,
        ),
        (
            "p.exitCode = p.env.PRIVATE_KEY.length;",
            &["module_load", "env_read"],
            &[],
            Some("process:exit:confidentiality"),
            1,
        ),
        (
            "p.exit(p.env.PRIVATE_KEY.length);",
            &["module_load", "env_read"],
            &[],
            Some("builtin:ProcessExit:confidentiality"),
            1,
        ),
        // So does anything that depends on it.
        (
            "if (p.env.PRIVATE_KEY.length === 23) p.stdout.write('yes\\n');",
            &["module_load", "env_read"],
            &[],
            Some("console:write_stdout:confidentiality"),
            1,
        ),
        (
            "p.on('exit', () => console.log('ends')); if (p.env.PRIVATE_KEY) p.exit(0);",
            &["module_load", "env_read"],
            &[],
            Some("builtin:ProcessExit:confidentiality"),
            1,
        ),
        (
            "p.env.COPY = p.env.PRIVATE_KEY; p.stdout.write(p.env.COPY);",
            &["module_load", "env_read"],
            &[],
            Some("console:write_stdout:confidentiality"),
            1,
        ),
        // The host is asked for one name at a time, never for the list.
        (
            "for (const list of [Object.keys, (env) => ({ ...env }), (env) => { for (const k in env); }]) { \
             try { list(p.env); } catch (e) { console.log(e.code); } }",
            &["module_load", "env_read"],
            &[
                "ERR_ACCESS_DENIED",
                "ERR_ACCESS_DENIED",
                "ERR_ACCESS_DENIED",
            ],
            None,
            0,
        ),
    ];
    for (body, grants, printed, refused, reads) in rows {
        let provider = CountedProvider::snapshot();
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        });
        orchestrator.set_host_io(
            provider.clone(),
            Some(Arc::new(InMemoryHostIoTranscript::recording())),
        );
        let mut package = package(&format!("const p = require('process'); {body}"), false);
        package
            .capabilities
            .extend(grants.iter().map(ToString::to_string));
        let (console, refusal) = match orchestrator.execute(&package) {
            Ok(result) => (result.console_output, None),
            Err(error) => {
                let OrchestratorError::Interpreter(InterpreterError::CapabilityDenied {
                    capability,
                }) = error.primary_error()
                else {
                    panic!("{body}: {error:?}")
                };
                (
                    orchestrator.last_failed_console_output(),
                    Some(capability.clone()),
                )
            }
        };
        let lines: Vec<_> = console.iter().map(|entry| entry.message.as_str()).collect();
        assert_eq!(lines, printed, "{body}");
        assert_eq!(refusal.as_deref(), refused, "{body}");
        assert_eq!(provider.calls.load(Ordering::Relaxed), reads, "{body}");
    }
}
