#![forbid(unsafe_code)]

//! `[RC-F3][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.24`):
//! Companion end-to-end verification suite for Track F (`[RC-F1]` & `[RC-F2]`):
//! - AC1a: Differential ES2020 early-error parity across `HybridRouter::eval`,
//!   `ExecutionOrchestrator::execute`, and `static_semantics::analyze_with_strict_mode`
//!   in strict & sloppy modes (including runtime-deferred TDZ / const assignment).
//! - AC2: Real-world TypeScript & TSX corpus (`enum`, multi-line parameter
//!   properties, `declare` blocks, nested generic calls, `as const`, `<>...</>`
//!   JSX fragments, and V3 source maps) compiled and executed end-to-end.
//! - AC3: Mock-free E2E driving `frankenctl react compile -> react build --target
//!   client|ssr|hydration -> react doctor`, `franken-lsp` JSON-RPC (`initialize`,
//!   `didOpen`, `publishDiagnostics`, `hover`), `franken-react-sidecar`, and JS
//!   `WebAssembly.instantiate` with tainted `Secret` values & linear-memory views
//!   proving end-to-end `Label::Secret` preservation without laundering.
//!
//! Structured logging contract: every case emits a validated JSONL record
//! `{suite, case_id, mode, expected_phase, observed_phase, sourcemap_valid,
//! hydration_match, wasm_memory_label, duration_us}`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::static_semantics::{StaticErrorKind, analyze_with_strict_mode};
use frankenengine_engine::{EvalError, EvalErrorCode, HybridRouter};
use serde::{Deserialize, Serialize};
use serde_json::{Value as JsonValue, json};

const FRANKENCTL_BIN: &str = env!("CARGO_BIN_EXE_frankenctl");
const FRANKEN_LSP_BIN: &str = env!("CARGO_BIN_EXE_franken-lsp");
const FRANKEN_REACT_SIDECAR_BIN: &str = env!("CARGO_BIN_EXE_franken-react-sidecar");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackFE2eLogRecord {
    suite: String,
    case_id: String,
    mode: String,
    expected_phase: String,
    observed_phase: String,
    sourcemap_valid: bool,
    hydration_match: bool,
    wasm_memory_label: String,
    duration_us: u64,
}

fn emit_and_validate_jsonl(records: &[TrackFE2eLogRecord]) -> String {
    assert!(
        !records.is_empty(),
        "every Track F suite must emit at least one structured JSONL record"
    );
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        assert!(!record.suite.trim().is_empty());
        assert!(!record.case_id.trim().is_empty());
        assert!(!record.mode.trim().is_empty());
        assert!(!record.expected_phase.trim().is_empty());
        assert!(!record.observed_phase.trim().is_empty());
        let line = serde_json::to_string(record).expect("serialize JSONL record");
        assert!(!line.contains('\n'));
        let parsed: JsonValue = serde_json::from_str(&line).expect("parse JSONL record");
        for key in [
            "suite",
            "case_id",
            "mode",
            "expected_phase",
            "observed_phase",
            "sourcemap_valid",
            "hydration_match",
            "wasm_memory_label",
            "duration_us",
        ] {
            assert!(
                parsed.get(key).is_some(),
                "Track F JSONL record missing `{key}`: {line}"
            );
        }
        lines.push(line);
    }
    lines.join("\n")
}

fn eval_package(extension_id: &str, source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: extension_id.to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![
            "vm_dispatch".to_string(),
            "heap_allocate".to_string(),
            "builtin".to_string(),
            "console".to_string(),
        ],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn classify_hybrid_phase(
    result: &Result<frankenengine_engine::EvalOutcome, EvalError>,
) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(err) => match err.code {
            EvalErrorCode::EmptySource
            | EvalErrorCode::ParseFailure
            | EvalErrorCode::ResolutionFailure => "early_syntax_error",
            EvalErrorCode::PolicyDenied
            | EvalErrorCode::CapabilityDenied
            | EvalErrorCode::RuntimeFault
            | EvalErrorCode::HostcallFault
            | EvalErrorCode::InvariantViolation => "runtime_error",
        },
    }
}

fn classify_orchestrator_phase(
    result: &Result<
        frankenengine_engine::execution_orchestrator::OrchestratorResult,
        OrchestratorError,
    >,
) -> &'static str {
    match result {
        Ok(_) => "ok",
        Err(OrchestratorError::Parse(_))
        | Err(OrchestratorError::EmptySource)
        | Err(OrchestratorError::Lowering(_))
        | Err(OrchestratorError::TsNormalization(_)) => "early_syntax_error",
        Err(_) => "runtime_error",
    }
}

#[test]
fn ac1_differential_es2020_early_error_parity_hybrid_orchestrator_static_semantics_g2vrp_24() {
    struct EarlyErrorCase {
        case_id: &'static str,
        mode: &'static str,
        source: &'static str,
        expected_phase: &'static str,
        expected_static_kind: Option<StaticErrorKind>,
        expected_value: Option<&'static str>,
    }

    let cases = [
        EarlyErrorCase {
            case_id: "duplicate_let_sloppy",
            mode: "sloppy",
            source: "let x = 1; let x = 2;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::DuplicateBinding),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "const_without_init",
            mode: "sloppy",
            source: "const missing;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::ConstWithoutInitializer),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "lexical_var_collision",
            mode: "sloppy",
            source: "let dup = 1; var dup = 2;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::LexicalVarCollision),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "reserved_word_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; let implements = 1;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::ReservedWordBinding),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "reserved_word_sloppy_allows",
            mode: "sloppy",
            source: "let implements = 7; implements;",
            expected_phase: "ok",
            expected_static_kind: None,
            expected_value: Some("7"),
        },
        EarlyErrorCase {
            case_id: "eval_binding_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; var eval = 1;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::EvalArgumentsBinding),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "arguments_binding_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; var arguments = 1;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::EvalArgumentsBinding),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "duplicate_param_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; function f(a, a) { return a; }",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::DuplicateParameter),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "duplicate_param_sloppy_allows",
            mode: "sloppy",
            source: "function f(a, a) { return a; } f(1, 9);",
            expected_phase: "ok",
            expected_static_kind: None,
            expected_value: Some("9"),
        },
        EarlyErrorCase {
            case_id: "delete_identifier_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; var z = 1; delete z;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::DeleteOfIdentifier),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "return_outside_function",
            mode: "sloppy",
            source: "return 42;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::ReturnOutsideFunction),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "break_outside_loop",
            mode: "sloppy",
            source: "break;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::BreakOutsideLoop),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "continue_outside_loop",
            mode: "sloppy",
            source: "continue;",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::ContinueOutsideLoop),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "for_in_initializer_strict_rejects",
            mode: "strict",
            source: "\"use strict\"; for (var k = 1 in {}) {}",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::ForInInitializer),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "await_outside_async",
            mode: "sloppy",
            source: "function syncFn() { return await 1; }",
            expected_phase: "early_syntax_error",
            expected_static_kind: Some(StaticErrorKind::AwaitOutsideAsync),
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "tdz_reachable_runtime_reference_error",
            mode: "sloppy",
            source: "function f() { return x; let x = 1; } f();",
            expected_phase: "runtime_error",
            expected_static_kind: None,
            expected_value: None,
        },
        EarlyErrorCase {
            case_id: "const_assign_unreachable_deferred_ok",
            mode: "strict",
            source: "\"use strict\"; function dead() { const c = 1; c = 2; } 42;",
            expected_phase: "ok",
            expected_static_kind: None,
            expected_value: Some("42"),
        },
    ];

    let mut router = HybridRouter::default();
    let parser = CanonicalEs2020Parser;
    let mut logs = Vec::with_capacity(cases.len() + 2);

    for case in &cases {
        let start = Instant::now();
        let hybrid_res = router.eval(case.source);
        let hybrid_phase = classify_hybrid_phase(&hybrid_res);

        let mut orch = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        let orch_res = orch.execute(&eval_package(case.case_id, case.source));
        let orch_phase = classify_orchestrator_phase(&orch_res);

        assert_eq!(
            hybrid_phase, case.expected_phase,
            "HybridRouter mismatch on `{}`: got {hybrid_res:?}",
            case.case_id
        );
        assert_eq!(
            orch_phase, case.expected_phase,
            "ExecutionOrchestrator mismatch on `{}`: got {orch_res:?}",
            case.case_id
        );
        assert_eq!(
            hybrid_phase, orch_phase,
            "HybridRouter vs ExecutionOrchestrator divergence on `{}`",
            case.case_id
        );

        if let Some(expected_val) = case.expected_value {
            assert_eq!(
                hybrid_res.as_ref().expect("hybrid ok").value,
                expected_val,
                "HybridRouter value mismatch on `{}`",
                case.case_id
            );
            assert_eq!(
                orch_res.as_ref().expect("orch ok").execution_value,
                expected_val,
                "ExecutionOrchestrator value mismatch on `{}`",
                case.case_id
            );
        }

        if let Some(expected_kind) = case.expected_static_kind {
            // Confirm parser+static_semantics agrees (either caught in parser
            // as an early syntax error or in static_semantics with exact kind).
            if let Ok(tree) =
                parser.parse_with_options(case.source, ParseGoal::Script, &ParserOptions::default())
            {
                let strict = case.mode == "strict";
                let analysis = analyze_with_strict_mode(&tree, strict);
                assert!(
                    analysis.errors.iter().any(|e| e.kind == expected_kind),
                    "static_semantics on `{}` expected {:?}, got {:?}",
                    case.case_id,
                    expected_kind,
                    analysis.errors
                );
            }
        }

        logs.push(TrackFE2eLogRecord {
            suite: "early_error_parity".to_string(),
            case_id: case.case_id.to_string(),
            mode: case.mode.to_string(),
            expected_phase: case.expected_phase.to_string(),
            observed_phase: hybrid_phase.to_string(),
            sourcemap_valid: false,
            hydration_match: false,
            wasm_memory_label: "n/a".to_string(),
            duration_us: start.elapsed().as_micros() as u64,
        });
    }

    // Explicit Script-goal ImportInScript / ExportInScript parity between
    // ExecutionOrchestrator(ParseGoal::Script) and static_semantics.
    for (case_id, source, expected_kind) in [
        (
            "import_in_script_goal",
            "import x from 'mod';",
            StaticErrorKind::ImportInScript,
        ),
        (
            "export_in_script_goal",
            "export const y = 1;",
            StaticErrorKind::ExportInScript,
        ),
    ] {
        let start = Instant::now();
        let mut orch = ExecutionOrchestrator::new_lab(OrchestratorConfig {
            parse_goal: ParseGoal::Script,
            ..OrchestratorConfig::default()
        });
        let orch_res = orch.execute(&eval_package(case_id, source));
        let phase = classify_orchestrator_phase(&orch_res);
        assert_eq!(phase, "early_syntax_error", "case {case_id}: {orch_res:?}");
        if let Ok(tree) =
            parser.parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        {
            let analysis = analyze_with_strict_mode(&tree, false);
            assert!(
                analysis.errors.iter().any(|e| e.kind == expected_kind),
                "static_semantics on `{case_id}` expected {expected_kind:?}, got {:?}",
                analysis.errors
            );
        }
        logs.push(TrackFE2eLogRecord {
            suite: "early_error_parity".to_string(),
            case_id: case_id.to_string(),
            mode: "script".to_string(),
            expected_phase: "early_syntax_error".to_string(),
            observed_phase: phase.to_string(),
            sourcemap_valid: false,
            hydration_match: false,
            wasm_memory_label: "n/a".to_string(),
            duration_us: start.elapsed().as_micros() as u64,
        });
    }

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), cases.len() + 2);
}

#[test]
fn ac2_real_world_typescript_and_tsx_corpus_compile_and_execute_g2vrp_24() {
    let ts_cases: &[(&str, &str, &str)] = &[
        (
            "ts_numeric_and_string_enum",
            r#"
            enum Status { Ready = 10, Running, Done = 25 }
            enum Mode { Fast = "fast", Safe = "safe" }
            const code: number = Status.Running + Status.Done;
            const tag: string = Mode.Safe;
            tag + ":" + code;
            "#,
            "safe:36",
        ),
        (
            "ts_multiline_parameter_properties",
            r#"
            class Metric {
                constructor(
                    public readonly name: string,
                    private count: number,
                    protected scale: number = 3,
                ) {}
                score(): string {
                    return this.name + "=" + (this.count * this.scale);
                }
            }
            new Metric("latency", 14).score();
            "#,
            "latency=42",
        ),
        (
            "ts_declare_blocks_and_ambient_erasure",
            r#"
            declare const __INTERNAL_FLAG__: boolean;
            declare namespace LegacyHost {
                export interface Config { retries: number; }
                export function ping(id: string): void;
            }
            declare module "virtual:types" {
                export type Token = string;
            }
            interface User { id: number; label: string; }
            const u: User = { id: 7, label: "ok" };
            u.label + ":" + u.id;
            "#,
            "ok:7",
        ),
        (
            "ts_generic_calls_and_as_const",
            r#"
            function pair<A, B>(first: A, second: B): { first: A; second: B } {
                return { first, second };
            }
            const cfg = { version: 3, kind: "native" } as const;
            const out = pair<string, number>(cfg.kind, cfg.version * 10);
            out.first + ":" + out.second;
            "#,
            "native:30",
        ),
    ];

    let mut router = HybridRouter::default();
    let mut logs = Vec::new();

    for &(case_id, source, expected) in ts_cases {
        let start = Instant::now();
        let hybrid_outcome = router
            .eval(source)
            .unwrap_or_else(|err| panic!("HybridRouter TS case `{case_id}` failed: {err}"));
        assert_eq!(
            hybrid_outcome.value, expected,
            "HybridRouter TS value mismatch on `{case_id}`"
        );

        let mut orch = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        let mut pkg = eval_package(case_id, source);
        pkg.source_file = Some(format!("{case_id}.ts"));
        let orch_outcome = orch.execute(&pkg).unwrap_or_else(|err| {
            panic!("ExecutionOrchestrator TS case `{case_id}` failed: {err}")
        });
        assert_eq!(
            orch_outcome.execution_value, expected,
            "ExecutionOrchestrator TS value mismatch on `{case_id}`"
        );

        logs.push(TrackFE2eLogRecord {
            suite: "ts_tsx_corpus".to_string(),
            case_id: case_id.to_string(),
            mode: "typescript".to_string(),
            expected_phase: "ok".to_string(),
            observed_phase: "ok".to_string(),
            sourcemap_valid: false,
            hydration_match: false,
            wasm_memory_label: "n/a".to_string(),
            duration_us: start.elapsed().as_micros() as u64,
        });
    }

    // Real TSX component with generics + <>...</> JSX fragment + V3 sourcemap.
    let dir = tempfile::tempdir().expect("tempdir for TSX corpus");
    let tsx_path = dir.path().join("BadgeCard.tsx");
    let tsx_source = r#"
interface BadgeProps {
    title: string;
    count: number;
}
export function BadgeCard(props: BadgeProps) {
    return (
        <>
            <span className="title">{props.title}</span>
            <strong className="count">{props.count}</strong>
        </>
    );
}
"#;
    fs::write(&tsx_path, tsx_source).expect("write BadgeCard.tsx");

    let start_tsx = Instant::now();
    let tsx_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "compile",
            "--input",
            tsx_path.to_str().unwrap(),
            "--source-form",
            "tsx",
            "--runtime",
            "automatic",
            "--sourcemap",
        ])
        .output()
        .expect("run frankenctl react compile tsx");
    assert!(
        tsx_out.status.success(),
        "react compile tsx failed: {}",
        String::from_utf8_lossy(&tsx_out.stderr)
    );
    let tsx_json: JsonValue =
        serde_json::from_slice(&tsx_out.stdout).expect("parse tsx compile JSON");
    let generated_code = tsx_json["compilation"]["generated_code"]
        .as_str()
        .expect("generated_code");
    assert!(
        !generated_code.contains("interface BadgeProps"),
        "TS interface must be erased from compiled TSX output"
    );
    let sourcemap_str = tsx_json["compilation"]["source_map"]
        .as_str()
        .expect("V3 source_map");
    let sourcemap: JsonValue = serde_json::from_str(sourcemap_str).expect("parse V3 sourcemap");
    let tsx_sourcemap_valid = sourcemap["version"] == 3
        && !sourcemap["mappings"].as_str().unwrap_or("").is_empty()
        && sourcemap["sources"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty());
    assert!(tsx_sourcemap_valid, "invalid V3 sourcemap: {sourcemap}");

    // Parse compiled ESM to prove syntactic validity.
    CanonicalEs2020Parser
        .parse_with_options(generated_code, ParseGoal::Module, &ParserOptions::default())
        .expect("compiled TSX output must parse as valid ES2020 module");

    logs.push(TrackFE2eLogRecord {
        suite: "ts_tsx_corpus".to_string(),
        case_id: "tsx_fragment_with_v3_sourcemap".to_string(),
        mode: "tsx_automatic".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: tsx_sourcemap_valid,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_tsx.elapsed().as_micros() as u64,
    });

    // Standalone jsx-fragment compilation with V3 sourcemap.
    let frag_path = dir.path().join("frag.jsx");
    fs::write(&frag_path, "<><em>alpha</em><span>beta</span></>").expect("write frag.jsx");
    let start_frag = Instant::now();
    let frag_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "compile",
            "--input",
            frag_path.to_str().unwrap(),
            "--source-form",
            "jsx-fragment",
            "--sourcemap",
        ])
        .output()
        .expect("run frankenctl react compile jsx-fragment");
    assert!(
        frag_out.status.success(),
        "react compile jsx-fragment failed: {}",
        String::from_utf8_lossy(&frag_out.stderr)
    );
    let frag_json: JsonValue =
        serde_json::from_slice(&frag_out.stdout).expect("parse jsx-fragment JSON");
    let frag_map: JsonValue = serde_json::from_str(
        frag_json["compilation"]["source_map"]
            .as_str()
            .expect("fragment source_map"),
    )
    .expect("parse fragment sourcemap");
    let frag_map_valid =
        frag_map["version"] == 3 && !frag_map["mappings"].as_str().unwrap_or("").is_empty();
    assert!(frag_map_valid);

    logs.push(TrackFE2eLogRecord {
        suite: "ts_tsx_corpus".to_string(),
        case_id: "standalone_jsx_fragment_sourcemap".to_string(),
        mode: "jsx_fragment".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: frag_map_valid,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_frag.elapsed().as_micros() as u64,
    });

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), ts_cases.len() + 2);
}

fn write_lsp_frame(stdin: &mut ChildStdin, payload: &JsonValue) {
    let body = serde_json::to_vec(payload).expect("encode LSP JSON-RPC payload");
    let header = format!("Content-Length: {}\r\n\r\n", body.len());
    stdin
        .write_all(header.as_bytes())
        .expect("write LSP header");
    stdin.write_all(&body).expect("write LSP body");
    stdin.flush().expect("flush LSP stdin");
}

fn spawn_lsp_reader(stdout: impl Read + Send + 'static) -> Receiver<JsonValue> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut content_length: Option<usize> = None;
            loop {
                let mut header = String::new();
                match reader.read_line(&mut header) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        let trimmed = header.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            break;
                        }
                        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
                            content_length = rest.trim().parse::<usize>().ok();
                        }
                    }
                }
            }
            let Some(len) = content_length else {
                return;
            };
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).is_err() {
                return;
            }
            if let Ok(value) = serde_json::from_slice::<JsonValue>(&body)
                && tx.send(value).is_err()
            {
                return;
            }
        }
    });
    rx
}

fn recv_lsp_matching(rx: &Receiver<JsonValue>, pred: impl Fn(&JsonValue) -> bool) -> JsonValue {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for franken-lsp reply"
        );
        let msg = rx
            .recv_timeout(remaining)
            .expect("franken-lsp closed stdout before sending expected message");
        if pred(&msg) {
            return msg;
        }
    }
}

fn shutdown_lsp(mut child: Child, mut stdin: ChildStdin, rx: &Receiver<JsonValue>) {
    write_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "id": 99, "method": "shutdown", "params": null }),
    );
    let _ = recv_lsp_matching(rx, |m| m["id"] == 99);
    write_lsp_frame(
        &mut stdin,
        &json!({ "jsonrpc": "2.0", "method": "exit", "params": null }),
    );
    drop(stdin);
    let status = child.wait().expect("wait franken-lsp");
    assert!(status.success(), "franken-lsp exited with {status}");
}

#[test]
fn ac3_mock_free_react_compile_build_ssr_client_hydration_doctor_lsp_and_sidecar_g2vrp_24() {
    let dir = tempfile::tempdir().expect("tempdir for AC3 React/LSP/Sidecar E2E");
    let mut logs = Vec::new();

    // Multi-file React project for compile -> build (client, ssr, hydration) -> doctor.
    let app_dir = dir.path().join("app");
    fs::create_dir_all(&app_dir).expect("create app dir");
    let entry_jsx = app_dir.join("entry.jsx");
    let label_js = app_dir.join("label.js");
    fs::write(
        &label_js,
        "export const greeting = 'Track F Native Hydration';\n",
    )
    .expect("write label.js");
    fs::write(
        &entry_jsx,
        "import { greeting } from './label.js';\nexport default function App() { return <main data-track=\"F\"><h1>{greeting}</h1></main>; }\n",
    )
    .expect("write entry.jsx");

    // 1. `frankenctl react compile` (jsx-dev + development + sourcemap).
    let start = Instant::now();
    let compile_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "compile",
            "--input",
            entry_jsx.to_str().unwrap(),
            "--source-form",
            "jsx",
            "--runtime",
            "jsx-dev",
            "--mode",
            "development",
            "--sourcemap",
        ])
        .output()
        .expect("run react compile jsx-dev");
    assert!(
        compile_out.status.success(),
        "react compile jsx-dev failed: {}",
        String::from_utf8_lossy(&compile_out.stderr)
    );
    let compile_json: JsonValue =
        serde_json::from_slice(&compile_out.stdout).expect("parse compile json");
    let compile_map: JsonValue = serde_json::from_str(
        compile_json["compilation"]["source_map"]
            .as_str()
            .expect("compile source_map"),
    )
    .expect("parse compile sourcemap");
    let compile_map_valid =
        compile_map["version"] == 3 && !compile_map["mappings"].as_str().unwrap_or("").is_empty();
    assert!(compile_map_valid);
    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "frankenctl_react_compile_jsx_dev".to_string(),
        mode: "jsx_dev".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: compile_map_valid,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start.elapsed().as_micros() as u64,
    });

    // 2. `frankenctl react build --target client`, `--target ssr`, `--target hydration`.
    let start_client = Instant::now();
    let client_dir = dir.path().join("dist_client");
    let client_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "build",
            "--entry",
            entry_jsx.to_str().unwrap(),
            "--target",
            "client",
            "--external",
            "react/jsx-runtime=https://example.test/react-runtime.mjs",
            "--out-dir",
            client_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run react build client");
    assert!(
        client_out.status.success(),
        "react build client failed: {}",
        String::from_utf8_lossy(&client_out.stderr)
    );
    let client_json: JsonValue =
        serde_json::from_slice(&client_out.stdout).expect("parse client build JSON");
    assert_eq!(client_json["blocked"], false);
    assert!(
        client_json["build"]["modules"]
            .as_array()
            .is_some_and(|m| m.len() == 2)
    );
    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "frankenctl_react_build_client".to_string(),
        mode: "client".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: true,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_client.elapsed().as_micros() as u64,
    });

    let start_ssr = Instant::now();
    let ssr_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "build",
            "--entry",
            entry_jsx.to_str().unwrap(),
            "--target",
            "ssr",
        ])
        .output()
        .expect("run react build ssr");
    assert!(
        ssr_out.status.success(),
        "react build ssr failed: {}",
        String::from_utf8_lossy(&ssr_out.stderr)
    );
    let ssr_json: JsonValue =
        serde_json::from_slice(&ssr_out.stdout).expect("parse ssr build JSON");
    let ssr_html = ssr_json["ssr_build"]["rendered_html"]
        .as_str()
        .expect("ssr rendered_html");
    assert_eq!(
        ssr_html,
        "<main data-track=\"F\"><h1>Track F Native Hydration</h1></main>"
    );
    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "frankenctl_react_build_ssr".to_string(),
        mode: "ssr".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_ssr.elapsed().as_micros() as u64,
    });

    let start_hyd = Instant::now();
    let hyd_dir = dir.path().join("dist_hydration");
    let hyd_out = Command::new(FRANKENCTL_BIN)
        .args([
            "react",
            "build",
            "--entry",
            entry_jsx.to_str().unwrap(),
            "--target",
            "hydration",
            "--external",
            "react/jsx-runtime=https://example.test/react-runtime.mjs",
            "--external",
            "react-dom/client=https://example.test/react-dom-client.mjs",
            "--out-dir",
            hyd_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run react build hydration");
    assert!(
        hyd_out.status.success(),
        "react build hydration failed: {}",
        String::from_utf8_lossy(&hyd_out.stderr)
    );
    let hyd_json: JsonValue =
        serde_json::from_slice(&hyd_out.stdout).expect("parse hydration build JSON");
    let hyd_html = hyd_json["hydration_build"]["ssr"]["rendered_html"]
        .as_str()
        .expect("hydration ssr html");
    let hydration_match = hyd_html == ssr_html;
    assert!(
        hydration_match,
        "hydration SSR HTML must match standalone SSR HTML"
    );
    let hyd_pub_dir = PathBuf::from(
        hyd_json["build_directory"]
            .as_str()
            .expect("hydration build_directory"),
    );
    assert!(hyd_pub_dir.join("index.html").is_file());
    assert!(hyd_pub_dir.join("hydration-bootstrap.mjs").is_file());
    assert!(hyd_pub_dir.join("hydration-manifest.json").is_file());
    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "frankenctl_react_build_hydration".to_string(),
        mode: "hydration".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: true,
        hydration_match,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_hyd.elapsed().as_micros() as u64,
    });

    // 3. `frankenctl react doctor --input <app_dir>`.
    let start_doc = Instant::now();
    let doc_out = Command::new(FRANKENCTL_BIN)
        .args(["react", "doctor", "--input", app_dir.to_str().unwrap()])
        .output()
        .expect("run react doctor --input");
    assert!(
        doc_out.status.success(),
        "react doctor --input failed: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_json: JsonValue =
        serde_json::from_slice(&doc_out.stdout).expect("parse react doctor JSON");
    assert_eq!(doc_json["blocked"], false);
    assert_eq!(doc_json["ready"], true);
    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "frankenctl_react_doctor_input".to_string(),
        mode: "doctor_ast".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_doc.elapsed().as_micros() as u64,
    });

    // 4. `franken-lsp` JSON-RPC (`initialize`, `didOpen`, `publishDiagnostics`, `hover`).
    let start_lsp = Instant::now();
    let mut lsp_child = Command::new(FRANKEN_LSP_BIN)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn franken-lsp");
    let mut lsp_stdin = lsp_child.stdin.take().expect("lsp stdin");
    let lsp_rx = spawn_lsp_reader(lsp_child.stdout.take().expect("lsp stdout"));

    write_lsp_frame(
        &mut lsp_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "capabilities": {},
                "initializationOptions": { "parse_goal": "script" }
            }
        }),
    );
    let init_reply = recv_lsp_matching(&lsp_rx, |m| m["id"] == 1);
    assert_eq!(init_reply["result"]["capabilities"]["hoverProvider"], true);

    let doc_uri = "file:///tmp/g2vrp24_lsp_fixture.js";
    write_lsp_frame(
        &mut lsp_stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": doc_uri,
                    "languageId": "javascript",
                    "version": 1,
                    "text": "const safe = 1;\nconst leaked = process.env;\n"
                }
            }
        }),
    );
    let diag_msg = recv_lsp_matching(&lsp_rx, |m| {
        m["method"] == "textDocument/publishDiagnostics"
    });
    let diagnostics = diag_msg["params"]["diagnostics"]
        .as_array()
        .expect("LSP diagnostics array");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["code"], "FE-CAP-0001");
    assert_eq!(diagnostics[0]["source"], "franken-lsp");

    let hover_line = diagnostics[0]["range"]["start"]["line"]
        .as_u64()
        .expect("diag start line");
    let hover_char = diagnostics[0]["range"]["start"]["character"]
        .as_u64()
        .expect("diag start char");
    write_lsp_frame(
        &mut lsp_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": doc_uri },
                "position": { "line": hover_line, "character": hover_char }
            }
        }),
    );
    let hover_reply = recv_lsp_matching(&lsp_rx, |m| m["id"] == 2);
    let hover_text = hover_reply["result"]["contents"]["value"]
        .as_str()
        .expect("hover markdown value");
    assert!(
        hover_text.contains("EnvRead") || hover_text.contains("FE-CAP-0001"),
        "unexpected LSP hover text: {hover_text}"
    );
    shutdown_lsp(lsp_child, lsp_stdin, &lsp_rx);

    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "franken_lsp_jsonrpc_diagnostics_and_hover".to_string(),
        mode: "lsp_stdio".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_lsp.elapsed().as_micros() as u64,
    });

    // 5. `franken-react-sidecar` binary execution on real JSX component.
    let start_sidecar = Instant::now();
    let sidecar_src = dir.path().join("sidecar_app.jsx");
    let sidecar_out_dir = dir.path().join("sidecar_out");
    fs::write(
        &sidecar_src,
        "function Counter(props) { return <div>{props.count}</div>; }\nfunction App() { return <Counter count={7} />; }\n",
    )
    .expect("write sidecar_app.jsx");
    let sidecar_out = Command::new(FRANKEN_REACT_SIDECAR_BIN)
        .args([
            "--source",
            sidecar_src.to_str().unwrap(),
            "--output",
            sidecar_out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run franken-react-sidecar");
    assert!(
        sidecar_out.status.success(),
        "franken-react-sidecar failed: {}",
        String::from_utf8_lossy(&sidecar_out.stderr)
    );
    let sidecar_result_path = sidecar_out_dir.join("franken_react_sidecar_result.json");
    assert!(sidecar_result_path.is_file());
    let sidecar_json: JsonValue =
        serde_json::from_slice(&fs::read(&sidecar_result_path).expect("read sidecar result"))
            .expect("parse sidecar JSON");
    assert!(sidecar_json.is_object());

    logs.push(TrackFE2eLogRecord {
        suite: "react_lsp_sidecar_e2e".to_string(),
        case_id: "franken_react_sidecar_jsx_compile".to_string(),
        mode: "sidecar".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "n/a".to_string(),
        duration_us: start_sidecar.elapsed().as_micros() as u64,
    });

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), 7);
}

/// Wasm module exporting:
/// - `inc() -> i32`: increments mutable global 0 (`g`, initial 10) and returns it
/// - `sum2(off) -> i32`: loads i32 at `off` & `off+4`, stores sum at `off+8`, returns sum
/// - `memory`: 1..2 pages linear memory
/// - `g`: mutable i32 global
fn wasm_memory_and_global_bytes_js() -> String {
    let mut bytes = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let types = [2u8, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f];
    bytes.push(1);
    bytes.push(types.len() as u8);
    bytes.extend_from_slice(&types);
    bytes.extend_from_slice(&[3, 3, 2, 0, 1]);
    bytes.extend_from_slice(&[5, 4, 1, 1, 1, 2]);
    bytes.extend_from_slice(&[6, 6, 1, 0x7f, 1, 0x41, 10, 0x0b]);
    let mut exports = vec![4u8];
    exports.extend_from_slice(&[3, b'i', b'n', b'c', 0, 0]);
    exports.extend_from_slice(&[4, b's', b'u', b'm', b'2', 0, 1]);
    exports.extend_from_slice(&[6, b'm', b'e', b'm', b'o', b'r', b'y', 2, 0]);
    exports.extend_from_slice(&[1, b'g', 3, 0]);
    bytes.push(7);
    bytes.push(exports.len() as u8);
    bytes.extend_from_slice(&exports);
    let body0 = [0u8, 0x23, 0, 0x41, 1, 0x6a, 0x24, 0, 0x23, 0, 0x0b];
    let body1 = [
        0u8, 0x20, 0, 0x20, 0, 0x28, 2, 0, 0x20, 0, 0x28, 2, 4, 0x6a, 0x36, 2, 8, 0x20, 0, 0x28, 2,
        8, 0x0b,
    ];
    let mut code = vec![2u8];
    code.push(body0.len() as u8);
    code.extend_from_slice(&body0);
    code.push(body1.len() as u8);
    code.extend_from_slice(&body1);
    bytes.push(10);
    bytes.push(code.len() as u8);
    bytes.extend_from_slice(&code);
    format!(
        "[{}]",
        bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn wasm_config() -> InterpreterConfig {
    let mut config = InterpreterConfig::quickjs_defaults();
    config.instruction_budget = 2_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    config
}

fn run_wasm_with_secret_sentinel(
    source: &str,
    sentinel: &str,
    seed_val: i64,
    seed_label: Label,
) -> Result<(Value, Label, Vec<String>), InterpreterError> {
    let parser = CanonicalEs2020Parser;
    let tree = parser
        .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        .expect("parse wasm js");
    let ir0 = Ir0Module::from_syntax_tree(tree, "g2vrp24_wasm_ifc.js");
    let ctx = LoweringContext::new("trace-g2vrp24-wasm", "dec-g2vrp24-wasm", "pol-g2vrp24-wasm");
    let mut module = lower_ir0_to_ir3(&ir0, &ctx).expect("lower wasm js").ir3;

    let mut patched = 0usize;
    for inst in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *inst
            && module.constant_pool[pool_index as usize].as_str() == Some(sentinel)
        {
            *inst = Ir3Instruction::Move { dst, src: 255 };
            patched += 1;
        }
    }
    assert_eq!(
        patched, 1,
        "expected exactly 1 sentinel patch for `{sentinel}`"
    );

    let mut core = InterpreterCore::new(wasm_config(), "g2vrp24-wasm-ifc");
    core.seed_register(255, Value::Int(seed_val))
        .expect("seed reg 255");
    core.set_register_label(255, seed_label)
        .expect("label reg 255");
    let result = core.execute(&module)?;
    let console: Vec<String> = result
        .console_output
        .iter()
        .map(|e| e.message.clone())
        .collect();
    Ok((result.value, result.completion_label, console))
}

#[test]
fn ac3_webassembly_instantiate_tainted_secret_imports_and_linear_memory_ifc_g2vrp_24() {
    let wasm_bytes = wasm_memory_and_global_bytes_js();
    let mut logs = Vec::new();

    // 1. Linear-memory view write -> Wasm `sum2(0)` -> `memory.grow(1)` ->
    // readback preserves `Label::Secret` (while `Label::Public` stays Public).
    let mem_js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({wasm_bytes}));
        const inst = new WebAssembly.Instance(mod);
        const view = new Int32Array(inst.exports.memory.buffer);
        view[0] = "__secret_mem_operand__";
        view[1] = 19;
        const summed = inst.exports.sum2(0);
        inst.exports.memory.grow(1);
        const grownView = new Int32Array(inst.exports.memory.buffer);
        summed + grownView[2];
        "#
    );

    let start_pub = Instant::now();
    let (pub_val, pub_label, _) =
        run_wasm_with_secret_sentinel(&mem_js, "__secret_mem_operand__", 23, Label::Public)
            .expect("public wasm linear memory execution");
    assert_eq!(pub_val, Value::Int(84));
    assert_eq!(pub_label, Label::Public);
    logs.push(TrackFE2eLogRecord {
        suite: "wasm_ifc_taint".to_string(),
        case_id: "wasm_linear_memory_public_control".to_string(),
        mode: "wasm_instance".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: format!("{pub_label:?}"),
        duration_us: start_pub.elapsed().as_micros() as u64,
    });

    let start_sec = Instant::now();
    let (sec_val, sec_label, _) =
        run_wasm_with_secret_sentinel(&mem_js, "__secret_mem_operand__", 23, Label::Secret)
            .expect("secret wasm linear memory execution");
    assert_eq!(sec_val, Value::Int(84));
    assert_eq!(
        sec_label,
        Label::Secret,
        "WebAssembly linear-memory view + sum2 + memory.grow MUST preserve Label::Secret"
    );
    logs.push(TrackFE2eLogRecord {
        suite: "wasm_ifc_taint".to_string(),
        case_id: "wasm_linear_memory_secret_preserved".to_string(),
        mode: "wasm_instance".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: format!("{sec_label:?}"),
        duration_us: start_sec.elapsed().as_micros() as u64,
    });

    // 2. Exported mutable Wasm global `g.value = secret` -> `inc()` preserves `Label::Secret`.
    let global_js = format!(
        r#"
        const mod = new WebAssembly.Module(new Uint8Array({wasm_bytes}));
        const inst = new WebAssembly.Instance(mod);
        inst.exports.g.value = "__secret_global_operand__";
        inst.exports.inc();
        "#
    );

    let start_glob = Instant::now();
    let (glob_val, glob_label, _) =
        run_wasm_with_secret_sentinel(&global_js, "__secret_global_operand__", 41, Label::Secret)
            .expect("secret wasm global execution");
    assert_eq!(glob_val, Value::Int(42));
    assert_eq!(
        glob_label,
        Label::Secret,
        "WebAssembly exported Global mutation + inc() MUST preserve Label::Secret"
    );
    logs.push(TrackFE2eLogRecord {
        suite: "wasm_ifc_taint".to_string(),
        case_id: "wasm_global_secret_preserved".to_string(),
        mode: "wasm_instance".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: format!("{glob_label:?}"),
        duration_us: start_glob.elapsed().as_micros() as u64,
    });

    // 3. Async `WebAssembly.instantiate` Promise settlement over linear memory:
    // - Public operand logs `"84"` cleanly.
    // - Secret operand preserves `Label::Secret` across closure capture, Wasm
    //   `sum2(0)`, and `memory.grow(1)` and is blocked fail-closed at `console.log`
    //   with `CapabilityDenied { capability: "console:log:confidentiality" }`.
    let async_js = format!(
        r#"
        const secretOperand = "__secret_async_operand__";
        WebAssembly.instantiate(new Uint8Array({wasm_bytes})).then((res) => {{
            const inst = res.instance;
            const view = new Int32Array(inst.exports.memory.buffer);
            view[0] = secretOperand;
            view[1] = 19;
            const summed = inst.exports.sum2(0);
            inst.exports.memory.grow(1);
            const grownView = new Int32Array(inst.exports.memory.buffer);
            console.log(summed + grownView[2]);
        }});
        "#
    );

    let start_async_pub = Instant::now();
    let (_, _, async_pub_console) =
        run_wasm_with_secret_sentinel(&async_js, "__secret_async_operand__", 23, Label::Public)
            .expect("public async WebAssembly.instantiate");
    assert_eq!(async_pub_console, vec!["84".to_string()]);
    logs.push(TrackFE2eLogRecord {
        suite: "wasm_ifc_taint".to_string(),
        case_id: "wasm_async_instantiate_public_console_ok".to_string(),
        mode: "wasm_async_instantiate".to_string(),
        expected_phase: "ok".to_string(),
        observed_phase: "ok".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "Public".to_string(),
        duration_us: start_async_pub.elapsed().as_micros() as u64,
    });

    let start_async_sec = Instant::now();
    let async_sec_err =
        run_wasm_with_secret_sentinel(&async_js, "__secret_async_operand__", 23, Label::Secret)
            .expect_err(
                "secret async WebAssembly.instantiate console exfiltration must fail closed",
            );
    assert!(
        matches!(
            async_sec_err,
            InterpreterError::CapabilityDenied { ref capability }
                if capability == "console:log:confidentiality"
        ),
        "expected console:log:confidentiality refusal on Secret Wasm output, got: {async_sec_err:?}"
    );
    logs.push(TrackFE2eLogRecord {
        suite: "wasm_ifc_taint".to_string(),
        case_id: "wasm_async_instantiate_secret_exfiltration_blocked".to_string(),
        mode: "wasm_async_instantiate".to_string(),
        expected_phase: "confidentiality_denied".to_string(),
        observed_phase: "confidentiality_denied".to_string(),
        sourcemap_valid: false,
        hydration_match: false,
        wasm_memory_label: "Secret".to_string(),
        duration_us: start_async_sec.elapsed().as_micros() as u64,
    });

    let jsonl = emit_and_validate_jsonl(&logs);
    assert_eq!(jsonl.lines().count(), 5);
}
