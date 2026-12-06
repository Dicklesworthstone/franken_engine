#![forbid(unsafe_code)]

//! `[RC-E3][TEST]` (`bd-rc-2026-11-11-epic-g2vrp.17`):
//! Continuous multi-tier differential correctness & live Node/Bun benchmark
//! verification harness covering micro, real ES2020 macro, and Section-14
//! secure-extension workloads.
//!
//! - AC1: Multi-tier differential lockstep parity comparing `(stdout,
//!   completion_kind, error_constructor, heap_mutations, taint_label,
//!   replay_digest)` across `Tier R` (`QuickJsLane` / `ForcedTierR`), `Tier I`
//!   (`V8Lane` / `ProductionTierI` packed bytecode + ICs), `ExecutionOrchestrator`
//!   pinned lanes, and live `node`/`bun` incumbents when installed.
//! - AC2: Validates and executes the upgraded `benchmarks/runtime_comparison/manifest.json`
//!   corpus (all 31 existing kernels plus 4 real ES2020 `class`/destructuring/
//!   closure/`JSON`/`RegExp` macro & Section-14 capability-isolated extension
//!   workloads = 35/35 cases), asserting 100% exact stdout parity across
//!   `QuickJsLane`, `V8Lane`, and live `node`/`bun` when available.
//! - AC3: Explicitly separates `cold_cli_subprocess` (`frankenctl run` wall time
//!   and kernel peak RSS via `RUSAGE_CHILDREN`) from `steady_in_process_tier_i`
//!   (`run_tier_control_perf` compile vs steady latency, p99, and instruction
//!   counters) and invokes `run_differential_perf` in the same invocation with
//!   zero stderr suppression.
//!
//! Structured logging contract: every measured scenario emits validated JSONL
//! `{case_id, mode, tier, compile_us, steady_us, p99_us, peak_rss_kb,
//! instructions, stdout_sha256, parity_verified, incumbent_status}`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, QuickJsLane, V8Lane, Value,
};
use frankenengine_engine::benchmark_e2e::{
    BenchmarkComparisonManifest, validate_benchmark_comparison_manifest,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::differential_oracle_perf::{
    DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET, PerfArmConfig, PerfCorpusCase, PerfMeasurementStatus,
    TierControlConfig, load_runtime_comparison_corpus, run_differential_perf,
    run_tier_control_perf,
};
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};
use frankenengine_engine::runtime_comparison_gate::RuntimeComparisonWorkloadManifest;
use frankenengine_engine::runtime_config::RuntimeConfig;
use serde::{Deserialize, Serialize};

// ===========================================================================
// Structured JSONL Telemetry Contract
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TrackEPerfLogRecord {
    case_id: String,
    mode: String,
    tier: String,
    compile_us: u64,
    steady_us: u64,
    p99_us: u64,
    peak_rss_kb: u64,
    instructions: u64,
    stdout_sha256: String,
    parity_verified: bool,
    incumbent_status: String,
}

fn emit_and_validate_perf_jsonl(suite: &str, records: &[TrackEPerfLogRecord]) {
    assert!(
        !records.is_empty(),
        "{suite} must emit at least one structured JSONL telemetry record"
    );
    let mut lines = Vec::with_capacity(records.len());
    for record in records {
        let encoded = serde_json::to_string(record).expect("serialize Track E JSONL");
        let parsed: serde_json::Value =
            serde_json::from_str(&encoded).expect("parse Track E JSONL");
        let obj = parsed.as_object().expect("JSONL row must be an object");
        for key in [
            "case_id",
            "mode",
            "tier",
            "compile_us",
            "steady_us",
            "p99_us",
            "peak_rss_kb",
            "instructions",
            "stdout_sha256",
            "parity_verified",
            "incumbent_status",
        ] {
            assert!(
                obj.contains_key(key),
                "missing required Track E JSONL field `{key}` in {encoded}"
            );
        }
        assert!(
            !record.case_id.is_empty()
                && !record.mode.is_empty()
                && !record.tier.is_empty()
                && record.stdout_sha256.len() == 64
                && !record.incumbent_status.is_empty(),
            "malformed Track E JSONL record: {encoded}"
        );
        assert!(
            record.parity_verified,
            "case `{}` failed behavioral parity: {encoded}",
            record.case_id
        );
        lines.push(encoded);
    }
    eprintln!(
        "[track-e-e2e:{suite}] validated {} structured JSONL telemetry records:\n{}",
        lines.len(),
        lines.join("\n")
    );
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("franken-engine sits two levels under workspace root")
        .to_path_buf()
}

fn frankenctl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_frankenctl"))
}

fn lower_script(source: &str, label: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
        .unwrap_or_else(|err| panic!("failed to parse `{label}`: {err:?}"));
    let ir0 = Ir0Module::from_syntax_tree(tree, label);
    let ctx = LoweringContext::new("trace-rc-e3", "dec-rc-e3", "pol-rc-e3");
    lower_ir0_to_ir3(&ir0, &ctx)
        .unwrap_or_else(|err| panic!("failed to lower `{label}`: {err:?}"))
        .ir3
}

fn lane_config(budget: u64, lane: LaneChoice) -> InterpreterConfig {
    let v8_bounds = InterpreterConfig::v8_defaults();
    let mut cfg = match lane {
        LaneChoice::QuickJs => InterpreterConfig::quickjs_defaults(),
        LaneChoice::V8 => InterpreterConfig::v8_defaults(),
    };
    cfg.instruction_budget = budget;
    cfg.max_heap_objects = v8_bounds.max_heap_objects;
    cfg.max_total_memory_bytes = v8_bounds.max_total_memory_bytes;
    cfg.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    cfg
}

fn exec_on_lane(
    module: &Ir3Module,
    lane: LaneChoice,
    budget: u64,
    trace_id: &str,
) -> Result<(Value, Label, String, u64), InterpreterError> {
    let cfg = lane_config(budget, lane);
    let res = match lane {
        LaneChoice::QuickJs => QuickJsLane::with_config(cfg).execute(module, trace_id)?,
        LaneChoice::V8 => V8Lane::with_config(cfg).execute(module, trace_id)?,
    };
    let mut stdout = res
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if !stdout.is_empty() {
        stdout.push('\n');
    }
    Ok((
        res.value,
        res.completion_label,
        stdout,
        res.instructions_executed,
    ))
}

fn runtime_binary_available(binary: &str) -> bool {
    Command::new(binary)
        .arg("--version")
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn run_external_js_stdout(binary: &str, path: &Path) -> String {
    let out = Command::new(binary)
        .arg(path)
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .env("NODE_DISABLE_COLORS", "1")
        .output()
        .unwrap_or_else(|err| panic!("failed to invoke `{binary}` on {}: {err}", path.display()));
    assert!(
        out.status.success(),
        "`{binary}` failed on {}: stderr={}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("external runtime stdout utf8")
}

fn p99_ns(samples: &[u64]) -> u64 {
    assert!(!samples.is_empty(), "samples must be non-empty");
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() * 99).div_ceil(100)).saturating_sub(1);
    sorted[idx.min(sorted.len() - 1)]
}

fn run_measured_subprocess(program: &Path, args: &[&str], cwd: &Path) -> (i32, u64, u64, String) {
    let py_wrapper = r#"
import json, resource, subprocess, sys, time
cmd = sys.argv[1:]
t0 = time.monotonic()
proc = subprocess.run(cmd, capture_output=True)
dt_us = int((time.monotonic() - t0) * 1_000_000)
rss_kb = int(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
sys.stdout.write(json.dumps({
    "exit_code": proc.returncode,
    "duration_us": dt_us,
    "peak_rss_kb": rss_kb,
    "stdout": proc.stdout.decode("utf-8", errors="replace"),
    "stderr": proc.stderr.decode("utf-8", errors="replace"),
}))
"#;
    let out: Output = Command::new("python3")
        .arg("-c")
        .arg(py_wrapper)
        .arg(program)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("spawn python3 subprocess measurement helper");
    assert!(
        out.status.success(),
        "python3 measurement helper failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse subprocess measurement json");
    let exit_code = parsed["exit_code"].as_i64().expect("exit_code") as i32;
    assert_eq!(
        exit_code,
        0,
        "measured subprocess failed (exit={exit_code}): stderr={}",
        parsed["stderr"].as_str().unwrap_or("")
    );
    (
        exit_code,
        parsed["duration_us"].as_u64().expect("duration_us"),
        parsed["peak_rss_kb"].as_u64().expect("peak_rss_kb"),
        parsed["stdout"].as_str().expect("stdout").to_string(),
    )
}

// ===========================================================================
// Test 1: AC1 — Multi-Tier Differential Lockstep Parity (Tier R vs Tier I)
// ===========================================================================

#[test]
fn track_e_ac1_multi_tier_differential_lockstep_parity() {
    let mut logs = Vec::new();
    let has_node = runtime_binary_available("node");
    let has_bun = runtime_binary_available("bun");
    let tempdir = tempfile::tempdir().expect("tempdir");

    // 1A: Normal ES2020 lockstep corpus (classes, closures, heap mutation, RegExp, JSON, Map/Set, generators, Promises)
    let normal_cases: &[(&str, &str)] = &[
        (
            "lockstep_class_heap_mutation",
            "class Counter { constructor(n = 5) { this.n = n; } bump(d) { this.n += d; return this.n; } }\n\
             const c = new Counter();\n\
             const out = [c.bump(3), c.bump(7), c.n].join(',');\n\
             console.log(out);\n\
             out;",
        ),
        (
            "lockstep_closures_destructure_map_set",
            "const pairs = [['a', 2], ['b', 5], ['a', 4]];\n\
             const m = new Map();\n\
             const s = new Set();\n\
             for (const [k, v] of pairs) { s.add(k); m.set(k, (m.get(k) || 0) + v); }\n\
             const res = [...s].sort().map((k) => `${k}=${m.get(k)}`).join(';');\n\
             console.log(res);\n\
             res;",
        ),
        (
            "lockstep_generator_regexp_json",
            "function* seq(n) { for (let i = 1; i <= n; i++) yield i * i; }\n\
             const squares = [...seq(5)];\n\
             const text = JSON.stringify({ squares, ok: /^sq:[0-9]+$/.test('sq:55') });\n\
             console.log(text);\n\
             text;",
        ),
        (
            "lockstep_promise_microtask_order",
            "const log = [];\n\
             Promise.resolve(10).then((x) => { log.push(x + 1); return x * 2; }).then((y) => { log.push(y); console.log(log.join(',')); });\n\
             log.push(0);\n\
             'scheduled';",
        ),
    ];

    for (case_id, source) in normal_cases {
        let compile_start = Instant::now();
        let module = lower_script(source, case_id);
        let compile_us = compile_start.elapsed().as_micros() as u64;

        let t_qjs = Instant::now();
        let (qjs_val, qjs_label, qjs_stdout, qjs_insns) =
            exec_on_lane(&module, LaneChoice::QuickJs, 2_000_000, case_id)
                .unwrap_or_else(|err| panic!("QuickJsLane failed on {case_id}: {err:?}"));
        let qjs_us = t_qjs.elapsed().as_micros() as u64;

        let t_v8 = Instant::now();
        let (v8_val, v8_label, v8_stdout, v8_insns) =
            exec_on_lane(&module, LaneChoice::V8, 2_000_000, case_id)
                .unwrap_or_else(|err| panic!("V8Lane failed on {case_id}: {err:?}"));
        let v8_us = t_v8.elapsed().as_micros() as u64;

        assert_eq!(qjs_val, v8_val, "{case_id}: completion value diverged");
        assert_eq!(qjs_label, v8_label, "{case_id}: taint label diverged");
        assert_eq!(qjs_stdout, v8_stdout, "{case_id}: stdout diverged");
        assert_eq!(qjs_label, Label::Public);

        // Also cross-check ExecutionOrchestrator replay digest parity on both lanes.
        let mut orch_digests = Vec::new();
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let mut rt = RuntimeConfig::default();
            rt.execution.deterministic_budget = 2_000_000;
            rt.execution.throughput_budget = 2_000_000;
            let mut orch = ExecutionOrchestrator::try_new_lab_with_runtime_config(
                OrchestratorConfig {
                    force_lane: Some(lane),
                    ..OrchestratorConfig::default()
                },
                rt,
            )
            .expect("orchestrator");
            let pkg = ExtensionPackage {
                extension_id: format!("rc-e3-{case_id}"),
                source: (*source).to_string(),
                source_file: Some(format!("{case_id}.js")),
                module_root: None,
                capabilities: ["vm_dispatch", "heap_allocate", "builtin", "console"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
                version: "1.0.0".to_string(),
                metadata: BTreeMap::new(),
            };
            let out = orch
                .execute(&pkg)
                .unwrap_or_else(|err| panic!("Orchestrator({lane:?}) failed on {case_id}: {err}"));
            let mut orch_stdout = out
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if !orch_stdout.is_empty() {
                orch_stdout.push('\n');
            }
            assert_eq!(
                orch_stdout, qjs_stdout,
                "{case_id}: ExecutionOrchestrator({lane:?}) stdout diverged"
            );
            orch_digests.push(out.ir4_witness.executed_ir3_hash.to_hex());
        }
        assert_eq!(
            orch_digests[0], orch_digests[1],
            "{case_id}: QuickJs vs V8 orchestrator executed IR3 replay digest diverged"
        );

        let mut incumbent_parts = Vec::new();
        if has_node || has_bun {
            let js_path = tempdir.path().join(format!("{case_id}.js"));
            fs::write(&js_path, source).expect("write lockstep js");
            if has_node {
                let node_stdout = run_external_js_stdout("node", &js_path);
                assert_eq!(
                    node_stdout, qjs_stdout,
                    "{case_id}: FrankenEngine diverged from live node"
                );
                incumbent_parts.push("node=verified");
            }
            if has_bun {
                let bun_stdout = run_external_js_stdout("bun", &js_path);
                assert_eq!(
                    bun_stdout, qjs_stdout,
                    "{case_id}: FrankenEngine diverged from live bun"
                );
                incumbent_parts.push("bun=verified");
            }
        }
        let incumbent_status = if incumbent_parts.is_empty() {
            "absent_on_worker".to_string()
        } else {
            incumbent_parts.join(",")
        };

        logs.push(TrackEPerfLogRecord {
            case_id: (*case_id).to_string(),
            mode: "lockstep_normal".to_string(),
            tier: "tier_r_vs_tier_i".to_string(),
            compile_us,
            steady_us: qjs_us.min(v8_us),
            p99_us: qjs_us.max(v8_us),
            peak_rss_kb: 0,
            instructions: qjs_insns.max(v8_insns),
            stdout_sha256: ContentHash::compute(qjs_stdout.as_bytes()).to_hex(),
            parity_verified: true,
            incumbent_status,
        });
    }

    // 1B: Typed error constructor parity across QuickJsLane vs V8Lane
    let error_cases: &[(&str, &str, &str)] = &[
        (
            "lockstep_err_type_error",
            "let kind = ''; try { null.prop; } catch (e) { kind = e.name; } console.log(kind); kind;",
            "TypeError",
        ),
        (
            "lockstep_err_reference_error",
            "let kind = ''; try { undeclaredIdentifierRcE3; } catch (e) { kind = e.name; } console.log(kind); kind;",
            "ReferenceError",
        ),
        (
            "lockstep_err_range_error",
            "let kind = ''; try { new Array(-1); } catch (e) { kind = e.name; } console.log(kind); kind;",
            "RangeError",
        ),
    ];
    for (case_id, source, expected_ctor) in error_cases {
        let module = lower_script(source, case_id);
        let (qjs_val, _, qjs_stdout, qjs_insns) =
            exec_on_lane(&module, LaneChoice::QuickJs, 1_000_000, case_id).expect("qjs err case");
        let (v8_val, _, v8_stdout, _) =
            exec_on_lane(&module, LaneChoice::V8, 1_000_000, case_id).expect("v8 err case");
        assert_eq!(qjs_val, Value::str(*expected_ctor));
        assert_eq!(qjs_val, v8_val);
        assert_eq!(qjs_stdout, v8_stdout);
        logs.push(TrackEPerfLogRecord {
            case_id: (*case_id).to_string(),
            mode: "lockstep_error".to_string(),
            tier: "tier_r_vs_tier_i".to_string(),
            compile_us: 0,
            steady_us: 0,
            p99_us: 0,
            peak_rss_kb: 0,
            instructions: qjs_insns,
            stdout_sha256: ContentHash::compute(qjs_stdout.as_bytes()).to_hex(),
            parity_verified: true,
            incumbent_status: "internal_tier_lockstep".to_string(),
        });
    }

    // 1C: IFC taint-label lockstep parity across QuickJs vs V8 InterpreterConfig
    let mut taint_mod = lower_script(
        "const s = \"__rc_e3_secret__\";\nconst derived = s + ':suffix';\nderived;",
        "lockstep_taint_parity.js",
    );
    let mut patched = 0usize;
    for inst in &mut taint_mod.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *inst
            && taint_mod.constant_pool[pool_index as usize].as_str() == Some("__rc_e3_secret__")
        {
            *inst = Ir3Instruction::Move { dst, src: 255 };
            patched += 1;
        }
    }
    assert_eq!(
        patched, 1,
        "expected exactly one sentinel LoadStr patch for lockstep taint parity"
    );
    let mut labels = Vec::new();
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut core = InterpreterCore::new(lane_config(1_000_000, lane), "rc-e3-taint");
        core.seed_register(255, Value::str("classified"))
            .expect("seed");
        core.set_register_label(255, Label::Secret).expect("label");
        let res = core.execute(&taint_mod).expect("taint exec");
        assert_eq!(res.value, Value::str("classified:suffix"));
        labels.push(res.completion_label);
    }
    assert_eq!(labels, vec![Label::Secret, Label::Secret]);
    logs.push(TrackEPerfLogRecord {
        case_id: "lockstep_taint_label_secret".to_string(),
        mode: "lockstep_ifc".to_string(),
        tier: "tier_r_vs_tier_i".to_string(),
        compile_us: 0,
        steady_us: 0,
        p99_us: 0,
        peak_rss_kb: 0,
        instructions: 0,
        stdout_sha256: ContentHash::compute(b"Secret:Secret").to_hex(),
        parity_verified: true,
        incumbent_status: "internal_ifc_lockstep".to_string(),
    });

    // 1D: Same-binary ProductionTierI vs ForcedTierR lockstep via differential_oracle_perf
    let tier_corpus = vec![
        PerfCorpusCase::new(
            "tier_control_loop",
            "let s = 0; for (let i = 0; i < 500; i++) s += (i * 3) % 17; console.log(s);",
        ),
        PerfCorpusCase::new(
            "tier_control_es2020_class",
            "class Acc { constructor(v = 1) { this.v = v; } add(x) { this.v += x; } }\n\
             const a = new Acc(10); for (let i = 0; i < 200; i++) a.add(i); console.log(a.v);",
        ),
    ];
    let tier_cfg = TierControlConfig {
        warmup_iterations: 1,
        measured_iterations: 3,
        max_cv_millionths: 1_000_000,
        engine_instruction_budget: 2_000_000,
    };
    let (tier_report, tier_events) = run_tier_control_perf(&tier_corpus, &tier_cfg);
    assert_eq!(tier_report.cases.len(), 2);
    assert!(!tier_events.is_empty());
    for case in &tier_report.cases {
        assert!(
            case.equivalent,
            "ProductionTierI vs ForcedTierR diverged on {}: {}",
            case.case_id, case.equivalence_detail
        );
        assert_eq!(case.production.status, PerfMeasurementStatus::Measured);
        assert_eq!(case.control.status, PerfMeasurementStatus::Measured);
        assert_eq!(
            case.production.measured_observation_sha256, case.control.measured_observation_sha256,
            "observation SHA-256 mismatch between ProductionTierI and ForcedTierR on {}",
            case.case_id
        );
        logs.push(TrackEPerfLogRecord {
            case_id: case.case_id.clone(),
            mode: "steady_in_process_tier_i".to_string(),
            tier: "production_tier_i_vs_forced_tier_r".to_string(),
            compile_us: case.preparation_ns / 1_000,
            steady_us: case
                .production
                .stats
                .as_ref()
                .expect("production stats")
                .mean_ns
                / 1_000,
            p99_us: p99_ns(&case.production.measured_ns) / 1_000,
            peak_rss_kb: 0,
            instructions: case
                .production
                .measured_counters
                .first()
                .map_or(0, |c| c.instructions_executed),
            stdout_sha256: case.production.measured_observation_sha256[0].clone(),
            parity_verified: case.equivalent,
            incumbent_status: "same_binary_tier_r_control".to_string(),
        });
    }

    emit_and_validate_perf_jsonl("ac1_lockstep_parity", &logs);
}

// ===========================================================================
// Test 2: AC2 — Full 35/35 Runtime Comparison Corpus Parity (Micro + ES2020 Macro + Sec14)
// ===========================================================================

#[test]
fn track_e_ac2_runtime_comparison_corpus_full_behavioral_parity() {
    let root = workspace_root();
    let manifest_path = root.join("benchmarks/runtime_comparison/manifest.json");
    let manifest_bytes = fs::read(&manifest_path).expect("read runtime_comparison manifest");

    // Validate against BOTH schema types used across benchmark gates.
    let bench_manifest: BenchmarkComparisonManifest =
        serde_json::from_slice(&manifest_bytes).expect("parse BenchmarkComparisonManifest");
    validate_benchmark_comparison_manifest(&bench_manifest).expect("validate manifest");
    let gate_manifest: RuntimeComparisonWorkloadManifest =
        serde_json::from_slice(&manifest_bytes).expect("parse RuntimeComparisonWorkloadManifest");
    assert_eq!(gate_manifest.cases.len(), bench_manifest.cases.len());

    let corpus =
        load_runtime_comparison_corpus(&manifest_path).expect("load_runtime_comparison_corpus");
    assert!(
        corpus.len() >= 35,
        "upgraded manifest must include >=35 cases (31 existing + 4 real ES2020/Sec14), got {}",
        corpus.len()
    );

    let ids: BTreeSet<&str> = corpus.iter().map(|c| c.case_id.as_str()).collect();
    for required_es2020 in [
        "macro-tree-traversal",
        "macro-es2020-class-tree-traversal",
        "macro-es2020-destructuring-closures",
        "macro-es2020-json-regexp-pipeline",
        "macro-section14-extension-pipeline",
    ] {
        assert!(
            ids.contains(required_es2020),
            "manifest missing required workload `{required_es2020}`"
        );
    }

    let has_node = runtime_binary_available("node");
    let has_bun = runtime_binary_available("bun");
    let manifest_dir = manifest_path.parent().expect("manifest dir");
    let program_paths: BTreeMap<String, PathBuf> = bench_manifest
        .cases
        .iter()
        .map(|c| (c.benchmark_id.clone(), manifest_dir.join(&c.program_path)))
        .collect();

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<Option<TrackEPerfLogRecord>>> = Mutex::new(vec![None; corpus.len()]);
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 8))
        .unwrap_or(4)
        .min(corpus.len());

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= corpus.len() {
                        break;
                    }
                    let case = &corpus[idx];
                    let compile_start = Instant::now();
                    let module = lower_script(&case.source, &case.case_id);
                    let compile_us = compile_start.elapsed().as_micros() as u64;

                    let t_qjs = Instant::now();
                    let (_, _, qjs_stdout, qjs_insns) = exec_on_lane(
                        &module,
                        LaneChoice::QuickJs,
                        DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET,
                        &case.case_id,
                    )
                    .unwrap_or_else(|err| {
                        panic!("QuickJsLane failed on {}: {err:?}", case.case_id)
                    });
                    let qjs_us = t_qjs.elapsed().as_micros() as u64;

                    let t_v8 = Instant::now();
                    let (_, _, v8_stdout, v8_insns) = exec_on_lane(
                        &module,
                        LaneChoice::V8,
                        DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET,
                        &case.case_id,
                    )
                    .unwrap_or_else(|err| panic!("V8Lane failed on {}: {err:?}", case.case_id));
                    let v8_us = t_v8.elapsed().as_micros() as u64;

                    assert!(
                        !qjs_stdout.trim().is_empty(),
                        "benchmark `{}` produced empty stdout",
                        case.case_id
                    );
                    assert_eq!(
                        qjs_stdout, v8_stdout,
                        "benchmark `{}` diverged between QuickJsLane and V8Lane",
                        case.case_id
                    );

                    let mut incumbent_parts = Vec::new();
                    let program_path = &program_paths[&case.case_id];
                    if has_node {
                        let node_stdout = run_external_js_stdout("node", program_path);
                        assert_eq!(
                            node_stdout, qjs_stdout,
                            "benchmark `{}` diverged from live node",
                            case.case_id
                        );
                        incumbent_parts.push("node=verified");
                    }
                    if has_bun {
                        let bun_stdout = run_external_js_stdout("bun", program_path);
                        assert_eq!(
                            bun_stdout, qjs_stdout,
                            "benchmark `{}` diverged from live bun",
                            case.case_id
                        );
                        incumbent_parts.push("bun=verified");
                    }
                    let incumbent_status = if incumbent_parts.is_empty() {
                        "absent_on_worker".to_string()
                    } else {
                        incumbent_parts.join(",")
                    };

                    let record = TrackEPerfLogRecord {
                        case_id: case.case_id.clone(),
                        mode: "corpus_parity_35".to_string(),
                        tier: "quickjs_vs_v8".to_string(),
                        compile_us,
                        steady_us: qjs_us.min(v8_us),
                        p99_us: qjs_us.max(v8_us),
                        peak_rss_kb: 0,
                        instructions: qjs_insns.max(v8_insns),
                        stdout_sha256: ContentHash::compute(qjs_stdout.as_bytes()).to_hex(),
                        parity_verified: true,
                        incumbent_status,
                    };
                    results.lock().expect("results lock")[idx] = Some(record);
                }
            });
        }
    });

    let logs: Vec<TrackEPerfLogRecord> = results
        .into_inner()
        .expect("results unwrap")
        .into_iter()
        .map(|slot| slot.expect("all 35 corpus slots completed"))
        .collect();

    assert_eq!(logs.len(), corpus.len());
    emit_and_validate_perf_jsonl("ac2_corpus_parity", &logs);
}

// ===========================================================================
// Test 3: AC3 — Cold CLI Subprocess vs Steady In-Process Tier-I & Live Incumbent
// ===========================================================================

#[test]
fn track_e_ac3_cold_vs_steady_telemetry_countermetrics_and_live_incumbent() {
    let root = workspace_root();
    let manifest_path = root.join("benchmarks/runtime_comparison/manifest.json");
    let full_corpus =
        load_runtime_comparison_corpus(&manifest_path).expect("load_runtime_comparison_corpus");

    let selected_ids = [
        "micro-array-iteration",
        "macro-es2020-class-tree-traversal",
        "macro-section14-extension-pipeline",
    ];
    let selected: Vec<PerfCorpusCase> = selected_ids
        .iter()
        .map(|id| {
            full_corpus
                .iter()
                .find(|c| c.case_id == *id)
                .unwrap_or_else(|| panic!("missing case `{id}` in manifest"))
                .clone()
        })
        .collect();

    let mut logs = Vec::new();
    let tempdir = tempfile::tempdir().expect("tempdir");

    let mut cold_stdout_hashes: BTreeMap<String, String> = BTreeMap::new();
    let budget_str = DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET.to_string();

    // 3A: Cold CLI subprocess distribution (`frankenctl run`) with real kernel peak RSS
    for case in &selected {
        let js_file = tempdir.path().join(format!("{}.js", case.case_id));
        fs::write(&js_file, &case.source).expect("write cold js");
        let js_str = js_file.to_str().expect("utf8");
        let (_, cold_us, peak_rss_kb, raw_stdout) = run_measured_subprocess(
            &frankenctl_bin(),
            &[
                "run",
                "--input",
                js_str,
                "--extension-id",
                &case.case_id,
                "--instruction-budget",
                &budget_str,
            ],
            &root,
        );
        let parsed: serde_json::Value =
            serde_json::from_str(&raw_stdout).expect("parse frankenctl run JSON");
        let console_lines: Vec<&str> = parsed["console_output"]
            .as_array()
            .expect("console_output array")
            .iter()
            .filter_map(|entry| entry["message"].as_str())
            .collect();
        let mut rendered = console_lines.join("\n");
        if !rendered.is_empty() {
            rendered.push('\n');
        }
        assert!(
            !rendered.trim().is_empty(),
            "cold frankenctl run for `{}` produced empty console_output",
            case.case_id
        );
        let in_proc_module = lower_script(&case.source, &case.case_id);
        let (_, _, in_proc_stdout, _) = exec_on_lane(
            &in_proc_module,
            LaneChoice::V8,
            DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET,
            &case.case_id,
        )
        .unwrap_or_else(|err| panic!("in-process V8Lane failed on {}: {err:?}", case.case_id));
        assert_eq!(
            rendered, in_proc_stdout,
            "cold CLI subprocess stdout diverged from in-process V8Lane on {}",
            case.case_id
        );
        let instructions = parsed["instructions_executed"]
            .as_u64()
            .expect("instructions_executed");
        assert!(instructions > 0);
        assert!(
            peak_rss_kb > 0,
            "kernel RUSAGE_CHILDREN peak_rss_kb must be > 0"
        );
        let stdout_sha256 = ContentHash::compute(rendered.as_bytes()).to_hex();
        cold_stdout_hashes.insert(case.case_id.clone(), stdout_sha256.clone());

        logs.push(TrackEPerfLogRecord {
            case_id: case.case_id.clone(),
            mode: "cold_cli_subprocess".to_string(),
            tier: "frankenctl_cli".to_string(),
            compile_us: cold_us,
            steady_us: cold_us,
            p99_us: cold_us,
            peak_rss_kb,
            instructions,
            stdout_sha256,
            parity_verified: true,
            incumbent_status: "cold_subprocess_measured".to_string(),
        });
    }

    // 3B: Steady in-process Tier-I vs live Node & Bun in the SAME invocation via run_differential_perf
    let perf_cfg = PerfArmConfig {
        warmup_iterations: 1,
        measured_iterations: 3,
        case_timeout_ms: 30_000,
        max_cv_millionths: 1_000_000,
        engine_instruction_budget: DEFAULT_PERF_ENGINE_INSTRUCTION_BUDGET,
        ..PerfArmConfig::default()
    };
    let (diff_report, diff_events) = run_differential_perf(&selected, &perf_cfg);
    assert_eq!(diff_report.cases.len(), selected.len());
    assert!(!diff_events.is_empty());

    let node_available = diff_report.environment.node_resolved_program.is_some();
    let bun_available = diff_report.environment.bun_resolved_program.is_some();

    for case in &diff_report.cases {
        assert_eq!(
            case.engine.status,
            PerfMeasurementStatus::Measured,
            "steady engine measurement failed on {}: {:?}",
            case.case_id,
            case.engine.diagnostics
        );
        assert!(
            case.engine.observations_complete,
            "steady engine observations incomplete on {}",
            case.case_id
        );
        let stats = case.engine.stats.as_ref().expect("engine perf stats");
        assert_eq!(stats.sample_count, 3);
        let compile_us = case.engine.preparation_ns.unwrap_or(0) / 1_000;
        let steady_us = stats.mean_ns / 1_000;
        let case_p99_us = p99_ns(&case.engine.measured_ns) / 1_000;
        let engine_obs_sha = case
            .engine
            .measured_observation_sha256
            .first()
            .expect("engine measured observation sha256")
            .clone();
        assert!(
            case.engine
                .measured_observation_sha256
                .iter()
                .all(|obs| obs == &engine_obs_sha),
            "engine observation digest drifted across steady iterations on {}",
            case.case_id
        );
        assert!(
            cold_stdout_hashes.contains_key(&case.case_id),
            "missing cold CLI baseline for {}",
            case.case_id
        );

        let mut incumbent_parity_ok = true;
        if node_available {
            assert_eq!(
                case.node.status,
                PerfMeasurementStatus::Measured,
                "live node failed on {}: {:?}",
                case.case_id,
                case.node.diagnostics
            );
            assert!(
                case.node.observations_complete,
                "live node observations incomplete on {}",
                case.case_id
            );
            assert_eq!(
                case.node.measured_observation_sha256.first(),
                Some(&engine_obs_sha),
                "steady observation SHA-256 diverged vs live node on {}",
                case.case_id
            );
        }
        if bun_available {
            assert_eq!(
                case.bun.status,
                PerfMeasurementStatus::Measured,
                "live bun failed on {}: {:?}",
                case.case_id,
                case.bun.diagnostics
            );
            assert!(
                case.bun.observations_complete,
                "live bun observations incomplete on {}",
                case.case_id
            );
            assert_eq!(
                case.bun.measured_observation_sha256.first(),
                Some(&engine_obs_sha),
                "steady observation SHA-256 diverged vs live bun on {}",
                case.case_id
            );
        }
        if node_available && bun_available {
            assert!(
                case.behavior_equivalent,
                "behavior equivalence failed vs live node+bun on {}: {}",
                case.case_id, case.equivalence_detail
            );
            assert!(
                case.measured_lifecycle_equivalent,
                "measured lifecycle equivalence failed vs live node+bun on {}: {}",
                case.case_id, case.measured_lifecycle_detail
            );
            incumbent_parity_ok = case.behavior_equivalent && case.measured_lifecycle_equivalent;
        }

        let incumbent_status = format!("node={:?},bun={:?}", case.node.status, case.bun.status);

        logs.push(TrackEPerfLogRecord {
            case_id: case.case_id.clone(),
            mode: "steady_in_process_tier_i".to_string(),
            tier: "differential_perf_arm".to_string(),
            compile_us,
            steady_us,
            p99_us: case_p99_us,
            peak_rss_kb: 0,
            instructions: 0,
            stdout_sha256: engine_obs_sha,
            parity_verified: incumbent_parity_ok,
            incumbent_status,
        });
    }

    emit_and_validate_perf_jsonl("ac3_cold_vs_steady_telemetry", &logs);
}
