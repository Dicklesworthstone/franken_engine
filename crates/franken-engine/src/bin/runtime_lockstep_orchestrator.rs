#!/usr/bin/env rust
//! Runtime Lockstep Oracle Orchestrator
//!
//! Command-line tool for integrating Node.js and Bun benchmark results with
//! the lockstep oracle for differential checking against FrankenEngine.
//!
//! This tool coordinates the execution of comparative benchmarks and feeds
//! the results into the lockstep oracle for automated differential analysis.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde_json::Value;

use frankenengine_engine::runtime_lockstep_helpers::{
    RuntimeId, RuntimeLockstepConfig, create_benchmark_trace_from_output,
    generate_trace_session_id, run_comprehensive_lockstep_analysis, verify_trace_completeness,
};

#[derive(Parser)]
#[command(name = "runtime-lockstep-orchestrator")]
#[command(about = "Orchestrate runtime comparison benchmarks with lockstep oracle analysis")]
#[command(version = "1.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run Node.js vs FrankenEngine comparative benchmarks with lockstep analysis
    Node {
        /// Base directory for storing trace files
        #[arg(long, default_value = "/tmp/franken_engine_lockstep")]
        traces_dir: PathBuf,

        /// Specific workload to benchmark (if not provided, runs all)
        #[arg(long)]
        workload: Option<String>,

        /// Skip lockstep oracle analysis, just generate traces
        #[arg(long)]
        traces_only: bool,

        /// Keep trace files after analysis
        #[arg(long)]
        keep_traces: bool,

        /// Output directory for lockstep reports
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },

    /// Run Bun vs FrankenEngine comparative benchmarks with lockstep analysis
    Bun {
        /// Base directory for storing trace files
        #[arg(long, default_value = "/tmp/franken_engine_lockstep")]
        traces_dir: PathBuf,

        /// Specific workload to benchmark (if not provided, runs all)
        #[arg(long)]
        workload: Option<String>,

        /// Skip lockstep oracle analysis, just generate traces
        #[arg(long)]
        traces_only: bool,

        /// Keep trace files after analysis
        #[arg(long)]
        keep_traces: bool,

        /// Output directory for lockstep reports
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },

    /// Run comprehensive analysis (both Node and Bun vs FrankenEngine)
    All {
        /// Base directory for storing trace files
        #[arg(long, default_value = "/tmp/franken_engine_lockstep")]
        traces_dir: PathBuf,

        /// Specific workload to benchmark (if not provided, runs all)
        #[arg(long)]
        workload: Option<String>,

        /// Skip lockstep oracle analysis, just generate traces
        #[arg(long)]
        traces_only: bool,

        /// Keep trace files after analysis
        #[arg(long)]
        keep_traces: bool,

        /// Output directory for lockstep reports
        #[arg(long)]
        output_dir: Option<PathBuf>,
    },

    /// Analyze existing trace files with lockstep oracle
    Analyze {
        /// Directory containing trace files
        #[arg(long)]
        traces_dir: PathBuf,

        /// Output directory for reports
        #[arg(long)]
        output_dir: Option<PathBuf>,

        /// Runtime to analyze (node, bun, or all)
        #[arg(long, default_value = "all")]
        runtime: String,
    },

    /// Verify trace completeness for expected workloads
    Verify {
        /// Directory containing trace files
        #[arg(long)]
        traces_dir: PathBuf,

        /// Expected workloads (comma-separated)
        #[arg(long)]
        workloads: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Node {
            traces_dir,
            workload,
            traces_only,
            keep_traces,
            output_dir,
        } => run_runtime_benchmarks(
            RuntimeId::NodeJs,
            traces_dir,
            workload,
            traces_only,
            keep_traces,
            output_dir,
        ),
        Commands::Bun {
            traces_dir,
            workload,
            traces_only,
            keep_traces,
            output_dir,
        } => run_runtime_benchmarks(
            RuntimeId::Bun,
            traces_dir,
            workload,
            traces_only,
            keep_traces,
            output_dir,
        ),
        Commands::All {
            traces_dir,
            workload,
            traces_only,
            keep_traces,
            output_dir,
        } => run_all_benchmarks(traces_dir, workload, traces_only, keep_traces, output_dir),
        Commands::Analyze {
            traces_dir,
            output_dir,
            runtime,
        } => analyze_traces(traces_dir, output_dir, runtime),
        Commands::Verify {
            traces_dir,
            workloads,
        } => verify_traces(traces_dir, workloads),
    }
}

#[derive(Debug, Clone, Copy)]
struct LockstepWorkload {
    id: &'static str,
    source: &'static str,
    expected_stdout: &'static str,
}

const LOCKSTEP_WORKLOADS: &[LockstepWorkload] = &[
    LockstepWorkload {
        id: "numeric_loop",
        source: r#"
var i = 0;
var sum = 0;
while (i < 5000) {
  sum = sum + i;
  i = i + 1;
}
console.log(sum);
sum;
"#,
        expected_stdout: "12497500",
    },
    LockstepWorkload {
        id: "basic_arithmetic",
        source: r#"
var i = 0;
var acc = 1;
while (i < 3000) {
  acc = (acc * 17 + i) % 1000003;
  i = i + 1;
}
console.log(acc);
acc;
"#,
        expected_stdout: "994493",
    },
    LockstepWorkload {
        id: "json_roundtrip",
        source: r#"
var i = 0;
var payload = [{"idx":0,"value":0},{"idx":1,"value":2},{"idx":2,"value":4},{"idx":3,"value":6}];
var total = 0;
while (i < 1000) {
  var text = JSON.stringify(payload);
  var out = JSON.parse(text);
  total = total + out.length + out[3].value;
  i = i + 1;
}
console.log(total);
total;
"#,
        expected_stdout: "10000",
    },
    LockstepWorkload {
        id: "array_indexing",
        source: r#"
var i = 0;
var values = [];
while (i < 1000) {
  values[i] = i % 17;
  i = i + 1;
}
var total = 0;
i = 0;
while (i < values.length) {
  total = total + values[i];
  i = i + 1;
}
console.log(total);
total;
"#,
        expected_stdout: "7979",
    },
];

fn direct_exec_requested() -> bool {
    std::env::var("RUNTIME_LOCKSTEP_DIRECT_EXEC")
        .ok()
        .as_deref()
        == Some("1")
}

fn command_in_path(name: &str) -> Option<PathBuf> {
    let exe = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|dir| dir.join(&exe))
        .find(|candidate| candidate.is_file())
}

fn resolve_frankenctl_bin() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("FRANKENCTL")
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Ok(path);
    }
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(sibling) = current_exe
            .parent()
            .map(|dir| dir.join(format!("frankenctl{}", std::env::consts::EXE_SUFFIX)))
            .filter(|path| path.is_file())
    {
        return Ok(sibling);
    }
    command_in_path("frankenctl")
        .ok_or_else(|| "frankenctl binary not found (set FRANKENCTL or build frankenctl)".into())
}

fn resolve_external_runtime_bin(runtime: RuntimeId) -> Result<PathBuf, String> {
    let (env_key, bin_name) = match runtime {
        RuntimeId::NodeJs => ("NODE", "node"),
        RuntimeId::Bun => ("BUN", "bun"),
        RuntimeId::FrankenEngine => return Err("unexpected FrankenEngine external lookup".into()),
    };
    if let Some(path) = std::env::var_os(env_key)
        .map(PathBuf::from)
        .filter(|path| path.is_file())
    {
        return Ok(path);
    }
    command_in_path(bin_name).ok_or_else(|| format!("{bin_name} binary not found in PATH"))
}

fn run_checked_program(program: &Path, args: &[OsString]) -> Result<(Output, Duration), String> {
    let started = Instant::now();
    let output = Command::new(program)
        .args(args)
        .env("NO_COLOR", "1")
        .env("NODE_DISABLE_COLORS", "1")
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .output()
        .map_err(|err| format!("failed to spawn {}: {err}", program.display()))?;
    let elapsed = started.elapsed();
    if !output.status.success() {
        return Err(format!(
            "{} exited with {:?}; stderr={}",
            program.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok((output, elapsed))
}

fn franken_observed_stdout(value: &Value, expected: &str) -> Result<String, String> {
    let entries = value
        .get("console_output")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("frankenctl JSON missing console_output: {value}"))?;
    entries
        .iter()
        .filter_map(|entry| entry.get("message").and_then(Value::as_str))
        .find(|message| message.trim() == expected)
        .map(|message| message.trim().to_string())
        .ok_or_else(|| {
            format!(
                "frankenctl JSON did not contain observed console message {expected:?}: {value}"
            )
        })
}

fn run_direct_lockstep_traces(
    runtime: RuntimeId,
    workload_filter: Option<&str>,
    config: &RuntimeLockstepConfig,
) -> Result<(), String> {
    let frankenctl = resolve_frankenctl_bin()?;
    let reference_bin = resolve_external_runtime_bin(runtime)?;
    let fixtures_dir = std::env::temp_dir().join(format!(
        "franken_engine_lockstep_direct_{}_{}",
        runtime.as_str(),
        std::process::id()
    ));
    fs::create_dir_all(&fixtures_dir).map_err(|err| {
        format!(
            "failed to create workload fixture directory {}: {err}",
            fixtures_dir.display()
        )
    })?;

    for workload in LOCKSTEP_WORKLOADS {
        if let Some(filter) = workload_filter
            && !filter.trim().is_empty()
            && !filter.split(',').any(|item| item.trim() == workload.id)
        {
            continue;
        }

        let script_path = fixtures_dir.join(format!("{}.js", workload.id));
        fs::write(&script_path, workload.source)
            .map_err(|err| format!("failed to write {}: {err}", script_path.display()))?;

        let (ref_output, ref_elapsed) =
            run_checked_program(&reference_bin, &[script_path.as_os_str().to_os_string()])?;
        let ref_stdout = String::from_utf8_lossy(&ref_output.stdout)
            .trim()
            .to_string();
        if ref_stdout != workload.expected_stdout {
            return Err(format!(
                "{} output for {} drifted: expected {:?}, got {:?}",
                runtime.as_str(),
                workload.id,
                workload.expected_stdout,
                ref_stdout
            ));
        }

        let ext_id = format!("bench-{}-{}", runtime.as_str(), workload.id);
        let (franken_output, franken_elapsed) = run_checked_program(
            &frankenctl,
            &[
                OsString::from("run"),
                OsString::from("--input"),
                script_path.as_os_str().to_os_string(),
                OsString::from("--extension-id"),
                OsString::from(ext_id),
            ],
        )?;
        let franken_json: Value = serde_json::from_slice(&franken_output.stdout)
            .map_err(|err| format!("frankenctl run did not emit valid JSON: {err}"))?;
        let franken_stdout = franken_observed_stdout(&franken_json, workload.expected_stdout)?;

        create_benchmark_trace_from_output(
            workload.id,
            runtime,
            &ref_output,
            ref_elapsed,
            Some(0),
            config,
        )
        .map_err(|err| {
            format!(
                "failed to write {} lockstep trace for {}: {err}",
                runtime.as_str(),
                workload.id
            )
        })?;

        let franken_trace_output = Output {
            status: franken_output.status,
            stdout: franken_stdout.into_bytes(),
            stderr: franken_output.stderr.clone(),
        };
        create_benchmark_trace_from_output(
            workload.id,
            RuntimeId::FrankenEngine,
            &franken_trace_output,
            franken_elapsed,
            Some(0),
            config,
        )
        .map_err(|err| {
            format!(
                "failed to write FrankenEngine lockstep trace for {}: {err}",
                workload.id
            )
        })?;
    }

    let _ = fs::remove_dir_all(&fixtures_dir);
    Ok(())
}

fn run_runtime_benchmarks(
    runtime: RuntimeId,
    traces_dir: PathBuf,
    workload: Option<String>,
    traces_only: bool,
    keep_traces: bool,
    output_dir: Option<PathBuf>,
) -> ExitCode {
    println!(
        "Running {} vs FrankenEngine comparative benchmarks...",
        runtime.as_str()
    );

    let config = RuntimeLockstepConfig {
        traces_base_dir: traces_dir,
        run_oracle: !traces_only,
        cleanup_traces: !keep_traces,
    };

    if direct_exec_requested() {
        if let Err(err) = run_direct_lockstep_traces(runtime, workload.as_deref(), &config) {
            eprintln!("Direct lockstep execution failed: {err}");
            return ExitCode::FAILURE;
        }
        println!("Direct lockstep trace capture completed successfully");
    } else {
        // Run the appropriate benchmark
        let benchmark_name = match runtime {
            RuntimeId::NodeJs => "comparative_node",
            RuntimeId::Bun => "comparative_bun",
            RuntimeId::FrankenEngine => unreachable!("Cannot run FrankenEngine-only benchmark"),
        };

        let mut benchmark_cmd = Command::new("cargo");
        benchmark_cmd
            .args([
                "bench",
                "--no-default-features",
                "-p",
                "frankenengine-engine",
                "--bench",
                benchmark_name,
            ])
            .env("RUNTIME_LOCKSTEP_ENABLED", "1")
            .env("RUNTIME_LOCKSTEP_TRACES_DIR", &config.traces_base_dir);

        if let Some(ref workload_filter) = workload {
            benchmark_cmd.env("RUNTIME_LOCKSTEP_WORKLOAD_FILTER", workload_filter);
        }

        println!("Executing: {benchmark_cmd:?}");

        match benchmark_cmd.status() {
            Ok(status) if status.success() => {
                println!("Benchmark completed successfully");
            }
            Ok(status) => {
                eprintln!("Benchmark failed with exit code: {:?}", status.code());
                return ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("Failed to execute benchmark: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if !traces_only {
        match run_comprehensive_lockstep_analysis(&config) {
            Ok(result) => {
                println!("Lockstep analysis completed:");
                println!("  Trace files generated: {}", result.trace_files_generated);

                if let Some(ref output_path) = output_dir {
                    save_reports(&result, output_path, runtime);
                } else {
                    print_reports(&result, runtime);
                }

                if result.cleanup_successful {
                    println!("Trace files cleaned up successfully");
                }
            }
            Err(e) => {
                eprintln!("Lockstep analysis failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

fn run_all_benchmarks(
    traces_dir: PathBuf,
    workload: Option<String>,
    traces_only: bool,
    keep_traces: bool,
    output_dir: Option<PathBuf>,
) -> ExitCode {
    println!("Running comprehensive runtime comparison analysis...");

    // Run Node benchmarks
    let node_result = run_runtime_benchmarks(
        RuntimeId::NodeJs,
        traces_dir.clone(),
        workload.clone(),
        true, // traces_only for individual runs
        true, // keep_traces for individual runs
        None,
    );

    if node_result != ExitCode::SUCCESS {
        eprintln!("Node.js benchmarks failed");
        return node_result;
    }

    // Run Bun benchmarks
    let bun_result = run_runtime_benchmarks(
        RuntimeId::Bun,
        traces_dir.clone(),
        workload,
        true, // traces_only for individual runs
        true, // keep_traces for individual runs
        None,
    );

    if bun_result != ExitCode::SUCCESS {
        eprintln!("Bun benchmarks failed");
        return bun_result;
    }

    // Run comprehensive analysis if requested
    if !traces_only {
        let config = RuntimeLockstepConfig {
            traces_base_dir: traces_dir,
            run_oracle: true,
            cleanup_traces: !keep_traces,
        };

        match run_comprehensive_lockstep_analysis(&config) {
            Ok(result) => {
                println!("Comprehensive lockstep analysis completed:");
                println!("  Total trace files: {}", result.trace_files_generated);

                if let Some(ref output_path) = output_dir {
                    save_comprehensive_reports(&result, output_path);
                } else {
                    print_comprehensive_reports(&result);
                }
            }
            Err(e) => {
                eprintln!("Comprehensive analysis failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

fn analyze_traces(traces_dir: PathBuf, output_dir: Option<PathBuf>, runtime: String) -> ExitCode {
    println!("Analyzing traces in: {}", traces_dir.display());

    let config = RuntimeLockstepConfig {
        traces_base_dir: traces_dir,
        run_oracle: true,
        cleanup_traces: false,
    };

    match run_comprehensive_lockstep_analysis(&config) {
        Ok(result) => {
            println!(
                "Analysis completed for {} trace files",
                result.trace_files_generated
            );

            match runtime.as_str() {
                "node" => {
                    if let Some(ref report) = result.node_vs_franken_report {
                        if let Some(ref output_path) = output_dir {
                            save_single_report(report, output_path, "node_vs_franken_report.json");
                        } else {
                            println!("Node vs FrankenEngine Report:\n{report}");
                        }
                    }
                }
                "bun" => {
                    if let Some(ref report) = result.bun_vs_franken_report {
                        if let Some(ref output_path) = output_dir {
                            save_single_report(report, output_path, "bun_vs_franken_report.json");
                        } else {
                            println!("Bun vs FrankenEngine Report:\n{report}");
                        }
                    }
                }
                "all" => {
                    if let Some(ref output_path) = output_dir {
                        save_comprehensive_reports(&result, output_path);
                    } else {
                        print_comprehensive_reports(&result);
                    }
                }
                _ => {
                    eprintln!("Invalid runtime: {runtime}. Use 'node', 'bun', or 'all'");
                    return ExitCode::FAILURE;
                }
            }

            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Analysis failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn verify_traces(traces_dir: PathBuf, workloads: Option<String>) -> ExitCode {
    let expected_workloads = workloads
        .map(|w| {
            w.split(',')
                .map(str::trim)
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| {
            vec![
                "numeric_loop".to_string(),
                "basic_arithmetic".to_string(),
                "json_roundtrip".to_string(),
                "array_indexing".to_string(),
            ]
        });

    let config = RuntimeLockstepConfig {
        traces_base_dir: traces_dir,
        run_oracle: false,
        cleanup_traces: false,
    };

    let workload_refs: Vec<&str> = expected_workloads.iter().map(|s| s.as_str()).collect();

    match verify_trace_completeness(&config, &workload_refs) {
        Ok((present, missing)) => {
            println!("Trace verification results:");
            println!("  Present workloads ({}): {:?}", present.len(), present);
            println!("  Missing workloads ({}): {:?}", missing.len(), missing);

            if missing.is_empty() {
                println!("✓ All expected traces are present");
                ExitCode::SUCCESS
            } else {
                println!("✗ {} workloads missing traces", missing.len());
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            eprintln!("Verification failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn save_reports(
    result: &frankenengine_engine::runtime_lockstep_helpers::RuntimeLockstepResult,
    output_dir: &PathBuf,
    runtime: RuntimeId,
) {
    let _ = fs::create_dir_all(output_dir);
    let session_id = generate_trace_session_id();

    match runtime {
        RuntimeId::NodeJs => {
            if let Some(ref report) = result.node_vs_franken_report {
                let filename = format!("node_vs_franken_report_{session_id}.json");
                save_single_report(report, output_dir, &filename);
            }
        }
        RuntimeId::Bun => {
            if let Some(ref report) = result.bun_vs_franken_report {
                let filename = format!("bun_vs_franken_report_{session_id}.json");
                save_single_report(report, output_dir, &filename);
            }
        }
        RuntimeId::FrankenEngine => unreachable!(),
    }
}

fn save_comprehensive_reports(
    result: &frankenengine_engine::runtime_lockstep_helpers::RuntimeLockstepResult,
    output_dir: &PathBuf,
) {
    let _ = fs::create_dir_all(output_dir);
    let session_id = generate_trace_session_id();

    if let Some(ref report) = result.node_vs_franken_report {
        let filename = format!("node_vs_franken_report_{session_id}.json");
        save_single_report(report, output_dir, &filename);
    }

    if let Some(ref report) = result.bun_vs_franken_report {
        let filename = format!("bun_vs_franken_report_{session_id}.json");
        save_single_report(report, output_dir, &filename);
    }
}

fn save_single_report(report: &str, output_dir: &Path, filename: &str) {
    let path = output_dir.join(filename);
    match fs::write(&path, report) {
        Ok(()) => println!("Report saved to: {}", path.display()),
        Err(e) => eprintln!("Failed to save report to {}: {e}", path.display()),
    }
}

fn print_reports(
    result: &frankenengine_engine::runtime_lockstep_helpers::RuntimeLockstepResult,
    runtime: RuntimeId,
) {
    match runtime {
        RuntimeId::NodeJs => {
            if let Some(ref report) = result.node_vs_franken_report {
                println!("\n=== Node.js vs FrankenEngine Lockstep Report ===");
                println!("{report}");
            }
        }
        RuntimeId::Bun => {
            if let Some(ref report) = result.bun_vs_franken_report {
                println!("\n=== Bun vs FrankenEngine Lockstep Report ===");
                println!("{report}");
            }
        }
        RuntimeId::FrankenEngine => unreachable!(),
    }
}

fn print_comprehensive_reports(
    result: &frankenengine_engine::runtime_lockstep_helpers::RuntimeLockstepResult,
) {
    if let Some(ref report) = result.node_vs_franken_report {
        println!("\n=== Node.js vs FrankenEngine Lockstep Report ===");
        println!("{report}");
    }

    if let Some(ref report) = result.bun_vs_franken_report {
        println!("\n=== Bun vs FrankenEngine Lockstep Report ===");
        println!("{report}");
    }
}
