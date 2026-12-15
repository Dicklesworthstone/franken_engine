#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;

use frankenengine_engine::control_plane_mock_inventory::{
    AmbientMockGuardReport, ambient_mock_guard_exit_code, render_bundle_command_lines,
    write_ambient_mock_guard_bundle_in_root,
};
use frankenengine_engine::workspace_locator::{
    maybe_handle_build_fingerprint_flag, resolve_workspace_root,
};
use serde::Serialize;

const OUTPUT_SCHEMA_VERSION: &str = "franken-engine.franken_ambient_mock_guard.v1";

enum CliAction {
    Help,
    Run {
        out_dir: PathBuf,
        workspace_root: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize)]
struct CommandOutput {
    schema_version: String,
    out_dir: String,
    ambient_mock_guard_report: String,
    control_plane_mock_surface_migration_report: String,
    control_plane_mock_guard_regression_report: String,
    trace_ids: String,
    run_manifest: String,
    events_jsonl: String,
    commands_txt: String,
    step_logs_dir: String,
    summary_md: String,
    env_json: String,
    repro_lock: String,
    report_hash: String,
    violation_count: usize,
    outcome: String,
}

fn main() {
    match run() {
        Ok(exit_code) => {
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = env::args().collect();
    if let Some(payload) =
        maybe_handle_build_fingerprint_flag("franken_ambient_mock_guard", &args[1..])
    {
        println!("{payload}");
        return Ok(0);
    }
    let (out_dir, workspace_root) = match parse_args(&args[1..])? {
        CliAction::Help => {
            println!("{}", help_text());
            return Ok(0);
        }
        CliAction::Run {
            out_dir,
            workspace_root,
        } => (out_dir, workspace_root),
    };
    let workspace_root = resolve_workspace_root(workspace_root.as_deref())
        .map_err(|error| error.to_string())?
        .root;
    let command_lines =
        render_bundle_command_lines(&args, "franken_ambient_mock_guard", &workspace_root);

    let artifacts =
        write_ambient_mock_guard_bundle_in_root(&workspace_root, &out_dir, &command_lines)
            .map_err(|error| error.to_string())?;

    let report: AmbientMockGuardReport = serde_json::from_slice(
        &fs::read(&artifacts.report_path).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let output = CommandOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.to_string(),
        out_dir: artifacts.out_dir.display().to_string(),
        ambient_mock_guard_report: artifacts.report_path.display().to_string(),
        control_plane_mock_surface_migration_report: artifacts
            .migration_report_path
            .display()
            .to_string(),
        control_plane_mock_guard_regression_report: artifacts
            .regression_report_path
            .display()
            .to_string(),
        trace_ids: artifacts.trace_ids_path.display().to_string(),
        run_manifest: artifacts.run_manifest_path.display().to_string(),
        events_jsonl: artifacts.events_path.display().to_string(),
        commands_txt: artifacts.commands_path.display().to_string(),
        step_logs_dir: artifacts.step_logs_dir.display().to_string(),
        summary_md: artifacts.summary_path.display().to_string(),
        env_json: artifacts.env_path.display().to_string(),
        repro_lock: artifacts.repro_lock_path.display().to_string(),
        report_hash: artifacts.report_hash,
        violation_count: artifacts.violation_count,
        outcome: report.outcome.as_str().to_string(),
    };
    let rendered = serde_json::to_string_pretty(&output).map_err(|error| error.to_string())?;
    println!("{rendered}");

    Ok(ambient_mock_guard_exit_code(&report))
}

fn parse_args(args: &[String]) -> Result<CliAction, String> {
    if args.is_empty() {
        return Err(help_text());
    }

    let mut out_dir: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => return Ok(CliAction::Help),
            "--out-dir" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("--out-dir requires a path".to_string());
                };
                out_dir = Some(PathBuf::from(value));
                index += 2;
            }
            "--workspace-root" | "--scan-root" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("--workspace-root requires a path".to_string());
                };
                workspace_root = Some(PathBuf::from(value));
                index += 2;
            }
            other => {
                return Err(format!(
                    "unrecognized argument `{other}`\n\n{}",
                    help_text()
                ));
            }
        }
    }

    out_dir
        .map(|out_dir| CliAction::Run {
            out_dir,
            workspace_root,
        })
        .ok_or_else(|| format!("missing required --out-dir\n\n{}", help_text()))
}

fn help_text() -> String {
    "Usage: franken_ambient_mock_guard --out-dir <DIR> [--workspace-root <WORKSPACE_ROOT>]"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_workspace_root_flag() {
        let args = vec![
            "--out-dir".to_string(),
            "/tmp/out".to_string(),
            "--workspace-root".to_string(),
            "/tmp/workspace".to_string(),
        ];

        match parse_args(&args).expect("args should parse") {
            CliAction::Run {
                out_dir,
                workspace_root,
            } => {
                assert_eq!(out_dir, PathBuf::from("/tmp/out"));
                assert_eq!(workspace_root, Some(PathBuf::from("/tmp/workspace")));
            }
            CliAction::Help => panic!("expected run action"),
        }
    }

    #[test]
    fn parse_args_accepts_scan_root_legacy_alias() {
        let args = vec![
            "--out-dir".to_string(),
            "/tmp/out".to_string(),
            "--scan-root".to_string(),
            "/tmp/workspace".to_string(),
        ];

        match parse_args(&args).expect("args should parse") {
            CliAction::Run {
                out_dir,
                workspace_root,
            } => {
                assert_eq!(out_dir, PathBuf::from("/tmp/out"));
                assert_eq!(workspace_root, Some(PathBuf::from("/tmp/workspace")));
            }
            CliAction::Help => panic!("expected run action"),
        }
    }
}
