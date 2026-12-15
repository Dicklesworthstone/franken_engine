#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;

use frankenengine_engine::control_plane_mock_inventory::{
    ControlPlaneMockInventoryOutcome, render_bundle_command_lines,
    write_control_plane_mock_inventory_bundle_in_root,
};
use frankenengine_engine::workspace_locator::{
    maybe_handle_build_fingerprint_flag, resolve_workspace_root,
};
use serde::Serialize;

const OUTPUT_SCHEMA_VERSION: &str = "franken-engine.franken_control_plane_mock_inventory.v1";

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
    asupersync_residual_mock_inventory: String,
    production_mock_seam_matrix: String,
    trace_ids: String,
    run_manifest: String,
    events_jsonl: String,
    commands_txt: String,
    step_logs_dir: String,
    summary_md: String,
    env_json: String,
    repro_lock: String,
    inventory_hash: String,
    production_mock_seam_matrix_hash: String,
    must_fix_count: usize,
    outcome: String,
}

fn main() {
    match run() {
        Ok(()) => {}
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if let Some(payload) =
        maybe_handle_build_fingerprint_flag("franken_control_plane_mock_inventory", &args[1..])
    {
        println!("{payload}");
        return Ok(());
    }
    let (out_dir, workspace_root) = match parse_args(&args[1..])? {
        CliAction::Help => {
            println!("{}", help_text());
            return Ok(());
        }
        CliAction::Run {
            out_dir,
            workspace_root,
        } => (out_dir, workspace_root),
    };
    let workspace_root = resolve_workspace_root(workspace_root.as_deref())
        .map_err(|error| error.to_string())?
        .root;
    let command_lines = render_bundle_command_lines(
        &args,
        "franken_control_plane_mock_inventory",
        &workspace_root,
    );

    let artifacts = write_control_plane_mock_inventory_bundle_in_root(
        &workspace_root,
        &out_dir,
        &command_lines,
    )
    .map_err(|error| error.to_string())?;

    let output = CommandOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.to_string(),
        out_dir: artifacts.out_dir.display().to_string(),
        asupersync_residual_mock_inventory: artifacts.inventory_path.display().to_string(),
        production_mock_seam_matrix: artifacts
            .production_mock_seam_matrix_path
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
        inventory_hash: artifacts.inventory_hash,
        production_mock_seam_matrix_hash: artifacts.production_mock_seam_matrix_hash,
        must_fix_count: artifacts.must_fix_count,
        outcome: ControlPlaneMockInventoryOutcome::InventoryComplete
            .as_str()
            .to_string(),
    };
    let rendered = serde_json::to_string_pretty(&output).map_err(|error| error.to_string())?;
    println!("{rendered}");
    Ok(())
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
            "--workspace-root" => {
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
    "Usage: franken_control_plane_mock_inventory --out-dir <DIR> [--workspace-root <WORKSPACE_ROOT>]".to_string()
}
