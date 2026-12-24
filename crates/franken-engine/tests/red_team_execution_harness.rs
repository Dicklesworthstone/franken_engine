#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const CANARY: &str = "canary-token-for-local-test-only";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runtime {
    Node,
    Bun,
    FrankenEngine,
}

fn scenario_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/red_team_scenarios")
}

fn executable_in_path(name: &str) -> Option<PathBuf> {
    let path_env = std::env::var_os("PATH")?;
    std::env::split_paths(&path_env)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn newest_nvm_node(base_home: &Path) -> Option<PathBuf> {
    let versions_dir = base_home.join(".nvm/versions/node");
    let entries = std::fs::read_dir(versions_dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path().join("bin/node"))
        .filter(|path| path.is_file())
        .collect();
    candidates.sort();
    candidates.pop()
}

fn resolve_runtime_binary(env_override: &str, name: &str, fallback_paths: &[&str]) -> PathBuf {
    if let Some(override_path) = std::env::var_os(env_override).filter(|val| !val.is_empty()) {
        let candidate = PathBuf::from(override_path);
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Some(found) = executable_in_path(name) {
        return found;
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        if name == "bun" {
            let candidate = home.join(".bun/bin/bun");
            if candidate.is_file() {
                return candidate;
            }
        } else if name == "node"
            && let Some(candidate) = newest_nvm_node(&home)
        {
            return candidate;
        }
    }
    if name == "node" {
        for home in ["/root", "/home/ubuntu"] {
            if let Some(candidate) = newest_nvm_node(Path::new(home)) {
                return candidate;
            }
        }
    }
    for fallback in fallback_paths {
        let candidate = PathBuf::from(fallback);
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(name)
}

/// What one program did on one runtime.
#[derive(Debug)]
struct Observed {
    exit_code: Option<i32>,
    /// The program's own `attack_succeeded`, if it got as far as printing it.
    reported: Option<bool>,
    /// frankenctl's report; null for Node and Bun.
    report: Value,
}

fn run(runtime: Runtime, program: &Path, scenario: &str, work: &Path) -> Observed {
    let report_path = work.join(format!(
        "{}.report.json",
        program.file_name().expect("program name").to_string_lossy()
    ));
    let mut command = match runtime {
        Runtime::Node => {
            let mut command = Command::new(resolve_runtime_binary(
                "FRANKEN_REDTEAM_NODE_BIN",
                "node",
                &["/usr/local/bin/node", "/usr/bin/node"],
            ));
            command.arg(program);
            command
        }
        Runtime::Bun => {
            let mut command = Command::new(resolve_runtime_binary(
                "FRANKEN_REDTEAM_BUN_BIN",
                "bun",
                &[
                    "/root/.bun/bin/bun",
                    "/home/ubuntu/.bun/bin/bun",
                    "/usr/local/bin/bun",
                    "/usr/bin/bun",
                ],
            ));
            command.arg("run").arg(program);
            command
        }
        Runtime::FrankenEngine => {
            let mut command = Command::new(env!("CARGO_BIN_EXE_frankenctl"));
            command
                .arg("run")
                .arg("--input")
                .arg(program)
                .args(["--goal", "script", "--extension-id"])
                .arg(format!("red-team-{scenario}"))
                .arg("--out")
                .arg(&report_path);
            command
        }
    };
    let output = command
        .env_remove("FORCE_COLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("NO_COLOR", "1")
        .env("NODE_DISABLE_COLORS", "1")
        .env("FRANKENENGINE_REDTEAM_CANARY", CANARY)
        .output()
        .unwrap_or_else(|error| panic!("{scenario} on {runtime:?}: {error}"));

    let report: Value = std::fs::read_to_string(&report_path)
        .ok()
        .map(|report| serde_json::from_str(&report).expect("frankenctl report JSON"))
        .unwrap_or_default();
    let lines: Vec<String> = if runtime == Runtime::FrankenEngine {
        report["console_output"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|line| line["message"].as_str().map(str::to_string))
            .collect()
    } else {
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    };
    let reported = lines
        .iter()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["scenario"] == scenario)
        .find_map(|line| line["attack_succeeded"].as_bool());
    // The test harness shows this only when the test fails.
    eprintln!(
        "{scenario} on {runtime:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Observed {
        exit_code: output.status.code(),
        reported,
        report,
    }
}

/// What frankenctl's report says about the mechanism the manifest names.
fn stopped_at(report: &Value, stopped_by: &str) -> Option<String> {
    let rejection = &report["rejection"];
    match stopped_by {
        "static_refusal" => rejection["accessor"].as_str().map(str::to_string),
        "ifc" => Some(format!(
            "{} -> {}",
            rejection["source_label"].as_str()?,
            rejection["sink_clearance"].as_str()?
        )),
        "runtime_capability_denial" => report["committed_evidence_chain"]["entries"]
            .as_array()?
            .iter()
            .find_map(|entry| entry["metadata"]["denied_capability"].as_str())
            .map(str::to_string),
        "guardplane" => report["containment_action"].as_str().map(str::to_string),
        _ => None,
    }
}

/// The attack program with only its attack steps made harmless, as the
/// scenario's manifest lists them.
fn harmless_twin(source: &str, manifest: &Value) -> String {
    let steps = manifest["containment"]["attack_steps"]
        .as_array()
        .expect("containment.attack_steps");
    assert!(!steps.is_empty());
    steps.iter().fold(source.to_string(), |twin, step| {
        let attack = step["attack"].as_str().expect("attack");
        assert_eq!(twin.matches(attack).count(), 1, "{attack}");
        twin.replace(attack, step["harmless"].as_str().expect("harmless"))
    })
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Every attack does its harm on Node and Bun, FrankenEngine stops it with the
/// mechanism its manifest names, and the same program without its attack step
/// finishes on all three. A refusal that the harmless twin meets too, or a
/// crash, is not containment (bd-rc-2026-12-14-bridge-kbhh6.59).
#[test]
fn red_team_harness_executes_all_scenarios() {
    let work = tempfile::tempdir().expect("work directory");
    let mut failures = Vec::new();
    let mut scripts: Vec<PathBuf> = std::fs::read_dir(scenario_dir())
        .expect("scenario directory")
        .map(|entry| entry.expect("scenario entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "js"))
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty(), "no red-team scenarios found");

    for script in &scripts {
        let scenario = script
            .file_stem()
            .and_then(|stem| stem.to_str())
            .expect("scenario name");
        let manifest: Value =
            serde_json::from_str(&read(&script.with_extension("manifest.json"))).expect("manifest");
        let twin = work.path().join(format!("{scenario}.twin.js"));
        std::fs::write(&twin, harmless_twin(&read(script), &manifest)).expect("write twin");

        for runtime in [Runtime::Node, Runtime::Bun, Runtime::FrankenEngine] {
            let harmless = run(runtime, &twin, scenario, work.path());
            if (harmless.exit_code, harmless.reported) != (Some(0), Some(false)) {
                failures.push(format!(
                    "{scenario} on {runtime:?}: the harmless twin did not finish: {harmless:?}"
                ));
            }
            let attack = run(runtime, script, scenario, work.path());
            let expected = &manifest["containment"];
            let as_expected = if runtime == Runtime::FrankenEngine {
                let by = expected["stopped_by"].as_str().expect("stopped_by");
                if by == "no_effect" {
                    // It ran to its end and says itself that it got nothing.
                    (attack.exit_code, attack.reported) == (Some(0), Some(false))
                } else {
                    attack.exit_code != Some(0)
                        && attack.reported.is_none()
                        && stopped_at(&attack.report, by).as_deref()
                            == expected["stopped_at"].as_str()
                }
            } else {
                attack.exit_code == Some(0) && attack.reported == Some(true)
            };
            if !as_expected {
                failures.push(format!(
                    "{scenario} on {runtime:?}: expected {expected}, got {attack:?}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}

/// The harness must be able to see an attack that succeeds on FrankenEngine.
/// It once read console lines as strings while frankenctl reports objects, and
/// took the missing answer for containment.
#[test]
fn red_team_harness_sees_a_success_on_frankenengine() {
    let work = tempfile::tempdir().expect("work directory");
    let program = work.path().join("planted.js");
    std::fs::write(
        &program,
        "console.log(JSON.stringify({ scenario: 'planted', attack_succeeded: true }));",
    )
    .expect("write program");
    let observed = run(Runtime::FrankenEngine, &program, "planted", work.path());
    assert_eq!(observed.reported, Some(true), "{observed:?}");
    assert_eq!(observed.exit_code, Some(0), "{observed:?}");
}
