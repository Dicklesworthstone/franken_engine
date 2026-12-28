//! bd-9vouw.419: `frankenctl run` without --goal runs a `.js` entry whose
//! nearest package.json says `"type": "module"` as an ES module, as Node
//! does. It ran such an entry as a script, which stopped at its first
//! `import` ("import declarations are only valid in module goal").
//!
//! The expected line is Node v22.2.0's for the same package.

use std::process::Command;

#[path = "support/persistent_scratch_dir.rs"]
mod persistent_scratch_dir;

fn cli(args: &[&str]) -> serde_json::Value {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(args)
        .output()
        .expect("frankenctl should execute");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("CLI JSON")
}

#[test]
fn untyped_entry_and_dependencies_agree_on_wrapper_bindings_bd_9vouw_541() {
    let root = persistent_scratch_dir::ScratchDir::new("bd_9vouw_541");
    let dir = root.path();
    for (name, source) in [
        ("package.json", "{}"),
        (
            "child.js",
            "let require = 4; console.log(this === undefined, require);",
        ),
        ("parent.cjs", "require('./child.js');"),
        ("parent.mjs", "import './child.js';"),
        (
            "child.ts",
            "const require: number = 4; console.log(this === undefined, require);",
        ),
        (
            "agent.json",
            r#"{
            "schema_version":"franken-engine.agent-sandbox-manifest.v1",
            "agent_id":"entry-goals",
            "tool_grants":[
                {"tool_name":"builtins","capability_tag":"builtin"},
                {"tool_name":"modules","capability_tag":"module_load"}
            ]
        }"#,
        ),
    ] {
        std::fs::write(dir.join(name), source).expect("fixture");
    }
    for name in ["child.js", "child.ts", "parent.cjs", "parent.mjs"] {
        let path = dir.join(name);
        let report = cli(&[
            "run",
            "--input",
            path.to_str().unwrap(),
            "--extension-id",
            "entry-goals",
        ]);
        assert_eq!(report["console_output"][0]["message"], "true 4", "{name}");
    }
    let child = dir.join("child.js");
    let input = child.to_str().unwrap();
    let check = cli(&["check", input, "--format", "json"]);
    assert_eq!(check["parse_goal"], "module");
    assert_eq!(check["analyzable"], true);
    let compile = cli(&[
        "compile",
        "--input",
        input,
        "--out",
        dir.join("ir.json").to_str().unwrap(),
    ]);
    assert_eq!(compile["parse_goal"], "module");
    let sandbox = cli(&[
        "agent-sandbox",
        "--input",
        input,
        "--manifest",
        dir.join("agent.json").to_str().unwrap(),
    ]);
    assert_eq!(sandbox["replay"]["parse_goal"], "module");
    assert_eq!(sandbox["replay"]["console_output"][0]["message"], "true 4");
    let script = cli(&[
        "run",
        "--input",
        input,
        "--extension-id",
        "entry-goals",
        "--goal",
        "script",
    ]);
    assert_eq!(script["parse_goal"], "script");
    assert_eq!(script["console_output"][0]["message"], "false 4");
}

#[test]
fn a_js_entry_of_a_module_package_runs_as_an_es_module() {
    let root = persistent_scratch_dir::ScratchDir::new("bd_9vouw_419");
    let package = root.path().join("esm-app");
    std::fs::create_dir_all(&package).expect("create package");
    std::fs::write(
        package.join("package.json"),
        "{\"name\": \"esm-app\", \"type\": \"module\"}\n",
    )
    .expect("write package.json");
    std::fs::write(
        package.join("index.js"),
        "import { greet } from './lib.js';\nconsole.log(greet('esm'), typeof require);\n",
    )
    .expect("write index.js");
    std::fs::write(
        package.join("lib.js"),
        "export function greet(name) { return 'hello ' + name; }\n",
    )
    .expect("write lib.js");
    let report = root.path().join("report.json");
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            package.join("index.js").to_str().expect("utf8 path"),
            "--extension-id",
            "package-type",
            "--out",
            report.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("frankenctl should execute");
    assert!(
        output.status.success(),
        "frankenctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("read report")).expect("json");
    let lines: Vec<&str> = report["console_output"]
        .as_array()
        .expect("console_output")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(lines, ["hello esm undefined"]);
}
