//! `constants`, `dns`, `http2`, `v8`, `worker_threads` and `cluster` as modules
//! that a program can load (bd-c7uks), and all of `module` (bd-9qapu). Packages
//! such as `graceful-fs`, `koa`, `axios`, `pino` and `@babel/core` load them on
//! their way and used to stop there.
//!
//! `fixtures/core_modules/*.cjs` use what each module answers here, and
//! `*.node.txt` is what Node v26.15.1 prints for the same files. The rest,
//! which needs threads, V8, HTTP/2 or a name lookup, must say so when it is
//! called and not before.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{name}_{}_{nonce}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(input: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["run", "--extension-id", "core-modules", "--input"])
        .arg(input)
        .args(["--node-builtins", "node26"])
        .args(["--instruction-budget", "50000000"])
        .args(flags)
        .output()
        .expect("frankenctl starts")
}

fn printed(output: &Output, name: &str) -> String {
    assert!(
        output.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the report is JSON");
    // The report of `agent-sandbox` has the run's content inside its replay.
    let run = report
        .pointer("/replay/replay_input/unsigned_execution_content")
        .unwrap_or(&report);
    run["console_output"]
        .as_array()
        .expect("console output")
        .iter()
        .map(|entry| entry["message"].as_str().expect("a message"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Writes the files, runs the first one and returns what it printed.
fn prints(files: &[(&str, &str)], flags: &[&str]) -> String {
    let dir = temp_dir("fe_core_modules");
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("program file");
    }
    let root = dir.to_str().expect("a UTF-8 path");
    let mut all = vec!["--module-root", root];
    all.extend_from_slice(flags);
    printed(&run(&dir.join(files[0].0), &all), files[0].1)
}

fn matches_node(name: &str) {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/core_modules");
    let node =
        std::fs::read_to_string(fixtures.join(format!("{name}.node.txt"))).expect("Node's text");
    let engine = printed(&run(&fixtures.join(format!("{name}.cjs")), &[]), name);
    let (node, engine): (Vec<_>, Vec<_>) = (node.lines().collect(), engine.lines().collect());
    let different: Vec<String> = (0..node.len().max(engine.len()))
        .filter(|&line| node.get(line) != engine.get(line))
        .map(|line| {
            format!(
                "{}: Node {:?}, engine {:?}",
                line + 1,
                node.get(line),
                engine.get(line)
            )
        })
        .collect();
    assert!(
        !node.is_empty() && different.is_empty(),
        "{name}: {} of {} lines\n{}",
        different.len(),
        node.len(),
        different.join("\n")
    );
}

#[test]
fn constants_are_those_of_node() {
    matches_node("constants");
}

#[test]
fn dns_answers_addresses_and_checks_arguments_like_node() {
    matches_node("dns");
}

#[test]
fn http2_has_the_tables_and_settings_of_node() {
    matches_node("http2");
}

#[test]
fn v8_answers_what_needs_no_v8() {
    matches_node("v8");
}

#[test]
fn ports_and_broadcast_channels_work_on_one_thread() {
    matches_node("worker_threads");
}

#[test]
fn module_lists_the_core_modules_of_node() {
    matches_node("module");
}

/// Node 22 leaves out the names that need the prefix, Node 24 lists them, and
/// Node 26 has no `_stream_*` files any more.
#[test]
fn the_list_of_core_modules_follows_the_selected_release() {
    let program = "import { builtinModules as all, isBuiltin } from 'module';\n\
        console.log(all.length, all.includes('_stream_wrap'), all.includes('node:test'), \
        all.includes('node:ffi'), isBuiltin('node:test'), isBuiltin('test'));";
    for (release, expected) in [
        ("node22", "68 true false false true false"),
        ("node24", "72 true true false true false"),
        ("node26", "67 false true true true false"),
    ] {
        let dir = temp_dir("fe_core_module_names");
        std::fs::write(dir.join("main.mjs"), program).expect("program file");
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["run", "--extension-id", "core-modules", "--input"])
            .arg(dir.join("main.mjs"))
            .arg("--module-root")
            .arg(&dir)
            .args(["--node-builtins", release])
            .output()
            .expect("frankenctl starts");
        assert_eq!(printed(&output, release), expected, "{release}");
    }
}

const MODULES: [&str; 8] = [
    "constants",
    "dns",
    "dns/promises",
    "http2",
    "module",
    "v8",
    "worker_threads",
    "cluster",
];

#[test]
fn every_way_to_load_a_module_gives_the_same_object() {
    for module in MODULES {
        let kind = if module == "module" {
            "function"
        } else {
            "object"
        };
        let commonjs = format!(
            "const literal = require('{module}'); const load = require;\n\
             const same = [literal === require('node:{module}'), literal === load('{module}'), literal === require('./child.cjs')];\n\
             import('{module}').then((namespace) => console.log(typeof literal, same.join(), namespace.default === literal));"
        );
        let child = format!("module.exports = require('node:{module}');");
        let files = [
            ("main.cjs", commonjs.as_str()),
            ("child.cjs", child.as_str()),
        ];
        assert_eq!(
            prints(&files, &[]),
            format!("{kind} true,true,true true"),
            "{module}"
        );

        // Every named export is one, and no enumerable property lacks a name.
        let esm = format!(
            "import module, * as namespace from 'node:{module}';\n\
             const names = Object.keys(namespace).filter((name) => name !== 'default');\n\
             const missing = Object.keys(module).filter((name) => !names.includes(name) && !name.startsWith('_'));\n\
             console.log(names.length > 5, names.filter((name) => namespace[name] !== module[name] || !(name in module)).join(), missing.join());"
        );
        assert_eq!(prints(&[("main.mjs", &esm)], &[]), "true  ", "{module}");
    }
}

/// Loading is not enough: what cannot work must fail where it is used, with
/// an error that a program can catch.
#[test]
fn what_the_engine_lacks_fails_when_it_is_called() {
    let program = r#"
const failure = (use) => { try { use(); return 'nothing thrown'; } catch (e) { return `${e.name} ${e.code}`; } };
const dns = require('dns'), http2 = require('http2'), v8 = require('v8');
const { Worker } = require('worker_threads');
console.log(failure(() => new Worker('./child.cjs')));
console.log(failure(() => http2.connect('http://localhost')));
console.log(failure(() => http2.createServer()));
console.log(failure(() => v8.serialize({})));
console.log(failure(() => v8.getHeapStatistics()));
const Module = require('module');
console.log(failure(() => new Module('x')._compile('1', 'x')));
console.log(failure(() => Module._load('./child.cjs')));
console.log(failure(() => Module.registerHooks({})));
console.log(failure(() => Module._extensions['.js'](module, 'x')));
dns.lookup('example.com', (e, address) => console.log('lookup', e.code, e.syscall, e.hostname, address));
dns.promises.resolve4('example.com').catch((e) => console.log('resolve4', e.code, e.syscall, e.hostname));
dns.lookup('localhost', (e, address, family) => console.log('localhost', e, address, family));
"#;
    let mut lines: Vec<String> = prints(&[("main.cjs", program)], &[])
        .lines()
        .map(str::to_string)
        .collect();
    let questions = lines.split_off(9);
    for line in &lines {
        assert!(
            line.starts_with("Error ERR_") || line.starts_with("TypeError ERR_"),
            "{line}"
        );
    }
    for expected in [
        "lookup ENOTIMP getaddrinfo example.com undefined",
        "resolve4 ENOTIMP queryA example.com",
        "localhost null 127.0.0.1 4",
    ] {
        assert!(
            questions.iter().any(|line| line == expected),
            "{questions:?}"
        );
    }
    assert_eq!(questions.len(), 3, "{questions:?}");
}

/// The value of an environment variable that the operator calls a credential
/// must not reach the console through one of these modules. The same programs
/// print a text that is not protected.
#[test]
fn a_protected_value_stays_protected_on_its_way_through() {
    const WAYS: [(&str, &str); 6] = [
        (
            "port",
            "const { port1, port2 } = new (require('worker_threads').MessageChannel)();\n\
             port2.on('message', (m) => { console.log(m.text); port2.close(); }); port1.postMessage({ text });",
        ),
        (
            "received from a port",
            "const w = require('worker_threads'), c = new w.MessageChannel();\n\
             c.port1.postMessage([text]); console.log(w.receiveMessageOnPort(c.port2).message[0]);",
        ),
        (
            "broadcast",
            "const { BroadcastChannel } = require('worker_threads');\n\
             const a = new BroadcastChannel('n'), b = new BroadcastChannel('n');\n\
             b.onmessage = (e) => { console.log(e.data); a.close(); b.close(); }; a.postMessage(text);",
        ),
        (
            "environment data",
            "const w = require('worker_threads'); w.setEnvironmentData('k', text); console.log(w.getEnvironmentData('k'));",
        ),
        (
            "lookup",
            "require('dns').lookup(text, (e, address) => console.log(address));",
        ),
        (
            "awaited lookup",
            "require('dns').promises.lookup(text).then((found) => console.log(found.address));",
        ),
    ];
    let dir = temp_dir("fe_core_module_labels");
    let manifest = dir.join("manifest.json");
    let grants = ["builtin", "console", "module_load", "timer", "env_read"]
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
    let policy = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "core-modules",
        "tool_grants": grants,
        "environment": {"ADDRESS": "10.47.11.3"},
        "metadata": {"ifc.file_read_class": "credential"},
    });
    std::fs::write(&manifest, policy.to_string()).expect("manifest");
    for (name, way) in WAYS {
        for (value, protected) in [("process.env.ADDRESS", true), ("'10.47.11.3'", false)] {
            let program = dir.join("program.js");
            std::fs::write(&program, format!("const text = {value};\n{way}")).expect("program");
            let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
                .arg("agent-sandbox")
                .arg("--manifest")
                .arg(&manifest)
                .arg("--input")
                .arg(&program)
                .output()
                .expect("frankenctl starts");
            let error = String::from_utf8_lossy(&output.stderr);
            if protected {
                assert_eq!(output.status.code(), Some(2), "{name}: {error}");
                assert!(
                    error.contains("capability denied: console:log:confidentiality"),
                    "{name}: {error}"
                );
                assert!(!error.contains("10.47"), "{name}: {error}");
            } else {
                assert_eq!(printed(&output, name), "10.47.11.3", "{name}");
            }
        }
    }
}
