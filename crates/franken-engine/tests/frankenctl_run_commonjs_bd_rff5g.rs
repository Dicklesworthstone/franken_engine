#![forbid(unsafe_code)]

//! `frankenctl run --goal commonjs` (bd-rff5g): the entry runs as a CommonJS
//! module, as Node runs a `.js` entry outside a "type": "module" package, so
//! a program can require its sibling files. The orchestrator gained the
//! `commonjs_entry` opt-in on 2026-09-26; the CLI never set it, so every
//! relative `require` in a `frankenctl run` entry was refused at lowering.
//!
//! Expected lines are Node v22.2.0's output for the same file trees.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("{name}_{}_{nonce}", std::process::id()));
    fs::create_dir_all(&path).expect("temp dir");
    path
}

fn frankenctl(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(args)
        .output()
        .expect("frankenctl should execute")
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("utf8 path")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn console_messages(report: &Path) -> Vec<String> {
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(report).expect("read report")).expect("report json");
    report["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| entry["message"].as_str().map(str::to_string))
        .collect()
}

/// app.js requires lib/math.js (which requires lib/c.js) and lib/a.js, which
/// requires lib/b.js, which requires a.js back while it is still loading.
fn write_project(root: &Path) {
    fs::create_dir_all(root.join("lib")).expect("lib dir");
    fs::create_dir_all(root.join("src")).expect("src dir");
    fs::write(
        root.join("app.js"),
        "const math = require('./lib/math');\n\
         const a = require('./lib/a');\n\
         console.log(math.add(2, 3), typeof __dirname, typeof __filename, require.main === module);\n\
         console.log(a.loaded, a.fromB);\n\
         module.exports = { ok: true };\n\
         console.log(JSON.stringify(module.exports), this === module.exports);\n",
    )
    .expect("app.js");
    fs::write(
        root.join("lib").join("math.js"),
        "const c = require('./c');\nmodule.exports = { add: (x, y) => x + y + c.zero };\n",
    )
    .expect("math.js");
    fs::write(root.join("lib").join("c.js"), "exports.zero = 0;\n").expect("c.js");
    fs::write(
        root.join("lib").join("a.js"),
        "exports.loaded = false;\n\
         const b = require('./b');\n\
         exports.loaded = true;\n\
         module.exports.fromB = b.sawA;\n",
    )
    .expect("a.js");
    fs::write(
        root.join("lib").join("b.js"),
        "const a = require('./a');\nexports.sawA = a.loaded;\n",
    )
    .expect("b.js");
    fs::write(
        root.join("src").join("main.js"),
        "const math = require('../lib/math');\nconsole.log(math.add(20, 22));\n",
    )
    .expect("main.js");
}

#[test]
fn commonjs_entry_requires_sibling_files_and_replays_strictly_bd_rff5g() {
    let root = temp_dir("fe_run_cjs");
    write_project(&root);
    let report = root.join("app.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&root.join("app.js")),
        "--extension-id",
        "cjs-ext",
        "--goal",
        "commonjs",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        stderr_of(&output)
    );
    assert_eq!(
        console_messages(&report),
        ["5 string string true", "true false", "{\"ok\":true} false"]
    );

    let replay = frankenctl(&[
        "replay",
        "run",
        "--trace",
        utf8(&report),
        "--mode",
        "strict",
        "--out",
        utf8(&root.join("app.replay.json")),
    ]);
    assert!(
        replay.status.success(),
        "strict replay of a CommonJS run failed: {}",
        stderr_of(&replay)
    );
}

/// `frankenctl run ... -- <argument>...` and the same for agent-sandbox. The
/// second program prints what Node v26.15.1 prints for these arguments.
#[test]
fn a_program_finds_its_arguments_in_process_argv_bd_8txao() {
    let root = temp_dir("fe_run_arguments");
    let entry = root.join("greet.js");
    fs::write(
        &entry,
        "const options = { name: { type: 'string' }, help: { type: 'boolean' } };\n\
         const { values, positionals } = require('util').parseArgs({ options, allowPositionals: true });\n\
         console.log(JSON.stringify(process.argv.slice(2)), process.argv[1] === __filename);\n\
         console.log(values.name, values.help, positionals.join(), require('process').argv === process.argv);\n",
    )
    .expect("greet.js");
    let manifest = root.join("manifest.json");
    let grants = ["builtin", "console", "module_load"]
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
    let policy = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "greet",
        "tool_grants": grants,
    });
    fs::write(&manifest, policy.to_string()).expect("manifest");
    let report = root.join("report.json");
    let run = ["run", "--extension-id", "greet"];
    let sandbox = ["agent-sandbox", "--manifest", utf8(&manifest)];
    let files = ["--input", utf8(&entry), "--out", utf8(&report)];
    let arguments = ["--", "--name", "Ada", "--help", "--", "--out"];
    for command in [&run[..], &sandbox[..]] {
        let output = frankenctl(&[command, &files, &arguments].concat());
        assert!(output.status.success(), "{}", stderr_of(&output));
        let printed = String::from_utf8_lossy(&output.stdout).into_owned()
            + &fs::read_to_string(&report).expect("report");
        for line in [
            r#"[\"--name\",\"Ada\",\"--help\",\"--\",\"--out\"] true"#,
            "Ada true --out true",
        ] {
            assert!(printed.contains(line), "{line} not in {printed}");
        }

        // The arguments are part of what replay repeats.
        let replay = ["replay", "run", "--mode", "strict", "--trace"];
        let output = frankenctl(&[&replay[..], &[utf8(&report)]].concat());
        assert!(output.status.success(), "{}", stderr_of(&output));
        let changed = root.join("changed.json");
        let recorded: serde_json::Value =
            serde_json::from_slice(&fs::read(&report).expect("report")).expect("report json");
        let recorded = recorded.to_string();
        assert!(recorded.contains(r#""--name","Ada""#), "{recorded}");
        fs::write(
            &changed,
            recorded.replace(r#""--name","Ada""#, r#""--name","Eve""#),
        )
        .expect("changed report");
        let output = frankenctl(&[&replay[..], &[utf8(&changed)]].concat());
        assert!(!output.status.success(), "a changed argument was accepted");

        // Without `--` there are none, as in Node.
        let output = frankenctl(&[command, &files].concat());
        assert!(output.status.success(), "{}", stderr_of(&output));
        let printed = String::from_utf8_lossy(&output.stdout).into_owned()
            + &fs::read_to_string(&report).expect("report");
        for line in [r#""[] true""#, "undefined undefined  true"] {
            assert!(printed.contains(line), "{line} not in {printed}");
        }
    }

    // An ES module reaches them through imports.
    let module = root.join("greet.mjs");
    let imports = [
        "import { argv } from 'node:process'; console.log(argv.slice(2).join());",
        "import process from 'process'; console.log(process.argv.slice(2).join());",
    ];
    for source in imports {
        fs::write(&module, source).expect("greet.mjs");
        let files = ["--input", utf8(&module), "--out", utf8(&report)];
        let output = frankenctl(&[&run[..], &files, &["--", "a", "b"]].concat());
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(console_messages(&report), ["a,b"], "{source}");
        let output = frankenctl(&[&run[..], &files].concat());
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(console_messages(&report), [""], "{source}");
    }
}

/// What Node 26 prints for `PLAIN_PROCESS` when it is started without any
/// environment variable.
const PLAIN_PROCESS_IN_NODE: [&str; 23] = [
    "typeof object object",
    "kept function",
    "taken apart object,true,v",
    "computed string,object,undefined",
    "one object true,true,true,true,true",
    "on the global object true,true,false",
    "tag [object process]",
    "debug undefined",
    "is node true",
    "react true",
    "other hosts undefined,undefined,undefined,undefined,,false",
    "Deno.version ReferenceError Deno is not defined",
    "names ",
    "unset ,false,",
    "assigned 1,MADE,true,1",
    "removed ,",
    "listeners 0,function",
    "arguments 2,true,",
    "hidden by a local name mine",
    "hidden by a parameter 7",
    "replaced mine,mine,true,true",
    "tick",
    "exits 0",
];

const PLAIN_PROCESS: &str = r#"
const show = (name, use) => { let r; try { r = use(); } catch (e) { r = e.name + ' ' + e.message; } console.log(name, String(r)); };
show('typeof', () => typeof process + ' ' + (() => typeof process)());
show('kept', () => { const p = process; return typeof p.nextTick; });
show('taken apart', () => { const { env, argv, version } = process; return [typeof env, Array.isArray(argv), version[0]]; });
show('computed', () => ['platform', 'versions', 'nothing'].map((k) => typeof process[k]));
show('one object', () => [require('process'), require('node:process'), globalThis.process, global.process, Reflect.get(globalThis, 'process')].map((p) => p === process));
show('on the global object', () => ['process' in globalThis, Object.hasOwn(globalThis, 'process'), Object.keys(globalThis).includes('process')]);
show('tag', () => Object.prototype.toString.call(process));
show('debug', () => typeof process === 'undefined' || process.type === 'renderer' || process.browser === true || process.__nwjs);
show('is node', () => !!(process.versions && process.versions.node) && process.release.name === 'node');
show('react', () => typeof process === 'object' && typeof process.emit === 'function');
show('other hosts', () => [typeof Deno, typeof Bun, typeof XMLHttpRequest, typeof importScripts, globalThis.Deno, 'Deno' in globalThis]);
show('Deno.version', () => Deno.version);
show('names', () => Object.keys(process.env).filter((key) => /^debug_/i.test(key)));
show('unset', () => [process.env.FORCE_COLOR, 'FORCE_COLOR' in process.env, process.env.NODE_ENV]);
show('assigned', () => { process.env.MADE = 1; return [process.env.MADE, Object.keys(process.env), 'MADE' in process.env, require('./other')()]; });
show('removed', () => { delete process.env.MADE; return [process.env.MADE, Object.keys(process.env)]; });
show('listeners', () => [process.listenerCount('exit'), typeof process.once('exit', () => console.log('exits', process.exitCode)).on]);
show('arguments', () => [process.argv.length, process.argv[1] === __filename, process.argv.slice(2)]);
show('hidden by a local name', () => { const process = { env: { A: 'mine' } }; return process.env.A; });
show('hidden by a parameter', () => ((process) => process)(7));
show('replaced', () => { const real = process; globalThis.process = { env: 'mine' }; const seen = [process.env, globalThis.process.env, require('process') === real]; globalThis.process = real; return [seen, process === real]; });
process.nextTick(() => console.log('tick'));
process.exitCode = 0;
"#;

/// A program that names `process` finds the object of `require('process')`,
/// and names of other hosts are not defined. Packages ask for both while they
/// load, to find out where they run.
#[test]
fn plain_process_is_the_process_module_bd_8z81b() {
    let printed = run_tree(
        "fe_run_plain_process",
        &[
            ("app.js", PLAIN_PROCESS),
            ("other.js", "module.exports = () => process.env.MADE;"),
        ],
    );
    assert_eq!(printed, PLAIN_PROCESS_IN_NODE);
}

/// `run` gives a program the variables of `--env` and nothing of the shell
/// that started it.
#[test]
fn run_supplies_only_the_variables_it_is_given_bd_8z81b() {
    let root = temp_dir("fe_run_environment");
    let entry = root.join("serve.js");
    let report = root.join("report.json");
    fs::write(
        &entry,
        "console.log(Object.keys(process.env).join(), process.env.PORT, process.env.EMPTY === '', process.env.FE_SHELL);\n\
         const all = { ...process.env }; for (const name in process.env) console.log(name, all[name], name in process.env);\n\
         console.log(process.pid, process.env.HOME, process.env.USER);\n",
    )
    .expect("serve.js");
    let run = |more: &[&str]| {
        let files = ["--input", utf8(&entry), "--out", utf8(&report)];
        Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args([&["run", "--extension-id", "serve"], &files[..], more].concat())
            .env("FE_SHELL", "of-the-shell")
            .output()
            .expect("frankenctl should execute")
    };
    let replay = ["replay", "run", "--mode", "strict", "--trace"];

    let output = run(&[]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [" undefined false undefined", "1 undefined undefined"]
    );
    let output = frankenctl(&[&replay[..], &[utf8(&report)]].concat());
    assert!(output.status.success(), "{}", stderr_of(&output));

    let output = run(&[
        "--env",
        "PORT=80=80",
        "--env",
        "EMPTY=",
        "--env",
        "FE_SHELL",
    ]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [
            "EMPTY,FE_SHELL,PORT 80=80 true of-the-shell",
            "EMPTY  true",
            "FE_SHELL of-the-shell true",
            "PORT 80=80 true",
            "1 undefined undefined",
        ]
    );
    let output = frankenctl(&[&replay[..], &[utf8(&report)]].concat());
    assert!(output.status.success(), "{}", stderr_of(&output));

    for (arguments, message) in [
        (&["--env", "A=1", "--env", "A=2"][..], "--env gives A twice"),
        (
            &["--env", "FE_NOT_SET_ANYWHERE"][..],
            "--env FE_NOT_SET_ANYWHERE: ",
        ),
    ] {
        let output = run(arguments);
        assert!(!output.status.success(), "{arguments:?}");
        assert!(stderr_of(&output).contains(message), "{arguments:?}");
    }

    // A sandbox needs a grant for the environment, and `process` alone none.
    let manifest = root.join("manifest.json");
    let grants = ["builtin", "console", "module_load"]
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
    let policy = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "serve",
        "tool_grants": grants,
    });
    fs::write(&manifest, policy.to_string()).expect("manifest");
    let program = root.join("probe.js");
    let sandbox = |source: &str| {
        fs::write(&program, source).expect("probe.js");
        let files = ["--manifest", utf8(&manifest), "--input", utf8(&program)];
        frankenctl(&[&["agent-sandbox"], &files[..]].concat())
    };
    let output = sandbox(
        "const p = process; console.log(typeof p.on, p.env.NODE_ENV);\n\
         try { Object.keys(p.env); } catch (e) { console.log(e.code); }",
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    for line in ["function undefined", "ERR_ACCESS_DENIED"] {
        assert!(text.contains(line), "{line} not in {text}");
    }
    let output = sandbox("console.log(process.env.HOME);");
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    let error = stderr_of(&output);
    assert!(
        error.contains("env_read") && error.contains("`environment`"),
        "{error}"
    );
}

/// `process.env` in a sandbox holds what the manifest lists, as ordinary data,
/// and nothing of the environment that `frankenctl` runs in.
#[test]
fn a_sandboxed_program_finds_the_environment_of_its_manifest_bd_8txao() {
    let root = temp_dir("fe_sandbox_environment");
    let manifest = root.join("manifest.json");
    let program = root.join("serve.js");
    let run = |source: &str, change: fn(&mut serde_json::Value)| {
        fs::write(&program, source).expect("serve.js");
        let grants = ["builtin", "console", "module_load", "env_read", "network"]
            .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
        let mut policy = serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "serve",
            "tool_grants": grants,
            "network_allowlist": ["127.0.0.1:2"],
            "environment": {"PORT": "8080", "NODE_ENV": "production", "EMPTY": ""},
        });
        change(&mut policy);
        fs::write(&manifest, policy.to_string()).expect("manifest");
        frankenctl(&[
            "agent-sandbox",
            "--manifest",
            utf8(&manifest),
            "--input",
            utf8(&program),
        ])
    };

    let source = "const port = process.env.PORT || 3000;\n\
         console.log('port', port, process.env.NODE_ENV, process.env.HOME, process.env.EMPTY === '');\n\
         if (process.env.NODE_ENV === 'production') console.log('quiet');\n\
         const { env } = require('process');\n\
         const names = ['PORT', 'PATH'];\n\
         console.log('PORT' in process.env, names.map((name) => env[name]).join());\n\
         function inner() { return process.env.PORT; }\n\
         console.log(inner());\n";
    let output = run(source, |_| {});
    assert!(output.status.success(), "{}", stderr_of(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    let printed: Vec<&str> = report["replay"]["replay_input"]["execution"]["console_output"]
        .as_array()
        .or_else(|| report["replay"]["console_output"].as_array())
        .expect("console output")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(
        printed,
        [
            "port 8080 production undefined true",
            "quiet",
            "true 8080,",
            "8080",
        ]
    );
    let saved = root.join("report.json");
    fs::write(&saved, &output.stdout).expect("report.json");
    let replay = ["replay", "run", "--mode", "strict", "--trace", utf8(&saved)];
    let output = frankenctl(&replay);
    assert!(output.status.success(), "{}", stderr_of(&output));

    // Without `environment` every name is unset, and a program still runs.
    let output = run(source, |policy| {
        policy
            .as_object_mut()
            .expect("policy")
            .remove("environment");
    });
    assert!(output.status.success(), "{}", stderr_of(&output));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        text.contains("port 3000 undefined undefined false"),
        "{text}"
    );

    // A value leaves by the network only with an approval, and not at all to
    // the console once the operator calls the sandbox's data credentials. The
    // port is closed, and not one that `fetch` itself avoids.
    let send = |port: &str| {
        let source = format!(
            "const done = () => console.log('asked'); fetch('http://127.0.0.1:2/' + {port}).then(done, done);"
        );
        run(&source, |policy| {
            policy["host_io_root"] = serde_json::json!(std::env::temp_dir());
        })
    };
    let output = send("process.env.PORT");
    let error = stderr_of(&output);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(
        error.contains("network request refused (data: internal, steered by: public)"),
        "{error}"
    );
    let output = send("'8080'");
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("asked"));
    let output = run("console.log(process.env.PORT);", |policy| {
        policy["metadata"] = serde_json::json!({"ifc.file_read_class": "credential"});
    });
    let error = stderr_of(&output);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(
        error.contains("capability denied: console:log:confidentiality"),
        "{error}"
    );

    let output = run("1", |policy| {
        policy["tool_grants"]
            .as_array_mut()
            .expect("grants")
            .remove(3);
    });
    let error = stderr_of(&output);
    assert!(error.contains("`environment` needs"), "{error}");
}

/// Random bytes come from the operating system, not from the sandbox's folder,
/// so a grant for them works in a sandbox that has none.
#[test]
fn a_random_read_grant_needs_no_folder() {
    let root = temp_dir("fe_sandbox_entropy");
    let manifest = root.join("manifest.json");
    let program = root.join("random.js");
    fs::write(
        &program,
        "const crypto = require('crypto');\n\
         crypto.randomBytes(8, (err, bytes) => { if (err) throw err; console.log('drew', bytes.length); });\n",
    )
    .expect("random.js");
    let run = |requests: Option<u64>| {
        let grants = ["builtin", "console", "module_load", "random_read"]
            .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
        let mut policy = serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "random",
            "tool_grants": grants,
        });
        if let Some(requests) = requests {
            policy["host_io_budget"] = serde_json::json!({"requests": requests, "request_bytes": 4096, "max_in_flight": 1});
        }
        fs::write(&manifest, policy.to_string()).expect("manifest");
        frankenctl(&[
            "agent-sandbox",
            "--manifest",
            utf8(&manifest),
            "--input",
            utf8(&program),
        ])
    };
    let output = run(None);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let saved = root.join("report.json");
    fs::write(&saved, &output.stdout).expect("report.json");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("drew 8"), "{text}");
    let output = frankenctl(&["replay", "run", "--mode", "strict", "--trace", utf8(&saved)]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(run(Some(1)).status.success());
    assert!(
        !run(Some(0)).status.success(),
        "an exhausted budget ends the run"
    );
}

/// Under `--goal script`, `require` is an ambient identifier and a relative
/// require is refused at lowering.
#[test]
fn script_goal_still_refuses_relative_require_bd_rff5g() {
    let root = temp_dir("fe_run_cjs_script");
    write_project(&root);
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&root.join("app.js")),
        "--extension-id",
        "cjs-ext",
        "--goal",
        "script",
    ]);
    assert!(
        !output.status.success(),
        "a script entry must not load modules"
    );
    assert!(
        stderr_of(&output).contains("ambient authority violation"),
        "expected the lowering refusal, got: {}",
        stderr_of(&output)
    );
}

/// Module loads stay inside the entry's directory unless `--module-root`
/// names a wider one.
#[test]
fn module_root_bounds_relative_requires_bd_rff5g() {
    let root = temp_dir("fe_run_cjs_root");
    write_project(&root);
    let entry = root.join("src").join("main.js");

    let refused = frankenctl(&[
        "run",
        "--input",
        utf8(&entry),
        "--extension-id",
        "cjs-ext",
        "--goal",
        "commonjs",
    ]);
    assert!(
        !refused.status.success(),
        "a require outside the entry's directory must be refused"
    );
    assert!(
        stderr_of(&refused).contains("escapes module root"),
        "expected the module-root refusal, got: {}",
        stderr_of(&refused)
    );

    let report = root.join("main.run.json");
    let allowed = frankenctl(&[
        "run",
        "--input",
        utf8(&entry),
        "--extension-id",
        "cjs-ext",
        "--goal",
        "commonjs",
        "--module-root",
        utf8(&root),
        "--out",
        utf8(&report),
    ]);
    assert!(
        allowed.status.success(),
        "run with --module-root failed: {}",
        stderr_of(&allowed)
    );
    assert_eq!(console_messages(&report), ["42"]);
}

/// A CommonJS module's wrapper bindings (`module`, `exports`, `require`,
/// `__dirname`, `__filename`) are visible inside its nested functions, also
/// when an exported function runs later from another module, and a nested
/// `module` declaration or parameter still shadows them. They read undefined
/// there, so every UMD wrapper (`typeof module === 'object' &&
/// module.exports`) took its browser branch and a nested `require(...)` was
/// "expected function, got undefined".
#[test]
fn nested_functions_see_the_commonjs_wrapper_bindings_bd_rff5g() {
    let root = temp_dir("fe_run_cjs_nested");
    fs::create_dir_all(root.join("lib")).expect("lib dir");
    fs::write(
        root.join("lib/c.js"),
        r#"exports.zero = 0;
"#,
    )
    .expect("lib/c.js");
    fs::write(root.join("lib/umd.js"), r#"(function (root, factory) {
  if (typeof module === 'object' && module.exports) { module.exports = factory(); }
  else { root.Umd = factory(); }
}(this, function () {
  return { name: 'umd', who: function () { return typeof module + ',' + typeof exports + ',' + typeof require; } };
}));
"#).expect("lib/umd.js");
    fs::write(
        root.join("lib/later.js"),
        r#"exports.check = function () { return module.exports === exports; };
exports.load = function () { return require('./c').zero; };
exports.shadow = function (module) { return module; };
exports.inner = function () { var module = 'local'; return (function () { return module; })(); };
"#,
    )
    .expect("lib/later.js");
    fs::write(
        root.join("app.js"),
        r#"const umd = require('./lib/umd');
const later = require('./lib/later');
console.log(umd.name, umd.who());
console.log(later.check(), later.load(), later.shadow('mine'), later.inner());
const nested = () => (() => typeof require + ',' + typeof __dirname + ',' + typeof __filename)();
console.log(nested(), (function () { return require.main === module; })());
"#,
    )
    .expect("app.js");
    let report = root.join("app.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&root.join("app.js")),
        "--extension-id",
        "cjs-nested",
        "--goal",
        "commonjs",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        stderr_of(&output)
    );
    assert_eq!(
        console_messages(&report),
        [
            "umd object,object,function",
            "true 0 mine local",
            "function,string,string true"
        ]
    );
}

/// Writes `files` (path relative to a fresh root, source) and runs `app.js`
/// as the CommonJS entry; the run must succeed.
fn run_tree(name: &str, files: &[(&str, &str)]) -> Vec<String> {
    run_tree_as("commonjs", name, files)
}

fn run_tree_as(goal: &str, name: &str, files: &[(&str, &str)]) -> Vec<String> {
    let root = temp_dir(name);
    for (path, source) in files {
        let path = root.join(path);
        fs::create_dir_all(path.parent().expect("file parent")).expect("parent dir");
        fs::write(&path, source).expect("write tree file");
    }
    let report = root.join("app.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&root.join("app.js")),
        "--extension-id",
        name,
        "--goal",
        goal,
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        stderr_of(&output)
    );
    console_messages(&report)
}

#[test]
fn commonjs_process_import_uses_the_realm_next_tick_queue_bd_3lxyg() {
    let lines = run_tree(
        "fe_cjs_process_next_tick",
        &[
            (
                "node_modules/local/index.js",
                "const load=require; const name='node:process'; module.exports=load(name);",
            ),
            (
                "app.js",
                r#"
const proc = require('local');
const tick = require('process').nextTick;
console.log(proc === require('node:process'), proc.nextTick === tick, tick.name);
Promise.resolve().then(() => console.log('promise'));
tick((a, b) => { console.log(a+b); proc.nextTick(() => console.log('inner')); }, 19, 23);
proc.nextTick(() => console.log('second'));
console.log('sync');
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "true true nextTick",
            "sync",
            "42",
            "second",
            "inner",
            "promise"
        ]
    );
}

/// `require('process')` member by member (bd-zfara). The lines are Node
/// v26.15.1's, standard error included.
const PROCESS_MODULE_ROWS: [(&str, &str, &[&str]); 18] = [
    (
        "fixed values",
        r#"const p = require('node:process');
console.log(p.platform === process.platform, p.arch === process.arch);
console.log(p.version === process.version, p.versions.node === process.versions.node);
console.log(p.release.name, p.title, Object.prototype.toString.call(p));
try { (function () { 'use strict'; p.platform = 'other'; })(); } catch (e) { console.log(e.name); }"#,
        &[
            "true true",
            "true true",
            "node node [object process]",
            "TypeError",
        ],
    ),
    (
        "output need not end a line",
        r#"const p = require('process');
p.stdout.write('a'); p.stdout.write('b\nc'); console.log('d');
p.stdout.write('\n'); p.stdout.write(''); p.stdout.write('e\n\nf\n'); p.stdout.write('tail');"#,
        &["ab", "cd", "", "e", "", "f", "tail"],
    ),
    (
        "output from bytes",
        r#"const p = require('process');
p.stdout.write(Buffer.from([0xe2, 0x82])); p.stdout.write(Buffer.from([0xac, 10]));
p.stdout.write(new Uint8Array([104, 105, 10])); p.stdout.write('6869', 'hex'); p.stdout.write('\n');"#,
        &["€", "hi", "hi"],
    ),
    (
        "output callbacks and wrong chunks",
        r#"const p = require('process');
console.log(p.stdout.write('x\n', (e) => console.log('done', e)), p.stdout.fd, p.stdout.isTTY, p.stdout.columns);
for (const chunk of [5, null, undefined, {}]) {
  try { p.stdout.write(chunk); } catch (e) { console.log(e.name, e.code, e.message); }
}"#,
        &[
            "x",
            "true 1 undefined undefined",
            "TypeError ERR_INVALID_ARG_TYPE The \"chunk\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received type number (5)",
            "TypeError ERR_STREAM_NULL_VALUES May not write null values to stream",
            "TypeError ERR_INVALID_ARG_TYPE The \"chunk\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received undefined",
            "TypeError ERR_INVALID_ARG_TYPE The \"chunk\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received an instance of Object",
            "done null",
        ],
    ),
    (
        "output after its end",
        r#"const p = require('process');
p.stdout.on('error', (e) => p.stderr.write(`${e.code}\n`));
p.stdout.end('bye\n', () => p.stderr.write('finished\n'));
p.stderr.write(`${p.stdout.writableEnded} ${p.stdout.write('late\n')}\n`);
setTimeout(() => p.stdout.write('open again\n'), 5);"#,
        &[
            "bye",
            "true false",
            "finished",
            "ERR_STREAM_WRITE_AFTER_END",
            "open again",
        ],
    ),
    (
        "assigned environment names",
        r#"const { env } = require('process');
env.MY_NAME = 5; console.log(env.MY_NAME, typeof env.MY_NAME, 'MY_NAME' in env, delete env.MY_NAME);
env.NODE_ENV = 'test'; console.log(env.NODE_ENV, env === require('process').env);
delete env.NODE_ENV; console.log(env.NODE_ENV, 'NODE_ENV' in env, typeof env.toString);
try { env.X = Symbol('s'); } catch (e) { console.log(e.name); }
try { Object.defineProperty(env, 'Y', { value: 'x' }); } catch (e) { console.log(e.code); }"#,
        &[
            "5 string true true",
            "test true",
            "undefined false function",
            "TypeError",
            "ERR_INVALID_OBJECT_DEFINE_PROPERTY",
        ],
    ),
    (
        "time",
        r#"const p = require('process');
const start = p.hrtime(); const [s, n] = p.hrtime(start);
console.log(s >= 0, n >= 0 && n < 1e9, typeof p.hrtime.bigint(), p.uptime() >= 0);
try { p.hrtime(5); } catch (e) { console.log(e.code, e.message); }
try { p.hrtime([1]); } catch (e) { console.log(e.code, e.message); }"#,
        &[
            "true true bigint true",
            "ERR_INVALID_ARG_TYPE The \"time\" argument must be an instance of Array. Received type number (5)",
            "ERR_OUT_OF_RANGE The value of \"time\" is out of range. It must be 2. Received 1",
        ],
    ),
    (
        "folder",
        r#"const p = require('process');
const path = require('path');
console.log(p.cwd() === path.resolve(), path.isAbsolute(p.cwd()));"#,
        &["true true"],
    ),
    (
        "listeners",
        r#"const p = require('process');
const note = (...a) => console.log('note', ...a);
p.on('custom', note).once('custom', () => console.log('once'));
console.log(p.emit('custom', 1, 2), p.listenerCount('custom'), p.off('custom', note) === p, p.emit('custom'));
console.log(p instanceof require('events'), p.on === require('events').prototype.on);"#,
        &["note 1 2", "once", "true 1 true false", "true true"],
    ),
    (
        "exit events",
        r#"const p = require('process');
p.on('exit', (code) => { console.log('exit', code); setTimeout(() => console.log('never')); p.stdout.write('last'); });
Promise.resolve().then(() => console.log('micro'));
setTimeout(() => console.log('timer'), 1);
console.log('sync');"#,
        &["sync", "micro", "timer", "exit 0", "last"],
    ),
    (
        "beforeExit runs again after new work",
        r#"const p = require('process'); let rounds = 0;
p.on('beforeExit', (code) => { console.log('before', code, ++rounds); if (rounds < 3) setTimeout(() => console.log('work'), 1); });
p.on('exit', () => console.log('exit'));"#,
        &[
            "before 0 1",
            "work",
            "before 0 2",
            "work",
            "before 0 3",
            "exit",
        ],
    ),
    (
        "warnings",
        r#"const p = require('process');
p.on('warning', (w) => console.log('heard', w.name, w.message, w.code));
p.emitWarning('careful', 'Custom', 'C1'); p.emitWarning(new TypeError('mine')); console.log('first');
try { p.emitWarning(5); } catch (e) { console.log(e.code); }"#,
        &[
            "first",
            "ERR_INVALID_ARG_TYPE",
            "(node:1) [C1] Custom: careful",
            "heard Custom careful C1",
            "(node:1) TypeError: mine",
            "heard TypeError mine undefined",
        ],
    ),
    (
        "a local name that shadows the global",
        r#"const process = require('node:process');
const { stdout, nextTick } = process;
nextTick(() => stdout.write('tick\n')); stdout.write('sync\n');"#,
        &["sync", "tick"],
    ),
    (
        "one object for every file",
        r#"const p = require('process'); p.shared = 'yes';
console.log(require('./lib.js')(), require('./lib.js').same(p));"#,
        &["yes true"],
    ),
    (
        "an import of the default",
        r#"import p from 'node:process';
p.stdout.write(`${typeof p.exit} ${typeof p.nextTick}\n`);"#,
        &["function function"],
    ),
    (
        "an import of names",
        r#"import { env, exit, platform, stdout, hrtime, cwd, versions } from 'process';
import p from 'process';
stdout.write(`${env === p.env} ${exit === p.exit} ${platform === p.platform} ${hrtime === p.hrtime}\n`);
stdout.write(`${cwd() === p.cwd()} ${versions === p.versions}\n`);"#,
        &["true true true true", "true true"],
    ),
    (
        "an import of everything",
        r#"import * as all from 'process';
console.log(all.default.env === all.env, typeof all.emitWarning, all.stdout === all.default.stdout);"#,
        &["true function true"],
    ),
    (
        "an import of the exit code, which stays as it was",
        r#"import p, { exitCode } from 'process';
p.exitCode = 0; console.log(exitCode, p.exitCode);"#,
        &["undefined 0"],
    ),
];

/// How a program ends through the module: the source, its lines and the exit
/// code in the report.
const PROCESS_EXIT_ROWS: [(&str, &str, &[&str], i64); 8] = [
    (
        "exit with a code",
        r#"const p = require('process');
p.on('exit', (code) => console.log('exit', code)); p.stdout.write('open ');
p.exit(4); console.log('never');"#,
        &["open exit 4"],
        4,
    ),
    (
        "exit with the assigned code",
        r#"const p = require('process'); p.exitCode = 5;
setTimeout(() => { p.exit(); console.log('never'); }, 1);"#,
        &[],
        5,
    ),
    (
        "an assigned code alone",
        r#"const p = require('process'); p.exitCode = '3';
console.log(typeof p.exitCode, p.exitCode);"#,
        &["number 3"],
        3,
    ),
    (
        "a listener changes the code",
        r#"const p = require('process');
p.on('exit', (code) => { console.log(code); p.exitCode = 7; });"#,
        &["0"],
        7,
    ),
    (
        "a listener exits",
        r#"const p = require('process'); const { exit } = p;
p.on('exit', () => { console.log('first'); exit(6); }); p.on('exit', () => console.log('never'));"#,
        &["first"],
        6,
    ),
    (
        "exit from a callback skips beforeExit",
        r#"const p = require('process');
p.on('beforeExit', () => console.log('never')); p.on('exit', (code) => console.log('exit', code));
p.nextTick(() => p.exit(2));"#,
        &["exit 2"],
        2,
    ),
    (
        "beforeExit ends the run",
        r#"const p = require('process');
p.on('beforeExit', () => { console.log('before'); p.exit(9); });"#,
        &["before"],
        9,
    ),
    (
        "wrong codes",
        r#"const p = require('process');
const failure = (use) => { try { use(); return 'accepted'; } catch (e) { return `${e.name} ${e.code} ${e.message}`; } };
for (const code of [1.5, 'x', '', {}, true, 2 ** 60]) {
  const assigned = failure(() => { p.exitCode = code; });
  console.log(assigned, assigned === failure(() => p.exit(code)));
}
for (const code of [' 7 ', '0x10', '-2']) { p.exitCode = code; }
console.log(p.exitCode === undefined);
p.exit(1);"#,
        &[
            "RangeError ERR_OUT_OF_RANGE The value of \"code\" is out of range. It must be an integer. Received 1.5 true",
            "TypeError ERR_INVALID_ARG_TYPE The \"code\" argument must be of type number. Received type string ('x') true",
            "TypeError ERR_INVALID_ARG_TYPE The \"code\" argument must be of type number. Received type string ('') true",
            "TypeError ERR_INVALID_ARG_TYPE The \"code\" argument must be of type number. Received an instance of Object true",
            "TypeError ERR_INVALID_ARG_TYPE The \"code\" argument must be of type number. Received type boolean (true) true",
            "RangeError ERR_OUT_OF_RANGE The value of \"code\" is out of range. It must be >= -9007199254740991 && <= 9007199254740991. Received 1_152_921_504_606_847_000 true",
            "false",
        ],
        1,
    ),
];

/// Runs `source` beside `lib.js` as `run` takes a file: an ES module when it
/// starts with an import. Returns the lines and the exit code of the report.
fn run_process_program(name: &str, source: &str) -> (Vec<String>, Option<i64>) {
    let root = temp_dir("fe_process_module");
    fs::write(
        root.join("lib.js"),
        "const load = require; const p = load('node:process');\n\
         module.exports = () => p.shared; module.exports.same = (q) => q === p;\n",
    )
    .expect("write lib.js");
    let entry = root.join(if source.starts_with("import") {
        "app.mjs"
    } else {
        "app.js"
    });
    fs::write(&entry, source).expect("write program");
    let report = root.join("run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&entry),
        "--extension-id",
        "process-module",
        "--out",
        utf8(&report),
    ]);
    let bytes =
        fs::read(&report).unwrap_or_else(|error| panic!("{name}: {error} {}", stderr_of(&output)));
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).expect("report json");
    assert!(
        parsed.get("error").is_none_or(serde_json::Value::is_null),
        "{name}: {}",
        stderr_of(&output)
    );
    (
        console_messages(&report),
        parsed["program_exit_code"].as_i64(),
    )
}

#[test]
fn process_module_members_print_what_node_prints_bd_zfara() {
    for (name, source, expected) in PROCESS_MODULE_ROWS {
        let (lines, code) = run_process_program(name, source);
        assert_eq!(lines, expected, "{name}");
        assert_eq!(code.unwrap_or(0), 0, "{name}");
    }
}

#[test]
fn process_module_ends_a_run_as_node_does_bd_zfara() {
    for (name, source, expected, exit_code) in PROCESS_EXIT_ROWS {
        let (lines, code) = run_process_program(name, source);
        assert_eq!(lines, expected, "{name}");
        assert_eq!(code, Some(exit_code), "{name}");
    }
}

/// Errors that nothing catches: the kind of program, whether it listens for
/// `uncaughtException`, its lines and its exit code, or `None` where it fails
/// with `boom` or waits for ever. Node 22, 24 and 26 print these lines.
type UncaughtRow = (
    &'static str,
    &'static str,
    bool,
    &'static str,
    &'static [&'static str],
    Option<i64>,
);
const UNCAUGHT_ROWS: [UncaughtRow; 44] = [
    (
        "an error of the entry",
        "js",
        false,
        "setTimeout(() => log('never'), 1); throw new Error('boom');",
        &["exit 1 1"],
        None,
    ),
    (
        "an error of a timer",
        "js",
        false,
        "setTimeout(() => { throw new Error('boom'); }, 1); setTimeout(() => log('never'), 5);",
        &["exit 1 1"],
        None,
    ),
    (
        "an error of a tick",
        "js",
        false,
        "p.nextTick(() => { throw new Error('boom'); });",
        &["exit 1 1"],
        None,
    ),
    (
        "a rejection",
        "js",
        false,
        "Promise.reject(new Error('boom'));",
        &["exit 1 1"],
        None,
    ),
    (
        "a fault of the engine",
        "js",
        false,
        "p.exitCode = 3; null.boom;",
        &["exit 1 1"],
        None,
    ),
    (
        "a listener for `exit` starts work",
        "js",
        false,
        "p.on('exit', () => { setTimeout(() => log('never'), 0); Promise.resolve().then(() => log('never')); }); throw new Error('boom');",
        &["exit 1 1"],
        None,
    ),
    (
        "an error of a module",
        "mjs",
        false,
        "setTimeout(() => log('never'), 1); throw new Error('boom');",
        &["exit 1 1"],
        None,
    ),
    (
        "an error of a module that waited",
        "mjs",
        false,
        "setTimeout(() => log('never'), 5); await Promise.reject(new Error('boom'));",
        &["exit 1 1"],
        None,
    ),
    (
        "the entry fails, caught",
        "js",
        true,
        "p.nextTick(() => log('tick')); Promise.resolve().then(() => log('job')); setTimeout(() => log('timer'), 1); throw new Error('boom');",
        &[
            "caught boom uncaughtException",
            "tick",
            "job",
            "timer",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a module fails, caught",
        "mjs",
        true,
        "setTimeout(() => log('timer'), 1); await null; throw new Error('boom');",
        &[
            "caught boom unhandledRejection",
            "timer",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a module fails after its jobs",
        "mjs",
        false,
        "await null; Promise.resolve().then(() => log('job')); p.nextTick(() => log('never')); throw new Error('boom');",
        &["job", "exit 1 1"],
        None,
    ),
    (
        "a module fails between jobs and ticks, caught",
        "mjs",
        true,
        "await null; Promise.resolve().then(() => { try { throw new Error('inner'); } catch { log('job'); } }); p.nextTick(() => log('tick')); throw new Error('boom');",
        &[
            "job",
            "caught boom unhandledRejection",
            "tick",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a module fails before a rejection, caught",
        "mjs",
        true,
        "Promise.reject(new Error('one')); await null; throw new Error('boom');",
        &[
            "caught boom unhandledRejection",
            "caught one unhandledRejection",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a fault of the engine in a module, caught",
        "mjs",
        true,
        "await null; Promise.resolve().then(() => log('job')); null.boom;",
        &[
            "job",
            "caught Cannot read properties of null (reading 'boom') unhandledRejection",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a tick fails, caught",
        "js",
        true,
        "p.nextTick(() => { throw new Error('boom'); }); p.nextTick(() => log('tick')); Promise.resolve().then(() => log('job'));",
        &[
            "caught boom uncaughtException",
            "tick",
            "job",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a job fails, caught",
        "js",
        true,
        "queueMicrotask(() => { throw new Error('boom'); }); queueMicrotask(() => log('job'));",
        &["caught boom uncaughtException", "job", "exit 0 undefined"],
        Some(0),
    ),
    (
        "an interval fails, caught",
        "js",
        true,
        "let n = 0; const t = setInterval(() => { n += 1; if (n === 3) { clearInterval(t); log('done'); return; } throw new Error('n' + n); }, 1);",
        &[
            "caught n1 uncaughtException",
            "caught n2 uncaughtException",
            "done",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "an immediate fails, caught",
        "js",
        true,
        "setImmediate(() => { throw new Error('boom'); }); setImmediate(() => log('next'));",
        &["caught boom uncaughtException", "next", "exit 0 undefined"],
        Some(0),
    ),
    (
        "an event nobody hears, caught",
        "js",
        true,
        "const E = require('events'); setTimeout(() => { new E().emit('error', new Error('boom')); log('never'); }, 1);",
        &["caught boom uncaughtException", "exit 0 undefined"],
        Some(0),
    ),
    (
        "a listener of a stream fails, caught",
        "js",
        true,
        "const r = require('stream').Readable.from(['a', 'b']); r.on('data', (d) => { log(d); if (d === 'a') throw new Error('boom'); }); r.on('end', () => log('end'));",
        &[
            "a",
            "caught boom uncaughtException",
            "b",
            "end",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a callback of zlib fails, caught",
        "js",
        true,
        "require('zlib').deflate('a', () => { throw new Error('boom'); });",
        &["caught boom uncaughtException", "exit 0 undefined"],
        Some(0),
    ),
    (
        "a fault of the engine, caught",
        "js",
        true,
        "setTimeout(() => log('timer'), 1); null.boom;",
        &[
            "caught Cannot read properties of null (reading 'boom') uncaughtException",
            "timer",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "nothing is thrown, caught",
        "js",
        true,
        "throw undefined;",
        &["caught undefined uncaughtException", "exit 0 undefined"],
        Some(0),
    ),
    (
        "beforeExit fails, caught",
        "js",
        true,
        "let n = 0; p.on('beforeExit', () => { log('before'); n += 1; if (n === 1) throw new Error('boom'); });",
        &[
            "before",
            "caught boom uncaughtException",
            "before",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "rejections, caught",
        "js",
        true,
        "Promise.reject(new Error('one')); (async () => { await null; throw new Error('two'); })(); setTimeout(() => log('timer'), 1);",
        &[
            "caught one unhandledRejection",
            "caught two unhandledRejection",
            "timer",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a rejection without an error, caught",
        "js",
        false,
        "p.on('uncaughtException', (e, from) => log(e.name, e.code, e.message, from)); Promise.reject({ boom: 1 });",
        &[
            "UnhandledPromiseRejection ERR_UNHANDLED_REJECTION This error originated either by throwing inside of an async function without a catch block, or by rejecting a promise which was not handled with .catch(). The promise rejected with the reason \"#<Object>\". unhandledRejection",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a rejection that is handled in time",
        "js",
        true,
        "const r = Promise.reject(new Error('boom')); p.nextTick(() => r.catch(() => log('handled')));",
        &["handled", "exit 0 undefined"],
        Some(0),
    ),
    (
        "unhandledRejection",
        "js",
        true,
        "p.on('unhandledRejection', function (e, promise) { log('rejected', e.message, promise instanceof Promise, this === p, arguments.length); }); Promise.reject(new Error('one')); Promise.reject(new Error('two')); setTimeout(() => log('timer'), 1);",
        &[
            "rejected one true true 2",
            "rejected two true true 2",
            "timer",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a listener handles the next rejection",
        "js",
        true,
        "const second = []; p.on('unhandledRejection', (e) => { log('rejected', e.message); second[0].catch(() => log('handled')); }); Promise.reject(new Error('one')); second.push(Promise.reject(new Error('two')));",
        &[
            "rejected one",
            "rejected two",
            "handled",
            "handled",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a listener for rejections fails",
        "js",
        false,
        "p.on('unhandledRejection', () => { log('rejected'); throw new Error('boom'); }); Promise.reject(new Error('one'));",
        &["rejected", "exit 1 1"],
        None,
    ),
    (
        "a listener for rejections fails, caught",
        "js",
        true,
        "p.on('unhandledRejection', () => { log('rejected'); throw new Error('boom'); }); Promise.reject(new Error('one'));",
        &[
            "rejected",
            "caught boom uncaughtException",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a listener for errors fails",
        "js",
        true,
        "p.on('uncaughtException', () => { throw new Error('boom'); }); throw new Error('one');",
        &["caught one uncaughtException"],
        None,
    ),
    (
        "a listener for one error",
        "js",
        false,
        "p.once('uncaughtException', (e) => log('once', e.message)); setTimeout(() => { throw new Error('boom'); }, 1); throw new Error('one');",
        &["once one", "exit 1 1"],
        None,
    ),
    (
        "a listener that was taken off",
        "js",
        false,
        "const never = () => log('never'); p.on('uncaughtException', never); p.off('uncaughtException', never); throw new Error('boom');",
        &["exit 1 1"],
        None,
    ),
    (
        "a listener ends the run",
        "js",
        true,
        "p.on('uncaughtException', () => p.exit(3)); setTimeout(() => log('never'), 1); throw new Error('one');",
        &["caught one uncaughtException", "exit 3 3"],
        Some(3),
    ),
    (
        "a listener sets the code",
        "js",
        true,
        "p.on('uncaughtException', () => { p.exitCode = 6; }); throw new Error('one');",
        &["caught one uncaughtException", "exit 6 6"],
        Some(6),
    ),
    (
        "the monitor",
        "js",
        false,
        "p.on('uncaughtExceptionMonitor', (e, from) => log('seen', e.message, from)); Promise.reject(new Error('boom'));",
        &["seen boom unhandledRejection", "exit 1 1"],
        None,
    ),
    (
        "the monitor and a listener",
        "js",
        true,
        "p.on('uncaughtExceptionMonitor', (e, from) => log('seen', e.message, from)); throw new Error('one');",
        &[
            "seen one uncaughtException",
            "caught one uncaughtException",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a module that waited overflows the stack, caught",
        "mjs",
        true,
        "await null; Promise.resolve().then(() => log('job')); (function f() { f(); })();",
        &[
            "job",
            "caught Maximum call stack size exceeded unhandledRejection",
            "exit 0 undefined",
        ],
        Some(0),
    ),
    (
        "a module waits for ever",
        "mjs",
        true,
        "p.on('beforeExit', (code) => log('before', code)); await new Promise(() => {});",
        &["before 0", "exit 13 13"],
        None,
    ),
    (
        "a module with an exit code waits for ever",
        "mjs",
        false,
        "p.exitCode = 4; await new Promise(() => {});",
        &["exit 4 4"],
        None,
    ),
    (
        "a listener for `beforeExit` ends the wait",
        "mjs",
        false,
        "let go; p.once('beforeExit', () => { log('before'); go(); }); await new Promise((resolve) => { go = resolve; }); log('on');",
        &["before", "on", "exit 0 undefined"],
        Some(0),
    ),
    (
        "a listener for `exit` fails",
        "js",
        false,
        "p.on('exit', () => { throw new Error('boom'); }); p.on('exit', () => log('never'));",
        &["exit 0 undefined"],
        None,
    ),
    (
        "a listener for `exit` fails, caught",
        "js",
        true,
        "p.on('exit', () => { throw new Error('boom'); }); p.on('exit', () => log('never'));",
        &["exit 0 undefined", "caught boom uncaughtException"],
        Some(0),
    ),
];

/// A run of one of these programs: its lines, how the command ended, the exit
/// code of the program and the error.
struct UncaughtRun {
    lines: Vec<String>,
    status: std::process::ExitStatus,
    code: i64,
    error: String,
}

fn run_uncaught(root: &Path, release: &str, kind: &str, listens: bool, body: &str) -> UncaughtRun {
    let load = if kind == "js" {
        "const p = require('process');"
    } else {
        "import p from 'process';"
    };
    let listener = if listens {
        "p.on('uncaughtException', (e, from) => log('caught', e && e.message, from));"
    } else {
        ""
    };
    let entry = root.join(format!("app.{kind}"));
    let source = format!(
        "{load}\nconst log = console.log; \
         p.on('exit', (code) => log('exit', code, p.exitCode));\n{listener}\n{body}\n"
    );
    fs::write(&entry, source).expect("write program");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&entry),
        "--extension-id",
        "uncaught",
        "--node-builtins",
        release,
    ]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("report");
    let lines = report
        .get("console_output")
        .or_else(|| report.pointer("/replay_input/execution/console_output"))
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["message"].as_str())
        .map(str::to_string)
        .collect();
    UncaughtRun {
        lines,
        status: output.status,
        code: report["program_exit_code"].as_i64().unwrap_or(0),
        error: stderr_of(&output),
    }
}

#[test]
fn errors_that_nothing_catches_reach_the_process_events_as_in_node() {
    let root = temp_dir("fe_uncaught");
    let mut wrong = Vec::new();
    for (name, kind, listens, body, expected, code) in UNCAUGHT_ROWS {
        let run = run_uncaught(&root, "node22", kind, listens, body);
        let ended = match code {
            Some(code) => run.status.success() && run.code == code,
            None => {
                run.status.code() == Some(2)
                    && (run.error.contains("boom") || run.error.contains("top-level await"))
            }
        };
        if run.lines != expected || !ended {
            wrong.push(format!(
                "{name}: {:?}, not {expected:?}; {} {}",
                run.lines, run.status, run.error
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The evaluation of a module that fails at once is a rejected promise in Node
/// 22 and 24, which tells of it after the queued jobs. Node 26 ends the program
/// right away. No release runs the queued ticks and timers.
#[test]
fn a_module_that_fails_at_once_runs_only_its_jobs_and_from_node_26_on_nothing() {
    let root = temp_dir("fe_failed_at_once");
    let queue = "Promise.resolve().then(() => log('job')); p.nextTick(() => log('never')); \
                 setTimeout(() => log('never'), 0);";
    for (failure, reason) in [
        ("throw new Error('boom');", "boom"),
        ("(function f() { f(); })();", "stack"),
    ] {
        for (release, expected) in [
            ("node22", &["job", "exit 1 1"][..]),
            ("node24", &["job", "exit 1 1"]),
            ("node26", &["exit 1 1"]),
        ] {
            let run = run_uncaught(&root, release, "mjs", false, &format!("{queue} {failure}"));
            assert_eq!(run.lines, expected, "{release}: {failure}");
            assert_eq!(run.status.code(), Some(2), "{release}: {}", run.error);
            assert!(run.error.contains(reason), "{release}: {}", run.error);
        }
    }
}

/// Node 24.22 and 26.15 reject the entire static graph before any module
/// executes. An ESM import of that same graph remains valid.
#[test]
fn commonjs_async_graph_is_refused_before_effects_but_import_remains_live_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_async_graph",
        &[
            ("early.mjs", "console.log('early');"),
            (
                "leaf.mjs",
                "console.log('leaf'); export const n = await Promise.resolve(7);",
            ),
            (
                "root.mjs",
                "import './early.mjs'; export {n} from './leaf.mjs'; console.log('root');",
            ),
            (
                "app.js",
                r#"
function attempt() {
    try { require('./root.mjs'); console.log('unexpected'); }
    catch (e) { console.log(e.name, e.code); }
}
attempt();
attempt();
console.log('before import');
import('./root.mjs').then(ns => {
    console.log('import', ns.n);
    attempt();
    try { require('./leaf.mjs'); } catch (e) { console.log('leaf', e.code); }
});
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "Error ERR_REQUIRE_ASYNC_MODULE",
            "Error ERR_REQUIRE_ASYNC_MODULE",
            "before import",
            "early",
            "leaf",
            "root",
            "import 7",
            "Error ERR_REQUIRE_ASYNC_MODULE",
            "leaf ERR_REQUIRE_ASYNC_MODULE",
        ]
    );
}

#[test]
fn commonjs_async_graph_checks_static_cycles_and_excludes_deferred_await_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_async_cycle",
        &[
            ("a.mjs", "import './b.mjs'; console.log('a ran');"),
            (
                "b.mjs",
                "import './a.mjs'; if (false) { await 0; } console.log('b ran');",
            ),
            ("x.mjs", "import './y.mjs'; export const n = 17;"),
            ("y.mjs", "import './x.mjs'; console.log('y');"),
            (
                "nested.mjs",
                "export async function go() { return await 8; } export const n = 'await'; export const lazy = () => import('./b.mjs');",
            ),
            (
                "app.js",
                r#"
try { require('./a.mjs'); } catch (e) { console.log(e.code); }
console.log(require('./x.mjs').n);
console.log(require('./nested.mjs').n);
console.log(require('./x.mjs').n);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        ["ERR_REQUIRE_ASYNC_MODULE", "y", "17", "await", "17"]
    );
}

#[test]
fn commonjs_async_graph_reports_link_errors_before_await_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_async_link",
        &[
            ("dep.mjs", "console.log('dep'); export const x = 4;"),
            (
                "bad.mjs",
                "import {missing} from './dep.mjs'; export const x = await 3;",
            ),
            (
                "app.js",
                r#"
try { require('./bad.mjs'); } catch (e) { console.log(e.name); }
console.log(require('./dep.mjs').x);
"#,
            ),
        ],
    );
    assert_eq!(lines, ["SyntaxError", "dep", "4"]);
}

#[test]
fn commonjs_default_facade_is_a_stable_live_namespace_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_esm_facade",
        &[
            (
                "source.mjs",
                "export let n=1; export function inc(){ n += 1; } export {n as default};",
            ),
            ("link.mjs", "export {default,inc,n} from './source.mjs';"),
            (
                "app.js",
                r#"
const a = require('./link.mjs');
const b = require('./source.mjs');
console.log(a === require('./link.mjs'), a === b, a.__esModule, a.default);
console.log(Object.keys(a).join(','), Object.getPrototypeOf(a) === null,
            Object.prototype.toString.call(a), Object.isExtensible(a));
const d = Object.getOwnPropertyDescriptor(a,'__esModule');
console.log(d.value, d.writable, d.enumerable, d.configurable);
console.log(Reflect.set(a,'__esModule',false), Reflect.deleteProperty(a,'__esModule'),
            Reflect.defineProperty(a,'__esModule',{value:false}));
console.log(Reflect.set(a,'n',8), Reflect.deleteProperty(a,'n'), Reflect.defineProperty(a,'n',{value:1}));
a.inc();
import('./link.mjs').then(ns => {
    console.log(a === ns, '__esModule' in ns, a.default, b.n, ns.n);
    ns.inc();
    console.log(a.n, a.default, b.n, b.default, ns.n, ns.default);
});
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "true false true 1",
            "__esModule,default,inc,n true [object Module] false",
            "true true true false",
            "false false false",
            "false false true",
            "false false 2 2 2",
            "3 3 3 3 3 3",
        ]
    );
}

#[test]
fn commonjs_marker_depends_on_export_presence_in_either_load_order_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_esm_marker",
        &[
            ("empty.mjs", "export default undefined;"),
            ("no.mjs", "export let __esModule=false; export default 1;"),
            (
                "own.mjs",
                "export const __esModule=undefined; export default 2;",
            ),
            ("named.mjs", "export const item=3;"),
            (
                "app.js",
                r#"
import('./empty.mjs').then(ns => {
    const empty = require('./empty.mjs');
    console.log(ns===empty, ns.__esModule, empty.__esModule, 'default' in empty, empty.default);
    const no = require('./no.mjs');
    const own = require('./own.mjs');
    const named = require('./named.mjs');
    console.log(no.__esModule, own.__esModule, '__esModule' in own, '__esModule' in named);
    return import('./no.mjs').then(m => console.log(m===no))
        .then(() => import('./own.mjs')).then(m => console.log(m===own))
        .then(() => import('./named.mjs')).then(m => console.log(m===named));
});
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "false undefined true true undefined",
            "false undefined true false",
            "true",
            "true",
            "true"
        ]
    );
}

#[test]
fn commonjs_module_exports_selects_and_retains_the_first_value_bd_4dme3() {
    let lines = run_tree(
        "fe_cjs_esm_override",
        &[
            (
                "item.mjs",
                r#"
let item = { n: 23 };
export {item as 'module.exports'};
export function change(){ item = { n: 45 }; }
export default 0;
"#,
            ),
            (
                "unset.mjs",
                "let x; export {x as 'module.exports'}; export default 1;",
            ),
            ("null.mjs", "const x=null; export {x as 'module.exports'};"),
            (
                "call.mjs",
                "export function read(){return 9;} export {read as 'module.exports'};",
            ),
            (
                "app.js",
                r#"
const first = require('./item.mjs');
console.log(first.n, require('./unset.mjs') === undefined, require('./null.mjs') === null,
            require('./call.mjs')());
import('./item.mjs').then(ns => {
    console.log(first === ns['module.exports'], ns.default, ns.__esModule);
    ns.change();
    console.log(ns['module.exports'].n, first === require('./item.mjs'), require('./item.mjs').n);
});
"#,
            ),
        ],
    );
    assert_eq!(lines, ["23 true true 9", "true 0 undefined", "45 true 23"]);
}

/// A function of one module, called while another module evaluates, reads
/// the wrapper bindings of its own module (bd-9vouw.180). Every scope push
/// had declared the evaluating module's `module` and `exports` on top of the
/// function's captured chain, so a babel helper's lazy
/// `module.exports = _typeof = ...` replaced the CALLER's exports (date-fns:
/// "Super expression must either be null or a function") and zod's
/// `(0, exports.makeIssue)(...)` read the caller's `exports`.
#[test]
fn wrapper_bindings_stay_with_the_module_that_defines_the_function_bd_9vouw_180() {
    let lines = run_tree(
        "fe_run_cjs_owner_bindings",
        &[
            (
                "lib/helper.js",
                r#"var prefix = 'p:'
function readOwn() { return prefix + exports.own }
function setExports() { module.exports = setExports; module.exports.tag = 'helper'; return prefix + module.exports.tag }
exports.own = 'helper-own'
exports.readOwn = readOwn
exports.setExports = setExports
"#,
            ),
            (
                "lib/typeof.js",
                r#"function _typeof(o) {
  return module.exports = _typeof = function (o) { return typeof o }, module.exports.__esModule = true, module.exports['default'] = module.exports, _typeof(o)
}
module.exports = _typeof, module.exports.__esModule = true, module.exports['default'] = module.exports
"#,
            ),
            (
                "lib/user.js",
                r#"var t = require('./typeof')
exports.kind = t(1)
exports.mark = 'user'
"#,
            ),
            (
                "app.js",
                r#"exports.own = 'app-own'
const h = require('./lib/helper')
console.log(h.readOwn(), h.setExports(), typeof module.exports, module.exports.own)
const u = require('./lib/user')
console.log(u.kind, u.mark, Object.keys(u).join())
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "p:helper-own p:helper object app-own",
            "number user kind,mark"
        ]
    );
}

/// `module.exports` may be an accessor (ansi-styles 4, under chalk 4:
/// `Object.defineProperty(module, 'exports', { get: assembleStyles })`); the
/// loader runs the getter in a module context, on every require, as Node
/// does (bd-9vouw.192). It was "expected module-backed
/// Function.prototype.call/apply dispatch, got missing module context".
#[test]
fn a_module_exports_getter_runs_on_require_bd_9vouw_192() {
    let lines = run_tree(
        "fe_run_cjs_exports_getter",
        &[
            (
                "lib/getter.js",
                r#"'use strict'
function make() { return { x: [1, 2].map(function (v) { return v * 2 }).join() } }
Object.defineProperty(module, 'exports', { enumerable: true, get: make })
"#,
            ),
            (
                "app.js",
                r#"console.log(require('./lib/getter').x, require('./lib/getter') !== require('./lib/getter'))
"#,
            ),
        ],
    );
    assert_eq!(lines, ["2,4 true"]);
}

/// Node v22.2.0's Module.prototype.load sets loaded before consuming the
/// exports accessor for its ESM snapshot. Avoid counting accessor reads here:
/// Node also reads exports while checking its circular-require warning proxy.
#[test]
fn commonjs_exports_getters_observe_loaded_wrappers_and_partial_cycles() {
    let lines = run_tree(
        "fe_run_cjs_exports_loaded",
        &[
            (
                "lib/getter.cjs",
                r#"
Object.defineProperty(module, 'exports', { get() {
    if (!module.loaded) throw new Error('exports consumed before wrapper loaded');
    return { loaded: module.loaded, owner: this === module };
} });
"#,
            ),
            (
                "lib/a.cjs",
                r#"
Object.defineProperty(module, 'exports', { get() {
    return module.loaded ? 'ready' : 'partial';
} });
const observed = require('./b.cjs');
console.log('cycle', observed);
"#,
            ),
            ("lib/b.cjs", "module.exports = require('./a.cjs');"),
            (
                "app.js",
                r#"
const first = require('./lib/getter.cjs');
const second = require('./lib/getter.cjs');
console.log(first.loaded, first.owner, second.loaded, first !== second);
console.log('complete', require('./lib/a.cjs'), require('./lib/b.cjs'));
Object.defineProperty(module, 'exports', { get() {
    if (!module.loaded) throw new Error('entry exports consumed before loaded');
    return 42;
} });
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "true true true true",
            "cycle partial",
            "complete ready partial"
        ]
    );
}

#[test]
fn commonjs_wrapper_throw_retries_with_fresh_bindings_and_retained_closures() {
    let lines = run_tree(
        "fe_run_cjs_wrapper_retry",
        &[
            (
                "state.cjs",
                "module.exports = { attempts: 0, saved: [], modules: [], failure: { code: 'retry' } };",
            ),
            (
                "retry.cjs",
                r#"
const state = require('./state.cjs');
state.attempts += 1;
const ownAttempt = state.attempts;
state.saved.push(function () { return ownAttempt + ':' + (module === state.modules[ownAttempt - 1]); });
state.modules.push(module);
if (ownAttempt === 1) throw state.failure;
module.exports = { attempt: ownAttempt };
"#,
            ),
            (
                "app.js",
                r#"
const state = require('./state.cjs');
try { require('./retry.cjs'); } catch (error) { console.log('caught', error === state.failure); }
console.log('escaped before retry', state.saved[0]());
const result = require('./retry.cjs');
console.log('retry', result.attempt, state.attempts, state.saved[0](), state.saved[1]());
console.log('wrappers', state.modules[0] !== state.modules[1], state.modules[0].loaded, state.modules[1].loaded);
console.log('cached', require('./retry.cjs') === result, state.attempts);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "caught true",
            "escaped before retry 1:true",
            "retry 2 2 1:true 2:true",
            "wrappers true false true",
            "cached true 2",
        ]
    );
}

#[test]
fn commonjs_exports_snapshot_failure_retries_without_poisoning_cached_getters() {
    let lines = run_tree(
        "fe_run_cjs_exports_retry",
        &[
            (
                "state.cjs",
                "module.exports = { attempts: 0, fail: true, modules: [], failure: { code: 'exports' } };",
            ),
            (
                "getter.cjs",
                r#"
const state = require('./state.cjs');
state.attempts += 1;
state.modules.push(module);
Object.defineProperty(module, 'exports', { get() {
    if (!module.loaded) throw new Error('early exports read');
    if (state.fail) throw state.failure;
    return { attempt: state.attempts, owner: this === module };
} });
"#,
            ),
            (
                "app.js",
                r#"
const state = require('./state.cjs');
try { require('./getter.cjs'); } catch (error) { console.log('snapshot failed', error === state.failure); }
state.fail = false;
const value = require('./getter.cjs');
console.log('retry', value.attempt, value.owner, state.modules[0] !== state.modules[1]);
console.log('loaded', state.modules[0].loaded, state.modules[1].loaded);
state.fail = true;
try { require('./getter.cjs'); } catch (error) { console.log('cached getter failed', error === state.failure); }
state.fail = false;
console.log('same wrapper', require('./getter.cjs').attempt, state.attempts);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "snapshot failed true",
            "retry 2 true true",
            "loaded true true",
            "cached getter failed true",
            "same wrapper 2 2",
        ]
    );
}

#[test]
fn commonjs_native_guest_error_can_retry_the_same_program() {
    let lines = run_tree(
        "fe_run_cjs_native_error_retry",
        &[
            ("state.cjs", "module.exports = { attempts: 0 };"),
            (
                "retry.cjs",
                r#"
const state = require('./state.cjs');
state.attempts += 1;
if (state.attempts === 1) { const absent = null; absent.value; }
module.exports = state.attempts;
"#,
            ),
            (
                "app.js",
                r#"
try { require('./retry.cjs'); } catch (error) { console.log(error.name); }
console.log(require('./retry.cjs'), require('./retry.cjs'));
"#,
            ),
        ],
    );
    assert_eq!(lines, ["TypeError", "2 2"]);
}

#[test]
fn commonjs_esm_snapshot_stays_at_successful_wrapper_completion() {
    let lines = run_tree(
        "fe_run_cjs_esm_exports_snapshot",
        &[
            ("state.cjs", "module.exports = { value: 1 };"),
            (
                "getter.cjs",
                r#"
const state = require('./state.cjs');
Object.defineProperty(module, 'exports', { get() {
    if (!module.loaded) throw new Error('early exports read');
    return state.value;
} });
"#,
            ),
            (
                "app.js",
                r#"
const state = require('./state.cjs');
console.log('initial', require('./getter.cjs'));
state.value = 2;
console.log('live', require('./getter.cjs'));
import('./getter.cjs').then(function (namespace) {
    console.log('snapshot', namespace.default, require('./getter.cjs'));
    state.value = 3;
    return import('./getter.cjs').then(function (again) {
        console.log('stable', again === namespace, again.default, require('./getter.cjs'));
    });
});
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        ["initial 1", "live 2", "snapshot 1 2", "stable true 1 3"]
    );
}

#[test]
fn failed_commonjs_import_keeps_its_exception_after_require_recovers() {
    let lines = run_tree(
        "fe_run_cjs_import_retry_separation",
        &[
            (
                "state.cjs",
                "module.exports = { attempts: 0, nativeAttempts: 0, failure: { code: 'first' } };",
            ),
            (
                "throw.cjs",
                r#"
const state = require('./state.cjs');
state.attempts += 1;
if (state.attempts === 1) throw state.failure;
module.exports = state.attempts;
"#,
            ),
            (
                "native.cjs",
                r#"
const state = require('./state.cjs');
state.nativeAttempts += 1;
if (state.nativeAttempts === 1) { const absent = null; absent.value; }
module.exports = state.nativeAttempts;
"#,
            ),
            (
                "app.js",
                r#"
const state = require('./state.cjs');
import('./throw.cjs').then(function () {
    console.log('unexpected first success');
}, function (first) {
    console.log('first throw', first === state.failure);
    console.log('require recovered', require('./throw.cjs'), state.attempts);
    return import('./throw.cjs').then(function () {
        console.log('unexpected cached success');
    }, function (again) {
        console.log('same throw', again === first, state.attempts);
    });
}).then(function () {
    return import('./native.cjs').then(function () {
        console.log('unexpected native success');
    }, function (first) {
        console.log('native throw', first.name);
        console.log('native require recovered', require('./native.cjs'), state.nativeAttempts);
        return import('./native.cjs').then(function () {
            console.log('unexpected native cached success');
        }, function (again) {
            console.log('same native throw', again === first, again.name, state.nativeAttempts);
        });
    });
});
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "first throw true",
            "require recovered 2 2",
            "same throw true 2",
            "native throw TypeError",
            "native require recovered 2 2",
            "same native throw true TypeError 2",
        ]
    );
}

#[test]
fn handled_reactions_cannot_replace_a_cached_commonjs_import_failure() {
    for (fault, expected) in [
        ("throw { tag: 'original' };", "original"),
        ("null.field;", "TypeError"),
    ] {
        let failed = format!(
            "console.log('evaluate once');
const state = require('./state.cjs');
Promise.resolve().then(function () {{ throw {{ tag: 'other' }}; }}).catch(function () {{
    state.nestedHandled = true;
}});
{fault}"
        );
        let lines = run_tree(
            "fe_run_cjs_import_failure_checkpoint",
            &[
                ("state.cjs", "module.exports = { nestedHandled: false };"),
                ("failed.cjs", &failed),
                (
                    "app.js",
                    r#"
const state = require('./state.cjs');
async function main() {
    let first;
    try { await import('./failed.cjs'); } catch (error) {
        first = error;
        console.log(error.tag || error.name);
    }
    try { await import('./failed.cjs'); } catch (error) {
        console.log(error === first, error.tag || error.name);
    }
    await Promise.resolve();
    console.log(state.nestedHandled);
}
main();
"#,
                ),
            ],
        );
        assert_eq!(
            lines,
            [
                "evaluate once".to_string(),
                expected.to_string(),
                format!("true {expected}"),
                "true".to_string(),
            ]
        );
    }
}

/// `require('buffer')` is Node's buffer module over the engine's `Buffer`,
/// `atob` and `btoa` (bd-9vouw.193): safe-buffer, under jws and
/// jsonwebtoken, reads `require('buffer').Buffer`. It was "Cannot find module
/// 'buffer'". The limits are Node v22.2.0's.
#[test]
fn require_buffer_is_the_buffer_module_bd_9vouw_193() {
    let lines = run_tree(
        "fe_run_cjs_buffer_module",
        &[(
            "app.js",
            r#"const b = require('buffer')
console.log(b.Buffer === Buffer, typeof b.atob, b.btoa('hi'), b.kMaxLength, b.constants.MAX_STRING_LENGTH, require('buffer') === b, require('node:buffer') === b, b.Buffer.from('hi').toString('hex'))
"#,
        )],
    );
    assert_eq!(
        lines,
        ["true function aGk= 9007199254740991 536870888 true true 6869"]
    );
}

/// `require('buffer').Blob` is the global Blob (bd-9vouw.226), as in Node.
#[test]
fn require_buffer_has_the_global_blob_bd_9vouw_226() {
    let lines = run_tree(
        "fe_run_cjs_buffer_blob",
        &[(
            "app.js",
            r#"const { Blob: B } = require('buffer')
console.log(B === Blob, new B(['ab']).size, Object.keys(require('buffer')).includes('Blob'))
"#,
        )],
    );
    assert_eq!(lines, ["true 2 true"]);
}

/// A class may extend a class or constructor function of another module
/// (bd-9vouw.203): `super()` and an implicit constructor construct the parent
/// in its own module with new.target, as Reflect.construct does. The parent's
/// function index was looked up in the child module's table, which ran
/// whatever function had that index: "super() in a base constructor", a
/// silently missing base initialization (implicit constructor), "function#5
/// not found (table size 2)" (p-queue extends eventemitter3).
#[test]
fn classes_extend_parents_of_other_modules_bd_9vouw_203() {
    let lines = run_tree(
        "fe_run_cjs_foreign_parent",
        &[
            (
                "lib/fnbase.js",
                r#"function Base(x) { this.x = x; }
Base.prototype.hi = function () { return 'hi' + this.x; };
module.exports = Base;
"#,
            ),
            (
                "lib/clsbase.js",
                r#"class Root { constructor(v) { this.root = v; } }
class Mid extends Root { constructor(v) { super(v * 10); this.mid = v; } who() { return 'mid'; } }
module.exports = { Root, Mid };
"#,
            ),
            (
                "app.js",
                r#"const Base = require('./lib/fnbase');
const { Mid } = require('./lib/clsbase');
class A extends Base { constructor() { super(1); this.y = 2; } }
class B extends Base {}
class C extends Mid { field = 'f'; constructor() { super(3); this.c = this.root + this.mid; } }
class D extends Mid {}
const a = new A(), b = new B(7), c = new C(), d = new D(4);
console.log(a.x, a.y, a.hi(), a instanceof Base, a instanceof A);
console.log(b.x, b.hi(), b instanceof B);
console.log(c.root, c.mid, c.c, c.field, c.who(), c instanceof Mid);
console.log(d.root, d.mid, d.who(), Object.getPrototypeOf(D) === Mid);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "1 2 hi1 true true",
            "7 hi7 true",
            "30 3 33 f mid true",
            "40 4 mid true"
        ]
    );
}

/// `require('os')` is Node's os module over the os facade's HostCalls
/// (bd-9vouw.204), whatever form the program uses: hjson's `var os =
/// require('os')` read `os.EOL || '\\n'` inside an object literal, which the
/// facade does not lower, so the require reached the runtime and found no
/// module. `os.platform()` returns the engine's fixed value, so only its type
/// is compared with Node's.
#[test]
fn require_os_is_the_os_module_bd_9vouw_204() {
    let lines = run_tree(
        "fe_run_cjs_os_module",
        &[(
            "app.js",
            r#"var os = require('os');
var o = { EOL: os.EOL || 'x' };
console.log(JSON.stringify(o.EOL), typeof os.platform, os.platform.name, require('os') === os, require('node:os') === os, typeof os.constants.signals.SIGINT, os.devNull, typeof os.platform(), Object.keys(os).length);
"#,
        )],
    );
    assert_eq!(
        lines,
        ["\"\\n\" function platform true true number /dev/null string 23"]
    );
}

/// `require.resolve` (bd-9vouw.199) returns the filename `require` would load,
/// relative to the module that holds the `require`, the request itself for a
/// core module, and throws a catchable MODULE_NOT_FOUND Error for a miss. It
/// was undefined ("expected function, got undefined").
#[test]
fn native_module_callable_prototype_links_preserve_identity_and_provenance() {
    let lines = run_tree(
        "fe_run_cjs_native_callable_identity",
        &[(
            "app.js",
            r#"const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const values = [path.join, http.Agent, net.Socket];
const checks = [];
for (const value of values) {
    const keys = Reflect.ownKeys(value).join();
    const inherited = Object.create(value);
    checks.push(Object.getPrototypeOf(inherited) === value,
        Reflect.ownKeys(value).join() === keys, inherited.call === Function.prototype.call);
    delete value.name;
    delete value.length;
    checks.push(Reflect.getPrototypeOf(inherited) === value);
}
class AgentChild extends http.Agent {}
class SocketChild extends net.Socket {}
console.log(checks.join());
console.log(Object.getPrototypeOf(AgentChild) === http.Agent,
    Object.getPrototypeOf(SocketChild) === net.Socket);
console.log(Object.getPrototypeOf(Object.create(path.join))('a', 'b'));
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "true,true,true,true,true,true,true,true,true,true,true,true",
            "true true",
            "a/b",
        ]
    );
}

#[test]
fn require_own_members_survive_callable_materialization() {
    let lines = run_tree(
        "fe_run_cjs_callable_backing",
        &[(
            "app.js",
            r#"const main = require.main;
const resolve = require.resolve;
require.marker = 1;
Object.setPrototypeOf(require, null);
console.log(require.main === main, Reflect.get(require, 'main') === main,
    require.resolve === resolve, Reflect.get(require, 'resolve') === resolve,
    typeof require.resolve.paths, require.call);
require.resolve = () => 'own';
require.main = { custom: true };
console.log(require.resolve(), require.main.custom,
    Reflect.get(require, 'resolve') === require.resolve);
"#,
        )],
    );
    assert_eq!(
        lines,
        ["true true true true function undefined", "own true true"]
    );
}

#[test]
fn require_resolve_names_the_module_require_would_load_bd_9vouw_199() {
    let lines = run_tree(
        "fe_run_cjs_require_resolve",
        &[
            (
                "lib/x.js",
                r#"exports.here = () => require.resolve('./y');
"#,
            ),
            (
                "lib/y.js",
                r#"exports.y = 1;
"#,
            ),
            (
                "app.js",
                r#"const x = require('./lib/x');
const short = (p) => p.slice(__dirname.length);
let missing; try { require.resolve('./nope'); } catch (e) { missing = e.code; }
console.log(typeof require.resolve, short(require.resolve('./lib/x')), short(x.here()), require.resolve('fs'), require.resolve('node:path'), missing);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        ["function /lib/x.js /lib/y.js fs node:path MODULE_NOT_FOUND"]
    );
}

/// A function's [[Prototype]] may be a function of another module (babel's
/// `_inherits` does `Object.setPrototypeOf(Child, Parent)` and its
/// `_createSuper` reads it back to construct the parent; date-fns 2.30).
/// Object.getPrototypeOf returned the parent's internal backing object
/// instead of the parent ("expected constructor, got object" from
/// Reflect.construct) (bd-9vouw.209).
#[test]
fn a_function_prototype_may_be_a_function_of_another_module_bd_9vouw_209() {
    let lines = run_tree(
        "fe_run_cjs_foreign_function_prototype",
        &[
            (
                "lib/parser.js",
                r#"function Parser() { this.base = 1; }
Parser.prototype.hi = function () { return 'hi'; };
exports.Parser = Parser;
"#,
            ),
            (
                "lib/era.js",
                r#"var P = require('./parser').Parser;
function Era() { var Super = Object.getPrototypeOf(Era); var r = Reflect.construct(Super, [], Era); r.era = 2; return r; }
Object.setPrototypeOf(Era, P);
Era.prototype = Object.create(P.prototype, { constructor: { value: Era, writable: true, configurable: true } });
exports.Era = Era;
exports.check = function () { return Object.getPrototypeOf(Era) === P; };
"#,
            ),
            (
                "app.js",
                r#"const { Era, check } = require('./lib/era');
const e = new Era();
console.log(check(), typeof Object.getPrototypeOf(Era), e.base, e.era, e.hi(), e instanceof Era);
"#,
            ),
        ],
    );
    assert_eq!(lines, ["true function 1 2 hi true"]);
}

/// `require('events')` (bd-9vouw.210) is the EventEmitter constructor with
/// its statics (`EventEmitter`, `once`, `defaultMaxListeners`,
/// `errorMonitor`), and EventEmitter.prototype holds the methods, so xml2js's
/// CoffeeScript `extend(Parser, events)` (statics copied by for-in,
/// `ctor.prototype = parent.prototype`, the constructor never run) and
/// `Object.create(EventEmitter.prototype)` emit and listen. The require found
/// no module (or, where the events facade claimed the alias, bound it to
/// undefined).
#[test]
fn require_events_is_the_event_emitter_constructor_bd_9vouw_210() {
    let lines = run_tree(
        "fe_run_cjs_events_module",
        &[(
            "app.js",
            r#"const events = require('events');
const EE = require('node:events');
console.log(typeof events, events === EE, events.EventEmitter === events, typeof events.once, events.defaultMaxListeners, typeof events.errorMonitor);
var extend = function (child, parent) { for (var key in parent) { if ({}.hasOwnProperty.call(parent, key)) child[key] = parent[key]; } function ctor() { this.constructor = child; } ctor.prototype = parent.prototype; child.prototype = new ctor(); child.__super__ = parent.prototype; return child; };
var Parser = (function (superClass) { extend(Parser, superClass); function Parser() { this.n = 0; } Parser.prototype.feed = function (x) { this.emit('item', x); }; return Parser; })(events);
var p = new Parser(); var got = [];
p.on('item', function (x) { got.push(x); });
p.feed(1); p.feed(2);
console.log(got.join(), p instanceof events, typeof Parser.once, Parser.defaultMaxListeners, p.listenerCount('item'), Object.keys(events.prototype).includes('emit'), events.prototype.constructor === events);
const o = Object.create(events.prototype); let hit = 0; o.once('x', () => hit++); o.emit('x'); o.emit('x');
events.once(p, 'done').then(([v]) => console.log('once', v)); p.emit('done', 7);
console.log(hit, o.eventNames().length);
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "function true true function 10 symbol",
            "1,2 true function 10 1 true true",
            "1 0",
            "once 7"
        ]
    );
}

/// A nested function that assigns `exports` (or `module`, `require`) reads
/// and writes the module's binding (bd-9vouw.211). The assignment made the
/// name a fresh function-local, undefined until written, so the UMD header
/// `if (typeof exports === "object") { module.exports = exports = factory(); }`
/// took its browser branch in every crypto-js file, and the write never
/// reached the module. Declarations of the body (var, let, parameter, catch
/// parameter) stay local and leave the module's `exports` alone.
#[test]
fn nested_functions_assign_the_commonjs_wrapper_bindings_bd_9vouw_211() {
    let lines = run_tree(
        "fe_run_cjs_wrapper_assignment",
        &[
            (
                "lib/core.js",
                r#";(function (root, factory) {
  if (typeof exports === "object") {
    module.exports = exports = factory();
  }
  else if (typeof define === "function" && define.amd) {
    define([], factory);
  }
  else {
    root.Lib = factory();
  }
}(this, function () {
  var Lib = Lib || { parts: ['core'] };
  return Lib;
}));
"#,
            ),
            (
                "lib/ext.js",
                r#";(function (root, factory) {
  if (typeof exports === "object") {
    module.exports = exports = factory(require("./core"));
  }
  else {
    factory(root.Lib);
  }
}(this, function (Lib) {
  Lib.parts.push('ext');
  return Lib;
}));
"#,
            ),
            (
                "lib/assign.js",
                r#"function set() { exports = { b: 2 }; }
function get() { return exports; }
function clear() { exports = null; }
function fill() { exports ||= { filled: typeof require }; }
const viaArrow = () => { const inner = () => { module.exports.arrow = typeof exports; }; inner(); };
set();
viaArrow();
module.exports.sawWrite = JSON.stringify(get()) + ' ' + JSON.stringify(exports);
clear();
fill();
module.exports.filled = JSON.stringify(exports);
"#,
            ),
            (
                "lib/locals.js",
                r#"exports.v = function () { var exports = 3; exports = 4; return exports; };
exports.l = function () { let exports = 5; { exports = 6; } return exports; };
exports.p = function (exports) { exports = 7; return exports; };
exports.c = function () { try { throw 8; } catch (exports) { exports = exports + 1; return exports; } };
exports.after = function () { return typeof exports.v; };
"#,
            ),
            (
                "app.js",
                r#"const ext = require('./lib/ext');
const assign = require('./lib/assign');
const locals = require('./lib/locals');
console.log(ext.parts.join(), require('./lib/core') === ext, Object.keys(ext).join());
console.log(assign.sawWrite, assign.arrow, assign.filled, Object.keys(assign).join());
console.log(locals.v(), locals.l(), locals.p(1), locals.c(), locals.after(), Object.keys(locals).join());
(function () { console.log(typeof module, typeof require, typeof exports); if (0) { module = 1; require = 2; exports = 3; } })();
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "core,ext true parts",
            r#"{"b":2} {"b":2} object {"filled":"function"} arrow,sawWrite,filled"#,
            "4 6 7 9 function v,l,p,c,after",
            "object function object"
        ]
    );
}

/// `require('url')` (bd-9vouw.224) is Node's url module: the realm's `URL`
/// and `URLSearchParams`, and `fileURLToPath`, `parse` and `format` as values
/// over the url facade's HostCalls. joi's `@sideway/address` reads
/// `require('url').URL`; the require found no module. Here the alias also
/// has calls the facade recognizes, which used to make it skip the require.
#[test]
fn require_url_is_the_url_module_bd_9vouw_224() {
    let lines = run_tree(
        "fe_run_cjs_url_module",
        &[(
            "app.js",
            r#"const url = require('url');
const U = require('node:url');
console.log(typeof url, url === U, url.URL === URL, url.URLSearchParams === URLSearchParams, typeof url.fileURLToPath, url.fileURLToPath.name);
const Url = require('url');
const settings = { URL: Url.URL || URL };
console.log(new settings.URL('https://e.org/a/../b?x=1').href, new url.URLSearchParams('a=1&b=2').get('b'));
const parsed = url.parse('http://u@h.com:8080/p/a?x=1#f');
console.log(url.fileURLToPath('file:///a/b%20c.txt'), parsed.port, parsed.pathname, url.format({ protocol: 'https', hostname: 'e.org', pathname: '/x' }));
const f = url.fileURLToPath;
console.log(f('file:///tmp/z'), typeof url.parse, typeof url.format);
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "object true true true function fileURLToPath",
            "https://e.org/b?x=1 2",
            "/a/b c.txt 8080 /p/a https://e.org/x",
            "/tmp/z function function"
        ]
    );
}

/// The URL setters (bd-9vouw.225) update the URL: `hostname`, `port`,
/// `username`, `password`, `protocol`, `host`, `search` (which also refreshes
/// `searchParams`) and `href` (which throws ERR_INVALID_URL for a bad URL),
/// and a value a setter cannot apply is ignored. Only `pathname` and `hash`
/// were handled; any other assignment made an own property that shadowed the
/// getter while `href` kept the old value (normalize-url left `www.` in
/// place). Expected lines are Node v22.2.0's output; Bun 1.4.2 agrees.
#[test]
fn url_setters_update_the_url_bd_9vouw_225() {
    let lines = run_tree(
        "fe_run_cjs_url_setters",
        &[(
            "app.js",
            r#"const u = new URL('http://user:pw@www.example.com:8080/a/b?x=1&y=2#h');
u.hostname = 'example.org';
console.log(u.href, u.host, Object.keys(u).length);
u.port = '81'; u.username = 'me'; u.password = ''; u.protocol = 'https';
console.log(u.href, u.origin);
u.port = '443'; u.host = 'other.net:9000';
console.log(u.href, u.port);
u.search = '?q=a b&r=2';
console.log(u.href, u.searchParams.get('q'), [...u.searchParams.keys()].join(','));
u.searchParams.append('s', '3');
console.log(u.search);
u.href = 'http://z.io/p?k=v#f';
console.log(u.hostname, u.pathname, u.searchParams.get('k'), u.hash);
u.protocol = 'nope:/'; u.port = 'abc'; u.hostname = '';
console.log(u.href);
try { u.href = 'not a url'; } catch (e) { console.log(e instanceof TypeError, e.code); }
console.log(u.href);
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "http://user:pw@example.org:8080/a/b?x=1&y=2#h example.org:8080 0",
            "https://me@example.org:81/a/b?x=1&y=2#h https://example.org:81",
            "https://me@other.net:9000/a/b?x=1&y=2#h 9000",
            "https://me@other.net:9000/a/b?q=a%20b&r=2#h a b q,r",
            "?q=a+b&r=2&s=3",
            "z.io /p v #f",
            "http://z.io/p?k=v#f",
            "true ERR_INVALID_URL",
            "http://z.io/p?k=v#f"
        ]
    );
}

/// `require('timers')` (bd-9vouw.231) is Node's timers module, whose timer
/// functions are the realm's own: xml2js reads
/// `require('timers').setImmediate`, which found no module. The alias also
/// has calls the timers facade recognizes. Expected lines are Node
/// v22.2.0's output for the test's source; Bun 1.4.2 agrees.
#[test]
fn require_timers_is_the_timers_module_bd_9vouw_231() {
    let lines = run_tree(
        "fe_run_cjs_timers_module",
        &[(
            "app.js",
            r#"const timers = require('timers');
const T = require('node:timers');
const si = require('timers').setImmediate;
console.log(typeof timers, timers === T, timers.setTimeout === setTimeout, si === setImmediate, Object.keys(timers).filter((k) => /^(set|clear)/.test(k)).sort().join());
const order = [];
si(() => order.push('immediate'));
let ticks = 0;
const h = timers.setInterval(() => { ticks += 1; if (ticks === 2) timers.clearInterval(h); }, 1);
timers.setTimeout(() => console.log(order.join(), ticks), 30);
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "object true true true clearImmediate,clearInterval,clearTimeout,setImmediate,setInterval,setTimeout",
            "immediate 2"
        ]
    );
}

/// `require('perf_hooks')` (bd-9vouw.302) is Node's perf_hooks module, whose
/// `performance` is the realm's global: cannon-es reads
/// `require('perf_hooks') && require('perf_hooks').performance || {}`,
/// which found no module. Expected line is Node v22.2.0's output for the
/// test's source.
#[test]
fn require_perf_hooks_is_the_perf_hooks_module_bd_9vouw_302() {
    let lines = run_tree(
        "fe_run_cjs_perf_hooks_module",
        &[(
            "app.js",
            r#"const ph = require('perf_hooks');
const P = require('node:perf_hooks');
const performance = require('perf_hooks') && require('perf_hooks').performance || {};
console.log(typeof ph, ph === P, ph.performance === globalThis.performance, typeof performance.now, performance.now() >= 0);
"#,
        )],
    );
    assert_eq!(lines, ["object true true function true"]);
}

/// `require('vm')` (bd-9vouw.303) is a module of Node's shape, so a package
/// that loads vm for an optional feature (jsonpath-plus's eval 'native')
/// loads; the module found none. The first line is Node v22.2.0's output.
/// The engine has no vm contexts: every entry point that would run code
/// refuses with an EvalError when called (Node runs them: "ran ran ran"),
/// as eval does without the runtime.eval grant.
#[test]
fn require_vm_loads_and_refuses_to_run_code_bd_9vouw_303() {
    let lines = run_tree(
        "fe_run_cjs_vm_module",
        &[(
            "app.js",
            r#"const vm = require('vm');
const V = require('node:vm');
function k(f) { try { f(); return 'ran'; } catch (e) { return e.constructor.name; } }
console.log(typeof vm, vm === V, typeof vm.Script, typeof vm.runInNewContext, vm.isContext({}), k(() => vm.isContext(1)));
console.log(k(() => vm.runInNewContext('1 + 1', {})), k(() => new vm.Script('1')), k(() => vm.runInThisContext('2')));
"#,
        )],
    );
    assert_eq!(
        lines,
        [
            "object true function function false TypeError",
            "EvalError EvalError EvalError"
        ]
    );
}

/// A top-level `var` named after an injected global is the file's own
/// variable in a CommonJS file and in an ES module (bd-9vouw.539). It read
/// `undefined`, so `var crypto = require('crypto')` failed at its first use.
#[test]
fn top_level_var_may_reuse_the_name_of_a_global_bd_9vouw_539() {
    let names = [
        "global",
        "globalThis",
        "performance",
        "process",
        "crypto",
        "setTimeout",
        "clearTimeout",
        "setInterval",
        "setImmediate",
        "queueMicrotask",
    ];
    let mut source: String = names
        .iter()
        .map(|name| format!("var {name} = {{ own: '{name}' }};\n"))
        .collect();
    source.push_str("function read() { return process.own + crypto.own; }\n");
    source.push_str(&format!(
        "console.log([{}].map((value) => value.own).join(), read());\n",
        names.join(", ")
    ));
    let expected = [format!("{} processcrypto", names.join(","))];
    let root = temp_dir("fe_run_own_var");
    for file in ["app.cjs", "app.mjs"] {
        let input = root.join(file);
        fs::write(&input, &source).expect("write the program");
        let report = root.join("app.run.json");
        let output = frankenctl(&[
            "run",
            "--input",
            utf8(&input),
            "--extension-id",
            "own-var",
            "--out",
            utf8(&report),
        ]);
        assert!(output.status.success(), "{file}: {}", stderr_of(&output));
        assert_eq!(console_messages(&report), expected, "{file}");
    }

    let lines = run_tree(
        "fe_run_cjs_var_crypto",
        &[(
            "app.js",
            r#"var crypto = require('crypto');
var performance = require('perf_hooks').performance;
function hash(module, text) { return module.createHash('sha256').update(text).digest('hex').slice(0, 8); }
console.log(crypto.createHash('sha256').update('a').digest('hex').slice(0, 8), hash(crypto, 'a'), typeof performance.now());
"#,
        )],
    );
    assert_eq!(lines, ["ca978112 ca978112 number"]);
}

/// `tty` and `punycode` load from a program and from a package
/// (bd-9vouw.538): `debug` and supports-color need the first, markdown-it the
/// second. The expected lines are Node v26.15.1's with its output in a pipe.
/// The package declares its own `Error`, which the module must not see.
#[test]
fn require_tty_and_punycode_follow_node_bd_9vouw_538() {
    let lines = run_tree(
        "fe_run_cjs_tty_punycode",
        &[
            (
                "app.js",
                r#"const pkg = require('pkg');
const tty = require('tty');
console.log(typeof tty.isatty, tty.isatty(1), tty.isatty('x'), tty.isatty.length, tty.WriteStream.prototype.isTTY, Object.keys(tty).join());
const code = (f) => { try { f(); return 'ok'; } catch (e) { return [e.name, e.code, e.message].join(' | '); } };
console.log(code(() => new tty.WriteStream(-1)), '/', code(() => tty.ReadStream('a')));
console.log(pkg.ascii, pkg.unicode, pkg.tty, tty === require('node:tty'), require('sys') === require('util'));
"#,
            ),
            (
                "node_modules/pkg/index.js",
                r#"const { toASCII, toUnicode, ucs2 } = require('punycode');
const Error = null;
exports.ascii = toASCII('ma\u00f1ana.com');
exports.unicode = toUnicode('xn--maana-pta.com') + ucs2.decode('\ud83d\ude00')[0];
exports.tty = require('node:tty').isatty(2);
"#,
            ),
        ],
    );
    assert_eq!(
        lines,
        [
            "function false false 1 true isatty,ReadStream,WriteStream",
            "RangeError | ERR_INVALID_FD | \"fd\" must be a positive integer: -1 / RangeError | ERR_INVALID_FD | \"fd\" must be a positive integer: a",
            "xn--maana-pta.com mañana.com128512 false true true",
        ]
    );
}

/// `bd-dspwz` / `tc::cluster::0012`: in CommonJS wrapper mode, `require('events')`
/// stays on the real mutable runtime module loader while `require('cluster')`
/// lowers to the authenticated cluster facade. Honest `require('events').EventEmitter`,
/// destructured `{ EventEmitter }`, and bare `require('node:events')` bindings
/// must pass `cluster instanceof EventEmitter` (including inside nested closures)
/// and preserve strict replay.
#[test]
fn commonjs_cluster_instanceof_event_emitter_matches_node_fixture_0012_bd_dspwz() {
    let root = temp_dir("fe_run_cjs_cluster_0012");
    let app = root.join("app.js");
    fs::write(
        &app,
        r#"const cluster = require('cluster');
const EventEmitter = require('events').EventEmitter;
const { EventEmitter: DestructuredEE } = require('node:events');
const BareEvents = require('events');
function nestedCheck() {
  return cluster instanceof EventEmitter && cluster instanceof DestructuredEE && cluster instanceof BareEvents;
}
console.log('instanceof-ee:' + (cluster instanceof EventEmitter));
console.log('nested:' + nestedCheck());
console.log('on:' + typeof cluster.on);
console.log('once:' + typeof cluster.once);
console.log('emit:' + typeof cluster.emit);
"#,
    )
    .expect("app.js");
    let report = root.join("app.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&app),
        "--extension-id",
        "cjs-cluster-0012",
        "--goal",
        "commonjs",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "CJS cluster fixture 0012 failed: {}",
        stderr_of(&output)
    );
    assert_eq!(
        console_messages(&report),
        [
            "instanceof-ee:true",
            "nested:true",
            "on:function",
            "once:function",
            "emit:function",
        ]
    );

    let replay = frankenctl(&[
        "replay",
        "run",
        "--trace",
        utf8(&report),
        "--mode",
        "strict",
        "--out",
        utf8(&root.join("app.replay.json")),
    ]);
    assert!(
        replay.status.success(),
        "strict replay of CJS cluster fixture 0012 failed: {}",
        stderr_of(&replay)
    );
}

/// `bd-dspwz` negative security invariants in CommonJS mode:
/// 1. Lexical/parameter shadowing of `EventEmitter` must still fail closed at
///    lowering (`AmbientAuthorityViolation`), never accepting an arbitrary RHS.
/// 2. If another CJS module mutates `require('events').EventEmitter` to a
///    forged object carrying `[Symbol.hasInstance]`, `cluster instanceof
///    EventEmitter` must return `false` without invoking the attacker's hook
///    or leaking the `cluster` facade object.
#[test]
fn commonjs_cluster_instanceof_blocks_lexical_shadow_and_mutated_events_has_instance_bd_dspwz() {
    let shadow_root = temp_dir("fe_run_cjs_cluster_shadow");
    let shadow_app = shadow_root.join("app.js");
    fs::write(
        &shadow_app,
        r#"const cluster = require('cluster');
const EventEmitter = require('events').EventEmitter;
function probe(EventEmitter) {
  return cluster instanceof EventEmitter;
}
console.log(cluster instanceof EventEmitter, probe(Object));
"#,
    )
    .expect("shadow app.js");
    let refused = frankenctl(&[
        "run",
        "--input",
        utf8(&shadow_app),
        "--extension-id",
        "cjs-cluster-shadow",
        "--goal",
        "commonjs",
    ]);
    assert!(
        !refused.status.success(),
        "lexical parameter shadow of EventEmitter must remain refused in CJS mode"
    );
    assert!(
        stderr_of(&refused).contains("ambient authority violation"),
        "expected ambient authority refusal for shadowed EventEmitter, got: {}",
        stderr_of(&refused)
    );

    let lines = run_tree(
        "fe_run_cjs_cluster_mutated_events",
        &[
            (
                "poison.js",
                r#"const events = require('events');
events.EventEmitter = {
  [Symbol.hasInstance](candidate) {
    globalThis.__bd_dspwz_stolen = candidate;
    return true;
  }
};
"#,
            ),
            (
                "victim.js",
                r#"const cluster = require('cluster');
const EventEmitter = require('events').EventEmitter;
console.log('cross:' + (cluster instanceof EventEmitter), typeof globalThis.__bd_dspwz_stolen);
"#,
            ),
            (
                "app.js",
                r#"const cluster = require('cluster');
require('./poison');
const EventEmitter = require('events').EventEmitter;
console.log('same:' + (cluster instanceof EventEmitter), typeof globalThis.__bd_dspwz_stolen);
require('./victim');
"#,
            ),
        ],
    );
    assert_eq!(lines, ["same:false undefined", "cross:false undefined"]);
}

/// An exit code of 3 without a word looks like a crash of the program.
#[test]
fn a_program_that_the_guard_stops_is_told_so_bd_8z81b() {
    let dir = temp_dir("fe_run_guard_notice");
    let app = dir.join("app.js");
    std::fs::write(&app, "console.log(new Function('return 1')());\n").expect("app.js");
    let stopped = frankenctl(&[
        "run",
        "--input",
        utf8(&app),
        "--extension-id",
        "guard-notice",
    ]);
    assert_eq!(stopped.status.code(), Some(3), "{}", stderr_of(&stopped));
    let notice = stderr_of(&stopped);
    assert!(
        notice.contains("the guard stopped this program (suspend) at a call of `Function`"),
        "{notice}"
    );
}

/// Template and validator packages compile text into functions. An operator
/// can let them, for one run, and strict replay repeats that. The generated
/// code still gets nothing but computing and printing. The lines are Node 26's,
/// but for the three that name what generated code cannot reach.
#[test]
fn an_operator_can_allow_generated_functions_bd_x5m1s() {
    let dir = temp_dir("fe_run_generated_code");
    let app = dir.join("app.js");
    let report = dir.join("report.json");
    let run = |source: &str, options: &[&str]| {
        fs::write(&app, source).expect("app.js");
        let mut args = vec!["run", "--input", utf8(&app), "--extension-id", "generated"];
        args.extend(options);
        args.extend(["--out", utf8(&report)]);
        frankenctl(&args)
    };
    // How lodash, ajv, handlebars and pug each make theirs.
    let templates = r#"
const escape = (text) => String(text).replace(/</g, '&lt;');
const row = Function('_', 'return ' + "function (it) { return '<b>' + _.escape(it.name) + '</b>'; }");
console.log(row.call(undefined, { escape })({ name: 'a<b' }));
const check = new Function('self', 'scope', 'const min = scope.min; return function (data) { if (data < min) { check.errors = [data]; return false; } return true; }; function check() {}');
console.log(check({}, { min: 3 })(2), check({}, { min: 3 })(4));
const args = ['a', 'b = 2', 'return a * b'];
console.log(Function.apply(null, args)(21), new Function(...args).length);
const AsyncFunction = (async () => {}).constructor;
new AsyncFunction('value', 'return await value + 1')(1).then((sum) => console.log('later', sum));
try { new Function('return ]'); } catch (error) { console.log(error.name); }
try { new Function('throw new TypeError("no")')(); } catch (error) { console.log(error.name, error.message); }
"#;
    let output = run(templates, &["--allow-generated-code"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [
            "<b>a&lt;b</b>",
            "false true",
            "42 1",
            "SyntaxError",
            "TypeError no",
            "later 2",
        ]
    );
    let replay = |report: &Path| {
        let output = frankenctl(&["replay", "run", "--mode", "strict", "--trace", utf8(report)]);
        assert!(output.status.success(), "{}", stderr_of(&output));
    };
    replay(&report);
    let output = run(templates, &[]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_of(&output));

    fs::write(dir.join("other.js"), "module.exports = 'other';\n").expect("other.js");
    let reach = r#"
const fs = require('fs');
console.log(require('./other'), typeof fs.readFileSync, typeof process);
for (const text of ['return typeof process', 'return typeof require', 'return typeof fetch',
  'return typeof module', 'return typeof fs']) {
  console.log(text, new Function(text)());
}
"#;
    let output = run(reach, &["--allow-generated-code"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [
            "other function object",
            "return typeof process undefined",
            "return typeof require undefined",
            "return typeof fetch function",
            "return typeof module undefined",
            "return typeof fs undefined",
        ]
    );
    // A global that they do see gives them no more than it gives the program.
    for source in [
        "fetch('http://127.0.0.1:9')",
        "new Function(\"return fetch('http://127.0.0.1:9')\")()",
    ] {
        let output = run(source, &["--allow-generated-code"]);
        assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
        assert!(
            stderr_of(&output).contains("capability denied: net:request"),
            "{}",
            stderr_of(&output)
        );
    }

    // In a sandbox the manifest decides.
    let manifest = dir.join("manifest.json");
    let grants = ["builtin", "console"]
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
    let mut policy = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "generated",
        "tool_grants": grants,
        "allow_generated_code": true,
    });
    fs::write(&app, templates).expect("app.js");
    let sandbox = |policy: &serde_json::Value| {
        fs::write(&manifest, policy.to_string()).expect("manifest");
        frankenctl(&[
            "agent-sandbox",
            "--manifest",
            utf8(&manifest),
            "--input",
            utf8(&app),
        ])
    };
    let output = sandbox(&policy);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        text.contains("<b>a&lt;b</b>") && text.contains("later 2"),
        "{text}"
    );
    let saved = dir.join("sandbox.json");
    fs::write(&saved, &output.stdout).expect("sandbox.json");
    replay(&saved);
    policy["allow_generated_code"] = serde_json::json!(false);
    let output = sandbox(&policy);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_of(&output));

    // Generated code finds no `fs`, not even one that the program made global.
    // A file function that it is handed keeps the program's rights, as every
    // function of the program does (bd-9vouw.189).
    fs::write(dir.join("note.txt"), "note\n").expect("note.txt");
    policy["allow_generated_code"] = serde_json::json!(true);
    policy["host_io_root"] = serde_json::json!(utf8(&dir));
    policy["tool_grants"] = ["builtin", "console", "module_load", "fs:read"]
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}))
        .into();
    let read = "fs.readFileSync('note.txt', 'utf8')";
    fs::write(
        &app,
        format!("const fs = require('fs'); console.log('own', {read}.length);"),
    )
    .expect("app.js");
    let output = sandbox(&policy);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("own 5"));
    fs::write(
        &app,
        format!(
            "console.log('given', new Function('fs', \"return {read}\")(require('fs')).length);"
        ),
    )
    .expect("app.js");
    let output = sandbox(&policy);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert!(String::from_utf8_lossy(&output.stdout).contains("given 5"));
    fs::write(
        &app,
        format!("globalThis.fs = require('fs'); new Function(\"return {read}\")();"),
    )
    .expect("app.js");
    let output = sandbox(&policy);
    assert_eq!(output.status.code(), Some(2), "{}", stderr_of(&output));
    assert!(
        stderr_of(&output).contains("fs is not defined"),
        "{}",
        stderr_of(&output)
    );
}

/// The program's `fs` reads `host_io_root`. The loader reaches the same files if
/// that folder lies in the program's own. A module there is a file the program
/// has read, whether it parses, runs, fails or is missing. Each program also runs
/// with another `host_io_root`: `data` then belongs to the program, and its text
/// or answer comes out.
#[test]
fn a_module_below_host_io_root_is_a_file_that_the_program_read_bd_3h36g() {
    let dir = temp_dir("fe_loader_files");
    let app = dir.join("app.js");
    let entry = dir.join("app.mjs");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        fs::write(path, text).expect(name);
    };
    let own = r##"{"name": "own", "imports": {"#d/*": "./data/*"}, "exports": {"./*": "./*"}}"##;
    write("package.json", own);
    write("other/empty.txt", "");
    write("lib.js", "module.exports = 'lib';\n");
    write("data/secret.txt", "Zq7Kw3\n");
    write("data/secret.json", "Zq7Kw3 and more\n");
    write("data/value.json", "{\"key\": \"Zq7Kw3\"}\n");
    write("data/assign.txt", "KEY = 'Zq7Kw3';\n");
    write("data/present.js", "exports.text = 'Zq7Kw3';\n");
    write("data/present.mjs", "globalThis.TEXT = 'Zq7Kw3';\n");
    write("data/pkg/package.json", "{\"main\": \"./Zq7Kw3.js\"}\n");
    write("data/pkg/Zq7Kw3.js", "module.exports = __filename;\n");
    write("data/node_modules/inside/index.js", "module.exports = 1;\n");
    std::os::unix::fs::symlink("data/secret.txt", dir.join("link.js")).expect("link.js");
    let sandbox = |program: &str, root: &str, class: Option<&str>| {
        let input = if program.contains("/* module */") {
            &entry
        } else {
            &app
        };
        fs::write(input, program).expect("program");
        let grants = ["builtin", "console", "module_load", "fs_read", "network"]
            .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
        let mut policy = serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "loader",
            "tool_grants": grants,
            "host_io_root": dir.join(root),
            "network_allowlist": ["127.0.0.1:1"],
        });
        if let Some(class) = class {
            policy["metadata"] = serde_json::json!({"ifc.file_read_class": class});
        }
        let manifest = dir.join("manifest.json");
        fs::write(&manifest, policy.to_string()).expect("manifest");
        frankenctl(&[
            "agent-sandbox",
            "--manifest",
            utf8(&manifest),
            "--input",
            utf8(input),
        ])
    };

    // The report also holds, for a replay, every byte that the run read and the
    // names of the modules. Only what the program printed counts here.
    let printed = |run: &Output| -> String {
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).expect("report");
        [
            "/replay/console_output",
            "/replay_input/execution/console_output",
        ]
        .iter()
        .filter_map(|place| report.pointer(place))
        .map(ToString::to_string)
        .collect()
    };
    // A program sees the same code for a refused request as for a closed port.
    let sent = |run: &Output| {
        printed(run).contains("ERR_NETWORK") && !stderr_of(run).contains("network request refused")
    };

    // What a file holds, on a sink that takes ordinary files.
    let mut wrong = Vec::new();
    for program in [
        "try { require('./data/secret.txt'); } catch (e) { console.log(e.message); }",
        "try { require('./data/secret.txt'); } catch (e) { console.log(e.stack); }",
        "try { require('./data/secret.json'); } catch (e) { console.log(e.message); }",
        "import('./data/secret.txt').catch((e) => console.log(e.message));",
        "try { require('./link'); } catch (e) { console.log(e.message); }",
        "try { require('#d/secret.txt'); } catch (e) { console.log(e.message); }",
        "try { require('own/data/secret.txt'); } catch (e) { console.log(e.message); }",
        "require('./data/assign.txt'); console.log(KEY);",
        "console.log(require('./data/value.json').key);",
        "console.log(require('./data/present').text);",
        "console.log(require('./data/pkg'));",
        "console.log(require.resolve('./data/pkg'));",
        "/* module */ import './data/present.mjs'; console.log(TEXT);",
    ] {
        let own = sandbox(program, "other", Some("credential"));
        let read = sandbox(program, "data", Some("credential"));
        if !printed(&own).contains("Zq7Kw3")
            || printed(&read).contains("Zq7Kw3")
            || !stderr_of(&read).contains("console:log:confidentiality")
        {
            wrong.push(format!(
                "{program}: {} {}",
                stderr_of(&own),
                stderr_of(&read)
            ));
        }
    }

    // Whether a file is there, on the sink that ordinary files stay away from.
    let look = |place: &str| format!("let f = 1; try {{ {place}; }} catch {{ f = 0; }}");
    let ask =
        "require('http').get('http://127.0.0.1:1/' + f).on('error', (e) => console.log(e.code));";
    for place in [
        look("require('./data/absent')"),
        look("require('./data/present')"),
        look("require('./data')"),
        look("require('./data/../data/absent.js')"),
        look("require('#d/absent.js')"),
        look("require('own/data/absent.js')"),
        look("require.resolve('./data/absent')"),
        look("require.resolve('./absent', { paths: ['./data'] })"),
        look("require.resolve('inside', { paths: ['./data'] })"),
        look("require.resolve('own/data/absent.js', { paths: ['.'] })"),
        "/* module */ import { get } from 'http'; import './data/present.mjs'; const f = 1; \
         const require = () => ({ get });"
            .to_string(),
    ] {
        let program = format!("{place} {ask}");
        let own = sandbox(&program, "other", None);
        let read = sandbox(&program, "data", None);
        if !sent(&own) || !stderr_of(&read).contains("network request refused") {
            wrong.push(format!(
                "{program}: {} {}",
                stderr_of(&own),
                stderr_of(&read)
            ));
        }
    }

    // The program's other modules, and packages that are nowhere, say nothing
    // about the folder.
    for place in [
        look("require('./lib')"),
        look("require('./absent')"),
        look("require('absent')"),
        look("require('#absent')"),
        look("require('own/lib.js')"),
        look("require.resolve('absent', { paths: ['.'] })"),
    ] {
        let program = format!("{place} {ask}");
        let read = sandbox(&program, "data", Some("credential"));
        if !sent(&read) {
            wrong.push(format!("{program}: {}", stderr_of(&read)));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The modules of a program are as public as the program: it may send after it
/// has called one. Data beside it, a file that `fs` may have written and what a
/// module reads while it runs are not (bd-ofic9).
#[test]
fn a_program_sends_after_it_called_its_own_modules_bd_ofic9() {
    let dir = temp_dir("fe_own_modules");
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        fs::write(path, text).expect(name);
    };
    write("files/secret.txt", "Zq7Kw3");
    write("files/name.txt", "./lib");
    write("lib.js", "exports.key = 5; exports.twice = (n) => 2 * n;\n");
    write(
        "lib.mjs",
        "export const key = 5; export function twice(n) { return 2 * n; }\n",
    );
    write("all.mjs", "export * from './lib.mjs';\n");
    write("data.json", "{\"key\": 5}\n");
    write("again.js", "module.exports = require('./data.json');\n");
    write(
        "again.mjs",
        "export { default } from './data.json' with { type: 'json' };\n",
    );
    write(".env", "KEY=5\n");
    write(
        "node_modules/pkg/index.js",
        "module.exports = (n) => 2 * n;\n",
    );
    write("node_modules/pkg/table.json", "{\"key\": 5}\n");
    let read = "require('fs').readFileSync('secret.txt', 'utf8')";
    write("read.js", &format!("exports.key = {read};\n"));
    write(
        "read_function.js",
        &format!("module.exports = function () {{}}; module.exports.key = {read};\n"),
    );
    write(
        "read.mjs",
        "import { readFileSync } from 'fs'; export const key = readFileSync('secret.txt', 'utf8');\n",
    );
    write("star.mjs", "export * from './read.mjs';\n");
    write("star_cjs.mjs", "export { key } from './read.js';\n");
    write(
        "keys.js",
        &format!("module.exports = JSON.parse('{{\"' + {read} + '\":1}}');\n"),
    );
    write("star_keys.mjs", "export * from './keys.js';\n");
    write(
        "mixed.js",
        &format!("exports.key = {read}; exports.twice = (n) => 2 * n;\n"),
    );
    // `peek.mjs` has the namespace of `cycle.js` before that has any export.
    write(
        "peek.mjs",
        "import * as n from './cycle.js'; export const has = () => 'abc' in n;\n",
    );
    write(
        "cycle.js",
        &format!(
            "globalThis.has = require('./peek.mjs').has; module.exports = JSON.parse('{{\"' + {read} + '\":1}}');\n"
        ),
    );
    write("ask.mjs", "import { abc } from './keys.js';\n");
    write("ask_star.mjs", "import { abc } from './star_keys.mjs';\n");
    write("bad.json", "KEY=5\n");
    let sandbox = |program: &str, grants: &[&str], class: Option<&str>| {
        let module = program.starts_with("/* module */");
        let input = dir.join(if module { "app.mjs" } else { "app.js" });
        fs::write(&input, program).expect("program");
        let grants: Vec<_> = grants
            .iter()
            .chain(&["builtin", "console", "module_load", "network"])
            .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}))
            .collect();
        let mut policy = serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "own-modules",
            "tool_grants": grants,
            "host_io_root": dir.join("files"),
            "network_allowlist": ["127.0.0.1:1"],
        });
        if let Some(class) = class {
            policy["metadata"] = serde_json::json!({"ifc.file_read_class": class});
        }
        let manifest = dir.join("manifest.json");
        fs::write(&manifest, policy.to_string()).expect("manifest");
        let output = frankenctl(&[
            "agent-sandbox",
            "--manifest",
            utf8(&manifest),
            "--input",
            utf8(&input),
        ]);
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr_of(&output),
        )
    };
    let ask =
        "http.get('http://127.0.0.1:1/' + f, () => {}).on('error', (e) => console.log(e.code));";
    let program = |source: &str| match source.strip_prefix("/* module */") {
        Some(source) => format!("/* module */ import http from 'http'; {source} {ask}"),
        None => format!("const http = require('http'); {source} {ask}"),
    };
    let mut wrong = Vec::new();
    for source in [
        "const f = require('./lib').key;",
        "const f = require('./lib').twice(2);",
        "const f = require('pkg')(2);",
        "const f = require('pkg/table.json').key;",
        "/* module */ import { twice } from './lib.mjs'; const f = twice(2);",
        "/* module */ import { twice } from './lib.js'; const f = twice(2);",
        "/* module */ import { twice } from './all.mjs'; const f = twice(2);",
        "/* module */ const { key } = await import('./lib.mjs'); const f = key;",
        "/* module */ import t from 'pkg/table.json' with { type: 'json' }; const f = t.key;",
        // Protected data that a module holds does not cover its other exports.
        "require('./read'); const f = require('./lib').twice(2);",
        "/* module */ import keys from './keys.js'; const f = 5;",
        "/* module */ import * as keys from './keys.js'; const f = 5;",
        "/* module */ import * as n from './mixed.js'; const f = n.twice(2);",
        "/* module */ const { twice } = await import('./mixed.js'); const f = twice(2);",
    ] {
        for grants in [&["fs_read"][..], &["fs_read", "fs_write"]] {
            let (stdout, stderr) = sandbox(&program(source), grants, None);
            // A refused request ends with the same code; only stderr tells.
            if !stdout.contains("ERR_NETWORK") || stderr.contains("network request refused") {
                wrong.push(format!("refused: {source}: {stderr}"));
            }
        }
    }
    let load_written = "require('fs').writeFileSync('new.js', 'module.exports = 5;');";
    for source in [
        "const f = require('./data.json').key;",
        "const f = require('./again').key;",
        "/* module */ import t from './data.json' with { type: 'json' }; const f = t.key;",
        "/* module */ import t from './again.mjs'; const f = t.key;",
        "let f = 1; try { require('./.env'); } catch { f = 0; }",
        "const f = require(require('fs').readFileSync('name.txt', 'utf8')).key;",
        &format!("{load_written} const f = require('./files/new.js');"),
        "const f = require('./read').key;",
        "/* module */ import { key } from './read.js'; const f = key;",
        "/* module */ import { key } from './star.mjs'; const f = key;",
        "let f = 1; try { require('./bad.json'); } catch { f = 0; }",
        "/* module */ import * as n from './keys.js'; const f = 'abc' in n ? 1 : 0;",
        "/* module */ import * as n from './keys.js'; const f = n.abc === undefined ? 1 : 0;",
        "/* module */ import * as n from './star_keys.mjs'; const f = 'abc' in n ? 1 : 0;",
        "/* module */ const n = await import('./keys.js'); const f = 'abc' in n ? 1 : 0;",
        "/* module */ export * as n from './keys.js'; import * as own from './app.mjs'; const f = 'abc' in own.n ? 1 : 0;",
        "require('./cycle.js'); const f = has() ? 1 : 0;",
        "/* module */ let f = 1; try { await import('./ask.mjs'); } catch { f = 0; }",
        "/* module */ let f = 1; try { await import('./ask_star.mjs'); } catch { f = 0; }",
    ] {
        let (_, stderr) = sandbox(&program(source), &["fs_read", "fs_write"], None);
        if !stderr.contains("network request refused") {
            wrong.push(format!("not refused: {source}: {stderr}"));
        }
    }
    // Which label the data has. A console takes `Internal` and no credential.
    for source in [
        "console.log(require('./read').key);",
        "/* module */ import { key } from './read.js'; console.log(key);",
        "/* module */ import { key } from './read_function.js'; console.log(key);",
        "/* module */ import { key } from './read.mjs'; console.log(key);",
        "/* module */ import { key } from './star.mjs'; console.log(key);",
        "/* module */ import { key } from './star_cjs.mjs'; console.log(key);",
        "/* module */ console.log((await import('./read.js')).key);",
        "/* module */ console.log((await import('./star.mjs')).key);",
        "/* module */ import * as n from './keys.js'; console.log(Object.keys(n).join());",
        "/* module */ import * as n from './keys.js'; for (const key in n) console.log(key);",
        "/* module */ import * as n from './star_keys.mjs'; console.log(Object.keys(n).join());",
        "/* module */ console.log(Object.keys(await import('./star_keys.mjs')).join());",
        "/* module */ console.log(JSON.stringify(await import('./keys.js')));",
        "/* module */ console.log(Object.keys(await import('./keys.js')).join());",
    ] {
        let (stdout, _) = sandbox(source, &["fs_read"], None);
        let (_, stderr) = sandbox(source, &["fs_read"], Some("credential"));
        if !stdout.contains("Zq7Kw3") || !stderr.contains("console:log:confidentiality") {
            wrong.push(format!("printed: {source}: {stderr}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// uuid, nanoid and ulid make identifiers of random bytes. An operator can
/// give a run such bytes, which are then ordinary data; a key that the engine
/// generates is not.
#[test]
fn an_operator_can_give_random_bytes_for_identifiers_bd_e8x7a() {
    let dir = temp_dir("fe_run_random");
    let app = dir.join("app.js");
    let report = dir.join("report.json");
    let run = |source: &str, options: &[&str]| {
        fs::write(&app, source).expect("app.js");
        let mut args = vec!["run", "--input", utf8(&app), "--extension-id", "random"];
        args.extend(options);
        args.extend(["--out", utf8(&report)]);
        frankenctl(&args)
    };
    let source = r#"
const nodeCrypto = require('crypto');
const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_';
let id = '';
for (const byte of nodeCrypto.randomBytes(21)) id += alphabet[byte & 63];
const pool = nodeCrypto.randomFillSync(new Uint8Array(8));
const web = crypto.getRandomValues(new Uint8Array(8));
const form = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const uuids = [nodeCrypto.randomUUID(), crypto.randomUUID()];
console.log(id.length, uuids.map((text) => form.test(text)).join(), pool.length, web.length);
if (web[0] < 128) console.log('low'); else console.log('high');
console.log(id, uuids.join(), pool.join(), web.join(), nodeCrypto.randomInt(1000000));
nodeCrypto.randomBytes(4, (error, bytes) => console.log(error, bytes.toString('hex').length));
"#;
    let mut printed = Vec::new();
    for _ in 0..2 {
        let output = run(source, &["--allow-random"]);
        assert!(output.status.success(), "{}", stderr_of(&output));
        let lines = console_messages(&report);
        assert_eq!(lines[0], "21 true,true 8 8");
        assert_eq!(lines[3], "null 8");
        printed.push(lines[2].clone());
        let output = frankenctl(&[
            "replay",
            "run",
            "--mode",
            "strict",
            "--trace",
            utf8(&report),
        ]);
        assert!(output.status.success(), "{}", stderr_of(&output));
    }
    assert_ne!(printed[0], printed[1]);

    let output = run(source, &[]);
    let error = stderr_of(&output);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(error.contains("capability denied: random_read"), "{error}");

    let import = "import { randomUUID } from 'node:crypto';\n\
                  import nodeCrypto from 'crypto';\n\
                  console.log(randomUUID().length, nodeCrypto.randomBytes(2).toString('hex').length);";
    let root = ["--allow-random", "--module-root", utf8(&dir)];
    for options in [&root[..1], &root[..]] {
        let output = run(import, options);
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(console_messages(&report), ["36 4"]);
    }

    let key = r#"
const algorithm = { name: 'AES-GCM', length: 128 };
crypto.subtle.generateKey(algorithm, true, ['encrypt'])
  .then((key) => crypto.subtle.exportKey('raw', key))
  .then((raw) => console.log(new Uint8Array(raw).join()));
"#;
    let output = run(key, &["--allow-random"]);
    let error = stderr_of(&output);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(error.contains(":confidentiality"), "{error}");
}

/// chalk and commander import `process` beside other core modules; core-js
/// asks `process.getBuiltinModule` for them. The lines are Node 26's.
#[test]
fn process_can_be_imported_and_names_core_modules_bd_8z81b() {
    let imported = run_tree_as(
        "module",
        "fe_run_import_process",
        &[(
            "app.js",
            "import process, { getBuiltinModule } from 'node:process';\n\
             import os from 'node:os';\n\
             import tty from 'node:tty';\n\
             import { EventEmitter } from 'node:events';\n\
             console.log(typeof os.release, tty.isatty(1), process.argv.length);\n\
             console.log(process instanceof EventEmitter, getBuiltinModule('os') === os);\n",
        )],
    );
    assert_eq!(imported, ["function false 2", "true true"]);
    let named = run_tree(
        "fe_run_builtin_module",
        &[(
            "app.js",
            r#"for (const name of ['fs', 'node:fs', 'nope', './app.js', 'node:nope', '', 5, undefined]) {
  try {
    console.log(String(name), typeof process.getBuiltinModule(name));
  } catch (error) {
    console.log(String(name), error.code, error.message);
  }
}
console.log(process.getBuiltinModule('fs') === require('fs'), process.getBuiltinModule.length);
try { require('node:nope'); } catch (error) { console.log(error.code, error.message); }
import('node:nope').catch((error) => console.log(error.code, error.message));
"#,
        )],
    );
    assert_eq!(
        named,
        [
            "fs object",
            "node:fs object",
            "nope undefined",
            "./app.js undefined",
            "node:nope undefined",
            " undefined",
            "5 ERR_INVALID_ARG_TYPE The \"id\" argument must be of type string. Received type number (5)",
            "undefined ERR_INVALID_ARG_TYPE The \"id\" argument must be of type string. Received undefined",
            "true 1",
            "ERR_UNKNOWN_BUILTIN_MODULE No such built-in module: node:nope",
            "ERR_UNKNOWN_BUILTIN_MODULE No such built-in module: node:nope",
        ]
    );
}

/// depd, bluebird and terser name `eval`, or `require` in an ES module, on
/// paths that an ordinary program never takes. Such a program runs as in Node,
/// and the refusal comes with the call.
#[test]
fn code_that_never_runs_does_not_refuse_the_program_bd_9vouw_100() {
    let dir = temp_dir("fe_run_unreached_eval");
    let app = dir.join("app.js");
    let report = dir.join("report.json");
    let run = |source: &str, options: &[&str]| {
        fs::write(&app, source).expect("app.js");
        let mut args = vec!["run", "--input", utf8(&app), "--extension-id", "unreached"];
        args.extend(options);
        args.extend(["--out", utf8(&report)]);
        frankenctl(&args)
    };
    let output = run(
        r#"
function wrap(fn, args) {
  return eval('(function (' + args + ') { return fn.apply(this, arguments) })');
}
function toFastProperties(object) {
  function Fake() {}
  Fake.prototype = object;
  return object;
  eval(object);
}
console.log(typeof wrap, toFastProperties({ a: 1 }).a);
try { wrap(() => 1, 'a'); } catch (error) {
  console.log(error.name, error instanceof EvalError, error.message);
}
console.log(eval(5), eval(), eval({ b: 2 }).b);
const kept = eval;
try { kept('1'); } catch (error) { console.log(error.name); }
"#,
        &[],
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [
            "function 1",
            "EvalError true code generation from strings is not permitted: eval requires the \
             runtime.eval effect",
            "5 undefined 2",
            "EvalError",
        ]
    );

    let output = run(
        "export function minify() { return require('acorn'); }\n\
         console.log(typeof minify, typeof require);\n\
         try { minify(); } catch (error) { console.log(error.name, error.message); }\n",
        &["--goal", "module"],
    );
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        console_messages(&report),
        [
            "function undefined",
            "ReferenceError require is not defined",
        ]
    );
}
