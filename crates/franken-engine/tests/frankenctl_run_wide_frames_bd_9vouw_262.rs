#![forbid(unsafe_code)]

//! bd-9vouw.262: `frankenctl run` widens the deterministic lane's register
//! window to the entry module's widest verified frame, as source eval does.
//! The orchestrator built the QuickJS lane with 256 registers and never
//! widened it, so a module whose functions the lowering had sized wider
//! failed with "register 256 out of bounds (max 256)": @babel/standalone did
//! at load. The extra register carriers are charged to the memory budget
//! (reserve_eval_register_capacity).
//!
//! PROGRAM's function holds 96 locals and a 64-entry object literal whose
//! last value is another 64-entry literal; its compiled frame is wider than
//! 256 registers (checked below, so the run is not vacuous). Node v22.2.0
//! prints "4560 64 64 63".
//!
//! Modules loaded later (require, import) raise the window in the same way
//! (bd-8zkkq), and their functions take windows of their verified width, so
//! they recurse as deep as those of the entry (bd-agwxo).
//!
//! No-claim: `new Function` keeps the configured window, and so does a module
//! first loaded inside a call that has more arguments than fit the window.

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

/// The program described in the module documentation.
fn program() -> String {
    let declarations: String = (0..96).map(|i| format!("  var v{i} = {i};\n")).collect();
    let inner: Vec<String> = (0..64).map(|j| format!("i{j}: v{}", j % 96)).collect();
    let mut outer: Vec<String> = (0..63).map(|i| format!("    k{i}: v{i}")).collect();
    outer.push(format!("    k63: {{ {} }}", inner.join(", ")));
    let uses: Vec<String> = (0..96).map(|i| format!("v{i}")).collect();
    format!(
        "function wide() {{\n{declarations}  var o = {{\n{}\n  }};\n  return [{}, \
         Object.keys(o).length, Object.keys(o.k63).length, o.k63.i63];\n}}\n\
         console.log(wide().join(' '));\n",
        outer.join(",\n"),
        uses.join(" + ")
    )
}

#[test]
fn a_module_with_a_frame_wider_than_256_registers_runs_bd_9vouw_262() {
    let root = temp_dir("fe_run_wide_frame");
    let source = root.join("wide.js");
    fs::write(&source, program()).expect("write program");

    let artifact = root.join("wide.ir.json");
    let compiled = frankenctl(&[
        "compile",
        "--input",
        utf8(&source),
        "--out",
        utf8(&artifact),
    ]);
    assert!(
        compiled.status.success(),
        "compile failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    // The artifact nests deeper than serde_json's default recursion limit,
    // so the function table's frame sizes are read from its text.
    let artifact = fs::read_to_string(&artifact).expect("read artifact");
    let widest = artifact
        .match_indices("\"frame_size\":")
        .filter_map(|(at, key)| {
            artifact[at + key.len()..]
                .trim_start()
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse::<u64>()
                .ok()
        })
        .max()
        .expect("a function");
    assert!(
        widest > 256,
        "the program must need a wide frame, got {widest}"
    );

    let report = root.join("wide.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&source),
        "--extension-id",
        "wide-frame",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let lines: Vec<&str> = report["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(lines, ["4560 64 64 63"]);
}

/// Write `files` into a new folder and run `entry` with it as module root.
fn run_files(name: &str, files: &[(&str, String)], entry: &str) -> Vec<String> {
    let root = temp_dir(name);
    for (file, text) in files {
        fs::write(root.join(file), text).expect("write module");
    }
    let report = root.join("run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&root.join(entry)),
        "--extension-id",
        "modules",
        "--module-root",
        utf8(&root),
        "--instruction-budget",
        "20000000",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    report["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| Some(entry["message"].as_str()?.to_string()))
        .collect()
}

/// The program of this file as a module: it needs more than 256 registers.
#[test]
fn a_wide_module_runs_however_it_is_loaded_bd_8zkkq() {
    let wide = program().replace("console.log(wide().join(' '));", "");
    let files = [
        ("wide.cjs", format!("{wide}module.exports = wide;\n")),
        ("wide.mjs", format!("{wide}export default wide;\n")),
        (
            "narrow.cjs",
            "module.exports = (f, n) => { const kept = [n, 'kept']; \
             const got = f().join(' '); return got + ' ' + kept.join(); };\n"
                .to_string(),
        ),
        (
            "main.cjs",
            "const narrow = require('./narrow.cjs');\n\
             const wide = require('./wide.cjs');\n\
             console.log(narrow(wide, 1));\n\
             import('./wide.mjs').then((m) => console.log(narrow(m.default, 2)));\n"
                .to_string(),
        ),
        (
            "main.mjs",
            "import wide from './wide.mjs';\nimport narrow from './narrow.cjs';\n\
             console.log(narrow(wide, 3));\n"
                .to_string(),
        ),
    ];
    assert_eq!(
        run_files("fe_run_wide_require", &files, "main.cjs"),
        ["4560 64 64 63 1,kept", "4560 64 64 63 2,kept"]
    );
    assert_eq!(
        run_files("fe_run_wide_import", &files, "main.mjs"),
        ["4560 64 64 63 3,kept"]
    );
}

/// Twenty modules, more than the sixteen that were checked before, each with
/// a function that calls itself and one that goes on in the next module. A
/// local of every caller is read again after the deeper call returns.
#[test]
fn functions_of_loaded_modules_recurse_as_deep_as_the_entry_bd_agwxo() {
    let body = "function down(n) { const kept = 'k' + n; if (n === 0) return 0; \
                const below = down(n - 1); return kept === 'k' + n ? 1 + below : NaN; }\n\
                function limit() { let n = 0; const go = () => { n++; go(); }; \
                try { go(); } catch (e) { return [e.name, n > 5000].join(); } }\n";
    let mut files: Vec<(String, String)> = (0..20)
        .map(|i| {
            let next = if i < 19 {
                format!("require('./m{}.cjs').through(n)", i + 1)
            } else {
                "0".to_string()
            };
            (
                format!("m{i}.cjs"),
                format!(
                    "{body}exports.down = down; exports.limit = limit;\n\
                     exports.through = (n) => {{ const kept = [n, {i}]; \
                     const got = down(n) + {next}; return kept[1] === {i} ? got : NaN; }};\n"
                ),
            )
        })
        .collect();
    files.push((
        "lib.mjs".to_string(),
        format!("{body}export {{ down, limit }};\n"),
    ));
    files.push((
        "main.mjs".to_string(),
        format!(
            "import * as lib from './lib.mjs';\nimport first from './m0.cjs';\n\
             import last from './m19.cjs';\n{body}\
             console.log(down(5000), lib.down(5000), first.down(5000), last.down(5000));\n\
             console.log(limit(), lib.limit(), first.limit(), last.limit());\n\
             console.log(first.through(1000), lib.down(5000));\n"
        ),
    ));
    let files: Vec<(&str, String)> = files
        .iter()
        .map(|(name, text)| (name.as_str(), text.clone()))
        .collect();
    // What Node 26 prints.
    assert_eq!(
        run_files("fe_run_module_depth", &files, "main.mjs"),
        [
            "5000 5000 5000 5000",
            "RangeError,true RangeError,true RangeError,true RangeError,true",
            "20000 5000",
        ]
    );
}

/// bd-9vouw.499: a frame entry clears its window and whatever an earlier
/// frame or write left past it, instead of the widest window ever entered.
/// After a 200-register function, recursion 2,000 deep, generator steps that
/// call a function, calls that leave strings and objects in their registers
/// and an async call, the narrow calls still compute what Node v22.2.0 and
/// Bun 1.4.3 print (as did the n66 frankenctl, which cleared the widest
/// window on every call).
#[test]
fn narrow_calls_after_wide_and_deep_frames_keep_their_values_bd_9vouw_499() {
    let root = temp_dir("fe_run_frame_clear");
    let source = root.join("frames.js");
    let locals: String = (0..200).map(|i| format!(" var v{i} = n + {i};")).collect();
    let sum: Vec<String> = (0..200).map(|i| format!("v{i}")).collect();
    let program = format!(
        "function wide(n) {{{locals} return {}; }}\n\
         function f(v) {{ return v + 1; }}\n\
         function rec(d) {{ return d === 0 ? 0 : 1 + rec(d - 1); }}\n\
         function* gen(n) {{ for (let i = 0; i < n; i++) yield f(i) * 2; }}\n\
         async function af(x) {{ await null; return f(x) + wide(1); }}\n\
         function leak() {{ let a = {{ big: 'x'.repeat(100) }}; let b = [a, a]; let c = 'y'.repeat(50); return b.length + c.length; }}\n\
         let s = wide(1);\n\
         for (let i = 0; i < 1000; i++) s = f(s);\n\
         const depth = rec(2000);\n\
         let g = 0;\n\
         for (const x of gen(100)) g += x + f(x);\n\
         let t = 0;\n\
         for (let i = 0; i < 100; i++) {{ t += leak(); t += f(i); }}\n\
         af(5).then(v => console.log('async', v));\n\
         console.log(s, depth, g, t);\n",
        sum.join(" + ")
    );
    fs::write(&source, program).expect("write program");
    let report = root.join("frames.run.json");
    let output = frankenctl(&[
        "run",
        "--input",
        utf8(&source),
        "--extension-id",
        "frame-clear",
        "--out",
        utf8(&report),
    ]);
    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).expect("read report")).expect("report json");
    let lines: Vec<&str> = report["console_output"]
        .as_array()
        .expect("console_output array")
        .iter()
        .filter_map(|entry| entry["message"].as_str())
        .collect();
    assert_eq!(lines, ["21100 2000 20300 10250", "async 20106"]);
}
