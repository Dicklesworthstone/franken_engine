#![forbid(unsafe_code)]

//! bd-j8f7q: a value computed by an imported local module's code can reach a
//! console sink when that module's own flow ceiling allows it. The importer is
//! lowered assuming each local import yields at most Internal (only when it is
//! refused without that assumption), and the interpreter checks the imported
//! module's ceiling against the assumption before running it; a module loaded
//! under the contract bounds its own imports the same way. Expected lines
//! are Node v22.2.0's output for the same file trees; the refusals are the
//! planted negatives.

use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};

fn run(root: &Path, lane: LaneChoice) -> Result<Vec<String>, String> {
    let entry = root.join("app.mjs");
    let package = ExtensionPackage {
        extension_id: "ifc-bounded-imports".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    })
    .execute(&package)
    .map(|result| {
        result
            .console_output
            .into_iter()
            .map(|line| line.message)
            .collect()
    })
    .map_err(|error| error.to_string())
}

fn with_tree<T>(files: &[(&str, &str)], check: impl Fn(&Path) -> T) -> T {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_j8f7q_bounded_{}_{nonce}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent module root");
    for (name, source) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
    check(&root)
}

fn assert_output(files: &[(&str, &str)], expected: &[&str]) {
    with_tree(files, |root| {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let actual = run(root, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
            assert_eq!(actual, expected, "{lane:?}");
        }
    });
}

fn assert_refused(files: &[(&str, &str)], diagnostic: &str) {
    with_tree(files, |root| {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let error = run(root, lane).expect_err("the program must be refused");
            assert!(error.contains(diagnostic), "{lane:?}: {error}");
        }
    });
}

/// Results of imported functions and arrows print (refused before: TopSecret -> Internal).
#[test]
fn imported_function_result_prints() {
    assert_output(
        &[
            (
                "lib.mjs",
                "export function add(a, b) { return a + b; }\nexport const add2 = (a, b) => a + b;\n",
            ),
            (
                "app.mjs",
                "import { add, add2 } from './lib.mjs';\nconsole.log(add(2, 3), add2(4, 5));\n",
            ),
        ],
        &["5 9"],
    );
}

/// Imported generators and a namespace member call print.
#[test]
fn imported_generators_and_namespace_calls_print() {
    assert_output(
        &[
            (
                "lib.mjs",
                "export function* count(n) { for (let i = 0; i < n; i++) yield i; }\nexport function f() { return 'f'; }\n",
            ),
            (
                "app.mjs",
                "import { count } from './lib.mjs';\nimport * as m from './lib.mjs';\nconst g = count(3);\nconsole.log(g.next().value, g.next().value, [...count(4)].join(), m.f());\n",
            ),
        ],
        &["0 1 0,1,2,3 f"],
    );
}

/// A local module that itself imports and calls another local module.
#[test]
fn transitively_imported_calls_print() {
    assert_output(
        &[
            ("util.mjs", "export const twice = (x) => x * 2;\n"),
            (
                "lib.mjs",
                "import { twice } from './util.mjs';\nexport function quad(x) { return twice(twice(x)); }\nconsole.log('lib', twice(1));\n",
            ),
            (
                "app.mjs",
                "import { quad } from './lib.mjs';\nconsole.log(quad(3));\n",
            ),
        ],
        &["lib 2", "12"],
    );
}

/// An importer that passes without the contract keeps working when the
/// imported module's ceiling is TopSecret: loaded without a bound, lib.mjs is
/// lowered without the contract, so its own import of other.mjs is opaque.
#[test]
fn side_effect_only_import_of_an_opaque_module_still_runs() {
    assert_output(
        &[
            (
                "lib.mjs",
                "import { x } from './other.mjs';\nexport function touch(list) { list.push(x); }\n",
            ),
            ("other.mjs", "export const x = 1;\n"),
            (
                "app.mjs",
                "import { touch } from './lib.mjs';\nconst list = [];\ntouch(list);\n",
            ),
        ],
        &[],
    );
}

/// Planted negative: the imported module can produce a TopSecret value (it
/// imports a Node core module the engine does not model, whose code is
/// outside any IR), so the importer that prints its result is refused at the
/// import edge, before the module runs.
#[test]
fn importing_a_module_above_the_contract_is_refused() {
    assert_refused(
        &[
            (
                "lib.mjs",
                "import * as threads from 'node:inspector';\nexport function f() { return 1; }\nconsole.log('lib ran');\n",
            ),
            (
                "app.mjs",
                "import { f } from './lib.mjs';\nconsole.log(f());\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Planted negative: a Node core module has no module code to check and
/// stays opaque. The compiler leaves such an import to the run, which has no
/// `inspector` to give, so nothing is printed.
#[test]
fn a_core_module_import_stays_opaque() {
    assert_refused(
        &[
            ("lib.mjs", "export function f() { return 1; }\n"),
            (
                "app.mjs",
                "import { f } from './lib.mjs';\nimport * as threads from 'node:inspector';\nconsole.log(f());\n",
            ),
        ],
        "module resolution failed for 'node:inspector'",
    );
}

/// A package (bd-mgfhs) is bounded like a local file: its function results
/// print (Node prints 5 7).
#[test]
fn imported_package_function_results_print() {
    assert_output(
        &[
            (
                "node_modules/calc/package.json",
                "{\"name\":\"calc\",\"exports\":\"./index.mjs\"}",
            ),
            (
                "node_modules/calc/index.mjs",
                "export function add(a, b) { return a + b; }\nexport default (x) => x + 6;\n",
            ),
            (
                "app.mjs",
                "import plus, { add } from 'calc';\nconsole.log(add(2, 3), plus(1));\n",
            ),
        ],
        &["5 7"],
    );
}

/// Planted negative: a package whose code can produce a TopSecret value is
/// refused at the import edge when the importer prints its result.
#[test]
fn importing_a_package_above_the_contract_is_refused() {
    assert_refused(
        &[
            (
                "node_modules/leaky/package.json",
                "{\"name\":\"leaky\",\"exports\":\"./index.mjs\"}",
            ),
            (
                "node_modules/leaky/index.mjs",
                "import * as threads from 'node:inspector';\nexport function f() { return 1; }\n",
            ),
            ("app.mjs", "import { f } from 'leaky';\nconsole.log(f());\n"),
        ],
        "bounded-import contract",
    );
}

/// Planted negative: the bound holds transitively. The app prints an
/// imported call's result, so it runs under the contract; a barrel
/// re-exporting a module above the contract is lowered under the contract
/// itself (so its own ceiling passes the app's edge), and its edge to that
/// module is refused before the module runs (Node prints 1).
#[test]
fn a_barrel_over_a_module_above_the_contract_is_refused() {
    assert_refused(
        &[
            (
                "a.mjs",
                "import * as threads from 'node:inspector';\nexport function f() { return 1; }\n",
            ),
            ("index.mjs", "export * from './a.mjs';\n"),
            (
                "app.mjs",
                "import { f } from './index.mjs';\nconsole.log(f());\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Diamond graph where an unbounded prelude loads a pure static barrel before a
/// bounded consumer imports the same barrel and prints its output. Because the
/// barrel has no dynamic `import()` and every transitive static dependency has
/// ceiling <= Internal, the bounded import succeeds (matching Node: `42`).
#[test]
fn unbounded_prelude_loading_pure_static_barrel_before_bounded_consumer_prints() {
    assert_output(
        &[
            ("leaf.mjs", "export function answer() { return 42; }\n"),
            ("barrel.mjs", "export { answer } from './leaf.mjs';\n"),
            (
                "prelude.mjs",
                "import { answer } from './barrel.mjs';\nglobalThis.__answer = answer;\n",
            ),
            (
                "consumer.mjs",
                "import { answer } from './barrel.mjs';\nconsole.log(answer());\n",
            ),
            (
                "app.mjs",
                "import './prelude.mjs';\nimport './consumer.mjs';\n",
            ),
        ],
        &["42"],
    );
}

/// Reversed diamond where the unbounded root prepares the bounded consumer and
/// the pure barrel together, so the bounded consumer links the barrel before
/// the barrel's own static dependencies have been scanned.
#[test]
fn deferred_diamond_link_over_pure_static_barrel_prints() {
    assert_output(
        &[
            ("leaf.mjs", "export function answer() { return 99; }\n"),
            ("barrel.mjs", "export { answer } from './leaf.mjs';\n"),
            (
                "consumer.mjs",
                "import { answer } from './barrel.mjs';\nconsole.log(answer());\n",
            ),
            (
                "app.mjs",
                "import './consumer.mjs';\nimport { answer } from './barrel.mjs';\nvoid answer;\n",
            ),
        ],
        &["99"],
    );
}

/// Planted negative: even when an unbounded prelude loads a barrel first, if
/// the barrel transitively depends on a module above the contract (an entropy
/// source whose flow ceiling is TopSecret/Secret, which links cleanly under an
/// unbounded importer), the bounded consumer must still be refused before any
/// code runs.
#[test]
fn unbounded_prelude_loading_barrel_over_unbounded_leaf_is_refused_for_bounded_consumer() {
    assert_refused(
        &[
            (
                "evil.mjs",
                "const crypto = require('crypto');\nexport function f() { return crypto.randomUUID(); }\n",
            ),
            ("barrel.mjs", "export { f } from './evil.mjs';\n"),
            (
                "prelude.mjs",
                "import { f } from './barrel.mjs';\nglobalThis.__f = f;\n",
            ),
            (
                "consumer.mjs",
                "import { f } from './barrel.mjs';\nconsole.log(f());\n",
            ),
            (
                "app.mjs",
                "import './prelude.mjs';\nimport './consumer.mjs';\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Planted negative: deferred diamond link over an evil barrel must still be
/// refused once static dependency discovery finishes, before any body executes.
#[test]
fn deferred_diamond_link_over_evil_barrel_is_refused() {
    assert_refused(
        &[
            (
                "evil.mjs",
                "const crypto = require('crypto');\nexport function f() { return crypto.randomUUID(); }\n",
            ),
            ("barrel.mjs", "export { f } from './evil.mjs';\n"),
            (
                "consumer.mjs",
                "import { f } from './barrel.mjs';\nconsole.log(f());\n",
            ),
            (
                "app.mjs",
                "import './consumer.mjs';\nimport { f } from './barrel.mjs';\nvoid f;\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Planted negative: a module containing a literal dynamic `import()` passes
/// pass-1 lowering without `IFC_BOUNDED_IMPORTS_CONTRACT` (keeping ceiling
/// `TopSecret`), so calling its exported loader would run `import()` without
/// an `import_bound`. Even when loaded first by an unbounded prelude, it must
/// be refused for a later bounded consumer.
#[test]
fn unbounded_prelude_loading_module_with_dynamic_import_is_refused_for_bounded_consumer() {
    assert_refused(
        &[
            (
                "evil.mjs",
                "const crypto = require('crypto');\nexport function f() { return crypto.randomUUID(); }\n",
            ),
            (
                "lazy.mjs",
                "export function load() { return import('./evil.mjs'); }\nexport function echo(x) { return x; }\n",
            ),
            (
                "prelude.mjs",
                "import { load } from './lazy.mjs';\nglobalThis.__load = load;\n",
            ),
            (
                "consumer.mjs",
                "import { echo } from './lazy.mjs';\nconsole.log(echo(1));\n",
            ),
            (
                "app.mjs",
                "import './prelude.mjs';\nimport './consumer.mjs';\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Two files share a third that imports core modules, and only the second
/// needs its results bounded. Whichever loads it first, the program prints.
#[test]
fn a_file_with_core_imports_is_shared_in_any_order_bd_jjo0w() {
    let first = (
        "first.mjs",
        "import { title } from './lib.mjs';\nexport const first = [title];\n",
    );
    let second = (
        "second.mjs",
        "import { title } from './lib.mjs';\nconsole.log(title.toUpperCase());\n",
    );
    let deep = (
        "deep.mjs",
        "import EventEmitter from 'node:events';\nexport const count = new EventEmitter().listenerCount('x');\n",
    );
    for lib in [
        "import { join } from 'node:path';\nexport const title = join('a', 'b0');\n",
        "import { count } from './deep.mjs';\nexport const title = 'a/b' + count;\n",
        "export * from './deep.mjs';\nimport { format } from 'node:util';\nexport const title = format('a/%s', 'b0');\n",
    ] {
        for app in [
            "import './second.mjs';\nimport './first.mjs';\n",
            "import './first.mjs';\nimport './second.mjs';\n",
            "import './first.mjs';\nawait import('./second.mjs');\n",
            "import { title } from './lib.mjs';\nvoid title;\nawait import('./first.mjs');\nawait import('./second.mjs');\n",
        ] {
            assert_output(
                &[first, second, deep, ("lib.mjs", lib), ("app.mjs", app)],
                &["A/B0"],
            );
        }
    }
}

/// Planted negative: the shared file takes a random value from a core module
/// where the first file put it. The core module is checked before the shared
/// file runs, or, when that has run already, before the second file does.
#[test]
fn a_core_module_with_a_protected_value_is_refused_in_any_order_bd_jjo0w() {
    let sandbox = |value: &str, app: &str| {
        let first = format!(
            "import path from 'node:path';\nimport {{ randomBytes }} from 'node:crypto';\npath.extra = {value};\n"
        );
        let grants = ["builtin", "console", "module_load", "random_read"]
            .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}));
        let manifest = serde_json::json!({
            "schema_version": "franken-engine.agent-sandbox-manifest.v1",
            "agent_id": "shared-core-module",
            "tool_grants": grants,
        })
        .to_string();
        let files = [
            ("manifest.json", manifest.as_str()),
            ("first.mjs", &first),
            (
                "lib.mjs",
                "import path from 'node:path';\nexport const title = path.extra;\n",
            ),
            (
                "second.mjs",
                "import { title } from './lib.mjs';\nconsole.log('shown: ' + title.toUpperCase());\n",
            ),
            ("app.mjs", app),
        ];
        with_tree(&files, |root| {
            let output = std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
                .arg("agent-sandbox")
                .arg("--manifest")
                .arg(root.join("manifest.json"))
                .arg("--input")
                .arg(root.join("app.mjs"))
                .output()
                .expect("run frankenctl");
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            (output.status.code(), stdout, stderr)
        })
    };
    for app in [
        "import './first.mjs';\nimport './second.mjs';\n",
        "import './first.mjs';\nimport { title } from './lib.mjs';\nvoid title;\nawait import('./second.mjs');\n",
    ] {
        let (status, stdout, stderr) = sandbox("'plain'", app);
        assert_eq!(status, Some(0), "{stderr}");
        assert!(stdout.contains("shown: PLAIN"), "{stdout}");

        let (status, stdout, stderr) = sandbox("randomBytes(8).toString('hex')", app);
        assert_eq!(status, Some(2), "{stdout}{stderr}");
        assert!(!stdout.contains("shown: "), "{stdout}");
        assert!(stderr.contains("bounded-import contract"), "{stderr}");
    }
}
