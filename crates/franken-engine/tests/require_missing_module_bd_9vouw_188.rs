#![forbid(unsafe_code)]

//! bd-9vouw.188: a `require` that does not resolve throws a catchable Error
//! with code MODULE_NOT_FOUND, as Node's does. It ended the run, so feature
//! detection (`try { require('buffer') } catch {}` in js-yaml,
//! `freeModule.require('util')` in lodash, optional dependencies) failed
//! whole programs. The module stays unloaded: a path outside the module root
//! is refused the same way. Expected line is Node v22.2.0's output (Bun
//! 1.4.2 prints the same).

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};

fn persistent_module_root() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_9vouw_188_missing_{}_{nonce}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent module root");
    root.canonicalize().expect("canonical module root")
}

fn check_entry(root: &std::path::Path, source: &str, expected: &[String]) {
    let entry = root.join("app.cjs");
    std::fs::write(&entry, source).expect("entry");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let package = ExtensionPackage {
            extension_id: "require-missing".to_string(),
            source: std::fs::read_to_string(&entry).expect("entry source"),
            source_file: Some(entry.display().to_string()),
            module_root: Some(root.display().to_string()),
            capabilities: vec!["module_load".to_string(), "builtin".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        let lines: Vec<String> = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Script,
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        })
        .execute(&package)
        .unwrap_or_else(|error| panic!("{lane:?}: {error}"))
        .console_output
        .into_iter()
        .map(|line| line.message)
        .collect();
        assert_eq!(lines, expected, "{lane:?}");
    }
}

#[test]
fn failed_requires_throw_catchable_module_not_found_errors() {
    check_entry(
        &persistent_module_root(),
        r#"const out = [];
for (const spec of ['./nope', 'no-such-package-xyz', '../outside/x']) {
  try {
    require(spec);
    out.push('loaded');
  } catch (e) {
    out.push(e.code + ' ' + e.message.split('\n')[0]);
  }
}
try {
  module.require('also-missing');
} catch (e) {
  out.push(e.code + ' ' + (e instanceof Error));
}
console.log(out.join(' | '));"#,
        &["MODULE_NOT_FOUND Cannot find module './nope' | MODULE_NOT_FOUND Cannot find module 'no-such-package-xyz' | MODULE_NOT_FOUND Cannot find module '../outside/x' | MODULE_NOT_FOUND true".into()],
    );
}

fn missing(specifier: &str, paths: &[&str]) -> String {
    format!(
        "code,requireStack MODULE_NOT_FOUND Cannot find module '{specifier}'\nRequire stack:\n- {} | {}",
        paths.join("\n- "),
        paths.join(",")
    )
}

#[test]
fn commonjs_entry_id_is_dot_and_supplies_the_missing_filename() {
    let root = persistent_module_root();
    let app = root.join("app.cjs").display().to_string();
    let leaf = root.join("leaf.cjs").display().to_string();
    std::fs::write(
        root.join("leaf.cjs"),
        "module.exports = [module.id, module.filename, module.parent.id, require.main === module.parent];",
    )
    .expect("leaf");
    check_entry(
        &root,
        r#"const child = require('./leaf.cjs');
console.log([module.id, require.main.id, module.parent === null, module.filename, child].join('|'));
module.filename = '';
function miss() {
  try { require('missing-pkg-4dt0r'); } catch (e) {
    console.log(Object.keys(e).join(',') + ' ' + e.code + ' ' + e.message + ' | ' + e.requireStack.join(','));
  }
}
miss();
module.id = 'custom';
miss();"#,
        &[
            format!(".|.|true|{app}|{leaf},{leaf},.,true"),
            missing("missing-pkg-4dt0r", &["."]),
            missing("missing-pkg-4dt0r", &["custom"]),
        ],
    );
}

// Node 22 and 26 keep the first loader of a cached module even when a
// different wrapper calls its require after evaluation has finished.
#[test]
fn missing_file_and_package_report_the_defining_module_chain() {
    let root = persistent_module_root();
    let app = root.join("app.cjs").display().to_string();
    let mid = root.join("middle.cjs").display().to_string();
    let leaf = root.join("leaf.cjs").display().to_string();
    std::fs::write(
        root.join("middle.cjs"),
        "module.exports = () => require('./leaf.cjs');",
    )
    .expect("middle");
    std::fs::write(
        root.join("leaf.cjs"),
        "module.exports = {load: require, lookup: require.resolve};",
    )
    .expect("leaf");
    check_entry(
        &root,
        r#"function probe(load, spec) {
  try { load(spec); } catch (e) {
    console.log(Object.keys(e).join(',') + ' ' + e.code + ' ' + e.message + ' | ' + e.requireStack.join(','));
    e.requireStack.length = 0;
  }
}
probe(require, './missing.cjs');
probe(spec => module.require(spec), 'missing-pkg-39tdc');
const late = require('./middle.cjs');
const leaf = late();
probe(leaf.load, './missing.cjs');
probe(require('./leaf.cjs').load, 'missing-pkg-39tdc');
probe(leaf.lookup, './missing.cjs');
try { require('node:absent-39tdc'); } catch (e) {
  console.log(e.code + ' ' + Object.keys(e).join(','));
}"#,
        &[
            missing("./missing.cjs", &[&app]),
            missing("missing-pkg-39tdc", &[&app]),
            missing("./missing.cjs", &[&leaf, &mid, &app]),
            missing("missing-pkg-39tdc", &[&leaf, &mid, &app]),
            missing("./missing.cjs", &[&leaf, &mid, &app]),
            "ERR_UNKNOWN_BUILTIN_MODULE code".into(),
        ],
    );
}

#[test]
fn require_stack_follows_parent_assignment_but_never_a_shadow_property() {
    let root = persistent_module_root();
    let leaf = root.join("leaf.cjs").display().to_string();
    let app = root.join("app.cjs").display().to_string();
    std::fs::write(
        root.join("leaf.cjs"),
        r#"function probe() {
  try { require('missing-pkg-39tdc'); } catch (e) {
    console.log(Object.keys(e).join(',') + ' ' + e.code + ' ' + e.message + ' | ' + e.requireStack.join(','));
  }
}
probe();
module.parent = null;
probe();
module.parent = { filename: 'replacement', parent: { filename: 'ignored' } };
Object.defineProperty(module, 'parent', { get() { throw Error('unexpected parent lookup'); } });
probe();
module.filename = 'renamed';
probe();
Object.defineProperty(module, 'filename', { get() { throw Error('filename getter'); } });
try { require('./missing.cjs'); } catch (e) { console.log(e.message); }"#,
    )
    .expect("leaf");
    check_entry(
        &root,
        "require('./leaf.cjs');",
        &[
            missing("missing-pkg-39tdc", &[&leaf, &app]),
            missing("missing-pkg-39tdc", &[&leaf]),
            missing("missing-pkg-39tdc", &[&leaf, "replacement"]),
            missing("missing-pkg-39tdc", &["renamed", "replacement"]),
            "filename getter".into(),
        ],
    );
}
