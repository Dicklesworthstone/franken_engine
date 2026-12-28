#![forbid(unsafe_code)]

//! Resolve real on-disk packages through the shipped CommonJS entry pipeline.
use std::collections::BTreeMap;
use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorResult,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::runtime_config::{NodeBuiltinTarget, RuntimeConfig};

fn write_tree(root: &Path, files: &[(&str, &str)]) {
    for (name, source) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
}

fn run(root: &Path, entry: &str, lane: LaneChoice) -> Result<Vec<String>, String> {
    run_with_integrity(root, entry, lane, None).map(|result| {
        result
            .console_output
            .into_iter()
            .map(|line| line.message)
            .collect()
    })
}

fn run_with_integrity(
    root: &Path,
    entry: &str,
    lane: LaneChoice,
    expected: Option<BTreeMap<String, String>>,
) -> Result<OrchestratorResult, String> {
    run_for_target(root, entry, lane, expected, NodeBuiltinTarget::default())
}

fn run_for_target(
    root: &Path,
    entry: &str,
    lane: LaneChoice,
    expected: Option<BTreeMap<String, String>>,
    target: NodeBuiltinTarget,
) -> Result<OrchestratorResult, String> {
    let entry = root.join(entry);
    let package = ExtensionPackage {
        extension_id: "package-scope-regression".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    let mut runtime = RuntimeConfig::default();
    runtime.execution.node_builtins = target;
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            commonjs_entry: true,
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .expect("package scope runtime");
    if let Some(expected) = expected {
        orchestrator.set_expected_imported_module_hashes(expected);
    }
    orchestrator
        .execute(&package)
        .map_err(|error| error.to_string())
}

#[test]
fn module_integrity_records_consumed_package_json_and_extensionless_sources() {
    let root = tempfile::tempdir().expect("module root");
    let files = [
        (
            "app.cjs",
            "console.log(require('pkg') + require('./data.json').n + require('./extensionless'));",
        ),
        ("node_modules/pkg/package.json", r#"{"main":"entry.cjs"}"#),
        ("node_modules/pkg/entry.cjs", "module.exports = 10;"),
        ("data.json", r#"{"n":20}"#),
        ("extensionless", "module.exports = 12;"),
        ("unread.js", "throw 'not a dependency';"),
    ];
    write_tree(root.path(), &files);
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = run_with_integrity(root.path(), "app.cjs", lane, None).unwrap();
        assert_eq!(result.console_output[0].message, "42");
        let expected: BTreeMap<_, _> = files[1..5]
            .iter()
            .map(|(path, source)| {
                (
                    path.to_string(),
                    ContentHash::compute(source.as_bytes()).to_hex(),
                )
            })
            .collect();
        assert_eq!(result.imported_module_hashes, expected, "{lane:?}");
        // A file no loader consumed is not a replay dependency.
        write_tree(root.path(), &[("unread.js", "now invalid JavaScript")]);
        let replay = run_with_integrity(root.path(), "app.cjs", lane, Some(expected)).unwrap();
        assert_eq!(replay.console_output[0].message, "42");
    }
}

#[test]
fn module_integrity_rejects_package_source_edits_even_with_identical_output() {
    let root = tempfile::tempdir().expect("module root");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        write_tree(
            root.path(),
            &[
                ("app.cjs", "console.log(require('pkg'));"),
                ("node_modules/pkg/package.json", r#"{"main":"entry.cjs"}"#),
                ("node_modules/pkg/entry.cjs", "module.exports = 42;"),
            ],
        );
        let result = run_with_integrity(root.path(), "app.cjs", lane, None).unwrap();
        write_tree(
            root.path(),
            &[(
                "node_modules/pkg/entry.cjs",
                "/* changed */ module.exports = 42;",
            )],
        );
        let error = run_with_integrity(
            root.path(),
            "app.cjs",
            lane,
            Some(result.imported_module_hashes),
        )
        .unwrap_err();
        assert!(
            error.contains("module integrity content mismatch"),
            "{lane:?}: {error}"
        );
    }
}

#[test]
fn module_integrity_checks_relative_directory_manifest_before_fallback() {
    let root = tempfile::tempdir().expect("module root");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        write_tree(
            root.path(),
            &[
                ("app.cjs", "console.log(require('./directory'));"),
                ("directory/package.json", r#"{"main":"entry.cjs"}"#),
                ("directory/entry.cjs", "module.exports = 42;"),
                ("directory/index.js", "throw 'must not evaluate fallback';"),
            ],
        );
        let result = run_with_integrity(root.path(), "app.cjs", lane, None).unwrap();
        assert!(
            result
                .imported_module_hashes
                .contains_key("directory/package.json")
        );
        write_tree(root.path(), &[("directory/package.json", "invalid JSON")]);
        let error = run_with_integrity(
            root.path(),
            "app.cjs",
            lane,
            Some(result.imported_module_hashes),
        )
        .unwrap_err();
        assert!(
            error.contains("module integrity content mismatch"),
            "{lane:?}: {error}"
        );
    }
}

#[test]
fn caught_module_integrity_error_cannot_certify_a_successful_replay() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            (
                "app.cjs",
                "try { require('./dep.cjs'); } catch (e) {} console.log('after');",
            ),
            ("dep.cjs", "module.exports = 1;"),
        ],
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error =
            run_with_integrity(root.path(), "app.cjs", lane, Some(BTreeMap::new())).unwrap_err();
        assert!(error.contains("was not recorded"), "{lane:?}: {error}");
    }
}

#[cfg(unix)]
#[test]
fn module_integrity_records_canonical_symlink_target_once() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            (
                "app.cjs",
                "console.log(require('./alias.cjs') + require('./actual.cjs'));",
            ),
            ("actual.cjs", "module.exports = 21;"),
        ],
    );
    std::os::unix::fs::symlink("actual.cjs", root.path().join("alias.cjs")).unwrap();
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let result = run_with_integrity(root.path(), "app.cjs", lane, None).unwrap();
        assert_eq!(result.console_output[0].message, "42");
        assert_eq!(
            result.imported_module_hashes,
            BTreeMap::from([(
                "actual.cjs".to_string(),
                ContentHash::compute(b"module.exports = 21;").to_hex(),
            )])
        );
    }
}

#[test]
fn module_integrity_covers_static_and_dynamic_esm_imports() {
    let root = tempfile::tempdir().expect("module root");
    let source = "import { value } from './static.mjs'; const other = await import('./dynamic.mjs'); console.log(value + other.value);";
    write_tree(
        root.path(),
        &[
            ("app.mjs", source),
            ("static.mjs", "export const value = 20;"),
            ("dynamic.mjs", "export const value = 22;"),
        ],
    );
    let package = ExtensionPackage {
        extension_id: "esm-module-integrity".to_string(),
        source: source.to_string(),
        source_file: Some(root.path().join("app.mjs").display().to_string()),
        module_root: Some(root.path().display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let config = OrchestratorConfig {
            parse_goal: ParseGoal::Module,
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        };
        let result = ExecutionOrchestrator::new(config.clone())
            .execute(&package)
            .unwrap();
        assert_eq!(result.console_output[0].message, "42");
        assert_eq!(result.imported_module_hashes.len(), 2);
        assert!(result.imported_module_hashes.contains_key("static.mjs"));
        assert!(result.imported_module_hashes.contains_key("dynamic.mjs"));
        let mut replay = ExecutionOrchestrator::new(config);
        replay.set_expected_imported_module_hashes(result.imported_module_hashes);
        assert_eq!(
            replay.execute(&package).unwrap().console_output[0].message,
            "42"
        );
    }
}

fn assert_output(files: &[(&str, &str)], entry: &str, expected: &[&str]) {
    let root = tempfile::tempdir().expect("module root");
    write_tree(root.path(), files);
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let actual =
            run(root.path(), entry, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(actual, expected, "{lane:?}");
    }
}

fn assert_refused(files: &[(&str, &str)], entry: &str, diagnostic: &str) {
    let root = tempfile::tempdir().expect("module root");
    write_tree(root.path(), files);
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(root.path(), entry, lane).expect_err("resolution must fail");
        assert!(error.contains(diagnostic), "{lane:?}: {error}");
    }
}

fn assert_missing_module(files: &[(&str, &str)], message: &str) {
    let root = tempfile::tempdir().expect("module root");
    write_tree(root.path(), files);
    let canonical = root.path().canonicalize().unwrap();
    let expected = format!(
        "interpreter: uncaught exception: Error: {message}; execution cell close succeeded"
    )
    .replace("<root>", &canonical.to_string_lossy());
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(root.path(), "app.cjs", lane).expect_err("resolution must fail");
        assert_eq!(error, expected, "{lane:?}");
    }
}

#[test]
fn self_reference_precedes_installed_namesake_and_shares_module_identity() {
    assert_output(
        &[
            (
                "package.json",
                r#"{"name":"self-pkg","exports":{".":{"require":"./lib/main.cjs","default":"./wrong.cjs"},"./feature/*":"./lib/*.cjs"}}"#,
            ),
            (
                "app.cjs",
                "const a = require('self-pkg'); const b = require('./lib/main.cjs'); console.log(a === b, require('self-pkg/feature/util'));",
            ),
            (
                "lib/main.cjs",
                "console.log('initialized'); module.exports = {value: 7};",
            ),
            ("lib/util.cjs", "module.exports = 9;"),
            ("wrong.cjs", "throw 'wrong condition';"),
            (
                "node_modules/self-pkg/index.js",
                "throw 'installed namesake';",
            ),
        ],
        "app.cjs",
        &["initialized", "true 9"],
    );
}

#[test]
fn scoped_self_reference_uses_nearest_package_and_nested_module_location() {
    assert_output(
        &[
            ("app.cjs", "console.log(require('installed-name'));"),
            (
                "node_modules/installed-name/package.json",
                r#"{"name":"@scope/self","main":"src/start.cjs","exports":{".":"./src/start.cjs","./value":"./value.cjs"}}"#,
            ),
            (
                "node_modules/installed-name/src/start.cjs",
                "module.exports = require('@scope/self/value');",
            ),
            (
                "node_modules/installed-name/value.cjs",
                "module.exports = 42;",
            ),
        ],
        "app.cjs",
        &["42"],
    );
}

#[test]
fn unexported_self_reference_does_not_fall_back_to_an_installed_package() {
    assert_refused(
        &[
            (
                "package.json",
                r#"{"name":"self-pkg","exports":{".":"./main.cjs","./private/*":null}}"#,
            ),
            ("app.cjs", "require('self-pkg/private/secret');"),
            ("main.cjs", "module.exports = 1;"),
            (
                "node_modules/self-pkg/private/secret.js",
                "module.exports = 'must not load';",
            ),
            ("private/secret.js", "module.exports = 'must not load';"),
        ],
        "app.cjs",
        "not exported",
    );
}

#[test]
fn self_reference_requires_an_exports_map_and_does_not_probe_extensions() {
    for manifest in [
        r#"{"name":"self-pkg","main":"own.cjs"}"#,
        r#"{"name":"self-pkg","exports":null}"#,
    ] {
        assert_output(
            &[
                ("package.json", manifest),
                ("app.cjs", "console.log(require('self-pkg'));"),
                ("own.cjs", "throw 'wrong self fallback';"),
                (
                    "node_modules/self-pkg/index.js",
                    "module.exports = 'installed';",
                ),
            ],
            "app.cjs",
            &["installed"],
        );
    }
    assert_missing_module(
        &[
            (
                "package.json",
                r#"{"name":"self-pkg","exports":"./target"}"#,
            ),
            ("app.cjs", "require('self-pkg');"),
            ("target.js", "module.exports = 'wrong extension probing';"),
            (
                "node_modules/self-pkg/index.js",
                "module.exports = 'wrong fallback';",
            ),
        ],
        "Cannot find module '<root>/target'",
    );
}

#[test]
fn nearest_manifest_closes_scope_even_without_a_matching_name_or_exports() {
    assert_output(
        &[
            (
                "package.json",
                r#"{"name":"outer","exports":"./outer.cjs"}"#,
            ),
            ("outer.cjs", "throw 'outer scope leak';"),
            ("nested/package.json", "{}"),
            ("nested/app.cjs", "console.log(require('outer'));"),
            (
                "node_modules/outer/index.js",
                "module.exports = 'installed';",
            ),
        ],
        "nested/app.cjs",
        &["installed"],
    );
}

#[test]
fn node_modules_boundary_does_not_leak_consumer_self_references() {
    assert_output(
        &[
            (
                "package.json",
                r#"{"name":"outer","exports":"./outer.cjs"}"#,
            ),
            ("outer.cjs", "throw 'consumer self leaked';"),
            ("app.cjs", "console.log(require('dependency'));"),
            (
                "node_modules/dependency/index.js",
                "module.exports = require('outer');",
            ),
            (
                "node_modules/outer/index.js",
                "module.exports = 'installed';",
            ),
        ],
        "app.cjs",
        &["installed"],
    );
}

#[test]
fn self_reference_cycles_share_the_existing_commonjs_cache() {
    assert_output(
        &[
            (
                "package.json",
                r#"{"name":"self-pkg","exports":"./main.cjs"}"#,
            ),
            (
                "app.cjs",
                "const value = require('self-pkg'); console.log(value.same, value.phase);",
            ),
            (
                "main.cjs",
                "module.exports.phase = 'loading'; const again = require('self-pkg'); module.exports.same = again === module.exports; module.exports.phase = 'done';",
            ),
        ],
        "app.cjs",
        &["true done"],
    );
}

#[test]
fn package_scope_does_not_cross_the_declared_module_root() {
    let outer = tempfile::tempdir().expect("outer fixture");
    write_tree(
        outer.path(),
        &[
            (
                "package.json",
                r#"{"name":"outer","exports":"./target.cjs"}"#,
            ),
            ("target.cjs", "throw 'root escaped';"),
            ("sandbox/app.cjs", "console.log(require('outer'));"),
            (
                "sandbox/node_modules/outer/index.js",
                "module.exports = 'bounded';",
            ),
        ],
    );
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(&outer.path().join("sandbox"), "app.cjs", lane).expect("bounded resolution"),
            ["bounded"]
        );
    }
}

#[cfg(unix)]
#[test]
fn self_reference_rejects_symlink_targets_outside_the_module_root() {
    let root = tempfile::tempdir().expect("module root");
    let outside = tempfile::tempdir().expect("outside fixture");
    write_tree(
        root.path(),
        &[
            (
                "package.json",
                r#"{"name":"self-pkg","exports":"./escape.cjs"}"#,
            ),
            ("app.cjs", "require('self-pkg');"),
        ],
    );
    write_tree(
        outside.path(),
        &[("target.cjs", "throw 'outside executed';")],
    );
    std::os::unix::fs::symlink(
        outside.path().join("target.cjs"),
        root.path().join("escape.cjs"),
    )
    .expect("symlink");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(root.path(), "app.cjs", lane).expect_err("escape must fail");
        assert!(error.contains("escapes module root"), "{lane:?}: {error}");
    }
}

#[test]
fn node_condition_keywords_select_code_without_enabling_native_addons_bd_4dme3() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"imports":{"#value":{"node-addons":"./selected.cjs","require":"./wrong.cjs"}}}"##,
            ),
            ("selected.cjs", "module.exports = 'addon branch';"),
            ("wrong.cjs", "module.exports = 'wrong';"),
            (
                "node_modules/dual/package.json",
                r#"{"exports":{".":{"module-sync":"./sync.mjs","require":"./wrong.cjs"},"./addon":{"node-addons":"./addon.node","default":"./wrong.cjs"},"./late":{"require":"./first.cjs","module-sync":"./sync.mjs"}}}"#,
            ),
            ("node_modules/dual/sync.mjs", "export const x = 7;"),
            ("node_modules/dual/first.cjs", "module.exports = 'first';"),
            ("node_modules/dual/wrong.cjs", "module.exports = 'wrong';"),
            (
                "node_modules/dual/addon.node",
                "throw new Error('an addon must never execute');",
            ),
            (
                "app.cjs",
                r#"
                console.log(require('dual').x, require('dual/late'), require('#value'));
                try { require('dual/addon'); } catch (e) { console.log(e.code); }
            "#,
            ),
        ],
        "app.cjs",
        &["7 first addon branch", "ERR_DLOPEN_DISABLED"],
    );
}

#[test]
fn private_imports_share_condition_pattern_selection_and_module_identity() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"imports":{"#value":{"import":"./wrong.cjs","require":"./value.cjs","default":"./wrong.cjs"},"#utils/*":"./lib/*.cjs","#utils/special/*":"./special/*.cjs","#fallback":[null,"../invalid.cjs",{"browser":"./wrong.cjs"},"./value.cjs"]}}"##,
            ),
            (
                "app.cjs",
                "const a = require('#value'); console.log(a === require('./value.cjs'), a === require('#fallback')); console.log(require('#utils/item'), require('#utils/special/item'));",
            ),
            (
                "value.cjs",
                "console.log('once'); module.exports = {value: 7};",
            ),
            ("lib/item.cjs", "module.exports = 'general';"),
            ("special/item.cjs", "module.exports = 'specific';"),
            ("wrong.cjs", "throw 'wrong target';"),
        ],
        "app.cjs",
        &["once", "true true", "general specific"],
    );
}

#[test]
fn external_private_imports_resolve_from_the_defining_package() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"imports":{"#dependency":"dep/feature"}}"##,
            ),
            ("nested/app.cjs", "console.log(require('#dependency'));"),
            (
                "node_modules/dep/package.json",
                r#"{"exports":{"./feature":{"require":"./feature.cjs","default":"./wrong.cjs"}}}"#,
            ),
            (
                "node_modules/dep/feature.cjs",
                "module.exports = 'owner-dependency';",
            ),
            (
                "nested/node_modules/dep/package.json",
                r#"{"exports":{"./feature":"./feature.cjs"}}"#,
            ),
            (
                "nested/node_modules/dep/feature.cjs",
                "throw 'wrong requesting-directory dependency';",
            ),
        ],
        "nested/app.cjs",
        &["owner-dependency"],
    );
}

#[test]
fn imports_can_target_package_self_exports_without_a_second_instance() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"name":"@scope/self","exports":{"./value":"./value.cjs"},"imports":{"#value":"@scope/self/value"}}"##,
            ),
            (
                "app.cjs",
                "const value = require('#value'); console.log(value === require('@scope/self/value'), value === require('./value.cjs'));",
            ),
            ("value.cjs", "console.log('once'); module.exports = {};"),
        ],
        "app.cjs",
        &["once", "true true"],
    );
}

#[test]
fn nearest_private_import_map_controls_each_loaded_module() {
    assert_output(
        &[
            ("package.json", r##"{"imports":{"#value":"./outer.cjs"}}"##),
            (
                "app.cjs",
                "console.log(require('#value'), require('./nested/entry.cjs'));",
            ),
            ("outer.cjs", "module.exports = 'outer';"),
            (
                "nested/package.json",
                r##"{"imports":{"#value":"./inner.cjs"}}"##,
            ),
            ("nested/entry.cjs", "module.exports = require('#value');"),
            ("nested/inner.cjs", "module.exports = 'inner';"),
        ],
        "app.cjs",
        &["outer inner"],
    );
}

#[test]
fn private_imports_do_not_inherit_through_empty_nested_scopes_or_node_modules() {
    assert_refused(
        &[
            ("package.json", r##"{"imports":{"#value":"./outer.cjs"}}"##),
            ("outer.cjs", "throw 'outer private value leaked';"),
            ("nested/package.json", r##"{"imports":{}}"##),
            ("nested/app.cjs", "require('#value');"),
        ],
        "nested/app.cjs",
        "is not defined",
    );
    assert_missing_module(
        &[
            ("package.json", r##"{"imports":{"#value":"./outer.cjs"}}"##),
            ("outer.cjs", "throw 'consumer private value leaked';"),
            ("app.cjs", "require('dependency');"),
            (
                "node_modules/dependency/index.js",
                "module.exports = require('#value');",
            ),
        ],
        "Cannot find module '#value'\nRequire stack:\n- <root>/node_modules/dependency/index.js\n- <root>/app.cjs",
    );
}

#[test]
fn excluded_private_imports_never_fall_back_to_files_or_installed_names() {
    assert_refused(
        &[
            (
                "package.json",
                r##"{"imports":{"#internal/*":"./lib/*.cjs","#internal/private/*":null}}"##,
            ),
            ("app.cjs", "require('#internal/private/secret');"),
            ("lib/private/secret.cjs", "throw 'private source loaded';"),
            (
                "node_modules/#internal/private/secret.js",
                "throw 'private fallback loaded';",
            ),
        ],
        "app.cjs",
        "is not defined",
    );
}

#[test]
fn private_imports_use_exact_files_and_do_not_retry_missing_selected_targets() {
    for (manifest, target) in [
        (r##"{"imports":{"#value":"./value"}}"##, "<root>/value"),
        (
            r##"{"imports":{"#value":["./missing.cjs","./value.cjs"]}}"##,
            "<root>/missing.cjs",
        ),
        (
            r##"{"imports":{"#value":["missing-package","./value.cjs"]}}"##,
            "#value",
        ),
    ] {
        assert_missing_module(
            &[
                ("package.json", manifest),
                ("app.cjs", "require('#value');"),
                ("value.cjs", "throw 'incorrect missing-target fallback';"),
                ("value.js", "throw 'incorrect extension probing';"),
            ],
            &format!("Cannot find module '{target}'"),
        );
    }
}

#[test]
fn missing_package_targets_report_the_selecting_map_without_a_require_stack() {
    let root = tempfile::tempdir().expect("module root");
    write_tree(
        root.path(),
        &[
            (
                "package.json",
                r##"{"name":"self-pkg","exports":"./self.js","imports":{"#x":"mapped","#local":"./file.js","#absent":"missing-dependency"}}"##,
            ),
            (
                "node_modules/mapped/package.json",
                r#"{"exports":"./target.js"}"#,
            ),
            (
                "app.cjs",
                r#"
                function report(e) {
                    console.log(Object.keys(e).join(','), e.code, e.message, e.path, e.requireStack);
                }
                for (const name of ['self-pkg','mapped','#x','#local','#absent']) {
                    try { require(name); } catch (e) { report(e); }
                    try { require.resolve(name); } catch (e) { report(e); }
                    try { require.resolve(name, {paths:[__dirname]}); } catch (e) { report(e); }
                }
                "#,
            ),
        ],
    );
    let base = root.path().canonicalize().unwrap().display().to_string();
    let manifest = format!("{base}/package.json");
    let dependency = format!("{base}/node_modules/mapped");
    for (node, self_path) in [
        (NodeBuiltinTarget::Node22, &manifest),
        (NodeBuiltinTarget::Node24, &base),
        (NodeBuiltinTarget::Node26, &base),
    ] {
        let missing = |file: &str, path: &str| {
            format!(
                "code,path MODULE_NOT_FOUND Cannot find module '{base}/{file}' {path} undefined"
            )
        };
        let expected = [
            missing("self.js", self_path),
            missing("node_modules/mapped/target.js", &dependency),
            missing("node_modules/mapped/target.js", &manifest),
            missing("file.js", &manifest),
            "code MODULE_NOT_FOUND Cannot find module '#absent' undefined undefined".to_string(),
        ];
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let result = run_for_target(root.path(), "app.cjs", lane, None, node).unwrap();
            let lines: Vec<_> = result
                .console_output
                .iter()
                .map(|line| &line.message)
                .collect();
            assert_eq!(
                lines,
                expected
                    .iter()
                    .flat_map(|line| std::iter::repeat_n(line, 3))
                    .collect::<Vec<_>>(),
                "{lane:?} {node:?}"
            );
        }
    }
}

#[test]
fn private_url_targets_decode_once_and_share_canonical_cache_entries() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"imports":{"#value":"./lib/%76alue.cjs?query#fragment","#unicode":"./lib/%C3%A9.cjs","#percent":"./lib/%252e.cjs"}}"##,
            ),
            (
                "app.cjs",
                "console.log(require('#value') === require('./lib/value.cjs')); console.log(require('#unicode'), require('#percent'));",
            ),
            ("lib/value.cjs", "console.log('once'); module.exports = {};"),
            ("lib/é.cjs", "module.exports = 'unicode';"),
            ("lib/%2e.cjs", "module.exports = 'percent';"),
        ],
        "app.cjs",
        &["once", "true", "unicode percent"],
    );
}

#[test]
fn invalid_import_names_and_encoded_traversals_are_refused() {
    for specifier in [
        "#",
        "#/x",
        "#all/",
        "#all/../escape",
        "#all/%2e%2e/escape",
        "#all/x%2fy",
        "#all/x%5cy",
    ] {
        let source = format!(
            "require({});",
            serde_json::to_string(specifier).expect("specifier")
        );
        assert_refused(
            &[
                ("package.json", r##"{"imports":{"#all/*":"./lib/*.cjs"}}"##),
                ("app.cjs", source.as_str()),
                ("escape.cjs", "throw 'escaped target executed';"),
                ("lib/x/y.cjs", "throw 'encoded separator executed';"),
            ],
            "app.cjs",
            "package",
        );
    }
}

#[test]
fn absent_imports_preserve_legacy_lookup_but_an_empty_map_is_authoritative() {
    for manifest in ["{}", r##"{"imports":null}"##] {
        assert_output(
            &[
                ("package.json", manifest),
                ("app.cjs", "console.log(require('#value'));"),
                ("node_modules/#value/index.js", "module.exports = 'legacy';"),
            ],
            "app.cjs",
            &["legacy"],
        );
    }
    assert_refused(
        &[
            ("package.json", r##"{"imports":{}}"##),
            ("app.cjs", "require('#value');"),
            (
                "node_modules/#value/index.js",
                "throw 'empty-map fallback';",
            ),
        ],
        "app.cjs",
        "is not defined",
    );
}

#[test]
fn private_alias_cycles_use_the_module_cache_not_repeated_evaluation() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"imports":{"#main":"./main.cjs","#again":"./main.cjs"}}"##,
            ),
            (
                "app.cjs",
                "const value = require('#main'); console.log(value.same, value.phase);",
            ),
            (
                "main.cjs",
                "module.exports.phase = 'loading'; module.exports.same = require('#again') === module.exports; module.exports.phase = 'done';",
            ),
        ],
        "app.cjs",
        &["true done"],
    );
}

#[test]
fn external_import_target_cannot_spoof_a_core_module_with_node_modules() {
    assert_refused(
        &[
            ("package.json", r##"{"imports":{"#core":"path"}}"##),
            ("app.cjs", "require('#core');"),
            ("node_modules/path/index.js", "throw 'core spoof loaded';"),
        ],
        "app.cjs",
        "Node core module",
    );
}

#[test]
fn file_backed_require_and_resolve_preserve_package_failure_codes() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"name":"self-pkg","imports":{"#hidden":null,"#relay":"dep/private"},"exports":{".":"./app.cjs","./private":null}}"##,
            ),
            (
                "node_modules/dep/package.json",
                r#"{"exports":{".":"./index.cjs","./target":"../wrong.cjs","./config":{"0":"./wrong.cjs"}}}"#,
            ),
            (
                "app.cjs",
                r##"
                function probe(request) {
                    try { require(request); } catch (error) { console.log(error.name, error.code); }
                    try { require.resolve(request); } catch (error) { console.log(error.name, error.code); }
                }
                probe("self-pkg/private");
                probe("#hidden");
                probe("#relay");
                probe("dep/target");
                probe("dep/config");
                probe("absent");
                "##,
            ),
        ],
        "app.cjs",
        &[
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
            "TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED",
            "TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED",
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
            "Error ERR_INVALID_PACKAGE_TARGET",
            "Error ERR_INVALID_PACKAGE_TARGET",
            "Error ERR_INVALID_PACKAGE_CONFIG",
            "Error ERR_INVALID_PACKAGE_CONFIG",
            "Error MODULE_NOT_FOUND",
            "Error MODULE_NOT_FOUND",
        ],
    );
}

#[test]
fn broken_nearest_package_does_not_load_another_installed_version() {
    assert_output(
        &[
            ("app.cjs", "require('./child/probe.cjs');"),
            (
                "child/probe.cjs",
                r#"
                function probe(id) {
                    try { console.log(require(id)); } catch (e) { console.log(e.code); }
                    try { require.resolve(id); console.log('resolved'); } catch (e) { console.log(e.code); }
                }
                probe('broken');
                probe('malformed');
                probe('array-config');
                probe('fallback');
                probe('unclaimed');
            "#,
            ),
            (
                "child/node_modules/broken/package.json",
                r#"{"main":"missing"}"#,
            ),
            (
                "node_modules/broken/index.js",
                "module.exports = 'wrong version';",
            ),
            ("child/node_modules/malformed/package.json", "{"),
            ("child/node_modules/array-config/package.json", "[]"),
            (
                "child/node_modules/fallback/package.json",
                r#"{"main":"missing"}"#,
            ),
            ("child/node_modules/fallback/index.json", r#""local index""#),
            ("child/node_modules/unclaimed/package.json", "{}"),
            (
                "node_modules/unclaimed/index.js",
                "module.exports = 'outer';",
            ),
        ],
        "app.cjs",
        &[
            "MODULE_NOT_FOUND",
            "MODULE_NOT_FOUND",
            "ERR_INVALID_PACKAGE_CONFIG",
            "ERR_INVALID_PACKAGE_CONFIG",
            "ERR_INVALID_PACKAGE_CONFIG",
            "ERR_INVALID_PACKAGE_CONFIG",
            "local index",
            "resolved",
            "outer",
            "resolved",
        ],
    );
}
