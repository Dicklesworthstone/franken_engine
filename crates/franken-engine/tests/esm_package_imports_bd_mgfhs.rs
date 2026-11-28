#![forbid(unsafe_code)]

//! bd-mgfhs: an ES module imports npm packages by bare specifier, resolved
//! from node_modules with the `import` condition, on both lanes. Expected
//! lines are Node v22.2.0's output for the same file trees. (Values computed
//! by calling package functions are bounded by bd-j8f7q; these cases print
//! exported constants.)

use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};

fn run(root: &Path, lane: LaneChoice) -> Result<Vec<String>, String> {
    run_with_capabilities(root, lane, &["module_load", "builtin"])
}

fn run_with_capabilities(
    root: &Path,
    lane: LaneChoice,
    capabilities: &[&str],
) -> Result<Vec<String>, String> {
    let entry = root.join("app.mjs");
    let package = ExtensionPackage {
        extension_id: "esm-package-imports".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        capabilities: capabilities
            .iter()
            .map(|value| (*value).to_string())
            .collect(),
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

fn persistent_module_root() -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_mgfhs_esm_pkg_{}_{nonce}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent module root");
    root
}

fn assert_output(files: &[(&str, &str)], expected: &[&str]) {
    let root = persistent_module_root();
    for (name, source) in files {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let actual = run(&root, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(actual, expected, "{lane:?}");
    }
}

#[test]
fn file_backed_create_require_keeps_nested_origin_and_require_conditions() {
    assert_output(
        &[
            (
                "nested dir/loader.mjs",
                r#"
                import { createRequire } from 'node:module';
                export const loadHere = createRequire(import.meta.url);
                export const metadata = import.meta;
                "#,
            ),
            (
                "nested dir/node_modules/dual/package.json",
                r#"{"exports":{"import":"./unused.mjs","require":"./loaded.json"}}"#,
            ),
            (
                "nested dir/node_modules/dual/loaded.json",
                r#"{"answer":42}"#,
            ),
            (
                "node_modules/dual/index.js",
                "throw new Error('wrong referrer');",
            ),
            (
                "nested dir/consumer.cjs",
                r#"
                const { createRequire } = require('module');
                module.exports = createRequire(__filename)('dual').answer;
                "#,
            ),
            (
                "app.mjs",
                r#"
                import { createRequire } from 'node:module';
                import { loadHere, metadata } from './nested dir/loader.mjs';
                console.log(metadata.url.endsWith('/nested%20dir/loader.mjs'));
                console.log(metadata.dirname.endsWith('/nested dir'));
                console.log(loadHere('dual').answer);
                console.log(loadHere.resolve('dual').endsWith('/dual/loaded.json'));
                console.log(loadHere('./consumer.cjs'));
                try { createRequire(metadata.url); console.log('unexpected'); }
                catch (error) { console.log(error instanceof TypeError); }
                "#,
            ),
        ],
        &["true", "true", "42", "true", "42", "true"],
    );
}

#[test]
fn file_backed_metadata_without_module_load_keeps_the_synthetic_origin() {
    let root = persistent_module_root();
    std::fs::write(root.join("app.mjs"), "console.log(import.meta.url);").unwrap();
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run_with_capabilities(&root, lane, &["builtin"]).unwrap(),
            ["frankenengine://module/import-meta"],
        );
    }
}

/// An exports map with import and require conditions: an ES module gets the import target.
#[test]
fn exports_map_prefers_the_import_condition() {
    assert_output(
        &[
            (
                "node_modules/dual/package.json",
                "{\"name\":\"dual\",\"exports\":{\"import\":\"./esm.mjs\",\"require\":\"./cjs.cjs\"}}",
            ),
            ("node_modules/dual/esm.mjs", "export const kind = 'esm';\n"),
            ("node_modules/dual/cjs.cjs", "exports.kind = 'cjs';\n"),
            (
                "app.mjs",
                "import { kind } from 'dual';\nconsole.log(kind);\n",
            ),
        ],
        &["esm"],
    );
}

/// A main-only CommonJS package: module.exports is the default import, its properties named imports.
#[test]
fn main_only_commonjs_package_imports_as_default_and_named() {
    assert_output(
        &[
            (
                "node_modules/legacy/package.json",
                "{\"name\":\"legacy\",\"main\":\"lib/index.js\"}",
            ),
            (
                "node_modules/legacy/lib/index.js",
                "exports.answer = 42;\nexports.name = 'legacy';\n",
            ),
            (
                "app.mjs",
                "import legacy from 'legacy';\nimport { answer } from 'legacy';\nconsole.log(legacy.name, answer);\n",
            ),
        ],
        &["legacy 42"],
    );
}

/// A `"type": "module"` package's .js main is an ES module.
#[test]
fn type_module_package_with_a_js_main() {
    assert_output(
        &[
            (
                "node_modules/modern/package.json",
                "{\"name\":\"modern\",\"type\":\"module\",\"main\":\"index.js\"}",
            ),
            (
                "node_modules/modern/index.js",
                "export const greeting = 'hi';\n",
            ),
            (
                "app.mjs",
                "import { greeting } from 'modern';\nconsole.log(greeting);\n",
            ),
        ],
        &["hi"],
    );
}

/// A scoped package's root and subpath exports.
#[test]
fn scoped_package_root_and_subpath_exports() {
    assert_output(
        &[
            (
                "node_modules/@acme/tools/package.json",
                "{\"name\":\"@acme/tools\",\"exports\":{\".\":\"./main.mjs\",\"./feature\":\"./feature.mjs\"}}",
            ),
            (
                "node_modules/@acme/tools/main.mjs",
                "export const main = 'main';\n",
            ),
            (
                "node_modules/@acme/tools/feature.mjs",
                "export const feature = 'feature';\n",
            ),
            (
                "app.mjs",
                "import { main } from '@acme/tools';\nimport { feature } from '@acme/tools/feature';\nconsole.log(main, feature);\n",
            ),
        ],
        &["main feature"],
    );
}

/// A module in a nested directory finds the root node_modules.
#[test]
fn lookup_walks_up_from_a_nested_module() {
    assert_output(
        &[
            (
                "node_modules/dual/package.json",
                "{\"name\":\"dual\",\"exports\":{\"import\":\"./esm.mjs\",\"require\":\"./cjs.cjs\"}}",
            ),
            ("node_modules/dual/esm.mjs", "export const kind = 'esm';\n"),
            ("node_modules/dual/cjs.cjs", "exports.kind = 'cjs';\n"),
            (
                "src/deep/entry.mjs",
                "import { kind } from 'dual';\nconsole.log('nested', kind);\n",
            ),
            ("app.mjs", "import './src/deep/entry.mjs';\n"),
        ],
        &["nested esm"],
    );
}

/// Package imports may select a bare core module, just as PACKAGE_RESOLVE
/// does for a direct ES import. Node v24.22.1 produced these exact lines.
#[test]
fn private_imports_select_native_modules_with_shared_namespace_identity() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"type":"module","imports":{"#path":"path","#parts/*":"path/*","#conditional":{"import":"path/posix","require":"./fallback.cjs"}}}"##,
            ),
            ("fallback.cjs", "module.exports = 'require branch';\n"),
            (
                "from_cjs.cjs",
                "module.exports = require('#conditional');\n",
            ),
            (
                "nested/use.mjs",
                "export { join } from '#parts/posix';\nexport * as paths from '#path';\n",
            ),
            (
                "app.mjs",
                "import direct from 'node:path';\nimport alias, { join } from '#path';\nimport * as ns from '#path';\nimport posix from '#conditional';\nimport cjs from './from_cjs.cjs';\nimport { join as nestedJoin, paths } from './nested/use.mjs';\nconsole.log(alias === direct, join('a', 'b'), posix === direct.posix, cjs);\nconsole.log(paths === ns, nestedJoin('c', 'd'));\nimport('#path').then(function (dynamic) { console.log(dynamic === ns, dynamic.default === direct, dynamic.join('e', 'f')); });\n",
            ),
        ],
        &["true a/b true require branch", "true c/d", "true true e/f"],
    );
}

#[test]
fn native_package_imports_recheck_provider_capabilities() {
    let root = persistent_module_root();
    std::fs::write(
        root.join("package.json"),
        r##"{"type":"module","imports":{"#path":"path"}}"##,
    )
    .unwrap();
    std::fs::write(root.join("app.mjs"), "import '#path';\n").unwrap();
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run_with_capabilities(&root, lane, &["module_load"])
            .expect_err("selecting a native provider must require its builtin capability");
        assert!(error.contains("builtin"), "{lane:?}: {error}");
        assert!(
            error.contains("capability"),
            "a package alias must not bypass native-provider authorization: {error}"
        );
    }
}

/// URL targets are invalid in package imports even when that URL names a
/// builtin. An invalid target is distinct from a valid bare builtin target.
#[test]
fn package_import_url_targets_stay_invalid() {
    let root = persistent_module_root();
    std::fs::write(
        root.join("package.json"),
        r##"{"type":"module","imports":{"#invalid":"node:path"}}"##,
    )
    .unwrap();
    std::fs::write(root.join("app.mjs"), "import '#invalid';\n").unwrap();
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(&root, lane).expect_err("a URL target is not a package target");
        assert!(
            error.contains("invalid package target"),
            "{lane:?}: {error}"
        );
    }
}

#[test]
fn dynamic_import_and_metadata_preserve_package_failure_codes() {
    assert_output(
        &[
            (
                "package.json",
                r##"{"type":"module","imports":{"#disabled":null,"#relay":"dep/private"}}"##,
            ),
            (
                "node_modules/dep/package.json",
                r#"{"exports":{"./bad":"../bad.mjs"}}"#,
            ),
            (
                "app.mjs",
                r##"
                for (const request of ["#disabled", "#relay", "dep/bad"]) {
                    try { import.meta.resolve(request); } catch (error) {
                        console.log(error.name, error.code);
                    }
                }
                import("#relay").catch(function (error) { console.log(error.name, error.code); });
                "##,
            ),
        ],
        &[
            "TypeError ERR_PACKAGE_IMPORT_NOT_DEFINED",
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
            "Error ERR_INVALID_PACKAGE_TARGET",
            "Error ERR_PACKAGE_PATH_NOT_EXPORTED",
        ],
    );
}
