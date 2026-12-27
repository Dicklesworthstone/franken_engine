#![forbid(unsafe_code)]

//! `export * from m` and `export * as ns from m` (bd-332pq) through the
//! shipped module pipeline: real files under a module root, executed on both
//! lanes. Original fixtures use Node v22.2.0; binding-identity regressions use
//! Node v24.22.1, except the explicitly documented direct namespace diamond.

use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::runtime_config::{NodeBuiltinTarget, RuntimeConfig};

/// Modules every case can re-export.
const LIBRARY: &[(&str, &str)] = &[
    ("lib/a.mjs", "export const a = 1;\nexport default 'A';\n"),
    (
        "lib/b.mjs",
        "export const b = 2;\nexport function f() { return 'f'; }\n",
    ),
];

fn run(root: &Path, lane: LaneChoice) -> Result<Vec<String>, String> {
    run_as(root, lane, NodeBuiltinTarget::default())
}

fn run_as(root: &Path, lane: LaneChoice, node: NodeBuiltinTarget) -> Result<Vec<String>, String> {
    let entry = root.join("app.mjs");
    let package = ExtensionPackage {
        extension_id: "esm-star-reexport".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    let mut runtime = RuntimeConfig::default();
    runtime.execution.node_builtins = node;
    ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .expect("a recorded release")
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

fn persistent_module_root(prefix: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!("{prefix}_{}_{nonce}_{seq}", std::process::id()));
    std::fs::create_dir_all(&root).expect("persistent module root");
    root
}

fn assert_output(files: &[(&str, &str)], expected: &[&str]) {
    let root = persistent_module_root("bd_332pq_out");
    for (name, source) in LIBRARY.iter().chain(files) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let actual = run(&root, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(actual, expected, "{lane:?}");
    }
}

/// A barrel re-exports every name of each source; `default` is not re-exported.
#[test]
fn barrel_named_and_namespace() {
    assert_output(
        &[
            (
                "lib/index.mjs",
                "export * from './a.mjs';\nexport * from './b.mjs';\n",
            ),
            (
                "app.mjs",
                "import { a, b, f } from './lib/index.mjs';\nimport * as ns from './lib/index.mjs';\nconsole.log(a, b, f());\nconsole.log(Object.keys(ns).sort().join(','), 'default' in ns);\n",
            ),
        ],
        &["1 2 f", "a,b,f false"],
    );
}

/// `export * as A` binds A to the source's namespace object, default included.
#[test]
fn star_as_namespace() {
    assert_output(
        &[
            ("lib/index.mjs", "export * as A from './a.mjs';\n"),
            (
                "app.mjs",
                "import { A } from './lib/index.mjs';\nconsole.log(A.a, A.default);\n",
            ),
        ],
        &["1 A"],
    );
}

/// The module's own export wins over a star name declared before it.
#[test]
fn own_export_shadows_star_after() {
    assert_output(
        &[
            (
                "lib/index.mjs",
                "export * from './a.mjs';\nexport const a = 'own';\n",
            ),
            (
                "app.mjs",
                "import { a } from './lib/index.mjs';\nconsole.log(a);\n",
            ),
        ],
        &["own"],
    );
}

/// The module's own export wins over a star name declared after it.
#[test]
fn own_export_shadows_star_before() {
    assert_output(
        &[
            (
                "lib/index.mjs",
                "export const a = 'own';\nexport * from './a.mjs';\n",
            ),
            (
                "app.mjs",
                "import { a } from './lib/index.mjs';\nconsole.log(a);\n",
            ),
        ],
        &["own"],
    );
}

/// Two star sources with different `dup` bindings: the name is ambiguous and not exported.
#[test]
fn ambiguous_name_is_not_exported() {
    assert_output(
        &[
            ("lib/x.mjs", "export const dup = 1;\n"),
            (
                "lib/y.mjs",
                "export const dup = 2;\nexport const y = 'y';\n",
            ),
            (
                "lib/index.mjs",
                "export * from './x.mjs';\nexport * from './y.mjs';\n",
            ),
            (
                "app.mjs",
                "import * as ns from './lib/index.mjs';\nconsole.log('dup' in ns, ns.y);\n",
            ),
        ],
        &["false y"],
    );
}

/// One binding reached through two star paths is not ambiguous.
#[test]
fn diamond_is_not_ambiguous() {
    assert_output(
        &[
            ("lib/d1.mjs", "export * from './a.mjs';\n"),
            ("lib/d2.mjs", "export * from './a.mjs';\n"),
            (
                "lib/index.mjs",
                "export * from './d1.mjs';\nexport * from './d2.mjs';\n",
            ),
            (
                "app.mjs",
                "import { a } from './lib/index.mjs';\nconsole.log(a);\n",
            ),
        ],
        &["1"],
    );
}

/// Distinct bindings are ambiguous even when their initial values compare
/// equal, including NaN and two locals holding the same object reference.
#[test]
fn equal_values_do_not_merge_distinct_star_bindings() {
    assert_output(
        &[
            ("lib/shared.mjs", "export const token = {};"),
            (
                "lib/left.mjs",
                "import { token } from './shared.mjs'; export let same = 1; export const nan = NaN; export const zero = 0; export const object = token; export function left() { same = 2; }",
            ),
            (
                "lib/right.mjs",
                "import { token } from './shared.mjs'; export let same = 1; export const nan = NaN; export const zero = 0; export const object = token; export function right() { same = 3; }",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import * as ns from './lib/index.mjs'; console.log('same' in ns, 'nan' in ns, 'zero' in ns, 'object' in ns); ns.left(); ns.right(); console.log('same' in ns, Object.keys(ns).sort().join(','));",
            ),
        ],
        &["false false false false", "false left,right"],
    );
}

/// Both renamed exports ultimately denote the same local cell. A named
/// re-export and an imported-then-exported alias preserve that identity.
#[test]
fn renamed_diamond_preserves_one_binding_and_live_updates() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "let count = 1; export { count as first, count as second }; export function bump() { count++; }",
            ),
            (
                "lib/left.mjs",
                "export { first as shared, bump } from './source.mjs';",
            ),
            (
                "lib/right.mjs",
                "import { second } from './source.mjs'; export { second as shared }; export { bump } from './source.mjs';",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import { shared, bump } from './lib/index.mjs'; import * as ns from './lib/index.mjs'; console.log(shared, ns.shared, Object.keys(ns).sort().join(',')); bump(); console.log(shared, ns.shared);",
            ),
        ],
        &["1 1 bump,shared", "2 2"],
    );
}

#[test]
fn named_default_function_and_class_aliases_share_binding_identity() {
    assert_output(
        &[
            (
                "lib/function.mjs",
                "export default function current() { return 1; } export { current as alias }; export function replace() { current = () => 2; }",
            ),
            (
                "lib/class.mjs",
                "export default class Item { value() { return 4; } } export { Item as alias };",
            ),
            (
                "lib/left.mjs",
                "export { default as callable, replace } from './function.mjs'; export { default as Type } from './class.mjs';",
            ),
            (
                "lib/right.mjs",
                "export { alias as callable, replace } from './function.mjs'; export { alias as Type } from './class.mjs';",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import { callable, replace, Type } from './lib/index.mjs'; console.log(callable(), new Type().value()); replace(); console.log(callable());",
            ),
        ],
        &["1 4", "2"],
    );
}

#[test]
fn default_expression_and_local_export_are_distinct_bindings() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "export let value = 1; export default value; export function bump() { value++; }",
            ),
            (
                "lib/left.mjs",
                "export { default as shared } from './source.mjs';",
            ),
            (
                "lib/right.mjs",
                "export { value as shared } from './source.mjs';",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import * as ns from './lib/index.mjs'; import { bump } from './lib/source.mjs'; console.log('shared' in ns); bump(); console.log('shared' in ns);",
            ),
        ],
        &["false", "false"],
    );
}

#[test]
fn imported_alias_is_visible_before_its_later_export_clause() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "export let value = 1; export function bump() { value++; }",
            ),
            (
                "lib/bridge.mjs",
                "import { value, bump } from './source.mjs'; import * as loop from './loop.mjs'; console.log('bridge', loop.alias); export { value as alias, bump };",
            ),
            ("lib/loop.mjs", "export * from './bridge.mjs';"),
            (
                "app.mjs",
                "import { alias, bump } from './lib/bridge.mjs'; import * as loop from './lib/loop.mjs'; console.log(alias, loop.alias); bump(); console.log(alias, loop.alias);",
            ),
        ],
        &["bridge 1", "1 1", "2 2"],
    );
}

#[test]
fn initialized_lexical_is_visible_before_its_later_export_clause() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "import * as loop from './loop.mjs'; let value = 1; console.log(loop.alias); export { value as alias };",
            ),
            ("lib/loop.mjs", "export * from './source.mjs';"),
            (
                "app.mjs",
                "import { alias } from './lib/source.mjs'; console.log(alias);",
            ),
        ],
        &["1", "1"],
    );
}

#[test]
fn cyclic_named_alias_stays_uninitialized_until_source_initializes() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "import { alias, read } from './bridge.mjs'; try { console.log(alias); } catch (error) { console.log(error.name); } export let value = 1; console.log(alias, read());",
            ),
            (
                "lib/bridge.mjs",
                "import { value } from './source.mjs'; export { value as alias }; export function read() { return value; }",
            ),
            (
                "app.mjs",
                "import { value } from './lib/source.mjs'; console.log(value);",
            ),
        ],
        &["ReferenceError", "1 1", "1"],
    );
}

#[test]
fn export_ir_linkage_is_versioned_validated_and_hash_bound() {
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::hash_tiers::ContentHash;
    use frankenengine_engine::ir_contract::{
        CapabilityTag, Ir3Instruction, Ir3Module, IrErrorCode, IrSchemaVersion, RegRange,
        verify_ir3_specialization,
    };

    let mut module = Ir3Module::new(ContentHash::compute(b"export-linkage"), "linkage.mjs");
    module.constant_pool = vec!["exported".into(), "local".into()];
    module.instructions = vec![
        Ir3Instruction::LoadInt { dst: 0, value: 7 },
        Ir3Instruction::ExportBinding {
            name_pool_index: 0,
            src: 0,
            local_name_pool_index: None,
            namespace_reexport: false,
        },
        Ir3Instruction::Halt,
    ];
    verify_ir3_specialization(&module).expect("current synthetic exports remain valid");
    let synthetic_hash = module.content_hash();
    if let Ir3Instruction::ExportBinding {
        local_name_pool_index,
        ..
    } = &mut module.instructions[1]
    {
        *local_name_pool_index = Some(1);
    }
    let local_hash = module.content_hash();
    assert_ne!(synthetic_hash, local_hash);
    if let Ir3Instruction::ExportBinding {
        namespace_reexport, ..
    } = &mut module.instructions[1]
    {
        *namespace_reexport = true;
    }
    assert_ne!(local_hash, module.content_hash());
    if let Ir3Instruction::ExportBinding {
        local_name_pool_index,
        ..
    } = &mut module.instructions[1]
    {
        *local_name_pool_index = Some(99);
    }
    assert_eq!(
        verify_ir3_specialization(&module).unwrap_err().code,
        IrErrorCode::InvalidSpecializationLinkage
    );

    module.instructions[1] = Ir3Instruction::ExportBinding {
        name_pool_index: 0,
        src: 0,
        local_name_pool_index: None,
        namespace_reexport: false,
    };
    module.instructions.insert(
        1,
        Ir3Instruction::HostCall {
            capability: CapabilityTag("console:log".to_string()),
            args: RegRange { start: 0, count: 1 },
            dst: 1,
        },
    );
    let current_module = module.clone();
    module.header.schema_version = IrSchemaVersion {
        major: 0,
        minor: 18,
        patch: 0,
    };
    let error =
        verify_ir3_specialization(&module).expect_err("old exports require regenerated linkage");
    assert_eq!(error.code, IrErrorCode::SchemaVersionMismatch);
    assert!(error.message.contains("regenerate or re-lower"));
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        let mut current = InterpreterCore::new(config.clone(), "current-export");
        let result = current
            .execute(&current_module)
            .expect("current synthetic artifact actually executes");
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(result.console_output[0].message, "7");
        let mut core = InterpreterCore::new(config, "old-export");
        let error = core
            .execute(&module)
            .expect_err("direct execution also rejects old exports");
        assert!(error.to_string().contains("regenerate or re-lower"));
        assert!(core.console_output().is_empty());
    }
    module.instructions = vec![Ir3Instruction::Halt];
    verify_ir3_specialization(&module).expect("old non-export IR remains accepted");
}

/// Two direct namespace re-exports denote the same distinguished source
/// namespace binding, even though each has a separate lowering temporary.
/// This expectation follows ES2020 ResolveExport step 7.a.ii.2, which returns
/// (importedModule, "*namespace*") for both paths:
/// https://tc39.es/ecma262/2020/#sec-resolveexport
/// Node v24.22.1 rejects this graph as ambiguous, so it is not this test's oracle.
#[test]
fn namespace_reexport_diamond_uses_source_namespace_identity() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "export let value = 1; export function bump() { value++; }",
            ),
            ("lib/left.mjs", "export * as shared from './source.mjs';"),
            ("lib/right.mjs", "export * as shared from './source.mjs';"),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import { shared } from './lib/index.mjs'; import * as source from './lib/source.mjs'; console.log(shared === source, shared.value); source.bump(); console.log(shared.value);",
            ),
        ],
        &["true 1", "2"],
    );
}

/// Under the ES2020 module contract, an imported namespace re-export is a
/// local binding. Its value equals a direct namespace re-export's value,
/// but the two bindings must still conflict. (ES2026 changes this rule.)
#[test]
fn namespace_import_reexport_retains_local_binding_identity() {
    assert_output(
        &[
            ("lib/source.mjs", "export const value = 1;"),
            ("lib/left.mjs", "export * as shared from './source.mjs';"),
            (
                "lib/right.mjs",
                "import * as namespace from './source.mjs'; export { namespace as shared };",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import * as index from './lib/index.mjs'; import { shared as left } from './lib/left.mjs'; import { shared as right } from './lib/right.mjs'; console.log(left === right, 'shared' in index);",
            ),
        ],
        &["true false"],
    );
}

/// An explicit indirect export wins over both star sources, independent of
/// the declaration's source order and the sources' equal current values.
#[test]
fn explicit_named_reexport_shadows_ambiguous_star_sources() {
    assert_output(
        &[
            ("lib/left.mjs", "export let value = 1;"),
            ("lib/right.mjs", "export let value = 1;"),
            (
                "lib/owner.mjs",
                "export let own = 7; export function bump() { own++; }",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs'; export { own as value, bump } from './owner.mjs';",
            ),
            (
                "app.mjs",
                "import { value, bump } from './lib/index.mjs'; console.log(value); bump(); console.log(value);",
            ),
        ],
        &["7", "8"],
    );
}

/// The cycle installs its star edge before the source lexical declaration
/// runs. Initial publication and later mutation must both reach that edge.
#[test]
fn cyclic_star_reexport_discovers_late_lexical_binding() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "import * as loop from './loop.mjs'; export let value = 1; export function bump() { value++; } export function readLoop() { return loop.value; }",
            ),
            ("lib/loop.mjs", "export * from './source.mjs';"),
            (
                "app.mjs",
                "import { value, bump, readLoop } from './lib/source.mjs'; import * as loop from './lib/loop.mjs'; console.log(value, loop.value, readLoop()); bump(); console.log(value, loop.value, readLoop());",
            ),
        ],
        &["1 1 1", "2 2 2"],
    );
}

/// A later source makes a provisional name ambiguous. All downstream
/// namespaces in a star cycle must withdraw it, including a second hop.
#[test]
fn star_ambiguity_withdraws_transitively_through_cycles() {
    assert_output(
        &[
            (
                "lib/left.mjs",
                "export const duplicate = 1; export const left = 'left';",
            ),
            (
                "lib/right.mjs",
                "export const duplicate = 1; export const right = 'right';",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './loop.mjs'; export * from './right.mjs';",
            ),
            (
                "lib/loop.mjs",
                "export * from './index.mjs'; export * from './tail.mjs';",
            ),
            ("lib/tail.mjs", "export * from './loop.mjs';"),
            (
                "app.mjs",
                "import * as index from './lib/index.mjs'; import * as loop from './lib/loop.mjs'; import * as tail from './lib/tail.mjs'; console.log('duplicate' in index, 'duplicate' in loop, 'duplicate' in tail); console.log(Object.keys(index).sort().join(','), Object.keys(loop).sort().join(','), Object.keys(tail).sort().join(','));",
            ),
        ],
        &["false false false", "left,right left,right left,right"],
    );
}

/// Minified star exports (no spaces) as bundlers emit them.
#[test]
fn minified_star_exports() {
    assert_output(
        &[
            (
                "lib/index.mjs",
                "export*from'./a.mjs';export*as B from\"./b.mjs\"\n",
            ),
            (
                "app.mjs",
                "import{a,B}from'./lib/index.mjs';console.log(a,B.b,B.f())\n",
            ),
        ],
        &["1 2 f"],
    );
}

/// bd-9vouw.218: a named import or export list may end with one comma, as
/// prettier lays out every multi-line list (`import {\n  a,\n  b,\n} from`);
/// the parser read the trailing comma as an empty entry, so date-fns 4 and
/// superjson did not parse. Expected line is Node v22.2.0's output.
#[test]
fn named_import_and_export_lists_take_a_trailing_comma_bd_9vouw_218() {
    assert_output(
        &[
            (
                "lib/c.mjs",
                "const x = 1, y = 2;\nexport {\n  x,\n  y as why,\n};\nexport { a as aa, } from './a.mjs';\n",
            ),
            (
                "app.mjs",
                "import {\n  x,\n  why,\n  aa,\n} from './lib/c.mjs';\nimport A, { a, } from './lib/a.mjs';\nimport { b, f, } from './lib/b.mjs';\nconsole.log(x, why, aa, A, a, b, f());\n",
            ),
        ],
        &["1 2 1 A 1 2 f"],
    );
}

/// bd-9vouw.222: an importer sees the value the exporting module's own
/// evaluation left in an exported binding, not the one it had where the
/// export clause stands: TypeScript namespaces (`export var util;
/// (function (util) { ... })(util || (util = {}));`, zod 3's ESM build), later
/// assignments, loops, destructuring and `??=`, through named imports and
/// the namespace object. They were undefined. Writes after the module has
/// evaluated are still not visible (full live bindings: BRIDGE-17.1).
/// Expected line is Node v22.2.0's output.
#[test]
fn exports_carry_the_values_the_module_assigned_bd_9vouw_222() {
    assert_output(
        &[
            (
                "lib/ns.mjs",
                "export var u;\n(function (u) { u.a = 1; })(u || (u = {}));\nexport var w;\nw = { b: 2 };\nexport var y;\nfor (y = 0; y < 3; y++);\nexport var z;\n[z] = [7];\nexport var q;\n({ q } = { q: 8 });\nexport var r;\nr ??= 9;\nlet hidden = 'h0';\nhidden = 'h1';\nexport { hidden as renamed };\n",
            ),
            (
                "app.mjs",
                "import { u, w, y, z, q, r, renamed } from './lib/ns.mjs';\nimport * as all from './lib/ns.mjs';\nconsole.log(typeof u, u.a, w.b, y, z, q, r, renamed, all.w.b, all.renamed);\n",
            ),
        ],
        &["object 1 2 3 7 8 9 h1 2 h1"],
    );
}

// Required named bindings are checked during linking. Captured output also
// detects provider or importer bodies that execute before a link failure.
fn assert_import_syntax_error(files: &[(&str, &str)], diagnostic: &str) {
    let root = persistent_module_root("bd_332pq_err");
    for (name, source) in LIBRARY.iter().chain(files) {
        let path = root.join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let entry = root.join("app.mjs");
        let package = ExtensionPackage {
            extension_id: "esm-required-export".to_string(),
            source: std::fs::read_to_string(&entry).expect("entry source"),
            source_file: Some(entry.display().to_string()),
            module_root: Some(root.display().to_string()),
            capabilities: vec!["module_load".to_string(), "builtin".to_string()],
            version: "1.0.0".to_string(),
            metadata: Default::default(),
        };
        let mut runtime = ExecutionOrchestrator::try_new_lab(OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Module,
            ..OrchestratorConfig::default()
        })
        .expect("native test runtime");
        let error = runtime
            .execute(&package)
            .expect_err("a required export must not silently bind undefined")
            .to_string();
        assert!(error.contains("SyntaxError"), "{lane:?}: {error}");
        assert!(error.contains(diagnostic), "{lane:?}: {error}");
        assert!(
            runtime.last_failed_console_output().is_empty(),
            "{lane:?}: a module body ran before a rejected required binding"
        );
    }
}

#[test]
fn entry_link_failure_precedes_earlier_sibling_side_effects_and_throws() {
    assert_import_syntax_error(
        &[
            (
                "legacy.cjs",
                "console.log('commonjs body must not run'); module.exports = { value: 1 };",
            ),
            (
                "earlier.mjs",
                "console.log('earlier body must not run'); throw new Error('earlier evaluation must not precede linking');",
            ),
            (
                "provider.mjs",
                "console.log('provider body must not run'); export const available = 7;",
            ),
            (
                "bad.mjs",
                "import { missing } from './provider.mjs'; console.log('bad body must not run', missing);",
            ),
            (
                "app.mjs",
                "import './legacy.cjs'; import './earlier.mjs'; import './bad.mjs'; console.log('entry body must not run');",
            ),
        ],
        "does not provide an export named 'missing'",
    );
}

#[test]
fn completed_providers_reject_missing_named_imports_in_every_clause_shape() {
    for clause in [
        "{ missing }",
        "{ missing as renamed }",
        "defaultValue, { missing }",
    ] {
        let entry =
            format!("import {clause} from './lib/a.mjs'; console.log('importer must not run');");
        assert_import_syntax_error(
            &[("app.mjs", &entry)],
            "does not provide an export named 'missing'",
        );
    }
}

#[test]
fn required_default_is_missing_when_absent_or_excluded_by_a_star() {
    assert_import_syntax_error(
        &[(
            "app.mjs",
            "import absent from './lib/b.mjs'; console.log('importer must not run');",
        )],
        "does not provide an export named 'default'",
    );
    assert_import_syntax_error(
        &[
            ("lib/index.mjs", "export * from './a.mjs';"),
            (
                "app.mjs",
                "import absent from './lib/index.mjs'; console.log('importer must not run');",
            ),
        ],
        "does not provide an export named 'default'",
    );
}

#[test]
fn indirect_reexports_validate_the_source_name_even_for_namespace_consumers() {
    for clause in ["{ missing as renamed }", "{ default as renamed }"] {
        let barrel = format!("export {clause} from './b.mjs';");
        assert_import_syntax_error(
            &[
                ("lib/index.mjs", &barrel),
                (
                    "app.mjs",
                    "import * as ns from './lib/index.mjs'; console.log('importer must not run');",
                ),
            ],
            "does not provide an export named",
        );
    }
}

#[test]
fn named_import_rejects_distinct_star_bindings_even_when_their_values_are_equal() {
    assert_import_syntax_error(
        &[
            ("lib/left.mjs", "export const duplicate = 1;"),
            ("lib/right.mjs", "export const duplicate = 1;"),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import { duplicate } from './lib/index.mjs'; console.log('importer must not run');",
            ),
        ],
        "has an ambiguous export named 'duplicate'",
    );
}

#[test]
fn ordinary_namespace_reads_of_absent_and_ambiguous_names_still_return_undefined() {
    assert_output(
        &[
            ("lib/left.mjs", "export const duplicate = 1;"),
            ("lib/right.mjs", "export const duplicate = 1;"),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import * as ns from './lib/index.mjs'; console.log(ns.missing === undefined, ns.duplicate === undefined, 'duplicate' in ns);",
            ),
        ],
        &["true true false"],
    );
}

#[test]
fn real_undefined_exports_and_renamed_aliases_are_valid_required_bindings() {
    assert_output(
        &[
            (
                "lib/empty.mjs",
                "export let empty; export { empty as renamed }; export default undefined;",
            ),
            (
                "app.mjs",
                "import defaultValue, { empty, renamed } from './lib/empty.mjs'; console.log(defaultValue === undefined, empty === undefined, renamed === undefined);",
            ),
        ],
        &["true true true"],
    );
}

#[test]
fn required_binding_validation_preserves_commonjs_default_and_published_names() {
    assert_output(
        &[
            (
                "lib/provider.cjs",
                "exports.empty = undefined; exports.value = 7;",
            ),
            (
                "app.mjs",
                "import provider, { empty, value } from './lib/provider.cjs'; console.log(empty === undefined, provider.value, value);",
            ),
        ],
        &["true 7 7"],
    );
    assert_import_syntax_error(
        &[
            ("lib/provider.cjs", "exports.value = 7;"),
            (
                "app.mjs",
                "import { missing } from './lib/provider.cjs'; console.log('importer must not run');",
            ),
        ],
        "does not provide an export named 'missing'",
    );
}

#[test]
fn namespace_export_names_are_visible_before_their_values() {
    let source = r#"
        import * as ns from './app.mjs';
        function observe(f) {
            try { return String(f()); } catch (e) { return e.name; }
        }
        console.log('later' in ns, Reflect.has(ns,'alias'), 'absent' in ns, ns.absent);
        console.log(Object.getOwnPropertyNames(ns).join(','), Reflect.ownKeys(ns).length);
        console.log(Reflect.set(ns,'later',1),Reflect.deleteProperty(ns,'later'));
        console.log(observe(() => ns.later), observe(() => Reflect.get(ns,'alias')));
        console.log(observe(() => Object.hasOwn(ns,'later')),
                    observe(() => Object.getOwnPropertyDescriptor(ns,'alias')));
        console.log(observe(() => Object.prototype.hasOwnProperty.call(ns,'later')),
                    observe(() => Object.prototype.propertyIsEnumerable.call(ns,'alias')));
        console.log(observe(() => Reflect.getOwnPropertyDescriptor(new Proxy(ns,{}),'later')),
                    observe(() => Reflect.defineProperty(ns,'later',{writable:true})));
        console.log(observe(() => Object.keys(ns)), observe(() => Object.values(ns)),
                    observe(() => Object.entries(ns)));
        console.log(observe(() => Object.getOwnPropertyDescriptors(ns)),
                    observe(() => new Proxy(ns,{}).alias));
        export let later = undefined;
        export {later as alias};
        console.log(Object.keys(ns).join(','), ns.alias, Object.hasOwn(ns,'later'));
        later = 23;
        console.log(ns.later, ns.alias, Object.getOwnPropertyDescriptor(ns,'alias').value);
    "#;
    assert_output(
        &[("app.mjs", source)],
        &[
            "true true false undefined",
            "alias,later 3",
            "false false",
            "ReferenceError ReferenceError",
            "ReferenceError ReferenceError",
            "ReferenceError ReferenceError",
            "ReferenceError ReferenceError",
            "ReferenceError ReferenceError ReferenceError",
            "ReferenceError ReferenceError",
            "alias,later undefined true",
            "23 23 23",
        ],
    );
}

#[test]
fn namespace_export_star_links_cells_without_reading_them() {
    let source = r#"
        import * as local from './app.mjs';
        import * as barrel from './barrel.mjs';
        import {y as alias} from './barrel.mjs';
        function read(f) { try { return String(f()); } catch(e) { return e.name; } }
        console.log(Object.getOwnPropertyNames(barrel).join(','), 'default' in barrel);
        console.log(read(() => local.default),read(() => barrel.y),read(() => alias));
        console.log(read(() => { for(let k in barrel) { return k; } }));
        export let y=12;
        export default 34;
        console.log(alias,barrel.y,local.default);
        y=56;
        console.log(barrel.y,alias);
    "#;
    assert_output(
        &[
            ("app.mjs", source),
            ("barrel.mjs", "export * from './app.mjs';"),
        ],
        &[
            "y false",
            "ReferenceError ReferenceError ReferenceError",
            "ReferenceError",
            "12 12 34",
            "56 56",
        ],
    );
}

#[test]
fn namespace_export_keys_use_code_units_even_for_index_spellings() {
    let source = r#"
        import * as self from './app.mjs';
        console.log(Object.getOwnPropertyNames(self).join(','));
        const a=1; const b=2; const c=3; const d=4;
        export {a as '10', b as '2', c as '😀', d as 'Ａ'};
        console.log(Object.keys(self).join(','), Object.values(self).join(','));
    "#;
    assert_output(
        &[("app.mjs", source)],
        &["10,2,😀,Ａ", "10,2,😀,Ａ 1,2,3,4"],
    );
}

#[test]
fn cyclic_required_bindings_preserve_the_temporal_dead_zone() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "import { read } from './bridge.mjs'; try { read(); } catch (error) { console.log(error instanceof ReferenceError); } export let value = 3; console.log(read());",
            ),
            (
                "lib/bridge.mjs",
                "import { value } from './source.mjs'; export function read() { return value; }",
            ),
            ("app.mjs", "import './lib/source.mjs';"),
        ],
        &["true", "3"],
    );
}

#[test]
fn completed_barrel_can_wait_for_a_later_export_in_an_active_cycle() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "import { value as observed } from './barrel.mjs'; try { console.log(observed); } catch (error) { console.log(error instanceof ReferenceError); } export let value = 4; console.log(observed);",
            ),
            ("lib/barrel.mjs", "export * from './source.mjs';"),
            ("app.mjs", "import './lib/source.mjs';"),
        ],
        &["true", "4"],
    );
}

#[test]
fn required_undefined_binding_keeps_its_identity_through_a_renamed_diamond() {
    assert_output(
        &[
            (
                "lib/source.mjs",
                "export let value; export { value as alias }; export function bump() { value = 5; }",
            ),
            (
                "lib/left.mjs",
                "export { value as shared, bump } from './source.mjs';",
            ),
            (
                "lib/right.mjs",
                "import { alias } from './source.mjs'; export { alias as shared }; export { bump } from './source.mjs';",
            ),
            (
                "lib/index.mjs",
                "export * from './left.mjs'; export * from './right.mjs';",
            ),
            (
                "app.mjs",
                "import { shared, bump } from './lib/index.mjs'; console.log(shared === undefined); bump(); console.log(shared);",
            ),
        ],
        &["true", "5"],
    );
}

#[test]
fn required_bindings_preserve_json_default_and_native_facade_exports() {
    assert_output(
        &[
            ("lib/data.json", r#"{"value":7}"#),
            (
                "app.mjs",
                "import data, { default as same } from './lib/data.json' with { type: 'json' }; import path, { basename } from 'node:path'; console.log(data.value, data === same, path.basename('file'), basename('file'));",
            ),
        ],
        &["7 true file file"],
    );
}

#[test]
fn native_facades_reject_unpublished_required_names() {
    assert_import_syntax_error(
        &[(
            "app.mjs",
            "import { definitelyMissingNativeExport } from 'node:path'; console.log('importer must not run');",
        )],
        "does not provide an export named 'definitelyMissingNativeExport'",
    );
}

/// The names of an imported CommonJS module (bd-od1om). The rows are the
/// output of Node v22.24.0, v24.24.0 and v26.15.1, the last two alike.
#[test]
fn an_imported_commonjs_module_has_the_names_of_the_release() {
    let root = persistent_module_root("bd_od1om");
    for (name, source) in [
        (
            "plain.cjs",
            "exports.a = 1; exports.b = function () { return 2; };",
        ),
        (
            "own.cjs",
            "exports['module.exports'] = 'mine'; exports.c = 3;",
        ),
        (
            "interop.cjs",
            "Object.defineProperty(exports, '__esModule', { value: true }); exports.default = 'inner'; exports.d = 4;",
        ),
        (
            "fn.cjs",
            "module.exports = function named() { return 5; }; module.exports.e = 5;",
        ),
        ("again.cjs", "module.exports = require('./plain.cjs');"),
        ("star.mjs", "export * from './plain.cjs';"),
        (
            "named.mjs",
            "import whole, { 'module.exports' as also } from './plain.cjs'; export const same = whole === also;",
        ),
        (
            "app.mjs",
            "import * as plain from './plain.cjs';
import * as own from './own.cjs';
import * as interop from './interop.cjs';
import * as fn from './fn.cjs';
import * as again from './again.cjs';
import * as star from './star.mjs';
import * as path from 'node:path';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
for (const m of [plain, own, interop, fn, again, star]) {
  console.log(Object.keys(m).join(), m['module.exports'] === m.default, typeof m['module.exports'], typeof m.default);
}
console.log('module.exports' in path);
const late = await import('./fn.cjs');
console.log(Object.keys(late).join(), late === fn);
console.log(require('./plain.cjs') === plain.default, Object.keys(require('./own.cjs')).join());
console.log(Object.keys(require('./star.mjs')).join());
await import('./named.mjs').then((m) => console.log(m.same), (e) => console.log(e.name));
",
        ),
    ] {
        std::fs::write(root.join(name), source).expect("fixture file");
    }
    let node22 = [
        "a,b,default false undefined object",
        "c,default,module.exports false string object",
        "__esModule,d,default false undefined object",
        "default,e false undefined function",
        "a,b,default false undefined object",
        "a,b true undefined undefined",
        "false",
        "default,e true",
        "true module.exports,c",
        "a,b",
        "SyntaxError",
    ];
    let later = [
        "a,b,default,module.exports true object object",
        "c,default,module.exports true object object",
        "__esModule,d,default,module.exports true object object",
        "default,e,module.exports true function function",
        "a,b,default,module.exports true object object",
        "a,b,module.exports false object undefined",
        "false",
        "default,e,module.exports true",
        "true module.exports,c",
        "a,b",
        "true",
    ];
    for (node, expected) in [
        (NodeBuiltinTarget::Node22, node22),
        (NodeBuiltinTarget::Node24, later),
        (NodeBuiltinTarget::Node26, later),
    ] {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let actual = run_as(&root, lane, node)
                .unwrap_or_else(|error| panic!("{node:?} {lane:?}: {error}"));
            assert_eq!(actual, expected, "{node:?} {lane:?}");
        }
    }
}
