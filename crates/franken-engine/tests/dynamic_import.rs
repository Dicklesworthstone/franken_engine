#![forbid(unsafe_code)]

//! ES2020 ImportCall: `import(specifier)` returns a promise for the module
//! namespace, from ES modules and CommonJS alike, and every guest-visible
//! failure is a rejection rather than a throw at the call site. The original
//! one-argument fixtures use Node v22's output for the same file trees.
//!
//! The import-options/JSON fixtures below cover the separately supported
//! modern import-attributes extension, checked against Node v24.22.1. Two
//! documented assertions follow the ECMAScript algorithm and the existing
//! reject-before-cache contract where that Node version behaves differently.

use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};

fn run(root: &Path, entry: &str, goal: ParseGoal, lane: LaneChoice) -> Result<Vec<String>, String> {
    let entry = root.join(entry);
    let package = ExtensionPackage {
        extension_id: "dynamic-import".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        // `process.nextTick` and `queueMicrotask` need the timer grant.
        capabilities: ["module_load", "builtin", "timer"]
            .map(str::to_string)
            .to_vec(),
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        parse_goal: goal,
        commonjs_entry: goal == ParseGoal::Script,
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

fn assert_output(files: &[(&str, &str)], entry: &str, goal: ParseGoal, expected: &[&str]) {
    let root = tempfile::tempdir().expect("module root");
    for (name, source) in files {
        let path = root.path().join(name);
        std::fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        std::fs::write(path, source).expect("fixture file");
    }
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let actual =
            run(root.path(), entry, goal, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
        assert_eq!(actual, expected, "{lane:?}");
    }
}

const COUNTER_MODULE: &str = "export const x = 41;
export default function hello() { return 'hi'; }
export let counter = 0;
export function bump() { counter++; }
";

/// The call returns a promise; it fulfills with the namespace, and a second
/// import of the same module yields the same namespace object.
#[test]
fn es_module_imports_an_es_module_namespace() {
    assert_output(
        &[
            ("m.mjs", COUNTER_MODULE),
            (
                "app.mjs",
                "const p = import('./m.mjs');
console.log(p instanceof Promise);
p.then(ns => {
  console.log(ns.x, ns.default(), Object.keys(ns).join());
  return import('./m.mjs').then(again => console.log(again === ns));
});
",
            ),
        ],
        "app.mjs",
        ParseGoal::Module,
        &["true", "41 hi bump,counter,default,x", "true"],
    );
}

/// From CommonJS: a `.js` CommonJS file's namespace holds `default:
/// module.exports` and its properties, and a call inside a required module
/// resolves against that module's directory, not the entry's.
#[test]
fn commonjs_imports_commonjs_and_resolves_against_the_calling_module() {
    assert_output(
        &[
            ("c.js", "exports.y = 7;\nexports.name = 'c';\n"),
            ("lib/helper.mjs", "export const where = 'lib/helper';\n"),
            ("lib/util.js", "exports.load = () => import('./helper.mjs');\n"),
            (
                "app.js",
                "import('./c.js').then(ns => console.log(ns.default.y, ns.y, ns.name, typeof ns.default));
require('./lib/util.js').load().then(ns => console.log(ns.where));
",
            ),
        ],
        "app.js",
        ParseGoal::Script,
        &["7 7 c object", "lib/helper"],
    );
}

/// Failures reject the returned promise and never throw at the call site: a
/// missing module (Node's `ERR_MODULE_NOT_FOUND`), the value a module's
/// evaluation threw (the same value on every later import of that module),
/// and a specifier whose ToString throws. An object specifier converts
/// through its `toString`.
#[test]
fn failures_reject_the_promise_with_the_error() {
    assert_output(
        &[
            (
                "boom.mjs",
                "const error = new Error('boom');\nerror.tag = 'from-module';\nthrow error;\n",
            ),
            ("m.mjs", "export const ok = 'ok';\n"),
            (
                "app.mjs",
                "let threw = false;
let missing;
try { missing = import('./nope.mjs'); } catch (e) { threw = true; }
console.log(threw, missing instanceof Promise);
async function main() {
  await missing.then(() => console.log('fulfilled'), e => console.log('missing', e instanceof Error, e.code));
  let original;
  await import('./boom.mjs').catch(e => { original = e; console.log('boom', e.message, e.tag); });
  await import('./boom.mjs').catch(e => console.log('boom again', e === original, e.message, e.tag));
  await import({ toString() { return './m.mjs'; } }).then(ns => console.log('coerced', ns.ok));
  await import(Symbol('s')).catch(e => console.log('symbol', e instanceof TypeError));
}
main();
",
            ),
        ],
        "app.mjs",
        ParseGoal::Module,
        &[
            "false true",
            "missing true ERR_MODULE_NOT_FOUND",
            "boom boom from-module",
            "boom again true boom from-module",
            "coerced ok",
            "symbol true",
        ],
    );
}

/// `await import()` in an async function: a module suspended at a top-level
/// await fulfills the promise only once its evaluation has finished, and a
/// rejection is catchable with try/catch.
#[test]
fn awaited_import_waits_for_top_level_await_and_rejections_are_catchable() {
    assert_output(
        &[
            (
                "tla.mjs",
                "export let value = 'before';\nawait Promise.resolve();\nvalue = 'after';\n",
            ),
            (
                "app.mjs",
                "async function main() {
  const ns = await import('./tla.mjs');
  console.log(ns.value);
  try { await import('./missing.mjs'); } catch (e) { console.log('caught', e.code); }
}
main();
",
            ),
        ],
        "app.mjs",
        ParseGoal::Module,
        &["after", "caught ERR_MODULE_NOT_FOUND"],
    );
}

#[test]
fn dynamic_import_defers_evaluation_but_not_specifier_coercion() {
    assert_output(
        &[
            (
                "dep.mjs",
                "console.log('dependency'); export const answer = 42;",
            ),
            (
                "entry.mjs",
                "console.log('start');
const pending = import({ toString() { console.log('coerce'); return './dep.mjs'; } });
pending.then(ns => console.log(ns.answer));
Promise.resolve().then(() => console.log('microtask'));
console.log('end');",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["start", "coerce", "end", "microtask", "dependency", "42"],
    );
}

#[test]
fn dynamic_import_coercion_throw_is_a_rejection_and_does_not_queue_a_load() {
    assert_output(
        &[(
            "entry.mjs",
            "const marker = {};
let threw = false;
let pending;
try { pending = import({ toString() { console.log('coerce'); throw marker; } }); }
catch (error) { threw = true; }
console.log(threw, pending instanceof Promise);
pending.catch(error => console.log(error === marker));
console.log('end');",
        )],
        "entry.mjs",
        ParseGoal::Module,
        &["coerce", "false true", "end", "true"],
    );
}

#[test]
fn queued_imports_share_evaluation_and_namespace_after_the_current_job() {
    assert_output(
        &[
            ("dep.mjs", "console.log('once'); export const value = 7;"),
            (
                "entry.mjs",
                "const first = import('./dep.mjs');
const second = import('./dep.mjs');
Promise.all([first, second]).then(values => console.log(values[0] === values[1], values[1].value));
console.log('scheduled');",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["scheduled", "once", "true 7"],
    );
}

#[test]
fn import_finishes_with_its_module_jobs_before_the_next_tick_round() {
    for (name, export) in [
        ("rates.mjs", "export const total = 42;"),
        ("rates.cjs", "exports.total = 42;"),
    ] {
        let body = format!("{export}
            process.nextTick(() => {{ console.log('tick'); queueMicrotask(() => console.log('done')); }});
            Promise.resolve().then(() => {{
                console.log('price');
                queueMicrotask(() => console.log('quoted'));
                process.nextTick(() => console.log('audit'));
            }});");
        let entry = format!(
            "process.nextTick(() => console.log('open'));
            import('./{name}').then(ns => {{
                console.log('total', ns.total);
                queueMicrotask(() => console.log('commit'));
                process.nextTick(() => console.log('close'));
            }});
            Promise.resolve().then(() => console.log('read'));"
        );
        assert_output(
            &[(name, &body), ("entry.cjs", &entry)],
            "entry.cjs",
            ParseGoal::Script,
            &[
                "open", "read", "price", "quoted", "total 42", "commit", "tick", "audit", "close",
                "done",
            ],
        );
    }
}

#[test]
fn concurrent_imports_publish_each_continuation_before_ticks() {
    assert_output(
        &[
            (
                "rates.mjs",
                "export const total = 42;
                console.log('evaluate');
                process.nextTick(() => console.log('publish'));
                Promise.resolve().then(() => console.log('price'));",
            ),
            (
                "entry.mjs",
                "import('./rates.mjs').then(ns => {
                    console.log('first', ns.total);
                    queueMicrotask(() => console.log('commit'));
                });
                import('./rates.mjs').then(ns => console.log('second', ns.total));",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "evaluate",
            "price",
            "first 42",
            "second 42",
            "commit",
            "publish",
        ],
    );
}

#[test]
fn suspended_import_delivers_thenable_namespace_and_resumes_tick_producers() {
    assert_output(
        &[
            (
                "rates.mjs",
                "process.nextTick(() => console.log('publish'));
                await Promise.resolve();
                export function then(resolve) { console.log('then'); resolve(42); }",
            ),
            (
                "entry.mjs",
                "process.nextTick(() => console.log('open'));
                Promise.resolve().then(() => console.log('read'));
                const total = await import('./rates.mjs');
                console.log('total', total);
                await new Promise(resolve => process.nextTick(resolve));
                console.log('done');",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["read", "then", "total 42", "open", "publish", "done"],
    );
}

#[test]
fn rejected_module_keeps_its_throw_and_waits_for_nested_jobs() {
    assert_output(
        &[
            (
                "rates.mjs",
                "process.nextTick(() => console.log('publish'));
                Promise.resolve().then(() => queueMicrotask(() => console.log('quoted')));
                throw { code: 'expired' };",
            ),
            (
                "entry.cjs",
                "import('./rates.mjs').catch(error => console.log('refused', error.code));",
            ),
        ],
        "entry.cjs",
        ParseGoal::Script,
        &["quoted", "refused expired", "publish"],
    );
}

#[test]
fn top_level_await_drives_the_deferred_import_task() {
    assert_output(
        &[
            (
                "dep.mjs",
                "await Promise.resolve(); console.log('dependency'); export const value = 9;",
            ),
            (
                "entry.mjs",
                "console.log('before'); const ns = await import('./dep.mjs'); console.log('after', ns.value);",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["before", "dependency", "after 9"],
    );
}

#[test]
fn concurrent_and_later_imports_share_the_original_throw_and_evaluate_once() {
    assert_output(
        &[
            (
                "failed.mjs",
                "console.log('evaluate once'); throw { tag: 'original' };",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  let second;
  await Promise.all([
    import('./failed.mjs').catch(error => { first = error; }),
    import('./failed.mjs').catch(error => { second = error; })
  ]);
  console.log(first === second, first.tag, second.tag);
  await import('./failed.mjs').catch(error => console.log(error === first, error.tag));
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["evaluate once", "true original original", "true original"],
    );
}

#[test]
fn failed_static_dependencies_keep_the_same_throw_across_importers() {
    assert_output(
        &[
            (
                "failed.mjs",
                "console.log('dependency once'); throw { tag: 'dependency' };",
            ),
            (
                "left.mjs",
                "import './failed.mjs'; console.log('left must not execute');",
            ),
            (
                "right.mjs",
                "import './failed.mjs'; console.log('right must not execute');",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  await import('./left.mjs').catch(error => { first = error; console.log(error.tag); });
  await import('./right.mjs').catch(error => console.log(error === first, error.tag));
  await import('./failed.mjs').catch(error => console.log(error === first, error.tag));
  await import('./left.mjs').catch(error => console.log(error === first, error.tag));
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "dependency once",
            "dependency",
            "true dependency",
            "true dependency",
            "true dependency",
        ],
    );
}

#[test]
fn cached_module_throws_preserve_primitives_including_undefined_and_negative_zero() {
    for (expression, expected) in [
        ("'failure'", "string true"),
        ("23", "number true"),
        ("null", "object true"),
        ("undefined", "undefined true"),
        ("-0", "number true"),
        ("NaN", "number true"),
    ] {
        let failed = format!("console.log('once'); throw {expression};");
        let entry = format!(
            "async function main() {{
  const expected = {expression};
  await import('./failed.mjs').catch(error => console.log(typeof error, Object.is(error, expected)));
  await import('./failed.mjs').catch(error => console.log(typeof error, Object.is(error, expected)));
}}
main();"
        );
        assert_output(
            &[("failed.mjs", &failed), ("entry.mjs", &entry)],
            "entry.mjs",
            ParseGoal::Module,
            &["once", expected, expected],
        );
    }
}

#[test]
fn top_level_await_rejection_keeps_original_object_on_every_import() {
    assert_output(
        &[
            (
                "failed.mjs",
                "console.log('evaluate once'); await Promise.resolve(); throw { tag: 'original' };",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  try { await import('./failed.mjs'); } catch (error) { first = error; console.log(error.tag); }
  try { await import('./failed.mjs'); } catch (error) { console.log(error === first, error.tag); }
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["evaluate once", "original", "true original"],
    );
}

#[test]
fn unhandled_top_level_await_dynamic_import_rejection_still_fails_the_program() {
    let root = tempfile::tempdir().expect("module root");
    std::fs::write(
        root.path().join("failed.mjs"),
        "await Promise.resolve(); throw { tag: 'unhandled' };",
    )
    .expect("write failed.mjs");
    std::fs::write(root.path().join("entry.mjs"), "import('./failed.mjs');")
        .expect("write entry.mjs");
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(root.path(), "entry.mjs", ParseGoal::Module, lane)
            .expect_err("unhandled dynamic import rejection must fail the program");
        assert!(
            error.contains("uncaught exception: [object]"),
            "{lane:?}: {error}"
        );
    }
}

#[test]
fn async_dependency_rejection_reaches_importers_without_replacing_its_value() {
    assert_output(
        &[
            (
                "failed.mjs",
                "console.log('dependency once'); await Promise.resolve(); throw { tag: 'dependency' };",
            ),
            (
                "middle.mjs",
                "import './failed.mjs'; console.log('middle must not execute'); export const value = 1;",
            ),
            (
                "outer.mjs",
                "import './middle.mjs'; console.log('outer must not execute'); export const value = 2;",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  try { await import('./outer.mjs'); } catch (error) { first = error; console.log(error.tag); }
  try { await import('./failed.mjs'); } catch (error) { console.log(error === first, error.tag); }
  try { await import('./middle.mjs'); } catch (error) { console.log(error === first, error.tag); }
  try { await import('./outer.mjs'); } catch (error) { console.log(error === first, error.tag); }
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "dependency once",
            "dependency",
            "true dependency",
            "true dependency",
            "true dependency",
        ],
    );
}

#[test]
fn rejected_await_preserves_undefined_instead_of_an_error_description() {
    assert_output(
        &[
            (
                "failed.mjs",
                "console.log('undefined once'); await Promise.reject(undefined);",
            ),
            (
                "entry.mjs",
                "async function main() {
  try { await import('./failed.mjs'); } catch (error) { console.log(error === undefined); }
  try { await import('./failed.mjs'); } catch (error) { console.log(error === undefined); }
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["undefined once", "true", "true"],
    );
}

#[test]
fn top_level_await_preserves_callable_rejection_carriers() {
    assert_output(
        &[
            ("failed.mjs", "await Promise.resolve(); throw () => 42;"),
            (
                "entry.mjs",
                "async function main() {
  let first;
  try { await import('./failed.mjs'); } catch (error) { first = error; console.log(error()); }
  try { await import('./failed.mjs'); } catch (error) { console.log(error === first, error()); }
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["42", "true 42"],
    );
}

#[test]
fn native_module_errors_keep_their_type_and_identity_across_imports() {
    for prefix in ["", "await Promise.resolve(); "] {
        for (fault, name) in [
            ("null.field;", "TypeError"),
            ("missingModuleBinding;", "ReferenceError"),
        ] {
            let failed = format!("console.log('native once'); {prefix}{fault}");
            let repeated = format!("true {name} retained");
            assert_output(
                &[
                    ("failed.mjs", &failed),
                    (
                        "entry.mjs",
                        "async function main() {
  let first;
  try { await import('./failed.mjs'); } catch (error) {
    first = error;
    error.marker = 'retained';
    console.log(error.name);
  }
  try { await import('./failed.mjs'); } catch (error) {
    console.log(error === first, error.name, error.marker);
  }
}
main();",
                    ),
                ],
                "entry.mjs",
                ParseGoal::Module,
                &["native once", name, &repeated],
            );
        }
    }
}

#[test]
fn native_dependency_failure_is_shared_with_every_importer() {
    for prefix in ["", "await Promise.resolve(); "] {
        let failed = format!("console.log('native dependency once'); {prefix}null.field;");
        assert_output(
            &[
                ("failed.mjs", &failed),
                (
                    "outer.mjs",
                    "import './failed.mjs'; console.log('importer must not execute');",
                ),
                (
                    "entry.mjs",
                    "async function main() {
  let first;
  try { await import('./outer.mjs'); } catch (error) { first = error; console.log(error.name); }
  try { await import('./failed.mjs'); } catch (error) { console.log(error === first, error.name); }
  try { await import('./outer.mjs'); } catch (error) { console.log(error === first, error.name); }
}
main();",
                ),
            ],
            "entry.mjs",
            ParseGoal::Module,
            &[
                "native dependency once",
                "TypeError",
                "true TypeError",
                "true TypeError",
            ],
        );
    }
}

#[test]
fn handled_promise_reactions_cannot_replace_the_module_failure() {
    for (fault, expected) in [
        ("throw { tag: 'original' };", "original"),
        ("null.field;", "TypeError"),
    ] {
        let failed = format!(
            "console.log('evaluate once');
globalThis.nestedHandled = false;
Promise.resolve().then(() => {{ throw {{ tag: 'other' }}; }}).catch(() => {{
  globalThis.nestedHandled = true;
}});
{fault}"
        );
        let repeated = format!("true {expected}");
        assert_output(
            &[
                ("failed.mjs", &failed),
                (
                    "entry.mjs",
                    "async function main() {
  let first;
  try { await import('./failed.mjs'); } catch (error) {
    first = error;
    console.log(error.tag || error.name);
  }
  try { await import('./failed.mjs'); } catch (error) {
    console.log(error === first, error.tag || error.name);
  }
  await Promise.resolve();
  console.log(globalThis.nestedHandled);
}
main();",
                ),
            ],
            "entry.mjs",
            ParseGoal::Module,
            &["evaluate once", expected, &repeated, "true"],
        );
    }
}

#[test]
fn dynamic_options_json_shares_static_and_require_identity_and_snapshots_attributes() {
    assert_output(
        &[
            ("data.json", r#"{"answer":42}"#),
            ("fresh.json", r#"[1,"x",{"k":"v"}]"#),
            ("use.cjs", r#"module.exports = require('./data.json');"#),
            (
                "entry.mjs",
                r#"import data from './data.json' with { type: 'json' };
import required from './use.cjs';
const options = { with: { type: 'json' } };
const pending = import('./data.json', options);
options.with.type = 'javascript';
async function main() {
  const ns = await pending;
  console.log(ns.default === data, ns.default === required, Object.keys(ns).join(), data.answer);
  ns.default.answer = 43;
  console.log(required.answer);
  JSON.parse = () => { throw new Error('guest JSON.parse must not run'); };
  const fresh = await import('./fresh.json', { with: { type: 'json' } });
  console.log(Array.isArray(fresh.default), fresh.default.length, fresh.default[1], fresh.default[2].k);
}
main();"#,
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true true default 42", "43", "true 3 x v"],
    );
}

#[test]
fn dynamic_options_accepts_empty_options_and_callable_attribute_objects() {
    assert_output(
        &[
            ("data.json", r#"{"answer":42}"#),
            ("value.mjs", r#"export const value = 7;"#),
            (
                "entry.mjs",
                r#"async function main() {
  const first = await import('./value.mjs', undefined);
  const empty = await import('./value.mjs', {});
  const absent = await import('./value.mjs', { with: undefined });
  const noAttributes = await import('./value.mjs', { with: {} });
  console.log(empty === first, absent === first, noAttributes === first);
  function attributes() {}
  attributes.type = 'json';
  Object.defineProperty(attributes, 'hidden', { get() { throw new Error('nonenumerable'); } });
  Object.defineProperty(attributes, Symbol('ignored'), {
    enumerable: true, get() { throw new Error('symbol'); }
  });
  let reads = 0;
  function options() {}
  Object.defineProperty(options, 'with', { get() { reads++; return attributes; } });
  const ns = await import('./data.json', options);
  console.log(ns.default.answer, reads);
  const inherited = Object.create({ get with() { reads++; return { type: 'json' }; } });
  console.log((await import('./data.json', inherited)) === ns, reads);
}
main();"#,
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true true true", "42 1", "true 2"],
    );
}

#[test]
fn dynamic_options_collects_values_in_order_and_preserves_the_original_getter_throw() {
    // ES2025 EvaluateImportCall calls EnumerableOwnProperties(key+value):
    // each enumerable descriptor is followed by its Get before the next
    // descriptor. Node 24.22.1 instead batches these two descriptor traps.
    // https://tc39.es/ecma262/2025/multipage/abstract-operations.html#sec-enumerableownproperties
    assert_output(
        &[
            ("data.json", r#"{"answer":42}"#),
            (
                "entry.mjs",
                r#"const order = [];
const marker = { tag: 'original getter value' };
const ignored = Symbol('ignored');
const attributes = new Proxy({}, {
  ownKeys() { order.push('keys'); return ['type', 'later', ignored]; },
  getOwnPropertyDescriptor(target, key) {
    order.push('desc:' + String(key));
    return { enumerable: true, configurable: true, value: 0 };
  },
  get(target, key) {
    order.push('get:' + String(key));
    if (key === 'type') return 7;
    throw marker;
  }
});
function options() {
  order.push('options-expr');
  return { get with() { order.push('with'); return attributes; } };
}
let synchronous = false;
let pending;
try {
  pending = import({ toString() { order.push('specifier'); return './data.json'; } }, options());
} catch (error) { synchronous = true; }
order.push('returned');
console.log(synchronous, pending instanceof Promise);
console.log(order.join());
pending.catch(error => console.log(error === marker, error.tag));"#,
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "false true",
            "options-expr,specifier,with,keys,desc:type,get:type,desc:later,get:later,returned",
            "true original getter value",
        ],
    );
}

#[test]
fn dynamic_options_getter_and_coercion_failures_are_promise_rejections() {
    assert_output(
        &[
            ("data.json", r#"{"answer":42}"#),
            (
                "entry.mjs",
                r#"async function main() {
  const marker = { original: true };
  let reads = 0;
  const throwing = { get with() { reads++; throw marker; } };
  let synchronous = false;
  let pending;
  try { pending = import('./data.json', throwing); } catch (error) { synchronous = true; }
  console.log(synchronous, pending instanceof Promise, reads);
  await pending.catch(error => console.log(error === marker));
  const coercion = { toString() { throw marker; } };
  await import(coercion, throwing).catch(error => console.log(error === marker, reads));
  for (const options of [null, 1, 'text', { with: null }, { with: 1 }, { with: { type: 1 } }]) {
    try { await import('./data.json', options); console.log('unexpected'); }
    catch (error) { console.log(error instanceof TypeError); }
  }
  let later = 0;
  await import('./data.json', { with: {
    type: 1, get extra() { later++; return 'value'; }
  } }).catch(error => console.log(error instanceof TypeError, later));
}
main();"#,
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "false true 1",
            "true",
            "true 1",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true 1",
        ],
    );
}

#[test]
fn dynamic_options_validate_each_request_after_cache_hits_and_preserve_format_errors() {
    // Unknown attributes must still reject a cached request. Node 24.22.1
    // accepts the cached JSON/integrity request below; this loader deliberately
    // retains static import's validation-before-cache contract for ImportCall.
    assert_output(
        &[
            ("data.json", r#"{"answer":42}"#),
            ("value.mjs", r#"export const value = 7;"#),
            (
                "entry.mjs",
                r#"async function main() {
  const first = await import('./data.json', { with: { type: 'json' } });
  for (const options of [undefined, {}, { with: { type: 'javascript' } },
                         { with: { type: 'json', integrity: 'opaque' } }]) {
    try { await import('./data.json', options); console.log('unexpected'); }
    catch (error) { console.log(error instanceof TypeError, error.code); }
  }
  const js = await import('./value.mjs');
  await import('./value.mjs', { with: { type: 'json' } })
    .catch(error => console.log(error instanceof TypeError, error.code));
  await import('node:path', { with: { type: 'json' } })
    .catch(error => console.log(error instanceof TypeError, error.code));
  console.log((await import('./data.json', { with: { type: 'json' } })) === first,
              (await import('./value.mjs', { with: {} })) === js);
}
main();"#,
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "true ERR_IMPORT_ATTRIBUTE_MISSING",
            "true ERR_IMPORT_ATTRIBUTE_MISSING",
            "true ERR_IMPORT_ATTRIBUTE_UNSUPPORTED",
            "true ERR_IMPORT_ATTRIBUTE_UNSUPPORTED",
            "true ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE",
            "true ERR_IMPORT_ATTRIBUTE_TYPE_INCOMPATIBLE",
            "true true",
        ],
    );
}

/// Linking validates required bindings before any provider body executes
/// (ECMA-262 2020, sections 15.2.1.16.1.1 and 15.2.1.17.4). A failed importer
/// must leave its valid provider available for a later independent import.
#[test]
fn required_export_failures_reject_dynamic_import_and_keep_the_same_error() {
    assert_output(
        &[
            (
                "provider.mjs",
                "console.log('provider body'); export const available = 7;",
            ),
            (
                "bad.mjs",
                "import { missing } from './provider.mjs'; console.log('bad body must not run');",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  let second;
  await Promise.all([
    import('./bad.mjs').catch(error => { first = error; }),
    import('./bad.mjs').catch(error => { second = error; })
  ]);
  console.log(first instanceof SyntaxError, first === second);
  await import('./bad.mjs').catch(error => console.log(error === first, error.name));
  const valid = await import('./provider.mjs');
  console.log(valid.available, valid.missing === undefined);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true true", "true SyntaxError", "provider body", "7 true"],
    );
}

/// Cross-importer error identity is the engine's established cache contract;
/// Node v24.22.3 agrees with the body ordering but creates distinct errors
/// when the invalid re-export is reached through different importers.
#[test]
fn invalid_indirect_export_keeps_its_syntax_error_across_dynamic_importers() {
    assert_output(
        &[
            (
                "provider.mjs",
                "console.log('provider body'); export const available = 7;",
            ),
            ("bad.mjs", "export { missing as renamed } from './provider.mjs';"),
            (
                "left.mjs",
                "import * as ns from './bad.mjs'; console.log('left body must not run');",
            ),
            (
                "right.mjs",
                "import './bad.mjs'; console.log('right body must not run');",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  await import('./left.mjs').catch(error => { first = error; console.log(error instanceof SyntaxError); });
  await import('./right.mjs').catch(error => console.log(error === first, error.name));
  await import('./bad.mjs').catch(error => console.log(error === first));
  const valid = await import('./provider.mjs');
  console.log(valid.available);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true", "true SyntaxError", "true", "provider body", "7"],
    );
}

/// `export *` does not forward default, even when its provider has one. The
/// error must be found before a previously visited, valid sibling evaluates.
#[test]
fn missing_default_through_star_rejects_before_any_sibling_body() {
    assert_output(
        &[
            (
                "earlier.mjs",
                "console.log('earlier sibling'); export const ready = 1;",
            ),
            (
                "provider.mjs",
                "console.log('provider body'); export default 2;",
            ),
            (
                "barrel.mjs",
                "export * from './provider.mjs'; console.log('barrel body must not run');",
            ),
            (
                "bad.mjs",
                "import value from './barrel.mjs'; console.log('bad body must not run', value);",
            ),
            (
                "graph.mjs",
                "import './earlier.mjs'; import './bad.mjs'; console.log('graph body must not run');",
            ),
            (
                "entry.mjs",
                "async function main() {
  await import('./graph.mjs').catch(error => console.log(error instanceof SyntaxError));
  console.log('after failed graph');
  const earlier = await import('./earlier.mjs');
  const provider = await import('./provider.mjs');
  console.log(earlier.ready, provider.default);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "true",
            "after failed graph",
            "earlier sibling",
            "provider body",
            "1 2",
        ],
    );
}

#[test]
fn cyclic_import_link_failure_does_not_evaluate_any_graph_member() {
    assert_output(
        &[
            (
                "earlier.mjs",
                "console.log('earlier sibling'); export const ready = 7;",
            ),
            (
                "a.mjs",
                "import './earlier.mjs'; import { fromB } from './b.mjs'; export const fromA = 1; console.log('a body must not run', fromB);",
            ),
            (
                "b.mjs",
                "import { missing } from './a.mjs'; export const fromB = 2; console.log('b body must not run', missing);",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  await import('./a.mjs').catch(error => { first = error; console.log(error instanceof SyntaxError); });
  await import('./a.mjs').catch(error => console.log(error === first));
  const valid = await import('./earlier.mjs');
  console.log(valid.ready);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true", "true", "earlier sibling", "7"],
    );
}

/// Equal values from distinct exported bindings are still ambiguous. A
/// namespace import remains valid and omits that name after the failures.
#[test]
fn ambiguous_star_imports_and_reexports_reject_before_provider_bodies() {
    assert_output(
        &[
            (
                "left.mjs",
                "console.log('left body'); export const clash = 7; export const left = 1;",
            ),
            (
                "right.mjs",
                "console.log('right body'); export const clash = 7; export const right = 2;",
            ),
            (
                "barrel.mjs",
                "export * from './left.mjs'; export * from './right.mjs'; console.log('barrel body');",
            ),
            (
                "bad.mjs",
                "import { clash } from './barrel.mjs'; console.log('bad body must not run', clash);",
            ),
            (
                "bad_reexport.mjs",
                "export { clash as renamed } from './barrel.mjs'; console.log('reexport body must not run');",
            ),
            (
                "entry.mjs",
                "async function main() {
  let first;
  await import('./bad.mjs').catch(error => { first = error; console.log(error instanceof SyntaxError); });
  await import('./bad.mjs').catch(error => console.log(error === first));
  await import('./bad_reexport.mjs').catch(error => console.log(error instanceof SyntaxError));
  const valid = await import('./barrel.mjs');
  console.log(valid.left, valid.right, 'clash' in valid, Object.keys(valid).sort().join(','));
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "true",
            "true",
            "true",
            "left body",
            "right body",
            "barrel body",
            "1 2 false left,right",
        ],
    );
}

/// A single origin binding reached through multiple re-export paths is not
/// ambiguous. Linking the cycle must not read its still-uninitialized value.
#[test]
fn prelinked_cycle_and_same_binding_diamond_execute_once_with_live_bindings() {
    assert_output(
        &[
            (
                "counter.mjs",
                "import { observe } from './observer.mjs'; console.log('counter body'); export let count = 1; export function bump() { count += 1; } export function observed() { return observe(); }",
            ),
            (
                "observer.mjs",
                "import { count } from './counter.mjs'; console.log('observer body'); export function observe() { return count; }",
            ),
            (
                "left.mjs",
                "export * from './counter.mjs'; console.log('left body');",
            ),
            (
                "right.mjs",
                "export { count, bump, observed } from './counter.mjs'; console.log('right body');",
            ),
            (
                "diamond.mjs",
                "export * from './left.mjs'; export * from './right.mjs'; console.log('diamond body');",
            ),
            (
                "entry.mjs",
                "async function main() {
  const [first, second] = await Promise.all([import('./diamond.mjs'), import('./diamond.mjs')]);
  console.log(first === second, first.count, first.observed());
  first.bump();
  console.log(first.count, second.count, first.observed());
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "observer body",
            "counter body",
            "left body",
            "right body",
            "diamond body",
            "true 1 1",
            "2 2 2",
        ],
    );
}

#[test]
fn esm_link_failure_does_not_run_commonjs_or_follow_its_require_calls() {
    assert_output(
        &[
            (
                "legacy.cjs",
                "console.log('cjs body'); if (false) { require('./must-not-load.cjs'); } module.exports = { value: 23 };",
            ),
            (
                "provider.mjs",
                "console.log('provider body must not run'); export const present = 1;",
            ),
            (
                "bad.mjs",
                "import legacy from './legacy.cjs'; import { missing } from './provider.mjs'; console.log('bad body must not run', legacy, missing);",
            ),
            (
                "good.mjs",
                "import legacy from './legacy.cjs'; console.log('default', legacy.value); export default legacy;",
            ),
            (
                "entry.mjs",
                "async function main() {
  await import('./bad.mjs').catch(error => console.log(error instanceof SyntaxError));
  const good = await import('./good.mjs');
  const legacy = await import('./legacy.cjs');
  console.log(good.default === legacy.default, good.default.value);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["true", "cjs body", "default 23", "true 23"],
    );
}

#[test]
fn prelink_preserves_commonjs_object_literal_named_exports_without_early_execution() {
    assert_output(
        &[
            (
                "legacy.cjs",
                "if (false) exports.absent = 1; const answer = 42; const other = 7; module.exports = { answer, renamed: other }; console.log('cjs body');",
            ),
            (
                "primitive.cjs",
                "if (false) exports.absent = 1; module.exports = 5; console.log('primitive body');",
            ),
            (
                "provider.mjs",
                "console.log('provider body must not run'); export const available = 1;",
            ),
            (
                "bad.mjs",
                "import { answer, renamed } from './legacy.cjs'; import { missing } from './provider.mjs'; console.log('bad body must not run', answer, renamed, missing);",
            ),
            (
                "good.mjs",
                "import { answer, renamed, absent } from './legacy.cjs'; import primitive, { absent as absentPrimitive } from './primitive.cjs'; console.log('good body', answer, renamed, absent === undefined, primitive, absentPrimitive === undefined); export const total = answer + renamed;",
            ),
            (
                "entry.mjs",
                "async function main() {
  await import('./bad.mjs').catch(error => console.log(error instanceof SyntaxError));
  const valid = await import('./good.mjs');
  console.log(valid.total);
}
main();",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &[
            "true",
            "cjs body",
            "primitive body",
            "good body 42 7 true 5 true",
            "49",
        ],
    );
}

/// Preserve the engine's existing cached native-facade failure contract when
/// linking a new source importer. This asserts engine behavior rather than a
/// Node oracle: Node v24.22.3 lets this consumer observe an incomplete facade.
///
/// `setup.cjs` installs the guest getter on `path.basename` and `entry.cjs`
/// stays unbounded (no egress sink and no `await`/uncaught high throw) so it
/// can trigger the initial native-facade failure; `consumer.mjs` remains a
/// bounded importer (`console.log`) that must still receive the cached public
/// exception without running its body or re-invoking the getter.
#[test]
fn prelink_keeps_failed_native_facades_opaque_and_rethrows_the_cached_guest_error() {
    assert_output(
        &[
            (
                "setup.cjs",
                "const path = require('path');
const marker = { message: 'cached native failure' };
let getters = 0;
Object.defineProperty(path, 'basename', {
  get() { getters++; throw marker; }, configurable: true, enumerable: true
});
module.exports = {
  marker,
  assertEqual(actual, expected, label) {
    if (actual !== expected) {
      throw new Error(label + ': expected ' + expected + ', got ' + actual);
    }
  },
  getGetters() { return getters; },
};",
            ),
            (
                "consumer.mjs",
                "import path from 'node:path'; console.log('consumer body must not run', path.basename('/a/b'));",
            ),
            (
                "entry.cjs",
                "const setup = require('./setup.cjs');
let observations = 0;
import('node:path').then(function() {
  setup.assertEqual(false, true, 'unexpected native path fulfillment');
}, function(first) {
  setup.assertEqual(first === setup.marker, true, 'first error identity');
  setup.assertEqual(setup.getGetters(), 1, 'first getter count');
  observations++;
  return import('./consumer.mjs').then(function() {
    setup.assertEqual(false, true, 'unexpected first consumer fulfillment');
  }, function(second) {
    setup.assertEqual(second === first, true, 'second error identity');
    setup.assertEqual(setup.getGetters(), 1, 'second getter count');
    observations++;
    return import('./consumer.mjs').then(function() {
      setup.assertEqual(false, true, 'unexpected second consumer fulfillment');
    }, function(third) {
      setup.assertEqual(third === first, true, 'third error identity');
      setup.assertEqual(setup.getGetters(), 1, 'third getter count');
      observations++;
      setup.assertEqual(observations, 3, 'total observations');
    });
  });
});",
            ),
        ],
        "entry.cjs",
        ParseGoal::Script,
        &[],
    );
}

/// Planted-negative companion for cached native-facade failure IFC checks:
/// when the cached thrown value itself exposes opaque state (e.g. a guest
/// getter), a bounded importer (`consumer.mjs`) must still be refused under
/// the bounded-import contract rather than receiving the opaque error object.
#[test]
fn prelink_refuses_cached_native_failure_with_opaque_thrown_object_for_bounded_consumer() {
    let root = tempfile::tempdir().expect("module root");
    for (name, source) in [
        (
            "setup.cjs",
            "const path = require('path');
const marker = {};
Object.defineProperty(marker, 'secret', {
  get() { return 'opaque'; }, configurable: true, enumerable: true
});
let getters = 0;
Object.defineProperty(path, 'basename', {
  get() { getters++; throw marker; }, configurable: true, enumerable: true
});
module.exports = {
  marker,
  assertEqual(actual, expected, label) {
    if (actual !== expected) {
      throw new Error(label + ': expected ' + expected + ', got ' + actual);
    }
  },
  getGetters() { return getters; },
};",
        ),
        (
            "consumer.mjs",
            "import path from 'node:path'; console.log('consumer body must not run', path.basename('/a/b'));",
        ),
        (
            "entry.cjs",
            "const setup = require('./setup.cjs');
import('node:path').then(function() {
  setup.assertEqual(false, true, 'unexpected native path fulfillment');
}, function(first) {
  setup.assertEqual(first === setup.marker, true, 'first error identity');
  setup.assertEqual(setup.getGetters(), 1, 'first getter count');
  return import('./consumer.mjs');
});",
        ),
    ] {
        std::fs::write(root.path().join(name), source).expect("fixture file");
    }
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = run(root.path(), "entry.cjs", ParseGoal::Script, lane)
            .expect_err("bounded consumer must refuse an opaque cached native failure");
        assert!(
            error.contains("bounded-import contract"),
            "{lane:?}: expected bounded-import contract refusal, got: {error}"
        );
    }
}

/// A cached body exception is an evaluation failure, not a linking error.
/// Earlier dependencies of a new importer still evaluate before it rethrows.
/// The ESM case agrees with Node v24.22.3. That version runs the new CJS
/// importer body and then reports an unhandled rejection; the CJS case here
/// preserves the engine's existing cached-import-failure contract instead.
#[test]
fn cached_body_failures_wait_for_new_importers_earlier_dependencies() {
    for (name, failed) in [
        (
            "failed.mjs",
            "console.log('failed body'); export const available = 1; throw { tag: 'body failure' };",
        ),
        (
            "failed.cjs",
            "console.log('failed body'); exports.available = 1; throw { tag: 'body failure' };",
        ),
    ] {
        let graph = "import './earlier.mjs'; import './FAILED_MODULE'; console.log('graph body must not run');"
            .replace("FAILED_MODULE", name);
        let entry = "async function main() {
  let first;
  await import('./FAILED_MODULE').catch(error => { first = error; console.log(error.tag); });
  await import('./graph.mjs').catch(error => console.log(error === first));
  const valid = await import('./earlier.mjs');
  console.log(valid.ready);
}
main();"
            .replace("FAILED_MODULE", name);
        assert_output(
            &[
                (name, failed),
                (
                    "earlier.mjs",
                    "console.log('earlier body'); export const ready = 7;",
                ),
                ("graph.mjs", &graph),
                ("entry.mjs", &entry),
            ],
            "entry.mjs",
            ParseGoal::Module,
            &["failed body", "body failure", "earlier body", "true", "7"],
        );
    }
}

#[test]
fn prelink_preserves_opaque_commonjs_names_through_indirect_and_star_reexports() {
    assert_output(
        &[
            (
                "legacy.cjs",
                "const answer = 42; module.exports = { answer }; console.log('cjs body');",
            ),
            (
                "indirect.mjs",
                "export { answer as forwarded } from './legacy.cjs'; console.log('indirect body');",
            ),
            (
                "star.mjs",
                "export * from './legacy.cjs'; console.log('star body');",
            ),
            (
                "entry.mjs",
                "import { forwarded } from './indirect.mjs'; import { answer } from './star.mjs'; console.log(forwarded, answer);",
            ),
        ],
        "entry.mjs",
        ParseGoal::Module,
        &["cjs body", "indirect body", "star body", "42 42"],
    );
}

mod static_import_hooks {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use frankenengine_engine::baseline_interpreter::{
        AllocKind, FunctionRef, HookAction, HookContext, InterpreterConfig, InterpreterCore,
        InterpreterError, InterpreterHook, ObjectRef, PropertyKey, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::{
        Ir0Module, Ir3Instruction, Ir3Module, IrHeader, IrLevel, IrSchemaVersion,
    };
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    fn fixture(source: &str, dependencies: &[(&str, &str)]) -> (tempfile::TempDir, Ir3Module) {
        let root = tempfile::tempdir().expect("import hook fixture root");
        for (name, text) in dependencies {
            std::fs::write(root.path().join(name), text).expect("import hook dependency");
        }
        let entry = root.path().join("entry.mjs");
        std::fs::write(&entry, source).expect("import hook entry");
        let label = entry.display().to_string();
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: label.clone(),
                    text: source.to_string(),
                },
                ParseGoal::Module,
                &ParserOptions::default(),
            )
            .expect("import hook fixture parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, &label),
            &LoweringContext::new("module-link-hooks", "native", "explicit-authority")
                .with_preserved_runtime_module_loads(),
        )
        .expect("import hook fixture lowers")
        .ir3;
        (root, module)
    }

    fn interpreter(root: &Path, v8_profile: bool) -> InterpreterCore {
        let mut config = if v8_profile {
            InterpreterConfig::v8_defaults()
        } else {
            InterpreterConfig::quickjs_defaults()
        };
        config.module_root = Some(root.display().to_string());
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::ModuleLoad,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        // A later Sandbox action preserves ordinary execution/output but
        // deliberately removes module loading from the live authority.
        config.sandbox_policy.allowed_capabilities =
            ["vm_dispatch", "heap_allocate", "builtin", "console"]
                .into_iter()
                .map(str::to_string)
                .collect();
        config.sandbox_policy.max_memory_bytes = config.max_total_memory_bytes;
        let mut core = InterpreterCore::new(config, "module-link-hooks");
        core.set_gc_stress_interval(Some(7));
        core
    }

    fn output(core: &InterpreterCore) -> Vec<String> {
        core.console_output()
            .iter()
            .map(|line| line.message.clone())
            .collect()
    }

    fn result_output(
        result: &frankenengine_engine::baseline_interpreter::ExecutionResult,
    ) -> Vec<String> {
        result
            .console_output
            .iter()
            .map(|line| line.message.clone())
            .collect()
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LaterPolicy {
        Unchanged,
        RevokeImport,
        Sandbox,
    }

    struct PhaseAwareImports {
        admission_limit: usize,
        denied_specifier: Option<&'static str>,
        policy: LaterPolicy,
        revoked: AtomicBool,
        imports: Mutex<Vec<(String, usize)>>,
        revalidations: Mutex<Vec<(String, usize)>>,
        loads: AtomicUsize,
        load_revalidations: Mutex<Vec<(usize, bool)>>,
    }

    impl PhaseAwareImports {
        fn new(admission_limit: usize, policy: LaterPolicy) -> Self {
            Self {
                admission_limit,
                denied_specifier: None,
                policy,
                revoked: AtomicBool::new(false),
                imports: Mutex::new(Vec::new()),
                revalidations: Mutex::new(Vec::new()),
                loads: AtomicUsize::new(0),
                load_revalidations: Mutex::new(Vec::new()),
            }
        }
    }

    impl InterpreterHook for PhaseAwareImports {
        fn pre_property_access(
            &self,
            _ctx: &HookContext,
            _target: &ObjectRef,
            _key: &PropertyKey,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_call(
            &self,
            _ctx: &HookContext,
            _callee: &FunctionRef,
            _args: &[Value],
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_allocation(
            &self,
            _ctx: &HookContext,
            _kind: AllocKind,
            _size_hint: usize,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_import(&self, ctx: &HookContext, specifier: &str) -> HookAction {
            let mut imports = self.imports.lock().expect("import observations");
            imports.push((specifier.to_string(), ctx.current_ip));
            if self
                .denied_specifier
                .is_some_and(|denied| denied == specifier)
            {
                return HookAction::Terminate("unadmitted import denied".to_string());
            }
            if imports.len() > self.admission_limit {
                HookAction::Terminate("duplicate import admission".to_string())
            } else {
                HookAction::Allow
            }
        }

        fn revalidate_import(&self, ctx: &HookContext, specifier: &str) -> HookAction {
            self.revalidations
                .lock()
                .expect("import revalidations")
                .push((specifier.to_string(), ctx.current_ip));
            if self.policy == LaterPolicy::RevokeImport && self.revoked.load(Ordering::SeqCst) {
                HookAction::Terminate("import policy revoked after earlier dependency".to_string())
            } else {
                HookAction::Allow
            }
        }

        fn pre_hostcall(&self, _ctx: &HookContext, capability: &str, _allowed: bool) -> HookAction {
            if capability == "module_load"
                && self.loads.fetch_add(1, Ordering::SeqCst) >= self.admission_limit
            {
                return HookAction::Terminate("duplicate module-load admission".to_string());
            }
            if capability == "console:log" && self.policy != LaterPolicy::Unchanged {
                self.revoked.store(true, Ordering::SeqCst);
                if self.policy == LaterPolicy::Sandbox {
                    return HookAction::Sandbox;
                }
            }
            HookAction::Allow
        }

        fn revalidate_module_load(
            &self,
            ctx: &HookContext,
            capability: &str,
            allowed: bool,
        ) -> HookAction {
            assert_eq!(capability, "module_load");
            self.load_revalidations
                .lock()
                .expect("module-load revalidations")
                .push((ctx.current_ip, allowed));
            // This never grants authority. The Sandbox fixture deliberately
            // returns Allow even after the capability membrane has narrowed.
            HookAction::Allow
        }
    }

    #[test]
    fn static_imports_record_one_admission_and_revalidate_at_the_real_instruction() {
        for (source, specifier, expected) in [
            (
                "import { value } from './provider.mjs'; console.log('consumer', value);",
                "./provider.mjs",
                vec!["provider body", "consumer 7"],
            ),
            (
                "import { basename } from 'node:path'; console.log(basename('/a/item.js'));",
                "node:path",
                vec!["item.js"],
            ),
        ] {
            let (root, module) = fixture(
                source,
                &[(
                    "provider.mjs",
                    "console.log('provider body'); export const value = 7;",
                )],
            );
            let import_ip = module
                .instructions
                .iter()
                .position(|instruction| matches!(instruction, Ir3Instruction::ImportModule { .. }))
                .expect("real static import instruction");
            for v8_profile in [false, true] {
                let hook = Arc::new(PhaseAwareImports::new(1, LaterPolicy::Unchanged));
                let mut core = interpreter(root.path(), v8_profile);
                core.set_hook(hook.clone());
                let result = core
                    .execute(&module)
                    .expect("one import does not consume two admission observations");
                assert_eq!(result_output(&result), expected);
                assert_eq!(
                    result
                        .hostcall_decisions
                        .iter()
                        .filter(|decision| decision.capability.0 == "module_load")
                        .count(),
                    1,
                    "one static request records one successful module-load grant",
                );
                assert_eq!(
                    *hook.imports.lock().unwrap(),
                    vec![(specifier.to_string(), import_ip)],
                );
                assert_eq!(
                    *hook.revalidations.lock().unwrap(),
                    vec![(specifier.to_string(), import_ip)],
                );
                assert_eq!(hook.loads.load(Ordering::SeqCst), 1);
                assert_eq!(
                    *hook.load_revalidations.lock().unwrap(),
                    vec![(import_ip, true)],
                );
            }
        }
    }

    /// The public IR accepts a string-valued register, including a value
    /// computed at runtime. Such entries keep the ordinary loader path and
    /// must not inherit an admission that graph preparation never performed.
    #[test]
    fn computed_raw_ir_imports_use_runtime_admission_without_revalidation() {
        let root = tempfile::tempdir().expect("computed import fixture root");
        let entry = root.path().join("entry.mjs");
        std::fs::write(&entry, "0;").expect("raw-IR referrer path");
        for (name, source) in [
            (
                "provider.mjs",
                "console.log('computed import provider'); export const value = 7;",
            ),
            (
                "first.mjs",
                "console.log('literal import provider'); export const value = 3;",
            ),
        ] {
            std::fs::write(root.path().join(name), source).expect("raw-IR dependency");
        }
        for literal_first in [false, true] {
            let mut instructions = if literal_first {
                vec![
                    Ir3Instruction::LoadStr {
                        dst: 0,
                        pool_index: 2,
                    },
                    Ir3Instruction::ImportModule {
                        specifier: 0,
                        dst: 3,
                        import_attributes: Default::default(),
                    },
                ]
            } else {
                Vec::new()
            };
            instructions.extend([
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 0,
                },
                Ir3Instruction::LoadStr {
                    dst: 1,
                    pool_index: 1,
                },
                Ir3Instruction::Add {
                    dst: 2,
                    lhs: 0,
                    rhs: 1,
                },
                Ir3Instruction::ImportModule {
                    specifier: 2,
                    dst: 3,
                    import_attributes: Default::default(),
                },
                Ir3Instruction::Return { value: 3 },
            ]);
            // Construct the documented public IR directly. No source-derived
            // function frames, jump offsets or register metadata are reused.
            let module = Ir3Module {
                header: IrHeader {
                    schema_version: IrSchemaVersion::CURRENT,
                    level: IrLevel::Ir3,
                    source_hash: None,
                    source_label: entry.display().to_string(),
                },
                instructions,
                constant_pool: vec!["./".into(), "provider.mjs".into(), "./first.mjs".into()],
                function_table: Vec::new(),
                specialization: None,
                required_capabilities: Vec::new(),
                function_lengths: Default::default(),
                function_sources: Default::default(),
                sloppy_functions: Default::default(),
                instruction_locations: Vec::new(),
            };
            let expected_output = if literal_first {
                vec!["literal import provider", "computed import provider"]
            } else {
                vec!["computed import provider"]
            };
            let expected_imports = if literal_first {
                vec![
                    ("./first.mjs".to_string(), 1),
                    ("./provider.mjs".to_string(), 5),
                ]
            } else {
                vec![("./provider.mjs".to_string(), 3)]
            };
            for v8_profile in [false, true] {
                let hook = Arc::new(PhaseAwareImports::new(
                    expected_imports.len(),
                    LaterPolicy::Unchanged,
                ));
                let mut core = interpreter(root.path(), v8_profile);
                core.set_hook(hook.clone());
                let result = core
                    .execute(&module)
                    .expect("computed public-IR module specifiers remain executable");
                assert!(matches!(result.value, Value::Object(_)));
                assert_eq!(result_output(&result), expected_output);
                assert_eq!(*hook.imports.lock().unwrap(), expected_imports);
                assert!(hook.revalidations.lock().unwrap().is_empty());
                assert_eq!(hook.loads.load(Ordering::SeqCst), expected_imports.len());
                assert!(hook.load_revalidations.lock().unwrap().is_empty());
            }
        }
    }

    #[test]
    fn active_raw_entry_backedges_do_not_admit_its_later_requests() {
        let root = tempfile::tempdir().expect("raw-entry cycle root");
        let entry = root.path().join("entry.mjs");
        std::fs::write(&entry, "0;").expect("raw-entry physical referrer");
        for (name, source) in [
            (
                "provider.mjs",
                "import './entry.mjs'; console.log('cyclic provider'); export const value = 7;",
            ),
            (
                "second.mjs",
                "console.log('second computed provider'); export const value = 11;",
            ),
            (
                "last.mjs",
                "console.log('later literal provider'); export const value = 13;",
            ),
        ] {
            std::fs::write(root.path().join(name), source).expect("raw-entry cycle dependency");
        }
        let module = Ir3Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: None,
                source_label: entry.display().to_string(),
            },
            instructions: vec![
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 0,
                },
                Ir3Instruction::LoadStr {
                    dst: 1,
                    pool_index: 1,
                },
                Ir3Instruction::Add {
                    dst: 2,
                    lhs: 0,
                    rhs: 1,
                },
                Ir3Instruction::ImportModule {
                    specifier: 2,
                    dst: 3,
                    import_attributes: Default::default(),
                },
                Ir3Instruction::LoadStr {
                    dst: 1,
                    pool_index: 2,
                },
                Ir3Instruction::Add {
                    dst: 2,
                    lhs: 0,
                    rhs: 1,
                },
                Ir3Instruction::ImportModule {
                    specifier: 2,
                    dst: 3,
                    import_attributes: Default::default(),
                },
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 3,
                },
                Ir3Instruction::ImportModule {
                    specifier: 0,
                    dst: 3,
                    import_attributes: Default::default(),
                },
                Ir3Instruction::Return { value: 3 },
            ],
            constant_pool: vec![
                "./".into(),
                "provider.mjs".into(),
                "second.mjs".into(),
                "./last.mjs".into(),
            ],
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: Default::default(),
            function_sources: Default::default(),
            sloppy_functions: Default::default(),
            instruction_locations: Vec::new(),
        };
        for v8_profile in [false, true] {
            let hook = Arc::new(PhaseAwareImports::new(4, LaterPolicy::Unchanged));
            let mut core = interpreter(root.path(), v8_profile);
            core.set_hook(hook.clone());
            let result = core
                .execute(&module)
                .expect("a source backedge to the active raw entry remains executable");
            assert_eq!(
                result_output(&result),
                [
                    "cyclic provider",
                    "second computed provider",
                    "later literal provider",
                ],
            );
            let admissions = hook.imports.lock().unwrap();
            assert_eq!(
                admissions
                    .iter()
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>(),
                [
                    "./provider.mjs",
                    "./entry.mjs",
                    "./second.mjs",
                    "./last.mjs"
                ],
            );
            assert_eq!(admissions[0].1, 3);
            assert_eq!(admissions[2].1, 6);
            assert_eq!(admissions[3].1, 8);
            // Only the source provider's static backedge was admitted during
            // linking. In particular, its discovery must not mark the raw
            // entry linked and bypass admission of the later literal import.
            assert_eq!(
                *hook.revalidations.lock().unwrap(),
                vec![admissions[1].clone()],
            );
            assert_eq!(hook.loads.load(Ordering::SeqCst), 4);
            assert_eq!(
                *hook.load_revalidations.lock().unwrap(),
                vec![(admissions[1].1, true)],
            );
        }
    }

    #[test]
    fn jumping_over_a_literal_cannot_reuse_another_specifiers_admission() {
        let root = tempfile::tempdir().expect("raw import control-flow root");
        let entry = root.path().join("entry.mjs");
        std::fs::write(&entry, "0;").expect("raw import physical referrer");
        for (name, source) in [
            ("allowed.mjs", "console.log('allowed body must not run');"),
            ("denied.mjs", "console.log('denied body must not run');"),
        ] {
            std::fs::write(root.path().join(name), source).expect("raw import target");
        }
        let module = Ir3Module {
            header: IrHeader {
                schema_version: IrSchemaVersion::CURRENT,
                level: IrLevel::Ir3,
                source_hash: None,
                source_label: entry.display().to_string(),
            },
            instructions: vec![
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 0,
                },
                Ir3Instruction::Jump { target: 3 },
                Ir3Instruction::LoadStr {
                    dst: 0,
                    pool_index: 1,
                },
                Ir3Instruction::ImportModule {
                    specifier: 0,
                    dst: 1,
                    import_attributes: Default::default(),
                },
                Ir3Instruction::Return { value: 1 },
            ],
            constant_pool: vec!["./denied.mjs".into(), "./allowed.mjs".into()],
            function_table: Vec::new(),
            specialization: None,
            required_capabilities: Vec::new(),
            function_lengths: Default::default(),
            function_sources: Default::default(),
            sloppy_functions: Default::default(),
            instruction_locations: Vec::new(),
        };
        for v8_profile in [false, true] {
            let mut policy = PhaseAwareImports::new(2, LaterPolicy::Unchanged);
            policy.denied_specifier = Some("./denied.mjs");
            let hook = Arc::new(policy);
            let mut core = interpreter(root.path(), v8_profile);
            core.set_hook(hook.clone());
            let outcome = core.execute(&module);
            assert!(
                matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                if action == "terminate" && reason == "unadmitted import denied"),
                "a changed runtime request must receive initial policy: {outcome:?}",
            );
            assert!(core.console_output().is_empty());
            let admissions = hook.imports.lock().unwrap();
            assert_eq!(
                admissions
                    .iter()
                    .filter(|(name, _)| name == "./denied.mjs")
                    .cloned()
                    .collect::<Vec<_>>(),
                vec![("./denied.mjs".to_string(), 3)],
            );
            assert!(hook.revalidations.lock().unwrap().is_empty());
            assert!(hook.load_revalidations.lock().unwrap().is_empty());
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum LegacyPolicy {
        DenyImport,
        DenyModuleLoad,
        RevokeAfterConsole,
    }

    struct LegacyImports {
        policy: LegacyPolicy,
        revoked: AtomicBool,
        imports: AtomicUsize,
        loads: AtomicUsize,
    }

    impl LegacyImports {
        fn new(policy: LegacyPolicy) -> Self {
            Self {
                policy,
                revoked: AtomicBool::new(false),
                imports: AtomicUsize::new(0),
                loads: AtomicUsize::new(0),
            }
        }
    }

    // Intentionally implements only the original callbacks: the new optional
    // defaults must preserve live legacy policy, including later revocation.
    impl InterpreterHook for LegacyImports {
        fn pre_property_access(
            &self,
            _ctx: &HookContext,
            _target: &ObjectRef,
            _key: &PropertyKey,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_call(
            &self,
            _ctx: &HookContext,
            _callee: &FunctionRef,
            _args: &[Value],
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_allocation(
            &self,
            _ctx: &HookContext,
            _kind: AllocKind,
            _size_hint: usize,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_import(&self, _ctx: &HookContext, _specifier: &str) -> HookAction {
            self.imports.fetch_add(1, Ordering::SeqCst);
            if self.policy == LegacyPolicy::DenyImport || self.revoked.load(Ordering::SeqCst) {
                HookAction::Terminate("legacy import policy refused".to_string())
            } else {
                HookAction::Allow
            }
        }

        fn pre_hostcall(&self, _ctx: &HookContext, capability: &str, _allowed: bool) -> HookAction {
            if capability == "module_load" {
                self.loads.fetch_add(1, Ordering::SeqCst);
                if self.policy == LegacyPolicy::DenyModuleLoad {
                    return HookAction::Terminate("legacy module-load policy refused".to_string());
                }
            }
            if capability == "console:log" && self.policy == LegacyPolicy::RevokeAfterConsole {
                self.revoked.store(true, Ordering::SeqCst);
            }
            HookAction::Allow
        }
    }

    #[test]
    fn legacy_denials_precede_source_resolution_and_all_module_bodies() {
        let (root, module) = fixture(
            "import './does-not-exist.mjs'; console.log('entry body must not run');",
            &[],
        );
        for policy in [LegacyPolicy::DenyImport, LegacyPolicy::DenyModuleLoad] {
            for v8_profile in [false, true] {
                let hook = Arc::new(LegacyImports::new(policy));
                let mut core = interpreter(root.path(), v8_profile);
                core.set_hook(hook.clone());
                let outcome = core.execute(&module);
                let expected_reason = if policy == LegacyPolicy::DenyImport {
                    "legacy import policy refused"
                } else {
                    "legacy module-load policy refused"
                };
                assert!(
                    matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                    if action == "terminate" && reason == expected_reason),
                    "hook denial must precede a missing-file error: {outcome:?}",
                );
                assert!(core.console_output().is_empty());
                assert_eq!(hook.loads.load(Ordering::SeqCst), 1);
                assert_eq!(
                    hook.imports.load(Ordering::SeqCst),
                    usize::from(policy == LegacyPolicy::DenyImport),
                );
            }
        }
    }

    const REVOKED_ENTRY: &str = "import './earlier.mjs'; import { basename } from 'node:path'; console.log('entry body must not run', basename('/a/item.js'));";

    #[test]
    fn prepared_native_import_revalidates_policy_after_an_earlier_provider() {
        let (root, module) = fixture(
            REVOKED_ENTRY,
            &[("earlier.mjs", "console.log('earlier body');")],
        );
        for v8_profile in [false, true] {
            let hook = Arc::new(PhaseAwareImports::new(2, LaterPolicy::RevokeImport));
            let mut core = interpreter(root.path(), v8_profile);
            core.set_hook(hook.clone());
            let outcome = core.execute(&module);
            assert!(
                matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                if action == "terminate" && reason == "import policy revoked after earlier dependency"),
                "{outcome:?}",
            );
            assert_eq!(output(&core), ["earlier body"]);
            assert_eq!(hook.imports.lock().unwrap().len(), 2);
            assert_eq!(hook.revalidations.lock().unwrap().len(), 2);
            assert_eq!(hook.loads.load(Ordering::SeqCst), 2);
        }
    }

    #[test]
    fn prepared_imports_recheck_legacy_callbacks_after_policy_revocation() {
        let (root, module) = fixture(
            REVOKED_ENTRY,
            &[("earlier.mjs", "console.log('earlier body');")],
        );
        for v8_profile in [false, true] {
            let hook = Arc::new(LegacyImports::new(LegacyPolicy::RevokeAfterConsole));
            let mut core = interpreter(root.path(), v8_profile);
            core.set_hook(hook.clone());
            let outcome = core.execute(&module);
            assert!(
                matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                if action == "terminate" && reason == "legacy import policy refused"),
                "{outcome:?}",
            );
            assert_eq!(output(&core), ["earlier body"]);
            assert_eq!(hook.imports.load(Ordering::SeqCst), 4);
            assert_eq!(hook.loads.load(Ordering::SeqCst), 4);
        }
    }

    #[test]
    fn revalidation_allow_cannot_restore_module_authority_revoked_by_sandbox() {
        let (root, module) = fixture(
            REVOKED_ENTRY,
            &[("earlier.mjs", "console.log('earlier body');")],
        );
        for v8_profile in [false, true] {
            let hook = Arc::new(PhaseAwareImports::new(2, LaterPolicy::Sandbox));
            let mut core = interpreter(root.path(), v8_profile);
            core.set_hook(hook.clone());
            let outcome = core.execute(&module);
            assert!(
                matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, .. })
                if action == "sandbox"),
                "{outcome:?}",
            );
            assert_eq!(output(&core), ["earlier body"]);
            assert_eq!(hook.loads.load(Ordering::SeqCst), 2);
            let checks = hook.load_revalidations.lock().unwrap();
            assert_eq!(checks.len(), 2);
            assert!(checks[0].1);
            assert!(
                !checks[1].1,
                "prepared imports still observe the live capability decision",
            );
        }
    }
}
