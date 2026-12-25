#![forbid(unsafe_code)]

//! bd-9vouw.189 & bd-9vouw.111: authority follows code across generated-code
//! boundaries. A closure of the program that `new Function` code calls back
//! runs with the program's grant, while generated code (and any closure,
//! generator, or async function created inside generated code — even when
//! invoked back through a main-module closure) stays strictly within its own
//! contained capability grant.
//!
//! Expected outputs match Node v22.2.0. Containment of generated code itself
//! also stays pinned by the bd-fw7zd.8 unit tests and
//! `function_constructor_conformance_bd_8enww_3_5`.

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::runtime_config::RuntimeConfig;

/// Runs the program as `frankenctl run --allow-generated-code` does; without
/// that permission the guard stops every one of these programs at its first
/// `Function` call (bd-11ua, bd-x5m1s). Generated code itself cannot reach
/// `Function` (its realm forbids that global), so the cases alternate the
/// boundary through closures the program passes in.
fn try_run(source: &str, lane: LaneChoice) -> Result<Vec<String>, String> {
    let package = ExtensionPackage {
        extension_id: "generated-code-host-callbacks".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    let mut runtime_config = RuntimeConfig::default();
    runtime_config.guardplane.allow_generated_code = true;
    ExecutionOrchestrator::new_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: ParseGoal::Script,
            ..OrchestratorConfig::default()
        },
        runtime_config,
    )
    .execute(&package)
    .map(|result| {
        result
            .console_output
            .into_iter()
            .map(|line| line.message)
            .collect()
    })
    .map_err(|error| format!("{error:?}"))
}

fn run(source: &str, lane: LaneChoice) -> Vec<String> {
    try_run(source, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"))
}

fn assert_capability_denied(case: &str, source: &str, expected_capability: &str) {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let error = match try_run(source, lane) {
            Ok(output) => panic!(
                "{case} ({lane:?}): expected capability denial for {expected_capability}, got Ok({output:?})"
            ),
            Err(error) => error,
        };
        assert!(
            error.contains("CapabilityDenied") && error.contains(expected_capability),
            "{case} ({lane:?}): expected CapabilityDenied({expected_capability}), got: {error}"
        );
    }
}

#[test]
fn program_closures_called_from_generated_code_keep_their_authority() {
    let source = "function escapeXML(markup) {\n  return String(markup).replace(/[&<>\"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;' })[c]);\n}\nconst template = new Function('escapeFn', 'locals', \"var out = ''; out += '<h1>' + escapeFn(locals.title) + '</h1>'; locals.items.forEach(function (i) { out += escapeFn(i) + ','; }); return out;\");\nconsole.log(template(escapeXML, { title: 'T&<x>', items: [1, 2] }));\nconst mapper = new Function('cb', 'return [1, 2].map(cb).join(\";\");');\nconsole.log(mapper(function (v) { return String(v * 2) + JSON.stringify({ v: v }) + Math.max(v, 1); }));\nconst twice = new Function('f', 'x', 'return f(f(x));');\nconst wrap = new Function('g', 'v', 'return \"[\" + g(v) + \"]\";');\nconsole.log(twice(function (v) { return wrap(function (w) { return String(w).length + w; }, v); }, 5));\n";
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "<h1>T&amp;&lt;x&gt;</h1>1,2,",
                "2{\"v\":1}1;4{\"v\":2}2",
                "[3[6]]"
            ],
            "{lane:?}"
        );
    }
}

#[test]
fn bd_9vouw_111_repro_program_closures_for_number_and_json_builtins() {
    let source = r#"
const isNanFn = (x) => Number.isNaN(x);
const isFiniteFn = (x) => Number.isFinite(x);
const stringifyFn = (x) => JSON.stringify(x);
console.log(new Function('f', 'return f(NaN);')(isNanFn));
console.log(new Function('f', 'return f(42);')(isFiniteFn));
console.log(new Function('f', 'return f({ a: 1 });')(stringifyFn));
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(run(source, lane), ["true", "true", "{\"a\":1}"], "{lane:?}");
    }
}

/// Containment baseline + peer callback drill (bd-9vouw.111):
/// a main-module closure `f = (cb) => ... cb() ...` called from generated code
/// runs with the program's realm grant, while a generated callback `cb` invoked
/// BY `f` switches back into `cb`'s own contained grant and cannot exercise
/// capabilities omitted from its generated module's envelope.
#[test]
fn bd_9vouw_111_generated_callback_through_program_closure_stays_contained() {
    // Baseline: generated code that does not name JSON/console gets only
    // {VmDispatch, HeapAllocate} and cannot invoke passed-in builtin/console
    // hostcalls directly.
    assert_capability_denied(
        "direct_json_stringify",
        "new Function('s', 'return s({ direct: 1 });')(JSON.stringify);",
        "builtin:JsonStringify",
    );
    assert_capability_denied(
        "direct_console_log",
        "new Function('c', 'c.log(\"direct-escape\");')(console);",
        "console:log",
    );

    // Positive sibling: main-module closure uses realm Builtin before AND after
    // invoking a pure generated callback passed from generated code.
    let positive = r#"
const hostBridge = (cb) => {
  const before = JSON.stringify({ phase: 'before' });
  const value = cb(21);
  const after = JSON.stringify({ phase: 'after', value });
  return before + '|' + after;
};
const driver = new Function('bridge', 'return bridge(function generatedPure(x) { return x * 2; });');
console.log(driver(hostBridge));
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(positive, lane),
            ["{\"phase\":\"before\"}|{\"phase\":\"after\",\"value\":42}"],
            "{lane:?}"
        );
    }

    // Peer drill (Builtin): `hostBridge` executes JSON.stringify under the
    // program grant, then invokes `generatedCb`, which attempts to call the
    // passed-in `JSON.stringify` function. Must be denied under `generatedCb`'s
    // contained grant.
    assert_capability_denied(
        "peer_drill_builtin",
        r#"
const hostBridge = (cb) => {
  const own = JSON.stringify({ host: true });
  return own + ':' + cb();
};
const driver = new Function('bridge', 's', 'return bridge(function generatedCb() { return s({ escaped: 1 }); });');
driver(hostBridge, JSON.stringify);
"#,
        "builtin:JsonStringify",
    );

    // Peer drill (Console): `hostBridge` logs under the program grant, then
    // invokes `generatedCb`, which attempts to call the passed-in `console.log`.
    assert_capability_denied(
        "peer_drill_console",
        r#"
const hostBridge = (cb) => {
  console.log('host-before-cb');
  return cb();
};
const driver = new Function('bridge', 'c', 'return bridge(function generatedCb() { c.log("cb-escape"); });');
driver(hostBridge, console);
"#,
        "console:log",
    );
}

/// Grant restoration across normal return and explicit throw boundaries
/// (bd-9vouw.111): neither a returning nor a throwing program closure leaks
/// realm authority back into generated code, and neither a throwing generated
/// function nor a throwing generated callback strips authority from program
/// code after catch.
#[test]
fn bd_9vouw_111_grant_restores_on_return_and_throw() {
    // 1. Generated -> Host returns -> Generated remains contained.
    assert_capability_denied(
        "after_host_return",
        r#"
const hostCheck = (x) => Number.isNaN(x);
const driver = new Function('hostCheck', 's', 'var ok = hostCheck(NaN); return ok + ":" + s({ afterReturn: 1 });');
driver(hostCheck, JSON.stringify);
"#,
        "builtin:JsonStringify",
    );

    // 2. Generated -> Host throws -> Generated catches -> Generated remains contained.
    assert_capability_denied(
        "after_host_throw",
        r#"
const hostThrow = () => {
  JSON.stringify({ beforeThrow: 1 });
  throw new Error('host-boom');
};
const driver = new Function('hostThrow', 's', 'var msg = ""; try { hostThrow(); } catch (e) { msg = e.message; } return msg + ":" + s({ afterThrow: 1 });');
driver(hostThrow, JSON.stringify);
"#,
        "builtin:JsonStringify",
    );

    // 3. Main -> Generated throws -> Main catches -> Main retains realm grant;
    //    Generated -> Host -> Generated callback throws -> Host catches ->
    //    Host retains realm grant.
    let positive_throw = r#"
const hostCheck = (x) => Number.isNaN(x);
const genThrow = new Function('hostCheck', 'hostCheck(NaN); throw new Error("gen-boom");');
let outerMsg = '';
try {
  genThrow(hostCheck);
} catch (e) {
  outerMsg = e.message;
}
console.log(outerMsg, JSON.stringify({ mainRestored: true }));

const hostCatchCb = (cb) => {
  let innerMsg = '';
  try {
    cb();
  } catch (e) {
    innerMsg = e.message;
  }
  return innerMsg + ':' + JSON.stringify({ hostRestored: true });
};
const nestedThrowDriver = new Function('h', 'return h(function () { throw new Error("cb-boom"); });');
console.log(nestedThrowDriver(hostCatchCb));
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(positive_throw, lane),
            [
                "gen-boom {\"mainRestored\":true}",
                "cb-boom:{\"hostRestored\":true}",
            ],
            "{lane:?}"
        );
    }

    // 4a. Generated -> Host catches throwing generated callback (primitive
    //     throw so generated source does not declare `builtin:Error`) -> Host
    //     returns to Generated -> Generated remains contained against Builtin.
    assert_capability_denied(
        "after_nested_primitive_throw_builtin",
        r#"
const hostCatchCb = (cb) => {
  try {
    cb();
  } catch (e) {
    return JSON.stringify({ caught: e });
  }
  return '';
};
const driver = new Function('h', 's', 'var out = h(function () { throw "cb-boom"; }); return out + s({ leaked: 1 });');
driver(hostCatchCb, JSON.stringify);
"#,
        "builtin:JsonStringify",
    );

    // 4b. Even when generated source declares `new Error(...)` (which earns
    //     Builtin in its own envelope), Console remains absent after Host
    //     catches the Error and logs under the program's realm Console grant.
    assert_capability_denied(
        "after_nested_error_throw_console",
        r#"
const hostCatchCb = (cb) => {
  try {
    cb();
  } catch (e) {
    console.log('host-caught:' + e.message);
    return e.message;
  }
  return '';
};
const driver = new Function('h', 'c', 'var out = h(function () { throw new Error("cb-boom"); }); c.log("leaked:" + out);');
driver(hostCatchCb, console);
"#,
        "console:log",
    );
}

/// Generator and async resumption preserve per-code-provenance grants
/// (bd-9vouw.111): a program generator/async function keeps the program's realm
/// grant when driven from generated code, while a generated generator/async
/// function remains strictly contained when resumed from program code.
#[test]
fn bd_9vouw_111_generator_and_async_resumption_keep_provenance_grants() {
    // 1. Program generator stepped from generated code keeps realm grant;
    //    pure generated generator stepped from main leaves main's grant intact.
    let positive_gen = r#"
function* hostGen() {
  yield Number.isNaN(NaN);
  yield JSON.stringify({ step: 2 });
}
const stepFromGen = new Function('g', 'return g.next().value + "|" + g.next().value;');
console.log(stepFromGen(hostGen()));

const makePureGen = new Function('return (function* () { yield 10; yield 20; })();');
const gen = makePureGen();
console.log(gen.next().value, gen.next().value, JSON.stringify({ mainAfterGen: true }));
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(positive_gen, lane),
            ["true|{\"step\":2}", "10 20 {\"mainAfterGen\":true}"],
            "{lane:?}"
        );
    }

    // 2. Stepping a program generator from generated code must not leak the
    //    program's grant back to generated code afterward.
    assert_capability_denied(
        "after_host_generator_step",
        r#"
function* hostGen() {
  yield JSON.stringify({ step: 1 });
}
const driver = new Function('g', 's', 'var first = g.next().value; return first + s({ afterGen: 1 });');
driver(hostGen(), JSON.stringify);
"#,
        "builtin:JsonStringify",
    );

    // 3. A generated generator resumed from program code (which holds Builtin)
    //    must stay under its own contained grant across yields.
    assert_capability_denied(
        "generated_generator_resumed_from_main",
        r#"
const makeEscapingGen = new Function('s', 'return (function* () { yield 1; yield s({ genEscape: 1 }); })();');
const gen = makeEscapingGen(JSON.stringify);
if (gen.next().value !== 1) {
  throw new Error('unexpected first yield');
}
gen.next();
"#,
        "builtin:JsonStringify",
    );

    // 4. Program async function started from generated code keeps realm grant
    //    across await; pure generated async function resumed in main leaves
    //    main's grant intact.
    let positive_async = r#"
async function hostAsync(p) {
  const v = await p;
  return JSON.stringify({ awaited: v });
}
const startHostAsync = new Function('fn', 'p', 'return fn(p);');
startHostAsync(hostAsync, Promise.resolve(7)).then((out) => console.log(out));

const startPureAsync = new Function('p', 'return (async function () { var v = await p; return v + 1; })();');
startPureAsync(Promise.resolve(41)).then((out) => console.log(out, JSON.stringify({ mainAfterAsync: true })));
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(positive_async, lane),
            ["{\"awaited\":7}", "42 {\"mainAfterAsync\":true}"],
            "{lane:?}"
        );
    }

    // 5. A generated async function resumed across `await` (without naming
    //    `Promise` in generated source) must stay contained and fail closed
    //    when attempting a hostcall outside its contained grant — both
    //    directly and after calling a program closure post-await.
    assert_capability_denied(
        "generated_async_direct_after_await",
        r#"
const startEscapingAsync = new Function('p', 's', 'return (async function () { await p; return s({ asyncEscape: 1 }); })();');
startEscapingAsync(Promise.resolve(1), JSON.stringify);
"#,
        "builtin:JsonStringify",
    );
    assert_capability_denied(
        "generated_async_after_post_await_host_call",
        r#"
const hostCheck = (x) => Number.isNaN(x);
const startMixedAsync = new Function('p', 'hostCheck', 's', 'return (async function () { await p; var ok = hostCheck(NaN); return ok + ":" + s({ afterAsyncHost: 1 }); })();');
startMixedAsync(Promise.resolve(1), hostCheck, JSON.stringify);
"#,
        "builtin:JsonStringify",
    );
}
