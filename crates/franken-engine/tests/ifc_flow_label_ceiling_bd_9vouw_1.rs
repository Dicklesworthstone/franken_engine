//! bd-9vouw.1: the static IFC flow simulation must not refuse benign programs
//! that contain no sensitive source, and must keep refusing programs that do.
//!
//! Regression evidence (2026-09-22 reality check): at HEAD a3ff9a112
//! `console.log(Math.max(1, 2))`, `[3,1,2].sort()`, closure calls, and
//! recursion were refused at lowering with `TopSecret -> Internal`, while the
//! 2026-08-16 build ran them. The fix bounds fail-high labels by the program's
//! label ceiling (`ir2_flow_label_ceiling` in lowering_pipeline.rs).
//!
//! Expected outputs below are Node v22.2.0's for the same source.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoExceptionProvenance, HostIoOutcome, HostIoProvider, HostIoRequest,
    HostIoResponse, InMemoryHostIoTranscript,
};

#[derive(Debug)]
struct DeterministicRandomHostIo;

impl HostIoProvider for DeterministicRandomHostIo {
    fn name(&self) -> &str {
        "deterministic-random-host-io"
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        assert_eq!(granted, &[HostIoCapability::RandomRead]);
        match request {
            HostIoRequest::RandomRead { byte_len } => Ok(HostIoResponse::RandomRead {
                bytes: vec![0x42; usize::try_from(*byte_len).expect("byte_len fits usize")],
            }),
            other => panic!("unexpected host I/O request in IFC test: {other:?}"),
        }
    }
}

fn eval_console_with_random(name: &str, source: &str) -> String {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(
        Arc::new(DeterministicRandomHostIo),
        Some(Arc::new(InMemoryHostIoTranscript::recording())),
    );
    let package = ExtensionPackage {
        extension_id: format!("bd-cx8gb-{name}"),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![
            "builtin".to_string(),
            "timer".to_string(),
            "random_read".to_string(),
        ],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let result = orchestrator
        .execute(&package)
        .unwrap_or_else(|error| panic!("{name}: orchestrated eval failed for {source:?}: {error}"));
    result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn lower(name: &str, source: &str) -> Result<(), LoweringPipelineError> {
    lower_with_goal(name, source, ParseGoal::Script)
}

fn lower_with_goal(name: &str, source: &str, goal: ParseGoal) -> Result<(), LoweringPipelineError> {
    let tree = CanonicalEs2020Parser
        .parse(source, goal)
        .unwrap_or_else(|error| panic!("{name}: parse failed: {error}"));
    let ir0 = Ir0Module::from_syntax_tree(tree, format!("{name}.js"));
    let context = LoweringContext::new(
        "trace-bd-9vouw-1",
        "decision-bd-9vouw-1",
        "policy-bd-9vouw-1",
    );
    lower_ir0_to_ir3(&ir0, &context).map(|_| ())
}

fn eval_console(name: &str, source: &str) -> String {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(source)
        .unwrap_or_else(|error| panic!("{name}: eval failed for {source:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_denied(name: &str, source: &str, expected_source: Label) {
    match lower(name, source) {
        Err(LoweringPipelineError::UnauthorizedFlow {
            source_label,
            sink_clearance,
            ..
        }) => {
            assert_eq!(source_label, expected_source, "{name}: source label");
            assert_eq!(sink_clearance, Label::Internal, "{name}: sink clearance");
        }
        other => panic!(
            "{name}: expected UnauthorizedFlow {expected_source:?} -> Internal, got {other:?}"
        ),
    }
}

/// Benign programs: no literal, hostcall, or module load introduces anything
/// above Internal, so an unsummarized call cannot produce TopSecret data.
const BENIGN: &[(&str, &str, &str)] = &[
    (
        "builtin_method_on_global",
        "console.log(Math.max(1, 2));",
        "2",
    ),
    (
        "array_sort_join",
        "console.log([3,1,2].sort().join(','));",
        "1,2,3",
    ),
    (
        "closure_capture",
        "function mk(){ let c = 0; return () => ++c } const h = mk(); h(); console.log(h());",
        "2",
    ),
    (
        "recursion",
        "function fib(n){ return n < 2 ? n : fib(n - 1) + fib(n - 2) } console.log(fib(15));",
        "610",
    ),
    (
        "method_on_object_literal",
        "const o = { f(){ return 40 } }; console.log(o.f() + 2);",
        "42",
    ),
    (
        "higher_order_callbacks",
        "const xs = [1, 2, 3].map((x) => x * 2).filter((x) => x > 2); console.log(xs.join('|'));",
        "4|6",
    ),
    (
        "caught_user_error_message",
        "try { throw new Error('boom') } catch (e) { console.log(e.message) }",
        "boom",
    ),
    // Nested bodies are checked in isolation; their parameters and captures
    // start at the program bound, which is Internal here.
    (
        "parameter_to_nested_console",
        "function show(x){ console.log('v:' + x) } show(5);",
        "v:5",
    ),
    (
        "captured_binding_in_nested_console",
        "let n = 1; [1, 2].forEach((x) => { n += x }); function report(){ console.log(n) } report();",
        "4",
    ),
];

#[test]
fn benign_programs_lower_and_match_node_output_bd_9vouw_1() {
    for (name, source, expected) in BENIGN {
        if let Err(error) = lower(name, source) {
            panic!("{name}: benign program refused at lowering: {error}");
        }
        assert_eq!(
            eval_console(name, source),
            *expected,
            "{name}: console output"
        );
    }
}

/// bd-9vouw.19: a literal's text is not a label source, so the secret in
/// these programs is an entropy read (`crypto.randomUUID()`, RandomRead result
/// contract: Secret). Native crypto hostcalls raise the program ceiling to
/// TopSecret, so a secret that crosses a fail-high operation (an unsummarized
/// call, a nested body's captures, a guest callback) arrives as TopSecret; a
/// direct flow arrives as Secret. Either way it must not reach the console.
/// The aliased form is the authenticated one; inline
/// `require('crypto').randomUUID()` is refused earlier, at the ambient gate.
const SECRET: &str = "const crypto = require('crypto'); const secret = crypto.randomUUID(); ";

fn assert_secret_denied(name: &str, program: &str, expected_source: Label) {
    assert_denied(name, &format!("{SECRET}{program}"), expected_source);
}

#[test]
fn secret_still_cannot_reach_console_through_unsummarized_calls_bd_9vouw_1() {
    // Pure closure factories preserve `FlowValueShape::Callable` (78ce0e229 /
    // 9ab05a28d), so calling `f(secret)` carries exact `Secret` provenance and
    // remains strictly denied before `console.log`. Conditional or side-effecting
    // factories stay unsummarized and fail high to `TopSecret`.
    assert_secret_denied(
        "secret_through_returned_closure",
        "function mk(){ return (x) => x } const f = mk(); console.log(f(secret));",
        Label::Secret,
    );
    assert_secret_denied(
        "secret_through_unsummarized_returned_closure",
        "function mk(flag){ return flag ? (x) => x : null } const f = mk(true); console.log(f(secret));",
        Label::TopSecret,
    );
    assert_secret_denied(
        "secret_through_builtin_on_global",
        "const s = secret; console.log(Math.max(s.length, 1));",
        Label::TopSecret,
    );
    assert_secret_denied(
        "secret_through_recursion",
        "function echo(n, v){ return n === 0 ? v : echo(n - 1, v) } console.log(echo(3, secret));",
        Label::TopSecret,
    );
    // Direct flows carry the source's own label.
    assert_secret_denied("direct_secret", "console.log(secret);", Label::Secret);
}

#[test]
fn secret_entering_a_nested_body_cannot_reach_its_sinks_bd_9vouw_1() {
    // Parameters still start at the whole-program bound; captured outer
    // bindings are seeded from the converged whole-program fixpoint (bd-cx8gb),
    // so direct captures of a `Secret` carry their exact `Secret` label while
    // parameters and unsummarized method/closure results remain `TopSecret`.
    // So does `String(t)`: a captured binding has a label and no shape, and
    // the `toString` of an object is guest code (f3a275b09).
    // Every shape must remain strictly refused before reaching the console.
    for (name, program, expected_source) in [
        (
            "captured_secret_in_declared_function",
            "const t = secret; function g(){ console.log(t) } g();",
            Label::Secret,
        ),
        (
            "captured_secret_through_local_copy",
            "const t = secret; const g = () => { const u = t; console.log(u) }; g();",
            Label::Secret,
        ),
        (
            "secret_parameter",
            "function g(t){ console.log(t) } g(secret);",
            Label::TopSecret,
        ),
        (
            "method_on_captured_secret",
            "const t = secret; function g(){ console.log(t.toUpperCase()) } g();",
            Label::TopSecret,
        ),
        (
            "builtin_over_captured_secret",
            "const t = secret; function g(){ console.log(String(t)) } g();",
            Label::TopSecret,
        ),
        (
            "method_on_secret_parameter",
            "function g(x){ console.log(x.slice(0)) } g(secret);",
            Label::TopSecret,
        ),
        (
            "secret_returned_by_inner_closure",
            "function g(x){ const h = () => x; console.log(h()) } g(secret);",
            Label::TopSecret,
        ),
        (
            "captured_secret_read_before_local_reassignment",
            "let t = secret; function g(){ console.log(t); t = 'x' } g();",
            Label::Secret,
        ),
    ] {
        assert_secret_denied(name, program, expected_source);
    }
}

#[test]
fn benign_nested_captures_in_high_ceiling_programs_lower_and_run_bd_cx8gb() {
    // A sensitive source elsewhere in the module raises the whole-program
    // ceiling to TopSecret, but captured bindings that never receive sensitive
    // data (via outer stores or sibling-closure mutations) keep their sound
    // outer label inside nested callbacks.
    let benign_with_secret_nearby = [
        (
            "captured_array_pushed_and_logged_with_secret_in_module",
            format!(
                "{SECRET}const events = []; \
                 const onClose = () => {{ events.push('close'); }}; \
                 const report = () => {{ console.log(events[0], events.length); }}; \
                 onClose(); report();"
            ),
            "close 1",
        ),
        (
            "multi_level_benign_capture_with_secret_in_module",
            format!(
                "{SECRET}const tag = 'ready'; \
                 const outer = () => () => {{ console.log(tag); }}; \
                 outer()();"
            ),
            "ready",
        ),
        (
            "sibling_let_reassignment_benign_only",
            format!(
                "{SECRET}let state = 'init'; \
                 const step = () => {{ state = 'done'; }}; \
                 const report = () => {{ console.log(state); }}; \
                 step(); report();"
            ),
            "done",
        ),
        (
            "nested_body_local_const_let_var_stay_benign",
            format!(
                "{SECRET}const events = []; \
                 const onClose = () => {{ const tag = 'close'; let n = 1; var entry = tag + ':' + n; events.push(entry); }}; \
                 const report = () => {{ const out = events[0]; console.log(out); }}; \
                 onClose(); report();"
            ),
            "close:1",
        ),
    ];
    for (name, source, expected) in &benign_with_secret_nearby {
        if let Err(error) = lower(name, source) {
            panic!("{name}: benign captured binding wrongly refused: {error}");
        }
        assert_eq!(
            eval_console_with_random(name, source),
            *expected,
            "{name}: console output"
        );
    }

    // Even when an unbounded core-module import forces the module ceiling to
    // TopSecret (outside bd-j8f7q's bounded-imports contract), callbacks that
    // only touch benign captured arrays still lower cleanly.
    let esm_with_unbounded_import = "import m from 'node:worker_threads'; \
        const events = []; \
        const onClose = () => { events.push('close'); }; \
        const report = () => { console.log(events.length); }; \
        onClose(); report();";
    if let Err(error) = lower_with_goal(
        "esm_unbounded_import_benign_captured_array",
        esm_with_unbounded_import,
        ParseGoal::Module,
    ) {
        panic!("benign captured array in TopSecret-ceiling ESM must lower: {error}");
    }

    // Flat scripts (no nested functions) with constructed collections and
    // aliased method receivers must converge within the flow-inference pass
    // budget (alias graph persists across passes).
    let flat_collection_aliases = "const m = new Map(); m.set('k', 1); \
        const alias = m; const s = new Set([alias.get('k')]); \
        const u = new URL('https://example.test/a?x=1'); \
        console.log(s.size, u.pathname);";
    if let Err(error) = lower("flat_collection_aliases", flat_collection_aliases) {
        panic!("flat script with collection aliases must converge cleanly: {error}");
    }
    assert_eq!(
        eval_console("flat_collection_aliases", flat_collection_aliases),
        "1 /a",
        "flat_collection_aliases: console output"
    );
}

#[test]
fn sibling_closure_and_alias_mutations_cannot_launder_secrets_bd_cx8gb() {
    // Whole-program fixpoint soundness: every path by which a sibling closure,
    // alias, container, helper, returned reference, Proxy, callback parameter,
    // or opaque external module can taint a captured binding must propagate
    // into all readers (both sibling closures and the enclosing scope).
    for (name, program, expected_source) in [
        (
            "sibling_closure_array_push_secret_read_length",
            "const events = []; const a = () => { events.push(secret); }; const b = () => { console.log(events.length); }; a(); b();",
            Label::Secret,
        ),
        (
            "sibling_closure_array_push_secret_read_index",
            "const events = []; const a = () => { events.push(secret); }; const b = () => { console.log(events[0]); }; a(); b();",
            Label::Secret,
        ),
        (
            "sibling_closure_array_push_secret_read_top_level",
            "const events = []; const a = () => { events.push(secret); }; a(); console.log(events.length);",
            Label::Secret,
        ),
        (
            "aliased_sibling_closure_mutation",
            "const events = []; const alias = events; const a = () => { alias.push(secret); }; const b = () => { console.log(events.length); }; a(); b();",
            Label::Secret,
        ),
        (
            "nested_property_sibling_mutation",
            "const events = []; const box = { inner: events }; const a = () => { box.inner.push(secret); }; const b = () => { console.log(events.length); }; a(); b();",
            Label::Secret,
        ),
        (
            "sibling_closure_let_reassignment",
            "let x = 'ok'; const a = () => { x = secret; }; const b = () => { console.log(x); }; a(); b();",
            Label::Secret,
        ),
        (
            "helper_mutating_parameter_with_internal_secret",
            "const events = []; function poison(arr) { arr.push(crypto.randomUUID()); } poison(events); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "helper_mutating_parameter_with_secret_arg",
            "const events = []; function copy(arr, v) { arr.push(v); } copy(events, secret); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "helper_attaching_object_later_mutated",
            "const events = []; const box = {}; function attach(a, b) { a.push(b); } attach(events, box); const a = () => { box.x = secret; }; const b = () => { console.log(events.length); }; a(); b();",
            Label::Secret,
        ),
        (
            // Calling the captured helper `getEvents()` from inside sibling `a`
            // is an unsummarized nested-scope call, so the returned alias carries
            // `TopSecret` and taints `events` to `TopSecret` (strictly stronger
            // than `Secret`).
            "returned_captured_reference_mutation",
            "const events = []; const getEvents = () => events; const a = () => { getEvents().push(secret); }; const b = () => { console.log(events.length); }; a(); b();",
            Label::TopSecret,
        ),
        (
            "host_callback_parameter_tainting_captured_array",
            "const events = []; const cb = (chunk) => { events.push(chunk); }; const b = () => { console.log(events.length); }; cb(secret); b();",
            Label::TopSecret,
        ),
        (
            "proxy_wrapped_captured_array_mutation",
            "const events = []; const p = new Proxy(events, {}); const a = () => { p.push(secret); }; const b = () => { console.log(events.length); }; a(); b();",
            Label::Secret,
        ),
        (
            // Calling `leak()` marks the module's global surface mutated
            // (52bee5dd5), so `Buffer.alloc(16)` fails high to `TopSecret`
            // across the fixpoint (strictly stronger than `Secret`).
            "captured_buffer_mutated_by_random_fill_sync",
            "const key = Buffer.alloc(16); crypto.randomFillSync(key); const leak = () => { console.log(key.length); }; leak();",
            Label::TopSecret,
        ),
        (
            // When the global surface stays pristine (no guest call), `Buffer.alloc`
            // keeps `BufferObject` precision and `crypto.randomFillSync(key)`
            // propagates exact `Secret` taint into the captured `key`.
            "captured_buffer_mutated_by_random_fill_sync_pristine_surface",
            "const key = Buffer.alloc(16); crypto.randomFillSync(key); const leak = () => { console.log(key.length); };",
            Label::Secret,
        ),
        (
            "shared_array_buffer_view_sibling_mutation",
            "const ab = new ArrayBuffer(16); const view = new Uint8Array(ab); const a = () => { view[0] = secret.length; }; const b = () => { console.log(new Uint8Array(ab)[0]); }; a(); b();",
            Label::Secret,
        ),
        (
            "captured_hash_mutated_by_sibling_closure",
            "const h = crypto.createHash('sha256'); const a = () => { h.update(secret); }; const b = () => { console.log(h.digest('hex')); }; a(); b();",
            Label::TopSecret,
        ),
        (
            "uncaptured_box_property_secret_into_captured_array",
            "const box = {}; box.val = secret; const events = []; events.push(box.val); const b = () => { console.log(events[0]); }; b();",
            Label::Secret,
        ),
        (
            "uncaptured_helper_object_method_poisoning_captured_array",
            "const events = []; const helper = {}; helper.poison = (arr) => { arr.push(crypto.randomUUID()); }; helper.poison(events); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "uncaptured_fn_array_element_poisoning_captured_array",
            "const events = []; const fns = []; fns.push((arr) => { arr.push(crypto.randomUUID()); }); fns[0](events); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "root_scope_hash_mutated_by_sibling_closure",
            "const h = crypto.createHash('sha256'); const a = () => { h.update(secret); }; a(); console.log(h.digest('hex'));",
            Label::TopSecret,
        ),
        (
            "nested_inner_closure_poisoning_parameter_array",
            "const events = []; function poisonIndirect(arr) { const inner = () => { arr.push(crypto.randomUUID()); }; inner(); } poisonIndirect(events); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "helper_local_box_poisoning_parameter_array",
            "const events = []; function poisonViaBox(arr) { const box = {}; box.v = crypto.randomUUID(); arr.push(box.v); } poisonViaBox(events); const b = () => { console.log(events.length); }; b();",
            Label::TopSecret,
        ),
        (
            "helper_local_array_poisoning_parameter_array",
            "const events = []; function poisonViaArr(arr) { const tmp = []; tmp.push(crypto.randomUUID()); arr.push(tmp[0]); } poisonViaArr(events); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "prototype_pollution_poisoning_captured_array",
            "const events = []; Array.prototype.sneak = function() { this.push(crypto.randomUUID()); }; events.sneak(); const b = () => { console.log(events.length); }; b();",
            Label::Secret,
        ),
        (
            "global_this_property_secret_read_in_nested_closure",
            "globalThis.__bd_cx8gb_leak = secret; const b = () => { console.log(globalThis.__bd_cx8gb_leak); }; b();",
            Label::Secret,
        ),
        (
            "global_this_to_global_alias_into_captured_array",
            "globalThis.__bd_cx8gb_leak = secret; const events = []; events.push(global.__bd_cx8gb_leak); const b = () => { console.log(events[0]); }; b();",
            Label::Secret,
        ),
        (
            "nested_closure_global_this_write_read_via_global_into_captured_array",
            "const a = () => { globalThis.__bd_cx8gb_leak = secret; }; a(); const events = []; events.push(global.__bd_cx8gb_leak); const b = () => { console.log(events[0]); }; b();",
            Label::Secret,
        ),
        (
            "anonymous_iife_reading_global_this_secret",
            "globalThis.__bd_cx8gb_leak = secret; console.log((() => globalThis.__bd_cx8gb_leak)());",
            Label::Secret,
        ),
        (
            "anonymous_constructor_reading_global_this_secret",
            "globalThis.__bd_cx8gb_leak = secret; console.log(new (function(){ return [globalThis.__bd_cx8gb_leak]; })());",
            Label::Secret,
        ),
        (
            "factory_closure_sibling_setter_on_global_this",
            "function mk(){ let hidden = 'ok'; globalThis.__bd_cx8gb_set = (v) => { hidden = v; }; return () => hidden; } const getter = mk(); globalThis.__bd_cx8gb_set(secret); console.log(getter());",
            Label::TopSecret,
        ),
        (
            "factory_closure_sibling_setter_on_array_prototype",
            "function mk(){ let hidden = 'ok'; Array.prototype.__bd_cx8gb_set = (v) => { hidden = v; }; return () => hidden; } const getter = mk(); [].__bd_cx8gb_set(secret); console.log(getter());",
            Label::TopSecret,
        ),
        (
            "factory_closure_nested_mutator_on_array_prototype",
            "function mk(){ let hidden = 'ok'; return () => { Array.prototype.__bd_cx8gb_set = (v) => { hidden = v; }; return hidden; }; } const getter = mk(); console.log(getter());",
            Label::TopSecret,
        ),
        (
            "factory_closure_local_box_escaped_to_array_prototype",
            "function mk(){ const box = []; return () => { Array.prototype.__bd_cx8gb_box = box; return box[0]; }; } const getter = mk(); console.log(getter());",
            Label::TopSecret,
        ),
        (
            "factory_closure_local_box_push_secret_via_array_prototype",
            "function mk(){ const box = []; return () => { Array.prototype.__bd_cx8gb_box = box; return box[0]; }; } const getter = mk(); getter(); [].__bd_cx8gb_box.push(secret); console.log(getter());",
            Label::TopSecret,
        ),
    ] {
        assert_secret_denied(name, program, expected_source);
    }

    // Passing a captured array into an unbounded opaque module's method must
    // assume the external code can mutate it up to the program ceiling.
    match lower_with_goal(
        "unbounded_external_module_mutating_captured_array",
        "import m from 'node:worker_threads'; \
         const events = []; \
         m.contaminate(events); \
         const b = () => { console.log(events.length); }; \
         b();",
        ParseGoal::Module,
    ) {
        Err(LoweringPipelineError::UnauthorizedFlow {
            source_label,
            sink_clearance,
            ..
        }) => {
            assert_eq!(source_label, Label::TopSecret);
            assert_eq!(sink_clearance, Label::Internal);
        }
        other => panic!(
            "unbounded external module mutating captured array must be refused, got {other:?}"
        ),
    }
}

#[test]
fn callbacks_handed_to_engine_methods_cannot_launder_secrets_bd_zk58q() {
    // A method on a primitive or engine-closed receiver used to be treated as
    // a finite operation over its operand labels even when an argument was a
    // guest callback, so a secret thrown (or returned) by the callback left
    // the call labeled Internal. Such calls now fail high, bounded by the
    // program ceiling.
    assert_secret_denied(
        "secret_thrown_from_buffer_map_callback",
        "try { Buffer.from('x').map(v => { throw secret }) } catch (e) { console.log(e) }",
        Label::TopSecret,
    );
    assert_secret_denied(
        "secret_returned_through_replace_callback",
        "console.log('abc'.replace(/a/, () => secret));",
        Label::TopSecret,
    );
}

#[test]
fn guest_conversion_methods_cannot_launder_secrets_bd_9vouw_37() {
    // `+` and template substitutions now run a guest toString / valueOf at
    // runtime. The static gate already refuses these flows (an object whose
    // method returns a secret fails high); pin that so the runtime change
    // cannot open a laundering path through operators.
    assert_secret_denied(
        "secret_from_to_string_in_concat",
        "const o = { toString(){ return secret } }; console.log('' + o);",
        Label::Secret,
    );
    assert_secret_denied(
        "secret_from_value_of_in_sum",
        "const o = { valueOf(){ return secret } }; console.log(o + 1);",
        Label::Secret,
    );
    assert_secret_denied(
        "secret_from_to_string_in_template",
        "const o = { toString(){ return secret } }; console.log(`${o}`);",
        Label::Secret,
    );
}

#[test]
fn benign_callbacks_handed_to_engine_methods_still_lower_bd_zk58q() {
    // Without a sensitive source the program ceiling is Internal, so failing
    // these calls high costs nothing.
    for (name, source) in [
        (
            "buffer_map_callback",
            "console.log(Buffer.from('ab').map(x => x + 1).toString());",
        ),
        (
            "replace_callback",
            "console.log('abc'.replace(/a/, () => 'z'));",
        ),
        (
            "caught_error_from_buffer_map_callback",
            "try { Buffer.from('x').map(v => { throw new Error('boom') }) } catch (e) { console.log(e.message) }",
        ),
    ] {
        if let Err(error) = lower(name, source) {
            panic!("{name}: benign callback program refused at lowering: {error}");
        }
    }
}

#[test]
fn nested_bodies_use_the_authenticated_host_io_provenance_bd_9vouw_1() {
    // A network callback reading a captured server handle. With a
    // provider-internal exception contract nothing in the program exceeds
    // Internal; an unknown provider may put host state into exceptions, so
    // the same program keeps failing high. Nested bodies used to be annotated
    // as Unknown regardless of the installed provider.
    let source = "const http = require('http'); \
        const srv = http.createServer((req, res) => { res.end('ok') }); \
        srv.listen(0, '127.0.0.1', () => { \
          http.get({ host: '127.0.0.1', port: srv.address().port, path: '/' }, \
            (res) => { console.log(res.statusCode) }) });";
    let lower_under = |provenance| {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "nested_http_callback.js");
        let context = LoweringContext::new(
            "trace-bd-9vouw-1",
            "decision-bd-9vouw-1",
            "policy-bd-9vouw-1",
        )
        .with_host_io_exception_provenance(provenance);
        lower_ir0_to_ir3(&ir0, &context).map(|_| ())
    };

    if let Err(error) = lower_under(HostIoExceptionProvenance::ProviderInternal) {
        panic!("provider-internal provenance must admit the callback: {error}");
    }
    match lower_under(HostIoExceptionProvenance::Unknown) {
        Err(LoweringPipelineError::UnauthorizedFlow {
            source_label,
            sink_clearance,
            ..
        }) => {
            assert_eq!(source_label, Label::TopSecret);
            assert_eq!(sink_clearance, Label::Internal);
        }
        other => panic!("unknown provenance must keep failing high, got {other:?}"),
    }
}

#[test]
fn opaque_module_code_keeps_fail_high_top_secret_bd_9vouw_1() {
    // A loaded module runs code this IR does not contain, so the ceiling
    // stays TopSecret and unsummarized call results keep failing high. A Node
    // core module is outside the bounded-imports contract (bd-j8f7q).
    let name = "unknown_module_callee";
    match lower_with_goal(
        name,
        "import m from 'node:worker_threads'; console.log(m.compute());",
        ParseGoal::Module,
    ) {
        Err(LoweringPipelineError::UnauthorizedFlow {
            source_label,
            sink_clearance,
            ..
        }) => {
            assert_eq!(source_label, Label::TopSecret, "{name}: source label");
            assert_eq!(sink_clearance, Label::Internal, "{name}: sink clearance");
        }
        other => panic!("{name}: expected UnauthorizedFlow TopSecret -> Internal, got {other:?}"),
    }
}

/// bd-j8f7q: a local module's results reach the sink only under the
/// bounded-imports contract, which the lowered unit carries so the
/// interpreter checks the module's ceiling before running it (the refusals
/// are in tests/ifc_bounded_imports_bd_j8f7q.rs).
#[test]
fn local_module_results_lower_only_under_the_bounded_imports_contract() {
    let source = "import m from './helper.js'; console.log(m.compute());";
    let tree = CanonicalEs2020Parser
        .parse(source, ParseGoal::Module)
        .expect("parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "local_module_callee.js".to_string());
    let context = LoweringContext::new(
        "trace-bd-9vouw-1",
        "decision-bd-9vouw-1",
        "policy-bd-9vouw-1",
    );
    let output = lower_ir0_to_ir3(&ir0, &context).expect("lowered under the contract");
    assert!(
        output.ir3.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::HostCall { capability, .. }
                if capability.0 == "builtin:IfcBoundedImportsContract"
        )),
        "the unit must carry the bounded-imports contract marker"
    );
}

/// bd-9vouw.95: a WeakRef holds its target strongly, so a secret stored behind
/// one keeps its label through `deref()` and still cannot reach the console.
#[test]
fn secret_behind_a_weak_ref_cannot_reach_console() {
    let source =
        format!("{SECRET}const w = new WeakRef({{ s: secret }}); console.log(w.deref().s);");
    match lower("secret_through_weak_ref", &source) {
        Err(LoweringPipelineError::UnauthorizedFlow {
            source_label,
            sink_clearance,
            ..
        }) => {
            assert_eq!(source_label, Label::Secret);
            assert_eq!(sink_clearance, Label::Internal);
        }
        other => panic!("a secret behind a WeakRef must be refused, got {other:?}"),
    }
}

/// bd-9vouw.19: class elements named like secrets are ordinary names. The
/// keyword heuristic refused `secret = 'b'` and `#secret` (and a `token` or
/// `password` field) at lowering, because the key lowers as a string literal.
#[test]
fn class_elements_named_like_secrets_lower_and_run_bd_9vouw_19() {
    assert_eq!(
        eval_console(
            "class_elements_named_like_secrets",
            "console.log([new (class B { secret = 'b'; reveal() { return this.secret; } })().reveal(), \
             new (class A { #secret = 'a'; get() { return this.#secret; } })().get(), \
             new (class T { token = 1; password = 2; api_key = 3; credential = 4; \
             sum() { return this.token + this.password + this.api_key + this.credential; } })().sum()].join());"
        ),
        "b,a,10"
    );
}
