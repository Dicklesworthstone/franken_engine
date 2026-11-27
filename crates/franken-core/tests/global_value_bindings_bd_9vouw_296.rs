#![forbid(unsafe_code)]

//! Immutable global value names must resolve as identifiers before folding.
//! Exercise the public parser/lowering/runtime path in both core profiles.

use std::collections::BTreeSet;

use frankenengine_core::ast::{Expression, ParseGoal, Statement};
use frankenengine_core::baseline_interpreter::{
    InterpreterConfig, InterpreterError, QuickJsLane, V8Lane, Value,
};
use frankenengine_core::capability::RuntimeCapability;
use frankenengine_core::ir_contract::Ir0Module;
use frankenengine_core::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_core::parser::{CanonicalEs2020Parser, Es2020Parser};

fn execute_both(source: &str) -> [Result<Value, InterpreterError>; 2] {
    let tree = CanonicalEs2020Parser
        .parse(source, ParseGoal::Script)
        .unwrap_or_else(|error| panic!("parse {source:?}: {error:?}"));
    let ir0 = Ir0Module::from_syntax_tree(tree, "global-value-bindings");
    let context = LoweringContext::new("globals-trace", "globals-decision", "globals-policy");
    let module = lower_ir0_to_ir3(&ir0, &context)
        .unwrap_or_else(|error| panic!("lower {source:?}: {error:?}"))
        .ir3;
    let grants = BTreeSet::from([
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
    ]);
    let mut quickjs = InterpreterConfig::quickjs_defaults();
    quickjs.granted_capabilities = grants.clone();
    let mut v8 = InterpreterConfig::v8_defaults();
    v8.granted_capabilities = grants;
    [
        QuickJsLane::with_config(quickjs)
            .execute(&module, "globals-trace")
            .map(|result| result.value),
        V8Lane::with_config(v8)
            .execute(&module, "globals-trace")
            .map(|result| result.value),
    ]
}

fn assert_value(source: &str, expected: Value) {
    for (lane, result) in execute_both(source).into_iter().enumerate() {
        assert_eq!(
            result.unwrap_or_else(|error| panic!("lane {lane}, {source:?}: {error:?}")),
            expected,
            "lane {lane}, {source:?}"
        );
    }
}

#[test]
fn unshadowed_global_values_keep_their_numeric_and_undefined_semantics() {
    for source in [
        "undefined === void 0;",
        "NaN !== NaN;",
        "Infinity === 1 / 0;",
        "-Infinity === -1 / 0;",
        "typeof undefined === 'undefined' && typeof NaN === 'number' && typeof Infinity === 'number';",
        "(function () { return Infinity === 1 / 0 && NaN !== NaN && undefined === void 0; })();",
        "(function (x = Infinity, y = NaN, z = undefined) { return x === 1 / 0 && y !== y && z === void 0; })();",
        r"undef\u0069ned === void 0 && N\u0061N !== NaN && Inf\u0069nity === Infinity;",
        "delete undefined === false && delete NaN === false && delete Infinity === false;",
    ] {
        assert_value(source, Value::Bool(true));
    }
}

#[test]
fn parameters_and_local_declarations_shadow_all_three_names() {
    for source in [
        "(function (undefined, NaN, Infinity) { return undefined + NaN + Infinity; })(2, 3, 5);",
        "(function () { var undefined = 2; var NaN = 3; var Infinity = 5; return undefined + NaN + Infinity; })();",
        "(function () { let undefined = 2; const NaN = 3; let Infinity = 5; return undefined + NaN + Infinity; })();",
        "((undefined, NaN, Infinity) => undefined + NaN + Infinity)(2, 3, 5);",
        r"(function (undef\u0069ned, N\u0061N, Inf\u0069nity) { return undefined + NaN + Infinity; })(2, 3, 5);",
    ] {
        assert_value(source, Value::Int(10));
    }
}

#[test]
fn closures_preserve_outer_binding_identity_and_live_updates() {
    for source in [
        "(function (undefined) { function read() { return undefined; } undefined = 7; return read(); })(2);",
        "(function (NaN) { return function () { return () => NaN; }; })(7)()();",
        "(function (Infinity) { return { read() { return Infinity; } }; })(7).read();",
        "(function () { let undefined = 2; function read() { return undefined; } undefined = 7; return read(); })();",
        "(function () { let Infinity = 2; const read = () => Infinity; Infinity = 7; return read(); })();",
        "(function () { let NaN = 7; class C { read() { return NaN; } } return new C().read(); })();",
    ] {
        assert_value(source, Value::Int(7));
    }
}

#[test]
fn default_parameter_resolution_does_not_capture_body_declarations() {
    assert_value(
        "(function () { let Infinity = 7; function f(value = Infinity) { let Infinity = 2; return value; } return f(); })();",
        Value::Int(7),
    );
    assert_value(
        "(function (undefined = 2, NaN = undefined + 1, Infinity = NaN + 4) { return Infinity; })();",
        Value::Int(7),
    );
    assert_value(
        "(function (x = undefined) { var undefined = 7; return x === void 0; })();",
        Value::Bool(true),
    );
}

#[test]
fn writes_and_updates_target_shadowing_bindings() {
    assert_value(
        "(function (undefined, NaN, Infinity) { undefined += 2; var old = NaN++; ++Infinity; return undefined === 4 && old === 3 && NaN === 4 && Infinity === 6; })(2, 3, 5);",
        Value::Bool(true),
    );
    assert_value(
        "(function (undefined) { var read = () => undefined; undefined++; return read(); })(6);",
        Value::Int(7),
    );
}

#[test]
fn block_scope_and_hoisted_var_resolution_precede_global_folding() {
    assert_value(
        "let result = 0; { let undefined = 2; let NaN = 3; let Infinity = 5; result = undefined + NaN + Infinity; } result === 10 && undefined === void 0 && NaN !== NaN && Infinity === 1 / 0;",
        Value::Bool(true),
    );
    assert_value(
        "(function () { var before = Infinity; if (false) { var Infinity = 3; } return before === void 0; })();",
        Value::Bool(true),
    );
}

#[test]
fn parameter_temporal_dead_zone_is_not_folded_to_a_global_value() {
    for name in ["undefined", "NaN", "Infinity"] {
        let source = format!(
            "let caught = false; \
             try {{ (function (x = {name}, {name} = 7) {{ return x; }})(); }} \
             catch (error) {{ caught = error.name === 'ReferenceError' \
                 && error.message === \"Cannot access '{name}' before initialization\"; }} \
             caught;"
        );
        assert_value(&source, Value::Bool(true));
    }
}

#[test]
fn assignments_and_updates_parse_as_identifier_references() {
    for source in ["undefined = 7;", "NaN += 1;", "Infinity++;", "--undefined;"] {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .expect("global property names are valid assignment references");
        let Statement::Expression(statement) = &tree.body[0] else {
            panic!("expected an expression statement");
        };
        let reference = match &statement.expression {
            Expression::Assignment { left, .. } => left,
            Expression::Update { argument, .. } => argument,
            other => panic!("expected assignment or update, got {other:?}"),
        };
        assert!(matches!(reference.as_ref(), Expression::Identifier(_)));
    }

    // Sloppy writes ignore the mutation, evaluate to the assigned/computed
    // value, and leave all three immutable globals intact.
    assert_value(
        "let r1 = (undefined = 7); \
         let r2 = (NaN += 1); \
         let r3 = (undefined += 'x'); \
         let r4 = Infinity++; \
         let r5 = --undefined; \
         r1 === 7 && r2 !== r2 && r3 === 'undefinedx' && r4 === 1 / 0 && r5 !== r5 \
         && undefined === void 0 && NaN !== NaN && Infinity === 1 / 0;",
        Value::Bool(true),
    );

    // Logical assignments respect short-circuiting and side effects.
    assert_value(
        "let side = 0; \
         let a = (undefined &&= (side += 1, 7)); \
         let b = (NaN &&= (side += 10, 7)); \
         let c = (Infinity ||= (side += 100, 7)); \
         let d = (NaN ??= (side += 1000, 7)); \
         let e = (Infinity ??= (side += 10000, 7)); \
         let f = (undefined ||= (side += 2, 7)); \
         let g = (undefined ??= (side += 4, 8)); \
         let h = (Infinity &&= (side += 8, 9)); \
         side === 14 && a === void 0 && b !== b && c === 1 / 0 && d !== d && e === 1 / 0 \
         && f === 7 && g === 8 && h === 9 \
         && undefined === void 0 && NaN !== NaN && Infinity === 1 / 0;",
        Value::Bool(true),
    );

    // Strict writes evaluate the RHS first and then throw a catchable
    // TypeError, while short-circuiting logical assignments neither run RHS
    // nor throw.
    assert_value(
        "(function () { \
            'use strict'; \
            let ran = 0; \
            let ok = true; \
            try { undefined = (ran += 1, 7); ok = false; } catch (e) { ok = ok && e.name === 'TypeError' && ran === 1; } \
            try { NaN += (ran += 2, 1); ok = false; } catch (e) { ok = ok && e.name === 'TypeError' && ran === 3; } \
            try { Infinity++; ok = false; } catch (e) { ok = ok && e.name === 'TypeError'; } \
            try { --undefined; ok = false; } catch (e) { ok = ok && e.name === 'TypeError'; } \
            try { Infinity &&= (ran += 4, 9); ok = false; } catch (e) { ok = ok && e.name === 'TypeError' && ran === 7; } \
            let s1 = (undefined &&= (ran += 100, 1)); \
            let s2 = (NaN ??= (ran += 100, 2)); \
            let s3 = (Infinity ||= (ran += 100, 3)); \
            return ok && ran === 7 && s1 === void 0 && s2 !== s2 && s3 === 1 / 0 \
                && undefined === void 0 && NaN !== NaN && Infinity === 1 / 0; \
        })();",
        Value::Bool(true),
    );

    // Script-level `var` declarations of immutable globals bind to the
    // non-writable global property rather than shadowing it (ES2020 §15.1.8).
    assert_value(
        "let side = 0; \
         var NaN = (side += 1, 1); \
         var undefined = (side += 2, 2); \
         var Infinity = (side += 4, 3); \
         if (true) { var NaN = (side += 8, 4); } \
         side === 15 && NaN !== NaN && undefined === void 0 && Infinity === 1 / 0;",
        Value::Bool(true),
    );
    assert_value(
        "'use strict'; \
         var NaN; var undefined; var Infinity; \
         let ran = 0; \
         let caught = false; \
         try { var NaN = (ran += 1, 7); } catch (e) { caught = e.name === 'TypeError' && ran === 1; } \
         caught && NaN !== NaN && undefined === void 0 && Infinity === 1 / 0;",
        Value::Bool(true),
    );

    // Script-level `for-in` and `for-of` loops with `var` or bare identifier
    // targets write to the non-writable global property instead of shadowing it.
    assert_value(
        "let count = 0; \
         for (var NaN in { a: 1, b: 2 }) { count += 1; } \
         for (undefined in { c: 3 }) { count += 10; } \
         for (var Infinity of [1, 2]) { count += 100; } \
         for (NaN of [3]) { count += 1000; } \
         count === 1212 && NaN !== NaN && undefined === void 0 && Infinity === 1 / 0;",
        Value::Bool(true),
    );
    assert_value(
        "'use strict'; \
         let ok = true; \
         for (var NaN in {}) { ok = false; } \
         for (var undefined of []) { ok = false; } \
         let caughtIn = false; \
         try { for (var NaN in { a: 1 }) { ok = false; } } catch (e) { caughtIn = e.name === 'TypeError'; } \
         let closed = false; \
         let iterable = { \
             [Symbol.iterator]() { \
                 let done = false; \
                 return { \
                     next() { if (done) return { done: true }; done = true; return { value: 1, done: false }; }, \
                     return() { closed = true; return { done: true }; } \
                 }; \
             } \
         }; \
         let caughtOf = false; \
         try { for (var Infinity of iterable) { ok = false; } } catch (e) { caughtOf = e.name === 'TypeError'; } \
         ok && caughtIn && caughtOf && closed && NaN !== NaN && undefined === void 0 && Infinity === 1 / 0;",
        Value::Bool(true),
    );
    assert_value(
        "(function () { \
             for (var NaN in { x: 1 }) {} \
             for (var Infinity of [42]) {} \
             return NaN === 'x' && Infinity === 42; \
         })() && NaN !== NaN && Infinity === 1 / 0;",
        Value::Bool(true),
    );
}
