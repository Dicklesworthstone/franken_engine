//! Regression for bd-tvpjk: Object/Array/String STATIC methods unresolved via
//! member access. Their execution handlers + id-registry entries already existed
//! in dispatch_builtin_hostcall_inner, but the lowering interception only wired
//! Object.keys/values/entries + JSON.parse/stringify — so Object.assign,
//! Array.isArray, String.fromCharCode, etc. faulted ("expected function/object,
//! got undefined") because the bare `Object`/`Array`/`String` globals have no
//! eval-scope binding. Fix extends the static-member interception (cf. bd-6kkg6).
//!
//! bd-cue2u extends the same narrow surface for VALUE reads of
//! `Array.isArray`: a dedicated zero-argument factory materializes a
//! first-class builtin without creating a synthetic `Array` global or widening
//! arbitrary hostcall capabilities into guest-callable values.
use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::ir_contract::{Ir0Module, Ir1Op, Ir1PropertyKey};
use frankenengine_engine::lowering_pipeline::{
    LoweringContext, lower_ir0_to_ir1, lower_ir0_to_ir3,
};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};

fn eval(src: &str) -> String {
    let mut e = HybridRouter::default();
    match e.eval(src) {
        Ok(o) => o.value.to_string(),
        Err(err) => format!("ERR={err}"),
    }
}

#[test]
fn object_assign() {
    assert_eq!(
        eval("let o = Object.assign({}, {a:1}, {b:2}); o.a + o.b;"),
        "3"
    );
    assert_eq!(eval("Object.assign({x:1}, {x:9}).x;"), "9"); // later sources win
}

/// A function target's own properties live on its backing object, where
/// `f.x = 1` stores them; `Object.assign(fn, {...})` copied nothing (chroma
/// attaches its statics this way). A function source contributes its own
/// enumerable properties. Node v22.2.0 values.
#[test]
fn object_assign_onto_and_from_functions() {
    assert_eq!(
        eval(
            "var f = function () {}; Object.assign(f, { a: 1, b: function () { return 2; } }); \
             var g = function () {}; Object.assign(g, { x: 1 }); Object.assign(g, { y: 2 }); \
             var h = function () {}; h.k = 5; var o = Object.assign({}, h); \
             var r = Object.assign(f, {}) === f; \
             [f.a, typeof f.b, f.b(), g.x, g.y, o.k, r, Object.keys(g).join()].join(' ');"
        ),
        "1 function 2 1 2 5 true x,y"
    );
}

#[test]
fn object_is() {
    // Object.is uses the receiver-placeholder calling convention — these caught
    // a real wiring bug (slot-0 routing returned "false" for Object.is(1,1)).
    assert_eq!(eval("Object.is(1, 1);"), "true");
    assert_eq!(eval("Object.is(1, 2);"), "false");
    assert_eq!(eval("Object.is(\"x\", \"x\");"), "true");
}

/// The receiver-placeholder statics read as values too (`const eq =
/// Object.is`, a parameter default): they were undefined, so mobx's
/// `equals_ = comparer.default` (Object.is) made every observable `set`
/// throw "expected function, got undefined". Node v22.2.0 values.
#[test]
fn receiver_placeholder_statics_are_values() {
    assert_eq!(
        eval(
            "var eq = Object.is, ise = Object.isExtensible, pe = Object.preventExtensions, \
             seal = Object.seal, iss = Object.isSealed; var o = {}; var s = seal({ a: 1 }); \
             class B { constructor(e = Object.is) { this.e = e; } } \
             [eq(NaN, NaN), eq(0, -0), eq(), ise(o), pe(o) === o, ise(o), iss(s), iss(1), \
             typeof Object.is, Object.is.length, Object.is.name, \
             [1, 2].some(Object.is.bind(null, 2)), new B().e(1, 1)].join(' ');"
        ),
        "true false true true true false true true function 2 is true true"
    );
}

#[test]
fn object_is_extensible() {
    // Receiver-placeholder convention. This validates the WIRING: a fresh object
    // literal is extensible. (Note: the engine's Object.freeze does not yet mark
    // the object non-extensible, so `isExtensible` of a frozen object still
    // reports true — that is a separate handler-semantics gap, not a wiring bug;
    // tracked under bd-tvpjk's comments.)
    assert_eq!(eval("Object.isExtensible({});"), "true");
}

#[test]
fn object_get_own_property_names() {
    // Another slot-0 static, confirming the wiring delivers the receiver object
    // at slot 0.
    assert_eq!(eval("Object.getOwnPropertyNames({a:1,b:2}).length;"), "2");
}

#[test]
fn object_freeze_and_is_frozen() {
    assert_eq!(
        eval("let o = {a:1}; Object.freeze(o); Object.isFrozen(o);"),
        "true"
    );
    assert_eq!(eval("Object.isFrozen({});"), "false");
}

#[test]
fn object_create_and_keys() {
    // Object.create(null) yields an object with no inherited keys.
    assert_eq!(
        eval("Object.keys(Object.assign(Object.create(null), {a:1,b:2})).length;"),
        "2"
    );
}

#[test]
fn array_is_array() {
    assert_eq!(eval("Array.isArray([1,2,3]);"), "true");
    assert_eq!(eval("Array.isArray({});"), "false");
    assert_eq!(eval("Array.isArray(5);"), "false");
}

#[test]
fn array_is_array_member_reads_are_first_class() {
    assert_eq!(
        eval("let predicate = Array.isArray; predicate([1,2,3]);"),
        "true"
    );
    assert_eq!(
        eval("let predicate = Array[\"isArray\"]; predicate({0:1});"),
        "false"
    );
    assert_eq!(eval("typeof Array.isArray;"), "function");
    assert_eq!(eval("Array.isArray === Array.isArray;"), "true");
    assert_eq!(eval("Array.isArray === Array[\"isArray\"];"), "true");
    assert_eq!(eval("Array[\"isArray\"]([]);"), "true");
    assert_eq!(eval("Array.isArray();"), "false");
    assert_eq!(eval("let predicate = Array.isArray; predicate();"), "false");
}

#[test]
fn callable_only_builtin_values_reject_construction() {
    assert_eq!(
        eval(
            "var caught = ''; try { new (Array.isArray)([]); } catch (e) { caught = e.name; } caught;"
        ),
        "TypeError"
    );
    for (source, callee) in [
        ("new (Array.isArray)([]);", "Array.isArray"),
        (
            "let predicate = Array.isArray; new predicate([]);",
            "predicate",
        ),
        ("new (console.log)();", "console.log"),
        ("new (Promise.resolve)();", "Promise.resolve"),
    ] {
        let result = eval(source);
        assert!(
            result.contains(&format!("TypeError: {callee} is not a constructor")),
            "{source}: {result}"
        );
    }
}

#[test]
fn function_builtin_remains_constructible() {
    assert_eq!(eval("typeof new Function('return 1;');"), "function");
}

#[test]
fn array_is_array_value_works_as_array_callback() {
    assert_eq!(eval("[[1], [2,3], []].every(Array.isArray);"), "true");
    assert_eq!(eval("[[1], {0:2}, []].every(Array.isArray);"), "false");
    assert_eq!(eval("[{}, [1]].some(Array.isArray);"), "true");
    assert_eq!(
        eval("(function (predicate) { return predicate([1]); })(Array.isArray);"),
        "true"
    );
}

#[test]
fn array_is_array_value_respects_lexical_shadowing() {
    assert_eq!(
        eval(
            "let Array = {isArray: function(value) { return value === 42; }}; \
             let predicate = Array.isArray; predicate(42);"
        ),
        "true"
    );
    assert_eq!(
        eval(
            "(function(Array) { let predicate = Array.isArray; return predicate(42); }) \
             ({isArray: function(value) { return value === 42; }});"
        ),
        "true"
    );
    assert_eq!(
        eval(
            "let Array = {isArray: function(value) { return value === 42; }}; \
             let outer = function() { \
               return function() { let predicate = Array.isArray; return predicate(42); }; \
             }; outer()();"
        ),
        "true"
    );
}

#[test]
fn array_is_array_factory_lowering_is_narrow() {
    fn collect_ops<'a>(ops: &'a [Ir1Op], out: &mut Vec<&'a Ir1Op>) {
        for op in ops {
            out.push(op);
            match op {
                Ir1Op::DeclareFunction { body_ops, .. }
                | Ir1Op::CreateFunction { body_ops, .. } => collect_ops(body_ops, out),
                _ => {}
            }
        }
    }

    // bd-9vouw.366 (2a427674d) / bd-9vouw.507: `Array` is a mutable standard
    // builtin receiver, so both value reads (`Array.isArray`, `Array["isArray"]`)
    // and direct calls (`Array.isArray([])`, `Array["isArray"]([])`) resolve via
    // runtime `LoadName("Array")` + `GetProperty` (`Static("isArray")` for dot
    // access, `Dynamic` for computed `["isArray"]`) (+ `CallMethod`) rather
    // than static `builtin:ArrayIsArray*` hostcalls, while lexical shadowing
    // stays bound locally.
    let source = "let first = Array.isArray; let second = Array[\"isArray\"]; \
                  Array.isArray([]); Array[\"isArray\"]([]); first === second;";
    let lower = || {
        let tree = CanonicalEs2020Parser
            .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
            .expect("source should parse");
        let ir0 = Ir0Module::from_syntax_tree(tree, "bd-cue2u-array-is-array-factory.js");
        let context =
            LoweringContext::new("bd-cue2u-trace", "bd-cue2u-decision", "bd-cue2u-policy");
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("source should lower to IR1")
            .module;
        let lowered = lower_ir0_to_ir3(&ir0, &context).expect("source should lower to IR3");
        (ir1, lowered)
    };

    let (ir1, first) = lower();
    let (_, second) = lower();
    let mut ops = Vec::new();
    collect_ops(&ir1.ops, &mut ops);
    assert_eq!(
        ops.iter()
            .filter(|op| matches!(op, Ir1Op::LoadName { name, .. } if name == "Array"))
            .count(),
        4,
        "all four unshadowed Array.isArray reads/calls must load global Array"
    );
    assert_eq!(
        ops.iter()
            .filter(|op| matches!(
                op,
                Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Static(key)
                } if key.as_str() == Some("isArray")
            ))
            .count(),
        2,
        "both dot Array.isArray accesses must look up static key \"isArray\" at call time"
    );
    assert_eq!(
        ops.iter()
            .filter(|op| matches!(
                op,
                Ir1Op::GetProperty {
                    key: Ir1PropertyKey::Dynamic
                }
            ))
            .count(),
        2,
        "both computed Array[\"isArray\"] accesses must look up dynamically at call time"
    );
    assert_eq!(
        ops.iter()
            .filter(|op| matches!(op, Ir1Op::CallMethod { arg_count: 1 }))
            .count(),
        2,
        "both direct Array.isArray([]) calls must dispatch via CallMethod"
    );
    assert!(
        !ops.iter().any(|op| matches!(
            op,
            Ir1Op::HostCall { capability, .. }
                if capability == "hostcall.invoke"
                    || capability == "builtin:ArrayIsArrayFunction"
                    || capability == "builtin:ArrayIsArray"
        )),
        "mutable Array.isArray lowering must not emit ambient hostcall.invoke or rigid static hostcalls"
    );
    assert_eq!(
        first.ir3.required_capabilities, second.ir3.required_capabilities,
        "capability accounting must be deterministic"
    );

    let shadowed = "let Array = {isArray: function(value) { return value; }}; \
                    let predicate = Array.isArray; predicate(true);";
    let tree = CanonicalEs2020Parser
        .parse_with_options(shadowed, ParseGoal::Script, &ParserOptions::default())
        .expect("shadowing source should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "bd-cue2u-array-shadow.js");
    let ir1 = lower_ir0_to_ir1(&ir0)
        .expect("shadowing source should lower")
        .module;
    let mut shadowed_ops = Vec::new();
    collect_ops(&ir1.ops, &mut shadowed_ops);
    assert!(
        !shadowed_ops
            .iter()
            .any(|op| matches!(op, Ir1Op::LoadName { name, .. } if name == "Array")),
        "a lexical Array binding must never resolve via global LoadName(\"Array\")"
    );
    assert!(!shadowed_ops.iter().any(|op| matches!(
        op,
        Ir1Op::HostCall { capability, .. } if capability == "builtin:ArrayIsArrayFunction"
    )));

    let unrelated = "let key = \"isArray\"; let dynamic = Array[key]; \
                     let other = Array.from; dynamic === other;";
    let tree = CanonicalEs2020Parser
        .parse_with_options(unrelated, ParseGoal::Script, &ParserOptions::default())
        .expect("unrelated member source should parse");
    let ir0 = Ir0Module::from_syntax_tree(tree, "bd-cue2u-array-unrelated-members.js");
    let ir1 = lower_ir0_to_ir1(&ir0)
        .expect("unrelated member source should lower")
        .module;
    let mut unrelated_ops = Vec::new();
    collect_ops(&ir1.ops, &mut unrelated_ops);
    assert!(
        unrelated_ops.iter().any(|op| matches!(
            op,
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic
            }
        )),
        "dynamic Array[key] must retain Dynamic property lookup"
    );
    assert!(
        !unrelated_ops.iter().any(|op| matches!(
            op,
            Ir1Op::HostCall { capability, .. } if capability == "builtin:ArrayIsArrayFunction"
        )),
        "dynamic and unrelated member reads must not use the narrow factory"
    );
}

#[test]
fn array_from() {
    assert_eq!(eval("Array.from([1,2,3]).length;"), "3");
    assert_eq!(eval("Array.from([1,2,3], x => x * 2)[2];"), "6");
}

#[test]
fn string_from_char_code() {
    assert_eq!(eval("String.fromCharCode(65);"), "A");
    assert_eq!(eval("String.fromCharCode(72, 105);"), "Hi");
}

#[test]
fn string_from_code_point_invalid_values_throw_range_error_bd_xulus() {
    assert_eq!(eval("String.fromCodePoint(65, 66);"), "AB");

    for source in [
        "String.fromCodePoint(65, 0x110000);",
        "String.fromCodePoint(-1);",
        "String.fromCodePoint(1.5);",
        "String.fromCodePoint(undefined);",
    ] {
        let out = eval(source);
        assert!(
            out.contains("range error") && out.contains("String.fromCodePoint"),
            "{source} should throw RangeError instead of returning a partial string, got {out:?}"
        );
    }
}

#[test]
fn math_and_string_builtins_use_modular_float_coercion() {
    // ECMA `Math.imul`/`Math.clz32`/`String.fromCharCode` apply modular
    // ToInt32/ToUint32/ToUint16 to their operands. Rust's `f64 as i32`/`as u32`
    // *saturates*, so before the fix any float operand outside the 32-bit range
    // clamped instead of wrapping. These cases all exercise the float branch.

    // Math.imul: ToUint32(2**31)=2147483648 -> int32 -2147483648; *2 wraps to 0
    // (saturating gave i32::MAX*2 wrapping = -2).
    assert_eq!(eval("Math.imul(2147483648.5, 2);"), "0");

    // Math.clz32: ToUint32(2**32)=0 -> clz32(0)=32 (saturating gave clz32(MAX)=0).
    assert_eq!(eval("Math.clz32(4294967296.5);"), "32");
    // Math.clz32(-1.5): ToUint32=0xFFFFFFFF -> clz32=0 (saturating gave 0->32).
    assert_eq!(eval("Math.clz32(-1.5);"), "0");

    // String.fromCharCode: ToUint16(-1.5)=0xFFFF (saturating gave 0x0000).
    assert_eq!(eval("String.fromCharCode(-1.5).charCodeAt(0);"), "65535");
}

#[test]
fn static_globals_are_shadowable() {
    // A user binding named `Object` must NOT be reinterpreted as the global.
    assert_eq!(
        eval("let Object = { assign: () => 42 }; Object.assign({}, {});"),
        "42"
    );
}

#[test]
fn statics_compose_in_expressions() {
    assert_eq!(eval("Array.isArray([1]) && Object.is(2, 2);"), "true");
}
