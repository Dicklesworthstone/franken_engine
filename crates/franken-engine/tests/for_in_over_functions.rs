//! for-in over a function enumerates its enumerable own properties.
//!
//! It failed with an internal "expected object, got function". Test262's
//! harness/propertyHelper.js runs `for (var x in obj)` in its enumerability
//! check (verifyProperty), which `name.js`/`length.js` tests of functions
//! use. A function's own properties live on its backing object, where
//! `name` and `length` are non-enumerable. Expected lines are Node
//! v22.2.0's (`node -e`).

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

/// (name, program, Node v22.2.0 output unless marked otherwise)
const CASES: &[(&str, &str, &str)] = &[
    (
        "for_in_over_functions",
        r#"function f() {} f.a = 1; f.b = 2; Object.defineProperty(f, 'hidden', { value: 3, enumerable: false }); const k = []; for (const x in f) k.push(x); class C { static s = 1; static m() {} } const c = []; for (const x in C) c.push(x); const g = []; for (const x in Math.max) g.push(x); console.log(k.join(), c.join(), g.length);"#,
        "a,b s 0",
    ),
    (
        "property_helper_is_enumerable",
        r#"function isEnumerable(obj, name) { var s = false; for (var x in obj) { if (x === name) { s = true; break; } } return s && Object.prototype.hasOwnProperty.call(obj, name) && Object.prototype.propertyIsEnumerable.call(obj, name); } function f(a, b) {} f.extra = 1; console.log(isEnumerable(f, 'name'), isEnumerable(f, 'length'), isEnumerable(Math.max, 'name'), isEnumerable(f, 'extra'));"#,
        "false false false true",
    ),
    // ES2020 13.7.5.12 step 7.a: for-in over undefined or null runs no
    // iteration; it threw "expected object, got null", which stopped
    // preact's `h(type, null)` (`for (f in t)` over null props) and every
    // `for (k in opts)` with `opts` omitted.
    (
        "for_in_over_undefined_and_null",
        r#"var n = 0; for (var k in null) n++; for (var k2 in undefined) n++; function g(o) { var ks = []; for (const k in o) ks.push(k); return ks.length; } var t = null, f, c = 0; for (f in t) c++; var c2 = 0; for (let k3 in void 0) { c2++; } console.log(n, g(null), g(undefined), g({ a: 1 }), c, f, c2);"#,
        "0 0 0 1 0 undefined 0",
    ),
    // bd-9vouw.278: `Date` and `Promise` keep their own properties on a
    // property object; for-in over them failed ("expected function with an
    // own-property object"), so verifyProperty of Promise.all / Date.now
    // could not run.
    (
        "for_in_over_date_and_promise",
        r#"var k = []; for (var x in Date) k.push(x); var p = []; for (var y in Promise) p.push(y); Promise.extra = 1; var q = []; for (var z in Promise) q.push(z); console.log(k.length, p.length, q.join(), Object.keys(Date).length, Object.keys(Promise).join(), Object.prototype.propertyIsEnumerable.call(Promise, 'all'));"#,
        "0 0 extra 0 extra false",
    ),
    // A key the body removes is not visited, whatever removed it: `pop` and
    // `shift` did not tell the loop. A key that is back, or still inherited,
    // when its turn comes is visited (after the bar). Node v26.15.1.
    (
        "for_in_while_the_body_removes_keys",
        r#"const run = (o, op) => { const s = []; for (const k in o) { s.push(k); if (s.length < 6) op(o, s.length); } return s.join(''); }; const like = { 0: 'x', 1: 'y', 2: 'z', length: 3 }; console.log(run([1, 2, 3], (a) => a.pop()), run([1, 2, 3], (a) => a.shift()), run([1, , 3], (a) => a.pop()), run([1, , 3], (a) => a.shift()), run([1, 2, 3, 4], (a) => a.splice(1, 2)), run([3, , 1], (a) => a.sort()), run(like, (a) => Array.prototype.pop.call(a)), run([1, 2, 3], (a) => { for (const j in a) if (j === '1') a.pop(); }), run({ a: 1, b: 2 }, (o) => Reflect.deleteProperty(o, 'b')), '|', run({ a: 1, b: 2, c: 3 }, (o, n) => { if (n === 1) { delete o.b; o.b = 9; } }), run({ a: 1, b: 2, c: 3 }, (o, n) => { if (n === 1) delete o.c; else if (n === 2) o.c = 9; }), run([1, 2, 3], (a) => { a.pop(); a.push(7); }), run([1, 2, 3], (a) => { a.length = 1; a[2] = 5; }), run(Object.assign(Object.create({ b: 0 }), { a: 1, b: 2 }), (o) => { delete o.b; }));"#,
        "01 01 0 0 01 0 01length 01 a | abc abc 012 02 ab",
    ),
    // bd-ddm7n, Node v26.15.1. Deleting a prototype property does not
    // notify the loop over its descendant. Check it at its turn.
    (
        "inherited_deletion",
        r#"var p = { a: 1, b: 2, c: 3 }; var o = Object.create(p); o.x = 1; var s = '';
           for (var k in o) { s += k; if (k === 'a') delete p.b; }
           console.log(s);"#,
        "xac",
    ),
    // An ordinary prototype before a Proxy loses b. The Proxy's virtual
    // key v has no heap slot and must still be visited.
    (
        "proxy_on_prototype_chain",
        r#"var proxy = new Proxy({}, {
               ownKeys() { return ['v']; },
               getOwnPropertyDescriptor(t, k) {
                   if (k !== 'v') return undefined;
                   return { enumerable: true, configurable: true };
               }
           });
           var p = Object.create(proxy); p.a = 1; p.b = 2;
           var o = Object.create(p); o.x = 1; var s = '';
           for (var k in o) { s += k; if (k === 'a') delete p.b; }
           console.log(s);"#,
        "xav",
    ),
    (
        "inherited_restoration_and_shadowing",
        r#"var parent = { b: 4, d: 5 }; var p = Object.create(parent);
           p.a = 1; p.b = 2; p.c = 3; var o = Object.create(p); var s = '';
           for (var k in o) {
               s += k;
               if (k === 'a') { delete p.b; delete p.c; p.c = 9; delete parent.d; }
           }
           console.log(s);"#,
        "abc",
    ),
    (
        "implicit_prototypes_and_indexed_keys",
        r#"function keys(o) { var s = ''; for (var k in o) s += k; return s; }
           Array.prototype.a = 1; Object.prototype.b = 2;
           console.log(keys([]), keys({}), keys(Object.create(new String('xy'))),
                       keys(Object.create(new Uint8Array(2))));"#,
        "ab b 01b 01b",
    ),
    // bd-7jare, Node v26.15.1. A function inherits through its value-level
    // prototype chain. Its own-property backing can have a different link.
    (
        "function_prototype_deletion",
        r#"const chain = Object.create({ p: 1, q: 1 }); const f = function () {}; f.own = 1;
           Object.setPrototypeOf(f, chain); let s = '';
           for (const k in f) { s += k + ' '; if (k === 'own') delete Object.getPrototypeOf(chain).p; }
           console.log(s.trim());"#,
        "own q",
    ),
    (
        "class_prototype_deletion",
        r#"class A {} A.a = 1; A.b = 2;
           class B extends A {} B.x = 3;
           let s = ''; for (const k in B) { s += k; if (k === 'x') delete A.a; }
           console.log(s);"#,
        "xb",
    ),
    (
        "proxy_target_deletion",
        r#"const t = { a: 1, b: 2 }; const o = Object.create(new Proxy(t, {})); o.x = 1; let r = '';
           for (const k in o) { r += k; if (k === 'x') delete t.b; }
           console.log(r);"#,
        "xa",
    ),
    (
        "proxy_descriptor_order",
        r#"const log = [];
           const t = { a: 1, b: 2 };
           const p = new Proxy(t, {
             ownKeys(o) { log.push("keys"); return ["a", "b"]; },
             getOwnPropertyDescriptor(o, k) { log.push("desc-" + k); return Object.getOwnPropertyDescriptor(o, k); },
             getPrototypeOf(o) { log.push("proto"); return Object.getPrototypeOf(o); },
             has(o, k) { log.push("has-" + k); return k in o; }
           });
           const o = Object.create(p); o.x = 1; log.length = 0;
           for (const k in o) { log.push("body-" + k); if (k === "x") delete t.b; }
           console.log(log.join(","));"#,
        "keys,proto,body-x,desc-a,body-a,desc-b,proto",
    ),
    (
        "proxy_break_and_throw",
        r#"const log = [];
           const p = new Proxy({ a: 1, b: 2 }, {
             getOwnPropertyDescriptor(t, k) {
               log.push(k);
               if (k === 'b') throw 7;
               for (const x in { n: 1 }) log.push(x);
               return Object.getOwnPropertyDescriptor(t, k);
             }
           });
           for (const k in p) { log.push('break'); break; }
           try { for (const k in p) log.push('loop'); } catch (e) { log.push(e); }
           console.log(log.join(','));"#,
        "a,n,break,a,n,loop,b,7",
    ),
    (
        "proxy_prototype_lookup",
        r#"const t = Object.create({b: 3, c: 4}); t.a = 1; t.b = 2;
           const p = new Proxy(t, {}); const o = Object.create(p); o.x = 0;
           let r = ''; for (const k in o) { r += k; if (k === 'x') delete t.b; }
           let s = ''; for (const k in p) s += k;
           console.log(r, s);"#,
        "xab abc",
    ),
    // A Proxy of a function or of another Proxy, Node v26.15.1.
    (
        "proxy_of_a_class",
        r#"class Top { static t = 0; } class A extends Top { static s = 1; } class B extends A { static own = 2; }
           const keys = (o) => { const k = []; for (const x in o) k.push(x); return k.join(); };
           const below = (o) => { const r = Object.create(o); r.x = 1; return r; };
           const trap = { getPrototypeOf: (t) => Reflect.getPrototypeOf(t) };
           const f = function () {}; f.a = 1; Object.setPrototypeOf(f, { p: 1 });
           for (const handler of [{}, trap]) {
             class C extends new Proxy(B, handler) { static c = 3; }
             console.log(keys(new Proxy(B, handler)), keys(below(new Proxy(B, handler))), keys(C),
                         keys(new Proxy(f, handler)), keys(new Proxy(new Proxy(B, handler), {})),
                         keys(new Proxy(Map, handler)) === '');
           }"#,
        "own,s,t x,own c,own a,p own,s,t true\nown,s,t x,own c,own a,p own,s,t true",
    ),
    (
        "proxy_of_a_class_deletion",
        r#"class P { static p = 1; static q = 2; static k = 3; } class Q extends P { static o = 0; static k = 4; }
           let r = '';
           for (const k in new Proxy(Q, { getPrototypeOf: (t) => Reflect.getPrototypeOf(t) })) {
             r += k; if (k === 'o') { delete P.p; delete Q.k; }
           }
           console.log(r);"#,
        "okq",
    ),
    (
        "proxy_of_a_proxy_order",
        r#"const log = [];
           const logged = (target, name) => new Proxy(target, new Proxy({}, { get(_, trap) {
             return (...args) => { log.push(name + trap); return Reflect[trap](...args); };
           } }));
           for (const k in logged(logged({ a: 1 }, 'in.'), 'out.')) log.push(k);
           console.log(log.join());"#,
        "out.ownKeys,in.ownKeys,in.isExtensible,in.ownKeys,in.getOwnPropertyDescriptor,out.getPrototypeOf,in.getPrototypeOf,in.isExtensible,out.getOwnPropertyDescriptor,in.getOwnPropertyDescriptor,in.getOwnPropertyDescriptor,in.isExtensible,a",
    ),
    (
        "proxy_prototype_refused",
        r#"const keys = (o) => { try { const k = []; for (const x in o) k.push(x); return k.join(); } catch (e) { return e.message; } };
           console.log(keys(new Proxy({ a: 1 }, { getPrototypeOf: () => 1 })));
           console.log(keys(new Proxy(Object.preventExtensions({ a: 1 }), { getPrototypeOf: () => ({ p: 1 }) })));
           const p = { p: 1 };
           console.log(keys(new Proxy(Object.preventExtensions(Object.create(p)), { getPrototypeOf: () => p })));"#,
        "'getPrototypeOf' on proxy: trap returned neither object nor null\n\
         'getPrototypeOf' on proxy: proxy target is non-extensible but the trap did not return its actual prototype\n\
         p",
    ),
];
fn console_output(source: &str) -> Result<String, String> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "forin.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .map_err(|error| format!("parse: {error:?}"))?;
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "forin.js"),
        &LoweringContext::new("forin-trace", "forin-decision", "forin-policy"),
    )
    .map_err(|error| format!("lower: {error:?}"))?
    .ir3;
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    let mut core = InterpreterCore::new(config, "forin");
    let result = core.execute(&module);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "memory accounting drift: {source}"
    );
    let result = result.map_err(|error| format!("{error:?}"))?;
    Ok(result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n"))
}

#[test]
fn for_in_over_functions_matches_node() {
    let mut mismatches = Vec::new();
    for (name, source, node) in CASES {
        match console_output(source) {
            Ok(output) if output == *node => {}
            other => mismatches.push(format!("{name}: node {node:?}, got {other:?}")),
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} programs differ from Node:\n{}",
        mismatches.len(),
        CASES.len(),
        mismatches.join("\n")
    );
}
