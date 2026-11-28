#![forbid(unsafe_code)]

//! ES2022 15.7.1 / 15.2.1.1 (bd-9vouw.99): only a derived class's
//! constructor, and the arrows inside it, may call `super(...)`. Methods,
//! accessors, static and private methods, a base class's constructor,
//! ordinary functions, object methods and scripts reject it at parse time.
//! Node v22.2.0 rejects each negative program below with a SyntaxError and
//! prints the value of each positive one.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

use frankenengine_engine::HybridRouter;

fn eval(source: &str) -> Result<String, String> {
    HybridRouter::default()
        .eval(source)
        .map(|outcome| outcome.value)
        .map_err(|error| format!("{error:?}"))
}

#[test]
fn super_calls_outside_derived_constructors_are_early_errors() {
    for source in [
        "class C extends Function { m() { super(); } }",
        "class C extends Function { static m() { super(); } }",
        "class C extends Function { #m() { super(); } }",
        "class C extends Function { async m() { super(); } }",
        "class C extends Function { *g() { super(); } }",
        "class C extends Function { get x() { super(); return 1; } }",
        "class C { constructor() { super(); } }",
        "function f() { super(); }",
        "({ m() { super(); } });",
        "class C extends Object { constructor() { function inner() { super(); } super(); } }",
        "super();",
        "const f = () => super();",
    ] {
        let error = eval(source).expect_err(source);
        assert!(
            error.contains("'super' keyword unexpected here"),
            "`{source}`: {error}"
        );
    }
}

/// A derived constructor calls super() directly or from a nested block; a
/// derived class nested in a method has its own constructor; a derived class
/// with fields and no constructor gets the implicit one.
#[test]
fn super_calls_in_derived_constructors_still_run() {
    for (source, node) in [
        (
            "class B { constructor(x) { this.x = x; } } class C extends B { constructor() { super(5); } } new C().x;",
            "5",
        ),
        (
            "class A { m() { class D extends Object { constructor() { super(); this.v = 1; } } return new D().v; } } new A().m();",
            "1",
        ),
        (
            "class B { constructor() { this.y = 0; } } class D extends B { y = 2; } new D().y;",
            "2",
        ),
        (
            "class B { constructor() { this.z = 3; } } const E = class extends B { constructor() { if (true) { super(); } } }; new E().z;",
            "3",
        ),
    ] {
        assert_eq!(eval(source).as_deref(), Ok(node), "{source}");
    }
}

/// ES2020 GetThisEnvironment / BindThisValue (bd-9vouw.178): `super(...)`
/// inside an arrow function created within a derived constructor initializes
/// that derived constructor's shared `this` binding, runs its instance fields,
/// and updates every subsequent `this` and `super.prop` read in both the
/// constructor and its captured arrows. Every case below is pinned against
/// live Node v26.3.0 output.
#[test]
fn super_from_an_arrow_in_a_derived_constructor_matches_node_bd_9vouw_178() {
    for (source, node) in [
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const f = () => super(7); f(); } } \
             new C().x;",
            "7",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { (() => { super(8); })(); this.y = this.x + 1; } } \
             const c = new C(); c.x + ' ' + c.y;",
            "8 9",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { \
               constructor() { \
                 const g = () => this; \
                 let err = 'none'; \
                 try { g(); } catch (e) { err = e.name; } \
                 (() => super(9))(); \
                 this.tag = err + ':' + g().x + ':' + (g() === this); \
               } \
             } \
             new C().tag;",
            "ReferenceError:9:true",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const f = () => () => super(11); f()(); } } \
             new C().x;",
            "11",
        ),
        (
            "class B { constructor(a, b) { this.sum = a + b; } } \
             class C extends B { constructor(...a) { (() => super(...a))(); } } \
             new C(3, 4).sum;",
            "7",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { y = this.x * 2; constructor() { (() => super(6))(); } } \
             const c = new C(); c.x + ':' + c.y;",
            "6:12",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { \
               constructor() { \
                 const f = () => super(1); \
                 f(); \
                 try { f(); } catch (e) { this.err = e.name; } \
               } \
             } \
             new C().err;",
            "ReferenceError",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             let cap; \
             class D extends B { constructor() { cap(); super(99); } } \
             class C extends B { \
               constructor() { \
                 cap = () => super(7); \
                 const d = new D(); \
                 this.out = this.x + ':' + d.x; \
               } \
             } \
             new C().out;",
            "7:99",
        ),
        (
            "class B { constructor(x) { this.x = x; } greet() { return 'hi:' + this.x; } } \
             class C extends B { \
               constructor() { \
                 const f = () => { super(5); return super.greet(); }; \
                 const g = f(); \
                 this.g = g; \
               } \
             } \
             new C().g;",
            "hi:5",
        ),
        (
            "class B { constructor(x) { this.x = x; } greet() { return this.x * 3; } } \
             class C extends B { \
               constructor() { \
                 const g = () => super.greet(); \
                 (() => super(7))(); \
                 this.res = g(); \
               } \
             } \
             new C().res;",
            "21",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             let f; \
             class C extends B { \
               constructor() { \
                 f = (doSuper) => doSuper ? super(1) : this.x; \
                 (() => super(42))(); \
               } \
             } \
             const c = new C(); \
             let eName = 'none'; \
             try { f(true); } catch (e) { eName = e.name; } \
             f(false) + ':' + eName;",
            "42:ReferenceError",
        ),
        (
            "class B { constructor(cb) { if (cb) cb(); } } \
             class C extends B { constructor() { const f = () => super(); super(f); } } \
             let res = 'ok'; try { new C(); } catch (e) { res = e.name; } res;",
            "ReferenceError",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const r = (() => super(12))(); this.same = (r === this); } } \
             new C().same;",
            "true",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const f = () => super(3); return { custom: f().x }; } } \
             new C().custom;",
            "3",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { [15].forEach(v => super(v)); } } \
             new C().x;",
            "15",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const f = (v) => super(v); f.call(null, 21); } } \
             new C().x;",
            "21",
        ),
        (
            "class B {} \
             class C extends B { constructor() { const f = () => 1; f(); } } \
             let res = 'ok'; try { new C(); } catch (e) { res = e.name; } res;",
            "ReferenceError",
        ),
        (
            "class MyErr extends Error { constructor(m) { (() => super(m))(); } } \
             const e = new MyErr('boom'); e.message + ':' + (e instanceof Error) + ':' + (e instanceof MyErr);",
            "boom:true:true",
        ),
        (
            "class B { constructor(x) { if (x === 0) throw new Error('zero'); this.x = x; } } \
             class C extends B { constructor() { try { (() => super(0))(); } catch (e) { (() => super(10))(); } } } \
             new C().x;",
            "10",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor() { const f = ((v) => super(v)).bind(null, 13); f(); } } \
             new C().x;",
            "13",
        ),
        (
            "class A { constructor(x) { this.a = x; } } \
             class B extends A { b = this.a + 1; constructor(x) { (() => super(x * 2))(); } } \
             class C extends B { c = this.b + 10; constructor(x) { (() => super(x + 1))(); } } \
             const inst = new C(4); inst.a + ':' + inst.b + ':' + inst.c + ':' + (inst instanceof A) + ':' + (inst instanceof B) + ':' + (inst instanceof C);",
            "10:11:21:true:true:true",
        ),
        (
            "class B { constructor(x) { this.x = x; } } \
             class C extends B { constructor(x) { const f = () => super(x); f(); this.get = () => this.x; } } \
             let sum = 0; \
             for (let i = 0; i < 40; i++) { sum += new C(i).get(); } \
             sum;",
            "780",
        ),
    ] {
        assert_eq!(eval(source).as_deref(), Ok(node), "{source}");
    }
}
