//! Regression coverage for bd-8xxcl: spread arguments in a `new` expression
//! (`new F(...xs)`) were not expanded — a `SpreadElement` at expression level
//! evaluates only to the inner value, so the plain `Construct` path passed the
//! array as a single positional argument. The New lowering arm now detects a
//! spread argument and desugars to `builtin:ReflectConstruct(target, argsArray)`
//! (mirroring the call-spread `ReflectApply` desugar, bd-hsv77), expanding the
//! iterable across the constructor's parameters.
//!
//! NOTE on ordering: a separate pre-existing bug (bd-jr2be) clobbers a
//! `function`/`class` declaration's binding when a `let`/`const` is declared
//! AFTER it (the declaration's value lives in reg0 and the later binding's init
//! overwrites it) — that breaks *any* later use of the name (plain calls too,
//! not just `new`/spread). To exercise the spread feature in isolation, the
//! variable-spread cases below declare the array BEFORE the constructor (or use
//! inline-array spreads), which is unaffected by bd-jr2be.

use frankenengine_engine::HybridRouter;

fn eval(src: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(src) {
        Ok(outcome) => outcome.value.to_string(),
        Err(err) => format!("ERR={err}"),
    }
}

#[test]
fn new_with_spread_passes_positional_arguments_to_builtins() {
    let src = r#"
        const word=new Uint8Array(...[[1,2,3]]);
        const buffer=new ArrayBuffer(...[9]);
        const view=new DataView(...[buffer,2],...[4]);
        const map=new Map(...[[["ok",7]]]);
        const err=new Error(...["e",{cause:42}]);
        const re=new RegExp(...['a','i']);
        const url=new URL(...["/p","https://example.org/a"]);
        const p=new Proxy(...[{x:4},{}]);
        [word.join(','),buffer.byteLength,view.byteOffset,view.byteLength,map.get("ok"),
         err.message,err.cause,re.test('A'),url.pathname,p.x].join(":");
    "#;
    assert_eq!(eval(src), "1,2,3:9:2:4:7:e:42:true:/p:4");
}

#[test]
fn new_with_spread_captures_the_target_before_evaluating_and_iterating_arguments() {
    let src = r#"
        const log=[], M=Map;
        const args={ [Symbol.iterator](){
            log.push('iterator');
            globalThis.Map=function(){this.x='new'};
            return [[[1,2]]].values()
        }};
        const m=new Map(...args);
        [m instanceof M, m.get(1), new Map(...[]).x,log.join(',')].join(':');
    "#;
    assert_eq!(eval(src), "true:2:new:iterator");
    let src = r#"
        var seen=[]; var Native=Uint8Array;
        Object.defineProperty(globalThis,'Uint8Array',{
            get:function(){seen.push('target');return Native},configurable:true
        });
        function xs(){seen.push('args');return [[40,2]]}
        var value=new Uint8Array(...xs());
        seen.join('/') + ':' + (value[0]+value[1]);
    "#;
    assert_eq!(eval(src), "target/args:42");
    let src = r#"
        const trace=[];
        const xs={ [Symbol.iterator](){trace.push("iter");throw 9}};
        try {new DataView(...xs,trace.push("late"))}catch(e){trace.push(e)}
        trace.join(",");
    "#;
    assert_eq!(eval(src), "iter,9");
}

#[test]
fn new_with_wide_arguments_uses_the_same_live_target() {
    let args = (0..65).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let src = format!(
        "globalThis.Set=function(){{this.n=arguments.length;this.last=arguments[64]}}; \
        var p=new Set({args}); p.n+':'+p.last;"
    );
    assert_eq!(eval(&src), "65:64");
}

#[test]
fn new_with_variable_spread_expands_into_params() {
    // Array declared before the function decl (collision-free per bd-jr2be).
    assert_eq!(
        eval("let xs = [2, 3]; function F(a, b) { this.s = a + b; } new F(...xs).s;"),
        "5"
    );
}

#[test]
fn new_with_inline_pure_spread() {
    assert_eq!(
        eval("function F(a, b) { this.s = a + b; } new F(...[2, 3]).s;"),
        "5"
    );
}

#[test]
fn new_with_leading_fixed_args_then_inline_spread() {
    assert_eq!(
        eval("function F(a, b, c) { this.t = a + b + c; } new F(1, ...[10, 20]).t;"),
        "31"
    );
}

#[test]
fn new_with_multiple_inline_spreads() {
    assert_eq!(
        eval(
            "function F(a, b, c, d) { this.s = '' + a + b + c + d; } new F(...[1, 2], ...[3, 4]).s;"
        ),
        "1234"
    );
}

#[test]
fn new_with_empty_spread_constructs_with_no_args() {
    assert_eq!(
        eval("function F() { this.ok = 42; } new F(...[]).ok;"),
        "42"
    );
}

#[test]
fn new_class_with_variable_spread_expands_into_constructor() {
    // Array declared before the class decl (collision-free per bd-jr2be).
    assert_eq!(
        eval("let xs = [4, 5]; class C { constructor(a, b) { this.p = a * b; } } new C(...xs).p;"),
        "20"
    );
}
