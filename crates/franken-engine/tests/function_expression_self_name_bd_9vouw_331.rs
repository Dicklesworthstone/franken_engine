//! bd-9vouw.331: a named function expression's own name is an immutable
//! binding created with strict = false (ES2020 14.1.22 step 4): sloppy
//! code's assignment to it (plain, compound, `++`, in a generator) is
//! ignored and yields the assigned value; strict code's throws; a
//! declaration's name and a shadowing var or parameter stay writable. The
//! sloppy forms threw a TypeError (the run-once idiom `var init = function
//! init() { init = null; ... }` crashed). The first test uses Node
//! v22.2.0's output for the same program.

use frankenengine_engine::HybridRouter;

/// Node 26 and Bun 1.4.5 in Script mode agree on each line. Keep the
/// writers alive beyond the call that created their enclosing cells.
#[test]
fn nested_function_name_writes_follow_the_writer_and_preserve_local_shadowing() {
    for (source, expected) in [
        (
            r#"
let effects = 0;
const fn = function f() {
    const read = () => f;
    const direct = () => f = ++effects;
    const destructure = () => ([f] = [++effects])[0];
    const nested = (() => () => f &&= (effects++, 17))();
    const strict = () => {
        "use strict";
        try { f = ++effects; } catch (e) { return e.name; }
    };
    return [read, direct, destructure, nested, strict, () => f++];
};
const [read, direct, destructure, nested, strict, update] = fn();
console.log(direct(), destructure(), nested(), strict(), Number.isNaN(update()),
            effects, read() === fn);
"#,
            "1 2 17 TypeError true 4 true",
        ),
        (
            r#"
"use strict";
var f = "outside";
var first, second, before, after;
const fn = function f(arg = (before = () => f, first = () => f = 41)) {
    after = () => f;
    second = () => f = 42;
};
fn();
function assign(write) {
    try { write(); return "wrote"; } catch (e) { return e.name; }
}
console.log(f, before() === fn, assign(first), after() === fn, assign(second), before() === fn);
"#,
            "outside true TypeError true TypeError true",
        ),
        (
            r#"
let effects = 0;
const fn = function f() {
    function outer() {
        return function () {
            const result = (f = ++effects);
            f += ++effects;
            f++;
            [f] = [++effects];
            return [result, f === fn, effects].join(",");
        };
    }
    function strict() {
        "use strict";
        try { f = ++effects; return false; } catch (e) { return e instanceof TypeError; }
    }
    return [outer(), strict, () => f];
};
const [write, strict, read] = fn();
console.log(write(), strict(), read() === fn, effects);
"#,
            "1,true,3 true true 4",
        ),
        (
            r#"
"use strict";
let peek, set;
const fn = function f(arg = (peek = () => f)) {
    var f = 1;
    set = x => f = x;
    return () => f;
};
const read = fn();
console.log(peek() === fn, read(), set(41), read(), peek() === fn);
"#,
            "true 1 41 41 true",
        ),
        (
            r#"
let f = 0;
const fn = function f() {
    let own = () => f;
    let inner;
    {
        let f = 1;
        inner = function () { f += 2; return f; };
    }
    return [inner(), own() === fn, inner()];
};
console.log(fn().join(","), f);
"#,
            "3,true,5 0",
        ),
    ] {
        let outcome = HybridRouter::default()
            .eval(source)
            .unwrap_or_else(|error| panic!("evaluation failed: {error}\n{source}"));
        let lines: Vec<&str> = outcome
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(lines, [expected], "{source}");
    }
}

#[test]
fn sloppy_assignment_to_a_function_expression_name_is_ignored() {
    let source = r#"
var out = [];
function t(name, f) { try { out.push(name + "=" + f()); } catch (e) { out.push(name + "!" + e.constructor.name); } }
t("sloppy", function () { return (function f() { f = 1; return typeof f; })(); });
t("result", function () { return (function f() { return (f = 7); })(); });
t("run-once", function () { var calls = 0; var init = function init() { init = null; calls++; return calls; }; init(); return init === null ? "replaced" : typeof init; });
t("compound", function () { return (function f() { f += 1; f++; return typeof f; })(); });
t("generator", function () { var g = function* gen() { gen = 0; yield typeof gen; }; return g().next().value; });
t("strict-throws", function () { return (function f() { "use strict"; f = 1; return "no"; })(); });
t("declaration", function () { function d() { d = 2; return typeof d; } return d() + ":" + typeof d; });
t("shadow-var", function () { return (function f() { var f = 4; f = 5; return f; })(); });
t("shadow-param", function () { return (function f(f) { f = 6; return f; })(0); });
console.log(out.join(" | "));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"));
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "sloppy=function | result=7 | run-once=function | compound=function | generator=function | strict-throws!TypeError | declaration=number:number | shadow-var=5 | shadow-param=6",
        ]
    );
}
