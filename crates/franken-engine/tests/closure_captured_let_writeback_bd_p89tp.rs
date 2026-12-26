//! Regression coverage for bd-p89tp: a closure's assignment to a captured outer
//! `let` must persist to the outer binding. Before bd-x0ld5, module bindings and
//! closure captures used disconnected register/scope copies, so a counter
//! closure never incremented the value observed by the enclosing code
//! (`inc(); inc(); c` stayed 0). Exact canonical capture cells now make both
//! sides observe the same live binding.
//! bd-it65u extends that proof to deferred parents which mutate bindings already
//! captured by child closures while preserving the register path for true locals.
//!
//! Value-asserting through HybridRouter::eval.

use frankenengine_engine::HybridRouter;

fn eval_value(src: &str) -> String {
    let mut engine = HybridRouter::default();
    engine
        .eval(src)
        .unwrap_or_else(|e| panic!("eval failed for {src:?}: {e}"))
        .value
}

#[test]
fn arrow_closure_writes_back_to_captured_let() {
    // The bead's pin.
    assert_eq!(
        eval_value("let c = 0; let inc = () => c = c + 1; inc(); inc(); c;"),
        "2"
    );
    assert_eq!(
        eval_value("let c = 0; let inc = () => c = c + 1; inc(); c;"),
        "1"
    );
}

#[test]
fn function_expression_closure_writes_back() {
    assert_eq!(
        eval_value("let c = 0; let inc = function() { c = c + 1; }; inc(); inc(); inc(); c;"),
        "3"
    );
}

#[test]
fn compound_assign_in_closure_writes_back() {
    // += through a closure to the captured outer let.
    assert_eq!(
        eval_value("let c = 0; let inc = () => c += 1; inc(); inc(); c;"),
        "2"
    );
}

#[test]
fn counter_factory_accumulates() {
    // Closure over a factory-local binding accumulates across calls.
    assert_eq!(
        eval_value(
            "let make = function() { let n = 0; return function() { n = n + 1; return n; }; }; let f = make(); f(); f();"
        ),
        "2"
    );
}

#[test]
fn outer_write_is_visible_to_preexisting_closure() {
    assert_eq!(
        eval_value("let x = 1; let read = () => x; x = 2; read();"),
        "2"
    );
}

#[test]
fn deferred_function_assignment_updates_outer_capture() {
    assert_eq!(
        eval_value("let hits = 0; function record() { hits = hits + 1; } record(); hits;"),
        "1"
    );
}

#[test]
fn deferred_parent_updates_reach_preexisting_child_capture() {
    assert_eq!(
        eval_value(concat!(
            "function make() { let n = 1; let read = () => n; ",
            "n += 2; n++; return read; } make()();"
        )),
        "4"
    );
}

#[test]
fn deferred_local_assignment_keeps_register_path() {
    assert_eq!(
        eval_value(
            "function updateLocal() { let n = 1; n = n + 2; n++; return n; } updateLocal();"
        ),
        "4"
    );
}

#[test]
fn equal_factory_activations_keep_distinct_bindings() {
    assert_eq!(
        eval_value(concat!(
            "let make = function() { let n = 0; ",
            "return function() { n = n + 1; return n; }; }; ",
            "let a = make(); let b = make(); a(); ",
            "let aSecond = a(); let bFirst = b(); aSecond + ':' + bFirst;"
        )),
        "2:1"
    );
}

#[test]
fn sibling_closures_share_only_their_factory_activation_bd_e7t2b() {
    assert_eq!(
        eval_value(concat!(
            "function make(x) { return [() => x, value => x = value]; } ",
            "let a = make(1); let b = make(2); a[1](9); ",
            "a[0]() + ':' + b[0]();"
        )),
        "9:2"
    );
}

#[test]
fn closure_observes_later_same_scope_initialization() {
    assert_eq!(
        eval_value("let read = function() { return x; }; let x = 42; read();"),
        "42"
    );
}

#[test]
fn iterator_cleanup_write_is_visible_to_scope_and_existing_closure() {
    assert_eq!(
        eval_value(concat!(
            "let cleanupCalled = false; let observe = () => cleanupCalled; ",
            "let customIterable = { [Symbol.iterator]() { let count = 0; ",
            "return { next() { return { value: count++, done: false }; }, ",
            "return() { cleanupCalled = true; return { done: true }; } }; } }; ",
            "for (let value of customIterable) { break; } ",
            "(cleanupCalled ? 10 : 0) + (observe() ? 1 : 0);"
        )),
        "11"
    );
}

#[test]
fn named_function_expression_does_not_replace_outer_same_named_binding() {
    assert_eq!(
        eval_value("let g = 7; let read = () => g; let f = function g() { return 0; }; read();"),
        "7"
    );
}

#[test]
fn class_method_creation_does_not_replace_outer_same_named_binding() {
    assert_eq!(
        eval_value(
            "let method = 9; let read = () => method; class C { method() { return 0; } } read();"
        ),
        "9"
    );
}

#[test]
fn classic_for_let_closures_get_distinct_iteration_cells_inside_function() {
    assert_eq!(
        eval_value(concat!(
            "let run = function() { let a; let b; let c; ",
            "for (let i = 0; i < 3; i++) { ",
            "if (i === 0) { a = () => i; } ",
            "else if (i === 1) { b = () => i; } else { c = () => i; } } ",
            "return a() + b() + c(); }; run();"
        )),
        "3"
    );
}

#[test]
fn classic_for_continue_renews_binding_before_update() {
    assert_eq!(
        eval_value(concat!(
            "let a; let b; let c; for (let i = 0; i < 3; i++) { ",
            "if (i === 0) { a = () => i; continue; } ",
            "if (i === 1) { b = () => i; continue; } c = () => i; } ",
            "a() + b() + c();"
        )),
        "3"
    );
}

#[test]
fn closures_from_same_iteration_share_one_cell() {
    assert_eq!(
        eval_value(concat!(
            "let write; let read; for (let i = 0; i < 1; i++) { ",
            "write = () => i = 7; read = () => i; } write(); read();"
        )),
        "7"
    );
}

#[test]
fn for_of_let_closures_get_distinct_iteration_cells() {
    assert_eq!(
        eval_value(concat!(
            "let a; let b; let c; for (let value of [0, 1, 2]) { ",
            "if (value === 0) { a = () => value; } ",
            "else if (value === 1) { b = () => value; } else { c = () => value; } } ",
            "a() + b() + c();"
        )),
        "3"
    );
}

#[test]
fn for_of_const_closures_get_distinct_iteration_cells() {
    assert_eq!(
        eval_value(concat!(
            "let a; let b; let c; for (const value of [0, 1, 2]) { ",
            "if (value === 0) { a = () => value; } ",
            "else if (value === 1) { b = () => value; } else { c = () => value; } } ",
            "a() + b() + c();"
        )),
        "3"
    );
}

#[test]
fn for_of_destructuring_default_initializes_fresh_const_cell() {
    assert_eq!(
        eval_value("let read; for (const [value = 7] of [[]]) { read = () => value; } read();"),
        "7"
    );
}

#[test]
fn nested_for_of_destructuring_default_initializes_fresh_let_cell() {
    assert_eq!(
        eval_value(concat!(
            "function make() { let read; for (let [value = 7] of [[]]) { ",
            "read = () => value; } return read; } make()();"
        )),
        "7"
    );
}

/// A class declared in a function body is a lexical binding: its capture cell
/// starts uninitialized and the declaration must initialize it. It was written
/// with a plain store, a TDZ error, so every CommonJS wrapper whose functions
/// use a class declared beside them failed (path-to-regexp's TokenData and
/// PathError). Expected values are Node v22.2.0's.
#[test]
fn function_local_class_declaration_initializes_its_capture_cell() {
    assert_eq!(
        eval_value(concat!(
            "var r = (function() { function parse() { return new TokenData(1); } ",
            "class TokenData { constructor(t) { this.t = t; } } return parse; })(); r().t;"
        )),
        "1"
    );
    assert_eq!(
        eval_value(concat!(
            "(function(exports) { class PathError extends TypeError { constructor(m) { ",
            "super(m); this.p = 1; } } exports.PathError = PathError; ",
            "function fail() { throw new PathError('bad'); } try { fail(); } catch (e) { ",
            "return [e instanceof PathError, e instanceof TypeError, e.message, e.p].join(); ",
            "} })({});"
        )),
        "true,true,bad,1"
    );
    assert_eq!(
        eval_value(concat!(
            "function f() { { class K { v() { return 'k'; } } const g = () => new K().v(); ",
            "return g(); } } f();"
        )),
        "k"
    );
    // The binding is still in its TDZ until the declaration runs.
    assert_eq!(
        eval_value(concat!(
            "function early() { function use() { return typeof K2; } let before; ",
            "try { before = use(); } catch (e) { before = e.constructor.name; } ",
            "class K2 {} return before + ',' + use(); } early();"
        )),
        "ReferenceError,function"
    );
}

/// bd-9vouw.271: a script's top-level `let`/`const` (and class) captured by
/// a closure keeps its lexical semantics: assigning a `const` from a
/// function, arrow or destructuring pattern is a TypeError and leaves it
/// unchanged, and reading or writing a binding before its declaration ran
/// is a ReferenceError (`typeof` included). The shared capture cell was
/// declared mutable and already initialized, so `c = 2` overwrote a const
/// and an early read gave undefined. Loop bindings keep their per-iteration
/// values. Expected lines are Node v22.2.0's output, captured
/// programmatically (Bun 1.4.2 rejects the const assignments statically).
#[test]
fn top_level_lexicals_captured_by_closures_keep_tdz_and_const_bd_9vouw_271() {
    let source = r#"function kind(f) { try { return String(f()); } catch (e) { return e.constructor.name; } }
const c = 1;
console.log(kind(function () { c = 2; }), kind(() => { c += 1; }), kind(function () { c++; }), kind(function () { [c] = [3]; }), kind(function () { ({ c } = { c: 4 }); }), c);
console.log(kind(function () { return early; }), kind(function () { early = 1; }), kind(function () { return typeof early; }));
let early = 'init';
console.log(kind(function () { return early; }), kind(function () { early = 'set'; return early; }), early);
let noInit;
var readNoInit = function () { return noInit; };
console.log(String(readNoInit()), kind(function () { noInit = 5; return noInit; }), noInit);
{ const blockConst = 'bc'; console.log(kind(function () { blockConst = 'x'; }), kind(function () { return blockConst; })); }
console.log(kind(function () { return new Later().v; }));
class Later { constructor() { this.v = 'later'; } }
console.log(kind(function () { return new Later().v; }));
let counter = 0;
function bump() { counter += 1; return counter; }
bump(); bump();
var fs = [];
for (let j = 0; j < 3; j++) fs.push(() => j);
for (var i = 0; i < 2; i++) { let v = i; fs.push(() => v); }
console.log(counter, fs.map(function (f) { return f(); }).join(), kind(hoisted));
function hoisted() { return typeof c + ':' + c; }
"#;
    let lines: Vec<String> = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert_eq!(
        lines,
        [
            "TypeError TypeError TypeError TypeError TypeError 1",
            "ReferenceError ReferenceError ReferenceError",
            "init set set",
            "undefined 5 5",
            "TypeError bc",
            "ReferenceError",
            "later",
            "2 0,1,2,0,1 number:1",
        ]
    );
}

/// Every function numbers its bindings from 0, and a captured variable's cell
/// is called by its number and its name. A block variable `x` with the number
/// of the enclosing function's `x` hid that one in the whole body: closures
/// and the body read and wrote the wrong variable (bd-ps4dj). The other
/// variables before each `x` give the two every pair of small numbers.
///
/// The answers are Node 26.15.1's.
#[test]
fn a_block_variable_hides_the_enclosing_one_in_its_block_only_bd_ps4dj() {
    let shapes = [
        (
            "read",
            "(function () { OUTERlet x = 'outer'; const inner = function () { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), x, (() => x)()]; }; return inner(); })()",
            "inner,outer,outer",
        ),
        (
            "write",
            "(function () { OUTERlet x = 1; const inner = function () { INNERlet keep; { let x = 10; keep = () => ++x; } x += 1; keep(); return [keep(), x]; }; return [inner(), x]; })()",
            "12,2,2",
        ),
        (
            "param",
            "(function (PARAMSx) { const inner = function () { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), x]; }; return inner(); })(ARGS'outer')",
            "inner,outer",
        ),
        (
            "catch",
            "(function () { OUTERlet x = 'outer'; const inner = () => { INNERlet keep; try { throw 'inner'; } catch (x) { keep = () => x; } return [keep(), x, (() => x)()]; }; return inner(); })()",
            "inner,outer,outer",
        ),
        (
            "loop",
            "(function () { OUTERlet x = 'outer'; const inner = () => { INNERconst keep = []; for (let x = 0; x < 2; x++) keep.push(() => x); for (const x of ['of']) keep.push(() => x); keep.push(() => x); return keep.map((f) => f()); }; return inner(); })()",
            "0,1,of,outer",
        ),
        (
            "nested",
            "(function () { OUTERlet x = 'outer'; const inner = () => { INNERconst keep = []; { let x = 'one'; keep.push(() => x); { let x = 'two'; keep.push(() => x); { let x = 'three'; keep.push(() => x); } } } keep.push(() => x); return keep.map((f) => f()).concat(x); }; return inner(); })()",
            "one,two,three,outer,outer",
        ),
        (
            "deep",
            "(function () { OUTERlet x = 'outer'; return (() => { INNERconst keep = []; { let x = 'middle'; keep.push(() => { INNER{ let x = 'inner'; keep.push(() => x); } return x; }); } keep.push(() => x); return [keep[0](), keep[1](), keep[2](), x]; })(); })()",
            "middle,outer,inner,outer",
        ),
        (
            "default",
            "(function () { OUTERlet x = 'outer'; const inner = function (p = () => x) { INNERlet x = 'body'; const keep = () => x; return [p(), keep(), x]; }; return inner(); })()",
            "outer,body,body",
        ),
        (
            "class",
            "(function () { OUTERclass X { name() { return X.is; } } X.is = 'outer'; const inner = () => { INNERlet keep; { class X { name() { return X.is; } } X.is = 'inner'; keep = new X(); } return [keep.name(), new X().name(), (() => X.is)()]; }; return inner(); })()",
            "inner,outer,outer",
        ),
        (
            "named class",
            "(function () { OUTERconst made = class X { static is = 'outer'; other() { INNERconst inner = class X { static is = 'inner'; name() { return X.is; } }; return [new inner().name(), X.is, (() => X.is)()]; } }; return new made().other(); })()",
            "inner,outer,outer",
        ),
        (
            "function",
            "(function () { OUTERfunction x() { return 'outer'; } const inner = () => { INNERlet keep; { let x = () => 'inner'; keep = () => x(); } return [keep(), x(), (() => x())()]; }; return inner(); })()",
            "inner,outer,outer",
        ),
        (
            "switch",
            "(function () { OUTERlet x = 'outer'; const inner = (k) => { INNERlet keep; switch (k) { case 1: let x = 'inner'; keep = () => x; } return [keep(), x]; }; return inner(1); })()",
            "inner,outer",
        ),
        (
            "own name",
            "(function x() { OUTERconst inner = () => { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), typeof x, (() => typeof x)()]; }; return inner(); })()",
            "inner,function,function",
        ),
        (
            "own name and a loop",
            "(function walk(n) { OUTERconst go = (list) => { INNERconst keep = []; for (const walk of list) keep.push(() => walk); return keep.map((f) => f()).concat(n ? walk(n - 1) : 'end'); }; return go([n]); })(2)",
            "2,1,0,end",
        ),
        (
            "own name in a default",
            "(function x(p = () => { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), typeof x, (() => typeof x)()]; }) { OUTERreturn p().concat(typeof x); })()",
            "inner,function,function,function",
        ),
        (
            "own name hidden in the body",
            "(function x(p = () => typeof x) { OUTERvar x = 'body'; return (() => { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), x, p()]; })(); })()",
            "inner,body,function",
        ),
        (
            "own name of a generator",
            "[...(function* x() { OUTERconst inner = () => { INNERlet keep; { let x = 'inner'; keep = () => x; } return [keep(), typeof x, (() => typeof x)()]; }; yield inner(); })()]",
            "inner,function,function",
        ),
        (
            "own name in own name",
            "(function x(a, b) { OUTERreturn (() => { INNERconst inner = function x(c) { return (() => x.length)(); }; return [inner(), x.length, (() => x.length)()]; })(); })()",
            "1,2,2",
        ),
    ];
    let numbered = |prefix: &str, count: usize, text: &dyn Fn(String) -> String| {
        (0..count)
            .map(|index| text(format!("{prefix}{index}")))
            .collect::<String>()
    };
    let mut wrong = Vec::new();
    for (shape, program, expected) in shapes {
        for outer in 0..5 {
            for inner in 0..5 {
                let declared = |name: String| format!("let {name} = 0; ");
                let source = program
                    .replace("OUTER", &numbered("o", outer, &declared))
                    .replace("INNER", &numbered("i", inner, &declared))
                    .replace("PARAMS", &numbered("o", outer, &|name| format!("{name}, ")))
                    .replace("ARGS", &"0, ".repeat(outer));
                let answer = eval_value(&format!("String({source})"));
                if answer != expected {
                    wrong.push(format!("{shape} {outer} {inner}: {answer}, not {expected}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
