//! Array literal elisions are holes, not `undefined` elements.
//!
//! `[1, , 3]` has length 3 but no own property "1": `1 in h` is false,
//! `Object.keys` skips the index, iteration callbacks skip it, and a read
//! falls through to `Array.prototype`. The literal lowering used to store
//! `undefined` at every elision (JS probe corpus case 27).
//!
//! Expected strings are what Node v22.2.0 prints for `String(<program>)`, each
//! run in a fresh context.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;

fn eval_to_string(source: &str) -> String {
    match HybridRouter::default().eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERROR: {err:?}"),
    }
}

fn check(source: &str, node: &str) {
    assert_eq!(
        eval_to_string(source),
        node,
        "`{source}` must match Node v22.2.0"
    );
}

#[test]
fn elisions_are_not_own_properties() {
    check(
        "var h = [1, , 3]; [1 in h, h.length, Object.keys(h).join('|'), h[1] === undefined, \
         JSON.stringify(h)].join()",
        "false,3,0|2,true,[1,null,3]",
    );
    check(
        "[[, ].length, [, , ].length, [1, , ].length, [1, ].length, 0 in [, 1]].join()",
        "1,2,2,1,false",
    );
}

/// A literal with a spread is built one element at a time. Its holes were
/// `undefined` elements. Node v26.15.1 and Bun give these values.
#[test]
fn holes_next_to_a_spread_are_not_own_properties() {
    check(
        "var k = function (a) { return Object.keys(a).join('.') + '/' + a.length; }; var x = [7, 8]; \
         [k([, 1, ...x]), k([...x, , 2]), k([...x, ,]), k([, ...[]]), k([, , ...x, , , 3, , ...x, ,]), \
         k([...[1, , 3]]), k([[, ...x], , ...[[, 1]]][0])].join(' ')",
        "1.2.3/4 0.1.3/4 0.1/3 /1 2.3.6.8.9/11 0.1.2/3 1.2/3",
    );
    // The holes belong to one evaluation of the literal, also when an element
    // evaluates the same literal again or throws on the way.
    check(
        "var f = function (n) { return n ? [n, , f(n - 1), ...'a', ,] : [, ...'b']; }; \
         var a = f(2), s = []; while (a) { s.push(Object.keys(a).join('.') + '/' + a.length); a = a[2]; } \
         var g = function* () { return [, yield 1, , ...(yield 2), ,]; }; \
         var i = g(), j = g(); i.next(); j.next(); i.next(5); j.next(6); \
         var p = i.next('xy').value, q = j.next('').value; \
         s.push(Object.keys(p).join('.') + '/' + p.length + p[1], Object.keys(q).join('.') + '/' + q.length + q[1]); \
         s.join(' ')",
        "0.2.3/5 0.2.3/5 1/2 1.3.4/65 1/46",
    );
    // `length` is the literal's own, whatever the prototype says.
    check(
        "Object.defineProperty(Array.prototype, '1', { set: function () { throw 1; }, configurable: true }); \
         var r = [0, , ...[2]]; delete Array.prototype[1]; Object.keys(r).join('.') + '/' + r.length",
        "0.2/3",
    );
}

/// Past 64 entries a literal is built one element at a time. One with a hole
/// kept a register per element, so 5,000 of them passed the memory limit.
#[test]
fn a_large_literal_may_have_holes() {
    let entries = (0..5_000)
        .map(|n| format!("i+{n}"))
        .collect::<Vec<_>>()
        .join(",");
    check(
        &format!(
            "var f = function (i) {{ return [{entries}, , 1, , ,]; }}; var a = f(1); \
             [a.length, a[4999], 5000 in a, a[5001], 5002 in a, 5003 in a].join()"
        ),
        "5004,5000,false,1,false,false",
    );
}

#[test]
fn callbacks_skip_holes_and_reads_see_the_prototype() {
    check(
        "var c = 0; [1, , 3].forEach(function () { c++; }); \
         var m = [1, , 3].map(function (x) { return x * 2; }); \
         [c, 1 in m, JSON.stringify(m)].join()",
        "2,false,[2,null,6]",
    );
    check(
        "Array.prototype[1] = 'inherited'; var r = [1, , 3][1]; delete Array.prototype[1]; r",
        "inherited",
    );
    check(
        "var f = function (a) { return [a, , a]; }; var x = f(7); [x.length, 1 in x, x[2]].join()",
        "3,false,7",
    );
}

#[test]
fn index_of_skips_holes_but_includes_reads_them() {
    // indexOf/lastIndexOf test HasProperty first; includes reads every index
    // with Get, so a hole is `undefined` only to includes.
    check(
        "var h = [1, , 3]; [h.indexOf(undefined), h.lastIndexOf(undefined), \
         h.includes(undefined), [1, undefined, 3].indexOf(undefined), \
         [1, undefined, 3].lastIndexOf(undefined), h.indexOf(3)].join()",
        "-1,-1,true,1,1,2",
    );
}
