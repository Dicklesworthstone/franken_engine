//! ES2020 13.15.7: a catch clause parameter may be a destructuring pattern,
//! `catch ({ message })` or `catch ([a, b])`, binding the pattern's names from
//! the thrown value (and throwing a TypeError when that value is null or
//! undefined). FrankenEngine kept the pattern's source text as the parameter
//! name, so none of the names were bound and the first use failed with
//! "m is not defined". Expected string is Node v22.2.0's output.

use frankenengine_engine::HybridRouter;

#[test]
fn catch_parameter_patterns_bind_their_names() {
    let source = "const out = [];\n\
                  try { throw {m: 1, n: 2}; } catch ({m, n}) { out.push(m + n); }\n\
                  try { throw [3, 4]; } catch ([a, b]) { out.push(a * b); }\n\
                  try { throw {}; } catch ({m = 5}) { out.push(m); }\n\
                  try { throw {a: {b: 6}}; } catch ({a: {b}}) { out.push(b); }\n\
                  try { throw {a: 1, b: 2, c: 3}; } catch ({a, ...rest}) { out.push(a + ':' + Object.keys(rest).join('')); }\n\
                  try { throw new Error('boom'); } catch ({message}) { out.push(message); }\n\
                  const fns = [];\n\
                  for (const v of [7, 8]) { try { throw {v}; } catch ({v: w}) { fns.push(() => w); } }\n\
                  out.push(fns.map(f => f()).join('+'));\n\
                  for (const thrown of [null, undefined]) {\n\
                    try { try { throw thrown; } catch ({m}) { out.push('no throw'); } } catch (e) { out.push(e instanceof TypeError); }\n\
                  }\n\
                  let m = 'outer';\n\
                  try { throw {m: 'inner'}; } catch ({m}) { out.push(m); }\n\
                  out.push(m);\n\
                  out.join(' ');";
    let value = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .value;
    assert_eq!(value, "3 12 5 6 1:bc boom 7+8 true true inner outer");
}

/// ES2020 13.15.7: every entry to a catch clause creates a fresh environment,
/// so closures made in different loop iterations keep their own catch
/// parameter and catch-body bindings. They all shared one cell and saw the
/// last value (`8+8` for the first case). Expected string is Node v22.2.0's.
#[test]
fn catch_bindings_are_fresh_on_each_entry_in_a_loop() {
    let source = "const out = [];\n\
                  const a = []; for (const v of [7, 8]) { try { throw v; } catch (w) { a.push(() => w); } } out.push(a.map(f => f()).join('+'));\n\
                  const b = []; for (let i = 0; i < 2; i++) { try { throw {v: i}; } catch ({v: w}) { b.push(() => w); } } out.push(b.map(f => f()).join('+'));\n\
                  const c = []; for (const v of [7, 8]) { try { throw v; } catch (e) { let w = e * 2; c.push(() => w); } } out.push(c.map(f => f()).join('+'));\n\
                  const d = []; let k = 0; while (k < 2) { try { throw k; } catch (e) { d.push(() => e); } k++; } out.push(d.map(f => f()).join('+'));\n\
                  const e2 = []; for (const v of [1, 2]) { try { throw v; } catch (e) { e = e * 10; e2.push(() => e); } } out.push(e2.map(f => f()).join('+'));\n\
                  const g = []; for (const v of [3, 4]) { try { throw v; } catch (e) { g.push(() => e); } finally { g.push(() => v); } } out.push(g.map(f => f()).join('+'));\n\
                  out.join(' ');";
    let value = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .value;
    assert_eq!(value, "7+8 0+1 14+16 0+1 10+20 3+3+4+4");
}

/// An empty `try {}` with a catch clause protects nothing. Lowering refused
/// the whole program ("catch region termination is not properly nested"):
/// the empty region ended at the op it would have started at. Expected
/// string is Node v22.2.0's output.
#[test]
fn an_empty_try_block_with_a_catch_clause_runs() {
    let source = "try {} catch {} finally {} var a = 'ok1';\n\
                  try {} catch (e) {} var b = 'ok2';\n\
                  function g() { try {} catch { return 'never'; } finally { return 'fin'; } }\n\
                  var c = (() => { try { try {} catch {} throw 3; } catch (e) { return 'outer' + e; } })();\n\
                  [a, b, g(), c].join();";
    let value = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .value;
    assert_eq!(value, "ok1,ok2,fin,outer3");
}

#[test]
fn catch_names_resolve_to_the_right_source_binding() {
    let source = r"
        const out = [];
        let e = 17;
        try { throw 23; } catch (\u0065) { out.push(e); }
        out.push(e);
        let __catch_parameter = 17;
        try { throw {x: 9}; } catch ({x}) {
            const readOuter = () => __catch_parameter;
            out.push(x, readOuter());
        }
        function reassign() {
            try { throw 31; } catch (__catch_parameter) {
                var __catch_parameter = 32;
                return __catch_parameter;
            }
        }
        out.push(reassign(), __catch_parameter);
        out.join(',');
    ";
    let value = HybridRouter::default()
        .eval(source)
        .expect("catch bindings")
        .value;
    assert_eq!(value, "23,17,9,17,32,17");
}

#[test]
fn catch_pattern_initializers_run_outside_the_body_lexical_scope() {
    let source = r"
        const out = [];
        var y = 1;
        try { throw {}; } catch ({x = y}) {
            let y = 2;
            out.push(x, y);
        }
        try { throw {}; } catch ({read = () => y}) {
            let y = 3;
            out.push(read(), y);
        }
        const key = 'outer';
        try { throw {outer: 4, inner: 5}; } catch ({[key]: value}) {
            let key = 'inner';
            out.push(value, key);
        }
        try { throw {a: 6}; } catch ({a, b = a}) {
            out.push(a, b);
        }
        out.join(',');
    ";
    let value = HybridRouter::default()
        .eval(source)
        .expect("catch parameter evaluation")
        .value;
    assert_eq!(value, "1,2,1,3,4,inner,6,6");
}
