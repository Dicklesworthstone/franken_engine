//! Regression: a throw from a custom iterator's `next()` during `for (… of …)`
//! must be catchable by an enclosing `try`/`catch`.
//!
//! Bead: bd-bg9l1.27.7 (DISC-009 throw path). Before the fix, for-of called
//! `next()` via `invoke_inline_method_call`, which runs the method in an isolated
//! context (clearing `catch_frames`); an uncaught throw there surfaced as
//! "uncaught exception" and escaped the loop instead of unwinding to the
//! enclosing handler. The `ForOfNext` handler now re-routes the captured thrown
//! value into the in-loop try/catch unwinding.

use frankenengine_engine::HybridRouter;

fn eval_value(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERR:{err}"),
    }
}

/// Plain-value throw from `next()` (isolates throw-propagation from `new Error`).
#[test]
fn throw_from_iterator_next_is_catchable() {
    let s = eval_value(
        r#"
        let it = {
            [Symbol.iterator]() {
                let c = 0;
                return { next() { if (c === 0) { c++; return { value: 42, done: false }; } throw 99; } };
            }
        };
        try { for (let v of it) {} 1; } catch (e) { 7; }
        "#,
    );
    assert_eq!(
        s, "7",
        "throw from next() should be caught by the for-of's try/catch"
    );
}

/// The catch binds the exact thrown value.
#[test]
fn catch_binds_value_thrown_from_iterator_next() {
    let s = eval_value(
        r#"
        let it = {
            [Symbol.iterator]() {
                let c = 0;
                return { next() { if (c === 0) { c++; return { value: 1, done: false }; } throw 99; } };
            }
        };
        try { for (let v of it) {} } catch (e) { e; }
        "#,
    );
    assert_eq!(s, "99", "catch should bind the value thrown by next()");
}

/// A builtin (`new Error`) used inside a function body must work — its
/// capability is now declared from the function-body instruction stream
/// (bd-bg9l1.27.10 follow-up; previously capability-denied because only
/// module-level builtins were declared in `required_capabilities`).
#[test]
fn new_error_inside_function_body_works() {
    assert_eq!(
        eval_value(r#"let f = function () { let e = new Error("x"); return e.message; }; f()"#),
        "x"
    );
    assert_eq!(
        eval_value(
            r#"let f = function () { throw new Error("x"); }; try { f(); } catch (e) { 7; }"#
        ),
        "7"
    );
}

/// The full conformance shape: throwing `new Error` from `next()`, caught.
#[test]
fn throw_new_error_from_iterator_next_is_catchable() {
    let s = eval_value(
        r#"
        let customIterable = {
            [Symbol.iterator]() {
                let count = 0;
                return {
                    next() {
                        if (count === 0) { count++; return { value: 42, done: false }; }
                        throw new Error("Iterator error");
                    }
                };
            }
        };
        try {
            for (let value of customIterable) {}
        } catch (e) {
            42;
        }
        "#,
    );
    assert_eq!(s, "42", "throwing new Error from next() must be catchable");
}

/// An uncaught throw from `next()` (no surrounding try) still faults — it must
/// not be silently swallowed.
#[test]
fn uncaught_throw_from_iterator_next_still_faults() {
    let s = eval_value(
        r#"
        let it = { [Symbol.iterator]() { return { next() { throw 5; } }; } };
        for (let v of it) {}
        1;
        "#,
    );
    assert!(
        s.starts_with("ERR:"),
        "uncaught next() throw must still fault; got {s}"
    );
}

/// A rejection awaited in the body of a loop, or in a default value of a
/// pattern, closes the iterator and goes on to the caller. The lines are
/// Node's.
#[test]
fn a_rejection_awaited_while_iterating_is_not_lost() {
    let outcome = HybridRouter::default()
        .eval(
            r#"
const log = [];
const no = (v) => Promise.reject(v);
const own = () => ({ left: 3, next() { return { done: this.left-- === 0, value: undefined }; }, return() { log.push('closed'); return {}; }, [Symbol.iterator]() { return this; } });
const cases = {
  text: async () => { for (const v of 'ab') { if (await no(1)) return 1; } },
  list: async () => { for (const v of [1, 2]) { await no(1); } },
  bytes: async () => { for (const v of new Uint8Array(2)) { await no(1); } },
  set: async () => { for (const v of new Set([1, 2])) { await no(1); } },
  map: async () => { for (const [k, v] of new Map([[1, 2]])) { await no(1); } },
  generator: async () => { for (const v of (function* () { try { yield 1; } finally { log.push('end'); } })()) { await no(1); } },
  iterator: async () => { for (const v of own()) { await no(1); } },
  thenable: async () => { for (const v of own()) { await { then(done, failed) { failed(1); } }; } },
  argument: async () => { for (const v of own()) { Math.max(1, await no(1)); } },
  returned: async () => { for (const v of own()) { return await no(1); } },
  caught: async () => { try { for (const v of own()) { await no(1); } } catch (e) { return 'caught ' + e; } },
  nested: async () => { for (const a of own()) { for (const b of own()) { await no(1); } } },
  continues: async () => { let n = 0; for (const a of [1, 2, 3]) { try { for (const b of own()) { await no(1); } } catch (e) { n += e; } } return n; },
  labelled: async () => { outer: for (const a of [1, 2]) { for (const b of own()) { if (a > 1) await no(a); continue outer; } } },
  after_catch: async () => { try { throw 0; } catch (e) { for (const v of own()) { await no(1); } } },
  in_finally: async () => { try { return 'body'; } finally { for (const v of own()) { await no(1); } } },
  default: async () => { const [a, b = await no(1)] = [0]; },
  default_of_own: async () => { const [a = await no(1)] = own(); },
  loop_default: async () => { for (const [a = await no(1)] of [[], []]) { log.push('entered'); } },
  at_once: async () => (await Promise.allSettled([1, 2, 3].map(async (k) => { for (const v of [k]) { if (k === 2) await no(k); await 0; } return k; }))).map((r) => r.status + (r.value ?? r.reason)).join(),
};
(async () => {
  for (const name in cases) {
    let end;
    try { end = 'returned ' + await cases[name](); } catch (e) { end = 'threw ' + e; }
    console.log([name, end, ...log].join(' '));
    log.length = 0;
  }
})();
"#,
        )
        .expect("every rejection is handled");
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "text threw 1",
            "list threw 1",
            "bytes threw 1",
            "set threw 1",
            "map threw 1",
            "generator threw 1 end",
            "iterator threw 1 closed",
            "thenable threw 1 closed",
            "argument threw 1 closed",
            "returned threw 1 closed",
            "caught returned caught 1 closed",
            "nested threw 1 closed closed",
            "continues returned 3 closed closed closed",
            "labelled threw 2 closed closed",
            "after_catch threw 1 closed",
            "in_finally threw 1 closed",
            "default threw 1",
            "default_of_own threw 1 closed",
            "loop_default threw 1",
            "at_once returned fulfilled1,rejected2,fulfilled3",
        ]
    );
}
