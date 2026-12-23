#![forbid(unsafe_code)]
//! Coverage for bd-1lw7r.13: bare global timer builtins
//! (`setTimeout`/`setInterval`/`clearTimeout`/`clearInterval`) must be callable
//! from eval'd JavaScript.
//!
//! Previously a bare `setTimeout(fn, 0)` faulted at the call with
//! "type error: expected function, got undefined" — the global identifier
//! resolved to `undefined` because lowering only recognized builtin calls on
//! member callees (`Math.abs`, `"s".toUpperCase()`), never bare-identifier
//! globals. Lowering now dispatches these as host calls.
//!
//! bd-1lw7r.14 extends this coverage to callbacks that reference globals from
//! the off-event-loop timer closure body.

use frankenengine_engine::{EvalOutcome, HybridRouter};

fn eval_outcome(source: &str) -> EvalOutcome {
    let mut engine = HybridRouter::default();
    engine.eval(source).unwrap_or_else(|err| {
        panic!(
            "`{source}` must eval without a fault (timer builtin must be callable), got: {err:?}"
        )
    })
}

fn eval_ok(source: &str) {
    let _ = eval_outcome(source);
}

#[test]
fn set_timeout_is_callable() {
    // Empty (global-free) callback: schedules + runs cleanly. Before the fix
    // this faulted at the `setTimeout(...)` call itself.
    eval_ok("setTimeout(function () {}, 0);");
}

#[test]
fn set_timeout_arrow_is_callable() {
    eval_ok("setTimeout(() => {}, 0);");
}

#[test]
fn set_timeout_with_omitted_delay_is_callable() {
    eval_ok("setTimeout(function () {});");
}

#[test]
fn set_timeout_callback_can_resolve_console_global() {
    let outcome = eval_outcome("setTimeout(() => console.log('timer'), 0);");
    let messages: Vec<_> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(messages, ["timer"]);
}

#[test]
fn set_interval_is_callable() {
    // An interval that nobody clears keeps the program running, as in Node.
    let source = "let n = 0; const id = setInterval(function () { \
                  console.log(++n); if (n === 3) clearInterval(id); }, 0);";
    let printed: Vec<_> = eval_outcome(source)
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert_eq!(printed, ["1", "2", "3"]);
}

#[test]
fn clear_timeout_and_clear_interval_are_callable() {
    eval_ok("clearTimeout(1);");
    eval_ok("clearInterval(1);");
}

#[test]
fn user_defined_set_timeout_is_not_hijacked_by_the_builtin() {
    // A user binding named `setTimeout` must shadow the builtin recognition:
    // calling it runs the user function (returns 21 * 2 = 42), not the host
    // timer builtin (which would return a timer id / 0).
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval("var setTimeout = function (x) { return x * 2; }; setTimeout(21);")
        .expect("shadowed setTimeout program must eval");
    assert_eq!(
        outcome.value, "42",
        "a user-defined `setTimeout` must be called instead of the timer builtin; \
         got completion value {:?}",
        outcome.value
    );
}

/// bd-xzemw: an exception escaping a timer, interval or immediate callback is
/// an uncaught exception and fails the program, as in Node. It used to be
/// printed to the host's stderr and dropped, and the eval succeeded.
#[test]
fn throwing_timer_interval_or_immediate_callback_fails_the_eval() {
    for source in [
        "setTimeout(() => { throw new Error('timer boom'); }, 0);",
        "setInterval(function () { throw new TypeError('interval boom'); }, 1);",
        "setImmediate(() => { throw new Error('immediate boom'); });",
    ] {
        let mut engine = HybridRouter::default();
        let error = engine
            .eval(source)
            .expect_err("an exception escaping a timer callback must fail the eval");
        assert!(error.to_string().contains("boom"), "{source}: {error}");
    }
}
