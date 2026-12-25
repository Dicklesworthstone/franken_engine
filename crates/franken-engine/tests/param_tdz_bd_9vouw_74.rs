#![forbid(unsafe_code)]

//! bd-9vouw.74: parameters are initialized left to right, and a default that
//! reads (or assigns, or applies typeof to) its own or a later parameter
//! throws a ReferenceError before the body runs (ES2020 9.2.10 step 27). The
//! engine read such a parameter as undefined (46 Node-passing Test262
//! dflt-params-ref-later / dflt-params-ref-self tests in the rc-next33
//! merged-tree census).
//!
//! bd-ltxwg: such parameters also have an environment of their own beside the
//! one of the body's `var`s (step 28).

use std::process::Command;

use frankenengine_engine::HybridRouter;

/// Every function kind (declaration, arrow, object and class methods, a
/// generator, an async function), a destructuring default, and the cases
/// that keep working: a default closure reading a later parameter after it
/// is initialized, a default reading an earlier parameter, a body `var`
/// redeclaring a parameter, an unmapped `arguments`, and `length`. Expected
/// lines are Node v22.2.0's output, captured programmatically.
#[test]
fn parameter_defaults_see_later_parameters_in_their_temporal_dead_zone() {
    let source = r#"function k(f) { try { f(); return 'ok'; } catch (e) { return e.constructor.name; } }
var calls = 0;
function later(x = y, y) { calls++; }
function self(x = x) { calls++; }
function viaTypeof(a = typeof b, b) { calls++; }
function viaAssign(a = (b = 1), b) { calls++; }
function nested({ a = b }, b) { calls++; }
console.log(k(function () { later(); }), k(function () { self(); }), k(function () { viaTypeof(); }), k(function () { viaAssign(); }), k(function () { nested({}); }), calls);
var arrow = (x = y, y) => x;
var obj = { m(x = x) { return x; }, *g(x = y, y) { yield x; } };
class C { static s(x = y, y) { return x; } i(x = x) { return x; } }
console.log(k(function () { arrow(); }), k(function () { obj.m(); }), k(function () { obj.g(); }), k(function () { C.s(); }), k(function () { new C().i(); }));
async function af(x = y, y) { return x; }
af().then(function () { console.log('async resolved'); }, function (e) { console.log('async rejected', e.constructor.name); });
function closure(a = function () { return b; }, b = 2) { return a(); }
function prior(a, b = a + 1, c) { return [a, b, c]; }
function redeclared(a = 1, b) { var b; return [a, b]; }
function fromPattern({ x }, y = x) { return y; }
function unmapped(a = 0, b) { b = 9; return arguments[1]; }
console.log(closure(), prior(1), prior(1, 5, 7), redeclared(undefined, 5), fromPattern({ x: 4 }), unmapped(1, 2));
console.log(later(1, 2), self(3), arrow(4, 5), obj.m(6), C.s(7, 8), new C().i(9), (function (a, b = 1, c) {}).length, calls);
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
            "ReferenceError ReferenceError ReferenceError ReferenceError ReferenceError 0",
            "ReferenceError ReferenceError ReferenceError ReferenceError ReferenceError",
            "2 [ 1, 2, undefined ] [ 1, 5, 7 ] [ 1, 5 ] 4 2",
            "undefined undefined 4 6 7 9 1 2",
            "async rejected ReferenceError",
        ]
    );
}

/// A closure made by a parameter's initializer goes on seeing the parameter
/// when the body declares a `var` or a function with its name.
/// `body_vars.node.txt` is what Node v26.15.1 prints for `body_vars.cjs`.
#[test]
fn a_body_var_leaves_the_parameter_of_its_name_to_the_initializers() {
    let folder = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/parameter_scopes"
    );
    let node = std::fs::read_to_string(format!("{folder}/body_vars.node.txt")).expect("answers");
    for mode in [&[][..], &["--safe-mode"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["run", "--extension-id", "parameter-scopes", "--input"])
            .arg(format!("{folder}/body_vars.cjs"))
            .args(mode)
            .output()
            .expect("frankenctl starts");
        assert!(
            output.status.success(),
            "{mode:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("the report is JSON");
        let printed: Vec<&str> = report["console_output"]
            .as_array()
            .expect("console output")
            .iter()
            .map(|entry| entry["message"].as_str().expect("a message"))
            .collect();
        assert_eq!(printed, node.lines().collect::<Vec<_>>(), "{mode:?}");
    }
}
