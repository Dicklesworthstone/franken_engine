//! bd-9vouw.420 / .421 / .423: source that is invalid by the specification
//! is a SyntaxError a program can catch. `Function(body)` turns the parser's
//! InvalidSyntax into a SyntaxError; these bodies were rejected as
//! unsupported syntax instead, which aborts the whole run (an uncatchable
//! module parse failure). The expected line is Node v22.2.0's.

use frankenengine_engine::HybridRouter;

#[test]
fn invalid_function_bodies_throw_catchable_syntax_errors() {
    let source = r#"var bodies = [
  "super.x",
  "'\\x0'",
  "`\\u{110000}`",
  "({ __proto__: 1, __proto__: 2 })",
  "({ a = 1 })",
  "class A { get # m() {} }",
  "do x; y",
  "() => {}.x",
  "a?.1",
];
console.log(bodies.map(function (body) {
  try { Function(body); return 'parsed'; } catch (error) { return error.name; }
}).join(' '));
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
            "SyntaxError SyntaxError SyntaxError SyntaxError SyntaxError SyntaxError SyntaxError SyntaxError SyntaxError"
        ]
    );
}
