//! bd-9vouw.424: a for-in/of head may assign a member of an array or object
//! literal (`for ([t][0].k in o)`, sloppy `for ([let][0] in o)`): the bracket
//! group is the member's object, not a destructuring pattern. The parser
//! took it for a pattern and rejected the loop. A binding pattern the parser
//! cannot read is invalid source, a SyntaxError a program can catch from
//! `Function(...)`; it was refused as unsupported syntax, which ended the
//! run. The expected line is Node v22.2.0's.

use frankenengine_engine::HybridRouter;

#[test]
fn literal_member_heads_assign_and_invalid_bindings_are_syntax_errors() {
    let source = r#"var t = {};
for ([t][0].k in { a: 1, b: 2 });
var u = {};
for ({ x: u }.x.v of [7, 8]);
var let = 'unused';
for ([let][0] in { c: 1 });
console.log(t.k, u.v, ['z;x', 'var x / = 1;', 'var a.b = 1', 'let [a]b = 1'].map(function (source, index) {
  try { index === 0 ? Function(source, '') : Function(source); return 'parsed'; } catch (error) { return error.name; }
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
        ["b 8 SyntaxError SyntaxError SyntaxError SyntaxError"]
    );
}
