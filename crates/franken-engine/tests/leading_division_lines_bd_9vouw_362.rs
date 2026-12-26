//! bd-9vouw.362: a line starting with `/` after a line that ends an
//! expression continues it as a division (ES2020 11.9.1: no semicolon is
//! inserted; the goal symbol after an expression is InputElementDiv).
//! `x = 18⏎/⏎2⏎/⏎9` is 1 and `a⏎/g/i` is a / g / i; the parser started a
//! new statement with a regex literal, which computed 18 and, for
//! `(total)⏎  / count;`, failed the whole script. A comment line in between
//! is skipped; after a block `}`, `return` and `;` a leading `/` still starts
//! a regex statement. The line is Node v22.2.0's (Bun 1.4.2 agrees).

use frankenengine_engine::HybridRouter;

/// Nothing but a division can follow `i++`, also across a line break. The
/// value was 8 for `r = i++⏎/a/g` (bd-ixahl). A `++` on a line of its own is a
/// prefix, and what it updates can start with a regular expression. The
/// answers are Node v22.24.0's.
#[test]
fn a_slash_after_an_update_and_a_line_break_divides() {
    let rows = [
        ("r = i++\n/ 2", "4"),
        ("r = i++\n/a/g", "1"),
        ("r = i--\n/a/g", "1"),
        ("r = o.n++\n/a/g", "0.125"),
        ("r = l[0]--\n/a/g", "0.125"),
        ("r = -i++\n/a/g", "-1"),
        ("r = i++ // comment\n/a/g", "1"),
        ("r = i++ /* line\nbreak */ /a/g", "1"),
        ("r = i++\n\n// comment\n/a/g", "1"),
        ("r = i++\n/a/ /b/.source.length", "2"),
        ("r = i++\n/ (a) / g", "1"),
        ("r = f(i++\n/ (a) / g)", "1"),
        ("r = [i++\n/ (a) / g][0]", "1"),
        ("r = `${i++\n/ (a) / g}`", "1"),
        ("r = i ? i++\n/a/g : 0", "1"),
        ("r = (() => i++\n/a/g)()", "1"),
        ("function u() { return i++\n/a/g }\nr = u()", "1"),
        ("var p = 0, q = i--\n/a/g, s = 1; r = q + s", "2"),
        ("i++\n/=2; r = i", "SyntaxError"),
        ("i++\n(r = 'a call cannot follow')", "a call cannot follow"),
        (
            "i++\n;/a/g.exec('a'); r = 'after a semicolon'",
            "after a semicolon",
        ),
        ("var re = /x/; i\n++\n/x/.lastIndex; r = i", "8"),
        (
            "if (i)\n/a/.exec('a') && (r = 'after a head')",
            "after a head",
        ),
        ("r = [...\n/a/g[Symbol.matchAll]('aa')].length", "2"),
    ];
    for (row, expected) in rows {
        let source = format!(
            "var g = 2, i = 8, a = 4, o = {{ n: 1 }}, l = [1], r; function f(x) {{ return x; }}\n\
             {row};\nconsole.log(r);"
        );
        let said = match HybridRouter::default().eval(&source) {
            Ok(outcome) => outcome
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect::<Vec<_>>()
                .join("\n"),
            Err(error) if error.to_string().contains("yntax") => "SyntaxError".to_string(),
            Err(error) => error.to_string(),
        };
        assert_eq!(said, expected, "{row}");
    }
}

#[test]
fn a_line_starting_with_a_slash_continues_as_division() {
    let source = r#"
var out = [];
var x = 18
/
2
/
9
;
out.push('chain=' + x);
var a = 10, g = 2, i = 1;
var y = a
/g/i;
out.push('flags-like=' + y);
var total = 84, count = 4;
var avg = (total)
  / count;
out.push('paren=' + avg);
var arr = [9, 3];
var q = arr[0]
  // a comment line in between
  / arr[1];
out.push('comment=' + q);
var s = 'abcabc';
var str = s.length
/ 3;
out.push('member=' + str);
function f() { return 7 }
var r = f()
/ 7;
out.push('call=' + r);
var tpl = `${4}`
/ 2;
out.push('template=' + tpl);
var block = {};
if (true) {}
/b/.test('abc') && out.push('regex-after-block');
function h() {
  return
  /x/.test('x');
}
out.push('return=' + h());
var u;
;/y/.test('y') && out.push('regex-after-semicolon');
var re = /a/g
/ 1;
out.push('regex-then-division=' + re);
console.log(out.join(' '));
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
            "chain=1 flags-like=5 paren=21 comment=3 member=2 call=1 template=2 regex-after-block return=undefined regex-after-semicolon regex-then-division=NaN",
        ]
    );
}
