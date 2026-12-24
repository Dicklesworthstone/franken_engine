//! Unbraced statement bodies on the line after their header, `else` on its
//! own line after an unbraced consequent, and a `do` body's `while` on its
//! own line. Before this change every one of these failed to parse ("empty
//! expression statement", "unseparated expression sequence", "invalid
//! assignment target"): the logical-line merger joined a header's next line
//! only when it started with `{` (Allman style), and joined `else` only
//! after a `}`. Test262 statements/if/S12.5_A1.2_T1.js, S12.5_A12_T1.js and
//! statements/for/scope-head-lex-open.js failed from it in the 2026-09-27
//! sample; it is a very common style in ES5-era packages. Expected values
//! are Node v22.2.0's for the same programs.

use frankenengine_engine::HybridRouter;

fn eval_to_string(source: &str) -> String {
    match HybridRouter::default().eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERROR: {err:?}"),
    }
}

/// A loop or `if` whose unbraced body is another header with its own
/// unbraced body on the following line, the layout bundlers (bun, esbuild)
/// emit for single-statement bodies: `for (...)\n  if (x)\n    return;`.
/// Only the first header was joined with its next line, so the inner `if`
/// got an empty consequent ("empty expression statement"); 9 of 37 bundled
/// npm packages (immer, zod, marked, underscore, decimal.js, ...) stopped
/// there. An `else` line pairs with such a nested `if`.
#[test]
fn nested_unbraced_headers_on_following_lines() {
    for (source, node) in [
        (
            "var a = [1, 2], hit = 0, i;\nfor (i = 2;i-- !== 0; )\n  if (a[i] === 2)\n    hit++;\nhit;",
            "1",
        ),
        (
            "function f(a) {\n  var i;\n  for (i = 2;i-- !== 0; )\n    if (!a[i])\n      return false;\n  return true;\n}\n[f([1, 1]), f([0, 1])].join();",
            "true,false",
        ),
        (
            "var n = 0;\nfor (var i = 0; i < 3; i++)\n  for (var j = 0; j < 2; j++)\n    n++;\nn;",
            "6",
        ),
        (
            "var i = 3, c = 0;\nwhile (i-- !== 0)\n  if (i % 2)\n    c++;\n  else\n    c += 10;\nc;",
            "21",
        ),
        (
            "var o = {a: 1, b: 2}, s = '';\nfor (var k in o)\n  if (o[k] > 1)\n    s += k;\ns;",
            "b",
        ),
        (
            "var t = 0;\nif (t === 0)\n  for (var q = 0; q < 3; q++)\n    t += q;\nt;",
            "3",
        ),
        // A `{` inside a header's parentheses (an object literal argument,
        // a destructuring pattern) is not a braced body; js-yaml's bundled
        // visitNode writes `if (visitNode(item, visitor, {` across lines.
        (
            "function visit(n, ctx) { return n === ctx.stop; }\nfunction f(items) {\n  for (const item of items)\n    if (visit(item, {\n      stop: 3\n    }))\n      return \"hit \" + item;\n  return \"none\";\n}\n[f([1, 2, 3]), f([1])].join();",
            "hit 3,none",
        ),
        (
            "var seen = [];\nfor (const { k, v } of [{ k: \"a\", v: 1 }, { k: \"b\", v: 2 }])\n  seen.push(k + v);\nseen.join();",
            "a1,b2",
        ),
        (
            "var o = { a: 1 }, r = \"no\";\nif ({ a: 1 }.a === o.a)\n  r = \"yes\";\nr;",
            "yes",
        ),
        ("var n = 0;\nwhile ([{ x: 1 }][n])\n  n++;\nn;", "1"),
    ] {
        assert_eq!(eval_to_string(source), node, "{source}");
    }
}

#[test]
fn bodies_and_clauses_on_following_lines() {
    for (source, node) in [
        ("var n = 0;\nif (!n)\n\tn = 1;\nn;", "1"),
        ("var n = 0;\nif (n)\n  n = 1;\nelse\n  n = 2;\nn;", "2"),
        ("var n = 0;\nif (n) n = 1;\nelse n = 3;\nn;", "3"),
        (
            "var n = 5, r;\nif (n < 3) r = 'a';\nelse if (n < 6) r = 'b';\nelse r = 'c';\nr;",
            "b",
        ),
        (
            "var s = 0;\nfor (var i = 0; i < 3; i++)\n  s += i;\ns;",
            "3",
        ),
        ("var k = 0;\nwhile (k < 4)\n  k++;\nk;", "4"),
        ("var e = 0;\ndo\n  e++;\nwhile (e < 3);\ne;", "3"),
        // One line, and an empty-statement body.
        ("var e = 0; do e++; while (e < 3); e;", "3"),
        ("var f = 0; do ; while (f++ < 2); f;", "3"),
        ("var n = 0;\nif (!n)\n  // set it\n  n = 7;\nn;", "7"),
        // An Allman `else if` block after an unbraced consequent (papaparse
        // 5.4.1's mainThreadReceivedMessage).
        (
            "var e = {b: 1}, r = 0;\nif (e.a)\n\tr = 1;\nelse if (e.b)\n{\n\tr = 2;\n}\nr;",
            "2",
        ),
        (
            "var e = {}, r = 0;\nif (e.a) r = 1;\nelse if (e.b)\n{\n\tr = 2;\n}\nelse\n{\n\tr = 3;\n}\nr;",
            "3",
        ),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

#[test]
fn completed_statements_are_not_extended() {
    for (source, node) in [
        // A block after a completed unbraced if is its own statement.
        ("var n = 0;\nif (!n)\n  n = 1;\n{ n += 10; }\nn;", "11"),
        // A do-while that relies on ASI ends at its condition.
        ("var d = 0;\ndo {\n  d++;\n} while (d < 2)\nd;", "2"),
        // Allman-style do-while: the condition joins its do statement.
        ("var a = 0;\ndo {\n  a++;\n}\nwhile (a < 3);\na;", "3"),
        // An empty-statement loop body is complete on its own line.
        ("var p = 0;\nwhile (p++ < 2);\np;", "3"),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

/// A do statement as the unbraced body of an `if` or a loop, which js-yaml's
/// bundle writes as `if (...)\n  do\n    ch = ...;\n  while (...);`. The
/// splitter recognised a do statement waiting for its `while` only when the
/// clause began with `do`, so the `;` after the do body ended the whole if
/// statement ("do-while statement requires 'while' after body") and the
/// `while` became a loop of its own.
#[test]
fn do_while_as_an_unbraced_body() {
    for (source, node) in [
        (
            "var x = 0, c = true;\nif (c)\n  do\n    x++;\n  while (x < 3);\nx;",
            "3",
        ),
        (
            "var x = 0, c = true;\nif (c) do x++; while (x < 3);\nx;",
            "3",
        ),
        (
            "var x = 0, c = true;\nif (c) do { x++; } while (x < 3);\nx;",
            "3",
        ),
        (
            "var x = 0, c = false;\nif (c)\n  do\n    x++;\n  while (x < 3);\nelse x = 9;\nx;",
            "9",
        ),
        (
            "var x = 0, n = 0;\nwhile (n++ < 2)\n  do x++; while (x % 3);\n[x, n].join();",
            "6,3",
        ),
        (
            "var s = \"ab#cd\\nef\", p = 2, ch = s.charCodeAt(p), hits = [];\nif (ch === 35)\n  do\n    ch = s.charCodeAt(++p);\n  while (ch !== 10 && ch === ch);\nhits.push(p);\nwhile (p < 4) p++;\n[p, hits].join();",
            "5,5",
        ),
        ("var x = 0;\nl: do x++; while (x < 2);\nx;", "2"),
        // The do statement is the body of the last `else if` (pako's
        // deflate): its `while` lines up with the else clause, not the if.
        (
            "var count = 3, out = [];\nif (false) out.push('a');\nelse if (count > 0)\n  do\n    out.push(count);\n  while (--count !== 0);\nelse out.push('z');\nout.join();",
            "3,2,1",
        ),
        (
            "var n = 2, o = [];\nfor (let i = 0; i < 2; i++)\n  if (i) o.push('x');\n  else if (n)\n    do\n      o.push(n);\n    while (--n);\n  else o.push('z');\no.join();",
            "2,1,x",
        ),
        // The do statement's own body is a header chain (pako's inflate:
        // `do\n  if (++s.strstart <= max_insert)\n    hash_head = ...;\nwhile
        // (...)`): `do if (c)` was not seen waiting for its body, so the
        // body line became a statement of its own.
        (
            "var n = 3, hits = 0, m = 5;\ndo\n  if (++hits <= m)\n    m--;\nwhile (--n !== 0);\n[hits, m].join();",
            "3,2",
        ),
        (
            "var s = 0, k = 2;\ndo\n  for (var i = 0; i < 2; i++)\n    s += i;\nwhile (--k);\ns;",
            "2",
        ),
        (
            "var n = 2, h = 0;\ndo\n  if (n > 5)\n    h = 1;\n  else\n    h += n;\nwhile (--n);\nh;",
            "3",
        ),
        // A while loop as the body: the condition is the last `while (...)`,
        // not the first `while` in the text (nor one in an identifier or a
        // string).
        (
            "var a = 0, b = 2;\ndo\n  while (a < 3)\n    a++;\nwhile (--b);\n[a, b].join();",
            "3,0",
        ),
        (
            "var a = 0, b = 2; do while (a < 3) a++; while (--b); [a, b].join();",
            "3,0",
        ),
        (
            "var awhile = 0;\ndo awhile++; while (awhile < 2);\nawhile;",
            "2",
        ),
        (
            "var s = \"\", k = 2;\ndo\n  s += \"while(\";\nwhile (--k);\ns;",
            "while(while(",
        ),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

#[test]
fn empty_statement_bodies() {
    // `while (x);` / `for (...);` failed with "empty expression statement":
    // the splitter treated the body `;` as a terminator.
    for (source, node) in [
        ("for (var i = 0; i < 3; i++); i;", "3"),
        ("var a = [1, 2, 0, 4], j; for (j = 0; a[j]; j++); j;", "2"),
        ("var z = 0; if (z) ; else z = 9; z;", "9"),
        ("var w = 3; while (w-- > 0) ; w;", "-1"),
        // After a bare label the `;` is the label's body.
        ("var v = 1; L: ; v;", "1"),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

/// An Allman `{` on the line after a header whose parentheses hold braces of
/// their own: a callback body (papaparse 5.4.1's JsonToCsv unpackConfig,
/// `if (... && !Papa.BAD_DELIMITERS.filter(function (value) { ... }).length)`)
/// or a default parameter's object. A brace inside the parentheses was taken
/// for the header's own body, so the next line's `{` was not joined ("empty
/// expression statement"). Expected values are Node v22.2.0's.
#[test]
fn allman_brace_after_a_header_holding_braces() {
    for (source, node) in [
        (
            "var a = [1, 2], d = 'x', r = 0;\nif (typeof d === 'string'\n    && !a.filter(function (v) { return d.indexOf(v) !== -1; }).length)\n{\n  r = 3;\n}\nr;",
            "3",
        ),
        ("function f(o = { k: 1 })\n{\n  return o.k;\n}\nf();", "1"),
        (
            "var n = 0;\nwhile ([1, 2].some(function (v) { return v > n; }))\n{\n  n++;\n}\nn;",
            "2",
        ),
        (
            "var s = '';\nfor (var k in { a: 1, b: 2 })\n{\n  s += k;\n}\ns;",
            "ab",
        ),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

/// ES2020 13.1.1: `yield` is not a label inside a generator or in strict
/// code, nor `await` inside an async function, however it is spelled. Before
/// `L: ;` parsed, an empty-bodied `yield: ;` was refused for that reason
/// instead (Test262 async-gen-method yield-as-label-identifier*.js). Each
/// program is a SyntaxError in Node v22.2.0.
#[test]
fn yield_and_await_are_not_labels_where_they_are_reserved() {
    for source in [
        "function* g() { yield: ; }",
        "function* g() { yield: x; }",
        "var C = class { static async *gen() { yi\\u0065ld: ; } };",
        "'use strict'; yield: ;",
        "async function f() { await: ; }",
    ] {
        let result = eval_to_string(source);
        assert!(
            result.contains("cannot be a label here"),
            "`{source}`: {result}"
        );
    }
    // Elsewhere both are ordinary labels.
    for (source, node) in [
        ("var n = 0; yield: { n = 1; break yield; } n;", "1"),
        (
            "function f() { await: for (;;) break await; return 2; } f();",
            "2",
        ),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
}

/// An unbraced consequent that ends in an object literal or a function body
/// (zod: `if (mime.length === 0) _json.not = {}; else if ...`). The splitter
/// ended the `if` at that closing brace, so `; else ...` became a statement
/// of its own ("unseparated expression sequence").
#[test]
fn unbraced_consequent_ending_in_a_brace() {
    for (source, node) in [
        (
            "var j = {}; if (1) j.x = {}; else j.y = 2; JSON.stringify(j);",
            r#"{"x":{}}"#,
        ),
        (
            "var j = {}, m = [7]; if (m.length === 0) j.not = {}; else if (m.length === 1) \
             j.c = m[0]; else j.a = m.map((v) => ({ c: v })); JSON.stringify(j);",
            r#"{"c":7}"#,
        ),
        (
            "var j = {}, m = [];\nif (m.length === 0)\n  j.not = {};\nelse if (m.length === 1)\n  \
             j.c = m[0];\nelse\n  j.a = 1;\nJSON.stringify(j);",
            r#"{"not":{}}"#,
        ),
        (
            "var f; if (0) f = function () { return 1; }; else f = () => { return 2; }; f();",
            "2",
        ),
        (
            "var o, n = 0; if (1) o = { a: 1 }, n = 5; [o.a, n].join();",
            "1,5",
        ),
    ] {
        assert_eq!(
            eval_to_string(source),
            node,
            "`{source}` must match Node v22.2.0"
        );
    }
    // `if (a) {}; else b` stays a syntax error: that `;` is an empty
    // statement after the if.
    assert!(
        eval_to_string("var b = 0; if (1) { b = 1 }; else b = 2; b;").starts_with("ERROR"),
        "an else after `{{}};` has no if"
    );
}

/// Without semicolons a line break ends most statements, so the text before a
/// clause holds more than the header it belongs to. An `else` on a line of its
/// own lost its body, which then ran as a statement of its own: both branches
/// ran, silently. `else if (c)` and a `do` inside a `do` were refused
/// (bd-635mg). Every program takes each of its branches. Expected values are
/// Node v26.15.1's.
#[test]
fn clauses_without_semicolons_bd_635mg() {
    for (source, node) in [
        (
            r"const log = []
for (const c of [0, 1, 2]) {
  if (c === 0)
    log.push('zero')
  else if (c === 1)
    log.push('one')
  else
    log.push('many')
}
log.join()",
            "zero,one,many",
        ),
        (
            r"function pick(c) {
  if (c)
    return 'yes'
  else
    return 'no'
}
[pick(1), pick(0)].join()",
            "yes,no",
        ),
        (
            r"let n = 0
if (true) { n += 1 }
else
  n += 100
if (false) n += 10
else
  n += 1000
n",
            "1001",
        ),
        (
            r"const log = []
for (const a of [0, 1])
  for (const b of [0, 1])
    if (a)
      if (b)
        log.push('ab')
      else
        log.push('a')
    else
      log.push('none')
log.join()",
            "none,none,a,ab",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    log.push('c')
  else for (let i = 0; i < 2; i++)
    log.push(i)
log.join()",
            "0,1,c",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    log.push('c')
  else do
    log.push(log.length)
  while (log.length < 2)
log.join()",
            "0,1,c",
        ),
        (
            r"const log = []
let i = 0
do
  do
    log.push(i++)
  while (i % 3)
while (i < 5)
log.join()",
            "0,1,2,3,4,5",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    log.push('c')
  else try {
    throw c
  }
  catch (error) {
    log.push('caught', error)
  }
  finally {
    log.push('finally')
  }
log.join()",
            "caught,0,finally,c",
        ),
        (
            r"const log = []
for (const c of [0, 1, 2])
  if (c === 0)
  {
    log.push('zero')
  }
  else if (c === 1)
  {
    log.push('one')
  }
  else
  {
    log.push('many')
  }
log.join()",
            "zero,one,many",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    switch (c)
    {
      case 1:
        log.push('one')
      default:
        log.push('more')
    }
  else
    log.push('else')
log.join()",
            "else,one,more",
        ),
        (
            r"const log = []
let i = 4
while (i--)
  if (i === 1)
    continue
  else
    log.push(i)
log.join()",
            "3,2,0",
        ),
        (
            r"const log = []
outer: for (const a of [1, 2, 3])
  for (const b of [1, 2, 3])
    if (a === b)
      continue outer
    else if (a + b === 5)
      break outer
    else
      log.push(a * b)
log.join()",
            "2,3",
        ),
        (
            r"const log = []
const a = 1
const b = 2
;[a, b].forEach((x) => log.push(x))
;(() => log.push('called'))()
;`${a}`.split('').forEach((x) => log.push(x))
log.join()",
            "1,2,called,1",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c) // first
    log.push('c')
  /* between */
  else // second

    // third
    log.push('else')
log.join()",
            "else,c",
        ),
        (
            r"const log = []
for (const text of ['x', 'y'])
  if (/^x$/.test(text))
    log.push(text.replace(/x/, 'else'))
  else if (/[/;]|y/.test(text))
    log.push(function () { return 'while' }())
log.join()",
            "else,while",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    log.push({ else: 1 }.else)
  else
    log.push({ while: 2 }
      .while)
log.join()",
            "2,1",
        ),
        (
            r"const log = []
for (const c of [0, 1])
  if (c)
    log.push('c'),
    log.push('d')
  else
    log.push('e',
      'f')
log.join()",
            "e,f,c,d",
        ),
        (
            r"function count(n) {
  let steps = 0
  do {
    if (n % 2)
      n = 3 * n + 1
    else
      n /= 2
    steps++
  } while (n > 1)
  return steps
}
count(6)",
            "8",
        ),
        (
            r"var a = 0
if (a)
  a = 1
else
if (true)
  a = 2
else
  a = 3
a",
            "2",
        ),
        (
            r"var a = 0
if (a == 0
  && true)
  a = 1
else if (a
  || true)
  a = 2
a",
            "1",
        ),
        (
            r"const f = (c) => {
  if (c)
    throw new Error('x')
  else if (c === 0)
    return 1
  return 2
}
[f(0), f(false)].join()",
            "1,2",
        ),
    ] {
        assert_eq!(eval_to_string(source), node, "`{source}`");
    }
    // A clause still needs its own statement right before it.
    for source in [
        "var a = 0\nif (a)\n  a = 1\na = 2\nelse\n  a = 3",
        "var a = 0\nif (a) a = 1; a = 2; else a = 3",
        "var a = 0\nelse\n  a = 3",
        "var a = 0\ntry { a = 1 }\na = 2",
        "var a = 0\ndo\n  a++\na = 2\nwhile (a < 1)",
    ] {
        assert!(eval_to_string(source).starts_with("ERROR"), "`{source}`");
    }
}

/// `1.1.toPrecision` and `1.5.n` were read as malformed BigInt literals
/// (bd-635mg): the letters after the second point are a property name.
#[test]
fn a_number_may_be_followed_by_a_member_bd_635mg() {
    for (source, node) in [
        ("1.25.toPrecision(2)", "1.3"),
        ("[1.5.n, .5.in, 1e3.in, 0x1f.in].join('|')", "|||"),
        (
            "[5..toString(), 1.5.constructor.name, 7n].join()",
            "5,Number,7",
        ),
    ] {
        assert_eq!(eval_to_string(source), node, "`{source}`");
    }
    for source in ["1.5n", "1.n1n", "1e3n"] {
        assert!(eval_to_string(source).starts_with("ERROR"), "`{source}`");
    }
}

/// The methods after a field that a line break ended were dropped without an
/// error when their name was computed (undici and redis are written so).
#[test]
fn a_field_without_semicolon_ends_before_the_methods_bd_635mg() {
    for (source, node) in [
        (
            r"const k = 'key'
class A {
  logs = []

  clear () {
    this.logs = []
  }

  [k] (entry) {
    return this.logs.push(entry)
  }

  * [Symbol.iterator] () {
    yield* this.logs
  }
}
const a = new A()
a[k](4)
;[a[k](5), [...a], Object.getOwnPropertyNames(A.prototype)].join('|')",
            "2|4,5|constructor,clear,key",
        ),
        (
            r"class A {
  #n
  constructor (n) { this.#n = n }

  ['get' + 1] () { return this.#n }

  static ['make'] () { return new A(8) }
}
A.make().get1()",
            "8",
        ),
        (
            r"class A {
  a = { n: 1 }
    .n
  b = [1, 2]
    [1]
  c = this.a ? {} : 0
  d = function () { return this.a }
    .bind({ a: 6 })
  e () { return this.d() }
}
const o = new A()
;[o.a, o.b, typeof o.c, o.e()].join()",
            "1,2,object,6",
        ),
    ] {
        assert_eq!(eval_to_string(source), node, "`{source}`");
    }
}

#[test]
fn a_keyword_after_a_dot_ends_its_line_bd_635mg() {
    for (source, node) in [
        (
            r"function f(it) {
  const a = it.throw
  const b = it?.case
  const c = it.typeof
  return [a, b, c].join()
}
f({ throw: 1, case: 2, typeof: 3 })",
            "1,2,3",
        ),
        (
            r"class A {
  #delete = 4
  read () {
    const v = this.#delete
    return typeof v
  }
}
new A().read()",
            "number",
        ),
        (
            r"const it = { throw: (v) => v + 1, void: [7] }
const a = it.throw
  (1)
const b = it.void
  [0]
;[a, b].join()",
            "2,7",
        ),
        ("function f() { return.5 } f()", "0.5"),
        ("function f(a) { return.5*a+.25 } f(2)", "1.25"),
        ("try { throw.5 } catch (e) { e }", "0.5"),
        (
            "class A { #x; static has(o) { return#x in o } } [A.has(new A()), A.has({})].join()",
            "true,false",
        ),
    ] {
        assert_eq!(eval_to_string(source), node, "`{source}`");
    }
}

/// A `;` is inserted before `else` and `while` only at a line break, and a
/// clause without its statement is an error (as Node reads all of these).
#[test]
fn a_clause_needs_a_line_break_or_a_semicolon_before_it_bd_635mg() {
    for source in [
        "let a = 1; if (a) a = 2 else a = 3; a",
        "let a = 1; if (a) a = {} else a = 3; a",
        "let a = 1; if (a) a++ /* x */ else a = 3; a",
        "let a = 1; if (a) a = (\n1) else a = 3; a",
        "let a = 1; if (a) if (a) a = 2\nelse a = 3 else a = 4; a",
        "let a = 1; do a++ while (a < 3); a",
        "let a = 1; if (a) a = 0 while (a) a = 0; a",
        "let a = 1; if (a) a = 2; else",
        "let a = 1; if (a) { a = 2 } else\n",
        "function f(a) { if (a) return 1 else return 2 } f(1)",
    ] {
        assert!(eval_to_string(source).starts_with("ERROR"), "`{source}`");
    }
    for (source, node) in [
        ("let a = 1; if (a) a = 2 /* \n */ else a = 3; a", "2"),
        ("let a = 0; if (a) a = 2; else a = 3; a", "3"),
        ("let a = 0; do a++; while (a < 3) a", "3"),
        ("let a = 0; do a++\nwhile (a < 3) a", "3"),
        (
            "let a = 0; if (a) do a++; while (a < 3)\n; else a = 5; a",
            "5",
        ),
        (
            "let a = 1; if (a) do a++; while (a < 3)\n;\nelse a = 5; a",
            "3",
        ),
        ("let a = 1; do a++; while (a < 3)\n; a", "3"),
        (
            "const o = { else: 4 }; let a = 1; if (a) a = o\n.else\nelse a = 5; a",
            "4",
        ),
    ] {
        assert_eq!(eval_to_string(source), node, "`{source}`");
    }
}
