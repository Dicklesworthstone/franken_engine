//! bd-9vouw.406: a regular expression literal's flags are every
//! IdentifierPart character after its closing slash (ES2020 11.8.5), so
//! `/./G`, `/./\u0067`, `/a/gg` and `/a/instanceof` are SyntaxErrors, and a
//! group that opens with `(?` must be a lookaround, a named or non-capturing
//! group, or a modifier group `(?ims-ims:...)` (ES2025 22.2.1). The engine
//! stopped the flags at the first other letter (leaving a stray name) and
//! took `(?ms-i)`, `(?-s)` and `(?u:a)` as the `regex` crate's own flag
//! groups. Valid flags, groups and divisions still compile and run. The
//! lines are Node v22.2.0's.

use frankenengine_engine::HybridRouter;

#[test]
fn regexp_escape_is_a_versioned_first_class_function_and_never_coerces() {
    use frankenengine_engine::runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};
    for target in [Node22, Node24, Node26, Node22] {
        let mut router = HybridRouter::with_node_builtins(target);
        let check = router.eval("typeof RegExp.escape;").unwrap();
        if target == Node22 {
            assert_eq!(check.value, "undefined");
            continue;
        }
        assert_eq!(check.value, "function");
        let outcome = router.eval(r#"
            const f = RegExp.escape;
            const d = Object.getOwnPropertyDescriptor(RegExp, "escape");
            console.log(typeof f, f.name, f.length, d.value === f, d.writable, d.enumerable, d.configurable, Object.getOwnPropertyNames(RegExp).includes("escape"));
            try { new f("x"); } catch (e) { console.log(e.name); }
            let calls = 0, rejected = 0;
            for (const x of [1, true, undefined, null, {}, new String("a"), 1n, Symbol(), {toString(){ calls++; return "x"; }}]) {
                try { f(x); } catch (e) { if (e instanceof TypeError) rejected++; }
            }
            console.log(calls, rejected, f("a-b/c\n"), f("\ud800Z\udfff💛"));
            const literal = "x.y+z[ab] || ^$💛";
            console.log(new RegExp("^" + f(literal) + "$", "u").test(literal));
            RegExp.escape = s => "custom";
            console.log(RegExp.escape("x"), f.call(null, "bar"), delete RegExp.escape, typeof RegExp.escape, f("z"));
        "#).unwrap();
        let lines: Vec<_> = outcome
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(
            lines,
            [
                "function escape 1 true true false true true",
                "TypeError",
                r"0 9 \x61\x2db\/c\n \ud800Z\udfff💛",
                "true",
                r"custom \x62ar true undefined \x7a",
            ]
        );
    }
}

/// Node 26.15.0's results for literals, constructors and repeated calls
/// through the compiled pattern cache.
#[test]
fn scoped_flags_are_lexical_and_leave_the_outer_regexp_unchanged() {
    let source = r#"
        let a = /^(?is:A.(?-is:b.)(?i:c))D$/;
        console.log(a.test("a\nbxCD"), a.test("a\nBxCD"), a.test("a\nb\nCD"), a.test("a\nbxCd"));
        console.log(a.flags.length, a.dotAll, a.ignoreCase, a.multiline);
        for (const c of ["ſ", "K", "é"]) {
            console.log(/^(?i:\b\w\b)$/u.test(c), /^(?i:\B\W\B)$/u.test(c),
                /^(?i:[\W])$/u.test(c), /^(?-i:\W)$/iu.test(c), /^(?i:\W)$/.test(c));
        }
        let m = /(?<=((?i:ab)))(?<mid>c)(?i:\1)\k<mid>/d.exec("AbcaBc");
        console.log(m[0], m[1], m.groups.mid, m.index, m.indices[1].join());
        console.log(/(?m-:^Ab$)/.test("\u2028Ab\r"), /(?-m:^Ab$)/m.test("\nAb\n"));
        console.log('xXX'.replace(/(?i:(x))(?-i:x)?/g, '[$1]'));
        const re = new RegExp("(?i-:a)(?-i:b)", "g");
        console.log(Array.from('Ab AB ab'.matchAll(re), m => m.index).join(), re.flags, re.lastIndex);
        console.log(/^(?i-:[[a-z]--[aeiou]])$/v.test('B'), /^(?i-:[[a-z]--[aeiou]])$/v.test('A'));
        console.log(/^(?s-:.[a&&a])(?-s:.)$/v.test('\naX'), /^(?s-:.[a&&a])(?-s:.)$/v.test('\na\n'));
        for (const bad of ["(?-:x)", "(?i-i:x)", "(?ms--i:x)"]) {
            try { new RegExp(bad); console.log("accepted"); } catch (e) { console.log(e.name); }
        }
    "#;
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("evaluate scoped modifiers");
    let lines: Vec<_> = outcome
        .console_output
        .iter()
        .map(|e| e.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "true false false false",
            "0 false false false",
            "true false false true true",
            "true false false true true",
            "false true true true true",
            "caBc Ab c 2 0,2",
            "true false",
            "[x][X][X]",
            "0,6 g 0",
            "true false",
            "true false",
            "SyntaxError",
            "SyntaxError",
            "SyntaxError",
        ]
    );
}

#[test]
fn regexp_flags_and_group_openers_are_checked_at_parse_time() {
    let source = r#"
var cases = ["x = /./G;", "x = /./\\u0067;", "x = /a/gg;", "x = /a/instanceof RegExp;", "x = /(?ms-i)/;", "x = /(?-s)/;", "x = /(?-u:a)/;", "x = /(?u:a)/;", "x = /(?ii:a)/;", "x = /(?-:a)/;", "x = /a/gimsy;", "x = /a/dgimsy;", "x = /a/v;", "x = /a/g.test('a');", "x = /a/ instanceof RegExp;", "x = /(?:a)(?=b)(?!c)/;", "x = /(?<n>a)(?<=a)(?<!b)/;", "x = /[(?ms)]/;", "x = 4 /2/ 1;", "x = /a/g\n.source;"];
console.log(cases.map(function (s, i) { try { Function(s); return i + ':ok'; } catch (e) { return i + ':' + e.name; } }).join(' '));
console.log(/a/g.flags, /b/.source, /(?:x)y/.exec('xy')[0], 'aB'.replace(/b/i, 'c'), 8 /2/ 2);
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
            "0:SyntaxError 1:SyntaxError 2:SyntaxError 3:SyntaxError 4:SyntaxError 5:SyntaxError 6:SyntaxError 7:SyntaxError 8:SyntaxError 9:SyntaxError 10:ok 11:ok 12:ok 13:ok 14:ok 15:ok 16:ok 17:ok 18:ok 19:ok",
            "g b xy ac 2",
        ]
    );
}
