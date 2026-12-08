//! Template literals evaluate to their cooked template value (ES2020
//! 11.8.6.1): escapes decode as in string literals, a backslash before a
//! line break is a line continuation, and a literal CR LF or CR is LF.
//!
//! The parser keeps quasis raw (a tagged template reads them as `.raw`) and
//! lowering loaded them as they were, so an untagged template kept every
//! escape as written: `a\nb` was the four characters `a`, `\`, `n`, `b`,
//! and a template that builds a RegExp source or a Windows path kept each
//! backslash doubled (luxon's ISO zone pattern failed to compile).
//! Expected strings are what Node v22.2.0 prints for the same programs.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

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
fn escapes_cook_in_untagged_templates() {
    check(
        r"JSON.stringify(`a\nb\tc`) + ':' + `a\nb`.length;",
        r#""a\nb\tc":3"#,
    );
    check(r"`a\\[b`.length + ':' + `a\\[b`;", r"4:a\[b");
    check(r"JSON.stringify(`\x41\u0042\u{43}\0`);", r#""ABC\u0000""#);
    check(r#"`q\`r\$s\{t\'u\" v`;"#, r#"q`r$s{t'u" v"#);
    check(
        r"var dir = 'Users'; `C:\\${dir}\\x` + ':' + `${dir}\n`.length;",
        r"C:\Users\x:6",
    );
}

#[test]
fn a_template_built_regexp_source_keeps_single_backslashes() {
    // luxon builds its ISO zone pattern this way.
    check(
        r"var s = 'S'; var src = `(?:${s}?(?:\\[(${s})\\])?)?`; src + ' ' + new RegExp(src).test('S[S]') + ' ' + new RegExp(src).exec('S[S]')[1];",
        r"(?:S?(?:\[(S)\])?)? true S",
    );
}

#[test]
fn line_continuations_and_line_terminators() {
    // `\` then a line break contributes nothing; a CR LF or CR in the
    // template text is LF.
    check("JSON.stringify(`x\\\ny`);", r#""xy""#);
    check("JSON.stringify(`x\\\r\ny`);", r#""xy""#);
    check("JSON.stringify(`a\r\nb\rc`);", r#""a\nb\nc""#);
}

#[test]
fn surrogate_escapes() {
    // A lone surrogate escape is one code unit; a pair is one code point.
    check(
        r"(`\uD83D\uDE00` === '\u{1F600}') + ':' + `\uD83D`.length + ':' + `\uD83D`.charCodeAt(0);",
        r"true:1:55357",
    );
}

#[test]
fn tagged_templates_see_cooked_and_raw_strings() {
    check(
        r"function t(s) { return JSON.stringify([s[0], s.raw[0]]); } t`a\nb\\c`;",
        r#"["a\nb\\c","a\\nb\\\\c"]"#,
    );
    check(
        "function t(s) { return JSON.stringify([s[0], s.raw[0].length]); } t`x\\\ny`;",
        r#"["xy",4]"#,
    );
}

/// Comments inside a substitution are code comments (bundlers emit
/// `${/* @__PURE__ */ f()}`, as redux's ActionTypes do); they failed to
/// parse ("empty expression statement"). Template text keeps `//`.
#[test]
fn comments_inside_substitutions_are_comments() {
    check(
        "const f = () => 'x'; [`a${/* c */ f()}b`, `a${f() /* trailing */}b`, `a${ // line\n f()}b`, `a${/* } */ f()}b`, `${/* a */ `in${/* b */ f()}`}`, `p // not a comment ${1}`].join('|');",
        "axb|axb|axb|axb|inx|p // not a comment 1",
    );
}

#[test]
fn each_substitution_is_converted_before_the_next_expression() {
    use frankenengine_engine::baseline_interpreter::LaneChoice;
    use frankenengine_engine::eval_with_diagnostics;

    let cases = [
        (
            r#"var trace = [];
               var n = 1;
               var item = { [Symbol.toPrimitive](hint) { trace.push(hint + n); return n; } };
               function read() { trace.push('read' + n); return item; }
               function bump() { n++; return read(); }
               var text = `a${read()}b${bump()}c${bump()}d`;
               text + '|' + trace.join(',');"#,
            "a1b2c3d|read1,string1,read2,string2,read3,string3",
        ),
        (
            r#"var n = 0, sentinel = {}, caught;
               var item = { toString() { throw sentinel; } };
               try { `${item}${++n}`; } catch (err) { caught = err === sentinel; }
               try { `${Symbol()}${++n}`; } catch (err) { caught = caught && err instanceof TypeError; }
               [caught, n].join(',');"#,
            "true,0",
        ),
        (
            r#"var trace = [];
               var item = { toString() { trace.push('convert'); return 'A'; } };
               function* values() { return `${item}:${yield 'paused'}`; }
               var it = values();
               trace.push(it.next().value);
               trace.push(it.next('B').value);
               trace.join(',');"#,
            "convert,paused,A:B",
        ),
        (
            r#"var item = { toString() { throw new Error('unexpected conversion'); } };
               function tag(parts, x, y) { return x === item && y === item; }
               tag`${item}${item}`;"#,
            "true",
        ),
    ];
    for (source, expected) in cases {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let actual = eval_with_diagnostics(source, None, Some(lane))
                .unwrap_or_else(|error| panic!("{lane:?}: {error:?}\n{source}"));
            assert_eq!(actual.value, expected, "{lane:?}: {source}");
        }
    }
}
