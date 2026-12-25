//! bd-9vouw.156 / bd-9vouw.458: without `u`/`v`, a RegExp consumes UTF-16
//! code units, including individual halves of a supplementary character.
//! A quantifier after a surrogate pair repeats only its low half. Both
//! native matchers must preserve this through captures, indices, callbacks,
//! replacement templates, split, and the legacy RegExp statics.
//! The .458 expected results were checked against Node v24.22.1.

#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;

fn eval(source: &str) -> String {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}\nsource: {source}"))
        .value
}

/// The idiom with `?` matches a supplementary character once and nothing in BMP text.
#[test]
fn surrogate_pair_quantifier_idiom_with_optional_low_half() {
    let source = "var re = /[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]?/g;\n\
         var smile = String.fromCodePoint(0x1F600);\n\
         [JSON.stringify(('a' + String.fromCharCode(233) + 'b').match(re)), JSON.stringify(('x' + smile + 'y').match(re)),\n\
          ('x' + smile + 'y').replace(re, '<$&>').length, /^[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]?$/.test(smile), /^[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]?$/.test('')].join(' ');";
    assert_eq!(eval(source), "null [\"😀\"] 6 true false");
}

/// `*`, `+` and braces on the low half.
#[test]
fn surrogate_pair_quantifier_every_quantifier_on_the_idiom() {
    let source = "var smile = String.fromCodePoint(0x1F600), s = 'a' + smile + 'b' + smile + smile;\n\
         function count(re) { var m = s.match(re); return m ? m.length + ':' + m.map(x => x.length).join('') : 'null'; }\n\
         [count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]*/g), count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]+/g), count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]{1}/g),\n\
          count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]{0,3}/g), count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]{1,}?/g), count(/[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]{2}/g)].join(' ');";
    assert_eq!(eval(source), "3:222 3:222 3:222 3:222 3:222 null");
}

/// A pair of escapes, and a high escape followed by a class of lows, quantified on the low half.
#[test]
fn surrogate_pair_quantifier_pair_escape_and_low_class() {
    let source = "var smile = String.fromCodePoint(0x1F600), tone = String.fromCodePoint(0x1F3FC);\n\
         [JSON.stringify(('a' + smile).match(/\\uD83D\\uDE00?/g)), JSON.stringify(('a' + tone).match(/\\uD83C[\\uDFFB-\\uDFFF]?/g)),\n\
          /^\\uD83D\\uDE00+$/.test(smile), /^\\uD83D\\uDE00*$/.test(''), /^(?:\\uD83D\\uDE00)?$/.test(''),\n\
          /^\\uD83C[\\uDFFB-\\uDFFF]{2}$/.test(tone), /\\uD83D\\uDE00?/u.test('a')].join(' ');";
    assert_eq!(eval(source), "[\"😀\"] [\"🏼\"] true false true false true");
}

/// A literal astral character (a surrogate pair in the source) quantified on its low half; the backreference forces the backtracking matcher.
#[test]
fn surrogate_pair_quantifier_literal_astral_character() {
    let source = "var smile = String.fromCodePoint(0x1F600);\n\
         [/^😀?$/.test(''), /^😀?$/.test(smile), /^😀+$/.test(smile), /^😀{2}$/.test(smile + smile),\n\
          JSON.stringify(('a' + smile).match(/😀?/g)), /^(a)😀?\\1$/.test('aa'), /^(a)😀?\\1$/.test('a' + smile + 'a'),\n\
          /^😀?$/u.test('')].join(' ');";
    assert_eq!(
        eval(source),
        "false true true false [\"😀\"] false true true"
    );
}

/// html-entities' nonAsciiPrintable replacer.
#[test]
fn surrogate_pair_quantifier_html_entities_encode_shape() {
    let source = "var re = /[<>'\"&\\x01-\\x08\\x11-\\x15\\x17-\\x1F\\x7f-\\uD7FF\\uE000-\\uFFFF\\uDC00-\\uDFFF]|[\\uD800-\\uDBFF][\\uDC00-\\uDFFF]?/g;\n\
         var s = '<a>' + String.fromCharCode(233) + String.fromCodePoint(0x1F600);\n\
         [s.replace(re, function (c) { var code = c.length > 1 ? c.codePointAt(0) : c.charCodeAt(0); return '&#' + code + ';'; })].join(' ');";
    assert_eq!(eval(source), "&#60;a&#62;&#233;&#128512;");
}

#[test]
fn non_unicode_regexps_match_utf16_units_bd_9vouw_458() {
    let source = r#"
const s = String.fromCodePoint(0x1F600);
[s.replace(/./g, 'x'), s.match(/./g).length, /^..$/.test(s),
 /^.$/.test(s), /^.$/u.test(s), ('a' + s + 'b').split(/(?:)/).length,
 /[😀]/.test(String.fromCharCode(0xD83D)), /\uD83D/.test(s),
 s.search(/\uDE00/), /^[^x]$/.test(s)].join(' ');
"#;
    assert_eq!(eval(source), "xx 2 true false true 4 true true 1 false");
}

#[test]
fn exec_can_start_between_surrogate_halves_bd_9vouw_458() {
    let source = r#"
const s = 'a' + String.fromCodePoint(0x1F600) + 'b';
const re = /./gd;
re.lastIndex = 2;
const m = re.exec(s);
const empty = /(?:)/g;
empty.lastIndex = 2;
const e = empty.exec(s);
[m.index, m[0].charCodeAt(0), m[0].length, re.lastIndex,
 m.indices[0].join(','), e.index, empty.lastIndex,
 [...s.matchAll(/(?:)/g)].map(x => x.index).join(',')].join(' ');
"#;
    assert_eq!(eval(source), "2 56832 1 3 2,3 2 2 0,1,2,3,4");
}

#[test]
fn non_unicode_backtracking_keeps_exact_halves_bd_9vouw_458() {
    let source = r#"
const s = String.fromCodePoint(0x1F600);
const m = /(?<high>.)(?<low>.)(?=a)/d.exec(s + 'a');
[m[0].length, m.groups.high.charCodeAt(0), m.groups.low.charCodeAt(0),
 m.indices.groups.low.join(','), /^(.)\1$/.test(s),
 /^(..)(?:\1)$/.test(s + s), /(?<=\uD83D)\uDE00/.exec(s).index,
 /^(.)(?=\uDE00)\uDE00$/.test(s)].join(' ');
"#;
    assert_eq!(eval(source), "2 55357 56832 1,2 false true 1 true");
}

#[test]
fn quantified_low_halves_are_independent_atoms_bd_9vouw_458() {
    let source = r#"
const s = String.fromCodePoint(0x1F600);
const low = String.fromCharCode(0xDE00);
[s.match(/😀??/)[0].length, s.match(/\uD83D\uDE00{0}/)[0].charCodeAt(0),
 /^\uD83D\uDE00{2}$/.test(s + low), /^😀+$/.test(s + low),
 /^😀+$/u.test(s + s), /^😀+$/u.test(s + low)].join(' ');
"#;
    assert_eq!(eval(source), "1 55357 true true true false");
}

#[test]
fn replacements_and_split_preserve_lone_surrogates_bd_9vouw_458() {
    let source = r#"
const s = String.fromCodePoint(0x1F600);
const swapped = s.replace(/(.)(.)/, '$2$1');
const positions = [];
const replaced = s.replace(/./g, (match, offset, input) => {
    positions.push(offset + ':' + match.charCodeAt(0) + ':' + (input === s));
    return match;
});
const split = s.split(/(?:)/);
[swapped.charCodeAt(0), swapped.charCodeAt(1), replaced === s,
 positions.join(','), split[0].charCodeAt(0), split[1].charCodeAt(0),
 s.replace(/./gu, 'u')].join(' ');
"#;
    assert_eq!(
        eval(source),
        "56832 55357 true 0:55357:true,1:56832:true 55357 56832 u"
    );
}

#[test]
fn lone_surrogates_and_private_use_text_do_not_alias_bd_9vouw_458() {
    let source = r#"
const high = String.fromCharCode(0xD83D), low = String.fromCharCode(0xDE00);
const privateUse = String.fromCodePoint(0xF003D);
[ /\uD83D/.test(high), /\uDE00/.test(low), /\uD83D/.test(low),
 /\uD83D/.test(privateUse), /😀/.test(high + low),
 high.match(/./)[0].charCodeAt(0), privateUse.match(/./g).length,
 /^[\uD7FF-\uE000]$/.test(high), /[^\uD800-\uDFFF]/.test(high)].join(' ');
"#;
    assert_eq!(
        eval(source),
        "true true false false true 55357 2 true false"
    );
}

#[test]
fn legacy_regexp_captures_keep_utf16_units_bd_9vouw_458() {
    let source = r#"
const s = 'a' + String.fromCodePoint(0x1F600) + 'b';
/(\uDE00)/.exec(s);
[RegExp.$1.charCodeAt(0), RegExp.lastMatch.length,
 RegExp.leftContext.length, RegExp.leftContext.charCodeAt(1),
 RegExp.rightContext, RegExp.input === s].join(' ');
"#;
    assert_eq!(eval(source), "56832 1 2 55357 b true");
}

#[test]
fn capture_names_and_identity_escapes_keep_their_roles_bd_9vouw_458() {
    let source = r#"
const s = String.fromCodePoint(0x1F600);
const named = /(?<𝒜>.)(?<low>.)/;
const swapped = s.replace(named, '$<low>$<𝒜>');
let callbackKey = false;
s.replace(named, (whole, high, low, index, input, groups) => {
    callbackKey = groups['𝒜'] === high && groups.low === low;
    return whole;
});
[swapped.charCodeAt(0), swapped.charCodeAt(1), callbackKey,
 /\😀??/.exec(s)[0].length, /[\😀]/.exec(s)[0].length,
 /^(?<𝒜>.)\k<𝒜>$/.test(s),
 /^(?<𝒜>..)\k<𝒜>$/.test(s + s)].join(' ');
"#;
    assert_eq!(eval(source), "56832 55357 true 1 1 false true");
}

#[test]
fn replacement_limits_count_decoded_text_bd_9vouw_458() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{
        InterpreterConfig, InterpreterCore, InterpreterError, Value,
    };
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};

    for (source, fits) in [
        (
            "const s = '😀'.repeat(16); s.replace(/(.)/g, '$1') === s",
            true,
        ),
        (
            "const s = '😀'.repeat(16); s.replace(/\\uDE00/g, '$&') === s",
            true,
        ),
        (
            "const s = '😀'.repeat(16); s.replace(/./g, m => m) === s",
            true,
        ),
        ("const s = '😀'.repeat(16); s.replace(/./g, '$&x')", false),
        ("const s = '😀'.repeat(16); s.replace(/./g, \"$'\")", false),
    ] {
        let tree = CanonicalEs2020Parser
            .parse_with_options(source, ParseGoal::Script, &ParserOptions::default())
            .expect("replacement limit source parses");
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "regexp-output-limit.js"),
            &LoweringContext::new("regexp-output-limit", "decision", "policy"),
        )
        .expect("replacement limit source lowers")
        .ir3;
        for mut config in [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ] {
            config.max_string_size = 64;
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            let result = InterpreterCore::new(config, "regexp-output-limit").execute(&module);
            if fits {
                assert_eq!(
                    result
                        .unwrap_or_else(|error| panic!("{source}: {error}"))
                        .value,
                    Value::Bool(true)
                );
            } else {
                assert!(
                    matches!(result, Err(InterpreterError::StringLimitExceeded { .. })),
                    "{source}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn cached_fast_regexp_test_respects_utf16_surrogate_encoding_bd_9vouw_458() {
    let source = r#"
const smile = String.fromCodePoint(0x1F600);
const privateUse = String.fromCodePoint(0xF003D);
const reSurrogate = /\uD83D/;
const reSmile = /^😀?$/;
// Warm regexp_cache with ASCII/BMP inputs so subsequent `.test()` calls enter
// the cached fast path (`try_fast_regexp_test_public`).
const warm = [reSurrogate.test("abc"), reSmile.test("")];
const results = [];
for (let i = 0; i < 3; i++) {
    results.push(
        reSurrogate.test(privateUse),
        reSurrogate.test(smile),
        reSmile.test(smile),
        reSmile.test(smile + smile)
    );
}
[warm.join(","), results.join(",")].join("|");
"#;
    assert_eq!(
        eval(source),
        "false,false|false,true,true,false,false,true,true,false,false,true,true,false"
    );
}

/// bd-ufeaw: Unicode (`u`/`v`) RegExp property escapes, literals, ranges, and
/// match/exec/replace/split/search preserve unpaired UTF-16 surrogates instead
/// of aliasing them to `U+FFFD`. Verdicts pinned against live Node v26.3.0.
#[test]
fn unicode_mode_lone_surrogates_and_property_escapes_match_node_bd_ufeaw() {
    let props_source = r#"
const high = String.fromCharCode(0xD800);
const low = String.fromCharCode(0xDFFF);
const pair = String.fromCodePoint(0x10000);
const fffd = "\uFFFD";
const pua = String.fromCodePoint(0xF0000);
const mixed = "a" + high + "x" + low + pair + fffd + pua + "b";
[
  /^\p{Cs}$/u.test(high),
  /^\p{Cs}$/u.test(low),
  /^\p{Cs}$/u.test(pair),
  /^\p{Cs}$/u.test(fffd),
  /^\p{Cs}$/u.test(pua),
  /^\P{Cs}$/u.test(high),
  /^\P{Cs}$/u.test(fffd),
  /^\p{Assigned}$/u.test(high),
  /^\P{Assigned}$/u.test(high),
  /^\p{C}$/u.test(high),
  /^\p{Other}$/u.test(low),
  /^\p{Script=Unknown}$/u.test(high),
  /^\p{Script=Unknown}$/u.test(fffd),
  /^\p{Script=Common}$/u.test(high),
  /^\p{Script=Common}$/u.test(fffd),
  /^\P{Script=Common}$/u.test(high),
  /^\P{Script=Common}$/u.test(fffd),
  /^\P{Script=Lao}+$/u.test(mixed),
  /^\p{So}$/u.test(high),
  /^\p{So}$/u.test(fffd),
  /^\P{So}$/u.test(high),
  /^\p{Gr_Base}$/u.test(high),
  /^\P{Gr_Base}$/u.test(high),
  /^\u{D800}$/u.test(high),
  /^\u{D800}$/u.test(pair),
  /^\uD800$/u.test(high),
  /^\u{FFFD}$/u.test(high),
  /^[\uD800-\uDFFF]$/u.test(high),
  /^[\uD800-\uDFFF]$/u.test(pair),
  /^[^\uD800-\uDFFF]$/u.test(high),
  /^[\p{Cs}]$/v.test(high),
  /^[\P{Script=Common}]$/v.test(high),
  /^[\p{Any}--\p{Cs}]$/v.test(high),
  /^[\p{Any}--\p{Cs}]$/v.test(fffd),
  /^[\p{C}&&\p{Script=Unknown}]$/v.test(high),
].join(",");
"#;
    assert_eq!(
        eval(props_source),
        "true,true,false,false,false,false,true,true,false,true,true,true,false,false,true,true,false,true,false,true,true,false,true,true,false,true,false,true,false,false,true,true,false,true,true"
    );

    let ops_source = r#"
const high = String.fromCharCode(0xD800);
const low = String.fromCharCode(0xDFFF);
const pair = String.fromCodePoint(0x10000);
const fffd = "\uFFFD";
const pua = String.fromCodePoint(0xF0000);
const mixed = "a" + high + "x" + low + pair + fffd + pua + "b";
const hits = mixed.match(/\p{Cs}/gu);
const ex = /^[\s\S]+$/u.exec(mixed);
const rep = mixed.replace(/\p{Cs}/gu, (ch, idx) => "[" + idx + ":" + ch.charCodeAt(0).toString(16) + "]");
const repTpl = ("<" + high + ">").replace(/(\p{Cs})/u, "($1)");
const sp = ("x" + high + "y" + low + "z").split(/\p{Cs}/u);
[
  hits.length,
  hits[0].charCodeAt(0).toString(16),
  hits[1].charCodeAt(0).toString(16),
  ex[0] === mixed,
  ex[0].charCodeAt(1).toString(16),
  ex[0].charCodeAt(3).toString(16),
  mixed.search(/\p{Cs}/u),
  mixed.search(/\u{FFFD}/u),
  rep.includes("[1:d800]") && rep.includes("[3:dfff]"),
  repTpl.charCodeAt(2).toString(16),
  sp.join("|"),
].join(" ");
"#;
    assert_eq!(
        eval(ops_source),
        "2 d800 dfff true d800 dfff 1 6 true d800 x|y|z"
    );
}

/// Basic_Emoji and keycap strings participate in the same Unicode-set
/// algebra as lone surrogates. Matching must retain exact UTF-16 coordinates,
/// select the longest string alternative, and preserve string operations.
/// Expected output checked against Node v24.22.3.
#[test]
fn unicode_sets_basic_emoji_and_surrogates_match_node_bd_ufeaw() {
    let source = r##"
const high = String.fromCharCode(0xD800);
const low = String.fromCharCode(0xDFFF);
const smile = String.fromCodePoint(0x1F600);
const emojiText = "©\uFE0F";
const set = /[\p{Basic_Emoji}\p{Emoji_Keycap_Sequence}\p{Cs}]/dgv;
const subject = "x" + high + emojiText + smile + "9\uFE0F\u20E3" + low + "y";
const positions = [];
let match;
while ((match = set.exec(subject)) !== null) {
  positions.push(match.index + ":" + match[0].length + ":" + match.indices[0].join("-"));
}
const tests = [
  /^[\p{Basic_Emoji}\uD800]$/v.test(high),
  /^[\p{Basic_Emoji}\uD800]$/v.test(low),
  /^[[\p{Basic_Emoji}\p{Cs}]&&\p{Cs}]$/v.test(high),
  /^[[\p{Basic_Emoji}\p{Cs}]&&\p{Cs}]$/v.test(smile),
  /^[[\p{Basic_Emoji}\p{Cs}]--\p{Basic_Emoji}]$/v.test(low),
  /^[[\p{Basic_Emoji}\p{Cs}]--\p{Basic_Emoji}]$/v.test(smile),
  /^[[\p{Basic_Emoji}\p{Cs}]--\p{Cs}]$/v.test(emojiText),
  /^[[\p{Basic_Emoji}\p{Cs}]--\p{Cs}]$/v.test(high),
  /^[\p{Basic_Emoji}&&\q{©️|x}]$/v.test(emojiText),
  /^[\p{Basic_Emoji}--\q{©️}]$/v.test(emojiText),
  /^[\p{Basic_Emoji}--\q{©}]$/v.test(emojiText),
  /^[\q{©️|©}--\p{Basic_Emoji}]$/v.test("©"),
  /^[\q{©️|©}--\p{Basic_Emoji}]$/v.test(emojiText),
  /^[\p{Basic_Emoji}\p{Cs}]$/vi.test(high),
  /^[\p{Basic_Emoji}\p{Cs}]$/v.test("\uFFFD"),
  /^[\p{Basic_Emoji}\p{Cs}]$/v.test(String.fromCodePoint(0xF0000)),
];
const longest = "©️x©️©😀".match(/[\p{Basic_Emoji}\q{©|©️x}]/gv);
[
  tests.join(","),
  positions.join(","),
  longest.map(part => part.length).join(","),
  subject.replace(/[\p{Basic_Emoji}\p{Emoji_Keycap_Sequence}\p{Cs}]/gv, "#"),
  subject.split(/[\p{Basic_Emoji}\p{Emoji_Keycap_Sequence}\p{Cs}]/v).join("|"),
].join(";");
"##;
    assert_eq!(
        eval(source),
        "true,false,true,false,true,false,true,false,true,false,true,true,false,true,false,false;1:1:1-2,2:2:2-4,4:2:4-6,6:3:6-9,9:1:9-10;3,2,1,2;x#####y;x|||||y"
    );
}

/// A half written into the pattern itself, not as an escape, was U+FFFD to the
/// matcher: XML name patterns (domino, under turndown) were refused with "Range
/// out of order", and a lone half matched nothing. The rows are Node v26.15.1's.
#[test]
fn unpaired_halves_in_a_pattern_match_themselves() {
    let source = r##"
const H = '\ud83d', L = '\ude00', E = H + L;
const units = (s) => (s === undefined ? '-' : [...Array(s.length).keys()].map((i) => s.charCodeAt(i).toString(16)).join(' '));
const show = (r) => (Array.isArray(r) ? r.map(units).join('|') : String(r));
const rows = [
  // Ranges written with the characters themselves, as in XML name patterns.
  () => new RegExp('[\ud800-\udb7f\udc00-\udfff]').exec('a' + E),
  () => ('x' + E + 'y').match(new RegExp('[\ud800-\udb7f\udc00-\udfff]', 'g')),
  () => new RegExp('^[a\ud800-\udb7f\udc00-\udfff]+$').test('a' + E),
  () => new RegExp('^[^' + H + ']$').test(H),
  () => new RegExp('[\\ud83d' + L + ']', 'g')[Symbol.match](E + L),
  () => new RegExp('[' + E + '-' + H + ']'),
  // One half alone, in a group, an alternative, behind an anchor or a backslash.
  () => new RegExp(H).exec('a' + E).index + ' ' + new RegExp(L).exec('a' + E).index,
  () => new RegExp('(' + H + ')(' + L + ')').exec(E),
  () => new RegExp(H + '|' + L, 'g')[Symbol.match](E),
  () => new RegExp('(?<=' + H + ')' + L).exec(E),
  () => new RegExp('\\' + H + '\\\\' + L).test(H + '\\' + L),
  () => new RegExp('\ufffd').test(H) + ' ' + new RegExp(H).test('\ufffd'),
  // The other ways to a RegExp.
  () => RegExp(new RegExp(L), 'g')[Symbol.match](E + L),
  () => new RegExp(new RegExp(L).source).test(E),
  () => /x/.compile(L, 'g')[Symbol.match](E),
  () => ('a' + E).match(L) + '' === L,
  () => ('a' + E).search(L) + ' ' + ('a' + E).search({ toString: () => H }),
  () => [...('a' + E).matchAll(L)].map((m) => m.index).join(),
  () => ('a' + E + 'b').split(new RegExp(L)),
  () => ('a' + E).replace(new RegExp(L), 'x').length,
  // With `u` a half matches only when it stands alone, and never pairs.
  () => new RegExp(H, 'u').test(E) + ' ' + new RegExp(H, 'u').test('a' + H),
  () => new RegExp('[' + H + '-' + '\ud83f' + ']', 'u').exec('a\ud83e'),
  () => new RegExp(H + '\\ude00', 'u').test(E),
  () => new RegExp('\\' + H, 'u'),
];
rows.map((row) => { try { return show(row()); } catch (error) { return error.name; } }).join('\n');
"##;
    let expected = r##"d83d
d83d|de00
true
false
d83d|de00|de00
SyntaxError
1 2
d83d de00|d83d|de00
d83d|de00
de00
true
false false
de00|de00
true
de00
true
2 1
2
61 d83d|62
3
false true
d83e
false
SyntaxError"##;
    assert_eq!(eval(source), expected);
}

/// bd-ufeaw: running Unicode property-escape and full-string regexes over a
/// 2,162,688-UTF-16-unit string containing unpaired surrogates (matching the
/// size and representation of Test262 `property-escapes/generated` subjects)
/// must complete cleanly under the default 64 MiB heap-byte budget.
#[test]
fn long_lone_surrogate_string_unicode_regexp_fits_default_memory_budget_bd_ufeaw() {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore, Value};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions};

    let concise_source = r#"
const surrChunk = [];
for (let cp = 0xD800; cp <= 0xDBFF; cp++) surrChunk.push(cp);
surrChunk.push(0x21);
for (let cp = 0xDC00; cp <= 0xDFFF; cp++) surrChunk.push(cp);
const astralChunk = [];
for (let cp = 0x1F600; cp < 0x1F600 + 2048; cp++) astralChunk.push(cp);
const surrBlock = String.fromCodePoint.apply(null, surrChunk);
const astralBlock = String.fromCodePoint.apply(null, astralChunk);
const subject = (surrBlock + astralBlock).repeat(352).slice(0, 2162688);
const t1 = /^[\s\S]+$/u.test(subject);
const t2 = /^\P{Script=Lao}+$/u.test(subject);
const highOnly = surrBlock.slice(0, 1024);
const lowOnly = surrBlock.slice(1025);
const t3 = /^\P{Script=Common}+$/u.test(highOnly) && /^\p{Cs}+$/u.test(highOnly);
const t4 = /^\P{Script=Common}+$/u.test(lowOnly) && /^\p{Cs}+$/u.test(lowOnly);
const t5 = /^\P{Script=Common}+$/u.test(surrBlock);
const ex = /^[\s\S]+$/u.exec(subject);
[subject.length, t1, t2, t3, t4, t5, ex !== null && ex[0] === subject && ex[0].charCodeAt(0) === 0xD800].join(",");
"#;

    let tree = CanonicalEs2020Parser
        .parse_with_options(concise_source, ParseGoal::Script, &ParserOptions::default())
        .expect("bd-ufeaw test source parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "bd_ufeaw_surrogate_accounting.js"),
        &LoweringContext::new("bd-ufeaw", "decision", "policy"),
    )
    .expect("bd-ufeaw test source lowers")
    .ir3;

    let mut config = InterpreterConfig::quickjs_defaults();
    // Preserve the exact default 64 MiB heap-byte budget (67_108_864 bytes).
    assert_eq!(config.max_total_memory_bytes, 64 * 1024 * 1024);
    config.instruction_budget = 2_000_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
    ]
    .into_iter()
    .collect();
    let result = InterpreterCore::new(config, "bd-ufeaw-default-budget")
        .execute(&module)
        .expect("2,162,688-unit lone-surrogate Unicode regex must fit default 64 MiB budget");
    assert_eq!(
        result.value,
        Value::str("2162688,true,true,true,true,false,true")
    );
}
