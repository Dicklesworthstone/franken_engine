//! bd-9vouw.355: a `v`-flag character class with strings (ES2024 22.2.2
//! ClassSetExpression): `\q{..}` string disjunctions and
//! `\p{Emoji_Keycap_Sequence}` combined by union, `&&` and `--`. `\q{..}`
//! was read as the letter `q` and its contents as class characters, so
//! `[[0-9]--\q{0|2|4|9\uFE0F\u20E3}]` removed `9`; a property of
//! strings inside a class failed to compile ("Invalid property name"). The
//! class's strings now combine as sets and match longest first, then its
//! characters, then the empty string. Lines are Node v22.2.0's.
//!
//! The Unicode 17 cases use Node v26.15.0 to check listed and unlisted
//! sequences, class operations, iteration and UTF-16 indices.

use frankenengine_engine::HybridRouter;

#[test]
fn class_set_early_errors_and_escapes_use_the_same_grammar_as_the_matchers() {
    let source = r#"
let bad = 0;
for (const p of [
    "[^\\q{ab}--\\q{ab}]", "[^\\q{ab}&&\\q{cd}]", "[^\\q{|a}]",
    "[[^\\q{ab}]&&a]", "[^\\p{RGI_Emoji}--\\p{RGI_Emoji}]",
    "[a--b&&c]", "[ab--cd]", "[a&&b-z]", "[\\q{!!}]", "[\\q{\\d}]"
]) {
    try { new RegExp(p, "v"); }
    catch (e) { if (e instanceof SyntaxError) ++bad; else throw e; }
}
console.log(bad);
const cases = [
    "[^a--\\p{RGI_Emoji}]", "[^\\p{RGI_Emoji}&&\\p{Emoji}]",
    "[^\\q{aa}&&a]", "[^\\q{\\u{1F600}}]", "[^\\q{\\uD83D\\uDE00}]",
    "[\\q{\\}|\\{|\\||a\\u{7d}}]"
];
for (const p of cases) {
    const r = new RegExp("^" + p + "$", "v");
    console.log(["a","😀","{","}","|","a}"].map(s=>r.test(s)?1:0).join(""));
}
console.log(/^\u{0000000001f604}$/u.test("😄"), /(?=[\u{0000000061}-b])a/v.test("a"));
console.log(/^[\q{\u{000000000001f604}|a}]$/v.test("😄"), /[\q{a\|b|\u{000007d}}]/v.test("a|b"));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("valid v classes and caught early errors");
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|line| line.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "10",
            "011110",
            "101110",
            "111110",
            "101110",
            "101110",
            "001111",
            "true true",
            "true true"
        ]
    );
}

#[test]
fn emoji_string_properties_are_exact_in_atoms_and_class_operations() {
    let source = r#"
const u = String.fromCodePoint;
const slide = u(0x1F6D8);
const flag = u(0x1F1FA, 0x1F1F8);
const fake = u(0x1F1E6, 0x1F1E6);
const unlisted = u(0x1F3FB,0x200D,0x2764,0xFE0F,0x200D,0x1F48B,0x200D,0x1F468,0x1F3FB);
console.log(/^\p{Basic_Emoji}$/v.test(slide), /^\p{RGI_Emoji}$/v.test(slide));
console.log(/^\p{RGI_Emoji_Flag_Sequence}$/v.test(flag), /^\p{RGI_Emoji_Flag_Sequence}$/v.test(fake));
console.log(/^\p{RGI_Emoji_ZWJ_Sequence}$/v.test(unlisted), /^\p{RGI_Emoji}$/v.test(unlisted), /^\p{RGI_Emoji}$/v.test("😀‍😀"));
const flags = /^[\p{RGI_Emoji}&&\p{RGI_Emoji_Flag_Sequence}]$/v;
const multi = /^[\p{RGI_Emoji}--\p{Basic_Emoji}]$/v;
const joined = /^[\p{RGI_Emoji_ZWJ_Sequence}\p{RGI_Emoji_Modifier_Sequence}]$/v;
const only = /^[\q{🇺🇸|hello}&&\p{RGI_Emoji_Flag_Sequence}]+$/v;
console.log(flags.test("🇺🇸"), flags.test("🏳️‍🌈"), flags.test("🇦🇦"));
console.log(multi.test("⌚"), multi.test("👍🏿"), multi.test("©️"), multi.test("🏳️‍🌈"));
console.log(joined.test("👍🏿"), joined.test("🏳️‍🌈"), joined.test("👍"), joined.test("😀‍😀"));
console.log(only.test("🇺🇸🇺🇸"), only.test("🇺🇸🇸"), only.test("hello"));
console.log(/^[\q{ⓜ️}&&\p{Basic_Emoji}]$/iv.test("Ⓜ️"), /^[\q{ⓜ️}&&\p{Basic_Emoji}]$/v.test("Ⓜ️"));
const text = "😀‍😀a👍🏿👍🇺🇸👩‍👩‍👧‍👦1️⃣";
console.log(text.match(/\p{RGI_Emoji}/gv).join("|"));
console.log("👍🏿👍🏿👍".replace(/[\p{RGI_Emoji}--\p{Basic_Emoji}]+/gv,"X"));
console.log(/^[\q{zab|xy}--\q{zab}]+$/v.test("xyxy"), /^[\q{zab|xy}--\q{zab}]+$/v.test("xyy"));
const m = /[\p{RGI_Emoji_ZWJ_Sequence}\p{Cs}]/dgv;
console.log(Array.from(("\ud800"+"🏳️‍🌈"+"\udc00").matchAll(m), x=>x.indices[0].join("-")).join(","));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("emoji properties");
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|event| event.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "true true",
            "true false",
            "false false false",
            "true false false",
            "false true false true",
            "true true false false",
            "true false false",
            "true false",
            "😀|😀|👍🏿|👍|🇺🇸|👩‍👩‍👧‍👦|1️⃣",
            "X👍",
            "true false",
            "0-1,1-7,7-8",
        ]
    );
}

#[test]
fn emoji_properties_in_lookaround_and_backreferences() {
    let source = r#"
console.log(/(?<=\p{RGI_Emoji})!$/v.test("👍🏿!"), /(?<=\p{RGI_Emoji_ZWJ_Sequence})!$/v.test("😀‍😀!"));
console.log(/^(\p{RGI_Emoji})\1$/v.test("🇺🇸🇺🇸"), /^(?=\p{RGI_Emoji_Flag_Sequence})\p{RGI_Emoji}$/v.test("🇦🇦"));
console.log(/^(?=[\p{RGI_Emoji}--\p{Basic_Emoji}])\p{RGI_Emoji}$/v.test("👍🏾"));
const m = /(?<=(\p{RGI_Emoji}))!/dv.exec("a👍🏿!");
console.log(m[1], m.indices[1].join("-"), m.index);
const f = /^(\p{RGI_Emoji})(\p{Emoji_Modifier})$/v.exec("👍🏿");
console.log(f[1], f[2]);
console.log(/^(?i:(\p{Basic_Emoji}))\1$/v.test("ⓜ️ⓜ️"), /^(?i:(\p{Basic_Emoji}))\1$/v.test("ⓜ️Ⓜ️"));
console.log(/(?<=([\q{ab|a|x}]))!$/v.exec("ab!")[1], /(?<=([\q{ab|a|x}]))!$/v.exec("a!")[1]);
console.log(/(?<=([\p{Cs}\q{ok}]))!$/v.exec("\ud800!")[1].charCodeAt(0));
console.log(/^(?=[[a-z]--[a-j]])(.)\1$/v.test("xx"), /^(?=[[a-z]--[a-j]])(.)\1$/v.test("aa"));
const unlisted = ["🇦🇦","🇦🇿","🇿🇿","😀‍😀","🙅🏽","❤","❤️"];
console.log(unlisted.map(x=>/^(?=\p{RGI_Emoji}$)./v.test(x)?1:0).join());
const tag = String.fromCodePoint(0x1f3f4,0xe0067,0xe0062,0xe0065,0xe006e,0xe0067,0xe007f);
console.log(/^(?=\p{RGI_Emoji_Tag_Sequence}$)\p{RGI_Emoji}$/v.test(tag), /^(?=[\p{RGI_Emoji}--\p{RGI_Emoji_Tag_Sequence}]$)./v.test(tag));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .expect("lookaround with Unicode sets");
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|event| event.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "true false",
            "true false",
            "true",
            "👍🏿 1-5 5",
            "👍 🏿",
            "true false",
            "ab a",
            "55296",
            "true false",
            "0,1,0,0,1,0,1",
            "true false",
        ]
    );
}

#[test]
fn unicode_sets_class_strings_follow_set_operations() {
    let source = r#"
var K = '9️⃣';
var cases = [
  ['^[[0-9]--\\q{0|2|4|9\\uFE0F\\u20E3}]+$', '9'],
  ['^[[0-9]--\\q{0|2|4|9\\uFE0F\\u20E3}]+$', '0'],
  ['^[\\q{0|2|4|9\\uFE0F\\u20E3}--\\d]+$', K],
  ['^[\\q{0|2|4|9\\uFE0F\\u20E3}--\\d]+$', '2'],
  ['^[\\d--\\p{Emoji_Keycap_Sequence}]+$', '5'],
  ['^[\\p{Emoji_Keycap_Sequence}--\\d]+$', K],
  ['^[\\p{Emoji_Keycap_Sequence}&&\\q{9\\uFE0F\\u20E3}]$', K],
  ['^[\\p{Emoji_Keycap_Sequence}&&\\q{9\\uFE0F\\u20E3}]$', '#️⃣'],
  ['^[_\\p{Emoji_Keycap_Sequence}]+$', '_#️⃣_'],
  ['^[\\q{abc|a|}]$', ''],
  ['^[\\q{abc|a|}]+$', 'abca'],
  ['^[\\q{abc|ab}]$', 'abc'],
  ['^[a-c\\q{xy}]+$', 'bxyc'],
  ['^[[a-z]--[aeiou]]+$', 'bcd'],
];
console.log(cases.map(function (c) { return new RegExp(c[0], 'v').test(c[1]); }).join(','));
console.log('abc9️⃣'.match(/[\q{abc|a}\p{Emoji_Keycap_Sequence}]/gv).join('|'));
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
            "true,false,true,false,true,true,true,false,true,true,true,true,true,true",
            "abc|9️⃣"
        ]
    );
}
