//! bd-ufeaw: Unicode backtracking must preserve every UTF-16 code point.
//! Expected results were checked in an independent live V8 isolate.

#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;

fn eval(source: &str) -> String {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}\nsource: {source}"))
        .value
}

#[test]
fn unicode_backreferences_preserve_surrogate_identity() {
    let source = r#"
const high = String.fromCharCode(0xD800), otherHigh = String.fromCharCode(0xD801);
const low = String.fromCharCode(0xDC00), otherLow = String.fromCharCode(0xDC01);
const replacement = String.fromCharCode(0xFFFD), privateUse = String.fromCodePoint(0xF0000);
const smile = String.fromCodePoint(0x1F600);
const subjects = [high + high, low + low, high + otherHigh, low + otherLow,
    high + replacement, replacement + high, high + privateUse, privateUse + high,
    smile + smile, high + low];
const patterns = ['^(.)\\1$', '^(?<unit>.)\\k<unit>$', '(?<=\\1(.))$'];
const results = [];
for (const flags of ['u', 'iu', 'v', 'iv']) {
    for (const pattern of patterns) {
        const regexp = new RegExp(pattern, flags);
        results.push(subjects.map(value => regexp.test(value) ? '1' : '0').join(''));
    }
}
results.join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010 1100000010"#
    );
}

#[test]
fn unicode_surrogate_escapes_ranges_and_assertions() {
    let source = r#"
const high = String.fromCharCode(0xD800), low = String.fromCharCode(0xDC00);
const replacement = String.fromCharCode(0xFFFD), pair = high + low;
[
 /(?<=a)\uD800/u.test('a' + high), /(?<=a)\u{D800}/u.test('a' + high),
 /(?=\uD800)\uD800/u.test(high), /(?=\uD800)\uD800/u.test(replacement),
 /(?<=\uD800)x/u.test(high + 'x'), /(?<!\uD800)x/u.test(high + 'x'),
 /^(?=.)[\uD800-\uDFFF]$/u.test(high), /^(?=.)[\uD800-\uDFFF]$/u.test(low),
 /^(?=.)[\uD800-\uDFFF]$/u.test(pair), /^(?=.)[^\uD800-\uDFFF]$/u.test(replacement),
 /^(?=.)[^\uD800-\uDFFF]$/u.test(high), /^(?=.)\uD800\uDC00$/u.test(pair),
 /^(?=.)\u{D800}\u{DC00}$/u.test(pair), /^(?=.)\u{D800}\u{DC00}$/u.test(high + 'x' + low)
].join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"true true true false true false true true false true false true false false"#
    );
}

#[test]
fn unicode_backtracking_properties_distinguish_lone_surrogates() {
    let source = r#"
const units = [0xD800, 0xD801, 0xDBFF, 0xDC00, 0xDC01, 0xDFFF];
const properties = ['\\p{Cs}', '\\p{General_Category=Surrogate}', '\\p{C}',
    '\\p{Assigned}', '\\p{Any}', '\\p{Script=Unknown}', '\\p{scx=Zzzz}',
    '\\P{L}', '\\P{Co}', '\\P{Cs}', '\\P{Assigned}', '\\P{Script=Unknown}',
    '\\p{Co}', '\\p{So}', '\\p{L}'];
const results = [];
for (const flags of ['u', 'iu']) {
    for (const property of properties) {
        const regexp = new RegExp('^(?=.)' + property + '$', flags);
        results.push(units.map(unit => regexp.test(String.fromCharCode(unit)) ? '1' : '0').join(''));
    }
}
results.join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"111111 111111 111111 111111 111111 111111 111111 111111 111111 000000 000000 000000 000000 000000 000000 111111 111111 111111 111111 111111 111111 111111 111111 111111 000000 000000 000000 000000 000000 000000"#
    );
}

#[test]
fn unicode_backtracking_capture_indices_and_empty_global_progress() {
    let source = r#"
const high = String.fromCharCode(0xD800), low = String.fromCharCode(0xDC00);
const subject = 'A' + high + String.fromCodePoint(0x1F600) + low + 'B';
const all = [...subject.matchAll(/(?<unit>\p{Cs})(?=.)/gdu)];
const spans = all.map(match => [
    match.index, match[0].charCodeAt(0), match.groups.unit.charCodeAt(0),
    match.indices[0].join(','), match.indices.groups.unit.join(',')
].join(':')).join(';');
const sticky = /(?<=A)\uD800/uy;
sticky.lastIndex = 1;
const matched = sticky.exec(subject);
const after = sticky.lastIndex;
const missing = sticky.exec(subject);
[spans, matched.index, after, missing === null, sticky.lastIndex,
 [...subject.matchAll(/(?=\p{Cs})/gu)].map(match => match.index).join(','),
 [...subject.matchAll(/(?<=\p{Cs})/gu)].map(match => match.index).join(',')].join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"1:55296:55296:1,2:1,2;4:56320:56320:4,5:4,5 1 2 true 0 1,4 2,5"#
    );
}

#[test]
fn unicode_backtracking_replacement_split_and_statics_preserve_units() {
    let source = r#"
const high = String.fromCharCode(0xD800), low = String.fromCharCode(0xDC00);
const subject = 'a' + high + 'b' + low + 'c';
const visits = [];
const same = subject.replace(/(\p{Cs})(?=.)/gu, (match, unit, offset, input) => {
    visits.push(unit.charCodeAt(0) + ':' + offset + ':' + (input === subject));
    return match;
});
const doubled = subject.replace(/(?<unit>\p{Cs})(?=.)/gu, '$<unit>$<unit>');
const pieces = subject.split(/(?<=\p{Cs})/u);
const statics = /(\p{Cs})(?=c)/u.exec(subject);
[same === subject, visits.join(','), JSON.stringify(doubled),
 JSON.stringify(pieces), statics[1].charCodeAt(0), RegExp.$1.charCodeAt(0)].join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"true 55296:1:true,56320:3:true "a\ud800\ud800b\udc00\udc00c" ["a\ud800","b\udc00","c"] 56320 56320"#
    );
}

#[test]
fn unicode_surrogate_quantifiers_keep_captures_and_casefolding_exact() {
    let source = r#"
const high = String.fromCharCode(0xD800), other = String.fromCharCode(0xD801);
const repeated = /^(?=.)\uD800{17,20}$/u.exec(high.repeat(19));
const backwards = /(?<=\uD800{17,20})x/u.exec(high.repeat(19) + 'x');
const alternatives = /^((\uD800)|(\uD801))+$/u.exec(high + other);
const mixed = /^(?=.)(k\uD800)\1$/iu;
[
 repeated[0].length, backwards.index, alternatives[1].charCodeAt(0),
 alternatives[2] === undefined, alternatives[3].charCodeAt(0),
 mixed.test('k' + high + 'K' + high), mixed.test('k' + high + 'K' + other),
 /^(?=.)\uD800+?x$/u.test(high.repeat(4) + 'x'),
 /^(?=.)\uD800{2,4}?x$/u.test(high.repeat(3) + 'x')
].join(' ');
"#;
    assert_eq!(
        eval(source),
        r#"19 19 55297 true 55297 true false true true"#
    );
}
