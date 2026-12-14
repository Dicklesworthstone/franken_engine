#![forbid(unsafe_code)]

//! bd-9vouw.247: Intl.Segmenter (ECMA-402 18) was not defined, and
//! `/\p{RGI_Emoji}/v` was rejected at parse time ("Invalid property
//! name"). string-width 8.3 uses both when it loads, so it failed (npm
//! wave 10's string_width probe).
//!
//! PROGRAM checks:
//! - grapheme segmentation: emoji modifiers, flags, combining marks, CRLF;
//! - word segmentation with isWordLike, and sentence segmentation;
//! - containing() inside, at the end, past the end, negative, missing and
//!   string indices;
//! - resolvedOptions, the constructor's length and toStringTag;
//! - a RangeError for an unknown granularity;
//! - string-width's own test of each grapheme with `/^\p{RGI_Emoji}$/v`;
//! - a global `\p{RGI_Emoji}` replace, and empty input.
//!
//! Expected lines are Node v22.2.0's output, captured programmatically.
//!
//! No-claim: UAX #29 without locale tailoring. Word segmentation of
//! Han/Kana/Thai/Lao/Khmer/Myanmar text is refused (ICU uses dictionaries).
//! RGI_Emoji uses the Unicode 17 list of complete sequences.

use frankenengine_engine::HybridRouter;

#[test]
fn intl_segmenter_and_rgi_emoji_match_node_bd_9vouw_247() {
    let source = r#"const seg = new Intl.Segmenter();
console.log([...seg.segment('a\u{1F44D}\u{1F3FD}b\u{1F1FA}\u{1F1F8} é\r\n')].map((s) => JSON.stringify(s.segment) + '@' + s.index).join(' '));
const words = new Intl.Segmenter('en', { granularity: 'word' });
console.log([...words.segment("Hello, world! It's 3.14 now.")].map((s) => JSON.stringify(s.segment) + (s.isWordLike ? '*' : '')).join(' '));
const sentences = new Intl.Segmenter('en', { granularity: 'sentence' });
console.log([...sentences.segment('One. Two? Three!')].map((s) => JSON.stringify(s.segment)).join(' '));
const s = seg.segment('xy\u{1F44D}\u{1F3FD}');
console.log(JSON.stringify(s.containing(2)), JSON.stringify(s.containing(5)), s.containing(6), s.containing(-1), JSON.stringify(s.containing()), JSON.stringify(s.containing('1')));
console.log(JSON.stringify(seg.resolvedOptions()), JSON.stringify(words.resolvedOptions()), typeof Intl.Segmenter, Intl.Segmenter.length, Object.prototype.toString.call(seg));
try { new Intl.Segmenter('en', { granularity: 'line' }); } catch (e) { console.log(e.constructor.name); }
const rgi = /^\p{RGI_Emoji}$/v;
console.log([...seg.segment('a\u{1F44D}\u{1F3FD}©️1️⃣\u{1F1FA}\u{1F1F8}x©')].map((x) => (rgi.test(x.segment) ? 2 : 1)).join(''));
console.log('a\u{1F44D}\u{1F3FD}b\u{1F600}'.replace(/\p{RGI_Emoji}/gv, '[E]'), [...words.segment('')].length, [...seg.segment('')].length);"#;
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
            r#""a"@0 "👍🏽"@1 "b"@5 "🇺🇸"@6 " "@10 "é"@11 "\r\n"@13"#,
            r#""Hello"* "," " " "world"* "!" " " "It's"* " " "3.14"* " " "now"* ".""#,
            r#""One. " "Two? " "Three!""#,
            r#"{"segment":"👍🏽","index":2,"input":"xy👍🏽"} {"segment":"👍🏽","index":2,"input":"xy👍🏽"} undefined undefined {"segment":"x","index":0,"input":"xy👍🏽"} {"segment":"y","index":1,"input":"xy👍🏽"}"#,
            r#"{"locale":"en-US","granularity":"grapheme"} {"locale":"en","granularity":"word"} function 0 [object Intl.Segmenter]"#,
            r#"RangeError"#,
            r#"1222211"#,
            r#"a[E]b[E] 0 0"#,
        ]
    );
}

#[test]
fn intl_segmenter_preserves_lone_surrogates_through_public_dispatch() {
    // Exact code-unit output captured from the independent V8 Intl
    // implementation; this exercises guest coercion and the real VM path.
    let source = r#"const units = (text) => {
  const result = [];
  for (let i = 0; i < text.length; i++) result.push(text.charCodeAt(i).toString(16));
  return result.join(',');
};
const input = '\ud800A\udc00\u{1f600}\ud800\u0301. B';
for (const granularity of ['grapheme', 'word', 'sentence']) {
  const segments = new Intl.Segmenter('en', { granularity }).segment(input);
  console.log(granularity, [...segments].map(record =>
    record.index + ':' + units(record.segment) + ':' + (record.input === input) +
    ':' + (record.isWordLike === undefined ? '-' : record.isWordLike)).join('|'));
  const indices = [];
  for (let i = 0; i <= input.length; i++) {
    const record = segments.containing(i);
    indices.push(record === undefined ? '-' : record.index + ':' + units(record.segment));
  }
  console.log(indices.join('|'), segments.containing(-1));
}
const loneCases = ['\ud800', '\udc00', '\ud800\ud800', '\udc00\ud800', '\ud800\udc00'];
for (const text of loneCases) {
  console.log(units(text), [...new Intl.Segmenter().segment(text)]
    .map(record => units(record.segment) + '@' + record.index).join('|'));
}
let coercions = 0;
const converted = new Intl.Segmenter().segment({
  [Symbol.toPrimitive](hint) {
    coercions++;
    if (hint !== 'string') throw new Error('wrong hint');
    return '\udc00';
  }
});
console.log(coercions, units(converted.containing().input), units([...converted][0].segment));
try { new Intl.Segmenter().segment(Symbol('refuse')); } catch (error) {
  console.log(error.constructor.name);
}"#;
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
            r#"grapheme 0:d800:true:-|1:41:true:-|2:dc00:true:-|3:d83d,de00:true:-|5:d800,301:true:-|7:2e:true:-|8:20:true:-|9:42:true:-"#,
            r#"0:d800|1:41|2:dc00|3:d83d,de00|3:d83d,de00|5:d800,301|5:d800,301|7:2e|8:20|9:42|- undefined"#,
            r#"word 0:d800:true:false|1:41:true:true|2:dc00:true:false|3:d83d,de00:true:false|5:d800,301:true:false|7:2e:true:false|8:20:true:false|9:42:true:true"#,
            r#"0:d800|1:41|2:dc00|3:d83d,de00|3:d83d,de00|5:d800,301|5:d800,301|7:2e|8:20|9:42|- undefined"#,
            r#"sentence 0:d800,41,dc00,d83d,de00,d800,301,2e,20:true:-|9:42:true:-"#,
            r#"0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|0:d800,41,dc00,d83d,de00,d800,301,2e,20|9:42|- undefined"#,
            r#"d800 d800@0"#,
            r#"dc00 dc00@0"#,
            r#"d800,d800 d800@0|d800@1"#,
            r#"dc00,d800 dc00@0|d800@1"#,
            r#"d800,dc00 d800,dc00@0"#,
            r#"1 dc00 dc00"#,
            r#"TypeError"#,
        ]
    );
}
