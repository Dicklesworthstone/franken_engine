//! RegExp.prototype[@@match], [@@matchAll], [@@replace], [@@search] and
//! [@@split] (ES2020 21.2.5.6-11), and the String methods that defer to a
//! pattern object's symbol method (21.1.3.11/.12/.17/.18/.19 step 2).
//!
//! Before this change the five methods were undefined
//! (`typeof RegExp.prototype[Symbol.split]` was "undefined"), and
//! `'x-y'.split(obj)` ignored an object's own `[Symbol.split]` and split on
//! its string form. Expected strings are Node v22.2.0's completion values
//! for the same programs.
//!
//! Generic receiver regressions also cover callable and exotic objects,
//! observable lastIndex writes, and callable species-created matchers.
//! Their expected traces were checked in a reference V8 runtime.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

#![forbid(unsafe_code)]

use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};

fn check_profiles(source: &str, expected: &str) {
    for (profile, result) in [
        ("routed", HybridRouter::default().eval(source)),
        ("baseline", QuickJsInspiredNativeEngine.eval(source)),
        ("throughput", V8InspiredNativeEngine.eval(source)),
    ] {
        let outcome = result.unwrap_or_else(|error| panic!("{profile}: {error}\n{source}"));
        assert_eq!(outcome.value, expected, "{profile}\n{source}");
    }
}

#[test]
fn regexp_species_overrides_reach_string_and_symbol_matchers() {
    check_profiles(
        r#"
const Native = RegExp, trace = [];
Object.defineProperty(RegExp, Symbol.species, { configurable: true, get() {
    trace.push('species');
    return function(pattern, flags) {
        trace.push(pattern.source + ':' + flags);
        return new Native('b', flags);
    };
}});
const out = [
    'a,b,c'.split(/,/).join('|'),
    /,/[Symbol.split]('a,b,c').join('|'),
    [...'aba'.matchAll(/a/g)].map(m => m.index).join(','),
    [.../a/g[Symbol.matchAll]('aba')].map(m => m.index).join(','),
    [...'aba'.matchAll('a')].map(m => m.index).join(','),
    /,/[Symbol.split]('a,b', 0).length
];
out.push(trace.join('|'));
out.join(';');
"#,
        "a,|,c;a,|,c;1;1;1;0;species|,:y|species|,:y|species|a:g|species|a:g|species|a:g|species|,:y",
    );
}

#[test]
fn regexp_species_failures_precede_matching_even_with_zero_split_limit() {
    check_profiles(
        r#"
const marker = {}, out = [];
let gets = 0;
Object.defineProperty(RegExp, Symbol.species, { configurable: true, get() {
    gets++; throw marker;
}});
const calls = [
    () => 'a,b'.split(/,/, 0),
    () => /,/[Symbol.split]('a,b', 0),
    () => 'a'.matchAll(/a/g),
    () => /a/g[Symbol.matchAll]('a'),
    () => 'a'.matchAll('a')
];
for (const call of calls) {
    try { call(); out.push('miss'); } catch (error) { out.push(error === marker); }
}
for (const species of [1, {}, () => {}]) {
    Object.defineProperty(RegExp, Symbol.species, { configurable: true, value: species });
    for (const call of calls) {
        try { call(); out.push('miss'); } catch (error) { out.push(error instanceof TypeError); }
    }
}
out.every(value => value === true) + ':' + out.length + ':' + gets;
"#,
        "true:20:5",
    );
}

#[test]
fn regexp_species_deletion_exposes_inherited_constructor_hooks() {
    check_profiles(
        r#"
const Native = RegExp, trace = [];
delete RegExp[Symbol.species];
Object.defineProperty(Function.prototype, Symbol.species, { get() {
    trace.push(this === Native);
    return function(pattern, flags) { return new Native('b', flags); };
}});
const split = 'a,b,c'.split(/,/).join('|');
const indices = [...'aba'.matchAll(/a/g)].map(match => match.index).join(',');
[split, indices, trace.join(',')].join(';');
"#,
        "a,|,c;1;true,true",
    );
}

#[test]
fn regexp_species_reads_follow_input_conversion_and_precede_limit_conversion() {
    check_profiles(
        r#"
const Native = RegExp, trace = [];
Object.defineProperty(RegExp, Symbol.species, { get() {
    trace.push('species');
    return function(pattern, flags) {
        trace.push('construct:' + flags);
        return new Native(pattern, flags);
    };
}});
const subject = { toString() { trace.push('string'); return 'a,b'; } };
const limit = { valueOf() { trace.push('limit'); return 1; } };
const result = /,/[Symbol.split](subject, limit);
result.join('|') + ';' + trace.join('|');
"#,
        "a;string|species|construct:y|limit",
    );
}

#[test]
fn regexp_match_overrides_are_observed_before_global_flag_checks() {
    check_profiles(
        r#"
const out = [], trace = [];
const re = /a/;
Object.defineProperty(re, Symbol.match, { get() { trace.push('isRegExp'); return false; } });
out.push([...'aba'.matchAll(re)].map(match => match.index).join(','));
out.push('aba'.replaceAll(re, 'X'));
const bad = /a/g;
Object.defineProperty(bad, Symbol.match, { get() { throw 'match getter'; } });
for (const call of [() => 'aba'.matchAll(bad), () => 'aba'.replaceAll(bad, 'X')]) {
    try { call(); out.push('miss'); } catch (error) { out.push(error); }
}
out.push(trace.join('|'));
out.join(';');
"#,
        "0;Xba;match getter;match getter;isRegExp|isRegExp|isRegExp",
    );
}

#[test]
fn regexp_match_search_and_replace_do_not_consult_species() {
    check_profiles(
        r#"
Object.defineProperty(RegExp, Symbol.species, { get() { throw 'unexpected species read'; } });
[
    'aba'.match(/a/g).join(','),
    'aba'.search(/b/),
    'aba'.replace(/a/g, 'X'),
    /a/g[Symbol.replace]('aba', 'Y')
].join(';');
"#,
        "a,a;1;XbX;YbY",
    );
}

fn check(source: &str, expected: &str) {
    let value = match HybridRouter::default().eval(source) {
        Ok(outcome) => outcome.value,
        Err(err) => format!("ERROR: {err:?}"),
    };
    assert_eq!(
        value, expected,
        "`{source}` must preserve observable behavior"
    );
}

/// A regex literal that starts with `=` in an argument or element list
/// (`s.replace(/=/g, "")`, js-base64's _mkUriSafe; highlight.js's
/// `[/const|var|let/, ..., /=\s*/, ...]`): the comma splitter read `/=` as
/// division assignment, so the list was split inside the literal and the
/// program failed. `/=` after an operand, and at the start of a line after
/// one, is still division assignment.
#[test]
fn regex_literals_starting_with_equals_in_lists() {
    check(
        "var out = ['a=b='.replace(/=/g, ''), 'a=b'.split(/=/, 1).length, \
         [/=/.source, /=a/g.flags].join(), \
         ((s) => s.replace(/=/g, '').replace(/[+/]/g, (m) => m == '+' ? '-' : '_'))('a+b/c=='), \
         [/=+/, /(a)?/].length];\n\
         var x = 6; x /= 2; var y = [8]; y[0] /=2;\n\
         out.push(x + y[0]);\n\
         out.join(' ')",
        "ab 1 =,g a-b_c 2 7",
    );
}

/// The symbol methods ToString their argument, so an object's toString runs
/// (it read "[object Object]"; Test262 RegExp/prototype/Symbol.split/
/// coerce-string and relatives) and a Symbol is a TypeError.
#[test]
fn symbol_methods_to_string_their_argument() {
    check(
        "var o = { toString() { return 'a-b'; } }; var r; \
         try { /x/[Symbol.split](Symbol()); r = 'none'; } catch (e) { r = e.constructor.name; } \
         [/-/[Symbol.split](o).join('|'), /b/[Symbol.search](o), /a/[Symbol.replace](o, 'X'), \
         /./g[Symbol.match](o).length, [..././g[Symbol.matchAll](o)].length, r].join(' ')",
        "a|b 2 X-b 3 3 TypeError",
    );
}

#[test]
fn regexp_prototype_has_the_five_symbol_methods() {
    check(
        "[typeof RegExp.prototype[Symbol.match], typeof RegExp.prototype[Symbol.matchAll], \
         typeof RegExp.prototype[Symbol.replace], typeof RegExp.prototype[Symbol.search], \
         typeof RegExp.prototype[Symbol.split]].join()",
        "function,function,function,function,function",
    );
    check(
        "[RegExp.prototype[Symbol.split].name, RegExp.prototype[Symbol.replace].length, \
         RegExp.prototype[Symbol.matchAll].name, RegExp.prototype[Symbol.search].length].join()",
        "[Symbol.split],2,[Symbol.matchAll],1",
    );
}

#[test]
fn symbol_methods_run_the_regexp_algorithms() {
    check(
        "[/b/[Symbol.match]('abc')[0], /b/g[Symbol.replace]('abcb', 'X'), \
         /c/[Symbol.search]('abc'), /,/[Symbol.split]('a,b,c', 2).join('|')].join(' ')",
        "b aXcX 2 a|b",
    );
    check(
        "[...'aXbX'.matchAll(/x/gi)].map((m) => m.index).join() + ' ' + \
         [.../a/g[Symbol.matchAll]('aba')].length",
        "1,3 2",
    );
    check(
        "RegExp.prototype[Symbol.split].call(/-/, 'a-b').join() + ' ' + \
         RegExp.prototype[Symbol.replace].call(/a/g, 'aba', 'c')",
        "a,b cbc",
    );
    // The ordinary RegExp forms keep their results.
    check(
        "'a,b'.split(/,/).join('|') + ' ' + 'x1y2'.replace(/\\d/g, (d) => '<' + d + '>') + ' ' + \
         'abc'.search(/c/) + ' ' + 'aaa'.match(/a/g).length",
        "a|b x<1>y<2> 2 3",
    );
}

#[test]
fn string_methods_defer_to_a_pattern_objects_symbol_method() {
    check(
        "const o = { [Symbol.split](s, lim) { return ['custom', s, lim]; } }; 'x-y'.split(o, 3).join()",
        "custom,x-y,3",
    );
    check(
        "const r = { [Symbol.replace](s, rep) { return s + '!' + rep; } }; \
         'abc'.replace(r, 'Z') + ' ' + 'abc'.replaceAll(r, 'W')",
        "abc!Z abc!W",
    );
    check(
        "const m = { [Symbol.match](s) { return ['M' + s]; } }; 'q'.match(m)[0]",
        "Mq",
    );
    check(
        "const se = { [Symbol.search](s) { return 42; } }; 'q'.search(se)",
        "42",
    );
    check(
        "const ma = { [Symbol.matchAll](s) { return 'all:' + s; } }; 'q'.matchAll(ma)",
        "all:q",
    );
    // A RegExp's own symbol method wins over the prototype's.
    check(
        "const re = /,/; re[Symbol.split] = function (s) { return ['own', s]; }; 'a,b'.split(re).join()",
        "own,a,b",
    );
    // A non-callable symbol method is a TypeError.
    check(
        "let r; try { 'x'.split({ [Symbol.split]: 5 }); } catch (e) { r = e.constructor.name; } r",
        "TypeError",
    );
}

/// A regex literal leading a member chain followed by a top-level binary
/// operator: the operator binds looser than the chain. The parser took the
/// whole text as one postfix chain, so a trailing `[...]`
/// (`(/at .../i.exec(err.stack) || [])[1]`, Prism's currentScript lookup)
/// made `/ab/.source ||` a computed member's object.
#[test]
fn regex_member_chain_before_a_binary_operator() {
    check(
        "[(/ab/.exec('ab') || [])[0], (/ab/.source || []), /a/.source + [1], \
         (/x/.exec('y') || ['none'])[0], /a/.flags + /b/g.flags, \
         (/at [^(]*\\((.*)\\)$/i.exec('at f (x.js)') || [])[1]].join(' ')",
        "ab ab a1 none g x.js",
    );
}

/// bd-9vouw.275: String.prototype replace, replaceAll, split, match,
/// matchAll and search take the pattern's own @@replace/@@split/@@match/
/// @@search method first and call it with `this` itself, and convert `this`
/// with ToString only afterwards (replaceAll/matchAll's flags TypeError
/// comes before the conversion). An object `this` was converted first.
/// Expected lines are Node v22.2.0's output, captured programmatically; Bun
/// 1.4.2 agrees except for its console array formatting.
#[test]
fn string_pattern_methods_convert_this_after_the_pattern_bd_9vouw_275() {
    let source = r#"function kind(f) { try { return String(f()); } catch (e) { return e.constructor.name + (typeof e === 'object' ? '' : ':primitive'); } }
var log = [];
var poison = { toString: function () { log.push('this.toString'); throw new RangeError('poison'); } };
var noG = /./;
console.log(kind(function () { return ''.replaceAll.call(poison, noG, 'x'); }), kind(function () { return ''.matchAll.call(poison, noG); }), log.join());
log = [];
var custom = {};
custom[Symbol.replace] = function (s, r) { log.push('replace:' + (s === obj)); return 'R'; };
custom[Symbol.split] = function (s) { log.push('split:' + (s === obj)); return ['S']; };
custom[Symbol.match] = function (s) { log.push('match:' + (s === obj)); return 'M'; };
custom[Symbol.search] = function (s) { log.push('search:' + (s === obj)); return 7; };
var obj = { toString: function () { log.push('obj.toString'); return 'abc'; } };
console.log(''.replace.call(obj, custom, 'x'), ''.split.call(obj, custom), ''.match.call(obj, custom), ''.search.call(obj, custom), log.join());
log = [];
console.log(''.replace.call(obj, 'b', 'X'), ''.split.call(obj, 'b').join('|'), ''.replaceAll.call(obj, 'b', 'Y'), ''.search.call(obj, 'c'), log.join());
console.log(kind(function () { return ''.replace.call(undefined, custom, 'x'); }), kind(function () { return ''.split.call(null, custom); }), kind(function () { return ''.match.call({ toString: function () { return Symbol(); } }, 'a'); }));
console.log('a-b-c'.replaceAll('-', '+'), 'x1y2'.replace(/\d/g, '#'), 'a,b'.split(','), JSON.stringify('aXbX'.match(/X/g)), 'hello'.search('l'));
"#;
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
            "TypeError TypeError ",
            "R [ 'S' ] M 7 replace:true,split:true,match:true,search:true",
            "aXc a|c aYc 2 obj.toString,obj.toString,obj.toString,obj.toString",
            "TypeError TypeError TypeError",
            "a+b+c x#y# [ 'a', 'b' ] [\"X\",\"X\"] 2",
        ]
    );
}

/// bd-9vouw.283: IsRegExp asks @@match first: includes, startsWith and
/// endsWith reject a RegExp search string (or any object whose @@match is
/// truthy, while a RegExp with a false one is searched as text), a throwing
/// @@match getter propagates, and replaceAll / matchAll check the flags of
/// any object IsRegExp accepts. Expected lines: Node v22.2.0's output,
/// captured programmatically (Bun 1.4.2 agrees).
#[test]
fn string_methods_ask_is_regexp_bd_9vouw_283() {
    let source = r#"function k(f) { try { return String(f()); } catch (e) { return e.constructor.name; } }
var re = /a/;
console.log(k(function () { return 'abc'.startsWith(re); }), k(function () { return 'abc'.endsWith(re); }), k(function () { return 'abc'.includes(re); }));
var notRe = /a/; notRe[Symbol.match] = false;
console.log(k(function () { return '/a/'.startsWith(notRe); }), k(function () { return 'x/a/'.endsWith(notRe); }), k(function () { return 'x/a/x'.includes(notRe); }));
var fake = { toString: function () { return 'b'; } }; fake[Symbol.match] = true;
console.log(k(function () { return 'abc'.includes(fake); }), k(function () { return 'abc'.includes({ toString: function () { return 'b'; } }); }));
var poisoned = {}; Object.defineProperty(poisoned, Symbol.match, { get: function () { throw new RangeError(); } });
console.log(k(function () { return 'abc'.startsWith(poisoned); }), k(function () { return 'abc'.endsWith(poisoned); }), k(function () { return 'abc'.includes(poisoned); }));
var fakeFlags = { flags: '', toString: function () { return 'a'; } }; fakeFlags[Symbol.match] = true;
var fakeGlobal = { flags: 'g', toString: function () { return 'a'; } }; fakeGlobal[Symbol.match] = true;
console.log(k(function () { return 'aa'.replaceAll(fakeFlags, 'b'); }), k(function () { return 'aa'.replaceAll(fakeGlobal, 'b'); }), k(function () { return 'aa'.matchAll(fakeFlags).next().value; }), k(function () { return 'aa'.replaceAll(poisoned, 'b'); }));
"#;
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
            "TypeError TypeError TypeError",
            "true true true",
            "TypeError true",
            "RangeError RangeError RangeError",
            "TypeError bb TypeError RangeError",
        ]
    );
}

#[test]
fn generic_regexp_object_like_receivers() {
    check(
        r#"
function ordinary() {}
function* generator() { yield 1; }
async function* asyncGenerator() { yield 1; }
var receivers = [
  ordinary, ordinary.bind(null), Math.max, Promise.resolve(1),
  generator(), asyncGenerator(), [1][Symbol.iterator]()
];
var out = [];
for (var i = 0; i < receivers.length; i++) {
  var rx = receivers[i];
  rx.flags = 'g';
  rx.global = true;
  rx.exec = function() { return null; };
  rx.lastIndex = 7;
  out.push(RegExp.prototype[Symbol.match].call(rx, 'abc') === null, rx.lastIndex);
  rx.lastIndex = 3;
  out.push(RegExp.prototype[Symbol.search].call(rx, 'abc'), rx.lastIndex);
  out.push(RegExp.prototype[Symbol.replace].call(rx, 'abc', 'x'), rx.lastIndex);
}
out.join('|');
        "#,
        "true|0|-1|3|abc|0|true|0|-1|3|abc|0|true|0|-1|3|abc|0|true|0|-1|3|abc|0|true|0|-1|3|abc|0|true|0|-1|3|abc|0|true|0|-1|3|abc|0",
    );
}

#[test]
fn generic_regexp_inherited_setters() {
    check(
        r#"
var events = [], index = 7;
function rx() {}
Object.setPrototypeOf(rx, {
  get lastIndex() { events.push('get:' + (this === rx)); return index; },
  set lastIndex(value) { events.push('set:' + (this === rx) + ':' + value); index = value; }
});
rx.flags = 'g';
rx.global = true;
rx.exec = function() { events.push('exec:' + (this === rx)); return null; };
var match = RegExp.prototype[Symbol.match].call(rx, 'abc');
index = 3;
var search = RegExp.prototype[Symbol.search].call(rx, 'abc');
[match === null, search, index, events.join(',')].join('|');
        "#,
        "true|-1|3|set:true:0,exec:true,get:true,set:true:0,exec:true,get:true,set:true:3",
    );
}

#[test]
fn generic_regexp_callable_proxy() {
    check(
        r#"
var events = [];
function target() {}
target.flags = 'g';
target.global = true;
target.lastIndex = 7;
target.exec = function() { events.push('exec:' + (this === proxy)); return null; };
var proxy = new Proxy(target, {
  set(t, key, value, receiver) {
    if (key === 'lastIndex') events.push('set:' + value + ':' + (receiver === proxy));
    return Reflect.set(t, key, value, receiver);
  },
  defineProperty(t, key, desc) {
    if (key === 'lastIndex') events.push('define:' + desc.value);
    return Reflect.defineProperty(t, key, desc);
  }
});
var result = RegExp.prototype[Symbol.match].call(proxy, 'abc');
[result === null, target.lastIndex, events.join(',')].join('|');
        "#,
        "true|0|set:0:true,define:0,exec:true",
    );
}

#[test]
fn generic_regexp_refusal_and_throw() {
    check(
        r#"
var out = [], calls = 0;
function locked() {}
locked.flags = 'g';
locked.global = true;
locked.exec = function() { calls++; return null; };
Object.defineProperty(locked, 'lastIndex', {value: 4, writable: false});
try { RegExp.prototype[Symbol.match].call(locked, 'abc'); } catch (e) { out.push(e instanceof TypeError); }
out.push(locked.lastIndex, calls);
function sealed() {}
sealed.flags = 'g';
sealed.global = true;
sealed.exec = function() { calls++; return null; };
Object.preventExtensions(sealed);
try { RegExp.prototype[Symbol.replace].call(sealed, 'abc', 'x'); } catch (e) { out.push(e instanceof TypeError); }
out.push(calls);
var sentinel = {};
function throwing() {}
throwing.flags = 'g';
throwing.global = true;
throwing.exec = function() { calls++; return null; };
Object.defineProperty(throwing, 'lastIndex', {set(v) { throw sentinel; }});
try { RegExp.prototype[Symbol.match].call(throwing, 'abc'); } catch (e) { out.push(e === sentinel); }
out.push(calls);
var proxy = new Proxy(throwing, {set() { return false; }});
try { RegExp.prototype[Symbol.match].call(proxy, 'abc'); } catch (e) { out.push(e instanceof TypeError); }
out.push(calls);
out.join('|');
        "#,
        "true|4|0|true|0|true|0|true|0",
    );
}

#[test]
fn generic_regexp_species_function_matchers() {
    check(
        r#"
var calls = 0;
function matcher() {}
matcher.exec = function() { calls++; return null; };
var pattern = {flags: 'g', global: true, lastIndex: 4, constructor: {}};
pattern.constructor[Symbol.species] = function() { return matcher; };
var iterator = RegExp.prototype[Symbol.matchAll].call(pattern, 'abc');
var before = [matcher.lastIndex, calls].join(':');
var done = iterator.next().done;
var split = RegExp.prototype[Symbol.split].call(pattern, 'ab');
[before, done, calls, matcher.lastIndex, split.join(',')].join('|');
        "#,
        "4:0|true|3|1|ab",
    );
}

#[test]
fn generic_regexp_empty_match_progress() {
    check(
        r#"
var indices = [];
function rx() {}
rx.flags = 'gu';
rx.global = true;
rx.unicode = true;
rx.exec = function() {
  indices.push(this.lastIndex);
  return indices.length < 3 ? {0:'', index:this.lastIndex, length:1} : null;
};
var matches = RegExp.prototype[Symbol.match].call(rx, '\uD83D\uDE00x');
[matches.length, rx.lastIndex, indices.join(',')].join('|');
        "#,
        "2|3|0,2,3",
    );
}

#[test]
fn generic_regexp_search_abrupt_completion() {
    check(
        r#"
var sentinel = {}, calls = 0;
function rx() {}
rx.lastIndex = 9;
rx.exec = function() { calls++; throw sentinel; };
var same = false;
try { RegExp.prototype[Symbol.search].call(rx, 'abc'); } catch (e) { same = e === sentinel; }
[same, rx.lastIndex, calls].join('|');
        "#,
        "true|0|1",
    );
}

/// bd-9vouw.177: symbol-named builtins format `Function.prototype.toString`
/// / `String(fn)` using `[Symbol.<name>]` (never internal `@@<name>`),
/// `@@species` constructors expose accessor descriptors named
/// `get [Symbol.species]`, and `Symbol.prototype[Symbol.toPrimitive]` is
/// present and formats as `function [Symbol.toPrimitive]() { [native code] }`.
/// Expected lines were pinned directly against live Node (`node -e`).
#[test]
fn symbol_named_builtins_to_string_species_and_to_primitive_bd_9vouw_177() {
    let source = r#"
const iterProto = Object.getPrototypeOf(Object.getPrototypeOf([][Symbol.iterator]()));
const asyncIterProto = Object.getPrototypeOf(Object.getPrototypeOf((async function*(){})()));
const typedArrayProto = Object.getPrototypeOf(Uint8Array.prototype);
const items = [
  ['RegExp.prototype[Symbol.match]', RegExp.prototype[Symbol.match]],
  ['RegExp.prototype[Symbol.matchAll]', RegExp.prototype[Symbol.matchAll]],
  ['RegExp.prototype[Symbol.replace]', RegExp.prototype[Symbol.replace]],
  ['RegExp.prototype[Symbol.search]', RegExp.prototype[Symbol.search]],
  ['RegExp.prototype[Symbol.split]', RegExp.prototype[Symbol.split]],
  ['Symbol.prototype[Symbol.toPrimitive]', Symbol.prototype[Symbol.toPrimitive]],
  ['Date.prototype[Symbol.toPrimitive]', Date.prototype[Symbol.toPrimitive]],
  ['Function.prototype[Symbol.hasInstance]', Function.prototype[Symbol.hasInstance]],
  ['Array.prototype[Symbol.iterator]', Array.prototype[Symbol.iterator]],
  ['Map.prototype[Symbol.iterator]', Map.prototype[Symbol.iterator]],
  ['Set.prototype[Symbol.iterator]', Set.prototype[Symbol.iterator]],
  ['String.prototype[Symbol.iterator]', String.prototype[Symbol.iterator]],
  ['IteratorPrototype[Symbol.iterator]', iterProto[Symbol.iterator]],
  ['AsyncIteratorPrototype[Symbol.asyncIterator]', asyncIterProto[Symbol.asyncIterator]],
  ['TypedArray.prototype[Symbol.toStringTag].get', Object.getOwnPropertyDescriptor(typedArrayProto, Symbol.toStringTag).get],
  ['RegExp[Symbol.species].get', Object.getOwnPropertyDescriptor(RegExp, Symbol.species).get],
  ['Array[Symbol.species].get', Object.getOwnPropertyDescriptor(Array, Symbol.species).get],
  ['Promise[Symbol.species].get', Object.getOwnPropertyDescriptor(Promise, Symbol.species).get],
  ['Map[Symbol.species].get', Object.getOwnPropertyDescriptor(Map, Symbol.species).get],
  ['Set[Symbol.species].get', Object.getOwnPropertyDescriptor(Set, Symbol.species).get],
  ['ArrayBuffer[Symbol.species].get', Object.getOwnPropertyDescriptor(ArrayBuffer, Symbol.species).get],
];
for (const [label, fn] of items) {
  console.log(label + ' => ' + fn.name + ' | ' + String(fn));
}
"#;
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
            "RegExp.prototype[Symbol.match] => [Symbol.match] | function [Symbol.match]() { [native code] }",
            "RegExp.prototype[Symbol.matchAll] => [Symbol.matchAll] | function [Symbol.matchAll]() { [native code] }",
            "RegExp.prototype[Symbol.replace] => [Symbol.replace] | function [Symbol.replace]() { [native code] }",
            "RegExp.prototype[Symbol.search] => [Symbol.search] | function [Symbol.search]() { [native code] }",
            "RegExp.prototype[Symbol.split] => [Symbol.split] | function [Symbol.split]() { [native code] }",
            "Symbol.prototype[Symbol.toPrimitive] => [Symbol.toPrimitive] | function [Symbol.toPrimitive]() { [native code] }",
            "Date.prototype[Symbol.toPrimitive] => [Symbol.toPrimitive] | function [Symbol.toPrimitive]() { [native code] }",
            "Function.prototype[Symbol.hasInstance] => [Symbol.hasInstance] | function [Symbol.hasInstance]() { [native code] }",
            "Array.prototype[Symbol.iterator] => values | function values() { [native code] }",
            "Map.prototype[Symbol.iterator] => entries | function entries() { [native code] }",
            "Set.prototype[Symbol.iterator] => values | function values() { [native code] }",
            "String.prototype[Symbol.iterator] => [Symbol.iterator] | function [Symbol.iterator]() { [native code] }",
            "IteratorPrototype[Symbol.iterator] => [Symbol.iterator] | function [Symbol.iterator]() { [native code] }",
            "AsyncIteratorPrototype[Symbol.asyncIterator] => [Symbol.asyncIterator] | function [Symbol.asyncIterator]() { [native code] }",
            "TypedArray.prototype[Symbol.toStringTag].get => get [Symbol.toStringTag] | function get [Symbol.toStringTag]() { [native code] }",
            "RegExp[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
            "Array[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
            "Promise[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
            "Map[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
            "Set[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
            "ArrayBuffer[Symbol.species].get => get [Symbol.species] | function get [Symbol.species]() { [native code] }",
        ]
    );
}
