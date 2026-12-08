//! bd-9vouw.33 and siblings: `Map/Set.prototype.forEach`, `keys`, `values`,
//! `entries`, `String.prototype.concat`/`toLocaleLowerCase`/
//! `toLocaleUpperCase`, and `Number.prototype.toPrecision`/`toExponential`.
//!
//! Before this each read was `undefined` ("expected function, got
//! undefined"). Expected strings are what Node v22.2.0 prints for the same
//! programs.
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
fn map_and_set_for_each() {
    check(
        "var s = 0; new Map([[1, 2], [3, 4]]).forEach(function (v, k) { s += v * 10 + k; }); s;",
        "64",
    );
    check(
        "var out = []; new Set(['a', 'b']).forEach(function (v, k, set) { out.push(v + k + set.size); }); \
         out.join();",
        "aa2,bb2",
    );
    check(
        "var ctx = {n: 0}; new Set([5]).forEach(function (v) { this.n += v; }, ctx); ctx.n;",
        "5",
    );
}

#[test]
fn map_and_set_iterators() {
    check(
        "var m = new Map([[1, 'a'], [2, 'b']]); \
         [...m.keys()].join() + '|' + [...m.values()].join() + '|' + [...m.entries()].join(';');",
        "1,2|a,b|1,a;2,b",
    );
    check(
        "var s = new Set([1, 2]); \
         [...s.values()].join() + '|' + [...s.keys()].join() + '|' + [...s.entries()].join(';');",
        "1,2|1,2|1,1;2,2",
    );
    check(
        "var it = new Map([[1, 'x']]).entries(); var r = it.next(); \
         r.value[0] + r.value[1] + ':' + it.next().done;",
        "1x:true",
    );
}

#[test]
fn string_concat_and_locale_case() {
    check("'a'.concat('b', 1, null);", "ab1null");
    check(
        "'ABC'.toLocaleLowerCase() + 'def'.toLocaleUpperCase();",
        "abcDEF",
    );
}

#[test]
fn number_formatting_propagates_the_original_thrown_value_after_checking_the_receiver() {
    check(
        r#"
        var marker = {}, calls = 0, out = [];
        var digits = { valueOf() { calls++; throw marker; } };
        for (var name of ['toFixed', 'toPrecision', 'toExponential', 'toString']) {
            try { Number.prototype[name].call(Infinity, digits); }
            catch (e) { out.push(e === marker); }
            try { Number.prototype[name].call({}, digits); }
            catch (e) { out.push(e.name); }
        }
        out.push(calls, Number.prototype.valueOf.call(new Number(7), digits));
        out.join(',');
        "#,
        "true,TypeError,true,TypeError,true,TypeError,true,TypeError,4,7",
    );
}

#[test]
fn number_to_precision_and_exponential() {
    check(
        "[(1000000000000000.25).toExponential(), (1000000000000000.25).toExponential(16)].join();",
        "1.0000000000000002e+15,1.0000000000000003e+15",
    );
    check(
        "var seen = ''; var digits = {valueOf() { seen += 'd'; return 2; }}; \
         var first = (new Number(12.5)).toPrecision(digits); \
         var second = Infinity.toExponential(digits); \
         try { Number.prototype.toFixed.call(true, digits); } catch (e) { seen += e.name; } \
         [first, second, seen].join();",
        "13,Infinity,ddTypeError",
    );
    check(
        "[(123.456).toPrecision(4), (0.000123).toPrecision(2), (123456).toPrecision(2), \
         (2.5).toPrecision(1), (1.25).toPrecision(2), (0).toPrecision(3), \
         (-1.5).toPrecision(1)].join();",
        "123.5,0.00012,1.2e+5,3,1.3,0.00,-2",
    );
    check(
        "[(123.456).toExponential(2), (0).toExponential(1), (1.5).toExponential(), \
         (12345).toExponential(), (-0.00015).toExponential(1)].join();",
        "1.23e+2,0.0e+0,1.5e+0,1.2345e+4,-1.5e-4",
    );
    check(
        "var r; try { (1).toPrecision(0); r = 'no'; } catch (e) { r = e instanceof RangeError; } r;",
        "true",
    );
}

/// `Number.prototype.toLocaleString` (ECMA-402 subset, number_locale.rs):
/// grouping and three fraction digits by default (en-US), currency and
/// percent styles, a German locale, fraction-digit options, a locale list;
/// min > max fraction digits is a RangeError and a currency style without a
/// currency a TypeError, as in Node. It was undefined, so `n.toLocaleString()`
/// threw "expected function, got undefined".
#[test]
fn number_to_locale_string() {
    check(
        "[(1234567.891).toLocaleString(), \
         (1234.5).toLocaleString('en-US', { style: 'currency', currency: 'USD' }), \
         (0.256).toLocaleString('en-US', { style: 'percent' }), (1234.5).toLocaleString('de-DE'), \
         (1.5).toLocaleString(undefined, { minimumFractionDigits: 2 }), \
         (1e6).toLocaleString('en-US', { maximumFractionDigits: 0 }), (-0.5).toLocaleString(['en-GB']), \
         typeof (1).toLocaleString, (1).toLocaleString.name, (1).toLocaleString.length].join(' | ');",
        "1,234,567.891 | $1,234.50 | 26% | 1.234,5 | 1.50 | 1,000,000 | -0.5 | function | toLocaleString | 0",
    );
    check(
        "function attempt(f) { try { f(); return 'ok'; } catch (e) { return e.constructor.name; } } \
         [attempt(() => (1).toLocaleString('en', { minimumFractionDigits: 5, maximumFractionDigits: 2 })), \
         attempt(() => (1).toLocaleString('en', { style: 'currency' }))].join();",
        "RangeError,TypeError",
    );
}

/// localeCompare orders strings as ICU's root collation does (collation.rs):
/// letters case-insensitively first, then accents, then case (lowercase
/// first); punctuation before digits before letters; `numeric`,
/// `sensitivity` and `ignorePunctuation` options; an unknown sensitivity is
/// a RangeError. It compared code units, so `sort((a, b) =>
/// a.localeCompare(b))` put every capitalized word first.
#[test]
fn string_locale_compare_orders_like_icu() {
    check(
        "const words = ['banana', 'Apple', 'apple', 'éclair', 'eclair', 'Zebra', 'zebra', 'item10', 'item2', 'a b', 'a-b']; \
         let r; try { 'a'.localeCompare('b', undefined, { sensitivity: 'loud' }); r = 'no'; } \
         catch (e) { r = e.constructor.name; } \
         [words.slice().sort((a, b) => a.localeCompare(b)).join('|'), \
         ['10', '9', 'x2', 'x10'].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).join(), \
         'Straße'.localeCompare('strasse'), 'résumé'.localeCompare('resume', 'en', { sensitivity: 'base' }), \
         'a'.localeCompare('B'), r].join(' ');",
        "a b|a-b|apple|Apple|banana|eclair|éclair|item10|item2|zebra|Zebra 9,10,x2,x10 1 0 -1 RangeError",
    );
}
