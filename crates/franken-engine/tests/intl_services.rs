//! ECMA-402 `Intl`: NumberFormat, DateTimeFormat, Collator, PluralRules and
//! getCanonicalLocales over the engine's locale formatters.
//!
//! Date.prototype.toLocale*String with options are DateTimeFormats over
//! ToDateTimeOptions.
//!
//! `Intl` was not defined, so `new Intl.NumberFormat(...)`,
//! `Intl.DateTimeFormat().resolvedOptions().timeZone` and luxon threw a
//! ReferenceError. Expected output is Node v22.2.0's (TZ=UTC) for the same
//! programs.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

use frankenengine_engine::HybridRouter;

fn console_output(source: &str) -> Result<String, String> {
    let mut engine = HybridRouter::default();
    let outcome = engine.eval(source).map_err(|error| error.to_string())?;
    Ok(outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n"))
}

/// (name, program, Node v22.2.0 output)
const CASES: &[(&str, &str, &str)] = &[
    (
        "namespace",
        r#"console.log(typeof Intl, Object.prototype.toString.call(Intl), typeof Intl.NumberFormat, Intl.NumberFormat.length, Intl.NumberFormat.name, typeof globalThis.Intl);"#,
        r#"object [object Intl] function 0 NumberFormat object"#,
    ),
    (
        "number_format",
        r#"const nf = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }); console.log(nf.format(1234.5), [1234.5, 0.5].map(new Intl.NumberFormat('en-US').format).join('|'), new Intl.NumberFormat('en-US', { maximumFractionDigits: 0 }).format(2.5), new Intl.NumberFormat('de-DE', { minimumFractionDigits: 2 }).format(1234.5), new Intl.NumberFormat('en', { style: 'percent' }).format(0.256), Intl.NumberFormat().format(1e6), Object.prototype.toString.call(nf), Object.keys(nf).length);"#,
        r#"$1,234.50 1,234.5|0.5 3 1.234,50 26% 1,000,000 [object Intl.NumberFormat] 0"#,
    ),
    (
        "number_format_resolved_options",
        r#"console.log(JSON.stringify(new Intl.NumberFormat().resolvedOptions())); console.log(JSON.stringify(new Intl.NumberFormat('en-US', { style: 'currency', currency: 'usd' }).resolvedOptions())); console.log(JSON.stringify(new Intl.NumberFormat('de-DE', { minimumFractionDigits: 2, useGrouping: false }).resolvedOptions()));"#,
        r#"{"locale":"en-US","numberingSystem":"latn","style":"decimal","minimumIntegerDigits":1,"minimumFractionDigits":0,"maximumFractionDigits":3,"useGrouping":"auto","notation":"standard","signDisplay":"auto","roundingIncrement":1,"roundingMode":"halfExpand","roundingPriority":"auto","trailingZeroDisplay":"auto"}
{"locale":"en-US","numberingSystem":"latn","style":"currency","currency":"USD","currencyDisplay":"symbol","currencySign":"standard","minimumIntegerDigits":1,"minimumFractionDigits":2,"maximumFractionDigits":2,"useGrouping":"auto","notation":"standard","signDisplay":"auto","roundingIncrement":1,"roundingMode":"halfExpand","roundingPriority":"auto","trailingZeroDisplay":"auto"}
{"locale":"de-DE","numberingSystem":"latn","style":"decimal","minimumIntegerDigits":1,"minimumFractionDigits":2,"maximumFractionDigits":3,"useGrouping":false,"notation":"standard","signDisplay":"auto","roundingIncrement":1,"roundingMode":"halfExpand","roundingPriority":"auto","trailingZeroDisplay":"auto"}"#,
    ),
    (
        "date_time_format_layouts",
        r#"const a = new Date(Date.UTC(2026, 8, 30, 15, 4, 5)), b = new Date(Date.UTC(2021, 0, 3, 0, 7, 9)); const f = (o) => [a, b].map((d) => new Intl.DateTimeFormat('en-US', o).format(d)).join(' / '); console.log([f(), f({ dateStyle: 'full' }), f({ dateStyle: 'medium', timeStyle: 'short' }), f({ dateStyle: 'long', timeStyle: 'short' }), f({ timeStyle: 'long' }), f({ year: 'numeric', month: 'long', day: 'numeric' }), f({ weekday: 'short', month: 'short', day: 'numeric' }), f({ year: 'numeric', month: '2-digit', day: '2-digit' }), f({ month: 'long', year: 'numeric' }), f({ hour: '2-digit', minute: '2-digit' }), f({ hour: 'numeric', minute: '2-digit', hour12: false }), f({ year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }), f({ weekday: 'long', hour: 'numeric', minute: '2-digit' }), f({ month: 'narrow' }), f({ minute: '2-digit', second: '2-digit' })].join('\n'));"#,
        r#"9/30/2026 / 1/3/2021
Wednesday, September 30, 2026 / Sunday, January 3, 2021
Sep 30, 2026, 3:04 PM / Jan 3, 2021, 12:07 AM
September 30, 2026 at 3:04 PM / January 3, 2021 at 12:07 AM
3:04:05 PM UTC / 12:07:09 AM UTC
September 30, 2026 / January 3, 2021
Wed, Sep 30 / Sun, Jan 3
09/30/2026 / 01/03/2021
September 2026 / January 2021
03:04 PM / 12:07 AM
15:04 / 00:07
Sep 30, 2026, 3:04 PM / Jan 3, 2021, 12:07 AM
Wednesday 3:04 PM / Sunday 12:07 AM
S / J
04:05 / 07:09"#,
    ),
    (
        "date_time_format_defaults",
        r#"console.log(JSON.stringify(new Intl.DateTimeFormat().resolvedOptions()), Intl.DateTimeFormat().resolvedOptions().timeZone, new Intl.DateTimeFormat().format(0), new Intl.DateTimeFormat('en-GB').format(0), new Intl.DateTimeFormat('de').format(0)); console.log(JSON.stringify(new Intl.DateTimeFormat('en-US', { month: 'long', day: 'numeric', hour: 'numeric' }).resolvedOptions()));"#,
        r#"{"locale":"en-US","calendar":"gregory","numberingSystem":"latn","timeZone":"UTC","year":"numeric","month":"numeric","day":"numeric"} UTC 1/1/1970 01/01/1970 1.1.1970
{"locale":"en-US","calendar":"gregory","numberingSystem":"latn","timeZone":"UTC","hourCycle":"h12","hour12":true,"month":"long","day":"numeric","hour":"numeric"}"#,
    ),
    (
        "collator",
        r#"console.log(['a', 'B', 'c', 'á'].sort(new Intl.Collator().compare).join(), ['item10', 'item2'].sort(new Intl.Collator(undefined, { numeric: true }).compare).join(), new Intl.Collator('en', { sensitivity: 'base' }).compare('a', 'A'), JSON.stringify(new Intl.Collator().resolvedOptions()));"#,
        r#"a,á,B,c item2,item10 0 {"locale":"en-US","usage":"sort","sensitivity":"variant","ignorePunctuation":false,"collation":"default","numeric":false,"caseFirst":"false"}"#,
    ),
    (
        "plural_rules",
        r#"const pr = new Intl.PluralRules('en-US'), po = new Intl.PluralRules('en-US', { type: 'ordinal' }); console.log([0, 1, 2, 3, 4, 11, 12, 13, 21, 22, 23, 101, 1.5, -1].map((n) => pr.select(n) + '/' + po.select(n)).join(' '), new Intl.PluralRules('fr').select(0), new Intl.PluralRules('de').select(1), new Intl.PluralRules('ja').select(1), JSON.stringify(new Intl.PluralRules().resolvedOptions()));"#,
        r#"other/other one/one other/two other/few other/other other/other other/other other/other other/one other/two other/few other/one other/other one/one one one other {"locale":"en-US","type":"cardinal","minimumIntegerDigits":1,"minimumFractionDigits":0,"maximumFractionDigits":3,"pluralCategories":["one","other"],"roundingIncrement":1,"roundingMode":"halfExpand","roundingPriority":"auto","trailingZeroDisplay":"auto"}"#,
    ),
    (
        "canonical_locales",
        r#"console.log(JSON.stringify(Intl.getCanonicalLocales(['EN-us', 'de-de', 'zh-hant-tw', 'en-US'])), JSON.stringify(Intl.getCanonicalLocales('ja')), JSON.stringify(Intl.getCanonicalLocales()));"#,
        r#"["en-US","de-DE","zh-Hant-TW"] ["ja"] []"#,
    ),
    (
        "option_errors",
        r#"const out = []; for (const f of [() => new Intl.NumberFormat('en', { style: 'bogus' }), () => Intl.getCanonicalLocales('not a locale'), () => new Intl.DateTimeFormat('en', { dateStyle: 'medium', year: 'numeric' }), () => new Intl.NumberFormat('en', { style: 'currency' }), () => new Intl.DateTimeFormat('en', { month: 'bogus' })]) { try { f(); out.push('none'); } catch (e) { out.push(e.constructor.name); } } console.log(out.join());"#,
        r#"RangeError,RangeError,TypeError,TypeError,RangeError"#,
    ),
    // A five-to-eight-letter language names no ICU locale: Node falls back
    // to en-US (fast-levenshtein builds `new Intl.Collator('generic', ...)`
    // in a try/catch and logged a warning when it threw).
    (
        "unknown_language_falls_back",
        r#"console.log(new Intl.Collator('generic').resolvedOptions().locale, new Intl.Collator('generic', { sensitivity: 'base' }).compare('a', 'A'), new Intl.NumberFormat('generic').format(1234.5), new Intl.DateTimeFormat('abcdefgh').resolvedOptions().locale, new Intl.PluralRules('generic').select(1), Intl.getCanonicalLocales('generic').join());"#,
        "en-US 0 1,234.5 en-US one generic",
    ),
    (
        "date_to_locale_with_options",
        r#"const d = new Date(Date.UTC(2026, 8, 30, 15, 4, 5)); console.log([d.toLocaleDateString('en-US', { weekday: 'long', year: 'numeric', month: 'long', day: 'numeric' }), d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' }), d.toLocaleDateString(undefined, { timeZone: 'UTC' }), d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }), d.toLocaleTimeString('en-US', { hour12: false }), d.toLocaleString('en-US', { timeZone: 'UTC' }), d.toLocaleString('de-DE', { timeZone: 'UTC' }), d.toLocaleDateString('en-GB', { timeZone: 'UTC' }), d.toLocaleString('en-US', { dateStyle: 'medium', timeStyle: 'short' }), d.toLocaleDateString('en-US', { dateStyle: 'long' }), d.toLocaleTimeString('en-US', { timeStyle: 'short' }), d.toLocaleDateString('en-US', { hour: 'numeric' }), d.toLocaleTimeString('en-US', { weekday: 'short' }), d.toLocaleString('en-US', { month: 'long' })].join(' | ')); for (const f of [() => d.toLocaleDateString('en-US', { timeStyle: 'short' }), () => d.toLocaleTimeString('en-US', { dateStyle: 'short' })]) { try { f(); console.log('none'); } catch (e) { console.log(e.constructor.name); } } console.log(new Date(NaN).toLocaleDateString('en-US', { month: 'long' }));"#,
        r#"Wednesday, September 30, 2026 | Sep 30 | 9/30/2026 | 03:04 PM | 15:04:05 | 9/30/2026, 3:04:05 PM | 30.9.2026, 15:04:05 | 30/09/2026 | Sep 30, 2026, 3:04 PM | September 30, 2026 | 3:04 PM | 9/30/2026, 3 PM | Wed 3:04:05 PM | September
TypeError
TypeError
Invalid Date"#,
    ),
    (
        // Number.prototype.toLocaleString formats as NumberFormat does: a
        // defaulted option (`currencyDisplay: 'symbol'`, dinero), the en-US
        // fallback for a five-to-eight-letter language (`fullwide`,
        // temporal-polyfill), string useGrouping and a null options object.
        "number_to_locale_string_as_number_format",
        r#"function attempt(f) { try { f(); return 'ok'; } catch (e) { return e.constructor.name; } } console.log([(53.75).toLocaleString('en-US', { style: 'currency', currency: 'USD', currencyDisplay: 'symbol' }), (1234.5).toLocaleString('fullwide', { useGrouping: false }), (12).toLocaleString('fullwide'), (0.5).toLocaleString('en-US', { style: 'percent', signDisplay: 'auto' }), (1234.5).toLocaleString(undefined, { useGrouping: 'always' }), attempt(() => (1).toLocaleString('en', null))].join(' | '));"#,
        r#"$53.75 | 1234.5 | 12 | 50% | 1,234.5 | TypeError"#,
    ),
    (
        // DateTimeFormat formatToParts (bd-9vouw.142): the typed pieces format
        // lays out; croner reads the UTC fields of a date through it. The
        // literal before a day period is U+202F in the parts while format()
        // has an ASCII space there (V8), so those two do not join equal.
        "date_time_format_to_parts",
        r#"const f = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric', hour12: false }); const d = new Date(Date.UTC(2024, 5, 7, 10, 0, 5)); const p = f.formatToParts(d); const show = (parts) => parts.map(x => x.type + '=' + x.value.replace(/\u202f/g, '<NNBSP>')).join('|'); console.log(show(p), p.map(x => x.value).join('') === f.format(d), Object.keys(p[0]).join()); console.log(new Intl.DateTimeFormat('en-US', { dateStyle: 'full', timeStyle: 'long', timeZone: 'UTC' }).formatToParts(d).map(x => x.type).join(',')); console.log(show(new Intl.DateTimeFormat('en-US', { timeZone: 'UTC' }).formatToParts(0))); const g = new Intl.DateTimeFormat('en-US', { weekday: 'short', month: 'long', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZone: 'UTC', timeZoneName: 'short' }); console.log(show(g.formatToParts(d)), JSON.stringify(g.format(d)), g.formatToParts(d).map(x => x.value).join('') === g.format(d));"#,
        r#"month=6|literal=/|day=7|literal=/|year=2024|literal=, |hour=10|literal=:|minute=00|literal=:|second=05 true type,value
weekday,literal,month,literal,day,literal,year,literal,hour,literal,minute,literal,second,literal,dayPeriod,literal,timeZoneName
month=1|literal=/|day=1|literal=/|year=1970
weekday=Fri|literal=, |month=June|literal= |day=7|literal= at |hour=10|literal=:|minute=00|literal=<NNBSP>|dayPeriod=AM|literal= |timeZoneName=UTC "Fri, June 7 at 10:00 AM UTC" false"#,
    ),
    (
        // useGrouping as ES2023 GetBooleanOrStringNumberFormatOption reads
        // it: true "always", any falsy value false, "true"/"false" the
        // default (temporal-polyfill: `toLocaleString('fullwide', {
        // useGrouping: 0 })`), anything else outside the list a RangeError.
        "number_format_use_grouping_values",
        r#"function g(v) { try { const f = new Intl.NumberFormat('en', { useGrouping: v }); return f.format(1234567) + ':' + f.resolvedOptions().useGrouping; } catch (e) { return e.constructor.name; } } console.log([0, 1, '', 'true', 'false', 'always', 'auto', null, NaN, 'x'].map(g).join(' | '), (1234).toLocaleString('fullwide', { useGrouping: 0 }));"#,
        r#"1234567:false | RangeError | 1234567:false | 1,234,567:auto | 1,234,567:auto | 1,234,567:always | 1,234,567:auto | 1234567:false | 1234567:false | RangeError 1234"#,
    ),
    (
        // bd-9vouw.142: canonical prototypes, constructor descriptors,
        // @@toStringTag, empty own keys on instances, and instanceof across
        // all 7 shipped Intl service constructors (Node-pinned).
        "intl_prototypes_and_instanceof_all_services_bd_9vouw_142",
        r#"const names = ["NumberFormat", "DateTimeFormat", "Collator", "PluralRules", "RelativeTimeFormat", "ListFormat", "Segmenter"];
const rows = names.map((n) => {
  const C = Intl[n];
  const P = C.prototype;
  const inst = new C("en-US");
  const pd = Object.getOwnPropertyDescriptor(C, "prototype");
  const cd = Object.getOwnPropertyDescriptor(P, "constructor");
  const td = Object.getOwnPropertyDescriptor(P, Symbol.toStringTag);
  return [
    n,
    typeof P,
    P.constructor === C,
    Object.getPrototypeOf(P) === Object.prototype,
    Object.getPrototypeOf(C) === Function.prototype,
    Object.getPrototypeOf(inst) === P,
    inst instanceof C,
    Reflect.ownKeys(inst).length,
    Object.prototype.toString.call(P),
    Object.prototype.toString.call(inst),
    pd.writable, pd.enumerable, pd.configurable,
    cd.writable, cd.enumerable, cd.configurable,
    td.value, td.writable, td.enumerable, td.configurable
  ].join(":");
});
console.log(rows.join("\n"));"#,
        r#"NumberFormat:object:true:true:true:true:true:0:[object Intl.NumberFormat]:[object Intl.NumberFormat]:false:false:false:true:false:true:Intl.NumberFormat:false:false:true
DateTimeFormat:object:true:true:true:true:true:0:[object Intl.DateTimeFormat]:[object Intl.DateTimeFormat]:false:false:false:true:false:true:Intl.DateTimeFormat:false:false:true
Collator:object:true:true:true:true:true:0:[object Intl.Collator]:[object Intl.Collator]:false:false:false:true:false:true:Intl.Collator:false:false:true
PluralRules:object:true:true:true:true:true:0:[object Intl.PluralRules]:[object Intl.PluralRules]:false:false:false:true:false:true:Intl.PluralRules:false:false:true
RelativeTimeFormat:object:true:true:true:true:true:0:[object Intl.RelativeTimeFormat]:[object Intl.RelativeTimeFormat]:false:false:false:true:false:true:Intl.RelativeTimeFormat:false:false:true
ListFormat:object:true:true:true:true:true:0:[object Intl.ListFormat]:[object Intl.ListFormat]:false:false:false:true:false:true:Intl.ListFormat:false:false:true
Segmenter:object:true:true:true:true:true:0:[object Intl.Segmenter]:[object Intl.Segmenter]:false:false:false:true:false:true:Intl.Segmenter:false:false:true"#,
    ),
    (
        // bd-9vouw.142: prototype method descriptors, bound format/compare
        // getters + identity + detached/call behavior, and prototype .call().
        "intl_prototype_methods_and_bound_getters_bd_9vouw_142",
        r#"const dtf = new Intl.DateTimeFormat("en-US", { timeZone: "UTC", year: "numeric", month: "numeric", day: "numeric" });
const nf = new Intl.NumberFormat("en-US");
const col = new Intl.Collator("en-US");
const pr = new Intl.PluralRules("en-US");
const rtf = new Intl.RelativeTimeFormat("en");
const lf = new Intl.ListFormat("en");
const seg = new Intl.Segmenter("en");
const dtfFmtDesc = Object.getOwnPropertyDescriptor(Intl.DateTimeFormat.prototype, "format");
const nfFmtDesc = Object.getOwnPropertyDescriptor(Intl.NumberFormat.prototype, "format");
const colCmpDesc = Object.getOwnPropertyDescriptor(Intl.Collator.prototype, "compare");
const dtfPartsDesc = Object.getOwnPropertyDescriptor(Intl.DateTimeFormat.prototype, "formatToParts");
console.log([
  typeof Intl.DateTimeFormat.prototype.formatToParts,
  dtfPartsDesc.writable, dtfPartsDesc.enumerable, dtfPartsDesc.configurable,
  dtfPartsDesc.value.name, dtfPartsDesc.value.length,
  typeof dtfFmtDesc.get, dtfFmtDesc.set === undefined, dtfFmtDesc.enumerable, dtfFmtDesc.configurable,
  dtfFmtDesc.get.name, dtfFmtDesc.get.length,
  nfFmtDesc.get.name, nfFmtDesc.get.length,
  colCmpDesc.get.name, colCmpDesc.get.length,
  dtf.format === dtf.format, nf.format === nf.format, col.compare === col.compare,
  dtf.format.name, dtf.format.length, nf.format.name, nf.format.length, col.compare.name, col.compare.length,
  dtf.format.call({}, new Date(0)),
  nf.format.call({}, 1234.5),
  col.compare.call({}, "a", "b") < 0,
  Intl.DateTimeFormat.prototype.formatToParts.call(dtf, new Date(0)).map((p) => p.type + "=" + p.value).join("|"),
  Intl.DateTimeFormat.prototype.resolvedOptions.call(dtf).timeZone,
  Intl.NumberFormat.prototype.resolvedOptions.call(nf).locale,
  Intl.PluralRules.prototype.select.call(pr, 1),
  Intl.RelativeTimeFormat.prototype.format.call(rtf, -1, "day"),
  Intl.ListFormat.prototype.format.call(lf, ["a", "b"]),
  [...Intl.Segmenter.prototype.segment.call(seg, "ab")].map((s) => s.segment).join(",")
].join(" | "));"#,
        r#"function | true | false | true | formatToParts | 1 | function | true | false | true | get format | 0 | get format | 0 | get compare | 0 | true | true | true |  | 1 |  | 1 |  | 2 | 1/1/1970 | 1,234.5 | true | month=1|literal=/|day=1|literal=/|year=1970 | UTC | en-US | one | 1 day ago | a and b | a,b"#,
    ),
    (
        // bd-9vouw.142: brand checks reject plain objects, prototype receivers,
        // and cross-service receivers (e.g. NumberFormat method on DateTimeFormat).
        "intl_prototype_brand_checks_bd_9vouw_142",
        r#"const dtf = new Intl.DateTimeFormat("en-US", { timeZone: "UTC" });
const nf = new Intl.NumberFormat("en-US");
const attempt = (fn) => { try { fn(); return "ok"; } catch (e) { return e.constructor.name; } };
console.log([
  attempt(() => Intl.DateTimeFormat.prototype.formatToParts.call({}, 0)),
  attempt(() => Intl.DateTimeFormat.prototype.resolvedOptions.call({})),
  attempt(() => Intl.NumberFormat.prototype.resolvedOptions.call(dtf)),
  attempt(() => Intl.DateTimeFormat.prototype.resolvedOptions.call(nf)),
  attempt(() => Object.getOwnPropertyDescriptor(Intl.DateTimeFormat.prototype, "format").get.call({})),
  attempt(() => Object.getOwnPropertyDescriptor(Intl.DateTimeFormat.prototype, "format").get.call(nf)),
  attempt(() => Object.getOwnPropertyDescriptor(Intl.NumberFormat.prototype, "format").get.call(dtf)),
  attempt(() => Object.getOwnPropertyDescriptor(Intl.Collator.prototype, "compare").get.call({})),
  attempt(() => Intl.PluralRules.prototype.select.call({}, 1)),
  attempt(() => Intl.RelativeTimeFormat.prototype.format.call({}, -1, "day")),
  attempt(() => Intl.ListFormat.prototype.format.call({}, ["a"])),
  attempt(() => Intl.Segmenter.prototype.segment.call({}, "a")),
  attempt(() => Intl.DateTimeFormat.prototype.resolvedOptions()),
].join(","));"#,
        r#"TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError,TypeError"#,
    ),
    (
        // bd-9vouw.142: lazy Intl namespace setter isolation, Reflect.construct
        // non-object newTarget.prototype fallback, and class subclassing.
        "intl_lazy_namespace_reflect_and_subclass_bd_9vouw_142",
        r#"const child = Object.create(Intl);
child.DateTimeFormat = 99;
console.log(child.DateTimeFormat, typeof Intl.DateTimeFormat, Intl.DateTimeFormat.prototype === Object.getPrototypeOf(new Intl.DateTimeFormat("en-US")));
function Fake() {}
Fake.prototype = 123;
const reflected = Reflect.construct(Intl.DateTimeFormat, ["en-US", { timeZone: "UTC" }], Fake);
console.log(Object.getPrototypeOf(reflected) === Intl.DateTimeFormat.prototype, reflected instanceof Intl.DateTimeFormat, reflected.format(0));
class CustomDtf extends Intl.DateTimeFormat { tag() { return "custom:" + this.format(0); } }
const sub = new CustomDtf("en-US", { timeZone: "UTC" });
console.log(sub instanceof CustomDtf, sub instanceof Intl.DateTimeFormat, Object.getPrototypeOf(sub) === CustomDtf.prototype, sub.tag());"#,
        r#"99 function true
true true 1/1/1970
true true true custom:1/1/1970"#,
    ),
];

#[test]
fn intl_services_match_node() {
    let mut mismatches = Vec::new();
    for (name, source, node) in CASES {
        match console_output(source) {
            Ok(output) if output == *node => {}
            other => mismatches.push(format!("{name}: node {node:?}, got {other:?}")),
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} programs differ from Node:\n{}",
        mismatches.len(),
        CASES.len(),
        mismatches.join("\n")
    );
}

#[test]
fn date_time_format_honors_all_four_hour_cycles() {
    let source = r#"
        const instants = [0, 12, 23].map(h => new Date(Date.UTC(2020, 0, 1, h, 7)));
        for (const hourCycle of ['h11', 'h12', 'h23', 'h24']) {
            const options = { hourCycle, timeZone: 'UTC' };
            const clock = new Intl.DateTimeFormat('en-US', { ...options, timeStyle: 'short' });
            const digits = new Intl.DateTimeFormat('en-US', { ...options, hour: '2-digit' });
            const resolved = clock.resolvedOptions();
            console.log(resolved.hourCycle, resolved.hour12, instants.map(clock.format).join('|'),
                instants.map(d => digits.formatToParts(d)[0].value).join('|'),
                instants[0].toLocaleTimeString('en-US', { ...options, timeStyle: 'short' }));
        }
        for (const hour12 of [true, false]) {
            const f = new Intl.DateTimeFormat('en-US', {
                hour: 'numeric', hour12, hourCycle: 'h24', timeZone: 'UTC'
            });
            console.log(f.resolvedOptions().hourCycle, f.format(instants[0]));
        }
        try { new Intl.DateTimeFormat('en', { hour12: true, hourCycle: 'h99' }); }
        catch (error) { console.log(error.name); }
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "h11 true 0:07 AM|0:07 PM|11:07 PM 00|00|11 0:07 AM\n\
         h12 true 12:07 AM|12:07 PM|11:07 PM 12|12|11 12:07 AM\n\
         h23 false 00:07|12:07|23:07 00|12|23 00:07\n\
         h24 false 24:07|12:07|23:07 24|12|23 24:07\n\
         h12 12 AM\n\
         h23 00\n\
         RangeError"
    );
}

/// Time zones, their names, eras and the order of the parts (bd-n4nzp).
#[test]
fn dates_in_other_time_zones_match_node() {
    let node = include_str!("fixtures/intl/time_zones.node.txt");
    let engine = console_output(include_str!("fixtures/intl/time_zones.js")).expect("program");
    let different: Vec<_> = node
        .lines()
        .zip(engine.lines())
        .filter(|(node, engine)| node != engine)
        .collect();
    assert!(different.is_empty(), "{different:#?}");
    assert_eq!(engine.lines().count(), node.lines().count());
}

/// `style: 'unit'` in English: every permitted unit, ranges and errors.
#[test]
fn numbers_with_units_match_node() {
    let node = include_str!("fixtures/intl/units.node.txt");
    let engine = console_output(include_str!("fixtures/intl/units.js")).expect("program");
    let different: Vec<_> = node
        .lines()
        .zip(engine.lines())
        .filter(|(node, engine)| node != engine)
        .collect();
    assert!(different.is_empty(), "{different:#?}");
    assert_eq!(engine.lines().count(), node.lines().count());
}

/// bd-1qq72: every language but English, German, Japanese, Chinese and
/// Korean was written in US English without a word, and most currencies,
/// compact and scientific notation and accounting were refused.
#[test]
fn numbers_in_many_languages_match_node() {
    let node = include_str!("fixtures/intl/number_locales.node.txt");
    let engine = HybridRouter::default()
        .eval_with_instruction_budget(include_str!("fixtures/intl/number_locales.js"), 10_000_000)
        .expect("program")
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    let different: Vec<_> = node
        .lines()
        .zip(engine.lines())
        .filter(|(node, engine)| node != engine)
        .collect();
    assert!(
        different.is_empty(),
        "{} lines: {different:#?}",
        different.len()
    );
    assert_eq!(engine.lines().count(), node.lines().count());
}

/// Locale negotiation does not make unsupported formatting options usable.
/// The bounded providers must still refuse patterns and zone names they lack.
#[test]
fn unsupported_formatting_options_are_refused() {
    for source in [
        "new Intl.NumberFormat('en', { notation: 'compact', style: 'percent' });",
        "new Intl.NumberFormat('ar-EG', { notation: 'compact' });",
        "new Intl.NumberFormat('ru', { notation: 'compact', compactDisplay: 'long' });",
        "new Intl.NumberFormat('en', { style: 'currency', currency: 'USD', currencyDisplay: 'name' });",
        "new Intl.NumberFormat('en', { numberingSystem: 'arab' });",
        "new Intl.NumberFormat('en-u-nu-deva');",
        "new Intl.NumberFormat('en-GB', { style: 'unit', unit: 'meter' });",
        "new Intl.NumberFormat('de', { style: 'unit', unit: 'meter' });",
        "new Intl.DateTimeFormat('de', { month: 'long' });",
        "new Intl.DateTimeFormat('de', { timeZoneName: 'short' });",
        "new Intl.DateTimeFormat('en', { timeZoneName: 'shortGeneric' });",
        "new Intl.DateTimeFormat('en', { era: 'short', month: 'short' });",
        "new Intl.DateTimeFormat('en', { weekday: 'short', month: 'long' });",
        "new Intl.DateTimeFormat('en', { weekday: 'short', year: '2-digit' });",
    ] {
        let program = format!(
            "try {{ {source} console.log('none'); }} catch (e) {{ console.log(e.constructor.name); }}"
        );
        assert_eq!(
            console_output(&program).as_deref(),
            Ok("TypeError"),
            "`{source}` must be refused"
        );
    }
}

/// ECMA-402 constructor fallback selects the default provider while the
/// discovery API continues to report the requested locale as unsupported.
#[test]
fn unsupported_requested_locales_use_reported_default_locale() {
    let source = r#"
        const number = new Intl.NumberFormat('tlh');
        console.log(Intl.NumberFormat.supportedLocalesOf('tlh').length,
            number.resolvedOptions().locale, number.format(1234.5));
        const collator = new Intl.Collator('sv');
        console.log(Intl.Collator.supportedLocalesOf('sv').length,
            collator.resolvedOptions().locale, collator.compare('a', 'b'));
        const plural = new Intl.PluralRules('ru');
        console.log(Intl.PluralRules.supportedLocalesOf('ru').length,
            plural.resolvedOptions().locale, plural.select(2));
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "0 en-US 1,234.5\n0 en-US -1\n0 en-US other"
    );
}

#[test]
fn intl_services_use_shared_intrinsic_prototypes() {
    let source = r#"
        for (const name of ['NumberFormat', 'DateTimeFormat', 'Collator', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'Segmenter']) {
            const C = Intl[name], p = C.prototype, value = new C('en');
            const descriptor = Object.getOwnPropertyDescriptor(C, 'prototype');
            console.log(name, value instanceof C, Object.getPrototypeOf(value) === p,
                Object.getPrototypeOf(p) === Object.prototype, p.constructor === C,
                Object.getOwnPropertyNames(value).length, Object.getOwnPropertySymbols(value).length,
                Object.prototype.toString.call(p), descriptor.writable,
                descriptor.enumerable, descriptor.configurable);
        }
    "#;
    let expected = [
        "NumberFormat true true true true 0 0 [object Intl.NumberFormat] false false false",
        "DateTimeFormat true true true true 0 0 [object Intl.DateTimeFormat] false false false",
        "Collator true true true true 0 0 [object Intl.Collator] false false false",
        "PluralRules true true true true 0 0 [object Intl.PluralRules] false false false",
        "RelativeTimeFormat true true true true 0 0 [object Intl.RelativeTimeFormat] false false false",
        "ListFormat true true true true 0 0 [object Intl.ListFormat] false false false",
        "Segmenter true true true true 0 0 [object Intl.Segmenter] false false false",
    ].join("\n");
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn intl_bound_accessors_preserve_identity_and_receiver() {
    let source = r#"
        for (const entry of [['NumberFormat', 'format', 1], ['DateTimeFormat', 'format', 1], ['Collator', 'compare', 2]]) {
            const C = Intl[entry[0]], key = entry[1], a = new C('en'), b = new C('en');
            const descriptor = Object.getOwnPropertyDescriptor(C.prototype, key), f = a[key];
            f.marker = 23;
            console.log(entry[0], f === a[key], f !== b[key], descriptor.get.call(a) === f,
                a[key].marker, f.name === '', f.length === entry[2],
                descriptor.get.name, descriptor.get.length, descriptor.set === undefined,
                descriptor.enumerable, descriptor.configurable, a.hasOwnProperty(key),
                f.hasOwnProperty('prototype'));
        }
        const nf = new Intl.NumberFormat('en-US'), format = nf.format;
        console.log(format.call(new Intl.NumberFormat('de-DE'), 1234.5));
        const dtf = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC' }), dateFormat = dtf.format;
        console.log(dateFormat.call(new Intl.DateTimeFormat('de-DE'), 0));
        const collator = new Intl.Collator('en', { sensitivity: 'base' }), compare = collator.compare;
        console.log(compare.call(new Intl.Collator('en', { sensitivity: 'variant' }), 'a', 'A'));
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "NumberFormat true true true 23 true true get format 0 true false true false false\n\
         DateTimeFormat true true true 23 true true get format 0 true false true false false\n\
         Collator true true true 23 true true get compare 0 true false true false false\n\
         1,234.5\n1/1/1970\n0"
    );
}

#[test]
fn intl_prototype_methods_require_authentic_matching_receivers() {
    let source = r#"
        function attempt(f) { try { f(); return 'accepted'; } catch (e) { return e.name; } }
        for (const name of ['NumberFormat', 'DateTimeFormat', 'Collator', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'Segmenter']) {
            const C = Intl[name], a = new C('en'), method = C.prototype.resolvedOptions;
            console.log(name, method === a.resolvedOptions,
                method.call(a).locale === a.resolvedOptions().locale, method.length,
                attempt(() => method()), attempt(() => method.call(C.prototype)),
                attempt(() => method.call(Object.create(C.prototype))),
                attempt(() => method.call(new Proxy(a, {}))),
                attempt(() => method.call({ [Symbol.toStringTag]: 'Intl.' + name })));
        }
        const dtf = new Intl.DateTimeFormat('en-US', { timeZone: 'UTC' });
        console.log(Intl.DateTimeFormat.prototype.formatToParts.call(dtf, 0).map(p => p.value).join(''));
        console.log(Intl.PluralRules.prototype.select.call(new Intl.PluralRules('en'), 1));
        console.log(Intl.RelativeTimeFormat.prototype.format.call(new Intl.RelativeTimeFormat('en'), -1, 'day'));
        console.log(Intl.ListFormat.prototype.format.call(new Intl.ListFormat('en'), ['a', 'b']));
        console.log([...Intl.Segmenter.prototype.segment.call(new Intl.Segmenter('en'), 'ab')].length);
        let conversions = 0;
        const value = { valueOf() { conversions++; return 0; } };
        console.log(attempt(() => Intl.DateTimeFormat.prototype.formatToParts.call(new Intl.NumberFormat('en'), value)), conversions);
        console.log(attempt(() => Object.getOwnPropertyDescriptor(Intl.Collator.prototype, 'compare').get.call(dtf)));
    "#;
    let mut expected = Vec::new();
    for name in [
        "NumberFormat",
        "DateTimeFormat",
        "Collator",
        "PluralRules",
        "RelativeTimeFormat",
        "ListFormat",
        "Segmenter",
    ] {
        expected.push(format!(
            "{name} true true 0 TypeError TypeError TypeError TypeError TypeError"
        ));
    }
    expected.extend(
        [
            "1/1/1970",
            "one",
            "1 day ago",
            "a and b",
            "2",
            "TypeError 0",
            "TypeError",
        ]
        .map(str::to_string),
    );
    assert_eq!(console_output(source).unwrap(), expected.join("\n"));
}

#[test]
fn intl_construction_preserves_new_target_prototypes_and_order() {
    let source = r#"
        for (const name of ['NumberFormat', 'DateTimeFormat', 'Collator', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'Segmenter']) {
            const C = Intl[name];
            class Derived extends C {}
            const derived = new Derived('en');
            function Target() {}
            Target.prototype = { marker: name };
            const replacement = Reflect.construct(C, ['en'], Target);
            Target.prototype = 7;
            const fallback = Reflect.construct(C, ['en'], Target);
            console.log(name, derived instanceof Derived, derived instanceof C,
                derived.constructor === Derived, replacement.marker === name,
                typeof C.prototype.resolvedOptions.call(replacement).locale,
                Object.getPrototypeOf(fallback) === C.prototype);
        }
        const order = [];
        const target = new Proxy(function () {}, { get(target, key) { order.push(key); return target[key]; } });
        const options = { get localeMatcher() { order.push('options'); return 'lookup'; } };
        Reflect.construct(Intl.NumberFormat, ['en', options], target);
        console.log(order.join(','));
    "#;
    let expected = [
        "NumberFormat",
        "DateTimeFormat",
        "Collator",
        "PluralRules",
        "RelativeTimeFormat",
        "ListFormat",
        "Segmenter",
    ]
    .map(|name| format!("{name} true true true true string true"))
    .into_iter()
    .chain(["prototype,options".to_string()])
    .collect::<Vec<_>>()
    .join("\n");
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn intl_constructor_callability_matches_each_service() {
    let source = r#"
        for (const name of ['NumberFormat', 'DateTimeFormat', 'Collator', 'PluralRules', 'RelativeTimeFormat', 'ListFormat', 'Segmenter']) {
            const C = Intl[name];
            try { console.log(name, C('en') instanceof C); }
            catch (error) { console.log(name, error.name); }
        }
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "NumberFormat true\nDateTimeFormat true\nCollator true\nPluralRules TypeError\nRelativeTimeFormat TypeError\nListFormat TypeError\nSegmenter TypeError"
    );
}

#[test]
fn number_format_parts_match_node_for_supported_locales_and_styles() {
    // These exact source programs and outputs were checked on Node v24.22.3.
    let source = r#"
        function show(locale, options, value) {
            const formatter = new Intl.NumberFormat(locale, options);
            const parts = formatter.formatToParts(value);
            console.log(parts.map(p => p.type + '=' + p.value).join('|'),
                parts.map(p => p.value).join('') === formatter.format(value));
        }
        show('en-US', {}, -1234567.891);
        show('de-DE', {}, 1234567.891);
        show('en-IN', {}, 1234567.891);
        show('en-GB', { style: 'currency', currency: 'USD' }, -1234.5);
        show('ja-JP', { style: 'currency', currency: 'JPY' }, 1234.5);
        show('en-US', { style: 'percent', signDisplay: 'always' }, 0.256);
        show('de-DE', { useGrouping: false, minimumFractionDigits: 2 }, 1234.5);
        show('en-US', { maximumSignificantDigits: 3 }, 999.95);
    "#;
    let expected = [
        "minusSign=-|integer=1|group=,|integer=234|group=,|integer=567|decimal=.|fraction=891 true",
        "integer=1|group=.|integer=234|group=.|integer=567|decimal=,|fraction=891 true",
        "integer=12|group=,|integer=34|group=,|integer=567|decimal=.|fraction=891 true",
        "minusSign=-|currency=US$|integer=1|group=,|integer=234|decimal=.|fraction=50 true",
        "currency=￥|integer=1|group=,|integer=235 true",
        "plusSign=+|integer=26|percentSign=% true",
        "integer=1234|decimal=,|fraction=50 true",
        "integer=1|group=,|integer=000 true",
    ]
    .join("\n");
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn number_format_parts_preserve_signed_zero_and_nonfinite_types() {
    let source = r#"
        const formatter = new Intl.NumberFormat('en-US');
        const show = parts => parts.map(p => p.type + '=' + p.value).join('|');
        for (const value of [-0, -0.0001, NaN, Infinity, -Infinity, undefined]) {
            console.log(show(formatter.formatToParts(value)));
        }
        console.log(show(new Intl.NumberFormat('en-US', { signDisplay: 'always' }).formatToParts(NaN)));
        console.log(show(new Intl.NumberFormat('en-US', { signDisplay: 'exceptZero' }).formatToParts(-0.0001)));
        console.log(show(new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' }).formatToParts(NaN)));
        console.log(show(new Intl.NumberFormat('en-US', { style: 'percent' }).formatToParts(Infinity)));
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "minusSign=-|integer=0\nminusSign=-|integer=0\nnan=NaN\ninfinity=∞\nminusSign=-|infinity=∞\nnan=NaN\nplusSign=+|nan=NaN\ninteger=0\ncurrency=$|nan=NaN\ninfinity=∞|percentSign=%"
    );
}

#[test]
fn number_format_parts_are_unbound_and_validate_brand_before_conversion() {
    let source = r#"
        const formatter = new Intl.NumberFormat('en-US');
        const other = new Intl.NumberFormat('de-DE');
        const method = Intl.NumberFormat.prototype.formatToParts;
        const descriptor = Object.getOwnPropertyDescriptor(Intl.NumberFormat.prototype, 'formatToParts');
        console.log(method === formatter.formatToParts, method.name, method.length,
            descriptor.writable, descriptor.enumerable, descriptor.configurable,
            method.hasOwnProperty('prototype'));
        console.log(method.call(other, 1234.5).map(p => p.value).join(''));
        let conversions = 0;
        const input = { valueOf() { conversions++; return 0; } };
        for (const receiver of [undefined, null, {}, Intl.NumberFormat.prototype,
            Object.create(Intl.NumberFormat.prototype), new Proxy(formatter, {}),
            new Intl.DateTimeFormat('en'), { [Symbol.toStringTag]: 'Intl.NumberFormat' }]) {
            try { method.call(receiver, input); console.log('missed'); }
            catch (error) { console.log(error.name, conversions); }
        }
        const before = formatter.formatToParts(1), after = formatter.formatToParts(1);
        before[0].value = 'changed';
        console.log(before !== after, before[0] !== after[0], after[0].value,
            Object.keys(after[0]).join(','), Object.getPrototypeOf(after[0]) === Object.prototype);
    "#;
    let expected = [
        "true formatToParts 1 true false true false",
        "1.234,5",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "TypeError 0",
        "true true 1 type,value true",
    ]
    .join("\n");
    assert_eq!(console_output(source).unwrap(), expected);
}

#[test]
fn number_format_parts_observe_numeric_conversion_and_preserve_abrupt_completion() {
    let source = r#"
        const formatter = new Intl.NumberFormat('en-US');
        const log = [];
        const value = {
            [Symbol.toPrimitive](hint) { log.push(hint); return -0; },
            valueOf() { log.push('unreachable'); return 1; }
        };
        console.log(formatter.formatToParts(value).map(p => p.type + '=' + p.value).join('|'), log.join(','));
        const marker = {};
        const throwing = { valueOf() { log.push('throw'); throw marker; }, toString() { log.push('unreachable'); return '3'; } };
        try { formatter.formatToParts(throwing); } catch (error) { console.log(error === marker, log.join(',')); }
        try { formatter.formatToParts(Symbol('number')); } catch (error) { console.log(error.name); }
        console.log(formatter.formatToParts({ valueOf() { return {}; }, toString() { return '1234.5'; } }).map(p => p.value).join(''));
        console.log(formatter.formatToParts(2).map(p => p.value).join(''));
    "#;
    assert_eq!(
        console_output(source).unwrap(),
        "minusSign=-|integer=0 number\ntrue number,throw\nTypeError\n1,234.5\n2"
    );
}

/// Run the exact same source through the public router and both native budget
/// profiles. Compatible cases below were also executed on Node v24.22.3;
/// existing provider refusals are identified explicitly. No expected output
/// is generated from the engine's formatter.
fn assert_numeric_locale_output(source: &str, expected: &str) {
    use frankenengine_engine::ast::ParseGoal;
    use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
    use frankenengine_engine::capability::RuntimeCapability;
    use frankenengine_engine::ir_contract::Ir0Module;
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    assert_eq!(console_output(source).unwrap(), expected);
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "bigint-locale.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .unwrap();
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "bigint-locale.js"),
        &LoweringContext::new(
            "bigint-locale-trace",
            "bigint-locale-decision",
            "bigint-locale-policy",
        ),
    )
    .unwrap()
    .ir3;
    for mut config in [
        InterpreterConfig::quickjs_defaults(),
        InterpreterConfig::v8_defaults(),
    ] {
        config.granted_capabilities = [
            RuntimeCapability::VmDispatch,
            RuntimeCapability::HeapAllocate,
            RuntimeCapability::Builtin,
            RuntimeCapability::Console,
        ]
        .into_iter()
        .collect();
        let mut core = InterpreterCore::new(config, "bigint-locale");
        let result = core.execute(&module).unwrap();
        let output = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(output, expected);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}

#[test]
fn bigint_locale_entry_points_keep_exact_digits_styles_and_parts() {
    let source = r#"
        const huge = 900719925474099312345678901234567890n;
        for (const [locale, options] of [
            ['en-US', {}], ['de-DE', {minimumFractionDigits: 2}],
            ['en-IN', {}], ['en-US', {style: 'currency', currency: 'USD'}],
            ['en-US', {style: 'percent'}], ['en-US', {useGrouping: false}],
            ['en-US', {maximumSignificantDigits: 3}], ['en-US', {signDisplay: 'always'}]
        ]) {
            const formatter = new Intl.NumberFormat(locale, options);
            console.log(formatter.format(-huge));
            console.log(formatter.formatToParts(-huge).map(p => p.value).join('') === formatter.format(-huge),
                (-huge).toLocaleString(locale, options) === formatter.format(-huge));
        }
        const formatter = new Intl.NumberFormat('en-US', {style: 'currency', currency: 'USD'});
        console.log(formatter.formatToParts(-9007199254740993n).map(p => p.type + '=' + p.value).join('|'));
        console.log(new Intl.NumberFormat('en', {maximumSignificantDigits: 3}).format(999500000000000000000001n));
        console.log(new Intl.NumberFormat('en', {minimumSignificantDigits: 21, useGrouping: false}).format(1n));
        console.log(['auto', 'always', 'exceptZero', 'negative', 'never'].map(signDisplay =>
            new Intl.NumberFormat('en', {signDisplay}).format(0n)).join('|'));
        const text = '9'.repeat(400), large = BigInt(text), plain = new Intl.NumberFormat('en', {useGrouping: false});
        console.log(plain.format(large) === text, plain.formatToParts(large)[0].value === text,
            large.toLocaleString('en', {useGrouping: false}) === text);
    "#;
    assert_numeric_locale_output(
        source,
        "-900,719,925,474,099,312,345,678,901,234,567,890\ntrue true\n-900.719.925.474.099.312.345.678.901.234.567.890,00\ntrue true\n-9,00,71,99,25,47,40,99,31,23,45,67,89,01,23,45,67,890\ntrue true\n-$900,719,925,474,099,312,345,678,901,234,567,890.00\ntrue true\n-90,071,992,547,409,931,234,567,890,123,456,789,000%\ntrue true\n-900719925474099312345678901234567890\ntrue true\n-901,000,000,000,000,000,000,000,000,000,000,000\ntrue true\n-900,719,925,474,099,312,345,678,901,234,567,890\ntrue true\nminusSign=-|currency=$|integer=9|group=,|integer=007|group=,|integer=199|group=,|integer=254|group=,|integer=740|group=,|integer=993|decimal=.|fraction=00\n1,000,000,000,000,000,000,000,000\n1.00000000000000000000\n0|+0|0|0|0\ntrue true true",
    );
}

#[test]
fn bigint_locale_coercion_observes_numeric_hint_and_abrupt_completion() {
    let source = r#"
        const formatter = new Intl.NumberFormat('en-US'), log = [];
        const value = {
            get [Symbol.toPrimitive]() {
                log.push('get');
                return function(hint) { log.push(hint); return 9007199254740993n; };
            },
            valueOf() { throw 'unreachable'; }
        };
        console.log(formatter.format(value), formatter.formatToParts(value).map(p => p.value).join(''), log.join(','));
        console.log(formatter.format(Object(9007199254740993n)));
        const marker = {}, throwing = { valueOf() { throw marker; } };
        for (const run of [() => formatter.format(throwing), () => formatter.formatToParts(throwing)]) {
            try { run(); console.log('missed'); } catch (error) { console.log(error === marker); }
        }
        for (const run of [() => formatter.format(Symbol('x')), () => formatter.formatToParts(Symbol('x'))]) {
            try { run(); console.log('missed'); } catch (error) { console.log(error.name); }
        }
        console.log(formatter.format({valueOf() { return {}; }, toString() { return '1234.5'; }}));
        console.log(formatter.format({valueOf() { return BigInt(formatter.format(7n)); }}));
    "#;
    assert_numeric_locale_output(
        source,
        "9,007,199,254,740,993 9,007,199,254,740,993 get,number,get,number\n9,007,199,254,740,993\ntrue\ntrue\nTypeError\nTypeError\n1,234.5\n7",
    );
}

#[test]
fn bigint_to_locale_string_uses_internal_brand_and_shared_option_getters() {
    let source = r#"
        const method = BigInt.prototype.toLocaleString;
        const descriptor = Object.getOwnPropertyDescriptor(BigInt.prototype, 'toLocaleString');
        console.log(method.name, method.length, method === BigInt.prototype.toString,
            descriptor.writable, descriptor.enumerable, descriptor.configurable, method.hasOwnProperty('prototype'));
        const log = [];
        const locales = { get length() { log.push('locales'); return 1; }, 0: 'en-US' };
        const options = {
            get style() { log.push('style'); return 'currency'; },
            get currency() { log.push('currency'); return 'USD'; },
            get minimumFractionDigits() { log.push('fraction'); return 2; }
        };
        for (const receiver of [undefined, null, 1, '1', {}, new Proxy(Object(1n), {})]) {
            try { method.call(receiver, locales, options); console.log('missed'); }
            catch (error) { console.log(error.name, log.length); }
        }
        const wrapped = Object(9007199254740993n);
        wrapped.valueOf = function() { throw 'must not coerce'; };
        wrapped.toString = function() { throw 'must not coerce'; };
        console.log(method.call(wrapped, locales, options), log.join(','));
        const marker = {};
        try { (1n).toLocaleString('en', {get style() { throw marker; }}); }
        catch (error) { console.log(error === marker); }
        try { (1n).toLocaleString('en', null); } catch (error) { console.log(error.name); }
        console.log((1234n).toLocaleString('en', {notation: 'compact'}));
        console.log((255n).toString(16), (1234567n).toLocaleString('en'), (1234567n).toLocaleString('de'));
    "#;
    assert_numeric_locale_output(
        source,
        "toLocaleString 0 false true false true false\nTypeError 0\nTypeError 0\nTypeError 0\nTypeError 0\nTypeError 0\nTypeError 0\n$9,007,199,254,740,993.00 locales,style,currency,fraction\ntrue\nTypeError\n1.2K\nff 1,234,567 1.234.567",
    );
}

#[test]
fn number_format_rounding_modes_preserve_ties_and_negative_zero() {
    let source = r#"
        const modes = ['ceil', 'floor', 'expand', 'trunc', 'halfCeil',
            'halfFloor', 'halfExpand', 'halfTrunc', 'halfEven'];
        const values = [-2.6, -2.5, -1.5, -0.5, -0.1, -0, 0, 0.1, 0.5, 1.5, 2.5, 2.6];
        for (const roundingMode of modes) {
            const options = {maximumFractionDigits: 0, roundingMode};
            const formatter = new Intl.NumberFormat('en-US', options);
            console.log(roundingMode, values.map(formatter.format).join('|'),
                values.every(value => formatter.formatToParts(value).map(part => part.value).join('')
                    === value.toLocaleString('en-US', options)));
        }
    "#;
    assert_numeric_locale_output(
        source,
        "ceil -2|-2|-1|-0|-0|-0|0|1|1|2|3|3 true\n\
         floor -3|-3|-2|-1|-1|-0|0|0|0|1|2|2 true\n\
         expand -3|-3|-2|-1|-1|-0|0|1|1|2|3|3 true\n\
         trunc -2|-2|-1|-0|-0|-0|0|0|0|1|2|2 true\n\
         halfCeil -3|-2|-1|-0|-0|-0|0|0|1|2|3|3 true\n\
         halfFloor -3|-3|-2|-1|-0|-0|0|0|0|1|2|3 true\n\
         halfExpand -3|-3|-2|-1|-0|-0|0|0|1|2|3|3 true\n\
         halfTrunc -3|-2|-1|-0|-0|-0|0|0|0|1|2|3 true\n\
         halfEven -3|-2|-2|-0|-0|-0|0|0|0|2|2|3 true",
    );
}

#[test]
fn number_format_significant_rounding_obeys_selected_mode() {
    let source = r#"
        const modes = ['ceil', 'floor', 'expand', 'trunc', 'halfCeil',
            'halfFloor', 'halfExpand', 'halfTrunc', 'halfEven'];
        const values = [-1250, -1249, -1.25, -1.249, -0.0125, 0.0125,
            1.249, 1.25, 1249, 1250, 9950];
        for (const roundingMode of modes) {
            const formatter = new Intl.NumberFormat('en', {
                minimumSignificantDigits: 2, maximumSignificantDigits: 2,
                useGrouping: false, roundingMode
            });
            console.log(roundingMode, values.map(formatter.format).join('|'));
        }
    "#;
    assert_numeric_locale_output(
        source,
        "ceil -1200|-1200|-1.2|-1.2|-0.012|0.013|1.3|1.3|1300|1300|10000\n\
         floor -1300|-1300|-1.3|-1.3|-0.013|0.012|1.2|1.2|1200|1200|9900\n\
         expand -1300|-1300|-1.3|-1.3|-0.013|0.013|1.3|1.3|1300|1300|10000\n\
         trunc -1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|9900\n\
         halfCeil -1200|-1200|-1.2|-1.2|-0.012|0.013|1.2|1.3|1200|1300|10000\n\
         halfFloor -1300|-1200|-1.3|-1.2|-0.013|0.012|1.2|1.2|1200|1200|9900\n\
         halfExpand -1300|-1200|-1.3|-1.2|-0.013|0.013|1.2|1.3|1200|1300|10000\n\
         halfTrunc -1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|9900\n\
         halfEven -1200|-1200|-1.2|-1.2|-0.012|0.012|1.2|1.2|1200|1200|10000",
    );
}

#[test]
fn number_format_cash_rounding_uses_all_increments_and_policies() {
    let source = r#"
        for (const roundingIncrement of [1, 2, 5, 10, 20, 25, 50, 100,
            200, 250, 500, 1000, 2000, 2500, 5000]) {
            const formatter = new Intl.NumberFormat('en', {
                minimumFractionDigits: 2, maximumFractionDigits: 2,
                roundingIncrement, roundingMode: 'halfEven'
            });
            console.log(roundingIncrement,
                [-1.125, 1.125, 1.375, 12.345, 0.001, 100.001].map(formatter.format).join('|'));
        }
        for (const roundingMode of ['ceil', 'floor', 'expand', 'trunc', 'halfCeil',
            'halfFloor', 'halfExpand', 'halfTrunc', 'halfEven']) {
            const formatter = new Intl.NumberFormat('en', {
                minimumFractionDigits: 2, maximumFractionDigits: 2,
                roundingIncrement: 25, roundingMode
            });
            console.log(roundingMode,
                [-1.375, -1.125, -0.125, 0.125, 1.125, 1.375].map(formatter.format).join('|'));
        }
        console.log(new Intl.NumberFormat('en', {
            roundingIncrement: 5, maximumFractionDigits: 0
        }).format(23), new Intl.NumberFormat('en', {
            style: 'currency', currency: 'USD', roundingIncrement: 5
        }).format(1.125));
    "#;
    assert_numeric_locale_output(
        source,
        "1 -1.12|1.12|1.38|12.34|0.00|100.00\n\
         2 -1.12|1.12|1.38|12.34|0.00|100.00\n\
         5 -1.10|1.10|1.40|12.35|0.00|100.00\n\
         10 -1.10|1.10|1.40|12.30|0.00|100.00\n\
         20 -1.20|1.20|1.40|12.40|0.00|100.00\n\
         25 -1.00|1.00|1.50|12.25|0.00|100.00\n\
         50 -1.00|1.00|1.50|12.50|0.00|100.00\n\
         100 -1.00|1.00|1.00|12.00|0.00|100.00\n\
         200 -2.00|2.00|2.00|12.00|0.00|100.00\n\
         250 -0.00|0.00|2.50|12.50|0.00|100.00\n\
         500 -0.00|0.00|0.00|10.00|0.00|100.00\n\
         1000 -0.00|0.00|0.00|10.00|0.00|100.00\n\
         2000 -0.00|0.00|0.00|20.00|0.00|100.00\n\
         2500 -0.00|0.00|0.00|0.00|0.00|100.00\n\
         5000 -0.00|0.00|0.00|0.00|0.00|100.00\n\
         ceil -1.25|-1.00|-0.00|0.25|1.25|1.50\n\
         floor -1.50|-1.25|-0.25|0.00|1.00|1.25\n\
         expand -1.50|-1.25|-0.25|0.25|1.25|1.50\n\
         trunc -1.25|-1.00|-0.00|0.00|1.00|1.25\n\
         halfCeil -1.25|-1.00|-0.00|0.25|1.25|1.50\n\
         halfFloor -1.50|-1.25|-0.25|0.00|1.00|1.25\n\
         halfExpand -1.50|-1.25|-0.25|0.25|1.25|1.50\n\
         halfTrunc -1.25|-1.00|-0.00|0.00|1.00|1.25\n\
         halfEven -1.50|-1.00|-0.00|0.00|1.00|1.50\n\
         25 $1.15",
    );
}

#[test]
fn number_format_bigint_cash_rounding_remains_exact() {
    let source = r#"
        const values = [900719925474099312345678901n, 900719925474099312345678903n,
            -900719925474099312345678901n, -900719925474099312345678903n];
        for (const roundingMode of ['ceil', 'floor', 'expand', 'trunc', 'halfCeil',
            'halfFloor', 'halfExpand', 'halfTrunc', 'halfEven']) {
            const options = {maximumFractionDigits: 0, roundingIncrement: 2,
                roundingMode, useGrouping: false};
            const formatter = new Intl.NumberFormat('en', options);
            console.log(roundingMode, values.map(formatter.format).join('|'),
                values.every(value => formatter.formatToParts(value).map(part => part.value).join('')
                    === value.toLocaleString('en', options)));
        }
        const formatter = new Intl.NumberFormat('en', {maximumFractionDigits: 0,
            roundingIncrement: 2, roundingMode: 'halfEven', useGrouping: false});
        const ordinary = new Intl.NumberFormat('en', {maximumFractionDigits: 0, useGrouping: false});
        console.log(ordinary.format(Number(values[0])), formatter.format(values[0]));
        const large = BigInt('9'.repeat(400));
        console.log(formatter.format(large) === '1' + '0'.repeat(400),
            formatter.format(-large) === '-1' + '0'.repeat(400));
    "#;
    assert_numeric_locale_output(
        source,
        "ceil 900719925474099312345678902|900719925474099312345678904|-900719925474099312345678900|-900719925474099312345678902 true\n\
         floor 900719925474099312345678900|900719925474099312345678902|-900719925474099312345678902|-900719925474099312345678904 true\n\
         expand 900719925474099312345678902|900719925474099312345678904|-900719925474099312345678902|-900719925474099312345678904 true\n\
         trunc 900719925474099312345678900|900719925474099312345678902|-900719925474099312345678900|-900719925474099312345678902 true\n\
         halfCeil 900719925474099312345678902|900719925474099312345678904|-900719925474099312345678900|-900719925474099312345678902 true\n\
         halfFloor 900719925474099312345678900|900719925474099312345678902|-900719925474099312345678902|-900719925474099312345678904 true\n\
         halfExpand 900719925474099312345678902|900719925474099312345678904|-900719925474099312345678902|-900719925474099312345678904 true\n\
         halfTrunc 900719925474099312345678900|900719925474099312345678902|-900719925474099312345678900|-900719925474099312345678902 true\n\
         halfEven 900719925474099312345678900|900719925474099312345678904|-900719925474099312345678900|-900719925474099312345678904 true\n\
         900719925474099300000000000 900719925474099312345678900\n\
         true true",
    );
}

#[test]
fn number_format_padding_and_zero_stripping_match_parts_and_locale_methods() {
    let source = r#"
        for (const locale of ['en-US', 'de-DE', 'en-IN']) {
            const formatter = new Intl.NumberFormat(locale, {
                minimumIntegerDigits: 6, minimumFractionDigits: 2, maximumFractionDigits: 2,
                roundingMode: 'halfEven', trailingZeroDisplay: 'stripIfInteger', signDisplay: 'always'
            });
            console.log(locale,
                [-0, -0.001, 1, 1.004, 1.005, 1.025, 1234.5, 1000000].map(formatter.format).join('|'));
            console.log(formatter.formatToParts(1.025).map(part => part.type + '=' + part.value).join('|'));
            console.log(formatter.format(NaN), formatter.format(Infinity), formatter.format(-Infinity));
        }
        console.log((12n).toLocaleString('en', {
            minimumIntegerDigits: 4, minimumFractionDigits: 3, trailingZeroDisplay: 'stripIfInteger'
        }));
        const significant = new Intl.NumberFormat('en', {
            minimumSignificantDigits: 3, minimumIntegerDigits: 4, trailingZeroDisplay: 'stripIfInteger'
        });
        console.log([0, -0, 1, 1.5, 0.001].map(significant.format).join('|'));
        console.log(new Intl.NumberFormat('en', {
            style: 'percent', minimumIntegerDigits: 3, roundingMode: 'floor'
        }).format(0.0007));
    "#;
    assert_numeric_locale_output(
        source,
        "en-US -000,000|-000,000|+000,001|+000,001|+000,001|+000,001.02|+001,234.50|+1,000,000\n\
         plusSign=+|integer=000|group=,|integer=001|decimal=.|fraction=02\n\
         +NaN +∞ -∞\n\
         de-DE -000.000|-000.000|+000.001|+000.001|+000.001|+000.001,02|+001.234,50|+1.000.000\n\
         plusSign=+|integer=000|group=.|integer=001|decimal=,|fraction=02\n\
         +NaN +∞ -∞\n\
         en-IN -0,00,000|-0,00,000|+0,00,001|+0,00,001|+0,00,001|+0,00,001.02|+0,01,234.50|+10,00,000\n\
         plusSign=+|integer=0|group=,|integer=00|group=,|integer=001|decimal=.|fraction=02\n\
         +NaN +∞ -∞\n\
         0,012\n\
         0,000|-0,000|0,001|0,001.50|0,000.00100\n\
         000%",
    );
}

#[test]
fn number_format_digit_options_keep_getter_and_coercion_order() {
    let source = r#"
        const log = [];
        const numeric = (name, value) => ({
            valueOf() { log.push(name + ':number'); return value; },
            toString() { throw Error('unexpected string coercion'); }
        });
        const values = {
            minimumIntegerDigits: numeric('integer', 4.9),
            minimumFractionDigits: numeric('minimum', 2),
            maximumFractionDigits: numeric('maximum', 2),
            roundingIncrement: numeric('increment', 5.9),
            roundingMode: {toString() { log.push('mode:string'); return 'halfEven'; }},
            trailingZeroDisplay: 'stripIfInteger'
        };
        const options = new Proxy(values, {
            get(target, key) { log.push(key); return target[key]; }
        });
        const formatter = new Intl.NumberFormat('en', options);
        console.log(formatter.format(1.125), log.join(','));
        console.log(formatter.resolvedOptions().minimumIntegerDigits,
            formatter.resolvedOptions().roundingIncrement,
            formatter.resolvedOptions().roundingMode,
            formatter.resolvedOptions().trailingZeroDisplay);
        const resolved = formatter.resolvedOptions();
        resolved.roundingMode = 'trunc';
        values.roundingMode = 'ceil';
        console.log(formatter.format(1.125));
        const ignored = {
            minimumFractionDigits: {valueOf() { throw Error('ignored fraction conversion'); }},
            maximumFractionDigits: Symbol(), maximumSignificantDigits: 2
        };
        console.log(new Intl.NumberFormat('en', ignored).format(1.255));
    "#;
    assert_numeric_locale_output(
        source,
        "0,001.10 localeMatcher,numberingSystem,style,currency,currencyDisplay,currencySign,unit,unitDisplay,notation,minimumIntegerDigits,integer:number,minimumFractionDigits,maximumFractionDigits,minimumSignificantDigits,maximumSignificantDigits,roundingIncrement,increment:number,roundingMode,mode:string,roundingPriority,trailingZeroDisplay,minimum:number,maximum:number,compactDisplay,useGrouping,signDisplay\n\
         4 5 halfEven stripIfInteger\n\
         0,001.10\n\
         1.3",
    );
}

#[test]
fn supported_values_are_those_that_the_services_take() {
    let printed = HybridRouter::default()
        .eval_with_instruction_budget(
            r#"
            const zones = Intl.supportedValuesOf('timeZone');
            const units = Intl.supportedValuesOf('unit');
            const currencies = Intl.supportedValuesOf('currency');
            const sorted = (list) => list.every((value, i) => i === 0 || list[i - 1] < value);
            console.log(zones.length, units.length, currencies.length, [zones, units, currencies].every(sorted));
            for (const unit of units) new Intl.NumberFormat('en', { style: 'unit', unit });
            for (const currency of currencies) {
                for (const locale of ['en', 'de', 'ja']) new Intl.NumberFormat(locale, { style: 'currency', currency }).format(1.5);
            }
            console.log(zones.filter((zone) => zone.startsWith('A')).every((timeZone) =>
                new Intl.DateTimeFormat('en', { timeZone }).resolvedOptions().timeZone === timeZone));
            for (const calendar of Intl.supportedValuesOf('calendar')) {
                console.log(new Intl.DateTimeFormat('en', { calendar }).resolvedOptions().calendar);
            }
            for (const numberingSystem of Intl.supportedValuesOf('numberingSystem')) {
                console.log(new Intl.NumberFormat('ar-EG', { numberingSystem }).format(5));
            }
            console.log(Intl.supportedValuesOf('collation').length);
            for (const key of [undefined, 'Unit', { toString() { return 'zone'; } }]) {
                try { Intl.supportedValuesOf(key); } catch (error) { console.log(String(error)); }
            }
            const { value, ...rest } = Object.getOwnPropertyDescriptor(Intl, 'supportedValuesOf');
            console.log(value.name, value.length, JSON.stringify(rest));
            "#,
            10_000_000,
        )
        .expect("program")
        .console_output;
    let printed: Vec<&str> = printed.iter().map(|entry| entry.message.as_str()).collect();
    assert_eq!(
        printed,
        [
            "418 45 162 true",
            "true",
            "gregory",
            "5",
            "0",
            "RangeError: Invalid key : undefined",
            "RangeError: Invalid key : Unit",
            "RangeError: Invalid key : zone",
            "supportedValuesOf 1 {\"writable\":true,\"enumerable\":false,\"configurable\":true}",
        ]
    );
}
