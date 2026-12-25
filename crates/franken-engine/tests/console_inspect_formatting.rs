//! `console.log` renders its arguments the way Node does (`util.format` with
//! `util.inspect` at its defaults: depth 2, breakLength 80, compact 3).
//!
//! Arguments used to go through ToString, so `console.log({ a: 1 })` printed
//! `[object Object]`, `console.log([1, [2]])` printed `1,2`, `-0` printed `0`
//! and `%s`/`%d` directives were printed literally. Program output that logs
//! any structured value differed from Node.
//!
//! Expected output is what Node v22.2.0 prints for the same program (console
//! lines joined with `\n`). From `a_value_prints_through_its_own_method` on it
//! was taken from Node v26.15.1, with one change since Node 22 undone: a symbol
//! key in brackets. (`byteLength` has brackets in Node 22.24, 24.24 and 26.15;
//! 22.2 had none.) The three `..._three_releases_of_node` tests compare with live
//! answers of those three. Not covered here, and still different from Node:
//! error stacks carry the engine's own frames and messages.
//!
//! No mocks: real source through the public `HybridRouter::eval` path.

use frankenengine_engine::HybridRouter;
use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig,
};

#[path = "support/as_node.rs"]
mod as_node;
use as_node::Different;

fn console_of(source: &str) -> String {
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("eval failed for {source:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn check(source: &str, node: &str) {
    assert_eq!(
        console_of(source),
        node,
        "`{source}` must print what Node v22.2.0 prints"
    );
}

/// What an argument error says it received.
#[test]
fn an_argument_error_describes_what_it_got() {
    check(
        "const path = require('path');
         for (const value of [() => {}, class {}, Array, [1], new Date(0), 5, null, { a: 1 }]) {
             try { path.join(value); }
             catch (error) { console.log(JSON.stringify(error.message.split('string. ')[1])); }
         }",
        "\"Received function \"\n\"Received function \"\n\"Received function Array\"\n\
         \"Received an instance of Array\"\n\"Received an instance of Date\"\n\
         \"Received type number (5)\"\n\"Received null\"\n\"Received an instance of Object\"",
    );
}

/// A class prints as a class (bd-9vouw.442): `[class A]`, `[class B extends
/// A]` (a built-in parent too), `(anonymous)`, with its static properties.
/// It printed as `[Function: A]`.
#[test]
fn classes_print_as_classes() {
    check(
        "class A {} class B extends A {} class C { static x = 1 } class D extends Array {} console.log(A, B, C, D, [class {}], { k: B, f() {} })",
        "[class A] [class B extends A] [class C] { x: 1 } [class D extends Array] [ [class (anonymous)] ] { k: [class B extends A], f: [Function: f] }",
    );
}

#[test]
fn primitives_and_strings() {
    check(
        r#"console.log(1, -0, 1.5, NaN, Infinity, -Infinity, 10n, true, null, undefined, "s", Symbol("x"), Symbol())"#,
        r#"1 -0 1.5 NaN Infinity -Infinity 10n true null undefined s Symbol(x) Symbol()"#,
    );
    check(
        r#"console.log("a b", "it's"); console.log(""); console.log()"#,
        r#"a b it's

"#,
    );
    check(
        r#"console.log({ s: "line1\nline2", t: "tab\there", q: "it's", e: "" })"#,
        r#"{ s: 'line1\nline2', t: 'tab\there', q: "it's", e: '' }"#,
    );
    check(
        r#"console.log({ s: "line1\nline2 and more text here to exceed width abcdefghijklmnopqrstuvwxyz0123456789" })"#,
        r#"{
  s: 'line1\n' +
    'line2 and more text here to exceed width abcdefghijklmnopqrstuvwxyz0123456789'
}"#,
    );
    check(
        r#"console.log({ a: -0, b: 1e21, c: 1e-7, d: 0.1 + 0.2, e: 2n ** 64n })"#,
        r#"{
  a: -0,
  b: 1e+21,
  c: 1e-7,
  d: 0.30000000000000004,
  e: 18446744073709551616n
}"#,
    );
    check(
        r#"console.log([true, false, null, undefined, 0, "", NaN])"#,
        r#"[ true, false, null, undefined, 0, '', NaN ]"#,
    );
}

#[test]
fn arrays() {
    check(
        r#"console.log([]); console.log([1, 2, 3]); console.log([1, [2, [3, [4, [5]]]]]); console.log(["a", "it's", 'say "x"'])"#,
        r#"[]
[ 1, 2, 3 ]
[ 1, [ 2, [ 3, [Array] ] ] ]
[ 'a', "it's", 'say "x"' ]"#,
    );
    check(
        r#"console.log([1, 2, 3, 4, 5, 6, 7]); console.log(Array.from({ length: 30 }, (_, i) => i * 37))"#,
        r#"[
  1, 2, 3, 4,
  5, 6, 7
]
[
    0,  37,  74, 111,  148,  185,
  222, 259, 296, 333,  370,  407,
  444, 481, 518, 555,  592,  629,
  666, 703, 740, 777,  814,  851,
  888, 925, 962, 999, 1036, 1073
]"#,
    );
    check(
        r#"console.log("abcdefghijklmnopqrstuvwxyz".split(""))"#,
        r#"[
  'a', 'b', 'c', 'd', 'e', 'f',
  'g', 'h', 'i', 'j', 'k', 'l',
  'm', 'n', 'o', 'p', 'q', 'r',
  's', 't', 'u', 'v', 'w', 'x',
  'y', 'z'
]"#,
    );
    check(
        r#"console.log([1, "two", { three: 3 }, [4], null, undefined, true, 8.5, "nine", 10])"#,
        r#"[
  1,            'two',
  { three: 3 }, [ 4 ],
  null,         undefined,
  true,         8.5,
  'nine',       10
]"#,
    );
    check(
        r#"console.log([, 1, , , 2, ,]); var a = [1, 2]; a[10] = 3; console.log(a); console.log(new Array(5))"#,
        r#"[ <1 empty item>, 1, <2 empty items>, 2, <1 empty item> ]
[ 1, 2, <8 empty items>, 3 ]
[ <5 empty items> ]"#,
    );
    check(
        r#"console.log(Array.from({ length: 120 }, (_, i) => i))"#,
        r#"[
   0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11,
  12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
  24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
  36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
  48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59,
  60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71,
  72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83,
  84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95,
  96, 97, 98, 99,
  ... 20 more items
]"#,
    );
    check(
        r#"var a = [1, 2]; a.x = "y"; console.log(a)"#,
        r#"[ 1, 2, x: 'y' ]"#,
    );
    check(
        r#"console.log({ matrix: [[1, 2, 3], [4, 5, 6], [7, 8, 9]], labels: ["x", "y", "z"] })"#,
        r#"{
  matrix: [ [ 1, 2, 3 ], [ 4, 5, 6 ], [ 7, 8, 9 ] ],
  labels: [ 'x', 'y', 'z' ]
}"#,
    );
    check(
        r#"console.log([{ id: 1, name: "alpha", tags: ["a", "b"] }, { id: 2, name: "beta", tags: [] }, { id: 3, name: "gamma", tags: ["c"] }])"#,
        r#"[
  { id: 1, name: 'alpha', tags: [ 'a', 'b' ] },
  { id: 2, name: 'beta', tags: [] },
  { id: 3, name: 'gamma', tags: [ 'c' ] }
]"#,
    );
}

#[test]
fn objects() {
    check(
        r#"console.log({}); console.log({ a: 1 }); console.log({ a: 1, b: "two", c: [3], d: { e: null } })"#,
        r#"{}
{ a: 1 }
{ a: 1, b: 'two', c: [ 3 ], d: { e: null } }"#,
    );
    check(
        r#"console.log({ a: { b: { c: { d: { e: 1 } } } } }); console.log([[[[[1]]]]])"#,
        r#"{ a: { b: { c: [Object] } } }
[ [ [ [Array] ] ] ]"#,
    );
    check(
        r#"console.log({ "a-b": 1, _x: 2, $y: 3, 2: 4, "it's": 5, "": 6, [Symbol("s")]: 7 })"#,
        r#"{ '2': 4, 'a-b': 1, _x: 2, '$y': 3, "it's": 5, '': 6, [Symbol(s)]: 7 }"#,
    );
    check(
        r#"console.log({ name: "franken", version: "0.2.0", description: "a runtime", keywords: ["js", "engine", "rust"], license: "MIT" })"#,
        r#"{
  name: 'franken',
  version: '0.2.0',
  description: 'a runtime',
  keywords: [ 'js', 'engine', 'rust' ],
  license: 'MIT'
}"#,
    );
    check(
        r#"console.log({ status: 200, data: { users: [{ id: 1, name: "Ann", roles: ["admin"] }, { id: 2, name: "Bob", roles: [] }], total: 2 }, ok: true })"#,
        r#"{
  status: 200,
  data: { users: [ [Object], [Object] ], total: 2 },
  ok: true
}"#,
    );
    check(
        r#"var o = { get a() { return 1; }, set b(v) {}, get c() { return 1; }, set c(v) {} }; console.log(o)"#,
        r#"{ a: [Getter], b: [Setter], c: [Getter/Setter] }"#,
    );
    check(
        r#"class Point { constructor(x, y) { this.x = x; this.y = y; } } console.log(new Point(1, 2)); class Empty {} console.log(new Empty()); function Legacy() { this.v = 1; } console.log(new Legacy())"#,
        r#"Point { x: 1, y: 2 }
Empty {}
Legacy { v: 1 }"#,
    );
    check(
        r#"var o = Object.create(null); console.log(o); o.a = 1; console.log(o); console.log(Object.create({ inherited: 1 }))"#,
        r#"[Object: null prototype] {}
[Object: null prototype] { a: 1 }
{}"#,
    );
    check(
        r#"var o = { name: "o" }; o.self = o; console.log(o); var a = [1]; a.push(a); console.log(a); var p = { q: {} }; p.q.p = p; console.log(p)"#,
        r#"<ref *1> { name: 'o', self: [Circular *1] }
<ref *1> [ 1, [Circular *1] ]
<ref *1> { q: { p: [Circular *1] } }"#,
    );
    check(
        r#"console.log(JSON.parse('{"a":[1,2,{"b":null}],"c":"d","e":{"f":{"g":{"h":1}}}}'))"#,
        r#"{ a: [ 1, 2, { b: null } ], c: 'd', e: { f: { g: [Object] } } }"#,
    );
}

/// Guest data may carry a `__type` field (a common JSON discriminator); it is
/// printed like any other key, not mistaken for an engine-internal slot.
#[test]
fn guest_type_fields_are_ordinary_keys() {
    check(
        r#"console.log({ __type: "Map", name: "x", __id: 5 }, { __type: "Order", __v: 1 })"#,
        r#"{ __type: 'Map', name: 'x', __id: 5 } { __type: 'Order', __v: 1 }"#,
    );
}

#[test]
fn functions() {
    check(
        r#"function named() {} console.log(named); console.log(function () {}); console.log(() => 1); var f = () => 2; console.log(f); console.log(async function af() {}, function* g() {}, async function* ag() {})"#,
        r#"[Function: named]
[Function (anonymous)]
[Function (anonymous)]
[Function: f]
[AsyncFunction: af] [GeneratorFunction: g] [AsyncGeneratorFunction: ag]"#,
    );
    check(
        r#"function withProps() {} withProps.a = 1; withProps.b = "x"; console.log(withProps); console.log({ f: withProps })"#,
        r#"[Function: withProps] { a: 1, b: 'x' }
{ f: [Function: withProps] { a: 1, b: 'x' } }"#,
    );
    check(
        r#"function t() {} console.log(t.bind(null), Math.max, [].push, parseInt)"#,
        r#"[Function: bound t] [Function: max] [Function: push] [Function: parseInt]"#,
    );
}

#[test]
fn builtin_objects() {
    check(
        r#"console.log(new Map([[1, "a"], ["b", { c: 2 }]])); console.log(new Set([1, "two", [3]])); console.log(new Map(), new Set()); console.log({ m: new Map([[1, 2]]) })"#,
        r#"Map(2) { 1 => 'a', 'b' => { c: 2 } }
Set(3) { 1, 'two', [ 3 ] }
Map(0) {} Set(0) {}
{ m: Map(1) { 1 => 2 } }"#,
    );
    check(
        r#"console.log(new WeakMap(), new WeakSet())"#,
        r#"WeakMap { <items unknown> } WeakSet { <items unknown> }"#,
    );
    check(
        r#"console.log(new Date(0)); console.log([new Date(86400000)]); console.log(new Date(NaN)); console.log(/ab+c/gi, [/x/])"#,
        r#"1970-01-01T00:00:00.000Z
[ 1970-01-02T00:00:00.000Z ]
Invalid Date
/ab+c/gi [ /x/ ]"#,
    );
    check(
        r#"console.log(Promise.resolve(42)); console.log(new Promise(() => {})); var r = Promise.reject(new Error("no")); r.catch(() => {}); console.log(Promise.resolve({ a: 1 }))"#,
        r#"Promise { 42 }
Promise { <pending> }
Promise { { a: 1 } }"#,
    );
    check(
        r#"console.log(new Uint8Array([1, 2, 3])); console.log(new Float64Array(2)); console.log(new Int16Array([70000, -1]))"#,
        r#"Uint8Array(3) [ 1, 2, 3 ]
Float64Array(2) [ 0, 0 ]
Int16Array(2) [ 4464, -1 ]"#,
    );
    check(
        r#"console.log(new ArrayBuffer(4))"#,
        r#"ArrayBuffer { [Uint8Contents]: <00 00 00 00>, [byteLength]: 4 }"#,
    );
}

#[test]
fn format_directives() {
    check(
        r#"console.log("%s is %d years", "Ann", 42); console.log("%i %f", 42.9, "3.5x"); console.log("%j", { a: [1, "b"] }); console.log("100%% %s", "done"); console.log("%c styled", "color: red"); console.log("%s", { a: 1 }, "extra", 5)"#,
        r#"Ann is 42 years
42 3.5
{"a":[1,"b"]}
100% done
 styled
{ a: 1 } extra 5"#,
    );
    check(
        r#"console.log("%O", { a: { b: { c: { d: 1 } } } }); console.log("%s %s", "only one"); console.log("%x %s", "y"); console.log("a", "%s", "b")"#,
        r#"{ a: { b: { c: [Object] } } }
only one %s
%x y
a %s b"#,
    );
    check(
        r#"console.error({ level: "error" }); console.warn([1, 2]); console.info("info", { x: 1 })"#,
        r#"{ level: 'error' }
[ 1, 2 ]
info { x: 1 }"#,
    );
}

/// A value's own `util.inspect.custom` method decides what the console and the
/// `%` directives print, as in Node. The console printed its fields.
#[test]
fn a_value_prints_through_its_own_method() {
    check(
        r##"
var custom = Symbol.for('nodejs.util.inspect.custom');
class Money { constructor(n) { this.n = n; } [custom](depth, options, inspect) { return `Money<${options.stylize(this.n, 'number')}> ${depth} ${typeof inspect} ${options.depth}`; } }
class Pair { constructor(a) { this.a = a; } [custom]() { return { pair: this.a }; } }
class Lines { [custom]() { return 'one\ntwo'; } }
class Deep { [custom](depth, options, inspect) { return 'Deep ' + inspect({ a: { b: { c: 1 } } }, { ...options, depth: 0 }); } }
console.log(new Money(3), { a: new Money(4), b: [new Money(5)] });
console.info(new Pair(1), { in: new Pair(2) });
console.log({ l: new Lines() }, new Deep());
console.log('%s %o', new Money(1), new Money(2));
console.log(new Proxy(new Money(3), {}), Object.assign(() => 1, { [custom]() { return 'callable'; } }));
console.log({ get [custom]() { return () => 'from getter'; } }, { [custom]: 5 });
console.log({ [custom](depth, options, inspect) { return options.customInspect + ' ' + inspect(new Money(7), options); } });
console.dir(new Money(3)); console.dir(new Money(3), { customInspect: true });
console.group(new Money(1)); console.log(new Lines()); console.groupEnd();
console.assert(false, new Money(2)); console.table(new Money(4));
try { console.log({ [custom]() { throw new Error('inside'); } }); } catch (e) { console.log(e.message); }
"##,
        r##"Money<3> 2 function 2 { a: Money<4> 1 function 2, b: [ Money<5> 0 function 2 ] }
{ pair: 1 } { in: { pair: 2 } }
{
  l: one
  two
} Deep { a: [Object] }
Money<1> 0 function 0 Money<2> 4 function 4
Money<3> 2 function 2 callable
from getter { [Symbol(nodejs.util.inspect.custom)]: 5 }
true Money<7> 2 function 2
Money { n: 3 }
Money<3> 2 function 2
Money<1> 2 function 2
  one
  two
Assertion failed Money<2> 2 function 2
┌─────────┬────────┐
│ (index) │ Values │
├─────────┼────────┤
│ n       │ 4      │
└─────────┴────────┘
inside"##,
    );
}

/// `%s`, `%d`, `%i`, `%f` and `%j` convert an object with the program's own
/// `toString`, `valueOf` and `toJSON`; built-in ones count as none for `%s`.
#[test]
fn directives_convert_objects() {
    check(
        r##"
class Text { toString() { return 'as text'; } }
class Child extends Text {}
class Prim { [Symbol.toPrimitive](hint) { return 'prim ' + hint; } }
class Plain { constructor() { this.a = { b: 1 }; } }
console.log('%s|%s|%s|%s', new Text(), new Child(), new Prim(), { toString() { return 'own'; } });
console.log('%s|%s|%s|%s', new Plain(), Object.create(null), { a: { b: 1 } }, [1, [2, [3]]]);
console.log('%s|%s|%s|%s', new Date(0), new Map([[1, 2]]), Promise.resolve(1), new Proxy(new Text(), {}));
console.log('%s|%s|%s', function f(a) { return a; }, (a) => a + 1, class Q { x() {} });
console.log('%s %s %s %s %s', 1, -0, 5n, Symbol('q'), 'text');
console.log('%s', null, undefined);
console.log('%d %i %f %d %i %f', '12.5', '12.5', '12.5', '', '', '');
console.log('%d %i %f %d %i %f', true, true, true, null, null, null);
console.log('%d %i %f %d %i %f', ' 0x1f ', ' 0x1f ', ' 0x1f ', '1e3x', '1e3x', '1e3x');
console.log('%d %i %f %d %i', 5n, 5n, 5n, Symbol('a'), Symbol('a'));
console.log('%d %d %i %f', { valueOf() { return 4; } }, new Text(), { toString() { return '7.5'; } }, { toString() { return '7.5z'; } });
console.log('%d %i %f', [3], [3.5], [3.5]);
console.log('%j %j %j', { toJSON() { return 'json'; } }, undefined, () => 1);
console.log('%j %j', { d: new Date(0), n: -0, u: undefined, f() {} }, [undefined, NaN, 'a"b']);
var loop = {}; loop.loop = loop; console.log('%j', loop);
"##,
        r##"as text|as text|prim string|own
Plain { a: [Object] }|[Object: null prototype] {}|{ a: [Object] }|[ 1, [Array] ]
1970-01-01T00:00:00.000Z|Map(1) { 1 => 2 }|Promise { 1 }|as text
function f(a) { return a; }|(a) => a + 1|class Q { x() {} }
1 -0 5n Symbol(q) text
null undefined
12.5 12 12.5 0 NaN NaN
1 NaN NaN 0 NaN NaN
31 31 0 NaN 1 1000
5n 5n 5 NaN NaN
4 NaN 7 7.5
3 3 3.5
"json" undefined undefined
{"d":"1970-01-01T00:00:00.000Z","n":0} [null,null,"a\"b"]
[Circular]"##,
    );
}

/// `console.dir(value, options)` reads the options of `util.inspect`.
#[test]
fn console_dir_takes_options() {
    check(
        r##"
var nested = { a: { b: { c: { d: 1 } } } };
console.dir(nested); console.dir(nested, { depth: null }); console.dir(nested, { depth: 0 });
console.dir([1, 2, 3], { maxArrayLength: 1 }); console.dir('text'); console.dir({ b: 1, a: 2 }, { sorted: true });
console.dir(nested, null); console.dir(nested, 7); console.dir();
console.dir({ get x() { return 1; } }, { getters: true });
"##,
        r##"{ a: { b: { c: [Object] } } }
{
  a: { b: { c: { d: 1 } } }
}
{ a: [Object] }
[ 1, ... 2 more items ]
'text'
{ a: 2, b: 1 }
{ a: { b: { c: [Object] } } }
{ a: { b: { c: [Object] } } }
undefined
{ x: [Getter: 1] }"##,
    );
}

/// URLs, headers, blobs, signals and the like print what they hold. They
/// printed as an empty object, or as `[object URL]`.
#[test]
fn web_objects_print_their_contents() {
    check(
        r##"
var shown = { url: new URL('http://u:p@a.com:81/x?q=1#h'), params: new URLSearchParams('a=1&b=2&a=3'), none: new URLSearchParams() };
for (var name of Object.keys(shown)) { console.log(shown[name]); console.log({ v: shown[name] }); console.log([[[shown[name]]]]); }
class MyUrl extends URL { constructor(x) { super(x); this.extra = 1; } }
console.log({ a: { b: new MyUrl('http://a.com') } }, String(new MyUrl('http://a.com')));
console.log(new URLSearchParams({ long: 'x'.repeat(40), longer: 'y'.repeat(40) }));
var controller = new AbortController(); console.log(controller); controller.abort(); console.log(controller.signal, [[controller]], [[[controller]]]);
console.log(new Blob(['ab'], { type: 'text/x' }), new TextEncoder(), new TextDecoder('utf-16le', { fatal: true }), new EventTarget());
console.log(new Headers([['b', '1'], ['a', '2'], ['b', '3']]), { h: new Headers() });
console.log([[new Event('x').type, [new EventTarget()]]]);
console.log(new DataView(new ArrayBuffer(4), 1, 2)); console.log([[[new DataView(new ArrayBuffer(1))]]]);
"##,
        r##"URL {
  href: 'http://u:p@a.com:81/x?q=1#h',
  origin: 'http://a.com:81',
  protocol: 'http:',
  username: 'u',
  password: 'p',
  host: 'a.com:81',
  hostname: 'a.com',
  port: '81',
  pathname: '/x',
  search: '?q=1',
  searchParams: URLSearchParams { 'q' => '1' },
  hash: '#h'
}
{
  v: URL {
    href: 'http://u:p@a.com:81/x?q=1#h',
    origin: 'http://a.com:81',
    protocol: 'http:',
    username: 'u',
    password: 'p',
    host: 'a.com:81',
    hostname: 'a.com',
    port: '81',
    pathname: '/x',
    search: '?q=1',
    searchParams: URLSearchParams { 'q' => '1' },
    hash: '#h'
  }
}
[ [ [ URL {} ] ] ]
URLSearchParams { 'a' => '1', 'b' => '2', 'a' => '3' }
{ v: URLSearchParams { 'a' => '1', 'b' => '2', 'a' => '3' } }
[ [ [ [Object] ] ] ]
URLSearchParams {}
{ v: URLSearchParams {} }
[ [ [ [Object] ] ] ]
{
  a: {
    b: MyUrl {
      href: 'http://a.com/',
      origin: 'http://a.com',
      protocol: 'http:',
      username: '',
      password: '',
      host: 'a.com',
      hostname: 'a.com',
      port: '',
      pathname: '/',
      search: '',
      searchParams: URLSearchParams {},
      hash: ''
    }
  }
} http://a.com/
URLSearchParams {
  'long' => 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
  'longer' => 'yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy' }
AbortController { signal: AbortSignal { aborted: false } }
AbortSignal { aborted: true } [ [ AbortController { signal: AbortSignal { aborted: true } } ] ] [ [ [ AbortController {} ] ] ]
Blob { size: 2, type: 'text/x' } { encoding: 'utf-8' } TextDecoder { encoding: 'utf-16le', fatal: true, ignoreBOM: false } EventTarget {}
Headers { b: '1, 3', a: '2' } { h: Headers {} }
[ [ 'x', [ EventTarget ] ] ]
DataView {
  [byteLength]: 2,
  [byteOffset]: 1,
  [buffer]: ArrayBuffer { [Uint8Contents]: <00 00 00 00>, [byteLength]: 4 }
}
[ [ [ [DataView] ] ] ]"##,
    );
}

/// The same for Fetch objects, streams, forms and files.
#[test]
fn fetch_and_stream_objects_print_their_state() {
    check(
        r##"
console.log(new Response('x', { status: 201, statusText: 'Made', headers: { b: '2' } }));
console.log(new Response(null, { status: 204 }).body, Response.error());
console.log(new Request('http://a.com/', { method: 'POST', headers: { q: '1' } }));
var response = new Response('abc'); response.body.getReader(); console.log(response.body); console.log([response]);
console.log(new ReadableStream(), new WritableStream()); console.log(new TransformStream()); console.log([[new ReadableStream()]]);
var form = new FormData(); console.log(form); form.append('a', '1'); console.log(form);
form.append('a', ''); form.append('a', '3'); form.append('constructor', 'c'); console.log(form, [[form]]);
var file = new File(['abc'], 'n.txt', { type: 'a/b', lastModified: 7 }); console.log(file); console.log([[file]], [[[file]]]);
class Mine extends File {} console.log(new Mine(['q'], 'm', { lastModified: 1 }));
"##,
        r##"Response {
  status: 201,
  statusText: 'Made',
  headers: Headers { b: '2', 'content-type': 'text/plain;charset=UTF-8' },
  body: ReadableStream { locked: false, state: 'readable', supportsBYOB: true },
  bodyUsed: false,
  ok: true,
  redirected: false,
  type: 'default',
  url: ''
}
null Response {
  status: 0,
  statusText: '',
  headers: Headers {},
  body: null,
  bodyUsed: false,
  ok: false,
  redirected: false,
  type: 'error',
  url: ''
}
Request {
  method: 'POST',
  url: 'http://a.com/',
  headers: Headers { q: '1' },
  destination: '',
  referrer: 'about:client',
  referrerPolicy: '',
  mode: 'cors',
  credentials: 'same-origin',
  cache: 'default',
  redirect: 'follow',
  integrity: '',
  keepalive: false,
  isReloadNavigation: false,
  isHistoryNavigation: false,
  signal: AbortSignal { aborted: false }
}
ReadableStream { locked: true, state: 'readable', supportsBYOB: true }
[
  Response {
    status: 200,
    statusText: '',
    headers: Headers { 'content-type': 'text/plain;charset=UTF-8' },
    body: ReadableStream { locked: true, state: 'readable', supportsBYOB: true },
    bodyUsed: false,
    ok: true,
    redirected: false,
    type: 'default',
    url: ''
  }
]
ReadableStream { locked: false, state: 'readable', supportsBYOB: false } WritableStream { locked: false, state: 'writable' }
TransformStream {
  readable: ReadableStream { locked: false, state: 'readable', supportsBYOB: false },
  writable: WritableStream { locked: false, state: 'writable' },
  backpressure: true
}
[
  [
    ReadableStream { locked: false, state: 'readable', supportsBYOB: false }
  ]
]
FormData {}
FormData { a: '1' }
FormData { a: [ '1', '', '3' ], constructor: 'c' } [ [ FormData { a: [ '1', '', '3' ], constructor: 'c' } ] ]
File { size: 3, type: 'a/b', name: 'n.txt', lastModified: 7 }
[ [ File { size: 3, type: 'a/b', name: 'n.txt', lastModified: 7 } ] ] [ [ [ [File] ] ] ]
File { size: 1, type: '', name: 'm', lastModified: 1 }"##,
    );
}

/// A Map or Set iterator prints what is left in it, an error prints its cause,
/// and frames that the cause repeats are left out.
#[test]
fn iterators_and_wrapped_errors_show_what_they_hold() {
    check(
        r##"
var map = new Map([['a', 1], ['b', { c: 2 }]]), set = new Set([1, 'two']);
console.log(map.entries(), map.keys(), map.values()); console.log(set.values(), set.entries(), new Map().keys());
var some = map.keys(); some.next(); console.log(some, [[[some]]], [[some]]); some.next(); some.next(); console.log(some);
console.log([1].values(), 'a'[Symbol.iterator](), 'a'.matchAll(/a/g));
console.log(new Set(Array.from({ length: 103 }, (_, i) => i)).values());
var stack = (name, ...frames) => [name, ...frames.map((frame) => '    at ' + frame)].join('\n');
var inner = new TypeError('inner'); inner.stack = stack('TypeError: inner', 'one', 'a', 'b', 'c', 'd');
var outer = new Error('outer', { cause: inner }); outer.stack = stack('Error: outer', 'two', 'a', 'b', 'c', 'd'); console.log(outer);
var plain = new Error('plain', { cause: 'why' }); plain.stack = stack('Error: plain', 'one'); console.log(plain); console.log({ e: plain });
var many = new AggregateError([inner, 5], 'many'); many.stack = stack('AggregateError: many', 'one'); console.log(many);
var own = new Error('own'); own.stack = stack('Error: own', 'one'); own.code = 'E'; own.cause = 1; console.log(own);
"##,
        r##"[Map Entries] { [ 'a', 1 ], [ 'b', { c: 2 } ] } [Map Iterator] { 'a', 'b' } [Map Iterator] { 1, { c: 2 } }
[Set Iterator] { 1, 'two' } [Set Entries] { [ 1, 1 ], [ 'two', 'two' ] } [Map Iterator] {  }
[Map Iterator] { 'b' } [ [ [ [Object [Map Iterator]] ] ] ] [ [ [Map Iterator] { 'b' } ] ]
[Map Iterator] {  }
Object [Array Iterator] {} Object [String Iterator] {} Object [RegExp String Iterator] {}
[Set Iterator] {
  0,
  1,
  2,
  3,
  4,
  5,
  6,
  7,
  8,
  9,
  10,
  11,
  12,
  13,
  14,
  15,
  16,
  17,
  18,
  19,
  20,
  21,
  22,
  23,
  24,
  25,
  26,
  27,
  28,
  29,
  30,
  31,
  32,
  33,
  34,
  35,
  36,
  37,
  38,
  39,
  40,
  41,
  42,
  43,
  44,
  45,
  46,
  47,
  48,
  49,
  50,
  51,
  52,
  53,
  54,
  55,
  56,
  57,
  58,
  59,
  60,
  61,
  62,
  63,
  64,
  65,
  66,
  67,
  68,
  69,
  70,
  71,
  72,
  73,
  74,
  75,
  76,
  77,
  78,
  79,
  80,
  81,
  82,
  83,
  84,
  85,
  86,
  87,
  88,
  89,
  90,
  91,
  92,
  93,
  94,
  95,
  96,
  97,
  98,
  99,
  ... 3 more items
}
Error: outer
    at two
    at a
    ... 2 lines matching cause stack trace ...
    at d {
  [cause]: TypeError: inner
      at one
      at a
      at b
      at c
      at d
}
Error: plain
    at one {
  [cause]: 'why'
}
{
  e: Error: plain
      at one {
    [cause]: 'why'
  }
}
AggregateError: many
    at one {
  [errors]: [
    TypeError: inner
        at one
        at a
        at b
        at c
        at d,
    5
  ]
}
Error: own
    at one {
  code: 'E',
  cause: 1
}"##,
    );
}

/// Subclasses, `Symbol.toStringTag`, renamed functions and objects without a
/// prototype print under the names Node gives them.
#[test]
fn class_names_and_tags_are_shown() {
    check(
        r##"
class Tagged { get [Symbol.toStringTag]() { return 'Tag'; } }
class Same { get [Symbol.toStringTag]() { return 'Same'; } }
class Throws { get [Symbol.toStringTag]() { throw 1; } }
class List extends Array {} class Dict extends Map {} class When extends Date {} class Rx extends RegExp {} class Num extends Number {}
console.log(new Tagged(), new Same(), new Throws(), { [Symbol.toStringTag]: 'own' });
console.log([[[new Tagged()]]], Object.create(null, { [Symbol.toStringTag]: { value: 'T' } }));
console.log(new List(), new Dict([[1, 2]]), new When(0), new Rx('a', 'g'), new Num(3));
console.log(Object.keys(Math), (function* () {})());
console.log(new Number(1), new String('ab'), Object.assign(new String('ab'), { x: 1 }), Object(1n), Object(Symbol('s')), new Boolean(false));
console.log((function () { return arguments; })(1, 'a'));
var renamed = function a() {}; Object.defineProperty(renamed, 'name', { value: 'other' }); console.log(renamed);
function Old() {} Object.defineProperty(Old, 'name', { value: 'New' }); console.log(new Old(), [[[new Old()]]]);
console.log([[[Object.create(null)]]], [[[new Map()]]], [[[new Date(0)]]], [[[new (class {})()]]]);
console.log(Object.create({}), Object.create(Object.create(null)), Object.create(Tagged.prototype));
"##,
        r##"Tagged [Tag] {} Same {} Throws {} { [Symbol(Symbol.toStringTag)]: 'own' }
[ [ [ Tagged [Tag] {} ] ] ] [Object: null prototype] [T] {}
List(0) [] Dict(1) [Map] { 1 => 2 } When 1970-01-01T00:00:00.000Z Rx /a/g [Number (Num): 3]
[] Object [Generator] {}
[Number: 1] [String: 'ab'] [String: 'ab'] { x: 1 } [BigInt: 1n] [Symbol: Symbol(s)] [Boolean: false]
[Arguments] { '0': 1, '1': 'a' }
[Function: other]
New {} [ [ [ New {} ] ] ]
[ [ [ [Object: null prototype] {} ] ] ] [ [ [ Map(0) {} ] ] ] [ [ [ 1970-01-01T00:00:00.000Z ] ] ] [ [ [ {} ] ] ]
{} Object <[Object: null prototype] {}> {} Tagged [Tag] {}"##,
    );
}

/// In a CommonJS program the console formats with the program's `util` module:
/// its `inspect.defaultOptions` apply, and a print method is handed its
/// `inspect`. Replacing the module's functions changes nothing, as in Node.
#[test]
fn the_console_uses_the_util_module_of_the_program() {
    let source = r##"
const util = require('util');
const inspect = util.inspect;
const money = { n: 1, [inspect.custom](depth, options, given) { return depth + ' ' + (given === inspect); } };
console.log(money, util.format(money));
inspect.defaultOptions.depth = 0;
console.log(money, { a: { b: 1 } }, util.format({ a: { b: 1 } }), inspect({ a: { b: 1 } }));
console.dir({ a: { b: 1 } }); console.dir({ a: { b: 1 } }, { depth: 1 });
inspect.defaultOptions.depth = 2; inspect.defaultOptions.customInspect = false;
console.log(money); inspect.defaultOptions.customInspect = true;
util.inspect = util.format = () => 'replaced';
console.log(money, { a: 1 }, util.format(1));
"##;
    let package = ExtensionPackage {
        extension_id: "console-util".into(),
        source: source.into(),
        source_file: None,
        module_root: None,
        capabilities: vec!["module_load".into(), "builtin".into(), "console".into()],
        version: "1.0.0".into(),
        metadata: Default::default(),
    };
    let result = ExecutionOrchestrator::new(OrchestratorConfig {
        parse_goal: ParseGoal::Script,
        commonjs_entry: true,
        ..OrchestratorConfig::default()
    })
    .execute(&package)
    .unwrap_or_else(|error| panic!("{error}"));
    let printed: Vec<_> = result
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        printed,
        [
            "2 true 2 true",
            "0 true { a: [Object] } { a: [Object] } { a: [Object] }",
            "{ a: [Object] }",
            "{ a: { b: 1 } }",
            "{\n  n: 1,\n  [Symbol(nodejs.util.inspect.custom)]: \
             [Function: [nodejs.util.inspect.custom]]\n}",
            "2 true { a: 1 } replaced",
        ]
    );
}

/// Rows of `fixtures/printed_values` where the engine differs from Node.
const DIFFERENT: &[Different] = &[
    Different {
        program: "values",
        releases: &[],
        rows: &["null prototype tagged =>"],
        why: "V8 names an object without a prototype after its tag.",
    },
    Different {
        program: "values",
        releases: &[],
        rows: &["hidden weak set =>"],
        why: "The engine never lists what a WeakSet holds.",
    },
    Different {
        program: "values",
        releases: &[],
        rows: &["globalThis type =>", "event =>"],
        why: "`globalThis` has no tag and `Event` is not a class here. Neither is \
              about printing.",
    },
    Different {
        program: "values",
        releases: &["node26"],
        rows: &["colors =>"],
        why: "Node 26 colors the parts of a regular expression one by one.",
    },
    Different {
        program: "names_and_keys",
        releases: &["node22"],
        rows: &["getters that answer =>"],
        why: "Node 22 mixes up the indentation and calls a print method of \
              `Symbol.prototype` on what is no symbol.",
    },
    Different {
        program: "names_and_keys",
        releases: &["node22", "node24"],
        rows: &["proxies, revoked =>"],
        why: "The older releases throw for a revoked proxy. The engine prints it as \
              Node 26 does.",
    },
    Different {
        program: "names_and_keys",
        releases: &[],
        rows: &["classes =>"],
        why: "`class E extends f() {}` prints as a function in Node, whose test for a \
              class gives up at a parenthesis before the first brace.",
    },
    Different {
        program: "layout",
        releases: &[],
        rows: &[
            "generator, no prototype =>",
            "buffer, no prototype =>",
            "plain prototypes =>",
            "no prototypes =>",
        ],
        why: "Lists and buffers whose prototype a program replaced: Node loses their \
              kind or size, and the engine still prints it.",
    },
    Different {
        program: "layout",
        releases: &["node22"],
        rows: &["numbers with separators =>"],
        why: "Node 22 writes separators into the exponent: `1e-.1e-_7`.",
    },
    Different {
        program: "layout",
        releases: &["node22", "node24"],
        rows: &["arguments =>"],
        why: "While a sloppy function runs, its own `arguments` is the live list in \
              the older releases. The engine has null there.",
    },
    Different {
        program: "layout",
        releases: &["node26"],
        rows: &["regular expressions =>"],
        why: "Node 26 colors the parts of a regular expression one by one.",
    },
];

/// Classes, functions, collections, errors, limits, colors and `util.format`.
#[test]
fn values_print_as_in_three_releases_of_node() {
    as_node::matches_node("printed_values", "values", DIFFERENT);
}

/// Tags, classes that inherit from `Error`, hidden parts, the keys of symbols,
/// promises with properties, proxies, `%o` and the parents of classes.
#[test]
fn names_and_keys_print_as_in_three_releases_of_node() {
    as_node::matches_node("printed_values", "names_and_keys", DIFFERENT);
    as_node::matches_node("printed_values", "promises", DIFFERENT);
}

/// Columns, line breaks, `compact` and `breakLength`, and the values that keep
/// what a program adds to them apart from what they are.
#[test]
fn layouts_are_those_of_three_releases_of_node() {
    as_node::matches_node("printed_values", "layout", DIFFERENT);
}
