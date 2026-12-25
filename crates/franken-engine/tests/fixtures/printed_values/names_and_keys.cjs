// How values print: names of classes and tags, objects that inherit from Error,
// hidden parts, keys, and promises that carry more than their value.
const util = require('util');
const rows = [];
function row(name, make) {
  let text;
  try { text = make(); } catch (error) { text = `THROWS ${error.name}: ${error.message}`; }
  rows.push(`${name} => ${JSON.stringify(text)}`);
}
const i = util.inspect;
Error.stackTraceLimit = 0;

class MyMap extends Map {}
class MapLike extends Map {}
class MyMapped extends Map {}
class Mapper extends Map {}
class Other extends Map {}
class MySet extends Set {}
const tagged = (name, tag) => { const C = { [name]: class {} }[name]; Object.defineProperty(C.prototype, Symbol.toStringTag, { value: tag, configurable: true }); return new C(); };
row('Map classes', () => [new MyMap([[1, 2]]), new MapLike(), new MyMapped(), new Mapper(), new Other(), new MySet([1])].map((v) => i(v)));
row('tags', () => [tagged('Foo', 'Foo'), tagged('Foo', 'Bar'), tagged('FooBar', 'Bar'), tagged('BarFoo', 'Bar'), tagged('Barfoo', 'Bar'), tagged('Bar', 'x.Bar'), tagged('Foo', 'x.Bar'), tagged('Bar', '.Bar'), tagged('Bar', 'Bar.')].map((v) => i(v)));
row('tags, too deep', () => i([[[tagged('FooBar', 'Bar'), tagged('Bar', 'x.Bar'), tagged('Foo', 'Bar')]]], { depth: 1 }) + i([tagged('Bar', 'x.Bar'), tagged('Foo', 'Bar')], { depth: 0 }));
row('tag with a key', () => i(Object.assign(tagged('FooBar', 'Bar'), { a: 1 })));
row('Object with a tag', () => { const o = {}; Object.defineProperty(o, Symbol.toStringTag, { value: 'Mine' }); return i(o) + i(o, { showHidden: true }); });
row('array with a tag', () => { const o = [1]; Object.defineProperty(o, Symbol.toStringTag, { value: 'Mine' }); return i(o); });
row('built-in tags', () => [Math, JSON, Reflect, globalThis.Atomics, new URLSearchParams('a=1')].map((v) => i(v).slice(0, 40)));

row('created from Error.prototype', () => { const e = Object.create(Error.prototype); return i(e); });
row('with a message', () => { const e = Object.create(Error.prototype); e.message = 'm'; return i(e); });
row('with a hidden message', () => { const e = Object.create(Error.prototype); Object.defineProperty(e, 'message', { value: 'm' }); return i(e); });
row('with a hidden message and a code', () => { const e = Object.create(TypeError.prototype); Object.defineProperty(e, 'message', { value: 'm' }); e.code = 'E'; return i(e); });
row('with a cause', () => { const e = Object.create(RangeError.prototype); Object.defineProperty(e, 'message', { value: 'm' }); Object.defineProperty(e, 'cause', { value: new Error('c') }); return i(e); });
row('with a stack', () => { const e = Object.create(Error.prototype); Object.defineProperty(e, 'stack', { value: 'Error: s\n    at x' }); return i(e); });
row('old style class', () => { function E(m) { this.message = m; } E.prototype = Object.create(Error.prototype, { constructor: { value: E } }); E.prototype.name = 'E'; return i(new E('old')); });
row('old style class, inherits', () => { function E2(m) { this.message = m; } util.inherits(E2, Error); return i(new E2('old')); });
row('Error.prototype', () => i(Error.prototype));
row('TypeError.prototype', () => i(TypeError.prototype));
row('inside', () => { const e = Object.create(Error.prototype); Object.defineProperty(e, 'message', { value: 'm' }); return i({ a: [e] }); });
row('error, nameless prototypes', () => [null, Object.create(null)].map((above) => i(Object.setPrototypeOf(new Error('m'), Object.create(above)))));
row('error without prototype', () => { const e = new Error('m'); Object.setPrototypeOf(e, null); return i(e); });
row('error with other prototype', () => { const e = new Error('m'); Object.setPrototypeOf(e, {}); return i(e); });

row('typed array, hidden', () => i(new Uint8Array([1, 2]), { showHidden: true }));
row('empty typed array, hidden', () => i(new Float64Array(0), { showHidden: true }));
row('typed array with a key, hidden', () => i(Object.assign(new Uint16Array(1), { a: 1 }), { showHidden: true }));
row('big typed array, hidden', () => i(new BigInt64Array(1), { showHidden: true }));
row('long typed array, hidden', () => i(new Uint8Array(4), { showHidden: true, maxArrayLength: 2 }));
row('Buffer, hidden', () => i(Buffer.from([1, 2]), { showHidden: true }));
row('Buffer with a key', () => i(Object.assign(Buffer.from([1, 2]), { a: 1 })) + i(Object.assign(Buffer.alloc(0), { a: 1 })));
row('array buffer with a key', () => i(Object.assign(new ArrayBuffer(1), { a: 1 })));
row('array buffer, class', () => { class AB extends ArrayBuffer {} return i(new AB(1)) + i([[[[new AB(1)]]]]); });
row('array buffer, long', () => i(new ArrayBuffer(3), { maxArrayLength: 2 }));
row('array buffer, colors', () => i(new ArrayBuffer(1), { colors: true }) + i(new DataView(new ArrayBuffer(1)), { colors: true }));
row('data view, class', () => { class DV extends DataView {} return i(new DV(new ArrayBuffer(1))); });
row('data view with a key', () => i(Object.assign(new DataView(new ArrayBuffer(1)), { a: 1 })));

const s = Symbol('s');
row('keys', () => i({ [s]: 1, 'a-b': 2, ok: 3, ['__proto__']: 4 }));
row('keys, hidden', () => { const o = {}; for (const k of [s, 'a-b', 'ok', '__proto__', 'a\nb']) Object.defineProperty(o, k, { value: 1, enumerable: false }); return i(o, { showHidden: true }); });
row('keys, colors', () => i({ [s]: 1, 'a-b': 2, ok: 3 }, { colors: true }));
row('keys, hidden colors', () => { const o = {}; for (const k of [s, 'a-b', 'ok']) Object.defineProperty(o, k, { value: 1, enumerable: false }); return i(o, { showHidden: true, colors: true }); });
row('symbol text', () => i({ [Symbol('a\nb')]: 1, [Symbol('it\'s')]: 2, [Symbol('')]: 3 }) + i(Symbol('a\nb')));
row('symbol keys on others', () => i(Object.assign([1], { [s]: 1 })) + i(Object.assign(() => {}, { [s]: 1 })) + i(Object.assign(new Map(), { [s]: 1 })));
row('sorted', () => i({ b: 1, [s]: 2, a: 3 }, { sorted: true }));

row('getters that throw', () => i({ get a() { throw new Error('no'); }, get b() { throw 5; }, get c() { throw new TypeError('t'); } }, { getters: true }));
row('getters that answer', () => i({ get a() { return () => 1; }, get b() { return null; }, get c() { return 'x'; }, get d() { return [1]; }, get e() { return Symbol('q'); } }, { getters: true }));

const p = (value, props) => Object.assign(value, props);
row('promises', () => [Promise.resolve(1), p(Promise.resolve(1), { a: 1 }), p(Promise.resolve({ b: 1 }), { [s]: 2 }), p(new Promise(() => {}), { cancel() {} })].map((v) => i(v)));
class P extends Promise {}
class Q extends P { constructor(f) { super(f); this.tag = 1; } }
row('promise classes', () => [P.resolve(1), new Q(() => {}), P.resolve([P.resolve(2)])].map((v) => i(v)));
row('promise, hidden key', () => { const v = Promise.resolve(3); Object.defineProperty(v, 'hid', { value: 1 }); return i(v) + i(v, { showHidden: true }); });
row('promise, no prototype', () => i(Object.setPrototypeOf(Promise.resolve(2), null)));
row('promise, plain prototype', () => i(Object.setPrototypeOf(Promise.resolve(2), Object.prototype)));
row('promise, tag', () => { const v = Promise.resolve(4); Object.defineProperty(v, Symbol.toStringTag, { value: 'Mine' }); return i(v); });
row('promise, circle', () => { const v = Promise.resolve(5); v.me = v; return i(v) + i({ v }); });
row('promise, deep', () => i([[[[P.resolve(1), Promise.resolve(1), p(Promise.resolve(1), { a: 1 })]]]]));
row('promise, colors', () => i([Promise.resolve(1), new Promise(() => {}), [[[Promise.resolve(1)]]]], { colors: true }));
row('promise, getter', () => { const v = Promise.resolve(6); Object.defineProperty(v, 'g', { get() { return 1; }, enumerable: true }); return i(v) + i(v, { getters: true }); });
row('promise, long', () => i(p(Promise.resolve('x'.repeat(60)), { why: 'y'.repeat(30) })));
row('async function', () => i((async () => { await 1; })()) + i(Object.assign((async () => 1)(), { a: 1 })));

row('proxies', () => [new Proxy({ a: 1 }, {}), new Proxy(() => {}, {}), new Proxy(new Proxy([1], {}), {}), new Proxy(new Map([[1, 2]]), {}), new Proxy(new Date(0), {})].map((v) => i(v)));
row('proxies, inside', () => i({ p: new Proxy({ a: 1 }, {}), q: [new Proxy({}, {})] }) + i([[[[new Proxy({ a: 1 }, {})]]]]));
row('proxies, shown', () => i(new Proxy({ a: 1 }, { get: undefined }), { showProxy: true }) + i(new Proxy(class A {}, {}), { showProxy: 1 }));
row('proxies, colors', () => i(new Proxy([1], {}), { colors: true }) + i([[[new Proxy({ a: 1 }, {})]]], { colors: true, depth: 1 }));
row('proxies, revoked', () => { const { proxy, revoke } = Proxy.revocable({}, {}); const outer = new Proxy(proxy, {}); revoke(); return i(proxy) + i(outer) + i(proxy, { showProxy: true }) + i(proxy, { colors: true }); });
row('proxy, circle', () => { const o = { a: 1 }; o.p = new Proxy(o, {}); return i(o) + i(o.p); });
row('proxy, custom', () => i(new Proxy({ [util.inspect.custom]() { return 'mine'; } }, {})) + i(new Proxy({ [util.inspect.custom]() { return { a: 1 }; } }, {})));
row('proxy, error', () => i(new Proxy(new Error('e'), {})));
row('proxy, promise', () => i(new Proxy(Promise.resolve(1), {})));

row('%o', () => util.format('%o', { a: [1, { b: 2 }], f: function f() {} }));
row('%o of a proxy', () => util.format('%o %O', new Proxy({ a: 1 }, {}), new Proxy({ a: 1 }, {})));
row('%o deep', () => util.format('%o', { a: { b: { c: { d: { e: { f: 1 } } } } } }));
row('%o typed', () => util.format('%o', new Uint8Array(1)));
row('%o others', () => [1, 'x', null, undefined, Symbol('q'), 5n, new Date(0), /x/g, new Map([[1, 2]]), new Error('e')].map((v) => util.format('%o', v)));
row('%s of these', () => util.format('%s %s %s', Promise.resolve(1), P.resolve(1), new MyMap()));
row('boxed', () => [new Number(-0), new Number(0), new Number(1e21), Object(Symbol('b\n')), Object(5n)].map((v) => i(v)));
row('boxed, separators', () => i([new Number(1234567), new Number(-0), Object(1234567n)], { numericSeparator: true }));
row('boxed, colors', () => i([new Number(1), new String('a'), new Boolean(true)], { colors: true }));

class A {}
class B extends A {}
const Anonymous = (() => class extends B {})();
row('classes', () => [A, B, Anonymous, class extends Map {}, class C extends Object {}, class D extends null {}, class E extends (() => { const F = class {}; Object.defineProperty(F, 'name', { value: 'Named' }); return F; })() {}].map((v) => i(v)));
row('classes with keys', () => { class K extends B { static x = 1; } return i(K) + i({ K }) + i([[[[K]]]]); });
row('class, null prototype', () => { class N extends A {} Object.setPrototypeOf(N, null); return i(N); });
row('class, changed parent', () => { class M extends A {} Object.setPrototypeOf(M, B); return i(M); });
row('functions', () => [function f() {}, () => {}, async () => {}, function* g() {}, async function* h() {}, class {}.constructor, Map, Math.max].map((v) => i(v)));
row('function, null prototype', () => i(Object.setPrototypeOf(function f() {}, null)));
row('function, own tag', () => { const f = function f() {}; Object.defineProperty(f, Symbol.toStringTag, { value: 'T' }); return i(f); });
row('function, no name', () => { const f = function f() {}; delete f.name; return i(f); });
row('function, empty name', () => { const f = function f() {}; Object.defineProperty(f, 'name', { value: '' }); return i(f); });
row('function, class instance prototype', () => i(Object.setPrototypeOf(function f() {}, class X extends Function {}.prototype)));
setImmediate(() => { console.log(rows.join('\n')); });
