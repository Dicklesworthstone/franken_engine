// How printed values are laid out: one line or several, columns, `compact`,
// and the kinds of values that carry keys of their own.
const util = require('util');
const rows = [];
function row(name, make) {
  let text;
  try { text = make(); } catch (error) { text = `THROWS ${error.name}: ${error.message}`; }
  rows.push(`${name} => ${JSON.stringify(text)}`);
}
const i = util.inspect;
Error.stackTraceLimit = 0;
const numbers = (count, scale = 1) => Array.from({ length: count }, (_, n) => n * scale);
const words = (count, size) => Array.from({ length: count }, (_, n) => 'w'.repeat(1 + (n * 7) % size) + n);

row('columns', () => i(numbers(7)) + i(numbers(27)) + i(numbers(101)));
row('columns, inside', () => i({ list: numbers(30) }) + i({ a: { b: { list: numbers(30, 1000) } } }));
row('columns, words', () => i(words(9, 12)) + i({ a: { b: words(20, 9) } }));
row('columns, wide words', () => i(words(8, 40)) + i({ a: { b: { c: words(8, 27) } } }));
row('columns, mixed', () => i([1, 'a', null, undefined, true, 5n, 1.5, -0]));
row('columns, bigint', () => i(numbers(12).map((n) => BigInt(n) ** 9n)));
row('columns, limit', () => i(numbers(40), { maxArrayLength: 10 }) + i(numbers(7), { maxArrayLength: 6 }));
row('columns, text like a limit', () => i(['... 1 more item', 'a', 'b', 'c', 'd', 'e', '... 2 more items']));
row('columns, holes', () => i([1, , 3, , , 6, 7, 8, 9]));
row('columns, keys', () => i(Object.assign(numbers(8), { a: 1 })) + i(Object.assign(numbers(3), { a: 1 }), { maxArrayLength: 1 }));
row('columns, narrow', () => i(numbers(20), { breakLength: 20 }) + i({ x: numbers(20) }, { breakLength: 12 }));
row('columns, endless', () => i(numbers(20), { breakLength: Infinity }) + i({ x: words(9, 30) }, { breakLength: Infinity }));
row('columns, compact 1', () => i(numbers(20), { compact: 1 }) + i({ a: { b: [1, 2] } }, { compact: 1 }));
row('columns, compact 5', () => i(numbers(50), { compact: 5 }) + i({ a: { b: { c: { d: {} } } } }, { compact: 5, depth: 9 }));
row('columns, compact false', () => i(numbers(8), { compact: false }) + i({ a: { b: 1 } }, { compact: false }));
row('columns, typed', () => i(new Uint8Array(30)) + i({ t: new Float64Array([1.5, 2, 3, 4, 5, 6, 7]) }));
row('columns, wide characters', () => i(['\u4e2d\u6587', '\u4e2d', 'a', 'b', 'c', 'd', '\u4e2d\u6587\u5b57']));
row('columns, colors', () => i(numbers(9), { colors: true }) + i({ a: words(7, 5) }, { colors: true }));

const wide = { first: 'a'.repeat(30), second: 'b'.repeat(30), third: { x: 'c'.repeat(30) } };
row('compact true', () => [{}, { a: 1 }, [1, 2], [], new Map([[1, { a: 1 }]]), new Set([1]), { a: { b: 1 } }].map((v) => i(v, { compact: true })).join('|'));
row('compact true, wide', () => i(wide, { compact: true }) + i([wide], { compact: true }) + i(new Map([['k', wide]]), { compact: true }));
row('compact true, nested', () => i({ a: { b: wide } }, { compact: true, depth: 5 }) + i([[numbers(40)]], { compact: true }));
row('compact true, class', () => { class Point { constructor() { this.x = 1; } } return i(new Point(), { compact: true }) + i(Object.assign(() => {}, { a: 1 }), { compact: true }); });
row('compact true, long class', () => { class Point { constructor() { Object.assign(this, wide); } } return i(new Point(), { compact: true }) + i(Object.assign(function f() {}, wide), { compact: true }); });
row('compact true, circle', () => { const o = { a: 1 }; o.me = o; const f = Object.assign(function f() {}, {}); f.me = f; return i(o, { compact: true }) + i(f, { compact: true }); });
row('compact true, long value', () => i({ k: 'x'.repeat(100), other: 'y'.repeat(20) }, { compact: true }) + i({ k: { z: 'x'.repeat(100) } }, { compact: true }));
row('compact true, colors', () => i({ a: 'b', c: [1] }, { compact: true, colors: true }));
row('compact true, narrow', () => i({ a: 1, b: [1, 2, 3], c: 'word' }, { compact: true, breakLength: 10 }));
row('compact 0', () => i({ a: 1, b: [] }, { compact: 0 }));
row('break length, exact', () => [76, 72, 71, 70, 60].map((n) => i({ a: 'x'.repeat(n - 10) })).join('|'));
row('break length, 1', () => i({ a: 1, b: [1, 2] }, { breakLength: 1 }));
row('long strings in objects', () => i({ a: 'x\n'.repeat(3), b: ['line one\nline two that is longer'] }) + i('a\nb'));
row('endless line with line breaks', () => i({ a: new Map([['k\nk', 1]]), f: Object.assign(function f() {}, { x: { y: { z: 1 } } }) }, { breakLength: Infinity, depth: 9 }));

const generator = () => (function* g() { yield 1; })();
row('generators', () => i(generator()) + i(Object.assign(generator(), { a: 1 })) + i([[[Object.assign(generator(), { a: 1 })]]]) + i([[[generator()]]]));
row('generator, no prototype', () => i(Object.setPrototypeOf(generator(), null)));
row('generator, class', () => { class Gen { get [Symbol.toStringTag]() { return 'T'; } } return i(Object.setPrototypeOf(generator(), Gen.prototype)); });
row('generator, circle', () => { const v = generator(); v.me = v; return i(v) + i([v, v]); });
row('async generator', () => { const v = (async function* g() {})(); return i(v) + i(Object.assign(v, { a: 1 })); });
row('iterators', () => [[1][Symbol.iterator](), 'a'[Symbol.iterator](), 'a'.matchAll(/a/g), new Map([[1, 2]]).entries(), new Set([1]).values()].map((v) => i(v)));
row('iterators with keys', () => [[1][Symbol.iterator](), 'a'[Symbol.iterator](), new Map([[1, 2]]).entries(), new Set([1]).values()].map((v) => i(Object.assign(v, { a: 1 }))));
row('iterators, hidden', () => [[1][Symbol.iterator](), new Map([[1, 2]]).keys(), new Set([1]).entries(), Object.assign(new Set([1]).values(), { a: 1 })].map((v) => i(v, { showHidden: true })));

row('buffers', () => i(new ArrayBuffer(0)) + i(new ArrayBuffer(60)) + i(new ArrayBuffer(101)) + i(new SharedArrayBuffer(2)));
row('buffers, limits', () => i(new ArrayBuffer(5), { maxArrayLength: 0 }) + i(new ArrayBuffer(5), { maxArrayLength: 4 }) + i(new ArrayBuffer(120), { maxArrayLength: Infinity }).length);
row('buffer, detached', () => { const b = new ArrayBuffer(3); structuredClone(b, { transfer: [b] }); return i(b) + i(b, { colors: true }) + i({ b }, { showHidden: true }); });
row('buffer, no prototype', () => i(Object.setPrototypeOf(new ArrayBuffer(1), null)));
row('buffer, plain prototype', () => i(Object.setPrototypeOf(new ArrayBuffer(1), Object.prototype)));
row('buffer, too deep', () => i({ b: new ArrayBuffer(1) }, { depth: 0 }) + i([[[[new SharedArrayBuffer(1)]]]]));
row('buffer, circle', () => { const b = new ArrayBuffer(1); b.me = b; return i(b); });
row('Buffer, long and keys', () => i(Buffer.alloc(51)) + i(Buffer.alloc(53)) + i(Object.assign(Buffer.alloc(51), { a: { b: 1 }, 'c-d': 'x' })));
row('Buffer, deep key', () => i(Object.assign(Buffer.alloc(1), { a: { b: { c: { d: 1 } } } })) + i({ x: Object.assign(Buffer.alloc(1), { a: { b: { c: { d: 1 } } } }) }));
row('typed arrays, deep', () => i([[[[new Uint8Array(3)]]]]) + i({ t: new Uint8Array(3) }, { depth: 0 }));
row('typed array in a view, hidden', () => i(new Uint8Array(new ArrayBuffer(8), 2, 3), { showHidden: true }) + i(new DataView(new ArrayBuffer(4), 1, 2), { showHidden: true }));
row('typed array, colors hidden', () => i(new Uint8Array(1), { showHidden: true, colors: true }));
row('plain prototypes', () => [new Map([[1, 2]]), new Set([1]), new Date(0), /x/g, new Number(1), new WeakMap(), new DataView(new ArrayBuffer(1)), new Error('e'), [1], new Uint8Array(1)].map((v) => i(Object.setPrototypeOf(v, Object.prototype))));
row('no prototypes', () => [new Map([[1, 2]]), new Set([1]), new Date(0), /x/g, new Number(1), new String('a'), new WeakMap(), new DataView(new ArrayBuffer(1)), [1], new Uint8Array(1)].map((v) => i(Object.setPrototypeOf(v, null))));

row('boxed strings', () => i(new String('abc')) + i(Object.assign(new String('abc'), { a: 1 })) + i(new String('abc'), { showHidden: true }) + i(Object.assign(new String('ab'), { a: 1 }), { showHidden: true }));
row('boxed, colors and keys', () => i(Object.assign(new Number(1), { a: 1 }), { colors: true }) + i(Object.assign(new String('s'), { a: 1 }), { colors: true }) + i(Object(Symbol('q')), { colors: true }) + i(Object(5n), { colors: true }));
row('boxed, strings', () => i(new String("it's")) + i(new String('a'.repeat(20)), { maxStringLength: 5 }) + i(new String('a\nb')));
row('numbers with separators', () => i([1234567.8912, -1234567, 1e21, 1e-7, Infinity, NaN, 1234n, -0, 0, 999, 123456789012345678901234n], { numericSeparator: true }));
row('regular expressions', () => i(Object.assign(/a/g, { k: 1 })) + i(Object.assign(/a/g, { k: 1 }), { colors: true }) + i(Object.assign(/a/g, { k: { l: 1 } }), { depth: 0 }));
row('dates with keys', () => i(Object.assign(new Date(0), { k: 1 })) + i(Object.assign(new Date(NaN), { k: 1 }), { colors: true }));
row('errors with keys', () => { const e = Object.assign(new Error('m'), { code: 'X', name2: 'n', nested: { a: [1] } }); return i(e) + i({ e }) + i(e, { compact: true }) + i(e, { compact: false }); });
row('error names', () => { const make = (change) => { const e = new Error('m'); change(e); return i(e); }; return [make((e) => { e.name = 'Changed'; }), make((e) => { e.name = ''; }), make((e) => { e.message = 'other'; }), make((e) => { e.message = ''; }), make((e) => { e.name = 5; }), make((e) => { e.message = 5; }), make((e) => { e.stack = 'S'; }), make((e) => { e.stack = undefined; }), make((e) => { delete e.stack; }), make((e) => { e.stack = { a: 1 }; })]; });
row('error, hidden', () => i(new Error('m'), { showHidden: true }) + i(Object.assign(new TypeError('t', { cause: 1 }), { a: 1 }), { showHidden: true }));
row('error causes', () => i(new Error('m', { cause: new Error('c') })) + i(new Error('m', { cause: { a: 1 } })) + i(new AggregateError([new Error('x'), 1], 'all')));

row('classes, more', () => { class A {} class B extends A { static #p = 1; static s = { a: 1 }; } delete B.name; class T { static get [Symbol.toStringTag]() { return 'T'; } } class U extends T {} return i(A) + i(B) + i(T) + i(U) + i(class extends A {}) + i(B, { depth: 0 }) + i([B], { depth: 0 }) + i(B, { showHidden: true }); });
row('classes, inherited keys', () => { class A { static x = 1; } class B extends A {} return i(B) + i(B, { showHidden: true }); });
row('functions with keys', () => { const f = Object.assign(function f() {}, { a: { b: { c: { d: 1 } } } }); f.me = f; return i(f) + i({ f }) + i([[[f]]]) + i(f, { colors: true }); });
row('functions, hidden', () => i(function f(a, b) {}, { showHidden: true }) + i((a) => a, { showHidden: true }) + i(async () => {}, { showHidden: true }) + i(function* g() {}, { showHidden: true }));
row('strict functions, hidden', () => i(function f(a) { 'use strict'; }, { showHidden: true }) + i({ m() {} }.m, { showHidden: true }) + i(class { m() {} }, { showHidden: true }));
row('bound functions', () => i(function f() {}.bind(null)) + i((() => {}).bind(null)) + i(function f() {}.bind(null), { showHidden: true }));
row('built-in functions, hidden', () => i(Math.max, { showHidden: true }) + i(parseInt, { showHidden: true }) + i([].push, { showHidden: true }));
row('accessors', () => { const o = { get a() { return 1; }, set a(v) {}, get b() { return { c: 1 }; }, set d(v) {} }; return i(o) + i(o, { getters: true }) + i(o, { getters: 'get' }) + i(o, { getters: 'set' }) + i(o, { colors: true }) + i(o, { getters: true, colors: true }); });
row('accessor kinds', () => { const o = {}; Object.defineProperty(o, 'none', { get: undefined, set: undefined, enumerable: true }); Object.defineProperty(o, 'set', { set() {}, enumerable: true }); return i(o) + i(o, { getters: true }); });
row('weak collections', () => i(new WeakMap()) + i(new WeakSet()) + i(Object.assign(new WeakSet(), { a: 1 })) + i(new WeakRef({ a: 1 })));
row('collections with keys', () => i(Object.assign(new Map([[{ a: 1 }, 'b']]), { k: 1 })) + i(Object.assign(new Set(['x']), { k: 1 })) + i(new Map([[new Map(), new Set()]])) + i(new Map([[1, 2]]), { depth: -1 }));
row('collections, limits', () => i(new Map(numbers(5).map((n) => [n, n])), { maxArrayLength: 2 }) + i(new Set(numbers(120))));
row('circles', () => { const a = { n: 1 }; const b = { a }; a.b = b; a.list = [a, b]; return i(a) + i(b) + i(new Map([[a, b]])); });
row('proxy, hidden handler', () => i(new Proxy({ a: 1 }, { get() { return 5; } }), { showProxy: true, showHidden: true }) + i([new Proxy([1, 2], {})], { showProxy: true, depth: 0 }));
row('arguments', () => (function () { return i(arguments) + i(arguments, { showHidden: true }) + i(Object.assign(arguments, { a: 1 })); })(1, 'b'));
row('custom', () => { const o = { [util.inspect.custom](depth, options, inspect) { return `<${depth} ${options.compact} ${inspect === i}>`; } }; return i(o) + i({ o }) + i([o, { o }], { depth: 5, compact: false }); });
row('custom, several lines', () => { const o = { [util.inspect.custom]: () => 'a\nb' }; return i({ o }) + i([[o]]); });
row('namespaces', () => i(Math) + i(JSON) + i(Reflect).length + i(Intl).slice(0, 20));
setImmediate(() => { console.log(rows.join('\n')); });
