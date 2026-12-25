// assert.partialDeepStrictEqual over fixed and generated pairs.
const assert = require('assert');
const rows = [];
function row(name, left, right) {
  let answer;
  try { assert.partialDeepStrictEqual(left, right); answer = 'equal'; } catch (error) {
    answer = error.code === 'ERR_ASSERTION' ? 'different' : `${error.name}: ${error.message}`;
  }
  rows.push(`${name} => ${answer}`);
}
const self = () => { const o = { n: 1 }; o.self = o; return o; };
const pair = (a, b) => { a.other = b; b.other = a; return a; };
const error = (message, extra, options) => Object.assign(new Error(message, options), extra);
class Tagged { get [Symbol.toStringTag]() { return 'Tagged'; } }
class Named { constructor(x) { this.x = x; } }
const key = Symbol('key'), id = { id: 1 };
const fixed = [
  // Before the first cycle: Node treats these otherwise from then on.
  ['self object', self(), { self: { n: 1 } }], ['self deeper', self(), { self: { self: { self: { n: 1 } } } }], ['self wrong', self(), { self: { self: { n: 2 } } }],
  ['object more', { a: 1, b: 2 }, { a: 1 }], ['object less', { a: 1 }, { a: 1, b: 2 }], ['object order', { a: 1, b: 2 }, { b: 2, a: 1 }],
  ['nested', { a: { b: 1, c: 2 } }, { a: { c: 2 } }], ['nested wrong', { a: { b: 1, c: 2 } }, { a: { c: 3 } }],
  ['undefined there', { a: undefined }, { a: undefined }], ['undefined missing', {}, { a: undefined }],
  ['empty', { a: 1 }, {}], ['prototype', new Named(1), { x: 1 }], ['prototype back', { x: 1 }, new Named(1)], ['null prototype', { x: 1 }, Object.assign(Object.create(null), { x: 1 })],
  ['inherited', Object.create({ a: 1 }), { a: 1 }], ['hidden', Object.defineProperty({}, 'a', { value: 1 }), { a: 1 }],
  ['getter', { get a() { return 1; } }, { a: 1 }], ['symbol', { [key]: 1, a: 1 }, { [key]: 1 }], ['symbol missing', { a: 1 }, { [key]: 1 }],
  ['numbers', 1, 1], ['nan', NaN, NaN], ['zeros', 0, -0], ['nan inside', { a: NaN }, { a: NaN }], ['zero inside', { a: 0 }, { a: -0 }], ['kinds', 1, '1'], ['null', null, null], ['null undefined', null, undefined],
  ['array more', [1, 2, 3], [1, 3]], ['array order', [1, 2, 3], [3, 1]], ['array less', [1], [1, 2]], ['array twice', [1, 2, 1], [1, 1]], ['array once', [1, 2], [1, 1]],
  ['array objects', [{ a: 1, b: 1 }, { a: 2 }], [{ a: 2 }]], ['array empty', [1], []], ['array of array', [[1, 2], [3]], [[2], [3]]], ['array key', Object.assign([1], { k: 1 }), Object.assign([1], { k: 1 })], ['array key missing', [1], Object.assign([1], { k: 1 })], ['array key more', Object.assign([1], { k: 1 }), [1]],
  ['array object', [1], { 0: 1 }], ['object array', { 0: 1, length: 1 }, [1]],
  ['hole right', [1, 2, 3], [1, , 3]], ['hole left', [1, , 3], [1, 3]], ['hole both', [1, , 3], [1, , 3]], ['hole undefined', [1, undefined, 3], [1, , 3]], ['hole end', [1, 2, 3], [1, , ,]], ['holes only', [, ,], [, ,]], ['hole wrong', [1, , 4], [1, , 3]],
  ['set more', new Set([1, 2]), new Set([1])], ['set less', new Set([1]), new Set([1, 2])], ['set objects', new Set([{ a: 1 }, { b: 1 }]), new Set([{ b: 1 }])], ['set two', new Set([{ a: 1, c: 1 }, { b: 1 }]), new Set([{ b: 1 }, { a: 1 }])], ['set identity', new Set([id, 2]), new Set([id])],
  ['set many', new Set([{ a: 1 }, { a: 2 }, { a: 3 }, { a: 4 }]), new Set([{ a: 4 }, { a: 2 }])], ['set mixed', new Set([1, { a: 1 }, 'x', { a: 2 }]), new Set(['x', { a: 2 }])], ['set greedy', new Set([{ a: 1, b: 1 }, { a: 1 }, 3]), new Set([{ a: 1 }, { b: 1 }])], ['set greedy other', new Set([{ a: 1 }, { a: 1, b: 1 }, 3]), new Set([{ a: 1 }, { b: 1 }])],
  ['map more', new Map([[1, 1], [2, 2]]), new Map([[2, 2]])], ['map value', new Map([[1, { a: 1, b: 1 }]]), new Map([[1, { a: 1 }]])], ['map key', new Map([[{ a: 1 }, 1], [{ b: 1 }, 2]]), new Map([[{ b: 1 }, 2]])], ['map one', new Map([[{ a: 1, b: 1 }, { c: 1 }]]), new Map([[{ a: 1 }, {}]])], ['map wrong', new Map([[1, 1]]), new Map([[1, 2]])], ['map undefined', new Map([[1, 1]]), new Map([[2, undefined]])],
  ['map identity', new Map([[id, 1], [3, 3]]), new Map([[id, 1]])], ['map greedy', new Map([[{ a: 1, b: 1 }, 1], [{ a: 1 }, 1], [3, 3]]), new Map([[{ a: 1 }, 1], [{ b: 1 }, 1]])],
  ['set map', new Set([1]), new Map([[1, 1]])], ['map set', new Map(), new Set()],
  ['bytes', new Uint8Array([1, 2, 3, 4]), new Uint8Array([2, 4])], ['bytes order', new Uint8Array([1, 2, 3]), new Uint8Array([3, 1])], ['bytes more', new Uint8Array([1]), new Uint8Array([1, 2])], ['bytes same', new Uint8Array([1, 2]), new Uint8Array([1, 2])],
  ['bytes kinds', new Uint8Array([1, 2]), new Int8Array([1])], ['buffer', Buffer.from('hello'), Buffer.from('hlo')], ['buffer typed', Buffer.from('ab'), new Uint8Array([97])], ['words', new Uint16Array([1, 2, 3]), new Uint16Array([1, 3])], ['words split', new Uint16Array([0x0102, 0x0304]), new Uint16Array([0x0402])], ['floats', new Float64Array([0]), new Float64Array([-0])], ['view', new DataView(new ArrayBuffer(4)), new DataView(new ArrayBuffer(2))],
  ['array buffer', new Uint8Array([1, 2, 3]).buffer, new Uint8Array([1, 3]).buffer], ['array buffer more', new ArrayBuffer(1), new ArrayBuffer(2)], ['typed array', new Uint8Array([1]), [1]],
  ['dates', new Date(1), new Date(1)], ['dates differ', new Date(1), new Date(2)], ['dates invalid', new Date(NaN), new Date(NaN)], ['date key', Object.assign(new Date(1), { a: 1 }), new Date(1)], ['date object', new Date(1), {}], ['object date', {}, new Date(1)],
  ['regexps', /a/g, /a/g], ['regexps flags', /a/g, /a/i], ['regexp index', Object.assign(/a/g, { lastIndex: 1 }), /a/g],
  ['errors', error('a', { code: 1 }), error('a')], ['errors message', error('a'), error('b')], ['errors empty', error('a'), error('')], ['errors less', error(''), error('a')], ['errors name', new TypeError('a'), new Error('a')], ['errors cause', error('a', {}, { cause: 1 }), error('a')], ['errors cause less', error('a'), error('a', {}, { cause: 1 })], ['errors cause undefined', error('a'), error('a', {}, { cause: undefined })], ['errors cause wrong', error('a', {}, { cause: { a: 1 } }), error('a', {}, { cause: { a: 2 } })], ['errors cause part', error('a', {}, { cause: { a: 1, b: 2 } }), error('a', {}, { cause: { a: 1 } })],
  ['aggregate', new AggregateError([1, 2], 'a'), new AggregateError([2], 'a')], ['aggregate wrong', new AggregateError([1, 2], 'a'), new AggregateError([3], 'a')], ['error object', error('a'), { message: 'a' }], ['object error', { message: 'a' }, error('a')], ['error shown', Object.assign(error('a'), { a: 1 }), Object.defineProperty(error('a'), 'message', { enumerable: true, value: 'a' })],
  ['boxed', Object(1), Object(1)], ['boxed differ', Object(1), Object(2)], ['boxed kinds', Object(1), Object('1')], ['boxed text', Object('abc'), Object('abc')], ['boxed symbol', Object(key), Object(key)], ['boxed bigint', Object(1n), Object(1n)], ['boxed boolean', Object(true), Object(false)],
  ['urls', new URL('http://a/b'), new URL('http://a/b')], ['urls differ', new URL('http://a/b'), new URL('http://a/c')], ['url object', new URL('http://a/b'), {}],
  ['promises', Promise.resolve(1), Promise.resolve(1)], ['weak maps', new WeakMap(), new WeakMap()], ['weak sets', new WeakSet(), new WeakSet()], ['functions', () => {}, () => {}], ['functions inside', { f: Math.max }, { f: Math.max }],
  ['tagged', new Tagged(), new Tagged()], ['tagged plain', new Tagged(), {}], ['plain tagged', {}, new Tagged()], ['tag text', { [Symbol.toStringTag]: 'X', a: 1 }, { [Symbol.toStringTag]: 'X' }], ['tag differs', { [Symbol.toStringTag]: 'X' }, { [Symbol.toStringTag]: 'Y' }], ['tagged array', Object.assign([1], { [Symbol.toStringTag]: 'X' }), [1]],
  ['arguments', (function () { return arguments; })(1, 2), (function () { return arguments; })(1)], ['arguments array', (function () { return arguments; })(1), [1]], ['proxy', new Proxy({ a: 1, b: 2 }, {}), { a: 1 }], ['proxy array', new Proxy([1, 2], {}), [2]], ['proxy set', new Proxy(new Set([1]), {}), new Set([1])], ['generators', (function* () {})(), (function* () {})()], ['math', Math, {}], ['json', JSON, Math],
  ['self', self(), self()], ['self less', self(), { n: 1 }], ['two', pair({ a: 1 }, { b: 1 }), pair({ a: 1 }, { b: 1 })], ['two one', pair({ a: 1 }, { a: 1 }), self()], ['one two', self(), pair({ n: 1 }, { n: 1 })],
  ['self array', (() => { const a = [1]; a.push(a); return a; })(), (() => { const a = [1]; a.push(a); return a; })()], ['self set', (() => { const a = new Set([1]); a.add(a); return a; })(), (() => { const a = new Set([1]); a.add(a); return a; })()], ['self map', (() => { const a = new Map([[1, 1]]); a.set('a', a); return a; })(), (() => { const a = new Map([[1, 1]]); a.set('a', a); return a; })()],
];
for (const [name, left, right] of fixed) row(name, left, right);
// Generated values: small, so that parts of each other are frequent.
let seed = 7;
const next = (limit) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor(seed / 65536) % limit; };
function make(depth) {
  const kind = next(depth > 0 ? 9 : 4);
  if (kind < 3) return next(3);
  if (kind === 3) return ['a', null, true][next(3)];
  const size = next(4);
  if (kind === 4) return Array.from({ length: size }, () => make(depth - 1));
  if (kind === 5) return new Set(Array.from({ length: size }, () => make(depth - 1)));
  if (kind === 6) return new Map(Array.from({ length: size }, () => [make(depth - 1), make(depth - 1)]));
  const object = {};
  for (let i = 0; i < size; i++) object['abc'[next(3)]] = make(depth - 1);
  return object;
}
// A part of a value: some of its members left out.
function part(value) {
  if (value === null || typeof value !== 'object') return next(12) === 0 ? next(3) : value;
  const keep = () => next(4) !== 0;
  if (Array.isArray(value)) return value.filter(keep).map(part);
  if (value instanceof Set) return new Set([...value].filter(keep).map(part));
  if (value instanceof Map) return new Map([...value].filter(keep).map(([k, v]) => [part(k), part(v)]));
  return Object.fromEntries(Object.entries(value).filter(keep).map(([k, v]) => [k, part(v)]));
}
for (let i = 0; i < 700; i++) {
  const left = make(3);
  row(`part ${i}`, left, part(left));
  if (i % 4 === 0) row(`other ${i}`, left, make(3));
}
console.log(rows.join('\n'));
