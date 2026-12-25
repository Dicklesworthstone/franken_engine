const util = require('util');
const o = {
  compact: false, customInspect: false, depth: 1000, maxArrayLength: Infinity,
  showHidden: false, showProxy: false, sorted: true, getters: true,
};
class A { constructor() { this.z = 1; this.a = [1, 2, { b: undefined }]; } get g() { return 1; } }
const cyc = { n: 1 }; cyc.self = cyc;
const err = new RangeError('bad'); err.stack = 'RangeError: bad\n    at x (y:1:1)'; err.code = 'E';
const sym = Symbol('s');
const rows = {
  number: 1, minus: -0, text: 'a\nb\'c', long: 'x'.repeat(120), big: 10n, undef: undefined, nul: null, sym,
  empty: {}, emptyArray: [], flat: { b: 1, a: 2 }, nested: { b: { d: 1, c: [1, 2] }, a: 'x' },
  array: [1, 'two', [3], { four: 4 }], holes: [1, , 3], extra: Object.assign([1], { k: 2 }),
  numbers: Array.from({ length: 12 }, (_, i) => i), instance: new A(), nullProto: Object.assign(Object.create(null), { y: 1, x: 2 }),
  map: new Map([['b', 1], ['a', { x: 1 }]]), set: new Set([3, 'x', { a: 1 }]), emptyMap: new Map(),
  date: new Date(0), badDate: new Date(NaN), regexp: /a\/b/gi, fn: function named() {}, arrow: () => 1, cls: A, anonymous: (() => () => 1)(),
  fnProps: Object.assign(function f() {}, { x: 1 }), err, cyc, sharedTwice: [cyc, cyc],
  symbolKey: { [sym]: 1, b: 2, a: 1 }, getter: { get x() { return { y: 1 }; }, set w(v) {}, get both() { return 1; }, set both(v) {} },
  boxed: [new Number(3), new String('ab'), new Boolean(false), Object(1n), Object(sym)],
  bytes: new Uint8Array([1, 2, 3]), buffer: Buffer.from('ab'), ab: new ArrayBuffer(2), view: new DataView(new ArrayBuffer(2)),
  promise: Promise.resolve({ a: 1 }), weak: new WeakMap(), proxy: new Proxy({ a: 1 }, {}), args: (function () { return arguments; })(1, 2),
  custom: { [util.inspect.custom]() { return 'custom'; }, a: 1 }, quotedKeys: { 'a-b': 1, 2: 3, c: 4 }, multiline: { t: 'line one\nline two\nline three' },
  typeTag: { [Symbol.toStringTag]: 'Tag', a: 1 }, big100: Array.from({ length: 101 }, () => 0).length, mapNested: new Map([[{ k: 1 }, new Map([[1, 2]])]]),
  longStrings: ['x'.repeat(100), 'y\nz'], frozen: Object.freeze({ a: 1 }), nestedErr: { e: err }, cause: Object.assign(new Error('outer', { cause: 'inner' }), { stack: 'Error: outer\n    at o' }),
};
for (const name of Object.keys(rows)) console.log(name + ' => ' + JSON.stringify(util.inspect(rows[name], o)));
