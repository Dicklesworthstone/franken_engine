// Numbers out of range, weak collections, set methods, private members, class parents.
const show = (n, f) => { let t = 'no error'; try { f(); } catch (e) { t = `${e.name}: ${e.message}`; } console.log(`${n} | ${t}`); };
const ab = new ArrayBuffer(8);
show('ab -1', () => new ArrayBuffer(-1));
show('ab max', () => new ArrayBuffer(4, { maxByteLength: 2 }));
show('ab max neg', () => new ArrayBuffer(4, { maxByteLength: -2 }));
show('ab resize', () => new ArrayBuffer(4, { maxByteLength: 8 }).resize(9));
show('ab resize neg', () => new ArrayBuffer(4, { maxByteLength: 8 }).resize(-1));
show('ab resize fixed', () => ab.resize(9));
show('ab transfer', () => new ArrayBuffer(4, { maxByteLength: 8 }).transfer(9));
show('ta -1', () => new Uint8Array(-1));
show('ta offset neg', () => new Uint8Array(ab, -1));
show('ta offset big', () => new Uint8Array(ab, 9));
show('ta misaligned', () => new Uint32Array(ab, 1));
show('ta misaligned 16', () => new Uint16Array(ab, 1));
show('ta length neg', () => new Uint8Array(ab, 0, -1));
show('ta length big', () => new Uint8Array(ab, 0, 9));
show('ta length offset', () => new Uint8Array(ab, 4, 5));
show('ta rest', () => new Uint32Array(new ArrayBuffer(6)));
show('dv neg', () => new DataView(ab, -1));
show('dv big', () => new DataView(ab, 9));
show('dv len', () => new DataView(ab, 4, 5));
show('dv len neg', () => new DataView(ab, 0, -1));
show('dv get', () => new DataView(ab).getInt32(6));
show('dv get neg', () => new DataView(ab).getInt32(-1));
show('dv get inf', () => new DataView(ab).getInt32(Infinity));
show('dv set', () => new DataView(ab).setInt32(6, 1));
show('dv not buffer', () => new DataView({}));
show('dv not buffer 2', () => new DataView());
show('ta with', () => new Uint8Array(2).with(3, 1));
show('ta set', () => new Uint8Array(2).set([1, 2], 1));
show('ta set neg', () => new Uint8Array(2).set([1], -1));
show('ta set ta', () => new Uint8Array(2).set(new Uint8Array(3)));
show('arr with', () => [1].with(3, 1));
show('arr with neg', () => [1].with(-3, 1));
show('arr with str', () => [1].with('5', 1));
show('len 1.5', () => { [].length = 1.5; });
show('len str', () => { [].length = 'a'; });
show('len obj', () => { [].length = {}; });
show('Array -1', () => Array(-1));
show('Array 1.5', () => new Array(1.5));
show('define len', () => Object.defineProperty([], 'length', { value: -1 }));
show('define len get', () => Object.defineProperty([], 'length', { get() {} }));
show('radix', () => (5).toString(37));
show('radix big', () => (5n).toString(1));
show('fixed', () => (5).toFixed(101));
show('fixed neg', () => (5).toFixed(-1));
show('precision', () => (5).toPrecision(0));
show('exponential', () => (5).toExponential(101));
show('repeat -1', () => 'a'.repeat(-1));
show('repeat -1.5', () => 'a'.repeat(-1.5));
show('repeat inf', () => 'a'.repeat(Infinity));
show('repeat -inf', () => 'a'.repeat(-Infinity));
show('repeat str', () => 'a'.repeat('-2'));
show('repeat huge', () => 'abc'.repeat(2 ** 30));
show('code -1', () => String.fromCodePoint(-1));
show('code str', () => String.fromCodePoint('a'));
show('code 1.5', () => String.fromCodePoint(1.5));
show('code big', () => String.fromCodePoint(0x110000));
show('code inf', () => String.fromCodePoint(Infinity));
show('code undefined', () => String.fromCodePoint(undefined));
show('normalize', () => 'a'.normalize('x'));
show('regexp flags', () => new RegExp('a', 'zz'));
show('regexp flags dup', () => new RegExp('a', 'gg'));
show('regexp flags 5', () => RegExp('a', 5));
show('big exp', () => 2n ** -1n);
show('big div', () => 2n / 0n);
show('big 1.5', () => BigInt(1.5));
show('big nan', () => BigInt(NaN));
show('big undefined', () => BigInt(undefined));
show('big null', () => BigInt(null));
show('big sym', () => BigInt(Symbol('s')));
show('big obj', () => BigInt({}));
show('big str', () => BigInt('x'));
show('big asInt', () => BigInt.asIntN(8, 5));
show('big asInt bits', () => BigInt.asIntN(-1, 5n));
show('big ta', () => { new BigInt64Array(1)[0] = 5; });
show('big ta from', () => new BigInt64Array([1]));
show('big dv', () => new DataView(ab).setBigInt64(0, 5));
show('num ta', () => { new Uint8Array(1)[0] = 5n; });
show('big shift', () => 1n >>> 0n);
show('big unary', () => +1n);
show('big math', () => Math.max(1n));
show('sym Number', () => Number(Symbol('s')));
show('sym num', () => Symbol('a') + 1);
show('sym str', () => Symbol('a') + 'x');
show('str sym', () => 'x' + Symbol('a'));
show('sym minus', () => Symbol('a') - 1);
show('sym obj', () => Symbol('a') + {});
show('sym template', () => `${Symbol('a')}`);
show('sym neg', () => -Symbol('a'));
show('sym big', () => Symbol('a') + 1n);
show('sym lt', () => Symbol('a') < 1);
show('sym sym', () => Symbol('a') + Symbol('b'));
show('sym undefined', () => Symbol('a') + undefined);
show('wm key', () => new WeakMap().set(5, 1));
show('wm key str', () => new WeakMap().set('a', 1));
show('wm seed', () => new WeakMap([[5, 1]]));
show('ws', () => new WeakSet().add(5));
show('ws seed', () => new WeakSet([5]));
show('ws reg', () => new WeakSet().add(Symbol.for('q')));
show('wr', () => new WeakRef(5));
show('fr', () => new FinalizationRegistry(5));
const fr = new FinalizationRegistry(() => {});
const o = {};
show('fr target', () => fr.register(5));
show('fr same', () => fr.register(o, o));
show('fr token', () => fr.register(o, 1, 5));
show('fr unregister', () => fr.unregister(5));
show('promise 5', () => new Promise(5));
show('promise none', () => new Promise());
show('promise obj', () => new Promise({}));
show('promise str', () => new Promise('a'));
const s = new Set([1]);
show('union 5', () => s.union(5));
show('union undefined', () => s.union());
show('union arr', () => s.union([1]));
show('union neg', () => s.union({ size: -1 }));
show('union has', () => s.union({ size: 1 }));
show('union has 5', () => s.union({ size: 1, has: 5 }));
show('union keys', () => s.union({ size: 1, has() {} }));
show('union keys 5', () => s.union({ size: 1, has() {}, keys: 5 }));
show('union iterator', () => s.union({ size: 1, has() {}, keys: () => 5 }));
show('union next', () => s.union({ size: 1, has() {}, keys: () => ({ next: () => 5 }) }));
show('union next none', () => s.union({ size: 1, has() {}, keys: () => ({}) }));
show('superset return', () => s.isSupersetOf({ size: 1, has() {}, keys: () => ({ next: () => ({ value: 9 }), return: 5 }) }));
show('superset return 5', () => s.isSupersetOf({ size: 1, has() {}, keys: () => ({ next: () => ({ value: 9 }), return: () => 5 }) }));
show('subset 5', () => s.isSubsetOf(5));
show('disjoint size', () => s.isDisjointFrom({ size: 'x' }));
class P {
  #x = 1; #m() {} get #g() { return 1; } set #s(v) {} static #t = 1;
  static r(o) { return o.#x; } static w(o) { o.#x = 1; } static c(o) { return o.#m(); } static wm(o) { o.#m = 1; }
  static gs(o) { o.#g = 1; } static sg(o) { return o.#s; } static i(o) { return #x in o; } static st(o) { return o.#t; }
  static rg(o) { return o.#g; } static ws(o) { o.#s = 1; }
}
show('priv read', () => P.r({}));
show('priv write', () => P.w({}));
show('priv call', () => P.c({}));
show('priv write method', () => P.wm(new P()));
show('priv set getter', () => P.gs(new P()));
show('priv get setter', () => P.sg(new P()));
show('priv in', () => P.i(5));
show('priv static', () => P.st({}));
show('priv read 5', () => P.r(5));
show('priv read undefined', () => P.r(undefined));
show('priv write null', () => P.w(null));
show('priv get accessor', () => P.rg({}));
show('priv set accessor', () => P.ws({}));
class B { constructor(o) { return o; } }
class T extends B { #y = 1; }
show('priv twice', () => { const q = {}; new T(q); new T(q); });
show('extends 5', () => class extends 5 {});
show('extends undefined', () => class extends undefined {});
show('extends str', () => class extends 'abc' {});
show('extends obj', () => class extends ({}) {});
show('extends arr', () => class extends [] {});
show('extends arrow', () => class extends (() => 1) {});
show('extends proto', () => { function F() {} F.prototype = 5; return class extends F {}; });
show('extends proto undefined', () => { function F() {} F.prototype = undefined; return class extends F {}; });
show('extends gen', () => { function* F() {} return class extends F {}; });
show('extends date', () => class extends new Date(0) {});
show('extends sym', () => class extends Symbol('s') {});
show('derived return', () => { class A {} class D extends A { constructor() { super(); return 5; } } new D(); });
show('derived no super', () => { class A {} class D extends A { constructor() {} } new D(); });
show('super twice', () => { class A {} class D extends A { constructor() { super(); super(); } } new D(); });
show('regexp exec', () => { const r = /a/; r.exec = () => 5; r.test('a'); });
show('lastIndex frozen', () => { const r = /a/g; Object.freeze(r); r.test('a'); });
show('species', () => { class A extends Array { static get [Symbol.species]() { return 5; } } new A(1).map((x) => x); });
show('species ctor', () => { const a = [1]; a.constructor = 5; a.map((x) => x); });
show('reduce', () => [].reduce((a) => a));
show('reduceRight', () => [].reduceRight((a) => a));
show('ta reduce', () => new Uint8Array(0).reduce((a) => a));
show('map 5', () => [1].map(5));
show('ta map 5', () => new Uint8Array(1).map(5));
show('ta find', () => new Uint8Array(1).find({}));
show('forEach Map', () => new Map().forEach(5));
show('forEach usp', () => new URLSearchParams().forEach(5));
show('from map', () => Array.from([1], 5));
show('ta from map', () => Uint8Array.from([1], 5));
show('flatMap', () => [1].flatMap(5));
show('sort 5', () => [1].sort(5));
show('ta sort 5', () => new Uint8Array(1).sort(5));
show('replaceAll', () => 'a'.replaceAll(/a/, ''));
show('matchAll', () => 'a'.matchAll(/a/));
show('startsWith', () => 'a'.startsWith(/a/));
show('Symbol new', () => new Symbol());
show('BigInt new', () => new BigInt(1));
show('keyFor', () => Symbol.keyFor('a'));
show('Symbol desc', () => Symbol(Symbol('a')));
show('Symbol.for', () => Symbol.for(Symbol('a')));
show('groupBy null', () => Object.groupBy(null, () => 1));
show('groupBy cb', () => Object.groupBy([1], 5));
show('Map.groupBy null', () => Map.groupBy(null, () => 1));
show('Map.groupBy cb', () => Map.groupBy([1], 5));
show('groupBy 5', () => Object.groupBy(5, () => 1));
show('from null', () => Array.from(null));
show('from undefined', () => Array.from());
show('fromEntries undefined', () => Object.fromEntries());
show('fromEntries 5', () => Object.fromEntries(5));
show('new Map 5', () => new Map(5));
show('new Map [5]', () => new Map([5]));
show('new Set 5', () => new Set(5));
show('new WeakSet 5', () => new WeakSet(5));
show('Map set replaced', () => { const old = Map.prototype.set; Map.prototype.set = 5; try { new Map([[1, 2]]); } finally { Map.prototype.set = old; } });
show('setPrototypeOf u', () => Object.setPrototypeOf(undefined, null));
show('setPrototypeOf v', () => Object.setPrototypeOf({}, 5));
show('setPrototypeOf none', () => Object.setPrototypeOf({}));
show('getPrototypeOf', () => Object.getPrototypeOf(null));
show('create', () => Object.create(5));
show('create none', () => Object.create());
show('isPrototypeOf', () => Object.prototype.isPrototypeOf.call(null, {}));
show('assign', () => Object.assign(null));
show('entries', () => Object.entries(null));
show('gopds', () => Object.getOwnPropertyDescriptors(null));
show('gopn', () => Object.getOwnPropertyNames(null));
show('gops', () => Object.getOwnPropertySymbols(undefined));
show('hasOwn', () => Object.hasOwn(null, 'a'));
show('proto get', () => Object.getOwnPropertyDescriptor(Object.prototype, '__proto__').get.call(null));
show('proto set', () => Object.getOwnPropertyDescriptor(Object.prototype, '__proto__').set.call(undefined, {}));
const { proxy, revoke } = Proxy.revocable(function () {}, {});
revoke();
const revoked = {
  get: () => proxy.a, set: () => { proxy.a = 1; }, has: () => 'a' in proxy, del: () => delete proxy.a, call: () => proxy(), new: () => new proxy(),
  keys: () => Object.keys(proxy), proto: () => Object.getPrototypeOf(proxy), setProto: () => Object.setPrototypeOf(proxy, null),
  define: () => Object.defineProperty(proxy, 'a', {}), gopd: () => Object.getOwnPropertyDescriptor(proxy, 'a'), ext: () => Object.isExtensible(proxy),
  prevent: () => Object.preventExtensions(proxy), isArray: () => Array.isArray(proxy), str: () => `${proxy}`, instance: () => proxy instanceof Object,
  spread: () => ({ ...proxy }), typeof: () => typeof proxy, json: () => JSON.stringify({ proxy }), iterate: () => [...proxy],
};
for (const [n, f] of Object.entries(revoked)) show('revoked ' + n, f);
const traps = [
  ['get', { get: 5 }, (p) => p.a], ['set', { set: 5 }, (p) => { p.a = 1; }], ['has', { has: 5 }, (p) => 'a' in p],
  ['ownKeys', { ownKeys: 5 }, (p) => Object.keys(p)], ['ownKeys 5', { ownKeys: () => 5 }, (p) => Object.keys(p)],
  ['ownKeys [5]', { ownKeys: () => [5] }, (p) => Object.keys(p)], ['ownKeys dup', { ownKeys: () => ['a', 'a'] }, (p) => Object.keys(p)],
  ['getPrototypeOf', { getPrototypeOf: () => 5 }, (p) => Object.getPrototypeOf(p)],
  ['gopd', { getOwnPropertyDescriptor: () => 5 }, (p) => Object.getOwnPropertyDescriptor(p, 'a')],
  ['apply', { apply: 5 }, (p) => p()], ['construct', { construct: () => 5 }, (p) => new p()],
  ['preventExtensions', { preventExtensions: () => false }, (p) => Object.preventExtensions(p)],
  ['defineProperty', { defineProperty: () => false }, (p) => Object.defineProperty(p, 'a', {})],
  ['isExtensible', { isExtensible: () => false }, (p) => Object.isExtensible(p)],
  ['setPrototypeOf', { setPrototypeOf: () => false }, (p) => Object.setPrototypeOf(p, null)],
];
for (const [n, h, f] of traps) show('trap ' + n, () => f(new Proxy(function () {}, h)));
