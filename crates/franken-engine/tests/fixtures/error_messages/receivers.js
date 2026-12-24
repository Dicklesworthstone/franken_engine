// Every built-in method and getter on `{}`.
const owners = { Map, Set, WeakMap, WeakSet, WeakRef, FinalizationRegistry, Date, RegExp, Promise, ArrayBuffer, DataView, TypedArray: Object.getPrototypeOf(Uint8Array), Number, String, Boolean, Symbol, BigInt, Function, Error, Object, Array };
const protos = [];
for (const [name, c] of Object.entries(owners)) protos.push([name, c.prototype]);
const g = (function* () {})();
const it = (v) => Object.getPrototypeOf(v);
protos.push(['Generator', it(it(g))], ['AsyncGenerator', it(it((async function* () {})()))], ['ArrayIterator', it([][Symbol.iterator]())], ['MapIterator', it(new Map().entries())], ['SetIterator', it(new Set().values())], ['StringIterator', it(''[Symbol.iterator]())], ['Iterator', it(it([][Symbol.iterator]()))]);
const receivers = [['{}', {}]];
const skip = new Set(['constructor', '__proto__', '__defineGetter__', '__defineSetter__', '__lookupGetter__', '__lookupSetter__']);
for (const [owner, proto] of protos) {
  for (const key of Reflect.ownKeys(proto)) {
    if (skip.has(key)) continue;
    const d = Object.getOwnPropertyDescriptor(proto, key);
    for (const kind of ['value', 'get']) {
      const f = d[kind];
      if (typeof f !== 'function') continue;
      const seen = new Map();
      for (const [label, receiver] of receivers) {
        let text = 'ok';
        try {
          const r = Reflect.apply(f, receiver, owner === 'Array' || owner === 'Iterator' ? [(v) => v, 0] : [1, 2]);
          if (r && typeof r.then === 'function') { r.then(() => {}, (e) => { text = 'rejects ' + e.name + ': ' + e.message; }); }
        } catch (e) { text = `${e.name}: ${e.message}`.split('\n')[0]; }
        console.log(`${owner}.${String(key)} ${kind} ${label} | ${text}`);
      }
    }
  }
}
