const util = require('util');
class F extends Promise {}
class G extends F { constructor(f) { super(f); this.tag = 1; } }
const p = Promise.resolve(1);
p.cancel = 'x';
const n = Promise.resolve(2);
Object.setPrototypeOf(n, null);
const r = Promise.reject(new F(() => {}));
r.catch(() => {});
const t = Promise.resolve(3);
Object.defineProperty(t, 'hid', { value: 1 });
const own = Promise.resolve(4);
Object.defineProperty(own, Symbol.toStringTag, { value: 'Mine' });
const c = Promise.resolve(5);
c.me = c;
for (const [name, value, options] of [['sub', F.resolve(1)], ['sub sub', new G(() => {})], ['own property', p], ['no prototype', n],
  ['rejected with one', r], ['deep', [[[F.resolve(1)]]]], ['deep plain', [[[Promise.resolve(1)]]]], ['hidden', t, { showHidden: true }],
  ['tag', own], ['circle', c], ['async function', (async () => 7)()], ['colors', Promise.resolve('a'), { colors: true }],
  ['pending colors', new Promise(() => {}), { colors: true }], ['rejected colors', r, { colors: true }],
  ['held', new F((done) => done({ a: { b: { c: 1 } } }))]]) {
  let text;
  try { text = util.inspect(value, options); } catch (e) { text = 'throws ' + e.message; }
  console.log(name + ' => ' + text.replace(/\n/g, '\\n'));
}
console.log(F.resolve(1), p);
