const assert = require('assert');
const fails = (fn) => { try { fn(); return 'passed'; } catch (e) { return e.message; } };
const o = { a: assert, f() { return 0; } };
const rows = [
  () => assert(0),
  () => assert.ok(1 === 2),
  () => assert.ok(typeof 1 === 'string' && [1, 2].length > 5),
  () => assert(o.f(), undefined),
  () => assert.equal(1, 2),
  () => assert.ok(
    o.f()
  ),
  () => o.a.ok(null == 1),
  () => (0, assert.ok)(false),
  () => assert['ok'](''),
  () => assert.ok.call(null, 0),
  () => assert.ok(...[0]),
  () => assert.strict(0 /* c */),
  () => { const { ok } = assert; ok(!1); },
  () => { assert(false), 5; },
  () => assert.ok("a\tb" === 'x'),
  () => { if (true) assert((() => { return 0; })()); },
  () => assert(`${1}` === `(`),
  () => assert(/\)/.test('x')),
  () => assert(NaN), () => assert(0) || assert(1),
  () => [0].forEach(assert),
  () => assert(0, null),
];
for (const f of rows) console.log(JSON.stringify(fails(f)));
