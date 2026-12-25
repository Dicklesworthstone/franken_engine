// Every message of a failed assertion, for comparison with Node: one JSON line
// per row with the error's name, code, operator, generatedMessage and message.
// Without stack lines, which name Node's own files.
Error.stackTraceLimit = 0;
const assert = require('assert');
const { inspect } = require('util');
const rows = [];
const pending = [];
function shape(error) {
  if (error === null || typeof error !== 'object') return ['threw', String(error)];
  return [error.name, error.code, error.operator, error.generatedMessage, error.message];
}
function row(name, run) {
  const index = rows.push([name, 'passed']) - 1;
  try {
    const result = run();
    if (result && typeof result.then === 'function') {
      pending.push(result.then(() => {}, (error) => { rows[index] = [name, ...shape(error)]; }));
    }
  } catch (error) {
    rows[index] = [name, ...shape(error)];
  }
}
const long = (count, change) => Array.from({ length: count }, (_, i) => i === change ? 'changed' : i);
const values = {
  numbers: [1, 2], zeros: [0, -0], nan: [NaN, 0], strings: ['a', 'b'], longer: ['abcdefghijkl', 'abcdefghijkm'],
  words: ['the quick brown fox', 'the quick brown cat'], far: ['x'.repeat(50), 'x'.repeat(49) + 'y'],
  lines: ['one\ntwo\nthree', 'one\n2\nthree'], mixed: [1, '1'], nothing: [null, undefined],
  objects: [{ a: 1, b: { c: 2 } }, { a: 1, b: { c: 3 } }], missing: [{ a: 1 }, { a: 1, b: 2 }], more: [{ a: 1, b: 2 }, { a: 1 }],
  same: [{ a: 1 }, { a: 1 }], empty: [{}, {}], emptyArray: [[], {}], arrays: [[1, 2, 3], [1, 2, 4]], nested: [[[1]], [[2]]],
  longArrays: [long(60, 30), long(60, -1)], longSame: [long(60, -1), long(60, -1)], huge: [long(300, 150), long(300, -1)],
  functions: [function one() {}, function two() {}], classes: [class A {}, class B {}],
  instances: [new (class A { x = 1; })(), new (class B { x = 1; })()],
  maps: [new Map([[1, { a: 1 }]]), new Map([[1, { a: 2 }]])], sets: [new Set([1, 2]), new Set([1, 3])],
  dates: [new Date(0), new Date(1)], regexps: [/a/g, /a/i], errors: [new Error('one'), new Error('two')],
  causes: [new Error('one', { cause: new Error('x') }), new Error('one', { cause: new Error('y') })],
  buffers: [Buffer.from('ab'), Buffer.from('ac')], typed: [new Uint8Array([1, 2]), new Uint8Array([1, 3])],
  symbols: [Symbol('a'), Symbol('b')], symbolKeys: [{ [Symbol('k')]: 1 }, { [Symbol('k')]: 1 }], bigints: [1n, 2n],
  getters: [{ get a() { return 1; } }, { get a() { return 2; } }], accents: ['é', 'e\u0301'], quotes: ["it's", 'it"s'],
  text: ['a'.repeat(600), 'b'.repeat(600)], wide: [{ list: 'x'.repeat(90) }, { list: 'y'.repeat(90) }],
  boxed: [Object(1), Object(2)], nulls: [Object.create(null), {}], circular: [(() => { const o = { n: 1 }; o.o = o; return o; })(), (() => { const o = { n: 2 }; o.o = o; return o; })()],
  order: [{ b: 1, a: 2 }, { a: 2, b: 3 }], holes: [[1, , 3], [1, undefined, 3]], keyed: [Object.assign([1], { k: 1 }), [1]],
  control: ['\u0001', '\t'], escaped: ['a\nb', 'a\\nb'], primitives: [true, false], proxy: [new Proxy({ a: 1 }, {}), { a: 2 }],
};
const methods = ['equal', 'notEqual', 'deepEqual', 'notDeepEqual', 'deepStrictEqual', 'notDeepStrictEqual', 'strictEqual', 'notStrictEqual', 'partialDeepStrictEqual'];
for (const [name, [left, right]] of Object.entries(values)) {
  for (const method of methods) {
    row(`${method} ${name}`, () => assert[method](left, right));
    if (method.startsWith('not')) row(`${method} ${name} itself`, () => assert[method](left, left));
  }
  row(`strictEqual ${name} message`, () => assert.strictEqual(left, right, 'my message'));
}
const full = new assert.Assert({ diff: 'full' }), loose = new assert.Assert({ strict: false }), plain = new assert.Assert();
row('full diff', () => full.deepStrictEqual(long(60, 30), long(60, -1)));
row('full same', () => full.strictEqual(long(60, -1), long(60, -1)));
row('full not', () => full.notDeepStrictEqual(long(60, -1), long(60, -1)));
row('full loose', () => new assert.Assert({ diff: 'full', strict: false }).deepEqual(long(300, 1), long(300, -1)));
row('loose instance', () => loose.equal(1, '2'));
row('loose passes', () => loose.equal(1, '1'));
row('strict instance', () => plain.equal(1, '1'));
row('without new', () => assert.Assert());
row('wrong diff', () => new assert.Assert({ diff: 'wide' }));
row('skip prototype', () => new assert.Assert({ skipPrototype: true }).deepStrictEqual(Object.create(null), {}));
row('strict skip', () => new assert.Assert().deepStrictEqual(Object.create(null), {}));
row('detached', () => { const { strictEqual } = full; strictEqual(long(60, -1), long(60, -1)); });
row('missing one', () => assert.equal(1));
row('missing both', () => assert.deepStrictEqual());
row('missing partial', () => assert.partialDeepStrictEqual({}));
row('fail', () => assert.fail());
row('fail undefined', () => assert.fail(undefined));
row('fail null', () => assert.fail(null));
row('fail text', () => assert.fail('boom'));
row('fail error', () => assert.fail(new TypeError('own')));
row('fail number', () => assert.fail(7));
row('fail object', () => assert.fail({ a: 1 }));
const messages = {
  undefined: [undefined], null: [null], empty: [''], text: ['text'], number: [5], object: [{ a: 1 }], error: [new RangeError('own')],
  format: ['%s is %d', 'x', 5], rest: ['text', { a: 1 }], function: [(a, b) => `${inspect(a)}/${inspect(b)}`], silent: [() => 5],
  throwing: [() => { throw new Error('inner'); }], errorRest: [new Error('own'), 1], functionRest: [function named() {}, 1],
  arrowRest: [(() => () => {})(), 1], symbol: [Symbol('m')], false: [false], array: [['a', 'b']],
};
for (const [name, message] of Object.entries(messages)) {
  row(`message strictEqual ${name}`, () => assert.strictEqual(1, 2, ...message));
  row(`message equal ${name}`, () => assert.equal(1, 2, ...message));
  row(`message notEqual ${name}`, () => assert.notEqual(1, 1, ...message));
  row(`message deepStrictEqual ${name}`, () => assert.deepStrictEqual([1], [2], ...message));
  row(`message match ${name}`, () => assert.match('a', /b/, ...message));
  if (name !== 'undefined' && name !== 'null') row(`message ok ${name}`, () => assert.ok(0, ...message));
  row(`message throws ${name}`, () => assert.throws(() => {}, Error, ...message));
  row(`message throws object ${name}`, () => assert.throws(() => { throw new Error('x'); }, { message: 'y' }, ...message));
  row(`message throws class ${name}`, () => assert.throws(() => { throw new Error('x'); }, TypeError, ...message));
  row(`message doesNotThrow ${name}`, () => assert.doesNotThrow(() => { throw new Error('x'); }, Error, ...message));
}
row('match', () => assert.match('abc', /x/));
row('match long', () => assert.match('abc\n'.repeat(20), /x/));
row('match number', () => assert.match(5, /5/));
row('match no regexp', () => assert.match('a', 'a'));
row('match object', () => assert.match('a', {}));
row('doesNotMatch', () => assert.doesNotMatch('abc', /b/));
row('doesNotMatch undefined', () => assert.doesNotMatch(undefined, /b/));
class Own extends Error { constructor(m) { super(m); this.name = 'Own'; } }
class Other extends Error {}
const thrown = {
  error: new Error('bad'), typeError: Object.assign(new TypeError('bad type'), { code: 'E_X', info: { a: 1 } }), own: new Own('mine'),
  other: new Other('else'), text: 'plain', number: 5, null: null, undefined: undefined, object: { message: 'obj', a: 1 }, function: function f() {}, empty: new Error(''),
};
const matchers = {
  Error, TypeError, Own, regexp: /nothing/, arrow: () => false, named: function check() { return undefined; }, returnsObject: () => ({ a: 1 }),
  object: { message: 'x' }, regexpObject: { message: /bad/, code: 'E_Y' }, nestedObject: { info: { a: 2 } }, absent: { nope: 1 }, error: new Error('x'), empty: {}, class: class Foo {},
};
for (const [name, value] of Object.entries(thrown)) {
  for (const [matcher, expected] of Object.entries(matchers)) {
    row(`throws ${name} ${matcher}`, () => assert.throws(() => { throw value; }, expected));
    row(`rejects ${name} ${matcher}`, () => assert.rejects(Promise.reject(value), expected));
    row(`doesNotThrow ${name} ${matcher}`, () => assert.doesNotThrow(() => { throw value; }, expected));
  }
  row(`doesNotThrow ${name}`, () => assert.doesNotThrow(() => { throw value; }));
  row(`doesNotThrow ${name} message`, () => assert.doesNotThrow(() => { throw value; }, 'why'));
  row(`doesNotReject ${name}`, () => assert.doesNotReject(async () => { throw value; }, 'why'));
  row(`ifError ${name}`, () => assert.ifError(value));
  row(`throws ${name} same text`, () => assert.throws(() => { throw value; }, 'plain'));
  row(`throws ${name} same message`, () => assert.throws(() => { throw value; }, 'bad'));
}
for (const [matcher, expected] of Object.entries(matchers)) {
  row(`throws nothing ${matcher}`, () => assert.throws(() => {}, expected));
  row(`rejects nothing ${matcher}`, () => assert.rejects(Promise.resolve(), expected));
}
row('throws nothing', () => assert.throws(() => {}));
row('throws nothing text', () => assert.throws(() => {}, 'why'));
row('throws nothing class text', () => assert.throws(() => {}, TypeError, 'why'));
row('throws text and message', () => assert.throws(() => {}, 'a', 'b'));
row('throws number matcher', () => assert.throws(() => {}, 5));
row('throws no function', () => assert.throws('x'));
row('throws undefined', () => assert.throws());
row('throws object', () => assert.throws({}));
row('doesNotThrow no function', () => assert.doesNotThrow(null));
row('rejects number', () => assert.rejects(5));
row('rejects function returning', () => assert.rejects(() => 5));
row('rejects function returning nothing', () => assert.rejects(() => {}));
row('rejects long text', () => assert.rejects(() => 'x'.repeat(40)));
row('rejects instance', () => assert.rejects(() => new Map()));
row('rejects no name', () => assert.rejects(() => Object.create(null)));
row('rejects anonymous', () => assert.rejects(() => (() => () => {})()));
row('rejects thenable', () => assert.rejects({ then() {} }));
row('rejects sync throw', () => assert.rejects(() => { throw new Error('sync'); }, /sync/));
row('AssertionError options', () => { throw new assert.AssertionError(); });
row('AssertionError array', () => { throw new assert.AssertionError([]); });
row('AssertionError text', () => { throw new assert.AssertionError('x'); });
row('AssertionError null', () => { throw new assert.AssertionError(null); });
row('AssertionError bare', () => { throw new assert.AssertionError({}); });
row('AssertionError operator', () => { throw new assert.AssertionError({ actual: 1, expected: 2, operator: '<' }); });
row('AssertionError own', () => { throw new assert.AssertionError({ actual: { a: 1 }, expected: 2, operator: 'my operator' }); });
Promise.all(pending).then(() => { for (const entry of rows) console.log(JSON.stringify(entry)); });
