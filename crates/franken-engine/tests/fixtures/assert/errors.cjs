// How a failed assertion looks from outside: printed, its stack, its fields,
// and what the module exports. Frames inside Node are dropped, with the comma
// that follows the last of them when the error is a property.
const assert = require('assert');
const { inspect } = require('util');
const out = [];
const clean = (text) => String(text).split('\n').filter((line) => !/^\s+at .*(node:|native)/.test(line))
  .map((line) => line.replace(/ \{$/, '').replace(/^(\s+at .*),$/, '$1').replace(/\(?(?:file:\/\/)?[^\s()]*errors\.cjs:(\d+):(\d+)\)?/, '<$1:$2>').replace('Object.<anonymous>', '<anonymous>')).join('\n');
const show = (name, value) => out.push(`${name} => ${JSON.stringify(value)}`);
function failed(run) { try { run(); } catch (error) { return error; } return undefined; }
function caller() { assert.strictEqual(1, 2); }
function viaOk() { assert(false, 'given'); }
function viaThrows() { assert.throws(() => {}); }
const cases = {
  strictEqual: failed(caller), ok: failed(viaOk), throws: failed(viaThrows), fail: failed(function f() { assert.fail('x'); }),
  deep: failed(function g() { assert.deepStrictEqual({ a: { b: { c: 1 } } }, { a: { b: { c: 2 } } }); }),
  text: failed(function h() { assert.strictEqual('a\n'.repeat(20), 'b\n'.repeat(20)); }),
  longText: failed(function i() { assert.strictEqual('a'.repeat(600), 'b'); }),
  matcher: failed(function j() { assert.throws(function thrower() { throw new Error('one'); }, { message: 'two' }); }),
  match: failed(function k() { assert.match('abc', /x/); }),
  method: failed(function l() { new assert.Assert().equal(1, 2); }),
  strict: failed(function m() { assert.strict.equal(1, 2); }),
};
for (const [name, error] of Object.entries(cases)) {
  show(`${name} stack`, clean(error.stack));
  show(`${name} printed`, clean(inspect(error)));
  show(`${name} inside`, clean(inspect({ error })));
  show(`${name} names`, Object.getOwnPropertyNames(error));
  show(`${name} keys`, Object.keys(error));
  show(`${name} text`, String(error));
}
function deeper() { throw new Error('from below'); }
function original() { try { deeper(); } catch (error) { return error; } return undefined; }
show('ifError', clean(failed(function n() { assert.ifError(original()); }).stack));
show('ifError here', clean(failed(function o() { const e = new Error('same'); assert.ifError(e); }).stack));
show('ifError text', clean(failed(function p() { assert.ifError('text'); }).stack));
show('ifError no message', clean(failed(function q() { assert.ifError({ message: '', stack: 'no frames' }); }).stack));
show('ifError diff', failed(() => new assert.Assert({ diff: 'full' }).ifError(1)).diff);
const own = new assert.AssertionError({ actual: 1, expected: 2, operator: 'mine', message: 'm', stackStartFn: caller });
show('own', [own.name, own.message, own.generatedMessage, own.diff, own.toString()]);
const reads = [];
const options = new Proxy({ actual: 1, expected: 2, operator: 'x' }, { get(target, key) { reads.push(String(key)); return target[key]; } });
new assert.AssertionError(options);
show('option order', reads);
const detailed = new assert.AssertionError({ message: 'd', details: [{ message: 'm', actual: 1, expected: 2, operator: 'o', stack: { stack: 's' } }] });
show('details', Object.entries(detailed).map(([key, value]) => [key, inspect(value)]));
class Sub extends assert.AssertionError { constructor(m) { super({ message: m }); this.extra = 1; } }
show('subclass', clean(inspect(new Sub('sub'))));
const pair = failed(() => assert.deepStrictEqual(Object.assign(new Error('a', { cause: new Error('c') }), { code: 1 }), new Error('b')));
show('copies', [pair.actual instanceof Error, pair.actual.message, pair.actual.code, 'stack' in pair.actual, pair.actual.cause.message, inspect(pair.actual), inspect(pair.expected)]);
const keys = (object) => Object.keys(object).filter((key) => key !== 'CallTracker');
show('module keys', keys(assert));
show('strict keys', keys(assert.strict));
show('call tracker', 'CallTracker' in assert);
show('class keys', Object.getOwnPropertyNames(assert.Assert.prototype));
show('instance keys', Object.getOwnPropertyNames(new assert.Assert()));
show('loose keys', Object.getOwnPropertyNames(new assert.Assert({ strict: false })));
show('names', keys(assert).map((key) => [key, assert[key].name, assert[key].length]));
show('own name', [assert.name, assert.length, assert.strict.name, assert.strict.length]);
show('identity', [assert.ok === assert, assert.strict.ok === assert.ok, assert.strict.strict === assert.strict, assert.strict.equal === assert.strictEqual, assert.Assert === assert.strict.Assert,
  assert.Assert.prototype.ok === assert.ok, assert.Assert.prototype.equal === assert.equal, new assert.Assert().equal === assert.strictEqual, require('assert/strict') === assert.strict]);
show('prototype', [Object.getPrototypeOf(assert.AssertionError) === Error, assert.AssertionError.length, assert.AssertionError.name]);
show('class', inspect(assert.AssertionError));
console.log(out.join('\n'));
