'use strict';
// Execute the shipped JavaScript facade with Node's next-tick queue and compare
// it to the live Node util module in fresh processes. This does not prove native
// engine scheduling, capability checks, IFC, GC or memory accounting; the Rust
// util_module_bd_9vouw_109 target exercises those runtime entry points.
// Run: node --test scripts/tests/util_callbackify.cjs
// A prior factory may be selected with FRANKEN_UTIL_SOURCE for a red control.
const assert = require('node:assert/strict');
const { utilFactorySource } = require('../util_factory_source.cjs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const source = utilFactorySource(process.env.FRANKEN_UTIL_SOURCE || path.resolve(__dirname,
  '../../crates/franken-engine/src/lowering_pipeline/util_module.js'));
const candidate = 'const util = ((__franken_util_callbackify_next_tick) => ' +
  source + ')(process.nextTick);\n';
const reference = 'const util = require("node:util");\n';

function run(setup, program) {
  const result = spawnSync(process.execPath, ['-e', setup + program], {
    encoding: 'utf8', timeout: 10000, maxBuffer: 65536,
  });
  assert.ifError(result.error);
  assert.equal(result.signal, null, 'child must finish without a signal');
  return result;
}

function compare(program, expected, throws = false) {
  const oracle = run(reference, program);
  const actual = run(candidate, program);
  assert.equal(oracle.stdout, expected, 'live Node must satisfy the independent expectation');
  assert.equal(actual.stdout, oracle.stdout, 'production facade must match live Node output');
  assert.equal(actual.status, oracle.status, 'normal/uncaught completion must match');
  if (throws) {
    assert.notEqual(oracle.status, 0);
    assert.match(oracle.stderr, /callback escaped/);
    assert.match(actual.stderr, /callback escaped/);
  } else {
    assert.equal(oracle.status, 0, oracle.stderr);
    assert.equal(actual.stderr, '', 'successful callbacks must not create unhandled rejections');
  }
}

test('JavaScript facade: callbackify runs after all pending Promise jobs', () => {
  compare(`
    const receiver = { value: 40 };
    function load(delta) {
      console.log('original', this === receiver, delta);
      return Promise.resolve(this.value + delta);
    }
    const wrapped = util.callbackify(load);
    const result = wrapped.call(receiver, 2, function (error, value) {
      console.log('callback', this === receiver, error, value, arguments.length);
    });
    console.log('returned', result === undefined, wrapped.length, wrapped.name);
    util.callbackify(() => Promise.reject(false))(function (error) {
      console.log('reject', error.code, error.reason, arguments.length);
    });
    Promise.resolve().then(() => {
      console.log('micro1');
      Promise.resolve().then(() => console.log('micro2'));
    });
    console.log('sync');
  `, 'original true 2\nreturned true 2 loadCallbackified\nsync\nmicro1\nmicro2\n' +
    'callback true null 42 2\nreject ERR_FALSY_VALUE_REJECTION false 1\n');
});

test('JavaScript facade: validation stays synchronous and thenables defer callbacks', () => {
  compare(`
    let invoked = 0;
    const wrapped = util.callbackify(function task() {
      invoked++;
      return { then(resolve) { resolve(3); } };
    });
    try { wrapped(null); }
    catch (error) { console.log('invalid', error.code, invoked); }
    wrapped((error, value) => console.log('thenable', error, value));
    const token = {};
    try { util.callbackify(() => { throw token; })(() => {}); }
    catch (error) { const same = error === token; console.log('original throw', same); }
    try { util.callbackify(() => 1)(() => {}); }
    catch (error) { console.log('not thenable', error instanceof TypeError); }
    console.log('after', invoked);
    Promise.resolve().then(() => console.log('promise'));
  `, 'invalid ERR_INVALID_ARG_TYPE 0\noriginal throw true\nnot thenable true\nafter 1\n' +
    'thenable null 3\npromise\n');
});

test('JavaScript facade: callback exceptions escape the tick, outside caller catch', () => {
  compare(`
    const wrapped = util.callbackify(() => ({ then(resolve) { resolve(1); } }));
    try {
      wrapped(() => { throw 'callback escaped'; });
      console.log('returned');
    } catch (error) { console.log('caught callback synchronously'); }
    Promise.resolve().then(() => console.log('later promise'));
  `, 'returned\n', true);
});

test('JavaScript facade: callback.bind is not observed when binding the receiver', () => {
  compare(`
    const receiver = { id: 3 };
    let reads = 0;
    function callback(error, value) {
      console.log('callback', this === receiver, error, value);
    }
    Object.defineProperty(callback, 'bind', { get() {
      reads++;
      throw new Error('callback.bind getter must not run');
    } });
    util.callbackify(() => Promise.resolve(7)).call(receiver, callback);
    console.log('queued', reads);
  `, 'queued 0\ncallback true null 7\n');
});
