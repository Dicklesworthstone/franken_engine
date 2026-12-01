#!/usr/bin/env node
'use strict';

// Reference-only: run the exact JavaScript fixtures embedded in the native
// integration tests. Node success is not a FrankenEngine execution result.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

async function protocolCases() {
  // This mode executes the production JavaScript stream algorithms with Node
  // intrinsics. It does not execute the native loader, interpreter, GC or IFC.
  const vm = require('node:vm');
  const filename = path.resolve(__dirname, '../crates/franken-engine/src/lowering_pipeline/web_stream_module.js');
  const factory = new vm.Script(fs.readFileSync(filename, 'utf8'), {filename});
  const deadline = setTimeout(() => { throw new Error('Fetch stream protocol did not complete'); }, 15_000);
  let passed = 0;
  const tests = [];
  function test(name, body) { tests.push([name, body]); }
  function consume(op, stream) {
    const owner = {}, target = {};
    return new Promise((resolve, reject) => {
      try {
        const result = op('consume', stream, (actualOwner, method, actualTarget, success, value) => {
          try {
            assert.equal(actualOwner, owner);
            assert.equal(method, 'bytes');
            assert.equal(actualTarget, target);
            resolve({success, value});
          } catch (error) { reject(error); }
        }, owner, 'bytes', target);
        assert.equal(result, undefined);
      } catch (error) { reject(error); }
    });
  }
  test('create and consume retain ownership', async (web, op) => {
    for (const expected of [[], [1, 2, 255]]) {
      const stream = op('create', new Uint8Array(expected));
      assert.equal(op('state', stream), 0);
      const completion = consume(op, stream);
      assert.equal(op('state', stream) & 3, 3);
      const result = await completion;
      assert.equal(result.success, true);
      assert.deepEqual([...result.value], expected);
      assert.equal(op('state', stream), 11);
    }
    const used = op('create', new Uint8Array(), true);
    assert.equal(op('state', used), 11);
    assert.equal((await consume(op, used)).success, false);
  });
  test('BYOB offsets and final partial min', async (web, op) => {
    const stream = op('create', new Uint8Array([1, 2, 3, 4, 5]));
    const reader = stream.getReader({mode: 'byob'}), backing = new ArrayBuffer(10);
    const first = await reader.read(new Uint8Array(backing, 3, 4), {min: 3});
    assert.equal(backing.byteLength, 0);
    assert.equal(first.value.byteOffset, 3);
    assert.deepEqual([...first.value], [1, 2, 3, 4]);
    const last = await reader.read(new Uint8Array(4), {min: 3});
    // Closing commits a partial, element-aligned BYOB descriptor with done
    // true, even when its final view is nonempty (Streams 4.9.5).
    assert.equal(last.done, true);
    assert.deepEqual([...last.value], [5]);
    const end = await reader.read(new Uint8Array(4));
    assert.equal(end.done, true);
    assert.equal(end.value.byteLength, 0);
    reader.releaseLock();
    assert.equal(op('state', stream), 10);
  });
  test('large payload drains multiple bounded chunks', async (web, op) => {
    const expected = new Uint8Array(131079);
    for (let i = 0; i < expected.length; i++) expected[i] = i % 251;
    const stream = op('create', new Uint8Array(expected)), reader = stream.getReader();
    const chunks = [];
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      assert.ok(item.value.byteLength > 0 && item.value.byteLength <= 65536);
      chunks.push(item.value);
    }
    assert.equal(chunks.length, 3);
    assert.deepEqual(Buffer.concat(chunks), Buffer.from(expected));
  });
  test('producer reuse is snapped at chunk delivery', async (web, op) => {
    const bytes = new Uint8Array([7, 8]);
    let count = 0;
    const stream = new web.ReadableStream({pull(controller) {
      if (count++ === 0) { controller.enqueue(bytes); bytes[0] = 99; }
      else controller.close();
    }}, {highWaterMark: 0});
    const result = await consume(op, stream);
    assert.equal(result.success, true);
    assert.deepEqual([...result.value], [7, 8]);
  });
  test('chunk authentication and exact failure identity', async (web, op) => {
    for (const chunk of ['bytes', new Uint8ClampedArray([1]), new DataView(new ArrayBuffer(1)),
        {[Symbol.toStringTag]: 'Uint8Array', buffer: new ArrayBuffer(1)}]) {
      const stream = new web.ReadableStream({start(controller) { controller.enqueue(chunk); controller.close(); }});
      const result = await consume(op, stream);
      assert.equal(result.success, false);
      assert.ok(result.value instanceof TypeError);
      assert.equal(op('state', stream) & 3, 3);
    }
    const reason = {exact: true};
    const stream = new web.ReadableStream({start(controller) { controller.error(reason); }});
    const failure = await consume(op, stream);
    assert.equal(failure.success, false);
    assert.equal(failure.value, reason);
    const shared = new Uint8Array(new SharedArrayBuffer(3)); shared.set([4, 5, 6]);
    const sharedStream = new web.ReadableStream({start(controller) { controller.enqueue(shared); controller.close(); }});
    assert.deepEqual([...(await consume(op, sharedStream)).value], [4, 5, 6]);
  });
  test('tee isolates bytes and retains active branch on cancellation', async (web, op) => {
    const stream = op('create', new Uint8Array([1, 2, 3]));
    const [left, right] = op('tee', stream, structuredClone);
    assert.ok(op('state', stream) & 1);
    const reader = left.getReader(), first = await reader.read();
    first.value[0] = 99;
    assert.deepEqual([...(await consume(op, right)).value], [1, 2, 3]);
    assert.equal((await reader.read()).done, true);
    const [keep, cancel] = op('tee', op('create', new Uint8Array([8, 9])), structuredClone);
    let settled = false;
    const cancelled = cancel.cancel('one').then(() => { settled = true; });
    await Promise.resolve();
    assert.equal(settled, false);
    assert.deepEqual([...(await consume(op, keep)).value], [8, 9]);
    await cancelled;
    assert.equal(settled, true);
  });
  test('default stream tee clones second branch before publication', async (web, op) => {
    const stream = new web.ReadableStream({start(controller) { controller.enqueue(new Uint8Array([4, 5])); controller.close(); }});
    const [left, right] = op('tee', stream, structuredClone);
    const first = await left.getReader().read();
    first.value[0] = 99;
    assert.deepEqual([...(await consume(op, right)).value], [4, 5]);
  });
  test('transfer locks and disturbs source immediately', async (web, op) => {
    const stream = op('create', new Uint8Array([11, 12]));
    const proxy = op('transfer', stream);
    assert.equal(op('state', stream) & 3, 3);
    assert.equal(op('state', proxy) & 3, 0);
    assert.deepEqual([...(await consume(op, proxy)).value], [11, 12]);
  });
  test('private operations ignore public prototype poisons', async (web, op) => {
    let calls = 0;
    const poison = () => { calls++; throw new Error('public operation'); };
    web.ReadableStream.prototype.tee = poison;
    web.ReadableStream.prototype.getReader = poison;
    web.ReadableStreamDefaultReader.prototype.read = poison;
    const [first, second] = op('tee', op('create', new Uint8Array([21, 22])), structuredClone);
    const results = await Promise.all([consume(op, first), consume(op, second)]);
    for (const result of results) assert.deepEqual([...result.value], [21, 22]);
    assert.equal(calls, 0);
  });
  test('private error rejects pending read with exact reason once', async (web, op) => {
    const stream = new web.ReadableStream({}, {highWaterMark: 0});
    let calls = 0, synchronous = true;
    const reason = {abort: true};
    const completion = new Promise((resolve, reject) => {
      op('consume', stream, (owner, method, target, success, value) => {
        try {
          calls++;
          assert.equal(synchronous, false);
          assert.equal(success, false);
          assert.equal(value, reason);
          resolve();
        } catch (error) { reject(error); }
      }, null, 'text', null);
    });
    op('error', stream, reason);
    synchronous = false;
    await completion;
    op('error', stream, {ignored: true});
    await Promise.resolve();
    assert.equal(calls, 1);
  });
  try {
    for (const [name, body] of tests) {
      const web = factory.runInThisContext();
      const op = web['\0franken-engine/fetch-body-stream'];
      assert.equal(typeof op, 'function');
      await body(web, op);
      passed++;
      console.log('PASS production JS protocol ' + name);
    }
  } finally { clearTimeout(deadline); }
  console.log(passed + '/' + tests.length + ' production Fetch stream JS protocol cases passed under Node ' + process.version +
    '; native interpreter/GC/IFC integration is not exercised by this mode.');
}

if (process.argv.includes('--protocol')) {
  protocolCases().catch(error => { console.error(error); process.exitCode = 1; });
} else {
const source = fs.readFileSync(
  path.resolve(__dirname, '../crates/franken-engine/tests/fetch_stream_bodies.rs'), 'utf8');
const fixtures = new Map();
for (const match of source.matchAll(/\bconst\s+([A-Z_]+):\s*&str\s*=\s*r#"([\s\S]*?)"#;/g)) {
  fixtures.set(match[1], match[2]);
}
const helpers = fixtures.get('HELPERS');
assert.ok(helpers, 'native helpers must exist');
const cases = [
  ['BODY_IDENTITY', 'body identity and null distinction'],
  ['LOCK_AND_RELEASE', 'lock release and consumption ownership'],
  ['READ_AND_CANCEL', 'read and cancel share disturbance'],
  ['BYOB_READS', 'body byte streams support BYOB'],
  ['CLONE_TEE', 'clone uses independent tee branches'],
  ['CLONE_CANCELLATION', 'clone cancellation preserves live branch'],
  ['REQUEST_TRANSFER', 'Request inheritance transfers stream ownership'],
  ['BODY_CONVERSIONS', 'native body conversions consume streams'],
  ['LOCAL_FETCH_STREAMS', 'local Fetch responses expose byte streams'],
  ['STREAM_CONSUMERS', 'Fetch interoperates with stream consumers'],
];
let passed = 0;
for (const [name, expected] of cases) {
  assert.ok(fixtures.has(name), name + ' native fixture must exist');
  const result = spawnSync(process.execPath, ['--input-type=commonjs'], {
    input: helpers + '\n' + fixtures.get(name),
    encoding: 'utf8',
    timeout: 15_000,
    maxBuffer: 1024 * 1024,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, name + ' failed:\n' + result.stderr);
  assert.equal(result.stdout.trimEnd(), expected, name + ' observations differ');
  passed++;
  console.log('PASS reference ' + name);
}
console.log(passed + '/' + cases.length + ' Node ' + process.version +
  ' Fetch stream reference cases passed; native Rust tests are a separate validation step.');
}
