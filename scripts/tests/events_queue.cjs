'use strict';
// Execute the actual engine-owned events prelude with Node transport adapters.
// This validates its JavaScript, NOT the Rust VM, IFC, or native memory meter.
// Run: node scripts/tests/events_queue.cjs
// Optional same-host comparison: node --expose-gc scripts/tests/events_queue.cjs --bench OLD_EVENTS_MODULE.js [--events 150000]
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { compileFunction } = require('node:vm');
const { performance } = require('node:perf_hooks');
const native = require('node:events');
const nativeOnce = native.once;
const { createEvents } = require('../events_factory_source.cjs');

function load(text) {
  class AdapterEmitter extends native.EventEmitter {}
  // Do not invoke inherited Node static setters while initializing the prelude.
  for (const [name, value] of [['defaultMaxListeners', 10], ['captureRejections', false]]) {
    Object.defineProperty(AdapterEmitter, name, { value, writable: true, configurable: true });
  }
  return createEvents(AdapterEmitter, { text, once: nativeOnce });
}
const candidate = load();
let checks = 0;
async function bounded(work) {
  let timer;
  try {
    return await Promise.race([work, new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error('event scenario did not settle')), 5000);
    })]);
  } finally { clearTimeout(timer); }
}
async function compare(name, scenario) {
  const expected = await bounded(Promise.resolve().then(() => scenario(native)));
  const actual = await bounded(Promise.resolve().then(() => scenario(candidate)));
  assert.deepEqual(actual, expected, name); checks++;
}
async function settle(promise) {
  try { return { ok: await promise }; }
  catch (error) { return { error: [error.name, error.code, error.message, error.cause] }; }
}
async function testPublicAPI() {
  for (const size of [0, 1, 2, 31, 32, 33, 63, 64, 65, 128, 129, 130, 256, 257, 258, 4097]) {
    for (const waiting of [false, true]) {
      await compare(`FIFO size=${size} waiting=${waiting}`, async E => {
        const e = new E, it = E.on(e, 'data', { close: ['end'] });
        const waits = [], token = { shared: true }, results = [];
        if (waiting) for (let i = 0; i < size; i++) waits.push(it.next());
        for (let i = 0; i < size; i++) e.emit('data', i, undefined, token);
        e.emit('end');
        for (let i = 0; i < size; i++) {
          const item = await (waiting ? waits[i] : it.next());
          assert.equal(item.value[2], token, 'payload identity');
          results.push([item.done, item.value[0], item.value[1]]);
        }
        return [results, await it.next(), e.eventNames()];
      });
    }
  }
  for (const buffered of [0, 1, 33, 65, 130, 257]) {
    for (const waiting of [0, 1, 33, 65]) {
      for (const terminal of ['close', 'return', 'error', 'abort', 'throw']) {
        await compare(`terminal ${terminal} buffered=${buffered} waiting=${waiting}`, async E => {
          const e = new E, controller = new AbortController;
          const it = E.on(e, 'data', { close: ['end'], signal: controller.signal });
          const promises = [];
          for (let i = 0; i < waiting; i++) promises.push(settle(it.next()));
          for (let i = 0; i < buffered; i++) e.emit('data', i);
          const error = new Error('terminal');
          if (terminal === 'close') e.emit('end');
          if (terminal === 'return') await it.return();
          if (terminal === 'error') e.emit('error', error);
          if (terminal === 'abort') controller.abort('cancel');
          if (terminal === 'throw') it.throw(error);
          const results = await Promise.all(promises);
          for (let i = 0; i < Math.max(0, buffered - waiting) + 2; i++) {
            results.push(await settle(it.next()));
          }
          return [results, e.eventNames(), native.getEventListeners(controller.signal, 'abort').length];
        });
      }
    }
  }
  // A synchronous refill must see the second high watermark before resume
  // returns. Check Node's missed transition as well as the bounded facade.
  for (const E of [native, candidate]) {
    const e = new E, calls = [], values = [];
    let resumed = false;
    e.pause = () => calls.push('pause');
    e.resume = () => {
      calls.push('resume');
      if (!resumed) {
        resumed = true;
        for (let i = 65; i < 130; i++) e.emit('data', i);
      }
    };
    const it = E.on(e, 'data', { highWaterMark: 32, lowWaterMark: 16 });
    for (let i = 0; i < 65; i++) e.emit('data', i);
    for (let i = 0; i < 130; i++) values.push((await it.next()).value[0]);
    await it.return();
    assert.deepEqual(values, Array.from({ length: 130 }, (_, i) => i));
    assert.deepEqual(calls, E === native ? ['pause', 'resume'] : ['pause', 'resume', 'pause', 'resume']);
    assert.deepEqual(e.eventNames(), []);
    checks++;
  }
  for (const E of [native, candidate]) {
    const e = new E, calls = [], failure = new Error('resume failed');
    e.pause = () => calls.push('pause');
    let attempts = 0;
    e.resume = () => {
      calls.push('resume');
      if (++attempts === 1) throw failure;
    };
    const it = E.on(e, 'data', { highWaterMark: 1, lowWaterMark: 2 });
    for (let i = 0; i < 3; i++) e.emit('data', i);
    const first = await it.next();
    let middle, readError, terminal;
    try { middle = await it.next(); } catch (error) { readError = error; }
    const last = await it.next();
    await it.return();
    try { await it.next(); } catch (error) { terminal = error; }
    assert.deepEqual(first, { value: [0], done: false });
    assert.deepEqual(last, { value: [2], done: false });
    if (E === native) {
      assert.equal(readError, failure);
      assert.equal(middle, undefined);
      assert.equal(terminal, undefined);
      assert.equal(attempts, 2);
      assert.deepEqual(calls, ['pause', 'resume', 'resume']);
    } else {
      assert.equal(readError, undefined);
      assert.deepEqual(middle, { value: [1], done: false });
      assert.equal(terminal, failure);
      assert.equal(attempts, 1);
      assert.deepEqual(calls, ['pause', 'resume']);
    }
    assert.deepEqual(await it.next(), { value: undefined, done: true });
    assert.deepEqual(e.eventNames(), []);
    checks++;
  }
  // Preserve the prelude's stronger native-aborted-state boundary: public
  // synthetic events cannot cancel, and stopped public events cannot hide it.
  const e = new candidate, controller = new AbortController;
  controller.signal.addEventListener('abort', event => event.stopImmediatePropagation());
  const it = candidate.on(e, 'data', { signal: controller.signal });
  controller.signal.dispatchEvent(new Event('abort'));
  e.emit('data', 7);
  assert.equal((await it.next()).value[0], 7);
  const waits = Array.from({ length: 65 }, () => settle(it.next()));
  controller.abort('real');
  const outcomes = await bounded(Promise.all(waits));
  assert.equal(outcomes[0].error[0], 'AbortError');
  assert.equal(outcomes[0].error[3], 'real');
  assert.ok(outcomes.slice(1).every(item => item.ok.done));
  assert.equal(e.listenerCount('data'), 0); checks++;
}
async function testBufferedReentry() {
  const e = new candidate, it = candidate.on(e, 'data', { close: ['end'] });
  const original = Object.setPrototypeOf;
  const unexpected = () => { throw new Error('inherited queue operation'); };
  // Only the synchronous emit loop runs with these hooks installed.
  try {
    Object.setPrototypeOf = unexpected;
    Object.defineProperty(Array.prototype, '127', { configurable: true, set: unexpected });
    for (let i = 0; i < 130; i++) e.emit('data', i);
  } finally {
    delete Array.prototype[127];
    Object.setPrototypeOf = original;
  }
  for (let i = 0; i < 127; i++) assert.deepEqual((await it.next()).value, [i]);
  // Promise resolution can invoke a guest getter before next() returns.
  // Refill and consume again at the boundary between two backing blocks.
  let outer, inner;
  Object.defineProperty(Object.prototype, 'then', {
    configurable: true,
    get() {
      if (this.done === false && this.value[0] === 127) {
        e.emit('data', 130);
        inner = it.next();
        e.emit('end');
      }
    },
  });
  try { outer = it.next(); }
  finally { delete Object.prototype.then; }
  assert.deepEqual((await outer).value, [127]);
  assert.deepEqual((await inner).value, [128]);
  assert.deepEqual((await it.next()).value, [129]);
  assert.deepEqual((await it.next()).value, [130]);
  assert.equal((await it.next()).done, true);
  assert.deepEqual(e.eventNames(), []);
  checks++;
}
async function testNativeFixtures() {
  const rust = fs.readFileSync(path.join(__dirname,
    '../../crates/franken-engine/tests/events_queue_handoffs.rs'), 'utf8');
  const constants = new Map([...rust.matchAll(/const ([A-Z_]+): &str = r#"([\s\S]*?)"#;/g)]
    .map(match => [match[1], match[2]]));
  const fixtures = [...constants.keys()].filter(name => name.endsWith('_SOURCE'));
  // Keep the live reference outcomes separate where the engine guarantees
  // bounded producer reentry and delivery of every accepted event.
  const reference = new Map([
    ['REENTRY_SOURCE', '8385 pause:resume 0'],
    ['RESUME_ERROR_SOURCE', '0 true 2 2 pause:resume:resume 0\nmissing false true'],
    ['PENDING_SOURCE', '1:empty:done:done pause:resume:paused true 0'],
  ]);
  assert.deepEqual(fixtures, ['SINGLE_SOURCE', 'OVERFLOW_SOURCE', 'BUFFERED_SOURCE', 'TERMINALS_SOURCE',
    ...reference.keys(), 'RESOLUTION_SOURCE']);
  for (const name of fixtures) {
    const expected = constants.get(name.replace(/_SOURCE$/, '_EXPECTED'));
    assert.equal(typeof expected, 'string', name + ' expected output');
    for (const E of [native, candidate]) {
      const lines = [];
      compileFunction(constants.get(name), ['require', 'console'])(specifier => {
        assert.ok(specifier === 'events' || specifier === 'node:events');
        return E;
      }, {log: (...args) => lines.push(require('node:util').format(...args))});
      await new Promise(setImmediate);
      const result = lines.join('\n');
      const target = E === native ? (reference.get(name) ?? expected) : expected;
      assert.equal(result, target, name + (E === native ? ' Node' : ' engine'));
      checks++;
    }
  }
}
async function workload(E, kind, n) {
  const e = new E, it = E.on(e, 'data', { close: ['end'] });
  let sum = 0;
  if (kind === 'buffered') {
    for (let i = 0; i < n; i++) e.emit('data', i);
    for (let i = 0; i < n; i++) sum += (await it.next()).value[0];
  } else if (kind === 'waiters') {
    const waits = [];
    for (let i = 0; i < n; i++) waits.push(it.next());
    for (let i = 0; i < n; i++) e.emit('data', i);
    for (const wait of waits) sum += (await wait).value[0];
  } else {
    for (let i = 0; i < n; i++) {
      const wait = kind === 'single-waiter' ? it.next() : undefined;
      e.emit('data', i);
      sum += (await (wait || it.next())).value[0];
    }
  }
  e.emit('end');
  assert.equal((await it.next()).done, true);
  assert.equal(sum, n * (n - 1) / 2);
  return sum;
}
async function benchmark(baselinePath, events) {
  const implementations = [['node', native], ['before', load(fs.readFileSync(baselinePath, 'utf8'))],
    ['candidate', candidate]];
  const results = [];
  for (const kind of ['buffered', 'waiters', 'single-buffered', 'single-waiter']) {
    for (let warmup = 0; warmup < 6; warmup++) {
      for (const [, E] of implementations) await workload(E, kind, Math.min(events, 30000));
    }
    const samples = Object.fromEntries(implementations.map(([name]) => [name, []]));
    for (let round = 0; round < 9; round++) {
      for (let offset = 0; offset < implementations.length; offset++) {
        const [name, E] = implementations[(round + offset) % implementations.length];
        if (global.gc) global.gc();
        const start = performance.now();
        await workload(E, kind, events);
        samples[name].push(performance.now() - start);
      }
    }
    const medians = Object.fromEntries(Object.entries(samples).map(([name, times]) =>
      [name, [...times].sort((a, b) => a - b)[4]]));
    results.push({ kind, samples_ms: samples, median_ms: medians });
  }
  console.log(JSON.stringify({ host: process.version,
    scope: 'Engine-owned JavaScript on Node adapters; NOT the Rust VM or a V8-gap measurement',
    events_per_sample: events, warmup_rounds: 6, measured_rounds: 9, results }, null, 2));
}
(async () => {
  // Benchmark before correctness cases: warming only the candidate with
  // adversarial inputs biases its JIT feedback relative to the baseline.
  const flag = process.argv.indexOf('--bench');
  if (flag !== -1) {
    assert.ok(process.argv[flag + 1], '--bench requires a baseline source path');
    const sizeFlag = process.argv.indexOf('--events');
    const events = sizeFlag === -1 ? 30000 : Number(process.argv[sizeFlag + 1]);
    assert.ok(Number.isSafeInteger(events) && events > 0 && events <= 1000000,
      '--events must be an integer from 1 to 1000000');
    await benchmark(process.argv[flag + 1], events);
  }
  await testPublicAPI();
  await testBufferedReentry();
  await testNativeFixtures();
  console.log(`PASS ${checks} public API and fixture scenarios`);
})().catch(error => { console.error(error); process.exitCode = 1; });
