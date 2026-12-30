'use strict';
// Execute the real engine-owned stream source under Node with native host
// primitives. This is a source-level test, not execution of the Rust engine.
// No external packages, engine-source rewrites, or replacement state machines.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const nativeStream = require('node:stream');
const intrinsicTextSlice = String.prototype.slice;

const defaultSource = path.resolve(__dirname,
  '../../crates/franken-engine/src/lowering_pipeline/stream_module.js');
const hostMajor = Number(process.versions.node.split('.')[0]);

// Keep the production factory's host inputs together. The same compiled
// function can initialize separate realms with different Node targets.
function compileStream(source, filename = defaultSource) {
  const factory = vm.runInThisContext(
    '(function (__franken_stream_events, __franken_stream_string_decoder, ' +
    '__franken_stream_next_tick, __franken_stream_preserve_chunks, ' +
    '__franken_stream_defer_idle_eof, __franken_stream_read_prefix, ' +
    '__franken_stream_text_tail, __franken_stream_plain_text_slice, __franken_node_major, AbortSignal) { return ' +
    source + '; })',
    { filename });
  return (events, decoder, nextTick, signal = globalThis.AbortSignal, major = hostMajor) =>
    // The source harness runs the general JS path. Engine integration
    // tests exercise the guarded native prefix and its miss conditions.
    factory(events, decoder, nextTick, () => major >= 26, () => major >= 24, () => undefined,
            Function.call.bind(intrinsicTextSlice),
            () => Object.getOwnPropertyDescriptor(String.prototype, 'slice')?.value === intrinsicTextSlice,
            () => major, signal);
}
function loadStream(filename = defaultSource) {
  return compileStream(fs.readFileSync(filename, 'utf8'), filename)(
    require('node:events').EventEmitter, require('node:string_decoder'), process.nextTick.bind(process));
}
async function destroyedFlowTrace(stream, initial) {
  const events = [];
  const r = new stream.PassThrough();
  for (const name of ['pause', 'resume', 'close']) r.on(name, () => events.push(name));
  if (initial) r[initial]();
  r.destroy();
  assert.equal(r.pause(), r);
  events.push(r.readableFlowing, r.isPaused());
  assert.equal(r.resume(), r);
  events.push(r.readableFlowing, r.isPaused());
  await tick();
  return events;
}

async function lateReadableTrace(stream, buffered) {
  const events = [];
  const input = new stream.Readable({ read() {} });
  if (buffered) {
    input.push("ab");
    input.push("cd");
  }
  input.push(null);
  process.nextTick(() => events.push("queued"));
  input.on("readable", () => {
    events.push("ready");
    let value;
    while ((value = input.read()) !== null) events.push(String(value));
  });
  input.on("end", () => events.push("end"));
  input.on("close", () => events.push("close"));
  await tick();
  return events;
}

async function checkReadableTargets(filename) {
  const factory = compileStream(fs.readFileSync(filename, 'utf8'), filename);
  const initialize = major => factory(require('node:events').EventEmitter,
    require('node:string_decoder'), process.nextTick, AbortSignal, major);
  const realms = [22, 26, 24].map(major => [major, initialize(major)]);
  for (const [major, stream] of realms) {
    const r = new stream.Readable({ read() {} });
    const first = Buffer.from('ab'), second = Buffer.from('cd');
    r.push(first); r.push(second);
    if (major === 26) {
      assert.equal(r.read(), first);
      assert.equal(r.readableLength, 2);
      assert.equal(r.read(), second);
    } else {
      assert.deepEqual(r.read(), Buffer.from('abcd'));
    }
    assert.equal(r.readableLength, 0);
    r.push(first); r.push(second);
    assert.deepEqual(r.read(3), Buffer.from('abc'));
    assert.deepEqual(r.read(), Buffer.from('d'));
    r.destroy();

    // Node 24.22 and 26.9 wait for a listener on an idle ended stream.
    // Byte-read coalescing changes independently on the Node 26 target.
    const bytes = major === 26 ? ['ab', 'cd'] : ['abcd'];
    assert.deepEqual(await lateReadableTrace(stream, true), major === 22
      ? ['ready', ...bytes, 'queued', 'ready', 'end', 'close']
      : ['queued', 'ready', ...bytes, 'end', 'close']);
    assert.deepEqual(await lateReadableTrace(stream, false), major === 22
      ? ['ready', 'queued', 'end', 'close']
      : ['queued', 'ready', 'end', 'close']);

    // Node 26.1 stopped changing flow on destroyed streams. An already
    // scheduled resume still runs in its original position before close.
    const expected = major === 26 ? [
      [null, false, null, false, 'close'],
      [true, false, true, false, 'resume', 'close'],
      ['pause', false, true, false, true, 'close'],
    ] : [
      ['pause', false, true, true, false, 'close', 'resume'],
      ['pause', false, true, true, false, 'resume', 'close'],
      ['pause', false, true, true, false, 'close', 'resume'],
    ];
    for (const [i, initial] of [null, 'resume', 'pause'].entries()) {
      assert.deepEqual(await destroyedFlowTrace(stream, initial), expected[i],
        `destroyed flow, node${major}, initial=${initial}`);
    }
  }
}
const tick = () => new Promise(resolve => setImmediate(resolve));
async function checkReadableTicks(filename) {
  const factory = compileStream(fs.readFileSync(filename, 'utf8'), filename);
  for (const objectMode of [false, true]) {
    const callbacks = new Set();
    const stream = factory(require('node:events').EventEmitter, require('node:string_decoder'),
      (callback, ...args) => { callbacks.add(callback); process.nextTick(callback, ...args); });
    async function trace(io) {
      const r = new io.Readable({ objectMode, read() {} });
      const value = objectMode ? {} : Buffer.from('abc');
      const events = [];
      for (let i = 0; i < 32; i++) {
        r.push(value);
        assert.equal(r.read(), value);
        if (i === 16) process.nextTick(() => events.push('middle'));
      }
      if (io === stream) assert.equal(callbacks.size, 2, 'one refill and one notification callback');
      process.nextTick(() => events.push('after'));
      // Listeners attached after the reads can observe every pending job.
      r.on('readable', () => events.push('readable'));
      r.push(value);
      await tick();
      assert.equal(r.read(), value);
      r.destroy();
      await tick();
      return events;
    }
    const expected = await trace(nativeStream);
    assert.equal(expected.filter(event => event === 'readable').length, 32);
    assert.deepEqual(await trace(stream), expected);
  }
}
function queueOf(stream) {
  return new stream.Readable({ objectMode: true, read() {} })._readableState.buffer;
}
function checkDecodedPartialReads(stream) {
  const text = '北🚉\ud800Z\udc00'.repeat(1024);
  const q = queueOf(stream);
  // The engine copies flat string slices. Count the requested UTF-16
  // units for both an inline head and a backlog.
  const slice = String.prototype.slice;
  for (const count of [1, 3]) {
    for (let i = 0; i < count; i++) q.push(text);
    const units = [];
    let sliced = 0;
    try {
      String.prototype.slice = function (...args) {
        const result = Reflect.apply(slice, this, args);
        sliced += result.length;
        return result;
      };
      for (let i = 0; i < count * text.length; i++) units.push(q.consume(1, true));
    } finally { String.prototype.slice = slice; }
    assert.equal(q.length, 0);
    assert.equal(units.join(''), text.repeat(count));
    assert(sliced <= count * text.length * 3, 'small reads repeatedly copied the unread suffix: ' + sliced);
  }

  // Start the remainder at the low half of the first astral character.
  const rest = text.slice(2);
  for (const action of ['first', 'all', 'shift', 'push', 'unshift', 'clear']) {
    q.push(text);
    assert.equal(q.consume(2, true), text.slice(0, 2));
    if (action === 'push') {
      q.push('end');
      assert.equal(q.consume(rest.length + 1, true), rest + 'e');
      assert.equal(q.shift(), 'nd');
    } else if (action === 'unshift') {
      const bytes = Buffer.from('start');
      q.unshift(bytes);
      assert.equal(q.shift(), bytes);
      assert.equal(q.shift(), rest);
    } else if (action === 'clear') {
      q.clear();
      q.push('fresh');
      assert.equal(q.shift(), 'fresh');
    } else {
      if (action === 'first') assert.equal(q.first(), rest);
      if (action === 'all') assert.deepEqual(q.all(), [rest]);
      assert.equal(q.shift(), rest);
    }
    assert.equal(q.first(), undefined);
    assert.deepEqual(q.all(), []);
  }
}
function partialReadTrace(stream, failure) {
  const input = new stream.Readable({ read() {} });
  const bytes = Buffer.from('abcde');
  const order = [];
  const stop = new Error('partial read');
  bytes.slice = function (start, end) {
    order.push([start, end, this === bytes]);
    if (order.length === failure) throw stop;
    return Buffer.prototype.slice.call(this, start, end);
  };
  input.push(bytes);
  input.push(null);
  if (failure) {
    assert.throws(() => input.read(2), (error) => error === stop);
    assert.equal(input.readableLength, 5);
  }
  const first = input.read(2);
  first[1] = 90;
  bytes[3] = 75;
  const tail = input.read();
  const result = [order, String(first), String(tail), String(bytes), input.readableLength];
  input.destroy();
  return result;
}

function partialTextTrace(stream, failure) {
  const input = new stream.Readable({ encoding: 'utf8', read() {} });
  input.push('aBC😀defgABCDEFGH0123456789');
  input.push(null);
  input.read(1);
  input.read(1);
  const calls = [];
  const stop = new Error('partial text');
  let piece;
  try {
    String.prototype.slice = function (start, end) {
      calls.push([String(this), start, end, arguments.length]);
      if (calls.length === failure) throw stop;
      return intrinsicTextSlice.call(this, start, end);
    };
    piece = input.read(3);
  } catch (error) {
    if (error !== stop) throw error;
    piece = 'threw';
  } finally { String.prototype.slice = intrinsicTextSlice; }
  const trace = [piece, input.readableLength, input.read(), calls];
  input.destroy();
  return trace;
}

function checkQueue(stream) {
  checkDecodedPartialReads(stream);
  for (const failure of [0, 1, 2]) {
    const expected = partialTextTrace(nativeStream, failure);
    assert.equal(expected[0], failure ? 'threw' : 'C😀');
    assert.equal(expected[1], failure ? 25 : 22);
    assert.deepEqual(partialTextTrace(stream, failure), expected);
  }
  for (const failure of [0, 1, 2]) {
    const expected = partialReadTrace(require('node:stream'), failure);
    assert.deepEqual(expected.slice(1), ['aZ', 'cKe', 'aZcKe', 0]);
    assert.deepEqual(partialReadTrace(stream, failure), expected);
  }
  // A reader keeping up with its producer should never grow a ring,
  // allocate a snapshot per read, or retain the last chunk after draining.
  for (const mode of ['object', 'text', 'bytes']) {
    const r = new stream.Readable({ objectMode: mode === 'object',
      encoding: mode === 'text' ? 'utf8' : undefined, read() {} });
    const q = r.readableBuffer;
    const backing = q.chunks;
    let snapshots = 0;
    const all = q.all;
    q.all = function () { snapshots++; return all.call(this); };
    for (let i = 0; i < 128; i++) {
      const value = mode === 'object' ? (i % 3 ? { i } : undefined)
        : mode === 'text' ? 'ab' : Buffer.from([i, 42]);
      if (i % 2) r.push(value);
      else r.unshift(value);
      assert.equal(q.size(), 1);
      const queued = q.first();
      if (mode === 'bytes' && i % 2 === 0) {
        assert.notEqual(queued, value);
        assert.equal(queued.buffer, value.buffer);
        assert.equal(queued.byteOffset, value.byteOffset);
        assert.equal(queued.length, value.length);
        assert.deepEqual(queued, value);
      } else {
        assert.equal(queued, value);
      }
      assert.equal(r.read(), queued);
      assert.equal(q.size(), 0);
      assert.equal(q.first(), undefined);
      assert.equal(q.chunks, backing, 'a one-chunk drain replaced its backing');
      assert.deepEqual(q.chunks, []);
      if (value !== undefined) assert(!Object.values(q).includes(value));
      if (queued !== undefined) assert(!Object.values(q).includes(queued));
    }
    assert.equal(snapshots, 0, 'unnecessary single-chunk snapshots');
    r.destroy();
  }
  // A read can end halfway through the second chunk, even when the
  // remaining request happens to equal the number of buffered chunks.
  const decoded = new stream.Readable({ read() {} });
  decoded.push(Buffer.from('A'));
  decoded.setEncoding('utf8');
  decoded.push('x\ud83d\ude04y');
  assert.equal(decoded.read(3), 'Ax\ud83d');
  assert.equal(decoded.readableLength, 2);
  assert.equal(decoded.read(), '\ude04y');
  assert.equal(decoded.readableLength, 0);
  decoded.destroy();

  let operations = 0;
  for (let seed = 1; seed <= 8; seed++) {
    const q = queueOf(stream);
    const reference = [];
    let state = seed;
    let peak = 0;
    function random() { state = (Math.imul(state, 1664525) + 1013904223) >>> 0; return state; }
    for (let i = 0; i < 12500; i++) {
      const choice = random() % 17;
      if (choice < 5) {
        const value = { seed, i };
        q.push(value); reference.push(value);
      } else if (choice < 9) {
        const value = { seed, i };
        q.unshift(value); reference.unshift(value);
      } else if (choice < 16) {
        assert.equal(q.shift(), reference.shift());
      } else {
        q.clear(); reference.length = 0; peak = 0;
      }
      peak = Math.max(peak, reference.length);
      assert.equal(q.size(), reference.length);
      assert.equal(q.first(), reference[0]);
      if (i % 19 === 0) assert.deepEqual(q.all(), reference);
      assert(q.chunks.length <= Math.max(8, peak * 2));
      operations++;
    }
    const snapshot = q.all();
    const expectedSnapshot = reference.slice();
    while (reference.length) assert.equal(q.shift(), reference.shift());
    assert.equal(q.size(), 0);
    assert.equal(q.shift(), undefined);
    assert.deepEqual(q.chunks, []);
    assert.deepEqual(snapshot, expectedSnapshot);
  }
  // Stable occupancy is the leak regression: the former backing grew once
  // per refill and retained all consumed array slots until complete drain.
  const q = queueOf(stream);
  for (let i = 0; i < 64; i++) q.push(i);
  for (let i = 0; i < 200000; i++) {
    assert.equal(q.shift(), i < 64 ? i : i - 64);
    q.push(i);
  }
  assert.equal(q.size(), 64);
  assert(q.chunks.length <= 128);
  const backingSlots = q.chunks.length;
  assert.deepEqual(q.all(), Array.from({ length: 64 }, (_, i) => 199936 + i));
  while (q.size()) q.shift();
  assert.deepEqual(q.chunks, []);

  // Growth from a wrapped head, growth by prepend, and object identity.
  const identities = Array.from({ length: 257 }, (_, i) => ({ i }));
  const r = queueOf(stream);
  identities.slice(0, 8).forEach(v => r.push(v));
  for (let i = 0; i < 5; i++) assert.equal(r.shift(), identities[i]);
  identities.slice(8).forEach(v => r.push(v));
  identities.slice(0, 5).reverse().forEach(v => r.unshift(v));
  assert.deepEqual(r.all(), identities);
  const view = r.all(); view[0] = null;
  assert.equal(r.first(), identities[0]);
  // Extending a full, unwrapped queue should not read its retained slots.
  // Observe the array through several doublings, then verify every identity.
  const forward = queueOf(stream);
  for (let i = 0; i < 8; i++) forward.push(identities[i]);
  let retainedReads = 0;
  forward.chunks = new Proxy(forward.chunks, {
    get(target, key, receiver) {
      if (typeof key === 'string' && /^\d+$/.test(key)) retainedReads++;
      return Reflect.get(target, key, receiver);
    },
  });
  for (let i = 8; i < identities.length; i++) forward.push(identities[i]);
  assert.equal(retainedReads, 0, 'contiguous growth copied retained chunks');
  for (const value of identities) assert.equal(forward.shift(), value);
  assert.deepEqual(forward.chunks, []);
  // Count numeric array traffic, not elapsed time. Prepending/draining N
  // items must do O(N) work including all geometric-growth copies. This
  // fails the old Array.unshift path without a machine-dependent timing cap.
  const measured = queueOf(stream);
  let traffic = 0;
  function observe(array) {
    return new Proxy(array, {
      get(target, key, receiver) {
        if (typeof key === 'string' && /^(0|[1-9][0-9]*)$/.test(key)) traffic++;
        return Reflect.get(target, key, receiver);
      },
      set(target, key, value) {
        if (typeof key === 'string' && /^(0|[1-9][0-9]*)$/.test(key)) traffic++;
        return Reflect.set(target, key, value);
      },
    });
  }
  let backing = observe(measured.chunks);
  Object.defineProperty(measured, 'chunks', {
    get() { return backing; }, set(value) { backing = observe(value); }, configurable: true,
  });
  const n = 1024;
  for (let i = 0; i < n; i++) measured.unshift(i);
  for (let i = n - 1; i >= 0; i--) assert.equal(measured.shift(), i);
  assert(traffic < 8 * n, `prepend traffic is not linear: ${traffic}`);
  return { randomizedOperations: operations, fifoCycles: 200000, backingSlots,
    prependItems: n, numericArrayTraffic: traffic };
}

function readableProbe(stream, mode) {
  const isObject = mode === 'object';
  const text = mode === 'text';
  const readable = new stream.Readable({ objectMode: isObject,
    encoding: text ? 'utf8' : undefined, highWaterMark: 8, read() {} });
  const reference = [];
  const expected = [];
  const actual = [];
  const marks = [];
  const values = isObject ? Array.from({ length: 48 }, (_, i) => ({ i }))
    : Array.from({ length: 48 }, (_, i) => text
      ? ['ab', '\ud83d\ude00', '\ud800X', '\udc00', '\0'][i % 5]
      : Buffer.from([i, (i * 17) % 256, 255 - i]));
  for (let i = 0; i < values.length; i++) {
    if (i % 3 === 0) { readable.unshift(values[i]); reference.unshift(values[i]); }
    else { marks.push(readable.push(values[i])); reference.push(values[i]); }
    if (i % 5 === 0) {
      if (isObject) {
        const value = readable.read(); assert.equal(value, reference[0]);
        actual.push(value.i); expected.push(reference.shift().i);
      } else {
        const joined = text ? reference.join('') : Buffer.concat(reference);
        const n = Math.min(1 + i % 9, joined.length);
        const result = readable.read(n);
        actual.push(text ? result : result.toString('hex'));
        expected.push(text ? joined.slice(0, n) : joined.subarray(0, n).toString('hex'));
        // A sized read can split the front chunk but leaves later chunk
        // boundaries intact for the next unsized byte read.
        let consumed = n;
        while (reference.length && consumed >= reference[0].length) {
          consumed -= reference.shift().length;
        }
        if (consumed) reference[0] = reference[0].slice(consumed);
      }
    }
  }
  readable.push(null);
  if (isObject) {
    while (reference.length) {
      const result = readable.read(); assert.equal(result, reference[0]);
      actual.push(result.i); expected.push(reference.shift().i);
    }
  } else if (!text && hostMajor >= 26) {
    for (const chunk of reference) {
      actual.push(readable.read().toString('hex'));
      expected.push(chunk.toString('hex'));
    }
  } else {
    const result = readable.read();
    const joined = text ? reference.join('') : Buffer.concat(reference);
    actual.push(text ? result : result.toString('hex'));
    expected.push(text ? joined : joined.toString('hex'));
  }
  assert.deepEqual(actual, expected);
  assert.equal(readable.readableLength, 0);
  assert.equal(readable.read(), null);
  readable.destroy();
  return { actual, marks };
}
function runFixture(stream, name) {
  const filename = path.resolve(__dirname,
    '../../crates/franken-engine/tests/fixtures/stream_buffering', name);
  const output = [];
  const evaluate = vm.runInThisContext(
    '(function (require, console) {\n' + fs.readFileSync(filename, 'utf8') + '\n})',
    { filename });
  evaluate(specifier => {
    assert(['stream', 'node:stream'].includes(specifier));
    return stream;
  }, { log: (...args) => output.push(args.join(' ')) });
  return output;
}
async function writableProbe(stream, n, kind = 'ordinary') {
  let release;
  let moved = 0;
  let compactions = 0;
  const seen = [];
  const callbacks = [];
  const events = [];
  const returns = [];
  const writable = new stream.Writable({ objectMode: true, highWaterMark: 16,
    write(value, encoding, callback) { seen.push(value); release = callback; },
  });
  writable.on('drain', () => events.push('drain'));
  writable.on('finish', () => events.push('finish'));
  writable.on('close', () => events.push('close'));
  writable.on('error', error => events.push('error:' + error.message));
  function completed(i) {
    return error => {
      callbacks.push([i, error ? error.message : null]);
      if (kind === 'reentrant' && i < 20 && !error) {
        writable.write(n + i, completed(n + i));
      }
    };
  }
  writable.cork();
  for (let i = 0; i < n; i++) returns.push(writable.write(i, completed(i)));
  // Observe only the array this real state machine actually compacts. Node's
  // implementation is the observable oracle, not the subject of this counter.
  const buffered = writable._writableState.buffered;
  if (Array.isArray(buffered)) {
    Object.defineProperty(buffered, 'splice', {
      configurable: true,
      value: function (start, count) {
        moved += this.length - start - count;
        compactions++;
        return Array.prototype.splice.call(this, start, count);
      },
    });
  }
  writable.uncork();
  let delivered = 0;
  const expectedCount = kind === 'reentrant' ? n + 20 : n;
  while (release) {
    const complete = release;
    release = undefined;
    if (kind === 'vector' && delivered === 300) {
      writable._writev = function (entries, callback) {
        for (const entry of entries) seen.push(entry.chunk);
        release = callback;
      };
    }
    if (kind === 'error' && delivered === 300) {
      complete(new Error('queue-stop'));
      delivered++;
      break;
    }
    complete();
    delivered++;
    if (delivered === 257 || delivered === Math.floor(n / 2)) {
      const pending = writable.writableBuffer;
      const firstPending = seen.length;
      assert.deepEqual(pending.map(entry => entry.chunk),
        Array.from({ length: n + (kind === 'reentrant' ? 20 : 0) - firstPending },
          (_, i) => firstPending + i));
    }
    assert(delivered <= expectedCount, 'a completion was reused');
  }
  if (kind !== 'error') writable.end(() => events.push('end-callback'));
  await tick();
  assert.equal(writable.writableLength, 0);
  assert.equal(callbacks.length, expectedCount);
  assert.deepEqual(callbacks.map(entry => entry[0]),
    Array.from({ length: expectedCount }, (_, i) => i));
  assert.deepEqual(seen, Array.from({ length: seen.length }, (_, i) => i));
  return { observable: { seen, callbacks, events, returns }, moved, compactions };
}

async function writePressureTrace(io, objectMode, highWaterMark, kind) {
  const events = [];
  let release;
  let nested = false;
  const value = objectMode ? {} : Buffer.from('abc');
  const w = new io.Writable({ objectMode, highWaterMark,
    write(chunk, encoding, done) {
      events.push(['write', this.writableLength, this.writableNeedDrain]);
      if (kind === 'reentrant' && !nested) {
        nested = true;
        events.push(['nested', this.write(value), this.writableNeedDrain]);
        done();
      } else if (kind === 'pending' || kind === 'reentrant') release = done;
      else if (kind === 'error') done(new Error('failed'));
      else done();
    },
  });
  w.on('drain', () => events.push('drain'));
  w.on('error', error => events.push(error.message));
  w.on('finish', () => events.push('finish'));
  w.on('close', () => events.push('close'));
  function shared(error) { events.push(['shared', error && error.message]); }
  if (kind === 'cork') w.cork();
  const count = ['pending', 'error', 'reentrant'].includes(kind) ? 1 : 8;
  for (let i = 0; i < count; i++) {
    const result = kind === 'none' ? w.write(value)
      : w.write(value, kind === 'distinct' ? error => events.push([i, error]) : shared);
    events.push(['returned', result, w.writableLength, w.writableNeedDrain]);
    if (i === 3) process.nextTick(() => events.push('middle'));
  }
  if (kind === 'cork') w.uncork();
  if (release) release();
  await tick();
  if (kind !== 'error') w.end(() => events.push('ended'));
  await tick();
  return events;
}

async function mixedWriteTrace(io, pattern, corked) {
  const events = [];
  const w = new io.Writable({ objectMode: true, highWaterMark: 1,
    write(value, encoding, done) { done(); },
  });
  const record = name => events.push([name, w._writableState.pendingcb]);
  const callbacks = [undefined, () => record('first'), () => record('second')];
  w.on('drain', () => record('drain'));
  w.on('finish', () => record('finish'));
  for (let i = 0; i < pattern.length; i++) {
    if (corked && i === 1) w.cork();
    w.write(i, callbacks[pattern[i]]);
    record('write' + i);
    process.nextTick(() => record('tick' + i));
  }
  if (corked) w.uncork();
  record('submitted');
  await tick();
  w.end(() => record('end'));
  await tick();
  return events;
}

async function checkWriteCompletions(filename) {
  const jobs = [];
  const stream = compileStream(fs.readFileSync(filename, 'utf8'), filename)(
    require('node:events').EventEmitter, require('node:string_decoder'),
    (callback, ...args) => { jobs.push(callback); process.nextTick(callback, ...args); });
  // Interleave two callback identities and callback-free writes across tick
  // boundaries. A write without a callback must not split a shared callback.
  for (let i = 0; i < 3 ** 4; i++) {
    const pattern = i.toString(3).padStart(4, '0');
    for (const corked of [false, true]) {
      assert.deepEqual(await mixedWriteTrace(stream, pattern, corked),
        await mixedWriteTrace(nativeStream, pattern, corked), `mixed writes ${pattern}, corked=${corked}`);
    }
  }
  jobs.length = 0;
  const w = new stream.Writable({ objectMode: true, write(value, encoding, done) { done(); } });
  for (let i = 0; i < 2048; i++) w.write(i);
  assert.equal(jobs.length, 1);
  // Count bookkeeping work only during completion of the no-callback batch.
  const state = w._writableState;
  let pending = state.pendingcb, updates = 0;
  assert.equal(pending, 1, 'only the first callback-free completion needs a tick');
  Object.defineProperty(state, 'pendingcb', {
    get() { return pending; }, set(value) { pending = value; updates++; },
  });
  await tick();
  assert.equal(pending, 0);
  assert.equal(updates, 1, 'settle a callback-free batch in one step');

  jobs.length = 0;
  const seen = [];
  for (let i = 0; i < 32; i++) {
    w.write(i, error => { assert.ifError(error); seen.push(i); });
  }
  assert.equal(jobs.length, 32, 'distinct callbacks keep their tick positions');
  assert.equal(new Set(jobs).size, 1, 'reuse the write completion handler');
  assert.equal(seen.length, 0);
  w.end(() => seen.push('end'));
  await tick();
  assert.deepEqual(seen, [...Array.from({ length: 32 }, (_, i) => i), 'end']);
  assert.equal(pending, 0);
}

async function byteRelayTrace(io) {
  const events = [];
  const window = Buffer.from('xcaféy').subarray(1, -1);
  const empty = Buffer.alloc(0);
  const input = new io.Readable({ highWaterMark: window.length, read() {} });
  events.push(input.push(empty), input.readableLength);
  events.push(input.push(window), input.readableLength);
  assert.equal(input.read(), window);
  input.setEncoding('utf8');
  input.push(window.subarray(0, -1));
  events.push(input.read());
  input.push(window.subarray(-1));
  input.push(null);
  events.push(input.read(), input.read());
  const output = new io.Writable({
    highWaterMark: window.length,
    write(chunk, encoding, done) {
      events.push([String(chunk), chunk === window, encoding, this.writableLength]);
      done();
    },
  });
  output.cork();
  for (const [i, chunk] of [empty, window, new Uint8Array([33])].entries()) {
    events.push(output.write(chunk, i === 1 ? 'buffer' : undefined,
      error => events.push(['write', i, error?.code])));
  }
  events.push(output.writableLength);
  output.uncork();
  assert.throws(() => output.write(window, 'bogus'), { code: 'ERR_UNKNOWN_ENCODING' });
  output.end(window, () => events.push('end'));
  await tick();
  return events;
}

async function objectEncodingTrace(io, batch) {
  const events = [];
  const tag = {};
  const item = {};
  function record(chunk, encoding) {
    events.push([chunk === item, encoding === tag ? 'tag' : encoding]);
  }
  const sink = new io.Writable({
    objectMode: true, defaultEncoding: 'hex',
    write(chunk, encoding, done) { record(chunk, encoding); done(); },
    writev(entries, done) {
      events.push(['vector', entries.allBuffers]);
      for (const entry of entries) record(entry.chunk, entry.encoding);
      done();
    },
  });
  if (batch) sink.cork();
  sink.write(item);
  sink.write(item, () => events.push('callback'));
  for (const encoding of [null, '', false, 0, 'custom', 'buffer', tag]) sink.write(item, encoding);
  sink.end(item, () => events.push('end'));
  await tick();
  return events;
}

async function writableRelay(io, depth) {
  const stages = [];
  const events = [];
  const frames = [];
  const bytes = Buffer.from('xπ!y').subarray(1, -1);
  for (let i = 0; i < depth; i++) {
    stages.push(new io.Writable({
      highWaterMark: bytes.length,
      write(chunk, encoding, done) {
        frames.push(new Error().stack.split('\n').length - 1);
        events.push([i, chunk === bytes, chunk.toString(), encoding, this.writableLength]);
        if (i + 1 < depth) events.push([i, stages[i + 1].write(chunk)]);
        done();
      },
    }));
  }
  const previous = Error.stackTraceLimit;
  try {
    Error.stackTraceLimit = 100;
    events.push(stages[0].write(bytes, error => events.push(['callback', error?.code])));
    assert.equal(frames.length, depth, 'all adapters must run before write returns');
  } finally {
    Error.stackTraceLimit = previous;
    for (const stage of stages) stage.end();
  }
  await tick();
  return { events, frames };
}

async function endChunkTrace(io, destroy) {
  const events = [];
  const sink = new io.Writable({
    write(chunk, encoding, done) { events.push([chunk.toString(), encoding]); done(); },
  });
  sink.on('error', error => events.push(['error', error.code]));
  sink.on('close', () => events.push('close'));
  sink.on('finish', () => events.push('finish'));
  sink.write = () => assert.fail('end called the public write override');
  if (destroy) sink.destroy();
  else sink.end('41', 'hex', error => events.push(['first', error?.code]));
  events.push(sink.end('!', error => events.push(['second', error?.code])) === sink);
  await tick();
  return events;
}

async function checkWritableRelay(stream) {
  for (const batch of [false, true]) {
    assert.deepEqual(await objectEncodingTrace(stream, batch), await objectEncodingTrace(nativeStream, batch));
  }
  const sink = new stream.Writable({ decodeStrings: false, write(chunk, encoding, done) { done(); } });
  assert.throws(() => sink.write(null, 'bad-encoding'), { code: 'ERR_STREAM_NULL_VALUES' });
  if (hostMajor >= 24) assert.throws(() => sink.write('x', 'buffer'), { code: 'ERR_UNKNOWN_ENCODING' });
  else assert.equal(sink.write('x', 'buffer'), true);
  sink.end();
  for (const destroy of [false, true]) {
    assert.deepEqual(await endChunkTrace(stream, destroy), await endChunkTrace(nativeStream, destroy));
  }
  const depth = 12;
  const { events, frames } = await writableRelay(stream, depth);
  assert.deepEqual(events, (await writableRelay(nativeStream, depth)).events);
  assert(frames.at(-1) < 100, 'truncated writable stack');
  // Each synchronous adapter needs write() and the user hook. A third
  // frame per hop would exhaust the strict 32-frame budget here.
  for (let i = 1; i < depth; i++) {
    const growth = frames[i] - frames[i - 1];
    assert(growth > 0 && growth <= 2, `writable relay added ${growth} frames`);
  }
}

async function decodedRelay(stream, depth) {
  const sources = [];
  const events = [];
  const frames = [];
  for (let i = 0; i < depth; i++) {
    const source = new stream.Readable({ encoding: 'utf8', read() {} });
    sources.push(source);
    source.on('data', chunk => {
      events.push([i, chunk, source.readableLength]);
      frames.push(new Error().stack.split('\n').length - 1);
      if (i + 1 < depth) sources[i + 1].push(chunk);
    });
  }
  await tick();
  const previous = Error.stackTraceLimit;
  try {
    Error.stackTraceLimit = 100;
    sources[0].push(Buffer.from([0xcf]));
    assert.equal(events.length, 0, 'partial character escaped the decoder');
    sources[0].push(new Uint8Array([0x80]));
    assert.equal(events.length, depth, 'relay must finish before push returns');
    sources[0].push('!');
    assert.equal(events.length, depth * 2);
  } finally {
    Error.stackTraceLimit = previous;
    for (const source of sources) source.destroy();
  }
  await tick();
  return { events, frames };
}

async function checkDecodedRelay(stream) {
  const depth = 8;
  const reference = await decodedRelay(nativeStream, depth);
  const { events, frames } = await decodedRelay(stream, depth);
  assert.deepEqual(events, reference.events);
  // Only push, emit and the listener should remain live per synchronous hop.
  for (let i = 0; i < frames.length; i++) {
    if (i % depth === 0) continue;
    const growth = frames[i] - frames[i - 1];
    assert(growth > 0 && growth <= 3, `decoded relay added ${growth} frames`);
  }
}

async function nestedFinalization(stream, depth) {
  const chain = [];
  const events = [];
  const frames = [];
  for (let i = 0; i < depth; i++) {
    const sink = new stream.Writable({
      write(chunk, encoding, done) { done(); },
      final(done) {
        events.push('final ' + i);
        frames.push(new Error().stack.split('\n').length - 1);
        if (i) chain[i - 1].end(() => events.push('callback ' + (i - 1)));
        events.push('return ' + i);
        done();
      },
    });
    for (const name of ['prefinish', 'finish', 'close']) {
      sink.on(name, () => events.push(name + ' ' + i));
    }
    chain.push(sink);
  }
  const previous = Error.stackTraceLimit;
  try {
    Error.stackTraceLimit = 100;
    chain[depth - 1].end(() => events.push('callback ' + (depth - 1)));
    events.push('end returned');
  } finally {
    Error.stackTraceLimit = previous;
  }
  await tick();
  return { events, frames };
}

async function checkNestedFinalization(stream) {
  const depth = 8;
  const expected = await nestedFinalization(nativeStream, depth);
  const { events, frames } = await nestedFinalization(stream, depth);
  assert.deepEqual(events, expected.events, 'nested synchronous finalization and deferred finish');
  assert.equal(frames.length, depth);
  assert(frames.at(-1) < 100, 'truncated finalization stack');
  // Measure only the extra frames between successive _final hooks. A chain
  // of eight must leave room for its caller under the strict 32-frame cap.
  for (let i = 1; i < depth; i++) {
    const growth = frames[i] - frames[i - 1];
    assert(growth > 0 && growth <= 3, `nested end() added ${growth} frames`);
  }
}

async function checkWritable(stream) {
  const result = {};
  for (const objectMode of [true, false]) {
    for (const limit of [0, 1, 3]) {
      for (const kind of ['none', 'shared', 'distinct', 'pending', 'reentrant', 'cork', 'error']) {
        const expected = await writePressureTrace(nativeStream, objectMode, limit, kind);
        assert.deepEqual(await writePressureTrace(stream, objectMode, limit, kind), expected,
          `writable pressure: objectMode=${objectMode} highWaterMark=${limit} ${kind}`);
      }
    }
  }
  for (const kind of ['ordinary', 'reentrant', 'vector', 'error']) {
    const actual = await writableProbe(stream, 2048, kind);
    const expected = await writableProbe(nativeStream, 2048, kind);
    assert.deepEqual(actual.observable, expected.observable, 'writable ' + kind);
    assert(actual.moved <= 2048, `quadratic compaction in ${kind}: ${actual.moved}`);
    result[kind] = { moved: actual.moved, compactions: actual.compactions,
      callbacks: actual.observable.callbacks.length, events: actual.observable.events };
  }
  return result;
}

function checkBufferLimitIsolation(filename) {
  const predicate = Number.isInteger;
  let calls = 0;
  let isolated;
  try {
    Number.isInteger = function () { calls++; return true; };
    isolated = loadStream(filename);
    for (const value of ['3', 0.5, NaN, Infinity, -1]) {
      assert.throws(() => new isolated.Readable({ highWaterMark: value }),
        { code: 'ERR_INVALID_ARG_VALUE' });
      assert.throws(() => isolated.setDefaultHighWaterMark(false, value),
        { code: typeof value === 'number' ? 'ERR_OUT_OF_RANGE' : 'ERR_INVALID_ARG_TYPE' });
    }
    assert.equal(calls, 0, 'buffer validation called a replaced global predicate');
  } finally { Number.isInteger = predicate; }
  const other = loadStream(filename);
  const initial = other.getDefaultHighWaterMark(false);
  isolated.setDefaultHighWaterMark(false, 7);
  assert.equal(other.getDefaultHighWaterMark(false), initial, 'defaults escaped their module realm');
  return { replacedPredicateCalls: calls, independentDefaults: true };
}

async function sourceTests(filename) {
  const bufferLimits = checkBufferLimitIsolation(filename);
  await checkReadableTargets(filename);
  await checkReadableTicks(filename);
  const stream = loadStream(filename);
  const queue = checkQueue(stream);
  const modes = ['object', 'text', 'bytes'];
  for (const mode of modes) assert.deepEqual(readableProbe(stream, mode), readableProbe(nativeStream, mode));
  const fixtureOutputs = {};
  for (const name of ['steady_readable.js', 'partial_readable.js', 'buffered_writable.js', 'high_water_marks.js']) {
    const expected = runFixture(nativeStream, name);
    const actual = runFixture(stream, name);
    await tick();
    assert(expected.length > 0, `fixture produced no output: ${name}`);
    assert.deepEqual(actual, expected, name);
    fixtureOutputs[name] = actual;
  }
  await tick();
  const writable = await checkWritable(stream);
  assert.deepEqual(await byteRelayTrace(stream), await byteRelayTrace(nativeStream));
  await checkWritableRelay(stream);
  await checkDecodedRelay(stream);
  await checkNestedFinalization(stream);
  await checkWriteCompletions(filename);
  return { queue, readableModes: modes, fixtureOutputs, writable, bufferLimits };
}
if (require.main === module) {
  sourceTests(process.argv[2] || defaultSource)
    .then(result => console.log(JSON.stringify({ status: 'pass', runtime: process.version,
      scope: 'engine-owned JavaScript under Node; not the Rust engine', ...result }, null, 2)))
    .catch(error => { console.error(error); process.exitCode = 1; });
}
module.exports = { compileStream, loadStream, tick, checkQueue, readableProbe, sourceTests, writableProbe, defaultSource };
