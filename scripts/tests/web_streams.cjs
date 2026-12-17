'use strict';
// These tests execute the production JS factory on Node's language primitives.
// They do NOT prove that the Rust parser, lowerer, GC or VM executes it.
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const reference = require('node:stream/web');
const source = fs.readFileSync(path.join(__dirname,
  '../../crates/franken-engine/src/lowering_pipeline/web_stream_module.js'), 'utf8');
function candidate() { return vm.runInThisContext(source, { filename: 'web_stream_module.js' }); }
function deferred() { let resolve, reject; const promise = new Promise((a,b) => { resolve=a;reject=b; }); return { promise, resolve, reject }; }
async function collect(stream) { const values=[]; for await(const value of stream) values.push(value); return values; }
async function ticks(n=8) { while(n--) await Promise.resolve(); }
async function both(program) { const expected=await program(reference); const actual=await program(candidate()); assert.deepEqual(actual, expected); return actual; }

test('queued data, closed readers, aliases and actual controller identity', async () => {
  assert.deepEqual(await both(async api => {
    let control;
    const stream=new api.ReadableStream({start(c){control=c;c.enqueue('a');c.enqueue('b');c.close();}});
    const reader=new api.ReadableStreamDefaultReader(stream);
    const values=await Promise.all([reader.read(),reader.read(),reader.read()]);
    await reader.closed;
    const locked=stream.locked; reader.releaseLock();
    return [values,locked,stream.locked,control.desiredSize,control instanceof api.ReadableStreamDefaultController,
      api.ReadableStream.prototype[Symbol.asyncIterator]===api.ReadableStream.prototype.values];
  }), [[{value:'a',done:false},{value:'b',done:false},{value:undefined,done:true}],true,false,0,true,true]);
});
test('no pull until asynchronous start finishes; pull promises serialize', async () => {
  assert.deepEqual(await both(async api => {
    const start=deferred(), next=deferred(); let pulls=0,active=0,max=0,control;
    const stream=new api.ReadableStream({start(c){control=c;return start.promise;},
      async pull(c){pulls++;active++;max=Math.max(max,active);await next.promise;c.enqueue(pulls);active--;}} ,{highWaterMark:0});
    const reader=stream.getReader(); const a=reader.read(), b=reader.read();
    await ticks(); const early=pulls; start.resolve(); await ticks(); const pending=pulls;
    next.resolve(); const values=await Promise.all([a,b]); await reader.cancel(); reader.releaseLock();
    return [early,pending,max,values.map(v=>v.value)];
  }),[0,1,1,[1,2]]);
});
test('desiredSize and custom size callbacks are bypassed for pending reads', async () => {
  await both(async api => {
    let c; const sizes=[];
    const stream=new api.ReadableStream({start(x){c=x;}},{highWaterMark:3,size(x){sizes.push(x);return x.length;}});
    const before=c.desiredSize;c.enqueue('ab');const queued=c.desiredSize;
    const reader=stream.getReader();await reader.read();const p=reader.read();c.enqueue('long');await p;
    const after=c.desiredSize; c.close(); await reader.closed;reader.releaseLock();
    return [sizes,before,queued,after];
  });
});
test('source error rejects every pending read and closed with exact falsy identity', async () => {
  for (const reason of [undefined,null,false,0,'',Object.freeze({reason:42})]) {
    for (const api of [reference,candidate()]) {
      let c;const stream=new api.ReadableStream({start(x){c=x;}},{highWaterMark:0}); const r=stream.getReader();
      const requests=[r.read(),r.read(),r.closed].map(p=>p.then(()=>{throw Error('unexpected fulfillment');},e=>{assert.equal(e,reason);}));
      c.error(reason); await Promise.all(requests); assert.equal(c.desiredSize,null);
      await assert.rejects(r.read(),e=>e===reason);r.releaseLock();
    }
  }
});
test('cancel closes reads before its algorithm settles and invokes it once', async () => {
  await both(async api => {
    let calls=0,reason,control; const finish=deferred();
    const stream=new api.ReadableStream({start(c){control=c;},cancel(r){calls++;reason=r;return finish.promise;}},{highWaterMark:0});
    const reader=stream.getReader();const pending=reader.read();const cancellation=reader.cancel('stop');
    const read=await pending; await reader.closed; await reader.cancel('again');
    assert.throws(()=>control.enqueue('late'),TypeError);finish.resolve('ignored');const value=await cancellation;
    reader.releaseLock();return [calls,reason,read,value,stream.locked];
  });
});
test('reader release rejects pending reads without cancelling; new reader receives data', async () => {
  await both(async api => {
    let c,cancels=0;const s=new api.ReadableStream({start(x){c=x;},cancel(){cancels++;}},{highWaterMark:0});
    const a=s.getReader();const oldClosed=a.closed;const read=a.read();a.releaseLock();
    await assert.rejects(oldClosed,TypeError);await assert.rejects(read,TypeError);await assert.rejects(a.read(),TypeError);
    const b=s.getReader();c.enqueue(42);const value=await b.read();c.close();await b.closed;b.releaseLock();
    return [value,cancels,s.locked];
  });
});
test('iterator locks immediately, serializes demand, cancels on early return', async () => {
  await both(async api => {
    const reasons=[];let c;const s=new api.ReadableStream({start(x){c=x;x.enqueue(1);x.enqueue(2);},cancel(x){reasons.push(x);}});
    const iterator=s.values();const locked=s.locked;const values=await Promise.all([iterator.next(),iterator.next()]);
    const end=await iterator.return('finished');const later=await iterator.next();
    return [locked,values,end,later,reasons,s.locked];
  });
});
test('preventCancel and return before first read release iterator ownership', async () => {
  await both(async api => {
    let cancelled=0;const s=new api.ReadableStream({start(c){c.enqueue(7);c.close();},cancel(){cancelled++;}});
    const it=s.values({preventCancel:true});await it.return();const values=await collect(s);
    const unused=new api.ReadableStream({cancel(){cancelled++;}},{highWaterMark:0});await unused.values().return();
    return [values,cancelled,s.locked,unused.locked];
  });
});
test('ReadableStream.from supports sync/async iterators and promised values', async () => {
  await both(async api => {
    const iterator={n:0,next(){return {done:this.n===3,value:++this.n};},[Symbol.iterator](){return this;}};
    const s=api.ReadableStream.from(iterator);
    const a=await collect(s);const b=await collect(api.ReadableStream.from([Promise.resolve(4),5]));
    const c=await collect(api.ReadableStream.from((async function*(){yield 6;yield 7;})()));
    return [a,b,c];
  });
});
test('ReadableStream.from invokes return with cancellation reason and awaits rejection', async () => {
  await both(async api => {
    const reasons=[];const failure={failure:true};
    const iterable={[Symbol.asyncIterator](){return this;},next(){return Promise.resolve({value:1,done:false});},
      return(reason){reasons.push(reason);return Promise.reject(failure);}};
    const s=api.ReadableStream.from(iterable);const it=s.values();await it.next();
    await assert.rejects(it.return('stop'),error=>error===failure);return [reasons,s.locked];
  });
});
test('synchronous start errors escape; rejected start and pull error the stream', async () => {
  for (const api of [reference,candidate()]) {
    const error={original:true};assert.throws(()=>new api.ReadableStream({start(){throw error;}}),e=>e===error);
    for(const source of [{start(){return Promise.reject(error);}},{pull(){throw error;}}]) {
      const r=new api.ReadableStream(source).getReader();await assert.rejects(r.read(),e=>e===error);await assert.rejects(r.closed,e=>e===error);r.releaseLock();
    }
  }
});
test('stream startup adopts a returned promise through its observable then', async () => {
  for (const kind of ['readable', 'writable']) {
    for (const mode of ['reject', 'throw', 'resolve']) {
      for (const reason of [undefined, false, 0, Object.freeze({ startup: true })]) {
        const observed = await both(async api => {
          let gets = 0, calls = 0, work = 0, receiver = false;
          const started = Promise.resolve();
          Object.defineProperty(started, 'then', {
            get() {
              gets++;
              if (mode === 'throw') throw reason;
              return function (resolve, reject) {
                calls++; receiver = this === started;
                if (mode === 'reject') reject(reason); else resolve();
              };
            },
          });
          const stream = kind === 'readable'
            ? new api.ReadableStream({ start() { return started; }, pull(c) { work++; c.enqueue('payload'); c.close(); } })
            : new api.WritableStream({ start() { return started; }, write() { work++; } });
          const owner = kind === 'readable' ? stream.getReader() : stream.getWriter();
          owner.closed.catch(() => {});
          const immediate = [gets, calls, work];
          try {
            const operation = kind === 'readable' ? owner.read() : owner.write('payload');
            if (mode === 'resolve') {
              const result = await operation;
              if (kind === 'readable') assert.deepEqual(result, { value: 'payload', done: false });
              else await owner.close();
              await owner.closed;
            } else {
              await assert.rejects(operation, error => Object.is(error, reason));
              await assert.rejects(owner.closed, error => Object.is(error, reason));
            }
            return [immediate, gets, calls, work, receiver];
          } finally { owner.releaseLock(); }
        });
        assert.deepEqual(observed, [[1, 0, 0], 1, mode === 'throw' ? 0 : 1,
          mode === 'resolve' ? 1 : 0, mode !== 'throw']);
      }
    }
  }
});
// The source/sink callback IDL returns Promise<undefined>. WebIDL conversion
// creates a fresh promise, unlike ECMAScript PromiseResolve for iterators:
// https://streams.spec.whatwg.org/#underlying-source-api
// https://streams.spec.whatwg.org/#underlying-sink-api
// https://webidl.spec.whatwg.org/#js-to-promise
// Node 24 skips own then overrides on several of these callback results. These
// tests assert the normative behavior directly on the production factory.
test('WebIDL readable pull adoption serializes default and BYOB demand', async () => {
  for (const byte of [false, true]) {
    const api = candidate();
    let pulls = 0, gets = 0, calls = 0, finish;
    const returned = Promise.resolve();
    Object.defineProperty(returned, 'then', { get() {
      gets++;
      return function (resolve) { calls++; assert.equal(this, returned); finish = resolve; };
    } });
    const source = { pull(controller) {
      pulls++;
      controller.enqueue(byte ? new Uint8Array([pulls]) : pulls);
      if (pulls === 1) return returned;
      controller.close();
    } };
    if (byte) source.type = 'bytes';
    const stream = new api.ReadableStream(source, { highWaterMark: 0 });
    const reader = stream.getReader(byte ? { mode: 'byob' } : undefined);
    reader.closed.catch(() => {});
    const first = reader.read(byte ? new Uint8Array(1) : undefined);
    const second = reader.read(byte ? new Uint8Array(1) : undefined);
    first.catch(() => {}); second.catch(() => {});
    let secondSettled = false;
    second.then(() => { secondSettled = true; }, () => { secondSettled = true; });
    try {
      await ticks();
      assert.deepEqual([pulls, gets, calls, secondSettled], [1, 1, 1, false]);
      finish();
      const items = await Promise.all([first, second]);
      assert.deepEqual(items.map(item => byte ? item.value[0] : item.value), [1, 2]);
      await reader.closed;
      assert.equal(pulls, 2);
    } finally { reader.releaseLock(); }
    assert.equal(stream.locked, false);
  }
});
test('WebIDL readable pull conversion failures reject pending reads with exact identity', async () => {
  for (const byte of [false, true]) {
    for (const mode of ['throw', 'reject']) {
      for (const reason of [undefined, false, Object.freeze({ pull: true })]) {
        const api = candidate();
        let controller, gets = 0, calls = 0, pulls = 0;
        const returned = Promise.resolve();
        Object.defineProperty(returned, 'then', { get() {
          gets++;
          if (mode === 'throw') throw reason;
          return function (resolve, reject) { calls++; reject(reason); };
        } });
        const source = { start(c) { controller = c; }, pull() { pulls++; return returned; } };
        if (byte) source.type = 'bytes';
        const stream = new api.ReadableStream(source, { highWaterMark: 0 });
        const reader = stream.getReader(byte ? { mode: 'byob' } : undefined);
        const results = [reader.read(byte ? new Uint8Array(1) : undefined),
          reader.read(byte ? new Uint8Array(1) : undefined), reader.closed]
          .map(promise => promise.then(() => false, error => Object.is(error, reason)));
        try {
          await ticks();
          assert.deepEqual([gets, calls, pulls], [1, mode === 'throw' ? 0 : 1, 1]);
          assert.deepEqual(await Promise.all(results), [true, true, true]);
          assert.equal(controller.desiredSize, null);
        } finally { reader.releaseLock(); }
      }
    }
  }
});
test('WebIDL readable cancel adoption waits for cleanup after reentrant closure', async () => {
  for (const byte of [false, true]) {
    for (const mode of ['resolve', 'reject', 'throw']) {
      const api = candidate(), reason = false;
      let controller, reader, recancel, finish, gets = 0, calls = 0, cancels = 0, received;
      const returned = Promise.resolve();
      Object.defineProperty(returned, 'then', { get() {
        gets++;
        recancel = reader.cancel('again');
        controller.error('late error');
        if (mode === 'throw') throw reason;
        return function (resolve, reject) {
          calls++; finish = () => mode === 'reject' ? reject(reason) : resolve('ignored');
        };
      } });
      const source = { start(c) { controller = c; }, cancel(value) { cancels++; received = value; return returned; } };
      if (byte) source.type = 'bytes';
      const stream = new api.ReadableStream(source, { highWaterMark: 0 });
      reader = stream.getReader(byte ? { mode: 'byob' } : undefined);
      const pending = reader.read(byte ? new Uint8Array(1) : undefined);
      let settled = false;
      const cancellation = reader.cancel('original').then(value => {
        settled = true; return { ok: true, value };
      }, error => { settled = true; return { ok: false, error }; });
      try {
        await ticks();
        assert.deepEqual([gets, calls, cancels, received], [1, mode === 'throw' ? 0 : 1, 1, 'original']);
        assert.deepEqual(await pending, { value: undefined, done: true });
        await reader.closed;
        assert.equal(await recancel, undefined);
        if (mode !== 'throw') { assert.equal(settled, false); finish(); }
        assert.deepEqual(await cancellation, mode === 'resolve' ? { ok: true, value: undefined } : { ok: false, error: reason });
        assert.equal(controller.desiredSize, 0);
      } finally { reader.releaseLock(); }
      assert.equal(stream.locked, false);
    }
  }
});
test('WebIDL writable write adoption preserves backpressure across reentrant writes', async () => {
  const api = candidate(), events = [];
  let writer, second, finish, gets = 0, calls = 0;
  const returned = Promise.resolve();
  Object.defineProperty(returned, 'constructor', { get() { throw Error('PromiseResolve inspected constructor'); } });
  Object.defineProperty(returned, 'then', { get() {
    gets++; second = writer.write('second');
    return function (resolve) { calls++; assert.equal(this, returned); finish = resolve; };
  } });
  const stream = new api.WritableStream({
    write(value) { events.push(value); if (value === 'first') return returned; },
    close() { events.push('close'); },
  }, { highWaterMark: 1 });
  writer = stream.getWriter(); writer.closed.catch(() => {});
  const first = writer.write('first'); first.catch(() => {});
  let ready = false;
  const pressure = writer.ready.then(() => { ready = true; }, () => {});
  try {
    await ticks();
    assert.deepEqual([events, gets, calls, writer.desiredSize, ready], [['first'], 1, 1, -1, false]);
    finish();
    await Promise.all([first, second, pressure]);
    assert.equal(writer.desiredSize, 1);
    await writer.close(); await writer.closed;
    assert.deepEqual(events, ['first', 'second', 'close']);
  } finally { writer.releaseLock(); }
  assert.equal(stream.locked, false);
});
test('WebIDL writable write conversion failures discard queued writes and close', async () => {
  for (const mode of ['throw', 'reject']) {
    for (const reason of [undefined, false, Object.freeze({ write: true })]) {
      const api = candidate(), events = [];
      let gets = 0, calls = 0;
      const returned = Promise.resolve();
      Object.defineProperty(returned, 'then', { get() {
        gets++;
        if (mode === 'throw') throw reason;
        return function (resolve, reject) { calls++; reject(reason); };
      } });
      const stream = new api.WritableStream({
        write(value) { events.push(value); return returned; }, close() { events.push('close'); },
      });
      const writer = stream.getWriter();
      const results = [writer.write('first'), writer.write('second'), writer.close(), writer.closed]
        .map(promise => promise.then(() => false, error => Object.is(error, reason)));
      try {
        await ticks();
        assert.deepEqual([gets, calls], [1, mode === 'throw' ? 0 : 1]);
        assert.deepEqual(await Promise.all(results), [true, true, true, true]);
        await assert.rejects(writer.ready, error => Object.is(error, reason));
        assert.deepEqual(events, ['first']);
        assert.equal(writer.desiredSize, null);
      } finally { writer.releaseLock(); }
    }
  }
});
test('WebIDL writable close adoption owns the result of a reentrant abort', async () => {
  for (const mode of ['resolve', 'reject', 'throw']) {
    for (const reason of [undefined, false, Object.freeze({ close: true })]) {
      const api = candidate(), original = Object.freeze({ abort: true });
      let writer, abort, finish, gets = 0, calls = 0, aborts = 0;
      const returned = Promise.resolve();
      Object.defineProperty(returned, 'then', { get() {
        gets++; abort = writer.abort(original).then(() => mode === 'resolve', error => Object.is(error, reason));
        if (mode === 'throw') throw reason;
        return function (resolve, reject) {
          calls++; finish = () => mode === 'reject' ? reject(reason) : resolve('ignored');
        };
      } });
      const stream = new api.WritableStream({ close() { return returned; }, abort() { aborts++; } });
      writer = stream.getWriter();
      const closed = writer.closed.then(() => mode === 'resolve', error => error === original);
      let settled = false;
      const closing = writer.close().then(value => {
        settled = true; return mode === 'resolve' && value === undefined;
      }, error => { settled = true; return mode !== 'resolve' && Object.is(error, reason); });
      try {
        await ticks();
        assert.deepEqual([gets, calls], [1, mode === 'throw' ? 0 : 1]);
        if (mode !== 'throw') { assert.equal(settled, false); finish(); }
        assert.deepEqual(await Promise.all([closing, abort, closed]), [true, true, true]);
        assert.equal(aborts, 0);
        assert.equal(writer.desiredSize, mode === 'resolve' ? 0 : null);
      } finally { writer.releaseLock(); }
      assert.equal(stream.locked, false);
    }
  }
});
test('WebIDL writable abort adoption awaits cleanup without replacing the stored error', async () => {
  for (const mode of ['resolve', 'reject', 'throw']) {
    for (const reason of [undefined, false, Object.freeze({ cleanup: true })]) {
      const api = candidate(), original = Object.freeze({ abort: true });
      let writer, controller, reabort, finish, gets = 0, calls = 0, aborts = 0, received;
      const returned = Promise.resolve();
      Object.defineProperty(returned, 'then', { get() {
        gets++; reabort = writer.abort('again'); controller.error('late error');
        if (mode === 'throw') throw reason;
        return function (resolve, reject) {
          calls++; finish = () => mode === 'reject' ? reject(reason) : resolve('ignored');
        };
      } });
      const stream = new api.WritableStream({
        start(c) { controller = c; }, abort(value) { aborts++; received = value; return returned; },
      });
      writer = stream.getWriter();
      let terminal = false, settled = false;
      const closed = writer.closed.then(() => false, error => { terminal = true; return error === original; });
      const abort = writer.abort(original).then(value => {
        settled = true; return mode === 'resolve' && value === undefined;
      }, error => { settled = true; return mode !== 'resolve' && Object.is(error, reason); });
      try {
        await ticks();
        assert.deepEqual([gets, calls, aborts, received], [1, mode === 'throw' ? 0 : 1, 1, original]);
        assert.equal(await reabort, undefined);
        if (mode !== 'throw') { assert.deepEqual([settled, terminal], [false, false]); finish(); }
        assert.deepEqual(await Promise.all([abort, closed]), [true, true]);
        assert.equal(controller.signal.aborted, true);
        assert.equal(controller.signal.reason, original);
      } finally { writer.releaseLock(); }
      assert.equal(stream.locked, false);
    }
  }
});
test('from preserves PromiseResolve for async iterator next and return results', async () => {
  const api = candidate();
  let gets = 0, returns = 0, received;
  const next = Promise.resolve({ value: 42, done: false }), finish = Promise.resolve({});
  for (const promise of [next, finish]) {
    Object.defineProperty(promise, 'then', { get() { gets++; throw Error('iterator result re-adopted'); } });
  }
  const stream = api.ReadableStream.from({
    [Symbol.asyncIterator]() { return this; }, next() { return next; },
    return(reason) { returns++; received = reason; return finish; },
  });
  const reader = stream.getReader();
  try {
    assert.deepEqual(await reader.read(), { value: 42, done: false });
    await reader.cancel(false); await reader.closed;
    assert.deepEqual([gets, returns, received], [0, 1, false]);
  } finally { reader.releaseLock(); }
});
test('transform startup cancellation completes before a concurrent controller failure finishes erroring', async () => {
  for (const action of ['error', 'terminate']) {
    for (const reason of [undefined, false, Object.freeze({ controller: true })]) {
      const observed = await both(async api => {
        let controller, starts = 0;
        const stream = new api.TransformStream({ start(c) { controller = c; starts++; } });
        const writer = stream.writable.getWriter();
        const closed = writer.closed.then(() => false,
          error => action === 'terminate' ? error instanceof TypeError : Object.is(error, reason));
        const cleanup = stream.readable.cancel('reader cancelled');
        if (action === 'error') controller.error(reason); else controller.terminate();
        assert.equal(await cleanup, undefined);
        const failed = await closed;
        const reader = stream.readable.getReader();
        assert.deepEqual(await reader.read(), { value: undefined, done: true });
        reader.releaseLock(); writer.releaseLock();
        return [starts, failed, stream.readable.locked, stream.writable.locked];
      });
      assert.deepEqual(observed, [1, true, false, false]);
    }
  }
});
test('transform abort before startup and concurrent readable cancellation preserve successful cleanup', async () => {
  for (const reason of [undefined, false, Object.freeze({ writer: true })]) {
    const observed = await both(async api => {
      let cancels = 0, received;
      const stream = new api.TransformStream({ cancel(value) { cancels++; received = value; } });
      const writer = stream.writable.getWriter();
      const closed = writer.closed.then(() => false, error => Object.is(error, reason));
      const abort = writer.abort(reason);
      const cleanup = stream.readable.cancel('reader cancelled');
      assert.deepEqual(await Promise.all([abort, cleanup]), [undefined, undefined]);
      const failed = await closed;
      writer.releaseLock();
      return [cancels, received, failed, stream.readable.locked, stream.writable.locked];
    });
    assert.deepEqual(observed, [1, 'reader cancelled', true, false, false]);
  }
});
test('WebIDL transform callback promises preserve overridden then failures on both endpoints', async () => {
  // https://webidl.spec.whatwg.org/#js-to-promise creates a fresh capability.
  // Node 24 skips own then overrides for these callback results, so this is
  // normative coverage rather than a Node differential assertion.
  for (const action of ['transform', 'flush', 'cancel', 'abort']) {
    for (const mode of ['reject', 'throw']) {
      for (const reason of [undefined, false, Object.freeze({ callback: true })]) {
        const observed = await (async () => {
          const api = candidate();
          let gets = 0, calls = 0, callbacks = 0;
          const promise = Promise.resolve();
          Object.defineProperty(promise, 'then', {
            get() {
              gets++;
              if (mode === 'throw') throw reason;
              return function (resolve, reject) { calls++; reject(reason); };
            },
          });
          const transformer = {};
          transformer[action === 'abort' ? 'cancel' : action] = function () { callbacks++; return promise; };
          const stream = new api.TransformStream(transformer, undefined, { highWaterMark: 1 });
          const writer = stream.writable.getWriter();
          writer.closed.catch(() => {});
          const reader = action === 'cancel' ? undefined : stream.readable.getReader();
          if (reader !== undefined) reader.closed.catch(() => {});
          const operation = action === 'transform' ? writer.write('input') : action === 'flush' ? writer.close() :
            action === 'cancel' ? stream.readable.cancel('original') : writer.abort('original');
          try {
            await assert.rejects(operation, error => Object.is(error, reason));
            const opposite = action === 'cancel' ? writer.closed : reader.closed;
            await assert.rejects(opposite, error => Object.is(error, reason));
            return [gets, calls, callbacks];
          } finally {
            if (reader !== undefined) reader.releaseLock();
            writer.releaseLock();
          }
        })();
        assert.deepEqual(observed, [1, mode === 'throw' ? 0 : 1, 1]);
      }
    }
  }
});
test('transform asynchronous cancellation cannot hide a reentrant error behind startup', async () => {
  for (const reason of [undefined, false, Object.freeze({ cancellation: true })]) {
    await both(async api => {
      let controller, calls = 0;
      const stream = new api.TransformStream({
        start(c) { controller = c; },
        async cancel() { calls++; controller.error(reason); },
      });
      const writer = stream.writable.getWriter();
      writer.closed.catch(() => {});
      const cleanup = stream.readable.cancel('original');
      const closing = writer.close();
      await Promise.all([
        assert.rejects(cleanup, error => Object.is(error, reason)),
        assert.rejects(closing, error => Object.is(error, reason)),
        assert.rejects(writer.closed, error => Object.is(error, reason)),
      ]);
      writer.releaseLock();
      assert.equal(calls, 1);
      return [stream.readable.locked, stream.writable.locked];
    });
  }
});
test('invalid size errors discard queued values and preserve thrown identity', async () => {
  for(const api of [reference,candidate()]) {
    const error={sizing:true};let c;const s=new api.ReadableStream({start(x){c=x;}},{size(){throw error;}});
    assert.throws(()=>c.enqueue(1),e=>e===error);await assert.rejects(s.getReader().read(),e=>e===error);
    for(const size of [-1,NaN,Infinity]) {
      let c;const s=new api.ReadableStream({start(x){c=x;}},{size(){return size;}});
      assert.throws(()=>c.enqueue(1),RangeError);await assert.rejects(s.getReader().read(),RangeError);
    }
  }
});
test('queue strategies share stable size functions and do not coerce byteLength', async () => {
  await both(async api => {
    const c=new api.CountQueuingStrategy({highWaterMark:'3'}),b=new api.ByteLengthQueuingStrategy({highWaterMark:4});
    return [c.highWaterMark,b.highWaterMark,c.size(null),b.size({byteLength:'2'}),c.size===new api.CountQueuingStrategy({highWaterMark:1}).size];
  });
});
test('invalid receiver, locked stream and invalid options never get read access', async () => {
  for(const api of [reference,candidate()]) {
    assert.throws(()=>new api.ReadableStreamDefaultReader({}),TypeError);
    assert.throws(()=>new api.ReadableStreamDefaultController(),TypeError);
    const s=new api.ReadableStream({}, {highWaterMark:0});const r=s.getReader();
    assert.throws(()=>s.getReader(),TypeError);await assert.rejects(s.cancel(),TypeError);r.releaseLock();
    for(const h of [-1,NaN,Symbol('x'),1n])assert.throws(()=>new api.ReadableStream({}, {highWaterMark:h}));
    for(const source of [4,{pull:3},{cancel:3},{start:3}])assert.throws(()=>new api.ReadableStream(source));
  }
});
test('callback coercion and synchronous iterator method lookup stay observable', async () => {
  const api=candidate();
  for(const source of [{cancel:null},{start:false}]) {
    assert.doesNotThrow(()=>new reference.ReadableStream(source));
    assert.throws(()=>new api.ReadableStream(source),TypeError);
  }
  const replacement = Error('replacement');
  function mutable(api) {
    let gets = 0, calls = 0;
    const iterator = {
      [Symbol.iterator]() { return this; },
      get next() {
        gets++;
        return function () {
          assert.equal(this, iterator);
          return { value: ++calls, done: calls > 1 };
        };
      }
    };
    const stream=api.ReadableStream.from(iterator);
    const before = gets;
    Object.defineProperty(iterator, 'next', {
      get() { gets++; return () => { throw replacement; }; }
    });
    return { stream, counts: () => [before, gets, calls] };
  }
  async function checkSnapshot(run) {
    assert.deepEqual(await collect(run.stream), [1]);
    assert.deepEqual(run.counts(), [1, 1, 2]);
    assert.equal(run.stream.locked, false);
  }
  const [major, minor] = process.versions.node.split('.').map(Number);
  const live = mutable(reference);
  // Node captured next once starting in 24.21 and 26.8. Older releases
  // called the replacement, including builds that read next at setup.
  if ((major === 24 && minor >= 21) || (major === 26 && minor >= 8) || major > 26) {
    await checkSnapshot(live);
  } else {
    await assert.rejects(collect(live.stream), error => error === replacement);
    assert.equal(live.counts()[2], 0);
  }
  await checkSnapshot(mutable(api));
});
test('byte streams transfer queued bytes while default streams reject BYOB readers', async () => {
  await both(async api => {
    const input=new Uint8Array([40,42]);
    const s=new api.ReadableStream({type:'bytes',start(c){c.enqueue(input);c.close();}});
    assert.equal(input.byteLength,0);
    const r=s.getReader({mode:'byob'}),item=await r.read(new Uint8Array(4));
    assert.equal(item.done,false);assert.deepEqual(Array.from(item.value),[40,42]);
    assert.equal((await r.read(new Uint8Array(1))).done,true);r.releaseLock();
    assert.throws(()=>new api.ReadableStream().getReader({mode:'byob'}),TypeError);
    return s.locked;
  });
});
test('long pull/read workload retains only live queue entries', async () => {
  await both(async api => {
    let n=0;const s=new api.ReadableStream({pull(c){if(n===4096)c.close();else c.enqueue(n++);}});
    let count=0,sum=0;for await(const value of s){count++;sum+=value;}
    return [count,sum,s.locked];
  });
});

test('writable queues callbacks in order and includes in-flight size in backpressure', async () => {
  assert.deepEqual(await both(async api => {
    const start=deferred(), first=deferred(), events=[]; let active=0,max=0,controller;
    const s=new api.WritableStream({start(c){controller=c;return start.promise;},
      async write(value){events.push('write:'+value);active++;max=Math.max(max,active);if(value==='ab')await first.promise;active--;},
      close(){events.push('close');}},{highWaterMark:3,size(x){return x.length;}});
    const w=s.getWriter(); const before=w.ready;await before;
    const a=w.write('ab'),b=w.write('cd');const pressure=w.ready;
    const sizes=[w.desiredSize];await ticks();assert.deepEqual(events,[]);
    start.resolve();await ticks();sizes.push(w.desiredSize);assert.deepEqual(events,['write:ab']);
    first.resolve();await Promise.all([a,b,pressure]);sizes.push(w.desiredSize);
    await w.close();await w.closed; sizes.push(w.desiredSize);const signal=controller.signal.aborted;
    w.releaseLock();return [events,sizes,max,before===pressure,signal,s.locked];
  }),[['write:ab','write:cd','close'],[-1,-1,3,0],1,false,false,false]);
});
test('close waits for queued writes and releases ready even at zero high water mark', async () => {
  await both(async api => {
    const gate=deferred(),events=[];const s=new api.WritableStream({write(x){events.push(x);return gate.promise;},close(){events.push('closed');}},{highWaterMark:0});
    const w=s.getWriter();const a=w.write(1),b=w.write(2),closing=w.close();await w.ready;
    await ticks();assert.deepEqual(events,[1]);gate.resolve();await Promise.all([a,b,closing,w.closed]);
    await assert.rejects(w.write(3),TypeError);await assert.rejects(w.close(),TypeError);
    w.releaseLock();return [events,s.locked];
  });
});
test('writable rejection preserves original falsy errors across queued work', async () => {
  for(const reason of [undefined,null,false,0,'',Object.freeze({failure:true})]) {
    for(const api of [reference,candidate()]) {
      const seen=[];const s=new api.WritableStream({write(value){seen.push(value);throw reason;}});const w=s.getWriter();
      const promises=[w.write(1),w.write(2),w.close(),w.closed];
      await Promise.all(promises.map(p=>p.then(()=>{throw Error('unexpected fulfillment');},error=>assert.equal(error,reason))));
      await assert.rejects(w.ready,error=>error===reason);
      assert.deepEqual(seen,[1]);assert.equal(w.desiredSize,null);w.releaseLock();
    }
  }
});
test('writer release does not cancel previously accepted writes or close', async () => {
  await both(async api => {
    const gate=deferred(),events=[];const s=new api.WritableStream({write(x){events.push(x);return gate.promise;},close(){events.push('close');}});
    const a=s.getWriter();const write=a.write(1);const closed=a.closed;a.releaseLock();await assert.rejects(closed,TypeError);
    await assert.rejects(a.write(2),TypeError);assert.throws(()=>a.desiredSize,TypeError);
    const b=s.getWriter();const closing=b.close();gate.resolve();await Promise.all([write,closing,b.closed]);b.releaseLock();
    return [events,s.locked];
  });
});
test('abort signals immediately, waits for active write, and rejects unstarted writes', async () => {
  await both(async api => {
    const gate=deferred(),abortGate=deferred(),events=[];let c;
    const s=new api.WritableStream({start(x){c=x;},write(x){events.push(x);return gate.promise;},abort(reason){events.push(reason);return abortGate.promise;}});
    const w=s.getWriter();const a=w.write(1),b=w.write(2);const later=b.catch(x=>x);await ticks();
    const abort=w.abort('stop');const same=abort===w.abort('ignored');const observed=[c.signal.aborted,c.signal.reason];
    await ticks();assert.deepEqual(events,[1]);gate.resolve();await a;const failure=await later;
    await ticks();assert.deepEqual(events,[1,'stop']);abortGate.resolve();await abort;await assert.rejects(w.closed,e=>e==='stop');w.releaseLock();
    return [events,same,observed,failure,s.locked];
  });
});
test('successful in-flight close wins racing abort and never calls abort algorithm', async () => {
  await both(async api => {
    const gate=deferred(),events=[];const s=new api.WritableStream({close(){events.push('close');return gate.promise;},abort(){events.push('abort');}});
    const w=s.getWriter();const closing=w.close();await ticks();const abort=w.abort('late');gate.resolve();
    await Promise.all([closing,abort,w.closed]);const desired=w.desiredSize;w.releaseLock();return [events,desired,s.locked];
  });
});
test('failing in-flight close rejects both close and concurrent abort', async () => {
  for(const api of [reference,candidate()]) {
    const failure={close:true},gate=deferred();const s=new api.WritableStream({close(){return gate.promise;}});
    const w=s.getWriter();const closing=w.close();await ticks();const abort=w.abort('abort');
    const checks=[assert.rejects(closing,e=>e===failure),assert.rejects(abort,e=>e===failure),assert.rejects(w.closed,e=>e==='abort')];
    gate.reject(failure);await Promise.all(checks);w.releaseLock();
  }
});
test('erroring plus abort keeps the first error and does not invoke the sink abort', async () => {
  await both(async api => {
    let c,aborts=0;const gate=deferred(),s=new api.WritableStream({start(x){c=x;},write(){return gate.promise;},abort(){aborts++;}});
    const w=s.getWriter(),first=w.write(1),second=w.write(2);const rejectedSecond=second.catch(x=>x);await ticks();
    c.error('first');const abort=w.abort('second');const rejectedAbort=abort.catch(x=>x);gate.resolve();await first;
    const values=await Promise.all([rejectedSecond,rejectedAbort,w.closed.catch(x=>x)]);w.releaseLock();return [aborts,values,c.signal.reason];
  });
});
test('abort during unresolved start waits and preserves first failure', async () => {
  await both(async api => {
    const gate=deferred(),seen=[];const s=new api.WritableStream({start(){return gate.promise;},write(){seen.push('write');},abort(x){seen.push(x);}});
    const w=s.getWriter();const p=w.write(1).catch(x=>x);const abort=w.abort('cancel');await ticks();assert.deepEqual(seen,[]);
    gate.reject('start failed');const value=await p;await abort;await assert.rejects(w.closed,x=>x==='cancel');w.releaseLock();return [seen,value];
  });
});
test('a rejecting abort algorithm changes abort result but not the stream stored error', async () => {
  await both(async api => {
    const s=new api.WritableStream({abort(){throw 'cleanup';}});const w=s.getWriter();
    const value=await w.abort('cancel').catch(x=>x);const closed=await w.closed.catch(x=>x);await w.abort('again');w.releaseLock();return [value,closed];
  });
});
test('writable size callbacks cannot publish after reentrant lock release or close', async () => {
  await both(async api => {
    let writer,calls=0;const s=new api.WritableStream({write(){calls++;}},{size(){writer.releaseLock();return 1;}});
    writer=s.getWriter();await assert.rejects(writer.write('x'),TypeError);const next=s.getWriter();await next.close();next.releaseLock();
    let closing,w;const second=new api.WritableStream({write(){calls++;}},{size(){closing=w.close();return 1;}});w=second.getWriter();
    await assert.rejects(w.write('x'),TypeError);await closing;w.releaseLock();return [calls,s.locked,second.locked];
  });
});
test('writable start, strategy and lock failures do not fabricate success', async () => {
  for(const api of [reference,candidate()]) {
    const failure={start:true};assert.throws(()=>new api.WritableStream({start(){throw failure;}}),e=>e===failure);
    const w=new api.WritableStream({start(){return Promise.reject(failure);}}).getWriter();
    await assert.rejects(w.write(1),e=>e===failure);await assert.rejects(w.closed,e=>e===failure);w.releaseLock();
    assert.throws(()=>new api.WritableStreamDefaultWriter({}),TypeError);assert.throws(()=>new api.WritableStreamDefaultController(),TypeError);
    const s=new api.WritableStream(),writer=s.getWriter();assert.throws(()=>s.getWriter(),TypeError);await assert.rejects(s.close(),TypeError);await assert.rejects(s.abort(),TypeError);writer.releaseLock();await s.close();
  }
});
test('stream requests do not depend on the public Promise.withResolvers static', async () => {
  const context = vm.createContext({AbortController, AbortSignal, EventTarget});
  vm.runInContext(`Object.defineProperty(Promise, 'withResolvers', {
    get() { throw new Error('unexpected promise factory lookup'); }
  })`, context);
  const api = vm.runInContext(source, context);
  let push;
  const reader = new api.ReadableStream({ start(c) { push = c; } }).getReader();
  const next = reader.read();
  push.enqueue(14);
  push.close();
  const values = [];
  const writer = new api.WritableStream({ write(n) { values.push(n); } }).getWriter();
  await writer.write((await next).value);
  await writer.close();
  assert.equal((await reader.read()).done, true);
  assert.deepEqual(values, [14]);
  reader.releaseLock();
  writer.releaseLock();
});
test('writer.ready survives unobserved pressure cycles, close and a replacement writer', async () => {
  for (const api of [reference, candidate()]) {
    const pending = [], events = [];
    const sink = {
      write(value, controller) {
        assert.equal(this, sink);
        assert.equal(arguments.length, 2);
        assert(controller instanceof api.WritableStreamDefaultController);
        const step = deferred();
        pending.push(step);
        events.push(value);
        return step.promise;
      },
    };
    Object.defineProperty(sink.write, 'call', {get() { throw Error('unexpected .call'); }});
    const stream = new api.WritableStream(sink);
    const first = stream.getWriter();
    const initial = first.ready;
    await initial;
    const a = first.write(undefined);
    const pressure = first.ready;
    assert.notEqual(pressure, initial);
    assert.equal(first.ready, pressure);
    pending[0].resolve();
    await Promise.all([pressure, a]);
    assert.equal(first.ready, pressure);

    const b = first.write(2);
    pending[1].resolve();
    await b;
    const after = first.ready;
    assert.notEqual(after, pressure);
    assert.equal(first.ready, after);
    await after;

    const c = first.write(3);
    first.releaseLock();
    await assert.rejects(first.ready, TypeError);
    await assert.rejects(first.closed, TypeError);
    const replacement = stream.getWriter();
    let free = false;
    const ready = replacement.ready.then(() => { free = true; });
    await ticks();
    assert.equal(free, false);
    pending[2].resolve();
    await Promise.all([c, ready]);
    assert.equal(free, true);
    const d = replacement.write(4);
    const closing = replacement.close();
    const final = replacement.ready;
    assert.equal(final, replacement.ready);
    await final;
    pending[3].resolve();
    await Promise.all([d, closing, replacement.closed]);
    replacement.releaseLock();
    assert.deepEqual(events, [undefined, 2, 3, 4]);
    assert.equal(stream.locked, false);
  }
});
test('late ready observation keeps an error even if the current write succeeds', async () => {
  for (const api of [reference, candidate()]) {
    const failure = { reason: 'downstream close' };
    const finished = deferred();
    let controller;
    const stream = new api.WritableStream({
      write(chunk, control) { controller = control; return finished.promise; },
    });
    const w = stream.getWriter();
    await w.ready;
    const write = w.write('drain');
    controller.error(failure);
    const ready = w.ready;
    assert.equal(w.ready, ready);
    await assert.rejects(ready, e => e === failure);
    finished.resolve();
    await write;
    await assert.rejects(w.closed, e => e === failure);
    assert.equal(w.ready, ready);
    w.releaseLock();
  }
});
test('pull and write respect callback receivers, arity, and callable thenables', async () => {
  for (const api of [reference, candidate()]) {
    const events = [];
    function result(label) {
      function action() { throw Error('thenable invoked instead of adopted'); }
      action.then = function (resolve) {
        assert.equal(this, action);
        events.push(label);
        resolve();
      };
      return action;
    }
    let n = 0;
    const source = {
      pull(c) {
        assert.equal(this, source);
        assert.equal(arguments.length, 1);
        if (++n === 3) { c.close(); return null; }
        c.enqueue(n);
        return result('pull' + n);
      }
    };
    Object.defineProperty(source.pull, 'call', {get() { throw Error('unexpected .call'); }});
    const sink = {
      write(n, c) {
        assert.equal(this, sink);
        assert.equal(arguments.length, 2);
        assert(c instanceof api.WritableStreamDefaultController);
        return result('write' + n);
      }
    };
    const reader = new api.ReadableStream(source, { highWaterMark: 0 }).getReader();
    const writer = new api.WritableStream(sink).getWriter();
    for (let i = 0; i < 2; i++) await writer.write((await reader.read()).value);
    assert.equal((await reader.read()).done, true);
    await writer.close();
    assert.deepEqual(events, ['pull1', 'write1', 'pull2', 'write2']);
    reader.releaseLock();
    writer.releaseLock();
  }
});
test('thousands of queued writes finish without overlapping sink callbacks', async () => {
  assert.deepEqual(await both(async api => {
    let count=0,sum=0;const s=new api.WritableStream({async write(n){await Promise.resolve();count++;sum+=n;}});
    const w=s.getWriter(),pending=[];for(let n=0;n<2048;n++)pending.push(w.write(n));const close=w.close();
    await Promise.all(pending);await close;w.releaseLock();return [count,sum,s.locked];
  }),[2048,2096128,false]);
});

test('pipeTo drains every queued chunk, awaits sink close, and releases both locks', async () => {
  await both(async api => {
    const values=[],close=deferred();const r=new api.ReadableStream({start(c){c.enqueue(1);c.enqueue(2);c.close();}});
    const w=new api.WritableStream({write(value){values.push(value);},close(){values.push('close');return close.promise;}});
    let done=false;const p=r.pipeTo(w).then(()=>{done=true;});assert.equal(r.locked,true);assert.equal(w.locked,true);
    await ticks(30);assert.deepEqual(values,[1,2,'close']);assert.equal(done,false);close.resolve();await p;
    return [values,done,r.locked,w.locked];
  });
});
test('pipe fills the admitted writable queue without overlapping writes or whole-stream collection', async () => {
  assert.deepEqual(await both(async api => {
    const gate=deferred();let reads=0,active=0,max=0;const values=[];
    const r=new api.ReadableStream({pull(c){if(reads===6)c.close();else c.enqueue(++reads);}},{highWaterMark:0});
    const w=new api.WritableStream({async write(value){active++;max=Math.max(max,active);if(value===1)await gate.promise;values.push(value);active--;}},{highWaterMark:3});
    const p=r.pipeTo(w);await ticks(40);const early=reads;assert.equal(values.length,0);gate.resolve();await p;
    return [early,values,max,r.locked,w.locked];
  }),[3,[1,2,3,4,5,6],1,false,false]);
});
test('pipe source failure aborts destination with the original error', async () => {
  await both(async api => {
    const reason={source:true},events=[];let c;const r=new api.ReadableStream({start(x){c=x;}},{highWaterMark:0});
    const w=new api.WritableStream({abort(e){events.push(e===reason);}});const p=r.pipeTo(w);
    c.error(reason);await assert.rejects(p,e=>e===reason);return [events,r.locked,w.locked];
  });
});
test('pipe destination failure cancels a stalled source without waiting for its next chunk', async () => {
  await both(async api => {
    const reason={sink:true},events=[];let c;
    const r=new api.ReadableStream({pull(){return new Promise(()=>{});},cancel(e){events.push(e===reason);}},{highWaterMark:0});
    const w=new api.WritableStream({start(x){c=x;}});const p=r.pipeTo(w);await ticks();c.error(reason);
    await assert.rejects(p,e=>e===reason);return [events,r.locked,w.locked];
  });
});
test('pipe preventClose permits an unlocked destination to receive later writes', async () => {
  await both(async api => {
    const out=[];let closed=0;const r=api.ReadableStream.from([1,2]);const w=new api.WritableStream({write(x){out.push(x);},close(){closed++;}});
    await r.pipeTo(w,{preventClose:true});const a=w.getWriter();await a.write(3);await a.close();a.releaseLock();return [out,closed,r.locked,w.locked];
  });
});
test('pipe preventAbort and preventCancel preserve the opposite endpoint', async () => {
  await both(async api => {
    let source;const r=new api.ReadableStream({start(c){source=c;}}),out=[];const w=new api.WritableStream({write(x){out.push(x);},abort(){out.push('abort');}});
    const p=r.pipeTo(w,{preventAbort:true});source.error('bad source');await assert.rejects(p,e=>e==='bad source');
    const writer=w.getWriter();await writer.write(1);await writer.close();writer.releaseLock();
    let cancelled=0,control;const r2=new api.ReadableStream({start(c){control=c;},cancel(){cancelled++;}},{highWaterMark:0});
    const w2=new api.WritableStream({write(){throw 'bad sink';}});const p2=r2.pipeTo(w2,{preventCancel:true});control.enqueue(2);
    await assert.rejects(p2,e=>e==='bad sink');control.enqueue(3);control.close();const values=await collect(r2);return [out,cancelled,values,r2.locked,w2.locked];
  });
});
test('already-aborted and mid-read signals stop both pipe endpoints and preserve causes', async () => {
  for(const pre of [true,false])await both(async api => {
    const signal=new AbortController(),reason={abort:true},seen=[];let pulls=0;
    const r=new api.ReadableStream({pull(){pulls++;return new Promise(()=>{});},cancel(e){seen.push(['cancel',e===reason]);}},{highWaterMark:0});
    const w=new api.WritableStream({abort(e){seen.push(['abort',e===reason]);}});if(pre)signal.abort(reason);
    const p=r.pipeTo(w,{signal:signal.signal});if(!pre){await ticks();signal.abort(reason);}
    await assert.rejects(p,e=>e===reason);return [seen,pulls,r.locked,w.locked];
  });
});
test('pipe cancellation survives public stopImmediatePropagation', async () => {
  for(const api of [reference,candidate()]) {
    const a=new AbortController();a.signal.addEventListener('abort',e=>e.stopImmediatePropagation());
    let cancelled=0;const r=new api.ReadableStream({cancel(){cancelled++;}},{highWaterMark:0});const w=new api.WritableStream();
    const p=r.pipeTo(w,{signal:a.signal});await ticks();assert.equal(cancelled,0);
    a.abort('real');await assert.rejects(p,e=>e==='real');assert.equal(cancelled,1);assert.equal(r.locked,false);assert.equal(w.locked,false);
  }
});
test('record Node 22 synthetic-event cancellation difference, not parity', async () => {
  for(const api of [reference,candidate()]) {
    const a=new AbortController();let cancelled=0;
    const r=new api.ReadableStream({cancel(){cancelled++;}},{highWaterMark:0}),w=new api.WritableStream();
    const p=r.pipeTo(w,{signal:a.signal}).then(()=>({fulfilled:true}),error=>({error}));
    a.signal.dispatchEvent(new Event('abort'));await ticks(20);
    if(api===reference) { assert.equal(cancelled,1);assert.deepEqual(await p,{error:undefined}); }
    else { assert.equal(cancelled,0);a.abort('real');assert.deepEqual(await p,{error:'real'});assert.equal(cancelled,1); }
    assert.equal(r.locked,false);assert.equal(w.locked,false);
  }
});
test('pipe abort prevent flags suppress only their corresponding cleanup', async () => {
  for(const preventAbort of [false,true])for(const preventCancel of [false,true])await both(async api => {
    const a=new AbortController(),events=[];const r=new api.ReadableStream({cancel(){events.push('cancel');}},{highWaterMark:0});const w=new api.WritableStream({abort(){events.push('abort');}});
    const p=r.pipeTo(w,{signal:a.signal,preventAbort,preventCancel});a.abort('stop');await assert.rejects(p,e=>e==='stop');return [events,r.locked,w.locked];
  });
});
test('pipe cleanup failure replaces the original pipe error and still releases locks', async () => {
  await both(async api => {
    const r=new api.ReadableStream({start(c){c.error('original');}});const w=new api.WritableStream({abort(){throw 'cleanup';}});
    const failure=await r.pipeTo(w).catch(e=>e);return [failure,r.locked,w.locked];
  });
});
test('pipe does not call replaceable public reader and writer operations', async () => {
  for(const api of [reference,candidate()]) {
    const out=[];const r=api.ReadableStream.from([1,2]);const w=new api.WritableStream({write(x){out.push(x);}});
    const oldRead=api.ReadableStreamDefaultReader.prototype.read,oldWrite=api.WritableStreamDefaultWriter.prototype.write;
    try {
      api.ReadableStreamDefaultReader.prototype.read=()=>{throw Error('public read');};
      api.WritableStreamDefaultWriter.prototype.write=()=>{throw Error('public write');};
      r.getReader=()=>{throw Error('public getReader');};w.getWriter=()=>{throw Error('public getWriter');};
      await r.pipeTo(w);assert.deepEqual(out,[1,2]);
    }finally{api.ReadableStreamDefaultReader.prototype.read=oldRead;api.WritableStreamDefaultWriter.prototype.write=oldWrite;}
  }
});
test('pipe invalid endpoints and options reject without stealing a lock', async () => {
  for(const api of [reference,candidate()]) {
    const r=new api.ReadableStream({}, {highWaterMark:0}),w=new api.WritableStream();
    await assert.rejects(r.pipeTo({}),TypeError);await assert.rejects(r.pipeTo(w,{signal:{}}),TypeError);
    const lock=w.getWriter();await assert.rejects(r.pipeTo(w),TypeError);assert.equal(r.locked,false);lock.releaseLock();
    assert.throws(()=>r.pipeThrough({readable:{},writable:w}),TypeError);assert.equal(w.locked,false);
    await w.close();await assert.rejects(r.pipeTo(w),TypeError);assert.equal(r.locked,false);
  }
});
test('empty closed source finishes even with a zero-capacity writable', async () => {
  await both(async api => {
    let closed=0;const r=new api.ReadableStream({start(c){c.close();}}),w=new api.WritableStream({close(){closed++;}},{highWaterMark:0});
    await r.pipeTo(w);return [closed,r.locked,w.locked];
  });
});
test('transform pipelines serialize callbacks, preserve order and await asynchronous flush', async () => {
  assert.deepEqual(await both(async api => {
    let active=0,max=0;const out=[];const t=new api.TransformStream({async transform(x,c){active++;max=Math.max(max,active);await Promise.resolve();c.enqueue(x*2);active--;},async flush(c){await Promise.resolve();c.enqueue('end');}});
    const readable=api.ReadableStream.from([1,2,3]).pipeThrough(t);
    await readable.pipeTo(new api.WritableStream({write(x){out.push(x);}}));return [out,max,t.readable.locked,t.writable.locked];
  }),[[2,4,6,'end'],1,false,false]);
});
test('default transform backpressure blocks writes until the readable is consumed', async () => {
  await both(async api => {
    let calls=0;const t=new api.TransformStream({transform(x,c){calls++;c.enqueue(x);}});const w=t.writable.getWriter();let finished=false;
    const p=w.write(42).then(()=>{finished=true;});await ticks(30);assert.equal(calls,0);assert.equal(finished,false);
    const r=t.readable.getReader();const value=await r.read();await p;await w.close();await r.read();r.releaseLock();w.releaseLock();return [value,calls,t.readable.locked,t.writable.locked];
  });
});
test('identity transforms and custom readable high water marks support prefill', async () => {
  await both(async api => {
    const t=new api.TransformStream(undefined,{highWaterMark:4},{highWaterMark:2});const w=t.writable.getWriter();
    await w.write('a');await w.write('b');let third=false;const p=w.write('c').then(()=>{third=true;});await ticks();assert.equal(third,false);
    const reads=collect(t.readable);await p;await w.close();const values=await reads;w.releaseLock();return values;
  });
});
test('transform cancellation unblocks a backpressured writer and calls cancel once', async () => {
  await both(async api => {
    const events=[];const t=new api.TransformStream({cancel(reason){events.push(reason);}});const w=t.writable.getWriter();const write=w.write(1).catch(e=>e);
    await ticks();await t.readable.cancel('stop');const reason=await write;await assert.rejects(w.closed,e=>e==='stop');w.releaseLock();return [events,reason,t.readable.locked,t.writable.locked];
  });
});
test('transform errors propagate to both directions without calling cancel as cleanup', async () => {
  for(const api of [reference,candidate()])for(const reason of [undefined,false,{transform:true}]) {
    let cancels=0;const t=new api.TransformStream({transform(){throw reason;},cancel(){cancels++;}});
    const r=t.readable.getReader(),w=t.writable.getWriter();const read=r.read(),write=w.write(1);
    await Promise.all([read,write,r.closed,w.closed].map(p=>p.then(()=>{throw Error('unexpected success');},e=>assert.equal(e,reason))));
    assert.equal(cancels,0);r.releaseLock();w.releaseLock();
  }
});
test('transform controller error and terminate preserve the correct readable completion', async () => {
  await both(async api => {
    let c;const t=new api.TransformStream({start(x){c=x;}});const w=t.writable.getWriter(),r=t.readable.getReader();
    c.enqueue('last');c.terminate();const a=await r.read(),b=await r.read();await r.closed;await assert.rejects(w.closed,TypeError);r.releaseLock();w.releaseLock();
    return [a,b,t.readable.locked,t.writable.locked];
  });
});
test('transform async start rejection and flush rejection reach both endpoints', async () => {
  for(const api of [reference,candidate()]) {
    const reason={failure:true};const bad=new api.TransformStream({start(){return Promise.reject(reason);}});
    const a=bad.readable.getReader(),b=bad.writable.getWriter();await assert.rejects(a.read(),e=>e===reason);await assert.rejects(b.write(1),e=>e===reason);a.releaseLock();b.releaseLock();
    const flush=new api.TransformStream({flush(){throw reason;}});const r=flush.readable.getReader(),w=flush.writable.getWriter();
    const read=r.read(),close=w.close();await Promise.all([assert.rejects(read,e=>e===reason),assert.rejects(close,e=>e===reason)]);r.releaseLock();w.releaseLock();
  }
});
test('transform cancellation rejection owns both failure results', async () => {
  await both(async api => {
    const t=new api.TransformStream({cancel(){throw 'cancel failed';}});const w=t.writable.getWriter();const write=w.write(1).catch(e=>e);await ticks();
    const cancel=await t.readable.cancel('stop').catch(e=>e);const closed=await w.closed.catch(e=>e);const value=await write;w.releaseLock();return [cancel,closed,value];
  });
});

test('pipe shutdown flushes a synchronously read chunk before source error cleanup', async () => {
  assert.deepEqual(await both(async api => {
    const out=[];const r=new api.ReadableStream({pull(c){c.enqueue(42);c.error('after read');}},{highWaterMark:0});
    const w=new api.WritableStream({write(x){out.push(x);},abort(x){out.push(x);}});
    const error=await r.pipeTo(w).catch(x=>x);return [out,error,r.locked,w.locked];
  }),[[42,'after read'],'after read',false,false]);
});
test('pipe initial failure precedence and two already-closed endpoints follow state', async () => {
  await both(async api => {
    const r=new api.ReadableStream({start(c){c.error('source first');}}),w=new api.WritableStream();await w.close();
    const first=await r.pipeTo(w).catch(e=>e);
    const r2=new api.ReadableStream({start(c){c.close();}}),w2=new api.WritableStream();await w2.close();
    const second=await r2.pipeTo(w2);return [first,second,r.locked,w.locked,r2.locked,w2.locked];
  });
});

test('controller error releases sizing algorithms before the in-flight write finishes', async () => {
  await both(async api => {
    let c,sizes=0;const gate=deferred();const s=new api.WritableStream({start(x){c=x;},write(){return gate.promise;}},{size(){sizes++;return 1;}});
    const w=s.getWriter(),p=w.write(1);await ticks();c.error('closed to new work');
    await assert.rejects(w.write(2),e=>e==='closed to new work');gate.resolve();await p;await assert.rejects(w.closed,e=>e==='closed to new work');
    w.releaseLock();return sizes;
  });
});


// ReadableStream.from is a Web API, so its sync adapter follows the current
// WHATWG/Web IDL + AsyncFromSyncIteratorContinuation contract. In particular,
// close-on-yield-rejection is newer than ES2020/Node 22. Keep the historical
// Node comparisons above separate from these explicit protocol expectations.
// https://streams.spec.whatwg.org/#readable-stream-from-iterable
// https://webidl.spec.whatwg.org/#js-async-sequence
// https://tc39.es/ecma262/#sec-asyncfromsynciteratorcontinuation
test('from adapts synchronous records without assimilating their then property', async () => {
  async function observe(from) {
    const events = [];
    let calls = 0;
    const iterable = {
      [Symbol.iterator]() { return this; },
      next() {
        const done = calls++ !== 0;
        events.push('next:' + done);
        return {
          get done() { events.push('done:' + done); return done; },
          get value() { events.push('value:' + done); return Promise.resolve(done ? 'ignored' : 42); },
          get then() { events.push('record:then'); throw Error('iterator result was assimilated'); },
        };
      },
    };
    const values = [];
    for await (const value of from(iterable)) values.push(value);
    return [values, events];
  }
  // Language iteration independently supplies the sync-to-async adapter.
  const expected = await observe(iterable => iterable);
  assert.deepEqual(await observe(iterable => candidate().ReadableStream.from(iterable)), expected);
  assert.deepEqual(expected, [[42], ['next:false', 'done:false', 'value:false',
    'next:true', 'done:true', 'value:true']]);
});
test('from waits for the value of a completed sync result and keeps its rejection', async () => {
  for (const failure of [undefined, false, 0, { final: true }]) {
    const gate = deferred();
    let returns = 0, settled = false;
    const reader = candidate().ReadableStream.from({
      [Symbol.iterator]() { return this; },
      next() { return { done: true, value: gate.promise }; },
      return() { returns++; return { done: true }; },
    }).getReader();
    const completion = reader.read().then(() => { settled = true; return 'wrong'; },
      error => { settled = true; return error === failure; });
    await ticks();
    assert.equal(settled, false);
    gate.reject(failure);
    assert.equal(await completion, true);
    await assert.rejects(reader.closed, error => error === failure);
    assert.equal(returns, 0);
    reader.releaseLock();
  }
});
test('from observes done and value failures without running value-rejection cleanup', async () => {
  for (const field of ['done', 'value']) {
    const reason = { field };
    const events = [];
    const reader = candidate().ReadableStream.from({
      [Symbol.iterator]() { return this; },
      next() {
        return {
          get done() { events.push('done'); if (field === 'done') throw reason; return false; },
          get value() { events.push('value'); throw reason; },
        };
      },
      return() { events.push('return'); return { done: true }; },
    }).getReader();
    await assert.rejects(reader.read(), error => error === reason);
    await assert.rejects(reader.closed, error => error === reason);
    assert.deepEqual(events, field === 'done' ? ['done'] : ['done', 'value']);
    reader.releaseLock();
  }
});
test('from closes rejected synchronous values without replacing or awaiting their error', async () => {
  for (const mode of ['reject', 'constructor']) {
    for (const close of ['throw', 'getter', 'primitive', 'record', 'null']) {
      const events = [], reason = { mode, close }, secondary = { secondary: true };
      const value = mode === 'reject' ? Promise.reject(reason) : Promise.resolve(1);
      if (mode === 'constructor') Object.defineProperty(value, 'constructor', { get() { throw reason; } });
      const iterable = {
        [Symbol.iterator]() { return this; },
        next() { return { done: false, value }; },
        get return() {
          events.push('return:get');
          if (close === 'getter') throw secondary;
          if (close === 'null') return null;
          return function () {
            assert.equal(this, iterable);
            events.push('return:' + arguments.length);
            if (close === 'throw') throw secondary;
            if (close === 'primitive') return 3;
            return {
              get then() { throw Error('cleanup result must not be assimilated'); },
              get done() { throw Error('cleanup result must not be read'); },
              get value() { throw Error('cleanup result must not be read'); },
            };
          };
        },
      };
      const reader = candidate().ReadableStream.from(iterable).getReader();
      await assert.rejects(reader.read(), error => error === reason);
      await assert.rejects(reader.closed, error => error === reason);
      assert.deepEqual(events, close === 'getter' || close === 'null' ?
        ['return:get'] : ['return:get', 'return:0']);
      reader.releaseLock();
    }
  }
});
test('from cancellation awaits sync return values but never assimilates their record', async () => {
  for (const done of [false, true]) {
    const api = candidate(), gate = deferred(), events = [], reason = { stop: true };
    let settled = false;
    const iterable = {
      [Symbol.iterator]() { return this; },
      next() { return { done: false, value: 1 }; },
      return(value) {
        assert.equal(this, iterable);
        assert.equal(arguments.length, 1);
        assert.equal(value, reason);
        events.push('return');
        return {
          get done() { events.push('done'); return done; },
          get value() { events.push('value'); return gate.promise; },
          get then() { throw Error('return record must not be assimilated'); },
        };
      },
    };
    const stream = api.ReadableStream.from(iterable), reader = stream.getReader();
    const cleanup = reader.cancel(reason).then(() => { settled = true; return 'wrong'; },
      error => { settled = true; return error === false; });
    assert.deepEqual(events, ['return', 'done', 'value']);
    assert.deepEqual(await reader.read(), { value: undefined, done: true });
    await ticks();
    assert.equal(settled, false);
    gate.reject(false);
    assert.equal(await cleanup, true);
    await reader.closed;
    reader.releaseLock();
    assert.equal(stream.locked, false);
  }
});
test('from treats a null return as absent and does not await an unused cancel reason', async () => {
  for (const key of [Symbol.iterator, Symbol.asyncIterator]) {
    let reasonReads = 0;
    const reason = { get then() { reasonReads++; throw Error('unused reason awaited'); } };
    const stream = candidate().ReadableStream.from({
      [key]() { return this; }, next() { return { done: false, value: 1 }; }, return: null,
    });
    await stream.cancel(reason);
    assert.equal(reasonReads, 0);
    assert.equal(stream.locked, false);
  }
});
test('from keeps async result and value semantics distinct from sync adaptation', async () => {
  const events = [];
  let calls = 0, valueThenReads = 0;
  const value = { get then() { valueThenReads++; throw Error('async value awaited'); } };
  const reader = candidate().ReadableStream.from({
    [Symbol.asyncIterator]() { return this; },
    next() {
      const done = calls++ !== 0;
      return { then(resolve) {
        events.push('result:then');
        resolve({ get done() { events.push('done'); return done; },
          get value() { events.push('value'); if (done) throw Error('done async value read'); return value; } });
      } };
    },
    return() { throw Error('completed async iterator closed'); },
  }).getReader();
  assert.equal((await reader.read()).value, value);
  assert.equal((await reader.read()).done, true);
  assert.equal(valueThenReads, 0);
  assert.deepEqual(events, ['result:then', 'done', 'value', 'result:then', 'done']);
  reader.releaseLock();

  const stream = candidate().ReadableStream.from({
    [Symbol.asyncIterator]() { return this; },
    next() { return Promise.resolve({ done: false, value: 1 }); },
    return() {
      return Promise.resolve({
        get done() { throw Error('async cleanup done read'); },
        get value() { throw Error('async cleanup value read'); },
      });
    },
  });
  await stream.cancel('stop');
});
test('from snapshots next but defers noncallable next errors until the first pull', async () => {
  for (const key of [Symbol.iterator, Symbol.asyncIterator]) {
    for (const next of [undefined, null, 3]) {
      const api = candidate();
      let stream;
      assert.doesNotThrow(() => { stream = api.ReadableStream.from({ [key]() { return this; }, next }); });
      const reader = stream.getReader();
      await assert.rejects(reader.read(), TypeError);
      await assert.rejects(reader.closed, TypeError);
      reader.releaseLock();
    }
    const error = { getter: true };
    assert.throws(() => candidate().ReadableStream.from({
      [key]() { return this; }, get next() { throw error; },
    }), reason => reason === error);
  }
});
test('from internal publication ignores guest edits to controller methods', async () => {
  const api = candidate(), prototype = api.ReadableStreamDefaultController.prototype;
  const close = prototype.close, enqueue = prototype.enqueue;
  let traps = 0;
  try {
    prototype.close = function () { traps++; throw Error('public close'); };
    prototype.enqueue = function () { traps++; throw Error('public enqueue'); };
    assert.deepEqual(await collect(api.ReadableStream.from([20, Promise.resolve(22)])), [20, 22]);
  } finally {
    prototype.close = close; prototype.enqueue = enqueue;
  }
  assert.equal(traps, 0);
});

test('from internal dictionaries ignore inherited source and strategy callbacks', async () => {
  const api = candidate();
  const names = ['start', 'type', 'size'];
  const saved = names.map(name => Object.getOwnPropertyDescriptor(Object.prototype, name));
  let stream, traps = 0;
  try {
    for (const name of names) {
      const descriptor = Object.create(null);
      descriptor.configurable = true;
      descriptor.get = function () { traps++; throw Error('inherited ' + name); };
      Object.defineProperty(Object.prototype, name, descriptor);
    }
    stream = api.ReadableStream.from([1, 2]);
  } finally {
    for (let i = 0; i < names.length; i++) {
      if (saved[i] === undefined) delete Object.prototype[names[i]];
      else Object.defineProperty(Object.prototype, names[i], saved[i]);
    }
  }
  assert.equal(traps, 0);
  assert.deepEqual(await collect(stream), [1, 2]);
});


// The size callback runs inside an already-admitted enqueue. Reentrant close,
// error or cancellation may finish that operation without rejecting it.
// Independent contract cases: WPT streams/readable-streams/reentrant-strategies.any.js
// and streams/transform-streams/reentrant-strategies.any.js.
test('readable sizing can request close without losing the admitted final chunk', async () => {
  for (const queued of [false, true]) {
    const actual = await both(async api => {
      let controller, sizes = 0;
      const stream = new api.ReadableStream({ start(c) { controller = c; } }, {
        highWaterMark: 0,
        size(chunk) { sizes++; if (chunk === 'last') controller.close(); return 1; },
      });
      if (queued) controller.enqueue('first');
      controller.enqueue('last');
      const desired = controller.desiredSize;
      const values = await collect(stream);
      assert.throws(() => controller.enqueue('too late'), TypeError);
      return [values, sizes, desired, stream.locked];
    });
    assert.deepEqual(actual, queued ? [['first', 'last'], 2, -2, false] : [[], 1, 0, false]);
  }
});
test('readable sizing preserves error and cancellation without inventing an enqueue error', async () => {
  for (const action of ['error', 'cancel']) {
    for (const queued of [false, true]) {
      const actual = await both(async api => {
        let controller, cleanup, cancels = 0;
        const reason = { action };
        const stream = new api.ReadableStream({
          start(c) { controller = c; },
          cancel(value) { assert.equal(value, reason); cancels++; },
        }, {
          highWaterMark: 0,
          size(chunk) {
            if (chunk === 'last') {
              if (action === 'error') controller.error(reason);
              else cleanup = stream.cancel(reason);
            }
            return 1;
          },
        });
        if (queued) controller.enqueue('first');
        controller.enqueue('last');
        const reader = stream.getReader();
        if (action === 'error') {
          await assert.rejects(reader.read(), error => error === reason);
          await assert.rejects(reader.closed, error => error === reason);
        } else {
          await cleanup;
          assert.deepEqual(await reader.read(), { value: undefined, done: true });
          await reader.closed;
        }
        assert.throws(() => controller.enqueue('too late'), TypeError);
        reader.releaseLock();
        return [cancels, controller.desiredSize, stream.locked];
      });
      assert.deepEqual(actual, [action === 'cancel' ? 1 : 0, action === 'error' ? null : 0, false]);
    }
  }
});
test('reentrant readable sizing still validates the admitted size and preserves explicit failures', async () => {
  for (const invalid of [-1, NaN, Infinity]) {
    await both(async api => {
      let controller;
      const stream = new api.ReadableStream({ start(c) { controller = c; } }, {
        size(chunk) { if (chunk === 'last') { controller.close(); return invalid; } return 1; },
      });
      controller.enqueue('first');
      assert.throws(() => controller.enqueue('last'), RangeError);
      const reader = stream.getReader();
      await assert.rejects(reader.read(), RangeError);
      reader.releaseLock();
      return stream.locked;
    });
  }
  await both(async api => {
    let controller;
    const reason = { sizing: true };
    const stream = new api.ReadableStream({ start(c) { controller = c; } }, {
      size() { controller.close(); throw reason; },
    });
    assert.throws(() => controller.enqueue('last'), error => error === reason);
    return collect(stream);
  });
});
test('reentrant reader demand during sizing keeps the originally selected queue path', async () => {
  const actual = await both(async api => {
    let controller, reader, pending, sizes = 0;
    const stream = new api.ReadableStream({ start(c) { controller = c; } }, {
      highWaterMark: 0,
      size() { sizes++; pending = reader.read(); return 1; },
    });
    reader = stream.getReader();
    controller.enqueue('queued');
    let settled = false;
    pending.then(() => { settled = true; });
    await ticks();
    assert.equal(settled, false);
    controller.enqueue('direct');
    const direct = (await pending).value;
    controller.close();
    const queued = (await reader.read()).value, end = (await reader.read()).done;
    reader.releaseLock();
    return [direct, queued, end, sizes, stream.locked];
  });
  assert.deepEqual(actual, ['direct', 'queued', true, 1, false]);
});
test('transform sizing terminal transitions complete the admitted write and retain their reason', async () => {
  for (const action of ['terminate', 'error', 'cancel']) {
    for (const queued of [false, true]) {
      const actual = await both(async api => {
        let controller, cleanup;
        const reason = { action };
        const stream = new api.TransformStream({ start(c) { controller = c; } }, undefined, {
          highWaterMark: Infinity,
          size(chunk) {
            if (chunk === 'last') {
              if (action === 'terminate') controller.terminate();
              else if (action === 'error') controller.error(reason);
              else cleanup = stream.readable.cancel(reason);
            }
            return 1;
          },
        });
        const writer = stream.writable.getWriter();
        if (queued) await writer.write('first');
        await writer.write('last');
        if (cleanup !== undefined) await cleanup;
        await assert.rejects(writer.closed, action === 'terminate' ? TypeError : error => error === reason);
        writer.releaseLock();
        const reader = stream.readable.getReader(), values = [];
        if (action === 'error') {
          await assert.rejects(reader.read(), error => error === reason);
          await assert.rejects(reader.closed, error => error === reason);
        } else {
          for (;;) { const item = await reader.read(); if (item.done) break; values.push(item.value); }
          await reader.closed;
        }
        reader.releaseLock();
        return [values, stream.readable.locked, stream.writable.locked];
      });
      assert.deepEqual(actual, [action === 'terminate' && queued ? ['first', 'last'] : [], false, false]);
    }
  }
});

test('late transform enqueue cannot poison asynchronous readable cancellation', async () => {
  for (const api of [reference, candidate()]) {
    for (const queued of [false, true]) {
      let controller, calls = 0;
      const finish = deferred(), reason = { cancelled: true };
      const stream = new api.TransformStream({
        start(c) { controller = c; },
        cancel(value) {
          calls++;
          assert.equal(value, reason);
          return finish.promise;
        },
      });
      const writer = stream.writable.getWriter();
      const closed = assert.rejects(writer.closed, error => error === reason);
      const writes = queued ? [
        assert.rejects(writer.write('first'), error => error === reason),
        assert.rejects(writer.write('second'), error => error === reason),
      ] : [];
      await ticks();
      let settled = false;
      const cancellation = stream.readable.cancel(reason).then(() => { settled = true; });
      assert.throws(() => controller.enqueue('late'), TypeError);
      await ticks();
      assert.equal(settled, false);
      assert.equal(writer.desiredSize, queued ? -1 : 1);
      finish.resolve();
      await cancellation;
      await Promise.all([closed, ...writes]);
      assert.equal(calls, 1);
      writer.releaseLock();
      assert.equal(stream.readable.locked, false);
      assert.equal(stream.writable.locked, false);
    }
  }
});
test('transform enqueue throws the readable stored error after a reentrant size failure', async () => {
  for (const api of [reference, candidate()]) {
    for (const reason of [undefined, null, false, 0, '', { original: true }]) {
      let controller, sizes = 0;
      const secondary = { secondary: true };
      const stream = new api.TransformStream({ start(c) { controller = c; } }, undefined, {
        highWaterMark: 1,
        size() {
          sizes++;
          controller.error(reason);
          throw secondary;
        },
      });
      const writer = stream.writable.getWriter();
      const closed = assert.rejects(writer.closed, error => error === reason);
      await assert.rejects(writer.write('chunk'), error => error === reason);
      await closed;
      const reader = stream.readable.getReader();
      await assert.rejects(reader.read(), error => error === reason);
      await assert.rejects(reader.closed, error => error === reason);
      assert.equal(sizes, 1);
      reader.releaseLock();
      writer.releaseLock();
    }
  }
});

test('an admitted transform enqueue preserves an empty stored error after cancellation or termination', async () => {
  for (const api of [reference, candidate()]) {
    for (const action of ['cancel', 'terminate']) {
      let controller, cleanup;
      const finish = deferred(), reason = { cancelled: true }, secondary = { size: true };
      const stream = new api.TransformStream({
        start(c) { controller = c; },
        cancel() { return finish.promise; },
      }, undefined, {
        highWaterMark: 1,
        size() {
          if (action === 'terminate') controller.terminate();
          else cleanup = stream.readable.cancel(reason).catch(error => error);
          throw secondary;
        },
      });
      const writer = stream.writable.getWriter();
      const closed = writer.closed.catch(error => error);
      await ticks();
      assert.throws(() => controller.enqueue('chunk'), error => error === undefined);
      if (action === 'cancel') {
        finish.resolve();
        assert.equal(await cleanup, secondary);
        assert.equal(await closed, secondary);
      } else assert.equal((await closed) instanceof TypeError, true);
      const reader = stream.readable.getReader();
      assert.equal((await reader.read()).done, true);
      await reader.closed;
      reader.releaseLock();
      writer.releaseLock();
    }
  }
});
