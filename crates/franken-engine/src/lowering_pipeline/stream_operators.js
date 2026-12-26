(function installReadableOperators(Stream) {
  'use strict';
  // This factory is parsed together with stream_module.js by native lowering.
  // There is no host/runtime delegation: work, promises, queue entries and
  // callback values stay in the engine's existing interpreter-managed heap.
  const Readable = Stream.Readable;
  const from = Readable.from;
  const apply = Reflect.apply;
  const PromiseClass = Promise;
  const resolvePromise = Promise.resolve;
  const promiseThen = Promise.prototype.then;
  const Controller = AbortController;
  const controllerAbort = Controller.prototype.abort;
  const controllerSignal = Object.getOwnPropertyDescriptor(Controller.prototype, 'signal').get;
  const signalAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
  const signalReason = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'reason').get;
  const anySignal = AbortSignal.any;
  const addEvent = EventTarget.prototype.addEventListener;
  const removeEvent = EventTarget.prototype.removeEventListener;
  const defineProperty = Object.defineProperty;
  const createObject = Object.create;
  const asyncIteratorKey = Symbol.asyncIterator;
  const iteratorKey = Symbol.iterator;
  const floor = Math.floor;
  const NumberClass = Number;
  const arrayIsArray = Array.isArray;
  const SetClass = Set;
  const setAdd = Set.prototype.add;
  const setDelete = Set.prototype.delete;
  const setForEach = Set.prototype.forEach;
  const setClear = Set.prototype.clear;
  const MAX_SAFE_INTEGER = 9007199254740991;

  function resolved(value) { return apply(resolvePromise, PromiseClass, [value]); }
  function then(promise, success, failure) {
    return apply(promiseThen, promise, [success, failure]);
  }
  function failure(code, message, Range) {
    const error = Range ? new RangeError(message) : new TypeError(message);
    error.code = code;
    return error;
  }
  function abortError(signal) {
    const error = new Error('The operation was aborted');
    error.name = 'AbortError';
    error.code = 'ABORT_ERR';
    const descriptor = createObject(null);
    descriptor.value = apply(signalReason, signal, []);
    descriptor.writable = true;
    descriptor.configurable = true;
    defineProperty(error, 'cause', descriptor);
    return error;
  }
  function optionsFor(options, concurrent) {
    if (options == null) options = {};
    if (typeof options !== 'object' || arrayIsArray(options)) {
      throw failure('ERR_INVALID_ARG_TYPE', 'The "options" argument must be an object');
    }
    const signal = options.signal;
    if (signal != null) {
      try { apply(signalAborted, signal, []); }
      catch (error) { throw failure('ERR_INVALID_ARG_TYPE', 'The "options.signal" argument must be an AbortSignal'); }
    }
    let concurrency = 1;
    let highWaterMark = 0;
    if (concurrent) {
      const c = options.concurrency;
      if (c != null) concurrency = floor(c);
      if (!(concurrency >= 1 && concurrency <= MAX_SAFE_INTEGER)) {
        throw failure('ERR_OUT_OF_RANGE', 'The "options.concurrency" option must be a positive safe integer', true);
      }
      const h = options.highWaterMark;
      highWaterMark = h == null ? concurrency - 1 : floor(h);
      if (!(highWaterMark >= 0 && highWaterMark <= MAX_SAFE_INTEGER)) {
        throw failure('ERR_OUT_OF_RANGE', 'The "options.highWaterMark" option must be a non-negative safe integer', true);
      }
    }
    return { signal: signal == null ? undefined : signal, concurrency: concurrency,
      capacity: concurrency + highWaterMark };
  }
  function callback(fn) {
    if (typeof fn !== 'function') throw failure('ERR_INVALID_ARG_TYPE', 'The "fn" argument must be a function');
  }

  function iteratorObject(value) {
    return value !== null && (typeof value === 'object' || typeof value === 'function');
  }
  function sourceIterator(source) {
    const iterator = apply(source[asyncIteratorKey], source, []);
    if (!iteratorObject(iterator)) throw new TypeError('An async iterator must be an object');
    // GetIteratorFromMethod captures next once. Reading it for each chunk can
    // change the producer halfway through an operation, or repeat a getter.
    return { iterator: iterator, next: iterator.next, done: false };
  }
  function nextSource(record) {
    try { return apply(record.next, record.iterator, []); }
    catch (error) { record.done = true; throw error; }
  }
  function sourceDone(record, step) {
    try {
      if (!iteratorObject(step)) throw new TypeError('An iterator result must be an object');
      const done = !!step.done;
      if (done) record.done = true;
      return done;
    } catch (error) { record.done = true; throw error; }
  }
  function sourceValue(record, step) {
    try { return step.value; }
    catch (error) { record.done = true; throw error; }
  }
  async function closeSource(source, record, abrupt) {
    if (record === undefined || record.done) return;
    record.done = true;
    // A native Readable's pending next must be interrupted before return is
    // awaited. Still attempt iterator cleanup if a user destructor throws.
    let failed = false;
    let reason;
    try {
      const destroy = source == null ? undefined : source.destroy;
      if (typeof destroy === 'function' && !source.destroyed) apply(destroy, source, []);
    } catch (error) { failed = true; reason = error; }
    try {
      const method = record.iterator.return;
      if (method != null) {
        const result = await apply(method, record.iterator, []);
        if (!iteratorObject(result)) throw new TypeError('An iterator return result must be an object');
      }
    } catch (error) { if (!failed) { failed = true; reason = error; } }
    // A throw completion wins over cleanup failure, including falsy reasons.
    // Normal early termination still observes a broken return method/result.
    if (failed && !abrupt) throw reason;
  }

  // Do not let a replaced Array iterator change private abort dependencies.
  function signalSources(external, internal) {
    const sources = [external, internal];
    const descriptor = createObject(null);
    descriptor.value = function () {
      let position = 0;
      return { next: function () {
        if (position++ === 0) return { value: external, done: false };
        if (position === 2) return { value: internal, done: false };
        return { value: undefined, done: true };
      } };
    };
    defineProperty(sources, iteratorKey, descriptor);
    return sources;
  }

  function scopeFor(external, wake) {
    const controller = new Controller();
    const ownSignal = apply(controllerSignal, controller, []);
    const signal = external === undefined ? ownSignal : anySignal(signalSources(external, ownSignal));
    let stopped = false;
    let listening = true;
    let cancellation;
    const pending = new SetClass();
    function isAborted() {
      return stopped || apply(signalAborted, signal, []) ||
        (external !== undefined && apply(signalAborted, external, []));
    }
    function reason() {
      if (cancellation === undefined) {
        const source = external !== undefined && apply(signalAborted, external, []) ? external : signal;
        cancellation = abortError(source);
      }
      return cancellation;
    }
    function onAbort() {
      // A source's native state is published before dependent public events.
      // Every publication path checks it too, so stopImmediatePropagation or
      // a synthetic abort event cannot grant late callback publication.
      if (!isAborted()) return;
      apply(setForEach, pending, [function (reject) { reject(reason()); }]);
      apply(setClear, pending, []);
      wake();
    }
    // A synthetic event must not consume cancellation ownership before the
    // native aborted flag is set. release() removes this private listener.
    apply(addEvent, signal, ['abort', onAbort]);
    function check() { if (isAborted()) throw reason(); }
    function race(promise, iterator) {
      return new PromiseClass(function (resolve, reject) {
        // next()/a callback may synchronously abort and then return a rejected
        // promise. Always observe that promise, including an already-stopped
        // operation, or cancellation creates an unhandled rejection.
        apply(setAdd, pending, [reject]);
        then(resolved(promise), function (value) {
          apply(setDelete, pending, [reject]);
          try { check(); resolve(value); } catch (error) { reject(error); }
        }, function (error) {
          apply(setDelete, pending, [reject]);
          // Only an actual next rejection completes its iterator record.
          // Cancellation of this race must still close a pending producer.
          if (iterator !== undefined) iterator.done = true;
          reject(error);
        });
        try { check(); } catch (error) {
          apply(setDelete, pending, [reject]);
          reject(error);
        }
      });
    }
    return {
      signal: signal, check: check, race: race,
      abort: function () {
        if (!stopped) {
          stopped = true;
          apply(controllerAbort, controller, [null]);
          onAbort();
        }
      },
      release: function () {
        if (listening) {
          listening = false;
          apply(removeEvent, signal, ['abort', onAbort]);
        }
        // Break the native any() dependency on a long-lived caller signal.
        // No operation listener remains to interpret success as failure.
        if (!stopped) { stopped = true; apply(controllerAbort, controller, [null]); }
        apply(setClear, pending, []);
      }
    };
  }

  // A linked FIFO releases completed values immediately and never shifts an
  // array or retains an unbounded consumed prefix. The producer has one
  // outstanding upstream read; callback concurrency and buffered results are
  // bounded independently. Results (including failures) stay in input order.
  function concurrentIterator(source, fn, config, mode, operation) {
    return (async function* () {
      let head;
      let tail;
      let queued = 0;
      let active = 0;
      let done = false;
      let stopped = false;
      let failed = false;
      let abrupt = false;
      let changed;
      let upstream;
      let inner;
      let innerIterator;
      function wake() { const resolve = changed; changed = undefined; if (resolve) resolve(); }
      function wait() { return new PromiseClass(function (resolve) { changed = resolve; }); }
      const scope = scopeFor(config.signal, wake);
      function cancel() { stopped = true; scope.abort(); wake(); }
      operation.cancel = cancel;
      function push(value) {
        const slot = { input: value, value: undefined, error: undefined, failed: false, ready: false, next: undefined };
        if (tail === undefined) head = slot; else tail.next = slot;
        tail = slot;
        queued++;
        return slot;
      }
      function settle(slot, value, error, isFailure) {
        active--;
        if (stopped) return;
        slot.value = value;
        slot.error = error;
        slot.failed = isFailure;
        slot.ready = true;
        if (isFailure) failed = true;
        wake();
      }
      async function pump() {
        try {
          scope.check();
          upstream = sourceIterator(source);
          while (!stopped && !failed) {
            // This loop's wait is independent of the consumer's wait: one
            // notification wakes both without accumulating promise reactions.
            while (!stopped && !failed && (active >= config.concurrency || queued >= config.capacity)) {
              await capacityWait();
            }
            if (stopped || failed) break;
            scope.check();
            const step = await scope.race(nextSource(upstream), upstream);
            if (sourceDone(upstream, step)) break;
            const input = sourceValue(upstream, step);
            scope.check();
            if (stopped || failed) break;
            const slot = push(input);
            active++;
            try {
              const value = fn(input, { signal: scope.signal });
              then(resolved(value), function (value) { settle(slot, value, undefined, false); capacityWake(); },
                function (error) { settle(slot, undefined, error, true); capacityWake(); });
            } catch (error) { settle(slot, undefined, error, true); }
            wake();
          }
        } catch (error) {
          if (!stopped) {
            const slot = push(undefined);
            slot.failed = true;
            slot.error = error;
            slot.ready = true;
          }
        } finally { done = true; wake(); }
      }
      let capacityChanged;
      function capacityWait() { return new PromiseClass(function (resolve) { capacityChanged = resolve; }); }
      function capacityWake() { const resolve = capacityChanged; capacityChanged = undefined; if (resolve) resolve(); }
      const cancelWork = cancel;
      operation.cancel = function () { cancelWork(); capacityWake(); };
      // The pump catches its failures into ordered slots. It is not detached
      // user work; cancellation always wakes its capacity wait and retires it.
      const pumping = pump();
      try {
        while (true) {
          scope.check();
          while (head === undefined || !head.ready) {
            if (head === undefined && done) return;
            await scope.race(wait());
          }
          scope.check();
          const slot = head;
          head = slot.next;
          if (head === undefined) tail = undefined;
          slot.next = undefined;
          queued--;
          capacityWake();
          if (slot.failed) throw slot.error;
          if (mode === 'filter') {
            if (slot.value) yield slot.input;
          } else if (mode === 'flatMap') {
            inner = slot.value;
            // Delegate through an async generator for the language's own
            // AsyncFromSyncIterator, promise unwrapping and result validation.
            // No array/Buffer materialization: pull an inner value on demand.
            innerIterator = (async function* () { yield* inner; })();
            let innerDone = false;
            let innerAbrupt = false;
            try {
              while (true) {
                const step = await scope.race(innerIterator.next());
                if (step.done) { innerDone = true; break; }
                scope.check();
                yield step.value;
              }
            } catch (error) { innerAbrupt = true; throw error; }
            finally {
              // Interrupt native Readable reads before waiting for return().
              // Arbitrary async iterators must still cooperate with close.
              try {
                if (!innerDone) await closeSource(inner, { iterator: innerIterator, done: false }, innerAbrupt);
              } finally { innerIterator = undefined; inner = undefined; }
            }
          } else {
            yield slot.value;
          }
        }
      } catch (error) { abrupt = true; throw error; }
      finally {
        stopped = true;
        operation.cancel = undefined;
        scope.abort();
        capacityWake();
        wake();
        head = undefined;
        tail = undefined;
        queued = 0;
        try {
          try {
            if (upstream !== undefined && !upstream.done) await closeSource(source, upstream, abrupt);
          }
          finally { await pumping; }
        } finally { scope.release(); }
      }
    })();
  }

  function readableFromOperation(iterator, operation) {
    const result = apply(from, Readable, [iterator, { objectMode: true, highWaterMark: 1 }]);
    const originalDestroy = result._destroy;
    result._destroy = function (error, done) {
      // AsyncGenerator.return alone queues behind an in-flight await. Cancel
      // the operation first so even a never-settling mapper cannot pin it.
      if (operation.cancel !== undefined) operation.cancel();
      return apply(originalDestroy, this, [error, done]);
    };
    return result;
  }
  function mapped(source, fn, options, mode) {
    callback(fn);
    const config = optionsFor(options, true);
    const operation = {};
    return readableFromOperation(concurrentIterator(source, fn, config, mode, operation), operation);
  }
  function map(fn, options) { return mapped(this, fn, options, 'map'); }
  function filter(fn, options) { return mapped(this, fn, options, 'filter'); }
  function flatMap(fn, options) { return mapped(this, fn, options, 'flatMap'); }

  function limited(source, limit, options, taking) {
    // Node coerces counts once: fractions consume ceil(count) chunks, NaN
    // behaves like zero, and Infinity is useful for unbounded sources.
    const remaining = NumberClass(limit);
    if (remaining < 0) {
      throw failure('ERR_OUT_OF_RANGE', 'The "limit" argument must be non-negative', true);
    }
    const config = optionsFor(options, false);
    const operation = {};
    const iterator = (async function* () {
      const scope = scopeFor(config.signal, function () {});
      let upstream;
      let abrupt = false;
      let count = remaining;
      operation.cancel = function () { scope.abort(); };
      try {
        scope.check();
        upstream = sourceIterator(source);
        // Pull on demand rather than implementing slicing as filter/map:
        // no callback, worker queue, or counter retained for every chunk.
        // Even take(0) admits one read, as the Node stream operator does.
        while (true) {
          const step = await scope.race(nextSource(upstream), upstream);
          if (sourceDone(upstream, step)) return;
          const value = sourceValue(upstream, step);
          scope.check();
          if (taking) {
            if (count > 0) {
              count--;
              yield value;
            }
            if (!(count > 0)) return;
          } else if (count > 0) {
            count--;
          } else {
            yield value;
          }
        }
      } catch (error) { abrupt = true; throw error; }
      finally {
        operation.cancel = undefined;
        scope.abort();
        try {
          if (upstream !== undefined && !upstream.done) await closeSource(source, upstream, abrupt);
        } finally { scope.release(); }
      }
    })();
    return readableFromOperation(iterator, operation);
  }
  function take(limit, options) { return limited(this, limit, options, true); }
  function drop(limit, options) { return limited(this, limit, options, false); }

  async function consumeSequential(source, config, visit) {
    // Collectors and concurrency-one sinks need neither a worker queue nor a
    // mapped output stream. One abortable upstream read and, only when the
    // visitor is asynchronous, one abortable callback are live at a time.
    const scope = scopeFor(config.signal, function () {});
    let iterator;
    let abrupt = false;
    try {
      scope.check();
      iterator = sourceIterator(source);
      while (true) {
        const step = await scope.race(nextSource(iterator), iterator);
        if (sourceDone(iterator, step)) break;
        const value = sourceValue(iterator, step);
        scope.check();
        const pending = visit(value, { signal: scope.signal });
        if (pending !== undefined) await scope.race(pending);
      }
    } catch (error) { abrupt = true; throw error; }
    finally {
      scope.abort();
      try {
        if (iterator !== undefined && !iterator.done) await closeSource(source, iterator, abrupt);
      } finally { scope.release(); }
    }
  }
  async function toArray(options) {
    const config = optionsFor(options, false);
    const values = [];
    // Only this explicit collecting API retains all consumed chunks.
    await consumeSequential(this, config, function (value) { values.push(value); });
    return values;
  }
  async function forEach(fn, options) {
    callback(fn);
    const config = optionsFor(options, true);
    if (config.concurrency === 1) {
      await consumeSequential(this, config, fn);
    } else {
      const iterator = concurrentIterator(this, fn, config, 'map', {});
      for await (const value of iterator) { /* Await callbacks without retaining their results. */ }
    }
  }
  async function some(fn, options) {
    callback(fn);
    const iterator = concurrentIterator(this, fn, optionsFor(options, true), 'filter', {});
    for await (const value of iterator) return true;
    return false;
  }
  async function every(fn, options) {
    callback(fn);
    const inverse = async function (value, context) { return !(await fn(value, context)); };
    const iterator = concurrentIterator(this, inverse, optionsFor(options, true), 'filter', {});
    for await (const value of iterator) return false;
    return true;
  }
  async function find(fn, options) {
    callback(fn);
    const iterator = concurrentIterator(this, fn, optionsFor(options, true), 'filter', {});
    for await (const value of iterator) return value;
    return undefined;
  }
  async function reduce(fn, initial, options) {
    callback(fn);
    const config = optionsFor(options, false);
    let hasValue = arguments.length >= 2;
    let accumulated = initial;
    const step = async function (value, context) {
      if (hasValue) accumulated = await fn(accumulated, value, context);
      else { accumulated = value; hasValue = true; }
    };
    await consumeSequential(this, config, step);
    if (!hasValue) throw failure('ERR_MISSING_ARGS', 'Reduce of an empty stream requires an initial value');
    return accumulated;
  }
  function install(name, value) {
    const descriptor = createObject(null);
    descriptor.value = value;
    descriptor.writable = true;
    descriptor.configurable = true;
    defineProperty(Readable.prototype, name, descriptor);
  }
  install('map', map);
  install('filter', filter);
  install('flatMap', flatMap);
  install('take', take);
  install('drop', drop);
  install('toArray', toArray);
  install('forEach', forEach);
  install('some', some);
  install('every', every);
  install('find', find);
  install('reduce', reduce);
  // Duplex conversion reuses the native stream state machines. A pair is NOT
  // a pipeline: writing to one endpoint must not consume or feed the other.
  function installDuplexFrom() {
    const Duplex = Stream.Duplex;
    const compose = Stream.compose;
    const finished = Stream.finished;
    const isBuffer = Buffer.isBuffer;
    function reading(value) {
      return value != null && typeof value.read === 'function' && typeof value.on === 'function' &&
        typeof value.destroy === 'function' && typeof value.removeListener === 'function';
    }
    function writing(value) {
      return value != null && typeof value.write === 'function' && typeof value.on === 'function' &&
        typeof value.destroy === 'function' && typeof value.removeListener === 'function';
    }
    function destroyed() { return failure('ERR_STREAM_DESTROYED', 'Cannot operate on a destroyed duplex'); }
    function cancelledPair() {
      const error = new Error('The operation was aborted');
      error.name = 'AbortError'; error.code = 'ABORT_ERR';
      return error;
    }

    function pair(readable, writable, fromIterable) {
      const hasRead = readable != null && readable.readable !== false;
      const hasWrite = writable != null && writable.writable !== false;
      let duplex;
      let readDone = !hasRead;
      let writeDone = !hasWrite;
      let wanted = false;
      let pumping = false;
      let tearingDown = false;
      let teardownError;
      let destroyCallback;
      let writeCallback;
      let finalCallback;
      let cleanRead;
      let cleanWrite;
      function finishFinal(error) {
        const pending = finalCallback; finalCallback = undefined;
        if (pending) pending(error);
      }
      function cleanup() {
        if (hasRead) readable.removeListener('readable', drain);
        if (cleanRead) { const clean = cleanRead; cleanRead = undefined; clean(); }
        if (cleanWrite) { const clean = cleanWrite; cleanWrite = undefined; clean(); }
      }
      function destroyedEndpoint() {
        if (!destroyCallback || !readDone || !writeDone) return;
        const done = destroyCallback; destroyCallback = undefined;
        cleanup();
        done(teardownError);
      }
      function failed(error) {
        if (!error) return;
        if (!teardownError) teardownError = error;
        if (duplex && !duplex.destroyed) duplex.destroy(error);
      }
      function onReadDone(error) {
        readDone = true; wanted = false;
        if (error) failed(error);
        else if (duplex && !duplex.destroyed) duplex.push(null);
        destroyedEndpoint();
      }
      function onWriteDone(error) {
        writeDone = true;
        if (error) failed(error);
        finishFinal(error);
        destroyedEndpoint();
      }
      function drain() {
        if (!wanted || pumping || readDone || duplex.destroyed) return;
        pumping = true;
        try {
          while (wanted && !duplex.destroyed && !readDone) {
            const chunk = readable.read();
            if (chunk === null) break;
            wanted = duplex.push(chunk);
          }
        } catch (error) { failed(error); }
        finally { pumping = false; }
      }
      duplex = new Duplex({
        readable: hasRead, writable: hasWrite,
        readableObjectMode: hasRead && !!readable.readableObjectMode,
        writableObjectMode: hasWrite && !!writable.writableObjectMode,
        // Stream pairs use the realm defaults; source conversion retains the
        // pull-based Readable.from high-water mark rather than adding prefetch.
        readableHighWaterMark: fromIterable ? readable.readableHighWaterMark : undefined,
        read() { wanted = true; drain(); },
        write(chunk, encoding, callback) {
          if (tearingDown || writeDone) { callback(destroyed()); return; }
          // A completion can synchronously start another write. A duplicate
          // callback or a late throw must never settle its successor.
          function pending(error) {
            if (writeCallback !== pending) return;
            writeCallback = undefined;
            callback(error);
          }
          writeCallback = pending;
          try { writable.write(chunk, encoding, pending); }
          catch (error) { pending(error); }
        },
        final(callback) {
          if (tearingDown) { callback(teardownError || destroyed()); return; }
          finalCallback = callback;
          try {
            writable.end();
            if (writeDone) finishFinal();
          } catch (error) { finishFinal(error); }
        },
        destroy(error, callback) {
          tearingDown = true; wanted = false;
          destroyCallback = callback;
          // A for-await reader destroys the pair at natural EOF. If _final
          // already owns the writer close, let onWriteDone settle it and
          // report its result before completing destruction.
          if (!error && !teardownError && readDone && duplex.readableEnded &&
              finalCallback && !writeDone) return;
          teardownError = teardownError || error || ((!readDone || !writeDone) ? cancelledPair() : undefined);
          if (writeCallback) writeCallback(teardownError || destroyed());
          finishFinal(teardownError || destroyed());
          // EOS owns error/close observation until both admitted endpoints
          // complete, including asynchronous destruction and pending writes.
          if (hasRead && !readDone && !readable.destroyed) readable.destroy(teardownError);
          if (hasWrite && !writeDone && !writable.destroyed) writable.destroy(teardownError);
          destroyedEndpoint();
        }
      });
      let watchingRead = false;
      let watchingWrite = false;
      try {
        if (hasRead) {
          cleanRead = finished(readable, { readable: true, writable: false }, onReadDone);
          watchingRead = true;
          readable.on('readable', drain);
        }
        if (hasWrite) {
          cleanWrite = finished(writable, { readable: false, writable: true }, onWriteDone);
          watchingWrite = true;
        }
      } catch (error) {
        if (!watchingRead) readDone = true;
        if (!watchingWrite) writeDone = true;
        // Do not start a half-built wrapper after an endpoint rejects listener
        // installation. No user data is written by constructing a pair.
        duplex.on('error', function () {});
        duplex.destroy(error);
        throw error;
      }
      return duplex;
    }

    function fromValue(value, depth) {
      if (depth > 32) throw failure('ERR_INVALID_ARG_VALUE', 'Duplex source nesting exceeds its limit');
      if (value instanceof Duplex) return value;
      if (reading(value) || writing(value)) {
        return pair(reading(value) ? value : undefined, writing(value) ? value : undefined);
      }
      // The existing composition owner already supplies cancellable function
      // input, validates sink return values, and awaits iterator/destructor
      // cleanup. Do not create another function-pipeline implementation here.
      if (typeof value === 'function') return compose(value);
      if (typeof value === 'string' || isBuffer(value)) return pair(apply(from, Readable, [value]), undefined, true);
      if (value != null && typeof value === 'object') {
        if (typeof value[asyncIteratorKey] === 'function' || typeof value[iteratorKey] === 'function') {
          return pair(apply(from, Readable, [value]), undefined, true);
        }
        const thenMethod = value.then;
        if (typeof thenMethod === 'function') {
          // Observe rejection immediately, even with no read demand. A pending
          // promise is not a pending iterator.return(): destroy must not await
          // user work that may never settle, or publish its eventual value.
          const duplex = new Duplex({ objectMode: true, writable: false, read() {} });
          const observed = new PromiseClass(function (resolve, reject) {
            apply(thenMethod, value, [resolve, reject]);
          });
          then(observed, function (chunk) {
            if (duplex.destroyed) return;
            try {
              if (chunk != null) duplex.push(chunk);
              duplex.push(null);
            } catch (error) { duplex.destroy(error); }
          }, function (error) {
            if (!duplex.destroyed) duplex.destroy(error || destroyed());
          });
          return duplex;
        }
        const r = value.readable;
        const w = value.writable;
        if (r !== undefined || w !== undefined) {
          let readable;
          let writable;
          try {
            if (r != null) readable = reading(r) ? r : fromValue(r, depth + 1);
            if (w != null) writable = writing(w) ? w : fromValue(w, depth + 1);
            if ((readable && !reading(readable)) || (writable && !writing(writable)) ||
              (r != null && readable.readable === false) || (w != null && writable.writable === false)) {
              throw failure('ERR_INVALID_ARG_VALUE', 'Duplex pair endpoint has no requested side');
            }
            return pair(readable, writable);
          } catch (error) {
            // Only conversion-created intermediates are ours on setup failure.
            if (readable && readable !== r) { readable.on('error', function () {}); readable.destroy(); }
            if (writable && writable !== w) { writable.on('error', function () {}); writable.destroy(); }
            throw error;
          }
        }
      }
      throw failure('ERR_INVALID_ARG_TYPE', 'Duplex.from requires a stream, iterable, promise, function, or readable/writable pair');
    }
    const descriptor = createObject(null);
    descriptor.value = function from(body) { return fromValue(body, 0); };
    descriptor.writable = true;
    descriptor.enumerable = true;
    descriptor.configurable = true;
    defineProperty(Duplex, 'from', descriptor);
  }
  // The focused Readable-operator host supplies only Readable. The real module
  // always supplies Duplex; it is enriched without changing ordinary facades.
  if (Stream.Duplex !== undefined) installDuplexFrom();

  // A duplex pair is a local transport, not two unbounded forwarding queues.
  // Each native Writable owns its ordinary queue; only its active callback is
  // retained here while the peer's Readable buffer applies backpressure.
  const PairDuplex = Stream.Duplex;
  function duplexPair(options) {
    const left = { stream: undefined, peer: undefined, write: undefined, final: undefined,
      end: undefined, stopped: false };
    const right = { stream: undefined, peer: left, write: undefined, final: undefined,
      end: undefined, stopped: false };
    left.peer = right;

    function disconnected() {
      return failure('ERR_STREAM_DESTROYED', 'The duplex pair endpoint is destroyed');
    }
    function acknowledge(state, error) {
      const done = state.write;
      state.write = undefined;
      if (done !== undefined) done(error);
    }
    function finalise(state, error) {
      const done = state.final;
      state.final = undefined;
      const observer = state.end;
      state.end = undefined;
      if (observer !== undefined) observer.stream.removeListener('end', observer.listener);
      if (done !== undefined) done(error);
    }
    function endpoint(state) {
      // Methods live on the prototype so ordinary Duplex options (including
      // explicit read/write/final/destroy overrides) retain constructor
      // semantics. The transport state never lives in guest-writable fields.
      return new (class DuplexEndpoint extends PairDuplex {
        constructor() { super(options); }
        _read() {
          const peer = state.peer;
          if (peer !== undefined) acknowledge(peer);
        }
        _write(chunk, encoding, callback) {
          const peer = state.peer;
          if (state.stopped || peer === undefined || peer.stopped || peer.stream.destroyed) {
            callback(disconnected());
            return;
          }
          // Publish ownership before push: a flowing peer may synchronously
          // read, destroy either endpoint or invoke another write from data.
          state.write = callback;
          let accepted;
          try { accepted = peer.stream.push(chunk, encoding); }
          catch (error) { acknowledge(state, error); return; }
          if (accepted && state.write === callback) acknowledge(state);
        }
        _final(callback) {
          const peer = state.peer;
          if (state.stopped || peer === undefined || peer.stopped || peer.stream.destroyed) {
            callback(disconnected());
            return;
          }
          state.final = callback;
          const onEnd = function () { finalise(state); };
          state.end = { stream: peer.stream, listener: onEnd };
          // End of the writer means end of the peer's readable half. Finish
          // waits for those bytes to be consumed, not merely for EOF to queue.
          peer.stream.once('end', onEnd);
          try {
            peer.stream.push(null);
            if (peer.stream.readableEnded) finalise(state);
          } catch (error) { finalise(state, error); }
        }
        _destroy(error, callback) {
          state.stopped = true;
          const peer = state.peer;
          state.peer = undefined;
          if (peer !== undefined) peer.peer = undefined;
          const pendingError = error || disconnected();
          // Retire admitted callbacks before dropping transport ownership.
          // Unlike Node 22's pending-write teardown, they cannot be stranded
          // until somebody reads an endpoint after its partner was destroyed.
          acknowledge(state, pendingError);
          finalise(state, pendingError);
          if (peer !== undefined && !peer.stopped && !peer.stream.destroyed) {
            peer.stream.destroy(error);
          }
          callback(error);
        }
      })();
    }
    left.stream = endpoint(left);
    try { right.stream = endpoint(right); }
    catch (error) {
      left.peer = undefined;
      right.peer = undefined;
      left.stream.destroy();
      throw error;
    }
    return [left.stream, right.stream];
  }
  if (Stream.Duplex !== undefined) {
    const descriptor = createObject(null);
    descriptor.value = duplexPair;
    descriptor.writable = true;
    descriptor.enumerable = true;
    descriptor.configurable = true;
    defineProperty(Stream, 'duplexPair', descriptor);
  }

  const getOwnDescriptor = Object.getOwnPropertyDescriptor;
  function addAbortSignal(signal, stream) {
    try { apply(signalAborted, signal, []); }
    catch (error) { throw failure('ERR_INVALID_ARG_TYPE', 'The "signal" argument must be an AbortSignal'); }
    if (stream == null || typeof stream.on !== 'function' || typeof stream.removeListener !== 'function' ||
        typeof stream.destroy !== 'function' ||
        (!stream._readableState && !stream._writableState)) {
      throw failure('ERR_INVALID_ARG_TYPE', 'The "stream" argument must be a Node-style stream');
    }
    const originalDestroy = stream._destroy;
    if (typeof originalDestroy !== 'function') {
      throw failure('ERR_INVALID_ARG_TYPE', 'The stream must have a callable destructor');
    }
    const read = !!stream._readableState && stream.readable !== false;
    const write = !!stream._writableState && stream.writable !== false;
    function ended(target) {
      return target.destroyed || ((!read || target.readableEnded) && (!write || target.writableFinished));
    }
    if (ended(stream)) return stream;
    const originalDescriptor = getOwnDescriptor(stream, '_destroy');
    let watched = stream;
    let scope;
    let hooked = false;
    let released = false;
    function release() {
      if (released) return;
      released = true;
      const target = watched;
      watched = undefined;
      signal = undefined;
      try {
        target.removeListener('end', onTerminal);
        target.removeListener('finish', onTerminal);
        target.removeListener('close', onTerminal);
        if (hooked && target._destroy === onDestroy) {
          if (originalDescriptor === undefined) delete target._destroy;
          else defineProperty(target, '_destroy', originalDescriptor);
        }
      } finally {
        if (scope !== undefined) { const active = scope; scope = undefined; active.release(); }
      }
    }
    function onTerminal() {
      // A manually emitted event is not proof that the other duplex half is
      // finished. Cancellation remains attached until actual terminal state.
      if (!released && ended(watched)) release();
    }
    function onDestroy(error, done) {
      // Destruction is observable even with emitClose:false and a destructor
      // that has not called back yet. Detach before invoking user cleanup;
      // never swallow its error or wait for another public stream event.
      release();
      return apply(originalDestroy, this, [error, done]);
    }
    function onAbort() {
      if (released || scope === undefined) return;
      let aborted;
      try { scope.check(); } catch (error) { aborted = error; }
      if (aborted !== undefined) {
        const target = watched;
        release();
        target.destroy(aborted);
      }
    }
    // Use a private native dependent signal, not a public abort event that
    // synthetic dispatch or stopImmediatePropagation can consume/suppress.
    scope = scopeFor(signal, onAbort);
    try {
      const descriptor = createObject(null);
      descriptor.value = onDestroy;
      descriptor.writable = true;
      descriptor.configurable = originalDescriptor === undefined || originalDescriptor.configurable;
      descriptor.enumerable = originalDescriptor !== undefined && originalDescriptor.enumerable;
      defineProperty(stream, '_destroy', descriptor);
      hooked = true;
      stream.on('end', onTerminal);
      stream.on('finish', onTerminal);
      stream.on('close', onTerminal);
      if (ended(stream)) release();
      else onAbort();
    } catch (error) { release(); throw error; }
    return stream;
  }
  if (Stream.Duplex !== undefined) {
    const descriptor = createObject(null);
    descriptor.value = addAbortSignal;
    descriptor.writable = true;
    descriptor.enumerable = true;
    descriptor.configurable = true;
    defineProperty(Stream, 'addAbortSignal', descriptor);
  }

  return Stream;
})
