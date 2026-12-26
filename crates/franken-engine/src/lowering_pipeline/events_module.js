(function () {
  'use strict';
  // Obtain the native, branded constructor. Listener storage, dispatch, IFC,
  // and memory accounting remain in the existing EventEmitter implementation.
  var EventEmitter = __franken_events_constructor();

  // Capture the native signal operations before guest code can replace public
  // methods. A private dependent signal cannot have its abort event stopped by
  // a listener on the caller's signal. Its second source lets completed waits
  // detach through the native abort-graph cleanup instead of retaining one
  // dependent on a long-lived caller signal for each completed operation.
  // Dependent events run after the source's public event. Delivery paths below
  // therefore consult native aborted state too; synthetic public abort events
  // do not cancel work. This is an API cancellation boundary, not execution
  // preemption, and assumes genuine realm intrinsics at module initialization.
  var Controller = AbortController;
  var composeSignal = AbortSignal.any;
  var apply = Reflect.apply;
  var defineProperty = Object.defineProperty;
  var createObject = Object.create;
  var isArray = Array.isArray;
  var setPrototypeOf = Object.setPrototypeOf;
  // Internal event delivery must not call guest-replaced Promise helpers after
  // removing an event or installing a waiter. Capture them alongside the other
  // realm intrinsics; binding once avoids an argument-array allocation per read.
  var EventPromise = Promise;
  var resolvePromise = Promise.resolve.bind(Promise);
  var rejectPromise = Promise.reject.bind(Promise);
  var iteratorKey = Symbol.iterator;
  var disposeKey = Symbol.dispose;
  var controllerSignal = Object.getOwnPropertyDescriptor(AbortController.prototype, 'signal').get;
  var signalAborted = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'aborted').get;
  var signalReason = Object.getOwnPropertyDescriptor(AbortSignal.prototype, 'reason').get;
  var abortController = AbortController.prototype.abort;
  var addListener = EventTarget.prototype.addEventListener;
  var removeListener = EventTarget.prototype.removeEventListener;

  function isAborted(signal) { return apply(signalAborted, signal, []); }
  function signalPair(first, second) {
    var pair = [first, second];
    // The native any() consumes an iterable. Do not let guest replacement of
    // Array.prototype's iterator change these private cancellation sources.
    // Keep a real array for Node's Array-only reference implementation too.
    var descriptor = createObject(null);
    descriptor.value = function () {
      var index = 0;
      return {
        next: function () {
          if (index === 0) { index = 1; return { value: first, done: false }; }
          if (index === 1) { index = 2; return { value: second, done: false }; }
          return { value: undefined, done: true };
        },
        return: function () { index = 2; return { value: undefined, done: true }; }
      };
    };
    defineProperty(pair, iteratorKey, descriptor);
    return pair;
  }
  function protectedAbort(signal, listener) {
    var release = new Controller();
    var dependent;
    var disposed = false;
    function dispose() {
      if (disposed) { return; }
      disposed = true;
      try {
        if (dependent !== undefined) {
          apply(removeListener, dependent, ['abort', listener]);
        }
      } finally {
        // Remove the listener first: disposal must not report cancellation.
        // This source and its dependent are private and cannot call guest code.
        // A private null reason avoids allocating a default DOMException.
        apply(abortController, release, [null]);
      }
    }
    try {
      dependent = composeSignal(signalPair(signal, apply(controllerSignal, release, [])));
      apply(addListener, dependent, ['abort', listener,
        { once: true, capture: false, passive: false, signal: undefined }]);
    } catch (error) {
      try { dispose(); } finally { throw error; }
    }
    return dispose;
  }

  function invalidType(name) {
    var error = new TypeError('Invalid ' + name);
    error.code = 'ERR_INVALID_ARG_TYPE';
    return error;
  }
  function optionsObject(options) {
    if (options === null || typeof options !== 'object' || isArray(options)) {
      throw invalidType('options');
    }
    return options;
  }
  function abortSignal(signal) {
    if (signal !== undefined) {
      // Authenticate through the native accessor, not guest-replaceable
      // properties or methods. Duck-typed lookalikes confer no cancellation.
      try { isAborted(signal); }
      catch (error) { throw invalidType('options.signal'); }
    }
    return signal;
  }
  function aborted(signal) {
    var error = new Error('The operation was aborted');
    error.name = 'AbortError';
    error.code = 'ABORT_ERR';
    var descriptor = createObject(null);
    descriptor.value = apply(signalReason, signal, []);
    descriptor.writable = true;
    descriptor.configurable = true;
    defineProperty(error, 'cause', descriptor);
    return error;
  }

  // Register removers before calling user-observable listener APIs. A
  // newListener callback can complete/abort the operation during registration;
  // after registration, remove again if close already ran. Exceptions roll
  // back every prior listener, including partially registered listeners.
  function subscriptions(emitter) {
    var nativeEmitter = emitter !== null && emitter !== undefined &&
      typeof emitter.on === 'function' && typeof emitter.removeListener === 'function';
    var eventTarget = !nativeEmitter && emitter !== null && emitter !== undefined &&
      typeof emitter.addEventListener === 'function' && typeof emitter.removeEventListener === 'function';
    if (!nativeEmitter && !eventTarget) {
      throw invalidType('emitter');
    }
    // These records belong to the registration transaction, not the guest's
    // Array prototype. A newListener hook can replace Array.prototype.push
    // halfway through registration; bookkeeping must still admit every remover
    // and roll the whole transaction back if a later registration throws.
    var removers = queue();
    var closed = false;
    function close() {
      if (closed) { return; }
      closed = true;
      var pending = removers;
      // Closing blocks further registration, so detach without allocating a
      // replacement container on cancellation or an exceptional cleanup path.
      removers = null;
      var firstError;
      var failed = false;
      while (pending.size > 0) {
        try {
          var remove = take(pending).value;
          remove();
        } catch (error) {
          if (!failed) { failed = true; firstError = error; }
        }
      }
      if (failed) { throw firstError; }
    }
    function register(add, remove) {
      if (closed) { return; }
      put(removers, { value: remove, next: null });
      try { add(); } catch (error) {
        try { close(); } finally { throw error; }
      }
      if (closed) { remove(); }
    }
    return {
      isEmitter: nativeEmitter,
      close: close,
      event: function (name, listener, oneShot) {
        register(function () {
          // once() must use the public one-shot API: newListener observes the
          // registration, rawListeners exposes the wrapper, and dispatch removes
          // it before calling guest code. Iterators keep persistent listeners.
          if (nativeEmitter) {
            if (oneShot) { emitter.once(name, listener); }
            else { emitter.on(name, listener); }
          } else if (oneShot) {
            emitter.addEventListener(name, listener, { once: true });
          } else { emitter.addEventListener(name, listener); }
        }, function () {
          if (nativeEmitter) { emitter.removeListener(name, listener); }
          else { emitter.removeEventListener(name, listener); }
        });
      },
      abort: function (signal, listener) {
        if (signal === undefined || closed) { return; }
        var dispose = function () {};
        register(function () { dispose = protectedAbort(signal, listener); },
          function () { dispose(); });
        // The signal may have changed while another listener was installed.
        if (!closed && isAborted(signal)) { listener(); }
      }
    };
  }

  async function once(emitter, eventName, options = {}) {
    var signal = abortSignal(optionsObject(options).signal);
    if (signal !== undefined && isAborted(signal)) { throw aborted(signal); }
    // Use one observable registration path with or without cancellation. A
    // direct native wait skipped newListener and overridden once methods.
    // Native emitter dispatch still owns listener storage and argument labels.
    // The async return adopts the event Promise as Node does; a single then()
    // forwards synchronous emissions one microtask too early.
    return new EventPromise(function (resolve, reject) {
      var links = subscriptions(emitter);
      var settled = false;
      function finish(error, values, failed) {
        if (settled) { return; }
        // Native state is published before public abort listeners. A listener
        // on that public event must not race cancellation by emitting success
        // while the private dependent's abort event is still awaiting delivery.
        if (signal !== undefined && isAborted(signal)) {
          error = aborted(signal); values = undefined; failed = true;
        }
        settled = true;
        try { links.close(); } catch (cleanupError) { reject(cleanupError); return; }
        if (failed) { reject(error); } else { resolve(values); }
      }
      try {
        links.event(eventName, function (...values) { finish(undefined, values, false); }, true);
        if (eventName !== 'error' && links.isEmitter) {
          links.event('error', function (error) { finish(error, undefined, true); }, true);
        }
        links.abort(signal, function () { finish(aborted(signal), undefined, true); });
      } catch (error) { finish(error, undefined, true); }
    });
  }

  // Waiters and cleanup records are private, so they can link directly.
  function queue() { return { first: null, last: null, size: 0 }; }
  function put(queue, node) {
    if (queue.last === null) { queue.first = node; } else { queue.last.next = node; }
    queue.last = node;
    queue.size++;
  }
  function take(queue) {
    var node = queue.first;
    queue.first = node.next;
    if (queue.first === null) { queue.last = null; }
    queue.size--;
    return node;
  }
  function watermark(options, current, legacy, fallback) {
    var value = options[current];
    if (value === undefined || value === null) { value = options[legacy]; }
    if (value === undefined || value === null) { return fallback; }
    if (typeof value !== 'number') { throw invalidType('options.' + current); }
    if (value < 1 || value > 9007199254740991 || value % 1 !== 0) {
      var error = new RangeError('Invalid options.' + current);
      error.code = 'ERR_OUT_OF_RANGE';
      throw error;
    }
    return value;
  }
  function on(emitter, eventName, options = {}) {
    optionsObject(options);
    var signal = abortSignal(options.signal);
    if (signal !== undefined && isAborted(signal)) { throw aborted(signal); }
    var high = watermark(options, 'highWaterMark', 'highWatermark', 9007199254740991);
    var low = watermark(options, 'lowWaterMark', 'lowWatermark', 1);
    var closeEvents = options.close;
    var links = subscriptions(emitter);
    // Keep the first buffered event directly. Larger backlogs use blocks
    // of references, never properties on the arrays handed to callers.
    // A null prototype keeps indexed setters out of the private queue.
    var firstValue, head, tail;
    var offset = 0, buffered = 0;
    // Sequential consumers need only the two resolver slots. Link later
    // reads behind the first one without allocating a node for every handoff.
    var firstResolve, firstReject;
    var waiters = queue();
    function wait(resolve, reject) {
      if (firstResolve === undefined) {
        firstResolve = resolve;
        firstReject = reject;
      } else {
        put(waiters, { resolve: resolve, reject: reject, next: null });
      }
    }
    var finished = false;
    var paused = false;
    var flowDepth = 0;
    var resumeRequested = false;
    var hasError = false;
    var terminalError;
    function done() { return { value: undefined, done: true }; }
    function finish(error, failed) {
      if (finished) { return; }
      if (signal !== undefined && isAborted(signal)) {
        error = aborted(signal); failed = true;
      }
      finished = true;
      try { links.close(); } catch (cleanupError) { error = cleanupError; failed = true; }
      if (firstResolve !== undefined) {
        var settle = failed ? firstReject : firstResolve;
        firstResolve = undefined;
        firstReject = undefined;
        settle(failed ? error : done());
      } else if (failed) { hasError = true; terminalError = error; }
      while (waiters.size > 0) { take(waiters).resolve(done()); }
    }
    function event(...args) {
      if (finished) { return; }
      if (signal !== undefined && isAborted(signal)) { fail(aborted(signal)); return; }
      if (firstResolve !== undefined) {
        // A then getter on the result can emit synchronously. Advance before
        // publishing the value so the next delivery has its own resolver.
        var resolve = firstResolve;
        if (waiters.size === 0) {
          firstResolve = undefined;
          firstReject = undefined;
        } else {
          var next = take(waiters);
          firstResolve = next.resolve;
          firstReject = next.reject;
        }
        resolve({ value: args, done: false });
      } else {
        if (buffered === 0) {
          // A valid high watermark is at least one.
          firstValue = args;
          buffered = 1;
          return;
        }
        if (tail === undefined) {
          head = tail = setPrototypeOf([args], null);
        } else if (tail.length === 128) {
          tail.next = setPrototypeOf([args], null);
          tail = tail.next;
        } else {
          tail[tail.length] = args;
        }
        buffered++;
        if (!paused && buffered > high) {
          paused = true;
          flowDepth++;
          try { emitter.pause(); } catch (error) { fail(error); }
          finally { flowDepth--; }
          if (resumeRequested) { resumeProducer(); }
        }
      }
    }
    function fail(error) { finish(error, true); }
    function close() { finish(undefined, false); }
    function resumeProducer() {
      // A pause callback may consume queued events or request another next().
      // Do not resume until that callback has finished changing producer state.
      // A resume callback, on the other hand, MUST allow pause immediately:
      // synchronous producers stop only when the high watermark is observed
      // inside emit(). Publishing `paused = false` afterwards lost that pause.
      if (flowDepth !== 0) { return; }
      while (!finished && resumeRequested) {
        // Only consumption creates demand for a restart. A producer can cross
        // high while already below low (low > high is valid), so observing a
        // small queue after emit() alone must not immediately undo its pause.
        // Clear this request before guest code; only reentrant next() calls
        // can request another reconciliation after the callback completes.
        resumeRequested = false;
        if (!paused || buffered >= low) { return; }
        paused = false;
        flowDepth++;
        try { emitter.resume(); } catch (error) { fail(error); }
        finally { flowDepth--; }
        // Reconcile demand created inside pause/resume without recursive
        // resume calls. Already closed/aborted iterators never restart a source
        // merely because their pre-terminal buffered events are being drained.
      }
    }
    var iterator = {
      next: function () {
        if (!finished && signal !== undefined && isAborted(signal)) { fail(aborted(signal)); }
        if (buffered > 0) {
          var value = firstValue;
          buffered--;
          if (buffered === 0) {
            firstValue = undefined;
          } else {
            firstValue = head[offset];
            head[offset++] = undefined;
            if (offset === head.length) {
              head = head.next;
              if (head === undefined) { tail = undefined; }
              offset = 0;
            }
          }
          // Reserve this delivery before invoking user code. A failing resume
          // becomes the iterator's terminal error, after already queued events,
          // instead of throwing from next() and silently losing this value.
          var ready = resolvePromise({ value: value, done: false });
          // Reads inside a resume callback can create demand for a pause
          // later in that same callback, even while paused is false.
          if (paused || flowDepth !== 0) {
            resumeRequested = true;
            resumeProducer();
          }
          return ready;
        }
        if (hasError) {
          hasError = false;
          var error = terminalError;
          terminalError = undefined;
          return rejectPromise(error);
        }
        if (finished) { return resolvePromise(done()); }
        var pending = new EventPromise(wait);
        if (paused || flowDepth !== 0) {
          resumeRequested = true;
          resumeProducer();
        }
        return pending;
      },
      return: function () { close(); return resolvePromise(done()); },
      throw: function (error) {
        if (!(error instanceof Error)) { throw invalidType('error'); }
        // Explicit iterator injection is permitted even after return/close,
        // and replaces an as-yet-unconsumed terminal error.
        if (finished) { hasError = true; terminalError = error; }
        else { fail(error); }
      }
    };
    iterator[Symbol.asyncIterator] = function () { return this; };
    try {
      links.event(eventName, event);
      if (eventName !== 'error' && links.isEmitter) { links.event('error', fail); }
      if (closeEvents !== undefined && closeEvents !== null) {
        for (var i = 0; i < closeEvents.length; i++) { links.event(closeEvents[i], close); }
      }
      links.abort(signal, function () { fail(aborted(signal)); });
    } catch (error) {
      // Construction did not return an iterator, so nobody can consume its
      // terminal state. Remove its native listeners and propagate the error.
      try { links.close(); } finally { throw error; }
    }
    return iterator;
  }
  EventEmitter.EventEmitter = EventEmitter;
  EventEmitter.once = once;
  EventEmitter.on = on;
  // Keep the monitor key private as well as exported: replacing the public
  // property does not retarget already-registered monitors. Ordinary events
  // still dispatch directly through the native emitter and its IFC boundary.
  // A data property, unlike Node's accessor: what a program stores here stays
  // part of the state that a bounded import checks. So no value is refused.
  EventEmitter.defaultMaxListeners = 10;
  EventEmitter.captureRejections = false;
  var errorMonitor = EventEmitter.errorMonitor;
  if (typeof errorMonitor !== 'symbol') {
    errorMonitor = Symbol('events.errorMonitor');
    EventEmitter.errorMonitor = errorMonitor;
    var nativeEmit = EventEmitter.prototype.emit;
    var nativeListenerCount = EventEmitter.prototype.listenerCount;
    EventEmitter.prototype.emit = function emit(type) {
      if (type === 'error' && apply(nativeListenerCount, this, [errorMonitor]) > 0) {
        // As in Node, monitor delivery re-enters the receiver's public emit.
        // The strict arguments object is private and unmapped; reusing it avoids
        // guest-replaceable Array iterators while preserving every argument.
        arguments[0] = errorMonitor;
        try { apply(this.emit, this, arguments); }
        finally { arguments[0] = type; }
      }
      // A monitor never handles the error: the native path must still deliver
      // ordinary error listeners or throw the original unhandled error.
      return apply(nativeEmit, this, arguments);
    };
  }

  // Node's static helpers (bd-9vouw.438). This runtime prints no leak
  // warning, so an EventTarget's maximum is only kept for getMaxListeners.
  var targetMaxListeners = new WeakMap();
  function isEmitter(value) {
    return value !== null && typeof value === 'object' && typeof value.listeners === 'function';
  }
  function isEventTarget(value) {
    return value !== null && typeof value === 'object' &&
      typeof value.addEventListener === 'function' && !isEmitter(value);
  }
  // Node's ERR_INVALID_ARG_TYPE / ERR_OUT_OF_RANGE texts for these helpers.
  function received(value) {
    if (value === null || value === undefined) { return String(value); }
    if (typeof value === 'function') { return 'function ' + value.name; }
    if (typeof value === 'object') {
      return value.constructor && value.constructor.name
        ? 'an instance of ' + value.constructor.name : 'type object';
    }
    if (typeof value === 'string') { return "type string ('" + value + "')"; }
    return 'type ' + typeof value + ' (' + String(value) + ')';
  }
  function argumentType(name, expected, value) {
    var error = new TypeError('The "' + name + '" argument must be ' + expected + '. Received ' + received(value));
    error.code = 'ERR_INVALID_ARG_TYPE';
    return error;
  }
  function maxListenersValue(n) {
    if (typeof n !== 'number') { throw argumentType('setMaxListeners', 'of type number', n); }
    if (n !== n || n < 0) {
      var error = new RangeError('The value of "setMaxListeners" is out of range. It must be >= 0. Received ' + String(n));
      error.code = 'ERR_OUT_OF_RANGE';
      throw error;
    }
    return n;
  }
  EventEmitter.listenerCount = function (emitter, eventName) {
    return emitter.listenerCount(eventName);
  };
  EventEmitter.getEventListeners = function (emitterOrTarget, eventName) {
    if (isEmitter(emitterOrTarget)) { return emitterOrTarget.listeners(eventName); }
    if (isEventTarget(emitterOrTarget)) {
      // A typed refusal: EventTarget listener lists are not exposed here.
      throw new TypeError('events.getEventListeners cannot list an EventTarget\'s listeners in this runtime');
    }
    throw argumentType('emitter', 'an instance of EventEmitter or EventTarget', emitterOrTarget);
  };
  EventEmitter.setMaxListeners = function (n) {
    if (n === undefined) { n = EventEmitter.defaultMaxListeners; }
    maxListenersValue(n);
    if (arguments.length < 2) {
      EventEmitter.defaultMaxListeners = n;
      return;
    }
    for (var i = 1; i < arguments.length; i++) {
      var target = arguments[i];
      if (isEventTarget(target)) { targetMaxListeners.set(target, n); }
      else if (isEmitter(target) && typeof target.setMaxListeners === 'function') { target.setMaxListeners(n); }
      else { throw argumentType('eventTargets', 'an instance of EventEmitter or EventTarget', target); }
    }
  };
  EventEmitter.getMaxListeners = function (emitterOrTarget) {
    if (isEmitter(emitterOrTarget) && typeof emitterOrTarget.getMaxListeners === 'function') {
      return emitterOrTarget.getMaxListeners();
    }
    if (isEventTarget(emitterOrTarget)) {
      return targetMaxListeners.has(emitterOrTarget)
        ? targetMaxListeners.get(emitterOrTarget) : EventEmitter.defaultMaxListeners;
    }
    throw argumentType('emitter', 'an instance of EventEmitter or EventTarget', emitterOrTarget);
  };
  EventEmitter.addAbortListener = function (signal, listener) {
    if (signal === undefined) { throw invalidType('signal'); }
    abortSignal(signal);
    if (typeof listener !== 'function') { throw argumentType('listener', 'of type function', listener); }
    var remove;
    // Admit the returned handle and its closure before publishing a native
    // listener or a queued callback. An allocation refusal must not strand a
    // registration whose caller never received the way to dispose it.
    var disposable = createObject(null);
    if (typeof disposeKey === 'symbol') {
      disposable[disposeKey] = function () { if (remove !== undefined) { remove(); } };
    }
    if (isAborted(signal)) {
      if (__franken_node_major() >= 26) {
        // A late subscription has no record on the signal. Disposal before
        // the queued turn cancels just this delivery, including event creation.
        var disposed = false;
        remove = function () { disposed = true; };
        queueMicrotask(function () {
          if (!disposed) { __franken_events_deliver_preaborted(signal, listener); }
        });
      } else {
        queueMicrotask(function () { listener(); });
      }
    } else {
      remove = function () { apply(removeListener, signal, ['abort', listener]); };
      // The native record resists stopImmediatePropagation without moving the
      // callback to a dependent signal: its position, receiver, and Event must
      // still belong to this signal's ordinary dispatch. The private intrinsic
      // is unavailable to guest addEventListener options or property names.
      __franken_events_add_abort_listener(signal, listener);
    }
    return disposable;
  };
  return EventEmitter;
})()
