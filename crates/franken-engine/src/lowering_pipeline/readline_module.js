(function () {
  'use strict';
  // Non-terminal readline over the canonical events and string_decoder
  // modules. Input/output streams keep ownership of their own I/O authority.
  // No host filesystem, process reader, evaluation fallback or terminal mode.
  const E = __franken_readline_events;
  const Decoder = __franken_readline_decoder.StringDecoder;
  const unicodeSeparators = __franken_node_major() >= 24;
  const apply = Reflect.apply;
  const call = apply.call;
  const callFn = call.bind(call);
  const initEmitter = call.bind(E);
  const create = Object.create;
  const define = Object.defineProperty;
  const setPrototype = Object.setPrototypeOf;
  const getDescriptor = Object.getOwnPropertyDescriptor;
  const Weak = WeakMap;
  const states = new Weak();
  const weakGet = WeakMap.prototype.get.bind(states);
  const weakSet = WeakMap.prototype.set.bind(states);
  const decode = call.bind(Decoder.prototype.write);
  const emit = call.bind(E.prototype.emit);
  const eventsOn = E.on;
  const addAbort = E.addAbortListener;
  const asyncKey = Symbol.asyncIterator;
  const iteratorKey = Symbol.iterator;
  const disposeKey = Symbol.dispose;
  const Abort = AbortController;
  const abortController = call.bind(AbortController.prototype.abort);
  const controllerSignal = call.bind(getDescriptor(AbortController.prototype, 'signal').get);
  const Signals = AbortSignal;
  const anySignal = AbortSignal.any;
  const signalAborted = call.bind(getDescriptor(AbortSignal.prototype, 'aborted').get);
  const signalReason = call.bind(getDescriptor(AbortSignal.prototype, 'reason').get);
  const P = Promise;
  const promiseResolve = Promise.resolve.bind(P);
  const promiseThen = call.bind(Promise.prototype.then);
  const slice = call.bind(String.prototype.slice);
  const codeAt = call.bind(String.prototype.charCodeAt);
  const indexOf = call.bind(String.prototype.indexOf);
  const join = call.bind([].join);
  const asString = String;
  const now = Date.now;
  const Type = TypeError;
  const ErrorClass = Error;
  const noop = function () {};

  function error(code, message, type) {
    const e = type ? new Type(message) : new ErrorClass(message);
    e.code = code;
    return e;
  }
  function invalid(name) { return error('ERR_INVALID_ARG_TYPE', 'Invalid ' + name, true); }
  function closedError() { return error('ERR_USE_AFTER_CLOSE', 'readline was closed'); }
  function iteratorDone() { return promiseResolve({ value: undefined, done: true }); }
  function unsupported() {
    return error('ERR_READLINE_TERMINAL_UNSUPPORTED', 'Terminal editing is not supported by this readline implementation');
  }
  function state(rl) {
    const s = weakGet(rl);
    if (s === undefined) throw invalid('Interface receiver');
    return s;
  }
  function property(object, key, value) {
    const d = create(null);
    d.value = value; d.writable = true; d.configurable = true;
    define(object, key, d);
  }
  function signal(value) {
    if (value !== undefined) {
      try { signalAborted(value); }
      catch (e) { throw invalid('options.signal'); }
    }
    return value;
  }
  function isAborted(value) { return value !== undefined && signalAborted(value); }
  function abortError(value) {
    const e = error('ABORT_ERR', 'The operation was aborted');
    e.name = 'AbortError';
    const d = create(null);
    d.value = signalReason(value); d.writable = true; d.configurable = true;
    define(e, 'cause', d);
    return e;
  }
  function watch(value, listener) {
    if (value === undefined) return noop;
    // The caller can synthesize an abort event or stop its propagation. Use
    // a private dependent signal, and an owned source to detach the native
    // dependency graph on completion. Merely observing an event is not abort.
    const own = new Abort(), ownSignal = controllerSignal(own);
    const sources = [value, ownSignal];
    property(sources, iteratorKey, function () {
      let index = 0;
      return { next: function () {
        if (index++ === 0) return { value: value, done: false };
        if (index === 2) return { value: ownSignal, done: false };
        return { value: undefined, done: true };
      } };
    });
    const dependent = apply(anySignal, Signals, [sources]);
    let subscription, disposed = false;
    function dispose() {
      if (disposed) return;
      disposed = true;
      try {
        if (subscription !== undefined) apply(subscription[disposeKey], subscription, []);
      } finally { abortController(own, null); }
    }
    try {
      subscription = addAbort(dependent, function () {
        if (!disposed && isAborted(value)) listener();
      });
    } catch (e) { dispose(); throw e; }
    return dispose;
  }
  function append(q, value) {
    const node = create(null); node.value = value;
    if (q.tail === undefined) q.head = node; else q.tail.next = node;
    q.tail = node;
  }
  function take(q) {
    const node = q.head; q.head = node.next;
    if (q.head === undefined) q.tail = undefined;
    if (node.next !== undefined) node.next = undefined;
    return node.value;
  }
  function fragmentParts() {
    // These lists are private storage, not guest arrays. Removing the inherited
    // indexed setters keeps an append from calling guest code or losing data.
    // The captured join is generic and only needs own length/index properties.
    return setPrototype([], null);
  }
  function resetPending(q) {
    q.pending = fragmentParts();
    q.uLeft = 16384;
    q.nStart = 0;
    q.limit = q.mode === 0 ? 63 : 0;
  }
  function syncUnits(q) {
    const len = q.pending.length;
    const d = len - q.nStart;
    if (d !== 0) {
      q.uLeft -= d;
      q.nStart = len;
    }
  }
  function restoreLimit(q) {
    const len = q.pending.length;
    const cap = len + q.uLeft - 1;
    const next = cap < 63 ? cap : 63;
    q.limit = q.mode === 0 && next > len ? next : 0;
  }
  function flushFragments(q) {
    const pending = q.pending;
    const len = pending.length;
    if (len === 0) return;
    const text = len === 1 ? pending[0] : join(pending, '');
    resetPending(q);
    append(q, text);
  }
  function appendFragment(q, text) {
    // Bound per-chunk metadata for highly fragmented, unterminated lines.
    // Each small fragment participates in at most one batch join and the
    // final line join; never repeatedly join the entire accumulated prefix.
    const tlen = text.length;
    if (tlen >= 16384) {
      flushFragments(q);
      append(q, text);
      return;
    }
    syncUnits(q);
    const pending = q.pending;
    const n = pending.length;
    pending[n] = text;
    const uLeft = q.uLeft - tlen;
    if (n >= 63 || uLeft <= 0) {
      flushFragments(q);
    } else {
      const nextLen = n + 1;
      q.uLeft = uLeft;
      q.nStart = nextLen;
      const cap = nextLen + uLeft - 1;
      const lim = cap < 63 ? cap : 63;
      const nextLim = q.mode === 0 && lim > nextLen ? lim : 0;
      if (q.limit !== nextLim) q.limit = nextLim;
    }
  }
  function joinFragments(q) {
    flushFragments(q);
    const first = take(q);
    if (q.head === undefined) return first;
    const parts = fragmentParts(); parts[0] = first;
    while (q.head !== undefined) parts[parts.length] = take(q);
    return join(parts, '');
  }
  function clearQuestion(s) {
    const q = s.question;
    s.question = undefined;
    if (q !== undefined) { s.prompt = q.prompt; q.dispose(); }
    return q;
  }
  function publish(rl, s, value) {
    if (s.question !== undefined) {
      if (s.question.signal !== undefined && signalAborted(s.question.signal)) s.question.onAbort();
      if (s.question !== undefined) {
        const q = clearQuestion(s);
        callFn(q.answer, undefined, value);
        return;
      }
    }
    emit(rl, 'line', value);
  }
  function consume(rl, s, text) {
    let start = 0;
    if (s.mode === 1) {
      s.mode = 0;
      restoreLimit(s);
      if (codeAt(text, 0) === 10 &&
          (s.delay === Infinity || now() - s.crTime <= s.delay)) start = 1;
    }
    const len = text.length;
    if (start === len) return;
    // Scan ONLY newly decoded text, using native search rather than one
    // interpreted charCodeAt call per code unit. Keep independent cursors:
    // recomputing a missing CR for every LF (or vice versa) would rescan the
    // whole remaining suffix and become quadratic on single-delimiter input.
    // A -1 cursor stays exhausted for this chunk. No all-matches array or
    // persistent search state is needed, and UTF-16 offsets still feed slice.
    // Finish state before publishing: callbacks may synchronously reenter.
    const idx = indexOf;
    let lf = idx(text, '\n', start);
    let cr = idx(text, '\r', start);
    let ls = unicodeSeparators ? idx(text, '\u2028', start) : -1;
    let ps = unicodeSeparators ? idx(text, '\u2029', start) : -1;
    if (lf === -1 && cr === -1 && ls === -1 && ps === -1) {
      if (start === 0) appendFragment(s, text);
      else appendFragment(s, slice(text, start));
      return;
    }
    // Keep the first completed line inline. Only multi-line chunks need a
    // publication list, and that private list has no inherited indexed hooks.
    const sl = slice, em = emit;
    let firstLine, lines, lineCount = 0;
    let hasFragments = s.head !== undefined || s.pending.length !== 0;
    if (cr === -1 && ls === -1 && ps === -1 && !hasFragments) {
      if (lf === start) firstLine = ''; else firstLine = sl(text, start, lf);
      start = lf + 1;
      lf = idx(text, '\n', start);
      if (lf !== -1) {
        lines = fragmentParts();
        do {
          if (lf === start) lines[lineCount] = '';
          else lines[lineCount] = sl(text, start, lf);
          lineCount++;
          start = lf + 1;
          lf = idx(text, '\n', start);
        } while (lf !== -1);
      }
    } else {
      let at, line;
      while (lf !== -1 || cr !== -1 || ls !== -1 || ps !== -1) {
        at = lf;
        if (cr !== -1 && (at === -1 || cr < at)) at = cr;
        if (ls !== -1 && (at === -1 || ls < at)) at = ls;
        if (ps !== -1 && (at === -1 || ps < at)) at = ps;
        if (!hasFragments) {
          // A complete line in this chunk needs no fragment node, batch join
          // or replacement scratch array. Slicing still preserves exact UTF-16.
          if (at === start) line = ''; else line = sl(text, start, at);
        } else {
          if (at > start) appendFragment(s, sl(text, start, at));
          line = joinFragments(s);
          hasFragments = false;
        }
        if (firstLine === undefined) firstLine = line;
        else {
          if (lines === undefined) lines = fragmentParts();
          lines[lineCount] = line;
          lineCount++;
        }
        if (at === cr) {
          if (lf === at + 1) at++;
          else if (at + 1 === len) {
            syncUnits(s);
            s.mode = 1;
            s.limit = 0;
            if (s.delay !== Infinity) s.crTime = now();
          }
        }
        start = at + 1;
        if (lf !== -1 && lf < start) lf = idx(text, '\n', start);
        if (cr !== -1 && cr < start) cr = idx(text, '\r', start);
        if (ls !== -1 && ls < start) ls = idx(text, '\u2028', start);
        if (ps !== -1 && ps < start) ps = idx(text, '\u2029', start);
      }
    }
    if (start < len) appendFragment(s, sl(text, start));
    // close()/pause() in a line listener do not discard other complete lines
    // already received in this chunk, matching the documented Node contract.
    if (firstLine !== undefined) {
      const line = firstLine;
      firstLine = undefined;
      if (s.question === undefined) em(rl, 'line', line);
      else publish(rl, s, line);
    }
    if (lines !== undefined) {
      for (let i = 0; i < lineCount; i++) {
        const line = lines[i];
        // Release each consumed string before guest code runs, as take() did.
        // Do not shift the remaining entries or keep prior lines alive on reentry.
        lines[i] = undefined;
        if (s.question === undefined) em(rl, 'line', line);
        else publish(rl, s, line);
      }
    }
  }
  function Interface(inputArg, output, completer, terminal) {
    if (!(this instanceof Interface)) return new Interface(inputArg, output, completer, terminal);
    let inp = inputArg, opts;
    const fnType = 'function';
    if (inp !== null && typeof inp === 'object' && typeof inp.on !== fnType) {
      opts = inp;
      inp = opts.input; output = opts.output; terminal = opts.terminal;
    }
    if (inp === null || inp === undefined || typeof inp.on !== fnType ||
        typeof inp.removeListener !== fnType || typeof inp.resume !== fnType ||
        typeof inp.pause !== fnType) throw invalid('input');
    if (output !== undefined && output !== null && typeof output.write !== fnType) throw invalid('output');
    if (terminal === undefined) terminal = output && output.isTTY;
    // Do not silently provide line splitting when the caller requested TTY
    // key handling, cursor state, raw mode and history ownership.
    if (terminal) throw unsupported();
    let delay = 100, promptText = '> ', sigLocal;
    if (opts !== undefined) {
      const delayRaw = opts.crlfDelay;
      if (delayRaw !== undefined) {
        const d = +delayRaw;
        if (d >= 100) delay = d;
      }
      const promptRaw = opts.prompt;
      if (promptRaw !== undefined) promptText = asString(promptRaw);
      const sigRaw = opts.signal;
      if (sigRaw !== undefined) sigLocal = signal(sigRaw);
    }
    const self = this;
    initEmitter(self);
    const st = create(null);
    // mode: 0 = open, 1 = open after trailing CR, 2 = closed.
    st.fragments = st;
    st.pending = fragmentParts();
    st.uLeft = 16384; st.nStart = 0; st.limit = 63;
    st.mode = 0;
    st.delay = delay; st.prompt = promptText;
    weakSet(self, st);
    self.input = inp; self.output = output; self.terminal = false;
    self.closed = false; self.paused = false; self.line = '';
    const input = inp, rl = self, s = st, sig = sigLocal;
    let reg = 0;
    function onError(reason) { emit(rl, 'error', reason); }
    function onDataNoSig(chunk) {
      const stateRef = s;
      if (typeof chunk === 'string') {
        if (chunk.length === 1 && chunk > '\r') {
          const p = stateRef.pending;
          const n = p.length;
          if (n < stateRef.limit) { p[n] = chunk; return; }
        }
        if (stateRef.mode === 2) return;
        consume(rl, stateRef, chunk);
      } else {
        if (stateRef.mode === 2) return;
        if (stateRef.decoder === undefined) stateRef.decoder = new Decoder('utf8');
        consume(rl, stateRef, decode(stateRef.decoder, chunk));
      }
    }
    const onData = sigLocal === undefined ? onDataNoSig : function (chunk) {
      const stateRef = s;
      if (stateRef.mode === 2) return;
      if (signalAborted(sig)) { closeInterfaceState(rl, stateRef); return; }
      onDataNoSig(chunk);
    };
    function onEnd() {
      const stateRef = s;
      if (stateRef.mode === 2) return;
      // Node readline emits its already decoded suffix at EOF; unlike a
      // direct StringDecoder.end(), it does not flush incomplete UTF-8 bytes.
      if (stateRef.head !== undefined || stateRef.pending.length !== 0) {
        publish(rl, stateRef, joinFragments(stateRef));
      }
      closeInterfaceState(rl, stateRef);
    }
    function removeAll() {
      const count = reg;
      reg = 0;
      const stream = input;
      const stateRef = s;
      const callMember = callFn;
      let failed = false, reason;
      if (count >= 1) {
        try { callMember(stream.removeListener, stream, 'error', onError); }
        catch (e) { failed = true; reason = e; }
      }
      if (count >= 2) {
        try { callMember(stream.removeListener, stream, 'data', onData); }
        catch (e) { if (!failed) { failed = true; reason = e; } }
      }
      if (count >= 3) {
        try { callMember(stream.removeListener, stream, 'end', onEnd); }
        catch (e) { if (!failed) { failed = true; reason = e; } }
      }
      if (stateRef.dispose !== undefined) {
        try { stateRef.dispose(); }
        catch (e) { if (!failed) { failed = true; reason = e; } }
      }
      if (failed) throw reason;
    }
    st.detach = removeAll;
    const callMember = callFn;
    try {
      reg = 1;
      callMember(inp.on, inp, 'error', onError);
      if (st.mode === 2) callMember(inp.removeListener, inp, 'error', onError);
      else {
        reg = 2;
        callMember(inp.on, inp, 'data', onData);
        if (st.mode === 2) callMember(inp.removeListener, inp, 'data', onData);
        else {
          reg = 3;
          callMember(inp.on, inp, 'end', onEnd);
          if (st.mode === 2) callMember(inp.removeListener, inp, 'end', onEnd);
          else {
            if (sigLocal !== undefined) {
              st.dispose = watch(sigLocal, function () { closeInterfaceState(rl, s); });
              if (st.mode === 2) st.dispose();
            }
            if (st.mode !== 2) callMember(inp.resume, inp);
          }
        }
      }
    } catch (e) {
      st.mode = 2; st.limit = 0; self.closed = true;
      try { removeAll(); }
      finally { try { inp.pause(); } finally { throw e; } }
    }
  }
  setPrototype(Interface.prototype, E.prototype);
  setPrototype(Interface, E);
  function pauseInterface(rl) {
    state(rl);
    if (!rl.paused) { rl.paused = true; rl.input.pause(); emit(rl, 'pause'); }
    return rl;
  }
  function resumeInterface(rl) {
    const s = state(rl);
    if (s.mode !== 2 && rl.paused) { rl.paused = false; rl.input.resume(); emit(rl, 'resume'); }
    return rl;
  }
  function closeInterfaceState(rl, s) {
    if (s.mode === 2) return;
    s.mode = 2; s.limit = 0; rl.closed = true;
    let failed = false, reason;
    if (s.question !== undefined) {
      try { clearQuestion(s); } catch (e) { failed = true; reason = e; }
    }
    try { s.detach(); } catch (e) { if (!failed) { failed = true; reason = e; } }
    if (s.head !== undefined) { s.head = undefined; s.tail = undefined; }
    if (s.pending.length !== 0) s.pending = fragmentParts();
    if (s.decoder !== undefined) s.decoder = undefined;
    try {
      if (!rl.paused) { rl.paused = true; rl.input.pause(); emit(rl, 'pause'); }
    } catch (e) { if (!failed) { failed = true; reason = e; } }
    try { emit(rl, 'close'); } catch (e) { if (!failed) { failed = true; reason = e; } }
    if (failed) throw reason;
  }
  function closeInterface(rl) {
    closeInterfaceState(rl, state(rl));
  }
  property(Interface.prototype, 'close', function () { closeInterface(this); });
  property(Interface.prototype, disposeKey, Interface.prototype.close);
  property(Interface.prototype, 'pause', function () { return pauseInterface(this); });
  property(Interface.prototype, 'resume', function () { return resumeInterface(this); });
  property(Interface.prototype, 'setPrompt', function (value) { state(this).prompt = asString(value); });
  property(Interface.prototype, 'getPrompt', function () { return state(this).prompt; });
  function prompt(rl) {
    const s = state(rl);
    resumeInterface(rl);
    if (rl.output !== undefined && rl.output !== null) rl.output.write(s.prompt);
  }
  property(Interface.prototype, 'prompt', function () { prompt(this); });
  property(Interface.prototype, 'write', function (data, key) {
    const s = weakGet(this);
    if (s === undefined) throw invalid('Interface receiver');
    if (typeof data === 'string') {
      if (data.length === 1 && data > '\r' && key === undefined) {
        const lim = s.limit;
        if (lim !== 0 && !this.paused) {
          const p = s.pending;
          const n = p.length;
          if (n < lim) { p[n] = data; return; }
        }
      }
      if (s.mode === 2) return;
      if (key !== undefined && key !== null) throw unsupported();
      if (this.paused) { this.paused = false; this.input.resume(); emit(this, 'resume'); }
      consume(this, s, data);
    } else {
      if (s.mode === 2) return;
      if (key !== undefined && key !== null) throw unsupported();
      if (this.paused) { this.paused = false; this.input.resume(); emit(this, 'resume'); }
      if (s.decoder === undefined) s.decoder = new Decoder('utf8');
      consume(this, s, decode(s.decoder, data));
    }
  });
  function ask(rl, query, opts, answer, reject) {
    const s = state(rl);
    if (s.mode === 2) throw closedError();
    if (typeof query !== 'string') throw invalid('query');
    if (opts === null || typeof opts !== 'object') opts = create(null);
    const requestedSignal = opts.signal;
    const sourceSignal = requestedSignal ? signal(requestedSignal) : undefined;
    if (isAborted(sourceSignal)) {
      if (reject !== undefined) reject(abortError(sourceSignal));
      return;
    }
    if (s.question !== undefined) { prompt(rl); return; }
    const q = create(null);
    q.prompt = s.prompt; q.answer = answer; q.signal = sourceSignal; q.dispose = function () {};
    q.onAbort = function () {
      if (s.question !== q || !isAborted(sourceSignal)) return;
      clearQuestion(s);
      if (reject !== undefined) reject(abortError(sourceSignal));
    };
    s.question = q; s.prompt = query;
    try {
      q.dispose = watch(sourceSignal, q.onAbort);
      if (s.question !== q) { q.dispose(); return; }
      if (isAborted(sourceSignal)) { q.onAbort(); return; }
      prompt(rl);
    } catch (e) { if (s.question === q) clearQuestion(s); throw e; }
  }
  property(Interface.prototype, 'question', function (query, opts, callback) {
    if (typeof opts === 'function') { callback = opts; opts = undefined; }
    if (typeof callback !== 'function') return;
    ask(this, query, opts, callback, undefined);
  });
  // A readline callback has ONE answer argument, not an error-first pair.
  // The canonical util.promisify hook must not reject with a successful
  // answer or strand a cancelled question. Dispatch through the public
  // method so existing subclasses and wrappers retain their behavior.
  property(Interface.prototype.question, Symbol.for('nodejs.util.promisify.custom'),
    function question(query, opts) {
      const rl = this;
      return new P(function (resolveAnswer, rejectAnswer) {
        if (opts === null || typeof opts !== 'object') opts = create(null);
        const requestedSignal = opts.signal;
        const sourceSignal = requestedSignal ? signal(requestedSignal) : undefined;
        let completed = false, dispose = function () {};
        function finish(value, failed) {
          if (completed) return;
          completed = true;
          if (!failed && isAborted(sourceSignal)) { value = abortError(sourceSignal); failed = true; }
          try { dispose(); } catch (e) { value = e; failed = true; }
          if (failed) rejectAnswer(value); else resolveAnswer(value);
        }
        if (isAborted(sourceSignal)) { finish(abortError(sourceSignal), true); return; }
        try {
          dispose = watch(sourceSignal, function () { finish(abortError(sourceSignal), true); });
          if (completed) { dispose(); return; }
          if (isAborted(sourceSignal)) { finish(abortError(sourceSignal), true); return; }
          rl.question(query, opts, function (answer) { finish(answer, false); });
        } catch (e) { finish(e, true); }
      });
    });
  property(Interface.prototype, asyncKey, function () {
    const rl = this, s = state(rl);
    if (s.iterator !== undefined) return s.iterator;
    const opts = create(null);
    opts.close = ['close']; opts.highWaterMark = 1024; opts.lowWaterMark = 1;
    let events = s.mode === 2 ? undefined : eventsOn(rl, 'line', opts);
    let next = events === undefined ? undefined : events.next;
    let finish = events === undefined ? undefined : events.return;
    let throwInto = events === undefined ? undefined : events.throw;
    function release() { events = undefined; next = undefined; finish = undefined; throwInto = undefined; }
    const iterator = {
      next: function () {
        if (events === undefined) return iteratorDone();
        return promiseThen(apply(next, events, []), function (item) {
          if (item.done) release();
          return item.done ? item : { value: item.value[0], done: false };
        });
      },
      return: function () {
        if (events === undefined) return iteratorDone();
        try { return apply(finish, events, []); }
        finally { release(); closeInterface(rl); }
      },
      throw: function (reason) {
        if (events === undefined) return iteratorDone();
        try { return apply(throwInto, events, [reason]); }
        finally { release(); closeInterface(rl); }
      }
    };
    property(iterator, asyncKey, function () { return this; });
    s.iterator = iterator;
    return iterator;
  });
  function PromiseInterface(input, output, completer, terminal) {
    if (!(this instanceof PromiseInterface)) return new PromiseInterface(input, output, completer, terminal);
    callFn(Interface, this, input, output, completer, terminal);
  }
  setPrototype(PromiseInterface.prototype, Interface.prototype);
  setPrototype(PromiseInterface, Interface);
  property(PromiseInterface.prototype, 'question', function (query, opts) {
    const rl = this;
    return new P(function (resolveAnswer, rejectAnswer) {
      ask(rl, query, opts, resolveAnswer, rejectAnswer);
    });
  });
  function createInterface(input, output, completer, terminal) { return new Interface(input, output, completer, terminal); }
  function createPromiseInterface(input, output, completer, terminal) { return new PromiseInterface(input, output, completer, terminal); }
  const promises = { Interface: PromiseInterface, createInterface: createPromiseInterface };
  return { Interface: Interface, createInterface: createInterface, promises: promises };
})()
