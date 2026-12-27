(function installDirectoryIteration(fs) {
  'use strict';
  // Directory iteration over the existing gated readdir/realpath/lstat effects.
  // The host currently returns a per-directory snapshot, not an open DIR fd.
  // Descendants are acquired on demand; neither an entire recursive tree nor
  // an OS directory handle is retained. This is not a filesystem snapshot or
  // an off-thread I/O backend. Every visited directory is admitted by the host.
  const readdir = fs.readdirSync;
  const realpath = fs.realpathSync;
  const lstat = fs.lstatSync;
  const DirentClass = fs.Dirent;
  const PromiseClass = Promise;
  const promiseThen = Promise.prototype.then;
  const dispatch = queueMicrotask;
  const apply = Reflect.apply;
  const define = Object.defineProperty;
  const create = Object.create;
  const isArray = Array.isArray;
  const WeakMapClass = WeakMap;
  const weakGet = WeakMap.prototype.get;
  const weakSet = WeakMap.prototype.set;
  const asyncIterator = Symbol.asyncIterator;
  const indexOf = String.prototype.indexOf;
  const lastIndexOf = String.prototype.lastIndexOf;
  const MAX_ENTRIES = 100000;
  const MAX_NAMES = 4 * 1024 * 1024;
  const MAX_DEPTH = 64;
  const MAX_PENDING = 1024;
  const token = {};
  let owners;

  function error(code, message) { const value = new Error(message); value.code = code; return value; }
  function invalid(name) { const value = new TypeError('Invalid ' + name); value.code = 'ERR_INVALID_ARG_TYPE'; return value; }
  function closed() { return error('ERR_DIR_CLOSED', 'Directory handle was closed'); }
  function concurrent() { return error('ERR_DIR_CONCURRENT_OPERATION', 'A directory operation is already pending'); }
  function limit() { return error('ERR_FS_DIR_LIMIT', 'Directory traversal resource limit exceeded'); }
  function unsupported() { return error('ERR_FS_DIR_UNSUPPORTED', 'Directory snapshots support UTF-8 string paths and default buffering'); }
  function callbackArgument(callback) {
    if (typeof callback !== 'function') throw invalid('callback');
  }
  function callbackFailure(failure) {
    // Error-first completion cannot represent a falsy thrown value as failure.
    // Preserve that value without accidentally publishing successful EOF.
    if (failure) return failure;
    const wrapped = error('EIO', 'Directory operation failed');
    property(wrapped, 'cause', failure);
    return wrapped;
  }
  function owner(value) {
    const state = owners === undefined ? undefined : apply(weakGet, owners, [value]);
    if (state === undefined) throw invalid('Dir receiver');
    return state;
  }
  function path(value) {
    if (typeof value !== 'string') throw invalid('path');
    if (value.length === 0 || value.length > 4096 || apply(indexOf, value, ['\0']) !== -1 ||
        apply(indexOf, value, ['\\']) !== -1) throw invalid('path');
    return value;
  }
  function child(parent, name) { return parent + (parent[parent.length - 1] === '/' ? '' : '/') + name; }
  function options(value) {
    if (value === undefined || value === null) value = {};
    if (typeof value === 'string') value = { encoding: value };
    if (typeof value !== 'object' || isArray(value)) throw invalid('options');
    const encoding = value.encoding;
    const bufferSize = value.bufferSize;
    const recursive = value.recursive;
    if (recursive !== undefined && typeof recursive !== 'boolean') throw invalid('options.recursive');
    // A snapshot provider cannot implement an arbitrary native DIR buffer size
    // or recover original non-UTF-8 filename bytes. Never pretend otherwise.
    if ((encoding != null && encoding !== 'utf8' && encoding !== 'utf-8') ||
        (bufferSize !== undefined && bufferSize !== 32)) throw unsupported();
    return recursive === true;
  }
  function property(object, name, value) {
    const descriptor = create(null);
    descriptor.value = value; descriptor.writable = true;
    descriptor.enumerable = true; descriptor.configurable = true;
    define(object, name, descriptor);
  }
  // Where the caller knows an entry to be. Node 24 dropped the older `path`.
  function place(entry, directory) {
    property(entry, 'parentPath', directory);
    if (entry.path !== undefined) property(entry, 'path', directory);
  }
  function snapshot(state, physical, publicPath, depth) {
    if (depth > MAX_DEPTH || physical.length > 4096 || publicPath.length > 4096) throw limit();
    const entries = readdir(physical, { withFileTypes: true, encoding: 'utf8' });
    if (!isArray(entries) || entries.length > MAX_ENTRIES - state.seen) throw limit();
    let bytes = physical.length + publicPath.length;
    // Capture immutable traversal decisions before any Dirent reaches guest
    // code. Rewriting a returned name or type method cannot redirect descent.
    const records = create(null);
    records.length = entries.length;
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (entry === null || typeof entry !== 'object') throw invalid('directory entry');
      const name = path(entry.name);
      if (name === '.' || name === '..' || apply(indexOf, name, ['/']) !== -1 ||
          typeof entry.isDirectory !== 'function' || typeof entry.isSymbolicLink !== 'function') {
        throw invalid('directory entry');
      }
      const directory = !!entry.isDirectory() && !entry.isSymbolicLink();
      bytes += name.length;
      if (bytes > MAX_NAMES - state.names) throw limit();
      records[i] = { value: entry, name: name, directory: directory };
    }
    state.seen += entries.length;
    state.names += bytes;
    return { records: records, index: 0, physical: physical, path: publicPath,
      depth: depth, bytes: bytes, parent: state.frame };
  }
  function release(state) {
    state.closed = true; state.frame = undefined; state.descend = undefined;
    state.names = 0;
  }
  function nextEntry(state) {
    if (state.closed) throw closed();
    if (state.failed) throw state.failure;
    try {
      if (state.descend !== undefined) {
        const pending = state.descend; state.descend = undefined;
        // A guest may replace a yielded directory by a symlink before next().
        // Do not follow that new link just because the prior Dirent was a dir.
        const info = lstat(pending.physical);
        if (!info.isDirectory() || info.isSymbolicLink() || realpath(pending.physical) !== pending.physical) {
          throw error('ERR_FS_DIR_CHANGED', 'Directory changed before recursive descent');
        }
        state.frame = snapshot(state, pending.physical, pending.path, pending.depth);
      }
      while (state.frame !== undefined) {
        const frame = state.frame;
        if (frame.index === frame.records.length) {
          state.names -= frame.bytes;
          state.frame = frame.parent;
          continue;
        }
        const record = frame.records[frame.index];
        frame.records[frame.index++] = undefined;
        // Once yielded, a record is no longer retained by the cursor.
        state.names -= record.name.length; frame.bytes -= record.name.length;
        if (state.recursive && record.directory) {
          state.descend = { physical: child(frame.physical, record.name),
            path: child(frame.path, record.name), depth: frame.depth + 1 };
        }
        place(record.value, frame.path);
        return record.value;
      }
      return null;
    } catch (failure) {
      // A rejected traversal never silently skips an unreadable directory or
      // retries the same partial snapshot. close() still releases its state.
      state.failed = true; state.failure = failure;
      state.frame = undefined; state.descend = undefined; state.names = 0;
      throw failure;
    }
  }
  function schedule(state) {
    // One native job drives one accepted request across BOTH public APIs.
    // Callback reads allocate no Promise, and no completed prefix is retained.
    // The busy request stays counted through callback delivery. Reentrant
    // asynchronous reads can queue; synchronous reads/closes must not race it.
    dispatch(function () {
      const request = state.head;
      state.head = request.next;
      if (state.head === undefined) state.tail = undefined;
      let value;
      let failed = false;
      let failure;
      try {
        if (request.close) {
          if (state.closed) throw closed();
          release(state);
        } else value = nextEntry(state);
      } catch (thrown) { failed = true; failure = thrown; }
      // Guest callbacks run outside the provider catch. Throwing must not
      // invoke a callback twice or strand already accepted work in the queue.
      try {
        if (request.resolve !== undefined) {
          if (failed) request.reject(failure); else request.resolve(value);
        }
        if (request.callback !== undefined) {
          apply(request.callback, undefined, failed ? [callbackFailure(failure)] :
            request.close ? [null] : [null, value]);
        }
      } finally {
        state.pending--;
        if (state.head !== undefined) schedule(state);
      }
    });
  }
  function enqueue(state, closing, callback) {
    if (!closing && state.pending >= MAX_PENDING) throw limit();
    const request = { close: closing, callback: callback, resolve: undefined,
      reject: undefined, next: undefined };
    let promise;
    if (callback === undefined || closing) {
      promise = new PromiseClass(function (resolve, reject) {
        request.resolve = resolve; request.reject = reject;
      });
    }
    if (closing) {
      state.closing = true;
      // An iterator finishing concurrently joins the very same close even
      // when the caller selected callback completion. Observe its rejection
      // internally; the callback still receives the original failure.
      state.closePromise = promise;
      if (callback !== undefined) apply(promiseThen, promise, [undefined, function () {}]);
    }
    if (state.tail === undefined) state.head = request; else state.tail.next = request;
    state.tail = request;
    if (state.pending++ === 0) schedule(state);
    return callback === undefined ? promise : undefined;
  }
  function read(state, callback) {
    if (state.closed || state.closing) {
      // Promise reads reject. The callback form reports a closed handle
      // synchronously, before validating or attempting to invoke its callback.
      if (callback !== undefined) throw closed();
      return new PromiseClass(function (resolve, reject) { reject(closed()); });
    }
    if (callback !== undefined) callbackArgument(callback);
    return enqueue(state, false, callback);
  }
  function close(state, callback) {
    if (callback !== undefined) callbackArgument(callback);
    // A repeated callback close still delivers its error asynchronously.
    if (state.closed || state.closing) {
      if (callback !== undefined) {
        dispatch(function () { apply(callback, undefined, [closed()]); });
        return;
      }
      return new PromiseClass(function (resolve, reject) { reject(closed()); });
    }
    return enqueue(state, true, callback);
  }
  class Dir {
    constructor(key, state) {
      if (key !== token) throw error('ERR_ILLEGAL_CONSTRUCTOR', 'Dir objects are created by opendir');
      if (owners === undefined) owners = new WeakMapClass();
      apply(weakSet, owners, [this, state]);
    }
    get path() { return owner(this).path; }
    readSync() {
      const state = owner(this);
      // The completed close still owns its queue slot during delivery.
      // A queued close behind an accepted read has not released the handle.
      if (state.closed) throw closed();
      if (state.pending !== 0 || state.busy) throw concurrent();
      state.busy = true;
      try { return nextEntry(state); } finally { state.busy = false; }
    }
    closeSync() {
      const state = owner(this);
      if (state.closed) throw closed();
      if (state.pending !== 0 || state.busy) throw concurrent();
      release(state);
    }
    read(callback) { return read(owner(this), callback); }
    close(callback) { return close(owner(this), callback); }
    [asyncIterator]() {
      const state = owner(this);
      let done = false;
      // Serialize iterator requests independently of the shared Dir queue;
      // return() before first next() still releases this adapter's ownership.
      let tail = new PromiseClass(function (resolve) { resolve(); });
      let queued = 0;
      function operation(action, cleanup) {
        if (!cleanup && queued >= MAX_PENDING) return new PromiseClass(function (resolve, reject) { reject(limit()); });
        queued++;
        const result = apply(promiseThen, tail, [action]);
        tail = apply(promiseThen, result, [function () { queued--; }, function () { queued--; }]);
        return result;
      }
      async function finish() {
        if (state.closing) await state.closePromise;
        else if (!state.closed) await close(state);
      }
      const iterator = {
        next: function () { return operation(async function () {
          if (done) return { value: undefined, done: true };
          try {
            const entry = await read(state);
            if (entry !== null) return { value: entry, done: false };
            done = true; await finish();
            return { value: undefined, done: true };
          } catch (failure) { done = true; await finish(); throw failure; }
        }); },
        return: function () { return operation(async function () {
          done = true; await finish(); return { value: undefined, done: true };
        }, true); },
        throw: function (failure) { return operation(async function () {
          done = true; await finish(); throw failure;
        }, true); }
      };
      property(iterator, asyncIterator, function () { return this; });
      return iterator;
    }
  }
  function opendirSync(input, settings) {
    input = path(input);
    const recursive = options(settings);
    return openDirectory(input, recursive);
  }
  function openDirectory(input, recursive) {
    const physical = path(realpath(input));
    const state = { path: input, recursive: recursive, closed: false, closing: false,
      failed: false, failure: undefined, frame: undefined, descend: undefined,
      seen: 0, names: 0, closePromise: undefined, pending: 0, head: undefined, tail: undefined, busy: false };
    state.frame = snapshot(state, physical, input, 0);
    return new Dir(token, state);
  }
  function opendir(input, settings) {
    return new PromiseClass(function (resolve) { resolve(opendirSync(input, settings)); });
  }
  function opendirCallback(input, settings, callback) {
    if (typeof settings === 'function') { callback = settings; settings = undefined; }
    callbackArgument(callback);
    input = path(input);
    const recursive = options(settings);
    // Validate and capture before scheduling, but acquire no snapshot before
    // the job runs. Replacing public fs methods cannot redirect this request.
    dispatch(function () {
      let dir;
      let failed = false;
      let failure;
      try { dir = openDirectory(input, recursive); }
      catch (thrown) { failed = true; failure = thrown; }
      apply(callback, undefined, failed ? [callbackFailure(failure)] : [null, dir]);
    });
  }

  // File discovery uses the same captured directory records and host effects
  // as Dir. An inclusion automaton decides whether a subtree can match BEFORE
  // it is opened. Exclusions prune before descent too. No regex backtracking,
  // ambient glob library, whole-tree collection, or implicit symlink following.
  // Supported portable syntax: *, ?, **, classes, brace lists and positive extglobs.
  // Ordering follows host directory observations and is not an oracle claim.
  const splitString = String.prototype.split;
  const sliceString = String.prototype.slice;
  const startsWith = String.prototype.startsWith;
  const endsWith = String.prototype.endsWith;
  const MAX_GLOB_PATTERNS = 128;
  const MAX_GLOB_PATTERN_UNITS = 65536;
  const MAX_GLOB_WORK = 8000000;
  function globLimit() { return error('ERR_FS_GLOB_LIMIT', 'Glob resource limit exceeded'); }
  function globUnsupported() {
    return error('ERR_FS_GLOB_UNSUPPORTED',
      'Glob supports relative slash-separated patterns, brace lists, positive extglobs, UTF-8 cwd, and synchronous predicate or pattern-array exclusions');
  }
  function chargeGlob(budget, amount) {
    if (amount > MAX_GLOB_WORK - budget.work) throw globLimit();
    budget.work += amount;
  }
  function slice(value, start, end) { return apply(sliceString, value, [start, end]); }
  function expandGlob(pattern, output, budget, depth) {
    if (depth > 16 || output.length >= MAX_GLOB_PATTERNS) throw globLimit();
    chargeGlob(budget, pattern.length + 1);
    const first = apply(indexOf, pattern, ['{']) === -1 ? pattern.length : 0;
    for (let start = first; start < pattern.length; start++) {
      // Braces inside a character class are literal characters, not a list.
      if (pattern[start] === '[') {
        const closing = apply(indexOf, pattern, [']', start + 1]);
        if (closing !== -1) { start = closing; continue; }
      }
      if (pattern[start] !== '{') continue;
      let nesting = 1;
      let end = start + 1;
      let last = end;
      const choices = [];
      for (; end < pattern.length && nesting !== 0; end++) {
        chargeGlob(budget, 1);
        const c = pattern[end];
        if (c === '{') nesting++;
        else if (c === '}') nesting--;
        else if (c === ',' && nesting === 1) {
          choices[choices.length] = slice(pattern, last, end); last = end + 1;
        }
        if (choices.length >= MAX_GLOB_PATTERNS) throw globLimit();
      }
      if (nesting !== 0) throw globUnsupported();
      if (choices.length === 0) {
        if (apply(indexOf, slice(pattern, start + 1, end - 1), ['..']) !== -1) throw globUnsupported();
        continue;
      }
      choices[choices.length] = slice(pattern, last, end - 1);
      for (let i = 0; i < choices.length; i++) {
        expandGlob(slice(pattern, 0, start) + choices[i] + slice(pattern, end), output, budget, depth + 1);
      }
      return;
    }
    // A group takes a state for each character and one behind it. Counting
    // both here refuses too large a list before any of it is compiled.
    budget.patternUnits += apply(indexOf, pattern, ['(']) === -1 ? pattern.length : 2 * pattern.length;
    if (budget.patternUnits > MAX_GLOB_PATTERN_UNITS) throw globLimit();
    output[output.length] = pattern;
  }
  // Thompson-style states for positive extglobs. Alternation and repetition
  // add edges, never expand combinations or delegate to a backtracking regexp.
  // Private numeric lists have no inherited slots; all closure work is charged
  // against the SAME per-query budget as ordinary glob matching.
  function globList() { const list = create(null); list.length = 0; return list; }
  function extglobStart(value) {
    if (apply(indexOf, value, ['(']) === -1) return false;
    for (let i = 0; i + 1 < value.length; i++) {
      if (value[i] === '[') {
        let end = i + 1;
        if (value[end] === '!' || value[end] === '^') end++;
        if (value[end] === ']') end++;
        while (end < value.length && value[end] !== ']') end++;
        if (end < value.length) { i = end; continue; }
      }
      const c = value[i];
      if (value[i + 1] === '(' && (c === '@' || c === '+' || c === '?' || c === '*' || c === '!')) return true;
    }
    return false;
  }
  function compileExtglob(value, budget) {
    const choices = singleGroup(value, budget);
    if (choices !== undefined) return { globstar: false, tokens: undefined,
      literal: undefined, runs: undefined, choices: choices, machine: undefined };
    const states = globList();
    let offset = 0;
    function countStates(amount) {
      if (amount > MAX_GLOB_PATTERN_UNITS - budget.extglobStates) throw globLimit();
      budget.extglobStates += amount;
      chargeGlob(budget, amount);
    }
    // A state without a token only leads on through its edges. The last state
    // of a sequence is such a one until the next token takes its place.
    function node() {
      countStates(1);
      const id = states.length++;
      states[id] = { token: undefined, target: undefined, edges: undefined, guard: false };
      return id;
    }
    function edge(from, to) {
      chargeGlob(budget, 1);
      const state = states[from];
      if (state.edges === undefined) state.edges = globList();
      state.edges[state.edges.length++] = to;
    }
    function continued(left) {
      // With a suffix, a nullable first repetition can finish before the
      // wildcard alternative consumes the first character. Resolve this at
      // compile time, including when the suffix is outside a nested group.
      if (left.repeats === undefined) return;
      for (let i = 0; i < left.repeats.length; i++) {
        const range = left.repeats[i];
        chargeGlob(budget, range.end - range.start);
        for (let j = range.start; j < range.end; j++) states[j].guard = false;
      }
      left.repeats = undefined;
    }
    function appendText(left, text, atStart) {
      continued(left);
      // Even a bare star cannot begin at a leading dot.
      left.nullable = false; left.explicitEmpty = false;
      const tokens = isPlain(text) ? text : segmentTokens(text).tokens;
      const first = tokens[0];
      if (atStart) states[left.end].guard = !beginsWithDot(first);
      // A token counts for its own state and for the one behind it.
      countStates(tokens.length);
      for (let i = 0; i < tokens.length; i++) {
        const token = tokens[i], many = isStar(token);
        const start = left.end, end = node();
        states[start].token = token;
        states[start].target = many ? start : end;
        // A trailing wildcard can consume zero units after an alternative.
        if (many) edge(start, end);
        left.end = end;
      }
    }
    function sequence(atStart, nested, depth) {
      const first = node();
      const result = { start: first, end: first, nullable: true, explicitEmpty: true,
        repeats: undefined };
      let beginning = offset;
      while (offset < value.length) {
        const c = value[offset];
        if (nested && (c === '|' || c === ')')) break;
        if (c === '[') {
          let end = offset + 1;
          if (value[end] === '!' || value[end] === '^') end++;
          if (value[end] === ']') end++;
          while (end < value.length && value[end] !== ']') end++;
          if (end < value.length) { offset = end + 1; continue; }
        }
        if (value[offset + 1] === '(' &&
            (c === '@' || c === '+' || c === '?' || c === '*' || c === '!')) {
          if (c === '!' || depth >= 16) {
            if (depth >= 16) throw globLimit();
            throw globUnsupported();
          }
          if (offset !== beginning) {
            appendText(result, slice(value, beginning, offset), atStart); atStart = false;
          }
          offset += 2;
          // Empty/bare-parenthesized and negative extglobs retain explicit
          // refusal; they are not guessed as literal or negated patterns.
          if (value[offset] === ')') throw globUnsupported();
          continued(result);
          const start = result.end, end = node();
          let nullable = false, explicitEmpty = false, repeats;
          for (;;) {
            const part = sequence(atStart, true, depth + 1);
            nullable = nullable || part.nullable;
            explicitEmpty = explicitEmpty || part.explicitEmpty;
            if (part.repeats !== undefined) {
              if (repeats === undefined) repeats = globList();
              for (let i = 0; i < part.repeats.length; i++) repeats[repeats.length++] = part.repeats[i];
            }
            edge(start, part.start); edge(part.end, end);
            if (c === '+' || c === '*') edge(part.end, start);
            if (value[offset] === ')') { offset++; break; }
            if (value[offset] !== '|') throw globUnsupported();
            offset++;
          }
          if (atStart && ((c === '+' && nullable) || (c === '*' && explicitEmpty))) {
            // The outer repetition covers any nested deferred guards.
            repeats = globList();
            repeats[repeats.length++] = { start: end, end: states.length };
          }
          if (c === '?' || c === '*') { edge(start, end); nullable = true; }
          result.end = end;
          result.nullable = result.nullable && nullable;
          result.explicitEmpty = result.explicitEmpty && explicitEmpty;
          result.repeats = repeats;
          atStart = false; beginning = offset;
          continue;
        }
        if (nested && c === '(') throw globUnsupported();
        offset++;
      }
      if (offset !== beginning) appendText(result, slice(value, beginning, offset), atStart);
      return result;
    }
    const compiled = sequence(true, false, 0);
    return { globstar: false, tokens: undefined, literal: undefined, runs: undefined,
      choices: undefined, machine: { states: states, start: compiled.start, end: compiled.end } };
  }
  // `*.@(js|ts)` is `*.js` or `*.ts`. One group that is taken exactly once,
  // without another group in or beside it, adds one segment per alternative.
  // Anything else, and anything that is refused, is left to the machine.
  function singleGroup(value, budget) {
    const start = apply(indexOf, value, ['@(']);
    const end = apply(indexOf, value, [')']);
    if (start === -1 || end <= start + 2 || end !== apply(lastIndexOf, value, [')']) ||
        apply(indexOf, value, ['(']) !== start + 1 ||
        apply(lastIndexOf, value, ['(']) !== start + 1 ||
        apply(indexOf, value, ['[']) !== -1) return undefined;
    const before = slice(value, 0, start), after = slice(value, end + 1);
    const alternatives = apply(splitString, slice(value, start + 2, end), ['|']);
    // What follows an empty first alternative may begin with a dot.
    if (before === '') for (let i = 0; i < alternatives.length; i++) {
      if (alternatives[i] === '') return undefined;
    }
    const choices = [];
    for (let i = 0; i < alternatives.length; i++) {
      // As many units as the states of a machine for the same text.
      const units = 2 * (before.length + alternatives[i].length + after.length);
      if (units > MAX_GLOB_PATTERN_UNITS - budget.extglobStates) throw globLimit();
      budget.extglobStates += units;
      chargeGlob(budget, units);
      choices[i] = globSegment(before + alternatives[i] + after, budget, true);
    }
    return choices;
  }
  function extglobMatches(machine, name, budget) {
    const states = machine.states;
    const hidden = name[0] === '.';
    if (hidden && states[machine.start].guard) return false;
    // Repeating a nullable group consumes no input: every state is visited
    // once per position. `seen` holds the position after the last visit.
    const seen = create(null);
    let active = globList(), count = 1, work = 0;
    active[0] = machine.start; seen[machine.start] = 1;
    for (let at = 0; ; at++) {
      const now = at + 1;
      for (let i = 0; i < count; i++) {
        const edges = states[active[i]].edges;
        if (edges === undefined) continue;
        const length = edges.length;
        work += length;
        for (let j = 0; j < length; j++) {
          const id = edges[j];
          if (seen[id] === now) continue;
          seen[id] = now;
          // A leading dot still needs an explicit match.
          if (at !== 0 || !hidden || !states[id].guard) active[count++] = id;
        }
      }
      chargeGlob(budget, work + 2 * count); work = 0;
      if (at === name.length) return seen[machine.end] === now;
      const c = name[at], next = globList();
      let found = 0;
      for (let i = 0; i < count; i++) {
        const state = states[active[i]], token = state.token;
        if (token === undefined) continue;
        if (token !== c) {
          if (typeof token === 'string') continue;
          if (token.kind === 'class') {
            work += token.ranges.length;
            if (!classMatches(token, c)) continue;
          }
        }
        const id = state.target;
        if (seen[id] === now + 1) continue;
        seen[id] = now + 1; next[found++] = id;
      }
      if (found === 0) return false;
      active = next; count = found;
    }
  }
  // Without these no character of a segment has a meaning of its own.
  function isPlain(value) {
    return apply(indexOf, value, ['*']) === -1 && apply(indexOf, value, ['?']) === -1 &&
      apply(indexOf, value, ['[']) === -1 && apply(indexOf, value, ['(']) === -1;
  }
  function globSegment(value, budget, fragment) {
    if (!fragment && value === '**') return { globstar: true };
    if (!fragment && extglobStart(value)) return compileExtglob(value, budget);
    // Keep an own undefined slot on wildcard segments so guest prototype
    // properties cannot turn a wildcard into a literal. Validate the entire
    // segment before specializing; unsupported extglobs still refuse.
    const plain = isPlain(value);
    const parsed = plain ? undefined : segmentTokens(value);
    const literal = plain || parsed.literal;
    return { globstar: false, tokens: plain ? undefined : parsed.tokens,
      literal: literal ? value : undefined, runs: literal ? undefined : literalRuns(parsed.tokens),
      choices: undefined, machine: undefined };
  }
  // A character that stands for itself is its own token. Only the others have
  // a `kind`: on a text that name would be looked up on String.prototype.
  function isStar(token) { return typeof token !== 'string' && token.kind === '*'; }
  function beginsWithDot(token) {
    return token === '.' || (typeof token !== 'string' && token.kind === 'class' &&
      !token.negate && classMatches(token, '.'));
  }
  function segmentTokens(value) {
    const tokens = [];
    let literal = true;
    for (let i = 0; i < value.length; i++) {
      const c = value[i];
      if (c === '*' || c === '?') {
        literal = false;
        if (value[i + 1] === '(') throw globUnsupported();
        if (c !== '*' || tokens.length === 0 || !isStar(tokens[tokens.length - 1])) {
          tokens[tokens.length] = { kind: c };
        }
      } else if ((c === '@' || c === '+' || c === '!') && value[i + 1] === '(') {
        throw globUnsupported();
      } else if (c === '[') {
        let end = i + 1;
        const negate = value[end] === '!' || value[end] === '^';
        if (negate) end++;
        const first = end;
        if (value[end] === ']') end++;
        while (end < value.length && value[end] !== ']') end++;
        if (end === value.length) { tokens[tokens.length] = c; continue; }
        literal = false;
        const ranges = [];
        for (let j = first; j < end; j++) {
          if (value[j] === '[' && (value[j + 1] === ':' || value[j + 1] === '.')) throw globUnsupported();
          let upper = value[j];
          const lower = upper;
          if (j + 2 < end && value[j + 1] === '-') { upper = value[j + 2]; j += 2; }
          if (lower > upper) throw globUnsupported();
          ranges[ranges.length] = { lower: lower, upper: upper };
        }
        tokens[tokens.length] = { kind: 'class', ranges: ranges, negate: negate };
        i = end;
      } else tokens[tokens.length] = c;
    }
    return { tokens: tokens, literal: literal };
  }
  // The texts before, between and after the stars, if there is nothing else.
  function literalRuns(tokens) {
    const runs = [''];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (typeof token === 'string') runs[runs.length - 1] += token;
      else if (token.kind === '*') runs[runs.length] = '';
      else return undefined;
    }
    return runs;
  }
  function runsMatch(runs, name) {
    const last = runs.length - 1;
    const end = name.length - runs[last].length;
    let from = runs[0].length;
    if (from > end || !apply(startsWith, name, [runs[0]]) ||
        !apply(endsWith, name, [runs[last]])) return false;
    // The first place for each text leaves the most room for the others.
    for (let i = 1; i < last; i++) {
      from = apply(indexOf, name, [runs[i], from]);
      if (from === -1) return false;
      from += runs[i].length;
      if (from > end) return false;
    }
    return true;
  }
  function classMatches(token, c) {
    let found = false;
    for (let i = 0; i < token.ranges.length; i++) {
      const range = token.ranges[i];
      if (c >= range.lower && c <= range.upper) { found = true; break; }
    }
    return token.negate ? !found : found;
  }
  function segmentMatches(segment, name, budget) {
    if (segment.machine !== undefined) return extglobMatches(segment.machine, name, budget);
    if (segment.choices !== undefined) {
      for (let i = 0; i < segment.choices.length; i++) {
        if (segmentMatches(segment.choices[i], name, budget)) return true;
      }
      return false;
    }
    if (segment.literal !== undefined) {
      // Workspace manifests and static directory prefixes need no DP rows.
      // Equality preserves exact UTF-16 and dot-name semantics. Charge a
      // conservative linear comparison bound without changing the work cap.
      chargeGlob(budget, segment.literal.length + name.length + 1);
      return segment.literal === name;
    }
    const tokens = segment.tokens;
    const first = tokens[0];
    if (name[0] === '.' && !beginsWithDot(first)) return false;
    if (segment.runs !== undefined) {
      // The bound of the table below, so that the limit admits the same.
      chargeGlob(budget, (name.length + 1) * tokens.length);
      return runsMatch(segment.runs, name);
    }
    // Two bounded rows: worst-case work is pattern length times name length,
    // not exponential in adjacent stars. UTF-16 units match the Node 22 band.
    let before = create(null);
    before[0] = true;
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      const kind = typeof token === 'string' ? undefined : token.kind;
      chargeGlob(budget, (name.length + 1) * (kind === 'class' ? token.ranges.length + 1 : 1));
      const after = create(null);
      after[0] = kind === '*' && !!before[0];
      for (let j = 1; j <= name.length; j++) {
        const c = name[j - 1];
        after[j] = kind === '*' ? !!(before[j] || after[j - 1]) :
          !!before[j - 1] && (kind === '?' ||
            (kind === undefined ? c === token : classMatches(token, c)));
      }
      before = after;
    }
    return !!before[name.length];
  }
  function compileGlobs(input, budget, exclusion) {
    const items = typeof input === 'string' ? [input] : input;
    if (!isArray(items)) throw invalid('pattern');
    const count = items.length;
    if (count > MAX_GLOB_PATTERNS) throw globLimit();
    const expanded = [];
    for (let i = 0; i < count; i++) {
      const value = items[i];
      if (typeof value !== 'string') throw invalid('pattern');
      if (value === '') continue;
      path(value);
      if (value[0] === '/' || value[0] === '!') throw globUnsupported();
      expandGlob(value, expanded, budget, 0);
    }
    const patterns = [];
    for (let i = 0; i < expanded.length; i++) {
      const value = expanded[i];
      const parts = apply(splitString, value, ['/']);
      const segments = [];
      for (let j = 0; j < parts.length; j++) {
        if (parts[j] === '..') throw globUnsupported();
        if (parts[j] === '' || parts[j] === '.') continue;
        segments[segments.length] = globSegment(parts[j], budget);
      }
      if (segments.length > MAX_DEPTH) throw globLimit();
      if (segments.length !== 0 || exclusion) patterns[patterns.length] = {
        segments: segments, directory: !exclusion &&
          (value[value.length - 1] === '/' || parts[parts.length - 1] === '.')
      };
    }
    return patterns;
  }
  function globClosure(pattern, states) {
    for (let i = 0; i < pattern.segments.length; i++) {
      if (states[i] && pattern.segments[i].globstar) states[i + 1] = true;
    }
    return states;
  }
  function initialGlobs(patterns) {
    const states = [];
    for (let i = 0; i < patterns.length; i++) {
      const positions = create(null); positions[0] = true;
      states[i] = globClosure(patterns[i], positions);
    }
    return states;
  }
  function advanceGlobs(patterns, states, name, directory, budget) {
    const result = [];
    for (let p = 0; p < patterns.length; p++) {
      const pattern = patterns[p];
      const current = states[p];
      const next = create(null);
      chargeGlob(budget, pattern.segments.length + 1);
      for (let i = 0; i < pattern.segments.length; i++) {
        if (!current[i]) continue;
        const segment = pattern.segments[i];
        if (segment.globstar) {
          if (name[0] !== '.') next[i] = true;
        } else if (segmentMatches(segment, name, budget)) {
          // A discovered prefix before /** must itself be a directory.
          // A literal root prefix is also matched directly by Node.
          if (!directory && (i !== 0 || segment.literal === undefined) &&
              i + 1 < pattern.segments.length && pattern.segments[i + 1].globstar) continue;
          next[i + 1] = true;
          // A globstar alone never admits a hidden child. An explicit match
          // immediately after it also keeps the search alive below that child.
          if (i > 0 && current[i - 1] && pattern.segments[i - 1].globstar) next[i - 1] = true;
        }
      }
      result[p] = globClosure(pattern, next);
    }
    return result;
  }
  function globAccepts(patterns, states, directory) {
    for (let i = 0; i < patterns.length; i++) {
      if (states[i][patterns[i].segments.length] && (!patterns[i].directory || directory)) return true;
    }
    return false;
  }
  function globCanDescend(patterns, states) {
    for (let p = 0; p < patterns.length; p++) {
      for (let i = 0; i < patterns[p].segments.length; i++) if (states[p][i]) return true;
    }
    return false;
  }
  function globOptions(pattern, settings) {
    if (settings === undefined) settings = {};
    if (settings === null || typeof settings !== 'object' || isArray(settings)) throw invalid('options');
    const cwd = settings.cwd;
    const typed = settings.withFileTypes;
    const exclude = settings.exclude;
    const follow = settings.followSymlinks;
    const depth = settings.maxDepth;
    if (typed !== undefined && typeof typed !== 'boolean') throw invalid('options.withFileTypes');
    if ((follow !== undefined && follow !== false) || depth !== undefined) throw globUnsupported();
    const predicate = typeof exclude === 'function' ? exclude : undefined;
    if (exclude !== undefined && predicate === undefined && !isArray(exclude)) throw invalid('options.exclude');
    const budget = { work: 0, patternUnits: 0, extglobStates: 0 };
    return { cwd: cwd === undefined ? '.' : path(cwd), typed: typed === true,
      include: compileGlobs(pattern, budget, false),
      exclude: compileGlobs(exclude === undefined || predicate !== undefined ? [] : exclude, budget, true),
      predicate: predicate, budget: budget, collect: false, outputUnits: 0 };
  }
  function predicateExcludes(config, record, relative, directory, descend) {
    if (config.predicate === undefined) return false;
    chargeGlob(config.budget, 1);
    // The Node 22 band supplies a basename for each entry, plus a relative
    // directory route before descent in string mode. Typed callbacks receive
    // the real Dirent instead. Match/traversal decisions use captured records,
    // never fields a predicate can replace. Predicates are synchronous: their
    // return value is tested for truthiness, not awaited or then-inspected.
    if (config.typed) {
      place(record.value, directory);
      return !!apply(config.predicate, undefined, [record.value]);
    }
    if (apply(config.predicate, undefined, [record.name])) return true;
    if (!descend) return false;
    chargeGlob(config.budget, 1);
    return !!apply(config.predicate, undefined, [relative]);
  }
  function globResult(config, value, units) {
    // Charge captured names, not guest-mutable Dirent fields or their getters.
    if (config.collect) {
      config.outputUnits += units;
      if (config.outputUnits > MAX_NAMES) throw globLimit();
    }
    return value;
  }
  // Node's path.normalize without the slash at the end.
  function normalized(value) {
    const root = value[0] === '/' ? '/' : '';
    const parts = create(null);
    let count = 0;
    for (let start = 0; start <= value.length;) {
      let end = start;
      while (end < value.length && value[end] !== '/') end++;
      const part = slice(value, start, end);
      start = end + 1;
      if (part === '' || part === '.') continue;
      if (part !== '..' || (count === 0 ? root === '' : parts[count - 1] === '..')) parts[count++] = part;
      else if (count > 0) count--;
    }
    let output = root;
    for (let i = 0; i < count; i++) output += (i === 0 ? '' : '/') + parts[i];
    return output || '.';
  }
  function* globEntries(config) {
    if (config.include.length === 0) return;
    // A literal cwd exclusion suppresses the entire query. In contrast, Node
    // 22's ** exclusion applies to entries, not the synthetic cwd match.
    for (let i = 0; i < config.exclude.length; i++) if (config.exclude[i].segments.length === 0) return;
    let physical;
    try { physical = path(realpath(config.cwd)); }
    catch (failure) { if (failure && (failure.code === 'ENOENT' || failure.code === 'ENOTDIR')) return; throw failure; }
    const included = initialGlobs(config.include);
    const excluded = initialGlobs(config.exclude);
    const accounting = { seen: 0, names: 0, frame: undefined };
    // An entry names its directory below `cwd` as the program spelled it.
    const base = config.typed ? normalized(config.cwd) : '';
    function* visit(directory, relative, depth, states, exclusions) {
      const shown = relative === '' ? base : base === '.' ? relative : child(base, relative);
      let frame;
      try { frame = snapshot(accounting, directory, directory, depth); }
      catch (failure) { if (failure && (failure.code === 'ENOENT' || failure.code === 'ENOTDIR')) return; throw failure; }
      try {
        while (frame.index < frame.records.length) {
          const record = frame.records[frame.index];
          frame.records[frame.index++] = undefined;
          accounting.names -= record.name.length; frame.bytes -= record.name.length;
          const name = relative === '' ? record.name : child(relative, record.name);
          const target = child(directory, record.name);
          const next = advanceGlobs(config.include, states, record.name, record.directory, config.budget);
          const blocked = advanceGlobs(config.exclude, exclusions, record.name, record.directory, config.budget);
          if (globAccepts(config.exclude, blocked, record.directory)) continue;
          const descend = record.directory && globCanDescend(config.include, next);
          const matches = globAccepts(config.include, next, record.directory);
          if (!matches && !descend) continue;
          // Evaluate before publication AND before acquiring a child snapshot.
          // A predicate may mutate the filesystem; the existing descent check
          // below must still run after it, even when no directory was yielded.
          if (predicateExcludes(config, record, name, shown, descend)) continue;
          if (matches) {
            if (config.typed) place(record.value, shown);
            yield globResult(config, config.typed ? record.value : name,
              config.typed ? record.name.length + shown.length : name.length);
          }
          if (descend) {
            const info = lstat(target);
            if (!info.isDirectory() || info.isSymbolicLink() || realpath(target) !== target) {
              throw error('ERR_FS_DIR_CHANGED', 'Directory changed before glob descent');
            }
            yield* visit(target, name, depth + 1, next, blocked);
          }
        }
      } finally { accounting.names -= frame.bytes; }
    }
    // ** includes cwd itself, which no listing names.
    let publishedRoot = false;
    if (globAccepts(config.include, included, true)) {
      const info = lstat(physical);
      if (info.isDirectory()) {
        if (config.typed) {
          const split = apply(lastIndexOf, base, ['/']);
          const name = slice(base, split + 1);
          const parent = split < 0 ? '.' : slice(base, 0, split) || '/';
          // 2 is a directory.
          yield globResult(config, new DirentClass(name, 2, parent), name.length + parent.length);
        } else yield globResult(config, '.', 1);
        publishedRoot = true;
      }
    }
    if (!globAccepts(config.exclude, excluded, true)) {
      if (publishedRoot) {
        const info = lstat(physical);
        if (!info.isDirectory() || info.isSymbolicLink() || realpath(physical) !== physical) {
          throw error('ERR_FS_DIR_CHANGED', 'Directory changed before glob descent');
        }
      }
      yield* visit(physical, '', 0, included, excluded);
    }
  }
  function collectGlob(config) {
    config.collect = true;
    const output = [];
    for (const entry of globEntries(config)) {
      if (output.length >= MAX_ENTRIES) throw globLimit();
      output[output.length] = entry;
    }
    return output;
  }
  function globSync(pattern, settings) {
    return collectGlob(globOptions(pattern, settings));
  }
  const globCallback = function glob(pattern, settings, callback) {
    if (typeof settings === 'function') { callback = settings; settings = undefined; }
    if (typeof callback !== 'function') throw invalid('callback');
    // Capture query/options now, but deliver validation and traversal errors
    // asynchronously. No host effects happen before the first reaction. This
    // remains the shared synchronous host backend, not off-thread filesystem I/O.
    let config;
    const prepared = new PromiseClass(function (resolve) {
      config = globOptions(pattern, settings);
      resolve();
    });
    const result = apply(promiseThen, prepared, [function () { return collectGlob(config); }]);
    // Separate success/error reactions: a user callback throwing must never
    // invoke that callback a second time. It rejects the completion reaction,
    // not the traversal. Node 22.16 instead calls a throwing callback again;
    // once-only completion is an explicitly tested reference difference.
    apply(promiseThen, result, [function (entries) {
      apply(callback, undefined, [null, entries]);
    }, function (failure) {
      apply(callback, undefined, [failure]);
    }]);
  };
  async function* glob(pattern, settings) {
    // No filesystem access until demand. AsyncGenerator owns serialized next,
    // return and throw; returning releases the suspended snapshot frames.
    yield* globEntries(globOptions(pattern, settings));
  }
  property(fs, 'Dir', Dir);
  property(fs, 'opendirSync', opendirSync);
  property(fs, 'opendir', opendirCallback);
  property(fs.promises, 'opendir', opendir);
  property(fs, 'globSync', globSync);
  property(fs, 'glob', globCallback);
  property(fs.promises, 'glob', glob);
  return fs;
})
