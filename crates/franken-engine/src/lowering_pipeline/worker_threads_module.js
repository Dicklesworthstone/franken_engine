(function () {
  'use strict';
  // Engine-owned `worker_threads` module (bd-c7uks). A program is one thread:
  // it is the main thread, and `new Worker` throws. Ports and broadcast
  // channels work within the program. A message is cloned when it is posted
  // and delivered from `setImmediate`, all that are waiting at once.
  //
  // Unlike Node: a program ends although a port is still open; a port cannot
  // be transferred; `listenerCount` and `eventNames` count what `on` and `once`
  // added; and only `postMessage` looks at the two marks, on the value itself
  // and on the list. `locks` and `moveMessagePortToContext` are missing.
  const load = (id) => __franken_core_dependency(id);
  function failure(Base, code, message) {
    const error = new Base(message);
    error.code = code;
    return error;
  }
  function unavailable(name) {
    return failure(TypeError, 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM',
      `The feature worker_threads.${name} is unavailable in this engine`);
  }
  // Only this module can make what programs may not construct.
  const make = {};
  let timers;
  function later(task, first, second) {
    if (timers === undefined) timers = load('timers');
    timers.setImmediate(task, first, second);
  }

  // ---- events ----
  // Globals of Node without a module of their own (bd-zf91j).
  const details = new WeakMap();
  function detail(event, name) {
    const values = details.get(event);
    if (values === undefined || !(name in values)) throw new TypeError('Illegal invocation');
    return values[name];
  }
  const written = (value) => (typeof value === 'string' ? `"${value}"` : String(value));
  function settings(Class, given, init) {
    if (given === 0) {
      throw new TypeError(`${Class.name} constructor: 1 argument required, but 0 found.`);
    }
    if (init === undefined || init === null) return {};
    if (typeof init === 'object' || typeof init === 'function') return init;
    throw new TypeError(`${Class.name} constructor: Expected ${init} to be one of: ` +
      'Null, Undefined, Object.');
  }
  const flags = ({ bubbles, cancelable, composed }) => ({ bubbles, cancelable, composed });
  // As in Node, a negative number keeps its sign.
  function whole(value, bits) {
    const number = Math.trunc(Number(value)) % 2 ** bits;
    return number || 0;
  }
  const wellFormed = (value) => (value === undefined ? '' : `${value}`.toWellFormed());
  function portOf(value, name) {
    if (value instanceof MessagePort) return value;
    throw new TypeError(`MessageEvent constructor: Expected eventInitDict.${name} ` +
      `("${written(value)}") to be an instance of MessagePort.`);
  }
  function portsOf(value) {
    if (value === undefined) return Object.freeze([]);
    if (value === null || typeof value !== 'object' ||
      typeof value[Symbol.iterator] !== 'function') {
      throw new TypeError(`MessageEvent constructor: eventInitDict.ports (${written(value)})` +
        ' is not iterable.');
    }
    return Object.freeze([...value].map((entry, index) => portOf(entry, `ports[${index}]`)));
  }
  class MessageEvent extends Event {
    constructor(type, eventInitDict) {
      const init = settings(MessageEvent, arguments.length, eventInitDict);
      super(type, flags(init));
      const { data, lastEventId, origin, source } = init;
      details.set(this, {
        data: data === undefined ? null : data,
        lastEventId: lastEventId === undefined ? '' : `${lastEventId}`,
        origin: wellFormed(origin),
        ports: portsOf(init.ports),
        source: source === undefined || source === null ? null : portOf(source, 'source')
      });
    }
    get data() { return detail(this, 'data'); }
    get origin() { return detail(this, 'origin'); }
    get lastEventId() { return detail(this, 'lastEventId'); }
    get source() { return detail(this, 'source'); }
    get ports() { return detail(this, 'ports'); }
    initMessageEvent(type, bubbles = false, cancelable = false, data = null, origin = '',
      lastEventId = '', source = null, ports = []) {
      detail(this, 'data');
      return new MessageEvent(type,
        { bubbles, cancelable, data, origin, lastEventId, source, ports });
    }
  }
  class CloseEvent extends Event {
    constructor(type, eventInitDict) {
      const init = settings(CloseEvent, arguments.length, eventInitDict);
      super(type, flags(init));
      const { code, reason, wasClean } = init;
      details.set(this,
        { code: whole(code, 16), reason: wellFormed(reason), wasClean: Boolean(wasClean) });
    }
    get wasClean() { return detail(this, 'wasClean'); }
    get code() { return detail(this, 'code'); }
    get reason() { return detail(this, 'reason'); }
  }
  class ErrorEvent extends Event {
    constructor(type, eventInitDict) {
      const init = settings(ErrorEvent, arguments.length, eventInitDict);
      super(type, flags(init));
      const { colno, error, filename, lineno, message } = init;
      details.set(this, {
        colno: whole(colno, 32), error, filename: wellFormed(filename),
        lineno: whole(lineno, 32), message: message === undefined ? '' : `${message}`
      });
    }
    get message() { return detail(this, 'message'); }
    get filename() { return detail(this, 'filename'); }
    get lineno() { return detail(this, 'lineno'); }
    get colno() { return detail(this, 'colno'); }
    get error() { return detail(this, 'error'); }
  }
  const setLength = (Class, value) =>
    Object.defineProperty(Class, 'length', { value, configurable: true });
  for (const Class of [MessageEvent, CloseEvent]) setLength(Class, 1);
  setLength(ErrorEvent, 2);

  // ---- navigator ----
  const languages = Object.freeze(['en-US']);
  class Navigator {
    constructor(key) {
      if (key !== make) throw failure(TypeError, 'ERR_ILLEGAL_CONSTRUCTOR', 'Illegal constructor');
    }
    get hardwareConcurrency() { return load('os').availableParallelism(); }
    get language() { return languages[0]; }
    get languages() { return languages; }
    get userAgent() { return `Node.js/${load('process').versions.node.split('.')[0]}`; }
    get platform() {
      const { arch, platform } = load('process');
      return `${platform[0].toUpperCase()}${platform.slice(1)} ${arch === 'x64' ? 'x86_64' : arch}`;
    }
  }
  setLength(Navigator, 0);
  for (const Class of [MessageEvent, CloseEvent, ErrorEvent, Navigator]) {
    for (const name of Object.getOwnPropertyNames(Class.prototype)) {
      if (name !== 'constructor') Object.defineProperty(Class.prototype, name, { enumerable: true });
    }
    if (Class !== Navigator) {
      Object.defineProperty(Class.prototype, Symbol.toStringTag,
        { value: Class.name, configurable: true });
    }
  }

  // ---- messages ----
  const states = new WeakMap();
  const uncloneable = new WeakSet();
  const untransferable = new WeakSet();
  function newState(started) {
    return { peer: undefined, queue: [], started, scheduled: false, closed: false,
      handlers: { message: null, messageerror: null }, listeners: new Map(),
      referenced: started, maximum: 10 };
  }
  function stateOf(target, Class) {
    const state = target instanceof Class ? states.get(target) : undefined;
    if (state === undefined) {
      throw failure(TypeError, 'ERR_INVALID_THIS', `Value of "this" must be of type ${Class.name}`);
    }
    return state;
  }
  function deliver(target, state) {
    state.scheduled = false;
    const waiting = state.queue;
    state.queue = [];
    for (const data of waiting) target.dispatchEvent(new MessageEvent('message', { data }));
  }
  function schedule(target, state) {
    if (state.started && !state.scheduled && state.queue.length > 0) {
      state.scheduled = true;
      later(deliver, target, state);
    }
  }
  function begin(target, state) {
    state.started = true;
    schedule(target, state);
  }
  function setHandler(target, state, type, handler) {
    const previous = state.handlers[type];
    if (previous !== null) target.removeEventListener(type, previous.run);
    state.handlers[type] = null;
    if (typeof handler !== 'function') return;
    const run = (event) => handler.call(target, event);
    state.handlers[type] = { handler, run };
    target.addEventListener(type, run);
  }
  function getHandler(state, type) {
    const current = state.handlers[type];
    return current === null ? null : current.handler;
  }
  function cloned(value, list) {
    if (value instanceof MessagePort) throw unavailable('MessagePort transfer');
    const isObject = (typeof value === 'object' && value !== null) || typeof value === 'function';
    if (isObject && uncloneable.has(value)) {
      throw new DOMException('Object could not be cloned.', 'DataCloneError');
    }
    for (const entry of list) {
      if (entry instanceof MessagePort) throw unavailable('MessagePort transfer');
      if (untransferable.has(entry)) {
        throw new DOMException('An object in the transfer list is marked as untransferable.',
          'DataCloneError');
      }
    }
    return list.length > 0 ? structuredClone(value, { transfer: list }) : structuredClone(value);
  }

  // ---- ports ----
  class MessagePort extends EventTarget {
    constructor(key) {
      if (key !== make) {
        throw failure(TypeError, 'ERR_CONSTRUCT_CALL_INVALID', 'Constructor cannot be called');
      }
      super();
      states.set(this, newState(false));
    }
    postMessage(value, transfer) {
      const state = stateOf(this, MessagePort);
      if (arguments.length === 0) {
        throw failure(TypeError, 'ERR_MISSING_ARGS',
          'Not enough arguments to MessagePort.postMessage');
      }
      let list = transfer;
      if (list !== undefined && list !== null && typeof list[Symbol.iterator] !== 'function') {
        if (typeof list !== 'object') {
          throw failure(TypeError, 'ERR_INVALID_ARG_TYPE',
            'Optional transferList argument must be an iterable');
        }
        list = list.transfer;
      }
      const message = cloned(value, list === undefined || list === null ? [] : [...list]);
      if (state.closed) return;
      const other = states.get(state.peer);
      other.queue.push(message);
      schedule(state.peer, other);
    }
    start() {
      const state = stateOf(this, MessagePort);
      if (!state.closed) begin(this, state);
    }
    close() {
      const state = stateOf(this, MessagePort);
      if (state.closed) return;
      state.closed = states.get(state.peer).closed = true;
      later((first, second) => {
        for (const port of [first, second]) port.dispatchEvent(new Event('close'));
      }, this, state.peer);
    }
    ref() { stateOf(this, MessagePort).referenced = true; }
    unref() { stateOf(this, MessagePort).referenced = false; }
    hasRef() {
      const state = stateOf(this, MessagePort);
      return state.referenced && !state.closed;
    }
    get onmessage() { return getHandler(stateOf(this, MessagePort), 'message'); }
    set onmessage(handler) { setHandler(this, stateOf(this, MessagePort), 'message', handler); }
    get onmessageerror() { return getHandler(stateOf(this, MessagePort), 'messageerror'); }
    set onmessageerror(handler) {
      setHandler(this, stateOf(this, MessagePort), 'messageerror', handler);
    }
    addEventListener(type, listener, options) {
      super.addEventListener(type, listener, options);
      const state = states.get(this);
      if (type === 'message' && listener && state !== undefined && !state.closed) {
        state.referenced = true;
        begin(this, state);
      }
    }
    on(type, listener) {
      return listen(this, type, listener, false);
    }
    addListener(type, listener) {
      return listen(this, type, listener, false);
    }
    once(type, listener) {
      return listen(this, type, listener, true);
    }
    off(type, listener) {
      const added = stateOf(this, MessagePort).listeners.get(type);
      if (added !== undefined && added.has(listener)) {
        this.removeEventListener(type, added.get(listener));
        added.delete(listener);
        if (added.size === 0) states.get(this).listeners.delete(type);
      }
      return this;
    }
    removeListener(type, listener) {
      return this.off(type, listener);
    }
    removeAllListeners(type) {
      const { listeners } = stateOf(this, MessagePort);
      for (const name of type === undefined ? [...listeners.keys()] : [type]) {
        for (const listener of [...(listeners.get(name) || new Map()).keys()]) this.off(name, listener);
      }
      return this;
    }
    emit(type, value) {
      const heard = this.listenerCount(type) > 0;
      const data = type === 'message' || type === 'messageerror';
      this.dispatchEvent(data ? new MessageEvent(type, { data: value }) : new Event(type));
      return heard;
    }
    listenerCount(type) {
      const state = stateOf(this, MessagePort);
      const added = state.listeners.get(type);
      return (added === undefined ? 0 : added.size) + (state.handlers[type] ? 1 : 0);
    }
    eventNames() { return [...stateOf(this, MessagePort).listeners.keys()]; }
    setMaxListeners(count) { stateOf(this, MessagePort).maximum = count; }
    getMaxListeners() { return stateOf(this, MessagePort).maximum; }
  }
  // As in Node, `on` hands over the message, `addEventListener` the event.
  function listen(port, type, listener, once) {
    const { listeners } = stateOf(port, MessagePort);
    if (typeof listener !== 'function') {
      throw failure(TypeError, 'ERR_INVALID_ARG_TYPE',
        'The "listener" argument must be of type function.');
    }
    if (!listeners.has(type)) listeners.set(type, new Map());
    const added = listeners.get(type);
    if (added.has(listener)) return port;
    const run = (event) => {
      if (once) port.off(type, listener);
      listener.call(port, event instanceof MessageEvent ? event.data : event);
    };
    added.set(listener, run);
    port.addEventListener(type, run);
    return port;
  }
  class MessageChannel {
    constructor() {
      this.port1 = new MessagePort(make);
      this.port2 = new MessagePort(make);
      states.get(this.port1).peer = this.port2;
      states.get(this.port2).peer = this.port1;
    }
  }
  function receiveMessageOnPort(port) {
    const isObject = typeof port === 'object' && port !== null;
    const state = isObject ? states.get(port) : undefined;
    if (state === undefined) {
      throw failure(TypeError, 'ERR_INVALID_ARG_TYPE',
        'The "port" argument must be a MessagePort instance');
    }
    return state.queue.length > 0 ? { message: state.queue.shift() } : undefined;
  }

  // ---- broadcast channels ----
  const channels = new Map();
  class BroadcastChannel extends EventTarget {
    constructor(name) {
      if (arguments.length === 0) {
        throw failure(TypeError, 'ERR_MISSING_ARGS', 'The "name" argument must be specified');
      }
      super();
      const state = newState(true);
      state.name = `${name}`;
      states.set(this, state);
      if (!channels.has(state.name)) channels.set(state.name, new Set());
      channels.get(state.name).add(this);
    }
    get name() { return stateOf(this, BroadcastChannel).name; }
    postMessage(message) {
      const state = stateOf(this, BroadcastChannel);
      if (arguments.length === 0) {
        throw failure(TypeError, 'ERR_MISSING_ARGS', 'The "message" argument must be specified');
      }
      if (state.closed) {
        throw new DOMException('BroadcastChannel is closed.', 'InvalidStateError');
      }
      for (const other of [...channels.get(state.name)]) {
        if (other === this) continue;
        const { queue } = states.get(other);
        queue.push(cloned(message, []));
        schedule(other, states.get(other));
      }
    }
    close() {
      const state = stateOf(this, BroadcastChannel);
      if (state.closed) return;
      state.closed = true;
      const named = channels.get(state.name);
      named.delete(this);
      if (named.size === 0) channels.delete(state.name);
    }
    ref() {
      stateOf(this, BroadcastChannel).referenced = true;
      return this;
    }
    unref() {
      stateOf(this, BroadcastChannel).referenced = false;
      return this;
    }
    get onmessage() { return getHandler(stateOf(this, BroadcastChannel), 'message'); }
    set onmessage(handler) {
      setHandler(this, stateOf(this, BroadcastChannel), 'message', handler);
    }
    get onmessageerror() { return getHandler(stateOf(this, BroadcastChannel), 'messageerror'); }
    set onmessageerror(handler) {
      setHandler(this, stateOf(this, BroadcastChannel), 'messageerror', handler);
    }
  }

  // ---- threads ----
  class Worker {
    constructor(filename, options) { throw unavailable('Worker'); }
  }
  Object.defineProperty(Worker, 'length', { value: 1, configurable: true });
  const environment = new Map();
  function mark(set, value) {
    if ((typeof value === 'object' && value !== null) || typeof value === 'function') set.add(value);
  }
  return {
    isInternalThread: false,
    isMainThread: true,
    MessagePort,
    MessageChannel,
    markAsUncloneable(value) { mark(uncloneable, value); },
    markAsUntransferable(value) { mark(untransferable, value); },
    isMarkedAsUntransferable(value) {
      const isObject = (typeof value === 'object' && value !== null) || typeof value === 'function';
      return isObject ? untransferable.has(value) : undefined;
    },
    receiveMessageOnPort,
    resourceLimits: {},
    // There is no other thread to find.
    async postMessageToThread(threadId, value, transferList, timeout) {
      if (threadId === 0) {
        throw failure(Error, 'ERR_WORKER_MESSAGING_SAME_THREAD',
          'Cannot sent a message to the same thread');
      }
      throw failure(Error, 'ERR_WORKER_MESSAGING_FAILED',
        'Cannot find the destination thread or listener');
    },
    threadId: 0,
    threadName: '',
    SHARE_ENV: Symbol.for('nodejs.worker_threads.SHARE_ENV'),
    Worker,
    parentPort: null,
    workerData: null,
    BroadcastChannel,
    setEnvironmentData(key, value) {
      if (value === undefined) environment.delete(key);
      else environment.set(key, value);
    },
    getEnvironmentData(key) { return environment.get(key); },
    // Captured and removed by the native loader before a program sees the module.
    __franken_thread_globals: {
      MessageChannel, MessagePort, BroadcastChannel, MessageEvent, CloseEvent, ErrorEvent, Navigator,
      navigator: new Navigator(make)
    }
  };
})()
