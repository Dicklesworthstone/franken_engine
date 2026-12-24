(function () {
  'use strict';
  // The scheduler captures one immutable frame per registration. The links
  // are private ordinary objects so values use the same GC, IFC and memory
  // accounting as the rest of the guest heap. There is at most one binding
  // per active storage, even after many enterWith calls on the same store.
  const apply = Reflect.apply;
  const same = Object.is;
  const define = Object.defineProperty;
  const create = Object.create;
  const isArray = Array.isArray;
  const Type = TypeError;
  const Range = RangeError;
  const text = String;
  const cut = String.prototype.slice;
  const isSafeInteger = Number.isSafeInteger;
  const disposeKey = Symbol.dispose;
  const states = new WeakMap();
  const weakGet = WeakMap.prototype.get;
  const weakSet = WeakMap.prototype.set;

  function failure(Base, code, message) {
    const error = new Base(message);
    const descriptor = create(null);
    descriptor.value = code;
    descriptor.configurable = true;
    descriptor.writable = true;
    define(error, 'code', descriptor);
    return error;
  }
  function received(value) {
    if (value === null || value === undefined) return `${value}`;
    if (typeof value === 'function') return `function ${value.name}`;
    if (typeof value === 'object') {
      const name = value.constructor && value.constructor.name;
      return name ? `an instance of ${name}` : '[Object: null prototype] {}';
    }
    let shown = text(value);
    if (shown.length > 28) shown = `${apply(cut, shown, [0, 25])}...`;
    if (typeof value === 'string') shown = `'${shown}'`;
    if (typeof value === 'bigint') shown = `${shown}n`;
    return `type ${typeof value} (${shown})`;
  }
  function wrongType(name, expected, value) {
    return failure(Type, 'ERR_INVALID_ARG_TYPE',
      `The "${name}" argument must be of type ${expected}. Received ${received(value)}`);
  }
  function state(storage) {
    const key = apply(weakGet, states, [storage]);
    if (key === undefined) throw new Type('Invalid AsyncLocalStorage receiver');
    return key;
  }
  function find(head, key) {
    let node = head;
    while (node !== undefined && node.key !== key) node = node.next;
    return node;
  }
  function without(head, binding) {
    if (binding === undefined) return head;
    let rest = binding.next;
    let node = head;
    while (node !== binding) {
      rest = { key: node.key, value: node.value, next: rest };
      node = node.next;
    }
    return rest;
  }
  function restore(key, before, previous, installed) {
    const current = __franken_async_frame();
    if (current === installed) {
      __franken_async_frame(before);
      return;
    }
    // enterWith on a different storage remains in effect outside run.
    const rest = without(current, find(current, key));
    if (previous === undefined) __franken_async_frame(rest);
    else __franken_async_frame({ key: key, value: previous.value, next: rest });
  }
  function run(key, value, callback, args) {
    const before = __franken_async_frame();
    const previous = find(before, key);
    if (same(previous === undefined ? key.fallback : previous.value, value)) {
      return apply(callback, undefined, args);
    }
    const installed = { key: key, value: value, next: without(before, previous) };
    __franken_async_frame(installed);
    try { return apply(callback, undefined, args); }
    finally { restore(key, before, previous, installed); }
  }
  function runIn(captured, callback, receiver, args) {
    const previous = __franken_async_frame();
    __franken_async_frame(captured);
    try { return apply(callback, receiver, args); }
    finally { __franken_async_frame(previous); }
  }
  function bindTo(captured, callback, receiver) {
    if (typeof callback !== 'function') throw wrongType('fn', 'function', callback);
    const bound = receiver === undefined
      ? function bound(...args) { return runIn(captured, callback, this, args); }
      : (...args) => runIn(captured, callback, receiver, args);
    const descriptor = create(null);
    descriptor.value = callback.length;
    descriptor.configurable = true;
    define(bound, 'length', descriptor);
    return bound;
  }
  function bind(callback) { return bindTo(__franken_async_frame(), callback, undefined); }

  class AsyncLocalStorage {
    constructor(options) {
      let name = '';
      let fallback;
      if (options !== undefined) {
        if (options === null || typeof options !== 'object' || isArray(options)) {
          throw wrongType('options', 'object', options);
        }
        fallback = options.defaultValue;
        const supplied = options.name;
        if (supplied !== undefined) name = `${supplied}`;
      }
      apply(weakSet, states, [this, { name: name, fallback: fallback }]);
    }
    get name() { return state(this).name; }
    getStore() {
      const key = state(this);
      const binding = find(__franken_async_frame(), key);
      return binding === undefined ? key.fallback : binding.value;
    }
    run(value, callback, ...args) { return run(state(this), value, callback, args); }
    exit(callback, ...args) { return run(state(this), undefined, callback, args); }
    enterWith(value) {
      const key = state(this);
      const head = __franken_async_frame();
      __franken_async_frame({ key: key, value: value, next: without(head, find(head, key)) });
    }
    disable() {
      const key = state(this);
      const head = __franken_async_frame();
      const previous = find(head, key);
      if (previous !== undefined) __franken_async_frame(without(head, previous));
    }
    withScope(value) {
      const key = state(this);
      const before = __franken_async_frame();
      const previous = find(before, key);
      const installed = { key: key, value: value, next: without(before, previous) };
      let active = true;
      const scope = {};
      const descriptor = create(null);
      descriptor.value = function () {
        if (!active) return;
        active = false;
        restore(key, before, previous, installed);
      };
      define(scope, disposeKey, descriptor);
      __franken_async_frame(installed);
      return scope;
    }
    static bind(callback) { return bind(callback); }
    static snapshot() {
      return bind(function (callback, ...args) { return apply(callback, undefined, args); });
    }
  }

  // A resource keeps the stored values of the place that made it. No hook sees
  // its ids, and each counts as made by the main program.
  const resources = new WeakMap();
  let lastId = 1;
  function resource(receiver) { return apply(weakGet, resources, [receiver]); }
  class AsyncResource {
    constructor(type, options = {}) {
      if (typeof type !== 'string') throw wrongType('type', 'string', type);
      let trigger = options;
      if (typeof options !== 'number') {
        trigger = options.triggerAsyncId;
        if (trigger === undefined) trigger = 1;
      }
      if (!isSafeInteger(trigger) || trigger < -1) {
        throw failure(Range, 'ERR_INVALID_ASYNC_ID', `Invalid triggerAsyncId value: ${text(trigger)}`);
      }
      lastId += 1;
      apply(weakSet, resources, [this, { frame: __franken_async_frame(), id: lastId, trigger: trigger }]);
    }
    runInAsyncScope(fn, thisArg, ...args) {
      return runIn(resource(this).frame, fn, thisArg, args);
    }
    emitDestroy() { return this; }
    asyncId() {
      const known = resource(this);
      return known === undefined ? undefined : known.id;
    }
    triggerAsyncId() {
      const known = resource(this);
      return known === undefined ? undefined : known.trigger;
    }
    bind(fn, thisArg) { return bindTo(resource(this).frame, fn, thisArg); }
    static bind(fn, type, thisArg) {
      const name = type || fn.name || 'bound-anonymous-fn';
      return new AsyncResource(name).bind(fn, thisArg);
    }
  }
  return { AsyncLocalStorage: AsyncLocalStorage, AsyncResource: AsyncResource };
})()
