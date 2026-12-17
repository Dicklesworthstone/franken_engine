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
  const disposeKey = Symbol.dispose;
  const states = new WeakMap();
  const weakGet = WeakMap.prototype.get;
  const weakSet = WeakMap.prototype.set;

  function invalid(name) {
    const error = new Type('Invalid ' + name);
    const descriptor = create(null);
    descriptor.value = 'ERR_INVALID_ARG_TYPE';
    descriptor.configurable = true;
    descriptor.writable = true;
    define(error, 'code', descriptor);
    return error;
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
  function bind(callback) {
    if (typeof callback !== 'function') throw invalid('callback');
    const captured = __franken_async_frame();
    function bound(...args) {
      const previous = __franken_async_frame();
      __franken_async_frame(captured);
      try { return apply(callback, this, args); }
      finally { __franken_async_frame(previous); }
    }
    const descriptor = create(null);
    descriptor.value = callback.length;
    descriptor.configurable = true;
    define(bound, 'length', descriptor);
    return bound;
  }

  class AsyncLocalStorage {
    constructor(options) {
      let name = '';
      let fallback;
      if (options !== undefined) {
        if (options === null || typeof options !== 'object' || isArray(options)) throw invalid('options');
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
  return { AsyncLocalStorage: AsyncLocalStorage };
})()
