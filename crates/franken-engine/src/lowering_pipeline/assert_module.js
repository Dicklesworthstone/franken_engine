(function () {
  'use strict';
  // Capture the engine's private dependency before guest code can replace
  // public util exports. No filesystem or module-loader authority is used.
  var util = __franken_assert_util;
  var strictDeep = util.isDeepStrictEqual;
  var inspect = util.inspect;
  var isRegExp = util.types.isRegExp;
  var isNativeError = util.types.isNativeError;
  var isPromise = util.types.isPromise;
  var apply = Reflect.apply;
  var dateTime = Date.prototype.getTime;
  var nodeMajor = __franken_node_major();
  var modernComparison = nodeMajor >= 24;
  var regexpExec = RegExp.prototype.exec;
  var mapEntries = Map.prototype.entries;
  var setValues = Set.prototype.values;

  function invalidType(name) {
    var error = new TypeError('Invalid ' + name);
    error.code = 'ERR_INVALID_ARG_TYPE';
    return error;
  }
  function requiredPair(count) {
    if (count < 2) {
      var error = new TypeError('The "actual" and "expected" arguments must be specified');
      error.code = 'ERR_MISSING_ARGS';
      throw error;
    }
  }
  function defaultMessage(actual, expected, operator) {
    return inspect(actual) + ' ' + operator + ' ' + inspect(expected);
  }
  function errorSnapshot(error) {
    var copy = Object.assign(Object.create(Object.getPrototypeOf(error)), error);
    Object.defineProperty(copy, 'message', { value: error.message });
    for (var key of ['cause', 'errors']) {
      if (key in error) { Object.defineProperty(copy, key, { value: error[key] }); }
    }
    return copy;
  }
  class AssertionError extends Error {
    constructor(options) {
      if (options === null || typeof options !== 'object') {
        throw invalidType('options');
      }
      // Read each option once, in public constructor order. The stack and
      // detail options can have getters even without native stack rendering.
      var message = options.message, operator = options.operator;
      options.stackStartFn;
      options.details;
      options.stackStartFunction;
      var diff = options.diff, actual = options.actual, expected = options.expected;
      var generated = message === undefined || message === null;
      super(generated ? defaultMessage(actual, expected, operator) : String(message));
      Object.defineProperty(this, 'name', {
        value: 'AssertionError', writable: true, configurable: true
      });
      this.generatedMessage = !message;
      this.code = 'ERR_ASSERTION';
      var copyErrors = generated && isNativeError(actual) && isNativeError(expected);
      this.actual = copyErrors ? errorSnapshot(actual) : actual;
      this.expected = copyErrors ? errorSnapshot(expected) : expected;
      this.operator = operator;
      this.diff = diff === undefined ? 'simple' : diff;
    }
    toString() {
      return this.name + ' [' + this.code + ']: ' + this.message;
    }
  }
  function failure(actual, expected, message, operator, preserveIdentity) {
    if (isNativeError(message)) { throw message; }
    var error = new AssertionError({
      actual: actual, expected: expected, message: message, operator: operator
    });
    // Exception-matcher failures expose the caught value and matcher, unlike
    // equality assertions' diagnostic snapshots of two native Error objects.
    if (preserveIdentity) { error.actual = actual; error.expected = expected; }
    throw error;
  }
  function failMessage(message) {
    if (isNativeError(message)) { throw message; }
    var legacyNull = message === null && nodeMajor < 26;
    var missing = message === undefined || legacyNull;
    var error = new AssertionError({
      actual: legacyNull ? null : undefined, expected: undefined,
      message: missing ? 'Failed' : message,
      operator: 'fail'
    });
    if (missing) { error.generatedMessage = true; }
    throw error;
  }
  // Only 22 and 24 retain the five-argument overload.
  var fail = nodeMajor >= 26
    ? function fail(message) { failMessage(message); }
    : function fail(actual, expected, message, operator, stackStartFn) {
        if (arguments.length < 2) { failMessage(actual); }
        failure(actual, expected, message, operator || (arguments.length === 2 ? '!=' : 'fail'));
      };
  function ok() {
    var value = arguments[0], message = arguments[1];
    if (value) { return; }
    if (arguments.length === 0) {
      var error = new AssertionError({
        actual: undefined, expected: true,
        message: 'No value argument passed to `assert.ok()`', operator: '=='
      });
      error.generatedMessage = true;
      throw error;
    }
    failure(value, true, message, '==');
  }
  function coercivelyEqual(a, b) {
    return a == b || (a !== a && b !== b);
  }
  function equal(actual, expected, message) {
    requiredPair(arguments.length);
    if (!coercivelyEqual(actual, expected)) { failure(actual, expected, message, '=='); }
  }
  function notEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (coercivelyEqual(actual, expected)) { failure(actual, expected, message, '!='); }
  }
  function strictEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (!Object.is(actual, expected)) { failure(actual, expected, message, 'strictEqual'); }
  }
  function notStrictEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (Object.is(actual, expected)) { failure(actual, expected, message, 'notStrictEqual'); }
  }

  // Legacy deep equality deliberately differs from util's strict comparator:
  // prototypes and symbol keys are ignored and primitive leaves are coercive.
  // Active pairs break cycles, but are removed on every return/exception so a
  // failed unordered candidate cannot poison later candidate comparisons.
  function looseDeep(a, b, seen) {
    if (a === b) { return true; }
    if (a === null || typeof a !== 'object') {
      return (b === null || typeof b !== 'object') && coercivelyEqual(a, b);
    }
    if (b === null || typeof b !== 'object') { return false; }
    var tag = __franken_util_type_tag(a);
    if (tag !== __franken_util_type_tag(b)) { return false; }
    if (tag === 'WeakMap' || tag === 'WeakSet' ||
        (modernComparison && tag === 'Promise')) { return false; }
    if (modernComparison) {
      var left = false, right = false;
      if (seen.length === 2) {
        left = seen[0] === a;
        right = seen[1] === b;
      } else {
        for (var j = 0; j < seen.length; j++) {
          if (seen[j] === a) { left = true; }
          if (seen[j] === b) { right = true; }
        }
      }
      if (left || right) {
        if (!left || !right) { return false; }
        if (Array.isArray(a) && a.length !== b.length) { return false; }
        if ((tag === 'Set' || tag === 'Map') && a.size !== b.size) { return false; }
        var keys = Object.keys(a);
        if (keys.length !== Object.keys(b).length) { return false; }
        for (var k = 0; k < keys.length; k++) {
          if (!Object.prototype.propertyIsEnumerable.call(b, keys[k])) { return false; }
        }
        return true;
      }
    } else {
      for (var i = 0; i < seen.length; i += 2) {
        if (seen[i] === a && seen[i + 1] === b) { return true; }
      }
    }
    seen.push(a, b);
    try { return looseObject(a, b, tag, seen); }
    finally { seen.pop(); seen.pop(); }
  }
  function looseBytes(a, b, view) {
    if (a.byteLength !== b.byteLength) { return false; }
    var left = view ? new Uint8Array(a.buffer, a.byteOffset, a.byteLength) : new Uint8Array(a);
    var right = view ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b);
    for (var i = 0; i < left.length; i++) {
      if (left[i] !== right[i]) { return false; }
    }
    return true;
  }
  function looseCollection(a, b, seen, isMap) {
    if (a.size !== b.size) { return false; }
    var iterate = isMap ? mapEntries : setValues;
    var has = isMap ? Map.prototype.has : Set.prototype.has;
    var pending = [];
    // Exact primitive keys need no search. Object keys must still compare
    // structurally, even when the same object occurs in both collections.
    for (var entry of apply(iterate, a, [])) {
      var key = isMap ? entry[0] : entry;
      if (key !== null && typeof key === 'object' ||
          !apply(has, b, [key]) ||
          isMap && !looseDeep(entry[1], apply(Map.prototype.get, b, [key]), seen)) {
        // Null and undefined Map keys may replace each other only when
        // neither side also contains the other key. Existing exact nil
        // keys retain their own values instead of swapping by coercion.
        if (isMap && (key === null || key === undefined) &&
            (apply(has, b, [key]) || apply(has, a, [key === null ? undefined : null]))) {
          return false;
        }
        pending.push(entry);
      }
    }
    var matched = [];
    var remaining = pending.length;
    for (var other of apply(iterate, b, [])) {
      var otherKey = isMap ? other[0] : other;
      // Exact primitive Map keys with equal values were excluded from
      // pending on the left. Preserve those matches before a coercively
      // equal pending key can consume this entry and strand a later one.
      if (isMap && (otherKey === null || typeof otherKey !== 'object') &&
          apply(has, a, [otherKey]) &&
          looseDeep(apply(Map.prototype.get, a, [otherKey]), other[1], seen)) {
        continue;
      }
      var found = false;
      for (var i = 0; i < pending.length; i++) {
        if (matched[i]) { continue; }
        var candidate = pending[i];
        if (isMap
          ? looseDeep(candidate[0], other[0], seen) && looseDeep(candidate[1], other[1], seen)
          : looseDeep(candidate, other, seen)) {
          matched[i] = true;
          remaining--;
          found = true;
          break;
        }
      }
      if (found) { continue; }
      // Sets retain their existing candidate-first matching order.
      if (!isMap && (otherKey === null || typeof otherKey !== 'object') &&
          apply(has, a, [otherKey])) {
        continue;
      }
      return false;
    }
    return remaining === 0;
  }
  function looseObject(a, b, tag, seen) {
    if (tag === 'Date') {
      var leftTime = apply(dateTime, a, []);
      var rightTime = apply(dateTime, b, []);
      if (modernComparison ? !Object.is(leftTime, rightTime) : leftTime !== rightTime) {
        return false;
      }
    }
    if (tag === 'RegExp' &&
        (a.source !== b.source || a.flags !== b.flags || a.lastIndex !== b.lastIndex)) {
      return false;
    }
    if (tag.indexOf('Boxed') === 0 && !Object.is(a.valueOf(), b.valueOf())) { return false; }
    if (tag === 'Error' && (a.name !== b.name || a.message !== b.message ||
        !looseDeep(a.cause, b.cause, seen) || !looseDeep(a.errors, b.errors, seen))) {
      return false;
    }
    if ((tag === 'ArrayBuffer' || tag === 'DataView') && !looseBytes(a, b, tag === 'DataView')) {
      return false;
    }
    if (tag === 'Float16Array' || tag === 'Float32Array' || tag === 'Float64Array') {
      if (a.length !== b.length) { return false; }
      for (var index = 0; index < a.length; index++) {
        if (a[index] !== b[index]) { return false; }
      }
    }
    if (Array.isArray(a) && a.length !== b.length) { return false; }
    if ((tag === 'Map' || tag === 'Set') && !looseCollection(a, b, seen, tag === 'Map')) {
      return false;
    }
    var keysA = Object.keys(a);
    var keysB = Object.keys(b);
    if (keysA.length !== keysB.length) { return false; }
    for (var i = 0; i < keysA.length; i++) {
      var key = keysA[i];
      if (!Object.prototype.propertyIsEnumerable.call(b, key) || !looseDeep(a[key], b[key], seen)) {
        return false;
      }
    }
    return true;
  }
  function deepEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (!looseDeep(actual, expected, [])) { failure(actual, expected, message, 'deepEqual'); }
  }
  function notDeepEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (looseDeep(actual, expected, [])) { failure(actual, expected, message, 'notDeepEqual'); }
  }
  function deepStrictEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (!strictDeep(actual, expected)) { failure(actual, expected, message, 'deepStrictEqual'); }
  }
  function notDeepStrictEqual(actual, expected, message) {
    requiredPair(arguments.length);
    if (strictDeep(actual, expected)) { failure(actual, expected, message, 'notDeepStrictEqual'); }
  }
  function regexMatches(regexp, value) {
    return apply(regexpExec, regexp, [value]) !== null;
  }
  function match(string, regexp, message) {
    if (!isRegExp(regexp)) { throw invalidType('regexp'); }
    if (typeof string !== 'string' || !regexMatches(regexp, string)) {
      failure(string, regexp, message, 'match');
    }
  }
  function doesNotMatch(string, regexp, message) {
    if (!isRegExp(regexp)) { throw invalidType('regexp'); }
    if (typeof string !== 'string' || regexMatches(regexp, string)) {
      failure(string, regexp, message, 'doesNotMatch');
    }
  }
  function ifError(value) {
    if (value === undefined || value === null) { return; }
    failure(value, null, 'ifError got unwanted exception: ' +
      (isNativeError(value) ? (value.message || value.name) : inspect(value)), 'ifError');
  }
  function captureException(block) {
    if (typeof block !== 'function') { throw invalidType('fn'); }
    try { apply(block, undefined, []); return { threw: false }; }
    catch (value) { return { threw: true, value: value }; }
  }
  function errorMatches(actual, expected, objectAllowed) {
    if (isRegExp(expected)) { return regexMatches(expected, String(actual)); }
    if (typeof expected === 'function') {
      if (expected.prototype !== undefined && actual instanceof expected) { return true; }
      // A mismatched Error constructor is not a validator to be executed.
      if (expected === Error || expected.prototype !== undefined &&
          Object.prototype.isPrototypeOf.call(Error.prototype, expected.prototype)) {
        return false;
      }
      return apply(expected, {}, [actual]) === true;
    }
    if (!objectAllowed || expected === null || typeof expected !== 'object') {
      throw invalidType('expected');
    }
    if (actual === null || typeof actual !== 'object' && typeof actual !== 'function') {
      return false;
    }
    var keys = Object.keys(expected);
    if (isNativeError(expected)) {
      if (keys.indexOf('name') === -1) { keys.push('name'); }
      if (keys.indexOf('message') === -1) { keys.push('message'); }
    }
    if (keys.length === 0) {
      var invalid = new TypeError('The error matcher may not be an empty object');
      invalid.code = 'ERR_INVALID_ARG_VALUE';
      throw invalid;
    }
    for (var i = 0; i < keys.length; i++) {
      var key = keys[i];
      if (!(key in actual)) { return false; }
      var value = actual[key];
      var match = expected[key];
      if (typeof value === 'string' && isRegExp(match)) {
        if (!regexMatches(match, value)) { return false; }
      } else if (!strictDeep(value, match)) { return false; }
    }
    return true;
  }
  function expectedException(captured, expected, message, operator) {
    if (typeof expected === 'string') {
      if (message !== undefined) { throw invalidType('error'); }
      if (captured.threw &&
          (captured.value === expected ||
           captured.value !== null && typeof captured.value === 'object' &&
           captured.value.message === expected)) {
        var ambiguous = new TypeError('The error/message argument is ambiguous');
        ambiguous.code = 'ERR_AMBIGUOUS_ARGUMENT';
        throw ambiguous;
      }
      message = expected;
      expected = undefined;
    } else if (expected !== undefined && expected !== null &&
               typeof expected !== 'function' && typeof expected !== 'object') {
      throw invalidType('error');
    }
    if (!captured.threw) {
      var description = operator === 'rejects' ? 'rejection' : 'exception';
      var name = expected && expected.name ? ' (' + expected.name + ')' : '';
      failure(undefined, expected, 'Missing expected ' + description + name +
        (message ? ': ' + message : '.'), operator);
    }
    if (expected === undefined || expected === null) { return; }
    if (!errorMatches(captured.value, expected, true)) {
      failure(captured.value, expected, message, operator, true);
    }
  }
  function unwantedException(captured, expected, message, operator) {
    if (!captured.threw) { return; }
    if (typeof expected === 'string') {
      message = expected;
      expected = undefined;
    }
    if (expected && !errorMatches(captured.value, expected, false)) {
      // A rejection of the wrong type is still a real failure, not success.
      // Preserve the original thrown value, including undefined/null/false.
      throw captured.value;
    }
    var description = operator === 'doesNotReject' ? 'rejection' : 'exception';
    failure(captured.value, expected,
      'Got unwanted ' + description + (message ? ': ' + message : '.') +
      '\nActual message: "' +
      (captured.value && captured.value.message !== undefined
        ? captured.value.message : String(captured.value)) + '"', operator);
  }
  function throws(block, expected, message) {
    expectedException(captureException(block), expected, message, 'throws');
  }
  function doesNotThrow(block, expected, message) {
    unwantedException(captureException(block), expected, message, 'doesNotThrow');
  }
  function promiseInput(block) {
    var called = typeof block === 'function';
    // Invocation is outside capturePromise's catch. A synchronous throw by an
    // asyncFn is not a matching Promise rejection and must remain a rejection
    // of the assertion itself, without invoking the user's error matcher.
    var value = called ? apply(block, undefined, []) : block;
    if (isPromise(value) ||
        value !== null && typeof value === 'object' &&
        typeof value.then === 'function' && typeof value.catch === 'function') {
      return value;
    }
    if (!called) { throw invalidType('promiseFn'); }
    var invalid = new TypeError('The promiseFn function must return a Promise');
    invalid.code = 'ERR_INVALID_RETURN_VALUE';
    throw invalid;
  }
  async function capturePromise(promise) {
    try { await promise; return { threw: false }; }
    catch (value) { return { threw: true, value: value }; }
  }
  async function rejects(block, expected, message) {
    expectedException(await capturePromise(promiseInput(block)), expected, message, 'rejects');
  }
  async function doesNotReject(block, expected, message) {
    unwantedException(await capturePromise(promiseInput(block)), expected, message, 'doesNotReject');
  }
  function strict() { return apply(ok, undefined, arguments); }

  var api = nodeMajor >= 26 ? function assert() { return apply(ok, undefined, arguments); } : ok;
  api.AssertionError = AssertionError;
  api.ok = ok;
  api.fail = fail;
  api.equal = equal;
  api.notEqual = notEqual;
  api.deepEqual = deepEqual;
  api.notDeepEqual = notDeepEqual;
  api.strictEqual = strictEqual;
  api.notStrictEqual = notStrictEqual;
  api.deepStrictEqual = deepStrictEqual;
  api.notDeepStrictEqual = notDeepStrictEqual;
  api.match = match;
  api.doesNotMatch = doesNotMatch;
  api.ifError = ifError;
  api.throws = throws;
  api.doesNotThrow = doesNotThrow;
  api.rejects = rejects;
  api.doesNotReject = doesNotReject;
  Object.assign(strict, api);
  strict.equal = strictEqual;
  strict.notEqual = notStrictEqual;
  strict.deepEqual = deepStrictEqual;
  strict.notDeepEqual = notDeepStrictEqual;
  strict.strict = strict;
  api.strict = strict;
  return api;
})()
