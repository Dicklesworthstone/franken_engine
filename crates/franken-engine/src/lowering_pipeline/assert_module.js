(function () {
  'use strict';
  // Capture the engine's private dependency before guest code can replace
  // public util exports. No filesystem or module-loader authority is used.
  var util = __franken_assert_util;
  var strictDeep = util.isDeepStrictEqual;
  var inspect = util.inspect;
  var format = util.format;
  var isRegExp = util.types.isRegExp;
  var isNativeError = util.types.isNativeError;
  var isPromise = util.types.isPromise;
  var isBoxedPrimitive = util.types.isBoxedPrimitive;
  var isArrayBufferView = util.types.isArrayBufferView;
  var apply = Reflect.apply;
  var dateTime = Date.prototype.getTime;
  var nodeMajor = __franken_node_major();
  var modernComparison = nodeMajor >= 24;
  var regexpExec = RegExp.prototype.exec;
  var mapEntries = Map.prototype.entries;
  var mapHas = Map.prototype.has;
  var mapGet = Map.prototype.get;
  var setValues = Set.prototype.values;
  var setHas = Set.prototype.has;
  var objectText = Object.prototype.toString;
  var errorText = Error.prototype.toString;
  var tagSymbol = Symbol.toStringTag;
  var optionsSymbol = Symbol('options');
  // What a function that threw nothing is taken to have thrown.
  var noException = {};

  function isError(value) {
    return isNativeError(value) || value instanceof Error;
  }
  function isObject(value) {
    return typeof value === 'object' && value !== null;
  }
  function codedError(Base, code, message) {
    var error = new Base(message);
    error.code = code;
    return error;
  }
  // Node's determineSpecificType.
  function specificType(value) {
    if (value === null || value === undefined) { return String(value); }
    switch (typeof value) {
      case 'bigint':
        return 'type bigint (' + value + 'n)';
      case 'number':
        return 'type number (' + (Object.is(value, -0) ? '-0' : String(value)) + ')';
      case 'boolean':
      case 'symbol':
        return 'type ' + typeof value + ' (' + String(value) + ')';
      case 'function':
        return 'function ' + value.name;
      case 'object':
        return value.constructor && 'name' in value.constructor
          ? 'an instance of ' + value.constructor.name : inspect(value, { depth: -1 });
    }
    if (value.length > 28) { value = value.slice(0, 25) + '...'; }
    return 'type string (' +
      (value.indexOf("'") === -1 ? "'" + value + "'" : JSON.stringify(value)) + ')';
  }
  function invalidType(name, types, value) {
    return codedError(TypeError, 'ERR_INVALID_ARG_TYPE',
      'The "' + name + '" argument must be ' + types + '. Received ' + specificType(value));
  }
  function ambiguous(name, reason) {
    return codedError(TypeError, 'ERR_AMBIGUOUS_ARGUMENT',
      'The "' + name + '" argument is ambiguous. ' + reason);
  }
  function requiredPair(count) {
    if (count < 2) {
      throw codedError(TypeError, 'ERR_MISSING_ARGS',
        'The "actual" and "expected" arguments must be specified');
    }
  }

  var readable = {
    deepStrictEqual: 'Expected values to be strictly deep-equal:',
    partialDeepStrictEqual: 'Expected values to be partially and strictly deep-equal:',
    strictEqual: 'Expected values to be strictly equal:',
    strictEqualObject: 'Expected "actual" to be reference-equal to "expected":',
    deepEqual: 'Expected values to be loosely deep-equal:',
    notDeepStrictEqual: 'Expected "actual" not to be strictly deep-equal to:',
    notStrictEqual: 'Expected "actual" to be strictly unequal to:',
    notStrictEqualObject: 'Expected "actual" not to be reference-equal to "expected":',
    notDeepEqual: 'Expected "actual" not to be loosely deep-equal to:',
    notIdentical: 'Values have same structure but are not reference-equal:',
    notDeepEqualUnequal: 'Expected values not to be loosely deep-equal:'
  };
  function inspectValue(value) {
    return inspect(value, {
      compact: false, customInspect: false, depth: 1000, maxArrayLength: Infinity,
      showHidden: false, showProxy: false, sorted: true, getters: true
    });
  }
  // Two values that fit on a line each: beside or above each other, with a
  // mark below the first difference unless it is at the very start.
  function shortDifference(actual, expected, left, right) {
    var length = left.length + right.length;
    var bare = length - (typeof actual === 'string' ? 2 : 0) - (typeof expected === 'string' ? 2 : 0);
    if (bare <= 12 && (actual !== 0 || expected !== 0)) {
      return '\n\n' + left + ' !== ' + right + '\n';
    }
    var text = '\n+ actual - expected\n\n+ ' + left + '\n- ' + right;
    if (length <= 80) {
      for (var i = 0; i < left.length; i++) {
        if (left[i] !== right[i]) {
          if (i >= 3) { text += '\n' + ' '.repeat(i + 2) + '^'; }
          break;
        }
      }
    }
    return text + '\n';
  }
  function difference(actual, expected, operator, message, diff) {
    if (operator === 'strictEqual' && (isObject(actual) && isObject(expected) ||
        typeof actual === 'function' && typeof expected === 'function')) {
      operator = 'strictEqualObject';
    }
    var left = inspectValue(actual);
    var right = inspectValue(expected);
    var rest;
    if (left.indexOf('\n') === -1 && right.indexOf('\n') === -1 &&
        !(isObject(actual) && isObject(expected))) {
      rest = shortDifference(actual, expected, left, right);
    } else if (left === right) {
      operator = 'notIdentical';
      var lines = left.split('\n');
      rest = lines.length > 50 && diff !== 'full'
        ? '\n\n... Skipped lines\n' + lines.slice(0, 50).join('\n') + '\n...}\n'
        : '\n\n' + left + '\n';
    } else {
      rest = '\n+ actual - expected' +
        __franken_assert_line_diff(left, right, isObject(actual));
    }
    return `${message || readable[operator]}${rest}`;
  }
  // The message of an operator that wants two values to differ.
  function sameness(actual, operator, diff) {
    var lines = inspectValue(actual).split('\n');
    var base = readable[operator === 'notStrictEqual' &&
      (isObject(actual) || typeof actual === 'function') ? 'notStrictEqualObject' : operator];
    if (lines.length > 50 && diff !== 'full') {
      lines.length = 47;
      lines[46] = '...';
    }
    return lines.length === 1
      ? base + (lines[0].length > 5 ? '\n\n' : ' ') + lines[0]
      : base + '\n\n' + lines.join('\n') + '\n';
  }
  function shortened(text, most, diff) {
    return text.length > most && diff !== 'full' ? text.slice(0, most - 3) + '...' : text;
  }
  function generatedText(actual, expected, operator, diff) {
    if (operator === 'notDeepStrictEqual' || operator === 'notStrictEqual') {
      return sameness(actual, operator, diff);
    }
    var left = inspectValue(actual);
    var right = inspectValue(expected);
    if (operator === 'notDeepEqual' && left === right) {
      return shortened(readable.notDeepEqual + '\n\n' + left, 1024, diff);
    }
    left = shortened(left, 512, diff);
    right = shortened(right, 512, diff);
    if (operator === 'deepEqual') {
      return readable.deepEqual + '\n\n' + left + '\n\nshould loosely deep-equal\n\n' + right;
    }
    var unequal = readable[operator + 'Unequal'];
    return unequal
      ? unequal + '\n\n' + left + '\n\nshould not loosely deep-equal\n\n' + right
      : left + ' ' + operator + ' ' + right;
  }
  // An error without its stack, which would hide what differs.
  function copyError(source) {
    var target = Object.assign(Object.create(Object.getPrototypeOf(source)), source);
    Object.defineProperty(target, 'message', { value: source.message });
    if (Object.prototype.hasOwnProperty.call(source, 'cause')) {
      var cause = source.cause;
      Object.defineProperty(target, 'cause', { value: isError(cause) ? copyError(cause) : cause });
    }
    return target;
  }
  // At most ten lines of a text, or its start: slicing from 512 instead of up
  // to it is what Node does.
  function addEllipsis(text) {
    var lines = text.split('\n', 11);
    if (lines.length > 10) { return lines.slice(0, 10).join('\n') + '\n...'; }
    return text.length > 512 ? text.slice(512) + '...' : text;
  }
  class AssertionError extends Error {
    constructor(options) {
      if (!isObject(options) || Array.isArray(options)) {
        throw invalidType('options', 'of type object', options);
      }
      // Each option is read once, in this order.
      var message = options.message, operator = options.operator;
      var stackStartFn = options.stackStartFn, details = options.details;
      var stackStartFunction = options.stackStartFunction, diff = options.diff;
      var actual = options.actual, expected = options.expected;
      if (diff === undefined) { diff = 'simple'; }
      var given = message !== undefined && message !== null;
      if (!given && isObject(actual) && isObject(expected) &&
          'stack' in actual && actual instanceof Error &&
          'stack' in expected && expected instanceof Error) {
        actual = copyError(actual);
        expected = copyError(expected);
      }
      if (operator === 'deepStrictEqual' || operator === 'strictEqual' ||
          operator === 'partialDeepStrictEqual') {
        super(difference(actual, expected, operator, message, diff));
      } else {
        super(given ? String(message) : generatedText(actual, expected, operator, diff));
      }
      this.generatedMessage = !message;
      // The name with the code is for the first line of the stack.
      Object.defineProperty(this, 'name', {
        value: 'AssertionError [ERR_ASSERTION]', enumerable: false, writable: true, configurable: true
      });
      this.code = 'ERR_ASSERTION';
      if (details) {
        this.actual = undefined;
        this.expected = undefined;
        this.operator = undefined;
        for (var i = 0; i < details.length; i++) {
          this['message ' + i] = details[i].message;
          this['actual ' + i] = details[i].actual;
          this['expected ' + i] = details[i].expected;
          this['operator ' + i] = details[i].operator;
          this['stack trace ' + i] = details[i].stack;
        }
      } else {
        this.actual = actual;
        this.expected = expected;
        this.operator = operator;
      }
      Error.captureStackTrace(this, stackStartFn || stackStartFunction || AssertionError);
      this.stack;
      this.name = 'AssertionError';
      this.diff = diff;
    }
    toString() {
      return this.name + ' [' + this.code + ']: ' + this.message;
    }
    // The message shows both values already, so the fields are kept short.
    [inspect.custom](depth, context) {
      var actual = this.actual, expected = this.expected;
      if (typeof actual === 'string') { this.actual = addEllipsis(actual); }
      if (typeof expected === 'string') { this.expected = addEllipsis(expected); }
      var text = inspect(this, Object.assign({}, context, { customInspect: false, depth: 0 }));
      this.actual = actual;
      this.expected = expected;
      return text;
    }
  }

  // The message among the arguments of a failed assertion, if any: those
  // from `first` on. Node 26 formats them, lets a function write the message
  // and refuses everything else; before, any value was made a string.
  function givenMessage(given, first, actual, expected) {
    if (given.length <= first) { return undefined; }
    var message = given[first];
    var more = nodeMajor >= 26 && given.length > first + 1;
    if (isError(message)) {
      if (more) {
        throw ambiguous('message', 'The error message was passed as error object "' +
          apply(errorText, message, []) + '" has trailing arguments that would be ignored.');
      }
      throw message;
    }
    if (nodeMajor < 26) { return message; }
    if (typeof message === 'string') {
      return more ? apply(format, undefined, Array.prototype.slice.call(given, first)) : message;
    }
    if (typeof message !== 'function') {
      throw invalidType('message', 'one of type string or function', message);
    }
    if (more) {
      throw ambiguous('message', 'The error message with function "' +
        (message.name || 'anonymous') + '" has trailing arguments that would be ignored.');
    }
    try {
      var text = message(actual, expected);
      return typeof text === 'string' ? text : undefined;
    } catch (error) {
      return undefined;
    }
  }
  function diffOf(owner) {
    var options = owner === undefined || owner === null ? undefined : owner[optionsSymbol];
    return options === undefined ? undefined : options.diff;
  }
  function skipsPrototype(owner) {
    var options = owner === undefined || owner === null ? undefined : owner[optionsSymbol];
    return options === undefined ? undefined : options.skipPrototype;
  }
  // `method` is the public function that was called: the stack starts below
  // it. `given` holds its arguments.
  function failure(method, owner, operator, given) {
    var actual = given[0], expected = given[1];
    throw new AssertionError({
      message: givenMessage(given, 2, actual, expected), operator: operator,
      stackStartFn: method, diff: diffOf(owner), actual: actual, expected: expected
    });
  }
  function falsy(method, given) {
    var generated = given.length === 0 || given[1] === undefined || given[1] === null;
    var message;
    if (!generated) {
      message = givenMessage(given, 1, given[0], true);
    } else if (given.length === 0) {
      message = 'No value argument passed to `assert.ok()`';
    } else {
      var call = __franken_assert_call_expression(method);
      if (call !== undefined) {
        message = 'The expression evaluated to a falsy value:\n\n  ' + call + '\n';
      }
    }
    var error = new AssertionError({
      message: message, operator: '==', stackStartFn: method, actual: given[0], expected: true
    });
    error.generatedMessage = generated;
    throw error;
  }

  // The options a set of assertions was made with; its methods are the
  // module's own functions, which work without them as well.
  function Assert(options) {
    if (!new.target) {
      throw codedError(TypeError, 'ERR_CONSTRUCT_CALL_REQUIRED',
        'Class constructor Assert cannot be invoked without `new`');
    }
    options = Object.assign(Object.assign(Object.create(null),
      modernComparison ? { strict: true, skipPrototype: false } : { strict: true }), options);
    if (options.diff !== undefined && options.diff !== 'simple' && options.diff !== 'full') {
      throw codedError(TypeError, 'ERR_INVALID_ARG_VALUE',
        "The property 'options.diff' must be one of: 'simple', 'full'. Received " +
        received(options.diff));
    }
    this.AssertionError = AssertionError;
    Object.defineProperty(this, optionsSymbol, {
      value: options, enumerable: false, configurable: false, writable: false
    });
    if (options.strict) {
      this.equal = this.strictEqual;
      this.deepEqual = this.deepStrictEqual;
      this.notEqual = this.notStrictEqual;
      this.notDeepEqual = this.notDeepStrictEqual;
    }
  }
  // A refused value as ERR_INVALID_ARG_VALUE shows it.
  function received(value) {
    var text = inspect(value);
    return text.length > 128 ? text.slice(0, 128) + '...' : text;
  }

  var methods = Assert.prototype;
  // Only 22 and 24 retain the five-argument overload.
  methods.fail = nodeMajor >= 26
    ? function fail(message) {
        if (isError(message)) { throw message; }
        failed(fail, this, message === undefined, {
          message: message === undefined ? 'Failed' : message, operator: 'fail'
        });
      }
    : function fail(actual, expected, message, operator, stackStartFn) {
        var generated = arguments.length <= 1 && (actual === undefined || actual === null);
        if (generated) {
          message = 'Failed';
        } else if (arguments.length === 1) {
          message = actual;
          actual = undefined;
        } else if (arguments.length === 2) {
          operator = '!=';
        }
        if (message instanceof Error) { throw message; }
        var options = {
          operator: operator === undefined ? 'fail' : operator, actual: actual, expected: expected
        };
        if (message !== undefined) { options.message = message; }
        failed(stackStartFn || fail, this, generated, options);
      };
  function failed(method, owner, generated, options) {
    options.stackStartFn = method;
    options.diff = diffOf(owner);
    var error = new AssertionError(options);
    if (generated) { error.generatedMessage = true; }
    throw error;
  }
  methods.ok = function ok() {
    if (!arguments[0]) { falsy(ok, arguments); }
  };
  function coercivelyEqual(a, b) {
    return a == b || (a !== a && b !== b);
  }
  methods.equal = function equal(actual, expected) {
    requiredPair(arguments.length);
    if (!coercivelyEqual(actual, expected)) { failure(equal, this, '==', arguments); }
  };
  methods.notEqual = function notEqual(actual, expected) {
    requiredPair(arguments.length);
    if (coercivelyEqual(actual, expected)) { failure(notEqual, this, '!=', arguments); }
  };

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
    if ((tag === 'ArrayBuffer' || tag === 'SharedArrayBuffer' || tag === 'DataView') &&
        !looseBytes(a, b, tag === 'DataView')) {
      return false;
    }
    if (tag === 'CryptoKey' || tag === 'KeyObject' && !a.equals(b)) { return false; }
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
  methods.deepEqual = function deepEqual(actual, expected) {
    requiredPair(arguments.length);
    if (!looseDeep(actual, expected, [])) { failure(deepEqual, this, 'deepEqual', arguments); }
  };
  methods.notDeepEqual = function notDeepEqual(actual, expected) {
    requiredPair(arguments.length);
    if (looseDeep(actual, expected, [])) { failure(notDeepEqual, this, 'notDeepEqual', arguments); }
  };
  methods.deepStrictEqual = function deepStrictEqual(actual, expected) {
    requiredPair(arguments.length);
    if (!strictDeep(actual, expected, skipsPrototype(this))) {
      failure(deepStrictEqual, this, 'deepStrictEqual', arguments);
    }
  };
  methods.notDeepStrictEqual = function notDeepStrictEqual(actual, expected) {
    requiredPair(arguments.length);
    if (strictDeep(actual, expected, skipsPrototype(this))) {
      failure(notDeepStrictEqual, this, 'notDeepStrictEqual', arguments);
    }
  };
  methods.strictEqual = function strictEqual(actual, expected) {
    requiredPair(arguments.length);
    if (!Object.is(actual, expected)) { failure(strictEqual, this, 'strictEqual', arguments); }
  };
  methods.notStrictEqual = function notStrictEqual(actual, expected) {
    requiredPair(arguments.length);
    if (Object.is(actual, expected)) { failure(notStrictEqual, this, 'notStrictEqual', arguments); }
  };
  methods.partialDeepStrictEqual = function partialDeepStrictEqual(actual, expected) {
    requiredPair(arguments.length);
    if (!partlyEqual(actual, expected)) {
      failure(partialDeepStrictEqual, this, 'partialDeepStrictEqual', arguments);
    }
  };

  // Partial comparison, as Node's comparisons.js does it: `b` may lack
  // anything `a` has. Like there, cycles are looked for only once a first
  // attempt went too deep: a pair of which one side is being compared already
  // counts as different then.
  var tooDeep = {};
  function partlyEqual(a, b) {
    try {
      return partial(a, b, { depth: 0, active: undefined });
    } catch (error) {
      if (error !== tooDeep) { throw error; }
    }
    return partial(a, b, { depth: 0, active: new Set() });
  }
  function partial(a, b, state) {
    if (a === b) { return a !== 0 || Object.is(a, b); }
    if (typeof a === 'number') { return a !== a && b !== b; }
    return isObject(a) && isObject(b) && partialObjects(a, b, state);
  }
  function enumerable(object, key) {
    return Object.prototype.propertyIsEnumerable.call(object, key);
  }
  // Own enumerable keys, for an indexed object without its indices.
  function ownKeys(object, indexed) {
    return Reflect.ownKeys(object).filter(function (key) {
      return enumerable(object, key) &&
        !(indexed && typeof key === 'string' && String(key >>> 0) === key && key !== '4294967295');
    });
  }
  function sameTag(a, b) { return a[tagSymbol] === b[tagSymbol]; }
  function sameText(a, b) {
    return a[tagSymbol] !== undefined && b[tagSymbol] !== undefined
      ? sameTag(a, b) : apply(objectText, a, []) === apply(objectText, b, []);
  }
  // Whether the bytes of `b` occur in `a` in this order.
  function partialBytes(a, b) {
    var position = 0, spare = a.length - b.length;
    if (spare < 0) { return false; }
    for (var i = 0; i < b.length; i++) {
      while (a[position] !== b[i]) {
        position++;
        if (position > spare + i) { return false; }
      }
      position++;
    }
    return true;
  }
  function bytesOf(view) { return new Uint8Array(view.buffer, view.byteOffset, view.byteLength); }
  function isUrl(value) {
    return !!(value.href && value.protocol && value.auth === undefined && value.path === undefined);
  }
  function partialObjects(a, b, state) {
    if (Array.isArray(a)) {
      return Array.isArray(b) && a.length >= b.length && sameTag(a, b) &&
        partialEntries(a, b, ownKeys(b, true), 'Array', state);
    }
    if (a[tagSymbol] === undefined && apply(objectText, a, []) === '[object Object]') {
      return sameText(a, b) && partialEntries(a, b, ownKeys(b), 'Object', state);
    }
    var tag = __franken_util_type_tag(a), other = __franken_util_type_tag(b);
    if (tag === 'Set' || tag === 'Map') {
      return tag === other && a.size >= b.size && sameTag(a, b) &&
        partialEntries(a, b, ownKeys(b), tag, state);
    }
    if (isArrayBufferView(a)) {
      return tag === other && partialBytes(bytesOf(a), bytesOf(b)) &&
        partialEntries(a, b, ownKeys(b, true), 'Object', state);
    }
    if (tag === 'Date') {
      if (other !== tag || !sameTag(a, b) ||
          !Object.is(apply(dateTime, a, []), apply(dateTime, b, []))) { return false; }
    } else if (tag === 'RegExp') {
      if (other !== tag || a.source !== b.source || a.flags !== b.flags ||
          a.lastIndex !== b.lastIndex || !sameTag(a, b)) { return false; }
    } else if (tag === 'ArrayBuffer' || tag === 'SharedArrayBuffer') {
      if (other !== tag || !sameTag(a, b) ||
          !partialBytes(new Uint8Array(a), new Uint8Array(b))) { return false; }
    } else if (!sameText(a, b) || Array.isArray(b) || isArrayBufferView(b) || other === 'Set' ||
               other === 'Map' || other === 'Date' || other === 'RegExp' ||
               other === 'ArrayBuffer' || other === 'SharedArrayBuffer') {
      return false;
    } else if (isError(a)) {
      if (!isError(b) || !partialField(a, b, 'message', state) || !partialField(a, b, 'name', state) ||
          !partialField(a, b, 'cause', state) || !partialField(a, b, 'errors', state) ||
          Object.prototype.hasOwnProperty.call(b, 'cause') &&
          !Object.prototype.hasOwnProperty.call(a, 'cause')) { return false; }
    } else if (isBoxedPrimitive(a)) {
      if (tag !== other || !Object.is(a.valueOf(), b.valueOf())) { return false; }
    } else if (isUrl(a)) {
      if (!isUrl(b) || a.href !== b.href) { return false; }
    } else if (a[tagSymbol] === 'KeyObject' || a[tagSymbol] === 'CryptoKey') {
      if (!strictDeep(a, b)) { return false; }
    } else if (isBoxedPrimitive(b) || isError(b) ||
               tag === 'WeakMap' || tag === 'WeakSet' || tag === 'Promise') {
      return false;
    }
    return partialEntries(a, b, ownKeys(b), 'Object', state);
  }
  // The fields of an error are not enumerable; one that is gets compared with
  // the other keys, and one that `b` does not have is no difference.
  function partialField(a, b, key, state) {
    return enumerable(b, key) || b[key] === undefined || key === 'message' && b[key] === '' ||
      partial(a[key], b[key], state);
  }
  function partialEntries(a, b, keys, kind, state) {
    if (keys.length === 0 &&
        (kind === 'Object' || (kind === 'Array' ? b.length : b.size) === 0)) { return true; }
    var active = state.active;
    if (active === undefined) {
      if (state.depth === 100) { throw tooDeep; }
      state.depth++;
      var shallow = partialContents(a, b, keys, kind, state);
      state.depth--;
      return shallow;
    }
    var left = apply(setHas, active, [a]), right = apply(setHas, active, [b]);
    if (left || right) { return left && right; }
    active.add(a);
    active.add(b);
    var equal = partialContents(a, b, keys, kind, state);
    active.delete(a);
    active.delete(b);
    return equal;
  }
  function partialContents(a, b, keys, kind, state) {
    for (var i = 0; i < keys.length; i++) {
      var descriptor = Object.getOwnPropertyDescriptor(a, keys[i]);
      if (descriptor === undefined || descriptor.enumerable !== true) { return false; }
      var value = descriptor.writable !== undefined ? descriptor.value : a[keys[i]];
      if (!partial(value, b[keys[i]], state)) { return false; }
    }
    if (kind === 'Array') { return partialArray(a, b, state); }
    if (kind === 'Set') { return partialSet(a, b, state); }
    return kind !== 'Map' || partialMap(a, b, state);
  }
  function isHole(array, index) {
    return array[index] === undefined && !Object.prototype.hasOwnProperty.call(array, index);
  }
  // The elements of `b` in their order, with others of `a` in between. From
  // the first hole on it is the keys that are gone through.
  function partialArray(a, b, state) {
    var position = 0;
    for (var i = 0; i < b.length; i++) {
      if (isHole(b, i)) { return partialSparse(a, b, state, position, i); }
      while (!isHole(a, position) && !partial(a[position], b[i], state)) {
        position++;
        if (position > a.length - b.length + i) { return false; }
      }
      if (isHole(a, position)) { return partialSparse(a, b, state, position, i); }
      position++;
    }
    return true;
  }
  function partialSparse(a, b, state, startA, startB) {
    var keysA = Object.keys(a), keysB = Object.keys(b);
    var count = keysB.length - startB, position = startA;
    if (keysA.length - startA < count) { return false; }
    for (var i = 0; i < count; i++) {
      while (!partial(a[keysA[position]], b[keysB[startB + i]], state)) {
        position++;
        if (position > keysA.length - count + i) { return false; }
      }
      position++;
    }
    return true;
  }
  // Members that are objects are paired by content, everything else has to be
  // there itself.
  function partialSet(a, b, state) {
    var wanted = [];
    for (var member of apply(setValues, b, [])) {
      if (!apply(setHas, a, [member])) {
        if (!isObject(member)) { return false; }
        wanted.push(member);
      }
    }
    if (wanted.length === 0) { return true; }
    var values = Array.from(apply(setValues, a, []));
    if (values.length < 3) { return partialPair(values, b, wanted[0], state); }
    return pairedUp(values, wanted, function (value, other) {
      return partial(value, other, state);
    }, function (value) { return apply(setHas, b, [value]); });
  }
  // At most two members on the left, as Node compares them.
  function partialPair(values, b, first, state) {
    var others = Array.from(apply(setValues, b, []));
    var next = others[others.indexOf(first) + 1];
    if (partial(values[0], first, state)) {
      return others.length === 1 || apply(setHas, b, [values[1]]) || partial(values[1], next, state);
    }
    return values.length !== 1 && partial(values[1], first, state) &&
      (others.length === 1 || apply(setHas, b, [values[0]]) || partial(values[0], next, state));
  }
  function partialMap(a, b, state) {
    var wanted = [];
    for (var entry of apply(mapEntries, b, [])) {
      if (isObject(entry[0])) {
        if (a.size === 1) {
          var only = apply(mapEntries, a, []).next().value;
          return partial(only[0], entry[0], state) && partial(only[1], entry[1], state);
        }
        wanted.push(entry);
      } else if (!apply(mapHas, a, [entry[0]]) ||
                 !partial(apply(mapGet, a, [entry[0]]), entry[1], state)) {
        return false;
      }
    }
    return wanted.length === 0 ||
      pairedUp(Array.from(apply(mapEntries, a, [])), wanted, function (one, other) {
        return partialObjects(one[0], other[0], state) && partial(one[1], other[1], state);
      }, function (one) { return !isObject(one[0]); });
  }
  // Whether each of `wanted` gets a partner among `values`. A value takes the
  // first free one it fits, from the start, then from the end, as in Node:
  // which one it takes can decide whether the others get any.
  function pairedUp(values, wanted, fits, passed) {
    var start = 0, end = wanted.length - 1, forward = true;
    for (var i = 0; i < values.length; i++) {
      if (!passed(values[i])) {
        var from = start;
        if (forward) {
          if (fits(values[i], wanted[start])) {
            if (start === end) { return true; }
            start++;
            continue;
          }
          if (start === end) { continue; }
          forward = false;
          from++;
        }
        var matched = fits(values[i], wanted[end]);
        if (!matched) {
          forward = true;
          for (var j = end - 1; j >= from && !matched; j--) {
            if (fits(values[i], wanted[j])) {
              wanted[j] = wanted[end];
              matched = true;
            }
          }
        }
        if (matched) {
          if (start === end) { return true; }
          end--;
        }
      }
      if (values.length - i - 1 <= end - start) { return false; }
    }
    return false;
  }

  function regexMatches(regexp, value) {
    return apply(regexpExec, regexp, [value]) !== null;
  }
  // The object matcher of a failed `throws`, for its message: what a regular
  // expression matched is no difference.
  class Comparison {
    constructor(object, keys, actual) {
      for (var i = 0; i < keys.length; i++) {
        var key = keys[i];
        if (key in object) {
          this[key] = actual !== undefined && typeof actual[key] === 'string' &&
            isRegExp(object[key]) && regexMatches(object[key], actual[key])
            ? actual[key] : object[key];
        }
      }
    }
  }
  function matchObject(actual, expected, message, method) {
    var keys = Object.keys(expected);
    if (expected instanceof Error) {
      keys.push('name', 'message');
    } else if (keys.length === 0) {
      throw codedError(TypeError, 'ERR_INVALID_ARG_VALUE',
        "The argument 'error' may not be an empty object. Received " + received(expected));
    }
    for (var i = 0; i < keys.length; i++) {
      var key = keys[i];
      if (typeof actual[key] === 'string' && isRegExp(expected[key]) &&
          regexMatches(expected[key], actual[key])) { continue; }
      if (key in actual && strictDeep(actual[key], expected[key])) { continue; }
      if (message) {
        failure(method, undefined, method.name, [actual, expected, message]);
      }
      var error = new AssertionError({
        actual: new Comparison(actual, keys), expected: new Comparison(expected, keys, actual),
        operator: 'deepStrictEqual', stackStartFn: method
      });
      error.actual = actual;
      error.expected = expected;
      error.operator = method.name;
      throw error;
    }
  }
  // Whether `expected` is a class of errors rather than a function to ask.
  function isErrorClass(expected) {
    return Object.prototype.isPrototypeOf.call(Error, expected);
  }
  function expectedException(actual, expected, message, method) {
    var text;
    if (typeof expected !== 'function') {
      if (isRegExp(expected)) {
        var input = String(actual);
        if (regexMatches(expected, input)) { return; }
        text = message || 'The input did not match the regular expression ' +
          inspect(expected) + '. Input:\n\n' + inspect(input) + '\n';
      } else if (isObject(actual)) {
        matchObject(actual, expected, message, method);
        return;
      } else {
        var difference = new AssertionError({
          actual: actual, expected: expected, message: message, operator: 'deepStrictEqual',
          stackStartFn: method
        });
        difference.operator = method.name;
        throw difference;
      }
    } else if (expected.prototype !== undefined && actual instanceof expected) {
      return;
    } else if (isErrorClass(expected)) {
      text = message || 'The error is expected to be an instance of "' + expected.name +
        '". Received ' + otherError(actual, expected);
    } else {
      var result = apply(expected, {}, [actual]);
      if (result === true) { return; }
      text = message || 'The ' + (expected.name ? '"' + expected.name + '" ' : '') +
        'validation function is expected to return "true". Received ' + inspect(result) +
        (isError(actual) ? '\n\nCaught error:\n\n' + actual : '');
    }
    var error = new AssertionError({
      actual: actual, expected: expected, message: text, operator: method.name, stackStartFn: method
    });
    error.generatedMessage = !message;
    throw error;
  }
  function otherError(actual, expected) {
    if (!isError(actual)) { return '"' + inspect(actual, { depth: -1 }) + '"'; }
    var maker = actual.constructor;
    var name = maker !== undefined && maker !== null && maker.name || actual.name;
    return (expected.name === name
      ? 'an error with identical name but a different prototype.' : '"' + name + '"') +
      (actual.message ? '\n\nError message:\n\n' + actual.message : '');
  }
  function thrownBy(block) {
    if (typeof block !== 'function') { throw invalidType('fn', 'of type function', block); }
    try {
      block();
    } catch (error) {
      return error;
    }
    return noException;
  }
  // `given` holds the arguments of throws or rejects.
  function expectsError(method, actual, given) {
    var error = given[1], message = given[2];
    if (typeof error === 'string') {
      if (given.length === 3) { throw invalidMatcher(error); }
      if (isObject(actual)) {
        if (actual.message === error) {
          throw ambiguous('error/message',
            'The error message "' + actual.message + '" is identical to the message.');
        }
      } else if (actual === error) {
        throw ambiguous('error/message',
          'The error "' + actual + '" is identical to the message.');
      }
      message = error;
      error = undefined;
    } else if (error !== undefined && error !== null &&
               typeof error !== 'object' && typeof error !== 'function') {
      throw invalidMatcher(error);
    }
    if (actual === noException) {
      var missing = 'Missing expected ' + (method === methods.rejects ? 'rejection' : 'exception') +
        (error && error.name ? ' (' + error.name + ')' : '') + (message ? ': ' + message : '.');
      failure(method, undefined, method.name, [undefined, error, missing]);
    }
    if (error) { expectedException(actual, error, message, method); }
  }
  function invalidMatcher(value) {
    return invalidType('error', 'of type function or an instance of Error, RegExp, or Object', value);
  }
  function isUnwanted(actual, expected) {
    if (typeof expected !== 'function') {
      if (isRegExp(expected)) { return regexMatches(expected, String(actual)); }
      throw invalidType('expected', 'of type function or an instance of RegExp', expected);
    }
    if (expected.prototype !== undefined && actual instanceof expected) { return true; }
    return !isErrorClass(expected) && apply(expected, {}, [actual]) === true;
  }
  function expectsNoError(method, actual, given) {
    if (actual === noException) { return; }
    var error = given[1], message = given[2];
    if (typeof error === 'string') {
      message = error;
      error = undefined;
    }
    // An error of another kind is a real failure, thrown as it was.
    if (error && !isUnwanted(actual, error)) { throw actual; }
    failure(method, undefined, method.name, [actual, error,
      'Got unwanted ' + (method === methods.doesNotReject ? 'rejection' : 'exception') +
      (message ? ': ' + message : '.') + '\nActual message: "' +
      (actual === undefined || actual === null ? undefined : actual.message) + '"']);
  }
  methods.throws = function throws(promiseFn) {
    expectsError(throws, thrownBy(promiseFn), arguments);
  };
  function isPromiseLike(value) {
    return isPromise(value) || isObject(value) &&
      typeof value.then === 'function' && typeof value.catch === 'function';
  }
  async function rejectionOf(promiseFn) {
    var promise = promiseFn;
    if (typeof promiseFn === 'function') {
      // A function that throws instead of returning a promise is no rejection.
      promise = promiseFn();
      if (!isPromiseLike(promise)) {
        throw codedError(TypeError, 'ERR_INVALID_RETURN_VALUE',
          'Expected instance of Promise to be returned from the "promiseFn" function but got ' +
          specificType(promise) + '.');
      }
    } else if (!isPromiseLike(promise)) {
      throw invalidType('promiseFn', 'of type function or an instance of Promise', promise);
    }
    try {
      await promise;
    } catch (error) {
      return error;
    }
    return noException;
  }
  methods.rejects = async function rejects(promiseFn) {
    expectsError(rejects, await rejectionOf(promiseFn), arguments);
  };
  methods.doesNotThrow = function doesNotThrow(fn) {
    expectsNoError(doesNotThrow, thrownBy(fn), arguments);
  };
  methods.doesNotReject = async function doesNotReject(fn) {
    expectsNoError(doesNotReject, await rejectionOf(fn), arguments);
  };
  methods.ifError = function ifError(err) {
    if (err === null || err === undefined) { return; }
    var message = 'ifError got unwanted exception: ';
    if (typeof err === 'object' && typeof err.message === 'string') {
      message += err.message.length === 0 && err.constructor ? err.constructor.name : err.message;
    } else {
      message += inspect(err);
    }
    var error = new AssertionError({
      actual: err, expected: null, operator: 'ifError', message: message, stackStartFn: ifError,
      diff: diffOf(this)
    });
    // The frames the two stacks share are shown once, with those of `err`.
    var stack = err.stack;
    var start = typeof stack === 'string' ? stack.indexOf('\n    at') : -1;
    if (start !== -1) {
      var frames = stack.slice(start + 1).split('\n');
      var own = error.stack.split('\n');
      for (var i = 0; i < frames.length; i++) {
        var position = own.indexOf(frames[i]);
        if (position !== -1) {
          own = own.slice(0, position);
          break;
        }
      }
      error.stack = own.join('\n') + '\n' + frames.join('\n');
    }
    throw error;
  };
  function compareText(method, wanted, string, regexp, given) {
    if (!isRegExp(regexp)) { throw invalidType('regexp', 'an instance of RegExp', regexp); }
    if (typeof string === 'string' && regexMatches(regexp, string) === wanted) { return; }
    var generated = nodeMajor >= 26 ? given.length < 3 : !given[2];
    var values = Array.prototype.slice.call(given);
    if (!values[2]) {
      values[2] = typeof string !== 'string'
        ? 'The "string" argument must be of type string. Received type ' + typeof string +
          ' (' + inspect(string) + ')'
        : (wanted ? 'The input did not match the regular expression '
          : 'The input was expected to not match the regular expression ') +
          inspect(regexp) + '. Input:\n\n' + inspect(string) + '\n';
    }
    var error = new AssertionError({
      message: givenMessage(values, 2, string, regexp), operator: method.name, stackStartFn: method,
      actual: string, expected: regexp
    });
    error.generatedMessage = generated;
    throw error;
  }
  methods.match = function match(string, regexp) {
    compareText(match, true, string, regexp, arguments);
  };
  methods.doesNotMatch = function doesNotMatch(string, regexp) {
    compareText(doesNotMatch, false, string, regexp, arguments);
  };

  function strict() {
    if (!arguments[0]) { falsy(strict, arguments); }
  }
  // From 26 on the module is a function of its own instead of its `ok`.
  var api = nodeMajor >= 26
    ? function assert() { if (!arguments[0]) { falsy(assert, arguments); } }
    : function ok() { if (!arguments[0]) { falsy(ok, arguments); } };
  api.AssertionError = AssertionError;
  api.ok = nodeMajor >= 26 ? methods.ok : api;
  ['fail', 'equal', 'notEqual', 'deepEqual', 'notDeepEqual', 'deepStrictEqual',
    'notDeepStrictEqual', 'strictEqual', 'notStrictEqual', 'partialDeepStrictEqual', 'match',
    'doesNotMatch', 'throws', 'rejects', 'doesNotThrow', 'doesNotReject', 'ifError'
  ].forEach(function (name) { api[name] = methods[name]; });
  // Before 26 the message was a parameter instead of a rest.
  if (nodeMajor < 26) {
    ['equal', 'notEqual', 'deepEqual', 'notDeepEqual', 'deepStrictEqual', 'notDeepStrictEqual',
      'strictEqual', 'notStrictEqual', 'partialDeepStrictEqual', 'match', 'doesNotMatch'
    ].forEach(function (name) {
      Object.defineProperty(methods[name], 'length', { value: 3, configurable: true });
    });
  }
  Object.assign(strict, api, {
    equal: api.strictEqual,
    deepEqual: api.deepStrictEqual,
    notEqual: api.notStrictEqual,
    notDeepEqual: api.notDeepStrictEqual
  });
  api.strict = strict;
  strict.Assert = Assert;
  strict.strict = strict;
  api.Assert = Assert;
  return api;
})()
