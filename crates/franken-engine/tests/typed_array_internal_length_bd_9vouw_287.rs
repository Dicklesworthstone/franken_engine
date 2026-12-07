#![forbid(unsafe_code)]

//! bd-9vouw.287: the %TypedArray%.prototype methods that share an Array
//! kind iterated LengthOfArrayLike instead of the view's [[ArrayLength]]
//! (32 Node-passing Test262 tests under built-ins/TypedArray/prototype).

use frankenengine_engine::HybridRouter;

/// With throwing `length` getters on %TypedArray%.prototype and on the
/// instances (as Test262's get-length-ignores-length-prop tests define
/// them), every, some, includes, indexOf, lastIndexOf, reduce,
/// reduceRight, find, findIndex, findLast, findLastIndex, forEach and at
/// visit every element of an Int16Array and a BigUint64Array, and no
/// getter runs (the engine answered as if the length were 0). An empty
/// receiver answers includes/indexOf/lastIndexOf before fromIndex converts,
/// for typed arrays and Arrays. Expected lines are Node v22.2.0's output,
/// captured programmatically (Bun 1.4.2 agrees).
///
/// No-claim: Object.defineProperty(ta, 'length', ...) still writes the
/// engine's internal length mirror of the instance, so own-property
/// reflection and inherited-only length overrides remain separate work.
/// Borrowed Array methods must nevertheless observe an own override through
/// LengthOfArrayLike; the regressions below distinguish those algorithms.
#[test]
fn typed_array_methods_iterate_the_internal_length_bd_9vouw_287() {
    let source = r#"function k(f) { try { return String(f()); } catch (e) { return e.constructor.name; } }
var TA = Object.getPrototypeOf(Int8Array);
var original = Object.getOwnPropertyDescriptor(TA.prototype, 'length');
var reads = 0;
var poisoned = { get: function () { reads++; throw new RangeError('length read'); }, configurable: true };
Object.defineProperty(TA.prototype, 'length', poisoned);
var s = new Int16Array([1, 2, 3]);
var b = new BigUint64Array([5n, 6n]);
Object.defineProperty(s, 'length', poisoned);
Object.defineProperty(b, 'length', poisoned);
var results = [
  k(function () { return s.every(function (v) { return v > 0; }); }),
  k(function () { return s.some(function (v) { return v > 2; }); }),
  k(function () { return s.includes(3); }),
  k(function () { return s.indexOf(3); }),
  k(function () { return s.lastIndexOf(1); }),
  k(function () { return s.reduce(function (a, v) { return a + v; }); }),
  k(function () { return s.reduceRight(function (a, v) { return a + '' + v; }, ''); }),
  k(function () { return s.find(function (v) { return v === 3; }); }),
  k(function () { return s.findIndex(function (v) { return v === 3; }); }),
  k(function () { return s.findLast(function (v) { return v < 3; }); }),
  k(function () { return s.findLastIndex(function (v) { return v < 3; }); }),
  k(function () { var n = 0; s.forEach(function () { n++; }); return n; }),
  k(function () { return s.at(-1); }),
  k(function () { return b.includes(6n); }),
  k(function () { return b.indexOf(6n); }),
  k(function () { return b.find(function (v) { return v > 5n; }); }),
  reads
];
Object.defineProperty(TA.prototype, 'length', original);
console.log(results.join(' '));
var fromIndex = { valueOf: function () { throw new RangeError('fromIndex converted'); } };
console.log(k(function () { return new Int8Array(0).includes(0, fromIndex); }), k(function () { return new Float32Array(0).indexOf(0, fromIndex); }), k(function () { return new Uint8Array(0).lastIndexOf(0, fromIndex); }), k(function () { return [].includes(0, fromIndex); }), k(function () { return [].indexOf(0, fromIndex); }), k(function () { return [].lastIndexOf(0, fromIndex); }), k(function () { return [1].includes(0, fromIndex); }));
"#;
    let lines: Vec<String> = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect();
    assert_eq!(
        lines,
        [
            "true true true 2 0 6 321 3 2 2 1 3 3 true 1 6 0",
            "false -1 -1 false -1 -1 RangeError",
        ]
    );
}

fn borrowed_array_output(source: &str) -> Vec<String> {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"))
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

#[test]
fn borrowed_array_callbacks_observe_typed_array_length_once() {
    let lines = borrowed_array_output(
        r#"
var names = ['map', 'filter', 'forEach', 'every', 'some', 'find', 'findIndex'];
for (var n = 0; n < names.length; n++) {
    var name = names[n];
    var view = new Uint8Array([4, 7, 9]);
    var reads = 0;
    var calls = 0;
    var receiverMatches = true;
    Object.defineProperty(view, 'length', {
        configurable: true,
        get: function () { reads++; return 2; }
    });
    var result = Array.prototype[name].call(view, function (value, index, original) {
        calls++;
        receiverMatches = receiverMatches && original === view;
        return value > 4;
    });
    console.log(name + ':' + String(result) + ':' + calls + ':' + reads + ':' + receiverMatches);
}
var reduced = new Uint8Array([2, 3, 4]);
var reductions = 0;
Object.defineProperty(reduced, 'length', {
    get: function () { reductions++; return 2; }
});
console.log(Array.prototype.reduce.call(reduced, function (a, b) { return a * 10 + b; }));
console.log(Array.prototype.reduceRight.call(reduced, function (a, b) { return a * 10 + b; }));
console.log(reductions);
"#,
    );
    assert_eq!(
        lines,
        [
            "map:false,true:2:1:true",
            "filter:7:2:1:true",
            "forEach:undefined:2:1:true",
            "every:false:1:1:true",
            "some:true:2:1:true",
            "find:7:2:1:true",
            "findIndex:1:2:1:true",
            "23",
            "32",
            "2",
        ]
    );
}

#[test]
fn borrowed_array_reads_convert_length_before_indices_and_preserve_mutations() {
    let lines = borrowed_array_output(
        r#"
var events = [];
var view = new Uint8Array([10, 20, 30]);
Object.defineProperty(view, 'length', {
    configurable: true,
    get: function () {
        events.push('length');
        return {
            valueOf: function () {
                events.push('length.valueOf');
                view[1] = 21;
                return 2;
            }
        };
    }
});
var from = { valueOf: function () { events.push('from'); return 1; } };
console.log(Array.prototype.indexOf.call(view, 21, from), events.join('>'));
events.length = 0;
console.log(Array.prototype.lastIndexOf.call(view, 21, from), events.join('>'));
events.length = 0;
console.log(Array.prototype.includes.call(view, 30, from), events.join('>'));
events.length = 0;
Object.defineProperty(view, 'constructor', {
    get: function () { throw new Error('Array slice must not read typed-array species'); }
});
var start = { valueOf: function () { events.push('start'); return 0; } };
var end = { valueOf: function () { events.push('end'); return 2; } };
var sliced = Array.prototype.slice.call(view, start, end);
console.log(sliced.join(','), Array.isArray(sliced), events.join('>'));
events.length = 0;
var mapped = Array.prototype.map.call(view, function (value, index) {
    events.push('callback' + index);
    if (index === 0) {
        Object.defineProperty(view, 'length', { value: 0, configurable: true });
        view[1] = 77;
    }
    return value;
});
console.log(mapped.join(','), events.join('>'), view.length);
"#,
    );
    assert_eq!(
        lines,
        [
            "1 length>length.valueOf>from",
            "1 length>length.valueOf>from",
            "false length>length.valueOf>from",
            "10,21 true length>length.valueOf>start>end",
            "10,77 length>length.valueOf>callback0>callback1 0",
        ]
    );
}

#[test]
fn borrowed_array_length_abrupt_completions_precede_argument_validation() {
    let lines = borrowed_array_output(
        r#"
var names = ['map', 'filter', 'forEach', 'every', 'some', 'find', 'findIndex',
             'reduce', 'reduceRight', 'indexOf', 'lastIndexOf', 'includes', 'slice'];
var marker = {};
var reads = 0;
var converted = 0;
var view = new Uint8Array([1, 2]);
Object.defineProperty(view, 'length', {
    get: function () { reads++; throw marker; }
});
var index = { valueOf: function () { converted++; return 0; } };
var exactThrows = 0;
for (var n = 0; n < names.length; n++) {
    try {
        Array.prototype[names[n]].call(view, index, index);
    } catch (error) {
        if (error === marker) exactThrows++;
    }
}
console.log(exactThrows, reads, converted);
var conversionMarker = {};
var converting = new Uint8Array([1]);
Object.defineProperty(converting, 'length', {
    get: function () {
        return { valueOf: function () { throw conversionMarker; } };
    }
});
try {
    Array.prototype.reduce.call(converting, 0);
} catch (error) {
    console.log(error === conversionMarker);
}
var invalidLengths = [Symbol('length'), 1n];
var conversionErrors = [];
for (var i = 0; i < invalidLengths.length; i++) {
    var invalid = new Uint8Array([1]);
    Object.defineProperty(invalid, 'length', { value: invalidLengths[i] });
    try {
        Array.prototype.slice.call(invalid);
    } catch (error) {
        conversionErrors.push(error.name);
    }
}
console.log(conversionErrors.join(','));
"#,
    );
    assert_eq!(lines, ["13 13 0", "true", "TypeError,TypeError"]);
}

#[test]
fn borrowed_array_length_clamps_and_preserves_integer_indexed_holes() {
    let lines = borrowed_array_output(
        r#"
var empty = new Uint8Array([1, 2]);
Object.defineProperty(empty, 'length', { value: -3 });
var conversions = 0;
var from = { valueOf: function () { conversions++; throw new Error('unused index'); } };
console.log(
    Array.prototype.indexOf.call(empty, 1, from),
    Array.prototype.lastIndexOf.call(empty, 1, from),
    Array.prototype.includes.call(empty, 1, from),
    conversions
);
try {
    Array.prototype.map.call(empty, null);
} catch (error) {
    console.log(error.name);
}
var view = new Uint8Array([4, 8]);
Object.defineProperty(view, 'length', { value: 5 });
Object.setPrototypeOf(view, { 2: 99, 3: 100 });
var mapped = Array.prototype.map.call(view, function (value) { return value; });
console.log(Array.isArray(mapped), mapped.length, mapped.join(','), 2 in mapped);
console.log(
    Array.prototype.includes.call(view, undefined),
    Array.prototype.indexOf.call(view, undefined),
    Array.prototype.findIndex.call(view, function (value) { return value === undefined; }),
    Array.prototype.reduce.call(view, function (a, b) { return a + b; }, 0)
);
"#,
    );
    assert_eq!(
        lines,
        [
            "-1 -1 false 0",
            "TypeError",
            "true 5 4,8,,, false",
            "true -1 2 12",
        ]
    );
}

#[test]
fn borrowed_array_length_getter_can_detach_before_element_reads() {
    let lines = borrowed_array_output(
        r#"
var buffer = new ArrayBuffer(3);
var view = new Uint8Array(buffer);
view[0] = 4;
view[1] = 5;
view[2] = 6;
var reads = 0;
var moved;
Object.defineProperty(view, 'length', {
    configurable: true,
    get: function () {
        reads++;
        moved = buffer.transfer();
        return 3;
    }
});
var calls = 0;
var mapped = Array.prototype.map.call(view, function (value) { calls++; return value; });
console.log(reads, calls, mapped.length, Object.keys(mapped).length, buffer.byteLength);
console.log(new Uint8Array(moved).join(','));
"#,
    );
    assert_eq!(lines, ["1 0 3 0 0", "4,5,6"]);
}

#[test]
fn borrowed_array_iterators_and_native_typed_methods_keep_internal_length() {
    let lines = borrowed_array_output(
        r#"
var view = new Uint8Array([4, 6]);
var reads = 0;
Object.defineProperty(view, 'length', {
    get: function () { reads++; throw new Error('ordinary length read'); }
});
var names = ['keys', 'values', 'entries'];
for (var n = 0; n < names.length; n++) {
    var iterator = Array.prototype[names[n]].call(view);
    console.log(names[n], String(iterator.next().value), String(iterator.next().value), iterator.next().done);
}
console.log(
    view.includes(6),
    view.indexOf(6),
    view.reduce(function (a, b) { return a + b; }, 0),
    view.map(function (value) { return value * 2; }).join(','),
    reads
);
"#,
    );
    assert_eq!(
        lines,
        [
            "keys 0 1 true",
            "values 4 6 true",
            "entries 0,4 1,6 true",
            "true 1 10 8,12 0",
        ]
    );
}
