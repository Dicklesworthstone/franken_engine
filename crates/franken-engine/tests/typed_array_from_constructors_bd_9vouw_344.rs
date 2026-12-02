//! bd-9vouw.344: %TypedArray%.from and %TypedArray%.of take any constructor
//! as `this` (ES2020 22.2.2.1-2): a subclass builds its own instances, and
//! any constructor goes through TypedArrayCreate (constructed with the
//! length; the result must be a typed array at least that long). The engine
//! accepted only intrinsic typed array constructors. A mapper's value is
//! converted before the next is mapped, so a throwing valueOf stops it.
//! Also checked: a non-constructor `this`, a short or non-typed-array
//! result, and an array-like's length read before the constructor runs.
//! Node v22.2.0 gives this line.

use frankenengine_engine::HybridRouter;

#[test]
fn typed_array_from_and_of_construct_through_this() {
    let source = r#"
var out = [];
class Vec3 extends Float32Array {}
function t(name, f) { try { out.push(name + '=' + f()); } catch (e) { out.push(name + ':' + e.constructor.name); } }
t('subFrom', function () { var v = Vec3.from([1, 2, 3]); return [v instanceof Vec3, v.length, v[2]].join(','); });
t('subOf', function () { var v = Vec3.of(4, 5); return [v instanceof Vec3, v.length, v[1]].join(','); });
t('subMap', function () { var v = Vec3.from([1, 2], function (x) { return x * 10; }); return [v.constructor.name, v[1]].join(','); });
var custom = new Uint8Array(3);
t('ctorOther', function () { return Uint8Array.from.call(function () { return custom; }, [7, 8]) === custom && custom[1]; });
t('ctorShort', function () { return Uint8Array.from.call(function () { return new Uint8Array(1); }, [1, 2]); });
t('ctorNotTA', function () { return Uint8Array.from.call(function () { return {}; }, [1]); });
t('notCtor', function () { return Uint8Array.from.call(Math.max, [1]); });
var calls = [];
t('lenFirst', function () { return Uint8Array.from.call(function () { calls.push('ctor'); return new Uint8Array(2); }, { get length() { calls.push('len'); return 2; }, 0: 1, 1: 2 }).join() + '/' + calls.join(); });
var last;
var bad = { valueOf: function () { throw 'E'; } };
t('abrupt', function () { return Uint8Array.from([42, bad, 1], function (v) { last = v; return v; }); });
out.push(last === bad);
console.log(out.join(' '));
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"));
    let lines: Vec<&str> = outcome
        .console_output
        .iter()
        .map(|entry| entry.message.as_str())
        .collect();
    assert_eq!(
        lines,
        [
            "subFrom=true,3,3 subOf=true,2,5 subMap=Vec3,20 ctorOther=8 ctorShort:TypeError \
             ctorNotTA:TypeError notCtor:TypeError lenFirst=1,2/len,ctor abrupt:String true"
        ]
    );
}

#[test]
fn typed_array_create_rejects_invalid_empty_views_before_returning() {
    let source = r#"
const outcomes = [];
function Detached() {
  const buffer = new ArrayBuffer(0);
  const view = new Uint8Array(buffer);
  buffer.transfer();
  return view;
}
function OutOfBounds() {
  const buffer = new ArrayBuffer(8, { maxByteLength: 16 });
  const view = new Uint8Array(buffer, 4, 2);
  buffer.resize(0);
  return view;
}
function ValidEmpty() {
  const buffer = new ArrayBuffer(8, { maxByteLength: 16 });
  return new Uint8Array(buffer, 8);
}
for (const constructor of [Detached, OutOfBounds, ValidEmpty]) {
  for (const operation of ['iterable', 'arrayLike', 'of']) {
    try {
      const result = operation === 'of' ? Uint8Array.of.call(constructor)
        : Uint8Array.from.call(constructor, operation === 'iterable' ? [] : { length: 0 });
      outcomes.push(constructor.name + ':' + operation + ':' + result.length);
    } catch (error) {
      outcomes.push(constructor.name + ':' + operation + ':' + error.name);
    }
  }
}
outcomes.join(' ');
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"));
    assert_eq!(
        outcome.value,
        "Detached:iterable:TypeError Detached:arrayLike:TypeError Detached:of:TypeError \
         OutOfBounds:iterable:TypeError OutOfBounds:arrayLike:TypeError OutOfBounds:of:TypeError \
         ValidEmpty:iterable:0 ValidEmpty:arrayLike:0 ValidEmpty:of:0"
    );
}

#[test]
fn typed_array_from_uses_constructor_mutations_and_stops_before_later_getters() {
    let source = r#"
const events = [];
const source = {
  get length() { events.push('length'); return 2; },
  get 0() { events.push('first'); return 1; },
  get 1() { throw Error('second index must stay unread'); }
};
function Destination(length) {
  events.push('ctor:' + length);
  Object.defineProperty(source, '0', { value: 7 });
  return new BigInt64Array(length);
}
let error;
try { Uint8Array.from.call(Destination, source); }
catch (caught) { error = caught.name; }
error + ' ' + events.join(',');
"#;
    let outcome = HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}"));
    assert_eq!(outcome.value, "TypeError length,ctor:2");
}
