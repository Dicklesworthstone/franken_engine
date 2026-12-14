//! bd-9vouw.122: %Array.prototype% lists its own keys.
//!
//! Check the intrinsic key order, iterator descriptor and initial length
//! against Node. The prototype has array storage, so guest indices precede
//! intrinsic names and participate in length growth and truncation.
//!
//! `toLocaleString` is compared separately: the engine lists it exactly when
//! Array.prototype has it as an own property, which it does not yet here
//! (the read falls through to Object.prototype.toLocaleString).

#![forbid(unsafe_code)]

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

const PROGRAM: &str = r#"const names = Object.getOwnPropertyNames(Array.prototype);
console.log(JSON.stringify(names.filter(function (name) { return name !== 'toLocaleString'; })));
console.log(names.includes('toLocaleString') === Array.prototype.hasOwnProperty('toLocaleString'));
console.log(Array.prototype.length, Array.prototype.hasOwnProperty('length'), Array.prototype.hasOwnProperty(Symbol.iterator), Object.getOwnPropertySymbols(Array.prototype).includes(Symbol.iterator));
const keys = Reflect.ownKeys(Array.prototype);
console.log(keys.indexOf('length'), keys.indexOf(Symbol.iterator) > keys.indexOf('toString'), typeof keys[keys.length - 1]);
const d = Object.getOwnPropertyDescriptor(Array.prototype, Symbol.iterator);
console.log(d.value === Array.prototype.values, d.writable, d.enumerable, d.configurable);
console.log(Object.keys(Array.prototype).length, Object.create(Array.prototype).length, [].length, [1, 2].length);
Array.prototype.myExtra = 1;
console.log(Object.getOwnPropertyNames(Array.prototype).slice(-1)[0]);
delete Array.prototype.myExtra;
console.log(Object.getOwnPropertyNames(Array.prototype).includes('myExtra'), Object.getOwnPropertyNames([]).join());"#;

const NODE_OUTPUT: &str = r#"["length","constructor","at","concat","copyWithin","fill","find","findIndex","findLast","findLastIndex","lastIndexOf","pop","push","reverse","shift","unshift","slice","sort","splice","includes","indexOf","join","keys","entries","values","forEach","filter","flat","flatMap","map","every","some","reduce","reduceRight","toReversed","toSorted","toSpliced","with","toString"]
true
0 true true true
0 true symbol
true true false true
0 0 0 2
myExtra
false length"#;

fn console_output(source: &str) -> Result<String, String> {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "array-prototype-own-keys.js".into(),
                text: source.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .map_err(|error| format!("parse: {error:?}"))?;
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "array-prototype-own-keys.js"),
        &LoweringContext::new("apk-trace", "apk-decision", "apk-policy"),
    )
    .map_err(|error| format!("lower: {error:?}"))?
    .ir3;
    let mut config = InterpreterConfig::quickjs_defaults();
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    let mut core = InterpreterCore::new(config, "array-prototype-own-keys");
    let result = core.execute(&module);
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "memory accounting drift"
    );
    let result = result.map_err(|error| format!("execute: {error:?}"))?;
    Ok(result
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n"))
}

#[test]
fn array_prototype_own_keys_match_node() {
    let output = console_output(PROGRAM).expect("the program runs");
    for (index, (actual, expected)) in output.lines().zip(NODE_OUTPUT.lines()).enumerate() {
        assert_eq!(actual, expected, "line {}", index + 1);
    }
    assert_eq!(output.lines().count(), NODE_OUTPUT.lines().count());
}

#[test]
fn fresh_arrays_own_length_before_the_first_element() {
    let output = console_output(
        r#""use strict";
const p = Array.prototype;
p.length = 7;
Object.freeze(p);
const [first, ...rest] = new Set();
for (const a of [[], [...new Set()], rest, [,,], [4, 5]]) {
  const d = Object.getOwnPropertyDescriptor(a, "length");
  console.log(d.value, d.writable, d.enumerable, d.configurable, a.push(9), a.join("-"));
}
console.log(p.length, Reflect.set(p, "length", 0));"#,
    )
    .expect("an inherited fixed length cannot prevent initialization");
    assert_eq!(
        output,
        "0 true false false 1 9\n0 true false false 1 9\n0 true false false 1 9\n\
         2 true false false 3 --9\n2 true false false 3 4-5-9\n7 false"
    );
}

#[test]
fn fresh_array_length_shadows_an_inherited_setter() {
    let output = console_output(
        r#"let calls = 0;
Object.defineProperty(Object.prototype, "length", {
  set() { ++calls; }, configurable: true
});
const empty = [];
const spread = [...new Set()];
const ordinary = {};
ordinary.length = 12;
delete Object.prototype.length;
console.log(calls, Object.hasOwn(empty, "length"), empty.length, spread.length, Object.hasOwn(ordinary, "length"));"#,
    )
    .expect("the inherited setter still runs on ordinary objects");
    assert_eq!(output, "1 true 0 0 false");
}

#[test]
fn array_prototype_index_definitions_and_fixed_length() {
    let output = console_output(
        r#"const p = Array.prototype;
const d = Object.getOwnPropertyDescriptor(p, 'length');
console.log(Array.isArray(p), Object.prototype.toString.call(p), p instanceof Array,
            Object.getPrototypeOf(p) === Object.prototype);
console.log(d.value, d.writable, d.enumerable, d.configurable, delete p.length);
p[2] = 15;
console.log(p.length, [][2], Object.create(p).length, Object.keys(p).join());
delete p[2];
console.log(p.length, 2 in p);
Object.defineProperty(p, '8', {value: 7, writable: true, configurable: true});
console.log(p.length, p[8]);
p.length = 1;
console.log(p.length, 8 in p, 8 in []);
try { p.length = 1.5; } catch (e) { console.log(e.name, p.length); }
Object.defineProperty(p, 'length', {writable: false});
console.log(Reflect.set(p, '4', 21), Reflect.defineProperty(p, '9', {value: 1}), p.length);
console.log([1, 2, 3].length, Object.getOwnPropertyDescriptor(p, 'length').writable);"#,
    )
    .unwrap();
    assert_eq!(
        output,
        "true [object Array] false true\n0 true false false false\n3 15 3 2\n3 false\n9 7\n\
         1 false false\nRangeError 1\nfalse false 1\n3 false"
    );
}

#[test]
fn array_prototype_proxy_and_sparse_boundary() {
    let output = console_output(
        r#"const p = Array.prototype;
const a = new Proxy(p, {});
a[2] = 3;
console.log(Array.isArray(a), p.length, a.length, a[2]);
a.length = 0;
console.log(2 in p, p.length, delete a.length);
Object.defineProperty(p, '33', { value: 7, writable: true });
console.log(Reflect.defineProperty(p, 'length', {value: 2}), p.length, p[33]);
p[4294967294] = 2;
p[4294967295] = 4;
console.log(p.length, p[4294967294], p[4294967295]);
p.length = 34;
console.log(p.length, p[4294967294], p[4294967295]);"#,
    )
    .unwrap();
    assert_eq!(
        output,
        "true 3 3 3\nfalse 0 false\nfalse 34 7\n4294967295 2 4\n34 undefined 4"
    );
}

#[test]
fn array_prototype_indices_precede_intrinsic_names() {
    let output = console_output(
        r#"const p = Array.prototype;
p.extra = 5;
p[17] = 5;
p[1] = 4;
p["01"] = 2;
console.log(Object.getOwnPropertyNames(p).slice(0,4).join());
console.log(Reflect.ownKeys(p).slice(0,4).join());
console.log(Object.keys(p).join(), p.length, p[17]);
console.log(Object.getOwnPropertyNames(p).slice(-2).join());
console.log(Reflect.defineProperty(p, 'length', {value: 1}), p[17], p[1], p['01']);"#,
    )
    .unwrap();
    assert_eq!(
        output,
        "1,17,length,constructor\n1,17,length,constructor\n1,17,extra,01 18 5\nextra,01\n\
         true undefined undefined 2"
    );
}

#[test]
fn ordinary_name_and_key_order_agree_across_stores() {
    let output = console_output(r#"const sym = Symbol("last");
function show(obj) {
    obj[sym] = 9;
    obj.tail = 8;
    obj[17] = 7;
    obj[2] = 6;
    obj["01"] = 5;
    const keys = Reflect.ownKeys(obj);
    console.log(Object.getOwnPropertyNames(obj).join(), keys.slice(0,-1).join(), keys[keys.length-1] === sym);
}
show(new String("ab"));
show({});
show([]);"#).unwrap();
    assert_eq!(
        output,
        "0,1,2,17,length,tail,01 0,1,2,17,length,tail,01 true\n\
         2,17,tail,01 2,17,tail,01 true\n\
         2,17,length,tail,01 2,17,length,tail,01 true"
    );
}

#[test]
fn array_prototype_redefined_iterator_keeps_its_position() {
    let output = console_output(r#"const p = Array.prototype;
const user = Symbol();
p[user] = 1;
p[17] = 7;
p[2] = 2;
Object.defineProperty(p, Symbol.iterator, {value: p.values});
const ks = Reflect.ownKeys(p);
const str = Object.getOwnPropertyNames(p);
console.log(ks.slice(0,4).join(), ks.slice(0,str.length).join()===str.join());
console.log(ks.length-str.length,ks[str.length]===Symbol.iterator,ks[str.length+1]===Symbol.unscopables,ks[str.length+2]===user);"#).unwrap();
    assert_eq!(output, "2,17,length,constructor true\n3 true true true");
}

/// bd-9vouw.249: the other built-in prototypes whose methods are served
/// virtually list their own names too:
/// `Object.getOwnPropertyNames(Map.prototype)` was empty, and
/// `Map.prototype.hasOwnProperty('size')` was false although `'size' in
/// Map.prototype` was true. OWN_NAMES_PROGRAM compares sorted names (the
/// engine lists methods alphabetically, not in Node's creation order) for
/// Map, Set, WeakMap, WeakSet, Promise, RegExp and SharedArrayBuffer, and
/// checks that the accessors stay non-enumerable.
const OWN_NAMES_PROGRAM: &str = r#"const names = (proto) => Object.getOwnPropertyNames(proto).sort().join(',');
console.log(names(Map.prototype));
console.log(names(Set.prototype));
console.log(names(WeakMap.prototype), '|', names(WeakSet.prototype));
console.log(names(Promise.prototype), '|', names(RegExp.prototype));
console.log(Object.keys(Map.prototype).length, Map.prototype.hasOwnProperty('size'), Object.getOwnPropertyNames(Object.create(Map.prototype)).length);
console.log(Map.prototype.propertyIsEnumerable('size'), Object.keys(Set.prototype).length, 'size' in Map.prototype, Object.getOwnPropertyNames(SharedArrayBuffer.prototype).sort().join(','));"#;

/// Node v22.2.0's output for `OWN_NAMES_PROGRAM`.
const OWN_NAMES_NODE_OUTPUT: &str = r#"clear,constructor,delete,entries,forEach,get,has,keys,set,size,values
add,clear,constructor,delete,difference,entries,forEach,has,intersection,isDisjointFrom,isSubsetOf,isSupersetOf,keys,size,symmetricDifference,union,values
constructor,delete,get,has,set | add,constructor,delete,has
catch,constructor,finally,then | compile,constructor,dotAll,exec,flags,global,hasIndices,ignoreCase,multiline,source,sticky,test,toString,unicode,unicodeSets
0 true 0
false 0 true byteLength,constructor,grow,growable,maxByteLength,slice"#;

#[test]
fn other_builtin_prototypes_list_their_own_names_bd_9vouw_249() {
    let output = console_output(OWN_NAMES_PROGRAM).expect("the program runs");
    for (index, (actual, expected)) in output
        .lines()
        .zip(OWN_NAMES_NODE_OUTPUT.lines())
        .enumerate()
    {
        assert_eq!(actual, expected, "line {}", index + 1);
    }
    assert_eq!(
        output.lines().count(),
        OWN_NAMES_NODE_OUTPUT.lines().count()
    );
}

/// bd-9vouw.249 (regression found by the rc-next28 Test262 census): `delete`
/// of a built-in prototype accessor (`Map.prototype.size`,
/// `DataView.prototype.buffer`, `Symbol.prototype.description`) returned
/// true and left it: still an own property to hasOwnProperty (which this
/// bead had just taught to see the accessors), with a descriptor, found by
/// `in`, and still read through a Map. Test262's verifyConfigurable deletes
/// the property and checks hasOwnProperty, so 11 prop-desc tests went red. A
/// redefined accessor that is then deleted is gone too (it came back as the
/// built-in one). DELETE_NODE_OUTPUT is Node v22.2.0's output, captured
/// programmatically.
///
/// No-claim: a DataView's `buffer` and a Symbol's `description` read through
/// an instance still answer after the prototype accessor is deleted (they
/// come from engine-stored own slots, bd-9vouw.150's scope).
const DELETE_PROGRAM: &str = r#"var hop = Function.prototype.call.bind(Object.prototype.hasOwnProperty);
var m = new Map([[1, 2]]);
console.log(m.size, delete Map.prototype.size, hop(Map.prototype, 'size'), Map.prototype.hasOwnProperty('size'), 'size' in Map.prototype, m.size);
console.log(delete DataView.prototype.buffer, hop(DataView.prototype, 'buffer'), Object.getOwnPropertyNames(DataView.prototype).indexOf('buffer'), 'buffer' in DataView.prototype);
console.log(delete Set.prototype.size, Object.getOwnPropertyDescriptor(Set.prototype, 'size'), Reflect.has(Set.prototype, 'size'));
console.log(delete Symbol.prototype.description, hop(Symbol.prototype, 'description'), 'description' in Symbol.prototype);
Object.defineProperty(RegExp.prototype, 'sticky', { get() { return 'mine'; }, configurable: true });
console.log(/a/.sticky, delete RegExp.prototype.sticky, /a/.sticky, hop(RegExp.prototype, 'sticky'), /a/y.flags);
console.log(delete Map.prototype.size, Object.getOwnPropertyNames(Map.prototype).indexOf('size'));"#;

/// Node v22.2.0's output for `DELETE_PROGRAM`.
const DELETE_NODE_OUTPUT: &str = r#"1 true false false false undefined
true false -1 false
true undefined false
true false false
mine true undefined false 
true -1"#;

#[test]
fn deleted_prototype_accessors_are_gone_bd_9vouw_249() {
    let output = console_output(DELETE_PROGRAM).expect("the program runs");
    for (index, (actual, expected)) in output.lines().zip(DELETE_NODE_OUTPUT.lines()).enumerate() {
        assert_eq!(actual, expected, "line {}", index + 1);
    }
    assert_eq!(output.lines().count(), DELETE_NODE_OUTPUT.lines().count());
}

/// bd-9vouw.249 (remaining prototypes): Object.prototype,
/// Error.prototype, the NativeError prototypes and the concrete typed array
/// prototypes answered hasOwnProperty('constructor') (and Object.prototype
/// hasOwnProperty for each method) but `Object.getOwnPropertyNames` left
/// those names out: Object.prototype listed nothing (Node: 12 names). Each
/// concrete typed array prototype also lacked its own BYTES_PER_ELEMENT
/// (ES2020 22.2.6.1; not writable, enumerable or configurable; Test262
/// TypedArrayConstructors/*/prototype/BYTES_PER_ELEMENT.js). PROTO_NAMES_PROGRAM
/// compares sorted names (the engine's virtual methods come in alphabetical
/// order, not Node's creation order), the descriptors, that the property
/// cannot be deleted or assigned, and that for-in, Object.keys and
/// JSON.stringify still see no prototype methods.
///
/// No-claim: Object.prototype's names in creation order (only the sorted
/// set is compared), and its `__proto__`, which is not an own accessor
/// here (bd-9vouw.284), so the program leaves it out of Node's list.
const PROTO_NAMES_PROGRAM: &str = r#"var names = function (proto) { return Object.getOwnPropertyNames(proto).sort().join(','); };
console.log(Object.getOwnPropertyNames(Object.prototype).filter(function (name) { return name !== '__proto__'; }).sort().join());
console.log(names(Error.prototype), '|', names(RangeError.prototype), '|', names(AggregateError.prototype));
console.log(Object.getOwnPropertyNames(Int16Array.prototype).join(), Reflect.ownKeys(BigUint64Array.prototype).join(), names(Float32Array.prototype));
var kinds = [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, Float32Array, Float64Array, BigInt64Array, BigUint64Array];
console.log(kinds.map(function (C) { var d = Object.getOwnPropertyDescriptor(C.prototype, 'BYTES_PER_ELEMENT'); return d.value + (d.writable ? 'w' : '') + (d.enumerable ? 'e' : '') + (d.configurable ? 'c' : ''); }).join());
console.log(Float64Array.prototype.BYTES_PER_ELEMENT, Object.create(Int16Array.prototype).BYTES_PER_ELEMENT, new Uint32Array(1).BYTES_PER_ELEMENT, delete Int32Array.prototype.BYTES_PER_ELEMENT, Int32Array.prototype.BYTES_PER_ELEMENT);
console.log((function () { 'use strict'; try { Int8Array.prototype.BYTES_PER_ELEMENT = 9; return 'no throw'; } catch (e) { return e.constructor.name; } })(), Int8Array.prototype.BYTES_PER_ELEMENT);
var keys = [];
for (var k in { a: 1 }) keys.push(k);
console.log(keys.join(), Object.keys(Object.prototype).length, Object.keys(Error.prototype).length, Object.keys(Uint8Array.prototype).length, JSON.stringify(Object.prototype));
delete Object.prototype.__lookupSetter__;
console.log(Object.getOwnPropertyNames(Object.prototype).indexOf('__lookupSetter__'), Object.prototype.hasOwnProperty('constructor'), Object.getOwnPropertyNames(Object.create(null)).length);"#;

/// Node v22.2.0's output for `PROTO_NAMES_PROGRAM`.
const PROTO_NAMES_NODE_OUTPUT: &str = r#"__defineGetter__,__defineSetter__,__lookupGetter__,__lookupSetter__,constructor,hasOwnProperty,isPrototypeOf,propertyIsEnumerable,toLocaleString,toString,valueOf
constructor,message,name,toString | constructor,message,name | constructor,message,name
constructor,BYTES_PER_ELEMENT constructor,BYTES_PER_ELEMENT BYTES_PER_ELEMENT,constructor
1,1,1,2,2,4,4,4,8,8,8
8 2 4 false 4
TypeError 1
a 0 0 0 {}
-1 true 0"#;

#[test]
fn remaining_builtin_prototypes_list_their_own_names_bd_9vouw_249() {
    let output = console_output(PROTO_NAMES_PROGRAM).expect("the program runs");
    for (index, (actual, expected)) in output
        .lines()
        .zip(PROTO_NAMES_NODE_OUTPUT.lines())
        .enumerate()
    {
        assert_eq!(actual, expected, "line {}", index + 1);
    }
    assert_eq!(
        output.lines().count(),
        PROTO_NAMES_NODE_OUTPUT.lines().count()
    );
}
