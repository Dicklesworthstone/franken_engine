//! bd-9vouw.104: `Buffer` is a first-class constructor value.
//!
//! The global existed only as a lowering rewrite of `Buffer.from(...)` and the
//! other static member calls: `typeof Buffer` was 'undefined', `x instanceof
//! Buffer` threw ReferenceError, and Buffer instances had no prototype, so
//! `buf instanceof Uint8Array` was false and `buf.constructor` was Object.
//! Now `Buffer` is a global constructor whose statics route to the same
//! builtins, `Buffer.prototype` inherits from `Uint8Array.prototype` and
//! serves Buffer's methods ahead of the typed array ones, and every Buffer is
//! linked to it. Expected strings are Node v22.2.0's output for the same
//! programs.
//!
//! No-claim: `class X extends Buffer` is not covered, and the class behind
//! `Buffer[Symbol.species]` is `Buffer` itself (`FastBuffer` in Node). The alias
//! regressions also cover source-eval authority admission (bd-9vouw.166); they
//! do not grant filesystem, network, environment, or process authority.

#![forbid(unsafe_code)]

use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};

fn eval(source: &str) -> String {
    HybridRouter::default()
        .eval(source)
        .unwrap_or_else(|error| panic!("evaluation failed: {error}\nsource: {source}"))
        .value
}

#[test]
fn ordinary_buffer_import_lowers_without_process_authority_bd_h8s4j() {
    use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction};
    use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};

    for specifier in ["buffer", "node:buffer"] {
        let source = format!("const {{ Blob, File }} = require('{specifier}'); [Blob, File];");
        let tree = frankenengine_engine::parser_api_stability::parse_script(&source)
            .expect("parse the ordinary Buffer import");
        // Since 2f9daffaa, ordinary Buffer imports forward to the shared
        // retained factory via `builtin:NativeBufferModule` (which itself uses
        // the private `builtin:OsPlatform` intrinsic without guest process
        // authority).
        let context = LoweringContext::new("buffer-import", "source-metadata", "builtin-only");
        let ir0 = Ir0Module::from_syntax_tree(tree, "buffer-import.cjs");
        let module = lower_ir0_to_ir3(&ir0, &context)
            .expect("the engine-owned File factory must not require guest process authority")
            .ir3;
        assert!(module.instructions.iter().any(|instruction| matches!(
            instruction,
            Ir3Instruction::HostCall { capability, .. }
                if capability.0 == "builtin:NativeBufferModule"
        )));
        assert!(
            !module
                .required_capabilities
                .iter()
                .any(|cap| cap.0.starts_with("env:") || cap.0.contains("process")),
            "ordinary Buffer import must not require guest process or env capabilities: {:?}",
            module.required_capabilities
        );
    }
    assert_eq!(
        eval("const { File } = require('node:buffer'); new File(['ok'], 'a.txt').name;"),
        "a.txt"
    );
}

#[test]
fn buffer_import_does_not_authorize_guest_process_reads_bd_h8s4j() {
    use frankenengine_engine::effect_set::EffectKind;
    use frankenengine_engine::ifc_artifacts::Label;
    use frankenengine_engine::ir_contract::{Ir0Module, Ir1Op};
    use frankenengine_engine::lowering_pipeline::{
        LoweringContext, LoweringPipelineError, lower_ir0_to_ir1, lower_ir0_to_ir3,
    };

    for source in [
        "process.argv;",
        "require('node:buffer'); process.argv;",
        "process.pid;",
        "require('node:buffer'); process.pid;",
        "require('node:buffer'); process.env;",
        "require('node:buffer'); console.log(process.env.SECRET);",
    ] {
        let tree = frankenengine_engine::parser_api_stability::parse_script(source).unwrap();
        let context = LoweringContext::new("guest-process", "source-metadata", "builtin-only");
        let error = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "guest-process.cjs"),
            &context,
        )
        .expect_err("importing Buffer never grants guest process authority");
        if source.contains("process.env.SECRET") {
            // bd-omckp admits a named environment read as an explicit runtime
            // HostCall (`env:read`, SourceFloor(Secret)), not ambient
            // possession of process.env. Its Secret value cannot pass an
            // Internal sink's flow clearance.
            assert!(
                matches!(
                    error,
                    LoweringPipelineError::UnauthorizedFlow {
                        source_label: Label::Secret,
                        sink_clearance: Label::Internal,
                        ..
                    }
                ),
                "{source}: {error:?}"
            );
            continue;
        }
        assert!(
            matches!(
                error,
                LoweringPipelineError::AmbientAuthorityViolation { required_effect, .. }
                    if required_effect == if source.ends_with("process.env;") {
                        EffectKind::EnvRead
                    } else {
                        EffectKind::ProcessShapeRead
                    }
            ),
            "{source}: {error:?}"
        );
    }

    // Positive control for that boundary distinction: deny-all *ambient*
    // lowering still emits a named read's explicit capability-gated operation
    // (including beside `require('node:buffer')`, which never authorizes it).
    for source in [
        "process.env.SECRET;",
        "require('node:buffer'); process.env.SECRET;",
    ] {
        let tree = frankenengine_engine::parser_api_stability::parse_script(source)
            .expect("parse a named environment read");
        let ir0 = Ir0Module::from_syntax_tree(tree, "named-env.cjs");
        let ir1 = lower_ir0_to_ir1(&ir0)
            .expect("named reads use explicit runtime authority")
            .module;
        assert!(ir1.ops.iter().any(|op| matches!(
            op,
            Ir1Op::HostCall { capability, arg_count: 1 } if capability == "env:read"
        )));
        let context = LoweringContext::new("guest-process", "source-metadata", "builtin-only");
        let ir3 = lower_ir0_to_ir3(&ir0, &context)
            .expect("unleaked named env read lowers to explicit env:read capability gate")
            .ir3;
        assert!(
            ir3.required_capabilities
                .iter()
                .any(|cap| cap.0 == "env:read"),
            "{source}: named env read must retain explicit env:read capability requirement"
        );
    }
}

#[test]
fn buffer_import_preserves_local_process_binding_bd_h8s4j() {
    assert_eq!(
        eval(
            "const process = { platform: 'guest-local' }; const { Blob } = require('node:buffer'); [process.platform, new Blob(['ok']).size].join(':');"
        ),
        "guest-local:2"
    );
}

/// `Buffer` is a value: typeof, name, length, poolSize, an alias, and the global object's property.
#[test]
fn buffer_global_value() {
    let source = "const B = Buffer;\n\
         [typeof Buffer, Buffer.name, Buffer.length, Buffer.poolSize, B === Buffer, globalThis.Buffer === Buffer,\n\
          typeof B.from, B.from === Buffer.from].join(' ');";
    assert_eq!(
        eval(source),
        "function Buffer 3 8192 true true function true"
    );
}

/// No direct static builtin call may accidentally grant the capability needed
/// by these aliases. Expected values are independently checked in Node/Bun.
#[test]
fn canonical_builtin_aliases_work_without_a_direct_static_call() {
    for (source, expected) in [
        ("const B = Buffer; B.from('hi').toString('hex');", "6869"),
        ("const O = Object; O.keys({a: 1})[0];", "a"),
        ("const O = Object; O.keys({a: 1}).join();", "a"),
        ("const R = Reflect; R.get({answer: 42}, 'answer');", "42"),
        ("const M = Math; M.abs(-7);", "7"),
        (
            "const G = globalThis; G.Buffer.from('hi').toString('hex');",
            "6869",
        ),
        (
            "function hex(s) { const B = Buffer; return B.from(s).toString('hex'); } hex('hi');",
            "6869",
        ),
    ] {
        assert_eq!(eval(source), expected, "HybridRouter: {source}");
        assert_eq!(
            QuickJsInspiredNativeEngine
                .eval(source)
                .expect("baseline lane")
                .value,
            expected,
            "baseline lane: {source}"
        );
        assert_eq!(
            V8InspiredNativeEngine
                .eval(source)
                .expect("throughput lane")
                .value,
            expected,
            "throughput lane: {source}"
        );
        let prepared = HybridRouter::prepare_eval(source).expect("prepare alias source");
        for _ in 0..2 {
            assert_eq!(
                HybridRouter::default()
                    .eval_prepared(&prepared)
                    .expect("fresh prepared execution")
                    .value,
                expected,
                "prepared execution: {source}"
            );
        }
    }
}

/// A builtin reached through an implicit constructor is outside source eval's
/// canonical-name admission rule. A shadowed name must not grant authority.
#[test]
fn implicit_constructor_does_not_declare_builtin_authority() {
    for source in [
        "({}).constructor.keys({a: 1})[0];",
        "const Object = 0; ({}).constructor.keys({a: 1})[0];",
        "const Object = 0; Object; ({}).constructor.keys({a: 1})[0];",
        "const Buffer = 0; Buffer; ({}).constructor.keys({a: 1})[0];",
        "const Object = 0; function read() { return Object; } read(); ({}).constructor.keys({a: 1})[0];",
        "const Buffer = 0; function read() { return Buffer; } read(); ({}).constructor.keys({a: 1})[0];",
    ] {
        let error = HybridRouter::default()
            .eval(source)
            .expect_err("no canonical builtin global was referenced");
        assert_eq!(
            error.stable_namespace(),
            "eval.capability.denied",
            "{source}"
        );
        assert!(error.to_string().contains("builtin:ObjectKeys"), "{error}");
    }
}

/// Statics read as values keep their behavior, names and lengths.
#[test]
fn buffer_statics_as_values() {
    let source = "const { from, alloc, concat, isBuffer, byteLength, compare } = Buffer;\n\
         [from('ab').toString(), alloc(2, 7).toString('hex'), concat([from('a'), from('b')]).toString(),\n\
          isBuffer(from('x')), isBuffer(new Uint8Array(1)), byteLength('h\\u00e9'), compare(from('a'), from('b')),\n\
          [Buffer.from, Buffer.alloc, Buffer.allocUnsafe, Buffer.byteLength, Buffer.concat, Buffer.compare, Buffer.isBuffer]\n\
            .map(f => f.name + '/' + f.length).join(',')].join(' ');";
    assert_eq!(
        eval(source),
        "ab 0707 ab true false 3 -1 from/3,alloc/3,allocUnsafe/1,byteLength/2,concat/2,compare/2,isBuffer/1"
    );
}

/// The factories that take items, a size or a typed array, with their errors,
/// and the list of all statics. `safe-buffer`, which many packages use, wants
/// `allocUnsafeSlow` or else copies the statics with a `for...in` loop. The
/// expected lines were printed by Node v25.9.0.
#[test]
fn buffer_has_and_lists_every_static_of_node() {
    let source = r#"const tried = (make) => { try { const made = make(); return Buffer.isBuffer(made) ? made.toString('hex') || 'empty' : String(made); }
  catch (error) { return error.name + ' ' + error.code + ' ' + error.message; } };
const words = new Uint16Array([1, 2, 0xffff]);
const copy = {}; for (const name in Buffer) copy[name] = Buffer[name];
const { of, allocUnsafeSlow, copyBytesFrom } = Buffer;
[
  () => Buffer.of(1, 2, 300, -1), () => Buffer.of('7', 'x', { valueOf() { return 9; } }), () => Buffer.of(),
  () => of(5, 6), () => Buffer.of === Uint8Array.of, () => Buffer.of(1n),
  () => Buffer.allocUnsafeSlow(3), () => allocUnsafeSlow(2.9), () => Buffer.allocUnsafe(2, 7).length,
  () => Buffer.alloc(-1), () => Buffer.alloc('3'), () => Buffer.allocUnsafe(), () => Buffer.allocUnsafeSlow(NaN),
  () => Buffer.alloc(2 ** 60),
  () => Buffer.copyBytesFrom(words), () => copyBytesFrom(words, 1), () => Buffer.copyBytesFrom(words, 1, 1),
  () => Buffer.copyBytesFrom(words, 1, 9), () => Buffer.copyBytesFrom(words, 3), () => Buffer.copyBytesFrom(words, 3, -1),
  () => Buffer.copyBytesFrom(words, undefined, 2), () => Buffer.copyBytesFrom(words.subarray(1, 2)),
  () => Buffer.copyBytesFrom([1, 2]), () => Buffer.copyBytesFrom(words, -1), () => Buffer.copyBytesFrom(words, '1'),
  () => Buffer.copyBytesFrom(words, 1, 1.5), () => Buffer.copyBytesFrom(new Uint8Array(0), -1),
  () => { const from = new Uint8Array([1]); const made = Buffer.copyBytesFrom(from); from[0] = 9; return made; },
  () => Object.keys(Buffer), () => Object.keys(copy).length, () => copy.isBuffer(copy.concat([copy.from('a')])),
  () => [of, allocUnsafeSlow, copyBytesFrom].map((f) => f.name + '/' + f.length),
  () => JSON.stringify(Object.getOwnPropertyDescriptor(Buffer, 'poolSize')),
].map(tried).join('\n');"#;
    let expected = r#"01022cff
070009
empty
0506
false
TypeError undefined Cannot convert a BigInt value to a number
000000
0000
2
RangeError ERR_OUT_OF_RANGE The value of "size" is out of range. It must be >= 0 && <= 9007199254740991. Received -1
TypeError ERR_INVALID_ARG_TYPE The "size" argument must be of type number. Received type string ('3')
TypeError ERR_INVALID_ARG_TYPE The "size" argument must be of type number. Received undefined
RangeError ERR_OUT_OF_RANGE The value of "size" is out of range. It must be >= 0 && <= 9007199254740991. Received NaN
RangeError ERR_OUT_OF_RANGE The value of "size" is out of range. It must be >= 0 && <= 9007199254740991. Received 1_152_921_504_606_847_000
01000200ffff
0200ffff
0200
0200ffff
empty
empty
01000200
0200
TypeError ERR_INVALID_ARG_TYPE The "view" argument must be an instance of TypedArray. Received an instance of Array
RangeError ERR_OUT_OF_RANGE The value of "offset" is out of range. It must be >= 0 && <= 9007199254740991. Received -1
TypeError ERR_INVALID_ARG_TYPE The "offset" argument must be of type number. Received type string ('1')
RangeError ERR_OUT_OF_RANGE The value of "length" is out of range. It must be an integer. Received 1.5
empty
01
poolSize,from,copyBytesFrom,of,alloc,allocUnsafe,allocUnsafeSlow,isBuffer,compare,isEncoding,concat,byteLength
12
true
of/0,allocUnsafeSlow/1,copyBytesFrom/3
{"value":8192,"writable":true,"enumerable":true,"configurable":true}"#;
    assert_eq!(eval(source), expected);
}

/// The factories are ordinary functions in Node, so `new` works on them.
/// form-data writes `new Buffer.alloc(0)`. Node v26.15.1 printed the lines.
#[test]
fn buffer_factories_accept_new() {
    let source = r#"const tried = (make) => { try { const made = make(); return Buffer.isBuffer(made) ? made.toString('hex') || 'empty' : String(made); }
  catch (error) { return error.name + ' ' + error.code + ' ' + error.message; } };
const { alloc, from } = Buffer; const list = [1, 2, 3];
[
  () => new Buffer.alloc(0), () => new Buffer.alloc(3, 7), () => new alloc(2), () => new Buffer.allocUnsafe(4).length,
  () => new Buffer.allocUnsafeSlow(1).length, () => new Buffer.from('hi'), () => new from(list), () => new Buffer.from('aGk=', 'base64'),
  () => new Buffer.concat([Buffer.from('a'), Buffer.from('b')]), () => new Buffer.copyBytesFrom(new Uint8Array(list), 1),
  () => new Buffer.from('x') instanceof Buffer, () => new Buffer.alloc,
  () => new Buffer.from(5), () => new Buffer.alloc(-1),
].map(tried).join('\n');"#;
    let expected = r#"empty
070707
0000
4
1
6869
010203
6869
6162
0203
true
TypeError ERR_INVALID_ARG_TYPE The "size" argument must be of type number. Received undefined
TypeError ERR_INVALID_ARG_TYPE The first argument must be of type string or an instance of Buffer, ArrayBuffer, or Array or an Array-like Object. Received type number (5)
RangeError ERR_OUT_OF_RANGE The value of "size" is out of range. It must be >= 0 && <= 9007199254740991. Received -1"#;
    assert_eq!(eval(source), expected);
}

/// What `Buffer.from` cannot take is named as Node v26.15.1 names it.
#[test]
fn buffer_from_names_what_it_cannot_take() {
    let source = r#"class Point {}
[5, 5n, true, null, undefined, Symbol('s'), function named() {}, {}, Object.create(null), new Map(), new Point()]
  .map((value) => { try { return Buffer.from(value); } catch (error) { return error.code + ' ' + error.message; } })
  .join('\n');"#;
    let expected = [
        "type number (5)",
        "type bigint (5n)",
        "type boolean (true)",
        "null",
        "undefined",
        "type symbol (Symbol(s))",
        "function named",
        "an instance of Object",
        "[Object: null prototype] {}",
        "an instance of Map",
        "an instance of Point",
    ]
    .map(|received| {
        format!(
            "ERR_INVALID_ARG_TYPE The first argument must be of type string or an instance of \
             Buffer, ArrayBuffer, or Array or an Array-like Object. Received {received}"
        )
    });
    assert_eq!(eval(source), expected.join("\n"));
}

/// Instances inherit from Buffer.prototype, which inherits from Uint8Array.prototype.
#[test]
fn buffer_instances_link_to_buffer_prototype() {
    let source = "const b = Buffer.from('hi');\n\
         [b instanceof Buffer, b instanceof Uint8Array, Object.getPrototypeOf(b) === Buffer.prototype,\n\
          Object.getPrototypeOf(Buffer.prototype) === Uint8Array.prototype, b.constructor === Buffer, b.constructor.name,\n\
          b.buffer instanceof ArrayBuffer, new Uint8Array(2) instanceof Buffer, Buffer.alloc(1) instanceof Buffer,\n\
          b.subarray(1) instanceof Buffer, b.slice(0, 1) instanceof Uint8Array].join(' ');";
    assert_eq!(
        eval(source),
        "true true true true true Buffer true false true true true"
    );
}

#[test]
fn buffer_slice_observes_subarray_before_coercion_and_keeps_shared_bytes() {
    let source = r#"
const p = Buffer.prototype;
const b = Buffer.from("abcde");
const seen = [p.slice.name, p.subarray.name, p.slice === p.subarray,
              p.slice.length, p.subarray.length];
const bound = { valueOf() { seen.push("coerced"); return 1; } };
const receiver = { get subarray() {
  seen.push("get");
  return function(start, end) {
    seen.push(this === receiver, arguments.length, typeof start, typeof end);
    return 17;
  };
}};
seen.push(p.slice.call(receiver));
b.subarray = function(left, right) {
  seen.push(this === b, arguments.length, left === bound, right === undefined);
  return this;
};
seen.push(b.slice(bound, undefined, "extra") === b);
delete b.subarray;
const part = b.slice(bound, -1);
part[0] = 90;
b[2] = 70;
seen.push(Buffer.isBuffer(part), String(part), String(b));
seen.join("|");
"#;
    assert_eq!(
        eval(source),
        "slice|subarray|false|2|2|get|true|2|undefined|undefined|17|true|2|true|true|true|coerced|true|ZFd|aZFde"
    );
}

#[test]
fn buffer_slice_rechecks_the_prototype_and_propagates_getter_failures() {
    let source = r#"
const b = Buffer.from('abc');
const p = Buffer.prototype;
const sub = p.subarray;
const seen = [];
const bound = { valueOf() { seen.push("coerce"); return 1; } };
const read = () => b.slice(bound);
seen.push(String(read()));
p.subarray = function (a, z) {
  seen.push(this === b, a === bound, arguments.length, z === undefined);
  return "custom";
};
seen.push(read());
p.subarray = 1;
try { read(); } catch (e) { seen.push(e.name); }
const stop = new Error("getter");
Object.defineProperty(b, "subarray", { configurable: true, get() { throw stop; } });
try { read(); } catch (e) { seen.push(e === stop); }
delete b.subarray;
p.subarray = sub;
seen.push(String(read()));
seen.join("|");
"#;
    assert_eq!(
        eval(source),
        "coerce|bc|true|true|2|true|custom|TypeError|true|coerce|bc"
    );
}

#[test]
fn buffer_subarray_reads_the_target_length_and_then_the_live_storage() {
    use frankenengine_engine::runtime_config::NodeBuiltinTarget;
    let source = r#"
const bytes = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
const view = new Uint16Array(bytes.buffer, 2, 3);
const seen = [];
const sub = Buffer.prototype.subarray;
const start = { valueOf() { seen.push("s"); return 1; } };
const end = { valueOf() { seen.push("e"); return -1; } };
const shared = sub.call(view, 1, 3);
shared[0] = 44;
seen.push(Buffer.isBuffer(shared), shared.length, shared.byteOffset, bytes[3]);
const borrowed = Buffer.prototype.slice.call(bytes, 2, 4);
seen.push(Buffer.isBuffer(borrowed), borrowed.length, borrowed[1]);
const receiver = {
  get length() { seen.push("L"); return 3; },
  get buffer() { seen.push("B"); return bytes.buffer; },
  get byteOffset() { seen.push("O"); return 1; }
};
try {
  const part = sub.call(receiver, start, end);
  seen.push(part.length, part[0], part.byteOffset);
} catch (e) { seen.push(e.name); }
for (const k of ["length", "buffer", "byteOffset"]) {
  Object.defineProperty(view, k, {configurable: true, get() { return receiver[k]; }});
}
const part = sub.call(view, start, end);
seen.push(part.length, part[0], part.byteOffset);
seen.join("|");
"#;
    for (target, expected) in [
        (
            NodeBuiltinTarget::Node22,
            "true|2|3|44|false|2|44|L|s|e|B|O|1|3|2|L|s|e|B|O|1|3|2",
        ),
        (
            NodeBuiltinTarget::Node24,
            "true|2|3|44|false|2|44|TypeError|s|e|B|O|1|3|2",
        ),
        (
            NodeBuiltinTarget::Node26,
            "true|2|3|44|false|2|44|TypeError|s|e|B|O|1|3|2",
        ),
    ] {
        let value = HybridRouter::with_node_builtins(target)
            .eval(source)
            .unwrap()
            .value;
        assert_eq!(value, expected, "{target:?}");
    }
}

#[test]
fn borrowed_buffer_subarray_defers_each_visible_length_conversion() {
    use frankenengine_engine::runtime_config::NodeBuiltinTarget;
    let source = r#"
const bytes = Uint8Array.from([1, 2, 3, 4, 5, 6, 7, 8]);
const view = new DataView(bytes.buffer, 2, 4);
const sub = Buffer.prototype.subarray;
const seen = [];
function probe(receiver, left, right) {
  try {
    const part = sub.call(receiver, left, right);
    seen.push(part.byteOffset + ":" + part.length);
  } catch (e) { seen.push(e.name); }
}
probe(view, 1, -1);
probe(view, 0, undefined);
const length = { [Symbol.toPrimitive](hint) { seen.push(hint); return 4; } };
const receiver = {
  get length() { seen.push("L"); return length; },
  get buffer() { seen.push("B"); return bytes.buffer; },
  get byteOffset() { seen.push("O"); return 1; }
};
const bound = { valueOf() { seen.push("s"); return 1; } };
probe(receiver, bound, -1);
probe(receiver, 9, 0);
probe(receiver, 0, 0);
probe(receiver, 0);
probe({ length: "4", buffer: bytes.buffer, byteOffset: 1 }, -1, 3);
probe({ length: 1.5, buffer: bytes.buffer, byteOffset: 2 }, -1, 3);
probe({ length: 3n, buffer: bytes.buffer, byteOffset: 2 }, 1, 2);
probe({ length: Symbol("len"), buffer: bytes.buffer, byteOffset: 2 }, 0, 0);
seen.join("|");
"#;
    let observed = |target| {
        HybridRouter::with_node_builtins(target)
            .eval(source)
            .unwrap()
            .value
    };
    assert_eq!(
        observed(NodeBuiltinTarget::Node22),
        "0:0|2:0|L|s|number|default|B|O|2:2|L|number|number|B|O|default|5:0|\
         L|B|O|1:0|L|number|number|B|O|1:4|1:3|2:1|3:1|2:0"
    );
    for target in [NodeBuiltinTarget::Node24, NodeBuiltinTarget::Node26] {
        assert_eq!(observed(target), ["TypeError"; 10].join("|"), "{target:?}");
    }
}

#[test]
fn buffer_subarray_uses_the_copying_constructor_for_replacement_sources() {
    let source = r#"
const rows = [];
const sub = Buffer.prototype.subarray;
for (const value of [
  undefined, null, 2, "2", false, {}, [5, 6, 259], Uint16Array.from([513, 255]),
  {length: 2, 0: 19, 1: 20}, new Set([8, 10]), 1n, Symbol("x"), -1
]) {
  const x = Buffer.from("12345");
  Object.defineProperty(x, "buffer", {get: () => value});
  try {
    const y = sub.call(x, 1, 2);
    rows.push(Buffer.isBuffer(y)+":"+String(y.length)+":"+y.toString("hex"));
  } catch(e) { rows.push(e.name); }
}
rows.join("|");
"#;
    assert_eq!(
        eval(source),
        "true:0:|true:0:|true:2:0000|true:2:0000|true:0:|true:0:|true:3:050603|\
         true:2:01ff|true:2:1314|true:2:080a|TypeError|TypeError|RangeError"
    );
}

#[test]
fn buffer_slice_converts_offset_before_selecting_the_replacement_source() {
    let source = r#"
const receiver = Buffer.from([8, 9]);
const seen = [];
const sub = Buffer.prototype.subarray;
const typed = Uint16Array.from([513, 255]);
Object.defineProperty(typed, "length", {get() { throw new Error("length"); }});
typed[Symbol.iterator] = function() { throw new Error("iterator"); };
let source = typed;
Object.defineProperty(receiver, "buffer", {get() { seen.push("backing"); return source; }});
Object.defineProperty(receiver, "byteOffset", {get() {
  seen.push("offset");
  return {valueOf() { seen.push("value"); return 0; }};
}});
const copied = sub.call(receiver, 1, 2);
copied[0] = 77;
seen.push(typed[0], copied[1], Buffer.isBuffer(copied));
source = {
  get [Symbol.iterator]() { seen.push("method"); return null; },
  get length() { seen.push("length"); return 2; },
  get 0() { seen.push("zero"); return { valueOf() { seen.push("convert"); return 264; } }; },
  get 1() { seen.push("one"); return 7; }
};
const copy = receiver.slice(0, 0);
seen.push(Buffer.isBuffer(copy), copy.toString("hex"));
source = { get [Symbol.iterator]() { throw new Error("abrupt"); }};
try { sub.call(receiver); } catch (e) { seen.push(e.message); }
seen.join("|");
"#;
    assert_eq!(
        eval(source),
        "backing|offset|value|513|255|true|backing|offset|value|method|length|zero|convert|one|\
         true|0807|backing|offset|value|abrupt"
    );
}

#[test]
fn typed_array_own_overrides_survive_resize_and_reveal_the_actual_prototype_on_delete() {
    let source = r#"
const ab = new ArrayBuffer(16, { maxByteLength:32 });
const v = new Uint16Array(ab,4,4);
const src = Object.getPrototypeOf(Uint16Array.prototype);
const names = ['length','byteLength','byteOffset','buffer','BYTES_PER_ELEMENT'];
const read = k => { const val = v[k]; return val === ab ? 'backing' : val; };
const slot = k => Object.getOwnPropertyDescriptor(src,k).get.call(v);
const seen = [names.map(read).join(','), Object.keys(v).join(',')];
for (let i=0; i<names.length; ++i) {
    Object.defineProperty(v,names[i],{value:90+i,writable:true,configurable:true,enumerable:true});
    v[names[i]] += 20;
}
seen.push(names.map(read).join(','), Object.keys(v).join(','),slot('length'),slot('buffer')===ab);
ab.resize(6);
seen.push(names.map(read).join(','),slot('length'),slot('byteOffset'));
ab.resize(20);
seen.push(names.map(read).join(','),slot('length'),slot('byteOffset'));
for (const k of names) delete v[k];
seen.push(names.map(read).join(','),Object.keys(v).join(','));
const inherit = Object.create(Uint16Array.prototype);
Object.defineProperty(inherit,'length',{ get() { return this === v ? 31 : 9; }});
Object.setPrototypeOf(v,inherit);
seen.push(v.length,slot('length'),Reflect.get(v,'length',{}));
Object.setPrototypeOf(v,null);
seen.push(typeof v.length,'length' in v,typeof v.BYTES_PER_ELEMENT);
seen.join('|');
"#;
    assert_eq!(
        eval(source),
        "4,8,4,backing,2|0,1,2,3|110,111,112,113,114|0,1,2,3,length,byteLength,byteOffset,buffer,BYTES_PER_ELEMENT|\
         4|true|110,111,112,113,114|0|0|110,111,112,113,114|4|4|4,8,4,backing,2|0,1,2,3|31|4|9|undefined|false|undefined"
    );
}

#[test]
fn buffer_slices_track_resize_and_recheck_bounds_after_coercion() {
    let source = r#"
const a = new ArrayBuffer(8, { maxByteLength: 16 });
const b = Buffer.from(a, 1, 6);
const tail = b.slice(2, 5);
tail[0] = 102; tail[2] = 89;
const seen = [tail.length, tail[0], tail[2], b[2]];
a.resize(4);
seen.push(b.length, tail.length, tail.byteOffset, typeof tail[0]);
a.resize(8);
seen.push(b.length, tail.length, tail.byteOffset, tail[0], tail[2]);
const bound = { valueOf() { a.resize(2); return 1; } };
try { seen.push(b.subarray(bound, 4).length); } catch (e) { seen.push(e.name); }
seen.join("|");
"#;
    assert_eq!(
        eval(source),
        "3|102|89|102|0|0|0|undefined|6|3|3|102|0|RangeError"
    );
}

/// Buffer's own methods shadow %TypedArray.prototype%'s, and the inherited ones still work.
#[test]
fn buffer_buffer_methods_win() {
    let source = "const b = Buffer.from('hi');\n\
         [b.toString(), String(b), b.subarray(1).toString(), b.slice(0, 1).toString(), JSON.stringify(b),\n\
          b.toString === Buffer.prototype.toString, typeof Buffer.prototype.readUInt8, typeof Buffer.prototype.map,\n\
          b.includes(105), b.indexOf('i'), Array.from(b.map(x => x + 1)).join(), b.reduce((a, x) => a + x, 0),\n\
          require('util').inspect(b), Object.prototype.toString.call(b)].join(' ');";
    assert_eq!(
        eval(source),
        "hi hi i h {\"type\":\"Buffer\",\"data\":[104,105]} true function function true 1 105,106 209 <Buffer 68 69> [object Uint8Array]"
    );
}

#[test]
fn buffer_prototype_lookup_keeps_typed_array_methods_at_their_owner() {
    let source = r#"
const b = Buffer.from('hi');
const p = Buffer.prototype;
const alias = Object.create(p);
const typed = Object.getPrototypeOf(Uint8Array.prototype);
const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
const read = () => [
  own(p, "map"), Object.getOwnPropertyDescriptor(p, "map") === undefined,
  "map" in alias, typeof alias.map, "map" in b, typeof b.map,
  own(p, "readUInt8"), typeof b.readUInt8
].join(":");
const initial = read();
Object.defineProperty(Uint8Array.prototype, "map", {value: 13, configurable: true});
const shadow = [alias.map, b.map].join(":");
delete Uint8Array.prototype.map;
const removed = delete typed.map;
const inherited = read();
const direct = delete p.readUInt8;
const after = read();
[initial, shadow, removed, inherited, direct, after].join("|");
"#;
    assert_eq!(
        eval(source),
        "false:true:true:function:true:function:true:function|13:13|true|\
         false:true:false:undefined:false:undefined:true:function|true|\
         false:true:false:undefined:false:undefined:false:undefined"
    );
}

/// The is-buffer package's duck check and instanceof without a typeof guard.
#[test]
fn buffer_is_buffer_package_check() {
    let source = "function isBuffer(obj) {\n\
           return obj != null && obj.constructor != null && typeof obj.constructor.isBuffer === 'function' && obj.constructor.isBuffer(obj);\n\
         }\n\
         function bytes(x) { if (x instanceof Buffer) return 'buffer'; if (x instanceof Uint8Array) return 'u8'; return typeof x; }\n\
         [isBuffer(Buffer.from('a')), isBuffer(new Uint8Array(1)), isBuffer({}), isBuffer(null),\n\
          bytes(Buffer.from('a')), bytes(new Uint8Array(1)), bytes('s')].join(' ');";
    assert_eq!(eval(source), "true false false false buffer u8 string");
}

/// The deprecated Buffer(arg) and new Buffer(arg) forms.
#[test]
fn buffer_call_and_construct() {
    let source = "[new Buffer('ab').toString(), Buffer('cd').toString(), new Buffer(3).length, Buffer(2).toString('hex'),\n\
          new Buffer([1, 2]) instanceof Buffer].join(' ');";
    assert_eq!(eval(source), "ab cd 3 0000 true");
}

/// `ws` makes a view of each frame with `new Buffer[Symbol.species](bytes,
/// offset, length)`; the property was missing, and so was Buffer's parent
/// `Uint8Array` (bd-rzohg). The expected line is Node 26.15.1's.
#[test]
fn buffer_species_and_parent() {
    let source = r#"const Bytes = Buffer[Symbol.species];
const frame = Buffer.from('hello');
const part = new Bytes(frame.buffer, frame.byteOffset + 1, 3);
part[0] = 69;
const own = Object.getOwnPropertyDescriptor(Buffer, Symbol.species);
[
  part.toString(), frame.toString(), Buffer.isBuffer(part), part instanceof Buffer, part.constructor === Buffer,
  new Bytes(3).toString('hex'), new Bytes([1, 300]).toString('hex'), Bytes === Buffer[Symbol.species],
  typeof own.get, own.set, own.enumerable, own.configurable,
  Object.getPrototypeOf(Buffer) === Uint8Array, 'BYTES_PER_ELEMENT' in Buffer, Buffer.BYTES_PER_ELEMENT,
  Object.hasOwn(Buffer, 'BYTES_PER_ELEMENT'), Buffer.of === Uint8Array.of, Uint8Array.isPrototypeOf(Buffer),
  Buffer.isBuffer(frame.map((x) => x)), Buffer.isBuffer(frame.filter(() => true)),
  Buffer.isBuffer(Uint8Array.prototype.slice.call(frame, 1)), Uint8Array.prototype.slice.call(frame, 1).toString(),
].join(' ');"#;
    assert_eq!(
        eval(source),
        "Ell hEllo true true true 000000 012c true function  false true true true 1 false false true true true true Ello"
    );
}
