//! Public execution of binary16 programs under each supported Node profile.
#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;
use frankenengine_engine::runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};

fn modern(source: &str, expected: &[&str]) {
    for profile in [Node24, Node26] {
        let mut router = HybridRouter::with_node_builtins(profile);
        let output = router
            .eval(source)
            .map_err(|error| format!("{profile:?} {error}\n{source}"))
            .unwrap();
        let lines: Vec<_> = output
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(lines, expected, "{profile:?}\n{source}");
    }
}

#[test]
fn constructors_and_methods_belong_to_the_selected_realm() {
    const PROBE: &str = r#"
console.log(typeof Float16Array,typeof Math.f16round,typeof DataView.prototype.getFloat16,typeof DataView.prototype.setFloat16);
console.log("Float16Array" in globalThis, "f16round" in Math, "getFloat16" in DataView.prototype);
if(typeof Float16Array==="function"){
 const d=Object.getOwnPropertyDescriptor(Float16Array,"BYTES_PER_ELEMENT");
 console.log(d.value,d.writable,d.enumerable,d.configurable);
}
"#;
    let prepared = HybridRouter::prepare_eval(PROBE).unwrap();
    for target in [Node22, Node24, Node26, Node22] {
        let out = HybridRouter::with_node_builtins(target)
            .eval_prepared(&prepared)
            .unwrap();
        let lines: Vec<_> = out
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        if target == Node22 {
            assert_eq!(
                lines,
                [
                    "undefined undefined undefined undefined",
                    "false false false"
                ]
            );
        } else {
            assert_eq!(
                lines,
                [
                    "function function function function",
                    "true true true",
                    "2 false false false"
                ]
            );
        }
    }
}

#[test]
fn math_rounds_once_preserves_signed_zero_and_converts_only_the_first_argument() {
    modern(
        r#"
const f=Math.f16round;
const vals=[0,-0,NaN,Infinity,-Infinity,65504,65519,65520,-65520,2**-25,2**-25+2**-54,1+2**-11,1+2**-11+2**-52,1+3*2**-11];
console.log(vals.map(x=>Object.is(f(x),-0)?"-0":String(f(x))).join(","));
const d=Object.getOwnPropertyDescriptor(Math,"f16round");
console.log(f.name,f.length,d.writable,d.enumerable,d.configurable,"prototype" in f);
console.log(f(),f(null),f(false),f(" 0x10 "),f(3.2,2n));
for (const x of [1n,Symbol(),{valueOf(){throw 42;}}]) {try { f(x); }catch(e){ console.log(e===42?42:e.name);}}
"#,
        &[
            "0,-0,NaN,Infinity,-Infinity,65504,65504,Infinity,-Infinity,0,5.960464477539063e-8,1,1.0009765625,1.001953125",
            "f16round 1 true false true false",
            "NaN 0 0 16 3.19921875",
            "TypeError",
            "TypeError",
            "42",
        ],
    );
}

#[test]
fn data_view_observes_endianness_bounds_and_conversion_order() {
    modern(
        r#"
const buf=new ArrayBuffer(16),d=new DataView(buf,3,8);
const log=[];
d.setFloat16({valueOf(){log.push("i");return 1;}},{valueOf(){log.push("v"); return -1.5;}},true);
console.log(log.join(""),d.getFloat16(1,true),d.getUint16(1,true),Array.from(new Uint8Array(buf)).join());
d.setFloat16(6,1+2**-11+2**-52);
console.log(d.getUint16(6),d.getFloat16(6),d.getUint16(6,true));
try{d.setFloat16(7,{valueOf(){log.push("b");return 1;}});}catch(e){console.log(e.name,log.join(""));}
try{d.getFloat16.call(new Uint8Array(),{valueOf(){log.push("bad");return 0;}});}catch(e){console.log(e.name,log.join(""));}
console.log(d.getFloat16.name,d.getFloat16.length,d.setFloat16.name,d.setFloat16.length);
console.log(delete DataView.prototype.setFloat16, typeof d.setFloat16);
"#,
        &[
            "iv -1.5 48640 0,0,0,0,0,190,0,0,0,0,0,0,0,0,0,0",
            "15361 1.0009765625 316",
            "RangeError ivb",
            "TypeError ivb",
            "getFloat16 1 setFloat16 2",
            "true undefined",
        ],
    );
}

#[test]
fn typed_array_methods_preserve_identity_element_width_and_species() {
    modern(
        r#"
const F=Float16Array,a=new F([-0,NaN,1.5,65520,65519,-1,1+2**-11+2**-52]);
console.log(F.name,F.length,F.BYTES_PER_ELEMENT,F.prototype.BYTES_PER_ELEMENT,a.byteLength,a.byteOffset);
console.log(a instanceof F, a.constructor===F,ArrayBuffer.isView(a),Object.prototype.toString.call(a));
console.log(Array.from(a).join(),Object.is(a[0],-0), Number.isNaN(a[1]));
console.log(Array.from(new Uint16Array(a.buffer)).slice(2).join());
console.log(F.of(3,1,2).toSorted().join(), F.from([1,2],x=>x/2).join());
const b=a.slice(2,5);a[2]=0; console.log(b.join(),b.constructor===F);
console.log(new Uint16Array([0x3c00]).buffer.byteLength,new F(new Uint16Array([0x3c00]).buffer)[0]);
try{F(2);}catch(e){console.log(e.name);}
try{a.set(new BigInt64Array(1));}catch(e){console.log(e.name);}
"#,
        &[
            "Float16Array 3 2 2 14 0",
            "true true true [object Float16Array]",
            "0,NaN,1.5,Infinity,65504,-1,1.0009765625 true true",
            "15872,31744,31743,48128,15361",
            "1,2,3 0.5,1",
            "1.5,Infinity,65504 true",
            "2 1",
            "TypeError",
            "TypeError",
        ],
    );
    modern(
        r#"
class H extends Float16Array {}
const h=new H([1,2,3]); const g=h.map(x=>x+1);
console.log(h instanceof H, h instanceof Float16Array, h.constructor===H, h[0]);
console.log(g instanceof H, g.constructor===H, g.join(","));
const alias=h.subarray(1);alias[0]=-0;
console.log(alias instanceof H,alias.byteOffset,Object.is(h[1],-0));
const prev=Float16Array;
globalThis.Float16Array=function Shadowed() {this.ok=17;};
console.log(new Float16Array().ok, prev===globalThis.Float16Array,typeof Float16Array);
console.log(delete globalThis.Float16Array,typeof Float16Array);
"#,
        &[
            "true true true 1",
            "true true 2,3,4",
            "true 2 true",
            "17 false function",
            "true undefined",
        ],
    );
}

#[test]
fn copies_keep_nan_payloads_and_conversion_uses_the_original_double() {
    modern(
        r#"
const bits=new Uint16Array([0x8000,0x7e02,0x7fff,0xfc00,0x3c00]);
const x=new Float16Array(bits.buffer), y=x.slice();
const o=new Uint16Array(y.buffer);
console.log(o.join(),Object.is(y[0],-0),Number.isNaN(y[1]));
const z=new Float16Array(x.length+1);z.set(x,1);
console.log(new Uint16Array(z.buffer).join());
const s=x.toSorted(); console.log(s.join(),Object.is(s[1],-0));
const c=new Float16Array(new Float64Array([2**-25+2**-55,1+2**-11+2**-52]));
console.log(new Uint16Array(c.buffer).join());
"#,
        &[
            "32768,32258,32767,64512,15360 true true",
            "0,32768,32258,32767,64512,15360",
            "-Infinity,0,1,NaN,NaN true",
            "1,15361",
        ],
    );
}

#[test]
fn fixed_and_tracking_views_survive_shrink_regrowth_and_detachment() {
    modern(
        r#"
const b=new ArrayBuffer(8,{maxByteLength:32}),a=new Float16Array(b,2),f=new Float16Array(b,4,2),d=new DataView(b,2);
a[0]=-2; a[1]=7;
b.resize(5);
console.log(a.length,f.length,a[0],d.getFloat16(0,true));
try{d.setFloat16(1,{valueOf(){b.resize(4);return 1;}});}catch(e){console.log(e.name);}
b.resize(10);
console.log(a.length,f.length,f[0],f[1]);
d.setFloat16(2,0.5,true);
console.log(f[0],a[1]);
try{d.setFloat16(0,{valueOf(){b.transfer();return 5;}});}catch(e){console.log(e.name,a.length,f.length);}
"#,
        &[
            "1 0 -2 -2",
            "RangeError",
            "4 2 0 0",
            "0.5 0.5",
            "TypeError 0 0",
        ],
    );
}

#[test]
fn atomics_require_integer_elements_before_coercing_the_index() {
    modern(
        r#"
        const a = new Float16Array(new SharedArrayBuffer(8));
        let calls = 0;
        const index = {valueOf(){ calls++; return 0; }};
        for (const op of ["load","store","exchange","add","wait","notify"]) {
            try { Atomics[op](a,index,1,0); } catch(e) { console.log(op,e.name); }
        }
        console.log(calls,a.join());
    "#,
        &[
            "load TypeError",
            "store TypeError",
            "exchange TypeError",
            "add TypeError",
            "wait TypeError",
            "notify TypeError",
            "0 0,0,0,0",
        ],
    );
}

#[test]
fn util_types_namespace_observes_the_target_at_execution() {
    let prepared = HybridRouter::prepare_eval_with_goal(
        r#"import one,* as ns from "node:util/types";
import * as other from "util/types";import {isDate} from "util/types";
console.log(typeof ns.isFloat16Array,"isFloat16Array" in ns, typeof ns.default.isFloat16Array);
console.log(one===ns.default,ns===other,ns!==one,ns.isDate===isDate,one.isDate===isDate);
console.log(Object.getPrototypeOf(ns)===null,Object.isExtensible(ns),Object.prototype.toString.call(ns),Reflect.set(ns,"isDate",0),typeof ns.isDate);"#,
        frankenengine_engine::ast::ParseGoal::Module,
    )
    .unwrap();
    for (profile, expected) in [
        (Node22, "undefined false undefined"),
        (Node24, "function true function"),
        (Node26, "function true function"),
        (Node22, "undefined false undefined"),
    ] {
        let output = HybridRouter::with_node_builtins(profile)
            .eval_prepared(&prepared)
            .unwrap();
        assert_eq!(output.console_output.len(), 3);
        assert_eq!(output.console_output[0].message, expected, "{profile:?}");
        assert_eq!(output.console_output[1].message, "true true true true true");
        assert_eq!(
            output.console_output[2].message,
            "true false [object Module] false function"
        );
    }
}

#[test]
fn node_binary_consumers_recognize_the_element_type() {
    modern(
        r#"
const types=require("node:util").types;
console.log(typeof types.isFloat16Array);
if(typeof Float16Array==="function"){
 const a=new Float16Array(2);
 console.log(types.isFloat16Array(a), types.isFloat16Array(new Float32Array(2)), types.isTypedArray(a),types.isArrayBufferView(a));
}
"#,
        &["function", "true false true true"],
    );
    modern(
        r#"
const assert=require("node:assert");
const a=new Float16Array([0.5,-0]),b=new Float16Array([0.5,0]);
assert.deepEqual(a,b);
let n=0;
try{assert.deepStrictEqual(a,b);}catch(e){if(e.name==="AssertionError") n++;}
try{assert.deepEqual(a,new Float16Array([2,0]));}catch(e){if(e.name==="AssertionError") n++;}
console.log("checked",n);
"#,
        &["checked 2"],
    );
    modern(
        r#"
const {ReadableStream}=require("node:stream/web");
const stream=new ReadableStream({type:"bytes",start(c){c.enqueue(new Uint8Array([0,60,0,192]));c.close();}});
stream.getReader({mode:"byob"}).read(new Float16Array(2)).then(r=>console.log(r.done,r.value.constructor.name,r.value.length,r.value.join(",")),e=>console.log(e.name));
"#,
        &["false Float16Array 2 1,-2"],
    );
}
