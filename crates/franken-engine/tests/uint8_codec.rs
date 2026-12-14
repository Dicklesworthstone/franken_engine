//! Public execution of the Node 26 byte codecs through the ordinary router.
#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;
use frankenengine_engine::runtime_config::NodeBuiltinTarget;

#[test]
fn buffer_estimates_use_code_units_and_decoding_uses_the_selected_target() {
    let source = r#"
const d=Buffer.alloc(10,255);
for (const [s,k] of [["c1\u0141f","hex"],["A\u0141==","base64"],["Yx==","base64url"],["a\u0131c","hex"],["YWJjZA","base64"],["YQĽĽQQ","base64"],["\ud841F","hex"],["Zm9","base64"],["ff💎ee","base64"],["A=","base64"],["A\u013d","base64"]]) {
 const b=Buffer.from(s,k);
 const n=d.write(s,1,6,k);
 console.log(k,b.toString("hex"),b.length,Buffer.byteLength(s,k),n,d.toString("hex"));
}
"#;
    for target in [
        NodeBuiltinTarget::Node22,
        NodeBuiltinTarget::Node24,
        NodeBuiltinTarget::Node26,
    ] {
        let mut router = HybridRouter::with_node_builtins(target);
        let out = router.eval(source).expect("Buffer.from and write");
        let lines: Vec<_> = out
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        let expected = if target == NodeBuiltinTarget::Node26 {
            [
                "hex c1 1 2 1 ffc1ffffffffffffffff",
                "base64  0 1 0 ffc1ffffffffffffffff",
                "base64url 63 1 1 1 ff63ffffffffffffffff",
                "hex  0 1 0 ff63ffffffffffffffff",
                "base64 61626364 4 4 4 ff61626364ffffffffff",
                "base64 610410 3 4 3 ff61041064ffffffffff",
                "hex  0 1 0 ff61041064ffffffffff",
                "base64 666f 2 2 2 ff666f1064ffffffffff",
                "base64 7df79e 3 4 3 ff7df79e64ffffffffff",
                "base64  0 0 0 ff7df79e64ffffffffff",
                "base64  0 1 0 ff7df79e64ffffffffff",
            ]
        } else {
            [
                "hex c1af 2 2 2 ffc1afffffffffffffff",
                "base64 00 1 1 1 ff00afffffffffffffff",
                "base64url 63 1 1 1 ff63afffffffffffffff",
                "hex a1 1 1 1 ffa1afffffffffffffff",
                "base64 61626364 4 4 4 ff61626364ffffffffff",
                "base64 61 1 4 1 ff61626364ffffffffff",
                "hex af 1 1 1 ffaf626364ffffffffff",
                "base64 666f 2 2 2 ff666f6364ffffffffff",
                "base64 7d 1 4 1 ff7d6f6364ffffffffff",
                "base64  0 0 0 ff7d6f6364ffffffffff",
                "base64  0 1 0 ff7d6f6364ffffffffff",
            ]
        };
        assert_eq!(lines, expected, "{target:?}");
    }
}

#[test]
fn buffer_ignores_non_alphabet_bytes_and_reads_complete_bytes_from_incomplete_chunks() {
    check(
        r#"
for(const k of ["base64","base64url","hex"]){
  const cases=["Zh==","Zh","Zm9","Zm9=","0000A","A===","A=","abcde","Xw","AA-A_/", "YWJjZA","YQ=?=aA", "A","AQID Zg==\n ","abc!", "?", "===", "Ab/c_+-d"];
  const h=cases.map(s=>Buffer.from(s,k).toString("hex")).join("|");
  const l=cases.map(s=>Buffer.byteLength(s,k)).join(",");
  console.log(k,h,l);
}
"#,
        &[
            "base64 66|66|666f|666f|d34d34|||69b71d|5f|000f80ff|61626364|61||01020366|69b7|||01bfdcffef9d 1,1,2,2,3,1,0,3,1,4,4,5,0,8,3,0,0,6",
            "base64url 66|66|666f|666f|d34d34|||69b71d|5f|000f80ff|61626364|61||01020366|69b7|||01bfdcffef9d 1,1,2,2,3,1,0,3,1,4,4,5,0,8,3,0,0,6",
            "hex ||||0000|||abcd||aa|||||ab|||ab 2,1,1,2,2,2,1,2,1,3,3,3,0,5,2,0,1,4",
        ],
    );
}

fn check(source: &str, expected: &[&str]) {
    let mut router = HybridRouter::with_node_builtins(NodeBuiltinTarget::Node26);
    let output = router.eval(source).expect("Uint8Array script");
    let lines: Vec<_> = output
        .console_output
        .iter()
        .map(|line| line.message.as_str())
        .collect();
    assert_eq!(lines, expected, "{source}");
}

#[test]
fn older_targets_keep_their_own_constructor_and_prototype_surface() {
    for target in [NodeBuiltinTarget::Node22, NodeBuiltinTarget::Node24] {
        let mut router = HybridRouter::with_node_builtins(target);
        let output = router
            .eval(
                r#"
            const c=Uint8Array, p=c.prototype;
            console.log("fromHex" in c,"fromBase64" in c,"toHex" in p,"toBase64" in p,
                        "setFromHex" in p,"setFromBase64" in p);
        "#,
            )
            .unwrap();
        assert_eq!(
            output.console_output[0].message,
            "false false false false false false"
        );
    }
}

#[test]
fn own_descriptors_names_order_and_deletion() {
    check(
        r#"
const C = Uint8Array, p = C.prototype;
console.log(Object.getOwnPropertyNames(C).join(","),Object.getOwnPropertyNames(p).join(","));
for (const k of ["fromBase64","fromHex","toBase64","setFromBase64","toHex","setFromHex"]) {
  const d=Object.getOwnPropertyDescriptor(k.startsWith("from")?C:p,k);
  console.log(d.value.name,d.value.length,d.writable,d.enumerable,d.configurable,"prototype" in d.value);
}
console.log(typeof Uint8ClampedArray.fromHex,typeof Int8Array.prototype.toHex);
console.log(delete p.toHex,typeof p.toHex,delete C.fromHex,typeof C.fromHex);
"#,
        &[
            "length,name,prototype,BYTES_PER_ELEMENT,fromBase64,fromHex constructor,BYTES_PER_ELEMENT,toBase64,setFromBase64,toHex,setFromHex",
            "fromBase64 1 true false true false",
            "fromHex 1 true false true false",
            "toBase64 0 true false true false",
            "setFromBase64 1 true false true false",
            "toHex 0 true false true false",
            "setFromHex 1 true false true false",
            "undefined undefined",
            "true undefined true undefined",
        ],
    );
}

#[test]
fn from_methods_always_create_a_base_uint8_array() {
    check(
        r#"
class Bytes extends Uint8Array { constructor() {throw 1;} }
const a = Bytes.fromHex("001Eff"), b = Uint8Array.fromBase64.call(null, " \n AP8= \t");
console.log(a.toHex(),b.toHex(),a.constructor===Uint8Array, a instanceof Bytes);
console.log(a.toBase64(),b.toBase64(), b.toBase64({alphabet:"base64url",omitPadding:"yes"}));
const src = Uint8Array.fromBase64("--__qg", {alphabet:"base64url"});
console.log(src.toHex(),src.toBase64(),src.toBase64({alphabet:"base64url"}));
console.log(Uint8Array.fromBase64("").length,Uint8Array.fromHex("").length);
"#,
        &[
            "001eff 00ff true false",
            "AB7/ AP8= AP8",
            "fbefffaa ++//qg== --__qg==",
            "0 0",
        ],
    );
}

#[test]
fn complete_chunks_update_only_the_view_even_on_syntax_errors() {
    // When the fourth digit fills the view, FromBase64 returns its index
    // immediately. The space after "D" is outside the consumed prefix.
    check(
        r#"
const a = new Uint8Array([99,98,97,96,95,94,93]);
const b=new Uint8Array(a.buffer,2,3);
function check(r) { console.log(Object.keys(r).join(","), r.read,r.written,a.toHex()); }
check(b.setFromHex("1234ffZ!"));
check(b.setFromBase64(" \t Y Q == \n "));
check(b.setFromBase64("QUJD   R A=="));
check(b.setFromBase64("Q U J D ", {lastChunkHandling:"stop-before-partial"}));
check(b.setFromBase64("YQ=", {lastChunkHandling:"stop-before-partial"}));
try { b.setFromHex("01zz"); } catch(e) {console.log(e.name,a.toHex());}
try { a.setFromBase64("YWJj!"); } catch(e) {console.log(e.name,a.toHex());}
try { b.setFromHex("ffz"); } catch(e) {console.log(e.name,a.toHex());}
console.log(b.toBase64(),b.toHex());
"#,
        &[
            "read,written 6 3 63621234ff5e5d",
            "read,written 12 1 63626134ff5e5d",
            "read,written 4 3 63624142435e5d",
            "read,written 7 3 63624142435e5d",
            "read,written 0 0 63624142435e5d",
            "SyntaxError 63620142435e5d",
            "SyntaxError 61626342435e5d",
            "SyntaxError 61626342435e5d",
            "Y0JD 634243",
        ],
    );
    check(
        r#"
const a=new Uint8Array(3);
try{const r=a.setFromBase64("aaaa#");console.log(r.read,r.written,a.toHex());}catch(e){console.log(e.name,a.toHex());}
"#,
        &["4 3 69a69a"],
    );
}

#[test]
fn loose_strict_and_streaming_tails_use_distinct_padding_rules() {
    check(
        r#"
for (const s of ["Zh==","Zh","Zg==","Zg","Zm9=","Zm8=","A","Q===","AA=","A="," Q U J D Y Q ","Y Q = = 5","YQ==\v"]) {
  const row=[];
  for(const lastChunkHandling of ["loose","strict","stop-before-partial"]) {
    try{row.push(Uint8Array.fromBase64(s,{lastChunkHandling}).toHex());}catch(e){row.push(e.name);}
  }
  console.log(row.join("|"));
}
const u=new Uint8Array(1);
for(const s of [" Y W J j", " Y Q = =  ", "YQ!", "YQ=", "YQ==??"]){
  try{const r=u.setFromBase64(s);console.log(r.read,r.written,u[0]);}catch(e){console.log(e.name,u[0]);}
}
"#,
        &[
            "66|SyntaxError|66",
            "66|SyntaxError|",
            "66|66|66",
            "66|SyntaxError|",
            "666f|SyntaxError|666f",
            "666f|666f|666f",
            "SyntaxError|SyntaxError|",
            "SyntaxError|SyntaxError|SyntaxError",
            "SyntaxError|SyntaxError|",
            "SyntaxError|SyntaxError|SyntaxError",
            "41424361|SyntaxError|414243",
            "SyntaxError|SyntaxError|SyntaxError",
            "SyntaxError|SyntaxError|SyntaxError",
            "0 0 0",
            "10 1 97",
            "SyntaxError 97",
            "SyntaxError 97",
            "SyntaxError 97",
        ],
    );
}

#[test]
fn option_getters_follow_brand_and_input_checks_without_coercions() {
    check(
        r#"
let order="";
const b = new Uint8Array([1,2,3,4]);
const options = {get alphabet(){order+="a"; b[0]=255;return "base64url";},
  get lastChunkHandling(){order+="l";return "strict";},
  get omitPadding(){order+="p"; b[1]=0;return {};}};
console.log(b.toBase64(options),order);
console.log(Uint8Array.fromBase64("AA==",options).toHex(),order);
console.log(b.setFromBase64("QQ==",options).written, b.toHex(),order);
const bad = {toString(){order+="!";return "AA==";}};
for (const fn of [()=>Uint8Array.fromBase64(bad,options),()=>b.setFromBase64(null,options),()=>b.toBase64(1),()=>b.toBase64({alphabet:bad}),
  ()=>b.setFromBase64("YQ",{lastChunkHandling:bad}),()=>b.toBase64.call(new Int8Array(),options),()=>b.toHex.call(new Proxy(b,{})),
  ()=>Uint8Array.fromHex(new String("ab"))]) {
  try{fn();}catch(e){order += e.name === "TypeError" ? "t" : "?";}
}
console.log(order);
console.log(b.toHex(options), Uint8Array.fromHex("A1",options).toHex(), order);
"#,
        &[
            "_wADBA ap",
            "00 apal",
            "1 41000304 apalal",
            "apalaltttttttt",
            "41000304 a1 apalaltttttttt",
        ],
    );
}

#[test]
fn bounds_follow_option_getters_after_resize_shrink_regrowth_and_detach() {
    check(
        r#"
const ab=new ArrayBuffer(4,{maxByteLength:16}),b=new Uint8Array(ab);
b.fill(255);
const r=b.setFromBase64("AQIDBAUG",{get alphabet(){ab.resize(6);return undefined;}});
console.log(r.read,r.written,b.toHex());
const fixed=new Uint8Array(ab,2,3);
let calls=0;
try{fixed.toBase64({get alphabet(){ab.resize(1);return undefined;}, get omitPadding(){calls++;return false;}});}catch(e){console.log(e.name,calls);}
console.log(fixed.toBase64({get alphabet(){ab.resize(5); return undefined;}}));
ab.transfer();
try{b.setFromBase64("AA==",{get lastChunkHandling(){calls++;return "loose";}});}catch(e){console.log(e.name,calls);}
try{b.toHex();}catch(e){console.log(e.name);}
"#,
        &[
            "8 6 010203040506",
            "TypeError 1",
            "AAAA",
            "TypeError 2",
            "TypeError",
        ],
    );
}

#[test]
fn shared_backing_buffer_and_non_ascii_input() {
    check(
        r#"
const s=new SharedArrayBuffer(7),a=new Uint8Array(s),b=new Uint8Array(s,1,5);
const r=b.setFromHex("aa00ff"); console.log(r.read,r.written,b.toHex(),a.toBase64());
const c=Buffer.from([1,2,3,4]);
console.log(c.toHex(),c.toBase64());
console.log(c.setFromBase64("FF8=").written,c.toString("hex"));
try{Uint8Array.fromHex("a\ud800");}catch(e){console.log(e.name);}
try{Uint8Array.fromBase64("Q\u0141==");}catch(e){console.log(e.name);}
"#,
        &[
            "6 3 aa00ff0000 AKoA/wAAAA==",
            "01020304 AQIDBA==",
            "2 145f0304",
            "SyntaxError",
            "SyntaxError",
        ],
    );
}
