//! Resource management and the native error properties used by cleanup.
#![forbid(unsafe_code)]

use frankenengine_engine::HybridRouter;
use frankenengine_engine::runtime_config::NodeBuiltinTarget::{Node22, Node24, Node26};

fn modern(source: &str, expected: &[&str]) {
    let program = HybridRouter::prepare_eval(source).unwrap();
    for target in [Node24, Node26] {
        let output = HybridRouter::with_node_builtins(target)
            .eval_prepared(&program)
            .unwrap();
        let actual: Vec<_> = output
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(actual, expected, "{target:?} running {source}");
    }
}

#[test]
fn native_errors_keep_property_order_and_utf16() {
    let source = r#"
for (const e of [new Error("m"), TypeError("m", {cause:42}), new AggregateError([7], "m", {cause:9})]) {
    console.log(e.name, Object.getOwnPropertyNames(e).join(), Object.keys(e).length);
}
const input = "\ud800x\udc01";
for (const e of [new Error(input), TypeError({toString(){return input}}),
                 AggregateError([], {[Symbol.toPrimitive](){return input}})]) {
    console.log(e.message === input, String(e) === e.name + ": " + input,
                e.stack.startsWith(e.name + ": " + input), structuredClone(e).message === input);
}
console.log(Object.hasOwn(new Error,"message"), Object.hasOwn(Error(undefined),"message"),
            Object.hasOwn(TypeError(null),"message"), Object.hasOwn(new AggregateError([]),"message"));
let caught = false;
try { RangeError(Symbol()) } catch(e) { caught = e instanceof TypeError }
console.log(caught);
"#;
    let program = HybridRouter::prepare_eval(source).unwrap();
    for target in [Node22, Node24, Node26] {
        let output = HybridRouter::with_node_builtins(target)
            .eval_prepared(&program)
            .unwrap();
        let actual: Vec<_> = output
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect();
        assert_eq!(
            actual,
            [
                "Error stack,message 0",
                "TypeError stack,message,cause 0",
                "AggregateError stack,message,cause,errors 0",
                "true true true true",
                "true true true true",
                "true true true true",
                "false false true false",
                "true",
            ],
            "{target:?}"
        );
    }
}

#[test]
fn iterator_disposal_descriptors_follow_the_selected_target() {
    let source = r#"
const P=Iterator.prototype;const AP=Object.getPrototypeOf(Object.getPrototypeOf(Object.getPrototypeOf((async function*(){})())));
for(const [p,s] of [[P,Symbol.dispose],[AP,Symbol.asyncDispose]]){const d=Object.getOwnPropertyDescriptor(p,s);console.log(Object.getOwnPropertySymbols(p).map(x=>x.description).join(","),typeof p[s]);if(d){const f=d.value;console.log(f.name,f.length,d.writable,d.enumerable,d.configurable,"prototype" in f);}}
console.log(typeof [][Symbol.iterator]()[Symbol.dispose],typeof (function*(){})()[Symbol.dispose],typeof (async function*(){})()[Symbol.asyncDispose]);
"#;
    modern(
        source,
        &[
            "Symbol.iterator,Symbol.toStringTag,Symbol.dispose function",
            "[Symbol.dispose] 0 true false true false",
            "Symbol.asyncIterator,Symbol.asyncDispose function",
            "[Symbol.asyncDispose] 0 true false true false",
            "function function function",
        ],
    );
    let legacy = HybridRouter::with_node_builtins(Node22)
        .eval(source)
        .unwrap();
    assert_eq!(
        legacy
            .console_output
            .iter()
            .map(|line| line.message.as_str())
            .collect::<Vec<_>>(),
        [
            "Symbol.iterator,Symbol.toStringTag undefined",
            "Symbol.asyncIterator undefined",
            "undefined undefined undefined"
        ]
    );
}

#[test]
fn iterator_disposal_observes_each_return_lookup_and_ignores_its_result() {
    modern(
        r#"
const f=Iterator.prototype[Symbol.dispose];if(f){const a=[],m={get return(){a.push("get");return function(){a.push(this===m,arguments.length);return 123;}}};
console.log(f.call(m,11),f.call(m),a.join());
for(const x of [undefined,null,1,"",{}, {return:null},{return:1},{return(){throw 42;}}]){try{console.log(f.call(x))}catch(e){console.log(e===42?42:e.name)}}
function* g(){try{yield 7;}finally{a.push("finally");}}
const it=g();console.log(it.next().value,it[Symbol.dispose](),it.next().done,a.join());}else console.log("missing");
"#,
        &[
            "undefined undefined get,true,0,get,true,0",
            "TypeError",
            "TypeError",
            "undefined",
            "undefined",
            "undefined",
            "undefined",
            "TypeError",
            "42",
            "7 undefined true get,true,0,get,true,0,finally",
        ],
    );
}

#[test]
fn async_disposal_keeps_argument_count_rejections_and_reaction_order() {
    modern(
        r#"
const p=Object.getPrototypeOf(Object.getPrototypeOf(Object.getPrototypeOf((async function*(){})())));
const f=p[Symbol.asyncDispose];
if(f){const a=[],m={get return(){a.push("get");return function(){a.push(this===m,arguments.length);return {then(resolve){a.push("then");resolve(123);}};}}};
const r=f.call(m,22);a.push("after");console.log(r instanceof Promise);r.then(v=>console.log(v,a.join()));
for(const x of [null,{},{return:null},{return:1},{return(){throw 42;}},{return(){return Promise.reject(43);}}]) {try{const v=f.call(x);console.log(v instanceof Promise);v.then(r=>console.log("result",r),e=>console.log("err",e===42||e===43?e:e.name));}catch(e){console.log("throw",e.name);}}
}else console.log("missing");
"#,
        &[
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "err TypeError",
            "result undefined",
            "result undefined",
            "err TypeError",
            "err 42",
            "err 43",
            "undefined get,true,1,after,then",
        ],
    );
}

#[test]
fn disposal_handles_proxies_thenables_and_native_promises_without_public_then() {
    modern(
        r#"
const close=Iterator.prototype[Symbol.dispose], asyncClose=Object.getPrototypeOf(Object.getPrototypeOf((async function*(){}).prototype))[Symbol.asyncDispose];
if(typeof close==="function"){
const log=[],reason={};
const proxy=new Proxy({return(){log.push(this===proxy,arguments.length);return 5;}},{get(t,k,r){log.push(k);return Reflect.get(t,k,r);}});
console.log(close.call(proxy),log.join());
const p={get return(){throw reason;}};
try{close.call(p)}catch(e){console.log(e===reason)}
let reads=0;
const thenable={get then(){reads++;throw reason;}};
console.log(close.call({return(){return thenable;}}),reads);
(async function(){
for(const ret of [p,{return(){throw reason;}},{return(){return thenable;}},{return(){return Promise.reject(reason)}}]){
try{const v=asyncClose.call(ret); console.log(v instanceof Promise);await v;}catch(e){console.log(e===reason)}
}
const original=Promise.resolve(22); original.then=()=>{throw 0;};
console.log(await asyncClose.call({return(){return original;}}),reads);
const iterator={return(){return 4;}};
let marker=0;const awaited=asyncClose.call(iterator).then(()=>console.log("done",marker));marker=1;await awaited;
})();
}else console.log("missing");
"#,
        &[
            "undefined return,true,0",
            "true",
            "undefined 0",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "true",
            "undefined 1",
            "done 1",
        ],
    );
}

#[test]
fn iterator_disposal_runs_finally_and_closes_the_active_helper() {
    modern(
        r#"
const p=Object.getPrototypeOf(Object.getPrototypeOf((async function*(){}).prototype));
if(p[Symbol.asyncDispose]){
 const method=p[Symbol.asyncDispose];
 const out=[];
 function* gen(){try{yield 1;}finally{out.push("closed");}}
 async function* seq(){try{yield 2;}finally{out.push("first");await 0;out.push("last");}}
 (async()=>{
 const it=seq();out.push((await it.next()).value);out.push(String(await it[Symbol.asyncDispose]()));out.push((await it.next()).done);
 const s=gen();s.next();Iterator.from(s).map(x=>x)[Symbol.dispose]();out.push(s.next().done);
 for(let i=0;i<48;i++){const value=await method.call({return(){return i;}}); if(value!==undefined)out.push(i);}
 console.log(out.join());
 })();
}else console.log("missing");
"#,
        &["2,first,last,undefined,true,closed,true"],
    );
}
