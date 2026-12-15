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
fn lexical_disposal_module_evaluation_and_contextual_identifiers() {
    use frankenengine_engine::parser::{CanonicalEs2020Parser, Es2020Parser, ParseGoal};
    use frankenengine_engine::static_semantics::analyze;
    for (source, asynchronous) in [
        ("using x = null;", false),
        ("await /* gap */ using x = undefined;", true),
        ("for (await using x of []) {}", true),
        ("for (await using of of []) {}", true),
        ("for (await using x = null;false;) {}", true),
        ("async function f(){await using x = null;}", false),
        ("switch(1){case 1:{using x=null;}}", false),
        ("let using; for (using of []) {}", false),
        ("let using; using instanceof Object; using in {};", false),
        ("let using=[]; using[0]=1;", false),
    ] {
        let tree = CanonicalEs2020Parser
            .parse(source, ParseGoal::Module)
            .unwrap();
        assert_eq!(tree.has_top_level_await(), asynchronous, "{source}");
        let analysis = analyze(&tree);
        assert!(analysis.passed(), "{source}: {:?}", analysis.errors);
        assert_eq!(analysis.has_top_level_await, asynchronous, "{source}");
    }
    for source in [
        "using x=null;",
        "await using x=null;",
        "{await using x=null;}",
        "{using x;}",
        "{using x=null,y;}",
        "{using a=null,{x}=obj;}",
        "{using x=null,x=null;}",
        "{using let=null;}",
        "if (true) using a=null;",
        "label: using t = null;",
        "for(using x in {}){}",
        "for(using x=null of []){}",
        "for(;;) using a=null;",
        "switch(1){case 1: using x=null;}",
        "switch(1){default: using x=null;}",
        "function f(){await using a=null;}",
        "async function f(){for await (using x of []) using y=null;}",
        "async function f(){for await (const x of []) await using y=null;}",
        "async function f(){for await (await using of []){}}",
    ] {
        let error = CanonicalEs2020Parser
            .parse(source, ParseGoal::Script)
            .unwrap_err();
        assert_eq!(
            error.code,
            frankenengine_engine::parser::ParseErrorCode::InvalidSyntax,
            "{source}"
        );
    }
}

#[test]
fn resource_headers_keep_restricted_line_breaks_inside_parentheses() {
    use frankenengine_engine::parser::{
        CanonicalEs2020Parser, Es2020Parser, ParseErrorCode, ParseGoal,
    };

    for gap in [
        "\n", "\r", "\r\n", "\u{2028}", "\u{2029}", "/*\n*/", "//x\n",
    ] {
        for head in [
            format!("using{gap}x"),
            format!("await{gap}using x"),
            format!("await using{gap}x"),
        ] {
            for tail in [" = null;;", " of [null]"] {
                let source = format!("async function f() {{ for ({head}{tail}) break; }}");
                let error = CanonicalEs2020Parser
                    .parse(source.as_str(), ParseGoal::Script)
                    .expect_err(&source);
                assert_eq!(error.code, ParseErrorCode::InvalidSyntax, "{source:?}");
            }
        }
    }

    // Breaks outside the restricted head are legal, including a member
    // reference, an assignment and a for-of target named "using".
    modern(
        r#"
let using = {};
for (using
    ["key"] = 1;;) break;
console.log(using.key);
for (using
    = 2;;) break;
for (using
    of [3, 4]) {}
console.log(using);
for (
    using /* inline */ item
    = null;;) break;
let x = 0;
{ using
    x = 5; }
console.log(x);
"#,
        &["1", "4", "5"],
    );
}

#[test]
fn lexical_disposal_binding_and_capture() {
    modern(
        r#"
const events=[];
const make = n => ({
    n,
    get [Symbol.dispose]() {
        events.push("get"+n);
        return function(){ events.push("end"+this.n+":"+arguments.length); };
    },
});
let see;
{
    using a=make(1), b=make(2);
    const copy=a;
    Object.defineProperty(a,Symbol.dispose,{value(){events.push("late");}});
    try { b=3; } catch(e) { events.push(e.name); }
    see=()=>copy===a;
    events.push(a.n+b.n);
}
console.log(events.join(), see(), typeof a);
"#,
        &["get1,get2,TypeError,3,end2:0,end1:0 true undefined"],
    );
}

#[test]
fn lexical_disposal_acquisition_failures_and_suppressed_chain() {
    modern(
        r#"
const events=[], first={}, second={};
function fail(n,reason){ return { [Symbol.dispose](){ events.push(n); throw reason; } }; }
try {
    using a=fail(1,first), b=fail(2,second);
    throw undefined;
} catch(e) {
    console.log(e instanceof SuppressedError,e.error===first,e.suppressed instanceof SuppressedError,
        e.suppressed.error===second,e.suppressed.suppressed===undefined,events.join());
}
try {
    using x=fail(3,first), y={get [Symbol.dispose](){throw second;}};
} catch(e){ console.log(e.error===first,e.suppressed===second,events.join()); }
try { using bad=7; } catch(e) { console.log(e.name); }
try { using empty={}; } catch(e) { console.log(e.name); }
"#,
        &[
            "true true true true true 2,1",
            "true true 2,1,3",
            "TypeError",
            "TypeError",
        ],
    );
}

#[test]
fn lexical_disposal_initialization_order_and_tdz() {
    modern(
        r#"
let events = [];
{
    try { void x; } catch(e) { events.push(e.name); }
    using x = {get [Symbol.dispose](){
        try { void x; } catch(e) { events.push(e.name); }
        return () => events.push(x===this);
    }};
    using y=null,z=undefined;
    events.push(y===null,z===undefined);
}
console.log(events.join());
"#,
        &["ReferenceError,ReferenceError,true,true,true"],
    );
}

#[test]
fn lexical_disposal_exit_order_and_return_replacement() {
    modern(
        r#"
const events=[];
function make(tag,fail){ return {[Symbol.dispose](){events.push(tag); if(fail)throw tag;}}; }
function run(fail){
    using outer=make("outer");
    try {
        using inner=make("inner",fail);
        events.push("return");
        return 42;
    } finally { events.push("finally"); }
}
console.log(run(false),events.join());
events.length=0;
try { run(true); } catch(e) { console.log(e,events.join()); }
"#,
        &[
            "42 return,inner,finally,outer",
            "inner return,inner,finally,outer",
        ],
    );
}

#[test]
fn lexical_disposal_avoids_public_constructors_and_methods() {
    modern(
        r#"
const C=SuppressedError;
globalThis.DisposableStack = null;
globalThis.SuppressedError = class {constructor(){throw "counterfeit";}};
try {
    using r={ [Symbol.dispose](){throw 11;} };
    throw 12;
} catch(e) { console.log(e instanceof C,e.error,e.suppressed); }
let using = [8]; using[0]++; console.log(using[0]);
"#,
        &["true 11 12", "9"],
    );
}

#[test]
fn lexical_disposal_named_evaluation() {
    modern(
        r#"
Function.prototype[Symbol.dispose]=function(){};
{
    using f=function(){}, g=()=>0, c=class {}, given=function explicit(){}, seq=(0,function(){});
    console.log(f.name,g.name,c.name,given.name,seq.name==="");
}
"#,
        &["f g c explicit true"],
    );
}

#[test]
fn lexical_disposal_loop_exits_and_captures() {
    modern(
        r#"
const events=[], saved=[];
const make=id=>({id,[Symbol.dispose](){events.push("close"+id);}});
outer: for (using x of [make(1),make(2),make(3)]) {
    saved.push(()=>x.id);
    using inner=make("i"+x.id);
    if(x.id===1)continue outer;
    break outer;
}
console.log(events.join(),saved[0](),saved[1]());
let i=0;
for (using r=make("head");i<2;i++) {events.push(r.id);continue;}
console.log(events.join());
"#,
        &[
            "closei1,close1,closei2,close2 1 2",
            "closei1,close1,closei2,close2,head,head,closehead",
        ],
    );
}

#[test]
fn lexical_disposal_for_await_head_shadowing_and_per_iteration_close() {
    modern(
        r#"
async function test(){
    const log=[], saved=[], item=[1];
    try {for await (using item of item) {log.push("bad");}}
    catch(e){log.push(e.name);}
    const make = id => ({id, [Symbol.dispose](){log.push("s"+id);},
        async [Symbol.asyncDispose](){log.push("a"+id); await 0; log.push("b"+id);}});
    for await (using x of [make(1),make(2)]) {
        saved.push(()=>x.id);
        log.push(x.id);
        continue;
    }
    for await (await using of of [make(3),make(4)]) {
        log.push(of.id);
        break;
    }
    let using;
    for await (using of [5]) {log.push(using);}
    console.log(log.join(),saved[0](),saved[1]());
}
test().catch(e=>console.log("unexpected",e.name));
"#,
        &["ReferenceError,1,s1,2,s2,3,a3,b3,5 1 2"],
    );
}

#[test]
fn lexical_disposal_for_await_closes_resource_before_iterator() {
    modern(
        r#"
const log = [];
const iterable = {
    [Symbol.asyncIterator](){return this;},
    next(){log.push("next");return {value:{
        async [Symbol.asyncDispose](){log.push("dispose"); await 0; throw "cleanup";}
    },done:false};},
    return(){log.push("return");throw "iterator";}
};
async function test(){
    try {for await (await using x of iterable) {log.push("body");throw "body";}}
    catch(e){console.log(e.name,e.error,e.suppressed,log.join());}
}
test().catch(e=>console.log("unexpected",e.name));
"#,
        &["SuppressedError cleanup body next,body,dispose,return"],
    );
}

#[test]
fn lexical_disposal_generator_return_and_throw() {
    modern(
        r#"
const log=[];
function* items(){
    try {
        using s={ [Symbol.dispose](){log.push("dispose");} };
        yield 1;
    } finally { log.push("finally"); }
}
const a=items(); console.log(a.next().value,log.length);
const r=a.return(7); console.log(r.done,r.value,log.join());
const b=items(); b.next(); try { b.throw(9); } catch(e) { console.log(e,log.join()); }
"#,
        &[
            "1 0",
            "true 7 dispose,finally",
            "9 dispose,finally,dispose,finally",
        ],
    );
}

#[test]
fn lexical_disposal_async_turns_and_fallback() {
    modern(
        r#"
const log=[];
async function run(){
    using a={ [Symbol.dispose](){log.push("a");} };
    await using b={ [Symbol.dispose](){
        log.push("b");
        return {get then(){log.push("ignored");throw 9;}};
    }};
    await using c={ [Symbol.asyncDispose](){log.push("c");return false;} };
    log.push("body");
    return "value";
}
const result=run(); log.push("after");
Promise.resolve().then(()=>log.push("tick"));
result.then(v=>console.log(v,log.join()));
"#,
        &["value body,c,after,b,tick,a"],
    );
}

#[test]
fn lexical_disposal_async_null_and_skipped_initializers() {
    modern(
        r#"
const log=[];
async function skipped(){if(false){await using r=null;}log.push("skipped");}
async function marked(){
    using a={ [Symbol.dispose](){log.push("closed");} };
    await using b=null;
    log.push("marked");
}
skipped().then(()=>log.push("one"));
marked().then(()=>log.push("two"));
log.push("start");
Promise.resolve().then(()=>log.push("tick")).then(()=>console.log(log.join()));
"#,
        &["skipped,marked,start,one,closed,tick,two"],
    );
}

#[test]
fn lexical_disposal_async_rejection_preserves_throw() {
    modern(
        r#"
const trace=[];
async function run(){
    using a={ [Symbol.dispose](){trace.push("a");throw "A";} };
    await using b={ [Symbol.asyncDispose](){
        trace.push("b");return Promise.reject("B");
    } };
    throw 19;
}
run().catch(e=>console.log(e instanceof SuppressedError,e.error,e.suppressed.error,e.suppressed.suppressed,trace.join()));
"#,
        &["true A B 19 b,a"],
    );
}

#[test]
fn lexical_disposal_async_loop() {
    modern(
        r#"
const events=[];
const make=n=>({ n,async [Symbol.asyncDispose](){await 0;events.push("d"+this.n);} });
async function work(){
    for(await using item of [make(1),make(2)]) {
        events.push(item.n);
        if(item.n===1)continue;
        break;
    }
    events.push("end");
}
work().then(()=>console.log(events.join()));
"#,
        &["1,d1,2,d2,end"],
    );
}

#[test]
fn suppressed_error_checks_its_target_and_preserves_opaque_operands() {
    let old = HybridRouter::with_node_builtins(Node22)
        .eval("console.log(typeof SuppressedError, 'SuppressedError' in globalThis)")
        .unwrap();
    assert_eq!(old.console_output[0].message, "undefined false");
    modern(
        r#"
const C = globalThis.SuppressedError;
const d = Object.getOwnPropertyDescriptor(globalThis,"SuppressedError");
console.log(d.value===C,d.writable,d.enumerable,d.configurable,C.length,C.name,Object.getPrototypeOf(C)===Error);
const p = C.prototype;
console.log(Object.getPrototypeOf(p)===Error.prototype,p.constructor===C,p.name,p.message==="",Object.getOwnPropertyNames(p).join());
const a={}, b=Symbol(), e = C(a,b,{toString(){return "reason";}},{cause:9});
console.log(e instanceof C,e instanceof Error,e.error===a,e.suppressed===b,String(e),Object.keys(e).length,"cause" in e);
for(const k of ["message","error","suppressed"]){
    const d=Object.getOwnPropertyDescriptor(e,k);
    console.log(k,d.writable,d.enumerable,d.configurable);
}
console.log(Object.getOwnPropertyNames(e).join(),Object.prototype.toString.call(e));
const empty = new C();
console.log(Object.hasOwn(empty,"message"),Object.hasOwn(empty,"error"),Object.hasOwn(empty,"suppressed"),empty.suppressed===undefined,empty.error===undefined);
"#,
        &[
            "true true false true 3 SuppressedError true",
            "true true SuppressedError true constructor,name,message",
            "true true true true SuppressedError: reason 0 false",
            "message true false true",
            "error true false true",
            "suppressed true false true",
            "stack,message,error,suppressed [object Error]",
            "false true true true true",
        ],
    );
}

#[test]
fn suppressed_error_gets_new_target_prototype_before_message_coercion() {
    modern(
        r#"
const C=SuppressedError, log=[];
const nt=new Proxy(function(){},{get(t,k){log.push(k);return 1;}});
const e=Reflect.construct(C,[1,2,{toString(){log.push("string");return "x";}}],nt);
console.log(log.join(),Object.getPrototypeOf(e)===C.prototype,e.error,e.suppressed);
class Derived extends C { constructor(){ super(3,4,"ok"); } }
const s = new Derived();
console.log(Object.getPrototypeOf(s)===Derived.prototype,s instanceof Derived,s instanceof C,s instanceof Error,s.message,s.error,s.suppressed);
function T(){} T.prototype = {custom:1};
const o=Reflect.construct(C, [7,8],T);
console.log(Object.getPrototypeOf(o)===T.prototype,o.custom,o.error,o.suppressed,Object.prototype.toString.call(o));
"#,
        &[
            "prototype,string true 1 2",
            "true true true true ok 3 4",
            "true 1 7 8 [object Error]",
        ],
    );
}

#[test]
fn suppressed_error_bypasses_prototype_setters_but_coerces_the_message() {
    modern(
        r#"
const C=SuppressedError, x={}, src={toString(){throw x}};
try{new C(1,2,src)}catch(e){console.log(e===x)}
try{C(1,2,Symbol())}catch(e){console.log(e instanceof TypeError)}
const a=C(src,src,"\ud800");console.log(a.error===src,a.suppressed===src,a.message.charCodeAt(0));
let calls=0;
Object.defineProperty(C.prototype,"error",{set(){calls++;}});
const b=new C(undefined,null,undefined);
console.log(calls,Object.hasOwn(b,"error"),Object.hasOwn(b,"message"),b.suppressed===null);
globalThis.SuppressedError=9;console.log(SuppressedError);
console.log(delete globalThis.SuppressedError, typeof SuppressedError, C(4,5).error);
"#,
        &[
            "true",
            "true",
            "true true 55296",
            "0 true false true",
            "9",
            "true undefined 4",
        ],
    );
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
fn disposable_stack_prototypes_and_tags_match_the_target() {
    let legacy = HybridRouter::with_node_builtins(Node22)
        .eval("console.log(typeof DisposableStack,typeof AsyncDisposableStack)")
        .unwrap();
    assert_eq!(legacy.console_output[0].message, "undefined undefined");
    modern(
        r#"
for(const C of [DisposableStack,AsyncDisposableStack]) {
    const p=C.prototype,s=new C(),f=p.dispose||p.disposeAsync;
    console.log(C.name,C.length,Object.getOwnPropertyNames(p).join(),
                Object.getOwnPropertySymbols(p).map(x=>x.description).join(),
                Reflect.ownKeys(s).length,Object.prototype.toString.call(s),
                f===p[Symbol.dispose]||f===p[Symbol.asyncDispose]);
    console.log(Object.getOwnPropertyNames(p).map(k=>{
        const d=Object.getOwnPropertyDescriptor(p,k);
        const g=d.get||d.value;
        return g.name+":"+g.length
    }).join());
}
"#,
        &[
            "DisposableStack 0 constructor,use,dispose,adopt,defer,move,disposed Symbol.dispose,Symbol.toStringTag 0 [object DisposableStack] true",
            "DisposableStack:0,use:1,dispose:0,adopt:2,defer:1,move:0,get disposed:0",
            "AsyncDisposableStack 0 constructor,use,disposeAsync,adopt,defer,move,disposed Symbol.asyncDispose,Symbol.toStringTag 0 [object AsyncDisposableStack] true",
            "AsyncDisposableStack:0,use:1,disposeAsync:0,adopt:2,defer:1,move:0,get disposed:0",
        ],
    );
}

#[test]
fn disposable_stack_captures_methods_once_and_cleans_up_in_reverse() {
    modern(
        r#"
const s=new DisposableStack,log=[];
Object.freeze(s);
const val={get [Symbol.dispose](){
    log.push("get");
    return function(){"use strict";log.push(this===val,arguments.length,s.disposed)};
}};
console.log(s.use(undefined),s.use(null),s.use(val)===val,
    s.adopt("x",function(a){"use strict";log.push(this===undefined,a,arguments.length)}),
    s.defer(function(){"use strict";log.push("defer",this===undefined,arguments.length);s.dispose()}));
Object.defineProperty(val,Symbol.dispose,{value:()=>log.push("later")});
console.log(s.disposed,Reflect.ownKeys(s).length);
console.log(s[Symbol.dispose](),s.dispose(),s.disposed,log.join());
for(const f of [()=>s.adopt(1,0),()=>s.defer(1),()=>s.use(3),()=>s.move()]){
    try {f()} catch(e){log.push(e.name)}
}
console.log(log.slice(-4).join());
"#,
        &[
            "undefined null true x undefined",
            "false 0",
            "undefined undefined true get,defer,true,0,true,x,1,true,0,true",
            "ReferenceError,ReferenceError,ReferenceError,ReferenceError",
        ],
    );
}

#[test]
fn disposable_stack_move_transfers_to_the_intrinsic_and_checks_private_slots() {
    modern(
        r#"
let log=[];
for(const C of [DisposableStack,AsyncDisposableStack]){
    class Child extends C {}
    const s=new Child;
    s.defer(()=>log.push(C.name));
    Object.defineProperty(s,"constructor",{get(){throw 1}});
    const t=s.move();
    console.log(s.disposed,t.disposed,s instanceof Child,t instanceof Child,Object.getPrototypeOf(t)===C.prototype);
    const key=C===DisposableStack?Symbol.dispose:Symbol.asyncDispose;
    t[key]();s[key]();
    let trap=0;
    const r=new Proxy(t,{get(){trap++;throw 7}});
    for (const f of [()=>C(),()=>C.prototype.use.call({}),()=>C.prototype.defer.call(r,()=>{}),
        ()=>Object.getOwnPropertyDescriptor(C.prototype,"disposed").get.call(r),
        ()=>C.prototype.use.call(C===DisposableStack?new AsyncDisposableStack:new DisposableStack,null)]) {
        try{f()}catch(e){log.push(e.name)}
    }
    console.log(trap,log.join());log=[];
}
"#,
        &[
            "true false true false true",
            "0 DisposableStack,TypeError,TypeError,TypeError,TypeError,TypeError",
            "true false true false true",
            "0 AsyncDisposableStack,TypeError,TypeError,TypeError,TypeError,TypeError",
        ],
    );
}

#[test]
fn disposable_stack_getters_can_move_or_dispose_during_registration() {
    modern(
        r#"
const s=new DisposableStack, log=[];let moved;
const r={get [Symbol.dispose](){log.push("get");moved=s.move();return ()=>log.push("close")}};
console.log(s.use(r)===r);
console.log(s.disposed,moved.disposed);moved.dispose();console.log(log.join());
const t=new DisposableStack;
const b={get [Symbol.dispose](){t.dispose();return ()=>log.push("b")}};
console.log(t.use(b)===b);t.dispose();console.log(log.join());
"#,
        &["true", "true false", "get", "true", "get"],
    );
}

#[test]
fn disposable_stack_keeps_a_thrown_undefined_in_the_suppression_chain() {
    modern(
        r#"
const s=new DisposableStack;
s.defer(()=>{throw 0});s.defer(()=>{throw undefined});s.defer(()=>{throw 'x'});
try{s.dispose()}catch(e){
    console.log(e.name,e.error,e.suppressed.name,e.suppressed.error,e.suppressed.suppressed,
                JSON.stringify(e.message),Object.getOwnPropertyNames(e).join());
}
"#,
        &[
            r#"SuppressedError 0 SuppressedError undefined x "An error was suppressed during disposal" stack,message,error,suppressed"#,
        ],
    );
}

#[test]
fn async_disposable_stack_takes_one_await_per_result_and_waits_for_release() {
    modern(
        r#"
const events=[],s=new AsyncDisposableStack();
let release;const gate=new Promise(r=>release=r);
s.defer(()=>events.push("last"));
s.adopt(42,function(a){"use strict";events.push(this===undefined,a,arguments.length);return gate;});
const v={
    get [Symbol.asyncDispose](){
        events.push("get");
        return function(){
            events.push(this===v,arguments.length,s.disposed);
            return {then(r){events.push("then");r(5)}}
        }
    },
    get [Symbol.dispose](){throw 1}
};
s.use(v);
const p=s[Symbol.asyncDispose]();
console.log(p instanceof Promise,s.disposed,events.join());
s.disposeAsync().then(()=>{events.push("again");release()});
p.then(x=>console.log(x,events.join()));
"#,
        &[
            "true true get,true,0,true",
            "undefined get,true,0,true,then,again,true,42,1,last",
        ],
    );
}

#[test]
fn async_disposable_stack_rejects_bad_receivers_and_composes_failures() {
    modern(
        r#"
const s=new AsyncDisposableStack, a={},b={},c={};
s.use({[Symbol.asyncDispose](){throw a}});
s.defer(()=>Promise.reject(b));s.adopt(c, x=>{throw x});
s.disposeAsync().then(()=>console.log("unexpected"),e=>console.log(e instanceof SuppressedError,
    e.error===a,e.suppressed instanceof SuppressedError,e.suppressed.error===b,e.suppressed.suppressed===c));
const p=AsyncDisposableStack.prototype.disposeAsync.call(1);
console.log(p instanceof Promise);
p.catch(e=>console.log(e instanceof TypeError));
"#,
        &["true", "true", "true true true true true"],
    );
}

#[test]
fn async_disposable_stack_falls_back_only_for_a_missing_async_method() {
    modern(
        r#"
const s=new AsyncDisposableStack, log=[];
for(const v of [0,false,"x",{}, {[Symbol.asyncDispose]:1,[Symbol.dispose](){log.push("bad")}}]) {
    try{s.use(v)}catch(e){log.push(e.name)}
}
const v={
    get [Symbol.asyncDispose](){log.push("async");return null},
    get [Symbol.dispose](){
        log.push("sync");
        return function(){
            log.push(this===v,arguments.length);
            return {get then(){log.push("bad")}}
        }
    }
};
s.use(v);s.disposeAsync().then(()=>console.log(log.join()));
"#,
        &["TypeError,TypeError,TypeError,TypeError,TypeError,async,sync,true,0"],
    );
}

#[test]
fn async_disposable_stack_distinguishes_empty_nullish_and_throwing_resources() {
    modern(
        r#"
const log=[];
for(const v of ["empty",null,undefined,"ignore","throw","sync","syncThrow"]){
    const s=new AsyncDisposableStack;
    if(v==="ignore")s.use({[Symbol.dispose](){return {get then(){log.push("bad")}}}});
    else if(v==="throw")s.defer(()=>{throw 42});
    else if(v==="sync")s.defer(()=>42);
    else if(v==="syncThrow")s.use({[Symbol.dispose](){throw 42}});
    else if(v!=="empty")s.use(v);
    s.disposeAsync().then(()=>log.push(String(v)),()=>log.push("bad"+v));
}
Promise.resolve().then(()=>log.push("tick")).then(()=>log.push("tick2")).then(()=>console.log(log.join()));
"#,
        &["empty,badthrow,tick,null,undefined,ignore,sync,badsyncThrow,tick2"],
    );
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
