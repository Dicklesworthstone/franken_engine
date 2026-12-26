//! Binary files and Blob byte streams through the native shared runtime.
//! Host-only JavaScript checks do not establish that these Rust tests pass.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::runtime_config::{NodeBuiltinTarget, RuntimeConfig};

fn run(source: &str, goal: ParseGoal, lane: LaneChoice) -> Vec<String> {
    run_for_target(source, goal, lane, NodeBuiltinTarget::default())
}

fn run_for_target(
    source: &str,
    goal: ParseGoal,
    lane: LaneChoice,
    target: NodeBuiltinTarget,
) -> Vec<String> {
    let mut runtime = RuntimeConfig::default();
    runtime.execution.node_builtins = target;
    let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
        OrchestratorConfig {
            force_lane: Some(lane),
            parse_goal: goal,
            ..OrchestratorConfig::default()
        },
        runtime,
    )
    .expect("recorded File target");
    let package = ExtensionPackage {
        extension_id: "binary-files".into(),
        source: source.into(),
        source_file: None,
        module_root: None,
        capabilities: [
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "module_load",
        ]
        .into_iter()
        .map(str::to_string)
        .collect(),
        version: "1.0.0".into(),
        metadata: BTreeMap::new(),
    };
    orchestrator
        .execute(&package)
        .expect("binary files complete without filesystem or network authority")
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

#[test]
fn global_blob_has_independent_default_and_byob_readers_before_any_import() {
    let source = r#"
const names=Object.getOwnPropertyNames(Blob.prototype);
console.log(names.includes('bytes'),names.includes('stream'),Blob.prototype.stream.length);
const blob=new Blob(['AB!']);
blob.slice=()=>{throw Error('public slice');};
blob.arrayBuffer=()=>{throw Error('public read');};
const one=blob.stream().getReader();
const two=blob.stream().getReader({mode:'byob'});
(async function(){
 const first=await two.read(new Uint8Array(2));
 console.log(first.done,Array.from(first.value).join(','));
 first.value[0]=0;
 const all=await one.read();
 console.log(Array.from(all.value).join(','),(await one.read()).done);
 const last=await two.read(new Uint8Array(2));
 console.log(last.done,last.value[0],(await two.read(new Uint8Array(1))).done);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "true true 0",
                "false 65,66",
                "65,66,33 true",
                "false 33 true"
            ]
        );
    }
}

#[test]
fn blob_text_stream_tracks_target_and_decodes_across_the_pull_boundary() {
    let source = r#"
const names=Object.getOwnPropertyNames(Blob.prototype);
console.log(typeof Blob.prototype.textStream,names.includes('textStream'));
if(typeof Blob.prototype.textStream==='function'){
 const blob=new Blob(['a'.repeat(65535),'€!']);
 const reader=blob.textStream().getReader();
 (async function(){
  let text='';
  for(;;){const part=await reader.read();if(part.done)break;text+=part.value;}
  console.log(text.length,text.slice(-2));
 })();
}
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run_for_target(source, ParseGoal::Script, lane, NodeBuiltinTarget::Node22),
            ["undefined false"]
        );
        for target in [NodeBuiltinTarget::Node24, NodeBuiltinTarget::Node26] {
            assert_eq!(
                run_for_target(source, ParseGoal::Script, lane, target),
                ["function true", "65537 €!"]
            );
        }
    }
}

#[test]
fn files_retain_native_blob_storage_and_module_identity() {
    let source = r#"
const {File, Blob}=require('buffer');
const again=require('node:buffer');
const bytes=new Uint8Array([99,65,66,88]);
const f=new File([new DataView(bytes.buffer,1,2),{toString(){return '!';}}],
  'resume.txt',{type:'TEXT/PLAIN',lastModified:7});
bytes.fill(90);
(async function(){
 console.log(f.name,f.type,f.size,f.lastModified,f instanceof File,f instanceof Blob,again.File===File);
 console.log(await f.text(), f.slice(0,1) instanceof File);
 const copy=await f.bytes();copy[0]=90;console.log(await f.text());
 console.log(Object.prototype.toString.call(f));
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "resume.txt text/plain 3 7 true true true",
                "AB! false",
                "AB!",
                "[object File]",
            ]
        );
    }
}

#[test]
fn esm_files_use_the_same_byte_stream_constructor_and_byob_eof() {
    let source = r#"
import {File as BinaryFile, Blob} from 'node:buffer';
import {ReadableStream} from 'node:stream/web';
import * as web from 'node:stream/web';
console.log(Object.getOwnPropertyNames(web).includes('\u0000franken-engine/blob-stream'));
const WeakMap='guest', Date='guest', Symbol='guest', process='guest';
const file=new BinaryFile(['abcde'],'data.bin',{lastModified:0});
const stream=file.stream();console.log(stream instanceof ReadableStream,file instanceof Blob);
const reader=stream.getReader({mode:'byob'});
const first=await reader.read(new Uint8Array(2));
const last=await reader.read(new Uint8Array(8),{min:8});
console.log(first.done,Array.from(first.value).join(','),last.done,Array.from(last.value).join(','));
const end=await reader.read(new Uint8Array(2));console.log(end.done,end.value.byteLength);
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Module, lane),
            [
                "false",
                "true true",
                "false 97,98 true 99,100,101",
                "true 0",
            ]
        );
    }
}

#[test]
fn streamed_files_keep_immutable_bytes_and_cancel_without_late_output() {
    // The 64 KiB first chunk is our bounded-copy contract, not Node's chunk
    // segmentation (the reference may deliver all 65539 bytes in one chunk).
    let source = r#"
const {File,Blob}=require('buffer');
const f=new File([new Uint8Array(65539).fill(37)],'large',{lastModified:0});
Object.defineProperty(f,'size',{get(){throw Error('public size');}});
f.slice=()=>{throw Error('public slice');};f.arrayBuffer=()=>{throw Error('public read');};
(async function(){
 const reader=f.stream().getReader();const first=await reader.read();
 console.log(first.value.byteLength,first.value[0]);await reader.cancel('stop');
 console.log((await reader.read()).done,(await f.bytes())[0]);
 const empty=new Blob().stream().getReader({mode:'byob'});
 const end=await empty.read(new Uint8Array(4));console.log(end.done,end.value.byteLength);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            ["65536 37", "true 37", "true 0"]
        );
    }
}

#[test]
fn file_sequence_snapshot_and_native_endings_follow_the_recorded_target() {
    let source = r#"
const {File}=require('node:buffer');
const events=[];
const bytes=new Uint8Array([65]);
const source={get [Symbol.iterator](){
 events.push('iterator');
 return function*(){
  events.push('start');
  yield bytes;
  bytes[0]=66;
  yield {toString(){events.push('part');return 'p\rq';}};
  events.push('end');
 };
}};
const file=new File(source,'x',{
 get type(){events.push('type');bytes[0]=67;return {toString(){events.push('mime');bytes[0]=69;return 'A';}};},
 get endings(){events.push('endings');bytes[0]=68;return 'native';},
 get lastModified(){events.push('time');return 2;}
});
console.log(events.join(','));
console.log(file.type,file.size,file.lastModified);
try{new File([Symbol('bad')],'x');}catch(e){console.log(e.name,e.code);}
file.bytes().then(function (value){console.log(value[0],value[1],value[2],value[3]);});
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run_for_target(source, ParseGoal::Script, lane, NodeBuiltinTarget::Node22),
            [
                "iterator,type,endings,iterator,start,part,end,mime,time",
                "a 4 2",
                "TypeError undefined",
                "68 112 13 113",
            ]
        );
        for target in [NodeBuiltinTarget::Node24, NodeBuiltinTarget::Node26] {
            assert_eq!(
                run_for_target(source, ParseGoal::Script, lane, target),
                [
                    "iterator,start,part,end,endings,type,mime,time",
                    "a 4 2",
                    "TypeError ERR_INVALID_ARG_TYPE",
                    "67 112 10 113",
                ]
            );
        }
    }
}

#[test]
fn file_conversions_complete_once_in_reference_order() {
    let source = r#"
const {File}=require('buffer');const seen=[];
const parts={get [Symbol.iterator](){seen.push('iterator');return function*(){
 seen.push('start');yield {toString(){seen.push('part');return 'data';}};seen.push('end');};}};
const f=new File(parts,{toString(){seen.push('name');return 'x';}},{
 get type(){seen.push('type');return {toString(){seen.push('mime');return 'TEXT/PLAIN';}};},
 get endings(){seen.push('endings');return 'transparent';},
 get lastModified(){seen.push('time');return 2;}
});
console.log(seen.join(','));console.log(f.name,f.type,f.size,f.lastModified);
try{Object.getOwnPropertyDescriptor(File.prototype,'name').get.call({});}
catch(error){console.log(error.name);}
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, ParseGoal::Script, lane),
            [
                "iterator,type,endings,iterator,start,part,end,mime,time,name",
                "x text/plain 4 2",
                "TypeError",
            ]
        );
    }
}
