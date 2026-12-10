//! Default-mode Web Streams on the actual native orchestrator, not a Node shim.
#![forbid(unsafe_code)]
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt, OrchestratorConfig,
};
use std::collections::BTreeMap;

fn run(source: &str, lane: LaneChoice) -> Vec<String> {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        ..OrchestratorConfig::default()
    });
    let package = ExtensionPackage {
        extension_id: "web-streams".into(),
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
        .expect("native stream completion")
        .console_output
        .into_iter()
        .map(|entry| entry.message)
        .collect()
}

#[test]
fn shared_readable_module_drains_real_promises_without_filesystem_authority() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const web=require('node:stream/web');const alias=require('stream/web');\
             const WeakMap='guest';const Promise='guest';const Object='guest';\
             let n=0;const s=new web.ReadableStream({pull(c){if(n===3)c.close();else c.enqueue(++n);}});\
             (async function(){const values=[];for await(const value of s)values.push(value);\
             console.log('READABLE_COMPLETE',values.join(','),s.locked,web===alias);})();",
            lane,
        );
        assert_eq!(lines, ["READABLE_COMPLETE 1,2,3 false true"]);
    }
}

#[test]
fn reader_release_preserves_source_and_cancellation_is_exactly_once() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const {ReadableStream}=require('stream/web');let c,cancels=0;\
             const s=new ReadableStream({start(x){c=x;},cancel(reason){cancels++;console.log(reason);}},\
             {highWaterMark:0});(async function(){const a=s.getReader();\
             const pending=a.read().catch(e=>e instanceof TypeError);a.releaseLock();\
             console.log('RELEASE',await pending,s.locked);const b=s.getReader();\
             const read=b.read();c.enqueue(42);console.log((await read).value);\
             await b.cancel('stop');await b.cancel('again');b.releaseLock();\
             console.log('CANCEL_COMPLETE',cancels,s.locked);})();",
            lane,
        );
        assert_eq!(
            lines,
            [
                "RELEASE true false",
                "42",
                "stop",
                "CANCEL_COMPLETE 1 false"
            ]
        );
    }
}

#[test]
fn default_streams_feed_the_existing_shared_stream_consumer() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const {ReadableStream}=require('stream/web');const {text}=require('stream/consumers');\
             text(new ReadableStream({start(c){c.enqueue('hello');c.enqueue(' world');c.close();}}))\
             .then(value=>console.log('CONSUMER_COMPLETE',value));",
            lane,
        );
        assert_eq!(lines, ["CONSUMER_COMPLETE hello world"]);
    }
}

#[test]
fn shared_transform_pipeline_finishes_ordered_writes_and_flush_on_both_lanes() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const web=require('stream/web');const AbortController='guest';\
             const AbortSignal='guest';const EventTarget='guest';const out=[];\
             const t=new web.TransformStream({async transform(value,c){await Promise.resolve();c.enqueue(value*2);},\
             flush(c){c.enqueue('end');}});\
             web.ReadableStream.from([1,2,3]).pipeThrough(t).pipeTo(\
             new web.WritableStream({write(value){out.push(value);}}))\
             .then(()=>console.log('PIPE_COMPLETE',out.join(','),t.readable.locked,t.writable.locked));",
            lane,
        );
        assert_eq!(lines, ["PIPE_COMPLETE 2,4,6,end false false"]);
    }
}

#[test]
fn signal_cancellation_releases_pipe_ownership_without_a_source_chunk() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const web=require('node:stream/web');const controller=new AbortController();const events=[];\
             const r=new web.ReadableStream({cancel(reason){events.push('cancel:'+reason);}},{highWaterMark:0});\
             const w=new web.WritableStream({abort(reason){events.push('abort:'+reason);}});\
             const done=r.pipeTo(w,{signal:controller.signal});controller.abort('stop');\
             done.catch(reason=>console.log('PIPE_ABORT',reason,events.join(','),r.locked,w.locked));",
            lane,
        );
        assert_eq!(
            lines,
            ["PIPE_ABORT stop abort:stop,cancel:stop false false"]
        );
    }
}

#[test]
fn source_error_after_publication_does_not_drop_an_admitted_pipe_chunk() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let lines = run(
            "const web=require('stream/web');const out=[];\
             const r=new web.ReadableStream({pull(c){c.enqueue(42);c.error('after-read');}},{highWaterMark:0});\
             r.pipeTo(new web.WritableStream({write(value){out.push(value);},abort(reason){out.push(reason);}}))\
             .catch(reason=>console.log('PIPE_FAILURE',out.join(','),reason,r.locked));",
            lane,
        );
        assert_eq!(lines, ["PIPE_FAILURE 42,after-read after-read false"]);
    }
}

#[test]
fn native_cli_esm_imports_use_the_shared_stream_pipeline() {
    let root = tempfile::tempdir().expect("temporary project");
    let entry = root.path().join("main.mjs");
    std::fs::write(&entry,
        "import {ReadableStream as R,WritableStream as W,TransformStream as T} from 'node:stream/web';\
         const out=[];R.from([20,21]).pipeThrough(new T({transform(value,c){c.enqueue(value*2);}}))\
         .pipeTo(new W({write(value){out.push(value);}})).then(()=>console.log('ESM_PIPE',out.join(',')));"
    ).expect("write native ESM input");
    let report = root.path().join("report.json");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["run", "--input"])
        .arg(&entry)
        .args([
            "--goal",
            "module",
            "--extension-id",
            "web-streams-esm",
            "--out",
        ])
        .arg(&report)
        .output()
        .expect("execute native frankenctl");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let payload: serde_json::Value =
        serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    let lines: Vec<_> = payload["console_output"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line["message"].as_str().unwrap())
        .collect();
    assert_eq!(lines, ["ESM_PIPE 40,42"]);
}

#[test]
fn tee_preserves_chunk_identity_and_independent_branch_queues() {
    let source = r#"
const web = require('node:stream/web');
const Object = 'guest', WeakMap = 'guest';
const item = { n: 1 };
const original = new web.ReadableStream({start(c){c.enqueue(item);c.enqueue(42);c.close();}});
const pair = original.tee();
(async function () {
  const a = pair[0].getReader(), b = pair[1].getReader();
  const first = await a.read(); first.value.n = 7;
  console.log('TEE_IDENTITY', (await b.read()).value === item, item.n);
  console.log('TEE_VALUES', (await a.read()).value, (await a.read()).done,
    (await b.read()).value, (await b.read()).done);
  a.releaseLock(); b.releaseLock();
  console.log('TEE_COMPLETE', original.locked, pair[0].locked, pair[1].locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "TEE_IDENTITY true 7",
                "TEE_VALUES 42 true 42 true",
                "TEE_COMPLETE true false false",
            ]
        );
    }
}

#[test]
fn tee_cancellation_waits_for_both_branches_and_retains_cleanup_failure() {
    let source = r#"
const web = require('stream/web');
let rejectCleanup, calls = 0;
const original = new web.ReadableStream({cancel(reasons){
  calls++; console.log('TEE_REASONS', reasons[0], reasons[1]);
  return new Promise(function(resolve,reject){rejectCleanup=reject;});
}});
const pair = original.tee();
(async function () {
  const a = pair[0].getReader(), b = pair[1].getReader();
  const readA = a.read(), readB = b.read();
  const stopB = b.cancel('right').then(()=> 'wrong', error=>error===false);
  console.log('TEE_ONE_CANCEL', calls);
  const stopA = a.cancel('left').then(()=> 'wrong', error=>error===false);
  rejectCleanup(false);
  console.log('TEE_CLEANUP', await stopA, await stopB, calls);
  console.log('TEE_CLOSED', (await readA).done, (await readB).done, original.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "TEE_ONE_CANCEL 0",
                "TEE_REASONS left right",
                "TEE_CLEANUP true true 1",
                "TEE_CLOSED true true true",
            ]
        );
    }
}

#[test]
fn tee_composes_with_transforms_and_a_failing_sibling_pipe() {
    let source = r#"
const web = require('node:stream/web');
const output = [], error = { sink: true };
const original = new web.ReadableStream({start(c){c.enqueue(1);c.enqueue(2);c.enqueue(3);c.close();}});
const pair = original.tee();
const failed = pair[0].pipeTo(new web.WritableStream({write(n){if(n===2)throw error;}}))
  .then(()=>false, reason=>reason===error);
const complete = pair[1].pipeThrough(new web.TransformStream({transform(n,c){c.enqueue(n*2);}}))
  .pipeTo(new web.WritableStream({write(n){output.push(n);}}));
Promise.all([failed,complete]).then(function(values){
  console.log('TEE_PIPE_COMPLETE', values[0], output.join(','), original.locked);
});
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(run(source, lane), ["TEE_PIPE_COMPLETE true 2,4,6 true"]);
    }
}

#[test]
fn from_sync_records_preserve_values_getter_order_and_completed_value_observation() {
    let source = r#"
const {ReadableStream} = require('stream/web');
const events = [];
let calls = 0;
const input = {
  [Symbol.iterator]() { return this; },
  next() {
    const done = calls++ !== 0;
    events.push('next:' + done);
    return {
      get done() { events.push('done:' + done); return done; },
      get value() { events.push('value:' + done); return Promise.resolve(done ? 'ignored' : 42); },
      get then() { throw Error('iterator record was assimilated'); }
    };
  }
};
(async function () {
  const stream = ReadableStream.from(input), values = [];
  for await (const value of stream) values.push(value);
  console.log('SYNC_RECORD', values.join(','), events.join(','), stream.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SYNC_RECORD 42 next:false,done:false,value:false,next:true,done:true,value:true false"
            ]
        );
    }
}

#[test]
fn from_sync_rejection_preserves_the_error_and_closes_only_unfinished_values() {
    // This post-ES2020 Web API follows current AsyncFromSyncIteratorContinuation.
    let source = r#"
const {ReadableStream} = require('node:stream/web');
(async function () {
  for (const done of [true, false]) {
    const events = [], reason = {done};
    const input = {
      [Symbol.iterator]() { return this; },
      next() { return {done, value:Promise.reject(reason)}; },
      get return() {
        events.push('get');
        return function () {
          events.push('call:' + arguments.length);
          return {
            get then() { throw Error('cleanup was assimilated'); },
            get done() { throw Error('cleanup was inspected'); }
          };
        };
      }
    };
    const reader = ReadableStream.from(input).getReader();
    const failed = await reader.read().then(() => false, error => error === reason);
    console.log('SYNC_REJECT', done, failed, events.length, events.join(',') || 'none');
    reader.releaseLock();
  }
  for (const field of ['done', 'value']) {
    const events = [], reason = {field};
    const reader = ReadableStream.from({
      [Symbol.iterator]() { return this; },
      next() { return {
        get done() { if (field === 'done') throw reason; return false; },
        get value() { throw reason; }
      }; },
      return() { events.push('return'); return {done:true}; }
    }).getReader();
    console.log('SYNC_GETTER', field,
      await reader.read().then(() => false, error => error === reason), events.length);
    reader.releaseLock();
  }
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SYNC_REJECT true true 0 none",
                "SYNC_REJECT false true 2 get,call:0",
                "SYNC_GETTER done true 0",
                "SYNC_GETTER value true 0",
            ]
        );
    }
}

#[test]
fn from_sync_cancellation_waits_for_return_value_while_closing_pending_reads() {
    let source = r#"
const {ReadableStream} = require('stream/web');
(async function () {
  const events = [];
  let rejectCleanup, settled = false;
  const cleanup = new Promise(function(resolve,reject){rejectCleanup=reject;});
  const stream = ReadableStream.from({
    [Symbol.iterator]() { return this; },
    next() { return {done:false,value:1}; },
    return(reason) {
      events.push('return:' + reason + ':' + arguments.length);
      return {
        get done() { events.push('done'); return true; },
        get value() { events.push('value'); return cleanup; },
        get then() { throw Error('cleanup record was assimilated'); }
      };
    }
  });
  const reader = stream.getReader(), pending = reader.read();
  const cancelled = reader.cancel('stop').then(function(){settled=true;return false;},
    function(error){settled=true;return error===false;});
  console.log('SYNC_CANCEL_PENDING', (await pending).done, settled, events.join(','));
  rejectCleanup(false);
  console.log('SYNC_CANCEL_RESULT', await cancelled, (await reader.read()).done);
  reader.releaseLock();
  console.log('SYNC_CANCEL_UNLOCKED', stream.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SYNC_CANCEL_PENDING true false return:stop:1,done,value",
                "SYNC_CANCEL_RESULT true true",
                "SYNC_CANCEL_UNLOCKED false",
            ]
        );
    }
}

#[test]
fn from_keeps_async_values_opaque_and_accepts_absent_iterator_cleanup() {
    let source = r#"
const {ReadableStream} = require('node:stream/web');
(async function () {
  let calls = 0, valueReads = 0;
  const value = {get then(){valueReads++;throw Error('async value was awaited');}};
  const reader = ReadableStream.from({
    [Symbol.asyncIterator]() { return this; },
    next() {
      const done = calls++ !== 0;
      return {then(resolve){resolve({
        done, get value(){if(done)throw Error('completed async value read');return value;}
      });}};
    }
  }).getReader();
  console.log('ASYNC_RECORD', (await reader.read()).value === value,
    (await reader.read()).done, valueReads);
  reader.releaseLock();
  const reason = {get then(){throw Error('unused cancellation reason awaited');}};
  await ReadableStream.from({
    [Symbol.iterator]() { return this; }, next(){return {done:false,value:1};}, return:null
  }).cancel(reason);
  const invalid = ReadableStream.from({[Symbol.iterator](){return this;},next:null}).getReader();
  console.log('FROM_PROTOCOL', await invalid.read().then(()=>false,error=>error instanceof TypeError));
  invalid.releaseLock();
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            ["ASYNC_RECORD true true 0", "FROM_PROTOCOL true"]
        );
    }
}

#[test]
fn from_internal_algorithms_ignore_public_controller_and_dictionary_tampering() {
    let source = r#"
const web = require('stream/web');
const prototype = web.ReadableStreamDefaultController.prototype;
const close = prototype.close, enqueue = prototype.enqueue;
let calls = 0, stream;
Object.defineProperty(Object.prototype, 'start', {
  configurable:true, get(){calls++;throw Error('inherited source callback');}
});
try { stream = web.ReadableStream.from([20, Promise.resolve(22)]); }
finally { delete Object.prototype.start; }
(async function () {
  const values = [];
  try {
    prototype.close = function(){calls++;throw Error('public close');};
    prototype.enqueue = function(){calls++;throw Error('public enqueue');};
    for await (const value of stream) values.push(value);
  } finally { prototype.close=close;prototype.enqueue=enqueue; }
  console.log('FROM_INTERNAL', values.join(','), calls, stream.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(run(source, lane), ["FROM_INTERNAL 20,22 0 false"]);
    }
}

#[test]
fn reentrant_size_close_preserves_the_admitted_final_chunk() {
    let source = r#"
const web = require('stream/web');
(async function () {
  for (const queued of [false, true]) {
    let controller, sizes = 0;
    const stream = new web.ReadableStream({start(c){controller=c;}}, {
      highWaterMark:0,
      size(chunk){sizes++;if(chunk==='last')controller.close();return 1;}
    });
    if (queued) controller.enqueue('first');
    controller.enqueue('last');
    const values = [];
    for await (const value of stream) values.push(value);
    let denied = false;
    try { controller.enqueue('too late'); } catch (error) { denied = error instanceof TypeError; }
    console.log('SIZING_CLOSE', queued, values.join(',') || 'empty', sizes, denied, stream.locked);
  }
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SIZING_CLOSE false empty 1 true false",
                "SIZING_CLOSE true first,last 2 true false",
            ]
        );
    }
}

#[test]
fn reentrant_size_error_and_cancel_preserve_exact_terminal_outcomes() {
    let source = r#"
const web = require('node:stream/web');
(async function () {
  for (const action of ['error', 'cancel']) {
    let controller, cleanup, cancels = 0;
    const reason = false;
    const stream = new web.ReadableStream({
      start(c){controller=c;}, cancel(value){if(value===reason)cancels++;}
    }, {
      highWaterMark:0,
      size(chunk){
        if(chunk==='last'){
          if(action==='error')controller.error(reason);
          else cleanup=stream.cancel(reason);
        }
        return 1;
      }
    });
    controller.enqueue('first');
    controller.enqueue('last');
    const reader = stream.getReader();
    const result = await reader.read().then(item=>item.done, error=>error===reason);
    if(cleanup!==undefined)await cleanup;
    reader.releaseLock();
    console.log('SIZING_TERMINAL',action,result,cancels,controller.desiredSize,stream.locked);
  }
  let controller;
  const stream = new web.ReadableStream({start(c){controller=c;}}, {
    size(chunk){if(chunk==='last'){controller.close();return -1;}return 1;}
  });
  controller.enqueue('first');
  let invalid = false;
  try{controller.enqueue('last');}catch(error){invalid=error instanceof RangeError;}
  const reader = stream.getReader();
  console.log('SIZING_INVALID',invalid,
    await reader.read().then(()=>false,error=>error instanceof RangeError));
  reader.releaseLock();
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SIZING_TERMINAL error true 0 null false",
                "SIZING_TERMINAL cancel true 1 0 false",
                "SIZING_INVALID true true",
            ]
        );
    }
}

#[test]
fn reentrant_transform_size_finishes_the_write_without_losing_queue_or_reason() {
    let source = r#"
const web = require('stream/web');
(async function () {
  for (const action of ['terminate','error','cancel']) {
    let controller, cleanup;
    const reason = false;
    const stream = new web.TransformStream({start(c){controller=c;}},undefined,{
      highWaterMark:Infinity,
      size(chunk){
        if(chunk==='last'){
          if(action==='terminate')controller.terminate();
          else if(action==='error')controller.error(reason);
          else cleanup=stream.readable.cancel(reason);
        }
        return 1;
      }
    });
    const writer=stream.writable.getWriter();
    await writer.write('first');await writer.write('last');
    if(cleanup!==undefined)await cleanup;
    const failed=await writer.closed.then(()=>false,
      error=>action==='terminate'?error instanceof TypeError:error===reason);
    writer.releaseLock();
    const reader=stream.readable.getReader(),values=[];
    let readFailed=false;
    if(action==='error')readFailed=await reader.read().then(()=>false,error=>error===reason);
    else for(;;){const item=await reader.read();if(item.done)break;values.push(item.value);}
    reader.releaseLock();
    console.log('SIZING_TRANSFORM',action,values.join(',')||'empty',failed,readFailed,
      stream.readable.locked,stream.writable.locked);
  }
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "SIZING_TRANSFORM terminate first,last true false false false",
                "SIZING_TRANSFORM error empty true true false false",
                "SIZING_TRANSFORM cancel empty true false false false",
            ]
        );
    }
}

#[test]
fn reentrant_size_read_keeps_the_pending_request_separate_from_the_queued_chunk() {
    let source = r#"
const web = require('stream/web');
(async function () {
  let controller,reader,pending,sizes=0;
  const stream=new web.ReadableStream({start(c){controller=c;}},{
    highWaterMark:0,size(){sizes++;pending=reader.read();return 1;}
  });
  reader=stream.getReader();
  controller.enqueue('queued');
  controller.enqueue('direct');
  const first=(await pending).value;
  controller.close();
  const second=(await reader.read()).value,end=(await reader.read()).done;
  reader.releaseLock();
  console.log('SIZING_READ',first,second,end,sizes,stream.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            ["SIZING_READ direct queued true 1 false"]
        );
    }
}

#[test]
fn stream_start_promises_admit_work_only_after_observable_adoption() {
    let source = r#"
const web = require('stream/web');
const kind = '__KIND__', mode = '__MODE__';
(async function () {
  let gets = 0, calls = 0, work = 0;
  const reason = false, started = Promise.resolve();
  Object.defineProperty(started, 'then', {get(){
    gets++;
    if(mode==='throw')throw reason;
    return function(resolve,reject){calls++;if(mode==='reject')reject(reason);else resolve();};
  }});
  const stream = kind==='readable'
    ? new web.ReadableStream({start(){return started;},pull(c){work++;c.enqueue('payload');c.close();}})
    : new web.WritableStream({start(){return started;},write(){work++;}});
  const owner = kind==='readable' ? stream.getReader() : stream.getWriter();
  const closed = owner.closed.then(()=>mode==='resolve',error=>mode!=='resolve'&&error===reason);
  const operation = kind==='readable' ? owner.read() : owner.write('payload');
  const result = await operation.then(value=>({ok:true,value:value}),error=>({ok:false,error:error}));
  if(kind==='writable'&&result.ok)await owner.close();
  const correct = mode==='resolve'
    ? result.ok&&(kind==='writable'||result.value.value==='payload')
    : !result.ok&&result.error===reason;
  const ended = await closed;
  owner.releaseLock();
  console.log('START_ADOPT',kind,mode,gets,calls,work,correct,ended,stream.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for kind in ["readable", "writable"] {
            for mode in ["reject", "throw", "resolve"] {
                let program = source.replace("__KIND__", kind).replace("__MODE__", mode);
                let calls = usize::from(mode != "throw");
                let work = usize::from(mode == "resolve");
                assert_eq!(
                    run(&program, lane),
                    [format!("START_ADOPT {kind} {mode} 1 {calls} {work} true true false")]
                );
            }
        }
    }
}

#[test]
fn transform_startup_races_preserve_cleanup_and_error_ownership() {
    let source = r#"
const web = require('stream/web');
(async function () {
  for(const action of ['error','terminate']){
    let controller;
    const stream = new web.TransformStream({start(c){controller=c;}});
    const writer = stream.writable.getWriter();
    const closed = writer.closed.then(()=>false,error=>action==='terminate'?error instanceof TypeError:error===false);
    const cleanup = stream.readable.cancel('reader');
    if(action==='error')controller.error(false);else controller.terminate();
    const cleaned = await cleanup.then(()=>true,()=>false), failed = await closed;
    writer.releaseLock();
    console.log('START_RACE',action,cleaned,failed,stream.readable.locked,stream.writable.locked);
  }
  let calls = 0, received;
  const stream = new web.TransformStream({cancel(reason){calls++;received=reason;}});
  const writer = stream.writable.getWriter();
  const closed = writer.closed.then(()=>false,error=>error===false);
  const abort = writer.abort(false).then(()=>true,()=>false);
  const cleanup = stream.readable.cancel('reader').then(()=>true,()=>false);
  const aborted = await abort, cleaned = await cleanup, failed = await closed;
  writer.releaseLock();
  console.log('START_ABORT',aborted,cleaned,failed,calls,received,stream.writable.locked);

  let controller;
  const reentrant = new web.TransformStream({
    start(c){controller=c;},async cancel(){controller.error(false);}
  });
  const reentrantWriter = reentrant.writable.getWriter();
  const terminal = reentrantWriter.closed.then(()=>false,error=>error===false);
  const cancellation = reentrant.readable.cancel('reader').then(()=>false,error=>error===false);
  const closing = reentrantWriter.close().then(()=>false,error=>error===false);
  console.log('START_REENTRANT',await cancellation,await closing,await terminal);
  reentrantWriter.releaseLock();
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        assert_eq!(
            run(source, lane),
            [
                "START_RACE error true true false false",
                "START_RACE terminate true true false false",
                "START_ABORT true true true 1 reader false",
                "START_REENTRANT true true true",
            ]
        );
    }
}

#[test]
fn transform_callback_promise_conversion_keeps_the_original_rejection() {
    let source = r#"
const web = require('stream/web');
const action = '__ACTION__';
(async function () {
  let gets = 0, calls = 0;
  const reason = false, promise = Promise.resolve();
  Object.defineProperty(promise,'then',{get(){
    gets++;
    return function(resolve,reject){calls++;reject(reason);};
  }});
  const transformer = {};
  transformer[action==='abort'?'cancel':action]=function(){return promise;};
  const stream = new web.TransformStream(transformer,undefined,{highWaterMark:1});
  const writer = stream.writable.getWriter();
  const closed = writer.closed.then(()=>false,error=>error===reason);
  const reader = action==='cancel' ? undefined : stream.readable.getReader();
  const opposite = reader===undefined ? closed : reader.closed.then(()=>false,error=>error===reason);
  const operation = action==='transform'?writer.write('input'):action==='flush'?writer.close():
    action==='cancel'?stream.readable.cancel('original'):writer.abort('original');
  const failed = await operation.then(()=>false,error=>error===reason);
  const propagated = await opposite;
  if(reader!==undefined)reader.releaseLock();
  writer.releaseLock();
  console.log('CALLBACK_ADOPT',action,gets,calls,failed,propagated,
    stream.readable.locked,stream.writable.locked);
})();
"#;
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        for action in ["transform", "flush", "cancel", "abort"] {
            let program = source.replace("__ACTION__", action);
            assert_eq!(
                run(&program, lane),
                [format!("CALLBACK_ADOPT {action} 1 1 true true false false")]
            );
        }
    }
}
