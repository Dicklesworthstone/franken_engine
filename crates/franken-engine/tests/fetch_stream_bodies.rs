//! Fetch bodies share the canonical Web Streams ownership and byte machinery.
//!
//! Public fixtures run in the real parser/interpreter, in both profiles and
//! with GC stress. The companion Node runner is a reference oracle only.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    IfcRuntimeFlowDecision, InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig,
};
use frankenengine_engine::ifc_artifacts::{
    FlowPolicy, FlowPolicyEnforcement, FlowRule, IfcSchemaVersion, Label,
};
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::signature_preimage::{SIGNATURE_SENTINEL, Signature};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    HostIoResponse, InMemoryHostIoTranscript,
};

const HELPERS: &str = r#"
function check(value, message) { if (!value) throw new Error(message); }
function throwsType(action, message) {
  let failed = false;
  try { action(); } catch (error) { failed = error instanceof TypeError; }
  check(failed, message);
}
function rejectsType(promise, message) {
  check(promise instanceof Promise, 'body failure is a Promise');
  return promise.then(
    () => { throw new Error(message + ': unexpectedly succeeded'); },
    error => check(error instanceof TypeError, message)
  );
}
function owners(value) {
  return [new Response(value), new Request('https://example.test/body', {method: 'POST', body: value})];
}
"#;

fn lower(source: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "fetch-stream-bodies.js".into(),
                text: format!("{HELPERS}\n{source}"),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("Fetch stream fixture parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "fetch-stream-bodies.js"),
        &LoweringContext::new("fetch-stream-bodies", "native", "body-ownership"),
    )
    .expect("Fetch stream fixture lowers")
    .ir3
}

fn config(v8: bool, network: bool) -> InterpreterConfig {
    let mut config = if v8 {
        InterpreterConfig::v8_defaults()
    } else {
        InterpreterConfig::quickjs_defaults()
    };
    config.instruction_budget = 3_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    if network {
        config
            .granted_capabilities
            .insert(RuntimeCapability::NetworkEgress);
    }
    config
}

fn public_case(source: &str, expected: &[&str], network: bool) {
    let module = lower(source);
    for v8 in [false, true] {
        for stress in [None, Some(7)] {
            let mut core = InterpreterCore::new(config(v8, network), "fetch-stream-body");
            core.set_gc_stress_interval(stress);
            let result = core.execute(&module).unwrap_or_else(|error| {
                panic!("Fetch stream failed (v8={v8}, GC={stress:?}): {error}")
            });
            let lines: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(lines, expected, "v8={v8}, GC={stress:?}");
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes(),
                "Fetch stream accounting (v8={v8}, GC={stress:?})"
            );
        }
    }
}

const BODY_IDENTITY: &str = r#"
(async function () {
  for (const prototype of [Response.prototype, Request.prototype]) {
    const descriptor = Object.getOwnPropertyDescriptor(prototype, 'body');
    check(descriptor.enumerable && descriptor.configurable && descriptor.set === undefined, 'body descriptor');
    throwsType(() => descriptor.get.call({}), 'body getter authenticates receiver');
    throwsType(() => descriptor.get.call(new Proxy(new Response('x'), {})), 'body getter rejects proxy');
  }
  for (const value of ['hello', new Uint8Array([0, 255]), '']) {
    for (const owner of owners(value)) {
      const stream = owner.body;
      check(stream instanceof ReadableStream && stream === owner.body, 'stable canonical stream identity');
      check(!stream.locked && !owner.bodyUsed, 'observing body does not disturb or lock');
      const bytes = await owner.arrayBuffer();
      const expected = typeof value === 'string' ? new TextEncoder().encode(value) : value;
      check(new Uint8Array(bytes).join(',') === expected.join(','), 'stream body exact bytes');
      check(owner.body === stream && stream.locked && owner.bodyUsed, 'consumption retains stream identity and reader lock');
    }
  }
  for (const owner of [new Response(), new Response(null), Response.error(),
      Response.redirect('https://example.test/next'), new Request('https://example.test/')]) {
    check(owner.body === null && !owner.bodyUsed, 'null body identity');
    check(await owner.text() === '' && await owner.text() === '', 'null body can be consumed repeatedly');
    check(owner.body === null && !owner.bodyUsed, 'null body remains undisturbed');
  }
  console.log('body identity and null distinction');
})();
"#;

#[test]
fn body_getters_expose_stable_branded_streams_without_io_authority() {
    public_case(
        BODY_IDENTITY,
        &["body identity and null distinction"],
        false,
    );
}

const LOCK_AND_RELEASE: &str = r#"
(async function () {
  for (const owner of owners('hello')) {
    const stream = owner.body, reader = stream.getReader();
    check(stream.locked && !owner.bodyUsed, 'a reader lock alone is not disturbance');
    await rejectsType(owner.text(), 'locked body cannot be consumed');
    throwsType(() => owner.clone(), 'locked body cannot be cloned');
    check(!owner.bodyUsed, 'rejected consumption leaves lock-only body unused');
    reader.releaseLock();
    check(!stream.locked && !owner.bodyUsed, 'release restores unused body access');
    const completion = owner.text();
    check(owner.bodyUsed && stream.locked, 'consumption acquires and disturbs immediately');
    await rejectsType(owner.arrayBuffer(), 'concurrent body consumer rejected');
    check(await completion === 'hello', 'released body remains consumable');
  }
  const unobserved = new Response('late');
  check(await unobserved.text() === 'late', 'native conversion without prior body getter');
  check(unobserved.body instanceof ReadableStream && unobserved.body.locked && unobserved.bodyUsed,
    'late body getter exposes consumed stream');
  console.log('lock release and consumption ownership');
})();
"#;

#[test]
fn reader_locks_and_disturbance_share_body_consumption_ownership() {
    public_case(
        LOCK_AND_RELEASE,
        &["lock release and consumption ownership"],
        false,
    );
}

const READ_AND_CANCEL: &str = r#"
(async function () {
  for (const owner of owners('abc')) {
    const stream = owner.body, reader = stream.getReader();
    const pending = reader.read();
    check(owner.bodyUsed, 'read disturbs synchronously');
    const chunk = await pending;
    check(!chunk.done && chunk.value instanceof Uint8Array && chunk.value.join(',') === '97,98,99', 'default byte chunk');
    check((await reader.read()).done, 'byte stream ends');
    reader.releaseLock();
    check(!stream.locked && owner.bodyUsed, 'release does not undo disturbance');
    await rejectsType(owner.text(), 'read body is unusable');
    throwsType(() => owner.clone(), 'read body cannot be cloned');
  }
  for (const owner of owners('discard')) {
    const stream = owner.body, completion = stream.cancel({stop: true});
    check(owner.bodyUsed, 'cancel disturbs synchronously');
    await completion;
    check(!stream.locked, 'direct cancel does not acquire a reader');
    const reader = stream.getReader();
    check((await reader.read()).done, 'cancel discards buffered bytes');
    reader.releaseLock();
    await rejectsType(owner.bytes(), 'cancelled body is unusable');
  }
  const empty = new Response(''), reader = empty.body.getReader();
  check(!empty.bodyUsed, 'empty body starts undisturbed');
  check((await reader.read()).done && empty.bodyUsed, 'empty byte stream has no spurious zero-length chunk');
  reader.releaseLock();
  console.log('read and cancel share disturbance');
})();
"#;

#[test]
fn default_reads_and_cancellation_disturb_the_fetch_owner() {
    public_case(
        READ_AND_CANCEL,
        &["read and cancel share disturbance"],
        false,
    );
}

const BYOB_READS: &str = r#"
(async function () {
  for (const owner of owners(new Uint8Array([10, 20, 30, 40, 50]))) {
    const reader = owner.body.getReader({mode: 'byob'});
    const backing = new ArrayBuffer(8), view = new Uint8Array(backing, 2, 2);
    const first = await reader.read(view);
    check(backing.byteLength === 0, 'BYOB buffer transfers');
    check(!first.done && first.value.byteOffset === 2 && first.value.join(',') === '10,20', 'BYOB honors offset and capacity');
    check(owner.bodyUsed, 'BYOB read disturbs Fetch owner');
    const second = await reader.read(new Uint8Array(4));
    check(!second.done && second.value.join(',') === '30,40,50', 'BYOB preserves remaining bytes');
    const end = await reader.read(new Uint8Array(3));
    check(end.done && end.value.byteLength === 0, 'BYOB closes with empty view');
    reader.releaseLock();
    await rejectsType(owner.arrayBuffer(), 'BYOB consumed body is unusable');
  }
  const empty = new Response(''), reader = empty.body.getReader({mode: 'byob'});
  const result = await reader.read(new Uint8Array(4));
  check(result.done && result.value.byteLength === 0 && empty.bodyUsed, 'empty BYOB completion');
  reader.releaseLock();
  console.log('body byte streams support BYOB');
})();
"#;

#[test]
fn body_streams_use_native_byte_and_byob_readers() {
    public_case(BYOB_READS, &["body byte streams support BYOB"], false);
}

const CLONE_TEE: &str = r#"
(async function () {
  for (const owner of owners(new Uint8Array([1, 2, 3, 4]))) {
    const captured = owner.body, copy = owner.clone();
    check(owner.body !== captured && captured.locked, 'clone replaces owner stream with tee branch');
    check(!owner.body.locked && !copy.body.locked && !owner.bodyUsed && !copy.bodyUsed, 'tee branches begin usable');
    throwsType(() => captured.getReader(), 'captured pre-clone stream stays locked by tee');
    const reader = owner.body.getReader(), first = await reader.read();
    check(!first.done && first.value.join(',') === '1,2,3,4', 'first clone branch bytes');
    first.value[0] = 99;
    check(new Uint8Array(await copy.arrayBuffer()).join(',') === '1,2,3,4', 'clone byte branch is isolated');
    check((await reader.read()).done, 'original branch reaches end');
    reader.releaseLock();
    check(owner.bodyUsed && copy.bodyUsed, 'branches have independent disturbance');
  }
  const response = new Response('body', {status: 201, headers: {'x-source': 'original'}});
  const clone = response.clone();
  clone.headers.set('x-source', 'copy');
  check(response.status === clone.status && response.headers.get('x-source') === 'original', 'clone metadata is independent');
  check(await response.text() === 'body' && await clone.text() === 'body', 'unobserved bodies clone normally');
  console.log('clone uses independent tee branches');
})();
"#;

#[test]
fn clone_transfers_stream_ownership_to_independent_byte_branches() {
    public_case(CLONE_TEE, &["clone uses independent tee branches"], false);
}

const CLONE_CANCELLATION: &str = r#"
(async function () {
  const original = new Response('kept'), copy = original.clone();
  let cancelled = false;
  const completion = copy.body.cancel('one branch').then(() => { cancelled = true; });
  await Promise.resolve();
  check(copy.bodyUsed && !original.bodyUsed && !cancelled, 'one branch cancellation waits for tee source');
  check(await original.text() === 'kept', 'other clone branch survives cancellation');
  await completion;
  check(cancelled && original.bodyUsed, 'cancel settles once source finishes');
  const response = new Response('both'), sibling = response.clone();
  await Promise.all([response.body.cancel('left'), sibling.body.cancel('right')]);
  check(response.bodyUsed && sibling.bodyUsed, 'both branch cancellation completes');
  console.log('clone cancellation preserves live branch');
})();
"#;

#[test]
fn clone_branch_cancellation_obeys_shared_source_lifecycle() {
    public_case(
        CLONE_CANCELLATION,
        &["clone cancellation preserves live branch"],
        false,
    );
}

const REQUEST_TRANSFER: &str = r#"
(async function () {
  const original = new Request('https://example.test/body', {method: 'POST', body: 'transferred'});
  const captured = original.body, replacement = new Request(original);
  check(original.body === captured && captured.locked && original.bodyUsed, 'Request inheritance owns original stream');
  check(replacement.body !== captured && !replacement.body.locked && !replacement.bodyUsed, 'new Request owns proxy stream');
  await rejectsType(original.text(), 'inherited original cannot be consumed twice');
  check(await replacement.text() === 'transferred', 'inherited bytes survive transfer');
  const locked = new Request('https://example.test/locked', {method: 'POST', body: 'original'});
  const reader = locked.body.getReader();
  throwsType(() => new Request(locked), 'locked Request cannot transfer');
  check(!locked.bodyUsed, 'failed transfer preserves lock-only state');
  const overridden = new Request(locked, {body: 'replacement'});
  check(await overridden.text() === 'replacement' && !locked.bodyUsed, 'explicit body avoids consuming locked source');
  reader.releaseLock();
  check(await locked.text() === 'original', 'overridden original remains consumable');
  const unobserved = new Request('https://example.test/lazy', {method: 'POST', body: 'lazy transfer'});
  const inherited = new Request(unobserved);
  throwsType(() => inherited.body.getReader({mode: 'byob'}), 'inherited Request uses default proxy stream even before body observation');
  check(unobserved.bodyUsed && unobserved.body.locked && !inherited.bodyUsed, 'lazy inheritance has the same ownership state');
  check(await inherited.text() === 'lazy transfer', 'lazy proxy retains input bytes');
  console.log('Request inheritance transfers stream ownership');
})();
"#;

#[test]
fn request_inheritance_transfers_body_stream_but_explicit_replacement_preserves_source() {
    public_case(
        REQUEST_TRANSFER,
        &["Request inheritance transfers stream ownership"],
        false,
    );
}

const BODY_CONVERSIONS: &str = r#"
(async function () {
  const json = new Response('{"answer":42}'), jsonStream = json.body;
  check((await json.json()).answer === 42 && jsonStream.locked && json.bodyUsed, 'JSON consumes stream bytes');
  const blob = new Response('blob bytes', {headers: {'content-type': 'Text/Plain'}}), blobStream = blob.body;
  const pending = blob.blob();
  check(blob.bodyUsed && blobStream.locked, 'deferred blob reserves stream immediately');
  const result = await pending;
  check(result.type === 'text/plain' && await result.text() === 'blob bytes', 'Blob conversion uses consumed bytes and MIME');
  const form = new Response('a=one&a=two', {headers: {'content-type': 'application/x-www-form-urlencoded'}});
  const formStream = form.body, data = await form.formData();
  check(data.getAll('a').join(',') === 'one,two' && formStream.locked && form.bodyUsed, 'FormData consumes published stream');
  const invalid = new Response('{'), invalidStream = invalid.body;
  let syntax = false;
  try { await invalid.json(); } catch (error) { syntax = error instanceof SyntaxError; }
  check(syntax && invalid.bodyUsed && invalidStream.locked, 'conversion failure preserves stream disturbance');
  console.log('native body conversions consume streams');
})();
"#;

#[test]
fn native_body_conversions_share_published_stream_state() {
    public_case(
        BODY_CONVERSIONS,
        &["native body conversions consume streams"],
        false,
    );
}

// Native/spec regression, deliberately excluded from the Node oracle: Node
// 24.22.3's Undici calls the mutable public stream.tee() in cloneBody. Fetch
// instead specifies the Streams tee abstract operation, not a guest Get/Call.
const PRIVATE_OPERATIONS: &str = r#"
(async function () {
  const response = new Response('authenticated'), captured = response.body;
  const streamPrototype = Object.getPrototypeOf(captured);
  const readerPrototype = ReadableStreamDefaultReader.prototype;
  let calls = 0;
  function poison() { calls++; throw new Error('public stream method invoked'); }
  for (const name of ['getReader', 'tee', 'cancel']) {
    Object.defineProperty(streamPrototype, name, {value: poison, writable: true, configurable: true});
  }
  Object.defineProperty(readerPrototype, 'read', {value: poison, writable: true, configurable: true});
  const clone = response.clone();
  Object.defineProperty(response, 'body', {get: poison});
  Object.defineProperty(clone, 'bodyUsed', {get: poison});
  check(await Response.prototype.text.call(response) === 'authenticated', 'native original consumption bypasses public stream methods');
  check(await Response.prototype.text.call(clone) === 'authenticated', 'native clone consumption bypasses public stream methods');
  check(calls === 0, 'private stream operations have no guest property effects');
  console.log('private body operations resist tampering');
})();
"#;

#[test]
fn native_consumption_and_clone_ignore_mutable_public_stream_methods() {
    public_case(
        PRIVATE_OPERATIONS,
        &["private body operations resist tampering"],
        false,
    );
}

const LOCAL_FETCH_STREAMS: &str = r#"
(async function () {
  const response = await fetch('data:application/octet-stream,%00%ff%41');
  const stream = response.body, clone = response.clone();
  check(stream instanceof ReadableStream && stream.locked, 'fetched data response is tee-capable');
  check((await response.bytes()).join(',') === '0,255,65', 'data URL body bytes');
  const reader = clone.body.getReader({mode: 'byob'});
  check((await reader.read(new Uint8Array(5))).value.join(',') === '0,255,65', 'fetched clone BYOB');
  check((await reader.read(new Uint8Array(1))).done, 'fetched clone reaches end');
  reader.releaseLock();
  const url = URL.createObjectURL(new Blob(['abcdef']));
  const pending = fetch(url, {headers: {range: 'bytes=1-3'}});
  URL.revokeObjectURL(url);
  const partial = await pending;
  check(partial.status === 206 && partial.body instanceof ReadableStream, 'Blob range stream survives revocation');
  const values = [];
  for await (const chunk of partial.body) values.push(chunk.join(','));
  check(values.join(',') === '98,99,100' && partial.bodyUsed, 'async iteration consumes range snapshot');
  console.log('local Fetch responses expose byte streams');
})();
"#;

#[test]
fn local_fetch_snapshots_flow_through_canonical_body_streams() {
    public_case(
        LOCAL_FETCH_STREAMS,
        &["local Fetch responses expose byte streams"],
        true,
    );
}

const STREAM_CONSUMERS: &str = r#"
(async function () {
  const web = require('node:stream/web'), consumers = require('node:stream/consumers');
  const response = new Response('consumer bytes');
  check(response.body instanceof web.ReadableStream, 'Fetch and module share canonical stream brand');
  check(await consumers.text(response.body) === 'consumer bytes' && response.bodyUsed, 'stream consumer reads Fetch body');
  const request = new Request('https://example.test/', {method: 'POST', body: 'pipeline'});
  const chunks = [];
  await request.body.pipeTo(new web.WritableStream({write(value) { chunks.push(new TextDecoder().decode(value)); }}));
  check(chunks.join('') === 'pipeline' && request.bodyUsed && !request.body.locked, 'pipe releases reader but retains disturbance');
  console.log('Fetch interoperates with stream consumers');
})();
"#;

#[test]
fn fetch_streams_interoperate_with_existing_native_modules() {
    for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
        let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
            force_lane: Some(lane),
            ..OrchestratorConfig::default()
        });
        let package = ExtensionPackage {
            extension_id: "fetch-stream-consumers".into(),
            source: format!("{HELPERS}\n{STREAM_CONSUMERS}"),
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
        let result = orchestrator
            .execute(&package)
            .expect("native stream consumers complete");
        let lines: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(lines, ["Fetch interoperates with stream consumers"]);
    }
}

const RESPONSE_STREAM_INPUT: &str = r#"
function inputStream(parts) {
  let index = 0;
  return new ReadableStream({async pull(controller) {
    await Promise.resolve();
    if (index < parts.length) controller.enqueue(parts[index++]);
    if (index === parts.length) controller.close();
  }}, {highWaterMark: 0});
}
(async function () {
  let controller;
  const stream = new ReadableStream({start(value) { controller = value; }}, {highWaterMark: 0});
  const response = new Response(stream, {headers: {'content-type': 'text/plain'}});
  check(response.body === stream && !stream.locked && !response.bodyUsed, 'Response retains supplied stream identity');
  check(!response.headers.has('content-length'), 'unknown stream length stays unknown');
  const pending = response.text();
  check(stream.locked && response.bodyUsed, 'stream consumption starts synchronously');
  controller.enqueue(new Uint8Array([65, 195]));
  controller.enqueue(new Uint8Array([169]));
  controller.close();
  check(await pending === 'Aé', 'UTF-8 survives arbitrary chunk boundaries');
  const encoded = new TextEncoder();
  const json = new Response(inputStream([encoded.encode('{"answer":'), encoded.encode('42}')]));
  check((await json.json()).answer === 42, 'JSON consumes asynchronous source');
  const blob = await new Response(inputStream([encoded.encode('blob'), encoded.encode(' bytes')]),
    {headers: {'content-type': 'Text/Plain'}}).blob();
  check(blob.type === 'text/plain' && await blob.text() === 'blob bytes', 'Blob conversion retains bytes and MIME');
  const form = await new Response(inputStream([encoded.encode('a=one&'), encoded.encode('a=two')]),
    {headers: {'content-type': 'application/x-www-form-urlencoded'}}).formData();
  check(form.getAll('a').join(',') === 'one,two', 'FormData parses collected source');
  const original = new Response(inputStream([new Uint8Array([0, 255]), new Uint8Array([65])]));
  const captured = original.body, clone = original.clone();
  check(captured.locked && original.body !== captured && !original.bodyUsed && !clone.bodyUsed, 'supplied stream clones through tee');
  check((await original.bytes()).join(',') === '0,255,65', 'original supplied stream bytes');
  check((await clone.bytes()).join(',') === '0,255,65', 'cloned supplied stream bytes');
  console.log('Response accepts asynchronous stream bodies');
})();
"#;

#[test]
fn response_accepts_supplied_stream_identity_and_native_body_conversions_without_network() {
    public_case(
        RESPONSE_STREAM_INPUT,
        &["Response accepts asynchronous stream bodies"],
        false,
    );
}

const REQUEST_STREAM_INPUT: &str = r#"
(async function () {
  let pulls = 0, controller;
  const stream = new ReadableStream({start(value) { controller = value; }, pull() { pulls++; }}, {highWaterMark: 0});
  throwsType(() => new Request('https://example.test/', {method: 'POST', body: stream}), 'new stream body requires duplex');
  throwsType(() => new Request('https://example.test/', {method: 'POST', body: stream, duplex: 'full'}), 'unsupported duplex rejected');
  check(!stream.locked && pulls === 0, 'failed duplex validation does not consume input');
  const request = new Request('https://example.test/', {method: 'POST', body: stream, duplex: 'half'});
  check(request.body === stream && request.duplex === 'half' && !request.bodyUsed, 'Request retains supplied stream');
  const inherited = new Request(request);
  check(request.bodyUsed && stream.locked && !inherited.bodyUsed, 'inherited stream does not require new duplex option');
  controller.enqueue(new Uint8Array([0, 255, 65])); controller.close();
  check((await inherited.bytes()).join(',') === '0,255,65', 'inherited stream contents');
  for (const method of ['GET', 'HEAD']) {
    let attempts = 0;
    const invalid = new ReadableStream({pull() { attempts++; }}, {highWaterMark: 0});
    throwsType(() => new Request('https://example.test/', {method, body: invalid, duplex: 'half'}), method + ' with stream rejected');
    check(!invalid.locked && attempts === 0, 'invalid method preserves source');
    await invalid.cancel();
  }
  const body = new ReadableStream({start(value) { value.enqueue(new Uint8Array([88])); value.close(); }});
  const replacement = new Request(new Request('https://example.test/', {method: 'POST', body: 'old'}),
    {body, duplex: 'half'});
  check(replacement.body === body && await replacement.text() === 'X', 'explicit stream replacement');
  console.log('Request stream duplex and inheritance');
})();
"#;

#[test]
fn request_stream_extraction_requires_duplex_without_consuming_rejected_sources() {
    public_case(
        REQUEST_STREAM_INPUT,
        &["Request stream duplex and inheritance"],
        false,
    );
}

const STREAM_CONSTRUCTION_ORDER: &str = r#"
(async function () {
  const stream = new ReadableStream({}, {highWaterMark: 0});
  const reader = stream.getReader(), trace = [];
  throwsType(() => new Response(stream, {
    get headers() { trace.push('headers'); return {}; },
    get status() { trace.push('status'); return 200; },
    get statusText() { trace.push('statusText'); return ''; }
  }), 'locked response stream rejected');
  check(trace.join(',') === 'headers,status,statusText', 'Response dictionary converts before locked check');
  trace.length = 0;
  throwsType(() => new Request('https://example.test/', {
    get body() { trace.push('body'); return stream; },
    get duplex() { trace.push('duplex'); return 'half'; },
    get headers() { trace.push('headers'); return {}; },
    get method() { trace.push('method'); return 'POST'; },
    get window() { trace.push('window'); return null; }
  }), 'locked request stream rejected');
  check(trace.join(',') === 'body,duplex,headers,method,window', 'Request dictionary completes before locked check');
  const reason = {getter: true};
  let exact = false;
  try { new Response(stream, {get headers() { throw reason; }}); } catch (error) { exact = error === reason; }
  check(exact, 'dictionary exception precedes locked-state error');
  reader.releaseLock();
  const owner = new Response(stream);
  check(owner.body === stream && !owner.bodyUsed, 'failed construction did not consume released stream');
  await stream.cancel();
  throwsType(() => new Response(stream), 'disturbed stream cannot become Response body');
  throwsType(() => new Request('https://example.test/', {method: 'POST', body: stream, duplex: 'half'}),
    'disturbed stream cannot become Request body');
  const invalidStatus = new ReadableStream({}, {highWaterMark: 0});
  throwsType(() => new Response(invalidStatus, {status: 204}), 'null body status rejects supplied stream');
  check(!invalidStatus.locked, 'status rejection preserves source ownership');
  await invalidStatus.cancel();
  console.log('stream extraction preserves conversion order');
})();
"#;

#[test]
fn stream_lock_disturbance_checks_follow_dictionary_conversion_and_preserve_sources() {
    public_case(
        STREAM_CONSTRUCTION_ORDER,
        &["stream extraction preserves conversion order"],
        false,
    );
}

const STREAM_CHUNK_VALIDATION: &str = r#"
function oneChunk(chunk) {
  return new ReadableStream({start(controller) { controller.enqueue(chunk); controller.close(); }});
}
(async function () {
  const backing = new Uint8Array([9, 0, 255, 65, 9]);
  check((await new Response(oneChunk(backing.subarray(1, 4))).bytes()).join(',') === '0,255,65', 'byte view offsets');
  const shared = new Uint8Array(new SharedArrayBuffer(3)); shared.set([4, 5, 6]);
  check((await new Response(oneChunk(shared)).bytes()).join(',') === '4,5,6', 'shared Uint8Array chunk accepted');
  let getterCalls = 0;
  const spoof = {[Symbol.toStringTag]: 'Uint8Array', get buffer() { getterCalls++; return new ArrayBuffer(1); }};
  for (const chunk of ['text', new Uint8ClampedArray([1]), new DataView(new ArrayBuffer(1)), spoof]) {
    const response = new Response(oneChunk(chunk));
    await rejectsType(response.arrayBuffer(), 'non-Uint8Array chunk rejected');
    check(response.bodyUsed && response.body.locked, 'invalid chunk retains consumed ownership');
  }
  check(getterCalls === 0, 'chunk authentication ignores public shape');
  for (const startFailure of [false, true]) {
    const reason = {producer: startFailure};
    const response = new Response(new ReadableStream(startFailure ?
      {start(controller) { controller.error(reason); }} : {pull() { return Promise.reject(reason); }}, {highWaterMark: 0}));
    let exact = false;
    try { await response.text(); } catch (error) { exact = error === reason; }
    check(exact && response.bodyUsed, 'producer rejection preserves exact reason');
  }
  console.log('stream chunks authenticate bytes and errors');
})();
"#;

#[test]
fn stream_collectors_validate_byte_views_and_preserve_exact_producer_errors() {
    public_case(
        STREAM_CHUNK_VALIDATION,
        &["stream chunks authenticate bytes and errors"],
        false,
    );
}

// Native/spec regression: Node 24.22.3 snapshots this view after the producer
// returns and yields [99, 8]. Fetch's read-all-bytes chunk step copies it when
// delivered, before the producer can reuse the view.
const STREAM_REUSED_CHUNK: &str = r#"
(async function () {
  const bytes = new Uint8Array([7, 8]);
  let sent = false;
  const source = new ReadableStream({pull(controller) {
    if (!sent) { sent = true; controller.enqueue(bytes); bytes[0] = 99; }
    else controller.close();
  }}, {highWaterMark: 0});
  check((await new Response(source).bytes()).join(',') === '7,8', 'snapshot at chunk delivery');
  console.log('stream collector snapshots producer reuse');
})();
"#;

#[test]
fn stream_read_all_bytes_snapshots_before_producer_reuses_the_view() {
    public_case(
        STREAM_REUSED_CHUNK,
        &["stream collector snapshots producer reuse"],
        false,
    );
}

// Node 24.22.3's Undici abortFetch path does not reliably error local response
// bodies and can throw an uncaught internal TypeError. Keep the normative
// exact-abort-reason check native-only instead of adopting that behavior.
const LOCAL_RESPONSE_ABORT: &str = r#"
(async function () {
  for (const expose of [false, true]) {
    const controller = new AbortController(), reason = {abort: expose};
    const response = await fetch('data:,unconsumed', {signal: controller.signal});
    if (expose) check(response.body instanceof ReadableStream, 'materialized local body');
    controller.abort(reason);
    let exact = false;
    try { await response.text(); } catch (error) { exact = error === reason; }
    check(exact && response.bodyUsed, 'post-delivery abort errors local body with exact reason');
  }
  const controller = new AbortController(), reason = {blob: true};
  const url = URL.createObjectURL(new Blob(['snapshot']));
  const response = await fetch(url, {signal: controller.signal});
  URL.revokeObjectURL(url);
  const reader = response.body.getReader();
  controller.abort(reason);
  let exact = false;
  try { await reader.read(); } catch (error) { exact = error === reason; }
  check(exact && response.bodyUsed, 'post-delivery abort reaches Blob reader');
  const cloneAbort = new AbortController(), cloneReason = {clone: true};
  const original = await fetch('data:,cloned', {signal: cloneAbort.signal}), clone = original.clone();
  check(await original.text() === 'cloned', 'original clone branch reaches EOF');
  cloneAbort.abort(cloneReason);
  exact = false;
  try { await clone.text(); } catch (error) { exact = error === cloneReason; }
  check(exact && clone.bodyUsed, 'unread clone retains abort after original EOF');
  console.log('local response abort preserves reason');
})();
"#;

#[test]
fn local_response_bodies_remain_connected_to_the_fetch_abort_signal() {
    public_case(
        LOCAL_RESPONSE_ABORT,
        &["local response abort preserves reason"],
        true,
    );
}

const LOCAL_IGNORES_STREAM_UPLOAD: &str = r#"
(async function () {
  let pulls = 0, cancels = 0;
  const unused = new ReadableStream({pull() { pulls++; }, cancel() { cancels++; }}, {highWaterMark: 0});
  const response = await fetch('data:,local', {method: 'POST', body: unused, duplex: 'half'});
  check(await response.text() === 'local' && !unused.locked && pulls === 0 && cancels === 0,
    'data fetch does not wait for or consume direct stream upload');
  const inherited = new ReadableStream({}, {highWaterMark: 0});
  const request = new Request('data:,request', {method: 'POST', body: inherited, duplex: 'half'});
  check(await (await fetch(request)).text() === 'request', 'local Request fetch does not wait for EOF');
  check(request.bodyUsed && inherited.locked, 'Request transfer ownership is retained');
  const blobSource = new ReadableStream({}, {highWaterMark: 0});
  const url = URL.createObjectURL(new Blob(['blob']));
  await rejectsType(fetch(url, {method: 'POST', body: blobSource, duplex: 'half'}), 'Blob rejects POST before upload consumption');
  check(!blobSource.locked, 'invalid Blob method leaves direct source unlocked');
  URL.revokeObjectURL(url);
  console.log('local schemes do not drain ignored uploads');
})();
"#;

#[test]
fn local_fetch_does_not_wait_for_arbitrary_upload_stream_eof() {
    public_case(
        LOCAL_IGNORES_STREAM_UPLOAD,
        &["local schemes do not drain ignored uploads"],
        true,
    );
}

// Native/spec regression: local Fetch response abort handling in Node 24.22.3
// is unreliable, so this late-upload cancellation case is not a Node oracle.
const LOCAL_IGNORED_UPLOAD_ABORT: &str = r#"
(async function () {
  for (const first of [0, 1]) {
    const controllers = [new AbortController(), new AbortController()];
    const reason = {first};
    let pulls = 0, cancels = 0, observed;
    const source = new ReadableStream({
      pull() { pulls++; },
      cancel(value) { cancels++; observed = value; return new Promise(() => {}); }
    }, {highWaterMark: 0});
    for (let index = 0; index < controllers.length; index++) {
      const response = await fetch('data:,ignored', {
        method: 'POST', body: source, duplex: 'half', signal: controllers[index].signal
      });
      check(await response.text() === 'ignored', 'local fetch resolves without upload EOF');
      check(!source.locked && pulls === 0 && cancels === 0, 'completed local fetch leaves upload untouched');
    }
    controllers[first].abort(reason);
    check(cancels === 1 && observed === reason && pulls === 0,
      'either local request cancels its shared upload once with the exact reason');
    controllers[1 - first].abort({later: true});
    const reader = source.getReader();
    check((await reader.read()).done, 'cancellation closes the source without awaiting producer cleanup');
    check(cancels === 1 && observed === reason && pulls === 0, 'later abort does not cancel a terminal source again');
    reader.releaseLock();
  }
  console.log('ignored local uploads remain abortable after response completion');
})();
"#;

#[test]
fn ignored_local_uploads_follow_every_request_signal_after_response_completion() {
    public_case(
        LOCAL_IGNORED_UPLOAD_ABORT,
        &["ignored local uploads remain abortable after response completion"],
        true,
    );
}

#[derive(Debug, Default)]
struct CapturedUploads {
    requests: Mutex<Vec<HostIoRequest>>,
    replies: Mutex<VecDeque<Vec<u8>>>,
}

impl HostIoProvider for CapturedUploads {
    fn name(&self) -> &str {
        "fetch-stream-upload-boundary-fixture"
    }

    fn perform(&self, request: &HostIoRequest, _: &[HostIoCapability]) -> HostIoOutcome {
        assert!(matches!(request, HostIoRequest::NetworkRequest { .. }));
        self.requests.lock().unwrap().push(request.clone());
        Ok(HostIoResponse::NetworkRequest {
            response: self.replies.lock().unwrap().pop_front().unwrap_or_else(|| {
                b"HTTP/1.1 201 Created\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstored"
                    .to_vec()
            }),
        })
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        _: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        self.perform(request, granted)
    }
}

fn http_response(status: u16, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 {status} Fixture\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    response.extend_from_slice(body);
    response
}

#[test]
fn exposed_body_uploads_send_collected_bytes_once_and_replay_without_provider_calls() {
    // This exercises the real interpreter, stream collector and HTTP framing
    // against a recorded provider fixture. It is not a live-network test.
    let module = lower(
        r#"
        const request = new Request('http://example.test/upload', {
          method: 'POST', body: new Uint8Array([0, 255, 65]), headers: {'x-body': 'stream'}
        });
        const captured = request.body, copy = request.clone();
        check(captured.locked && !request.bodyUsed, 'clone leaves usable branch');
        const first = fetch(request);
        check(request.bodyUsed, 'Fetch immediately owns original upload');
        const second = rejectsType(fetch(request), 'upload cannot be sent twice');
        Promise.all([
          first.then(async response => {
            check(response.status === 201, 'provider response status');
            const body = response.body;
            check(await response.text() === 'stored' && body.locked, 'response also consumes canonical stream');
          }),
          copy.bytes().then(bytes => check(bytes.join(',') === '0,255,65', 'independent upload clone bytes')),
          second
        ]).then(() => console.log('stream upload and response complete'));
        "#,
    );
    for v8 in [false, true] {
        let provider = Arc::new(CapturedUploads::default());
        let transcript = Arc::new(InMemoryHostIoTranscript::recording());
        transcript.begin_execution().unwrap();
        let mut core = InterpreterCore::new(config(v8, true), "fetch-stream-upload");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(transcript.clone()));
        let result = core.execute(&module).expect("stream upload completes");
        let lines: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(lines, ["stream upload and response complete"]);
        let requests = provider.requests.lock().unwrap().clone();
        let [
            HostIoRequest::NetworkRequest {
                endpoint,
                payload,
                use_tls,
                ..
            },
        ] = requests.as_slice()
        else {
            panic!("exactly one complete HTTP effect expected: {requests:?}");
        };
        assert_eq!(endpoint, "example.test:80");
        assert!(!use_tls);
        let end = payload
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&payload[..end])
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.starts_with("post /upload http/1.1\r\n"));
        assert!(headers.contains("\r\ncontent-length: 3"));
        assert_eq!(&payload[end + 4..], &[0, 255, 65]);
        let entries = transcript.finish_execution().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed = InterpreterCore::new(config(v8, true), "fetch-stream-upload-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(provider.clone(), Some(replay.clone()));
        let replay_result = replayed.execute(&module).expect("stream upload replays");
        assert_eq!(replay_result.console_output, result.console_output);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(
            provider.requests.lock().unwrap().len(),
            1,
            "replay makes no fresh host call"
        );
        assert_eq!(
            replayed.estimated_memory_bytes(),
            replayed.recompute_estimated_memory_bytes()
        );
    }
}

#[test]
fn supplied_stream_uploads_validate_cancel_and_replay_at_the_host_boundary() {
    // The fixture executes native stream collection and HTTP framing, with a
    // transcript proving that failed uploads have no network effect and a
    // successful upload replays without calling the provider again.
    let module = lower(
        r#"
        (async function () {
          const controller = new AbortController(), reason = {stalled: true};
          let pulls = 0, cancels = 0, began;
          const started = new Promise(resolve => { began = resolve; });
          const stalled = new ReadableStream({
            pull() { pulls++; began(); return new Promise(() => {}); },
            cancel(value) {
              check(value === reason, 'producer receives exact abort reason');
              cancels++;
              return new Promise(() => {});
            }
          }, {highWaterMark: 0});
          const pending = fetch('http://example.test/stalled', {
            method: 'POST', body: stalled, duplex: 'half', signal: controller.signal
          });
          await started;
          controller.abort(reason);
          let exact = false;
          try { await pending; } catch (error) { exact = error === reason; }
          controller.abort({ignored: true});
          check(exact && pulls === 1 && cancels === 1 && stalled.locked,
            'stalled upload rejects before producer cancellation settles');

          const invalid = new ReadableStream({start(value) { value.enqueue('bad bytes'); value.close(); }});
          await rejectsType(fetch('http://example.test/invalid', {
            method: 'POST', body: invalid, duplex: 'half'
          }), 'invalid byte producer is rejected');
          const failure = {source: true};
          const broken = new ReadableStream({pull() { return Promise.reject(failure); }}, {highWaterMark: 0});
          exact = false;
          try { await fetch('http://example.test/broken', {method: 'POST', body: broken, duplex: 'half'}); }
          catch (error) { exact = error === failure; }
          check(exact, 'upload preserves producer exception identity');

          const backing = new Uint8Array([9, 0, 255, 65, 9]);
          const shared = new Uint8Array(new SharedArrayBuffer(2)); shared.set([13, 10]);
          const parts = [backing.subarray(1, 4), shared];
          let index = 0;
          const source = new ReadableStream({async pull(value) {
            await Promise.resolve();
            value.enqueue(parts[index++]);
            if (index === parts.length) value.close();
          }}, {highWaterMark: 0});
          const request = new Request('http://example.test/upload', {
            method: 'POST', body: source, duplex: 'half', headers: {'x-body': 'supplied-stream'}
          });
          check(request.body === source, 'supplied source identity before cloning');
          const copy = request.clone(), first = fetch(request);
          check(request.bodyUsed, 'Fetch transfers supplied upload immediately');
          await Promise.all([
            rejectsType(fetch(request), 'supplied upload cannot be sent twice'),
            copy.bytes().then(bytes => check(bytes.join(',') === '0,255,65,13,10', 'supplied clone bytes')),
            first.then(async response => check(response.status === 201 && await response.text() === 'stored',
              'supplied upload provider response'))
          ]);
          check(index === 2, 'producer emits each source chunk once');
          console.log('supplied stream upload completed after exact abort and source failures');
        })();
        "#,
    );
    for v8 in [false, true] {
        let provider = Arc::new(CapturedUploads::default());
        let transcript = Arc::new(InMemoryHostIoTranscript::recording());
        transcript.begin_execution().unwrap();
        let mut core = InterpreterCore::new(config(v8, true), "fetch-supplied-stream-upload");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(transcript.clone()));
        let result = core
            .execute(&module)
            .expect("supplied stream upload completes");
        let lines: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(
            lines,
            ["supplied stream upload completed after exact abort and source failures"]
        );
        let requests = provider.requests.lock().unwrap().clone();
        let [
            HostIoRequest::NetworkRequest {
                endpoint,
                payload,
                use_tls,
                ..
            },
        ] = requests.as_slice()
        else {
            panic!("only the successful byte stream reaches the host: {requests:?}");
        };
        assert_eq!(endpoint, "example.test:80");
        assert!(!use_tls);
        let end = payload
            .windows(4)
            .position(|bytes| bytes == b"\r\n\r\n")
            .unwrap();
        let headers = std::str::from_utf8(&payload[..end])
            .unwrap()
            .to_ascii_lowercase();
        assert!(headers.starts_with("post /upload http/1.1\r\n"));
        assert!(headers.contains("\r\ncontent-length: 5"));
        assert_eq!(&payload[end + 4..], &[0, 255, 65, 13, 10]);
        let entries = transcript.finish_execution().unwrap();
        assert_eq!(
            entries.len(),
            1,
            "failed producers and abort produce no network effect"
        );
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );

        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed =
            InterpreterCore::new(config(v8, true), "fetch-supplied-stream-upload-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(provider.clone(), Some(replay.clone()));
        let result_replayed = replayed.execute(&module).expect("supplied upload replays");
        assert_eq!(result_replayed.console_output, result.console_output);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(
            provider.requests.lock().unwrap().len(),
            1,
            "replay has no new host calls"
        );
        assert_eq!(
            replayed.estimated_memory_bytes(),
            replayed.recompute_estimated_memory_bytes()
        );
    }
}

#[test]
fn fetched_response_abort_reaches_lazy_bodies_and_pending_default_and_byob_readers() {
    let module = lower(
        r#"
        (async function () {
          for (const mode of ['lazy', 'default', 'byob']) {
            const controller = new AbortController(), reason = {mode};
            const response = await fetch('http://example.test/large', {signal: controller.signal});
            let result;
            if (mode === 'lazy') {
              controller.abort(reason);
              result = response.text();
            } else {
              const reader = mode === 'byob' ? response.body.getReader({mode}) : response.body.getReader();
              result = mode === 'byob' ? reader.read(new Uint8Array(131072), {min: 131072}) : reader.read();
              controller.abort(reason);
            }
            let exact = false;
            try { await result; } catch (error) { exact = error === reason; }
            check(exact && response.bodyUsed, 'abort reaches ' + mode + ' body with exact reason');
          }
          console.log('network response abort reaches pending body readers');
        })();
        "#,
    );
    let response = http_response(
        200,
        "Content-Type: application/octet-stream\r\n",
        &vec![65; 70000],
    );
    for v8 in [false, true] {
        let provider = Arc::new(CapturedUploads {
            requests: Mutex::new(Vec::new()),
            replies: Mutex::new(VecDeque::from(vec![response.clone(); 3])),
        });
        let mut config = config(v8, true);
        // Each later request depends on how the answer before it ended.
        config.public_network_origins =
            serde_json::from_str(r#"["http://example.test"]"#).expect("the origin is valid");
        let mut core = InterpreterCore::new(config, "fetch-response-stream-abort");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), None);
        let result = core
            .execute(&module)
            .expect("post-delivery abort fixture completes");
        let lines: Vec<_> = result
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect();
        assert_eq!(
            lines,
            ["network response abort reaches pending body readers"]
        );
        assert_eq!(provider.requests.lock().unwrap().len(), 3);
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }
}

#[test]
fn source_null_stream_upload_redirects_fail_except_when_303_discards_the_body() {
    // Fetch checks source-null body replayability before the 301/302 POST
    // rewrite. Only 303 can discard such a body and follow as GET.
    for status in [301, 302, 303, 307, 308] {
        let completion = if status == 303 {
            "check(response.status === 201 && response.redirected && await response.text() === 'stored', '303 follows GET');"
        } else {
            "throw new Error('nonreplayable source followed redirect');"
        };
        let rejection = if status == 303 {
            "throw error;"
        } else {
            "check(error instanceof TypeError, 'nonreplayable stream redirect fails');"
        };
        let module = lower(&format!(
            "const source = new ReadableStream({{start(value) {{ value.enqueue(new Uint8Array([0,255,65])); value.close(); }}}});\n\
             fetch('http://example.test/source', {{method:'POST', body:source, duplex:'half',\n\
             headers:{{'Content-Type':'application/octet-stream','X-Keep':'yes'}}}})\n\
             .then(async response => {{ {completion} }}, error => {{ {rejection} }})\n\
             .then(() => console.log('stream redirect {status} completed'));"
        ));
        for v8 in [false, true] {
            let provider = Arc::new(CapturedUploads {
                requests: Mutex::new(Vec::new()),
                replies: Mutex::new(VecDeque::from([http_response(
                    status,
                    "Location: /target\r\n",
                    b"",
                )])),
            });
            let mut settings = config(v8, true);
            // Redirect locations carry Internal network provenance. Authorize
            // this fixture's next egress explicitly so a policy refusal cannot
            // masquerade as the required source-replayability error.
            settings.ifc_flow_policy = Some(FlowPolicy {
                policy_id: "fetch-stream-redirect-test".into(),
                extension_id: "fetch-stream-redirect-test".into(),
                label_classes: [Label::Public, Label::Internal].into_iter().collect(),
                clearance_classes: [Label::Public, Label::Internal].into_iter().collect(),
                allowed_flows: vec![FlowRule {
                    source_label: Label::Internal,
                    sink_clearance: Label::Public,
                }],
                prohibited_flows: vec![],
                declassification_routes: vec![],
                enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
                epoch_id: 1,
                schema_version: IfcSchemaVersion::CURRENT,
                signature: Signature::from_bytes(SIGNATURE_SENTINEL),
            });
            let mut core = InterpreterCore::new(settings, "fetch-stream-redirect");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), None);
            let result = core
                .execute(&module)
                .expect("stream redirect fixture completes");
            let lines: Vec<_> = result
                .console_output
                .iter()
                .map(|entry| entry.message.as_str())
                .collect();
            assert_eq!(lines, [format!("stream redirect {status} completed")]);
            let requests = provider.requests.lock().unwrap();
            assert_eq!(
                requests.len(),
                if status == 303 { 2 } else { 1 },
                "status={status}"
            );
            if status == 303 {
                let HostIoRequest::NetworkRequest { payload, .. } = &requests[1] else {
                    unreachable!()
                };
                let end = payload
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                    .unwrap();
                let headers = std::str::from_utf8(&payload[..end])
                    .unwrap()
                    .to_ascii_lowercase();
                assert!(headers.starts_with("get /target http/1.1\r\n"));
                assert!(headers.contains("\r\nx-keep: yes"));
                assert!(!headers.contains("\r\ncontent-type:"));
                assert!(!headers.contains("\r\ncontent-length: 3"));
                assert!(payload[end + 4..].is_empty());
            }
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }
}

fn lower_with_secret(source: &str) -> Ir3Module {
    let mut module = lower(source);
    let mut replaced = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str() == Some("__fetch_stream_secret__")
        {
            *instruction = Ir3Instruction::Move { dst, src: 255 };
            replaced += 1;
        }
    }
    assert_eq!(replaced, 1, "exactly one authenticated classified input");
    module
}

#[test]
fn supplied_stream_uploads_cannot_supply_network_authority() {
    let module = lower(
        "const source = new ReadableStream({pull() { throw new Error('must not read without authority'); }}, {highWaterMark:0});\
         fetch('http://example.test/denied', {method:'POST', body:source, duplex:'half'});",
    );
    for v8 in [false, true] {
        let provider = Arc::new(CapturedUploads::default());
        let mut core = InterpreterCore::new(config(v8, false), "fetch-stream-denied-authority");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), None);
        let error = core
            .execute(&module)
            .expect_err("supplied source cannot grant network authority");
        assert!(
            matches!(&error, InterpreterError::CapabilityDenied { capability }
            if capability == "net:request"),
            "{error}"
        );
        assert!(provider.requests.lock().unwrap().is_empty());
        assert!(core.console_output().is_empty());
    }
}

#[test]
fn supplied_chunks_and_post_delivery_abort_reasons_retain_classification() {
    for (source, network, sink) in [
        (
            "const secret = '__fetch_stream_secret__';\
             const source = new ReadableStream({start(value) { value.enqueue(new TextEncoder().encode(secret)); value.close(); }});\
             new Response(source).text().then(value => console.log(value));",
            false,
            "console:log",
        ),
        (
            "const secret = '__fetch_stream_secret__';\
             (async function () { const controller = new AbortController();\
             const response = await fetch('data:,public', {signal:controller.signal});\
             const body = response.body; controller.abort(secret);\
             try { await body.getReader().read(); } catch (error) { console.log(error); } })();",
            true,
            "console:log",
        ),
        (
            "const secret = '__fetch_stream_secret__';\
             const source = new ReadableStream({start(value) { value.enqueue(new TextEncoder().encode(secret)); value.close(); }});\
             fetch('http://example.test/private', {method:'POST', body:source, duplex:'half'});",
            true,
            "net:request",
        ),
    ] {
        let module = lower_with_secret(source);
        for v8 in [false, true] {
            let provider = Arc::new(CapturedUploads::default());
            let mut core =
                InterpreterCore::new(config(v8, network), "fetch-supplied-stream-private");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), None);
            core.seed_register(255, Value::str("classified")).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("stream or abort provenance cannot reach a public sink");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == &format!("{sink}:confidentiality")),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert!(provider.requests.lock().unwrap().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == sink
                    && entry.source_label == Label::Secret
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
        }
    }
}

#[test]
fn stream_bytes_and_cloned_body_conversions_retain_confidentiality() {
    for operation in [
        "response.body.getReader().read().then(item => console.log(item.value[0]));",
        "response.clone().text().then(value => console.log(value));",
        "response.body.getReader({mode:'byob'}).read(new Uint8Array(8)).then(item => console.log(item.value.length));",
    ] {
        let module = lower_with_secret(&format!(
            "const secret = '__fetch_stream_secret__'; const response = new Response(secret); {operation}"
        ));
        for v8 in [false, true] {
            let mut core = InterpreterCore::new(config(v8, false), "fetch-stream-private-bytes");
            core.seed_register(255, Value::str("classified")).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("stream provenance must not reach console");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == "console:log"
                    && entry.source_label == Label::Secret
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
        }
    }
}

#[test]
fn private_stream_disturbance_cannot_be_observed_through_public_body_used() {
    let module = lower_with_secret(
        "const response = new Response('public'); const body = response.body;\
         const gate = '__fetch_stream_secret__';\
         if (gate) body.getReader().read();\
         console.log(response.bodyUsed);",
    );
    for v8 in [false, true] {
        let mut core = InterpreterCore::new(config(v8, false), "fetch-stream-private-state");
        core.seed_register(255, Value::Bool(true)).unwrap();
        core.set_register_label(255, Label::Secret).unwrap();
        let error = core
            .execute(&module)
            .expect_err("stream disturbance provenance must be retained");
        assert!(
            matches!(&error, InterpreterError::CapabilityDenied { capability }
            if capability == "console:log:confidentiality"),
            "{error}"
        );
        assert!(core.console_output().is_empty());
        assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
            entry.capability == "console:log"
                && entry.source_label == Label::Secret
                && entry.decision == IfcRuntimeFlowDecision::Denied
        }));
    }
}
