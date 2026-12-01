//! Fetch bodies share the canonical Web Streams ownership and byte machinery.
//!
//! Public fixtures run in the real parser/interpreter, in both profiles and
//! with GC stress. The companion Node runner is a reference oracle only.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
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
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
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

#[derive(Debug, Default)]
struct CapturedUploads {
    requests: Mutex<Vec<HostIoRequest>>,
}

impl HostIoProvider for CapturedUploads {
    fn name(&self) -> &str {
        "fetch-stream-upload-boundary-fixture"
    }

    fn perform(&self, request: &HostIoRequest, _: &[HostIoCapability]) -> HostIoOutcome {
        assert!(matches!(request, HostIoRequest::NetworkRequest { .. }));
        self.requests.lock().unwrap().push(request.clone());
        Ok(HostIoResponse::NetworkRequest {
            response:
                b"HTTP/1.1 201 Created\r\nContent-Length: 6\r\nConnection: close\r\n\r\nstored"
                    .to_vec(),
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
