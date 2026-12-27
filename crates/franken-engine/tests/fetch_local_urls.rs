//! Native data: and blob: Fetch through the canonical parser/interpreter.
//!
//! Local URLs retain Fetch's existing NetworkEgress gate but produce no host
//! I/O. The companion Node runner checks observable reference behavior only.
#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    IfcRuntimeFlowDecision, InterpreterConfig, InterpreterCore, InterpreterError, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    InMemoryHostIoTranscript,
};

const HELPERS: &str = r#"
function check(value, message) { if (!value) throw new Error(message); }
function hex(value) {
  return Array.from(new Uint8Array(value), byte => byte.toString(16).padStart(2, '0')).join('');
}
function rejectedType(promise) {
  check(promise instanceof Promise, 'Fetch failure must be a Promise');
  return promise.then(
    () => { throw new Error('Fetch unexpectedly succeeded'); },
    error => check(error instanceof TypeError, 'Fetch failure TypeError')
  );
}
"#;

fn lower(source: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "fetch-local-urls.js".into(),
                text: format!("{HELPERS}\n{source}"),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("local Fetch fixture parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "fetch-local-urls.js"),
        &LoweringContext::new("fetch-local-urls", "native", "existing-fetch-authority"),
    )
    .expect("local Fetch fixture lowers")
    .ir3
}

fn config(v8: bool, fetch_authority: bool) -> InterpreterConfig {
    let mut config = if v8 {
        InterpreterConfig::v8_defaults()
    } else {
        InterpreterConfig::quickjs_defaults()
    };
    config.instruction_budget = 2_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    if fetch_authority {
        config
            .granted_capabilities
            .insert(RuntimeCapability::NetworkEgress);
    }
    config
}

#[derive(Debug, Default)]
struct NoHostIo {
    calls: AtomicUsize,
}

impl HostIoProvider for NoHostIo {
    fn name(&self) -> &str {
        "local-fetch-must-not-use-host-io"
    }

    fn perform(&self, request: &HostIoRequest, _: &[HostIoCapability]) -> HostIoOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
        panic!("local Fetch attempted a host effect: {request:?}");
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

fn recording() -> Arc<InMemoryHostIoTranscript> {
    let recorder = Arc::new(InMemoryHostIoTranscript::recording());
    recorder.begin_execution().unwrap();
    recorder
}

fn assert_accounting(core: &InterpreterCore) {
    assert_eq!(
        core.estimated_memory_bytes(),
        core.recompute_estimated_memory_bytes(),
        "local response snapshot/task accounting"
    );
}

fn public_case(source: &str, expected: &[&str]) {
    public_case_with_extra_caps(source, expected, &[]);
}

fn public_case_with_extra_caps(source: &str, expected: &[&str], extra_caps: &[RuntimeCapability]) {
    let module = lower(source);
    for v8 in [false, true] {
        for stress in [None, Some(7)] {
            let provider = Arc::new(NoHostIo::default());
            let recorder = recording();
            let mut settings = config(v8, true);
            settings
                .granted_capabilities
                .extend(extra_caps.iter().copied());
            let mut core = InterpreterCore::new(settings, "fetch-local-public");
            core.set_gc_stress_interval(stress);
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core.execute(&module).unwrap_or_else(|error| {
                panic!("local Fetch failed (v8={v8}, GC={stress:?}): {error}")
            });
            let output: Vec<_> = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect();
            assert_eq!(output, expected, "v8={v8}, GC={stress:?}");
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

/// The answers of Node v22.24.0; v26.15.1 begins the text about `5` with
/// `undefined:`, which `fixtures/web_fetch/request.cjs` compares.
#[test]
fn a_fetch_that_needs_no_server_answers_as_node_does() {
    let invalid = |url: &str| {
        format!(
            "TypeError: Failed to parse URL from {url} | TypeError: Invalid URL \
             {{\"code\":\"ERR_INVALID_URL\",\"input\":\"{url}\"}}"
        )
    };
    let failed = |cause: &str| format!("TypeError: fetch failed | Error: {cause} {{}}");
    let plain = |text: &str| format!("{text} | undefined undefined");
    let rows = [
        ("fetch('/api')", invalid("/api")),
        ("fetch(5)", invalid("5")),
        ("fetch()", invalid("undefined")),
        (
            "fetch('http://a:b@c/')",
            plain(
                "TypeError: Request cannot be constructed from a URL that includes credentials: \
                 http://a:b@c/",
            ),
        ),
        (
            "fetch(Symbol('s'))",
            plain("TypeError: Cannot convert a Symbol value to a string"),
        ),
        ("fetch('ftp://a/b')", failed("unknown scheme")),
        ("fetch('foo:bar')", failed("unknown scheme")),
        ("fetch('javascript:1')", failed("unknown scheme")),
        ("fetch('ws://a.test/')", failed("unknown scheme")),
        (
            "fetch('about:blank')",
            failed("about scheme is not supported"),
        ),
        ("fetch('file:///a')", failed("not implemented... yet...")),
        ("fetch('http://a.test:25/')", failed("bad port")),
        ("fetch('https://a.test:10080/')", failed("bad port")),
        ("fetch('data:nope')", failed("failed to fetch the data URL")),
        (
            "fetch('data:text/plain;base64,a')",
            failed("failed to fetch the data URL"),
        ),
        ("fetch('blob:nodedata:1')", failed("invalid method")),
        (
            "fetch('data:,x', {integrity: 'sha256-AAAA'})",
            failed("integrity mismatch"),
        ),
        (
            "fetch('data:,x', {method: 'a b'})",
            plain("TypeError: 'a b' is not a valid HTTP method."),
        ),
        (
            "fetch('data:,x', {cache: 'only-if-cached'})",
            plain("TypeError: 'only-if-cached' can be set only with 'same-origin' mode"),
        ),
        (
            "fetch('data:,x', 5)",
            plain(
                "TypeError: Request constructor: Expected 5 to be one of: Null, Undefined, Object.",
            ),
        ),
        (
            "fetch('data:,x', {signal: AbortSignal.abort()})",
            plain("AbortError: This operation was aborted"),
        ),
        (
            "fetch('data:,x', {method: 'POST', body: 'y'})",
            "200 basic x".into(),
        ),
        ("fetch('data:,x', {mode: 'no-cors'})", "200 basic x".into()),
        (
            "fetch('data:,x', {mode: 'same-origin'})",
            "200 basic x".into(),
        ),
        (
            "fetch('data:,x', {cache: 'no-store', credentials: 'include', keepalive: true, \
             referrerPolicy: 'origin', referrer: 'http://a.test/', priority: 'high'})",
            "200 basic x".into(),
        ),
    ];
    let calls: Vec<_> = rows
        .iter()
        .map(|(call, _)| format!("() => {call}"))
        .collect();
    let expected: Vec<_> = rows.iter().map(|(_, told)| told.as_str()).collect();
    public_case(
        &format!(
            r#"
(async () => {{
  for (const call of [{}]) {{
    await call().then(
      async (r) => console.log(r.status, r.type, await r.text()),
      (e) => console.log(`${{e}} | ${{e.cause}} ${{JSON.stringify(e.cause)}}`),
    );
  }}
}})();
"#,
            calls.join(", ")
        ),
        &expected,
    );
}

const DATA_DECODING: &str = r#"
const cases = [
  ['data:,abc?x=1#fragment', 'text/plain;charset=US-ASCII', '6162633f783d31', 'data:,abc?x=1'],
  ['data:;charset=UTF-8,%C3%A9', 'text/plain;charset=UTF-8', 'c3a9', 'data:;charset=UTF-8,%C3%A9'],
  ['data:bad,%ff%00+', 'text/plain;charset=US-ASCII', 'ff002b', 'data:bad,%ff%00+'],
  ['data:TEXT/PLAIN;Charset="UTF-8",hello', 'text/plain;charset=UTF-8', '68656c6c6f', 'data:TEXT/PLAIN;Charset="UTF-8",hello'],
  ['data:;base64,YQ', 'text/plain;charset=US-ASCII', '61', 'data:;base64,YQ'],
  ['data:;BASE64,Y WJj%0A', 'text/plain;charset=US-ASCII', '616263', 'data:;BASE64,Y WJj%0A'],
  ['data:; base64,YWI=', 'text/plain;charset=US-ASCII', '6162', 'data:; base64,YWI='],
  ['data:text/plain;base64,', 'text/plain', '', 'data:text/plain;base64,'],
  ['data:,%ZZ%2%2G%', 'text/plain;charset=US-ASCII', '255a5a253225324725', 'data:,%ZZ%2%2G%']
];
Promise.all(cases.map(async ([url, type, bytes, finalURL]) => {
  const response = await fetch(url);
  check(response instanceof Response && response.status === 200 && response.statusText === 'OK', 'data response status');
  check(response.ok && response.type === 'basic' && !response.redirected, 'data response metadata');
  check(response.url === finalURL && response.headers.get('content-type') === type, 'data URL and MIME');
  check(!response.headers.has('content-length'), 'data URL has no synthetic length header');
  check(!response.bodyUsed, 'data body starts unused');
  check(hex(await response.arrayBuffer()) === bytes && response.bodyUsed, 'exact decoded bytes');
})).then(() => console.log('data decoding'));
"#;

#[test]
fn data_urls_decode_bytes_base64_mime_queries_and_fragments() {
    public_case(DATA_DECODING, &["data decoding"]);
}

const DATA_FAILURES: &str = r#"
Promise.all([
  'data:text/plain',
  'data:;base64,YQ=',
  'data:;base64,YQ===',
  'data:;base64,A',
  'data:;base64,YQ-_',
  'data:;base64,YQ%0B==',
  'data:;base64,YQ%ff=='
].map(url => rejectedType(fetch(url)))).then(() => console.log('malformed data rejected'));
"#;

#[test]
fn malformed_data_and_nonforgiving_base64_inputs_reject_without_host_effects() {
    public_case(DATA_FAILURES, &["malformed data rejected"]);
}

const REQUESTS_AND_BODY: &str = r#"
const request = new Request('data:text/plain,answer', {method: 'POST', body: 'ignored upload'});
const sent = fetch(request);
check(request.bodyUsed, 'local Fetch consumes the Request body synchronously');
const reused = rejectedType(fetch(request));
Promise.all([
  sent.then(async response => {
    const copy = response.clone();
    check(!response.bodyUsed && !copy.bodyUsed, 'clone bodies begin unused');
    check(await response.text() === 'answer' && response.bodyUsed, 'original body consumed');
    check(!copy.bodyUsed && hex(await copy.arrayBuffer()) === '616e73776572', 'clone owns independent bytes');
    await rejectedType(response.text());
    try { response.clone(); throw new Error('used response cloned'); }
    catch (error) { check(error instanceof TypeError, 'used clone fails'); }
  }),
  reused,
  fetch('data:,head payload', {method: 'HEAD'}).then(async response => {
    check(await response.text() === '' && !response.bodyUsed, 'HEAD has null body');
    check((await response.arrayBuffer()).byteLength === 0 && !response.bodyUsed, 'null body is reusable');
  }),
  fetch('data:,put response', {method: 'PUT', body: new Uint8Array([9])}).then(async response => {
    check(await response.text() === 'put response', 'data response does not echo uploaded bytes');
  }),
  fetch('data:,').then(async response => {
    check(await response.text() === '' && response.bodyUsed, 'empty data payload remains non-null');
    await rejectedType(response.text());
  }),
  fetch('data:application/json,%7B%22value%22%3A7%7D').then(async response => {
    check((await response.json()).value === 7, 'native JSON body conversion');
  })
]).then(() => console.log('request and body lifecycle'));
"#;

#[test]
fn local_request_methods_clone_consumption_and_null_bodies_use_native_fetch_state() {
    public_case(REQUESTS_AND_BODY, &["request and body lifecycle"]);
}

const BLOB_METADATA: &str = r#"
const source = new Uint8Array([0, 255, 65, 66]);
const blob = new Blob([source], {type: 'APPLICATION/OCTET-STREAM'});
source.fill(1);
const url = URL.createObjectURL(blob);
for (const name of ['size', 'type', 'arrayBuffer', 'text']) {
  Object.defineProperty(blob, name, {get() { throw new Error('public Blob property read'); }});
}
const fileURL = URL.createObjectURL(new File(['file'], 'name.txt', {type: 'TEXT/PLAIN'}));
const emptyTypeURL = URL.createObjectURL(new Blob(['x']));
Promise.all([
  fetch(url + '#ignored').then(async response => {
    check(response.status === 200 && response.statusText === 'OK' && response.type === 'basic', 'Blob status');
    check(response.url === url && !response.redirected, 'Blob URL strips fragment');
    check(response.headers.get('content-type') === 'application/octet-stream', 'private Blob MIME');
    check(response.headers.get('content-length') === '4' && !response.headers.has('content-range'), 'Blob length');
    for (const mutate of [
      () => response.headers.set('x-test', 'x'),
      () => response.headers.append('x-test', 'x'),
      () => response.headers.delete('content-type')
    ]) {
      try { mutate(); throw new Error('network-style headers were mutable'); }
      catch (error) { check(error instanceof TypeError, 'immutable response headers'); }
    }
    check(hex(await response.arrayBuffer()) === '00ff4142', 'immutable native Blob snapshot');
  }),
  fetch(fileURL).then(async response => {
    check(response.headers.get('content-type') === 'text/plain' && await response.text() === 'file', 'File Blob payload');
  }),
  fetch(emptyTypeURL).then(async response => {
    check(response.headers.has('content-type') && response.headers.get('content-type') === '', 'empty Blob MIME header');
    check(await response.text() === 'x', 'typeless Blob bytes');
  })
]).then(() => {
  URL.revokeObjectURL(url); URL.revokeObjectURL(fileURL); URL.revokeObjectURL(emptyTypeURL);
  console.log('blob metadata and private snapshots');
});
"#;

#[test]
fn object_urls_fetch_native_blob_and_file_snapshots_with_immutable_headers() {
    public_case(BLOB_METADATA, &["blob metadata and private snapshots"]);
}

const BLOB_RANGES: &str = r#"
const url = URL.createObjectURL(new Blob(['abcdef'], {type: 'text/plain'}));
const cases = [
  ['bytes=1-3', 'bcd', 'bytes 1-3/6'],
  ['bytes=-2', 'ef', 'bytes 4-5/6'],
  ['bytes=-0', '', 'bytes 6-5/6'],
  ['bytes=-10', 'cdef', 'bytes -4-5/6'],
  ['bytes=0-99', 'abcdef', 'bytes 0-5/6'],
  ['bytes=0-0', 'a', 'bytes 0-0/6']
];
Promise.all(cases.map(async ([range, expected, contentRange]) => {
  const response = await fetch(url, {headers: {Range: range}});
  check(response.status === 206 && response.statusText === 'Partial Content' && response.ok, 'partial status');
  check(response.headers.get('content-range') === contentRange, 'exact content range');
  check(response.headers.get('content-length') === String(expected.length), 'partial content length');
  check(response.headers.get('content-type') === 'text/plain', 'partial MIME type');
  check(await response.text() === expected, 'partial bytes');
})).then(() => { URL.revokeObjectURL(url); console.log('blob single ranges'); });
"#;

#[test]
fn blob_single_ranges_support_closed_suffix_and_clamped_end_forms() {
    public_case(BLOB_RANGES, &["blob single ranges"]);
}

#[test]
fn blob_open_ranges_follow_the_fetch_standard() {
    // https://fetch.spec.whatwg.org/#concept-parse-single-range-header-value
    // permits an omitted end, and scheme fetch clamps it to fullLength - 1.
    // Node 24.22.3 rejects this valid form, so it is intentionally separate
    // from the fixtures executed by the Node reference runner.
    public_case(
        r#"
const url = URL.createObjectURL(new Blob(['abcdef']));
fetch(url, {headers: {Range: 'bytes=2-'}}).then(async response => {
  check(response.status === 206, 'open range status');
  check(response.headers.get('content-range') === 'bytes 2-5/6', 'open range bounds');
  check(response.headers.get('content-length') === '4', 'open range length');
  check(await response.text() === 'cdef', 'open range bytes');
  URL.revokeObjectURL(url);
  console.log('open blob range');
});
"#,
        &["open blob range"],
    );
}

const BLOB_FAILURES: &str = r#"
const url = URL.createObjectURL(new Blob(['abcdef']));
const revoked = URL.createObjectURL(new Blob(['gone']));
URL.revokeObjectURL(revoked);
Promise.all([
  rejectedType(fetch(url + '?different-entry')),
  rejectedType(fetch(revoked)),
  rejectedType(fetch('blob:nodedata:00000000-0000-4000-8000-ffffffffffff')),
  rejectedType(fetch(url, {method: 'HEAD'})),
  rejectedType(fetch(url, {method: 'POST', body: 'upload'})),
  ...['bytes=6-6', 'bytes=7-', 'bytes=3-1', 'bytes=0-1,3-4', 'Bytes=1-2', 'bytes=x-y'].map(
    range => rejectedType(fetch(url, {headers: {Range: range}}))
  )
]).then(() => { URL.revokeObjectURL(url); console.log('blob failures'); });
"#;

#[test]
fn revoked_missing_queried_and_invalid_range_blob_urls_reject_locally() {
    public_case(BLOB_FAILURES, &["blob failures"]);
}

const REVOCATION_SNAPSHOT: &str = r#"
const url = URL.createObjectURL(new Blob(['captured']));
const started = fetch(url);
URL.revokeObjectURL(url);
Promise.all([
  started.then(async response => {
    const clone = response.clone();
    check(await response.text() === 'captured', 'in-flight fetch owns pre-revocation bytes');
    check(await clone.text() === 'captured', 'clone retains snapshot after revocation');
  }),
  rejectedType(fetch(url))
]).then(() => console.log('revocation preserves in-flight snapshot'));
"#;

#[test]
fn revocation_invalidates_later_fetches_without_destroying_a_pending_snapshot() {
    public_case(
        REVOCATION_SNAPSHOT,
        &["revocation preserves in-flight snapshot"],
    );
}

const ABORT_REASONS: &str = r#"
const url = URL.createObjectURL(new Blob(['abc']));
const jobs = [];
for (const input of ['data:,abc', url]) {
  const pre = new AbortController();
  const preReason = {};
  pre.abort(preReason);
  jobs.push(fetch(input, {signal: pre.signal}).then(
    () => { throw new Error('pre-aborted local fetch succeeded'); },
    error => check(error === preReason, 'pre-abort reason identity')
  ));
  const late = new AbortController();
  const lateReason = {};
  const pending = fetch(input, {signal: late.signal});
  late.abort(lateReason);
  jobs.push(pending.then(
    () => { throw new Error('synchronously aborted local fetch succeeded'); },
    error => check(error === lateReason, 'abort before completion reason identity')
  ));
}
for (const [input, init] of [
  ['data:;base64,YQ=', {}],
  ['data:,abc', {integrity: 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}],
  [url, {headers: {Range: 'bytes=30-40'}}],
  [url + '?missing', {}],
  [url, {method: 'HEAD'}]
]) {
  const controller = new AbortController();
  const reason = {};
  init.signal = controller.signal;
  const pending = fetch(input, init);
  controller.abort(reason);
  jobs.push(pending.then(
    () => { throw new Error('aborted invalid local fetch succeeded'); },
    error => check(error === reason, 'abort wins queued local decode/range/integrity failure')
  ));
}
Promise.all(jobs).then(() => { URL.revokeObjectURL(url); console.log('abort reason identity'); });
"#;

#[test]
fn abort_reason_identity_wins_before_deferred_local_success_or_failure() {
    public_case(ABORT_REASONS, &["abort reason identity"]);
}

const INTEGRITY: &str = r#"
const good = 'sha256-ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=';
const bad = 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
const url = URL.createObjectURL(new Blob(['abc']));
const jobs = [];
for (const input of ['data:text/plain;base64,YWJj', url]) {
  jobs.push(fetch(input, {integrity: good}).then(async response => {
    check(!response.bodyUsed, 'integrity does not disturb response body');
    check(await response.text() === 'abc', 'integrity verifies decoded/snapshotted local bytes');
  }));
  jobs.push(rejectedType(fetch(input, {integrity: bad})));
}
Promise.all(jobs).then(() => { URL.revokeObjectURL(url); console.log('local integrity'); });
"#;

#[test]
fn local_responses_verify_integrity_over_exact_bytes_before_publication() {
    public_case(INTEGRITY, &["local integrity"]);
}

const LOCAL_TURNS: &str = r#"
const order = [];
const result = fetch('data:,abc');
check(result instanceof Promise, 'local fetch returns native Promise');
result.then(response => {
  check(response.status === 200, 'deferred response');
  console.log(order.join(',') + ',fetch');
});
Promise.resolve().then(() => order.push('promise'));
queueMicrotask(() => order.push('microtask'));
order.push('sync');
"#;

#[test]
fn local_success_is_published_after_the_current_microtask_checkpoint() {
    public_case_with_extra_caps(
        LOCAL_TURNS,
        &["sync,promise,microtask,fetch"],
        &[RuntimeCapability::Timer],
    );
}

#[test]
fn local_fetch_needs_no_installed_host_provider() {
    let module = lower(
        "const url = URL.createObjectURL(new Blob(['blob']));\
         Promise.all([fetch('data:,data').then(response => response.text()),\
         fetch(url).then(response => response.text())]).then(values => console.log(values.join(',')));",
    );
    for v8 in [false, true] {
        let mut core = InterpreterCore::new(config(v8, true), "fetch-local-no-provider");
        let result = core
            .execute(&module)
            .expect("local Fetch has no host dependency");
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(result.console_output[0].message, "data,blob");
        assert_accounting(&core);
    }
}

#[test]
fn local_urls_preserve_the_existing_fatal_fetch_authority_gate() {
    for expression in [
        "fetch('data:,abc')",
        "fetch.call(undefined, 'data:,abc')",
        "Reflect.apply(fetch, undefined, ['data:,abc'])",
        "fetch(URL.createObjectURL(new Blob(['abc'])))",
    ] {
        let module = lower(&format!(
            "try {{ {expression}.catch(() => console.log('promise caught')); }}\
             catch (error) {{ console.log('caught'); }} console.log('continued');"
        ));
        for v8 in [false, true] {
            let provider = Arc::new(NoHostIo::default());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8, false), "fetch-local-no-authority");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("local schemes do not confer Fetch authority");
            assert!(
                matches!(
                    &error, InterpreterError::CapabilityDenied { capability }
                        if capability == "net:request"
                ),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
        }
    }
}

#[test]
fn local_decode_work_and_memory_limits_remain_fatal_inside_guest_handlers() {
    let setup = "const url = 'data:,' + 'x'.repeat(524288);";
    let control_module = lower(setup);
    let module = lower(&format!(
        "{setup} try {{ fetch(url).catch(() => console.log('promise caught')); }}\
         catch (error) {{ console.log('caught'); }} console.log('continued');"
    ));
    for v8 in [false, true] {
        let mut control = InterpreterCore::new(config(v8, true), "fetch-local-budget-control");
        let completed = control
            .execute(&control_module)
            .expect("data URL itself fits");
        for memory in [false, true] {
            let mut settings = config(v8, true);
            if memory {
                settings.max_total_memory_bytes = 4 * 1024 * 1024;
                let mut memory_control =
                    InterpreterCore::new(settings.clone(), "fetch-local-memory-control");
                memory_control
                    .execute(&control_module)
                    .expect("input fits the constrained heap");
            } else {
                settings.instruction_budget = completed.instructions_executed.saturating_add(500);
            }
            let provider = Arc::new(NoHostIo::default());
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "fetch-local-budget");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("native local Fetch resources are bounded");
            if memory {
                assert!(
                    matches!(error, InterpreterError::MemoryBudgetExceeded { .. }),
                    "{error}"
                );
            } else {
                assert!(
                    matches!(error, InterpreterError::BudgetExhausted { .. }),
                    "{error}"
                );
            }
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

fn lower_with_secret(source: &str) -> Ir3Module {
    let mut module = lower(source);
    let mut replacements = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str() == Some("__local_fetch_secret__")
        {
            *instruction = Ir3Instruction::Move { dst, src: 255 };
            replacements += 1;
        }
    }
    assert_eq!(
        replacements, 1,
        "exactly one authenticated classified source"
    );
    module
}

#[test]
fn public_guesses_cannot_launder_private_blob_bytes_or_revocation_membership() {
    const GUESS: &str = "blob:nodedata:00000000-0000-4000-8000-000000000001";
    for (secret, operations) in [
        (
            "classified Blob payload",
            format!(
                "URL.createObjectURL(new Blob([secret]));\
                 fetch('{GUESS}').then(response => response.text()).then(value => console.log(value));"
            ),
        ),
        (
            "classified Blob payload",
            format!(
                "URL.createObjectURL(new Blob([secret])); URL.revokeObjectURL('{GUESS}');\
                 fetch('{GUESS}').catch(error => console.log(error.name));"
            ),
        ),
        (
            GUESS,
            format!(
                "URL.createObjectURL(new Blob(['public'])); URL.revokeObjectURL(secret);\
                 fetch('{GUESS}').catch(error => console.log(error.name));"
            ),
        ),
        (
            "classified counter influence",
            "URL.createObjectURL(new Blob([secret]));\
             const publicURL = URL.createObjectURL(new Blob(['public'])); console.log(publicURL);"
                .to_string(),
        ),
    ] {
        let module = lower_with_secret(&format!(
            "const secret = '__local_fetch_secret__'; {operations}"
        ));
        for v8 in [false, true] {
            let provider = Arc::new(NoHostIo::default());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8, true), "fetch-local-secret-registry");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("registry provenance must not reach console");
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
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
        }
    }
}
