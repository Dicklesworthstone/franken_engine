//! Native WebCrypto behavior, authority, replay, and information-flow checks.
//!
//! Every fixture is parsed, lowered and run by the canonical Rust interpreter
//! under both execution profiles. The companion Node script is only a reference
//! oracle for shared public fixtures; it does not execute this implementation.
#![forbid(unsafe_code)]

#[path = "web_crypto/x25519.rs"]
mod x25519;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    AllocKind, FunctionRef, HookAction, HookContext, IfcRuntimeFlowDecision, InterpreterConfig,
    InterpreterCore, InterpreterError, InterpreterHook, LaneChoice, ObjectRef, PropertyKey, Value,
};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::checkpoint::CancellationToken;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::ifc_artifacts::Label;
use frankenengine_engine::ir_contract::{Ir0Module, Ir3Instruction, Ir3Module};
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::object_model::JsValue;
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_engine::promise_model::PromiseState;
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    HostIoResponse, InMemoryHostIoTranscript,
};

const JS_HELPERS: &str = r#"
function check(value, message) { if (!value) throw new Error(message); }
function hex(value) {
  return Array.from(new Uint8Array(value), byte => byte.toString(16).padStart(2, '0')).join('');
}
function unhex(value) {
  const result = new Uint8Array(value.length / 2);
  for (let index = 0; index < result.length; index++) result[index] = parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return result;
}
function rejectsCrypto(call, name, message) {
  const promise = call();
  check(promise instanceof Promise, message + ': returns a Promise');
  return promise.then(
    () => { throw new Error(message + ': unexpectedly fulfilled'); },
    error => {
      check(error.name === name, message + ': expected ' + name + ', received ' + error.name);
      check(error instanceof (name === 'TypeError' ? TypeError : DOMException), message + ': error brand');
    }
  );
}
"#;

fn lower(source: &str) -> Ir3Module {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "web-crypto.js".into(),
                text: format!("{JS_HELPERS}\n{source}"),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .expect("WebCrypto fixture parses");
    lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "web-crypto.js"),
        &LoweringContext::new("web-crypto", "native", "explicit-authority"),
    )
    .expect("WebCrypto fixture lowers")
    .ir3
}

fn config(v8_profile: bool, random: bool) -> InterpreterConfig {
    let mut config = if v8_profile {
        InterpreterConfig::v8_defaults()
    } else {
        InterpreterConfig::quickjs_defaults()
    };
    config.instruction_budget = 1_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
    ]
    .into_iter()
    .collect();
    if random {
        config
            .granted_capabilities
            .insert(RuntimeCapability::RandomRead);
    }
    config
}

#[derive(Debug)]
struct ScriptedRandomHostIo {
    outcomes: Mutex<VecDeque<HostIoOutcome>>,
    calls: AtomicUsize,
    cancel_on_read: Option<CancellationToken>,
}

impl ScriptedRandomHostIo {
    fn bytes(responses: impl IntoIterator<Item = Vec<u8>>) -> Self {
        Self {
            outcomes: Mutex::new(
                responses
                    .into_iter()
                    .map(|bytes| Ok(HostIoResponse::RandomRead { bytes }))
                    .collect(),
            ),
            calls: AtomicUsize::new(0),
            cancel_on_read: None,
        }
    }

    fn never() -> Self {
        Self::bytes([])
    }

    fn denied() -> Self {
        Self {
            outcomes: Mutex::new(VecDeque::from([Err(HostIoError::Denied {
                reason: "private entropy provider diagnostic".into(),
            })])),
            calls: AtomicUsize::new(0),
            cancel_on_read: None,
        }
    }
}

impl HostIoProvider for ScriptedRandomHostIo {
    fn name(&self) -> &str {
        "web-crypto-scripted-random"
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        self.calls.fetch_add(1, Ordering::AcqRel);
        assert_eq!(granted, &[HostIoCapability::RandomRead]);
        assert!(matches!(request, HostIoRequest::RandomRead { .. }));
        let outcome = self
            .outcomes
            .lock()
            .expect("scripted entropy lock")
            .pop_front()
            .expect("unexpected live entropy request, including during replay");
        if let Some(token) = &self.cancel_on_read {
            token.cancel();
        }
        outcome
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
        "WebCrypto scratch and pending completion accounting"
    );
}

fn public_case(source: &str, expected: &[&str]) {
    public_case_with_authority(source, expected, false);
}

fn public_case_with_authority(source: &str, expected: &[&str], random: bool) {
    let module = lower(source);
    for v8_profile in [false, true] {
        for stress in [None, Some(7)] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, random), "web-crypto-public");
            core.set_gc_stress_interval(stress);
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core.execute(&module).unwrap_or_else(|error| {
                panic!("WebCrypto failed (v8={v8_profile}, GC={stress:?}): {error}")
            });
            assert_accounting(&core);
            let actual: Vec<_> = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect();
            assert_eq!(actual, expected, "v8={v8_profile}, GC={stress:?}");
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
        }
    }
}

const GLOBALS: &str = r#"
console.log(crypto === globalThis.crypto, crypto.subtle === crypto.subtle,
  typeof crypto.getRandomValues, typeof crypto.randomUUID, typeof crypto.subtle.digest);
console.log(crypto instanceof Crypto, crypto.subtle instanceof SubtleCrypto,
  Object.getPrototypeOf(crypto) === Crypto.prototype,
  Object.getPrototypeOf(crypto.subtle) === SubtleCrypto.prototype);
console.log(Object.prototype.toString.call(crypto), Object.prototype.toString.call(crypto.subtle));
for (const make of [() => new Crypto(), () => new SubtleCrypto()]) {
  try { make(); throw new Error('constructor unexpectedly succeeded'); }
  catch (error) { check(error instanceof TypeError, 'illegal constructor'); }
}
const subtleGetter = Object.getOwnPropertyDescriptor(Crypto.prototype, 'subtle').get;
for (const receiver of [{}, {[Symbol.toStringTag]: 'Crypto'}, Object.create(Crypto.prototype), new Proxy(crypto, {})]) {
  for (const call of [
    () => subtleGetter.call(receiver),
    () => crypto.getRandomValues.call(receiver, new Uint8Array(0)),
    () => crypto.randomUUID.call(receiver)
  ]) {
    try { call(); throw new Error('forged receiver accepted'); }
    catch (error) { check(error instanceof TypeError, 'Crypto receiver brand'); }
  }
}
console.log('brands');
"#;

#[test]
fn globals_and_prototypes_keep_nonforgeable_singleton_identity() {
    public_case_with_authority(
        GLOBALS,
        &[
            "true true function function function",
            "true true true true",
            "[object Crypto] [object SubtleCrypto]",
            "brands",
        ],
        true,
    );
}

const ENTROPY_VIEWS: &str = r#"
for (const Ctor of [
  Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array,
  Int32Array, Uint32Array, BigInt64Array, BigUint64Array
]) {
  const backing = new ArrayBuffer(40);
  const all = new Uint8Array(backing);
  all.fill(17);
  const view = new Ctor(backing, 8, 2);
  const bytes = 2 * Ctor.BYTES_PER_ELEMENT;
  check(crypto.getRandomValues(view) === view, 'integer view identity');
  for (let index = 0; index < all.length; index++) {
    check(all[index] === (index >= 8 && index < 8 + bytes ? 165 : 17),
      'fill exact view byte range');
  }
}
const empty = new Uint32Array(0);
check(crypto.getRandomValues(empty) === empty, 'empty view identity');
const limit = new Uint8Array(65536);
check(crypto.getRandomValues(limit) === limit, 'inclusive byte quota');
check(limit[0] === 165 && limit[65535] === 165, 'inclusive byte quota filled');
const uuid = crypto.randomUUID({get disableEntropyCache() { throw new Error('ignored argument'); }});
check(uuid === '00010203-0405-4607-8809-0a0b0c0d0e0f', 'UUID v4 version and variant bits');
"#;

#[test]
fn integer_views_uuid_and_quota_boundary_use_exact_recorded_entropy_and_replay() {
    let module = lower(ENTROPY_VIEWS);
    let lengths = [2, 2, 2, 4, 4, 8, 8, 16, 16, 65_536];
    for v8_profile in [false, true] {
        let mut bytes: Vec<_> = lengths.iter().map(|length| vec![0xa5; *length]).collect();
        bytes.push((0..16).collect());
        let provider = Arc::new(ScriptedRandomHostIo::bytes(bytes.clone()));
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-record");
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("integer view entropy succeeds");
        assert!(result.console_output.is_empty());
        assert_accounting(&core);
        assert_eq!(provider.calls.load(Ordering::Acquire), bytes.len());
        let expected: Vec<_> = bytes
            .into_iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead {
                        byte_len: bytes.len() as u64,
                    },
                    Ok(HostIoResponse::RandomRead { bytes }),
                )
            })
            .collect();
        let entries = recorder.finish_execution().unwrap();
        assert_eq!(entries, expected);

        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let never = Arc::new(ScriptedRandomHostIo::never());
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-replay");
        core.set_host_io(never.clone(), Some(replay.clone()));
        let replayed = core
            .execute(&module)
            .expect("entropy replays without a provider call");
        assert!(replayed.console_output.is_empty());
        assert_eq!(replayed.instructions_executed, result.instructions_executed);
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_accounting(&core);
    }
}

const INVALID_ENTROPY: &str = r#"
try { crypto.getRandomValues(); throw new Error('missing argument accepted'); }
catch (error) { check(error instanceof TypeError, 'missing argument TypeError'); }
for (const value of [
  undefined, null, {}, [], new ArrayBuffer(4), new DataView(new ArrayBuffer(4)),
  new Float32Array(1), new Float64Array(1), new Proxy(new Uint8Array(1), {}),
  Object.create(Uint8Array.prototype)
]) {
  try { crypto.getRandomValues(value); throw new Error('invalid view accepted'); }
  catch (error) {
    check(error instanceof DOMException && error.name === 'TypeMismatchError' && error.code === 17,
      'integer typed-array restriction');
  }
}
for (const value of [new Uint8Array(65537), new Uint32Array(16385)]) {
  try { crypto.getRandomValues(value); throw new Error('oversized view accepted'); }
  catch (error) {
    check(error instanceof DOMException && error.name === 'QuotaExceededError' && error.code === 22,
      'quota measures bytes, not elements');
  }
}
console.log('invalid inputs rejected before entropy');
"#;

#[test]
fn invalid_entropy_views_and_byte_quotas_do_not_reach_the_provider() {
    let module = lower(INVALID_ENTROPY);
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::never());
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-invalid");
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("invalid entropy inputs are guest errors");
        assert_eq!(
            result.console_output[0].message,
            "invalid inputs rejected before entropy"
        );
        assert_eq!(provider.calls.load(Ordering::Acquire), 0);
        assert!(recorder.finish_execution().unwrap().is_empty());
        assert_accounting(&core);
    }
}

#[test]
fn entropy_authority_is_required_even_for_empty_views_and_cannot_be_caught() {
    for expression in [
        "crypto.getRandomValues(new Uint8Array(4))",
        "crypto.getRandomValues(new Uint8Array(0))",
        "crypto.randomUUID()",
        "crypto.getRandomValues.call(crypto, new Uint8Array(4))",
        "crypto.getRandomValues.apply(crypto, [new Uint8Array(4)])",
        "crypto.getRandomValues.bind(crypto)(new Uint8Array(4))",
        "Reflect.apply(crypto.getRandomValues, crypto, [new Uint8Array(4)])",
    ] {
        let module = lower(&format!(
            "try {{ {expression}; }} catch (error) {{ console.log('caught'); }} console.log('continued');"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-denied");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("missing random_read is fatal");
            assert!(
                matches!(error, InterpreterError::CapabilityDenied { capability }
                if capability == "random_read")
            );
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
        }
    }
}

#[test]
fn provider_failure_is_redacted_atomic_and_replayed_without_live_entropy() {
    let source = r#"
const view = new Uint8Array([1, 2, 3, 4]);
try { crypto.getRandomValues(view); throw new Error('provider failure accepted'); }
catch (error) {
  check(error instanceof DOMException && error.name === 'OperationError', 'redacted operation error');
  check(!error.message.includes('private'), 'provider diagnostic must not escape');
  check(view.join(',') === '1,2,3,4', 'failure must not mutate destination');
}

"#;
    let module = lower(source);
    for v8_profile in [false, true] {
        for malformed in [false, true] {
            let provider = Arc::new(if malformed {
                ScriptedRandomHostIo::bytes([vec![9; 3]])
            } else {
                ScriptedRandomHostIo::denied()
            });
            let recorder = recording();
            let mut core =
                InterpreterCore::new(config(v8_profile, true), "web-crypto-provider-failure");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core.execute(&module).expect("provider errors are redacted");
            assert!(result.console_output.is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            let entries = recorder.finish_execution().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].0, HostIoRequest::RandomRead { byte_len: 4 });
            assert_accounting(&core);

            let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
            replay.begin_execution().unwrap();
            let never = Arc::new(ScriptedRandomHostIo::never());
            let mut core =
                InterpreterCore::new(config(v8_profile, true), "web-crypto-replay-failure");
            core.set_host_io(never.clone(), Some(replay.clone()));
            let replayed = core.execute(&module).expect("failed effect replays");
            assert_eq!(replayed.console_output, result.console_output);
            assert_eq!(never.calls.load(Ordering::Acquire), 0);
            assert_eq!(replay.finish_execution().unwrap(), entries);
            assert_accounting(&core);
        }
    }
}

#[test]
fn entropy_replay_rejects_changed_lengths_and_unconsumed_suffixes() {
    let entries = vec![
        (
            HostIoRequest::RandomRead { byte_len: 4 },
            Ok(HostIoResponse::RandomRead { bytes: vec![7; 4] }),
        ),
        (
            HostIoRequest::RandomRead { byte_len: 16 },
            Ok(HostIoResponse::RandomRead { bytes: vec![8; 16] }),
        ),
    ];
    for v8_profile in [false, true] {
        for (source, expected) in [
            (
                "try { crypto.getRandomValues(new Uint8Array(5)); } catch (error) {}",
                "divergence",
            ),
            (
                "crypto.getRandomValues(new Uint8Array(4));",
                "unused transcript entries",
            ),
        ] {
            let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
            replay.begin_execution().unwrap();
            let never = Arc::new(ScriptedRandomHostIo::never());
            let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-divergence");
            core.set_host_io(never.clone(), Some(replay.clone()));
            core.execute(&lower(source))
                .expect("guest operation settles before transcript finalization");
            let error = replay
                .finish_execution()
                .expect_err("replay mismatch cannot be accepted");
            assert!(error.to_string().contains(expected), "{error}");
            assert_eq!(never.calls.load(Ordering::Acquire), 0);
        }
    }
}

const DIGEST_VECTORS: &str = r#"
const data = new Uint8Array([97, 98, 99]);
Promise.all(['SHA-1', 'SHA-256', 'SHA-384', 'SHA-512'].map(name =>
  crypto.subtle.digest(name, data).then(value => {
    check(value instanceof ArrayBuffer, 'digest resolves to native ArrayBuffer');
    return hex(value);
  })
)).then(values => console.log(values.join('\n')));
"#;

#[test]
fn sha_digest_vectors_are_compute_only_and_survive_gc() {
    public_case(
        DIGEST_VECTORS,
        &[
            "a9993e364706816aba3e25717850c26c9cd0d89d\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\ncb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7\nddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ],
    );
}

const DIGEST_RANGES: &str = r#"
const bytes = new Uint8Array([33, 97, 98, 99, 63]);
const view = bytes.subarray(1, 4);
const dataView = new DataView(bytes.buffer, 1, 3);
const own = new Uint8Array([97, 98, 99]).buffer;
const jobs = [
  crypto.subtle.digest('SHA-256', view),
  crypto.subtle.digest({name: 'sha-256'}, dataView),
  crypto.subtle.digest('Sha-256', own),
  crypto.subtle.digest('SHA-256', new ArrayBuffer(0))
];
bytes.fill(0);
new Uint8Array(own).fill(0);
Promise.all(jobs).then(values => {
  console.log(values.slice(0, 3).map(hex).join(','));
  console.log(hex(values[3]), values[0] !== values[1]);
});
"#;

#[test]
fn digest_copies_exact_buffer_source_ranges_before_the_caller_mutates_them() {
    public_case(
        DIGEST_RANGES,
        &[
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad,ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad,ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 true",
        ],
    );
}

const DIGEST_NORMALIZATION: &str = r#"
const log = [];
const bytes = new Uint8Array([33, 120, 98, 99, 63]);
const prototype = {
  get name() {
    log.push('name');
    bytes[1] = 97;
    return {toString() { log.push('string'); return 'sHa-256'; }};
  }
};
const algorithm = new Proxy(Object.create(prototype), {
  get(target, key, receiver) {
    log.push('get:' + String(key));
    return Reflect.get(target, key, receiver);
  }
});
const promise = crypto.subtle.digest(algorithm, new DataView(bytes.buffer, 1, 3));
check(promise instanceof Promise, 'digest returns native Promise');
bytes.fill(0);
promise.then(value => console.log(log.join(','), hex(value)));
"#;

#[test]
fn algorithm_getters_and_string_conversion_precede_the_byte_snapshot() {
    // Current WebCrypto editor draft and Node normalize before copying data.
    // https://w3c.github.io/webcrypto/#SubtleCrypto-method-digest
    public_case(
        DIGEST_NORMALIZATION,
        &["get:name,name,string ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
    );
}

const DIGEST_ERRORS: &str = r#"
const bytes = new Uint8Array([1]);
const sentinel = {};
let invalidDataReadName = false;
const jobs = [
  [() => crypto.subtle.digest(), 'TypeError'],
  [() => crypto.subtle.digest('SHA-256'), 'TypeError'],
  [() => crypto.subtle.digest('SHA-256', 'text'), 'TypeError'],
  [() => crypto.subtle.digest('SHA-256', new Proxy(bytes, {})), 'TypeError'],
  [() => crypto.subtle.digest('SHA-256', new SharedArrayBuffer(1)), 'TypeError'],
  [() => crypto.subtle.digest('SHA-256', new Uint8Array(new SharedArrayBuffer(1))), 'TypeError'],
  [() => crypto.subtle.digest('MD5', bytes), 'NotSupportedError'],
  [() => crypto.subtle.digest('sha256', bytes), 'NotSupportedError'],
  [() => crypto.subtle.digest({}, bytes), 'TypeError'],
  [() => crypto.subtle.digest({name: Symbol('digest')}, bytes), 'TypeError'],
  [() => crypto.subtle.digest.call({}, 'SHA-256', bytes), 'TypeError'],
  [() => crypto.subtle.digest.call(Object.create(SubtleCrypto.prototype), 'SHA-256', bytes), 'TypeError'],
  [() => crypto.subtle.digest.call({[Symbol.toStringTag]: 'SubtleCrypto'}, 'SHA-256', bytes), 'TypeError'],
  [() => crypto.subtle.digest.call(new Proxy(crypto.subtle, {}), 'SHA-256', bytes), 'TypeError'],
  [() => crypto.subtle.digest({get name() { invalidDataReadName = true; return 'SHA-256'; }}, {}), 'TypeError']
].map(([call, name]) => {
  const promise = call();
  check(promise instanceof Promise, 'validation errors reject, never throw synchronously');
  return promise.then(
    () => { throw new Error('invalid digest unexpectedly fulfilled'); },
    error => {
      check(error.name === name, 'digest error class');
      if (name === 'NotSupportedError') check(error instanceof DOMException && error.code === 9, 'unsupported algorithm DOMException');
    }
  );
});
jobs.push(crypto.subtle.digest({get name() { throw sentinel; }}, bytes).then(
  () => { throw new Error('getter error lost'); },
  error => check(error === sentinel, 'getter rejection identity')
));
Promise.all(jobs).then(() => {
  check(!invalidDataReadName, 'BufferSource conversion precedes algorithm normalization');
  console.log('rejected promises preserve errors');
});
"#;

#[test]
fn digest_validation_and_getter_failures_reject_native_promises() {
    public_case(DIGEST_ERRORS, &["rejected promises preserve errors"]);
}

const DIGEST_TURNS: &str = r#"
const order = [];
const digest = crypto.subtle.digest('SHA-256', new Uint8Array());
digest.then(() => console.log(order.join(',')));
crypto.subtle.digest('unsupported', new Uint8Array()).catch(() => order.push('reject'));
Promise.resolve().then(() => order.push('promise'));
queueMicrotask(() => order.push('microtask'));
order.push('sync');
"#;

#[test]
fn successful_digest_completion_runs_after_current_microtasks() {
    let module = lower(DIGEST_TURNS);
    for v8_profile in [false, true] {
        for stress in [None, Some(7)] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut settings = config(v8_profile, false);
            settings
                .granted_capabilities
                .insert(RuntimeCapability::Timer);
            let mut core = InterpreterCore::new(settings, "web-crypto-digest-turns");
            core.set_gc_stress_interval(stress);
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core.execute(&module).unwrap_or_else(|error| {
                panic!("WebCrypto failed (v8={v8_profile}, GC={stress:?}): {error}")
            });
            assert_accounting(&core);
            let actual: Vec<_> = result
                .console_output
                .iter()
                .map(|line| line.message.as_str())
                .collect();
            assert_eq!(
                actual,
                &["sync,reject,promise,microtask"],
                "v8={v8_profile}, GC={stress:?}"
            );
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
        }
    }
}

const KEY_IDENTITY: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]),
    {name: 'hMaC', hash: 'sHa-256'}, true, ['verify', 'sign', 'verify']);
  check(key instanceof CryptoKey && CryptoKey.prototype.isPrototypeOf(key), 'native CryptoKey identity');
  check(Object.prototype.toString.call(key) === '[object CryptoKey]', 'CryptoKey tag');
  check(key.type === 'secret' && key.extractable, 'secret key attributes');
  check(key.algorithm.name === 'HMAC' && key.algorithm.hash.name === 'SHA-256' && key.algorithm.length === 24,
    'canonical key algorithm');
  check(key.usages.join(',') === 'sign,verify', 'usages are canonical and deduplicated');
  check(key.algorithm === key.algorithm && key.usages === key.usages, 'stable metadata identities');
  let illegal = false;
  try { new CryptoKey(); } catch (error) { illegal = error instanceof TypeError; }
  check(illegal, 'CryptoKey cannot be constructed by script');
  for (const receiver of [{}, Object.create(CryptoKey.prototype), {[Symbol.toStringTag]: 'CryptoKey'}, new Proxy(key, {})]) {
    for (const name of ['type', 'extractable', 'algorithm', 'usages']) {
      const descriptor = Object.getOwnPropertyDescriptor(CryptoKey.prototype, name);
      check(descriptor.enumerable && descriptor.configurable && descriptor.set === undefined, 'key accessor descriptor');
      let failed = false;
      try { descriptor.get.call(receiver); } catch (error) { failed = error instanceof TypeError; }
      check(failed, 'key accessor rejects forged receiver');
    }
    await rejectsCrypto(() => crypto.subtle.exportKey('raw', receiver), 'TypeError', 'export authenticates key');
    await rejectsCrypto(() => crypto.subtle.sign('HMAC', receiver, new Uint8Array()), 'TypeError', 'sign authenticates key');
    await rejectsCrypto(() => crypto.subtle.verify('HMAC', receiver, new Uint8Array(), new Uint8Array()),
      'TypeError', 'verify authenticates key');
  }
  await rejectsCrypto(() => crypto.subtle.sign.call({}, 'HMAC', key, new Uint8Array()), 'TypeError', 'SubtleCrypto receiver');
  console.log('CryptoKey identity and authenticated receivers');
})();
"#;

#[test]
fn crypto_keys_have_nonforgeable_brands_and_stable_native_metadata() {
    public_case(
        KEY_IDENTITY,
        &["CryptoKey identity and authenticated receivers"],
    );
}

// RFC 2202 section 3 and RFC 4231 section 4.2, case 1. The SHA-256
// long-key case is RFC 4231 section 4.7, case 6.
// https://www.rfc-editor.org/rfc/rfc2202#section-3
// https://www.rfc-editor.org/rfc/rfc4231#section-4.2
const HMAC_VECTORS: &str = r#"
(async function () {
  const vectors = [
    ['SHA-1', 'b617318655057264e28bc0b6fb378c8ef146be00'],
    ['SHA-256', 'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'],
    ['SHA-384', 'afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6'],
    ['SHA-512', '87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854']
  ];
  const bytes = new Uint8Array([0, 72, 105, 32, 84, 104, 101, 114, 101, 255]);
  const data = new DataView(bytes.buffer, 1, 8);
  for (const [hash, expected] of vectors) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(20).fill(11), {name: 'HMAC', hash}, false, ['sign', 'verify']);
    const signed = await crypto.subtle.sign({name: 'hmac'}, key, data);
    check(signed instanceof ArrayBuffer && hex(signed) === expected, hash + ' published HMAC vector');
    const framed = new Uint8Array(signed.byteLength + 2); framed.set(new Uint8Array(signed), 1);
    const signature = new DataView(framed.buffer, 1, signed.byteLength);
    check(await crypto.subtle.verify('HMAC', key, signature, data), hash + ' exact signature range');
    framed[1] ^= 1;
    check(!await crypto.subtle.verify('HMAC', key, signature, data), hash + ' altered signature');
    check(!await crypto.subtle.verify('HMAC', key, new Uint8Array(signed).subarray(1), data), hash + ' truncated signature');
    check(!await crypto.subtle.verify('HMAC', key, signed, new Uint8Array()), hash + ' changed message');
  }
  const long = await crypto.subtle.importKey('raw', new Uint8Array(131).fill(170),
    {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  check(hex(await crypto.subtle.sign('HMAC', long,
    new TextEncoder().encode('Test Using Larger Than Block-Size Key - Hash Key First'))) ===
    '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54', 'oversized key is hashed first');
  console.log('HMAC SHA1 SHA256 SHA384 SHA512 known vectors');
})();
"#;

#[test]
fn hmac_known_vectors_authenticate_exact_views_and_reject_mismatched_tags() {
    public_case(
        HMAC_VECTORS,
        &["HMAC SHA1 SHA256 SHA384 SHA512 known vectors"],
    );
}

const KEY_ROUNDTRIPS: &str = r#"
(async function () {
  for (const [hash, alg] of [['SHA-1', 'HS1'], ['SHA-256', 'HS256'], ['SHA-384', 'HS384'], ['SHA-512', 'HS512']]) {
    const backing = new Uint8Array([9, 1, 2, 3, 9]);
    const imported = crypto.subtle.importKey('raw', new DataView(backing.buffer, 1, 3),
      {name: 'HMAC', hash}, true, ['verify', 'sign', 'sign']);
    backing.fill(0);
    const key = await imported, first = await crypto.subtle.exportKey('raw', key);
    check(first instanceof ArrayBuffer && hex(first) === '010203', 'import snapshots exact byte range');
    new Uint8Array(first).fill(0);
    check(hex(await crypto.subtle.exportKey('raw', key)) === '010203', 'raw export does not expose key storage');
    const jwk = await crypto.subtle.exportKey('jwk', key);
    check(jwk.kty === 'oct' && jwk.k === 'AQID' && jwk.alg === alg && jwk.ext === true &&
      jwk.key_ops.join(',') === 'sign,verify', 'canonical JWK export');
    const again = await crypto.subtle.importKey('jwk', jwk, {name: 'HMAC', hash}, true, ['sign']);
    jwk.k = 'AA'; jwk.key_ops.length = 0;
    check(hex(await crypto.subtle.exportKey('raw', again)) === '010203' && again.usages.join(',') === 'sign',
      'JWK roundtrip retains independent key material and usages');
  }
  for (const [length, expected] of [[9, 'ff80'], [15, 'fffe'], [16, 'ffff']]) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array([255, 255]),
      {name: 'HMAC', hash: 'SHA-256', length}, true, ['sign']);
    check(key.algorithm.length === length && hex(await crypto.subtle.exportKey('raw', key)) === expected,
      'partial-byte import masks unused low bits');
  }
  console.log('HMAC raw and JWK roundtrips preserve material and bit lengths');
})();
"#;

#[test]
fn hmac_raw_and_jwk_import_export_preserve_snapshots_and_partial_bit_lengths() {
    public_case(
        KEY_ROUNDTRIPS,
        &["HMAC raw and JWK roundtrips preserve material and bit lengths"],
    );
}

const KEY_PRIVATE_STATE: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]),
    {name: 'HMAC', hash: 'SHA-256'}, true, ['sign']);
  const expected = '368ac05cd81d972174a46fd54daa74ed0e808c09b0cc86f0c3fc342bef66f405';
  const shownAlgorithm = key.algorithm, shownUsages = key.usages;
  shownAlgorithm.name = 'AES-GCM'; shownAlgorithm.hash.name = 'SHA-1'; shownAlgorithm.length = 8;
  shownUsages.push('verify');
  check(key.algorithm === shownAlgorithm && key.usages === shownUsages, 'metadata stays an ordinary cached object');
  check(hex(await crypto.subtle.sign('HMAC', key, new Uint8Array())) === expected, 'metadata cannot change authenticated hash');
  await rejectsCrypto(() => crypto.subtle.verify('HMAC', key, unhex(expected), new Uint8Array()),
    'InvalidAccessError', 'mutable metadata cannot grant verify');
  let getters = 0;
  const poison = () => { getters++; throw new Error('public key metadata consulted'); };
  Object.defineProperties(key, {algorithm: {get: poison}, usages: {get: poison}, type: {get: poison}, extractable: {get: poison}});
  check(hex(await crypto.subtle.sign('HMAC', key, new Uint8Array())) === expected, 'sign ignores public metadata getters');
  const jwk = await crypto.subtle.exportKey('jwk', key);
  check(jwk.alg === 'HS256' && jwk.key_ops.join(',') === 'sign' && jwk.ext === true && getters === 0,
    'export uses immutable native metadata');
  const hidden = await crypto.subtle.importKey('raw', new Uint8Array([1]), {name: 'HMAC', hash: 'SHA-256'}, false, ['verify']);
  Object.defineProperties(hidden, {extractable: {value: true}, usages: {value: ['sign']}});
  await rejectsCrypto(() => crypto.subtle.exportKey('raw', hidden), 'InvalidAccessError', 'nonextractability survives shadowing');
  await rejectsCrypto(() => crypto.subtle.exportKey('jwk', hidden), 'InvalidAccessError', 'nonextractable JWK stays private');
  await rejectsCrypto(() => crypto.subtle.sign('HMAC', hidden, new Uint8Array()), 'InvalidAccessError', 'usage cannot be shadowed');
  console.log('CryptoKey internal permissions survive metadata tampering');
})();
"#;

#[test]
fn crypto_key_metadata_cannot_change_algorithm_usages_or_extractability() {
    public_case(
        KEY_PRIVATE_STATE,
        &["CryptoKey internal permissions survive metadata tampering"],
    );
}

const KEY_CLONE: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]),
    {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  key.algorithm.name = 'AES-GCM'; key.algorithm.hash.name = 'SHA-1'; key.algorithm.length = 8;
  key.usages.push('verify'); key.extra = 'ordinary property';
  const pair = structuredClone({a: key, b: key}), copy = pair.a;
  check(copy instanceof CryptoKey && copy !== key && copy === pair.b, 'clone preserves key aliases and brand');
  check(copy.algorithm !== key.algorithm && copy.usages !== key.usages && copy.extra === undefined, 'fresh canonical clone metadata');
  check(copy.type === 'secret' && copy.extractable === false && copy.algorithm.name === 'HMAC' &&
    copy.algorithm.hash.name === 'SHA-256' && copy.algorithm.length === 24 && copy.usages.join(',') === 'sign',
    'clone preserves native slots instead of modified public metadata');
  check(hex(await crypto.subtle.sign('HMAC', copy, new Uint8Array())) ===
    '368ac05cd81d972174a46fd54daa74ed0e808c09b0cc86f0c3fc342bef66f405', 'nonextractable clone remains usable');
  await rejectsCrypto(() => crypto.subtle.exportKey('raw', copy), 'InvalidAccessError', 'clone remains nonextractable');
  await rejectsCrypto(() => crypto.subtle.verify('HMAC', copy, new Uint8Array(32), new Uint8Array()),
    'InvalidAccessError', 'clone does not grant mutable displayed usages');
  console.log('structuredClone preserves opaque CryptoKey policy and aliases');
})();
"#;

#[test]
fn structured_clone_preserves_key_aliases_material_and_nonextractability() {
    public_case(
        KEY_CLONE,
        &["structuredClone preserves opaque CryptoKey policy and aliases"],
    );
}

const KEY_ERRORS: &str = r#"
(async function () {
  const algorithm = {name: 'HMAC', hash: 'SHA-256'}, bytes = new Uint8Array([1, 2]);
  const errors = [
    [() => crypto.subtle.importKey(), 'TypeError'],
    [() => crypto.subtle.importKey('invalid', bytes, algorithm, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', {}, algorithm, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', new SharedArrayBuffer(2), algorithm, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', new Uint8Array(new SharedArrayBuffer(2)), algorithm, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', new Proxy(bytes, {}), algorithm, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', bytes, {name: 'HMAC'}, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', bytes, algorithm, true, ['unknown']), 'TypeError'],
    [() => crypto.subtle.importKey('raw', bytes, algorithm, true, []), 'SyntaxError'],
    [() => crypto.subtle.importKey('raw', bytes, algorithm, true, ['encrypt']), 'SyntaxError'],
    [() => crypto.subtle.importKey('raw', bytes, {name: 'not-an-algorithm'}, true, ['sign']), 'NotSupportedError'],
    [() => crypto.subtle.importKey('raw', bytes, {name: 'HMAC', hash: 'SHA-224'}, true, ['sign']), 'NotSupportedError'],
    [() => crypto.subtle.importKey('spki', bytes, algorithm, true, ['sign']), 'NotSupportedError'],
    [() => crypto.subtle.importKey('pkcs8', bytes, algorithm, true, ['sign']), 'NotSupportedError'],
    [() => crypto.subtle.importKey('raw', new Uint8Array(), algorithm, true, ['sign']), 'DataError'],
    [() => crypto.subtle.importKey('raw', bytes, {...algorithm, length: 0}, true, ['sign']), 'DataError'],
    [() => crypto.subtle.importKey('raw', bytes, {...algorithm, length: 8}, true, ['sign']), 'DataError'],
    [() => crypto.subtle.importKey('raw', bytes, {...algorithm, length: 17}, true, ['sign']), 'DataError'],
    [() => crypto.subtle.importKey('raw', bytes, {...algorithm, length: -1}, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.generateKey({...algorithm, length: 0}, true, ['sign']), 'OperationError'],
    [() => crypto.subtle.generateKey({...algorithm, length: Infinity}, true, ['sign']), 'TypeError'],
    [() => crypto.subtle.generateKey(algorithm, true, ['encrypt']), 'SyntaxError']
  ];
  for (const [call, name] of errors) await rejectsCrypto(call, name, 'invalid key operation');
  const key = await crypto.subtle.importKey('raw', bytes, algorithm, true, ['sign']);
  await rejectsCrypto(() => crypto.subtle.exportKey('spki', key), 'NotSupportedError', 'unsupported HMAC export');
  await rejectsCrypto(() => crypto.subtle.sign('SHA-256', key, bytes), 'NotSupportedError', 'unsupported signing algorithm');
  await rejectsCrypto(() => crypto.subtle.sign('HMAC', key, new Uint8Array(new SharedArrayBuffer(1))),
    'TypeError', 'shared sign input rejected');
  let readName = false;
  const observed = {get name() { readName = true; return 'HMAC'; }, hash: 'SHA-256'};
  await rejectsCrypto(() => crypto.subtle.importKey('raw', {}, observed, true, ['sign']), 'TypeError', 'IDL key data conversion');
  await rejectsCrypto(() => crypto.subtle.sign(observed, {}, bytes), 'TypeError', 'IDL key brand conversion');
  check(!readName, 'invalid arguments precede algorithm normalization');
  const reason = {getter: true};
  const promise = crypto.subtle.importKey('raw', bytes, {get name() { throw reason; }}, true, ['sign']);
  check(promise instanceof Promise, 'getter exceptions return rejected Promises');
  let exact = false;
  try { await promise; } catch (error) { exact = error === reason; }
  check(exact, 'algorithm getter rejection identity');
  console.log('key validation rejects native Promises before entropy');
})();
"#;

#[test]
fn key_validation_failures_preserve_promise_errors_and_never_request_entropy() {
    public_case_with_authority(
        KEY_ERRORS,
        &["key validation rejects native Promises before entropy"],
        true,
    );
}

const KEY_JWK_ERRORS: &str = r#"
(async function () {
  const algorithm = {name: 'HMAC', hash: 'SHA-256'};
  const base = {kty: 'oct', k: 'AQID', alg: 'HS256', ext: true, key_ops: ['sign']};
  for (const change of [
    {kty: 'RSA'}, {k: undefined}, {k: ''}, {k: '***'}, {alg: 'HS512'}, {use: 'enc'},
    {ext: false}, {key_ops: ['verify']}, {key_ops: ['sign', 'sign']}
  ]) {
    await rejectsCrypto(() => crypto.subtle.importKey('jwk', {...base, ...change}, algorithm, true, ['sign']),
      'DataError', 'invalid JWK');
  }
  const restricted = await crypto.subtle.importKey('jwk', {...base, ext: false, use: 'sig'}, algorithm, false, ['sign']);
  check(!restricted.extractable && restricted.usages.join(',') === 'sign', 'JWK allows a restrictive import');
  const minimal = await crypto.subtle.importKey('jwk', {kty: 'oct', k: 'AQID'}, algorithm, true, ['verify']);
  check(hex(await crypto.subtle.exportKey('raw', minimal)) === '010203', 'optional JWK policy fields may be absent');
  const future = await crypto.subtle.importKey('jwk', {...base, key_ops: ['sign', 'future-operation']}, algorithm, true, ['sign']);
  check(future.usages.join(',') === 'sign', 'unknown JWK key_ops do not grant unknown usages');
  console.log('JWK policy and key material validation');
})();
"#;

#[test]
fn jwk_algorithm_usage_and_extractability_constraints_are_enforced() {
    public_case(KEY_JWK_ERRORS, &["JWK policy and key material validation"]);
}

const KEY_CONVERSION_SNAPSHOTS: &str = r#"
(async function () {
  const trace = [], bytes = new Uint8Array([9, 9, 9, 9, 9]);
  const algorithm = {
    get name() { trace.push('name'); bytes[1] = 1; return 'HMAC'; },
    get hash() { trace.push('hash'); bytes[2] = 2; return 'SHA-256'; },
    get length() { trace.push('length'); bytes[3] = 3; return 24; }
  };
  const usages = {[Symbol.iterator]() { trace.push('usages'); return ['sign'][Symbol.iterator](); }};
  const imported = crypto.subtle.importKey({toString() { trace.push('format'); return 'raw'; }},
    new DataView(bytes.buffer, 1, 3), algorithm, true, usages);
  check(trace.join(',') === 'format,usages,name,hash,length', 'IDL conversions precede algorithm normalization');
  bytes.fill(0);
  const key = await imported;
  check(hex(await crypto.subtle.exportKey('raw', key)) === '010203', 'raw bytes copied after algorithm getters and before return');
  const jwk = {kty: 'oct', k: 'AQID', key_ops: ['sign'], alg: 'HS256', ext: true};
  const fromJwk = crypto.subtle.importKey('jwk', jwk, {get name() {
    jwk.k = 'BAUG'; jwk.key_ops[0] = 'verify'; return 'HMAC';
  }, hash: 'SHA-256'}, true, ['sign']);
  jwk.k = 'AA';
  check(hex(await crypto.subtle.exportKey('raw', await fromJwk)) === '010203', 'JWK dictionary is captured before algorithm callbacks');
  const both = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]),
    {name: 'HMAC', hash: 'SHA-256'}, true, ['sign', 'verify']);
  const data = new Uint8Array([0, 1, 2, 3, 0]), view = new DataView(data.buffer, 1, 3);
  const expected = await crypto.subtle.sign('HMAC', both, view);
  data[1] = 9;
  const signed = crypto.subtle.sign({get name() { data[1] = 1; return 'HMAC'; }}, both, view);
  data.fill(0);
  check(hex(await signed) === hex(expected), 'sign copies data after algorithm callbacks');
  const signature = new Uint8Array(expected.byteLength + 2);
  const verified = crypto.subtle.verify({get name() {
    data.set([1, 2, 3], 1); signature.set(new Uint8Array(expected), 1); return 'HMAC';
  }}, both, new DataView(signature.buffer, 1, expected.byteLength), view);
  data.fill(0); signature.fill(0);
  check(await verified, 'verify snapshots both signature and message');
  console.log('key and HMAC conversions snapshot after observable getters');
})();
"#;

#[test]
fn key_and_authenticator_conversions_capture_bytes_at_the_correct_boundary() {
    public_case(
        KEY_CONVERSION_SNAPSHOTS,
        &["key and HMAC conversions snapshot after observable getters"],
    );
}

const GENERATED_HMAC_MATERIAL: &str = r#"
async function generatedHmacMaterial() {
  const result = [];
  for (const [hash, length, expectedBits, alg] of [
    ['SHA-1', undefined, 512, 'HS1'], ['SHA-256', 9, 9, 'HS256'],
    ['SHA-384', undefined, 1024, 'HS384'], ['SHA-512', 257, 257, 'HS512']
  ]) {
    let synchronous = true;
    const pending = crypto.subtle.generateKey({name: 'HMAC', hash, length}, true, ['verify', 'sign', 'verify']);
    check(pending instanceof Promise, 'key generation returns a Promise');
    const observed = pending.then(value => { check(!synchronous, 'key observers run asynchronously'); return value; });
    synchronous = false;
    const key = await observed;
    check(key instanceof CryptoKey && key.type === 'secret' && key.extractable &&
      key.algorithm.name === 'HMAC' && key.algorithm.hash.name === hash && key.algorithm.length === expectedBits &&
      key.usages.join(',') === 'sign,verify', 'generated key metadata');
    const raw = await crypto.subtle.exportKey('raw', key), bytes = new Uint8Array(raw);
    check(raw instanceof ArrayBuffer && bytes.length === Math.ceil(expectedBits / 8), 'generated material length');
    const remainder = expectedBits % 8;
    if (remainder !== 0) check((bytes[bytes.length - 1] & ((1 << (8 - remainder)) - 1)) === 0, 'unused generated bits are cleared');
    const jwk = await crypto.subtle.exportKey('jwk', key);
    check(jwk.kty === 'oct' && jwk.alg === alg && jwk.ext === true && jwk.key_ops.join(',') === 'sign,verify',
      'generated JWK metadata');
    result.push(hex(raw));
  }
  return result.join(':');
}
"#;

fn assert_fulfilled_crypto_result(core: &InterpreterCore, value: &Value, expected: &str) {
    let Value::Promise(handle) = value else {
        panic!("async WebCrypto fixture must return its result Promise, got {value:?}");
    };
    assert_eq!(
        core.promise_state(*handle),
        Some(PromiseState::Fulfilled(JsValue::Str(expected.to_string()))),
        "the entire async fixture must complete, not leave a pending or rejected Promise"
    );
}

#[test]
fn generated_hmac_keys_consume_exact_entropy_and_replay_without_live_randomness() {
    // Generated keys and exports retain Secret provenance. Inspect the final
    // settled Promise through the Rust harness instead of sending key bytes to
    // a public console sink. This also rejects vacuous async non-completion.
    let module = lower(&format!(
        "{GENERATED_HMAC_MATERIAL}\ngeneratedHmacMaterial();"
    ));
    let material = vec![
        vec![0xa5; 64],
        vec![0xff; 2],
        vec![0x3c; 128],
        vec![0xff; 33],
    ];
    let expected = format!(
        "{}:ff80:{}:{}80",
        "a5".repeat(64),
        "3c".repeat(128),
        "ff".repeat(32)
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-key-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("generated key lifecycle completes");
        assert_fulfilled_crypto_result(&core, &result.value, &expected);
        assert!(result.console_output.is_empty());
        assert_accounting(&core);
        assert_eq!(provider.calls.load(Ordering::Acquire), 4);
        let entries = recorder.finish_execution().unwrap();
        let expected_entries: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead {
                        byte_len: bytes.len() as u64,
                    },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected_entries);

        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed = InterpreterCore::new(config(v8_profile, true), "web-crypto-key-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed
            .execute(&module)
            .expect("generated key lifecycle replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, &expected);
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn key_generation_requires_entropy_authority_and_redacts_provider_failure() {
    let denied = lower(
        "(async function () { try { await crypto.subtle.generateKey({name:'HMAC',hash:'SHA-256',length:256}, true, ['sign']); }\
         catch (error) { console.log('caught'); } console.log('continued'); })();",
    );
    let failure = lower(
        "(async function () { try { await crypto.subtle.generateKey({name:'HMAC',hash:'SHA-256',length:256}, true, ['sign']);\
         throw new Error('failed entropy published a key'); } catch (error) {\
         check(error instanceof DOMException && error.name === 'OperationError', 'redacted generation failure');\
         check(!error.message.includes('private'), 'provider diagnostic stays private'); return 'generation failure observed'; } })();",
    );
    for v8_profile in [false, true] {
        let never = Arc::new(ScriptedRandomHostIo::never());
        let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-key-denied");
        core.set_host_io(never.clone(), None);
        let error = core
            .execute(&denied)
            .expect_err("key generation cannot create entropy authority");
        assert!(
            matches!(&error, InterpreterError::CapabilityDenied { capability } if capability == "random_read"),
            "{error}"
        );
        assert!(core.console_output().is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        for malformed in [false, true] {
            let provider = Arc::new(if malformed {
                ScriptedRandomHostIo::bytes([vec![7; 31]])
            } else {
                ScriptedRandomHostIo::denied()
            });
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-key-failure");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core
                .execute(&failure)
                .expect("key generation failure is a rejected Promise");
            assert_fulfilled_crypto_result(&core, &result.value, "generation failure observed");
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            assert_eq!(recorder.finish_execution().unwrap().len(), 1);
            assert_accounting(&core);
        }
    }
}

#[test]
fn jwk_key_material_requires_canonical_unpadded_base64url() {
    // JWA section 6.4 encodes octet keys as unpadded base64url. Node's Buffer
    // decoder accepts some malformed encodings; this is a native/spec check.
    // https://www.rfc-editor.org/rfc/rfc7518#section-6.4
    public_case(
        r#"
        (async function () {
          for (const k of ['AQ==', 'AQID=', 'AB', 'AQ+/', 'AQ ID']) {
            await rejectsCrypto(() => crypto.subtle.importKey('jwk', {kty:'oct',k},
              {name:'HMAC',hash:'SHA-256'}, true, ['sign']), 'DataError', 'canonical JWK base64url');
          }
          console.log('noncanonical JWK key material rejected');
        })();
        "#,
        &["noncanonical JWK key material rejected"],
    );
}

fn lower_with_secret_key_input(source: &str) -> Ir3Module {
    let mut module = lower(source);
    let mut replacements = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str()
                == Some("__web_crypto_key_secret__")
        {
            *instruction = Ir3Instruction::Move { dst, src: 255 };
            replacements += 1;
        }
    }
    assert_eq!(replacements, 1, "one authenticated classified input");
    module
}

#[test]
fn hmac_key_message_signature_and_control_flow_inputs_retain_the_strict_ingress_policy() {
    // The repository's bd-vw7s1 policy forbids deriving authenticators from
    // above-Internal inputs. These cases deliberately differ from ordinary
    // WebCrypto and must fail at the authenticator gate, before any JS handler.
    for (key_data, operation, capability) in [
        (
            "new TextEncoder().encode(secret)",
            "await crypto.subtle.sign('HMAC', key, new Uint8Array([1]));",
            "builtin:SubtleCryptoSign",
        ),
        (
            "new TextEncoder().encode(secret)",
            "await crypto.subtle.sign('HMAC', structuredClone(key), new Uint8Array([1]));",
            "builtin:SubtleCryptoSign",
        ),
        (
            "new Uint8Array([1,2,3])",
            "await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(secret));",
            "builtin:SubtleCryptoSign",
        ),
        (
            "new Uint8Array([1,2,3])",
            "await crypto.subtle.verify('HMAC', key, new TextEncoder().encode(secret), new Uint8Array([1]));",
            "builtin:SubtleCryptoVerify",
        ),
        (
            "new Uint8Array([1,2,3])",
            "if (secret) await crypto.subtle.sign('HMAC', key, new Uint8Array([1]));",
            "builtin:SubtleCryptoSign",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const key = await crypto.subtle.importKey('raw', {key_data}, {{name:'HMAC',hash:'SHA-256'}}, true, ['sign','verify']);\
             try {{ {operation} }} catch (error) {{ console.log('caught'); }} console.log('escaped'); }})();"
        ));
        for v8_profile in [false, true] {
            let mut core = InterpreterCore::new(
                config(v8_profile, false),
                "web-crypto-authenticator-ingress",
            );
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str("classified material"))
                .unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("classified authenticator ingress is fatal");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability: actual }
                if actual == &format!("{capability}:confidentiality")),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == capability
                    && entry.source_label == Label::Secret
                    && entry.sink_clearance == Label::Internal
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
            assert_accounting(&core);
        }
    }
}

#[test]
fn generated_hmac_keys_remain_secret_and_cannot_bypass_authenticator_ingress() {
    for (method, arguments, capability) in [
        ("sign", "new Uint8Array([1])", "builtin:SubtleCryptoSign"),
        (
            "verify",
            "new Uint8Array(32), new Uint8Array([1])",
            "builtin:SubtleCryptoVerify",
        ),
    ] {
        let module = lower(&format!(
            "(async function () {{ const key = await crypto.subtle.generateKey(\
             {{name:'HMAC',hash:'SHA-256',length:256}}, false, ['sign','verify']);\
             try {{ await crypto.subtle.{method}('HMAC', key, {arguments}); }}\
             catch (error) {{ console.log('caught'); }} console.log('escaped'); }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![7; 32]]));
            let recorder = recording();
            let mut core = InterpreterCore::new(
                config(v8_profile, true),
                "web-crypto-generated-authenticator-ingress",
            );
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("generated entropy retains authenticator restriction");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability: actual }
                if actual == &format!("{capability}:confidentiality")),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == capability
                    && entry.source_label == Label::Secret
                    && entry.sink_clearance == Label::Internal
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            assert_eq!(recorder.finish_execution().unwrap().len(), 1);
            assert_accounting(&core);
        }
    }
}

#[test]
fn secret_crypto_key_raw_jwk_and_cloned_exports_keep_confidentiality() {
    for continuation in [
        "crypto.subtle.exportKey('raw', key).then(value => console.log(hex(value)))",
        "crypto.subtle.exportKey('jwk', key).then(value => console.log(value.k))",
        "crypto.subtle.exportKey('raw', structuredClone(key)).then(value => console.log(hex(value)))",
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__';\
             crypto.subtle.importKey('raw', new TextEncoder().encode(secret),\
             {{name:'HMAC',hash:'SHA-256'}}, true, ['sign']).then(key => {continuation});"
        ));
        for v8_profile in [false, true] {
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-private-key-export");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str("classified material"))
                .unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("key export retains source provenance");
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
            assert_accounting(&core);
        }
    }
}

// The zero-key vectors are Appendix B of the original GCM submission. The
// non-96-bit cases are Count 0 in NIST's gcmEncryptExtIV{128,192,256}.rsp at
// IVlen=1024, PTlen=128, AADlen=128, Taglen=128.
// https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/mac/gcmtestvectors.zip
// https://w3c.github.io/webcrypto/#aes-gcm-operations
const AES_GCM_VECTORS: &str = r#"
(async function () {
  for (const [bits, empty, block] of [
    [128, '58e2fccefa7e3061367f1d57a4e7455a', '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf'],
    [192, 'cd33b28ac773f74ba00ed1f312572435', '98e7247c07f0fe411c267e4384b0f6002ff58d80033927ab8ef4d4587514f0fb'],
    [256, '530f8afbc74536b9a963b4f1c4cb738b', 'cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919']
  ]) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(bits / 8), 'AES-GCM', false, ['encrypt', 'decrypt']);
    for (const [length, expected] of [[0, empty], [16, block]]) {
      const plaintext = new Uint8Array(length + 4);
      plaintext[0] = 255; plaintext[plaintext.length - 1] = 255;
      const encrypted = await crypto.subtle.encrypt({name: 'aes-gcm', iv: new Uint8Array(12)}, key,
        new DataView(plaintext.buffer, 2, length));
      check(encrypted instanceof ArrayBuffer && hex(encrypted) === expected, bits + ' published ciphertext and appended tag');
      const framed = new Uint8Array(encrypted.byteLength + 2); framed.set(new Uint8Array(encrypted), 1);
      const decrypted = await crypto.subtle.decrypt({name: 'AES-GCM', iv: new Uint8Array(12)}, key,
        new DataView(framed.buffer, 1, encrypted.byteLength));
      check(decrypted instanceof ArrayBuffer && hex(decrypted) === '00'.repeat(length), 'decrypt exact BufferSource range');
    }
    for (const tagLength of [32, 64, 96, 104, 112, 120, 128]) {
      const parameters = {name: 'AES-GCM', iv: new Uint8Array(12), tagLength};
      const encrypted = await crypto.subtle.encrypt(parameters, key, new Uint8Array(16));
      check(hex(encrypted) === block.slice(0, 32 + tagLength / 4), 'permitted truncated tag uses its leftmost bits');
      check(hex(await crypto.subtle.decrypt(parameters, key, encrypted)) === '00'.repeat(16), 'truncated-tag roundtrip');
    }
  }
  for (const [material, iv, aad, plaintext, expected] of [
    ['ca91e2414409a439b06573d772f90afb',
      '177008f920a06169ccdf753a338553fefd46845869c9244da44997f83d4ce805a18707c84d114f9c68427b22841591e6caecf5c3e72a25167aa860c51bdc1aa56dcd69f29a2f35e70a322b9eba092a98d66a956b4d294383a0ebab26f7c4df1a5d4060dfc45a14155100ea7d9e32debb6537406b757291710505142e7659fc77',
      'bfeb15fcf7b15f0e14c04439b67950bd', '28003e30c4a4ca9e41aafefac1e1c3de',
      '00e472971f3a7770aa7158fd92f17bb716661b85eb51646c94cf2be4e42d7a8e'],
    ['725befd9ff5c57ea57571af21bed7b73ceeea6f94a02a59b',
      'b0ad393fe9dc1ef0c05fdeeb187cdfcd796c69b9a56951497a05fff9c3013455c543bf4a7f51b28f63503af87ea6d331033a29f623d0bbd0227cfacdb3cb1f8f8af2a08bc508c68410c5f3aff0aa45a060ad238cdf66ac0b0d8aa7f1835b44bf59e324b8620a11f923d3e50c3184db1cd0c9ccc9357a475f162990e0e1790244',
      '329b45fd5a7253e562a4db8b40c597c1', '1421f49ee1eba002402e86fbfc19cbc4',
      '3206a10bcaf76562939c4f6f3a206fdf0f1f909cceb234df0f8618c3dc054dc3'],
    ['fcbc7eb62716dc7f792b6194d26d6d569eaee07a9d3c37ca42854090661e1845',
      '4c8c4624279b23b495c788844c76d225ebf23826599c3e1cf4db1da2d65a7f7544d8e86fcc33fb113d3174b8c7903122cb5967f6107382cc5ac6e7a0e4ca4f08de3e911d483e68253d3f886cfe349bf93299a28e665bc096a51ce84ce6940b34a037722483b96a7b25507f5a04643c6730faaab618e6231a727714d6f366fa9b',
      '3c182af19c46ff4acbdacecf70b42fb5', '22144fc12f7bc5522b88b76c8ded1c76',
      'c8d98107c0cb3c0fd2189ae97280d5622906772330ecd9a3b8a82876a4ebdeea']
  ]) {
    const key = await crypto.subtle.importKey('raw', unhex(material), 'AES-GCM', false, ['encrypt', 'decrypt']);
    const parameters = {name: 'AES-GCM', iv: unhex(iv), additionalData: unhex(aad)};
    check(hex(await crypto.subtle.encrypt(parameters, key, unhex(plaintext))) === expected, 'NIST non-96-bit IV and AAD vector');
    check(hex(await crypto.subtle.decrypt(parameters, key, unhex(expected))) === plaintext, 'NIST authenticated plaintext');
  }
  console.log('AES-GCM published vectors and tag lengths');
})();
"#;

#[test]
fn aes_gcm_published_vectors_cover_all_key_widths_aad_iv_paths_and_tag_lengths() {
    public_case(
        AES_GCM_VECTORS,
        &["AES-GCM published vectors and tag lengths"],
    );
}

const AES_GCM_AUTH_FAILURES: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const wrong = await crypto.subtle.importKey('raw', new Uint8Array(32).fill(1), 'AES-GCM', false, ['decrypt']);
  const parameters = {name: 'AES-GCM', iv: new Uint8Array(12), additionalData: new Uint8Array([1, 2, 3])};
  const plaintext = new Uint8Array([0, 255, 65, 128, 7]);
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt(parameters, key, plaintext));
  const original = hex(ciphertext), changedText = ciphertext.slice(), changedTag = ciphertext.slice();
  changedText[0] ^= 1; changedTag[changedTag.length - 1] ^= 1;
  for (const [algorithm, decryptKey, data] of [
    [parameters, key, changedText], [parameters, key, changedTag], [parameters, wrong, ciphertext],
    [{...parameters, additionalData: new Uint8Array([1, 2, 4])}, key, ciphertext],
    [{...parameters, iv: new Uint8Array(12).fill(1)}, key, ciphertext],
    [parameters, key, ciphertext.subarray(0, ciphertext.length - 1)],
    [parameters, key, new Uint8Array(15)], [parameters, key, new Uint8Array()]
  ]) await rejectsCrypto(() => crypto.subtle.decrypt(algorithm, decryptKey, data), 'OperationError', 'authentication failure');
  check(hex(ciphertext) === original, 'decryption never mutates its ciphertext argument');
  check(hex(await crypto.subtle.decrypt(parameters, key, ciphertext)) === hex(plaintext), 'failed authentication does not damage the key');
  console.log('AES-GCM rejects unauthenticated plaintext');
})();
"#;

#[test]
fn aes_gcm_rejects_wrong_keys_modified_ciphertext_tags_aad_and_truncation() {
    public_case(
        AES_GCM_AUTH_FAILURES,
        &["AES-GCM rejects unauthenticated plaintext"],
    );
}

const AES_KEY_LIFECYCLE: &str = r#"
(async function () {
  for (const [bits, emptyTag] of [[128, '58e2fccefa7e3061367f1d57a4e7455a'],
    [192, 'cd33b28ac773f74ba00ed1f312572435'], [256, '530f8afbc74536b9a963b4f1c4cb738b']]) {
    const backing = new Uint8Array(bits / 8 + 2); backing[0] = 255; backing[backing.length - 1] = 255;
    let names = 0;
    const imported = crypto.subtle.importKey('raw', new DataView(backing.buffer, 1, bits / 8), {
      get name() { names++; return 'aEs-GcM'; },
      get length() { throw new Error('AES import must derive length from material'); },
      get hash() { throw new Error('AES import has no hash member'); }
    }, true, ['unwrapKey', 'decrypt', 'encrypt', 'wrapKey', 'encrypt']);
    backing.fill(255);
    const key = await imported, raw = await crypto.subtle.exportKey('raw', key);
    check(names === 1 && key instanceof CryptoKey && key.type === 'secret' && key.extractable &&
      key.algorithm.name === 'AES-GCM' && key.algorithm.length === bits && key.algorithm.hash === undefined &&
      key.usages.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey', 'AES canonical native metadata');
    check(hex(raw) === '00'.repeat(bits / 8), 'raw import snapshots only its view');
    new Uint8Array(raw).fill(255);
    check(hex(await crypto.subtle.exportKey('raw', key)) === '00'.repeat(bits / 8), 'export is independent key material');
    const jwk = await crypto.subtle.exportKey('jwk', key);
    check(jwk.kty === 'oct' && jwk.k === 'A'.repeat(Math.ceil(bits / 6)) && jwk.alg === 'A' + bits + 'GCM' &&
      jwk.ext === true && jwk.key_ops.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey', 'AES JWK export');
    jwk.use = 'enc';
    const roundtrip = crypto.subtle.importKey('jwk', jwk, 'AES-GCM', true, ['decrypt', 'encrypt']);
    jwk.k = 'AA'; jwk.key_ops.length = 0;
    check(hex(await crypto.subtle.exportKey('raw', await roundtrip)) === '00'.repeat(bits / 8), 'JWK import snapshots material and policy');
    const shownAlgorithm = key.algorithm, shownUsages = key.usages;
    shownAlgorithm.name = 'HMAC'; shownAlgorithm.length = 8; shownUsages.length = 0;
    check(key.algorithm === shownAlgorithm && key.usages === shownUsages, 'cached metadata stays an ordinary mutable object');
    key.extra = 'ignored';
    const poison = () => { throw new Error('public key property consulted'); };
    Object.defineProperties(key, {algorithm: {get: poison}, usages: {get: poison}, type: {get: poison}, extractable: {get: poison}});
    const pair = structuredClone({a: key, b: key}), copy = pair.a;
    check(copy !== key && copy === pair.b && copy instanceof CryptoKey && copy.extra === undefined &&
      copy.algorithm !== shownAlgorithm && copy.usages !== shownUsages && copy.algorithm.name === 'AES-GCM' &&
      copy.algorithm.length === bits && copy.usages.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey',
      'clone preserves immutable AES slots and aliases with fresh metadata');
    const parameters = {name: 'AES-GCM', iv: new Uint8Array(12)};
    check(hex(await crypto.subtle.encrypt(parameters, key, new Uint8Array())) === emptyTag, 'encrypt ignores poisoned metadata');
    check((await crypto.subtle.decrypt(parameters, copy, unhex(emptyTag))).byteLength === 0, 'cloned key decrypts');
    const exported = await crypto.subtle.exportKey('jwk', key);
    check(exported.alg === 'A' + bits + 'GCM' && exported.ext && exported.key_ops.length === 4, 'export ignores poisoned metadata');
  }
  const hidden = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['encrypt']);
  hidden.usages.push('decrypt'); hidden.algorithm.name = 'HMAC'; hidden.algorithm.length = 256;
  Object.defineProperty(hidden, 'extractable', {value: true});
  const copy = structuredClone(hidden), parameters = {name: 'AES-GCM', iv: new Uint8Array(12)};
  check(!copy.extractable && copy.algorithm.name === 'AES-GCM' && copy.algorithm.length === 128 &&
    copy.usages.join(',') === 'encrypt', 'nonextractable clone retains actual policy');
  for (const key of [hidden, copy]) {
    const encrypted = await crypto.subtle.encrypt(parameters, key, new Uint8Array());
    await rejectsCrypto(() => crypto.subtle.decrypt(parameters, key, encrypted), 'InvalidAccessError', 'displayed usages cannot grant decrypt');
    await rejectsCrypto(() => crypto.subtle.exportKey('raw', key), 'InvalidAccessError', 'raw nonextractability');
    await rejectsCrypto(() => crypto.subtle.exportKey('jwk', key), 'InvalidAccessError', 'JWK nonextractability');
  }
  const wrapping = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['wrapKey', 'unwrapKey']);
  await rejectsCrypto(() => crypto.subtle.encrypt(parameters, wrapping, new Uint8Array()), 'InvalidAccessError', 'wrapping usage does not grant encryption');
  console.log('AES keys preserve material policy and clone identity');
})();
"#;

#[test]
fn aes_key_import_export_and_structured_clone_use_immutable_policy() {
    public_case(
        AES_KEY_LIFECYCLE,
        &["AES keys preserve material policy and clone identity"],
    );
}

const AES_GCM_ERRORS: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const parameters = {name: 'AES-GCM', iv: new Uint8Array(12)}, data = new Uint8Array();
  for (const length of [0, 15, 17, 31, 33])
    await rejectsCrypto(() => crypto.subtle.importKey('raw', new Uint8Array(length), 'AES-GCM', true, ['encrypt']), 'DataError', 'AES raw key length');
  for (const length of [0, 64, 129, 65535])
    await rejectsCrypto(() => crypto.subtle.generateKey({name: 'AES-GCM', length}, true, ['encrypt']), 'OperationError', 'AES generated key length');
  for (const length of [undefined, -1, NaN, 65536])
    await rejectsCrypto(() => crypto.subtle.generateKey({name: 'AES-GCM', length}, true, ['encrypt']), 'TypeError', 'AES generation EnforceRange');
  for (const usages of [[], ['sign'], ['encrypt', 'verify']]) {
    await rejectsCrypto(() => crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', true, usages), 'SyntaxError', 'AES import usage');
    await rejectsCrypto(() => crypto.subtle.generateKey({name: 'AES-GCM', length: 128}, true, usages), 'SyntaxError', 'AES generation usage');
  }
  for (const format of ['spki', 'pkcs8'])
    await rejectsCrypto(() => crypto.subtle.importKey(format, new Uint8Array(16), 'AES-GCM', true, ['encrypt']), 'NotSupportedError', 'AES import format');
  const jwk = {kty: 'oct', k: 'AAAAAAAAAAAAAAAAAAAAAA', alg: 'A128GCM', ext: true, key_ops: ['encrypt']};
  for (const change of [{alg: 'A256GCM'}, {alg: 'HS256'}, {use: 'sig'}, {ext: false}, {key_ops: ['decrypt']}, {key_ops: ['encrypt', 'encrypt']}])
    await rejectsCrypto(() => crypto.subtle.importKey('jwk', {...jwk, ...change}, 'AES-GCM', true, ['encrypt']), 'DataError', 'AES JWK constraints');
  for (const method of ['encrypt', 'decrypt']) {
    for (const [algorithm, name] of [
      [{name: 'AES-GCM'}, 'TypeError'], [{...parameters, iv: new Uint8Array()}, 'OperationError'],
      [{...parameters, tagLength: 48}, 'OperationError'], [{...parameters, tagLength: 256}, 'TypeError'],
      [{...parameters, iv: new Uint8Array(new SharedArrayBuffer(12))}, 'TypeError'],
      [{...parameters, additionalData: new SharedArrayBuffer(1)}, 'TypeError']
    ]) await rejectsCrypto(() => crypto.subtle[method](algorithm, key, data), name, 'AES parameters');
    for (const fake of [{}, Object.create(CryptoKey.prototype), new Proxy(key, {})])
      await rejectsCrypto(() => crypto.subtle[method](parameters, fake, data), 'TypeError', 'AES key brand');
    await rejectsCrypto(() => crypto.subtle[method].call({}, parameters, key, data), 'TypeError', 'AES SubtleCrypto brand');
    await rejectsCrypto(() => crypto.subtle[method](parameters, key, new Uint8Array(new SharedArrayBuffer(1))), 'TypeError', 'AES shared input');
    let names = 0;
    const observed = {get name() { names++; return 'AES-GCM'; }, iv: new Uint8Array(12)};
    await rejectsCrypto(() => crypto.subtle[method](observed, {}, data), 'TypeError', 'key conversion before algorithm');
    await rejectsCrypto(() => crypto.subtle[method](observed, key, {}), 'TypeError', 'data conversion before algorithm');
    check(names === 0, 'invalid IDL arguments precede algorithm dictionary getters');
  }
  const hmac = await crypto.subtle.importKey('raw', new Uint8Array([1]), {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  await rejectsCrypto(() => crypto.subtle.encrypt(parameters, hmac, data), 'InvalidAccessError', 'wrong key algorithm');
  await rejectsCrypto(() => crypto.subtle.encrypt('HMAC', key, data), 'NotSupportedError', 'unsupported cipher algorithm');
  console.log('AES validation rejects before entropy and authenticates keys');
})();
"#;

#[test]
fn aes_validation_preserves_asynchronous_errors_without_requesting_entropy() {
    public_case_with_authority(
        AES_GCM_ERRORS,
        &["AES validation rejects before entropy and authenticates keys"],
        true,
    );
}

const AES_GCM_SNAPSHOTS: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const trace = [], iv = new Uint8Array(14), aad = new Uint8Array(4), data = new Uint8Array(4);
  const parameters = {
    get name() { trace.push('name'); return 'AES-GCM'; },
    get additionalData() { trace.push('aad'); return new DataView(aad.buffer, 1, 2); },
    get iv() { trace.push('iv'); return new DataView(iv.buffer, 1, 12); },
    get tagLength() { trace.push('tag'); return {valueOf() {
      trace.push('number'); iv.fill(1); aad.set([2, 3], 1); data.set([4, 5], 1); return 128;
    }}; }
  };
  const encrypt = crypto.subtle.encrypt;
  let synchronous = true, asynchronous = false;
  const pending = encrypt.call(crypto.subtle, parameters, key, new DataView(data.buffer, 1, 2));
  check(pending instanceof Promise && trace.join(',') === 'name,aad,iv,tag,number', 'AES dictionary conversion order');
  const observed = pending.then(value => { asynchronous = !synchronous; return value; });
  iv.fill(0); aad.fill(0); data.fill(0); synchronous = false;
  const expected = '551688986d6ee264117eeee69a9f958cd262';
  check(hex(await observed) === expected && asynchronous, 'encryption copies exact ranges after coercion before returning');
  const ciphertext = new Uint8Array(20), decryptedParameters = {
    get name() { return 'AES-GCM'; },
    get additionalData() { return new DataView(aad.buffer, 1, 2); },
    get iv() { return new DataView(iv.buffer, 1, 12); },
    get tagLength() { return {valueOf() {
      iv.fill(1); aad.set([2, 3], 1); ciphertext.set(unhex(expected), 1); return 128.9;
    }}; }
  };
  const decrypted = Reflect.apply(crypto.subtle.decrypt, crypto.subtle,
    [decryptedParameters, key, new DataView(ciphertext.buffer, 1, 18)]);
  iv.fill(0); aad.fill(0); ciphertext.fill(0);
  check(hex(await decrypted) === '0405', 'decryption snapshots parameters and ciphertext after tag numeric conversion');
  for (const method of ['encrypt', 'decrypt']) {
    const reason = {exact: method};
    const failed = crypto.subtle[method]({name: 'AES-GCM', get additionalData() { throw reason; }}, key, new Uint8Array());
    check(failed instanceof Promise, 'parameter getter throws become Promise rejections');
    let caught = false;
    try { await failed; } catch (error) { caught = error === reason; }
    check(caught, 'exact algorithm getter rejection identity');
  }
  console.log('AES snapshots follow getters and preserve async rejection identity');
})();
"#;

#[test]
fn aes_parameters_and_buffer_sources_are_snapshotted_after_observable_conversion() {
    public_case(
        AES_GCM_SNAPSHOTS,
        &["AES snapshots follow getters and preserve async rejection identity"],
    );
}

const GENERATED_AES_MATERIAL: &str = r#"
async function generatedAesMaterial() {
  const result = [];
  for (const bits of [128, 192, 256]) {
    const pending = crypto.subtle.generateKey({name: 'aes-gcm', length: bits}, true,
      ['decrypt', 'encrypt', 'encrypt']);
    check(pending instanceof Promise, 'AES generation returns a Promise');
    const key = await pending;
    check(key instanceof CryptoKey && key.type === 'secret' && key.extractable && key.algorithm.name === 'AES-GCM' &&
      key.algorithm.length === bits && key.usages.join(',') === 'encrypt,decrypt', 'generated AES metadata');
    const raw = await crypto.subtle.exportKey('raw', key), jwk = await crypto.subtle.exportKey('jwk', key);
    check(raw instanceof ArrayBuffer && raw.byteLength === bits / 8 && jwk.kty === 'oct' &&
      jwk.alg === 'A' + bits + 'GCM' && jwk.ext === true && jwk.key_ops.join(',') === 'encrypt,decrypt', 'generated AES exports');
    const parameters = {name: 'AES-GCM', iv: new Uint8Array(12), additionalData: new Uint8Array([7])};
    const ciphertext = await crypto.subtle.encrypt(parameters, key, new Uint8Array([0, 255, 65]));
    const plaintext = await crypto.subtle.decrypt(parameters, structuredClone(key), ciphertext);
    check(hex(plaintext) === '00ff41', 'generated Secret keys allow private AES roundtrips');
    result.push(hex(raw));
  }
  return result.join(':');
}
"#;

#[test]
fn aes_key_generation_and_private_cipher_operations_replay_without_live_entropy() {
    let module = lower(&format!(
        "{GENERATED_AES_MATERIAL}\ngeneratedAesMaterial();"
    ));
    let material = vec![vec![0x11; 16], vec![0x22; 24], vec![0x33; 32]];
    let expected = format!(
        "{}:{}:{}",
        "11".repeat(16),
        "22".repeat(24),
        "33".repeat(32)
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-aes-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("AES lifecycle completes privately");
        assert_fulfilled_crypto_result(&core, &result.value, &expected);
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 3);
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected_entries: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead {
                        byte_len: bytes.len() as u64,
                    },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected_entries);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed = InterpreterCore::new(config(v8_profile, true), "web-crypto-aes-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed.execute(&module).expect("AES lifecycle replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, &expected);
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn aes_gcm_accepts_the_published_short_iv_vector_per_nist() {
    // Original GCM submission, test case 5. Node 24 WebCrypto rejects IVs
    // shorter than 12 bytes, although SP 800-38D allows this nonempty IV.
    // Keep the native/spec regression outside the shared Node fixture list.
    public_case(
        r#"
        (async function () {
          const key = await crypto.subtle.importKey('raw', unhex('feffe9928665731c6d6a8f9467308308'), 'AES-GCM', false, ['encrypt', 'decrypt']);
          const parameters = {name: 'AES-GCM', iv: unhex('cafebabefacedbad'),
            additionalData: unhex('feedfacedeadbeeffeedfacedeadbeefabaddad2')};
          const plaintext = 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39';
          const expected = '61353b4c2806934a777ff51fa22a4755699b2a714fcdc6f83766e5f97b6c742373806900e49f24b22b097544d4896b424989b5e1ebac0f07c23f45983612d2e79e3b0785561be14aaca2fccb';
          check(hex(await crypto.subtle.encrypt(parameters, key, unhex(plaintext))) === expected, 'published 64-bit-IV ciphertext and tag');
          check(hex(await crypto.subtle.decrypt(parameters, key, unhex(expected))) === plaintext, 'published 64-bit-IV decrypt');
          console.log('AES-GCM accepts NIST nonempty short IV');
        })();
        "#,
        &["AES-GCM accepts NIST nonempty short IV"],
    );
}

#[test]
fn aes_ciphertext_plaintext_and_authentication_failures_retain_secret_provenance() {
    for (secret, key_data, operation) in [
        (
            "0123456789abcdef",
            "new TextEncoder().encode(secret)",
            "console.log(hex(await crypto.subtle.encrypt(parameters, structuredClone(key), new Uint8Array([1]))));",
        ),
        (
            "0123456789abcdef",
            "new Uint8Array(16)",
            "console.log(hex(await crypto.subtle.encrypt(parameters, key, new TextEncoder().encode(secret))));",
        ),
        (
            "0123456789abcdef",
            "new Uint8Array(16)",
            "parameters.additionalData = new TextEncoder().encode(secret); console.log(hex(await crypto.subtle.encrypt(parameters, key, new Uint8Array([1]))));",
        ),
        (
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
            "new Uint8Array(16)",
            "console.log(hex(await crypto.subtle.decrypt(parameters, key, unhex(secret))));",
        ),
        (
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bdde",
            "new Uint8Array(16)",
            "await crypto.subtle.decrypt(parameters, key, unhex(secret)).then(() => { throw new Error('authentication unexpectedly succeeded'); }, error => { check(error.name === 'OperationError', 'authenticated failure'); console.log(error.name); });",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const key = await crypto.subtle.importKey('raw', {key_data}, 'AES-GCM', false, ['encrypt','decrypt']);\
             const parameters = {{name:'AES-GCM',iv:new Uint8Array(12)}}; {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-aes-secret");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("AES computations preserve confidentiality at the output boundary");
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
            assert_accounting(&core);
        }
    }
}

#[test]
fn generated_aes_keys_do_not_declassify_ciphertext_or_recovered_plaintext() {
    for output in [
        "ciphertext",
        "await crypto.subtle.decrypt(parameters, key, ciphertext)",
    ] {
        let module = lower(&format!(
            "(async function () {{ const key = await crypto.subtle.generateKey({{name:'AES-GCM',length:128}}, false, ['encrypt','decrypt']);\
             const parameters = {{name:'AES-GCM',iv:new Uint8Array(12)}};\
             const ciphertext = await crypto.subtle.encrypt(parameters, key, new Uint8Array([1,2,3]));\
             console.log(hex({output})); }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![7; 16]]));
            let recorder = recording();
            let mut core =
                InterpreterCore::new(config(v8_profile, true), "web-crypto-generated-aes-secret");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("generated AES key output cannot reach a public sink");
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
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            assert_eq!(recorder.finish_execution().unwrap().len(), 1);
            assert_accounting(&core);
        }
    }
}

struct StopAesCipher {
    capability: &'static str,
    calls: AtomicUsize,
}

impl InterpreterHook for StopAesCipher {
    fn instruction_hooks_enabled(&self) -> bool {
        false
    }

    fn pre_property_access(
        &self,
        _ctx: &HookContext,
        _target: &ObjectRef,
        _key: &PropertyKey,
    ) -> HookAction {
        HookAction::Allow
    }

    fn pre_call(&self, _ctx: &HookContext, _callee: &FunctionRef, _args: &[Value]) -> HookAction {
        HookAction::Allow
    }

    fn pre_allocation(
        &self,
        _ctx: &HookContext,
        _kind: AllocKind,
        _size_hint: usize,
    ) -> HookAction {
        HookAction::Allow
    }

    fn pre_import(&self, _ctx: &HookContext, _specifier: &str) -> HookAction {
        HookAction::Allow
    }

    fn pre_hostcall(&self, _ctx: &HookContext, capability: &str, _allowed: bool) -> HookAction {
        if capability == self.capability {
            self.calls.fetch_add(1, Ordering::SeqCst);
            HookAction::Terminate("cipher invocation revoked".into())
        } else {
            HookAction::Allow
        }
    }
}

#[test]
fn aes_first_class_call_and_apply_recheck_the_live_host_effect_boundary() {
    for (method, invocation, capability) in [
        (
            "encrypt",
            "operation.call(crypto.subtle, parameters, key, data)",
            "builtin:SubtleCryptoEncrypt",
        ),
        (
            "decrypt",
            "Reflect.apply(operation, crypto.subtle, [parameters, key, data])",
            "builtin:SubtleCryptoDecrypt",
        ),
    ] {
        let module = lower(&format!(
            "(async function () {{ const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['encrypt','decrypt']);\
             const operation = crypto.subtle.{method}, parameters = {{name:'AES-GCM',get iv() {{ console.log('algorithm ran'); return new Uint8Array(12); }}}};\
             const data = unhex('58e2fccefa7e3061367f1d57a4e7455a');\
             try {{ await {invocation}; }} catch (error) {{ console.log('caught'); }} console.log('escaped'); }})();"
        ));
        for v8_profile in [false, true] {
            let hook = Arc::new(StopAesCipher {
                capability,
                calls: AtomicUsize::new(0),
            });
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-aes-live-gate");
            core.set_gc_stress_interval(Some(7));
            core.set_hook(hook.clone());
            let outcome = core.execute(&module);
            assert!(
                matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                if action == "terminate" && reason == "cipher invocation revoked"),
                "{outcome:?}"
            );
            assert!(core.console_output().is_empty());
            assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
            assert_accounting(&core);
        }
    }
}

// NIST SP 800-38D's zero-key/zero-IV vector is also an independent raw-key
// wrapping vector. The same fixtures run against Node in the reference script.
const WRAP_VECTORS: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  check(subtle.wrapKey.name === 'wrapKey' && subtle.wrapKey.length === 4, 'wrapKey metadata');
  const source = await subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', true, ['encrypt']);
  const wrapping = await subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['wrapKey', 'decrypt']);
  const parameters = {name:'AES-GCM', iv:new Uint8Array(12)};
  const wrapped = await subtle.wrapKey('raw', source, wrapping, parameters);
  check(wrapped instanceof ArrayBuffer && hex(wrapped) ===
    '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf', 'NIST raw wrapping vector');
  const bytes = new Uint8Array([1, 2, 3, 128, 255]);
  const hmac = await subtle.importKey('raw', bytes, {name:'HMAC',hash:'SHA-256'}, true, ['sign','verify']);
  for (const length of [16, 24, 32]) {
    const key = await subtle.importKey('raw', new Uint8Array(length), 'AES-GCM', false, ['wrapKey','decrypt']);
    for (const tagLength of [32, 64, 96, 104, 112, 120, 128]) {
      const params = {name:'aEs-GcM',iv:new Uint8Array(12),additionalData:new Uint8Array([7,8,9]),tagLength};
      const ciphertext = await Reflect.apply(subtle.wrapKey, subtle, ['raw',hmac,structuredClone(key),params]);
      check(hex(await subtle.decrypt(params,key,ciphertext)) === hex(bytes), 'all AES widths and authentication tags');
    }
  }
  console.log('AES-GCM wrapping matches independent vectors and HMAC material');
})();
"#;

#[test]
fn wrap_key_matches_known_answers_and_preserves_native_key_material() {
    public_case(
        WRAP_VECTORS,
        &["AES-GCM wrapping matches independent vectors and HMAC material"],
    );
}

const WRAP_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const source = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',true,['encrypt']);
  const hidden = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt']);
  const wrapping = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey']);
  const encryptOnly = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt']);
  const hmac = await subtle.importKey('raw',new Uint8Array([1]),{name:'HMAC',hash:'SHA-256'},true,['sign']);
  await rejectsCrypto(() => subtle.wrapKey('raw',source,encryptOnly,params),'InvalidAccessError','encrypt is not wrap authority');
  encryptOnly.usages.push('wrapKey');
  await rejectsCrypto(() => subtle.wrapKey('raw',source,encryptOnly,params),'InvalidAccessError','metadata cannot add wrap authority');
  await rejectsCrypto(() => subtle.encrypt(params,wrapping,new Uint8Array()),'InvalidAccessError','wrap is not encrypt authority');
  await rejectsCrypto(() => subtle.wrapKey('raw',hidden,wrapping,params),'InvalidAccessError','source must be extractable');
  await rejectsCrypto(() => subtle.wrapKey('raw',source,hmac,params),'InvalidAccessError','wrapping algorithm must match key');
  await rejectsCrypto(() => subtle.wrapKey('spki',source,wrapping,params),'NotSupportedError','unsupported secret format');
  await rejectsCrypto(() => subtle.wrapKey('invalid',source,wrapping,params),'TypeError','invalid KeyFormat');
  await rejectsCrypto(() => subtle.wrapKey('raw',source,wrapping,'unknown-wrap'),'NotSupportedError','unsupported wrapping algorithm');
  await rejectsCrypto(() => subtle.wrapKey(),'TypeError','missing arguments');
  for (const fake of [{},Object.create(CryptoKey.prototype),new Proxy(source,{})]) {
    await rejectsCrypto(() => subtle.wrapKey('raw',fake,wrapping,params),'TypeError','source brand');
    await rejectsCrypto(() => subtle.wrapKey('raw',source,fake,params),'TypeError','wrapping key brand');
  }
  await rejectsCrypto(() => subtle.wrapKey.call({},'raw',source,wrapping,params),'TypeError','SubtleCrypto receiver brand');
  const originalAlgorithm = source.algorithm, originalUsages = source.usages;
  originalAlgorithm.name = 'RSA-OAEP'; originalUsages.push('decrypt');
  Object.defineProperty(source,'extractable',{value:false});
  check((await subtle.wrapKey.call(subtle,'raw',source,wrapping,params)).byteLength === 32,
    'native extractability and algorithm remain authoritative');
  console.log('key wrapping enforces independent usages brands and extractability');
})();
"#;

#[test]
fn wrap_key_enforces_native_authority_and_extractability() {
    public_case(
        WRAP_POLICY,
        &["key wrapping enforces independent usages brands and extractability"],
    );
}

const WRAP_PRIVATE_JWK: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const wrapping = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey','decrypt']);
  const source = await subtle.importKey('raw',new Uint8Array([1,2,3]),{name:'HMAC',hash:'SHA-256'},true,['sign','verify']);
  source.algorithm.name = 'AES-GCM'; source.usages.push('encrypt');
  const parse = JSON.parse, stringify = JSON.stringify, exportKey = subtle.exportKey, encrypt = subtle.encrypt;
  const poison = () => { throw new Error('private key material reached guest code'); };
  JSON.parse = poison; JSON.stringify = poison; subtle.exportKey = poison; subtle.encrypt = poison;
  Object.defineProperty(Object.prototype,'toJSON',{configurable:true,get:poison});
  let wrapped;
  try { wrapped = await subtle.wrapKey('jwk',structuredClone(source),wrapping,params); }
  finally {
    JSON.parse = parse; JSON.stringify = stringify; subtle.exportKey = exportKey; subtle.encrypt = encrypt;
    delete Object.prototype.toJSON;
  }
  const jwk = parse(new TextDecoder().decode(await subtle.decrypt(params,wrapping,wrapped)));
  check(jwk.kty === 'oct' && jwk.k === 'AQID' && jwk.alg === 'HS256' && jwk.ext === true &&
    jwk.key_ops.join(',') === 'sign,verify', 'JWK serializes native material and policy');
  console.log('JWK wrapping keeps plaintext private from guest serialization hooks');
})();
"#;

#[test]
fn wrap_key_serializes_jwk_without_publishing_plaintext_to_guest_hooks() {
    public_case(
        WRAP_PRIVATE_JWK,
        &["JWK wrapping keeps plaintext private from guest serialization hooks"],
    );
}

const WRAP_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const source = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',true,['encrypt']);
  const wrapping = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey']);
  const events = [], iv = new Uint8Array(12).fill(1);
  const promise = subtle.wrapKey({toString(){events.push('format');return 'raw';}},source,wrapping,{
    get name(){events.push('name');return 'AES-GCM';},
    get additionalData(){events.push('aad');return undefined;},
    get iv(){events.push('iv');return iv;},
    get tagLength(){events.push('tag');iv.fill(0);return 128;}
  });
  iv.fill(255);
  check(events.join(',') === 'format,name,name,aad,iv,tag', 'wrap fallback normalization order');
  check(hex(await promise) === '0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf',
    'parameters are snapshotted after conversion and before return');
  const marker = {kind:'conversion-failed'};
  await subtle.wrapKey('raw',source,wrapping,{get name(){throw marker;}}).then(
    () => { throw new Error('throwing algorithm unexpectedly succeeded'); },
    error => check(error === marker, 'normalization preserves arbitrary thrown identity')
  );
  console.log('key wrapping observes conversion order and snapshots native inputs');
})();
"#;

#[test]
fn wrap_key_preserves_algorithm_conversion_order_and_snapshots() {
    public_case(
        WRAP_SNAPSHOTS,
        &["key wrapping observes conversion order and snapshots native inputs"],
    );
}

#[test]
fn wrapped_key_material_and_refusals_retain_secret_provenance() {
    for (source_data, wrapping_data, source_extractable, operation) in [
        (
            "new TextEncoder().encode(secret)",
            "new Uint8Array(16)",
            true,
            "console.log(hex(await crypto.subtle.wrapKey('raw',source,wrapping,parameters)));",
        ),
        (
            "new Uint8Array(16)",
            "new TextEncoder().encode(secret)",
            true,
            "console.log(hex(await crypto.subtle.wrapKey('jwk',source,wrapping,parameters)));",
        ),
        (
            "new TextEncoder().encode(secret)",
            "new Uint8Array(16)",
            false,
            "await crypto.subtle.wrapKey('raw',source,wrapping,parameters).catch(error => console.log(error.name));",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const source = await crypto.subtle.importKey('raw',{source_data},'AES-GCM',{source_extractable},['encrypt']);\
             const wrapping = await crypto.subtle.importKey('raw',{wrapping_data},'AES-GCM',false,['wrapKey']);\
             const parameters = {{name:'AES-GCM',iv:new Uint8Array(12)}}; {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-wrap-secret");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str("0123456789abcdef"))
                .unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("wrapping must not declassify key material or errors");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_accounting(&core);
        }
    }
}

const UNWRAP_VECTORS: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  check(subtle.unwrapKey.name === 'unwrapKey' && subtle.unwrapKey.length === 7, 'unwrapKey metadata');
  const wrapping = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey','unwrapKey']);
  const vector = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');
  const result = subtle.unwrapKey('raw',vector,wrapping,params,'AES-GCM',false,['encrypt']);
  check(result instanceof Promise, 'unwrapping returns a native Promise');
  const aes = await result;
  check(aes instanceof CryptoKey && aes.type === 'secret' && !aes.extractable &&
    aes.algorithm.name === 'AES-GCM' && aes.algorithm.length === 128 && aes.usages.join(',') === 'encrypt',
    'unwrapped key has authenticated native policy');
  check(hex(await subtle.encrypt(params,aes,new Uint8Array())) === '58e2fccefa7e3061367f1d57a4e7455a',
    'independent unwrapped AES known answer');
  await rejectsCrypto(() => subtle.exportKey('raw',aes),'InvalidAccessError','unwrapped nonextractability');
  const bytes = new Uint8Array([1,2,3,128,255]);
  const hmacAlgorithm = {name:'HMAC',hash:'SHA-256'};
  const hmac = await subtle.importKey('raw',bytes,hmacAlgorithm,true,['sign','verify']);
  const message = new Uint8Array([7,8,9]);
  const signature = await subtle.sign('HMAC',hmac,message);
  for (const length of [16,24,32]) {
    const key = await subtle.importKey('raw',new Uint8Array(length),'AES-GCM',false,['wrapKey','unwrapKey']);
    for (const format of ['raw','jwk']) {
      for (const tagLength of [32,64,96,104,112,120,128]) {
        const parameters = {name:'AES-GCM',iv:new Uint8Array(12),additionalData:new Uint8Array([9]),tagLength};
        const wrapped = await subtle.wrapKey(format,hmac,key,parameters);
        const unwrapped = await Reflect.apply(subtle.unwrapKey,subtle,
          [format,wrapped,structuredClone(key),parameters,hmacAlgorithm,false,['verify']]);
        check(!unwrapped.extractable && unwrapped.usages.join(',') === 'verify', 'requested policy is narrowed');
        check(await subtle.verify('HMAC',structuredClone(unwrapped),signature,message), 'all key widths tags and formats');
      }
    }
    const source = await subtle.importKey('raw',new Uint8Array(length),'AES-GCM',true,['encrypt','decrypt']);
    const wrapped = await subtle.wrapKey('jwk',source,key,params);
    const restored = await subtle.unwrapKey('jwk',wrapped,key,params,'AES-GCM',true,['decrypt']);
    check(restored.algorithm.length === length * 8 && hex(await subtle.exportKey('raw',restored)) === hex(new Uint8Array(length)),
      'AES JWK restores material and length');
  }
  const wrapped = await subtle.wrapKey('raw',hmac,wrapping,params);
  for (const name of ['PBKDF2','HKDF']) {
    const base = await subtle.unwrapKey('raw',wrapped,wrapping,params,name,false,['deriveBits']);
    const imported = await subtle.importKey('raw',bytes,name,false,['deriveBits']);
    const parameters = {name,hash:'SHA-256',salt:new Uint8Array([1]),info:new Uint8Array([2]),iterations:2};
    check(hex(await subtle.deriveBits(parameters,base,128)) === hex(await subtle.deriveBits(parameters,imported,128)),
      'raw wrapped material can become a derivation base');
  }
  console.log('key unwrapping restores functional keys across formats sizes and usages');
})();
"#;

#[test]
fn unwrap_key_restores_known_answers_and_functional_native_keys() {
    public_case(
        UNWRAP_VECTORS,
        &["key unwrapping restores functional keys across formats sizes and usages"],
    );
}

const UNWRAP_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['unwrapKey']);
  const decryptOnly = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['decrypt']);
  const hmac = await subtle.importKey('raw',new Uint8Array([1]),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const wrapped = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');
  const unwrap = (ciphertext,unwrappingKey,parameters,algorithm,usages) =>
    subtle.unwrapKey('raw',ciphertext,unwrappingKey,parameters,algorithm,false,usages);
  await rejectsCrypto(() => unwrap(wrapped,decryptOnly,params,'AES-GCM',['encrypt']),'InvalidAccessError','decrypt is not unwrap authority');
  decryptOnly.usages.push('unwrapKey');
  await rejectsCrypto(() => unwrap(wrapped,decryptOnly,params,'AES-GCM',['encrypt']),'InvalidAccessError','metadata cannot grant unwrap authority');
  await rejectsCrypto(() => subtle.decrypt(params,key,wrapped),'InvalidAccessError','unwrap is not decrypt authority');
  await rejectsCrypto(() => unwrap(wrapped,hmac,params,'AES-GCM',['encrypt']),'InvalidAccessError','native key algorithm mismatch');
  for (const fake of [{},Object.create(CryptoKey.prototype),new Proxy(key,{})]) {
    await rejectsCrypto(() => unwrap(wrapped,fake,params,'AES-GCM',['encrypt']),'TypeError','unwrapping key brand');
  }
  await rejectsCrypto(() => subtle.unwrapKey(),'TypeError','missing arguments');
  await rejectsCrypto(() => subtle.unwrapKey.call({},'raw',wrapped,key,params,'AES-GCM',false,['encrypt']),'TypeError','receiver brand');
  await rejectsCrypto(() => subtle.unwrapKey('invalid',wrapped,key,params,'AES-GCM',false,['encrypt']),'TypeError','KeyFormat conversion');
  await rejectsCrypto(() => unwrap({},key,params,'AES-GCM',['encrypt']),'TypeError','ciphertext BufferSource brand');
  await rejectsCrypto(() => unwrap(wrapped,key,params,'AES-GCM',[]),'SyntaxError','empty secret-key usages');
  await rejectsCrypto(() => unwrap(wrapped,key,params,{name:'HMAC',hash:'SHA-256'},['encrypt']),'SyntaxError','import usage policy');
  const corrupted = new Uint8Array(wrapped); corrupted[corrupted.length - 1] ^= 1;
  for (const ciphertext of [corrupted,wrapped.slice(0,15)]) {
    await rejectsCrypto(() => unwrap(ciphertext,key,params,'AES-GCM',['encrypt']),'OperationError','authentication before publication');
  }
  await rejectsCrypto(() => unwrap(wrapped,key,{name:'AES-GCM',iv:new Uint8Array(12).fill(1)},'AES-GCM',['encrypt']),'OperationError','IV authenticated');
  await rejectsCrypto(() => unwrap(wrapped,key,{name:'AES-GCM',iv:new Uint8Array(12),additionalData:new Uint8Array([1])},'AES-GCM',['encrypt']),'OperationError','AAD authenticated');
  await rejectsCrypto(() => unwrap(corrupted,key,params,{name:'HMAC',hash:'SHA-256'},['encrypt']),'OperationError','authentication precedes import policy');
  await rejectsCrypto(() => unwrap(corrupted,key,params,'unknown-import',['encrypt']),'NotSupportedError','algorithm normalization precedes authentication');
  await rejectsCrypto(() => unwrap(corrupted,key,params,'AES-GCM',['unknown-usage']),'TypeError','WebIDL conversion precedes authentication');
  await rejectsCrypto(() => subtle.unwrapKey('spki',wrapped,key,params,'AES-GCM',false,['encrypt']),'NotSupportedError','unsupported secret format');
  const clone = structuredClone(key);
  clone.algorithm.name = 'HMAC'; clone.usages.length = 0;
  const restored = await subtle.unwrapKey.call(subtle,'raw',wrapped,clone,params,'AES-GCM',true,['encrypt']);
  check(hex(await subtle.exportKey('raw',restored)) === hex(new Uint8Array(16)), 'failed authentication leaves native key usable');
  console.log('unwrapping authenticates before import and enforces independent native authority');
})();
"#;

#[test]
fn unwrap_key_authenticates_before_import_and_checks_native_authority() {
    public_case(
        UNWRAP_POLICY,
        &["unwrapping authenticates before import and enforces independent native authority"],
    );
}

const UNWRAP_JWK_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt','unwrapKey']);
  const algorithm = {name:'HMAC',hash:'SHA-256'};
  const seal = text => subtle.encrypt(params,key,new TextEncoder().encode(text));
  const unwrap = (bytes,extractable = true) => subtle.unwrapKey('jwk',bytes,key,params,algorithm,extractable,['sign']);
  for (const text of [
    '', '{', 'null', '[]', '"text"',
    '{"kty":"RSA","k":"AQID"}', '{"kty":"oct"}',
    '{"kty":"oct","k":"AQID","alg":"HS512"}',
    '{"kty":"oct","k":"AQID","use":"enc"}',
    '{"kty":"oct","k":"AQID","key_ops":["verify"]}',
    '{"kty":"oct","k":"AQID","key_ops":["sign","sign"]}',
    '{"kty":"oct","k":"AQID","key_ops":null}',
    '{"kty":"oct","k":"AQID","key_ops":"sign"}',
    '{"kty":"oct","k":"AQID","ext":false}',
    '{"kty":"oct","k":"AQID","alg":["HS256"]}',
    '{"kty":"oct","k":"AQID","oth":null}'
  ]) {
    const bytes = await seal(text);
    await rejectsCrypto(() => unwrap(bytes),'DataError','private JWK syntax or policy');
  }
  const invalidUtf8 = await subtle.encrypt(params,key,new Uint8Array([123,34,120,34,58,34,255,34,125]));
  await rejectsCrypto(() => unwrap(invalidUtf8),'DataError','strict UTF8 decoding');
  const hidden = await unwrap(await seal('{"kty":"oct","k":"AQID","ext":false,"key_ops":["sign","verify"]}'),false);
  check(!hidden.extractable && hidden.usages.join(',') === 'sign', 'JWK restrictions can be narrowed');
  const duplicate = await unwrap(await seal('{"kty":"wrong","kty":"oct","k":"wrong","k":"AQID","extra":{"nested":[null,true,{"ignored":1}]}}'));
  check(hex(await subtle.exportKey('raw',duplicate)) === '010203','duplicate property uses last value and extras are ignored');
  const numeric = await unwrap(await seal('{"kty":"oct","k":1234}'));
  check(hex(await subtle.exportKey('raw',numeric)) === 'd76df8','dictionary strings use WebIDL conversion');
  console.log('wrapped JWK import rejects malformed material and enforces embedded policy');
})();
"#;

#[test]
fn unwrap_key_validates_private_jwk_material_and_restrictions() {
    public_case(
        UNWRAP_JWK_POLICY,
        &["wrapped JWK import rejects malformed material and enforces embedded policy"],
    );
}

const UNWRAP_PRIVATE_JWK: &str = r#"
(async function () {
  const subtle = crypto.subtle, params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt','unwrapKey']);
  const wrapped = await subtle.encrypt(params,key,new TextEncoder().encode('{"kty":"oct","k":"AQID"}'));
  const parse = JSON.parse, stringify = JSON.stringify, importKey = subtle.importKey, decrypt = subtle.decrypt;
  const poison = () => { throw new Error('decrypted JWK reached guest code'); };
  JSON.parse = poison; JSON.stringify = poison; subtle.importKey = poison; subtle.decrypt = poison;
  for (const field of ['alg','use','key_ops','ext']) {
    Object.defineProperty(Object.prototype,field,{configurable:true,get:poison});
  }
  let restored;
  try { restored = await subtle.unwrapKey('jwk',wrapped,key,params,{name:'HMAC',hash:'SHA-256'},true,['sign']); }
  finally {
    JSON.parse = parse; JSON.stringify = stringify; subtle.importKey = importKey; subtle.decrypt = decrypt;
    for (const field of ['alg','use','key_ops','ext']) delete Object.prototype[field];
  }
  check(hex(await subtle.exportKey('raw',restored)) === '010203', 'native parser does not consult guest prototypes or replacements');
  console.log('JWK unwrapping keeps authenticated plaintext private from guest hooks');
})();
"#;

#[test]
fn unwrap_key_keeps_plaintext_private_from_guest_json_and_prototype_hooks() {
    public_case(
        UNWRAP_PRIVATE_JWK,
        &["JWK unwrapping keeps authenticated plaintext private from guest hooks"],
    );
}

const UNWRAP_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['unwrapKey']);
  const wrapped = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');
  const events = [], iv = new Uint8Array(12).fill(1);
  const format = {toString(){events.push('format');return 'raw';}};
  const usages = {[Symbol.iterator](){events.push('usages');return ['sign'][Symbol.iterator]();}};
  const promise = subtle.unwrapKey(format,wrapped,key,{
    get name(){events.push('name');return 'AES-GCM';},
    get additionalData(){events.push('aad');return undefined;},
    get iv(){events.push('iv');return iv;},
    get tagLength(){events.push('tag');iv.fill(0);return 128;}
  },{
    get name(){events.push('target');return 'HMAC';},
    get hash(){events.push('hash');return 'SHA-256';},
    get length(){events.push('length');return 128;}
  },true,usages);
  wrapped.fill(255); iv.fill(255);
  check(events.join(',') === 'format,usages,name,name,aad,iv,tag,target,hash,length',
    'WebIDL conversions then unwrap and import normalization');
  const restored = await promise;
  check(hex(await subtle.exportKey('raw',restored)) === hex(new Uint8Array(16)), 'ciphertext and parameters cannot change after return');
  const marker = {kind:'import-conversion-failed'};
  await subtle.unwrapKey('raw',new Uint8Array(32),key,{name:'AES-GCM',iv:new Uint8Array(12)},
    {get name(){throw marker;}},false,['sign']).then(
      () => { throw new Error('throwing import algorithm unexpectedly succeeded'); },
      error => check(error === marker,'normalization preserves arbitrary thrown identity')
    );
  console.log('key unwrapping preserves conversion order snapshots and thrown identity');
})();
"#;

#[test]
fn unwrap_key_preserves_conversion_order_snapshots_and_errors() {
    public_case(
        UNWRAP_SNAPSHOTS,
        &["key unwrapping preserves conversion order snapshots and thrown identity"],
    );
}

#[test]
fn unwrap_key_snapshots_ciphertext_before_normalization_getters_per_webcrypto() {
    // W3C WebCrypto 14.3.12 steps 2–6 copy wrappedKey before normalization.
    // Node 24 copies later; this specification case is native-only.
    // https://www.w3.org/TR/webcrypto/#SubtleCrypto-method-unwrapKey
    public_case(
        r#"
(async function () {
  const subtle = crypto.subtle;
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['unwrapKey']);
  const wrapped = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');
  const restored = await subtle.unwrapKey('raw',wrapped,key,{
    get name(){wrapped.fill(255);return 'AES-GCM';},iv:new Uint8Array(12)
  },'AES-GCM',true,['encrypt']);
  check(hex(await subtle.exportKey('raw',restored)) === hex(new Uint8Array(16)),
    'normalization cannot alter the snapshotted ciphertext');
  console.log('ciphertext is copied before normalization getters');
})();
"#,
        &["ciphertext is copied before normalization getters"],
    );
}

#[test]
fn key_wrapping_first_class_calls_recheck_the_live_host_effect_boundary() {
    for (method, arguments, capability) in [
        (
            "wrapKey",
            "'raw', source, key, parameters",
            "builtin:SubtleCryptoWrapKey",
        ),
        (
            "unwrapKey",
            "'raw', wrapped, key, parameters, 'AES-GCM', false, ['encrypt']",
            "builtin:SubtleCryptoUnwrapKey",
        ),
    ] {
        for invocation in [
            format!("operation.call(crypto.subtle, {arguments})"),
            format!("operation.apply(crypto.subtle, [{arguments}])"),
            format!("Reflect.apply(operation, crypto.subtle, [{arguments}])"),
            format!("operation.bind(crypto.subtle)({arguments})"),
        ] {
            let module = lower(&format!(
                "(async function () {{\
                 const source = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', true, ['encrypt']);\
                 const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['wrapKey','unwrapKey']);\
                 const wrapped = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');\
                 const operation = crypto.subtle.{method};\
                 const parameters = {{name:'AES-GCM',get iv() {{ console.log('algorithm ran'); return new Uint8Array(12); }}}};\
                 try {{ await {invocation}.catch(() => console.log('promise caught')); }}\
                 catch (error) {{ console.log('caught'); }} console.log('escaped'); }})();"
            ));
            for v8_profile in [false, true] {
                let hook = Arc::new(StopAesCipher {
                    capability,
                    calls: AtomicUsize::new(0),
                });
                let mut core =
                    InterpreterCore::new(config(v8_profile, false), "web-crypto-wrap-live-gate");
                core.set_gc_stress_interval(Some(7));
                core.set_hook(hook.clone());
                let outcome = core.execute(&module);
                assert!(
                    matches!(&outcome, Err(InterpreterError::ContainmentActionRequested { action, reason: Some(reason) })
                    if action == "terminate" && reason == "cipher invocation revoked"),
                    "{method}, {invocation}, v8={v8_profile}: {outcome:?}"
                );
                assert!(core.console_output().is_empty());
                assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
                assert_accounting(&core);
            }
        }
    }
}

#[test]
fn key_wrapping_snapshot_resources_are_fatal_before_guest_handlers() {
    let setup = "\
        const source = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', true, ['encrypt']);\
        const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-GCM', false, ['wrapKey','unwrapKey']);\
        const wrapped = unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf');\
        const parameters = {name:'AES-GCM',iv:new Uint8Array(12),additionalData:new ArrayBuffer(4194304)};";
    let control_module = lower(&format!(
        "(async function () {{ {setup} return 'prepared'; }})();"
    ));
    for (method, invocation) in [
        (
            "wrapKey",
            "crypto.subtle.wrapKey('raw', source, key, parameters)",
        ),
        (
            "unwrapKey",
            "crypto.subtle.unwrapKey('raw', wrapped, key, parameters, 'AES-GCM', false, ['encrypt'])",
        ),
    ] {
        let module = lower(&format!(
            "(async function () {{ {setup}\
             try {{ await {invocation}.catch(() => console.log('promise caught')); }}\
             catch (error) {{ console.log('caught'); }} console.log('continued'); }})();"
        ));
        for v8_profile in [false, true] {
            for memory_limit in [false, true] {
                let mut settings = config(v8_profile, false);
                if memory_limit {
                    settings.max_total_memory_bytes = 6_291_456;
                } else {
                    settings.instruction_budget = 50_000;
                }
                // The same keys, ciphertext and 4 MiB source must fit before
                // testing the extra native snapshot admission and copy work.
                let mut control =
                    InterpreterCore::new(settings.clone(), "web-crypto-wrap-resource-control");
                let prepared = control
                    .execute(&control_module)
                    .expect("wrapping inputs fit the same resource limits");
                assert_fulfilled_crypto_result(&control, &prepared.value, "prepared");
                assert_accounting(&control);

                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core = InterpreterCore::new(settings, "web-crypto-wrap-resource-bound");
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                let error = core
                    .execute(&module)
                    .expect_err("native wrapping resources terminate execution");
                if memory_limit {
                    assert!(
                        matches!(error, InterpreterError::MemoryBudgetExceeded { .. }),
                        "{method}, v8={v8_profile}: {error}"
                    );
                } else {
                    assert!(
                        matches!(error, InterpreterError::BudgetExhausted { .. }),
                        "{method}, v8={v8_profile}: {error}"
                    );
                }
                assert!(core.console_output().is_empty());
                assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                assert!(recorder.finish_execution().unwrap().is_empty());
                assert_accounting(&core);
            }
        }
    }
}

#[test]
fn unwrapped_key_lifecycles_and_authentication_errors_retain_secret_provenance() {
    for (secret, key_data, wrapped_data, operation) in [
        (
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf",
            "new Uint8Array(16)",
            "unhex(secret)",
            "const imported = await crypto.subtle.unwrapKey('raw', wrapped, key, parameters, 'AES-GCM', false, ['encrypt']);\
             console.log(hex(await crypto.subtle.encrypt(parameters, structuredClone(imported), new Uint8Array([1]))));",
        ),
        (
            "00000000000000000000000000000000",
            "unhex(secret)",
            "unhex('0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf')",
            "const imported = await crypto.subtle.unwrapKey('raw', wrapped, key, parameters, 'AES-GCM', false, ['encrypt']);\
             console.log(hex(await crypto.subtle.encrypt(parameters, structuredClone(imported), new Uint8Array([1]))));",
        ),
        (
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bdde",
            "new Uint8Array(16)",
            "unhex(secret)",
            "await crypto.subtle.unwrapKey('raw', wrapped, key, parameters, 'AES-GCM', false, ['encrypt']).then(\
             () => { throw new Error('authentication unexpectedly succeeded'); },\
             error => { check(error.name === 'OperationError', 'authenticated failure'); console.log(error.name); });",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const key = await crypto.subtle.importKey('raw', {key_data}, 'AES-GCM', false, ['unwrapKey']);\
             const wrapped = {wrapped_data}, parameters = {{name:'AES-GCM',iv:new Uint8Array(12)}};\
             {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-unwrap-secret");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("unwrapping preserves confidentiality in keys and errors");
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
            assert_accounting(&core);
        }
    }
}

const AES_KW_VECTORS: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  // Independent RFC 3394 sections 4.1-4.6, including every KEK and AES key-data size.
  const vectors = [
    ['000102030405060708090a0b0c0d0e0f','00112233445566778899aabbccddeeff',
      '1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5'],
    ['000102030405060708090a0b0c0d0e0f1011121314151617','00112233445566778899aabbccddeeff',
      '96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d'],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f','00112233445566778899aabbccddeeff',
      '64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7'],
    ['000102030405060708090a0b0c0d0e0f1011121314151617','00112233445566778899aabbccddeeff0001020304050607',
      '031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2'],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f','00112233445566778899aabbccddeeff0001020304050607',
      'a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1'],
    ['000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f','00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f',
      '28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21']
  ];
  for (const [material, plaintext, expected] of vectors) {
    const key = await subtle.importKey('raw',unhex(material),'AES-KW',false,['wrapKey','unwrapKey']);
    const source = await subtle.importKey('raw',unhex(plaintext),'AES-GCM',true,['encrypt']);
    const wrapped = await Reflect.apply(subtle.wrapKey,subtle,['raw',source,structuredClone(key),'aEs-Kw']);
    check(hex(wrapped) === expected, 'RFC3394 wrap known answer');
    const restored = await subtle.unwrapKey.call(subtle,'raw',unhex(expected),key,'AES-KW','AES-GCM',true,['encrypt']);
    check(hex(await subtle.exportKey('raw',restored)) === plaintext, 'RFC3394 unwrap known answer');
    const parameters = {name:'AES-GCM',iv:new Uint8Array(12)};
    check(hex(await subtle.encrypt(parameters,restored,new Uint8Array([1,2,3]))) ===
      hex(await subtle.encrypt(parameters,source,new Uint8Array([1,2,3]))), 'unwrapped AES key is functional');
    check(hex(await subtle.wrapKey('raw',source,key,'AES-KW')) === expected, 'AES-KW is deterministic');
  }
  console.log('AES-KW matches all six RFC3394 wrapping and unwrapping vectors');
})();
"#;

#[test]
fn aes_kw_matches_all_rfc3394_vectors_through_native_webcrypto() {
    public_case(
        AES_KW_VECTORS,
        &["AES-KW matches all six RFC3394 wrapping and unwrapping vectors"],
    );
}

const AES_KW_LIFECYCLE: &str = r#"
(async function () {
  const subtle = crypto.subtle, source = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',true,['encrypt']);
  const outer = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey','unwrapKey']);
  const outerParameters = {name:'AES-GCM',iv:new Uint8Array(12)};
  for (const bits of [128,192,256]) {
    const backing = new Uint8Array(bits / 8 + 2).fill(255); backing.fill(0,1,backing.length - 1);
    const pending = subtle.importKey('raw',new DataView(backing.buffer,1,bits / 8),{
      name:'aEs-Kw',get length(){throw new Error('import derives length from bytes');}
    },true,['unwrapKey','wrapKey','wrapKey']);
    backing.fill(255);
    const key = await pending;
    check(key.type === 'secret' && key.algorithm.name === 'AES-KW' && key.algorithm.length === bits &&
      key.usages.join(',') === 'wrapKey,unwrapKey', 'canonical KW metadata');
    check(hex(await subtle.exportKey('raw',key)) === '00'.repeat(bits / 8), 'raw view snapshot');
    const jwk = await subtle.exportKey('jwk',key);
    check(jwk.kty === 'oct' && jwk.alg === 'A' + bits + 'KW' && jwk.ext &&
      jwk.key_ops.join(',') === 'wrapKey,unwrapKey', 'KW JWK metadata');
    jwk.use = 'enc';
    const restored = await subtle.importKey('jwk',jwk,'AES-KW',false,['wrapKey','unwrapKey']);
    key.algorithm.name = 'HMAC'; key.algorithm.length = 8; key.usages.length = 0;
    Object.defineProperty(key,'extractable',{value:false});
    const clone = structuredClone(key);
    check(clone.algorithm.name === 'AES-KW' && clone.algorithm.length === bits &&
      clone.usages.join(',') === 'wrapKey,unwrapKey' && clone.extractable, 'clone uses immutable native state');
    const wrapped = await subtle.wrapKey('raw',source,clone,'AES-KW');
    check(hex(await subtle.exportKey('raw',await subtle.unwrapKey('raw',wrapped,restored,'AES-KW','AES-GCM',true,['encrypt']))) ===
      '00'.repeat(16), 'imported KW keys interoperate');
    const encryptedKey = await subtle.wrapKey('jwk',key,outer,outerParameters);
    const recoveredKey = await subtle.unwrapKey('jwk',encryptedKey,outer,outerParameters,'AES-KW',false,['unwrapKey']);
    check(hex(await subtle.exportKey('raw',await subtle.unwrapKey('raw',wrapped,recoveredKey,'AES-KW','AES-GCM',true,['encrypt']))) ===
      '00'.repeat(16), 'KW keys survive private JWK import inside AES-GCM envelopes');
  }
  for (const name of ['PBKDF2','HKDF']) {
    const base = await subtle.importKey('raw',new Uint8Array([1,2,3]),name,false,['deriveBits','deriveKey']);
    const parameters = {name,hash:'SHA-256',salt:new Uint8Array([4,5]),info:new Uint8Array([6]),iterations:2};
    for (const length of [128,192,256]) {
      const expected = await subtle.deriveBits(parameters,base,length);
      const derived = await subtle.deriveKey(parameters,base,{name:'AES-KW',length},true,['wrapKey','unwrapKey']);
      check(derived.algorithm.name === 'AES-KW' && derived.algorithm.length === length &&
        hex(await subtle.exportKey('raw',derived)) === hex(expected), 'KDF target imports exact KW material');
      const wrapped = await subtle.wrapKey('raw',source,derived,'AES-KW');
      const recovered = await subtle.unwrapKey('raw',wrapped,derived,'AES-KW','AES-GCM',true,['encrypt']);
      check(hex(await subtle.exportKey('raw',recovered)) === '00'.repeat(16), 'derived KW key completes actual wrap and unwrap');
    }
  }
  console.log('AES-KW import export clone and derivation preserve material and native policy');
})();
"#;

#[test]
fn aes_kw_lifecycle_and_derived_keys_complete_functional_roundtrips() {
    public_case(
        AES_KW_LIFECYCLE,
        &["AES-KW import export clone and derivation preserve material and native policy"],
    );
}

const AES_KW_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const bytes = unhex('000102030405060708090a0b0c0d0e0f');
  const key = await subtle.importKey('raw',bytes,'AES-KW',false,['wrapKey','unwrapKey']);
  const wrapOnly = await subtle.importKey('raw',bytes,'AES-KW',false,['wrapKey']);
  const unwrapOnly = await subtle.importKey('raw',bytes,'AES-KW',false,['unwrapKey']);
  const source = await subtle.importKey('raw',unhex('00112233445566778899aabbccddeeff'),'AES-GCM',true,['encrypt']);
  const hidden = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt']);
  const cipher = unhex('1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5');
  const unwrap = value => subtle.unwrapKey('raw',value,key,'AES-KW','AES-GCM',true,['encrypt']);
  for (const usages of [[],['encrypt'],['decrypt'],['sign'],['wrapKey','deriveBits']]) {
    await rejectsCrypto(() => subtle.importKey('raw',bytes,'AES-KW',false,usages),'SyntaxError','KW usages are wrap and unwrap only');
    await rejectsCrypto(() => subtle.generateKey({name:'AES-KW',length:128},false,usages),'SyntaxError','generation rejects invalid usage before entropy');
  }
  for (const length of [0,8,15,17,31,33]) {
    await rejectsCrypto(() => subtle.importKey('raw',new Uint8Array(length),'AES-KW',false,['wrapKey']),'DataError','KW key length');
  }
  for (const length of [0,64,129,512]) {
    await rejectsCrypto(() => subtle.generateKey({name:'AES-KW',length},false,['wrapKey']),'OperationError','generation length before entropy');
  }
  await rejectsCrypto(() => subtle.wrapKey('raw',hidden,key,'AES-KW'),'InvalidAccessError','source nonextractability');
  await rejectsCrypto(() => subtle.wrapKey('raw',source,unwrapOnly,'AES-KW'),'InvalidAccessError','unwrap cannot wrap');
  await rejectsCrypto(() => subtle.unwrapKey('raw',cipher,wrapOnly,'AES-KW','AES-GCM',false,['encrypt']),'InvalidAccessError','wrap cannot unwrap');
  wrapOnly.usages.push('unwrapKey');
  await rejectsCrypto(() => subtle.unwrapKey('raw',cipher,wrapOnly,'AES-KW','AES-GCM',false,['encrypt']),'InvalidAccessError','metadata cannot add native unwrap usage');
  for (const method of ['encrypt','decrypt']) {
    await rejectsCrypto(() => subtle[method]('AES-KW',key,new Uint8Array(16)),'NotSupportedError','KW is not a general cipher operation');
  }
  for (const length of [1,8,15,17,25]) {
    const short = await subtle.importKey('raw',new Uint8Array(length),{name:'HMAC',hash:'SHA-256'},true,['sign']);
    await rejectsCrypto(() => subtle.wrapKey('raw',short,key,'AES-KW'),'OperationError','raw key data is never padded');
  }
  // Node 24 forwards empty ciphertext to target-key import and reports DataError.
  // The native empty-input OperationError is checked outside this shared oracle.
  for (const length of [8,16,17,23,25]) {
    await rejectsCrypto(() => unwrap(new Uint8Array(length)),'OperationError','wrapped size must contain integrity plus two blocks');
  }
  for (const index of [0,8,cipher.length - 1]) {
    const corrupted = new Uint8Array(cipher); corrupted[index] ^= 1;
    await rejectsCrypto(() => unwrap(corrupted),'OperationError','KW integrity failure does not publish a key');
    await rejectsCrypto(() => subtle.unwrapKey('raw',corrupted,key,'AES-KW',{name:'HMAC',hash:'SHA-256'},false,['encrypt']),
      'OperationError','integrity precedes target import policy');
  }
  const jwk = {kty:'oct',k:'AAECAwQFBgcICQoLDA0ODw',alg:'A128KW',key_ops:['wrapKey'],ext:true};
  for (const overrides of [{alg:'A128GCM'},{alg:'A192KW'},{use:'sig'},{key_ops:['encrypt']},{ext:false}]) {
    await rejectsCrypto(() => subtle.importKey('jwk',Object.assign({},jwk,overrides),'AES-KW',true,['wrapKey']),
      'DataError','embedded JWK policy');
  }
  const gcm = await subtle.importKey('raw',bytes,'AES-GCM',false,['wrapKey','unwrapKey']);
  await rejectsCrypto(() => subtle.wrapKey('raw',source,gcm,'AES-KW'),'InvalidAccessError','wrapping key algorithm mismatch');
  await rejectsCrypto(() => subtle.wrapKey('raw',source,key,{name:'AES-GCM',iv:new Uint8Array(12)}),'InvalidAccessError','GCM does not accept KW key');
  check(hex(await subtle.exportKey('raw',await unwrap(cipher))) === '00112233445566778899aabbccddeeff','key remains usable after rejection');
  console.log('AES-KW rejects tampering invalid lengths and unauthorized key usage');
})();
"#;

#[test]
fn aes_kw_authenticates_raw_payloads_and_rejects_invalid_policy() {
    public_case_with_authority(
        AES_KW_POLICY,
        &["AES-KW rejects tampering invalid lengths and unauthorized key usage"],
        true,
    );
    // RFC 3394 requires an integrity register and at least two data blocks.
    // Empty ciphertext must fail the unwrap operation before target-key import.
    public_case(
        r#"
(async function () {
  const key = await crypto.subtle.importKey('raw',new Uint8Array(16),'AES-KW',false,['unwrapKey']);
  await rejectsCrypto(() => crypto.subtle.unwrapKey('raw',new ArrayBuffer(0),key,'AES-KW','AES-GCM',true,['encrypt']),
    'OperationError','empty ciphertext has no authenticated key material');
  console.log('AES-KW rejects empty ciphertext before key import');
})();
"#,
        &["AES-KW rejects empty ciphertext before key import"],
    );
}

const AES_KW_PRIVATE_JWK: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const key = await subtle.importKey('raw',new Uint8Array(16),'AES-KW',false,['wrapKey','unwrapKey']);
  for (const length of [1,2,3,5,7,8,9,16,24,32]) {
    const bytes = new Uint8Array(length).fill(7);
    const algorithm = {name:'HMAC',hash:'SHA-256'};
    const source = await subtle.importKey('raw',bytes,algorithm,true,['sign','verify']);
    const exported = await subtle.exportKey('jwk',source);
    const encodedLength = new TextEncoder().encode(JSON.stringify(exported)).byteLength;
    const wrapped = await subtle.wrapKey('jwk',source,key,'AES-KW');
    check(wrapped.byteLength === Math.ceil(encodedLength / 8) * 8 + 8,'only JWK serialization receives alignment padding');
    const restored = await subtle.unwrapKey('jwk',wrapped,key,'AES-KW',algorithm,true,['verify']);
    check(hex(await subtle.exportKey('raw',restored)) === hex(bytes) && restored.usages.join(',') === 'verify',
      'padding leaves material and narrowed policy intact');
  }
  const source = await subtle.importKey('raw',new Uint8Array([1,2,3]),{name:'HMAC',hash:'SHA-256'},true,['sign']);
  const parse = JSON.parse, stringify = JSON.stringify, exportKey = subtle.exportKey, importKey = subtle.importKey;
  const poison = () => { throw new Error('private KW key material reached guest code'); };
  JSON.parse = poison; JSON.stringify = poison; subtle.exportKey = poison; subtle.importKey = poison;
  Object.defineProperty(Object.prototype,'toJSON',{configurable:true,get:poison});
  Object.defineProperty(Object.prototype,'use',{configurable:true,get:poison});
  let restored;
  try {
    const wrapped = await subtle.wrapKey('jwk',source,key,'AES-KW');
    restored = await subtle.unwrapKey('jwk',wrapped,key,'AES-KW',{name:'HMAC',hash:'SHA-256'},true,['sign']);
  } finally {
    JSON.parse = parse; JSON.stringify = stringify; subtle.exportKey = exportKey; subtle.importKey = importKey;
    delete Object.prototype.toJSON; delete Object.prototype.use;
  }
  check(hex(await subtle.exportKey('raw',restored)) === '010203','private padded JWK roundtrip');
  console.log('AES-KW aligns private JWK serialization without exposing plaintext to guest hooks');
})();
"#;

#[test]
fn aes_kw_pads_only_private_jwk_serialization_and_ignores_guest_hooks() {
    public_case(
        AES_KW_PRIVATE_JWK,
        &["AES-KW aligns private JWK serialization without exposing plaintext to guest hooks"],
    );
}

const AES_KW_NORMALIZATION: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const key = await subtle.importKey('raw',unhex('000102030405060708090a0b0c0d0e0f'),'AES-KW',false,['wrapKey','unwrapKey']);
  const source = await subtle.importKey('raw',unhex('00112233445566778899aabbccddeeff'),'AES-GCM',true,['encrypt']);
  const events = [];
  const forbidden = () => {throw new Error('AES-KW must not read cipher parameters');};
  const algorithm = {
    get name(){events.push('name');return 'AES-KW';},
    get iv(){return forbidden();},get additionalData(){return forbidden();},get tagLength(){return forbidden();}
  };
  const pending = subtle.wrapKey({toString(){events.push('format');return 'raw';}},source,key,algorithm);
  check(events.join(',') === 'format,name','direct KW wrapping normalizes once');
  const wrapped = new Uint8Array(await pending);
  events.length = 0;
  const restoring = subtle.unwrapKey('raw',wrapped,key,algorithm,{
    get name(){events.push('target');return 'AES-GCM';},
    get length(){return forbidden();},get hash(){return forbidden();}
  },true,['encrypt']);
  wrapped.fill(255);
  check(events.join(',') === 'name,target','unwrap then target import normalize once');
  check(hex(await subtle.exportKey('raw',await restoring)) === '00112233445566778899aabbccddeeff','ciphertext snapshot survives post-call mutation');
  console.log('AES-KW normalizes only its registered parameters and snapshots ciphertext');
})();
"#;

#[test]
fn aes_kw_normalization_has_no_cipher_parameter_callbacks() {
    public_case(
        AES_KW_NORMALIZATION,
        &["AES-KW normalizes only its registered parameters and snapshots ciphertext"],
    );
}

const GENERATED_AES_KW_MATERIAL: &str = r#"
async function generatedAesKwMaterial() {
  const result = [];
  const source = await crypto.subtle.importKey('raw',new Uint8Array(16),'AES-GCM',true,['encrypt']);
  for (const bits of [128,192,256]) {
    const pending = crypto.subtle.generateKey({name:'aEs-Kw',length:bits},true,['unwrapKey','wrapKey','wrapKey']);
    check(pending instanceof Promise,'KW generation returns a native Promise');
    const key = await pending;
    check(key instanceof CryptoKey && key.type === 'secret' && key.algorithm.name === 'AES-KW' &&
      key.algorithm.length === bits && key.usages.join(',') === 'wrapKey,unwrapKey','generated KW metadata');
    const raw = await crypto.subtle.exportKey('raw',key), jwk = await crypto.subtle.exportKey('jwk',key);
    check(raw.byteLength === bits / 8 && jwk.alg === 'A' + bits + 'KW' && jwk.ext === true,'generated KW exports');
    const wrapped = await crypto.subtle.wrapKey('raw',source,key,'AES-KW');
    const restored = await crypto.subtle.unwrapKey('raw',wrapped,structuredClone(key),'AES-KW','AES-GCM',true,['encrypt']);
    check(hex(await crypto.subtle.exportKey('raw',restored)) === '00'.repeat(16),'generated Secret keys permit private roundtrip');
    result.push(hex(raw));
  }
  return result.join(':');
}
"#;

#[test]
fn aes_kw_generated_keys_replay_private_roundtrips_without_live_entropy() {
    let module = lower(&format!(
        "{GENERATED_AES_KW_MATERIAL}\ngeneratedAesKwMaterial();"
    ));
    let material = vec![vec![0x11; 16], vec![0x22; 24], vec![0x33; 32]];
    let expected = format!(
        "{}:{}:{}",
        "11".repeat(16),
        "22".repeat(24),
        "33".repeat(32)
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-kw-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("KW lifecycle completes privately");
        assert_fulfilled_crypto_result(&core, &result.value, &expected);
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 3);
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected_entries: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead {
                        byte_len: bytes.len() as u64,
                    },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected_entries);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed = InterpreterCore::new(config(v8_profile, true), "web-crypto-kw-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed.execute(&module).expect("KW lifecycle replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, &expected);
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn aes_kw_outputs_and_authentication_failures_retain_secret_provenance() {
    for (secret, material, operation) in [
        (
            "000102030405060708090a0b0c0d0e0f",
            "unhex(secret)",
            "console.log(hex(await crypto.subtle.wrapKey('raw',source,key,'AES-KW')));",
        ),
        (
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
            "unhex('000102030405060708090a0b0c0d0e0f')",
            "const restored = await crypto.subtle.unwrapKey('raw',unhex(secret),key,'AES-KW','AES-GCM',true,['encrypt']); console.log(hex(await crypto.subtle.exportKey('raw',restored)));",
        ),
        (
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe4",
            "unhex('000102030405060708090a0b0c0d0e0f')",
            "await crypto.subtle.unwrapKey('raw',unhex(secret),key,'AES-KW','AES-GCM',false,['encrypt']).catch(error => console.log(error.name));",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const key = await crypto.subtle.importKey('raw',{material},'AES-KW',false,['wrapKey','unwrapKey']);\
             const source = await crypto.subtle.importKey('raw',unhex('00112233445566778899aabbccddeeff'),'AES-GCM',true,['encrypt']);\
             {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-kw-secret");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("KW does not declassify key material");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn aes_kw_work_and_private_copy_limits_remain_fatal() {
    let key_setup = "const key = await crypto.subtle.importKey('raw',new Uint8Array(16),'AES-KW',false,['wrapKey','unwrapKey']);";
    for (method, data_setup, invocation, memory_bytes) in [
        (
            "wrapKey",
            "const source = await crypto.subtle.importKey('raw',new ArrayBuffer(1048576),{name:'HMAC',hash:'SHA-256'},true,['sign']);",
            "crypto.subtle.wrapKey('raw',source,key,'AES-KW')",
            3_670_016,
        ),
        (
            "unwrapKey",
            "const wrapped = new ArrayBuffer(1048584);",
            "crypto.subtle.unwrapKey('raw',wrapped,key,'AES-KW',{name:'HMAC',hash:'SHA-256'},false,['sign'])",
            2_621_440,
        ),
    ] {
        let setup = format!("{key_setup} {data_setup}");
        for v8_profile in [false, true] {
            for memory_limit in [false, true] {
                let mut settings = config(v8_profile, false);
                if memory_limit {
                    settings.max_total_memory_bytes = memory_bytes;
                } else {
                    settings.instruction_budget = 80_000;
                }
                let mut control =
                    InterpreterCore::new(settings.clone(), "web-crypto-kw-resource-control");
                let prepared = control
                    .execute(&lower(&format!(
                        "(async function () {{ {setup} return 'prepared'; }})();"
                    )))
                    .expect("source and key fit the same resource limits");
                assert_fulfilled_crypto_result(&control, &prepared.value, "prepared");
                assert_accounting(&control);
                let module = lower(&format!(
                    "(async function () {{ {setup}\
                     try {{ await {invocation}.catch(() => console.log('promise caught')); }}\
                     catch (error) {{ console.log('caught'); }} console.log('continued'); }})();"
                ));
                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core = InterpreterCore::new(settings, "web-crypto-kw-resource-bound");
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                let error = core
                    .execute(&module)
                    .expect_err("AES-KW resources terminate execution");
                if memory_limit {
                    assert!(
                        matches!(error, InterpreterError::MemoryBudgetExceeded { .. }),
                        "{method}, v8={v8_profile}: {error}"
                    );
                } else {
                    assert!(
                        matches!(error, InterpreterError::BudgetExhausted { .. }),
                        "{method}, v8={v8_profile}: {error}"
                    );
                }
                assert!(core.console_output().is_empty());
                assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                assert!(recorder.finish_execution().unwrap().is_empty());
                assert_accounting(&core);
            }
        }
    }
}

// RFC 6070 section 2 supplies the SHA-1 and embedded-NUL vectors. The SHA-2
// and empty-input vectors were independently checked with Node's PBKDF2 API.
// https://www.rfc-editor.org/rfc/rfc6070#section-2
const PBKDF_VECTORS: &str = r#"
(async function () {
  const encoder = new TextEncoder();
  const password = new Uint8Array(10); password.set(encoder.encode('password'), 1);
  const key = await crypto.subtle.importKey('raw', new DataView(password.buffer, 1, 8), 'pBkDf2', false, ['deriveBits']);
  const salt = new Uint8Array(6); salt.set(encoder.encode('salt'), 1);
  for (const [hash, expected, empty] of [
    ['SHA-1', 'ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957cae93136266537a8d7bf4b76c51094cc1ae010b19923ddc4395cd064acb023ffd1edd5ef4be8ffe61426c28efa158b83ac873b4d3c4ebb33c11463fe', '1e437a1c79d75be61e91141dae20affc'],
    ['SHA-256', 'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d93e676b079cae1219a000f8b4b1a0a3ba', 'f7ce0b653d2d72a4108cf5abe912ffdd'],
    ['SHA-384', '54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c806ad1bbf43ebdc9d047904bf7ceafe1ebeeba01a91d12a600a7606046edeaaae', '4bb042a5c28cee6f66f991c717fd7702'],
    ['SHA-512', 'e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e473e311ad827b68945f4e2dddb204c78', '6d2ecbbbfb2e6dcd7056faf9af6aa06e']
  ]) {
    const parameters = {name: 'PBKDF2', hash: hash.toLowerCase(), salt: new DataView(salt.buffer, 1, 4), iterations: 2};
    const bits = await crypto.subtle.deriveBits(parameters, key, 640);
    check(bits instanceof ArrayBuffer && hex(bits) === expected, hash + ' multiblock independent vector');
    check(hex(await crypto.subtle.deriveBits(parameters, key, 8.9)) === expected.slice(0, 2), 'length truncation and partial final block');
    check((await crypto.subtle.deriveBits(parameters, key, 0)).byteLength === 0, 'zero-bit PBKDF2 output');
    const emptyKey = await crypto.subtle.importKey('raw', new Uint8Array(), 'PBKDF2', false, ['deriveBits']);
    check(hex(await crypto.subtle.deriveBits({name: 'PBKDF2', hash, salt: new Uint8Array(), iterations: 1}, emptyKey, 128)) === empty,
      hash + ' empty password and salt');
  }
  check(hex(await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-1', salt: encoder.encode('salt'), iterations: 1}, key, 160)) ===
    '0c60c80f961f0e71f3a9b524af6012062fe037a6', 'RFC6070 first iteration');
  const nul = await crypto.subtle.importKey('raw', encoder.encode('pass\0word'), 'PBKDF2', false, ['deriveBits']);
  check(hex(await crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-1', salt: encoder.encode('sa\0lt'), iterations: 4096}, nul, 128)) ===
    '56fa6aa75548099dcc37d7f03425e0c3', 'RFC6070 embedded NUL input');
  console.log('PBKDF2 independent vectors cover every hash empty inputs and multiple blocks');
})();
"#;

#[test]
fn pbkdf2_vectors_cover_all_hashes_exact_views_empty_inputs_and_multiple_blocks() {
    public_case(
        PBKDF_VECTORS,
        &["PBKDF2 independent vectors cover every hash empty inputs and multiple blocks"],
    );
}

// RFC 5869 Appendix A cases 1, 3 and 4; additional hashes and the final legal
// expansion block were independently checked with Node's HKDF API.
// https://www.rfc-editor.org/rfc/rfc5869#appendix-A
const HKDF_VECTORS: &str = r#"
(async function () {
  for (const [hash, count, salt, info, expected] of [
    ['SHA-256', 22, '000102030405060708090a0b0c', 'f0f1f2f3f4f5f6f7f8f9', '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865'],
    ['SHA-256', 22, '', '', '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8'],
    ['SHA-1', 11, '000102030405060708090a0b0c', 'f0f1f2f3f4f5f6f7f8f9', '085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896']
  ]) {
    const framed = new Uint8Array(count + 2).fill(255); framed.fill(11, 1, count + 1);
    const key = await crypto.subtle.importKey('raw', new DataView(framed.buffer, 1, count), 'hKdF', false, ['deriveBits']);
    const parameters = {name: 'hkdf', hash, salt: unhex(salt), info: unhex(info)};
    const bits = await crypto.subtle.deriveBits(parameters, key, 336);
    check(bits instanceof ArrayBuffer && hex(bits) === expected, 'RFC5869 extract and expand vector');
    new Uint8Array(bits).fill(0);
    check(hex(await crypto.subtle.deriveBits(parameters, key, 336)) === expected, 'output buffers do not alias the base key');
  }
  const empty = await crypto.subtle.importKey('raw', new Uint8Array(), 'HKDF', false, ['deriveBits']);
  for (const [hash, expected] of [
    ['SHA-1', '885fc029b3224b896e09e0bbe5eb347ec59e6827c8e857b394f54ff49b88a8f65344749c342e356c47fc'],
    ['SHA-256', 'eb70f01dede9afafa449eee1b1286504e1f62388b3f7dd4f956697b0e828fe181e59c2ec0fe6e7e7ac26'],
    ['SHA-384', '470cc65387ca4a10c7a68a3b5148c8e513daa63101000739c4c6659b8611888413b4617b1e75cf30370c'],
    ['SHA-512', '9d73c98e791e80ebe5b4cb45693aa32fdd44b5fa3edab3ec82f9d0f4d66905e2215ad0d4ac20fe570da5']
  ]) {
    const parameters = {name: 'HKDF', hash: {name: hash.toLowerCase()}, salt: new Uint8Array(), info: new Uint8Array()};
    check(hex(await crypto.subtle.deriveBits(parameters, empty, 336)) === expected, hash + ' empty IKM salt and info');
    check((await crypto.subtle.deriveBits(parameters, empty, 0)).byteLength === 0, 'zero-bit HKDF output');
    check(hex(await crypto.subtle.deriveBits(parameters, empty, 8.9)) === expected.slice(0, 2), 'partial HKDF final block');
  }
  const maximum = new Uint8Array(await crypto.subtle.deriveBits({name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: new Uint8Array()}, empty, 255 * 32 * 8));
  check(maximum.length === 8160 && hex(maximum.subarray(8128)) === 'd088fc3911508c67b985be209d5e5720b9e9d4d98c145952a1aa4362caf53fce',
    'HKDF final legal counter block is 255');
  console.log('HKDF RFC5869 and independent hash vectors cover empty inputs and expansion limit');
})();
"#;

#[test]
fn hkdf_vectors_cover_extract_expand_hashes_and_the_final_counter_block() {
    public_case(
        HKDF_VECTORS,
        &["HKDF RFC5869 and independent hash vectors cover empty inputs and expansion limit"],
    );
}

const KDF_KEY_LIFECYCLE: &str = r#"
(async function () {
  for (const [name, expected] of [
    ['PBKDF2', 'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43'],
    ['HKDF', '064a9f5b670fa9d96ef9d2f3e89336ed129f989b75115c0dde61dbf83ef21760']
  ]) {
    const input = new Uint8Array(10); input.set(new TextEncoder().encode('password'), 1);
    const imported = crypto.subtle.importKey('raw', new DataView(input.buffer, 1, 8), {
      name: name.toLowerCase(), get hash() { throw new Error('KDF base key has no hash'); },
      get length() { throw new Error('KDF base key has no length'); }
    }, false, ['deriveBits', 'deriveKey', 'deriveBits']);
    input.fill(255);
    const key = await imported;
    check(key instanceof CryptoKey && key.type === 'secret' && !key.extractable && key.algorithm.name === name &&
      Object.keys(key.algorithm).join(',') === 'name' && key.usages.join(',') === 'deriveKey,deriveBits', 'canonical KDF base key metadata');
    const parameters = {name, hash: 'SHA-256', salt: new TextEncoder().encode('salt'), info: new Uint8Array(), iterations: 2};
    check(hex(await crypto.subtle.deriveBits(parameters, key, 256)) === expected, 'KDF import snapshots exact raw view');
    const shownAlgorithm = key.algorithm, shownUsages = key.usages;
    shownAlgorithm.name = 'HMAC'; shownUsages.length = 0; key.extra = 'ignored';
    const poison = () => { throw new Error('public key metadata consulted'); };
    Object.defineProperties(key, {algorithm: {get: poison}, usages: {get: poison}, type: {get: poison}, extractable: {get: poison}});
    const pair = structuredClone({a: key, b: key}), copy = pair.a;
    check(copy !== key && copy === pair.b && copy instanceof CryptoKey && copy.extra === undefined && !copy.extractable &&
      copy.algorithm !== shownAlgorithm && copy.usages !== shownUsages && copy.algorithm.name === name &&
      copy.usages.join(',') === 'deriveKey,deriveBits', 'clone preserves opaque KDF material policy and aliases');
    for (const current of [key, copy]) {
      check(hex(await crypto.subtle.deriveBits(parameters, current, 256)) === expected, 'derivation ignores poisoned visible metadata');
      for (const format of ['raw', 'jwk'])
        await rejectsCrypto(() => crypto.subtle.exportKey(format, current), 'NotSupportedError', 'KDF does not register export');
    }
    const bitsOnly = await crypto.subtle.importKey('raw', new TextEncoder().encode('password'), name, false, ['deriveBits']);
    bitsOnly.usages.push('deriveKey'); Object.defineProperty(bitsOnly, 'extractable', {value: true});
    const restricted = structuredClone(bitsOnly);
    check(!restricted.extractable && restricted.usages.join(',') === 'deriveBits', 'cloned KDF retains actual limited usages');
    for (const current of [bitsOnly, restricted])
      await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, current, {name: 'AES-GCM', length: 128}, true, ['encrypt']),
        'InvalidAccessError', 'mutable usages cannot authorize deriveKey');
    const keysOnly = await crypto.subtle.importKey('raw', new Uint8Array([1]), name, false, ['deriveKey']);
    await rejectsCrypto(() => crypto.subtle.deriveBits(parameters, keysOnly, 128), 'InvalidAccessError', 'deriveKey cannot authorize deriveBits');
  }
  console.log('KDF raw-only base keys preserve private material usages and clone identity');
})();
"#;

#[test]
fn kdf_base_key_import_clone_and_usage_checks_preserve_private_policy() {
    public_case(
        KDF_KEY_LIFECYCLE,
        &["KDF raw-only base keys preserve private material usages and clone identity"],
    );
}

const KDF_DERIVED_KEYS: &str = r#"
(async function () {
  const encoder = new TextEncoder();
  for (const [name, material, signature] of [
    ['PBKDF2', 'ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43', 'ddfaa062e9afdf001ed9cfcca653782bac442ea8ce0311767d8aaecd6be9be7d'],
    ['HKDF', '064a9f5b670fa9d96ef9d2f3e89336ed129f989b75115c0dde61dbf83ef21760', '25722aa94bf02c8c63788c288cb98a4f8c0ca90dd8292fa4cec45b0207d782c6']
  ]) {
    const base = await crypto.subtle.importKey('raw', encoder.encode('password'), name, false, ['deriveKey']);
    const parameters = {name, hash: 'SHA-256', salt: encoder.encode('salt'), info: new Uint8Array(), iterations: 2};
    for (const length of [128, 192, 256]) {
      const derived = await crypto.subtle.deriveKey(parameters, base, {name: 'aes-gcm', length}, true, ['decrypt', 'encrypt']);
      check(derived instanceof CryptoKey && derived.type === 'secret' && derived.extractable && derived.algorithm.name === 'AES-GCM' &&
        derived.algorithm.length === length && derived.usages.join(',') === 'encrypt,decrypt', 'derived AES metadata');
      check(hex(await crypto.subtle.exportKey('raw', derived)) === material.slice(0, length / 4), 'derived AES uses independent known material');
      const cipher = {name: 'AES-GCM', iv: new Uint8Array(12), additionalData: encoder.encode('context')};
      const ciphertext = await crypto.subtle.encrypt(cipher, derived, encoder.encode('derived encryption'));
      check(new TextDecoder().decode(await crypto.subtle.decrypt(cipher, structuredClone(derived), ciphertext)) === 'derived encryption',
        'derived AES key encrypts and cloned key decrypts');
    }
    const hmac = await crypto.subtle.deriveKey(parameters, base, {name: 'HMAC', hash: 'SHA-256', length: 128}, true, ['verify', 'sign']);
    check(hmac.algorithm.hash.name === 'SHA-256' && hmac.algorithm.length === 128 && hmac.usages.join(',') === 'sign,verify', 'derived HMAC metadata');
    check(hex(await crypto.subtle.exportKey('raw', hmac)) === material.slice(0, 32), 'derived HMAC material');
    const message = encoder.encode('derived authentication');
    check(hex(await crypto.subtle.sign('HMAC', hmac, message)) === signature, 'derived HMAC independent signature');
    check(await crypto.subtle.verify('HMAC', structuredClone(hmac), unhex(signature), message), 'derived HMAC clone verifies');
    for (const [hash, expectedBits] of [['SHA-1', 512], ['SHA-256', 512], ['SHA-384', 1024], ['SHA-512', 1024]]) {
      const defaultKey = await crypto.subtle.deriveKey(parameters, base, {name: 'HMAC', hash}, true, ['sign']);
      check(defaultKey.algorithm.length === expectedBits && (await crypto.subtle.exportKey('raw', defaultKey)).byteLength === expectedBits / 8,
        'HMAC derives the target hash block size by default');
    }
    const hidden = await crypto.subtle.deriveKey(parameters, base, {name: 'AES-GCM', length: 128}, false, ['encrypt']);
    hidden.usages.push('decrypt'); Object.defineProperty(hidden, 'extractable', {value: true});
    for (const current of [hidden, structuredClone(hidden)]) {
      await rejectsCrypto(() => crypto.subtle.exportKey('raw', current), 'InvalidAccessError', 'derived nonextractability cannot be forged');
      await rejectsCrypto(() => crypto.subtle.decrypt({name: 'AES-GCM', iv: new Uint8Array(12)}, current, new Uint8Array(16)),
        'InvalidAccessError', 'derived key usage cannot be expanded');
    }
  }
  console.log('PBKDF2 and HKDF derive functional AES and HMAC keys with enforced policy');
})();
"#;

#[test]
fn derived_aes_and_hmac_keys_complete_real_operations_and_retain_export_policy() {
    public_case(
        KDF_DERIVED_KEYS,
        &["PBKDF2 and HKDF derive functional AES and HMAC keys with enforced policy"],
    );
}

const KDF_ERRORS: &str = r#"
(async function () {
  check(crypto.subtle.deriveBits.length === 2 && crypto.subtle.deriveKey.length === 5, 'derivation function arity');
  for (const name of ['PBKDF2', 'HKDF']) {
    const input = new Uint8Array([1, 2, 3]);
    const key = await crypto.subtle.importKey('raw', input, name, false, ['deriveBits', 'deriveKey']);
    const parameters = {name, hash: 'SHA-256', salt: new Uint8Array(), info: new Uint8Array(), iterations: 1};
    for (const usages of [[], ['sign'], ['deriveBits', 'encrypt']])
      await rejectsCrypto(() => crypto.subtle.importKey('raw', input, name, false, usages), 'SyntaxError', 'KDF valid usage subset');
    await rejectsCrypto(() => crypto.subtle.importKey('raw', input, name, true, ['deriveBits']), 'SyntaxError', 'base key must be nonextractable');
    for (const format of ['spki', 'pkcs8'])
      await rejectsCrypto(() => crypto.subtle.importKey(format, input, name, false, ['deriveBits']), 'NotSupportedError', 'KDF raw-only import');
    await rejectsCrypto(() => crypto.subtle.importKey('jwk', {kty: 'oct', k: 'AQ'}, name, false, ['deriveBits']), 'NotSupportedError', 'KDF JWK import unsupported');
    await rejectsCrypto(() => crypto.subtle.generateKey(name, false, ['deriveBits']), 'NotSupportedError', 'KDF base keys cannot be generated');
    for (const length of [null, undefined, 1, 7, 9])
      await rejectsCrypto(() => crypto.subtle.deriveBits(parameters, key, length), 'OperationError', 'derivation requires a byte length');
    for (const length of [-1, NaN, Infinity, 4294967296])
      await rejectsCrypto(() => crypto.subtle.deriveBits(parameters, key, length), 'TypeError', 'bit length EnforceRange');
    await rejectsCrypto(() => crypto.subtle.deriveBits(parameters, key), 'OperationError', 'nullable omitted length');
    await rejectsCrypto(() => crypto.subtle.deriveBits(parameters), 'TypeError', 'required base key');
    for (const hash of ['SHA-3-256', 'MD5'])
      await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, hash}, key, 128), 'NotSupportedError', 'unsupported derivation hash');
    for (const salt of [null, {}, new SharedArrayBuffer(1), new Uint8Array(new SharedArrayBuffer(1))])
      await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, salt}, key, 128), 'TypeError', 'salt BufferSource is required and nonshared');
    for (const [method, rest] of [['deriveBits', [128]], ['deriveKey', [{name: 'AES-GCM', length: 128}, false, ['encrypt']]]]) {
      await rejectsCrypto(() => crypto.subtle[method].call({}, parameters, key, ...rest), 'TypeError', 'derivation receiver brand');
      for (const fake of [{}, Object.create(CryptoKey.prototype), new Proxy(key, {})])
        await rejectsCrypto(() => crypto.subtle[method](parameters, fake, ...rest), 'TypeError', 'derivation key brand');
      let getters = 0;
      await rejectsCrypto(() => crypto.subtle[method]({get name() { getters++; return name; }}, {}, ...rest),
        'TypeError', 'key conversion precedes algorithm normalization');
      check(getters === 0, 'invalid key cannot run algorithm getters');
    }
    const other = await crypto.subtle.importKey('raw', input, name === 'HKDF' ? 'PBKDF2' : 'HKDF', false, ['deriveBits']);
    await rejectsCrypto(() => crypto.subtle.deriveBits(parameters, other, 128), 'InvalidAccessError', 'source algorithm must match immutable key');
    for (const length of [0, 64, 129])
      await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, key, {name: 'AES-GCM', length}, true, ['encrypt']), 'OperationError', 'derived AES key length');
    await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, key, {name: 'AES-GCM', length: 128}, true, []), 'SyntaxError', 'derived secret needs usages');
    await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, key, {name: 'AES-GCM', length: 128}, true, ['sign']), 'SyntaxError', 'derived key algorithm usages');
    for (const length of [1, 7, 9, 129])
      await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, key, {name: 'HMAC', hash: 'SHA-256', length}, true, ['sign']), 'OperationError', 'derivation cannot produce partial-byte HMAC material');
    if (name === 'PBKDF2') {
      await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, iterations: 0}, key, 128), 'OperationError', 'positive PBKDF2 iteration count');
      for (const iterations of [undefined, -1, NaN, 4294967296])
        await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, iterations}, key, 128), 'TypeError', 'PBKDF2 iteration EnforceRange');
    } else {
      for (const info of [undefined, null, {}, new Uint8Array(new SharedArrayBuffer(1))])
        await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, info}, key, 128), 'TypeError', 'HKDF info BufferSource');
      for (const [hash, bytes] of [['SHA-1', 20], ['SHA-256', 32], ['SHA-384', 48], ['SHA-512', 64]])
        await rejectsCrypto(() => crypto.subtle.deriveBits({...parameters, hash}, key, (255 * bytes + 1) * 8), 'OperationError', 'HKDF output counter limit');
    }
  }
  console.log('derivation validation authenticates keys parameters bounds and target policy');
})();
"#;

#[test]
fn kdf_validation_rejects_invalid_parameters_and_key_policy_without_entropy() {
    public_case_with_authority(
        KDF_ERRORS,
        &["derivation validation authenticates keys parameters bounds and target policy"],
        true,
    );
}

const KDF_SNAPSHOTS: &str = r#"
(async function () {
  const password = await crypto.subtle.importKey('raw', new TextEncoder().encode('password'), 'PBKDF2', false, ['deriveBits', 'deriveKey']);
  let trace = [];
  const salt = new Uint8Array(5);
  const parameters = {
    get name() { trace.push('name'); return 'PBKDF2'; },
    get hash() { trace.push('hash'); return {get name() { trace.push('hash.name'); salt.set([4, 5, 6], 1); return 'sha-256'; }}; },
    get iterations() { trace.push('iterations'); return {valueOf() { trace.push('iterations.number'); return 2.9; }}; },
    get salt() { trace.push('salt'); return new DataView(salt.buffer, 1, 3); }
  };
  let synchronous = true, asynchronous = false;
  const operation = crypto.subtle.deriveBits;
  const pending = operation.call(crypto.subtle, parameters, password, {valueOf() { trace.push('length'); return 256.9; }});
  check(pending instanceof Promise && trace.join(',') === 'length,name,hash,hash.name,iterations,iterations.number,salt,hash.name',
    'deriveBits IDL conversion and nested hash normalization order');
  const observed = pending.then(value => { asynchronous = !synchronous; return value; });
  salt.fill(255); synchronous = false;
  check(hex(await observed) === 'b3a0b90cc20fd094a004d96277d2fe5d637cf4447e7a9f99e4ff01164a327ae1' && asynchronous,
    'PBKDF2 snapshots exact salt view after source normalization before return');
  const hkdf = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]), 'HKDF', false, ['deriveKey']);
  const hkdfSalt = new Uint8Array([4, 5, 6]), info = new Uint8Array([7, 8, 9]);
  trace = [];
  const source = {
    get name() { trace.push('source.name'); return 'HKDF'; },
    get hash() { trace.push('source.hash'); return 'SHA-256'; },
    get info() { trace.push('source.info'); return info; },
    get salt() { trace.push('source.salt'); info[0] = 10; return hkdfSalt; }
  };
  const target = {
    get name() { trace.push('target.name'); hkdfSalt[0] = 11; info[0] = 12; return 'AES-GCM'; },
    get length() { trace.push('target.length'); hkdfSalt[1] = 13; info[1] = 14; return 128; }
  };
  const usages = {[Symbol.iterator]() { trace.push('usages'); return ['encrypt'][Symbol.iterator](); }};
  const derived = Reflect.apply(crypto.subtle.deriveKey, crypto.subtle, [source, hkdf, target, true, usages]);
  check(derived instanceof Promise && trace.join(',') === 'usages,source.name,source.hash,source.info,source.salt,target.name,target.name,target.length',
    'deriveKey converts usages then source then target import and key-length algorithms');
  hkdfSalt.fill(255); info.fill(255);
  check(hex(await crypto.subtle.exportKey('raw', await derived)) === '2450fb600787f603cf92a991042ea29c',
    'source salt and info snapshot after source getters but before target getters');
  trace = [];
  let lengths = 0;
  const hmacTarget = {
    get name() { trace.push('name'); return 'HMAC'; },
    get hash() { trace.push('hash'); return {get name() { trace.push('hash.name'); return 'SHA-256'; }}; },
    get length() { trace.push('length'); return ++lengths === 1 ? 7 : 8; }
  };
  const sevenBits = await crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array([9]), iterations: 1},
    password, hmacTarget, true, ['sign']);
  check(trace.join(',') === 'name,hash,hash.name,length,hash.name,name,hash,hash.name,length,hash.name' &&
    sevenBits.algorithm.length === 7 && hex(await crypto.subtle.exportKey('raw', sevenBits)) === '42',
    'independent target normalizations derive eight bits then import seven with unused bit cleared');
  const normal = {name: 'PBKDF2', hash: 'SHA-256', salt: new Uint8Array(), iterations: 1};
  for (const call of [
    reason => crypto.subtle.deriveBits({get name() { throw reason; }}, password, 128),
    reason => crypto.subtle.deriveBits(normal, password, {valueOf() { throw reason; }}),
    reason => crypto.subtle.deriveKey(normal, password, {get name() { throw reason; }}, false, ['encrypt']),
    reason => crypto.subtle.deriveKey(normal, password, {name: 'AES-GCM', length: 128}, false, {[Symbol.iterator]() { throw reason; }})
  ]) {
    const reason = {exact: 'derivation conversion'}, failed = call(reason);
    check(failed instanceof Promise, 'derivation conversion errors reject asynchronously');
    let caught = false;
    try { await failed; } catch (error) { caught = error === reason; }
    check(caught, 'exact thrown getter and conversion rejection identity');
  }
  console.log('derivation snapshots honor getter order source isolation and Promise identity');
})();
"#;

#[test]
fn kdf_getter_order_source_snapshots_and_rejections_follow_webcrypto_conversion() {
    public_case(
        KDF_SNAPSHOTS,
        &["derivation snapshots honor getter order source isolation and Promise identity"],
    );
}

#[test]
fn kdf_semantic_error_precedence_follows_webcrypto_where_node_differs() {
    // Current WebCrypto 14.3.7 checks base-key authorization before performing
    // the target's Get key length operation; 31.6.6 specifies TypeError for a
    // zero HMAC length. Node 24 instead reports OperationError and DataError.
    // https://w3c.github.io/webcrypto/#SubtleCrypto-method-deriveKey
    // https://w3c.github.io/webcrypto/#hmac-operations
    public_case(
        r#"
        (async function () {
          for (const name of ['PBKDF2', 'HKDF']) {
            const input = new Uint8Array([1]);
            const key = await crypto.subtle.importKey('raw', input, name, false, ['deriveKey']);
            const bitsOnly = await crypto.subtle.importKey('raw', input, name, false, ['deriveBits']);
            const parameters = {name, hash: 'SHA-256', salt: new Uint8Array(), info: new Uint8Array(), iterations: 1};
            await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, key, {name: 'HMAC', hash: 'SHA-256', length: 0}, true, ['sign']),
              'TypeError', 'HMAC get-key-length rejects zero');
            await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, bitsOnly, {name: 'AES-GCM', length: 7}, true, ['encrypt']),
              'InvalidAccessError', 'source authorization precedes target key-length operation');
            await rejectsCrypto(() => crypto.subtle.deriveKey(parameters, bitsOnly, {name: 'AES-GCM'}, true, ['encrypt']),
              'TypeError', 'target dictionary conversion precedes source authorization');
            await rejectsCrypto(() => crypto.subtle.importKey('spki', input, name, true, ['sign']),
              'NotSupportedError', 'KDF import format check precedes extractability and usage policy');
          }
          console.log('KDF normative semantic error precedence');
        })();
        "#,
        &["KDF normative semantic error precedence"],
    );
}

#[test]
fn kdf_bits_keys_parameters_and_rejections_preserve_secret_provenance() {
    for name in ["PBKDF2", "HKDF"] {
        for (secret, key_data, mutate_parameters, operation) in [
            (
                "classified password",
                "new TextEncoder().encode(secret)",
                "",
                "console.log(hex(await crypto.subtle.deriveBits(parameters, structuredClone(base), 256)));",
            ),
            (
                "classified salt",
                "new Uint8Array([1,2,3])",
                "parameters.salt = new TextEncoder().encode(secret);",
                "console.log(hex(await crypto.subtle.deriveBits(parameters, base, 256)));",
            ),
            (
                "SHA-256",
                "new Uint8Array([1,2,3])",
                "parameters.hash = {get name() { return secret; }};",
                "console.log((await crypto.subtle.deriveBits(parameters, base, 256)).byteLength);",
            ),
            (
                "256",
                "new Uint8Array([1,2,3])",
                "",
                "console.log(hex(await crypto.subtle.deriveBits(parameters, base, Number(secret))));",
            ),
            (
                "classified password",
                "new TextEncoder().encode(secret)",
                "",
                "const key = await crypto.subtle.deriveKey(parameters, base, {name:'AES-GCM',length:128}, true, ['encrypt']); console.log(hex(await crypto.subtle.exportKey('raw', structuredClone(key))));",
            ),
            (
                "classified password",
                "new TextEncoder().encode(secret)",
                "",
                "const key = await crypto.subtle.deriveKey(parameters, base, {name:'HMAC',hash:'SHA-256',length:128}, true, ['sign']); console.log(hex(await crypto.subtle.exportKey('raw', structuredClone(key))));",
            ),
            (
                "classified password",
                "new TextEncoder().encode(secret)",
                "",
                "const key = await crypto.subtle.deriveKey(parameters, base, {name:'AES-GCM',length:128}, false, ['encrypt']); console.log(hex(await crypto.subtle.encrypt({name:'AES-GCM',iv:new Uint8Array(12)}, key, new Uint8Array())));",
            ),
            (
                "unsupported-secret-hash",
                "new Uint8Array([1,2,3])",
                "parameters.hash = {get name() { return secret; }};",
                "await crypto.subtle.deriveBits(parameters, base, 128).then(() => { throw new Error('unexpected fulfillment'); }, error => { check(error.name === 'NotSupportedError', 'expected classified rejection'); console.log(error.name); });",
            ),
        ] {
            let module = lower_with_secret_key_input(&format!(
                "const secret = '__web_crypto_key_secret__'; (async function () {{\
                 const base = await crypto.subtle.importKey('raw', {key_data}, '{name}', false, ['deriveBits','deriveKey']);\
                 const parameters = {{name:'{name}',hash:'SHA-256',salt:new Uint8Array([4]),info:new Uint8Array([5]),iterations:2}};\
                 {mutate_parameters} {operation} }})();"
            ));
            for v8_profile in [false, true] {
                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core =
                    InterpreterCore::new(config(v8_profile, false), "web-crypto-kdf-secret");
                core.set_gc_stress_interval(Some(7));
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                core.seed_register(255, Value::str(secret)).unwrap();
                core.set_register_label(255, Label::Secret).unwrap();
                let error = core
                    .execute(&module)
                    .expect_err("KDF results and rejections retain source confidentiality");
                assert!(
                    matches!(&error, InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"),
                    "{name}: {error}"
                );
                assert!(core.console_output().is_empty());
                assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                    entry.capability == "console:log"
                        && entry.source_label == Label::Secret
                        && entry.decision == IfcRuntimeFlowDecision::Denied
                }));
                assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                assert!(recorder.finish_execution().unwrap().is_empty());
                assert_accounting(&core);
            }
        }
    }
    for (name, mutate_parameters) in [
        (
            "HKDF",
            "parameters.info = new TextEncoder().encode(secret);",
        ),
        ("PBKDF2", "parameters.iterations = Number(secret);"),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const base = await crypto.subtle.importKey('raw', new Uint8Array([1]), '{name}', false, ['deriveBits']);\
             const parameters = {{name:'{name}',hash:'SHA-256',salt:new Uint8Array(),info:new Uint8Array(),iterations:2}};\
             {mutate_parameters} console.log(hex(await crypto.subtle.deriveBits(parameters, base, 128))); }})();"
        ));
        for v8_profile in [false, true] {
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-kdf-secret-parameter");
            core.seed_register(255, Value::str("2")).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("algorithm-specific parameters preserve provenance");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
                "{name}: {error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == "console:log"
                    && entry.source_label == Label::Secret
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
            assert_accounting(&core);
        }
    }
}

#[test]
fn secret_derived_aes_keys_finish_private_roundtrips_without_entropy() {
    for name in ["PBKDF2", "HKDF"] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), '{name}', false, ['deriveKey']);\
             const parameters = {{name:'{name}',hash:'SHA-384',salt:new Uint8Array([1]),info:new Uint8Array([2]),iterations:2}};\
             const key = await crypto.subtle.deriveKey(parameters, structuredClone(base), {{name:'AES-GCM',length:256}}, false, ['encrypt','decrypt']);\
             const cipher = {{name:'AES-GCM',iv:new Uint8Array(12),additionalData:new Uint8Array([3])}};\
             const encrypted = await crypto.subtle.encrypt(cipher, key, new Uint8Array([0,255,65]));\
             return hex(await crypto.subtle.decrypt(cipher, structuredClone(key), encrypted)); }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-private-kdf-aes");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            core.seed_register(255, Value::str("classified password"))
                .unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let result = core.execute(&module).expect("private KDF and AES succeed");
            assert_fulfilled_crypto_result(&core, &result.value, "00ff41");
            assert!(result.console_output.is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn secret_derived_hmac_keys_cannot_bypass_the_authenticator_ingress_gate() {
    for name in ["PBKDF2", "HKDF"] {
        let module = lower_with_secret_key_input(&format!(
            "const secret = '__web_crypto_key_secret__'; (async function () {{\
             const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), '{name}', false, ['deriveKey']);\
             const parameters = {{name:'{name}',hash:'SHA-512',salt:new Uint8Array(),info:new Uint8Array(),iterations:2}};\
             const key = await crypto.subtle.deriveKey(parameters, base, {{name:'HMAC',hash:'SHA-256'}}, false, ['sign']);\
             try {{ await crypto.subtle.sign('HMAC', structuredClone(key), new Uint8Array([1])); }} catch (error) {{ console.log('caught'); }}\
             console.log('escaped'); }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-derived-hmac-ingress");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            core.seed_register(255, Value::str("classified password"))
                .unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("derivation must not declassify HMAC material");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "builtin:SubtleCryptoSign:confidentiality"),
                "{name}: {error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.capability == "builtin:SubtleCryptoSign"
                    && entry.source_label == Label::Secret
                    && entry.sink_clearance == Label::Internal
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn kdf_work_and_snapshot_memory_exhaustion_are_fatal_before_guest_handlers() {
    for v8_profile in [false, true] {
        for memory_limit in [false, true] {
            for derive_key in [false, true] {
                let mut settings = config(v8_profile, false);
                settings.instruction_budget = 10_000;
                if memory_limit {
                    settings.max_total_memory_bytes = 6_291_456;
                }
                let salt_length = if memory_limit { 4_194_304 } else { 1 };
                let iterations = if memory_limit { 1 } else { u32::MAX };
                let setup = format!(
                    "const base = await crypto.subtle.importKey('raw', new Uint8Array([1]), 'PBKDF2', false, ['deriveBits','deriveKey']);\
                     const parameters = {{name:'PBKDF2',hash:'SHA-256',salt:new ArrayBuffer({salt_length}),iterations:{iterations}}};"
                );
                let invocation = if derive_key {
                    "crypto.subtle.deriveKey(parameters, base, {name:'AES-GCM',length:128}, false, ['encrypt'])"
                } else {
                    "crypto.subtle.deriveBits(parameters, base, 128)"
                };
                let mut control =
                    InterpreterCore::new(settings.clone(), "web-crypto-kdf-resource-control");
                let prepared = control
                    .execute(&lower(&format!(
                        "(async function () {{ {setup} return 'prepared'; }})();"
                    )))
                    .expect("key and parameters fit the same resource limits");
                assert_fulfilled_crypto_result(&control, &prepared.value, "prepared");
                assert_accounting(&control);
                let module = lower(&format!(
                    "(async function () {{ {setup} try {{ await {invocation}.catch(() => console.log('promise caught')); }}\
                     catch (error) {{ console.log('caught'); }} console.log('continued'); }})();"
                ));
                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core = InterpreterCore::new(settings, "web-crypto-kdf-resource-bound");
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                let error = core
                    .execute(&module)
                    .expect_err("derivation resources terminate execution before native work");
                if memory_limit {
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
}

#[test]
fn derivation_first_class_calls_recheck_the_host_boundary_and_cancellation() {
    struct CancelDerivation {
        token: CancellationToken,
        calls: AtomicUsize,
    }

    impl InterpreterHook for CancelDerivation {
        fn instruction_hooks_enabled(&self) -> bool {
            false
        }

        fn pre_property_access(
            &self,
            _ctx: &HookContext,
            _target: &ObjectRef,
            _key: &PropertyKey,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_call(
            &self,
            _ctx: &HookContext,
            _callee: &FunctionRef,
            _args: &[Value],
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_allocation(
            &self,
            _ctx: &HookContext,
            _kind: AllocKind,
            _size_hint: usize,
        ) -> HookAction {
            HookAction::Allow
        }

        fn pre_import(&self, _ctx: &HookContext, _specifier: &str) -> HookAction {
            HookAction::Allow
        }

        fn pre_hostcall(&self, _ctx: &HookContext, capability: &str, _allowed: bool) -> HookAction {
            if matches!(
                capability,
                "builtin:SubtleCryptoDeriveBits" | "builtin:SubtleCryptoDeriveKey"
            ) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.token.cancel();
            }
            HookAction::Allow
        }
    }

    for (method, invocation) in [
        (
            "deriveBits",
            "operation.call(crypto.subtle, parameters, base, 256)",
        ),
        (
            "deriveKey",
            "Reflect.apply(operation, crypto.subtle, [parameters, base, {name:'AES-GCM',length:128}, false, ['encrypt']])",
        ),
    ] {
        for name in ["PBKDF2", "HKDF", "ECDH"] {
            let setup = if name == "ECDH" {
                format!(
                    "{ECDH_HELPERS}\nconst keys = await dhKeys(dhA,false,['{method}']);\
                     const base = keys.privateKey; const parameters = {{name:'ECDH',public:keys.publicKey}};"
                )
            } else {
                format!(
                    "const base = await crypto.subtle.importKey('raw',new Uint8Array([1]),'{name}',false,['{method}']);\
                     const parameters = {{name:'{name}',hash:'SHA-256',salt:new Uint8Array(),info:new Uint8Array(),iterations:2}};"
                )
            };
            let module = lower(&format!(
                "(async function () {{ {setup} const operation = crypto.subtle.{method};\
                 try {{ await {invocation}; }} catch (error) {{ console.log('caught'); }} console.log('escaped'); }})();"
            ));
            for v8_profile in [false, true] {
                let token = CancellationToken::new();
                let hook = Arc::new(CancelDerivation {
                    token: token.clone(),
                    calls: AtomicUsize::new(0),
                });
                let mut settings = config(v8_profile, false);
                settings.checkpoint_density = 1;
                settings.cancellation_token = Some(token);
                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core = InterpreterCore::new(settings, "web-crypto-kdf-cancellation");
                core.set_gc_stress_interval(Some(7));
                core.set_hook(hook.clone());
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                let error = core
                    .execute(&module)
                    .expect_err("cancellation remains fatal through first-class derivation calls");
                assert!(matches!(error, InterpreterError::Cancelled), "{error}");
                assert_eq!(hook.calls.load(Ordering::SeqCst), 1);
                assert!(core.console_output().is_empty());
                assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                assert!(recorder.finish_execution().unwrap().is_empty());
                assert_accounting(&core);
            }
        }
    }
}

#[test]
fn random_mutation_aliases_and_digest_outputs_keep_secret_provenance() {
    for source in [
        "const bytes = new Uint8Array(4); const alias = new DataView(bytes.buffer); crypto.getRandomValues(bytes); console.log(alias.getUint8(0));",
        "const bytes = new Uint8Array(4); const alias = new DataView(bytes.buffer); crypto.getRandomValues(bytes); crypto.subtle.digest('SHA-256', alias).then(value => console.log(new Uint8Array(value)[0]));",
        "const uuid = crypto.randomUUID(); const print = console.log; print(uuid);",
    ] {
        let module = lower(source);
        for v8_profile in [false, true] {
            let size = if source.contains("randomUUID") { 16 } else { 4 };
            let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![3; size]]));
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-secret");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("entropy cannot escape through alias or hash");
            assert!(
                matches!(error, InterpreterError::CapabilityDenied { .. }),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                entry.source_label == Label::Secret
                    && entry.decision == IfcRuntimeFlowDecision::Denied
            }));
            assert_eq!(provider.calls.load(Ordering::Acquire), 1);
            assert_eq!(recorder.finish_execution().unwrap().len(), 1);
        }
    }
}

#[test]
fn secret_algorithm_getters_and_string_conversion_taint_success_and_rejection() {
    for (algorithm, continuation) in [
        ("SHA-256", "then(value => console.log(value.byteLength))"),
        ("unsupported", "catch(error => console.log(error.name))"),
    ] {
        for conversion in [
            "secret",
            "({toString() { return secret; }})",
            "({[Symbol.toPrimitive]() { return secret; }})",
        ] {
            let mut module = lower(&format!(
                "const secret = '__web_crypto_secret__'; const algorithm = {{get name() {{ return {conversion}; }}}}; crypto.subtle.digest(algorithm, new Uint8Array()).{continuation};"
            ));
            let mut replacements = 0;
            for instruction in &mut module.instructions {
                if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
                    && module.constant_pool[pool_index as usize].as_str()
                        == Some("__web_crypto_secret__")
                {
                    *instruction = Ir3Instruction::Move { dst, src: 255 };
                    replacements += 1;
                }
            }
            assert_eq!(replacements, 1);
            for v8_profile in [false, true] {
                let mut core =
                    InterpreterCore::new(config(v8_profile, false), "web-crypto-secret-name");
                core.seed_register(255, Value::str(algorithm)).unwrap();
                core.set_register_label(255, Label::Secret).unwrap();
                let error = core
                    .execute(&module)
                    .expect_err("algorithm provenance survives normalization");
                assert!(
                    matches!(error, InterpreterError::CapabilityDenied { .. }),
                    "{error}"
                );
                assert!(core.console_output().is_empty());
                assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                    entry.source_label == Label::Secret
                        && entry.decision == IfcRuntimeFlowDecision::Denied
                }));
            }
        }
    }
}

#[test]
fn digest_work_and_temporary_copy_limits_are_fatal_inside_guest_handlers() {
    let setup = "const bytes = new ArrayBuffer(4194304);";
    let module = lower(&format!(
        "{setup} try {{ crypto.subtle.digest('SHA-256', bytes).catch(() => console.log('promise caught')); }} catch (error) {{ console.log('caught'); }} console.log('continued');"
    ));
    for v8_profile in [false, true] {
        for memory_limit in [false, true] {
            let mut settings = config(v8_profile, false);
            if memory_limit {
                settings.max_total_memory_bytes = 6_291_456;
            } else {
                settings.instruction_budget = 1_000;
            }
            // The argument itself must fit. This prevents the test from merely
            // detecting an unrelated ArrayBuffer-construction failure.
            let mut control = InterpreterCore::new(settings.clone(), "web-crypto-budget-control");
            control
                .execute(&lower(setup))
                .expect("source buffer fits the same limits");
            let mut core = InterpreterCore::new(settings, "web-crypto-budget");
            let error = core
                .execute(&module)
                .expect_err("native digest resources are bounded");
            if memory_limit {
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
            assert_accounting(&core);
        }
    }
}

#[test]
fn fatal_budget_memory_and_cancellation_from_algorithm_getters_are_not_rejections() {
    for v8_profile in [false, true] {
        for kind in ["budget", "memory", "cancel"] {
            let token = CancellationToken::new();
            let mut settings = config(v8_profile, kind == "cancel");
            settings.instruction_budget = 10_000;
            settings.max_total_memory_bytes = 6_291_456;
            settings.checkpoint_density = 1;
            settings.cancellation_token = Some(token.clone());
            let getter = match kind {
                "budget" => "while (true) {}",
                "memory" => "const kept = []; while (true) kept.push(new ArrayBuffer(1048576));",
                _ => "crypto.getRandomValues(new Uint8Array(1));",
            };
            let module = lower(&format!(
                "try {{ crypto.subtle.digest({{get name() {{ {getter} return 'SHA-256'; }}}}, new Uint8Array()).catch(() => console.log('promise caught')); }} catch (error) {{ console.log('caught'); }} console.log('continued');"
            ));
            let mut provider = ScriptedRandomHostIo::bytes([vec![0]]);
            if kind == "cancel" {
                provider.cancel_on_read = Some(token);
            }
            let provider = Arc::new(provider);
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "web-crypto-getter-fatal");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("fatal getter failure terminates execution");
            match kind {
                "budget" => assert!(
                    matches!(error, InterpreterError::BudgetExhausted { .. }),
                    "{error}"
                ),
                "memory" => assert!(
                    matches!(error, InterpreterError::MemoryBudgetExceeded { .. }),
                    "{error}"
                ),
                _ => assert!(matches!(error, InterpreterError::Cancelled), "{error}"),
            }
            assert!(core.console_output().is_empty());
            assert_eq!(
                provider.calls.load(Ordering::Acquire),
                usize::from(kind == "cancel")
            );
            assert_eq!(
                recorder.finish_execution().unwrap().len(),
                usize::from(kind == "cancel")
            );
            assert_accounting(&core);
        }
    }
}

const MODULE_CJS: &str = r#"
const node = require('node:crypto');
const bare = require('crypto');
const {webcrypto, subtle, getRandomValues} = node;
const namespace = bare;
"#;

const MODULE_ESM: &str = r#"
import node, {webcrypto, subtle, getRandomValues} from 'node:crypto';
import bare, * as namespace from 'crypto';
check(namespace.default === node, 'ESM default facade identity');
"#;

const MODULE_IDENTITIES: &str = r#"
check(node === bare, 'bare and node: crypto facade identity');
check(webcrypto === globalThis.crypto, 'module and global Crypto identity');
check(subtle === crypto.subtle && webcrypto.subtle === subtle, 'module and global SubtleCrypto identity');
check(namespace.webcrypto === webcrypto && namespace.subtle === subtle, 'namespace export identity');
check(namespace.getRandomValues === getRandomValues, 'named method identity');
check(typeof getRandomValues === 'function', 'first-class module wrapper');
"#;

const MODULE_DIGEST: &str = r#"
subtle.digest('SHA-256', new Uint8Array([97, 98, 99])).then(value =>
  console.log('module digest', hex(value)));
"#;

const MODULE_ENTROPY: &str = r#"
const bytes = new Uint8Array(4);
check(getRandomValues(bytes) === bytes, 'module wrapper is callable unbound');
check(bytes[0] === 165 && bytes[3] === 165, 'module wrapper uses authenticated entropy');
"#;

#[test]
fn commonjs_and_esm_crypto_exports_share_native_globals_without_granting_entropy() {
    // Match the real module-loader fixtures: an authenticated entry file and
    // declared module root, with no ambient filesystem read capability.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "franken-web-crypto-modules-{}-{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent native module fixture");
    for (commonjs, imports) in [(true, MODULE_CJS), (false, MODULE_ESM)] {
        for mode in ["digest", "entropy", "denied"] {
            let body = if mode == "digest" {
                MODULE_DIGEST
            } else {
                MODULE_ENTROPY
            };
            let source = format!("{JS_HELPERS}\n{imports}\n{MODULE_IDENTITIES}\n{body}");
            let entry = root.join(if commonjs { "entry.cjs" } else { "entry.mjs" });
            std::fs::write(&entry, &source).expect("native entry fixture");
            for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
                let provider = Arc::new(if mode == "entropy" {
                    ScriptedRandomHostIo::bytes([vec![0xa5; 4]])
                } else {
                    ScriptedRandomHostIo::never()
                });
                let recorder = Arc::new(InMemoryHostIoTranscript::recording());
                let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
                    force_lane: Some(lane),
                    parse_goal: if commonjs {
                        ParseGoal::Script
                    } else {
                        ParseGoal::Module
                    },
                    commonjs_entry: commonjs,
                    ..OrchestratorConfig::default()
                });
                orchestrator.set_host_io(provider.clone(), Some(recorder.clone()));
                let mut capabilities = vec![
                    "vm_dispatch".to_string(),
                    "heap_allocate".to_string(),
                    "builtin".to_string(),
                    "console".to_string(),
                    "module_load".to_string(),
                ];
                if mode == "entropy" {
                    capabilities.push("random_read".to_string());
                }
                let result = orchestrator.execute(&ExtensionPackage {
                    extension_id: "web-crypto-native-module".into(),
                    source: source.clone(),
                    source_file: Some(entry.display().to_string()),
                    module_root: Some(root.display().to_string()),
                    capabilities,
                    version: "1.0.0".into(),
                    metadata: Default::default(),
                });
                if mode == "denied" {
                    let error = result.expect_err("module wrapper must not confer random_read");
                    assert!(
                        matches!(
                            error.primary_error(),
                            OrchestratorError::Interpreter(InterpreterError::CapabilityDenied { capability })
                                if capability == "random_read"
                        ),
                        "{commonjs:?} {lane:?}: {error}"
                    );
                    assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                    assert!(recorder.recorded_entries().is_empty());
                    continue;
                }
                let result = result.unwrap_or_else(|error| {
                    panic!(
                        "module WebCrypto failed (CJS={commonjs}, lane={lane:?}, {mode}): {error}"
                    )
                });
                if mode == "digest" {
                    assert_eq!(result.console_output.len(), 1);
                    assert_eq!(
                        result.console_output[0].message,
                        "module digest ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    );
                    assert!(result.host_effect_transcript.is_empty());
                    assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                } else {
                    assert!(result.console_output.is_empty());
                    assert_eq!(provider.calls.load(Ordering::Acquire), 1);
                    assert_eq!(
                        result.host_effect_transcript,
                        vec![(
                            HostIoRequest::RandomRead { byte_len: 4 },
                            Ok(HostIoResponse::RandomRead {
                                bytes: vec![0xa5; 4]
                            }),
                        )]
                    );
                }
                assert_eq!(result.host_effect_transcript, recorder.recorded_entries());
            }
        }
    }
}

const GENERATED_REALM: &str = r#"
crypto.outsideMarker = 41;
crypto.subtle.outsideMarker = 42;
const generatedCrypto = Function('return crypto')();
check(generatedCrypto !== crypto, 'contained realm owns a Crypto singleton');
check(generatedCrypto.subtle !== crypto.subtle, 'contained realm owns SubtleCrypto');
check(Function('return crypto')() === generatedCrypto, 'generated realm singleton is stable');
check(Function('return crypto === globalThis.crypto')(), 'generated global and binding agree');
check(Function('return crypto.subtle === globalThis.crypto.subtle')(), 'generated subtle identity');
check(Function('return crypto.outsideMarker === undefined && crypto.subtle.outsideMarker === undefined')(),
  'ordinary realm own properties do not cross containment');
Function('crypto.insideMarker = 17; crypto.subtle.insideMarker = 19')();
check(Function('return crypto.insideMarker === 17 && crypto.subtle.insideMarker === 19')(),
  'generated mutable properties persist within their realm');
check(crypto.insideMarker === undefined && crypto.subtle.insideMarker === undefined,
  'generated own properties do not escape containment');
const promise = Function("return crypto.subtle.digest('SHA-256', new Uint8Array([97, 98, 99]))")();
promise.then(value => console.log(hex(value)));
"#;

#[test]
fn contained_generated_functions_own_crypto_namespaces_and_compute_digests() {
    // This engine intentionally gives generated code its own global realm.
    // Node's Function constructor shares its caller's realm, so this fixture
    // is deliberately excluded from the Node reference runner.
    let module = lower(GENERATED_REALM);
    for v8_profile in [false, true] {
        let mut core =
            InterpreterCore::new(config(v8_profile, false), "web-crypto-generated-realm");
        let result = core
            .execute(&module)
            .expect("contained realm digest executes");
        assert_eq!(result.console_output.len(), 1);
        assert_eq!(
            result.console_output[0].message,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_accounting(&core);
    }
}

#[test]
fn explicit_digest_receiver_provenance_reaches_the_private_completion_task() {
    let mut module = lower(
        "const secret = '__web_crypto_receiver_secret__';\
         const receiver = secret ? crypto.subtle : crypto.subtle;\
         crypto.subtle.digest.call(receiver, 'SHA-256', new Uint8Array()).then(value => console.log(value.byteLength));",
    );
    let mut replacements = 0;
    for instruction in &mut module.instructions {
        if let Ir3Instruction::LoadStr { dst, pool_index } = *instruction
            && module.constant_pool[pool_index as usize].as_str()
                == Some("__web_crypto_receiver_secret__")
        {
            *instruction = Ir3Instruction::Move { dst, src: 255 };
            replacements += 1;
        }
    }
    assert_eq!(replacements, 1);
    for v8_profile in [false, true] {
        let mut core =
            InterpreterCore::new(config(v8_profile, false), "web-crypto-secret-receiver");
        core.seed_register(255, Value::str("classified choice"))
            .unwrap();
        core.set_register_label(255, Label::Secret).unwrap();
        let error = core
            .execute(&module)
            .expect_err("receiver provenance survives deferred completion");
        assert!(
            matches!(error, InterpreterError::CapabilityDenied { .. }),
            "{error}"
        );
        assert!(core.console_output().is_empty());
        assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
            entry.source_label == Label::Secret && entry.decision == IfcRuntimeFlowDecision::Denied
        }));
    }
}

const ED25519_HELPERS: &str = r#"
const edSeed = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const edPublic = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';
const edSignature = 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b';
const edPkcs8Prefix = '302e020100300506032b657004220420';
const edSpkiPrefix = '302a300506032b6570032100';
function edBase64url(value) {
  let text = '';
  for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function edJwk(isPrivate) {
  const key = {kty:'OKP',crv:'Ed25519',x:edBase64url(unhex(edPublic)),ext:true,
    key_ops:isPrivate ? ['sign'] : ['verify']};
  if (isPrivate) key.d = edBase64url(unhex(edSeed));
  return key;
}
async function edKeys(extractable = true) {
  return {
    privateKey: await crypto.subtle.importKey('pkcs8',unhex(edPkcs8Prefix + edSeed),'Ed25519',extractable,['sign']),
    publicKey: await crypto.subtle.importKey('raw',unhex(edPublic),'Ed25519',extractable,['verify'])
  };
}
"#;

fn ed25519_public_case(source: &str, expected: &[&str]) {
    public_case(&format!("{ED25519_HELPERS}\n{source}"), expected);
}

const ED25519_VECTORS: &str = r#"
(async function () {
  const vectors = [
    [edSeed,edPublic,'',edSignature],
    ['4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb',
     '3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c','72',
     '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'],
    ['c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7',
     'fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025','af82',
     '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'],
    ['833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42',
     'ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf',
     'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
     'dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704']
  ];
  for (const [seed,publicBytes,message,signature] of vectors) {
    const privateKey = await crypto.subtle.importKey('pkcs8',unhex(edPkcs8Prefix + seed),'eD25519',false,['sign']);
    const publicKey = await crypto.subtle.importKey('raw',unhex(publicBytes),'Ed25519',true,['verify']);
    check(privateKey.type === 'private' && publicKey.type === 'public','native asymmetric key types');
    check(privateKey.algorithm.name === 'Ed25519' && Object.keys(privateKey.algorithm).join(',') === 'name',
      'Ed25519 has no caller-selected hash or curve parameters');
    const signed = await Reflect.apply(crypto.subtle.sign,crypto.subtle,['Ed25519',privateKey,unhex(message)]);
    check(signed instanceof ArrayBuffer && signed.byteLength === 64 && hex(signed) === signature,'RFC8032 signing known answer');
    check(await crypto.subtle.verify.call(crypto.subtle,'Ed25519',publicKey,unhex(signature),unhex(message)),
      'RFC8032 independent signature verifies');
    const publicDer = await crypto.subtle.exportKey('spki',publicKey);
    check(hex(publicDer) === edSpkiPrefix + publicBytes,'public DER contains the exact published public key');
    const reconstructed = await crypto.subtle.importKey('spki',publicDer,'Ed25519',false,['verify']);
    check(await crypto.subtle.verify('Ed25519',reconstructed,signed,unhex(message)),'SPKI key is functional');
    check(!await crypto.subtle.verify('Ed25519',publicKey,signed,unhex(message + '00')),'changed message is rejected');
    const corrupt = new Uint8Array(signed); corrupt[0] ^= 1;
    check(!await crypto.subtle.verify('Ed25519',publicKey,corrupt,unhex(message)),'changed signature is rejected');
    for (const length of [0,1,32,63,65,128]) {
      check(await crypto.subtle.verify('Ed25519',publicKey,new Uint8Array(length),unhex(message)) === false,
        'malformed signature length returns false instead of rejecting');
    }
  }
  console.log('Ed25519 matches RFC8032 signatures across raw and DER key formats');
})();
"#;

#[test]
fn ed25519_matches_rfc8032_signing_and_verification_vectors() {
    ed25519_public_case(
        ED25519_VECTORS,
        &["Ed25519 matches RFC8032 signatures across raw and DER key formats"],
    );
}

const ED25519_KEY_FORMATS: &str = r#"
(async function () {
  const subtle = crypto.subtle, keys = await edKeys();
  for (const isPrivate of [false,true]) {
    const source = isPrivate ? keys.privateKey : keys.publicKey;
    const jwk = await subtle.exportKey('jwk',source);
    check(jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && jwk.x === edBase64url(unhex(edPublic)) &&
      jwk.ext === true && jwk.key_ops.join(',') === (isPrivate ? 'sign' : 'verify'),'OKP JWK metadata');
    check(jwk.alg === 'Ed25519','canonical JWK algorithm identifier');
    check(isPrivate ? jwk.d === edBase64url(unhex(edSeed)) : !('d' in jwk),'private bytes appear only in private JWK exports');
    for (const format of isPrivate ? ['pkcs8','jwk'] : ['raw','spki','jwk']) {
      const material = await subtle.exportKey(format,source);
      const restored = await subtle.importKey(format,material,'Ed25519',true,isPrivate ? ['sign','sign'] : ['verify','verify']);
      const clone = structuredClone(restored);
      check(clone !== restored && clone instanceof CryptoKey && clone.type === source.type &&
        clone.usages.join(',') === source.usages.join(',') && clone.algorithm.name === 'Ed25519','clone preserves native key type and policy');
      if (isPrivate) {
        check(hex(await subtle.exportKey('pkcs8',clone)) === edPkcs8Prefix + edSeed,'version-zero private DER roundtrip');
        check(hex(await subtle.sign('Ed25519',clone,new Uint8Array())) === edSignature,'imported private key signs');
      } else {
        check(hex(await subtle.exportKey('raw',clone)) === edPublic,'public bytes roundtrip');
        check(await subtle.verify('Ed25519',clone,unhex(edSignature),new Uint8Array()),'imported public key verifies');
      }
    }
    Object.defineProperty(source,'type',{value:isPrivate ? 'public' : 'private'});
    Object.defineProperty(source,'extractable',{value:false});
    source.algorithm.name = 'HMAC'; source.usages.length = 0;
    const restored = structuredClone(source);
    check(restored.type === (isPrivate ? 'private' : 'public') && restored.extractable &&
      restored.algorithm.name === 'Ed25519' && restored.usages.join(',') === (isPrivate ? 'sign' : 'verify'),
      'mutable metadata cannot change native asymmetric authority');
  }
  for (const format of ['raw','spki','jwk']) {
    const material = format === 'raw' ? unhex(edPublic) :
      format === 'spki' ? unhex(edSpkiPrefix + edPublic) : edJwk(false);
    const publicKey = await subtle.importKey(format,material,'Ed25519',true,[]);
    check(publicKey.type === 'public' && publicKey.usages.length === 0,'public imports may have no usages');
    check(hex(await subtle.exportKey('raw',structuredClone(publicKey))) === edPublic,'empty-usage public key can be cloned and exported');
  }
  const nonextractable = await edKeys(false);
  for (const key of [nonextractable.privateKey,nonextractable.publicKey]) {
    const clone = structuredClone(key);
    check(!clone.extractable,'clone cannot grant extractability');
    await rejectsCrypto(() => subtle.exportKey('jwk',clone),'InvalidAccessError','nonextractable key export');
  }
  check(hex(await subtle.sign('Ed25519',nonextractable.privateKey,new Uint8Array())) === edSignature,
    'nonextractable private keys remain useful');
  console.log('Ed25519 raw SPKI PKCS8 and JWK keys retain native type usages and extractability');
})();
"#;

#[test]
fn ed25519_key_formats_and_clones_preserve_native_authority() {
    ed25519_public_case(
        ED25519_KEY_FORMATS,
        &["Ed25519 raw SPKI PKCS8 and JWK keys retain native type usages and extractability"],
    );
}

const ED25519_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, keys = await edKeys(), empty = new Uint8Array();
  for (const [format,key] of [['spki',keys.privateKey],['pkcs8',keys.publicKey]]) {
    await rejectsCrypto(() => subtle.exportKey(format,key),'InvalidAccessError','format must match native key type');
  }
  for (const length of [0,31,33,64]) {
    await rejectsCrypto(() => subtle.importKey('raw',new Uint8Array(length),'Ed25519',true,['verify']),
      'DataError','raw public key length');
  }
  for (const [format,data,usages] of [
    ['raw',unhex(edPublic),['sign']],['spki',unhex(edSpkiPrefix + edPublic),['sign']],
    ['pkcs8',unhex(edPkcs8Prefix + edSeed),['verify']],
  ]) {
    await rejectsCrypto(() => subtle.importKey(format,data,'Ed25519',true,usages),'SyntaxError','key type usage restriction');
  }
  for (const usages of [[],['verify'],['deriveBits'],['sign','encrypt']]) {
    await rejectsCrypto(() => subtle.generateKey('Ed25519',true,usages),'SyntaxError','invalid key pair usages');
  }
  await rejectsCrypto(() => subtle.importKey('pkcs8',unhex(edPkcs8Prefix + edSeed),'Ed25519',true,[]),
    'SyntaxError','private keys require a usage');
  for (const changes of [
    {kty:'EC'},{crv:'X25519'},{alg:'HS256'},{use:'enc'},{key_ops:['verify']},{ext:false},
    {x:edBase64url(new Uint8Array(31))},{d:edBase64url(new Uint8Array(31))},
    {x:edBase64url(new Uint8Array(32))},
  ]) {
    const jwk = Object.assign(edJwk(true),changes);
    await rejectsCrypto(() => subtle.importKey('jwk',jwk,'Ed25519',true,['sign']),
      'DataError','invalid private JWK material or policy');
  }
  for (const alg of ['Ed25519','EdDSA']) {
    const jwk = edJwk(true); jwk.alg = alg;
    const key = await subtle.importKey('jwk',jwk,'Ed25519',true,['sign']);
    check(hex(await subtle.sign('Ed25519',key,empty)) === edSignature,'registered JWK aliases import');
  }
  for (const [format,data] of [
    ['spki','302a300506032b6571032100' + edPublic],
    ['spki','302c300706032b65700500032100' + edPublic],
    ['pkcs8','3030020100300706032b6570050004220420' + edSeed],
    ['pkcs8','302c020100300506032b65700420' + edSeed],
  ]) {
    await rejectsCrypto(() => subtle.importKey(format,unhex(data),'Ed25519',true,
      format === 'pkcs8' ? ['sign'] : ['verify']),'DataError','invalid Ed25519 DER structure');
  }
  for (const fill of [0,255]) {
    const bytes = new Uint8Array(32); bytes.fill(fill);
    const publicKey = await subtle.importKey('raw',bytes,'Ed25519',true,['verify']);
    check(hex(await subtle.exportKey('raw',publicKey)) === hex(bytes),'public encodings are preserved at import');
    check(await subtle.verify('Ed25519',publicKey,new Uint8Array(64),empty) === false,
      'invalid point or signature is a failed verification');
  }
  Object.defineProperty(keys.publicKey,'type',{value:'private'});
  keys.publicKey.usages.push('sign');
  Object.defineProperty(keys.privateKey,'type',{value:'public'});
  keys.privateKey.usages.push('verify');
  await rejectsCrypto(() => subtle.sign('Ed25519',keys.publicKey,empty),'InvalidAccessError','forged public metadata cannot sign');
  await rejectsCrypto(() => subtle.verify('Ed25519',keys.privateKey,unhex(edSignature),empty),
    'InvalidAccessError','forged private metadata cannot verify');
  const hmac = await subtle.importKey('raw',new Uint8Array([1]),{name:'HMAC',hash:'SHA-256'},true,['sign']);
  await rejectsCrypto(() => subtle.sign('Ed25519',hmac,empty),'InvalidAccessError','secret keys cannot become asymmetric keys');
  await rejectsCrypto(() => subtle.sign('HMAC',keys.privateKey,empty),'InvalidAccessError','private keys cannot become HMAC keys');
  await rejectsCrypto(() => subtle.encrypt('Ed25519',keys.publicKey,empty),'NotSupportedError','Ed25519 is not a cipher');
  console.log('Ed25519 validates key material formats and independent public private authority');
})();
"#;

#[test]
fn ed25519_key_policy_rejects_invalid_material_and_forged_authority() {
    public_case_with_authority(
        &format!("{ED25519_HELPERS}\n{ED25519_POLICY}"),
        &["Ed25519 validates key material formats and independent public private authority"],
        true,
    );
}

const ED25519_WRAPPING: &str = r#"
(async function () {
  const subtle = crypto.subtle, keys = await edKeys(), empty = new Uint8Array();
  for (const name of ['AES-GCM','AES-KW']) {
    const wrapper = await subtle.importKey('raw',new Uint8Array(32),name,false,['wrapKey','unwrapKey']);
    const params = name === 'AES-GCM' ? {name,iv:new Uint8Array(12)} : name;
    for (const [source,formats,usage] of [
      [keys.privateKey,['pkcs8','jwk'],'sign'],[keys.publicKey,['raw','spki','jwk'],'verify']
    ]) {
      for (const format of formats) {
        if (name === 'AES-KW' && format === 'spki') {
          await rejectsCrypto(() => subtle.wrapKey(format,source,wrapper,params),'OperationError','KW does not pad binary SPKI');
          continue;
        }
        const wrapped = await subtle.wrapKey(format,source,wrapper,params);
        const restored = await subtle.unwrapKey(format,wrapped,structuredClone(wrapper),params,'Ed25519',false,[usage]);
        check(restored.type === source.type && restored.algorithm.name === 'Ed25519' &&
          !restored.extractable && restored.usages.join(',') === usage,'unwrapped asymmetric native policy');
        if (usage === 'sign') check(hex(await subtle.sign('Ed25519',restored,empty)) === edSignature,'unwrapped private seed signs');
        else check(await subtle.verify('Ed25519',restored,unhex(edSignature),empty),'unwrapped public key verifies');
        await rejectsCrypto(() => subtle.exportKey('jwk',restored),'InvalidAccessError','unwrap cannot grant extractability');
        if (usage === 'verify') {
          const passive = await subtle.unwrapKey(format,wrapped,wrapper,params,'Ed25519',true,[]);
          check(passive.type === 'public' && passive.usages.length === 0 &&
            hex(await subtle.exportKey('raw',passive)) === edPublic,'unwrapped public keys may have no usages');
        }
      }
    }
    const wrapped = new Uint8Array(await subtle.wrapKey('pkcs8',keys.privateKey,wrapper,params));
    wrapped[0] ^= 1;
    await rejectsCrypto(() => subtle.unwrapKey('pkcs8',wrapped,wrapper,params,'Ed25519',true,['verify']),
      'OperationError','authentication precedes private import policy');
  }
  const wrapper = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['wrapKey','unwrapKey']);
  const params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const parse = JSON.parse, stringify = JSON.stringify, importKey = subtle.importKey, exportKey = subtle.exportKey;
  const poison = () => { throw new Error('private Ed25519 material reached guest serialization'); };
  JSON.parse = poison; JSON.stringify = poison; subtle.importKey = poison; subtle.exportKey = poison;
  Object.defineProperty(Object.prototype,'toJSON',{configurable:true,get:poison});
  let restored;
  try {
    const wrapped = await subtle.wrapKey('jwk',structuredClone(keys.privateKey),wrapper,params);
    restored = await subtle.unwrapKey('jwk',wrapped,wrapper,params,'Ed25519',false,['sign']);
  } finally {
    JSON.parse = parse; JSON.stringify = stringify; subtle.importKey = importKey; subtle.exportKey = exportKey;
    delete Object.prototype.toJSON;
  }
  check(hex(await subtle.sign('Ed25519',restored,empty)) === edSignature,'private JWK roundtrip bypasses guest hooks');
  console.log('Ed25519 keys wrap and unwrap through authenticated AES formats without guest plaintext hooks');
})();
"#;

#[test]
fn ed25519_wrapping_restores_native_keys_without_exposing_private_material() {
    ed25519_public_case(
        ED25519_WRAPPING,
        &[
            "Ed25519 keys wrap and unwrap through authenticated AES formats without guest plaintext hooks",
        ],
    );
}

const ED25519_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle, events = [];
  const algorithm = {
    get name(){events.push('name');return 'eD25519';},
    get hash(){throw new Error('Ed25519 hash getter');},
    get namedCurve(){throw new Error('Ed25519 curve getter');},
    get context(){throw new Error('Ed25519 context getter');}
  };
  const backing = new Uint8Array(52); backing.set(unhex(edPkcs8Prefix + edSeed),2);
  const pending = subtle.importKey('pkcs8',new DataView(backing.buffer,2,48),algorithm,true,['sign']);
  backing.fill(255);
  const key = await pending;
  check(events.join(',') === 'name','Ed25519 only normalizes registered algorithm parameters');
  check(hex(await subtle.exportKey('pkcs8',key)) === edPkcs8Prefix + edSeed,'import snapshots exact view before returning');
  const message = new Uint8Array([72]), original = message.slice();
  events.length = 0;
  const signed = subtle.sign(algorithm,key,message); message[0] ^= 1;
  const signature = new Uint8Array(await signed);
  check(events.join(',') === 'name','sign uses name-only normalization');
  const publicKey = await subtle.importKey('raw',unhex(edPublic),'Ed25519',true,['verify']);
  const good = subtle.verify('Ed25519',publicKey,signature,original);
  signature.fill(0); original.fill(0);
  check(await good === true,'verify snapshots signature and message before returning');
  const marker = {identity:'Ed25519-conversion'};
  await subtle.sign({get name(){throw marker;}},key,new Uint8Array()).then(
    () => {throw new Error('throwing algorithm fulfilled');},
    error => check(error === marker,'Ed25519 preserves thrown getter identity')
  );
  const jwk = edJwk(true);
  const imported = subtle.importKey('jwk',jwk,'Ed25519',true,['sign']);
  jwk.d = edBase64url(new Uint8Array(32)); jwk.x = jwk.d; jwk.key_ops.length = 0;
  check(hex(await subtle.sign('Ed25519',await imported,new Uint8Array())) === edSignature,
    'JWK conversion snapshots material and policy');
  console.log('Ed25519 snapshots native inputs and preserves normalization and rejection identity');
})();
"#;

#[test]
fn ed25519_normalization_and_snapshots_preserve_observable_order() {
    ed25519_public_case(
        ED25519_SNAPSHOTS,
        &["Ed25519 snapshots native inputs and preserves normalization and rejection identity"],
    );
}

const GENERATED_ED25519_MATERIAL: &str = r#"
async function generatedEd25519Material() {
  let result;
  for (const [extractable,usages] of [[true,['verify','sign','sign']],[false,['sign','verify']],[false,['sign']]]) {
    const pending = crypto.subtle.generateKey('eD25519',extractable,usages);
    check(pending instanceof Promise,'key pair generation returns a native Promise');
    const pair = await pending;
    check(pair.privateKey instanceof CryptoKey && pair.publicKey instanceof CryptoKey &&
      pair.privateKey !== pair.publicKey,'distinct native key pair members');
    check(pair.privateKey.type === 'private' && pair.publicKey.type === 'public' &&
      pair.privateKey.algorithm.name === 'Ed25519' && pair.publicKey.algorithm.name === 'Ed25519',
      'generated asymmetric type and algorithm');
    check(pair.privateKey.extractable === extractable && pair.publicKey.extractable === true,
      'public generation extractability is independent of private policy');
    check(pair.privateKey.usages.join(',') === 'sign' &&
      pair.publicKey.usages.join(',') === (usages.includes('verify') ? 'verify' : ''),'key pair usage intersection');
    const raw = await crypto.subtle.exportKey('raw',structuredClone(pair.publicKey));
    check(raw.byteLength === 32,'generated public width');
    const signature = await crypto.subtle.sign('Ed25519',structuredClone(pair.privateKey),new Uint8Array());
    const verifier = await crypto.subtle.importKey('raw',raw,'Ed25519',false,['verify']);
    check(await crypto.subtle.verify('Ed25519',verifier,signature,new Uint8Array()),'generated pair signs and verifies');
    if (extractable) {
      const privateData = await crypto.subtle.exportKey('pkcs8',pair.privateKey);
      const restored = await crypto.subtle.importKey('pkcs8',privateData,'Ed25519',false,['sign']);
      check(hex(await crypto.subtle.sign('Ed25519',restored,new Uint8Array())) === hex(signature),
        'generated private DER roundtrip');
      result = hex(raw) + ':' + hex(privateData) + ':' + hex(signature);
    } else {
      await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',pair.privateKey),'InvalidAccessError',
        'private generation policy remains nonextractable');
    }
  }
  return result;
}
"#;

#[test]
fn ed25519_generated_key_pairs_consume_exact_entropy_and_replay_privately() {
    let module = lower(&format!(
        "{ED25519_HELPERS}\n{GENERATED_ED25519_MATERIAL}\ngeneratedEd25519Material();"
    ));
    let seed: Vec<u8> = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let material = vec![seed, vec![0x55; 32], vec![0x66; 32]];
    let expected = concat!(
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a:",
        "302e020100300506032b657004220420",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60:",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb",
        "8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-ed25519-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("Ed25519 key pair completes privately");
        assert_fulfilled_crypto_result(&core, &result.value, expected);
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 3);
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected_entries: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead { byte_len: 32 },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected_entries);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-ed25519-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed.execute(&module).expect("Ed25519 key pair replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, expected);
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn ed25519_strict_verification_and_private_formats_follow_the_webcrypto_contract() {
    // WebCrypto requires canonical, non-small-order Ed25519 points. Its raw
    // private export error is InvalidAccessError, unlike Node 24's
    // NotSupportedError, so this explicit spec check is native-only.
    ed25519_public_case(
        r#"
        (async function () {
          const keys = await edKeys(), empty = new Uint8Array();
          await rejectsCrypto(() => crypto.subtle.exportKey('raw',keys.privateKey),'InvalidAccessError',
            'private seeds cannot be exported as raw public keys');
          for (const hexPoint of ['01' + '00'.repeat(31),'ed' + 'ff'.repeat(30) + '7f','ff'.repeat(32)]) {
            const key = await crypto.subtle.importKey('raw',unhex(hexPoint),'Ed25519',true,['verify']);
            const identity = new Uint8Array(64); identity[0] = 1;
            check(await crypto.subtle.verify('Ed25519',key,identity,empty) === false,
              'small-order and noncanonical public points cannot verify');
          }
          const highScalar = unhex(edSignature);
          highScalar.set(unhex('edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010'),32);
          check(await crypto.subtle.verify('Ed25519',keys.publicKey,highScalar,empty) === false,
            'noncanonical scalar must not reduce modulo the group order');
          const identityR = unhex(edSignature); identityR.fill(0,0,32); identityR[0] = 1;
          check(await crypto.subtle.verify('Ed25519',keys.publicKey,identityR,empty) === false,'small-order R is rejected');
          for (const [format,bytes,usage] of [
            ['pkcs8',edPkcs8Prefix + edSeed + '00','sign'],['spki',edSpkiPrefix + edPublic + '00','verify']
          ]) {
            await rejectsCrypto(() => crypto.subtle.importKey(format,unhex(bytes),'Ed25519',true,[usage]),
              'DataError','DER must be consumed completely');
          }
          console.log('strict Ed25519 verification and private format policy');
        })();
        "#,
        &["strict Ed25519 verification and private format policy"],
    );
}

#[test]
fn ed25519_key_message_signature_and_failure_results_retain_secret_provenance() {
    // Private computations are allowed: an authenticator or a verification
    // result is not a declassification boundary.
    for (secret, private_data, public_data, operation) in [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "unhex(edPkcs8Prefix + secret)",
            "unhex(edPublic)",
            "console.log(hex(await crypto.subtle.sign('Ed25519',privateKey,new Uint8Array())));",
        ),
        (
            "classified message",
            "unhex(edPkcs8Prefix + edSeed)",
            "unhex(edPublic)",
            "console.log(hex(await crypto.subtle.sign('Ed25519',privateKey,new TextEncoder().encode(secret))));",
        ),
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "unhex(edPkcs8Prefix + edSeed)",
            "unhex(secret)",
            "console.log(await crypto.subtle.verify('Ed25519',publicKey,unhex(edSignature),new Uint8Array()));",
        ),
        (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            "unhex(edPkcs8Prefix + edSeed)",
            "unhex(edPublic)",
            "console.log(await crypto.subtle.verify('Ed25519',publicKey,unhex(secret),new Uint8Array()));",
        ),
        (
            "classified control",
            "unhex(edPkcs8Prefix + edSeed)",
            "unhex(edPublic)",
            "if (secret) console.log(await crypto.subtle.verify('Ed25519',publicKey,unhex(edSignature),new Uint8Array()));",
        ),
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "unhex(edPkcs8Prefix + secret)",
            "unhex(edPublic)",
            "await crypto.subtle.exportKey('raw',privateKey).catch(error => console.log(error.name));",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "{ED25519_HELPERS}\nconst secret = '__web_crypto_key_secret__'; (async function () {{\
             const privateKey = await crypto.subtle.importKey('pkcs8',{private_data},'Ed25519',true,['sign']);\
             const publicKey = await crypto.subtle.importKey('raw',{public_data},'Ed25519',true,['verify']);\
             {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let mut core =
                InterpreterCore::new(config(v8_profile, false), "web-crypto-ed25519-secret");
            core.set_gc_stress_interval(Some(7));
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            let error = core
                .execute(&module)
                .expect_err("Ed25519 results cannot flow to a public sink");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn ed25519_generation_does_not_declassify_the_public_member_of_the_key_pair() {
    let module = lower(
        "(async function () { const pair = await crypto.subtle.generateKey('Ed25519',false,['sign']);\
         console.log(new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey))[0]); })();",
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x55; 32]]));
        let recorder = recording();
        let mut core = InterpreterCore::new(
            config(v8_profile, true),
            "web-crypto-ed25519-public-provenance",
        );
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let error = core
            .execute(&module)
            .expect_err("public key extractability is not declassification");
        assert!(
            matches!(&error, InterpreterError::CapabilityDenied { capability }
            if capability == "console:log:confidentiality"),
            "{error}"
        );
        assert_eq!(provider.calls.load(Ordering::Acquire), 1);
        assert!(core.console_output().is_empty());
        assert_eq!(recorder.finish_execution().unwrap().len(), 1);
        assert_accounting(&core);
    }
}

#[test]
fn ed25519_message_work_limits_are_fatal_before_guest_handlers() {
    for invocation in [
        "crypto.subtle.sign('Ed25519',keys.privateKey,message)",
        "crypto.subtle.verify('Ed25519',keys.publicKey,unhex(edSignature),message)",
    ] {
        let setup = format!(
            "{ED25519_HELPERS}\nconst keys = await edKeys(); const message = new ArrayBuffer(4194304);"
        );
        for v8_profile in [false, true] {
            let mut settings = config(v8_profile, false);
            settings.instruction_budget = 80_000;
            let mut control =
                InterpreterCore::new(settings.clone(), "web-crypto-ed25519-work-control");
            let prepared = control
                .execute(&lower(&format!(
                    "(async function () {{ {setup} return 'prepared'; }})();"
                )))
                .expect("key and source preparation fit the same work limit");
            assert_fulfilled_crypto_result(&control, &prepared.value, "prepared");
            assert_accounting(&control);
            let module = lower(&format!(
                "(async function () {{ {setup}\
                 try {{ await {invocation}.catch(() => console.log('promise caught')); }}\
                 catch (error) {{ console.log('caught'); }} console.log('continued'); }})();"
            ));
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "web-crypto-ed25519-work-bound");
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("Ed25519 hashing work terminates execution");
            assert!(
                matches!(error, InterpreterError::BudgetExhausted { .. }),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

// RFC 6979 Appendix A.2.5 (P-256), also exercised by the Node reference
// runner. Verification vectors are independent of the native signer.
const ECDSA_HELPERS: &str = r#"
const ecD = 'c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721';
const ecX = '60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6';
const ecY = '7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299';
const ecRaw = '04' + ecX + ecY;
const ecSpki = '3059301306072a8648ce3d020106082a8648ce3d030107034200' + ecRaw;
const ecPkcs8 = '308193020100301306072a8648ce3d020106082a8648ce3d030107047930770201010420' +
  ecD + 'a00a06082a8648ce3d030107a144034200' + ecRaw;
const ecSignature = 'efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716' +
  'f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8';
const ecAlgorithm = {name:'ECDSA',namedCurve:'P-256'};
const ecSignAlgorithm = {name:'ECDSA',hash:'SHA-256'};
function ecBase64url(value) {
  let text = '';
  for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function ecJwk(isPrivate) {
  const result = {kty:'EC',crv:'P-256',x:ecBase64url(unhex(ecX)),
    y:ecBase64url(unhex(ecY)),ext:true,key_ops:isPrivate ? ['sign'] : ['verify']};
  if (isPrivate) result.d = ecBase64url(unhex(ecD));
  return result;
}
async function ecKeys(extractable = true) {
  return {
    privateKey:await crypto.subtle.importKey('pkcs8',unhex(ecPkcs8),ecAlgorithm,extractable,['sign']),
    publicKey:await crypto.subtle.importKey('raw',unhex(ecRaw),ecAlgorithm,extractable,['verify'])
  };
}
"#;

fn ecdsa_public_case(source: &str, expected: &[&str]) {
    public_case(&format!("{ECDSA_HELPERS}\n{source}"), expected);
}

const ECDSA_VECTORS: &str = r#"
(async function () {
  const keys = await ecKeys(), sample = new TextEncoder().encode('sample');
  const vectors = [
    ['SHA-1',
      '61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d32',
      '6d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb'],
    ['SHA-256',ecSignature.slice(0,64),ecSignature.slice(64)],
    ['SHA-384',
      '0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef7719',
      '4861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954'],
    ['SHA-512',
      '8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f00',
      '2362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe']
  ];
  for (const [hash,r,s] of vectors) {
    const params = {name:'eCdSa',hash:{name:hash}};
    const signature = unhex(r+s), storage = new Uint8Array(72);
    storage.set(signature,4);
    check(await crypto.subtle.verify(params,keys.publicKey,new DataView(storage.buffer,4,64),sample),
      'independent RFC 6979 ' + hash + ' verification and view bounds');
    const signed = await crypto.subtle.sign(params,keys.privateKey,sample);
    check(signed.byteLength === 64 && await crypto.subtle.verify(params,keys.publicKey,signed,sample),
      'P1363 signing uses requested hash ' + hash);
    const changed = sample.slice(); changed[0] ^= 1;
    check(await crypto.subtle.verify(params,keys.publicKey,signature,changed) === false,
      'changed message is not authenticated');
    signature[63] ^= 1;
    check(await crypto.subtle.verify(params,keys.publicKey,signature,sample) === false,
      'changed signature is not authenticated');
  }
  for (const signature of [
    new Uint8Array(),new Uint8Array(63),new Uint8Array(64),new Uint8Array(65),
    unhex('ff'.repeat(64)),
    unhex('3046022100' + ecSignature.slice(0,64) + '022100' + ecSignature.slice(64))
  ]) {
    check(await crypto.subtle.verify(ecSignAlgorithm,keys.publicKey,signature,sample) === false,
      'malformed or DER signature resolves false');
  }
  check(await crypto.subtle.verify({name:'ECDSA',hash:'SHA-512'},keys.publicKey,unhex(ecSignature),sample) === false,
    'hash choice is part of the authentication operation');
  console.log('ECDSA P-256 verifies RFC6979 vectors for all four hashes and uses raw signatures');
})();
"#;

#[test]
fn ecdsa_verifies_independent_vectors_for_every_hash_and_rejects_bad_signatures() {
    ecdsa_public_case(
        ECDSA_VECTORS,
        &["ECDSA P-256 verifies RFC6979 vectors for all four hashes and uses raw signatures"],
    );
}

#[test]
fn ecdsa_sha256_signing_matches_the_rfc6979_known_answer_without_entropy() {
    // Exact nonce/signature comparison applies to SHA-256. Other selected
    // message hashes remain valid with RustCrypto's SHA-256 RFC6979 nonce PRF.
    ecdsa_public_case(
        r#"(async function () {
          const keys = await ecKeys();
          const signature = await crypto.subtle.sign(ecSignAlgorithm,keys.privateKey,new TextEncoder().encode('sample'));
          check(hex(signature) === ecSignature,'RFC6979 SHA256 exact signature');
          console.log('ECDSA deterministic known answer');
        })();"#,
        &["ECDSA deterministic known answer"],
    );
}

const ECDSA_KEY_FORMATS: &str = r#"
(async function () {
  const sample = new TextEncoder().encode('sample');
  for (const [format,data] of [['raw',unhex(ecRaw)],['spki',unhex(ecSpki)],['jwk',ecJwk(false)]]) {
    const key = await crypto.subtle.importKey(format,data,ecAlgorithm,true,['verify','verify']);
    check(key instanceof CryptoKey && key.type === 'public' && key.algorithm.name === 'ECDSA' &&
      key.algorithm.namedCurve === 'P-256' && key.usages.join(',') === 'verify','public metadata');
    check(hex(await crypto.subtle.exportKey('raw',key)) === ecRaw,'uncompressed raw export');
    check(hex(await crypto.subtle.exportKey('spki',key)) === ecSpki,'SPKI curve and point encoding');
    const jwk = await crypto.subtle.exportKey('jwk',key);
    check(jwk.kty === 'EC' && jwk.crv === 'P-256' && jwk.x === ecJwk(false).x &&
      jwk.y === ecJwk(false).y && jwk.d === undefined && jwk.key_ops.join(',') === 'verify',
      'public JWK coordinates and authority');
    const copy = structuredClone({key,alias:key});
    check(copy.key === copy.alias && copy.key !== key &&
      await crypto.subtle.verify(ecSignAlgorithm,copy.key,unhex(ecSignature),sample),'opaque clone state');
  }
  for (const [format,data] of [['pkcs8',unhex(ecPkcs8)],['jwk',ecJwk(true)]]) {
    const key = await crypto.subtle.importKey(format,data,ecAlgorithm,true,['sign']);
    check(key.type === 'private' && key.algorithm.namedCurve === 'P-256','private metadata');
    const jwk = await crypto.subtle.exportKey('jwk',key);
    check(jwk.d === ecJwk(true).d && jwk.x === ecJwk(true).x && jwk.y === ecJwk(true).y &&
      jwk.key_ops.join(',') === 'sign' && jwk.ext === true,'private JWK retains full key pair');
    const encoded = await crypto.subtle.exportKey('pkcs8',structuredClone(key));
    const restored = await crypto.subtle.importKey('pkcs8',encoded,ecAlgorithm,false,['sign']);
    const verifier = await crypto.subtle.importKey('jwk',ecJwk(false),ecAlgorithm,false,['verify']);
    check(await crypto.subtle.verify(ecSignAlgorithm,verifier,
      await crypto.subtle.sign(ecSignAlgorithm,restored,sample),sample),'private DER roundtrip');
    await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',restored),'InvalidAccessError',
      'roundtrip enforces requested nonextractability');
  }
  const compressed = await crypto.subtle.importKey('raw',unhex('03'+ecX),ecAlgorithm,true,['verify']);
  check(hex(await crypto.subtle.exportKey('raw',compressed)) === ecRaw,'compressed input is validated and normalized');
  console.log('ECDSA raw SPKI PKCS8 JWK and clones preserve key material and native policy');
})();
"#;

#[test]
fn ecdsa_formats_and_structured_clones_preserve_functional_native_keys() {
    ecdsa_public_case(
        ECDSA_KEY_FORMATS,
        &["ECDSA raw SPKI PKCS8 JWK and clones preserve key material and native policy"],
    );
}

const ECDSA_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, keys = await ecKeys(), sample = new TextEncoder().encode('sample');
  for (const usages of [[],['verify'],['encrypt'],['sign','deriveBits']]) {
    await rejectsCrypto(() => subtle.generateKey(ecAlgorithm,true,usages),'SyntaxError','invalid pair usages');
  }
  for (const [format,data,usages] of [
    ['raw',unhex(ecRaw),['sign']],['spki',unhex(ecSpki),['sign']],
    ['pkcs8',unhex(ecPkcs8),['verify']],['pkcs8',unhex(ecPkcs8),[]]
  ]) {
    await rejectsCrypto(() => subtle.importKey(format,data,ecAlgorithm,true,usages),'SyntaxError','type-specific usages');
  }
  for (const bad of [
    {},{namedCurve:'P-256'},'ECDSA',{name:'ECDSA'},
  ]) {
    await rejectsCrypto(() => subtle.importKey('raw',unhex(ecRaw),bad,true,['verify']),'TypeError','required EC parameters');
  }
  await rejectsCrypto(() => subtle.importKey('raw',unhex(ecRaw),{name:'ECDSA',namedCurve:'p-256'},true,['verify']),
    'NotSupportedError','named curve is case sensitive');
  await rejectsCrypto(() => subtle.sign('ECDSA',keys.privateKey,sample),'TypeError','ECDSA hash is required');
  await rejectsCrypto(() => subtle.sign({name:'ECDSA',hash:'SHA-3'},keys.privateKey,sample),
    'NotSupportedError','unsupported signing hash');
  for (const data of [new Uint8Array(),unhex('00'),unhex('04'+'00'.repeat(64)),unhex(ecRaw+'00')]) {
    await rejectsCrypto(() => subtle.importKey('raw',data,ecAlgorithm,true,['verify']),'DataError','invalid public point');
  }
  for (const changes of [
    {kty:'OKP'},{crv:'P-384'},{alg:'ES384'},{use:'enc'},{ext:false},{key_ops:['verify']},
    {x:ecBase64url(new Uint8Array(31))},{y:undefined},{y:ecBase64url(new Uint8Array(32))},
    {d:ecBase64url(new Uint8Array(32))},{d:ecBase64url(unhex('00'.repeat(31)+'01'))}
  ]) {
    await rejectsCrypto(() => subtle.importKey('jwk',Object.assign(ecJwk(true),changes),ecAlgorithm,true,['sign']),
      'DataError','invalid JWK key pair or policy');
  }
  const jwk = ecJwk(true); jwk.alg = 'ES256';
  const accepted = await subtle.importKey('jwk',jwk,ecAlgorithm,true,['sign']);
  accepted.algorithm.name = 'Ed25519'; accepted.algorithm.namedCurve = 'P-384'; accepted.usages.push('verify');
  await rejectsCrypto(() => subtle.verify(ecSignAlgorithm,accepted,unhex(ecSignature),sample),
    'InvalidAccessError','metadata cannot add verify authority');
  keys.publicKey.usages.push('sign');
  await rejectsCrypto(() => subtle.sign(ecSignAlgorithm,keys.publicKey,sample),
    'InvalidAccessError','public key cannot become private');
  const poison = () => {throw new Error('guest CryptoKey metadata was consulted');};
  Object.defineProperties(accepted,{algorithm:{get:poison},usages:{get:poison},type:{get:poison},extractable:{get:poison}});
  check(await subtle.verify(ecSignAlgorithm,keys.publicKey,await subtle.sign(ecSignAlgorithm,accepted,sample),sample),
    'native slots ignore metadata getters');
  const hidden = await subtle.importKey('jwk',ecJwk(true),ecAlgorithm,false,['sign']);
  Object.defineProperties(hidden,{extractable:{value:true},usages:{value:['verify']},type:{value:'public'}});
  await rejectsCrypto(() => subtle.exportKey('jwk',hidden),'InvalidAccessError','shadowed extractability cannot release key');
  await rejectsCrypto(() => subtle.verify(ecSignAlgorithm,hidden,unhex(ecSignature),sample),
    'InvalidAccessError','shadowed type cannot authorize verify');
  const hmac = await subtle.importKey('raw',new Uint8Array([1]),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  await rejectsCrypto(() => subtle.sign(ecSignAlgorithm,hmac,sample),'InvalidAccessError','algorithm authority is immutable');
  console.log('ECDSA validates curves material usages and immutable CryptoKey authority');
})();
"#;

#[test]
fn ecdsa_policy_rejects_bad_parameters_and_metadata_authority_forgery() {
    public_case_with_authority(
        &format!("{ECDSA_HELPERS}\n{ECDSA_POLICY}"),
        &["ECDSA validates curves material usages and immutable CryptoKey authority"],
        true,
    );
}

#[test]
fn ecdsa_explicitly_limits_curve_support_and_private_export_formats() {
    // Other engines may support these curves. This implementation advertises
    // only the curve for which native material validation is implemented.
    public_case_with_authority(
        &format!(
            "{ECDSA_HELPERS}\n{}",
            r#"(async function () {
          for (const namedCurve of ['P-384','P-521','secp256k1']) {
            await rejectsCrypto(() => crypto.subtle.generateKey({name:'ECDSA',namedCurve},true,['sign']),
              'NotSupportedError','unimplemented curve must reject before entropy');
          }
          const keys = await ecKeys();
          for (const format of ['raw','spki']) {
            await rejectsCrypto(() => crypto.subtle.exportKey(format,keys.privateKey),
              'InvalidAccessError','private key cannot be exported as public material');
          }
          await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',keys.publicKey),
            'InvalidAccessError','public key has no private encoding');
          const base = await crypto.subtle.importKey('raw',new Uint8Array([1]),'HKDF',false,['deriveKey']);
          await rejectsCrypto(() => crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',
            salt:new Uint8Array(),info:new Uint8Array()},base,ecAlgorithm,true,['verify']),
            'NotSupportedError','ECDSA has no derived key length operation');
          console.log('ECDSA supported curve and private formats are explicit');
        })();"#
        ),
        &["ECDSA supported curve and private formats are explicit"],
        true,
    );
}

const ECDSA_WRAPPING: &str = r#"
(async function () {
  const subtle = crypto.subtle, keys = await ecKeys(), sample = new TextEncoder().encode('sample');
  for (const name of ['AES-GCM','AES-KW']) {
    const wrapper = await subtle.importKey('raw',unhex('000102030405060708090a0b0c0d0e0f'),
      name,false,['wrapKey','unwrapKey']);
    const params = name === 'AES-GCM' ? {name,iv:new Uint8Array(12)} : {name};
    const cases = name === 'AES-GCM' ?
      [['raw',keys.publicKey],['spki',keys.publicKey],['pkcs8',keys.privateKey],['jwk',keys.publicKey],['jwk',keys.privateKey]] :
      [['jwk',keys.publicKey],['jwk',keys.privateKey]];
    for (const [format,key] of cases) {
      const usages = key.type === 'private' ? ['sign'] : ['verify'];
      const wrapped = await subtle.wrapKey(format,key,wrapper,params);
      const restored = await subtle.unwrapKey(format,wrapped,wrapper,params,ecAlgorithm,false,usages);
      if (key.type === 'private') {
        check(await subtle.verify(ecSignAlgorithm,keys.publicKey,
          await subtle.sign(ecSignAlgorithm,restored,sample),sample),'wrapped private key signs');
      } else {
        check(await subtle.verify(ecSignAlgorithm,restored,unhex(ecSignature),sample),'wrapped public key verifies');
      }
      await rejectsCrypto(() => subtle.exportKey('jwk',restored),'InvalidAccessError','unwrap policy is native');
    }
    const savedStringify = JSON.stringify, savedParse = JSON.parse;
    const poison = () => {throw new Error('private ECDSA JWK reached guest JSON hooks');};
    let restored;
    JSON.stringify = poison; JSON.parse = poison; Object.prototype.toJSON = poison;
    try {
      const wrapped = await subtle.wrapKey('jwk',keys.privateKey,wrapper,params);
      restored = await subtle.unwrapKey('jwk',wrapped,wrapper,params,ecAlgorithm,false,['sign']);
    } finally {
      JSON.stringify = savedStringify; JSON.parse = savedParse; delete Object.prototype.toJSON;
    }
    check(await subtle.verify(ecSignAlgorithm,keys.publicKey,
      await subtle.sign(ecSignAlgorithm,restored,sample),sample),'private JWK bypasses guest hooks');
  }
  const encryptor = await subtle.importKey('raw',new Uint8Array(16),'AES-GCM',false,['encrypt','unwrapKey']);
  const params = {name:'AES-GCM',iv:new Uint8Array(12)};
  const mismatch = ecJwk(true); mismatch.d = ecBase64url(unhex('00'.repeat(31)+'01'));
  const wrapped = await subtle.encrypt(params,encryptor,new TextEncoder().encode(JSON.stringify(mismatch)));
  await rejectsCrypto(() => subtle.unwrapKey('jwk',wrapped,encryptor,params,ecAlgorithm,true,['sign']),
    'DataError','authenticated wrapped JWK still validates private public consistency');
  console.log('ECDSA wrapping preserves private key policy and validates both JWK coordinates');
})();
"#;

#[test]
fn ecdsa_wrap_and_unwrap_share_key_validation_without_guest_plaintext_hooks() {
    ecdsa_public_case(
        ECDSA_WRAPPING,
        &["ECDSA wrapping preserves private key policy and validates both JWK coordinates"],
    );
}

const ECDSA_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle, backing = new Uint8Array(154);
  backing.set(unhex(ecPkcs8),2);
  const imported = subtle.importKey('pkcs8',new DataView(backing.buffer,2,150),
    {name:'ECDSA',namedCurve:{toString(){return 'P-256';}},get hash(){throw new Error('import hash getter');}},
    true,['sign']);
  backing.fill(0);
  const key = await imported, publicKey = (await ecKeys()).publicKey;
  const message = new TextEncoder().encode('samplf');
  const params = {name:'ECDSA',get hash(){message[5] = 101;return {name:'SHA-256'};},
    get namedCurve(){throw new Error('sign namedCurve getter');}};
  const pending = subtle.sign(params,key,message); message.fill(0);
  const signature = new Uint8Array(await pending), sample = new TextEncoder().encode('sample');
  check(await subtle.verify(ecSignAlgorithm,publicKey,signature,sample),'hash conversion precedes snapshot');
  const verified = subtle.verify(ecSignAlgorithm,publicKey,signature,sample);
  signature.fill(0); sample.fill(0);
  check(await verified === true,'verification snapshots both BufferSources before returning');
  const jwk = ecJwk(true), pendingJwk = subtle.importKey('jwk',jwk,ecAlgorithm,true,['sign']);
  jwk.d = 'bad'; jwk.x = 'bad'; jwk.y = 'bad'; jwk.key_ops.length = 0;
  const restored = await pendingJwk;
  check(await subtle.verify(ecSignAlgorithm,publicKey,
    await subtle.sign(ecSignAlgorithm,restored,new TextEncoder().encode('sample')),
    new TextEncoder().encode('sample')),'JWK data and policy are snapshotted');
  const marker = {identity:'ECDSA hash conversion'};
  await subtle.sign({name:'ECDSA',get hash(){throw marker;}},key,new Uint8Array()).then(
    () => {throw new Error('throwing hash getter fulfilled');},
    error => check(error === marker,'rejection preserves thrown getter identity')
  );
  console.log('ECDSA normalizes registered parameters and snapshots native inputs after getters');
})();
"#;

#[test]
fn ecdsa_normalization_and_snapshots_preserve_guest_effect_order() {
    ecdsa_public_case(
        ECDSA_SNAPSHOTS,
        &["ECDSA normalizes registered parameters and snapshots native inputs after getters"],
    );
}

const GENERATED_ECDSA_MATERIAL: &str = r#"
async function generatedEcdsaMaterial() {
  const sample = new TextEncoder().encode('sample');
  for (const extractable of [true,false]) {
    const pair = await crypto.subtle.generateKey(ecAlgorithm,extractable,['verify','sign','sign']);
    check(pair.privateKey instanceof CryptoKey && pair.publicKey instanceof CryptoKey &&
      pair.privateKey !== pair.publicKey,'distinct native generated key pair');
    check(pair.privateKey.type === 'private' && pair.publicKey.type === 'public' &&
      pair.privateKey.algorithm.name === 'ECDSA' && pair.publicKey.algorithm.namedCurve === 'P-256',
      'generated key metadata');
    check(pair.privateKey.extractable === extractable && pair.publicKey.extractable === true &&
      pair.privateKey.usages.join(',') === 'sign' && pair.publicKey.usages.join(',') === 'verify',
      'generated type usages and independent public extractability');
    const raw = await crypto.subtle.exportKey('raw',structuredClone(pair.publicKey));
    check(raw.byteLength === 65 && new Uint8Array(raw)[0] === 4,'generated uncompressed public point');
    const publicKey = await crypto.subtle.importKey('raw',raw,ecAlgorithm,false,['verify']);
    const signature = await crypto.subtle.sign(ecSignAlgorithm,structuredClone(pair.privateKey),sample);
    check(await crypto.subtle.verify(ecSignAlgorithm,publicKey,signature,sample),'generated key signs and verifies');
    if (extractable) {
      const encoded = await crypto.subtle.exportKey('pkcs8',pair.privateKey);
      const privateKey = await crypto.subtle.importKey('pkcs8',encoded,ecAlgorithm,false,['sign']);
      check(await crypto.subtle.verify(ecSignAlgorithm,publicKey,
        await crypto.subtle.sign(ecSignAlgorithm,privateKey,sample),sample),'generated private DER roundtrip');
    } else {
      await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',pair.privateKey),
        'InvalidAccessError','generated private key remains nonextractable');
    }
  }
  return 'ECDSA generated';
}
"#;

#[test]
fn ecdsa_generation_rejection_samples_and_replays_every_entropy_draw() {
    let module = lower(&format!(
        "{ECDSA_HELPERS}\n{GENERATED_ECDSA_MATERIAL}\ngeneratedEcdsaMaterial();"
    ));
    let material = vec![
        vec![0; 32],
        hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap(),
        hex::decode("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721").unwrap(),
        vec![0x66; 32],
    ];
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdsa-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core.execute(&module).expect("ECDSA generation completes");
        assert_fulfilled_crypto_result(&core, &result.value, "ECDSA generated");
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 4);
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead { byte_len: 32 },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdsa-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed.execute(&module).expect("ECDSA generation replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, "ECDSA generated");
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn ecdsa_entropy_failure_and_invalid_scalar_retries_are_bounded_and_redacted() {
    let module = lower(
        "(async function () {
          try {
            await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign']);
            return 'unexpected key';
          } catch (error) {
            check(error.name === 'OperationError' && error instanceof DOMException,'entropy failure is typed');
            check(!error.message.includes('private entropy provider'),'provider diagnostics stay private');
            return 'ECDSA entropy rejected';
          }
        })();",
    );
    for v8_profile in [false, true] {
        for denied in [false, true] {
            let provider = Arc::new(if denied {
                ScriptedRandomHostIo::denied()
            } else {
                ScriptedRandomHostIo::bytes(vec![vec![0; 32]; 64])
            });
            let recorder = recording();
            let mut core =
                InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdsa-entropy");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let result = core
                .execute(&module)
                .expect("entropy rejection completes privately");
            assert_fulfilled_crypto_result(&core, &result.value, "ECDSA entropy rejected");
            assert!(result.console_output.is_empty());
            let expected_calls = if denied { 1 } else { 64 };
            assert_eq!(provider.calls.load(Ordering::Acquire), expected_calls);
            assert_eq!(recorder.finish_execution().unwrap().len(), expected_calls);
            assert_accounting(&core);
        }
    }
}

#[test]
fn ecdsa_generation_authority_and_post_entropy_cancellation_remain_host_fatal() {
    let module = lower(
        "try {
          crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign'])
            .catch(() => console.log('promise caught'));
        } catch (error) { console.log('caught'); }
        console.log('continued');",
    );
    for v8_profile in [false, true] {
        for cancel in [false, true] {
            let token = CancellationToken::new();
            let mut settings = config(v8_profile, cancel);
            settings.checkpoint_density = 1;
            settings.cancellation_token = Some(token.clone());
            let mut provider = if cancel {
                ScriptedRandomHostIo::bytes([vec![0x55; 32]])
            } else {
                ScriptedRandomHostIo::never()
            };
            if cancel {
                provider.cancel_on_read = Some(token);
            }
            let provider = Arc::new(provider);
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "web-crypto-ecdsa-host-fatal");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("host failure cannot become a rejection");
            if cancel {
                assert!(matches!(error, InterpreterError::Cancelled), "{error}");
            } else {
                assert!(
                    matches!(error, InterpreterError::CapabilityDenied { .. }),
                    "{error}"
                );
            }
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), usize::from(cancel));
            assert_eq!(
                recorder.finish_execution().unwrap().len(),
                usize::from(cancel)
            );
            assert_accounting(&core);
        }
    }
}

#[test]
fn ecdsa_key_message_signature_and_error_results_retain_secret_provenance() {
    for (secret, operation) in [
        (
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "const jwk = ecJwk(true); jwk.d = ecBase64url(unhex(secret));
             const key = await crypto.subtle.importKey('jwk',jwk,ecAlgorithm,true,['sign']);
             console.log(hex(await crypto.subtle.sign(ecSignAlgorithm,key,new Uint8Array())));",
        ),
        (
            "classified message",
            "const keys = await ecKeys();
             console.log(hex(await crypto.subtle.sign(ecSignAlgorithm,keys.privateKey,new TextEncoder().encode(secret))));",
        ),
        (
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
            "const keys = await ecKeys();
             console.log(await crypto.subtle.verify(ecSignAlgorithm,keys.publicKey,unhex(secret),new TextEncoder().encode('sample')));",
        ),
        (
            "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            "const jwk = ecJwk(true); jwk.d = ecBase64url(unhex(secret));
             const key = await crypto.subtle.importKey('jwk',jwk,ecAlgorithm,true,['sign']);
             await crypto.subtle.exportKey('raw',key).catch(error => console.log(error.name));",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "{ECDSA_HELPERS}\nconst secret = '__web_crypto_key_secret__'; (async function () {{ {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-ecdsa-secret");
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core.execute(&module).expect_err("ECDSA does not declassify its operands");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn ecdsa_generated_public_key_extractability_is_not_declassification() {
    let module = lower(
        "(async function () {
          const pair = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},false,['sign']);
          console.log(hex(await crypto.subtle.exportKey('raw',pair.publicKey)));
        })();",
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes([vec![0x55; 32]]));
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdsa-public-secret");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let error = core
            .execute(&module)
            .expect_err("generated public key keeps entropy provenance");
        assert!(
            matches!(&error, InterpreterError::CapabilityDenied { capability }
                if capability == "console:log:confidentiality"),
            "{error}"
        );
        assert!(core.console_output().is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 1);
        assert_eq!(recorder.finish_execution().unwrap().len(), 1);
        assert_accounting(&core);
    }
}

// RFC 5903 section 8.1 supplies independent P-256 ECDH inputs and shared X.
// These fixtures also run against Node; they do not obtain expected secrets
// from the native implementation or apply a hash/KDF to the curve output.
const ECDH_HELPERS: &str = r#"
const dhAlgorithm = {name:'ECDH',namedCurve:'P-256'};
const dhA = {
  d:'c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433',
  x:'dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c3772581180',
  y:'5271a0461cdb8252d61f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3'
};
const dhB = {
  d:'c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53',
  x:'d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf63',
  y:'56fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab'
};
const dhSecret = 'd6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de';
function dhRaw(pair) { return '04' + pair.x + pair.y; }
function dhSpki(pair) { return '3059301306072a8648ce3d020106082a8648ce3d030107034200' + dhRaw(pair); }
function dhPkcs8(pair) {
  return '308193020100301306072a8648ce3d020106082a8648ce3d030107047930770201010420' +
    pair.d + 'a00a06082a8648ce3d030107a144034200' + dhRaw(pair);
}
function dhBase64url(value) {
  let text = '';
  for (const byte of new Uint8Array(value)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function dhJwk(pair, isPrivate, usages = ['deriveBits','deriveKey']) {
  const key = {kty:'EC',crv:'P-256',x:dhBase64url(unhex(pair.x)),y:dhBase64url(unhex(pair.y)),
    ext:true,key_ops:isPrivate ? usages.slice() : []};
  if (isPrivate) key.d = dhBase64url(unhex(pair.d));
  return key;
}
async function dhKeys(pair, extractable = true, usages = ['deriveBits','deriveKey']) {
  return {
    privateKey:await crypto.subtle.importKey('pkcs8',unhex(dhPkcs8(pair)),dhAlgorithm,extractable,usages),
    publicKey:await crypto.subtle.importKey('raw',unhex(dhRaw(pair)),dhAlgorithm,extractable,[])
  };
}
"#;

fn ecdh_public_case(source: &str, expected: &[&str]) {
    public_case(&format!("{ECDH_HELPERS}\n{source}"), expected);
}

const ECDH_VECTORS: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await dhKeys(dhA), b = await dhKeys(dhB);
  check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,256)) === dhSecret,
    'RFC5903 initiator shared secret');
  check(hex(await subtle.deriveBits({name:'eCdH',public:a.publicKey},b.privateKey)) === dhSecret,
    'RFC5903 responder agreement and omitted length');
  for (const [privateFormat,privateData] of [['pkcs8',unhex(dhPkcs8(dhA))],['jwk',dhJwk(dhA,true)]]) {
    const base = await subtle.importKey(privateFormat,privateData,dhAlgorithm,false,['deriveBits']);
    for (const [format,data] of [
      ['raw',unhex(dhRaw(dhB))],['raw',unhex('03'+dhB.x)],
      ['spki',unhex(dhSpki(dhB))],['jwk',dhJwk(dhB,false)]
    ]) {
      const peer = await subtle.importKey(format,data,dhAlgorithm,false,[]);
      check(peer.usages.length === 0 && peer.extractable === false,'peer needs no usages or extractability');
      check(hex(await subtle.deriveBits({name:'ECDH',public:peer},base,null)) === dhSecret,
        'validated native key formats agree on complete un-hashed secret');
    }
  }
  for (const [length,expected] of [
    [undefined,dhSecret],[null,dhSecret],[0,''],[1,'80'],[7,'d6'],[8,'d6'],[9,'d680'],
    [127,'d6840f6b42f6edafd13116e0e1256520'],[128,dhSecret.slice(0,32)],
    [253,dhSecret.slice(0,62)+'d8'],[255,dhSecret],[256,dhSecret],['9','d680'],[1.9,'80'],[false,'']
  ]) {
    check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,length)) === expected,
      'bit-length truncation preserves high bits and clears unused low bits: '+length);
  }
  await rejectsCrypto(() => subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,257),
    'OperationError','curve output cannot be extended');
  for (const length of [-1,NaN,Infinity,4294967296]) {
    await rejectsCrypto(() => subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,length),
      'TypeError','length uses an enforced unsigned integer range');
  }
  // Scalar 1 and independently computed point 379*G expose leading-zero loss.
  const one = {d:'00'.repeat(31)+'01',
    x:'6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296',
    y:'4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5'};
  const point = '04005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a' +
    'bb4c85a3d8ea29efaafa24406912dd84d5b14dc32bf656ef6c6bd58a5d943f92';
  const base = (await dhKeys(one,false,['deriveBits'])).privateKey;
  const peer = await subtle.importKey('raw',unhex(point),dhAlgorithm,false,[]);
  check(hex(await subtle.deriveBits({name:'ECDH',public:peer},base,256)) === point.slice(2,66),
    'shared X is exactly 32 bytes including its leading zero');
  console.log('ECDH matches RFC5903 in both directions and preserves exact bit lengths and leading zeros');
})();
"#;

#[test]
fn ecdh_known_answers_cover_key_formats_bit_lengths_and_leading_zeroes() {
    ecdh_public_case(
        ECDH_VECTORS,
        &[
            "ECDH matches RFC5903 in both directions and preserves exact bit lengths and leading zeros",
        ],
    );
}

const ECDH_DERIVED_KEYS: &str = r#"
(async function () {
  const subtle = crypto.subtle;
  const a = await dhKeys(dhA,false,['deriveKey']), b = await dhKeys(dhB,false,['deriveKey']);
  const fromA = {name:'ECDH',public:b.publicKey}, fromB = {name:'ECDH',public:a.publicKey};
  const message = new TextEncoder().encode('independent peers agree'), params = {name:'AES-GCM',iv:new Uint8Array(12)};
  for (const length of [128,192,256]) {
    const key = await subtle.deriveKey(fromA,a.privateKey,{name:'AES-GCM',length},true,['encrypt']);
    check(key.type === 'secret' && key.algorithm.name === 'AES-GCM' && key.algorithm.length === length &&
      key.usages.join(',') === 'encrypt' && key.extractable === true,'derived target metadata and usages');
    check(hex(await subtle.exportKey('raw',key)) === dhSecret.slice(0,length/4),'deriveKey takes the exact shared-secret prefix');
    const peerKey = await subtle.deriveKey(fromB,b.privateKey,{name:'AES-GCM',length},false,['decrypt']);
    const ciphertext = await subtle.encrypt(params,key,message);
    check(hex(await subtle.decrypt(params,peerKey,ciphertext)) === hex(message),'derived AES keys are operational across peers');
    await rejectsCrypto(() => subtle.encrypt(params,peerKey,message),'InvalidAccessError','derived target usages are enforced');
    await rejectsCrypto(() => subtle.exportKey('raw',peerKey),'InvalidAccessError','derived target nonextractability is enforced');
  }
  const hmac = await subtle.deriveKey(fromA,a.privateKey,{name:'HMAC',hash:'SHA-256',length:128},true,['sign']);
  check(hex(await subtle.exportKey('raw',hmac)) === dhSecret.slice(0,32),'HMAC derivation does not hash the ECDH secret');
  const verifier = await subtle.importKey('raw',unhex(dhSecret.slice(0,32)),{name:'HMAC',hash:'SHA-256'},false,['verify']);
  check(await subtle.verify('HMAC',verifier,await subtle.sign('HMAC',hmac,message),message),'derived HMAC key is functional');
  for (const name of ['HKDF','PBKDF2']) {
    const derivedBase = await subtle.deriveKey(fromA,a.privateKey,name,false,['deriveKey']);
    const referenceBase = await subtle.importKey('raw',unhex(dhSecret),name,false,['deriveKey']);
    const params = {name,hash:'SHA-256',salt:new Uint8Array([1]),info:new Uint8Array([2]),iterations:2};
    const target = {name:'AES-GCM',length:128};
    const derived = await subtle.deriveKey(params,derivedBase,target,true,['encrypt']);
    const reference = await subtle.deriveKey(params,referenceBase,target,true,['encrypt']);
    check(hex(await subtle.exportKey('raw',derived)) === hex(await subtle.exportKey('raw',reference)),
      'ECDH can feed the full shared secret into an explicit '+name+' derivation');
    // WebCrypto exportKey resolves algorithm support before extractability;
    // neither KDF registers an export operation, even for a derived base key.
    await rejectsCrypto(() => subtle.exportKey('raw',derivedBase),'NotSupportedError','derived KDF base has no export operation');
  }
  await rejectsCrypto(() => subtle.deriveBits(fromA,a.privateKey,8),'InvalidAccessError','deriveKey does not grant deriveBits');
  const onlyBits = (await dhKeys(dhA,false,['deriveBits'])).privateKey;
  await rejectsCrypto(() => subtle.deriveKey(fromA,onlyBits,{name:'AES-GCM',length:128},false,['encrypt']),
    'InvalidAccessError','deriveBits does not grant deriveKey');
  await rejectsCrypto(() => subtle.deriveKey(fromA,a.privateKey,{name:'HMAC',hash:'SHA-256'},true,['sign']),
    'OperationError','default HMAC key length cannot exceed the shared secret');
  await rejectsCrypto(() => subtle.deriveKey(fromA,a.privateKey,dhAlgorithm,true,['deriveBits']),
    'NotSupportedError','ECDH is not a derived-key target with a key length');
  console.log('ECDH derives usable AES and HMAC keys with independent target policy and no implicit KDF');
})();
"#;

#[test]
fn ecdh_derive_key_uses_shared_secret_prefix_and_enforces_target_policy() {
    ecdh_public_case(
        ECDH_DERIVED_KEYS,
        &[
            "ECDH derives usable AES and HMAC keys with independent target policy and no implicit KDF",
        ],
    );
}

const ECDH_POLICY: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await dhKeys(dhA), b = await dhKeys(dhB);
  for (const usages of [[],['sign'],['verify'],['deriveBits','encrypt']]) {
    await rejectsCrypto(() => subtle.generateKey(dhAlgorithm,true,usages),'SyntaxError','invalid ECDH pair usages');
  }
  for (const [format,data,usages] of [
    ['raw',unhex(dhRaw(dhB)),['deriveBits']],['spki',unhex(dhSpki(dhB)),['deriveKey']],
    ['pkcs8',unhex(dhPkcs8(dhA)),[]],['pkcs8',unhex(dhPkcs8(dhA)),['sign']]
  ]) {
    await rejectsCrypto(() => subtle.importKey(format,data,dhAlgorithm,true,usages),'SyntaxError','key-type usage restrictions');
  }
  const signingAlgorithm = {name:'ECDSA',namedCurve:'P-256'};
  const signer = await subtle.importKey('pkcs8',unhex(dhPkcs8(dhA)),signingAlgorithm,true,['sign']);
  const verifier = await subtle.importKey('raw',unhex(dhRaw(dhB)),signingAlgorithm,true,['verify']);
  for (const [base,peer] of [
    [a.privateKey,b.privateKey],[a.privateKey,verifier],[a.publicKey,b.publicKey],[signer,b.publicKey]
  ]) {
    await rejectsCrypto(() => subtle.deriveBits({name:'ECDH',public:peer},base,0),
      'InvalidAccessError','even empty derivation authenticates both key roles and algorithms');
  }
  for (const peer of [{},Object.create(CryptoKey.prototype),new Proxy(b.publicKey,{})]) {
    await rejectsCrypto(() => subtle.deriveBits({name:'ECDH',public:peer},a.privateKey,8),
      'TypeError','public dictionary member requires an authentic CryptoKey');
  }
  await rejectsCrypto(() => subtle.sign({name:'ECDSA',hash:'SHA-256'},a.privateKey,new Uint8Array()),
    'InvalidAccessError','ECDH private scalar does not grant signing authority');
  await rejectsCrypto(() => subtle.verify({name:'ECDSA',hash:'SHA-256'},b.publicKey,new Uint8Array(64),new Uint8Array()),
    'InvalidAccessError','ECDH point does not grant signature verification authority');
  for (const alg of ['ECDH-ES','ES256','unregistered-JWK-alg']) {
    const jwk = dhJwk(dhA,true); jwk.alg = alg; jwk.use = 'enc';
    const base = await subtle.importKey('jwk',jwk,dhAlgorithm,false,['deriveBits']);
    check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},base,256)) === dhSecret,
      'ECDH JWK alg is not a signature algorithm constraint');
  }
  for (const use of ['sig','enc','unregistered-use']) {
    const jwk = dhJwk(dhB,false); jwk.use = use;
    const peer = await subtle.importKey('jwk',jwk,dhAlgorithm,false,[]);
    check(hex(await subtle.deriveBits({name:'ECDH',public:peer},a.privateKey,8)) === 'd6',
      'an unused public JWK does not require a use value');
  }
  for (const changes of [{use:'sig'},{ext:false},{key_ops:['sign']},{d:dhBase64url(unhex(dhB.d))}]) {
    await rejectsCrypto(() => subtle.importKey('jwk',Object.assign(dhJwk(dhA,true),changes),dhAlgorithm,true,['deriveBits']),
      'DataError','private JWK validates material and requested authority');
  }
  const hidden = (await dhKeys(dhA,false,['deriveBits'])).privateKey;
  hidden.algorithm.name = 'ECDSA'; hidden.algorithm.namedCurve = 'P-384'; hidden.usages.push('deriveKey');
  Object.defineProperties(hidden,{extractable:{value:true},type:{value:'public'}});
  await rejectsCrypto(() => subtle.exportKey('jwk',hidden),'InvalidAccessError','guest properties cannot release native material');
  await rejectsCrypto(() => subtle.deriveKey({name:'ECDH',public:b.publicKey},hidden,{name:'AES-GCM',length:128},false,['encrypt']),
    'InvalidAccessError','guest usages cannot grant a distinct derivation operation');
  const poison = () => {throw new Error('guest key metadata was consulted');};
  Object.defineProperties(a.privateKey,{algorithm:{get:poison},usages:{get:poison},type:{get:poison},extractable:{get:poison}});
  Object.defineProperties(b.publicKey,{algorithm:{get:poison},usages:{get:poison},type:{get:poison},extractable:{get:poison}});
  check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},a.privateKey,256)) === dhSecret,
    'both native key slots ignore guest metadata getters');
  console.log('ECDH authenticates independent key roles usages algorithms and immutable native authority');
})();
"#;

#[test]
fn ecdh_policy_separates_signing_and_derivation_and_rejects_metadata_forgery() {
    public_case_with_authority(
        &format!("{ECDH_HELPERS}\n{ECDH_POLICY}"),
        &[
            "ECDH authenticates independent key roles usages algorithms and immutable native authority",
        ],
        true,
    );
}

const ECDH_LIFECYCLE: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await dhKeys(dhA), b = await dhKeys(dhB);
  const cloned = structuredClone({base:a.privateKey,alias:a.privateKey,peer:b.publicKey});
  check(cloned.base === cloned.alias && cloned.base !== a.privateKey && cloned.peer !== b.publicKey,
    'structured clone preserves aliases with distinct native keys');
  check(hex(await subtle.deriveBits({name:'ECDH',public:cloned.peer},cloned.base,256)) === dhSecret,
    'cloned native key material and algorithm remain functional');
  check(hex(await subtle.exportKey('raw',cloned.peer)) === dhRaw(dhB),'raw public export');
  check(hex(await subtle.exportKey('spki',cloned.peer)) === dhSpki(dhB),'SPKI public export');
  for (const key of [cloned.base,cloned.peer]) {
    const jwk = await subtle.exportKey('jwk',key);
    check(jwk.kty === 'EC' && jwk.crv === 'P-256' && jwk.alg === undefined && jwk.ext === true,
      'ECDH JWK does not invent an ES256 signature algorithm');
    check(jwk.key_ops.length === (key.type === 'private' ? 2 : 0),'JWK exports the native per-role usages');
  }
  for (const name of ['AES-GCM','AES-KW']) {
    const wrapper = await subtle.importKey('raw',unhex('000102030405060708090a0b0c0d0e0f'),name,false,['wrapKey','unwrapKey']);
    const params = name === 'AES-GCM' ? {name,iv:new Uint8Array(12)} : {name};
    const entries = name === 'AES-GCM' ?
      [['raw',b.publicKey],['spki',b.publicKey],['pkcs8',a.privateKey],['jwk',b.publicKey],['jwk',a.privateKey]] :
      [['jwk',b.publicKey],['jwk',a.privateKey]];
    for (const [format,key] of entries) {
      const isPrivate = key.type === 'private', usages = isPrivate ? ['deriveBits'] : [];
      const wrapped = await subtle.wrapKey(format,key,wrapper,params);
      const restored = await subtle.unwrapKey(format,wrapped,wrapper,params,dhAlgorithm,false,usages);
      const base = isPrivate ? restored : a.privateKey, peer = isPrivate ? b.publicKey : restored;
      check(hex(await subtle.deriveBits({name:'ECDH',public:peer},base,256)) === dhSecret,
        'unwrapped key retains its ECDH role and usable material');
      await rejectsCrypto(() => subtle.exportKey('jwk',restored),'InvalidAccessError','unwrap preserves requested extractability');
    }
    const savedStringify = JSON.stringify, savedParse = JSON.parse;
    const poison = () => {throw new Error('private ECDH JWK reached guest serialization hooks');};
    let restored;
    JSON.stringify = poison; JSON.parse = poison; Object.prototype.toJSON = poison;
    try {
      const wrapped = await subtle.wrapKey('jwk',a.privateKey,wrapper,params);
      restored = await subtle.unwrapKey('jwk',wrapped,wrapper,params,dhAlgorithm,false,['deriveBits']);
    } finally {
      JSON.stringify = savedStringify; JSON.parse = savedParse; delete Object.prototype.toJSON;
    }
    check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},restored,256)) === dhSecret,
      'wrapped private scalar never reaches guest JSON hooks');
  }
  console.log('ECDH formats clones and authenticated wrapping preserve usable private material and policy');
})();
"#;

#[test]
fn ecdh_formats_clones_and_wrapping_preserve_key_roles_and_opaque_material() {
    ecdh_public_case(
        ECDH_LIFECYCLE,
        &[
            "ECDH formats clones and authenticated wrapping preserve usable private material and policy",
        ],
    );
}

const ECDH_SNAPSHOTS: &str = r#"
(async function () {
  const subtle = crypto.subtle, a = await dhKeys(dhA), b = await dhKeys(dhB), trace = [];
  let peer = b.publicKey;
  const source = {get name(){trace.push('source:name');return 'ECDH';},
    get public(){trace.push('source:public');return peer;},
    get hash(){throw new Error('unregistered ECDH hash getter');},
    get namedCurve(){throw new Error('unregistered ECDH derive curve getter');}};
  const target = {get name(){trace.push('target:name');peer = a.publicKey;return 'AES-GCM';},
    get length(){trace.push('target:length');return 128;}};
  const key = await subtle.deriveKey(source,a.privateKey,target,true,['encrypt']);
  check(trace.join(',') === 'source:name,source:public,target:name,target:name,target:length',
    'peer snapshot precedes both target normalizations');
  check(hex(await subtle.exportKey('raw',key)) === dhSecret.slice(0,32),'target getters cannot replace captured peer');
  let targetReads = 0;
  const unread = {get name(){targetReads++;throw new Error('target should not be observed');}};
  await rejectsCrypto(() => subtle.deriveKey({name:'ECDH',public:{}},a.privateKey,unread,true,['encrypt']),
    'TypeError','peer brand conversion precedes target normalization');
  check(targetReads === 0,'invalid peer prevents target getters');
  const bytes = new Uint8Array(69); bytes.set(unhex(dhRaw(dhB)),2);
  const pending = subtle.importKey('raw',new DataView(bytes.buffer,2,65),
    {name:'ECDH',namedCurve:{toString(){return 'P-256';}},get public(){throw new Error('unregistered import peer');}},false,[]);
  bytes.fill(0);
  const imported = await pending;
  check(hex(await subtle.deriveBits({name:'ECDH',public:imported},a.privateKey,256)) === dhSecret,
    'import snapshots the selected BufferSource range before returning');
  const jwk = dhJwk(dhA,true), importedJwk = subtle.importKey('jwk',jwk,dhAlgorithm,false,['deriveBits']);
  jwk.d = 'bad'; jwk.x = 'bad'; jwk.key_ops.length = 0;
  check(hex(await subtle.deriveBits({name:'ECDH',public:b.publicKey},await importedJwk,256)) === dhSecret,
    'JWK scalar and usage snapshots are independent of later mutation');
  const params = {name:'ECDH',public:b.publicKey}, deriving = subtle.deriveBits(params,a.privateKey,256);
  params.public = a.publicKey;
  check(hex(await deriving) === dhSecret,'pending completion retains the peer used at invocation');
  const marker = {identity:'ECDH peer conversion'};
  await subtle.deriveBits({name:'ECDH',get public(){throw marker;}},a.privateKey,8).then(
    () => {throw new Error('throwing peer getter fulfilled');},
    error => check(error === marker,'peer getter rejection preserves identity')
  );
  const algMarker = {identity:'ECDH JWK algorithm conversion'}, converted = dhJwk(dhA,true);
  converted.alg = {toString(){throw algMarker;}};
  await subtle.importKey('jwk',converted,dhAlgorithm,false,['deriveBits']).then(
    () => {throw new Error('throwing alg conversion fulfilled');},
    error => check(error === algMarker,'ignored JWK alg still undergoes dictionary conversion')
  );
  console.log('ECDH captures peer identity before target getters and preserves input snapshots and thrown values');
})();
"#;

#[test]
fn ecdh_normalization_captures_peer_before_target_getters_and_preserves_rejections() {
    ecdh_public_case(
        ECDH_SNAPSHOTS,
        &[
            "ECDH captures peer identity before target getters and preserves input snapshots and thrown values",
        ],
    );
}

const GENERATED_ECDH_MATERIAL: &str = r#"
async function generatedEcdhMaterial() {
  const peer = await dhKeys(dhB,false), message = new TextEncoder().encode('generated exchange');
  const cipher = {name:'AES-GCM',iv:new Uint8Array(12)};
  for (const extractable of [true,false]) {
    const pair = await crypto.subtle.generateKey(dhAlgorithm,extractable,['deriveBits','deriveKey','deriveBits']);
    check(pair.privateKey instanceof CryptoKey && pair.publicKey instanceof CryptoKey &&
      pair.privateKey !== pair.publicKey,'generated native key pair has independent roles');
    check(pair.privateKey.type === 'private' && pair.publicKey.type === 'public' &&
      pair.privateKey.algorithm.name === 'ECDH' && pair.publicKey.algorithm.namedCurve === 'P-256',
      'generated algorithm and curve metadata');
    check(pair.privateKey.extractable === extractable && pair.publicKey.extractable === true &&
      pair.privateKey.usages.length === 2 && pair.privateKey.usages.includes('deriveBits') &&
      pair.privateKey.usages.includes('deriveKey') && pair.publicKey.usages.length === 0,
      'generated private authority and independent public extractability');
    const raw = await crypto.subtle.exportKey('raw',structuredClone(pair.publicKey));
    check(raw.byteLength === 65 && new Uint8Array(raw)[0] === 4,'generated public point is uncompressed');
    const publicKey = await crypto.subtle.importKey('raw',raw,dhAlgorithm,false,[]);
    const fromA = {name:'ECDH',public:peer.publicKey}, fromB = {name:'ECDH',public:publicKey};
    const agreement = await crypto.subtle.deriveBits(fromA,structuredClone(pair.privateKey),256);
    check(hex(agreement) === hex(await crypto.subtle.deriveBits(fromB,peer.privateKey,256)),
      'generated scalar and point agree with an independent peer');
    const encryptor = await crypto.subtle.deriveKey(fromA,pair.privateKey,{name:'AES-GCM',length:256},false,['encrypt']);
    const decryptor = await crypto.subtle.deriveKey(fromB,peer.privateKey,{name:'AES-GCM',length:256},false,['decrypt']);
    check(hex(await crypto.subtle.decrypt(cipher,decryptor,await crypto.subtle.encrypt(cipher,encryptor,message))) === hex(message),
      'generated exchange derives operational cross-peer AES keys');
    if (extractable) {
      const encoded = await crypto.subtle.exportKey('pkcs8',pair.privateKey);
      const restored = await crypto.subtle.importKey('pkcs8',encoded,dhAlgorithm,false,['deriveBits']);
      check(hex(await crypto.subtle.deriveBits(fromA,restored,256)) === hex(agreement),
        'generated private PKCS8 roundtrip preserves the agreed secret');
    } else {
      await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',pair.privateKey),'InvalidAccessError',
        'generated private nonextractability survives functional derivation');
    }
  }
  return 'ECDH generated';
}
"#;

#[test]
fn ecdh_generation_rejection_sampling_and_key_agreement_replay_without_live_entropy() {
    let module = lower(&format!(
        "{ECDH_HELPERS}\n{GENERATED_ECDH_MATERIAL}\ngeneratedEcdhMaterial();"
    ));
    let material = vec![
        vec![0; 32],
        hex::decode("c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433").unwrap(),
        hex::decode("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53").unwrap(),
    ];
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core = InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdh-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core
            .execute(&module)
            .expect("ECDH generation and agreement complete");
        assert_fulfilled_crypto_result(&core, &result.value, "ECDH generated");
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), 3);
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead { byte_len: 32 },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed = InterpreterCore::new(config(v8_profile, true), "web-crypto-ecdh-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed
            .execute(&module)
            .expect("ECDH generation and agreement replay");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, "ECDH generated");
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn ecdh_generation_authority_and_entropy_cancellation_cannot_be_caught_by_guest_code() {
    let module = lower(
        "try {
          crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'},true,['deriveBits'])
            .catch(() => console.log('promise caught'));
        } catch (error) { console.log('caught'); }
        console.log('continued');",
    );
    for v8_profile in [false, true] {
        for cancel in [false, true] {
            let token = CancellationToken::new();
            let mut settings = config(v8_profile, cancel);
            settings.checkpoint_density = 1;
            settings.cancellation_token = Some(token.clone());
            let mut provider = if cancel {
                ScriptedRandomHostIo::bytes([vec![0x55; 32]])
            } else {
                ScriptedRandomHostIo::never()
            };
            if cancel {
                provider.cancel_on_read = Some(token);
            }
            let provider = Arc::new(provider);
            let recorder = recording();
            let mut core = InterpreterCore::new(settings, "web-crypto-ecdh-host-fatal");
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("ECDH host failure must not become a guest rejection");
            if cancel {
                assert!(matches!(error, InterpreterError::Cancelled), "{error}");
            } else {
                assert!(
                    matches!(error, InterpreterError::CapabilityDenied { .. }),
                    "{error}"
                );
            }
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), usize::from(cancel));
            assert_eq!(
                recorder.finish_execution().unwrap().len(),
                usize::from(cancel)
            );
            assert_accounting(&core);
        }
    }
}

#[test]
fn ecdh_base_peer_empty_output_derived_keys_and_rejections_keep_secret_provenance() {
    for (secret, operation) in [
        (
            "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433",
            "const jwk = dhJwk(dhA,true); jwk.d = dhBase64url(unhex(secret));
             const base = await crypto.subtle.importKey('jwk',jwk,dhAlgorithm,false,['deriveBits']);
             const peer = (await dhKeys(dhB,false)).publicKey;
             console.log(hex(await crypto.subtle.deriveBits({name:'ECDH',public:peer},base,256)));",
        ),
        (
            "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
            "const base = (await dhKeys(dhA,false)).privateKey;
             const peer = await crypto.subtle.importKey('raw',unhex(secret),dhAlgorithm,false,[]);
             console.log((await crypto.subtle.deriveBits({name:'ECDH',public:peer},base,0)).byteLength);",
        ),
        (
            "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433",
            "const jwk = dhJwk(dhA,true); jwk.d = dhBase64url(unhex(secret));
             const base = await crypto.subtle.importKey('jwk',jwk,dhAlgorithm,false,['deriveKey']);
             const peer = (await dhKeys(dhB,false)).publicKey;
             const key = await crypto.subtle.deriveKey({name:'ECDH',public:peer},base,{name:'AES-GCM',length:128},true,['encrypt']);
             console.log(hex(await crypto.subtle.exportKey('raw',key)));",
        ),
        (
            "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac23f046ada30f8353e74f33039872ab",
            "const base = (await dhKeys(dhA,false)).privateKey;
             const peer = await crypto.subtle.importKey('raw',unhex(secret),dhAlgorithm,false,[]);
             await crypto.subtle.deriveBits({name:'ECDH',public:peer},base,257).catch(error => console.log(error.name));",
        ),
    ] {
        let module = lower_with_secret_key_input(&format!(
            "{ECDH_HELPERS}\nconst secret = '__web_crypto_key_secret__'; (async function () {{ {operation} }})();"
        ));
        for v8_profile in [false, true] {
            let provider = Arc::new(ScriptedRandomHostIo::never());
            let recorder = recording();
            let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-ecdh-secret");
            core.seed_register(255, Value::str(secret)).unwrap();
            core.set_register_label(255, Label::Secret).unwrap();
            core.set_gc_stress_interval(Some(7));
            core.set_host_io(provider.clone(), Some(recorder.clone()));
            let error = core
                .execute(&module)
                .expect_err("ECDH outputs and validation errors cannot declassify either key");
            assert!(
                matches!(&error, InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"),
                "{error}"
            );
            assert!(core.console_output().is_empty());
            assert_eq!(provider.calls.load(Ordering::Acquire), 0);
            assert!(recorder.finish_execution().unwrap().is_empty());
            assert_accounting(&core);
        }
    }
}

#[test]
fn ecdh_supported_curve_and_private_export_boundaries_are_explicit() {
    public_case_with_authority(
        &format!(
            "{ECDH_HELPERS}\n{}",
            r#"(async function () {
          for (const namedCurve of ['P-384','P-521','secp256k1']) {
            await rejectsCrypto(() => crypto.subtle.generateKey({name:'ECDH',namedCurve},true,['deriveBits']),
              'NotSupportedError','unimplemented ECDH curve rejects before entropy');
          }
          const keys = await dhKeys(dhA);
          for (const format of ['raw','spki']) {
            await rejectsCrypto(() => crypto.subtle.exportKey(format,keys.privateKey),
              'InvalidAccessError','private scalar cannot be exported in a public-only format');
          }
          await rejectsCrypto(() => crypto.subtle.exportKey('pkcs8',keys.publicKey),
            'InvalidAccessError','public ECDH point has no private encoding');
          console.log('ECDH supported curve and native export formats are explicit');
        })();"#
        ),
        &["ECDH supported curve and native export formats are explicit"],
        true,
    );
}

// NIST SP 800-38A F.2 and F.5 supply the first four CBC/CTR blocks.
// WebCrypto's extra CBC PKCS#7 block and boundary vectors were checked
// independently with Node's WebCrypto implementation.
// https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38a.pdf
const AES_CBC_VECTORS: &str = r#"
(async function () {
  const plaintext = unhex('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710');
  const parameters = {name: 'aEs-CbC', iv: unhex('000102030405060708090a0b0c0d0e0f')};
  for (const [raw, expected] of [
    ['2b7e151628aed2a6abf7158809cf4f3c', '7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a78cb82807230e1321d3fae00d18cc2012'],
    ['8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b', '4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd612ccd79224b350935d45dd6a98f8176'],
    ['603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4', 'f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b3f461796d6b0d6b2e0c2a72b4d80e644']
  ]) {
    const key = await crypto.subtle.importKey('raw', unhex(raw), 'AES-CBC', false, ['encrypt', 'decrypt']);
    const framed = new Uint8Array(plaintext.length + 4).fill(255); framed.set(plaintext, 2);
    const encrypted = await crypto.subtle.encrypt(parameters, key, new DataView(framed.buffer, 2, plaintext.length));
    check(encrypted instanceof ArrayBuffer && hex(encrypted) === expected, 'CBC NIST blocks and mandatory full padding block');
    const ciphertext = new Uint8Array(encrypted.byteLength + 4).fill(255); ciphertext.set(new Uint8Array(encrypted), 2);
    check(hex(await crypto.subtle.decrypt(parameters, key, ciphertext.subarray(2, 2 + encrypted.byteLength))) === hex(plaintext),
      'CBC decrypt observes the exact view and removes only PKCS#7 padding');
    check(framed[0] === 255 && ciphertext[0] === 255, 'CBC leaves caller backing stores unchanged');
  }
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CBC', false, ['encrypt', 'decrypt']);
  for (const [length, expected] of [
    [0, '0143db63ee66b0cdff9f69917680151e'],
    [1, '7adc99b29e82b1b2b0a65a38bc578a01'],
    [15, '58e2fccefa7e3061367f1d57a4e7455a'],
    [16, '66e94bd4ef8a2c3b884cfa59ca342b2e9434dec2d00fdac765f00c0c11628cd1'],
    [17, '66e94bd4ef8a2c3b884cfa59ca342b2e0d93634682f3d0b6bdbc4fffa11b2b83'],
    [31, '66e94bd4ef8a2c3b884cfa59ca342b2e5cf1917625b1165fd0a955f5767cbea0'],
    [32, '66e94bd4ef8a2c3b884cfa59ca342b2ef795bd4a52e29ed713d313fa20e98dbc5c047616756fdc1c32e0df6e8c59bb2a']
  ]) {
    const params = {name: 'AES-CBC', iv: new Uint8Array(16)};
    check(hex(await crypto.subtle.encrypt(params, key, new Uint8Array(length))) === expected, 'CBC PKCS#7 boundary vector');
    check(hex(await crypto.subtle.decrypt(params, key, unhex(expected))) === '00'.repeat(length), 'CBC boundary plaintext');
  }
  console.log('AES-CBC matches NIST blocks and independent PKCS7 boundary vectors');
})();
"#;

#[test]
fn aes_cbc_vectors_cover_all_key_widths_exact_views_and_pkcs7_boundaries() {
    public_case(
        AES_CBC_VECTORS,
        &["AES-CBC matches NIST blocks and independent PKCS7 boundary vectors"],
    );
}

const AES_CTR_VECTORS: &str = r#"
(async function () {
  const plaintext = unhex('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710');
  const counter = new Uint8Array(20).fill(255); counter.set(unhex('f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff'), 2);
  const parameters = {name: 'aes-ctr', counter: new DataView(counter.buffer, 2, 16), length: 128};
  for (const [raw, expected] of [
    ['2b7e151628aed2a6abf7158809cf4f3c', '874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff5ae4df3edbd5d35e5b4f09020db03eab1e031dda2fbe03d1792170a0f3009cee'],
    ['8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b', '1abc932417521ca24f2b0459fe7e6e0b090339ec0aa6faefd5ccc2c6f4ce8e941e36b26bd1ebc670d1bd1d665620abf74f78a7f6d29809585a97daec58c6b050'],
    ['603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4', '601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6']
  ]) {
    const key = await crypto.subtle.importKey('raw', unhex(raw), 'AES-CTR', false, ['encrypt', 'decrypt']);
    for (const length of [0, 1, 15, 16, 17, 63, 64]) {
      const framed = new Uint8Array(length + 2).fill(255); framed.set(plaintext.subarray(0, length), 1);
      const encrypted = await crypto.subtle.encrypt(parameters, key, new DataView(framed.buffer, 1, length));
      check(encrypted instanceof ArrayBuffer && encrypted.byteLength === length && hex(encrypted) === expected.slice(0, length * 2),
        'CTR NIST prefix preserves exact byte length without padding');
      check(hex(await crypto.subtle.decrypt(parameters, key, encrypted)) === hex(plaintext.subarray(0, length)), 'CTR plaintext prefix');
    }
  }
  check(hex(counter.subarray(2, 18)) === 'f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', 'CTR never mutates its initial counter');
  console.log('AES-CTR matches NIST vectors for all key widths and partial blocks');
})();
"#;

#[test]
fn aes_ctr_vectors_cover_all_key_widths_empty_and_partial_blocks() {
    public_case(
        AES_CTR_VECTORS,
        &["AES-CTR matches NIST vectors for all key widths and partial blocks"],
    );
}

const AES_CTR_COUNTERS: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CTR', false, ['encrypt', 'decrypt']);
  for (const [length, counter, expected] of [
    [1, '00112233445566778899aabbccddffff', 'b67b92ba577cb7e33950b96912fde5c6709f262a4397372cdbec43ab88853353'],
    [7, '00112233445566778899aabbccddffff', 'b67b92ba577cb7e33950b96912fde5c6d8d6a7bd43ca11281e08dc1d551a20e72596284c956e54ea1bee1fbed6a7cc72'],
    [9, '00112233445566778899aabbccddffff', 'b67b92ba577cb7e33950b96912fde5c65612bbfa920223145b02343ae0a3fce25fe91b59f3dee869c2ab88d398762b02'],
    [128, 'ffffffffffffffffffffffffffffffff', '3f5b8cc9ea855a0afa7347d23e8d664e66e94bd4ef8a2c3b884cfa59ca342b2e58e2fccefa7e3061367f1d57a4e7455a']
  ]) {
    const parameters = {name: 'AES-CTR', counter: unhex(counter), length};
    check(hex(await crypto.subtle.encrypt(parameters, key, new Uint8Array(expected.length / 2))) === expected,
      'CTR rolls over only the rightmost counter bits, preserving the nonce');
    check(hex(await crypto.subtle.decrypt(parameters, key, unhex(expected))) === '00'.repeat(expected.length / 2), 'CTR rollover decrypt');
  }
  for (const length of [1, 7, 9]) {
    const limit = 16 * (2 ** length), parameters = {name: 'AES-CTR', counter: new Uint8Array(16).fill(255), length};
    for (const method of ['encrypt', 'decrypt']) {
      check((await crypto.subtle[method](parameters, key, new Uint8Array(limit))).byteLength === limit,
        'CTR may use every unique counter exactly once, including after rollover');
      await rejectsCrypto(() => crypto.subtle[method](parameters, key, new Uint8Array(limit + 1)), 'OperationError',
        'CTR rejects the first partial block that would repeat a counter');
    }
  }
  console.log('AES-CTR preserves nonce bits across rollover and rejects counter reuse');
})();
"#;

#[test]
fn aes_ctr_non_byte_counter_rollover_and_exact_block_limits_match_webcrypto() {
    public_case(
        AES_CTR_COUNTERS,
        &["AES-CTR preserves nonce bits across rollover and rejects counter reuse"],
    );
}

const AES_CBC_PADDING: &str = r#"
(async function () {
  const key = await crypto.subtle.importKey('raw', new Uint8Array(16), 'AES-CBC', false, ['decrypt']);
  const ciphertext = unhex('0143db63ee66b0cdff9f69917680151e');
  // The decrypted block is sixteen 0x10 bytes. IV changes give exact bad
  // padding cases without relying on probabilistic ciphertext corruption.
  for (let index = 0; index < 16; index++) {
    const iv = new Uint8Array(16); iv[index] = 1;
    await rejectsCrypto(() => crypto.subtle.decrypt({name: 'AES-CBC', iv}, key, ciphertext), 'OperationError',
      index === 15 ? 'padding length 17' : 'every claimed padding byte must match');
  }
  const zeroPadding = new Uint8Array(16); zeroPadding[15] = 16;
  await rejectsCrypto(() => crypto.subtle.decrypt({name: 'AES-CBC', iv: zeroPadding}, key, ciphertext), 'OperationError', 'padding length zero');
  for (const length of [0, 1, 15, 17, 31])
    await rejectsCrypto(() => crypto.subtle.decrypt({name: 'AES-CBC', iv: new Uint8Array(16)}, key, new Uint8Array(length)),
      'OperationError', 'CBC ciphertext must contain complete nonempty blocks');
  check((await crypto.subtle.decrypt({name: 'AES-CBC', iv: new Uint8Array(16)}, key, ciphertext)).byteLength === 0,
    'failed padding never corrupts the key or ciphertext');
  check(hex(ciphertext) === '0143db63ee66b0cdff9f69917680151e', 'CBC rejection leaves caller ciphertext unchanged');
  console.log('AES-CBC checks every PKCS7 padding byte and rejects malformed blocks');
})();
"#;

#[test]
fn aes_cbc_rejects_zero_excessive_and_mismatched_padding_without_plaintext() {
    public_case(
        AES_CBC_PADDING,
        &["AES-CBC checks every PKCS7 padding byte and rejects malformed blocks"],
    );
}

const AES_BLOCK_MODE_KEYS: &str = r#"
(async function () {
  for (const name of ['AES-CBC', 'AES-CTR']) {
    const parameters = name === 'AES-CBC' ? {name, iv: new Uint8Array(16)} : {name, counter: new Uint8Array(16), length: 128};
    for (const bits of [128, 192, 256]) {
      const backing = new Uint8Array(bits / 8 + 4).fill(255); backing.fill(0, 2, 2 + bits / 8);
      const pending = crypto.subtle.importKey('raw', new DataView(backing.buffer, 2, bits / 8), {
        name: name.toLowerCase(), get length() { throw new Error('import length is inferred from material'); }
      }, true, ['unwrapKey', 'wrapKey', 'decrypt', 'encrypt', 'encrypt']);
      backing.fill(255);
      const key = await pending, expected = '00'.repeat(bits / 8);
      check(key.algorithm.name === name && key.algorithm.length === bits && key.type === 'secret' && key.extractable &&
        key.usages.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey', 'CBC and CTR expose canonical native key metadata');
      check(hex(await crypto.subtle.exportKey('raw', key)) === expected, 'mode key snapshots exact raw view');
      const jwk = await crypto.subtle.exportKey('jwk', key);
      check(jwk.alg === 'A' + bits + name.slice(4) && jwk.kty === 'oct' && jwk.ext === true &&
        jwk.key_ops.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey', 'mode-specific JWK algorithm identifier');
      jwk.use = 'enc';
      const imported = crypto.subtle.importKey('jwk', jwk, name, true, ['decrypt', 'encrypt']);
      jwk.k = 'AA'; jwk.key_ops.length = 0;
      check(hex(await crypto.subtle.exportKey('raw', await imported)) === expected, 'mode JWK import captures material and restrictions');
      key.algorithm.name = 'AES-GCM'; key.algorithm.length = 8; key.usages.length = 0;
      const poison = () => { throw new Error('cipher consulted guest key properties'); };
      Object.defineProperties(key, {algorithm: {get: poison}, usages: {get: poison}, type: {get: poison}, extractable: {get: poison}});
      const copies = structuredClone([key, key]), copy = copies[0];
      check(copy !== key && copies[1] === copy && copy.algorithm.name === name && copy.algorithm.length === bits &&
        copy.usages.join(',') === 'encrypt,decrypt,wrapKey,unwrapKey', 'mode clone preserves actual native key slots and aliases');
      const bytes = new Uint8Array([1, 2, 3, 0, 255]);
      const encrypted = await crypto.subtle.encrypt(parameters, key, bytes);
      check(hex(await crypto.subtle.decrypt(parameters, copy, encrypted)) === hex(bytes), 'poisoned metadata cannot corrupt native ciphers');
      check((await crypto.subtle.exportKey('jwk', key)).alg === 'A' + bits + name.slice(4), 'export ignores poisoned key metadata');
    }
    const hidden = await crypto.subtle.importKey('raw', new Uint8Array(16), name, false, ['encrypt']);
    hidden.usages.push('decrypt'); hidden.algorithm.name = name === 'AES-CBC' ? 'AES-CTR' : 'AES-CBC';
    Object.defineProperty(hidden, 'extractable', {value: true});
    for (const key of [hidden, structuredClone(hidden)]) {
      const encrypted = await crypto.subtle.encrypt(parameters, key, new Uint8Array([1]));
      await rejectsCrypto(() => crypto.subtle.decrypt(parameters, key, encrypted), 'InvalidAccessError', 'metadata cannot grant decrypt');
      for (const format of ['raw', 'jwk'])
        await rejectsCrypto(() => crypto.subtle.exportKey(format, key), 'InvalidAccessError', 'mode key remains nonextractable');
      const other = name === 'AES-CBC' ? {name: 'AES-CTR', counter: new Uint8Array(16), length: 128} : {name: 'AES-CBC', iv: new Uint8Array(16)};
      await rejectsCrypto(() => crypto.subtle.encrypt(other, key, new Uint8Array()), 'InvalidAccessError', 'public algorithm metadata cannot rebrand a key');
    }
  }
  console.log('CBC and CTR raw JWK and cloned keys preserve immutable native policy');
})();
"#;

#[test]
fn aes_cbc_ctr_key_formats_clones_and_metadata_forgery_preserve_native_policy() {
    public_case(
        AES_BLOCK_MODE_KEYS,
        &["CBC and CTR raw JWK and cloned keys preserve immutable native policy"],
    );
}

const AES_BLOCK_MODE_ERRORS: &str = r#"
(async function () {
  for (const name of ['AES-CBC', 'AES-CTR']) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(16), name, true, ['encrypt', 'decrypt']);
    const parameters = name === 'AES-CBC' ? {name, iv: new Uint8Array(16)} : {name, counter: new Uint8Array(16), length: 128};
    const member = name === 'AES-CBC' ? 'iv' : 'counter';
    for (const length of [0, 15, 17, 23, 25, 31, 33])
      await rejectsCrypto(() => crypto.subtle.importKey('raw', new Uint8Array(length), name, true, ['encrypt']), 'DataError', 'mode raw key size');
    for (const length of [0, 64, 129, 65535])
      await rejectsCrypto(() => crypto.subtle.generateKey({name, length}, true, ['encrypt']), 'OperationError', 'mode generated key size');
    for (const usages of [[], ['sign'], ['decrypt', 'verify']]) {
      await rejectsCrypto(() => crypto.subtle.importKey('raw', new Uint8Array(16), name, true, usages), 'SyntaxError', 'mode import usages');
      await rejectsCrypto(() => crypto.subtle.generateKey({name, length: 128}, true, usages), 'SyntaxError', 'mode generated usages');
    }
    const jwk = await crypto.subtle.exportKey('jwk', key);
    for (const change of [{alg: 'A256' + name.slice(4)}, {alg: 'A128GCM'}, {use: 'sig'}, {ext: false}, {key_ops: ['decrypt']}, {key_ops: ['encrypt', 'encrypt']}])
      await rejectsCrypto(() => crypto.subtle.importKey('jwk', {...jwk, ...change}, name, true, ['encrypt']), 'DataError', 'mode JWK restrictions');
    for (const method of ['encrypt', 'decrypt']) {
      for (const length of [0, 15, 17, 32])
        await rejectsCrypto(() => crypto.subtle[method]({...parameters, [member]: new Uint8Array(length)}, key, new Uint8Array()),
          'OperationError', 'CBC IV and CTR counter require exactly one AES block');
      for (const value of [undefined, {}, new SharedArrayBuffer(16), new Uint8Array(new SharedArrayBuffer(16))])
        await rejectsCrypto(() => crypto.subtle[method]({...parameters, [member]: value}, key, new Uint8Array()), 'TypeError', 'nonshared BufferSource parameter');
      for (const fake of [{}, Object.create(CryptoKey.prototype), new Proxy(key, {})])
        await rejectsCrypto(() => crypto.subtle[method](parameters, fake, new Uint8Array()), 'TypeError', 'mode key brand');
      let names = 0;
      const observed = {...parameters, get name() { names++; return name; }};
      await rejectsCrypto(() => crypto.subtle[method](observed, {}, new Uint8Array()), 'TypeError', 'key conversion precedes algorithm getters');
      await rejectsCrypto(() => crypto.subtle[method](observed, key, {}), 'TypeError', 'data conversion precedes algorithm getters');
      check(names === 0, 'IDL conversion does not inspect an algorithm after an invalid argument');
      if (name === 'AES-CTR') {
        for (const length of [0, 129, 255])
          await rejectsCrypto(() => crypto.subtle[method]({...parameters, length}, key, new Uint8Array()), 'OperationError', 'CTR counter bit count');
        for (const length of [undefined, -1, NaN, Infinity, 256])
          await rejectsCrypto(() => crypto.subtle[method]({...parameters, length}, key, new Uint8Array()), 'TypeError', 'CTR EnforceRange octet');
        check((await crypto.subtle[method]({...parameters, length: 128.9}, key, new Uint8Array())).byteLength === 0,
          'CTR counter length truncates before its semantic range check');
      }
    }
  }
  console.log('CBC and CTR reject invalid parameters key material and authority before entropy');
})();
"#;

#[test]
fn aes_cbc_ctr_validation_preserves_promise_errors_and_requests_no_entropy() {
    public_case_with_authority(
        AES_BLOCK_MODE_ERRORS,
        &["CBC and CTR reject invalid parameters key material and authority before entropy"],
        true,
    );
}

const AES_BLOCK_MODE_SNAPSHOTS: &str = r#"
(async function () {
  for (const name of ['AES-CBC', 'AES-CTR']) {
    const key = await crypto.subtle.importKey('raw', new Uint8Array(16), name, false, ['encrypt', 'decrypt']);
    const trace = [], parameterBytes = new Uint8Array(20), data = new Uint8Array(5);
    const parameters = {get name() { trace.push('name'); return name; }};
    const mutate = () => { parameterBytes.fill(1); data.set([4, 5, 6], 1); };
    if (name === 'AES-CBC') {
      Object.defineProperty(parameters, 'iv', {get() { trace.push('iv'); mutate(); return new DataView(parameterBytes.buffer, 2, 16); }});
    } else {
      Object.defineProperty(parameters, 'counter', {get() { trace.push('counter'); return new DataView(parameterBytes.buffer, 2, 16); }});
      Object.defineProperty(parameters, 'length', {get() { trace.push('length'); return {valueOf() { trace.push('number'); mutate(); return 9; }}; }});
    }
    const ignored = () => { throw new Error('unregistered cipher parameter observed'); };
    Object.defineProperties(parameters, {additionalData: {get: ignored}, tagLength: {get: ignored}});
    const pending = Reflect.apply(crypto.subtle.encrypt, crypto.subtle, [parameters, key, new DataView(data.buffer, 1, 3)]);
    check(pending instanceof Promise && trace.join(',') === (name === 'AES-CBC' ? 'name,iv' : 'name,counter,length,number'),
      'registered dictionaries convert members in order before snapshotting');
    parameterBytes.fill(0); data.fill(0);
    const expectedParameters = name === 'AES-CBC' ? {name, iv: new Uint8Array(16).fill(1)} : {name, counter: new Uint8Array(16).fill(1), length: 9};
    const actual = await pending;
    check(hex(actual) === hex(await crypto.subtle.encrypt(expectedParameters, key, new Uint8Array([4, 5, 6]))),
      'caller mutation after return cannot alter the exact copied ranges');
    check(hex(await crypto.subtle.decrypt(expectedParameters, key, actual)) === '040506', 'snapshotted encryption decrypts');
    const marker = {mode: name}, member = name === 'AES-CBC' ? 'iv' : 'counter';
    const throwing = {name}; Object.defineProperty(throwing, member, {get() { throw marker; }});
    let caught = false;
    try { await crypto.subtle.encrypt(throwing, key, new Uint8Array()); } catch (error) { caught = error === marker; }
    check(caught, 'normalization rejects with the exact guest-thrown value');
    const backing = new ArrayBuffer(16), detached = new Uint8Array(backing);
    structuredClone(backing, {transfer: [backing]});
    await rejectsCrypto(() => crypto.subtle.encrypt({...expectedParameters, [member]: detached}, key, new Uint8Array()),
      'OperationError', 'detached typed-array parameter copies zero bytes and fails the block-size check');
  }
  console.log('CBC and CTR snapshot after observable conversions and retain thrown identity');
})();
"#;

#[test]
fn aes_cbc_ctr_getter_order_exact_views_and_detachment_match_webcrypto() {
    public_case(
        AES_BLOCK_MODE_SNAPSHOTS,
        &["CBC and CTR snapshot after observable conversions and retain thrown identity"],
    );
}

const AES_BLOCK_MODE_DERIVE_WRAP: &str = r#"
(async function () {
  const encoder = new TextEncoder();
  const pbkdf = await crypto.subtle.importKey('raw', encoder.encode('password'), 'PBKDF2', false, ['deriveKey']);
  const hkdf = await crypto.subtle.importKey('raw', new Uint8Array(22).fill(11), 'HKDF', false, ['deriveKey']);
  for (const name of ['AES-CBC', 'AES-CTR']) {
    const parameters = name === 'AES-CBC' ? {name, iv: new Uint8Array(16)} : {name, counter: new Uint8Array(16), length: 128};
    for (const [base, derivation, material] of [
      [pbkdf, {name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode('salt'), iterations: 1}, '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b'],
      [hkdf, {name: 'HKDF', hash: 'SHA-256', salt: unhex('000102030405060708090a0b0c'), info: unhex('f0f1f2f3f4f5f6f7f8f9')}, '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf']
    ]) {
      for (const bits of [128, 192, 256]) {
        const derived = await crypto.subtle.deriveKey(derivation, base, {name, length: bits}, true, ['encrypt', 'decrypt']);
        check(derived.algorithm.name === name && derived.algorithm.length === bits &&
          hex(await crypto.subtle.exportKey('raw', derived)) === material.slice(0, bits / 4), 'KDF derives actual CBC or CTR material');
        const source = new Uint8Array([1, 2, 3, 128, 255]);
        const encrypted = await crypto.subtle.encrypt(parameters, derived, source);
        check(hex(await crypto.subtle.decrypt(parameters, structuredClone(derived), encrypted)) === hex(source), 'derived mode key is functional');
        const wrapping = await crypto.subtle.importKey('raw', new Uint8Array(bits / 8), name, false, ['wrapKey', 'unwrapKey']);
        for (const format of ['raw', 'jwk']) {
          const wrapped = await crypto.subtle.wrapKey(format, derived, wrapping, parameters);
          const framed = new Uint8Array(wrapped.byteLength + 2).fill(255); framed.set(new Uint8Array(wrapped), 1);
          const unwrapped = await crypto.subtle.unwrapKey(format, new DataView(framed.buffer, 1, wrapped.byteLength),
            structuredClone(wrapping), parameters, name, true, ['encrypt', 'decrypt']);
          check(hex(await crypto.subtle.exportKey('raw', unwrapped)) === material.slice(0, bits / 4), 'mode wrapping and unwrapping preserve key bytes');
          check(hex(await crypto.subtle.decrypt(parameters, unwrapped, encrypted)) === hex(source), 'unwrapped mode key decrypts real ciphertext');
        }
        await rejectsCrypto(() => crypto.subtle.encrypt(parameters, wrapping, new Uint8Array()), 'InvalidAccessError', 'wrap usage does not grant encrypt');
        await rejectsCrypto(() => crypto.subtle.wrapKey('raw', derived, derived, parameters), 'InvalidAccessError', 'encrypt usage does not grant wrap');
      }
    }
    const wrapping = await crypto.subtle.importKey('raw', new Uint8Array(16), name, false, ['wrapKey', 'unwrapKey']);
    const odd = await crypto.subtle.importKey('raw', new Uint8Array([1, 2, 3]), {name: 'HMAC', hash: 'SHA-256'}, true, ['sign']);
    const wrapped = await crypto.subtle.wrapKey('raw', odd, wrapping, parameters);
    check(wrapped.byteLength === (name === 'AES-CBC' ? 16 : 3), 'CBC pads raw key payload and CTR preserves its length');
    const restored = await crypto.subtle.unwrapKey('raw', wrapped, wrapping, parameters, {name: 'HMAC', hash: 'SHA-256'}, true, ['sign']);
    check(hex(await crypto.subtle.exportKey('raw', restored)) === '010203', 'non-block-aligned raw key roundtrip');
    const hidden = await crypto.subtle.deriveKey({name: 'PBKDF2', hash: 'SHA-256', salt: encoder.encode('salt'), iterations: 1}, pbkdf,
      {name, length: 128}, false, ['encrypt']);
    Object.defineProperty(hidden, 'extractable', {value: true});
    await rejectsCrypto(() => crypto.subtle.wrapKey('raw', hidden, wrapping, parameters), 'InvalidAccessError', 'derived nonextractability cannot be forged');
  }
  console.log('CBC and CTR derived keys and private raw JWK wrapping complete functional roundtrips');
})();
"#;

#[test]
fn aes_cbc_ctr_derivation_and_wrapping_preserve_real_key_material_and_policy() {
    public_case(
        AES_BLOCK_MODE_DERIVE_WRAP,
        &["CBC and CTR derived keys and private raw JWK wrapping complete functional roundtrips"],
    );
}

const GENERATED_AES_BLOCK_MODE_MATERIAL: &str = r#"
async function generatedAesBlockModeMaterial() {
  const material = [];
  for (const name of ['AES-CBC', 'AES-CTR']) {
    const parameters = name === 'AES-CBC' ? {name, iv: new Uint8Array(16)} : {name, counter: new Uint8Array(16), length: 9};
    for (const length of [128, 192, 256]) {
      const key = await crypto.subtle.generateKey({name: name.toLowerCase(), length}, true, ['encrypt', 'decrypt', 'wrapKey', 'unwrapKey']);
      check(key.algorithm.name === name && key.algorithm.length === length && key.extractable && key.type === 'secret', 'generated mode key metadata');
      const raw = await crypto.subtle.exportKey('raw', key), jwk = await crypto.subtle.exportKey('jwk', key);
      check(raw.byteLength === length / 8 && jwk.alg === 'A' + length + name.slice(4), 'generated mode key exports');
      const encrypted = await crypto.subtle.encrypt(parameters, key, new Uint8Array([1, 2, 3]));
      check(hex(await crypto.subtle.decrypt(parameters, structuredClone(key), encrypted)) === '010203', 'private generated mode key roundtrip');
      const wrapped = await crypto.subtle.wrapKey('raw', key, key, parameters);
      const unwrapped = await crypto.subtle.unwrapKey('raw', wrapped, key, parameters, name, true, ['encrypt', 'decrypt']);
      check(hex(await crypto.subtle.exportKey('raw', unwrapped)) === hex(raw), 'generated private wrapping roundtrip');
      material.push(hex(raw));
    }
  }
  return material.join(':');
}
"#;

#[test]
fn aes_cbc_ctr_generation_private_operations_and_wrapping_replay_exact_entropy() {
    let module = lower(&format!(
        "{GENERATED_AES_BLOCK_MODE_MATERIAL}\ngeneratedAesBlockModeMaterial();"
    ));
    let material: Vec<_> = [16, 24, 32, 16, 24, 32]
        .into_iter()
        .enumerate()
        .map(|(index, length)| vec![(index + 1) as u8; length])
        .collect();
    let expected = material
        .iter()
        .map(hex::encode)
        .collect::<Vec<_>>()
        .join(":");
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::bytes(material.clone()));
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-block-generation");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        let result = core.execute(&module).expect("private CBC/CTR lifecycle");
        assert_fulfilled_crypto_result(&core, &result.value, &expected);
        assert!(result.console_output.is_empty());
        assert_eq!(provider.calls.load(Ordering::Acquire), material.len());
        assert_accounting(&core);
        let entries = recorder.finish_execution().unwrap();
        let expected_entries: Vec<_> = material
            .iter()
            .map(|bytes| {
                (
                    HostIoRequest::RandomRead {
                        byte_len: bytes.len() as u64,
                    },
                    Ok(HostIoResponse::RandomRead {
                        bytes: bytes.clone(),
                    }),
                )
            })
            .collect();
        assert_eq!(entries, expected_entries);
        let never = Arc::new(ScriptedRandomHostIo::never());
        let replay = Arc::new(InMemoryHostIoTranscript::replaying(entries.clone()));
        replay.begin_execution().unwrap();
        let mut replayed =
            InterpreterCore::new(config(v8_profile, true), "web-crypto-block-replay");
        replayed.set_gc_stress_interval(Some(7));
        replayed.set_host_io(never.clone(), Some(replay.clone()));
        let outcome = replayed
            .execute(&module)
            .expect("CBC/CTR lifecycle replays");
        assert_fulfilled_crypto_result(&replayed, &outcome.value, &expected);
        assert!(outcome.console_output.is_empty());
        assert_eq!(never.calls.load(Ordering::Acquire), 0);
        assert_eq!(replay.finish_execution().unwrap(), entries);
        assert_eq!(outcome.instructions_executed, result.instructions_executed);
        assert_accounting(&replayed);
    }
}

#[test]
fn aes_cbc_ctr_secret_keys_parameters_plaintext_and_failures_cannot_reach_sinks() {
    for name in ["AES-CBC", "AES-CTR"] {
        let parameters = if name == "AES-CBC" {
            "{name:'AES-CBC',iv:new Uint8Array(16)}"
        } else {
            "{name:'AES-CTR',counter:new Uint8Array(16),length:128}"
        };
        let member = if name == "AES-CBC" { "iv" } else { "counter" };
        for (key_data, operation) in [
            (
                "new TextEncoder().encode(secret)",
                "console.log(hex(await crypto.subtle.encrypt(parameters,structuredClone(key),new Uint8Array([1]))));".to_string(),
            ),
            (
                "new Uint8Array(16)",
                "console.log(hex(await crypto.subtle.encrypt(parameters,key,new TextEncoder().encode(secret))));".to_string(),
            ),
            (
                "new Uint8Array(16)",
                format!("parameters.{member}=new TextEncoder().encode(secret); console.log(hex(await crypto.subtle.encrypt(parameters,key,new Uint8Array([1]))));"),
            ),
            (
                "new TextEncoder().encode(secret)",
                "const encrypted=await crypto.subtle.encrypt(parameters,key,new Uint8Array([1])); console.log(hex(await crypto.subtle.decrypt(parameters,key,encrypted)));".to_string(),
            ),
            (
                "new TextEncoder().encode(secret)",
                format!("parameters.{member}=new Uint8Array(15); await crypto.subtle.encrypt(parameters,key,new Uint8Array()).then(()=>{{throw new Error('bad IV accepted');}},error=>{{check(error.name==='OperationError','cipher error');console.log(error.name);}});"),
            ),
        ] {
            let module = lower_with_secret_key_input(&format!(
                "const secret='__web_crypto_key_secret__'; (async function () {{\
                 const key=await crypto.subtle.importKey('raw',{key_data},'{name}',false,['encrypt','decrypt']);\
                 const parameters={parameters}; {operation} }})();"
            ));
            for v8_profile in [false, true] {
                let provider = Arc::new(ScriptedRandomHostIo::never());
                let recorder = recording();
                let mut core = InterpreterCore::new(config(v8_profile, false), "web-crypto-block-secret");
                core.set_gc_stress_interval(Some(7));
                core.set_host_io(provider.clone(), Some(recorder.clone()));
                core.seed_register(255, Value::str("0123456789abcdef")).unwrap();
                core.set_register_label(255, Label::Secret).unwrap();
                let error = core.execute(&module).expect_err("CBC/CTR retains secret provenance");
                assert!(
                    matches!(&error, InterpreterError::CapabilityDenied { capability }
                    if capability == "console:log:confidentiality"),
                    "{name}, v8={v8_profile}: {error}"
                );
                assert!(core.console_output().is_empty());
                assert!(core.ifc_runtime_flow_audit().iter().any(|entry| {
                    entry.capability == "console:log"
                        && entry.source_label == Label::Secret
                        && entry.decision == IfcRuntimeFlowDecision::Denied
                }));
                assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                assert!(recorder.finish_execution().unwrap().is_empty());
                assert_accounting(&core);
            }
        }
    }
}

#[test]
fn aes_cbc_ctr_work_and_snapshot_memory_limits_remain_fatal_to_guest_handlers() {
    for name in ["AES-CBC", "AES-CTR"] {
        let parameters = if name == "AES-CBC" {
            "{name:'AES-CBC',iv:new Uint8Array(16)}"
        } else {
            "{name:'AES-CTR',counter:new Uint8Array(16),length:128}"
        };
        for method in ["encrypt", "decrypt"] {
            let setup = format!(
                "const key=await crypto.subtle.importKey('raw',new Uint8Array(16),'{name}',false,['encrypt','decrypt']);\
                 const parameters={parameters},data=new ArrayBuffer(1048576);"
            );
            for v8_profile in [false, true] {
                for memory_limit in [false, true] {
                    let mut settings = config(v8_profile, false);
                    if memory_limit {
                        settings.max_total_memory_bytes = 2_621_440;
                    } else {
                        settings.instruction_budget = 10_000;
                    }
                    let mut control =
                        InterpreterCore::new(settings.clone(), "web-crypto-block-control");
                    let prepared = control
                        .execute(&lower(&format!(
                            "(async function () {{ {setup} return 'prepared'; }})();"
                        )))
                        .expect("key and input fit the same resource budget");
                    assert_fulfilled_crypto_result(&control, &prepared.value, "prepared");
                    assert_accounting(&control);
                    let module = lower(&format!(
                        "(async function () {{ {setup} try {{\
                         await crypto.subtle.{method}(parameters,key,data).catch(()=>console.log('promise caught'));\
                         }} catch(error) {{console.log('caught');}} console.log('continued'); }})();"
                    ));
                    let provider = Arc::new(ScriptedRandomHostIo::never());
                    let recorder = recording();
                    let mut core =
                        InterpreterCore::new(settings, "web-crypto-block-resource-bound");
                    core.set_host_io(provider.clone(), Some(recorder.clone()));
                    let error = core
                        .execute(&module)
                        .expect_err("native cipher resources are host fatal");
                    if memory_limit {
                        assert!(
                            matches!(error, InterpreterError::MemoryBudgetExceeded { .. }),
                            "{name} {method}: {error}"
                        );
                    } else {
                        assert!(
                            matches!(error, InterpreterError::BudgetExhausted { .. }),
                            "{name} {method}: {error}"
                        );
                    }
                    assert!(core.console_output().is_empty());
                    assert_eq!(provider.calls.load(Ordering::Acquire), 0);
                    assert!(recorder.finish_execution().unwrap().is_empty());
                    assert_accounting(&core);
                }
            }
        }
    }
}

#[test]
fn aes_cbc_padding_rejections_retain_the_ciphertext_label() {
    let module = lower_with_secret_key_input(
        "const secret='__web_crypto_key_secret__'; (async function () {\
         const key=await crypto.subtle.importKey('raw',new Uint8Array(16),'AES-CBC',false,['decrypt']);\
         const iv=new Uint8Array(16); iv[15]=16;\
         await crypto.subtle.decrypt({name:'AES-CBC',iv},key,unhex(secret)).then(\
         ()=>{throw new Error('invalid padding accepted');},\
         error=>{check(error.name==='OperationError','CBC zero padding rejection'); console.log(error.name);}); })();",
    );
    for v8_profile in [false, true] {
        let provider = Arc::new(ScriptedRandomHostIo::never());
        let recorder = recording();
        let mut core =
            InterpreterCore::new(config(v8_profile, false), "web-crypto-cbc-padding-secret");
        core.set_gc_stress_interval(Some(7));
        core.set_host_io(provider.clone(), Some(recorder.clone()));
        core.seed_register(255, Value::str("0143db63ee66b0cdff9f69917680151e"))
            .unwrap();
        core.set_register_label(255, Label::Secret).unwrap();
        let error = core
            .execute(&module)
            .expect_err("padding errors retain ciphertext confidentiality");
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
        assert_accounting(&core);
    }
}
