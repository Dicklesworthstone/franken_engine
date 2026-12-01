//! Native WebCrypto behavior, authority, replay, and information-flow checks.
//!
//! Every fixture is parsed, lowered and run by the canonical Rust interpreter
//! under both execution profiles. The companion Node script is only a reference
//! oracle for shared public fixtures; it does not execute this implementation.
#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{
    IfcRuntimeFlowDecision, InterpreterConfig, InterpreterCore, InterpreterError, LaneChoice, Value,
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
    public_case(DIGEST_TURNS, &["sync,reject,promise,microtask"]);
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
                "memory" => "new ArrayBuffer(8388608);",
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
