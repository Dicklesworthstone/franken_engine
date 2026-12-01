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
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoOutcome, HostIoProvider, HostIoRecorder, HostIoRequest,
    HostIoResponse, InMemoryHostIoTranscript,
};

const JS_HELPERS: &str = r#"
function check(value, message) { if (!value) throw new Error(message); }
function hex(value) {
  return Array.from(new Uint8Array(value), byte => byte.toString(16).padStart(2, '0')).join('');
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
