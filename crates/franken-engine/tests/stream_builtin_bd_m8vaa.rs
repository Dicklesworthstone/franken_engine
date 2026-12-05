//! bd-fw7zd / bd-m8vaa: focused Node `stream` acceptance through
//! `HybridRouter::eval`.
//!
//! The reference contract is the Bun 1.3.14 lockstep corpus in sibling
//! `franken_node/crates/franken-node/tests/fixtures/compat_corpus/{stream_ext,stream}`.
//! This suite records a deliberate 54/65 target slice. The eleven
//! deferred cases are async-iterable/async-iterator consumption (0003, 0024,
//! 0048), byte-HWM backpressure (0027, 0028, 0053, 0059), Duplex (0031),
//! post-terminal misuse errors (0040, 0041), and asynchronous Transform
//! callbacks (0065).
//! Acceptance clusters are unignored only when their lowering/runtime slice
//! lands, so ordinary package test runs remain a truthful green checkpoint
//! throughout the staged implementation.
//!
//! These tests exercise only engine-contained computation and deterministic
//! scheduling. CJS loads use the shared pure module without general-purpose
//! module-loading authority. The explicit `native_*` regressions use named
//! ESM fixture declarations adapted to explicit typed builtin hostcalls,
//! so they continue exercising native stream kernels. Public ESM module
//! behavior is covered in stream_module_bd_305gi_1.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use frankenengine_engine::{
    HybridRouter, JsEngine, QuickJsInspiredNativeEngine, V8InspiredNativeEngine,
};

#[path = "support/native_stream_kernels.rs"]
mod native_stream_kernels;

#[derive(Clone, Copy)]
struct EvalCase {
    ids: &'static [&'static str],
    description: &'static str,
    source: &'static str,
    expected: &'static str,
}

fn eval_console(source: &str) -> String {
    let mut engine = HybridRouter::default();
    let outcome = engine
        .eval(source)
        .unwrap_or_else(|error| panic!("stream eval failed for {source:?}: {error}"));
    outcome
        .console_output
        .iter()
        .map(|entry| entry.message.clone())
        .collect::<Vec<_>>()
        .join("\n")
}

fn eval_native_console(source: &str) -> String {
    eval_console(&native_stream_kernels::source(source))
}

fn assert_native_stream_console_on_both_lanes(source: &str, expected: &str) {
    let source = native_stream_kernels::source(source);
    for throughput in [false, true] {
        let outcome = if throughput {
            V8InspiredNativeEngine.eval(&source)
        } else {
            QuickJsInspiredNativeEngine.eval(&source)
        }
        .unwrap_or_else(|error| {
            panic!("native stream eval failed (throughput={throughput}): {error}\n{source}")
        });
        let output = outcome
            .console_output
            .iter()
            .map(|entry| entry.message.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        // An idle event loop with an unresolved consumer is not completion.
        assert_eq!(output, expected, "throughput={throughput}\n{source}");
    }
}

fn eval_error(source: &str) -> String {
    let mut engine = HybridRouter::default();
    match engine.eval(source) {
        Ok(outcome) => panic!("expected stream source to be refused: {source:?}; got {outcome:?}"),
        Err(error) => error.to_string(),
    }
}

fn eval_native_error(source: &str) -> String {
    eval_error(&native_stream_kernels::source(source))
}

fn assert_cases(cases: &[EvalCase]) {
    if cases.len() <= 1 {
        for case in cases {
            assert_eq!(
                eval_console(case.source),
                case.expected,
                "stream conformance mismatch for {} ({})",
                case.ids.join(", "),
                case.description,
            );
        }
        return;
    }

    let worker_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, 8)
        .min(cases.len());
    let next_index = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let first_failure: Mutex<Option<String>> = Mutex::new(None);

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for worker in 0..worker_count {
            let next_index = &next_index;
            let failed = &failed;
            let first_failure = &first_failure;
            let handle = std::thread::Builder::new()
                .name(format!("stream-m8vaa-{worker}"))
                .stack_size(8 * 1024 * 1024)
                .spawn_scoped(scope, move || {
                    while !failed.load(Ordering::Relaxed) {
                        let idx = next_index.fetch_add(1, Ordering::Relaxed);
                        if idx >= cases.len() {
                            break;
                        }
                        let case = cases[idx];
                        let result = std::panic::catch_unwind(|| {
                            let actual = eval_console(case.source);
                            if actual != case.expected {
                                panic!(
                                    "stream conformance mismatch for {} ({}):\n  left: {actual:?}\n right: {:?}",
                                    case.ids.join(", "),
                                    case.description,
                                    case.expected,
                                );
                            }
                        });
                        if let Err(payload) = result {
                            failed.store(true, Ordering::Relaxed);
                            let message = payload
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                                .unwrap_or_else(|| {
                                    format!(
                                        "stream case panicked for {} ({})",
                                        case.ids.join(", "),
                                        case.description
                                    )
                                });
                            let mut slot = first_failure
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            if slot.is_none() {
                                *slot = Some(message);
                            }
                            break;
                        }
                    }
                })
                .expect("spawn stream conformance worker");
            handles.push(handle);
        }
        for handle in handles {
            handle.join().expect("stream conformance worker join");
        }
    });

    if let Some(failure) = first_failure
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        panic!("{failure}");
    }
}

fn assert_native_cases(cases: &[EvalCase]) {
    for case in cases {
        assert_eq!(
            eval_native_console(case.source),
            case.expected,
            "native stream conformance mismatch for {} ({})",
            case.ids.join(", "),
            case.description,
        );
    }
}

const TARGET_FIXTURE_IDS: &[&str] = &[
    "tc::stream::0001",
    "tc::stream::0002",
    "tc::stream::0004",
    "tc::stream::0005",
    "tc::stream::0006",
    "tc::stream::0007",
    "tc::stream::0008",
    "tc::stream::0009",
    "tc::stream::0010",
    "tc::stream::0011",
    "tc::stream::0012",
    "tc::stream::0013",
    "tc::stream::0014",
    "tc::stream::0015",
    "tc::stream::0016",
    "tc::stream::0017",
    "tc::stream::0018",
    "tc::stream::0019",
    "tc::stream::0020",
    "tc::stream::0021",
    "tc::stream::0022",
    "tc::stream::0023",
    "tc::stream::0025",
    "tc::stream::0026",
    "tc::stream::0029",
    "tc::stream::0030",
    "tc::stream::0032",
    "tc::stream::0033",
    "tc::stream::0034",
    "tc::stream::0035",
    "tc::stream::0036",
    "tc::stream::0037",
    "tc::stream::0038",
    "tc::stream::0039",
    "tc::stream::0042",
    "tc::stream::0043",
    "tc::stream::0044",
    "tc::stream::0045",
    "tc::stream::0046",
    "tc::stream::0047",
    "tc::stream::0049",
    "tc::stream::0050",
    "tc::stream::0051",
    "tc::stream::0052",
    "tc::stream::0054",
    "tc::stream::0055",
    "tc::stream::0056",
    "tc::stream::0057",
    "tc::stream::0058",
    "tc::stream::0060",
    "tc::stream::0061",
    "tc::stream::0062",
    "tc::stream::0063",
    "tc::stream::0064",
];

const IMPLEMENTED_FIXTURE_IDS: &[&str] = &[
    "tc::stream::0001",
    "tc::stream::0002",
    "tc::stream::0004",
    "tc::stream::0005",
    "tc::stream::0006",
    "tc::stream::0007",
    "tc::stream::0008",
    "tc::stream::0009",
    "tc::stream::0010",
    "tc::stream::0011",
    "tc::stream::0012",
    "tc::stream::0016",
    "tc::stream::0017",
    "tc::stream::0018",
    "tc::stream::0021",
    "tc::stream::0022",
    "tc::stream::0023",
    "tc::stream::0029",
    "tc::stream::0030",
    "tc::stream::0032",
    "tc::stream::0033",
    "tc::stream::0034",
    "tc::stream::0035",
    "tc::stream::0036",
    "tc::stream::0037",
    "tc::stream::0042",
    "tc::stream::0043",
    "tc::stream::0044",
    "tc::stream::0046",
    "tc::stream::0047",
    "tc::stream::0049",
    "tc::stream::0050",
    "tc::stream::0051",
    "tc::stream::0052",
    "tc::stream::0054",
    "tc::stream::0055",
    "tc::stream::0062",
    "tc::stream::0063",
    "tc::stream::0064",
];

#[test]
fn target_and_implemented_inventories_are_explicit() {
    let unique = TARGET_FIXTURE_IDS.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(TARGET_FIXTURE_IDS.len(), 54);
    assert_eq!(unique.len(), TARGET_FIXTURE_IDS.len());
    assert!(TARGET_FIXTURE_IDS.windows(2).all(|pair| pair[0] < pair[1]));

    let implemented = IMPLEMENTED_FIXTURE_IDS
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    assert_eq!(IMPLEMENTED_FIXTURE_IDS.len(), 39);
    assert_eq!(implemented.len(), IMPLEMENTED_FIXTURE_IDS.len());
    assert!(IMPLEMENTED_FIXTURE_IDS.iter().all(|id| unique.contains(id)));
}

#[test]
fn readable_from_sync_iterables_and_static_module_forms() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0001", "tc::stream::0002"],
            description: "CJS Readable.from preserves arrays and treats a string as one chunk",
            source: r#"
                const { Readable } = require('stream');
                const first = Readable.from(['a', 'b', 'c']);
                const a = [];
                first.on('data', (chunk) => a.push(String(chunk)));
                first.on('end', () => {
                  console.log(a.join(',') + '|end');
                  const second = Readable.from('hello');
                  const b = [];
                  second.on('data', (chunk) => b.push(String(chunk)));
                  second.on('end', () => console.log(b.length + ':' + b.join('')));
                });
            "#,
            expected: "a,b,c|end\n1:hello",
        },
        EvalCase {
            ids: &["tc::stream::0004", "tc::stream::0037"],
            description: "finite and empty Readables order data, end, and close",
            source: r#"
                const { Readable } = require('node:stream');
                const one = Readable.from(['one']);
                one.on('data', (chunk) => console.log('data:' + chunk));
                one.on('end', () => console.log('end'));
                one.on('close', () => {
                  console.log('close');
                  const empty = Readable.from([]);
                  let count = 0;
                  empty.on('data', () => count++);
                  empty.on('end', () => console.log('empty-end:' + count));
                  empty.on('close', () => console.log('empty-close'));
                });
            "#,
            expected: "data:one\nend\nclose\nempty-end:0\nempty-close",
        },
        EvalCase {
            ids: &["tc::stream::0007"],
            description: "object-mode Readable preserves object chunks",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from([{ id: 1 }, { id: 2 }], { objectMode: true });
                readable.on('data', (value) => console.log('id:' + value.id + ':' + typeof value));
                readable.on('end', () => console.log('end'));
            "#,
            expected: "id:1:object\nid:2:object\nend",
        },
        EvalCase {
            ids: &["tc::stream::0046"],
            description: "ESM node:stream and node:events named imports are statically recognized",
            source: r#"
                import { once } from 'node:events';
                import { Readable } from 'node:stream';
                const events = [];
                const chunks = [];
                const readable = Readable.from(['alpha', 'beta']);
                readable.on('data', (chunk) => { events.push('data'); chunks.push(String(chunk)); });
                readable.on('end', () => events.push('end'));
                readable.on('close', () => events.push('close'));
                await once(readable, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "data,data,end,close\nalpha,beta",
        },
        EvalCase {
            ids: &["tc::stream::0049"],
            description: "ESM object-mode Readable preserves values and lifecycle",
            source: r#"
                import { once } from 'node:events';
                import { Readable } from 'node:stream';
                const events = [];
                const chunks = [];
                const readable = Readable.from([{ step: 1 }, { step: 2 }], { objectMode: true });
                readable.on('data', (chunk) => { events.push('data'); chunks.push(chunk.step); });
                readable.on('end', () => events.push('end'));
                readable.on('close', () => events.push('close'));
                await once(readable, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "data,data,end,close\n1,2",
        },
    ]);
}

#[test]
fn readable_from_is_lazy_and_observes_reentrant_array_growth() {
    assert_cases(&[EvalCase {
        ids: &[],
        description: "Readable.from consumes its array source lazily across pump turns",
        source: r#"
            const { Readable } = require('stream');
            const source = ['old'];
            const readable = Readable.from(source);
            source[0] = 'new';
            source.push('before');
            const seen = [];
            readable.on('data', (chunk) => {
              seen.push(String(chunk));
              if (seen.length === 1) source.push('during');
            });
            readable.on('end', () => console.log(seen.join(',')));
        "#,
        expected: "new,before,during",
    }]);
}

#[test]
fn every_data_observer_form_activates_finite_readable_flow() {
    assert_cases(&[
        EvalCase {
            ids: &[],
            description: "EventEmitter.once(data) starts finite readable flow",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from(['once']);
                readable.once('data', (chunk) => console.log(String(chunk)));
            "#,
            expected: "once",
        },
        EvalCase {
            ids: &[],
            description: "prependListener(data) starts finite readable flow",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from(['prepend']);
                readable.prependListener('data', (chunk) => console.log(String(chunk)));
            "#,
            expected: "prepend",
        },
        EvalCase {
            ids: &[],
            description: "prependOnceListener(data) starts finite readable flow",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from(['prepend-once']);
                readable.prependOnceListener('data', (chunk) => console.log(String(chunk)));
            "#,
            expected: "prepend-once",
        },
        EvalCase {
            ids: &[],
            description: "static events.once(data) starts finite readable flow",
            source: r#"
                const { once } = require('events');
                const { Readable } = require('stream');
                const readable = Readable.from(['promise-once']);
                once(readable, 'data').then((args) => console.log(String(args[0])));
            "#,
            expected: "promise-once",
        },
    ]);
}

#[test]
fn stream_provenance_does_not_cross_lexical_shadowing() {
    assert_cases(&[
        EvalCase {
            ids: &[],
            description: "function and arrow parameters shadow the imported binding",
            source: r#"
                const { Readable } = require('stream');
                const custom = { from(values) { return values.join('+'); } };
                function declared(Readable) { return Readable.from(['function']); }
                const arrow = (Readable) => Readable.from(['arrow']);
                console.log(declared(custom));
                console.log(arrow(custom));
            "#,
            expected: "function\narrow",
        },
        EvalCase {
            ids: &[],
            description: "block, catch, and for-of bindings shadow the imported binding",
            source: r#"
                const { Readable } = require('stream');
                const custom = { from(values) { return values.join('+'); } };
                { const Readable = custom; console.log(Readable.from(['block'])); }
                try { throw custom; } catch (Readable) { console.log(Readable.from(['catch'])); }
                for (const Readable of [custom]) { console.log(Readable.from(['loop'])); }
            "#,
            expected: "block\ncatch\nloop",
        },
        EvalCase {
            ids: &[],
            description: "class method parameters shadow the imported binding",
            source: r#"
                const { Readable } = require('stream');
                const custom = { from(values) { return values.join('+'); } };
                class Consumer { run(Readable) { return Readable.from(['method']); } }
                console.log(new Consumer().run(custom));
            "#,
            expected: "method",
        },
    ]);
}

#[test]
fn stream_provenance_is_suppressed_before_defaults_and_self_bindings() {
    for source in [
        r#"
            const { Readable } = require('stream');
            Readable.from([]);
            function defaulted(Readable = Readable.from(['wrong'])) { return Readable; }
            defaulted();
        "#,
        r#"
            const { Readable } = require('stream');
            Readable.from([]);
            const custom = { from(values) { return values.join('+'); } };
            function later(x = Readable.from(['wrong']), Readable = custom) { return x; }
            later();
        "#,
        r#"
            const { Readable } = require('stream');
            Readable.from([]);
            const invoke = function Readable() { return Readable.from(['wrong']); };
            invoke();
        "#,
        r#"
            const { Readable } = require('stream');
            Readable.from([]);
            for (const Readable of Readable.from(['wrong'])) { console.log(Readable); }
        "#,
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("type error")
                || error.contains("TypeError")
                || error.contains("ReferenceError")
                || error.contains("uninitialized")
                || error.contains("temporal dead zone"),
            "shadowed Readable must not lower to the stream builtin: {error:?}",
        );
    }
}

#[test]
fn stream_constructor_provenance_does_not_bypass_cjs_tdz() {
    for source in [
        r#"
            new Readable({ read() {} });
            const { Readable } = require('stream');
        "#,
        r#"
            const make = () => new Writable({ write(c, e, cb) { cb(); } });
            make();
            const { Writable } = require('stream');
        "#,
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("ReferenceError")
                || error.contains("uninitialized")
                || error.contains("temporal dead zone")
                || error.contains("type error"),
            "pre-declaration stream constructor use must not become a builtin: {error:?}",
        );
    }
}

#[test]
fn readable_custom_push_paused_read_and_encoding() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0005"],
            description: "paused readable drains explicitly before end",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.push('pq');
                readable.push(null);
                readable.on('readable', () => {
                  let chunk;
                  while ((chunk = readable.read()) !== null) console.log('read:' + chunk.toString());
                });
                readable.on('end', () => console.log('end'));
            "#,
            expected: "read:pq\nend",
        },
        EvalCase {
            ids: &["tc::stream::0006"],
            description: "custom _read pushes ordered chunks and null terminates",
            source: r#"
                const { Readable } = require('stream');
                const items = ['n1', 'n2'];
                const readable = new Readable({
                  read() { this.push(items.length ? items.shift() : null); }
                });
                const output = [];
                readable.on('data', (chunk) => output.push(chunk.toString()));
                readable.on('end', () => console.log(output.join(',')));
            "#,
            expected: "n1,n2",
        },
        EvalCase {
            ids: &["tc::stream::0023"],
            description: "buffered byte chunks may coalesce during explicit read",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                const seen = [];
                readable.on('readable', () => {
                  let chunk;
                  while ((chunk = readable.read()) !== null) seen.push(chunk.toString());
                });
                readable.on('end', () => console.log(seen.join(',')));
                readable.push('r1');
                readable.push('r2');
                readable.push(null);
            "#,
            expected: "r1r2",
        },
        EvalCase {
            ids: &["tc::stream::0029"],
            description: "setEncoding makes data listeners receive strings",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.setEncoding('utf8');
                readable.on('data', (chunk) => console.log(typeof chunk + ':' + chunk));
                readable.on('end', () => console.log('end'));
                readable.push(Buffer.from('enc'));
                readable.push(null);
            "#,
            expected: "string:enc\nend",
        },
        EvalCase {
            ids: &["tc::stream::0042"],
            description: "decoded read(n) consumes exact UTF-16 code-unit slices",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.setEncoding('utf8');
                readable.push('abcdef');
                readable.push(null);
                readable.on('readable', () => {
                  let chunk;
                  while ((chunk = readable.read(2)) !== null) console.log('chunk:' + chunk);
                });
                readable.on('end', () => console.log('end'));
            "#,
            expected: "chunk:ab\nchunk:cd\nchunk:ef\nend",
        },
        EvalCase {
            ids: &["tc::stream::0043"],
            description: "unshift restores a decoded prefix after EOF was requested",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.setEncoding('utf8');
                readable.push('xyz');
                readable.push(null);
                readable.once('readable', () => {
                  const first = readable.read(1);
                  readable.unshift(first);
                  console.log('back:' + readable.read(3));
                  console.log('after:' + String(readable.read()));
                });
            "#,
            expected: "back:xyz\nafter:null",
        },
        EvalCase {
            ids: &[],
            description: "byte-mode data is Buffer-backed and UTF-8 decoding retains split suffixes",
            source: r#"
                const { Readable } = require('stream');
                const bytes = new Readable({ read() {} });
                bytes.on('data', (chunk) => console.log('buffer:' + Buffer.isBuffer(chunk) + ':' + chunk.toString()));
                bytes.on('end', () => {
                  const decoded = new Readable({ read() {} });
                  decoded.setEncoding('utf-8');
                  decoded.on('data', (chunk) => console.log(typeof chunk + ':' + chunk));
                  decoded.on('end', () => console.log('decoded-end'));
                  decoded.push(Buffer.from([0xe2, 0x82]));
                  decoded.push(Buffer.from([0xac]));
                  decoded.push(null);
                });
                bytes.push('raw');
                bytes.push(null);
            "#,
            expected: "buffer:true:raw\nstring:€\ndecoded-end",
        },
        EvalCase {
            ids: &[],
            description: "a custom _read that makes no progress parks without spinning",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.on('data', () => console.log('unexpected'));
                console.log('parked');
            "#,
            expected: "parked",
        },
        EvalCase {
            ids: &[],
            description: "an oversized paused read requests another low-water _read turn",
            source: r#"
                const { Readable } = require('stream');
                const pieces = ['a', 'b', null];
                const readable = new Readable({ read() { this.push(pieces.shift()); } });
                readable.on('readable', () => {
                  const chunk = readable.read(2);
                  if (chunk !== null) console.log('filled:' + chunk.toString());
                });
                readable.on('end', () => console.log('end'));
            "#,
            expected: "filled:ab\nend",
        },
        EvalCase {
            ids: &[],
            description: "partial UTF-8 output counts as custom _read progress",
            source: r#"
                const { Readable } = require('stream');
                const pieces = [Buffer.from([0xe2, 0x82]), Buffer.from([0xac]), null];
                const readable = new Readable({
                  read() { this.push(pieces.shift()); }
                });
                readable.setEncoding('utf8');
                readable.on('data', (chunk) => console.log(chunk));
                readable.on('end', () => console.log('end'));
            "#,
            expected: "€\nend",
        },
        EvalCase {
            ids: &[],
            description: "setEncoding converts bytes already buffered before the call",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.push(Buffer.from([0xe2, 0x82]));
                readable.push(Buffer.from([0xac]));
                readable.setEncoding('utf8');
                console.log(readable.readableLength);
                console.log(readable.read());
                readable.push(null);
            "#,
            expected: "1\n€",
        },
        EvalCase {
            ids: &["tc::stream::0047"],
            description: "ESM paused Readable.from preserves iterator chunk boundaries",
            source: r#"
                import { once } from 'node:events';
                import { Readable } from 'node:stream';
                const events = [];
                const chunks = [];
                const readable = Readable.from(['left', 'right']);
                readable.pause();
                readable.on('readable', () => events.push('readable'));
                readable.on('end', () => events.push('end'));
                readable.on('close', () => events.push('close'));
                await once(readable, 'readable');
                let chunk = readable.read();
                while (chunk !== null) { chunks.push(String(chunk)); chunk = readable.read(); }
                await once(readable, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "readable,readable,readable,end,close\nleft,right",
        },
    ]);

    // Native StreamReadable kernel rejects non-callable `read` and unsupported
    // encodings with InterpreterError::TypeError; public Node `stream_module.js`
    // ignores non-function `options.read` (matching Node.js) and throws
    // ERR_UNKNOWN_ENCODING on `setEncoding('bogus')`.
    for source in [
        "import { Readable } from 'stream'; new Readable({ read: 1 });",
        "import { Readable } from 'stream'; new Readable({ read() {} }).setEncoding('bogus');",
    ] {
        assert!(eval_native_error(source).contains("type error"));
    }
    assert!(
        eval_error(
            "const { Readable } = require('stream'); new Readable({ read() {} }).setEncoding('bogus');",
        )
        .contains("Unknown encoding: bogus"),
    );
}

#[test]
fn readable_state_flags_high_water_marks_and_to_array() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0008", "tc::stream::0009"],
            description: "configured and default high-water marks are observable",
            source: r#"
                const { Readable, Writable } = require('stream');
                const readable = new Readable({ highWaterMark: 4, read() {} });
                const writable = new Writable({ highWaterMark: 8, write(c, e, cb) { cb(); } });
                const objects = new Readable({ objectMode: true, read() {} });
                console.log(readable.readableHighWaterMark);
                console.log(writable.writableHighWaterMark);
                console.log(typeof new Readable({ read() {} }).readableHighWaterMark === 'number');
                console.log(objects.readableHighWaterMark);
                console.log(objects.readableObjectMode);
                objects.push(null);
            "#,
            expected: "4\n8\ntrue\n16\ntrue",
        },
        EvalCase {
            ids: &["tc::stream::0030"],
            description: "pause and resume update isPaused synchronously",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                console.log('initial:' + readable.isPaused());
                readable.pause();
                console.log('paused:' + readable.isPaused());
                readable.resume();
                console.log('resumed:' + readable.isPaused());
                readable.push(null);
            "#,
            expected: "initial:false\npaused:true\nresumed:false",
        },
        EvalCase {
            ids: &["tc::stream::0032"],
            description: "toArray resolves with all chunks in order",
            source: r#"
                const { Readable } = require('stream');
                (async () => {
                  const values = await Readable.from(['t1', 't2']).toArray();
                  console.log(Array.isArray(values) + ':' + values.length + ':' + values.join('+'));
                })();
            "#,
            expected: "true:2:t1+t2",
        },
        EvalCase {
            ids: &[],
            description: "toArray retains the chunk prefetched for a readable observer",
            source: r#"
                const { once } = require('events');
                const { Readable } = require('stream');
                (async () => {
                  const readable = Readable.from(['prefetched', 'remaining']);
                  await once(readable, 'readable');
                  const values = await readable.toArray();
                  console.log(values.join(','));
                })();
            "#,
            expected: "prefetched,remaining",
        },
        EvalCase {
            ids: &["tc::stream::0035"],
            description: "readableEnded turns true by the end event",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from(['e']);
                console.log('before:' + readable.readableEnded);
                readable.on('data', () => {});
                readable.on('end', () => console.log('at-end:' + readable.readableEnded));
            "#,
            expected: "before:false\nat-end:true",
        },
        EvalCase {
            ids: &["tc::stream::0036"],
            description: "readableFlowing tracks listener, pause, and resume transitions",
            source: r#"
                const { Readable } = require('stream');
                const readable = Readable.from(['fl']);
                console.log('initial:' + readable.readableFlowing);
                readable.on('data', () => {});
                console.log('after-on:' + readable.readableFlowing);
                readable.pause();
                console.log('after-pause:' + readable.readableFlowing);
                readable.resume();
                readable.on('end', () => console.log('end'));
            "#,
            expected: "initial:null\nafter-on:true\nafter-pause:false\nend",
        },
    ]);
}

#[test]
fn readable_destroy_is_synchronous_then_emits_error_before_close() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0022"],
            description: "destroy(error) flips destroyed then emits error and close",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.on('error', (error) => console.log('error:' + error.message));
                readable.on('close', () => console.log('close'));
                readable.destroy(new Error('killed'));
                console.log('destroyed:' + readable.destroyed);
            "#,
            expected: "destroyed:true\nerror:killed\nclose",
        },
        EvalCase {
            ids: &["tc::stream::0033"],
            description: "destroy without error closes without an error event",
            source: r#"
                const { Readable } = require('stream');
                const readable = new Readable({ read() {} });
                readable.on('error', () => console.log('wrong'));
                readable.on('close', () => console.log('close'));
                console.log('before:' + readable.destroyed);
                readable.destroy();
                console.log('after:' + readable.destroyed);
            "#,
            expected: "before:false\nafter:true\nclose",
        },
        EvalCase {
            ids: &["tc::stream::0050"],
            description: "manual error plus destroy does not duplicate the error",
            source: r#"
                import { once } from 'node:events';
                import { Readable } from 'node:stream';
                const events = [];
                const readable = new Readable({ read() { this.push('before-destroy'); } });
                readable.on('error', (error) => events.push('error:' + error.message));
                readable.on('close', () => events.push('close'));
                readable.emit('error', new Error('read-fail'));
                readable.destroy();
                await once(readable, 'close');
                console.log(events.join(','));
            "#,
            expected: "error:read-fail,close",
        },
    ]);
}

#[test]
fn writable_write_end_final_flags_and_callbacks() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0010"],
            description: "custom _write receives write and end chunks in order",
            source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({
                  write(chunk, encoding, callback) { console.log('wrote:' + chunk.toString()); callback(); }
                });
                writable.write('first');
                writable.write('second');
                writable.end('last');
            "#,
            expected: "wrote:first\nwrote:second\nwrote:last",
        },
        EvalCase {
            ids: &["tc::stream::0011"],
            description: "finish is singular and end callback settles before later immediates",
            source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(c, e, cb) { cb(); } });
                let finishes = 0;
                let callbackRan = false;
                writable.on('finish', () => finishes++);
                writable.write('x');
                writable.end(() => { callbackRan = true; });
                setImmediate(() => setImmediate(() => console.log('finish-count:' + finishes + ',cb:' + callbackRan)));
            "#,
            expected: "finish-count:1,cb:true",
        },
        EvalCase {
            ids: &["tc::stream::0012"],
            description: "close follows finish",
            source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(c, e, cb) { cb(); } });
                writable.on('finish', () => console.log('finish'));
                writable.on('close', () => console.log('close'));
                writable.end('bye');
            "#,
            expected: "finish\nclose",
        },
        EvalCase {
            ids: &["tc::stream::0034"],
            description: "writableEnded is synchronous and writableFinished is true at finish",
            source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(c, e, cb) { cb(); } });
                console.log('ended-before:' + writable.writableEnded);
                writable.on('finish', () => console.log('finished-flag:' + writable.writableFinished));
                writable.end('z');
                console.log('ended-after:' + writable.writableEnded);
            "#,
            expected: "ended-before:false\nended-after:true\nfinished-flag:true",
        },
        EvalCase {
            ids: &["tc::stream::0051"],
            description: "write/final/prefinish/callback/finish/close order matches Node",
            source: r#"
                import { once } from 'node:events';
                import { Writable } from 'node:stream';
                const events = [];
                const chunks = [];
                const writable = new Writable({
                  write(chunk, encoding, callback) { chunks.push(String(chunk)); events.push('write:' + String(chunk)); callback(); },
                  final(callback) { events.push('final'); callback(); }
                });
                writable.on('prefinish', () => events.push('prefinish'));
                writable.on('finish', () => events.push('finish'));
                writable.on('close', () => events.push('close'));
                writable.write('alpha', () => events.push('callback:alpha'));
                writable.end('omega', () => events.push('callback:end'));
                await once(writable, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "write:alpha,write:omega,final,prefinish,callback:alpha,callback:end,finish,close\nalpha,omega",
        },
        EvalCase {
            ids: &["tc::stream::0054"],
            description: "_final precedes prefinish, finish, and close",
            source: r#"
                import { once } from 'node:events';
                import { Writable } from 'node:stream';
                const events = [];
                const writable = new Writable({
                  write(chunk, encoding, callback) { events.push('write'); callback(); },
                  final(callback) { events.push('final'); callback(); }
                });
                writable.on('prefinish', () => events.push('prefinish'));
                writable.on('finish', () => events.push('finish'));
                writable.on('close', () => events.push('close'));
                writable.end('payload');
                await once(writable, 'close');
                console.log(events.join(','));
            "#,
            expected: "write,final,prefinish,finish,close",
        },
    ]);
}

#[test]
fn writable_repeated_end_callbacks_preserve_terminal_fifo_contract_bd_fw7zd_1() {
    assert_cases(&[
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "success callbacks retain FIFO order across callback, finish, and close reentrancy",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('finish', () => {
                  events.push('finish');
                  writable.end((error) => events.push('from-finish:' + message(error)));
                });
                writable.on('close', () => {
                  events.push('close');
                  writable.end((error) => {
                    events.push('from-close:' + message(error));
                    console.log(events.join(','));
                  });
                });
                writable.end(() => {
                  events.push('first');
                  writable.end((error) => events.push('reentrant:' + message(error)));
                });
                writable.end(() => events.push('second'));
            "#,
            expected: "first,second,finish,reentrant:Cannot call end after a stream was finished,from-finish:Cannot call end after a stream was finished,close,from-close:Cannot call end after a stream was finished",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "callback-only repeats enqueue while finalization remains active",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const writable = new Writable({
                  write(chunk, encoding, callback) { callback(); },
                  final(callback) { events.push('final'); this.completeFinal = callback; }
                });
                writable.on('finish', () => events.push('finish'));
                writable.on('close', () => {
                  events.push('close');
                  console.log(events.join(','));
                });
                writable.end(() => events.push('first'));
                writable.end(() => events.push('second'));
                writable.completeFinal();
            "#,
            expected: "final,first,second,finish,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "write errors reach the initial FIFO before error while listener reentrancy waits for close",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({
                  write(chunk, encoding, callback) { callback(new Error('write-fail')); }
                });
                writable.on('error', (error) => {
                  events.push('error:' + error.message);
                  writable.end((late) => events.push('from-error:' + message(late)));
                });
                writable.on('close', () => events.push('close'));
                writable.end('payload', (error) => events.push('first:' + error.message));
                writable.end((error) => events.push('second:' + error.message));
                setImmediate(() => console.log(events.join(',')));
            "#,
            expected: "first:write-fail,second:write-fail,error:write-fail,close,from-error:Cannot call end after a stream was destroyed",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "final errors close before the original callback and destroy repeated callbacks",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({
                  write(chunk, encoding, callback) { callback(); },
                  final(callback) { callback(new Error('final-fail')); }
                });
                writable.on('error', (error) => events.push('error:' + error.message));
                writable.on('close', () => events.push('close'));
                writable.end((error) => events.push('first:' + error.message));
                writable.end((error) => {
                  events.push('second:' + message(error));
                  console.log(events.join(','));
                });
            "#,
            expected: "error:final-fail,close,first:final-fail,second:Cannot call end after a stream was destroyed",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "destroy reentrancy preserves the active success batch and finished late lane",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('finish', () => events.push('finish'));
                writable.on('error', (error) => events.push('error:' + error.message));
                writable.on('close', () => {
                  events.push('close');
                  console.log(events.join(','));
                });
                writable.end(() => {
                  events.push('first');
                  writable.end((error) => events.push('late:' + message(error)));
                  writable.destroy(new Error('destroy-reentrant'));
                });
                writable.end(() => events.push('second'));
            "#,
            expected: "first,second,finish,late:Cannot call end after a stream was finished,error:destroy-reentrant,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "destroy drains callbacks already registered and defers later registrations until close",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('error', (error) => events.push('error:' + error.message));
                writable.on('close', () => events.push('close'));
                writable.end('pending', (error) => events.push('first:' + error.message));
                writable.destroy(new Error('destroy-fail'));
                writable.end((error) => {
                  events.push('after:' + message(error));
                  console.log(events.join(','));
                });
            "#,
            expected: "first:destroy-fail,error:destroy-fail,close,after:Cannot call end after a stream was destroyed",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "destroy without an error still settles both sides of the terminal batch boundary",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('close', () => events.push('close'));
                writable.end('pending', (error) => events.push('first:' + message(error)));
                writable.destroy();
                writable.end((error) => {
                  events.push('after:' + message(error));
                  console.log(events.join(','));
                });
            "#,
            expected: "first:Cannot call end after a stream was destroyed,close,after:Cannot call end after a stream was destroyed",
        },
        EvalCase {
            ids: &["bd-fw7zd.1"],
            description: "destroy drops an end callback that never reached the terminal phase",
            source: r#"
                const { Writable } = require('stream');
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) {} });
                writable.on('error', (error) => events.push('error:' + error.message));
                writable.on('close', () => events.push('close'));
                writable.end('stuck', () => events.push('wrong:first'));
                writable.destroy(new Error('destroy-stuck'));
                writable.end((error) => {
                  events.push('after:' + message(error));
                  console.log(events.join(','));
                });
            "#,
            expected: "error:destroy-stuck,close,after:Cannot call end after a stream was destroyed",
        },
    ]);
}

// These bd-fw7zd.2 / bd-fw7zd.9 cases explicitly exercise the native Rust
// Writable kernel's non-forgeable state views and accounted WritableTombstone
// (whereas public CJS/ESM `stream` routes through Node-compatible
// `stream_module.js`, where `destroyed`/`writable` setters are mutable).
const WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2: &[EvalCase] = &[
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "guest property forgery cannot alter live or successful terminal state views",
        source: r#"
                import { Writable } from 'stream';
                const state = (writable) => [
                  writable.writable,
                  writable.writableEnded,
                  writable.writableFinished,
                  writable.writableLength,
                  writable.writableCorked,
                  writable.writableNeedDrain,
                  writable.writableObjectMode,
                  writable.writableHighWaterMark,
                  writable.destroyed,
                  writable.closed
                ].join(':');
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.writable = false; delete writable.writable;
                writable.writableEnded = true; delete writable.writableEnded;
                writable.writableFinished = true; delete writable.writableFinished;
                writable.writableLength = 999; delete writable.writableLength;
                writable.writableCorked = 999; delete writable.writableCorked;
                writable.writableNeedDrain = true; delete writable.writableNeedDrain;
                writable.writableObjectMode = true; delete writable.writableObjectMode;
                writable.writableHighWaterMark = 1; delete writable.writableHighWaterMark;
                writable.destroyed = true; delete writable.destroyed;
                writable.closed = true; delete writable.closed;
                delete writable.__type;
                console.log('pre:' + state(writable) + ':has=' + ('closed' in writable));
                writable.on('finish', () => console.log('finish:' + state(writable)));
                writable.on('close', () => console.log('close:' + state(writable)));
                writable.end();
            "#,
        expected: "pre:true:false:false:0:0:false:false:65536:false:false:has=true\nfinish:false:true:true:0:0:false:false:65536:false:false\nclose:false:true:true:0:0:false:false:65536:true:true",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "successful tombstones retain branding and deterministic post-close method behavior",
        source: r#"
                import { Writable } from 'stream';
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                delete writable.__type;
                writable.on('close', () => setImmediate(() => {
                  writable.write('late', (error) => events.push('write:' + message(error)));
                  writable.end((error) => {
                    events.push('end:' + message(error));
                    writable.end((again) => events.push('reend:' + message(again)));
                  });
                  writable.end('', (error) => events.push('end-chunk:' + message(error)));
                  setImmediate(() => console.log(events.join(',')));
                }));
                writable.end();
            "#,
        expected: "write:write after end,end:Cannot call end after a stream was finished,end-chunk:write after end,reend:Cannot call end after a stream was finished",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "successful tombstone write returns false without a callback",
        source: r#"
                import { Writable } from 'stream';
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                delete writable.__type;
                writable.on('close', () => setImmediate(() => {
                  console.log(writable.write('late'));
                }));
                writable.end();
            "#,
        expected: "false",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "successful tombstone end remains chainable without a callback",
        source: r#"
                import { Writable } from 'stream';
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                delete writable.__type;
                writable.on('close', () => setImmediate(() => {
                  console.log(writable.end() === writable);
                }));
                writable.end();
            "#,
        expected: "true",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "successful tombstone controls are no-ops and destroy stays idempotent",
        source: r#"
                import { Writable } from 'stream';
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                delete writable.__type;
                writable.on('close', () => setImmediate(() => {
                  console.log(String(writable.cork()) + ':' + String(writable.uncork()) + ':' + (writable.destroy() === writable));
                }));
                writable.end();
            "#,
        expected: "undefined:undefined:true",
    },
    EvalCase {
        ids: &["bd-fw7zd.9"],
        description: "fused post-close observations preserve returns and callback FIFO",
        source: r#"
                import { Writable } from 'stream';
                const events = [];
                const message = (error) => error && error.message || String(error);
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('close', () => setImmediate(() => {
                  const writeResult = writable.write('late', (error) => events.push('write:' + message(error)));
                  const endResult = writable.end((error) => events.push('end:' + message(error)));
                  const corkResult = writable.cork();
                  const uncorkResult = writable.uncork();
                  const destroyResult = writable.destroy();
                  events.push('returns:' + writeResult + ':' + (endResult === writable) + ':' + String(corkResult) + ':' + String(uncorkResult) + ':' + (destroyResult === writable));
                  setImmediate(() => console.log(events.join(',')));
                }));
                writable.end();
            "#,
        expected: "returns:false:true:undefined:undefined:true,write:write after end,end:Cannot call end after a stream was finished",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "destroyed tombstones retain branding and ignore a no-error late end callback",
        source: r#"
                import { Writable } from 'stream';
                const events = [];
                const message = (error) => error && error.message || String(error);
                const state = (writable) => [
                  writable.writable,
                  writable.writableEnded,
                  writable.writableFinished,
                  writable.writableLength,
                  writable.writableCorked,
                  writable.writableNeedDrain,
                  writable.writableObjectMode,
                  writable.writableHighWaterMark,
                  writable.destroyed,
                  writable.closed
                ].join(':');
                const writable = new Writable({ write(chunk, encoding, callback) {} });
                writable.on('close', () => {
                  events.push('close:' + state(writable));
                  setImmediate(() => {
                    events.push('post:' + state(writable));
                    const writeResult = writable.write('late', (error) => events.push('write:' + message(error)));
                    const endResult = writable.end(() => events.push('wrong:end'));
                    writable.end('late', (error) => events.push('end-chunk:' + message(error)));
                    events.push('methods:' + writeResult + ':' + (endResult === writable));
                    setImmediate(() => console.log(events.join(',')));
                  });
                });
                writable.destroy();
            "#,
        expected: "close:false:false:false:0:0:false:false:65536:true:true,post:false:false:false:0:0:false:false:65536:true:true,methods:false:true,write:Cannot call write after a stream was destroyed,end-chunk:Cannot call write after a stream was destroyed",
    },
    EvalCase {
        ids: &["bd-fw7zd.2"],
        description: "Writable state views stay authoritative through own-property reflection and copying",
        source: r#"
                import { Writable } from 'stream';
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                const child = Object.create(writable);
                const proxy = new Proxy(writable, {});
                const reflected = () => {
                  const entries = Object.fromEntries(Object.entries(writable));
                  const assigned = Object.assign({}, writable);
                  const enumerated = [];
                  for (const key in writable) enumerated.push(key);
                  return [
                    !writable.hasOwnProperty('closed'),
                    !writable.propertyIsEnumerable('closed'),
                    Object.getOwnPropertyDescriptor(writable, 'writableFinished') === undefined,
                    entries.writableFinished === undefined,
                    assigned.writableFinished === undefined,
                    Reflect.get(writable, 'writableFinished'),
                    Reflect.has(writable, 'closed'),
                    Object.keys(writable).indexOf('closed') < 0,
                    Object.getOwnPropertyNames(writable).indexOf('closed') < 0,
                    Reflect.ownKeys(writable).indexOf('closed') < 0,
                    enumerated.indexOf('closed') < 0,
                    JSON.parse(JSON.stringify(writable)).writableFinished === undefined,
                    child.writableFinished,
                    Reflect.get(child, 'writableFinished'),
                    'closed' in child,
                    proxy.writableFinished,
                    Reflect.get(proxy, 'writableFinished'),
                    Reflect.has(proxy, 'closed')
                  ].join(':');
                };
                writable.writableFinished = true; delete writable.writableFinished;
                writable.closed = true; delete writable.closed;
                console.log('pre:' + reflected());
                writable.on('close', () => console.log('post:' + reflected()));
                writable.end();
            "#,
        expected: "pre:true:true:true:true:true:false:true:true:true:true:true:true:false:false:true:false:false:true\npost:true:true:true:true:true:true:true:true:true:true:true:true:true:true:true:true:true:true",
    },
];

#[test]
fn writable_state_views_are_authoritative_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[0..1]);
}

#[test]
fn writable_terminal_methods_are_deterministic_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[1..2]);
}

#[test]
fn writable_terminal_method_results_are_stable_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[2..3]);
}

#[test]
fn writable_terminal_end_result_is_stable_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[3..4]);
}

#[test]
fn writable_terminal_controls_are_stable_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[4..5]);
}

#[test]
fn fused_post_close_writable_observations_terminate_bd_fw7zd_9() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[5..6]);
}

#[test]
fn writable_destroyed_tombstone_is_authoritative_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[6..7]);
}

#[test]
fn writable_state_reflection_is_authoritative_bd_fw7zd_2() {
    assert_native_cases(&WRITABLE_TOMBSTONE_CASES_BD_FW7ZD_2[7..8]);
}

#[test]
fn writable_cork_next_tick_prerequisite() {
    assert_cases(&[EvalCase {
        ids: &["tc::stream::0013"],
        description: "cork defers _write until uncork and keeps FIFO order",
        source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(c, e, cb) { console.log('w:' + c.toString()); cb(); } });
                writable.cork();
                writable.write('a');
                writable.write('b');
                console.log('corked-no-writes-yet');
                process.nextTick(() => { writable.uncork(); console.log('after-uncork'); writable.end(); });
            "#,
        expected: "corked-no-writes-yet\nw:a\nw:b\nafter-uncork",
    }]);
}

#[test]
fn writable_cork_uncork_and_destroy() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0052"],
            description: "cork exposes buffered byte length and flushes before finish",
            source: r#"
                import { once } from 'node:events';
                import { Writable } from 'node:stream';
                const events = [];
                const chunks = [];
                const writable = new Writable({
                  write(chunk, encoding, callback) { chunks.push(String(chunk)); events.push('write:' + String(chunk)); callback(); }
                });
                writable.on('finish', () => events.push('finish'));
                writable.on('close', () => events.push('close'));
                writable.cork();
                writable.write('one');
                writable.write('two');
                events.push('buffered:' + writable.writableLength);
                writable.uncork();
                writable.end();
                await once(writable, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "buffered:6,write:one,write:two,finish,close\none,two",
        },
        EvalCase {
            ids: &["tc::stream::0044"],
            description: "destroy closes a Writable without finish",
            source: r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(c, e, cb) { cb(); } });
                writable.on('finish', () => console.log('wrong'));
                writable.on('close', () => console.log('close'));
                writable.write('a');
                writable.destroy();
                console.log('destroyed:' + writable.destroyed);
            "#,
            expected: "destroyed:true\nclose",
        },
        EvalCase {
            ids: &["tc::stream::0055"],
            description: "Writable error is observed before destroy close",
            source: r#"
                import { once } from 'node:events';
                import { Writable } from 'node:stream';
                const events = [];
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('error', (error) => events.push('error:' + error.message));
                writable.on('finish', () => events.push('finish'));
                writable.on('close', () => events.push('close'));
                writable.emit('error', new Error('write-fail'));
                writable.destroy();
                await once(writable, 'close');
                console.log(events.join(','));
            "#,
            expected: "error:write-fail,close",
        },
    ]);
}

#[test]
fn writable_destroy_error_argument_is_deferred_and_handled() {
    assert_eq!(
        eval_console(
            r#"
                const { Writable } = require('stream');
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                writable.on('error', (error) => console.log('error:' + error.message));
                writable.on('close', () => console.log('close'));
                writable.destroy(new Error('boom'));
                console.log('sync:' + writable.destroyed + ':' + writable.closed);
            "#,
        ),
        "sync:true:true\nerror:boom\nclose"
    );
}

#[test]
fn transform_flush_and_object_mode() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0014"],
            description: "Transform maps byte chunks in write order",
            source: r#"
                const { Transform } = require('stream');
                const transform = new Transform({
                  transform(chunk, encoding, callback) { callback(null, chunk.toString().toUpperCase()); }
                });
                transform.on('data', (chunk) => console.log('out:' + chunk.toString()));
                transform.on('end', () => console.log('end'));
                transform.write('abc');
                transform.end('def');
            "#,
            expected: "out:ABC\nout:DEF\nend",
        },
        EvalCase {
            ids: &["tc::stream::0015"],
            description: "_flush appends a final readable chunk",
            source: r#"
                const { Transform } = require('stream');
                const transform = new Transform({
                  transform(chunk, encoding, callback) { callback(null, chunk); },
                  flush(callback) { this.push('FLUSHED'); callback(); }
                });
                const output = [];
                transform.on('data', (chunk) => output.push(chunk.toString()));
                transform.on('end', () => console.log(output.join('|')));
                transform.end('body');
            "#,
            expected: "body|FLUSHED",
        },
        EvalCase {
            ids: &["tc::stream::0038"],
            description: "object-mode Transform maps objects one-to-one",
            source: r#"
                const { Transform } = require('stream');
                const transform = new Transform({
                  objectMode: true,
                  transform(value, encoding, callback) { callback(null, { v: value.v * 2 }); }
                });
                transform.on('data', (value) => console.log('v:' + value.v));
                transform.on('end', () => console.log('end'));
                transform.write({ v: 3 });
                transform.end({ v: 5 });
            "#,
            expected: "v:6\nv:10\nend",
        },
    ]);
}

#[test]
fn transform_async_serialization_and_drain_bd_fw7zd_12() {
    assert_cases(&[
        EvalCase {
            ids: &["bd-fw7zd.12-transform-error-dual-close"],
            description: "Transform callback errors destroy both halves through one shared close",
            source: r#"
                const { Transform } = require('stream');
                const events = [];
                const transform = new Transform({ transform(chunk, encoding, callback) { callback(new Error('boom')); } });
                transform.on('error', error => events.push('error:' + error.message));
                transform.on('close', () => {
                  events.push('close:' + transform.destroyed + ':' + transform.closed);
                  console.log(events.join(','));
                });
                transform.write('x');
            "#,
            expected: "error:boom,close:true:true",
        },
        EvalCase {
            ids: &["bd-fw7zd.12-transform-flush-throw-dual-close"],
            description: "Transform flush throws use the same aggregate error and close path",
            source: r#"
                const { Transform } = require('stream');
                const events = [];
                const transform = new Transform({
                  transform(chunk, encoding, callback) { callback(null, chunk); },
                  flush() { throw new Error('flush-boom'); }
                });
                transform.resume();
                transform.on('error', error => events.push('error:' + error.message));
                transform.on('close', () => {
                  events.push('close:' + transform.destroyed + ':' + transform.closed);
                  console.log(events.join(','));
                });
                transform.end('x');
            "#,
            expected: "error:flush-boom,close:true:true",
        },
        EvalCase {
            ids: &["tc::stream::0059"],
            description: "Transform retains one drain obligation across async callbacks",
            source: r#"
                import { once } from 'node:events';
                import { Transform } from 'node:stream';
                const events = [];
                const transform = new Transform({
                  highWaterMark: 4,
                  transform(chunk, encoding, callback) { setImmediate(() => callback(null, chunk)); }
                });
                transform.resume();
                transform.on('drain', () => events.push('drain'));
                transform.on('end', () => events.push('end'));
                transform.on('close', () => events.push('close'));
                events.push('write:first:' + transform.write(Buffer.alloc(8, 'a')));
                events.push('write:second:' + transform.write(Buffer.alloc(8, 'b')));
                await once(transform, 'drain');
                transform.end();
                await once(transform, 'close');
                console.log(events.join(','));
            "#,
            expected: "write:first:false,write:second:false,drain,end,close",
        },
        EvalCase {
            ids: &["tc::stream::0065"],
            description: "async Transform callbacks serialize before pipeline resolution",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const chunks = [];
                const transform = new Transform({
                  transform(chunk, encoding, callback) {
                    const text = String(chunk);
                    events.push('start:' + text);
                    setImmediate(() => { events.push('done:' + text); callback(null, text + '!'); });
                  }
                });
                const sink = new Writable({
                  write(chunk, encoding, callback) { chunks.push(String(chunk)); events.push('write:' + String(chunk)); callback(); }
                });
                await pipeline(Readable.from(['one', 'two']), transform, sink);
                events.push('pipeline:resolved');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "start:one,done:one,write:one!,start:two,done:two,write:two!,pipeline:resolved\none!,two!",
        },
    ]);
}

#[test]
fn passthrough_preserves_chunks_and_shared_lifecycle() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0016"],
            description: "PassThrough preserves byte chunks",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const output = [];
                stream.on('data', (chunk) => output.push(chunk.toString()));
                stream.on('end', () => console.log(output.join(',')));
                stream.write('1');
                stream.write('2');
                stream.end('3');
            "#,
            expected: "1,2,3",
        },
        EvalCase {
            ids: &["tc::stream::0064"],
            description: "ESM PassThrough emits data, end, and close in order",
            source: r#"
                import { once } from 'node:events';
                import { PassThrough } from 'node:stream';
                const events = [];
                const chunks = [];
                const stream = new PassThrough();
                stream.on('data', (chunk) => { events.push('data'); chunks.push(String(chunk)); });
                stream.on('end', () => events.push('end'));
                stream.on('close', () => events.push('close'));
                stream.write('front');
                stream.end('back');
                await once(stream, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "data,data,end,close\nfront,back",
        },
        EvalCase {
            ids: &[],
            description: "PassThrough shared closed flags remain false until readable close",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                stream.resume();
                stream.on('prefinish', () => console.log('prefinish:' + stream.destroyed + ':' + stream.closed));
                stream.on('end', () => {
                  delete stream.__type;
                  console.log('end:' + stream.destroyed + ':' + stream.closed);
                });
                stream.on('finish', () => console.log('finish:' + stream.destroyed + ':' + stream.closed));
                stream.on('close', () => console.log('close:' + stream.destroyed + ':' + stream.closed));
                stream.end('x');
            "#,
            expected: "prefinish:false:false\nend:false:false\nfinish:false:false\nclose:true:true",
        },
        EvalCase {
            ids: &[],
            description: "paused PassThrough finishes without waiting for its buffered readable half",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('end', () => events.push('wrong:end'));
                stream.on('close', () => events.push('wrong:close'));
                stream.on('finish', () => {
                  events.push('finish');
                  console.log(events.join(',') + ':' + stream.readableEnded + ':' + stream.readableLength + ':' + stream.closed);
                });
                stream.end('x');
            "#,
            expected: "prefinish,finish:false:1:false",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 keep explicit-pause prefinish synchronous",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.pause();
                stream.on('prefinish', () => events.push('prefinish'));
                events.push('before');
                stream.end('x');
                events.push('after');
                console.log(events.join(','));
            "#,
            expected: "before,prefinish,after",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Bun 1.3.14 notifies an empty pull observer before prefinish",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('finish', () => {
                  events.push('finish');
                  console.log(events.join(','));
                });
                stream.end();
            "#,
            expected: "readable:0,prefinish,finish",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject push from delayed empty-pull prefinish",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('push:' + stream.push('x'));
                });
                stream.on('finish', () => events.push('finish'));
                stream.on('error', (error) => events.push('error:' + error.code));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end();
            "#,
            expected: "readable:0,prefinish,push:false,error:ERR_STREAM_PUSH_AFTER_EOF,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject callback write from delayed empty-pull prefinish",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('write:' + stream.write('x', (error) => events.push('callback:' + error.code)));
                });
                stream.on('finish', () => events.push('finish'));
                stream.on('error', (error) => events.push('error:' + error.code));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end();
            "#,
            expected: "readable:0,prefinish,write:false,callback:ERR_STREAM_WRITE_AFTER_END,error:ERR_STREAM_WRITE_AFTER_END,close",
        },
        EvalCase {
            ids: &[],
            description: "prefinish pause cannot revoke an already-flowing end-before-finish commitment",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.resume();
                stream.on('prefinish', () => { events.push('prefinish'); stream.pause(); });
                stream.on('end', () => events.push('end'));
                stream.on('finish', () => events.push('finish'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "prefinish,end,finish,close",
        },
        EvalCase {
            ids: &[],
            description: "prefinish resume cannot retroactively defer a paused Writable finish",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('prefinish', () => { events.push('prefinish'); stream.resume(); });
                stream.on('end', () => events.push('end'));
                stream.on('finish', () => events.push('finish'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "prefinish,finish,end,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 order a synchronous pull drain end before finish",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => {
                  events.push('readable:' + stream.readableFlowing);
                  const chunk = stream.read();
                  if (chunk) events.push('read:' + String(chunk));
                });
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('end', () => events.push('end:' + stream.readableFlowing));
                stream.on('finish', () => events.push('finish'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "readable:false,read:x,prefinish,readable:false,end:false,finish,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 do not treat a direct read as listener pull evidence",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.write('x');
                events.push('read:' + String(stream.read()));
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('end', () => events.push('end'));
                stream.on('finish', () => { events.push('finish'); console.log(events.join(',')); });
                stream.end();
            "#,
            expected: "read:x,prefinish,finish",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 finish a passive pull listener with unread data",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('finish', () => {
                  events.push('finish:' + stream.readableLength + ':' + stream.readableEnded);
                  console.log(events.join(','));
                });
                stream.end('x');
            "#,
            expected: "readable:1,prefinish,readable:1,finish:1:false",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 finish after a partial pull with its remainder unread",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                let consumed = false;
                stream.on('readable', () => {
                  events.push('readable:' + stream.readableLength);
                  if (!consumed) {
                    consumed = true;
                    events.push('read:' + String(stream.read(1)));
                  }
                });
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('finish', () => {
                  events.push('finish:' + stream.readableLength + ':' + stream.readableEnded);
                  console.log(events.join(','));
                });
                stream.end('xy');
            "#,
            expected: "readable:2,read:x,prefinish,readable:1,finish:1:false",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject a prefinish push after committed EOF",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.resume();
                stream.on('data', (chunk) => events.push('data:' + String(chunk)));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('push:' + stream.push('extra'));
                  stream.pause();
                  events.push('paused:' + stream.readableFlowing + ':' + stream.readableLength);
                });
                stream.on('error', (error) => events.push('error:' + error.code + ':' + error.message));
                stream.on('finish', () => events.push('finish'));
                stream.on('end', () => events.push('end'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "data:x,prefinish,push:false,paused:false:0,error:ERR_STREAM_PUSH_AFTER_EOF:stream.push() after EOF,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject a prefinish write after committed end",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.resume();
                stream.on('data', (chunk) => events.push('data:' + String(chunk)));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('write:' + stream.write('extra'));
                  stream.pause();
                  events.push('paused:' + stream.readableFlowing + ':' + stream.readableLength);
                });
                stream.on('error', (error) => events.push('error:' + error.code + ':' + error.message));
                stream.on('finish', () => events.push('finish'));
                stream.on('end', () => events.push('end'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "data:x,prefinish,write:false,paused:false:0,error:ERR_STREAM_WRITE_AFTER_END:write after end,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject a passive-pull prefinish push after EOF",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('push:' + stream.push('extra'));
                });
                stream.on('error', (error) => events.push('error:' + error.code));
                stream.on('finish', () => events.push('finish'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "readable:1,prefinish,push:false,error:ERR_STREAM_PUSH_AFTER_EOF,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 reject passive-pull prefinish write callbacks",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.on('readable', () => events.push('readable:' + stream.readableLength));
                stream.on('prefinish', () => {
                  events.push('prefinish');
                  events.push('write:' + stream.write('extra', (error) => events.push('callback:' + error.code)));
                });
                stream.on('error', (error) => events.push('error:' + error.code));
                stream.on('finish', () => events.push('finish'));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end('x');
            "#,
            expected: "readable:1,prefinish,write:false,callback:ERR_STREAM_WRITE_AFTER_END,error:ERR_STREAM_WRITE_AFTER_END,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 preserve finish when end destroys PassThrough",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.resume();
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('end', () => { events.push('end'); stream.destroy(); });
                stream.on('finish', () => events.push('finish'));
                stream.on('error', (error) => events.push('error:' + error.message));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end();
            "#,
            expected: "prefinish,end,finish,close",
        },
        EvalCase {
            ids: &["bd-fw7zd.11"],
            description: "Node 20.19.4 and Bun 1.3.14 order finish before end-destroy error and close",
            source: r#"
                const { PassThrough } = require('stream');
                const stream = new PassThrough();
                const events = [];
                stream.resume();
                stream.on('prefinish', () => events.push('prefinish'));
                stream.on('end', () => { events.push('end'); stream.destroy(new Error('boom')); });
                stream.on('finish', () => events.push('finish'));
                stream.on('error', (error) => events.push('error:' + error.message));
                stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
                stream.end();
            "#,
            expected: "prefinish,end,finish,error:boom,close",
        },
    ]);
    // Native PassThrough kernel regression (bd-fw7zd.10): synchronous `data`
    // listener throws terminate both native halves while rethrowing the exact
    // marker (public Node `stream_module.js` leaves the stream open on sync
    // listener throw, matching Node.js).
    assert_native_cases(&[EvalCase {
        ids: &[],
        description: "PassThrough preserves a synchronous listener throw while terminating both halves",
        source: r#"
                import { PassThrough } from 'stream';
                const stream = new PassThrough();
                const marker = { message: 'boom' };
                stream.on('data', () => { throw marker; });
                stream.on('error', (error) => console.log('error:' + (error === marker)));
                stream.on('close', () => console.log('close'));
                try {
                  stream.write('x');
                } catch (error) {
                  console.log('caught:' + (error === marker) + ':' + error.message);
                }
                console.log('state:' + stream.destroyed + ':' + stream.closed);
            "#,
        expected: "caught:true:boom\nstate:true:true\nerror:true\nclose",
    }]);
}

#[test]
fn promise_pipeline_covers_sync_transform_object_mode_and_flush() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0056"],
            description: "promise pipeline resolves after transformed bytes reach the sink",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const chunks = [];
                const upper = new Transform({
                  transform(chunk, encoding, callback) { events.push('transform'); callback(null, String(chunk).toUpperCase()); }
                });
                const sink = new Writable({
                  write(chunk, encoding, callback) { events.push('write'); chunks.push(String(chunk)); callback(); }
                });
                await pipeline(Readable.from(['ab', 'cd']), upper, sink);
                events.push('pipeline:resolved');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "transform,write,transform,write,pipeline:resolved\nAB,CD",
        },
        EvalCase {
            ids: &["tc::stream::0057"],
            description: "promise pipeline preserves object-mode mapping order",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const chunks = [];
                const mapper = new Transform({
                  objectMode: true,
                  transform(chunk, encoding, callback) { events.push('map:' + chunk.value); callback(null, { value: chunk.value * 2 }); }
                });
                const sink = new Writable({
                  objectMode: true,
                  write(chunk, encoding, callback) { chunks.push(chunk.value); events.push('write:' + chunk.value); callback(); }
                });
                await pipeline(Readable.from([{ value: 2 }, { value: 4 }], { objectMode: true }), mapper, sink);
                events.push('pipeline:resolved');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "map:2,write:4,map:4,write:8,pipeline:resolved\n4,8",
        },
        EvalCase {
            ids: &["tc::stream::0058"],
            description: "_flush output reaches the sink before promise resolution",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const chunks = [];
                const transform = new Transform({
                  transform(chunk, encoding, callback) { events.push('transform:' + String(chunk)); callback(null, chunk); },
                  flush(callback) { events.push('flush'); callback(null, 'tail'); }
                });
                const sink = new Writable({
                  write(chunk, encoding, callback) { events.push('write:' + String(chunk)); chunks.push(String(chunk)); callback(); }
                });
                await pipeline(Readable.from(['head']), transform, sink);
                events.push('pipeline:resolved');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "transform:head,write:head,flush,write:tail,pipeline:resolved\nhead,tail",
        },
    ]);
}

#[test]
fn readable_pipe_returns_destination_and_preserves_lifecycle_order_bd_7h43f() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0017"],
            description: "pipe returns the destination and finishes after ordered writes",
            source: r#"
                const { Readable, Writable } = require('stream');
                const source = Readable.from(['p1', 'p2']);
                const chunks = [];
                const sink = new Writable({ write(chunk, encoding, callback) { chunks.push(chunk.toString()); callback(); } });
                sink.on('finish', () => console.log(chunks.join(',')));
                console.log(source.pipe(sink) === sink);
            "#,
            expected: "true\np1,p2",
        },
        EvalCase {
            ids: &["tc::stream::0062"],
            description: "ESM pipe event precedes writes, finish, and close",
            source: r#"
                import { once } from 'node:events';
                import { Readable, Writable } from 'node:stream';
                const events = [];
                const chunks = [];
                const source = Readable.from(['north', 'south']);
                const sink = new Writable({
                  write(chunk, encoding, callback) { chunks.push(String(chunk)); events.push('write:' + String(chunk)); callback(); }
                });
                sink.on('pipe', () => events.push('pipe'));
                sink.on('finish', () => events.push('finish'));
                sink.on('close', () => events.push('close'));
                source.pipe(sink);
                await once(sink, 'close');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "pipe,write:north,write:south,finish,close\nnorth,south",
        },
    ]);
}

// These explicit kernel probes adapt named fixture imports to typed hostcalls,
// including the authenticated native pipe edge. Ordinary ESM and CJS probes
// above and below use the public shared module without this adapter.
#[test]
fn native_pipe_resumes_after_async_destination_drain_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from([1, 2, 3]);
        const events = [];
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            events.push('write:' + chunk);
            setImmediate(() => {
              events.push('paused:' + source.readableFlowing);
              events.push('done:' + chunk);
              done();
            });
          }
        });
        sink.on('finish', () => console.log(events.join(',')));
        source.pipe(sink);
    "#;
    assert_eq!(
        eval_native_console(source),
        "write:1,paused:false,done:1,write:2,paused:false,done:2,write:3,paused:false,done:3"
    );
}

#[test]
fn native_pipe_zero_high_water_mark_preserves_all_chunks_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const chunks = [];
        const source = Readable.from(['a', 'b', 'c', 'd']);
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 0,
          write(chunk, encoding, done) { chunks.push(chunk); done(); }
        });
        sink.on('finish', () => console.log(chunks.join(',')));
        console.log(source.pipe(sink) === sink);
    "#;
    assert_eq!(eval_native_console(source), "true\na,b,c,d");
}

#[test]
fn native_pipe_synthetic_drain_cannot_release_pending_write_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from([1, 2]);
        const observations = [];
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            setImmediate(() => {
              sink.writableNeedDrain = false;
              sink.emit('drain');
              observations.push(chunk + ':' + source.readableFlowing);
              done();
            });
          }
        });
        sink.on('finish', () => console.log(observations.join(',')));
        source.pipe(sink);
    "#;
    assert_eq!(eval_native_console(source), "1:false,2:false");
}

#[test]
fn native_pipe_replacement_during_drain_ignores_stale_callback_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from([1, 2, 3]);
        const firstChunks = [];
        const secondChunks = [];
        const first = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            firstChunks.push(chunk);
            setImmediate(done);
          }
        });
        const second = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            secondChunks.push(chunk);
            setImmediate(done);
          }
        });
        first.once('drain', () => {
          source.unpipe(first);
          source.pipe(second);
          first.end();
        });
        second.on('finish', () => {
          console.log(firstChunks.join(',') + '|' + secondChunks.join(','));
        });
        source.pipe(first);
    "#;
    assert_eq!(eval_native_console(source), "1|2,3");
}

#[test]
fn native_pipe_removing_drain_listeners_cancels_resume_bd_305gi_2() {
    for observe_removal in [false, true] {
        let source = format!(
            r#"
                import {{ Readable, Writable }} from 'stream';
                const source = Readable.from([1, 2, 3]);
                const chunks = [];
                const sink = new Writable({{
                  objectMode: true,
                  highWaterMark: 1,
                  write(chunk, encoding, done) {{
                    chunks.push(chunk);
                    setImmediate(() => {{
                      sink.removeAllListeners('drain');
                      done();
                      setImmediate(() => {{
                        console.log(chunks.join(',') + ':' + source.readableFlowing);
                      }});
                    }});
                  }}
                }});
                if ({observe_removal}) sink.on('removeListener', () => {{}});
                source.pipe(sink);
            "#
        );
        assert_eq!(eval_native_console(&source), "1:false");
    }
}

#[test]
fn native_from_iterable_collects_set_and_live_mutation_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const values = new Set([1, 2]);
        const stream = Readable.from(values);
        values.delete(1);
        values.add(3);
        stream.toArray().then(result => console.log(result.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "2,3");
}

#[test]
fn native_from_iterable_collects_map_entries_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'node:stream';
        const values = new Map([['a', 1], ['b', 2]]);
        Readable.from(values).toArray().then(result => console.log(result.map(pair => pair.join(':')).join(',')));
    "#;
    assert_eq!(eval_native_console(source), "a:1,b:2");
}

#[test]
fn native_from_iterable_generator_preserves_values_and_finally_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const retained = { value: 2, then: 42 };
        const events = [];
        function* values() {
          try { events.push('start'); yield 1; yield retained; yield 3; }
          finally { events.push('finally'); }
        }
        const stream = Readable.from(values());
        events.push('created');
        stream.on('end', () => events.push('end'));
        stream.on('close', () => events.push('close'));
        stream.toArray().then(result => console.log(result.length, result[1] === retained, events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "3 true created,start,finally,end,close"
    );
}

#[test]
fn native_from_iterable_observes_dynamic_next_and_result_getters_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        let count = 0;
        const iterable = {
          [Symbol.iterator]() { events.push('iterator'); return this; },
          get next() {
            events.push('next-get');
            return function () {
              events.push('next-call');
              const value = ++count;
              return {
                get done() { events.push('done'); return value > 2; },
                get value() { events.push('value'); return value; }
              };
            };
          },
          return() { events.push('return'); return { done: true }; }
        };
        const stream = Readable.from(iterable);
        events.push('created');
        stream.toArray().then(result => console.log(result.join(','), events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "1,2 iterator,created,next-get,next-call,value,done,next-get,next-call,value,done,next-get,next-call,value,done,return"
    );
}

#[test]
fn native_from_iterable_honors_array_iterator_override_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const values = [1, 2, 3];
        values[Symbol.iterator] = function* () { yield 8; yield 9; };
        Readable.from(values).toArray().then(result => console.log(result.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "8,9");
}

#[test]
fn native_from_iterable_read_then_collects_remaining_values_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        function* values() { yield 1; yield 2; yield 3; }
        const stream = Readable.from(values());
        console.log(stream.read());
        stream.toArray().then(result => console.log(result.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "1\n2,3");
}

#[test]
fn native_from_iterable_destroy_runs_generator_finally_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let finalized = 0;
        function* produce() {
          try { while (true) yield 1; }
          finally { finalized++; }
        }
        const stream = Readable.from(produce());
        console.log(stream.read());
        stream.destroy();
        stream.destroy();
        console.log(finalized);
        stream.on('close', () => console.log(finalized));
    "#;
    assert_eq!(eval_native_console(source), "1\n1\n1");
}

#[test]
fn native_from_iterable_preserves_thrown_values_and_closes_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = function failure() {};
        const events = [];
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          throw(error) { events.push(error === failure ? 'throw' : 'wrong'); return { done: false }; },
          return() { events.push('return'); return { done: true }; }
        };
        const stream = Readable.from(source);
        stream.on('close', () => events.push('close'));
        stream.toArray().catch(error => console.log(error === failure, events.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "true throw,return,close");
}

#[test]
fn native_from_iterable_aggregates_cleanup_failure_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = new Error('source failed');
        const cleanup = new Error('close failed');
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          return() { throw cleanup; }
        };
        Readable.from(source).toArray().catch(error => {
          console.log(error instanceof AggregateError, error.errors[0] === cleanup,
                      error.errors[1] === failure, error.message);
        });
    "#;
    assert_eq!(eval_native_console(source), "true true true close failed");
}

#[test]
fn native_from_iterable_preserves_destroy_outcome_after_reentrant_next_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        let closed = 0;
        let stream;
        const source = {
          [Symbol.iterator]() { return this; },
          next() {
            events.push('before');
            stream.destroy();
            events.push('after');
            return {
              get value() { events.push('value'); return 1; },
              get done() { events.push('done'); throw new Error('result getter after destroy'); }
            };
          },
          return() { events.push('return'); closed++; return { done: true }; }
        };
        stream = Readable.from(source);
        stream.toArray().catch(error => console.log(error.code, closed, events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "ERR_STREAM_PREMATURE_CLOSE 1 before,return,after,value,done"
    );
}

#[test]
fn native_from_iterable_rejects_null_and_runs_cleanup_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let closed = 0;
        function* values() { try { yield null; } finally { closed++; } }
        Readable.from(values()).toArray().catch(error => {
          console.log(error instanceof TypeError, error.code, closed);
        });
    "#;
    assert_eq!(eval_native_console(source), "true ERR_STREAM_NULL_VALUES 1");
}

#[test]
fn native_from_iterable_keeps_buffer_fast_path_and_typed_array_iteration_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const buffer = Buffer.from([1, 2, 3]);
        Readable.from(buffer).toArray().then(result => {
          console.log(result.length, result[0] === buffer, Buffer.isBuffer(result[0]));
          Readable.from(new Uint8Array([4, 5])).toArray().then(values => console.log(values.join(',')));
        });
    "#;
    assert_eq!(eval_native_console(source), "1 true true\n4,5");
}

#[test]
fn native_from_iterable_byte_mode_validation_closes_producer_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        function* values() {
          try { yield 7; }
          finally { events.push('finally'); }
        }
        const stream = Readable.from(values(), { objectMode: false });
        stream.on('data', () => events.push('data'));
        stream.on('error', error => events.push(error instanceof TypeError ? 'error' : 'wrong'));
        stream.on('close', () => console.log(events.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "finally,error");
}

#[test]
fn native_from_iterable_cleanup_get_order_and_reentrant_destroy_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        let stream;
        const source = {
          get [Symbol.iterator]() {
            events.push('iterator-get');
            return function () { events.push('iterator-call'); return this; };
          },
          next() { events.push('next'); return { done: true }; },
          get throw() { events.push('throw-get'); return undefined; },
          get return() {
            events.push('return-get');
            return function () {
              events.push('return-call:' + stream.destroyed);
              stream.destroy(new Error('ignored while closing'));
              return {
                get value() { events.push('value'); return 1; },
                get done() { throw new Error('return.done must not be read'); }
              };
            };
          }
        };
        stream = Readable.from(source);
        stream.toArray().then(() => console.log(events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "iterator-get,iterator-get,iterator-call,next,throw-get,return-get,return-get,return-call:true,value"
    );
}

#[test]
fn native_from_iterable_throw_cleanup_failure_does_not_call_return_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        const failure = new Error('source');
        const cleanup = new Error('cleanup');
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          get throw() {
            events.push('throw-get');
            return function () { events.push('throw-call'); throw cleanup; };
          },
          return() { events.push('return'); return { done: true }; }
        };
        Readable.from(source).toArray().catch(error => console.log(
          error instanceof AggregateError, error.errors[0] === cleanup,
          error.errors[1] === failure, events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "true true true throw-get,throw-get,throw-call"
    );
}

#[test]
fn native_from_iterable_invalid_throw_result_does_not_call_return_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let returned = 0;
        const failure = new Error('source');
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          throw() { return undefined; },
          return() { returned++; return { done: true }; }
        };
        Readable.from(source).toArray().catch(error => console.log(
          error instanceof AggregateError, error.errors[0] instanceof TypeError,
          error.errors[1] === failure, returned));
    "#;
    assert_eq!(eval_native_console(source), "true true true 0");
}

#[test]
fn native_from_iterable_falsy_throws_close_without_error_events_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const checks = [undefined, null, false, 0, ''].map(failure => {
          const events = [];
          const source = {
            [Symbol.iterator]() { return this; },
            next() { throw failure; },
            throw() { events.push('throw'); return { done: true }; },
            return() { events.push('return'); return { done: true }; }
          };
          const stream = Readable.from(source);
          stream.on('error', () => events.push('error'));
          return stream.toArray().catch(error => error.code + ':' + events.join(','));
        });
        Promise.all(checks).then(results => console.log(results.join('|')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "ERR_STREAM_PREMATURE_CLOSE:return|ERR_STREAM_PREMATURE_CLOSE:return|ERR_STREAM_PREMATURE_CLOSE:return|ERR_STREAM_PREMATURE_CLOSE:return|ERR_STREAM_PREMATURE_CLOSE:return"
    );
}

#[test]
fn native_from_iterable_reuses_existing_cleanup_aggregate_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const earlier = new Error('earlier');
        const failure = new Error('source');
        const cleanup = new AggregateError([earlier], 'cleanup');
        cleanup.code = 'CLEANUP';
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          return() { throw cleanup; }
        };
        Readable.from(source).toArray().catch(error => console.log(
          error === cleanup, error.errors[0] === earlier,
          error.errors[1] === failure, error.code));
    "#;
    assert_eq!(eval_native_console(source), "true true true CLEANUP");
}

#[test]
fn native_from_iterable_cleanup_aggregate_observes_message_and_code_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        const failure = new Error('source');
        const cleanup = {
          get errors() { events.push('errors'); return undefined; },
          get message() { events.push('message'); return 'cleanup'; },
          get code() { events.push('code'); return 'CLEANUP'; }
        };
        const source = {
          [Symbol.iterator]() { return this; },
          next() { throw failure; },
          return() { throw cleanup; }
        };
        Readable.from(source).toArray().catch(error => console.log(
          error.errors[0] === cleanup, error.errors[1] === failure,
          error.message, error.code, events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "true true cleanup CLEANUP errors,message,code"
    );
}

#[test]
fn native_to_array_consumes_later_read_callbacks_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let next = 1;
        let reads = 0;
        const source = new Readable({
          objectMode: true,
          highWaterMark: 1,
          read() {
            reads++;
            const value = next++;
            setImmediate(() => this.push(value <= 3 ? value : null));
          }
        });
        const result = source.toArray();
        console.log(result instanceof Promise, source.readableFlowing, source.isPaused());
        result.then(values => {
          console.log(values.join(','), reads, source.readableEnded, source.destroyed);
        });
    "#;
    assert_eq!(
        eval_native_console(source),
        "true false true\n1,2,3 4 true true"
    );
}

#[test]
fn native_to_array_drains_bounded_readable_backpressure_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let next = 1;
        let reads = 0;
        const source = new Readable({
          objectMode: true,
          highWaterMark: 1,
          read() {
            reads++;
            while (next <= 4) {
              if (!this.push(next++)) return;
            }
            this.push(null);
          }
        });
        source.toArray().then(values => console.log(values.join(','), reads));
    "#;
    assert_eq!(eval_native_console(source), "1,2,3,4 5");
}

#[test]
fn native_to_array_coalesces_passthrough_bytes_bd_305gi_2() {
    let source = r#"
        import { PassThrough } from 'stream';
        const stream = new PassThrough();
        const result = stream.toArray();
        stream.write(Buffer.from([1, 2]));
        stream.end(Buffer.from([3]));
        result.then(chunks => {
          console.log(chunks.length, Buffer.concat(chunks).toString('hex'),
                      Buffer.isBuffer(chunks[0]), stream.readableEnded, stream.writableFinished);
        });
    "#;
    assert_eq!(eval_native_console(source), "1 010203 true true true");
}

#[test]
fn native_to_array_ignores_empty_bytes_but_keeps_empty_objects_bd_305gi_2() {
    let source = r#"
        import { Readable, PassThrough } from 'stream';
        const options = { read() { this.push(''); this.push(Buffer.alloc(0)); this.push(null); } };
        const bytes = new Readable(options);
        const decoded = new Readable(options);
        decoded.setEncoding('utf8');
        const pass = new PassThrough();
        const passed = pass.toArray();
        pass.end(Buffer.alloc(0));
        const objects = new Readable({ objectMode: true,
            read() { this.push(''); this.push(Buffer.alloc(0)); this.push(null); } });
        Promise.all([bytes.toArray(), decoded.toArray(), passed, objects.toArray()])
            .then(results => console.log(results[0].length, results[1].length,
                results[2].length, results[3].length, results[3][0] === '',
                Buffer.isBuffer(results[3][1])));
    "#;
    assert_eq!(eval_native_console(source), "0 0 0 2 true true");
}

#[test]
fn native_to_array_collects_async_transform_and_flush_bd_305gi_2() {
    let source = r#"
        import { Transform } from 'stream';
        const stream = new Transform({
          objectMode: true,
          highWaterMark: 1,
          transform(chunk, encoding, done) {
            setImmediate(() => done(null, chunk * 2));
          },
          flush(done) { setImmediate(() => done(null, 99)); }
        });
        const result = stream.toArray();
        stream.write(1);
        stream.end(2);
        result.then(values => console.log(values.join(','), stream.writableFinished));
    "#;
    assert_eq!(eval_native_console(source), "2,4,99 true");
}

#[test]
fn native_to_array_preserves_partial_reads_and_chunk_identity_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const retained = { value: 2 };
        const source = new Readable({ objectMode: true, read() {} });
        source.push(1);
        source.push(retained);
        console.log(source.read());
        const result = source.toArray();
        source.readableLength = 1000000;
        source.readableEnded = true;
        source.push(3);
        source.push(null);
        result.then(values => console.log(values.length, values[0] === retained, values[1]));
    "#;
    assert_eq!(eval_native_console(source), "1\n2 true 3");
}

#[test]
fn native_to_array_collects_decoded_utf8_across_pushes_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const source = new Readable({ read() {} });
        source.setEncoding('utf8');
        const result = source.toArray();
        source.push(Buffer.from([0xe2]));
        source.push(Buffer.from([0x82, 0xac]));
        source.push(Buffer.from('!'));
        source.push(null);
        result.then(chunks => console.log(chunks.length, chunks[0], typeof chunks[0]));
    "#;
    assert_eq!(eval_native_console(source), "1 €! string");
}

#[test]
fn native_to_array_rejects_read_throw_without_error_listener_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = new Error('read failed');
        const events = [];
        const source = new Readable({ read() { throw failure; } });
        source.on('close', () => events.push('close'));
        source.toArray().then(
          () => console.log('unexpected fulfillment'),
          error => console.log(error === failure, events.join(','))
        );
    "#;
    assert_eq!(eval_native_console(source), "true close");
}

#[test]
fn native_to_array_rejects_destroy_error_once_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = new Error('destroy failed');
        const events = [];
        let settlements = 0;
        const source = new Readable({
          objectMode: true,
          read() { this.push('discarded'); this.destroy(failure); }
        });
        source.on('error', error => events.push(error === failure ? 'error' : 'wrong error'));
        source.on('close', () => events.push('close'));
        const result = source.toArray();
        result.catch(error => { settlements++; console.log(error === failure, events.join(',')); });
        result.then(() => console.log('unexpected fulfillment'), () => console.log(settlements));
    "#;
    assert_eq!(eval_native_console(source), "true error,close\n1");
}

#[test]
fn native_to_array_preserves_first_error_before_explicit_destroy_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = new Error('manual error');
        const later = new Error('destroy error');
        const events = [];
        const source = new Readable({ read() {} });
        source.on('error', () => events.push('error'));
        source.on('close', () => events.push('close'));
        const result = source.toArray();
        console.log(source.emit('error', failure));
        events.push('after');
        source.destroy(later);
        result.catch(error => console.log(error === failure, events.join(',')));
    "#;
    assert_eq!(
        eval_native_console(source),
        "true\ntrue error,after,error,close"
    );
}

#[test]
fn native_to_array_rejects_manual_error_before_destroy_closes_bd_305gi_2() {
    let source = r#"
        import { PassThrough } from 'stream';
        const failure = new Error('manual error');
        const events = [];
        const stream = new PassThrough({ objectMode: true });
        stream.on('error', () => events.push('error'));
        stream.on('close', () => { events.push('close'); console.log(events.join(',')); });
        const result = stream.toArray();
        console.log(stream.emit('error', failure), stream.destroyed);
        events.push('after');
        result.catch(error => console.log(error === failure, events.join(','), stream.destroyed));
    "#;
    assert_eq!(
        eval_native_console(source),
        "true false\ntrue error,after true\nerror,after,error,close"
    );
}

#[test]
fn native_to_array_handles_manual_error_without_error_listener_bd_305gi_2() {
    let source = r#"
        import { PassThrough } from 'stream';
        const failure = new Error('handled by the consumer');
        const stream = new PassThrough({ objectMode: true });
        stream.on('close', () => console.log('closed'));
        const result = stream.toArray();
        result.catch(error => console.log(error === failure, stream.destroyed));
        console.log(stream.emit('error', failure), stream.destroyed);
    "#;
    assert_eq!(eval_native_console(source), "true false\ntrue true\nclosed");
}

#[test]
fn native_to_array_preserves_exact_rejection_values_bd_305gi_2() {
    let source = r#"
        import { Readable, PassThrough } from 'stream';
        const captured = 42;
        const closure = () => captured;
        const promise = Promise.resolve(7);
        const thrown = new Readable({ read() { throw closure; } }).toArray();
        const emitted = new PassThrough();
        const bigint = emitted.toArray();
        emitted.emit('error', 12345678901234567890n);
        const destroyed = new Readable({ read() {} });
        const rejected = destroyed.toArray();
        destroyed.destroy(promise);
        Promise.all([
            thrown.catch(error => error === closure && error() === 42),
            bigint.catch(error => error === 12345678901234567890n),
            rejected.catch(error => error === promise)
        ]).then(values => console.log(values.join(',')));
    "#;
    assert_eq!(eval_native_console(source), "true,true,true");
}

#[test]
fn native_to_array_rejects_premature_close_with_error_object_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const source = new Readable({ read() {} });
        const result = source.toArray();
        source.destroy();
        result.catch(error => console.log(error instanceof Error, error.code, error.message));
    "#;
    assert_eq!(
        eval_native_console(source),
        "true ERR_STREAM_PREMATURE_CLOSE Premature close"
    );
}

#[test]
fn native_pipe_end_false_reuses_destination_after_backpressure_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const first = Readable.from(['a', 'b']);
        const second = Readable.from(['c', 'd']);
        const chunks = [];
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) { chunks.push(chunk); setImmediate(done); }
        });
        sink.on('unpipe', source => {
          if (source === first) {
            console.log('open:' + sink.writableEnded);
            second.pipe(sink);
          }
        });
        sink.on('finish', () => console.log(chunks.join(',')));
        console.log(first.pipe(sink, { end: false }) === sink);
    "#;
    assert_eq!(eval_native_console(source), "true\nopen:false\na,b,c,d");
}

#[test]
fn native_pipe_end_false_keeps_manual_end_and_tail_write_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from(['body']);
        const chunks = [];
        const events = [];
        const sink = new Writable({
          objectMode: true,
          write(chunk, encoding, done) { chunks.push(chunk); done(); }
        });
        const options = { end: false };
        sink.on('unpipe', () => events.push('unpipe'));
        sink.on('finish', () => {
          console.log(events.join(','));
          console.log(chunks.join(','));
        });
        source.pipe(sink, options);
        options.end = true;
        source.on('end', () => {
          events.push('ended:' + sink.writableEnded);
          sink.end('tail');
        });
    "#;
    assert_eq!(eval_native_console(source), "unpipe,ended:false\nbody,tail");
}

#[test]
fn native_pipe_observes_end_option_once_before_pipe_bd_305gi_2() {
    for options in [
        "Object.create({ get end() { events.push('get:end'); return false; } })",
        "new Proxy({}, { get(target, key) { events.push('get:' + key); return false; } })",
    ] {
        let source = format!(
            r#"
                import {{ Readable, Writable }} from 'stream';
                const events = [];
                const source = Readable.from(['one']);
                const sink = new Writable({{
                  objectMode: true,
                  write(chunk, encoding, done) {{ events.push('write:' + chunk); done(); }}
                }});
                const options = {options};
                Object.defineProperty(options, 'ignored', {{
                  get() {{ throw new Error('unrelated option was read'); }}
                }});
                sink.on('pipe', () => events.push('pipe'));
                sink.on('unpipe', () => events.push('unpipe'));
                sink.on('finish', () => console.log(events.join(',')));
                source.pipe(sink, options);
                source.on('end', () => {{
                  events.push('ended:' + sink.writableEnded);
                  sink.end();
                }});
            "#,
        );
        assert_eq!(
            eval_native_console(&source),
            "get:end,pipe,write:one,unpipe,ended:false",
            "ordinary option lookup for {options}",
        );
    }
}

#[test]
fn native_pipe_observes_end_option_strict_false_semantics_bd_305gi_2() {
    for options in [
        "undefined",
        "null",
        "0",
        "true",
        "'options'",
        "{ end: undefined }",
        "{ end: null }",
        "{ end: 0 }",
        "{ end: '' }",
        "{ end: 'false' }",
        "{ end: {}, extra: 1 }",
    ] {
        let source = format!(
            r#"
                import {{ Readable, Writable }} from 'stream';
                const source = Readable.from(['one']);
                const sink = new Writable({{ write(chunk, encoding, done) {{ done(); }} }});
                source.pipe(sink, {options});
                source.on('end', () => console.log(sink.writableEnded));
                sink.on('finish', () => console.log('finished'));
            "#,
        );
        assert_eq!(
            eval_native_console(&source),
            "true\nfinished",
            "options: {options}"
        );
    }
}

#[test]
fn native_pipe_observes_end_option_throw_without_attaching_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from(['one']);
        const failure = new Error('option failure');
        const chunks = [];
        let pipes = 0;
        const sink = new Writable({
          write(chunk, encoding, done) { chunks.push(String(chunk)); done(); }
        });
        sink.on('pipe', () => { pipes++; });
        sink.on('finish', () => console.log(pipes + ':' + chunks.join(',')));
        try {
          source.pipe(sink, { get end() { throw failure; } });
        } catch (error) {
          console.log(error === failure);
        }
        source.pipe(sink, { end: false });
        source.on('end', () => sink.end());
    "#;
    assert_eq!(eval_native_console(source), "true\n1:one");
}

#[test]
fn native_pipe_end_false_destroy_while_paused_leaves_sink_open_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        const source = Readable.from([1, 2, 3]);
        const chunks = [];
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            chunks.push(chunk);
            setImmediate(() => {
              source.destroy();
              done();
              setImmediate(() => {
                console.log(chunks.join(',') + ':' + sink.writableEnded);
                sink.end();
              });
            });
          }
        });
        source.pipe(sink, { end: false });
    "#;
    assert_eq!(eval_native_console(source), "1:false");
}

#[test]
fn pipe_unpipe_and_event_emitter_inheritance() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0018"],
            description: "Readable.pipe forwards into a PassThrough destination",
            source: r#"
                const { Readable, PassThrough } = require('stream');
                const source = Readable.from(['z']);
                const destination = new PassThrough();
                console.log(source.pipe(destination) === destination);
                destination.on('data', () => {});
                destination.on('end', () => console.log('done'));
            "#,
            expected: "true\ndone",
        },
        EvalCase {
            ids: &["tc::stream::0021"],
            description: "unpipe emits on the destination and stops later forwarding",
            source: r#"
                const { PassThrough, Writable } = require('stream');
                const source = new PassThrough();
                const chunks = [];
                const sink = new Writable({ write(chunk, encoding, callback) { chunks.push(chunk.toString()); callback(); } });
                sink.on('unpipe', () => console.log('unpipe-event'));
                source.pipe(sink);
                source.write('kept');
                setImmediate(() => {
                  source.unpipe(sink);
                  source.write('dropped');
                  setImmediate(() => console.log('got:' + chunks.join(',')));
                });
            "#,
            expected: "unpipe-event\ngot:kept",
        },
        EvalCase {
            ids: &["tc::stream::0063"],
            description: "ESM unpipe precedes manual destination finish and close",
            source: r#"
                import { once } from 'node:events';
                import { PassThrough, Writable } from 'node:stream';
                const events = [];
                const source = new PassThrough();
                const sink = new Writable({ write(chunk, encoding, callback) { events.push('write'); callback(); } });
                sink.on('pipe', () => events.push('pipe'));
                sink.on('unpipe', () => events.push('unpipe'));
                sink.on('finish', () => events.push('finish'));
                sink.on('close', () => events.push('close'));
                source.pipe(sink);
                source.write('before-unpipe');
                source.unpipe(sink);
                sink.end();
                source.end('after-unpipe');
                await once(sink, 'close');
                console.log(events.join(','));
            "#,
            expected: "pipe,write,unpipe,finish,close",
        },
    ]);

    let source = r#"
        const { PassThrough } = require('stream');
        const stream = new PassThrough();
        console.log(stream.on('custom', () => console.log('on')) === stream);
        console.log(stream.once('custom', () => console.log('once')) === stream);
        console.log(stream.emit('custom'));
        console.log(stream.emit('custom'));
        stream.end();
    "#;
    assert_eq!(eval_console(source), "true\ntrue\non\nonce\ntrue\non\ntrue");
}

#[test]
fn callback_pipeline_success_error_and_three_stage_order() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0019"],
            description: "callback pipeline reports success after destination consumption",
            source: r#"
                const { pipeline, Readable, Writable } = require('stream');
                const sink = new Writable({ write(chunk, encoding, callback) { console.log('got:' + chunk.toString()); callback(); } });
                pipeline(Readable.from(['pl']), sink, (error) => console.log('clean:' + (error == null)));
            "#,
            expected: "got:pl\nclean:true",
        },
        EvalCase {
            ids: &["tc::stream::0020"],
            description: "callback pipeline preserves a source destroy error",
            source: r#"
                const { pipeline, Readable, Writable } = require('stream');
                const source = new Readable({ read() { this.destroy(new Error('src-fail')); } });
                const sink = new Writable({ write(chunk, encoding, callback) { callback(); } });
                pipeline(source, sink, (error) => console.log('err:' + (error ? error.message : 'none')));
            "#,
            expected: "err:src-fail",
        },
        EvalCase {
            ids: &["tc::stream::0039"],
            description: "three-stage callback pipeline transforms in order",
            source: r#"
                const { pipeline, Readable, Transform, Writable } = require('stream');
                const upper = new Transform({ transform(chunk, encoding, callback) { callback(null, chunk.toString().toUpperCase()); } });
                const output = [];
                const sink = new Writable({ write(chunk, encoding, callback) { output.push(chunk.toString()); callback(); } });
                pipeline(Readable.from(['aa', 'bb']), upper, sink, (error) => console.log((error == null) + ':' + output.join(',')));
            "#,
            expected: "true:AA,BB",
        },
    ]);
}

#[test]
fn promise_pipeline_success_order_and_error_propagation() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0045"],
            description: "CJS stream.promises.pipeline resolves after writes",
            source: r#"
                const { promises, Readable, Writable } = require('stream');
                (async () => {
                  const output = [];
                  const sink = new Writable({ write(chunk, encoding, callback) { output.push(chunk.toString()); callback(); } });
                  await promises.pipeline(Readable.from(['pp1', 'pp2']), sink);
                  console.log('done:' + output.join(','));
                })();
            "#,
            expected: "done:pp1,pp2",
        },
        EvalCase {
            ids: &["tc::stream::0060"],
            description: "node:stream/promises resolves after source end and sink finish",
            source: r#"
                import { Readable, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const chunks = [];
                const source = Readable.from(['first', 'second']);
                const sink = new Writable({
                  write(chunk, encoding, callback) { events.push('write:' + String(chunk)); chunks.push(String(chunk)); callback(); }
                });
                source.on('end', () => events.push('source:end'));
                sink.on('finish', () => events.push('sink:finish'));
                await pipeline(source, sink);
                events.push('pipeline:resolved');
                console.log(events.join(','));
                console.log(chunks.join(','));
            "#,
            expected: "write:first,write:second,source:end,sink:finish,pipeline:resolved\nfirst,second",
        },
        EvalCase {
            ids: &["tc::stream::0061"],
            description: "promise pipeline rejects with the transform error and stops later data",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const events = [];
                const transform = new Transform({
                  transform(chunk, encoding, callback) {
                    const text = String(chunk);
                    events.push('transform:' + text);
                    callback(text === 'bad' ? new Error('transform-fail') : null, chunk);
                  }
                });
                const sink = new Writable({ write(chunk, encoding, callback) { events.push('write:' + String(chunk)); callback(); } });
                try {
                  await pipeline(Readable.from(['ok', 'bad', 'later']), transform, sink);
                  events.push('pipeline:resolved');
                } catch (error) {
                  events.push('pipeline:rejected:' + error.message);
                }
                console.log(events.join(','));
            "#,
            expected: "transform:ok,write:ok,transform:bad,pipeline:rejected:transform-fail",
        },
        EvalCase {
            ids: &["bd-fw7zd.12-pipeline-close-barrier"],
            description: "pipeline retains the first error and rejects only after every stage closes",
            source: r#"
                import { Readable, Transform, Writable } from 'node:stream';
                import { pipeline } from 'node:stream/promises';
                const closes = [];
                const source = Readable.from(['ok', 'bad', 'later']);
                const transform = new Transform({
                  transform(chunk, encoding, callback) {
                    callback(String(chunk) === 'bad' ? new Error('first-error') : null, chunk);
                  }
                });
                const sink = new Writable({ write(chunk, encoding, callback) { callback(); } });
                source.on('close', () => closes.push('source'));
                transform.on('close', () => closes.push('transform'));
                sink.on('close', () => closes.push('sink'));
                try {
                  await pipeline(source, transform, sink);
                } catch (error) {
                  console.log('closed:' + closes.length + ',rejected:' + error.message);
                }
            "#,
            expected: "closed:3,rejected:first-error",
        },
    ]);
}

/// bd-305gi.1: `finished` is not a facade export, so these run the
/// engine-owned stream module.
#[test]
fn finished_observes_readable_and_writable_completion() {
    assert_cases(&[
        EvalCase {
            ids: &["tc::stream::0025"],
            description: "finished reports consumed Readable completion",
            source: r#"
                const { finished, Readable } = require('stream');
                const readable = Readable.from(['f']);
                readable.on('data', () => {});
                finished(readable, (error) => console.log('finished:' + (error == null)));
            "#,
            expected: "finished:true",
        },
        EvalCase {
            ids: &["tc::stream::0026"],
            description: "finished reports Writable finish",
            source: r#"
                const { finished, Writable } = require('stream');
                const writable = new Writable({ write(chunk, encoding, callback) { callback(); } });
                finished(writable, (error) => console.log('wfinished:' + (error == null)));
                writable.end('done');
            "#,
            expected: "wfinished:true",
        },
    ]);
}

/// bd-305gi.1: the forms the facade does not claim (module possession,
/// member and computed access, Duplex, `let` / `var` bindings) run the
/// engine-owned stream module, as Node runs them. They failed closed before
/// that module existed. A dynamic module name still does. Node v22.2.0 gives
/// each expected line.
#[test]
fn module_possession_member_and_computed_forms_run_the_stream_module() {
    for (source, expected) in [
        (
            "const stream = require('stream'); console.log(typeof stream, typeof stream.Readable, stream.Stream === stream);",
            "function function true",
        ),
        (
            "const stream = require('node:stream'); console.log(stream.Readable.name, stream.Duplex.name);",
            "Readable Duplex",
        ),
        (
            "const stream = require('stream'); stream['Readable'].from(['x']).on('data', (d) => console.log('data:' + d));",
            "data:x",
        ),
        (
            "const stream = require('stream'); const key = 'Readable'; console.log(typeof stream[key]);",
            "function",
        ),
        (
            "const stream = require('stream'); console.log(stream.unsupportedExport);",
            "undefined",
        ),
        (
            "const { Duplex } = require('stream'); const d = new Duplex({ read() {}, write(c, e, cb) { cb(); } }); console.log(typeof Duplex, d.writable, d.readable);",
            "function true true",
        ),
        (
            "let { Readable } = require('stream'); Readable = { from(values) { return values; } }; console.log(Readable.from(['x']));",
            "[ 'x' ]",
        ),
        (
            "var { Readable } = require('stream'); Readable = { from(values) { return values; } }; console.log(Readable.from(['x']));",
            "[ 'x' ]",
        ),
    ] {
        assert_eq!(eval_console(source), expected, "{source}");
    }
    let source = "const name = 'stream'; const stream = require(name); console.log(stream);";
    let error = eval_error(source);
    assert!(
        error.contains("ambient authority violation")
            || error.contains("unsupported")
            || error.contains("not supported"),
        "a dynamic stream module name must still fail closed, got {error:?}",
    );
}

#[test]
fn dynamic_import_without_module_authority_still_fails_closed() {
    let source = "const name = 'node:stream'; import(name).then((stream) => console.log(stream));";
    let error = eval_error(source);
    // Dynamic `import(specifier)` now lowers to the typed `module_load`
    // capability gate (bd-9vouw.483), so running without `ModuleLoad`
    // authority fails closed with `capability denied: module_load`.
    assert!(
        error.contains("capability denied: module_load")
            || error.contains("ambient authority violation")
            || error.contains("unsupported")
            || error.contains("not supported")
            || error.contains("dynamic import")
            || error.contains("type error"),
        "dynamic import without module authority must fail closed, got {error:?}",
    );
}

/// A facade form inside a function declaration: the declaration is hoisted
/// and lowered before the `const` that switches the facade on, so the
/// facade elided the binding and `new Transform(...)` constructed undefined
/// ("expected constructor function, got undefined"; split2 builds its
/// stream this way). Such a program runs the stream module. Node v22.2.0
/// gives this line; Bun 1.4.2 agrees.
#[test]
fn constructors_inside_function_declarations_run_the_stream_module() {
    let source = "const { Transform, Writable } = require('stream');
function upper() { return new Transform({ transform(chunk, enc, cb) { cb(null, String(chunk).toUpperCase()); } }); }
function sink(log) { return new Writable({ write(chunk, enc, cb) { log.push('w:' + chunk); cb(); } }); }
const log = [];
const t = upper();
const w = sink(log);
t.on('data', (d) => log.push('data:' + d));
t.on('end', () => log.push('end'));
w.on('finish', () => log.push('finish'));
t.write('ab'); t.end('cd');
w.write('x'); w.end();
setTimeout(() => console.log(log.join(' ')), 20);";
    assert_eq!(eval_console(source), "data:AB data:CD w:x end finish");
}

#[test]
fn native_from_async_array_values_resolve_thenables_and_observe_elements_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        const retained = { value: 'c', then: 42 };
        const thenable = {
          get then() {
            events.push('get');
            return resolve => { events.push('call'); resolve('b'); resolve('ignored'); };
          }
        };
        const values = [Promise.resolve('a'), thenable, retained];
        Object.defineProperty(values, '0', {
          get() { events.push('element'); return Promise.resolve('a'); }
        });
        const stream = Readable.from(values);
        events.push('created');
        stream.toArray().then(result => {
          console.log(result[0], result[1], result[2] === retained, events.join(','));
        });
    "#;
    assert_native_stream_console_on_both_lanes(source, "a b true created,element,get,get,call");
}

#[test]
fn native_from_async_sync_generator_waits_for_promised_chunks_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        function* values() {
          try {
            yield Promise.resolve('a');
            yield new Promise(resolve => setImmediate(() => resolve('b')));
            yield 'c';
          } finally { events.push('finally'); }
        }
        const stream = Readable.from(values());
        stream.on('end', () => events.push('end'));
        stream.on('close', () => events.push('close'));
        stream.toArray().then(result => console.log(result.join(','), events.join(',')));
    "#;
    assert_native_stream_console_on_both_lanes(source, "a,b,c finally,end,close");
}

#[test]
fn native_from_async_generator_collects_and_finalizes_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        async function* values() {
          try {
            yield 1;
            await new Promise(resolve => setImmediate(resolve));
            yield 2;
            yield Promise.resolve(3);
          } finally { events.push('finally'); }
        }
        const stream = Readable.from(values());
        events.push('created');
        stream.on('end', () => events.push('end'));
        stream.on('close', () => events.push('close'));
        stream.toArray().then(result => console.log(result.join(','), events.join(',')));
    "#;
    assert_native_stream_console_on_both_lanes(source, "1,2,3 created,finally,end,close");
}

#[test]
fn native_from_async_iterator_selects_async_and_observes_result_order_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        let index = 0;
        const source = {
          get [Symbol.asyncIterator]() {
            events.push('async-get');
            return function () { events.push('async-call'); return this; };
          },
          get [Symbol.iterator]() { throw new Error('sync iterator must not be read'); },
          next() {
            const value = ++index;
            events.push('next:' + value);
            return Promise.resolve({
              get value() { events.push('value:' + value); return Promise.resolve(value); },
              get done() { events.push('done:' + value); return value > 2; }
            });
          },
          return() {
            events.push('return');
            return Promise.resolve({ value: Promise.resolve('closed') });
          }
        };
        const stream = Readable.from(source);
        events.push('created');
        stream.toArray().then(result => console.log(result.join(','), events.join(',')));
    "#;
    assert_native_stream_console_on_both_lanes(
        source,
        "1,2 async-get,async-get,async-call,created,next:1,value:1,done:1,next:2,value:2,done:2,next:3,value:3,done:3,return",
    );
}

#[test]
fn native_from_async_rejection_preserves_identity_and_awaits_cleanup_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        const failure = new Error('source failed');
        const source = {
          [Symbol.asyncIterator]() { return this; },
          next() { return Promise.reject(failure); },
          throw(error) {
            events.push(error === failure ? 'throw' : 'wrong');
            return Promise.resolve({ value: Promise.resolve('ignored'), done: false });
          },
          return() {
            events.push('return');
            return new Promise(resolve => setImmediate(() => {
              events.push('cleaned');
              resolve({ value: Promise.resolve('closed') });
            }));
          }
        };
        const stream = Readable.from(source);
        stream.on('error', error => events.push(error === failure ? 'error' : 'wrong-error'));
        stream.on('close', () => events.push('close'));
        stream.toArray().catch(error => console.log(error === failure, events.join(',')));
    "#;
    assert_native_stream_console_on_both_lanes(source, "true throw,return,cleaned,error,close");
}

#[test]
fn native_from_async_cleanup_rejection_keeps_both_errors_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const failure = new Error('source failed');
        const cleanup = new Error('cleanup failed');
        const source = {
          [Symbol.iterator]() { return this; },
          next() { return { value: Promise.reject(failure), done: false }; },
          return() { return Promise.reject(cleanup); }
        };
        Readable.from(source).toArray().catch(error => {
          console.log(error instanceof AggregateError, error.errors[0] === cleanup,
                      error.errors[1] === failure, error.message);
        });
    "#;
    assert_native_stream_console_on_both_lanes(source, "true true true cleanup failed");
}

#[test]
fn native_from_async_destroy_suppresses_late_next_and_awaits_return_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        let releaseNext;
        let returns = 0;
        const source = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            events.push('next');
            return new Promise(resolve => { releaseNext = resolve; });
          },
          return() {
            returns++;
            events.push('return');
            return new Promise(resolve => setImmediate(() => {
              events.push('cleaned'); resolve({ done: true });
            }));
          }
        };
        const stream = Readable.from(source);
        stream.on('data', () => events.push('unexpected-data'));
        stream.on('close', () => {
          events.push('close');
          releaseNext({ value: 'late', done: false });
          setImmediate(() => console.log(returns, events.join(',')));
        });
        setImmediate(() => { stream.destroy(); stream.destroy(); });
    "#;
    assert_native_stream_console_on_both_lanes(source, "1 next,return,cleaned,close");
}

#[test]
fn native_from_async_pipe_keeps_one_next_in_flight_and_respects_backpressure_bd_305gi_2() {
    let source = r#"
        import { Readable, Writable } from 'stream';
        let current = 0;
        let active = 0;
        let peak = 0;
        const input = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            const value = ++current;
            active++;
            peak = Math.max(peak, active);
            return new Promise(resolve => setImmediate(() => {
              active--; resolve({ value, done: value > 3 });
            }));
          }
        };
        const chunks = [];
        const stream = Readable.from(input);
        const sink = new Writable({
          objectMode: true,
          highWaterMark: 1,
          write(chunk, encoding, done) {
            chunks.push(chunk);
            setImmediate(done);
          }
        });
        sink.on('finish', () => console.log(chunks.join(','), peak, active, current));
        stream.pipe(sink);
    "#;
    assert_native_stream_console_on_both_lanes(source, "1,2,3 1 0 4");
}

#[test]
fn native_from_array_observes_indexed_getters_lazily_bd_305gi_2() {
    assert_native_stream_console_on_both_lanes(
        r#"
import { Readable } from 'node:stream';
const events = [];
const values = ['old', 'second'];
Object.defineProperty(values, '0', {
    get() { events.push('get:0'); return 'first'; }
});
const stream = Readable.from(values);
events.push('created');
values[1] = 'updated';
stream.toArray().then(items => {
    console.log(items.join(','), events.join(','));
});
"#,
        "first,updated created,get:0",
    );
}

#[test]
fn native_from_array_observes_inherited_indices_and_live_length_bd_305gi_2() {
    assert_native_stream_console_on_both_lanes(
        r#"
import { Readable } from 'node:stream';
const events = [];
const values = [1, , 3];
const prototype = Object.create(Array.prototype);
Object.defineProperty(prototype, '1', {
    get() {
        events.push('inherited:1');
        values.push(4);
        return 2;
    }
});
Object.setPrototypeOf(values, prototype);
Readable.from(values).toArray().then(items => {
    console.log(items.join(','), events.join(','));
});
"#,
        "1,2,3,4 inherited:1",
    );
}

#[test]
fn native_from_array_preserves_indexed_getter_error_identity_bd_305gi_2() {
    assert_native_stream_console_on_both_lanes(
        r#"
import { Readable } from 'node:stream';
const failure = new Error('element failed');
const events = [];
const values = [1];
Object.defineProperty(values, '0', {
    get() { events.push('get:0'); throw failure; }
});
const stream = Readable.from(values);
stream.on('error', error => events.push(error === failure ? 'error' : 'wrong'));
stream.on('close', () => events.push('close'));
stream.toArray().then(
    () => console.log('unexpected fulfillment'),
    error => console.log(error === failure, events.join(','))
);
"#,
        "true get:0,error,close",
    );
}

#[test]
fn native_from_async_data_preserves_promise_and_thenable_identity_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let thenReads = 0;
        const thenable = {
          get then() { thenReads++; throw new Error('async source value was assimilated'); }
        };
        const values = [Promise.resolve(7), thenable];
        const identities = [];
        let nextIndex = 0;
        let dataIndex = 0;
        const input = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            const index = nextIndex++;
            return Promise.resolve({ value: values[index], done: index === values.length });
          }
        };
        const stream = Readable.from(input);
        stream.on('data', chunk => identities.push(chunk === values[dataIndex++]));
        stream.on('close', () => console.log(identities.join(','), thenReads));
    "#;
    assert_native_stream_console_on_both_lanes(source, "true,true 0");
}

#[test]
fn native_from_async_reentrant_destroy_consumes_late_rejection_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        const events = [];
        const failure = new Error('late rejection');
        let stream;
        const input = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            events.push('next');
            stream.destroy();
            return Promise.reject(failure);
          },
          return() {
            events.push('return');
            return Promise.resolve({ done: true });
          }
        };
        stream = Readable.from(input);
        stream.on('data', () => events.push('unexpected-data'));
        stream.on('error', () => events.push('unexpected-error'));
        stream.on('close', () => {
          events.push('close');
          setImmediate(() => console.log(events.join(',')));
        });
    "#;
    assert_native_stream_console_on_both_lanes(source, "next,return,close");
}

#[test]
fn native_from_async_to_array_waits_for_chunk_after_destroy_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let stream;
        let release;
        let settled = false;
        let first = true;
        const chunk = {
          then(resolve) {
            release = resolve;
            setImmediate(() => stream.destroy());
          }
        };
        const input = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            if (!first) return new Promise(() => {});
            first = false;
            return Promise.resolve({ value: chunk, done: false });
          },
          return() { return { done: true }; }
        };
        stream = Readable.from(input);
        stream.on('close', () => setImmediate(() => setImmediate(() => {
          console.log('pending', settled);
          release('late chunk');
        })));
        stream.toArray().then(
          () => { settled = true; console.log('unexpected fulfillment'); },
          error => { settled = true; console.log('rejected', error.code); }
        );
    "#;
    assert_native_stream_console_on_both_lanes(
        source,
        "pending false\nrejected ERR_STREAM_PREMATURE_CLOSE",
    );
}

#[test]
fn native_from_async_to_array_aggregates_late_chunk_rejection_bd_305gi_2() {
    let source = r#"
        import { Readable } from 'stream';
        let stream;
        let rejectChunk;
        let settled = false;
        let first = true;
        const failure = new Error('late chunk rejection');
        const chunk = {
          then(resolve, reject) {
            rejectChunk = reject;
            setImmediate(() => stream.destroy());
          }
        };
        const input = {
          [Symbol.asyncIterator]() { return this; },
          next() {
            if (!first) return new Promise(() => {});
            first = false;
            return Promise.resolve({ value: chunk, done: false });
          },
          return() { return { done: true }; }
        };
        stream = Readable.from(input);
        stream.on('close', () => setImmediate(() => setImmediate(() => {
          console.log('pending', settled);
          rejectChunk(failure);
        })));
        stream.toArray().then(
          () => { settled = true; console.log('unexpected fulfillment'); },
          error => {
            settled = true;
            console.log('rejected', error instanceof AggregateError,
                        error.errors[0] === failure, error.errors[1].code);
          }
        );
    "#;
    assert_native_stream_console_on_both_lanes(
        source,
        "pending false\nrejected true true ERR_STREAM_PREMATURE_CLOSE",
    );
}
