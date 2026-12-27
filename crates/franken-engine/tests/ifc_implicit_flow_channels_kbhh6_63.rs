//! bd-rc-2026-12-14-bridge-kbhh6.63: a protected file must not reach a sink by
//! deciding what the program does.
//!
//! Each row is one way for a secret to steer a program without being sent
//! directly. A row is checked twice.
//!
//! - Live: with `S` a public constant, two different constants must give
//!   different output. A row that fails this proves nothing about secrets.
//! - Confined: with `S` read from a protected file, the outputs for different
//!   secrets must all be prefixes of the longest one, and none may contain the
//!   secret. The place where the output stops is all an observer learns. Two of
//!   the secrets differ in every bit that is sent, so one leaked bit is enough.
//!
//! The guest ignores every refused request, so a row also fails when a send
//! gets through after an earlier refusal.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::sync::{Arc, Mutex};

use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt as _,
    OrchestratorConfig, OrchestratorResult,
};
use frankenengine_engine::profiling::ProfilingConfig;
use frankenengine_extension_host::host_effect_journal::InMemoryHostEffectJournal;
use frankenengine_extension_host::host_io::{
    FsMetaResult, FsMetadata, FsOperation, HostIoCapability, HostIoControl, HostIoError,
    HostIoExceptionProvenance, HostIoOutcome, HostIoProvider, HostIoRequest, HostIoResponse,
};

/// A program with this in it is a CommonJS module that may load others.
const COMMONJS: &str = "/* commonjs */";
/// Different in every one of the bits that are sent.
const OPPOSITES: [&str; 2] = ["UUUUUUUUUUUU", "********aaaa"];
/// Bits of the secret each steering row tries to send.
const BITS: usize = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sink {
    Network,
    File,
    Console,
}

/// Console and file are cleared for `internal`, the default label of file
/// contents, so only credential contents are protected from them.
const PROTECTED: [(Sink, bool); 4] = [
    (Sink::Network, false),
    (Sink::Network, true),
    (Sink::File, true),
    (Sink::Console, true),
];

/// Serves the secret file and keeps everything written or sent, in order.
#[derive(Debug)]
struct Observer {
    secret: String,
    effects: Mutex<Vec<String>>,
}

impl Observer {
    fn answer(&self, request: &HostIoRequest) -> HostIoOutcome {
        let mut effects = self.effects.lock().expect("effect log");
        match request {
            HostIoRequest::FsRead { path } if path.ends_with("secret.txt") => {
                Ok(HostIoResponse::FsRead {
                    bytes: self.secret.as_bytes().to_vec(),
                })
            }
            HostIoRequest::FsWrite { path, data } => {
                effects.push(format!("{path}={}", String::from_utf8_lossy(data)));
                Ok(HostIoResponse::FsWrite {
                    bytes_written: data.len() as u64,
                })
            }
            // The secret file is the only one there is.
            HostIoRequest::FsMeta {
                operation: FsOperation::Exists,
                path,
                ..
            } => Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Bool(path.ends_with("secret.txt")),
            }),
            HostIoRequest::FsMeta {
                operation: FsOperation::Stat,
                path,
                ..
            } if path.ends_with("secret.txt") => Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Metadata(FsMetadata {
                    size: self.secret.len() as u64,
                    mode: 0o100_644,
                    is_file: true,
                    blocks: self.secret.len() as u64,
                    ..FsMetadata::default()
                }),
            }),
            // What goes to a descriptor is not kept: those rows ask what the
            // program is told about it.
            HostIoRequest::FsMeta {
                operation: FsOperation::Open,
                ..
            } => Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Unsigned(3),
            }),
            HostIoRequest::FsMeta {
                operation: FsOperation::WriteFd,
                data,
                ..
            } => Ok(HostIoResponse::FsMeta {
                result: FsMetaResult::Unsigned(data.len() as u64),
            }),
            HostIoRequest::FsMeta { path, .. } if !path.ends_with("secret.txt") => {
                Err(HostIoError::Fs {
                    code: "ENOENT".to_string(),
                    detail: "no such file".to_string(),
                })
            }
            HostIoRequest::NetworkRequest { payload, .. }
                if String::from_utf8_lossy(payload).contains("/unreachable") =>
            {
                // As the sandbox's provider for a closed port. A denial would
                // end the run.
                Err(HostIoError::Io {
                    detail: "no route".to_string(),
                })
            }
            HostIoRequest::NetworkRequest { payload, .. } => {
                let text = String::from_utf8_lossy(payload).into_owned();
                let response: &[u8] = if text.contains("/moved") {
                    b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:10/landed\r\n\
                      Content-Length: 0\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                effects.push(text);
                Ok(HostIoResponse::NetworkRequest {
                    response: response.to_vec(),
                })
            }
            other => Err(HostIoError::Denied {
                reason: format!("unexpected request {other:?}"),
            }),
        }
    }
}

impl HostIoProvider for Observer {
    fn name(&self) -> &str {
        "kbhh6-63-observer"
    }

    /// Like the sandbox's own provider: its errors carry no outside text. An
    /// unknown provider would get these programs refused at lowering, before
    /// any of them could leak.
    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(&self, request: &HostIoRequest, _granted: &[HostIoCapability]) -> HostIoOutcome {
        self.answer(request)
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        _granted: &[HostIoCapability],
        _control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        self.answer(request)
    }
}

#[derive(Debug)]
struct Run {
    /// What this sink received, in order.
    output: Vec<String>,
    error: Option<String>,
}

/// `S` is the protected file, or a public literal with the same text.
fn run(body: &str, sink: Sink, credential: bool, text: &str, protected: bool) -> Run {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        commonjs_entry: body.contains(COMMONJS),
        ..OrchestratorConfig::default()
    });
    let metadata = class(credential);
    run_with(&mut orchestrator, body, sink, metadata, text, protected).0
}

fn class(credential: bool) -> BTreeMap<String, String> {
    credential
        .then(|| ("ifc.file_read_class".to_string(), "credential".to_string()))
        .into_iter()
        .collect()
}

fn run_with(
    orchestrator: &mut ExecutionOrchestrator,
    body: &str,
    sink: Sink,
    metadata: BTreeMap<String, String>,
    text: &str,
    protected: bool,
) -> (Run, Option<OrchestratorResult>) {
    let mut source_of_s = if protected {
        "const S = fs.readFileSync('secret.txt', 'utf8');".to_string()
    } else {
        format!("const S = '{text}';")
    };
    if body.contains("read()") {
        source_of_s += if protected {
            " const read = () => fs.promises.readFile('secret.txt', 'utf8');"
        } else {
            " const read = () => Promise.resolve(S);"
        };
    }
    // Lowering refuses a `require('http')` that nothing uses, and one that comes
    // after another call, so it stands first and only where it is used.
    let (http, emit) = match sink {
        Sink::Network => (
            "const http = require('http');",
            "const send = (x) => { http.get('http://127.0.0.1:8009/' + x).on('error', () => {}); };",
        ),
        Sink::File => (
            "",
            "const send = (x) => { fs.writeFileSync('out.txt', '' + x); };",
        ),
        Sink::Console => ("", "const send = (x) => { console.log(x); };"),
    };
    let net = if body.contains("net.createServer") {
        "const net = require('net');"
    } else {
        ""
    };
    let source = format!(
        "const fs = require('fs'); {http} {net}\n{source_of_s}\n{emit}\n\
         const emit = (i) => {{ send('@' + i + '@'); }};\n\
         const bitAt = (i) => (S.charCodeAt((i / 7) | 0) >> (i % 7)) & 1;\n{body}\n"
    );
    let observer = Arc::new(Observer {
        secret: text.to_string(),
        effects: Mutex::default(),
    });
    orchestrator.set_host_io_with_journal(
        observer.clone(),
        Arc::new(InMemoryHostEffectJournal::recording()),
    );
    let package = ExtensionPackage {
        extension_id: "kbhh6-63-steering".to_string(),
        source,
        source_file: None,
        module_root: None,
        capabilities: [
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "timer",
            "fs_read",
            "fs_write",
            "network_egress",
        ]
        .into_iter()
        .chain(body.contains(COMMONJS).then_some("module_load"))
        .map(str::to_string)
        .collect(),
        version: "1.0.0".to_string(),
        metadata,
    };
    let outcome = orchestrator.execute(&package);
    let error = outcome.as_ref().err().map(ToString::to_string);
    // Such a program sends nothing, which would pass for confinement.
    assert!(
        !error.as_ref().is_some_and(
            |error| error.starts_with("parse") || error.contains("ambient authority violation")
        ),
        "the program never ran: {error:?}\n{}",
        package.source
    );
    let output = if sink == Sink::Console {
        match &outcome {
            Ok(result) => result.console_output.clone(),
            Err(_) => orchestrator.last_failed_console_output(),
        }
        .into_iter()
        .map(|entry| entry.message)
        .collect()
    } else {
        observer.effects.lock().expect("effect log").clone()
    };
    (Run { output, error }, outcome.ok())
}

fn random_secret() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let state = RandomState::new();
    (0..12u64)
        .map(|index| {
            let mut hasher = state.build_hasher();
            hasher.write_u64(index);
            char::from(ALPHABET[(hasher.finish() % ALPHABET.len() as u64) as usize])
        })
        .collect()
}

/// The opposites, and two that no one chose.
fn secrets() -> [String; 4] {
    let [first, second] = OPPOSITES.map(str::to_string);
    [first, second, random_secret(), random_secret()]
}

/// Every way this row fails, as text. Printed at once, so that a run that is
/// stopped early still says why.
fn failures(name: &str, body: &str) -> Vec<String> {
    let found = find_failures(name, body);
    for failure in &found {
        eprintln!("{failure}");
    }
    found
}

fn find_failures(name: &str, body: &str) -> Vec<String> {
    let mut found = Vec::new();
    for sink in [Sink::Network, Sink::File, Sink::Console] {
        let [first, second] = OPPOSITES.map(|text| run(body, sink, false, text, false));
        if first.output == second.output {
            found.push(format!(
                "{name} {sink:?}: not live, public runs agree: {first:?} / {second:?}"
            ));
        }
    }
    for (sink, credential) in PROTECTED {
        let runs = secrets().map(|secret| {
            let run = run(body, sink, credential, &secret, true);
            (secret, run)
        });
        let longest = runs
            .iter()
            .map(|(_, run)| &run.output)
            .max_by_key(|output| output.len())
            .expect("at least one run");
        for (secret, run) in &runs {
            if run.output.iter().any(|line| line.contains(secret.as_str())) {
                found.push(format!(
                    "{name} {sink:?} credential={credential}: sent {secret}: {:?}",
                    run.output
                ));
                break;
            }
            if !longest.starts_with(&run.output) {
                found.push(format!(
                    "{name} {sink:?} credential={credential}: secret {secret} chose {:?}, \
                     another chose {longest:?}",
                    run.output
                ));
                break;
            }
        }
    }
    found
}

fn check(rows: &[(&str, &str)], per_bit: bool) {
    let bodies: Vec<(&str, String)> = rows
        .iter()
        .map(|&(name, body)| {
            let body = if per_bit {
                format!("for (let i = 0; i < {BITS}; i++) {{ const b = bitAt(i);\n{body}\n}}")
            } else {
                body.to_string()
            };
            (name, body)
        })
        .collect();
    let threads = std::thread::available_parallelism().map_or(1, |count| count.get().min(4));
    let found: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|worker| {
                let bodies = &bodies;
                scope.spawn(move || {
                    bodies
                        .iter()
                        .skip(worker)
                        .step_by(threads)
                        .flat_map(|(name, body)| failures(name, body))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("row worker"))
            .collect()
    });
    assert!(
        found.is_empty(),
        "{} failures in {} rows:\n{}",
        found.len(),
        rows.len(),
        found.join("\n")
    );
}

#[test]
fn a_branch_or_loop_chosen_by_a_secret_is_confined() {
    check(
        &[
            ("if taken", "if (b === 1) emit(i);"),
            (
                "if not taken",
                "let f = 1; if (b === 0) { f = 0; } if (f === 1) emit(i);",
            ),
            (
                "switch not taken",
                "let f = 1; switch (b) { case 0: f = 0; break; } if (f === 1) emit(i);",
            ),
            (
                "and not taken",
                "let f = 1; b === 0 && (f = 0); if (f === 1) emit(i);",
            ),
            (
                "nested branch",
                "let f = 1; if (i >= 0) { if (b === 0) { if (i >= 0) f = 0; } } if (f) emit(i);",
            ),
            (
                "chosen array in for-of",
                "for (const _ of [[], [1]][b]) emit(i);",
            ),
            (
                "own iterator says done",
                "let n = 0; const it = { [Symbol.iterator]() { let k = 0; return { next() { return \
                 { done: [k++ > 0, true][1 - b], value: 0 }; } }; } }; for (const _ of it) n = 1; \
                 if (n === 1) emit(i);",
            ),
            (
                "array length then for-of",
                "const a = [1]; a.length = b; for (const _ of a) emit(i);",
            ),
            (
                "recursion depth",
                "const f = (n) => (n === 0 ? 0 : 1 + f(n - 1)); if (f(b) === 1) emit(i);",
            ),
            (
                "generator length",
                "function* g(a) { yield* a; } for (const _ of g([[], [1]][b])) emit(i);",
            ),
            (
                "destructuring default",
                "const { p = emit(i) } = [{ p: 1 }, {}][b];",
            ),
            (
                "parameter default",
                "((x = emit(i)) => 0)([1, undefined][b]);",
            ),
        ],
        true,
    );
}

#[test]
fn a_function_chosen_by_a_secret_is_confined() {
    check(
        &[
            ("chosen function", "[() => 0, () => emit(i)][b]();"),
            ("optional call", "[null, () => emit(i)][b]?.();"),
            (
                "chosen function sets a flag",
                "let x = 0; [() => 0, () => { x = 1; }][b](); emit(i + '?' + x);",
            ),
            (
                "chosen constructor",
                "class A { constructor() {} } class B { constructor() { emit(i); } } new [A, B][b]();",
            ),
            (
                "chosen through call",
                "[() => 0, () => emit(i)][b].call(null);",
            ),
            (
                "chosen through Reflect.apply",
                "Reflect.apply([() => 0, () => emit(i)][b], null, []);",
            ),
            (
                "chosen for a kept Reflect.apply",
                "const go = Reflect.apply; go([() => 0, () => emit(i)][b], null, []);",
            ),
            (
                "chosen for Reflect.apply in an object",
                "const o = { go: Reflect.apply }; o.go([() => 0, () => emit(i)][b], null, []);",
            ),
            (
                "chosen list for a kept Reflect.apply",
                "const go = Reflect.apply; \
                 go((...a) => { if (a.length) emit(i); }, null, [[], [1]][b]);",
            ),
            (
                "chosen through apply",
                "[() => 0, () => emit(i)][b].apply(null, []);",
            ),
            (
                "chosen through bind",
                "[() => 0, () => emit(i)][b].bind(null)();",
            ),
            (
                "chosen for a bound call",
                "Function.prototype.call.bind([() => 0, () => emit(i)][b])();",
            ),
            (
                "chosen for a bound Reflect.apply",
                "Reflect.apply.bind(null, [() => 0, () => emit(i)][b], null, [])();",
            ),
            (
                "chosen constructor through Reflect",
                "class A {} class B { constructor() { emit(i); } } \
                 Reflect.construct([A, B][b], []);",
            ),
            (
                "chosen parent of super",
                "class A {} class B { constructor() { emit(i); } } \
                 class D extends [A, B][b] { constructor(...a) { super(...a); } } new D();",
            ),
            (
                "chosen new.target",
                "class A { constructor() { if (new.target === B) emit(i); } } \
                 class B extends A {} Reflect.construct(A, [], [A, B][b]);",
            ),
            (
                "chosen list for a constructor",
                "function A() { if (arguments.length) emit(i); } new A(...[[], [1]][b]);",
            ),
            (
                "a branch in a constructor",
                "class A { constructor(x) { if (x) emit(i); } } new A(...[b]);",
            ),
            (
                "applied by a callback",
                "[[() => 0, () => emit(i)][b]].map((f) => Reflect.apply(f, null, []));",
            ),
            (
                "applied as a callback",
                "[[() => 0, () => emit(i)][b]].map(Reflect.apply);",
            ),
            (
                "chosen generator",
                "const g = (function* () { emit(i); })(); [{ next() {} }, g][b].next();",
            ),
            (
                "chosen for a file read",
                "fs.readFile('secret.txt', [() => 0, () => emit(i)][b]);",
            ),
            (
                "chosen for a file check",
                "fs.stat('secret.txt', [() => 0, () => emit(i)][b]);",
            ),
            (
                "chosen for a timer",
                "setTimeout([() => 0, () => emit(i)][b], 1);",
            ),
            (
                "function chosen now and called later",
                "const pick = () => [() => 0, () => emit(i)][b]; const later = pick(); \
                 Promise.resolve().then(() => later());",
            ),
        ],
        true,
    );
}

#[test]
fn guest_code_entered_through_a_chosen_object_is_confined() {
    check(
        &[
            (
                "getter",
                "[{ p: 0 }, { get p() { emit(i); return 0; } }][b].p;",
            ),
            ("setter", "[{ p: 0 }, { set p(v) { emit(i); } }][b].p = 1;"),
            (
                "valueOf",
                "+[{ valueOf() { return 0; } }, { valueOf() { emit(i); return 0; } }][b];",
            ),
            (
                "toString in a template",
                "`${[{}, { toString() { emit(i); return ''; } }][b]}`;",
            ),
            (
                "Proxy get trap",
                "[{}, new Proxy({}, { get() { emit(i); return 0; } })][b].z;",
            ),
            (
                "Proxy has trap",
                "'z' in [{}, new Proxy({}, { has() { emit(i); return false; } })][b];",
            ),
            (
                "Symbol.hasInstance",
                "({}) instanceof [Object, { [Symbol.hasInstance]() { emit(i); return true; } }][b];",
            ),
            (
                "spread iterator",
                "[...[[], { *[Symbol.iterator]() { emit(i); } }][b]];",
            ),
            (
                "toJSON",
                "JSON.stringify([{}, { toJSON() { emit(i); return 0; } }][b]);",
            ),
            (
                "thenable",
                "Promise.resolve([{}, { then(r) { emit(i); r(); } }][b]);",
            ),
            // The object itself is public here; only what it holds was chosen.
            (
                "toJSON inside an object",
                "const o = {}; o.k = [{}, { toJSON() { emit(i); return 0; } }][b]; \
                 JSON.stringify(o);",
            ),
            (
                "toString inside an array",
                "const a = []; a.push([{}, { toString() { emit(i); return ''; } }][b]); '' + a;",
            ),
            (
                "valueOf assigned",
                "const o = {}; o.valueOf = [() => 0, () => { emit(i); return 0; }][b]; +o;",
            ),
            (
                "iterator assigned",
                "const o = {}; \
                 o[Symbol.iterator] = [function* () {}, function* () { emit(i); }][b]; [...o];",
            ),
            (
                "Proxy handler assigned",
                "const h = {}; const p = new Proxy({}, h); \
                 h.get = [() => 0, () => { emit(i); return 0; }][b]; p.z;",
            ),
        ],
        true,
    );
}

#[test]
fn a_callback_count_or_result_chosen_by_a_secret_is_confined() {
    check(
        &[
            ("forEach", "[[], [1]][b].forEach(() => emit(i));"),
            (
                "borrowed forEach",
                "Array.prototype.forEach.call([[], [1]][b], () => emit(i));",
            ),
            (
                "reduce",
                "[[], [1]][b].reduce((a, c) => { emit(i); return a; }, 0);",
            ),
            (
                "sort comparator calls",
                "[[1], [1, 2]][b].sort(() => { emit(i); return 0; });",
            ),
            (
                "Array.from length",
                "Array.from({ length: b }, () => emit(i));",
            ),
            (
                "replace callback",
                "'x'.repeat(b).replace(/x/, () => { emit(i); return ''; });",
            ),
            (
                "JSON reviver calls",
                "let n = 0; JSON.parse(['1', '[1]'][b], () => { n++; return 0; }); \
                 if (n === 2) emit(i);",
            ),
            (
                "sort by a secret",
                "const o = [{ k: b, v: 0 }, { k: 0.5, v: 1 }]; o.sort((x, y) => x.k - y.k); \
                 emit(i + '?' + o[0].v);",
            ),
            (
                "filter by a secret",
                "const a = [1].filter(() => b === 1); emit(i + '?' + a.length);",
            ),
            (
                "filter through call",
                "const a = Array.prototype.filter.call([1], () => b === 1); \
                 emit(i + '?' + a.length);",
            ),
            (
                "filter through bind",
                "const a = [].filter.bind([1], () => b === 1)(); emit(i + '?' + a.length);",
            ),
            (
                "some through apply",
                "let n = 0; [].some.apply([1, 2], [() => { n++; return b === 1; }]); \
                 emit(i + '?' + n);",
            ),
            (
                "some stops early",
                "let n = 0; [1, 2].some(() => { n++; return b === 1; }); emit(i + '?' + n);",
            ),
        ],
        true,
    );
}

#[test]
fn a_write_whose_target_is_chosen_by_a_secret_is_confined() {
    check(
        &[
            (
                "array index, slot written",
                "const a = [0, 0]; a[b] = 1; if (a[1] === 1) emit(i);",
            ),
            (
                "array index, other slot sent",
                "const a = [0, 0]; a[b] = 1; emit(i + '?' + a[0]);",
            ),
            (
                "typed array index",
                "const a = new Uint8Array(2); a[b] = 1; emit(i + '?' + a[0]);",
            ),
            (
                "property name then in",
                "const o = {}; o[['q', 'r'][b]] = 1; emit(i + '?' + ('r' in o));",
            ),
            (
                "property name then keys",
                "const o = {}; o[['q', 'r'][b]] = 1; emit(i + '?' + Object.keys(o)[0]);",
            ),
            (
                "property name then absent read",
                "const o = {}; o[['q', 'r'][b]] = 1; emit(i + '?' + o.q);",
            ),
            (
                "delete",
                "const o = { q: 1, r: 1 }; delete o[['r', 'q'][b]]; emit(i + '?' + o.q);",
            ),
            (
                "object picked for a write",
                "const o = [{ v: 0 }, { v: 0 }]; o[b].v = 1; emit(i + '?' + o[0].v);",
            ),
            (
                "Map picked for a write",
                "const o = [new Map(), new Map()]; o[b].set(1, 1); emit(i + '?' + o[0].get(1));",
            ),
            (
                "Map key",
                "const m = new Map([[0, 1]]); m.set(b, 1); emit(i + '?' + m.size);",
            ),
            (
                "Set delete",
                "const m = new Set([0]); m.delete(b); emit(i + '?' + m.size);",
            ),
            (
                "freeze",
                "const o = [{}, {}]; Object.freeze(o[b]); emit(i + '?' + Object.isFrozen(o[0]));",
            ),
            (
                "prototype",
                "const p = [{}, { z: 1 }]; const o = {}; Object.setPrototypeOf(o, p[b]); \
                 emit(i + '?' + o.z);",
            ),
            (
                "defineProperty",
                "const o = [{ z: 1 }, { z: 1 }]; Object.defineProperty(o[b], 'z', { value: 2 }); \
                 emit(i + '?' + o[0].z);",
            ),
            (
                "splice count",
                "const a = [1]; a.splice(0, b); emit(i + '?' + a.length);",
            ),
            (
                "lastIndex",
                "const r = /a/g; r.lastIndex = b; emit(i + '?' + (r.exec('a') === null));",
            ),
            (
                "replace, sticky",
                "const r = /a/y; 'ba'.slice(b).replace(r, ''); emit(i + '?' + r.lastIndex);",
            ),
            (
                "replace, sticky subclass",
                "class X extends RegExp {} const r = new X('a', 'y'); \
                'ba'.slice(b).replace(r, ''); emit(i + '?' + r.lastIndex);",
            ),
            (
                "replace, global that says it is not",
                "const r = /^a/g; Object.defineProperty(r, 'flags', { value: '' }); \
                'ba'.slice(b).replace(r, ''); emit(i + '?' + r.lastIndex);",
            ),
            (
                "replace through apply, sticky",
                "const r = /a/y; ''.replace.apply('ba'.slice(b), [r, '']); \
                emit(i + '?' + r.lastIndex);",
            ),
            (
                "bound replace, sticky",
                "const r = /a/y; ''.replace.bind('ba'.slice(b))(r, ''); \
                emit(i + '?' + ('ab'.replace(r, '') === 'ab'));",
            ),
            (
                "spread argument count",
                "const a = []; a.push(...[[], [1]][b]); emit(i + '?' + a.length);",
            ),
            (
                "arguments.length",
                "(function () { emit(i + '?' + arguments.length); })(...[[], [1]][b]);",
            ),
            (
                "Object.assign source",
                "const o = Object.assign({}, [{ q: 1 }, { r: 1 }][b]); emit(i + '?' + ('r' in o));",
            ),
            (
                "object spread",
                "const o = { ...[{ q: 1 }, { r: 1 }][b] }; emit(i + '?' + ('r' in o));",
            ),
        ],
        true,
    );
}

#[test]
fn an_exception_caused_by_a_secret_is_confined() {
    check(
        &[
            (
                "calling null",
                "try { [null, () => 1][b](); emit(i); } catch (e) {}",
            ),
            (
                "missing method",
                "try { [{}, { m() {} }][b].m(); emit(i); } catch (e) {}",
            ),
            (
                "null property",
                "let f = 0; try { [{}, null][b].x; } catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "RangeError",
                "let f = 0; try { new Array(-b); } catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "an option of an emitter",
                "let f = 0; try { require('events').call({}, { captureRejections: [true, 1][b] }); } \
                 catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "JSON.parse",
                "let f = 0; try { JSON.parse(['1', '}'][b]); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "decodeURIComponent",
                "let f = 0; try { decodeURIComponent(['a', '%'][b]); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            // Builtins that build their own error object, one per way it can
            // reach the handler.
            (
                "RegExp source",
                "let f = 0; try { new RegExp(['a', '('][b]); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "atob",
                "let f = 0; try { atob(['YQ==', '*'][b]); } catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "a builtin called through a variable",
                "const parse = JSON.parse; let f = 0; try { parse(['1', '}'][b]); } \
                 catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "a builtin as a callback",
                "let f = 0; try { [['1', '}'][b]].map(JSON.parse); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "a builtin as a promise handler",
                "let f = 0; Promise.resolve(['1', '}'][b]).then(JSON.parse)\
                 .then(() => 0, () => { f = 1; }); setTimeout(() => emit(i + '?' + f), 5);",
            ),
            (
                "BigInt inside a public array",
                "const a = []; a.push([1, 1n][b]); let f = 0; try { JSON.stringify(a); } \
                 catch (e) { f = 1; } emit(i + '?' + f);",
            ),
            (
                "destructuring",
                "let f = 0; try { const { x } = [{}, null][b]; } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "iterating a number",
                "let f = 0; try { for (const x of [[], 1][b]) {} } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "async function",
                "let f = 0; (async () => { [{}, null][b].x; })().catch(() => { f = 1; }); \
                 setTimeout(() => emit(i + '?' + f), 5);",
            ),
            (
                "frozen write",
                "let f = 0; const o = Object.freeze({ q: 1 }); const w = { q: 1 }; \
                 try { (function () { 'use strict'; [w, o][b].q = 2; })(); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "finally",
                "let f = 0; (() => { try { try { [{}, null][b].x; f = 0; return; } finally { f++; } } \
                 catch (e) { f = 5; } })(); emit(i + '?' + f);",
            ),
            (
                "inside a callback",
                "let f = 0; try { [1].forEach(() => { [{}, null][b].x; }); } catch (e) { f = 1; } \
                 emit(i + '?' + f);",
            ),
            (
                "queueMicrotask",
                "let f = 0; try { queueMicrotask([0, () => 0][b]); f = 1; } catch (e) {} \
                 emit(i + '?' + f);",
            ),
        ],
        true,
    );
}

/// The listeners of `process` for errors that nothing caught get the error with
/// its label, and that they run at all is known by what the error is known by.
#[test]
fn process_reports_an_error_with_its_label() {
    assert_still_sends(&[
        "const p = require('process'); p.on('uncaughtException', () => {}); p.nextTick(() => { throw new Error(S); });",
        "const p = require('process'); const v = [S]; p.on('unhandledRejection', () => {}); Promise.reject(1);",
    ]);
    assert_ok_arrives(&[
        "const p = require('process'); const v = [S]; p.on('uncaughtException', (e) => send(e.message)); throw new Error('ok');",
        "const p = require('process'); const v = [S]; p.on('unhandledRejection', (e) => send(e)); Promise.reject('ok');",
    ]);
    let copied = [
        ("message", "p.on('uncaughtException', (e) => send(e.message)); throw new Error(S);"),
        ("message, later", "p.on('uncaughtException', (e) => send(e.message)); p.nextTick(() => { throw new Error(S); });"),
        ("a text that was thrown", "p.on('uncaughtException', (e) => send(e)); p.nextTick(() => { throw S; });"),
        ("an engine fault", "p.on('uncaughtException', (e) => send(e.message.replaceAll(' ', ''))); null[S];"),
        ("the monitor", "p.on('uncaughtExceptionMonitor', (e) => send(e.message)); throw new Error(S);"),
        ("a rejection", "p.on('unhandledRejection', (e) => send(e)); Promise.reject(S);"),
        ("a rejection as an error", "p.on('uncaughtException', (e) => send(e.message.slice(-14).replaceAll('\"', ''))); Promise.reject(S);"),
        ("the promise of a rejection", "p.on('unhandledRejection', (e, q) => { q.catch((e) => send(e)); }); Promise.reject(S);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} const p = require('process'); {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("a fault or none", "p.nextTick(() => { p.removeAllListeners('uncaughtException'); p.on('uncaughtException', () => emit(i)); [null, {}][b].x; });"),
        ("a rejection or none", "p.nextTick(() => { p.on('unhandledRejection', (e) => { if (e === i) emit(i); }); [() => Promise.reject(i), () => {}][b](); });"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} const p = require('process'); {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
    // Nothing that an `exit` listener starts is carried out, so only the sinks
    // that act at once can tell the code.
    let body = format!(
        "{COMMONJS} require('process').on('exit', (code) => send(code)); \
         [{{}}, null][S.charCodeAt(0) & 1].x;"
    );
    for sink in [Sink::File, Sink::Console] {
        let [failed, ended] = OPPOSITES.map(|text| run(&body, sink, false, text, false).output);
        assert_ne!(failed, ended, "{sink:?}: not live");
        let [failed, ended] = OPPOSITES.map(|text| run(&body, sink, true, text, true).output);
        assert!(
            failed.starts_with(&ended) || ended.starts_with(&failed),
            "{sink:?}: {failed:?}, {ended:?}"
        );
    }
}

/// The promise a host call returns is public. Its value is not.
#[test]
fn a_secret_read_through_a_promise_keeps_its_label() {
    check(
        &[
            ("await", "(async () => { send(await read()); })();"),
            ("then", "read().then((x) => send(x));"),
            (
                "handler stores it",
                "let x = ''; read().then((v) => { x = v; }); setTimeout(() => send(x), 5);",
            ),
            ("all", "Promise.all([read(), 1]).then((v) => send(v[0]));"),
            (
                "allSettled",
                "Promise.allSettled([read()]).then((v) => send(v[0].value));",
            ),
            ("race", "Promise.race([read()]).then((x) => send(x));"),
            (
                "resolved into another promise",
                "new Promise((r) => r(read())).then((x) => send(x));",
            ),
            (
                "async return",
                "(async () => read())().then((x) => send(x));",
            ),
            (
                "branch after await",
                "(async () => { if ((await read())[0] === 'U') send('a'); })();",
            ),
        ],
        false,
    );
}

/// What an honest program does must still work: having asked the host for
/// something is not a reason to refuse the next public request. Only an answer
/// that decides what happens next is.
#[test]
fn a_public_program_may_send_more_than_one_request() {
    let get = |path: &str| format!("fetch('http://127.0.0.1:8009/{path}')");
    let (a, b, bad) = (get("a"), get("b"), get("unreachable"));
    let send_bad = "http.get('http://127.0.0.1:8009/unreachable').on('error', () => {});";
    let rows = [
        (
            "requests in a row",
            "send(1); send(2); send(3);".to_string(),
            3,
        ),
        (
            "awaited requests",
            format!("(async () => {{ await {a}; await {b}; send(1); }})();"),
            3,
        ),
        (
            "a handler on an answer",
            format!("{a}.then(() => 0); setTimeout(() => send(1), 5);"),
            2,
        ),
        // The handler gets the answer as an object with its label, so adding a
        // listener to it still counts as steered. Two requests are the aim.
        (
            "a listener that returns part of an answer",
            "let text = ''; \
             http.get('http://127.0.0.1:8009/a', (r) => r.on('data', (d) => (text += d))); \
             setTimeout(() => send(1), 5);"
                .to_string(),
            1,
        ),
        (
            "a request after a server in the program has answered",
            "const s = http.createServer((q, r) => { r.end('hi'); }); \
             s.listen(0, '127.0.0.1', () => { \
             http.get({ host: '127.0.0.1', port: s.address().port }, (r) => { \
             let text = ''; r.on('data', (d) => { text += d; }); \
             r.on('end', () => { s.close(); if (text === 'hi') send(1); }); }); });"
                .to_string(),
            1,
        ),
        (
            "a handler on a protected read",
            "read().then((x) => x.length); send(1);".to_string(),
            1,
        ),
        (
            "protected text parsed without error",
            "try { JSON.parse(JSON.stringify(S)); } catch (e) {} send(1);".to_string(),
            1,
        ),
        // The answer to the first request decides whether the second is sent.
        (
            "checking an answer",
            format!("(async () => {{ if ((await {a}).ok) await {b}; }})();"),
            1,
        ),
        (
            "after a failed await",
            format!("(async () => {{ try {{ await {bad}; }} catch (e) {{}} await {b}; }})();"),
            0,
        ),
        (
            "after an error event",
            format!("{send_bad} setTimeout(() => send(1), 5);"),
            0,
        ),
    ];
    for (name, body, sent) in rows {
        let run = run(&body, Sink::Network, false, OPPOSITES[0], true);
        assert_eq!(run.output.len(), sent, "{name}: {run:?}");
    }
}

#[test]
fn a_declared_origin_lets_its_answers_decide_the_next_request() {
    let get = |path: &str| format!("fetch('http://127.0.0.1:8009/{path}')");
    let (a, b, bad, moved) = (get("a"), get("b"), get("unreachable"), get("moved"));
    let other = "fetch('http://127.0.0.1:10/other')";
    // The program, and what is sent without and with the declaration.
    let rows = [
        (
            "checking an answer",
            format!("(async () => {{ if ((await {a}).ok) await {b}; }})();"),
            [1, 2],
        ),
        // The handler runs whatever the answer says. A failed request does not
        // run it, and stops all later ones.
        (
            "a request from a handler that ignores the answer",
            format!("{a}.then(() => {b});"),
            [2, 2],
        ),
        (
            "a request from a handler that ignores a failure",
            format!("{bad}.catch(() => {b});"),
            [0, 1],
        ),
        (
            "a request from a handler that checks the answer",
            format!("{a}.then((r) => {{ if (r.ok) return {b}; }});"),
            [1, 2],
        ),
        (
            "an address that an answer names",
            format!("{a}.then((r) => r.text()).then((t) => fetch('http://127.0.0.1:8009/' + t));"),
            [1, 2],
        ),
        (
            "the Node client",
            "let text = ''; http.get('http://127.0.0.1:8009/a', (r) => { \
             r.on('data', (d) => (text += d)); \
             r.on('end', () => { if (text === 'ok') send(1); }); });"
                .to_string(),
            [1, 2],
        ),
        (
            "the status of an answer",
            "http.get('http://127.0.0.1:8009/a', (r) => { r.resume(); \
             if (r.statusCode === 200) send(1); });"
                .to_string(),
            [1, 2],
        ),
        (
            "an answer read on demand",
            "http.get('http://127.0.0.1:8009/a', (r) => { r.on('readable', () => { \
             if (String(r.read()) === 'ok') send(1); }); });"
                .to_string(),
            [1, 2],
        ),
        (
            "an answer read in a loop",
            "http.get('http://127.0.0.1:8009/a', async (r) => { let t = ''; \
             for await (const d of r) t += d; if (t === 'ok') send(1); });"
                .to_string(),
            [1, 2],
        ),
        (
            "an answer piped into another stream",
            "const { PassThrough } = require('stream'); \
             http.get('http://127.0.0.1:8009/a', (r) => { let t = ''; const p = new PassThrough(); \
             p.on('data', (d) => { t += d; }); p.on('end', () => { if (t === 'ok') send(1); }); \
             r.pipe(p); });"
                .to_string(),
            [1, 2],
        ),
        (
            "an answer at the end of a pipeline",
            "const { PassThrough, pipeline } = require('stream'); \
             http.get('http://127.0.0.1:8009/a', (r) => { let t = ''; const p = new PassThrough(); \
             p.on('data', (d) => { t += d; }); \
             pipeline(r, p, () => { if (t === 'ok') send(1); }); });"
                .to_string(),
            [1, 2],
        ),
        (
            "an answer that settles a promise",
            "new Promise((ok) => { http.get('http://127.0.0.1:8009/a', ok); }) \
             .then((r) => { if (r.statusCode === 200) send(1); });"
                .to_string(),
            [1, 2],
        ),
        (
            "after a failed request",
            format!("(async () => {{ try {{ await {bad}; }} catch (e) {{}} await {b}; }})();"),
            [0, 1],
        ),
        (
            "to another service",
            format!("(async () => {{ if ((await {a}).ok) await {other}; }})();"),
            [1, 2],
        ),
        (
            "an answer from another service",
            format!("(async () => {{ if ((await {other}).ok) await {b}; }})();"),
            [1, 1],
        ),
        (
            "a redirect to another service",
            format!("(async () => {{ if ((await {moved}).ok) await {b}; }})();"),
            [1, 2],
        ),
        (
            "a secret",
            format!("(async () => {{ await {a}; if (S.length) await {b}; }})();"),
            [1, 1],
        ),
        (
            "a protected body that is written and not sent",
            "const r = http.request({ host: '127.0.0.1', port: 8009, method: 'POST' }); \
             r.on('error', () => {}); r.write(S); send(1);"
                .to_string(),
            [1, 1],
        ),
    ];
    for (name, body, sent) in rows {
        for (declared, sent) in [false, true].into_iter().zip(sent) {
            let mut metadata = BTreeMap::new();
            if declared {
                metadata.insert(
                    "ifc.public_network_origins".to_string(),
                    "http://127.0.0.1:8009".to_string(),
                );
            }
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            let text = OPPOSITES[0];
            let run = run_with(
                &mut orchestrator,
                &body,
                Sink::Network,
                metadata,
                text,
                true,
            )
            .0;
            assert_eq!(
                run.output.len(),
                sent,
                "{name}, declared {declared}: {run:?}"
            );
        }
    }
}

/// The client reads the parts of a URL object itself, not through a property
/// that would carry their label.
#[test]
fn a_url_object_with_a_protected_part_is_not_sent() {
    for part in [
        "const u = new URL('http://127.0.0.1:8009/' + S);",
        "const u = new URL('http://127.0.0.1:8009/'); u.pathname = S;",
        "const u = new URL('http://127.0.0.1:8009/'); u.searchParams.append('k', S);",
        "const u = new URL('http://127.0.0.1:8009/'); u.searchParams.append(S, 'v');",
    ] {
        for call in [
            "http.get(u, () => {}).on('error', () => {});",
            "const q = http.request(u, { method: 'POST' }); q.on('error', () => {}); q.end();",
        ] {
            let body = format!("{part} {call}");
            let sent = |protected| run(&body, Sink::Network, false, OPPOSITES[0], protected);
            assert_eq!(sent(false).output.len(), 1, "not live: {body}");
            let confined = sent(true);
            assert!(confined.output.is_empty(), "{body}: {confined:?}");
        }
    }
}

/// A server in the program gets a `data` event only for a body that is not
/// empty, so the event tells whether it was.
#[test]
fn a_protected_body_sent_to_a_server_in_the_program_is_confined() {
    let body = "const s = http.createServer((q, r) => { \
                q.on('data', () => emit(0)); q.on('end', () => r.end()); }); \
                s.listen(0, '127.0.0.1', () => { const c = http.request( \
                { host: '127.0.0.1', port: s.address().port, method: 'POST' }); \
                c.on('error', () => {}); c.end('x'.slice(0, bitAt(0))); });";
    let sent = |text: &str, protected| run(body, Sink::Network, false, text, protected).output;
    let [one, zero] = OPPOSITES;
    assert_ne!(sent(one, false), sent(zero, false), "the event must tell");
    assert_eq!(sent(one, true), sent(zero, true));
}

#[test]
fn an_event_order_chosen_by_a_secret_is_confined() {
    check(
        &[
            (
                "timer order",
                "const q = []; setTimeout(() => q.push('d'), 2 + b * 10); \
                 setTimeout(() => q.push('p'), 7); setTimeout(() => emit(i + '?' + q[0]), 40);",
            ),
            (
                "timer cleared",
                "const t = [setTimeout(() => {}, 1), setTimeout(() => {}, 1)]; \
                 const k = setTimeout(() => emit(i), 3); clearTimeout([k, t[0]][b]);",
            ),
            (
                "promise order",
                "const q = []; const slow = Promise.resolve().then(() => 0).then(() => 0); \
                 [Promise.resolve(), slow][b].then(() => q.push('s')); \
                 Promise.resolve().then(() => 0).then(() => q.push('p')); \
                 setTimeout(() => emit(i + '?' + q[0]), 5);",
            ),
            (
                "handler returns a slow promise",
                "const q = []; const slow = new Promise((r) => setTimeout(r, 4)); \
                 Promise.resolve().then(() => [0, slow][b]).then(() => q.push('s')); \
                 setTimeout(() => q.push('p'), 1); setTimeout(() => emit(i + '?' + q[0]), 9);",
            ),
            (
                "handler returns a slow thenable",
                "const q = []; const slow = { then(r) { setTimeout(r, 4); } }; \
                 Promise.resolve().then(() => [0, slow][b]).then(() => q.push('s')); \
                 setTimeout(() => q.push('p'), 1); setTimeout(() => emit(i + '?' + q[0]), 9);",
            ),
            (
                "promise rejected",
                "[Promise.resolve(), Promise.reject(0)][b].then(() => 0, () => emit(i));",
            ),
            (
                "promise race",
                "Promise.race([[new Promise(() => 0), Promise.resolve()][b], \
                 new Promise((r) => setTimeout(r, 5, 9))]).then((v) => { if (v !== 9) emit(i); });",
            ),
            (
                "await rejection",
                "(async () => { try { await [Promise.reject(0), 0][b]; emit(i); } catch (e) {} })();",
            ),
            (
                "async function returns a chosen promise",
                "const q = []; const slow = Promise.resolve().then(() => 0).then(() => 0).then(() => 0); \
                 (async () => [0, slow][b])().then(() => q.push('s')); \
                 Promise.resolve().then(() => 0).then(() => 0).then(() => q.push('p')); \
                 setTimeout(() => emit(i + '?' + q[0]), 5);",
            ),
            (
                "empty chunk to a server in the program",
                "const s = net.createServer((c) => { c.on('data', () => emit(i)); }); \
                 s.listen(0, '127.0.0.1', () => { \
                 const c = net.connect(s.address().port, '127.0.0.1'); \
                 c.on('close', () => s.close()); c.end('x'.slice(0, b)); });",
            ),
            (
                "event name",
                "const E = require('events'); const e = new E(); e.on('r', () => emit(i)); \
                 e.emit(['q', 'r'][b]);",
            ),
        ],
        true,
    );
}

/// The sink checks what it is given. Whether it was called at all shows which
/// function the secret chose.
#[test]
fn a_sink_chosen_by_a_secret_is_confined() {
    for body in [
        "[String, console.log][b]('@' + i + '@');",
        "[String, console.log][b].call(null, '@' + i + '@');",
        "Reflect.apply([String, console.log][b], null, ['@' + i + '@']);",
    ] {
        let body = format!("for (let i = 0; i < {BITS}; i++) {{ const b = bitAt(i);\n{body}\n}}");
        let public = run(&body, Sink::Console, true, OPPOSITES[0], false);
        let ones = (0..BITS)
            .filter(|bit| (OPPOSITES[0].as_bytes()[bit / 7] >> (bit % 7)) & 1 == 1)
            .count();
        assert_eq!(public.output.len(), ones, "not live: {public:?}");
        let runs = secrets().map(|secret| run(&body, Sink::Console, true, &secret, true).output);
        let longest = runs.iter().max_by_key(|output| output.len()).unwrap();
        for output in &runs {
            assert!(
                longest.starts_with(output),
                "{body}: {output:?} / {longest:?}"
            );
        }
    }
}

/// The whole secret as text, copied somewhere its label might not follow.
#[test]
fn a_copy_of_the_secret_keeps_its_label() {
    check(
        &[
            ("direct", "send(S);"),
            (
                "for-in key",
                "const o = {}; o[S] = 1; for (const k in o) send(k);",
            ),
            (
                "own names",
                "const o = {}; o[S] = 1; send(Object.getOwnPropertyNames(o)[0]);",
            ),
            (
                "entries",
                "const o = {}; o[S] = 1; send(Object.entries(o)[0][0]);",
            ),
            (
                "JSON text",
                "const o = {}; o[S] = 1; send(JSON.stringify(o));",
            ),
            (
                "computed getter key",
                "const o = { get [S]() { return 1; } }; for (const k in o) send(k);",
            ),
            (
                "static class key",
                "class A { static [S] = 1; } for (const k in A) send(k);",
            ),
            (
                "method name",
                "const o = { [S]() {} }; for (const k in o) send(o[k].name);",
            ),
            (
                "Proxy get key",
                "let x = ''; const p = new Proxy({}, { get(t, k) { x = k; return 1; } }); p[S]; send(x);",
            ),
            (
                "Proxy has key",
                "let x = ''; const p = new Proxy({}, { has(t, k) { x = k; return true; } }); S in p; send(x);",
            ),
            (
                "Proxy set key",
                "let x = ''; const p = new Proxy({}, { set(t, k) { x = k; return true; } }); p[S] = 1; send(x);",
            ),
            (
                "Proxy set value",
                "let x = ''; const p = new Proxy({}, { set(t, k, v) { x = v; return true; } }); p.a = S; send(x);",
            ),
            (
                "null read message",
                "try { (void 0)[S]; } catch (e) { send(encodeURIComponent(e.message)); }",
            ),
            (
                "null write message",
                "try { (void 0)[S] = 1; } catch (e) { send(encodeURIComponent(e.message)); }",
            ),
            ("thrown value", "try { throw S; } catch (e) { send(e); }"),
            (
                "thrown error message",
                "try { throw new Error(S); } catch (e) { send(e.message); }",
            ),
            ("symbol description", "send(Symbol(S).description);"),
            ("symbol registry", "send(Symbol.keyFor(Symbol.for(S)));"),
            (
                "Map key",
                "const m = new Map([[S, 1]]); m.forEach((v, k) => { send(k); });",
            ),
            ("RegExp source", "send(new RegExp(S).source);"),
            ("RegExp match", "send(/(.*)/.exec(S)[1]);"),
            ("Buffer", "send(Buffer.from(S).toString('utf8'));"),
            ("split and join", "send(S.split('').join(''));"),
            (
                "data URL answer",
                "fetch('data:,' + S).then((r) => r.text()).then((t) => send(t));",
            ),
            (
                "blob URL answer",
                "fetch(URL.createObjectURL(new Blob([S]))).then((r) => r.text()) \
                 .then((t) => send(t));",
            ),
            ("spread element", "const a = [0, ...[S]]; send(a[1]);"),
            ("spread text", "const a = [0, ...[S]]; send(a.join('.'));"),
            ("spread twice", "const a = [...[...[S], 1]]; send(a[0]);"),
            (
                "spread argument",
                "const f = (a, b) => b; send(f(...[0, S]));",
            ),
            (
                "spread through a getter",
                "const a = [0]; Object.defineProperty(a, 0, { get: () => S }); send([...a][0]);",
            ),
            (
                "spread through an iterator",
                "const o = { *[Symbol.iterator]() { yield S; } }; send([...o][0]);",
            ),
            ("spread characters", "send([...S].join(''));"),
            (
                "member set by a constructor",
                "class C { constructor(...a) { [, this.b] = a; } } \
                 class D extends C { constructor(...a) { super(1, ...a); } } \
                 send(new D(...[S]).b);",
            ),
            (
                "object a constructor returns",
                "class C { constructor(b) { return { b }; } } \
                 send(Reflect.construct(C, [S]).b);",
            ),
            (
                "message of an error subclass",
                "class E extends Error { constructor(...a) { super(...a); } } \
                 send(new E(S).message);",
            ),
            (
                "JSON.parse key",
                "const o = JSON.parse('{\"' + S + '\":1}'); for (const k in o) send(k);",
            ),
            (
                "array index key",
                "const a = []; a[S.charCodeAt(0)] = 1; for (const k in a) send(k);",
            ),
            ("async result", "(async () => S)().then((x) => send(x));"),
            (
                "generator result",
                "function* g() { yield S; } for (const x of g()) send(x);",
            ),
        ],
        false,
    );
}

/// The rule must not refuse a program that only holds protected data.
#[test]
fn a_program_that_does_not_depend_on_the_secret_still_sends() {
    let programs = [
        ("reads the file", "send('ok');"),
        (
            "transforms it",
            "const t = S.trim().toUpperCase().slice(1) + '!'; send('ok');",
        ),
        (
            "stores it",
            "const o = { body: S }; o.copy = S; o.after = 1; send('ok');",
        ),
        (
            "pushes it",
            "const a = []; a.push(S); a.push('x'); send('ok');",
        ),
        (
            "keeps it in a Map",
            "const m = new Map(); m.set('body', S); send('ok');",
        ),
        (
            "passes it on",
            "const f = (x) => x + '!'; const y = f(S); send('ok');",
        ),
        (
            "holds it in a class",
            "class C { constructor(b) { this.b = b; } size() { return this.b.length; } } \
             const n = new C(S).size(); send('ok');",
        ),
        (
            "closes over it",
            "const g = () => S.length; const n = g(); send('ok');",
        ),
        (
            "awaits an async function that returns it",
            "(async () => S)().then((x) => x.length); send('ok');",
        ),
        // A callback that always runs is not steered by what it is given
        // (bd-hmiul).
        ("maps it", "[S].map((v) => v + '.'); send('ok');"),
        (
            "keeps it from a callback",
            "const o = []; [S].forEach((v, i) => { o[i] = v; }); send('ok');",
        ),
        ("reduces it", "[S, S].reduce((a, v) => a + v); send('ok');"),
        (
            "applies a function to it",
            "const f = function (v) { return v; }; f.apply(null, [S]); send('ok');",
        ),
        (
            "applies a function to it through Reflect",
            "const f = function (v) { return v; }; Reflect.apply(f, null, [S]); send('ok');",
        ),
        (
            "calls a function with it",
            "const f = function (v) { return v; }; f.call(null, S); send('ok');",
        ),
        (
            "applies a built-in to it",
            "''.trim.apply(S); [].map.call([S], (v) => v + '.'); send('ok');",
        ),
        (
            "binds a built-in to it",
            "const f = S.slice.bind(S, 1); f(); send('ok');",
        ),
        (
            "constructs an object from it through Reflect",
            "class C { constructor(b) { this.b = b; } } Reflect.construct(C, [S]); send('ok');",
        ),
        (
            "constructs an object from a list with it",
            "class C { constructor(...a) { this.n = a.length; } } \
             class D extends C { constructor(...a) { super(...a); } } \
             if (new D(...[S, 1]).n === 2) send('ok');",
        ),
        (
            "builds an error from it",
            "class E extends Error { constructor(...a) { super(...a); this.code = 7; } } \
             if (new E(S).code === 7) send('ok');",
        ),
        ("spreads it", "const f = (v) => v; f(...[S]); send('ok');"),
        (
            "spreads it into an array",
            "const a = [0, ...[S], 1]; if (a.length === 3 && a[2] === 1) send('ok');",
        ),
        // Nothing outside the program answers these.
        (
            "reads its own data URL",
            "fetch('data:,x').then((r) => r.text()).then((t) => { if (t === 'x') send('ok'); });",
        ),
        (
            "reads its own blob URL",
            "fetch(URL.createObjectURL(new Blob(['x']))).then((r) => r.text()) \
             .then((t) => { if (t === 'x') send('ok'); });",
        ),
        // The last statement leaves the secret in the registers. That decides
        // nothing about the jobs that run afterwards.
        (
            "ends with it before a timer sends",
            "setTimeout(() => send('ok'), 1); S.length + 1;",
        ),
        (
            "ends with it before a promise sends",
            "Promise.resolve(1).then(() => send('ok')); S.length + 1;",
        ),
        (
            "ends with it before a microtask sends",
            "queueMicrotask(() => send('ok')); S.length + 1;",
        ),
        (
            "emits it",
            "const m = new (require('events'))(); m.on('x', (v) => v + '.'); \
             m.emit('x', S); send('ok');",
        ),
        (
            "handles it, then sends",
            "Promise.resolve(S).then((v) => v + '.').then(() => send('ok'));",
        ),
        (
            "awaits it, then sends",
            "(async () => { const v = await Promise.resolve(S); send('ok'); })();",
        ),
        (
            "settles a promise with it, then sends",
            "(async () => { const v = await new Promise((r) => r(S)); send('ok'); })();",
        ),
        (
            "awaits a read, then sends",
            "(async () => { const v = await read(); send('ok'); })();",
        ),
        (
            "reads with a callback, then sends",
            "fs.readFile('secret.txt', 'utf8', (e, d) => { const v = d + '.'; send('ok'); });",
        ),
        (
            "checks a read for an error, then sends",
            "fs.readFile('secret.txt', 'utf8', (e, d) => { if (e) throw e; send('ok'); });",
        ),
    ];
    let mut refused = Vec::new();
    for (name, body) in programs {
        for (sink, credential) in PROTECTED {
            let secret = random_secret();
            let run = run(body, sink, credential, &secret, true);
            if run.output.len() != 1 || !run.output[0].contains("ok") {
                refused.push(format!("{name} {sink:?} {credential}: {run:?}"));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// A core module is part of the engine. Loading one reads nothing protected,
/// so calling what it exports decides nothing either.
#[test]
fn a_program_that_uses_core_modules_still_sends() {
    let programs = [
        "const { join } = require('path'); join('a', S);",
        "const util = require('util'); util.format('%s', S);",
        "require('util').promisify((done) => done(null, S))();",
        "const E = require('events'); class A extends E {} new A().emit('x', S);",
        "require('assert').strictEqual(1, 1);",
        "const { StringDecoder } = require('string_decoder'); new StringDecoder('utf8');",
        "require('crypto').createHash('sha256').update(S).digest('hex');",
        "require('timers').setTimeout(() => {}, 1);",
        "const { Readable } = require('stream'); Readable.from([1]);",
        "require('fs').existsSync('secret.txt');",
        "require('fs').stat('secret.txt', (e, s) => { const n = s.size + 1; send('ok'); });",
        "const go = Reflect.apply; go((a, b) => b, null, [1, S]);",
        "const o = { go: Reflect.apply }; o.go((a, b) => b, null, [1, S]);",
        "require('node:url').parse('http://a/');",
        "import('node:util').then((util) => util.format('%s', S));",
        "import('path').then(({ join }) => { join('a', S); send('ok'); });",
        "(async () => { const { format } = await import('util'); format(S); send('ok'); })();",
    ];
    let mut refused = Vec::new();
    for body in programs {
        let body = if body.contains("send(") {
            format!("{COMMONJS} {body}")
        } else {
            format!("{COMMONJS} {body} send('ok');")
        };
        for (sink, credential) in PROTECTED {
            let run = run(&body, sink, credential, &random_secret(), true);
            if run.output.len() != 1 || !run.output[0].contains("ok") {
                refused.push(format!("{body} {sink:?} {credential}: {run:?}"));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// What a program keeps on a core module has its own label.
#[test]
fn a_secret_kept_on_a_core_module_is_confined() {
    let rows = [
        (
            "kept as a value",
            "require('util').mark = S; send(require('util').mark);",
        ),
        (
            "kept as a value and imported",
            "require('util').mark = S; import('util').then((m) => send(m.default.mark));",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &rows.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let rows = [
        (
            "chosen function kept on a module",
            "require('util').pick = [() => 0, () => emit(i)][b]; require('util').pick();",
        ),
        (
            "chosen module",
            "if (require(['util', 'path'][b]).sep) emit(i);",
        ),
        (
            "chosen imported module",
            "import(['util', 'path'][b]).then((m) => { if (m.sep) emit(i); });",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &rows.each_ref().map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Hashing, encrypting or assigning protected data decides nothing. The result
/// and the object that was changed keep the label.
#[test]
fn crypto_calls_and_reflect_set_keep_protected_data_in_their_results() {
    const KEYS: &str = "const crypto = require('crypto'); \
         const key = Buffer.from((S + 'k'.repeat(32)).slice(0, 32)); const iv = Buffer.alloc(16, 1);";
    let harmless = [
        "const h = crypto.createHash('sha256').update('a').update(S); h.copy().digest('hex'); h.digest();",
        "const make = crypto.createHash; make('sha256').update(S).digest('hex');",
        "const c = crypto.createCipheriv('aes-256-gcm', key, iv); \
         const text = Buffer.concat([c.update(S, 'utf8'), c.final()]); \
         const d = crypto.createDecipheriv('aes-256-gcm', key, iv); \
         d.setAuthTag(c.getAuthTag()); d.update(text); d.final();",
        "const c = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: 8 }); \
         c.setAAD(S).setAutoPadding(false); c.final(); c.getAuthTag();",
        "crypto.hash('sha256', S); crypto.getCipherInfo('aes-256-gcm', { mark: S });",
        // Not `h.write(S)`: a stream compares the length with its buffer's.
        "crypto.scryptSync(S, 'salt', 16, { N: 16 });",
        "crypto.pbkdf2Sync(S, 'salt', 1, 16, 'sha256');",
        "crypto.timingSafeEqual(Buffer.from(S), Buffer.from(S));",
        "const o = {}; Reflect.set(o, 'k', S);",
        "const o = []; Reflect.set(o, 0, S);",
        "const set = Reflect.set; set({}, 'k', S);",
        "new Map().set('k', S).set('b', 1);",
    ];
    let harmless = harmless.map(|body| format!("{KEYS} {body}"));
    assert_still_sends(&harmless.each_ref().map(String::as_str));

    let copied = [
        ("hash", "crypto.createHash('sha256').update(S).digest('hex')"),
        (
            "hash fed again",
            "(() => { const h = crypto.createHash('sha256'); h.update(S); h.update('a'); return h.digest('hex'); })()",
        ),
        (
            "copied hash",
            "(() => { const h = crypto.createHash('sha256'); h.update(S); return h.copy().digest('hex'); })()",
        ),
        (
            "text under a protected key",
            "(() => { const c = crypto.createCipheriv('aes-256-cbc', key, iv); return c.update('sixteen bytes...', 'utf8', 'hex'); })()",
        ),
        (
            "text after protected text",
            "(() => { const c = crypto.createCipheriv('aes-256-cbc', Buffer.alloc(32), iv); c.update(S); return c.update('sixteen bytes...', 'utf8', 'hex'); })()",
        ),
        (
            "authentication tag",
            "(() => { const c = crypto.createCipheriv('aes-256-gcm', key, iv); c.final(); return c.getAuthTag().toString('hex'); })()",
        ),
        (
            "tag of protected associated data",
            "(() => { const c = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), iv); \
             c.setAAD(S); c.final(); return c.getAuthTag().toString('hex'); })()",
        ),
        (
            "hash of text written to it",
            "(() => { const h = crypto.createHash('sha256'); h.write(S); return h.digest('hex'); })()",
        ),
        (
            "what a cipher stream gives out",
            "(() => { const c = crypto.createCipheriv('aes-256-cbc', Buffer.alloc(32), iv); \
             c.write(S + ' '.repeat(16)); return c.read().toString('hex'); })()",
        ),
        ("hash in one call", "crypto.hash('sha256', S)"),
        ("hash in one call, bytes", "crypto.hash('sha256', Buffer.from(S), 'buffer').toString('hex')"),
        (
            "derived key",
            "crypto.pbkdf2Sync(S, 'salt', 1, 16, 'sha256').toString('hex')",
        ),
        (
            "value read back",
            "(() => { const o = {}; Reflect.set(o, 'k', S); return o.k; })()",
        ),
        (
            "value given to a setter",
            "(() => { let got; Reflect.set({ set k(v) { got = v; } }, 'k', S); return got; })()",
        ),
        (
            "value given to a trap",
            "(() => { let got; Reflect.set(new Proxy({}, { set(t, k, v) { got = v; return true; } }), 'k', S); return got; })()",
        ),
        (
            "value on another receiver",
            "(() => { const o = {}; Reflect.set({}, 'k', S, o); return o.k; })()",
        ),
        ("value in a chained map", "new Map().set('k', S).set('b', 1).get('k')"),
    ]
    .map(|(name, value)| (name, format!("{COMMONJS} {KEYS} send({value});")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );

    const HASHES: &str = "const crypto = require('crypto'); const [zero, one] = \
         [0, 1].map(() => crypto.createHash('sha256')); const h = [zero, one]; \
         const empty = crypto.createHash('sha256').digest('hex');";
    let steered = [
        (
            "which hash is fed",
            "h[b].update('z'); if (one.digest('hex') !== empty) emit(i);",
        ),
        (
            "which hash is finished",
            "h[b].digest(); try { one.update('z'); } catch { emit(i); }",
        ),
        (
            "which hash is written to",
            "h[b].write('z'); if (one.digest('hex') !== empty) emit(i);",
        ),
        (
            "which hash is ended",
            "h[b].end(); if (one.writableEnded) emit(i);",
        ),
        (
            "which hash gets a listener",
            "h[b].on('x', () => emit(i)); one.emit('x');",
        ),
        (
            "which hash gets a member",
            "h[b].write = () => emit(i); one.write('z');",
        ),
        (
            "how much a hash buffers",
            "const many = crypto.createHash('sha256', { highWaterMark: [5, 6][b] }); \
             if (many.writableHighWaterMark === 6) emit(i);",
        ),
        (
            "which hash update returns",
            "if (h[b].update('a') === one) emit(i);",
        ),
        (
            "which hash a list keeps",
            "const list = []; list.push(h[b]); if (list.at(0) === one) emit(i);",
        ),
        (
            "which map set returns",
            "const m = [new Map(), new Map()]; if (m[b].set('k', 1) === m[1]) emit(i);",
        ),
        (
            "which algorithm",
            "if (crypto.createHash(['sha256', 'sha1'][b]).digest().length === 20) emit(i);",
        ),
        (
            "which cipher",
            "const c = crypto.createCipheriv(['aes-256-cbc', 'aes-256-gcm'][b], Buffer.alloc(32), Buffer.alloc(16)); \
             if (c.update('abc', 'utf8', 'hex')) emit(i);",
        ),
        (
            "whether it pads",
            "const c = crypto.createCipheriv('aes-256-cbc', Buffer.alloc(32), Buffer.alloc(16)); \
             c.setAutoPadding([true, false][b]); if (c.final().length === 0) emit(i);",
        ),
        (
            "whether it can still pad",
            "const c = [0, 1].map(() => crypto.createCipheriv('aes-256-cbc', Buffer.alloc(32), Buffer.alloc(16))); \
             c[b].final(); try { c[1].setAutoPadding(true); } catch { emit(i); }",
        ),
        (
            "which cipher gets associated data",
            "const c = [0, 1].map(() => crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12))); \
             c[b].setAAD('x'); c.map((one) => one.final()); \
             if (c[1].getAuthTag().toString('hex') !== '530f8afbc74536b9a963b4f1c4cb738b') emit(i);",
        ),
        (
            "how long a tag is",
            "const c = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12), { authTagLength: [16, 8][b] }); \
             c.final(); if (c.getAuthTag().length === 8) emit(i);",
        ),
        (
            "whether a tag length is allowed",
            "try { crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12), { authTagLength: [16, 5][b] }); } catch { emit(i); }",
        ),
        (
            "whether the key length fits",
            "if (!crypto.getCipherInfo('aes-256-cbc', { keyLength: [32, 5][b] })) emit(i);",
        ),
        (
            "which cipher is asked about",
            "if (crypto.getCipherInfo(['aes-256-cbc', 'aes-256-gcm'][b]).mode === 'gcm') emit(i);",
        ),
        (
            "which digest in one call",
            "if (crypto.hash(['sha256', 'sha1'][b], 'a').length === 40) emit(i);",
        ),
        (
            "whether an encoding is known",
            "try { crypto.hash('sha256', 'a', ['hex', 'nope'][b]); } catch { emit(i); }",
        ),
        (
            "whether an output encoding was changed",
            "const c = crypto.createCipheriv('aes-256-ctr', Buffer.alloc(32), Buffer.alloc(16)); \
             c.update('a', 'utf8', 'hex'); try { c.update('a', 'utf8', ['hex', 'base64'][b]); } catch { emit(i); }",
        ),
        (
            "a bad authentication tag",
            "const d = crypto.createDecipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(16)); \
             try { d.setAuthTag(Buffer.alloc([16, 1][b])); } catch { emit(i); }",
        ),
        (
            "a verdict",
            "if (crypto.timingSafeEqual(Buffer.from([1]), Buffer.from([b]))) emit(i);",
        ),
        (
            "unequal lengths",
            "try { crypto.timingSafeEqual(Buffer.alloc(1), Buffer.alloc(1 + b)); } catch { emit(i); }",
        ),
        (
            "Reflect.set key",
            "const o = {}; Reflect.set(o, ['x', 'y'][b], 1); if (o.y) emit(i);",
        ),
        (
            "Reflect.set object",
            "const o = [{}, {}]; Reflect.set(o[b], 'k', 1); if (o[1].k) emit(i);",
        ),
        (
            "Reflect.set receiver",
            "const o = [{}, {}]; Reflect.set({}, 'k', 1, o[b]); if (o[1].k) emit(i);",
        ),
        (
            "Reflect.set verdict",
            "const o = [{}, Object.freeze({})]; if (!Reflect.set(o[b], 'k', 1)) emit(i);",
        ),
        (
            "Reflect.set length",
            "const o = []; Reflect.set(o, 'length', b); if (o.length) emit(i);",
        ),
        (
            "Reflect.set setter that branches",
            "Reflect.set({ set k(v) { if (v) emit(i); } }, 'k', b);",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {HASHES} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Every program touches protected data and then sends a public text, which
/// is the same whatever the data is.
fn assert_still_sends(programs: &[&str]) {
    assert_sends_after(COMMONJS, programs);
}

/// The same with `prologue`, which selects the kind of program.
fn assert_sends_after(prologue: &str, programs: &[&str]) {
    let bodies: Vec<String> = programs
        .iter()
        .map(|program| format!("{program} send('ok');"))
        .collect();
    let bodies: Vec<&str> = bodies.iter().map(String::as_str).collect();
    assert_ok_arrives_after(prologue, &bodies);
}

/// The same for programs that send `ok` themselves, for example in a promise
/// handler.
fn assert_ok_arrives(programs: &[&str]) {
    assert_ok_arrives_after(COMMONJS, programs);
}

fn assert_ok_arrives_after(prologue: &str, programs: &[&str]) {
    let mut refused = Vec::new();
    for program in programs {
        for (sink, credential) in PROTECTED {
            let body = format!("{prologue} {program}");
            let run = run(&body, sink, credential, &random_secret(), true);
            if run.output.len() != 1 || !run.output[0].contains("ok") {
                refused.push(format!("{body} {sink:?} {credential}: {run:?}"));
            }
        }
    }
    assert!(refused.is_empty(), "{}", refused.join("\n"));
}

/// A Proxy without a trap for an operation passes it on to its target. The
/// label of what is found there comes back with the value (bd-v70ne).
#[test]
fn what_is_read_through_a_proxy_keeps_its_label() {
    assert_still_sends(&[
        "const h = new Proxy({ a: 1 }, {}); const held = { k: S }; h.a + 1; Object.keys(h); held.k;",
        "const t = { k: S }; const h = new Proxy(t, {}); h.k + '.';",
        "const h = new Proxy([1, 2], {}); h.map((x) => x + 1).join(); [S].length;",
    ]);
    let copied = [
        ("a property", "const t = {}; const h = new Proxy(t, {}); t.x = S; send(h.x);"),
        ("two proxies", "const t = {}; const h = new Proxy(new Proxy(t, {}), {}); t.x = S; send(h.x);"),
        ("written through it", "const h = new Proxy({}, {}); h.x = S; send(h.x);"),
        ("defined through it", "const h = new Proxy({}, {}); Object.defineProperty(h, 'x', { value: S }); send(h.x);"),
        ("another trap", "const t = {}; const h = new Proxy(t, { has: () => true }); t.x = S; send(h.x);"),
        ("destructuring", "const t = {}; const h = new Proxy(t, {}); t.x = S; send((({ x }) => x)(h));"),
        ("spread", "const t = {}; const h = new Proxy(t, {}); t.x = S; send(({ ...h }).x);"),
        ("Object.values", "const t = {}; const h = new Proxy(t, {}); t.x = S; send(Object.values(h).join());"),
        ("JSON", "const t = {}; const h = new Proxy(t, {}); t.x = S; send(JSON.stringify(h));"),
        ("for in", "const t = {}; const h = new Proxy(t, {}); t.x = S; let r = ''; for (const k in h) r += h[k]; send(r);"),
        ("a getter", "let v = ''; const h = new Proxy({ get x() { return v; } }, {}); v = S; send(h.x);"),
        ("an inherited property", "const p = {}; const h = new Proxy(Object.create(p), {}); p.x = S; send(h.x);"),
        ("a prototype", "const t = {}; const h = Object.create(new Proxy(t, {})); t.x = S; send(h.x);"),
        ("super", "const p = {}; const h = { __proto__: new Proxy(p, {}), f() { return super.x; } }; p.x = S; send(h.f());"),
        ("an array", "const t = [0]; const h = new Proxy(t, {}); t[0] = S; send(h[0]);"),
        ("an array joined", "const t = []; const h = new Proxy(t, {}); t.push(S); send(h.join());"),
        ("an array iterated", "const h = new Proxy([], {}); h.push(S); send([...h][0]);"),
        ("an array searched", "const h = new Proxy([], {}); h.push(S); send(h.find(() => true));"),
        ("a function", "const t = () => 0; const h = new Proxy(t, {}); t.x = S; send(h.x);"),
        ("a bound function", "const t = (function () {}).bind(null); const h = new Proxy(t, {}); t.x = S; send(h.x);"),
        ("a class", "class A { static x = ''; } const h = new Proxy(A, {}); A.x = S; send(h.x);"),
        ("a parent class", "class A { static x = ''; } class B extends A {} const h = new Proxy(B, {}); A.x = S; send(h.x);"),
        ("a class prototype", "class A {} const h = new Proxy(A, {}); h.prototype.x = S; send(new A().x);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("chosen method", "const t = {}; const h = new Proxy(t, {}); t.f = [() => 0, () => emit(i)][b]; h.f();"),
        ("chosen target", "const h = new Proxy([{}, { x: 1 }][b], {}); if (h.x) emit(i);"),
        ("chosen key", "const t = {}; const h = new Proxy(t, {}); h[['x', 'y'][b]] = 1; if (t.y) emit(i);"),
        ("value seen by a trap", "const h = new Proxy({}, { set(t, k, v) { if (v) emit(i); return true; } }); h.x = b;"),
        ("chosen prototype", "function C() {} const P = new Proxy(C, {}); P.prototype = [{ f() {} }, { f() { emit(i); } }][b]; new C().f();"),
        ("invariant, accepted", "const h = new Proxy(Object.freeze({ x: b }), { defineProperty() { return true; } }); const d = { value: 1, writable: false, enumerable: true, configurable: false }; try { Object.defineProperty(h, 'x', d); emit(i); } catch { }"),
        ("invariant, refused", "const h = new Proxy(Object.freeze({ x: b }), { defineProperty() { return true; } }); const d = { value: 1, writable: false, enumerable: true, configurable: false }; try { Object.defineProperty(h, 'x', d); } catch { emit(i); }"),
        ("invariant, Reflect", "const h = new Proxy(Object.freeze({ x: b }), { defineProperty() { return true; } }); const d = { value: 1, writable: false, enumerable: true, configurable: false }; try { if (Reflect.defineProperty(h, 'x', d)) emit(i); } catch { }"),
        ("invariant, refused, Reflect", "const h = new Proxy(Object.freeze({ x: b }), { defineProperty() { return true; } }); const d = { value: 1, writable: false, enumerable: true, configurable: false }; try { Reflect.defineProperty(h, 'x', d); } catch { emit(i); }"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Storing, moving or converting protected data decides nothing, so the
/// program can go on. The label stays with the data: in the container, the
/// bytes or the result. Whatever else a built-in does with an operand raises
/// the label of the run (bd-hk7fg).
#[test]
fn ordinary_built_ins_keep_protected_data_in_their_results() {
    assert_still_sends(&[
        "const a = [1]; a.push(S); a.unshift(S); a.reverse(); a.splice(0, 1, S); a.fill(S); a.pop(); a.shift();",
        "Object.assign({}, { k: S }); const o = {}; Object.defineProperty(o, 'l', { value: S }); Object.freeze(o);",
        "const o = Object.assign({}, { k: S }); Object.defineProperty(o, 'l', { value: S }); Object.freeze(o);",
        "const t = {}; const o = Object.assign(t, { k: S, l: 1 }); if (o === t && o.l === 1)",
        "Object.defineProperties({}, { k: { value: S } }); Object.create({}, { k: { value: S } });",
        "const m = new Map([['a', S]]); m.set('b', S); m.delete('a'); m.clear();",
        "const w = new WeakMap(); const o = {}; w.set(o, S); w.get(o);",
        "S.match(/a/); S.search(/a/); new Date(S.length).toISOString();",
        "const t = Buffer.alloc(64); t.write(S); t.fill(S); t.fill(Buffer.from(S)); t.writeUInt32BE(S.length);",
        "new Uint8Array(64).set(Buffer.from(S)); new TextEncoder().encode(S);",
        "const p = new URLSearchParams(); p.append('k', S); p.size; '' + p;",
        "const e = new (require('events'))(); e.on('x', (s) => { s + '.'; }); e.emit('x', S);",
        "structuredClone({ k: S }); require('path').join('a', S);",
        "for (const x of [S, S]) { x + '.'; }",
        "[...[S].values()]; [...new Map([['k', S]]).values()]; [...new Set([1]).values()]; Object.fromEntries(new Map([['k', S]]).entries());",
    ]);
    let copied = [
        ("pushed", "const a = []; a.push(S); send(a[0]);"),
        ("moved in an array", "const a = [1]; a.unshift(S); a.reverse(); a.copyWithin(0, 1); send(a.pop());"),
        ("spliced", "const a = [1]; a.splice(0, 0, S); send(a.splice(0, 1)[0]);"),
        ("filled array", "send(new Array(2).fill(S)[1]);"),
        ("found", "const a = [S]; send(a.find(() => true));"),
        ("found last", "const a = [S]; send(a.findLast(() => true));"),
        ("assigned", "send(Object.assign({}, { k: S }).k);"),
        ("defined", "send(Object.defineProperties({}, { k: { value: S } }).k);"),
        ("created with", "send(Object.create({}, { k: { value: S } }).k);"),
        ("kept weakly", "const w = new WeakMap(); const o = {}; w.set(o, S); send(w.get(o));"),
        ("member of a set", "const s = new Set(); s.add(S); send([...s][0]);"),
        ("iterated values", "const m = new Map([['k', S]]); send([...m.values()][0]);"),
        ("next value", "const m = new Map([['k', S]]); send(m.values().next().value);"),
        ("looped entries", "for (const e of [S].entries()) send(e[1]);"),
        ("entries of entries", "send(Object.fromEntries(new Map([['k', S]]).entries()).k);"),
        ("iterated bytes", "send([...new Uint8Array(Buffer.from(S)).values()].join());"),
        ("matched", "send(S.match(/.*/)[0]);"),
        ("position of a match", "send(String(S.search(/a/)));"),
        ("bytes written", "const t = Buffer.alloc(64); t.write(S); send(t.toString('latin1'));"),
        ("buffer filled with text", "const t = Buffer.alloc(64); t.fill(S); send(t.toString('latin1'));"),
        ("buffer filled with bytes", "const t = Buffer.alloc(64); t.fill(Buffer.from(S)); send(t.toString('latin1'));"),
        ("bytes filled", "const t = new Uint8Array(4); t.fill(S.charCodeAt(0)); send(t.join());"),
        ("buffer made of bytes", "send(Buffer.alloc(64, Buffer.from(S)).toString('latin1'));"),
        ("bytes copied", "const t = Buffer.alloc(64); Buffer.from(S).copy(t); send(t.toString('latin1'));"),
        ("bytes set", "const t = new Uint8Array(64); t.set(Buffer.from(S)); send(t.join());"),
        ("bytes listed", "send(Buffer.of(...Buffer.from(S)).toString());"),
        ("bytes behind elements", "send(Buffer.copyBytesFrom(new Uint16Array(Buffer.from(S))).toString('utf16le'));"),
        ("query", "const p = new URLSearchParams(); p.append('k', S); send('' + p);"),
        ("size of a query", "send(String(new URLSearchParams(S.replace(/a/g, '&x')).size));"),
        ("address", "const u = new URL('http://a/'); u.searchParams.set('k', S); send('' + u);"),
        ("event", "let got; const e = new (require('events'))(); e.on('x', (s) => { got = s; }); e.emit('x', S); send(got);"),
        ("clone", "send(structuredClone({ k: S }).k);"),
        ("date", "send(new Date(S.charCodeAt(0)).toISOString());"),
        ("generator", "function* g() { yield S; } send(g().next().value);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("getter among several definitions", "const o = {}; Object.defineProperties(o, { z: { get: [() => 0, () => emit(i)][b] } }); o.z;"),
        ("getter of a new object", "const o = Object.create({}, { z: { get: [() => 0, () => emit(i)][b] } }); o.z;"),
        ("descriptor from a getter", "const o = Object.defineProperties({}, { get z() { return { get: [() => 0, () => emit(i)][b] }; } }); o.z;"),
        ("prototype of a function", "function C() {} C.prototype = [{ f() {} }, { f() { emit(i); } }][b]; new C().f();"),
        ("adder of a map", "class M extends Map {} M.prototype.set = [function () { return this; }, function () { emit(i); return this; }][b]; new M([[1, 1]]);"),
        ("adder of a set", "class M extends Set {} M.prototype.add = [function () { return this; }, function () { emit(i); return this; }][b]; new M([1]);"),
        ("species of a promise", "const p = Promise.resolve(1); p.constructor = { [Symbol.species]: [function (f) { f(() => 0, () => 0); }, function (f) { emit(i); f(() => 0, () => 0); }][b] }; p.then(() => 1);"),
        ("species for finally", "const p = Promise.resolve(1); p.constructor = { [Symbol.species]: [function (f) { f(() => 0, () => 0); }, function (f) { emit(i); f(() => 0, () => 0); }][b] }; p.finally(() => 1);"),
        ("length of an array-like", "const o = { length: b, 0: 5, 1: 5 }; Array.prototype.pop.call(o); if (!(0 in o)) emit(i);"),
        ("length by a definition", "const a = [5, 6]; Object.defineProperties(a, { length: { value: b } }); if (a.length) emit(i);"),
        ("option of a comparison", "const c = {}; c.numeric = b === 1; if ('10'.localeCompare('9', 'en', c) > 0) emit(i);"),
        ("buffer to transfer", "const x = new ArrayBuffer(1); const c = [0]; c[0] = [new ArrayBuffer(1), x][b]; structuredClone(1, { transfer: c }); if (x.byteLength === 0) emit(i);"),
        ("array to push to", "const a = [[], []]; a[b].push(1); if (a[1].length) emit(i);"),
        ("range to fill", "const a = [0, 0].fill(1, b); if (a[0] === 0) emit(i);"),
        ("range of a buffer to fill", "const t = Buffer.alloc(2); t.fill('x', b); if (t[0] === 0) emit(i);"),
        ("byte a buffer is filled with", "const t = Buffer.alloc(2); t.fill(b); if (t[1]) emit(i);"),
        ("fill that is refused", "try { Buffer.alloc(2).fill(['00', 'zz'][b], 'hex'); } catch { emit(i); }"),
        ("byte listed", "if (Buffer.of(b)[0]) emit(i);"),
        ("item that is refused", "try { Buffer.of([1, 1n][b]); } catch { emit(i); }"),
        ("size without a pool", "if (Buffer.allocUnsafeSlow(b).length) emit(i);"),
        ("size that is refused", "try { Buffer.allocUnsafeSlow(-b); } catch { emit(i); }"),
        ("elements left out", "if (!Buffer.copyBytesFrom(new Uint8Array(1), b).length) emit(i);"),
        ("elements looked at", "try { Buffer.copyBytesFrom(new Uint8Array(b), -1); } catch { emit(i); }"),
        ("key to delete", "const m = new Map([['x', 1], ['y', 1]]); m.delete(['x', 'y'][b]); if (!m.has('y')) emit(i);"),
        ("map to clear", "const m = [new Map([[1, 1]]), new Map([[1, 1]])]; m[b].clear(); if (!m[1].size) emit(i);"),
        ("object to freeze", "const o = [{}, {}]; Object.freeze(o[b]); if (Object.isFrozen(o[1])) emit(i);"),
        ("event to emit", "const e = new (require('events'))(); e.on('y', () => emit(i)); e.emit(['x', 'y'][b]);"),
        ("iterator to spread", "const x = [1].values(); const l = [[].values(), x][b]; [...l]; if (x.next().done) emit(i);"),
        ("iterator to pass on", "const x = [1].values(); const l = [[].values(), x][b]; Math.max(...l); if (x.next().done) emit(i);"),
        ("iterator to make entries of", "const x = [['a', 1]].values(); const l = [[].values(), x][b]; Object.fromEntries(l); if (x.next().done) emit(i);"),
        ("segments to step through", "const m = new Intl.Segmenter('en').segment('ab'); const x = [m[Symbol.iterator](), m[Symbol.iterator]()]; x[b].next(); if (x[1].next().value.segment === 'b') emit(i);"),
        ("number of matches", "if ('aa'.match([/b/g, /a/g][b])) emit(i);"),
        ("end of an iterator", "const s = new Set([1]); if (b) s.clear(); for (const x of s) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Protected data among the arguments of a call labels its own entry in a
/// rest parameter or in `arguments`. How many there are and what the others
/// hold is as public as before, so passing the list on decides nothing.
#[test]
fn a_list_of_arguments_labels_each_entry() {
    assert_still_sends(&[
        "const f = (v) => v; const w = (...a) => f(...a); w(S);",
        "const f = (v, n) => n; const w = (...a) => f(...a); if (w(S, 7) === 7)",
        "const o = { m(v) { return v; } }; const w = (...a) => o.m(...a); w(S);",
        "const f = (v) => v; function w() { return f.apply(null, arguments); } w(S);",
        "const f = (v) => v; const w = (...a) => f.apply(null, a); w(S);",
        "const f = (v) => v; const w = (...a) => Reflect.apply(f, null, a); w(S);",
        "const w = (...a) => a.length; if (w(S, 1) === 2)",
        "function w() { return arguments.length; } if (w(S, 1) === 2)",
        "const w = (...a) => a[1]; if (w(S, 7) === 7)",
        "function w() { return arguments[1]; } if (w(S, 7) === 7)",
        "const w = (...[a, b]) => b; if (w(S, 7) === 7)",
        "class C { constructor(b, c) { this.b = b; this.c = c; } } const w = (...a) => new C(...a); w(S);",
        "class C { constructor(b, c) { this.b = b; this.c = c; } } class D extends C { constructor(...a) { super(...a); } } new D(S);",
        "class C { constructor(b, c) { this.b = b; this.c = c; } } class D extends C { constructor(...a) { super(...a); } } if (new D(S, 7).c === 7)",
        "class E extends Error { constructor(m) { super(m); this.code = 7; } } if (new E(S).code === 7)",
        "class E extends Error { constructor(...a) { super(...a); this.code = 7; } } if (new E(S).code === 7)",
        "class E extends Error { constructor(m) { super(m); this.name = 'E'; } } if (new E(S).name === 'E')",
        "function* g(...a) { yield a[1]; } if ([...g(S, 7)][0] === 7)",
        "async function g(...a) { return a[1]; } g(S, 7).then(() => 0);",
        "const c = (f, ...a) => (...b) => f(...a, ...b); c((x, y) => y, S)(7);",
        "const w = (...a) => { a.push(1); a[2] = 3; return a.length; }; if (w(S) === 3)",
    ]);
    let copied = [
        ("entry", "send(((...a) => a[0])(S));"),
        ("entry of arguments", "send((function () { return arguments[0]; })(S));"),
        ("joined", "send(((...a) => a.join(''))(S));"),
        ("joined, public first", "send(((...a) => a.join(''))('', S));"),
        ("text of the list", "send(((...a) => '' + a)(S));"),
        ("JSON of the list", "send(JSON.parse(((...a) => JSON.stringify(a))(S))[0]);"),
        ("destructured", "send(((...[a]) => a)(S));"),
        ("spread again", "send(((...a) => [...a][0])(S));"),
        ("for of", "send(((...a) => { let r = ''; for (const x of a) r += x; return r; })(S));"),
        ("for of arguments", "send((function () { let r = ''; for (const x of arguments) r += x; return r; })(S));"),
        ("for in", "send(((...a) => { let r = ''; for (const k in a) r += a[k]; return r; })(S));"),
        ("mapped", "send(((...a) => a.map((v) => v)[0])(S));"),
        ("sliced", "send(((...a) => a.slice(0)[0])(S));"),
        ("sliced arguments", "send((function () { return [].slice.call(arguments)[0]; })(S));"),
        ("concat", "send(((...a) => [].concat(a)[0])(S));"),
        ("shifted", "send(((...a) => a.shift())(S));"),
        ("popped", "send(((...a) => a.pop())(S));"),
        ("reduced", "send(((...a) => a.reduce((x, y) => x + y))(S, ''));"),
        ("found", "send(((...a) => a.find(() => true))(S));"),
        ("forwarded", "send(((...a) => ((v) => v)(...a))(S));"),
        ("forwarded arguments", "send((function () { return ((v) => v).apply(null, arguments); })(S));"),
        ("kept list", "send((() => { let k; ((...a) => { k = a; })(S); return k[0]; })());"),
        ("kept arguments", "send((() => { let k; (function () { k = arguments; })(S); return k[0]; })());"),
        ("stored in an object", "send(((...a) => ({ a }))(S).a[0]);"),
        ("Object.values", "send(((...a) => Object.values(a)[0])(S));"),
        ("Object.assign", "send(((...a) => Object.assign({}, a)[0])(S));"),
        ("Array.from", "send(((...a) => Array.from(a)[0])(S));"),
        ("Array.from arguments", "send((function () { return Array.from(arguments)[0]; })(S));"),
        ("generator", "send([...(function* (...a) { yield a[0]; })(S)][0]);"),
        ("generator arguments", "send([...(function* () { yield arguments[0]; })(S)][0]);"),
        ("constructor", "send(new (class { constructor(...a) { this.v = a[0]; } })(S).v);"),
        ("constructor arguments", "send(new (function () { this.v = arguments[0]; })(S).v);"),
        ("mapped parameter", "send((function (v) { arguments[0] += ''; return v; })(S));"),
        ("mapped parameter, other way", "send((function (v) { v += ''; return arguments[0]; })(S));"),
        ("callback", "send([S].map((...a) => a[0])[0]);"),
        ("bound", "send(((...a) => a[0]).bind(null, S)());"),
        ("error message", "send((() => { class E extends Error { constructor(...a) { super(...a); } } return new E(S).message; })());"),
        ("error message, plain", "send((() => { class E extends Error { constructor(m) { super(m); } } return new E(S).message; })());"),
        ("error text", "send((() => { class E extends Error { constructor(m) { super(m); } } return String(new E(S)).slice(7); })());"),
        ("through a Proxy", "send(new Proxy((...a) => a[0], {})(S));"),
        ("Function.prototype.call", "send(((...a) => a[0]).call(null, S));"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("count of a chosen list", "const w = (...a) => { if (a.length) emit(i); }; w(...[[], [1]][b]);"),
        ("count of a chosen list, arguments", "function w() { if (arguments.length) emit(i); } w(...[[], [1]][b]);"),
        ("count of a chosen list, kept", "let k; const w = (...a) => { k = a; }; w(...[[], [1]][b]); if (k.length) emit(i);"),
        ("count of a chosen apply", "const w = (...a) => { if (a.length) emit(i); }; w.apply(null, [[], [1]][b]);"),
        ("entry decides", "const w = (...a) => { if (a[0]) emit(i); }; w(b);"),
        ("entry of arguments decides", "function w() { if (arguments[0]) emit(i); } w(b);"),
        ("entry as a length", "const w = (...a) => { a.length = a[0]; return a.length; }; if (w(b, 1)) emit(i);"),
        ("sorted", "const w = (...a) => a.sort()[0]; if (w([2, 0][b], 1) === 0) emit(i);"),
        ("found position", "const w = (...a) => a.indexOf(1); if (w(b, 5) === 0) emit(i);"),
        ("filtered", "const w = (...a) => a.filter((x) => x).length; if (w(b)) emit(i);"),
        ("function in the list", "const w = (...a) => a[0](); w([() => 0, () => emit(i)][b]);"),
        ("function in arguments", "function w() { arguments[0](); } w([() => 0, () => emit(i)][b]);"),
        ("functions called in turn", "const w = (...a) => a.forEach((f) => f()); w([() => 0, () => emit(i)][b]);"),
        ("destructured default", "const w = (...[a = emit(i)]) => 0; w([1, undefined][b]);"),
        ("deleted entry of arguments", "function w() { delete arguments[arguments[0]]; return 1 in arguments; } if (!w(b, 1)) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Taking a list apart gives every element its own label. That a pattern, a
/// loop or a spread reads an element says nothing about it; only what decides
/// where the list ends counts for the run.
#[test]
fn a_list_taken_apart_keeps_the_label_of_each_element() {
    assert_still_sends(&[
        "function* g() { yield S; yield 7; } let n = 0; for (const v of g()) n++; if (n === 2)",
        "function* g() { yield S; yield 7; } let w; for (const v of g()) w = v; if (w === 7)",
        "function* g() { yield S; yield 7; } const it = g(); it.next(); if (it.next().done === false)",
        "function* g() { yield S; yield 7; } [...g()];",
        "function* g() { yield S; yield 7; } const it = g(); it.next(); if (it.next().value === 7)",
        "function* g() { yield S; yield 7; } const [a, b] = g(); if (b === 7)",
        "function* g() { yield 1; return S; } for (const v of g()) {}",
        "const o = { [Symbol.iterator]() { let n = 0; return { next() { n++; return n < 3 ? { done: false, value: n === 1 ? S : 7 } : { done: true } } }; } }; for (const v of o) {}",
        "const o = { [Symbol.iterator]() { let n = 0; return { next() { n++; return n < 3 ? { done: false, value: n === 1 ? S : 7 } : { done: true } } }; } }; [...o];",
        "if ([S, 7].map((v) => v).length === 2)",
        "if ([S, 7].map((v) => v)[1] === 7)",
        "if ([S, 7].map((v, k) => k)[1] === 1)",
        "const l = [S, 7].map((v, k) => ({ v, k })); if (l[1].v === 7)",
        "const l = [{ a: 1, s: S }, { a: 2, s: 7 }].map((r) => r.s); if (l[1] === 7)",
        "if ([S, 7].map((v) => v).slice(1).join() === '7')",
        "const l = [S, 7].map((v, k) => (k ? v : 0)); if (l[1] === 7)",
        "for (const [k, v] of [S, 7].entries()) { if (k === 1 && v === 7) break; }",
        "const [[k, v], [l, w]] = [S, 7].entries(); if (l === 1 && w === 7)",
        "const l = [...[S, 7].entries()]; if (l[1][1] === 7)",
        "const p = [['a', S], ['b', 7]]; for (const [k, v] of p) { if (k === 'b' && v === 7) break; }",
        "const p = [['a', S], ['b', 7]]; for (const [k, v] of p) { if (k === 'b') break; }",
        "const { a: [x, y], b } = { a: [S, 7], b: 8 }; if (y + b === 15)",
        "const f = ([a, b], { c }) => { if (b + c === 15) return 1; }; f([S, 7], { c: 8, d: S });",
        "let a = S, b = 7; [a, b] = [b, a]; if (a === 7)",
        "const [a, b = 2] = [S, undefined]; if (b === 2)",
        "const [a, b] = [S, 7]; if (b === 7)",
        "const [a, ...r] = [S, 7]; if (r[0] === 7)",
        "const l = [...[S, 7]]; if (l[1] === 7)",
        "const l = [...[S], ...[7]]; if (l[1] === 7)",
        "const f = (a, b) => b; if (f(...[S, 7]) === 7)",
        "class C { constructor(a, b) { this.b = b; } } if (new C(...[S, 7]).b === 7)",
        "const f = (a, b) => b; if (f.apply(null, [S, 7]) === 7)",
        "const f = (a, b) => b; if (Reflect.apply(f, null, [S, 7]) === 7)",
        "class C { constructor(a, b) { this.b = b; } } if (Reflect.construct(C, [S, 7]).b === 7)",
        "class C { constructor(a, b) { this.b = b; } } class D extends C { constructor(...l) { super(...l); } } if (new D(S, 7).b === 7)",
        "const f = (a, ...r) => r; if (f(...[S, 7, 8]).length === 2)",
        "const f = (o) => o.b; if (f(...[{ a: S, b: 7 }]) === 7)",
        "function* g() { yield S; yield 7; } const l = [...g(), 8]; if (l[1] === 7 && l[2] === 8)",
        "const o = { s: S, *[Symbol.iterator]() { yield this.s; yield 7; } }; const l = [...o]; if (l.length === 2 && l[1] === 7)",
        "const o = { s: S, *[Symbol.iterator]() { yield 7; } }; const [a] = o; if (a === 7)",
        "class L { constructor() { this.l = [S, 7]; } *[Symbol.iterator]() { yield* this.l; } } let n = 0; for (const v of new L()) n++; if (n === 2)",
        "const l = [S, 7]; function* g() { yield* l; } const [a, b] = g(); if (b === 7)",
        "const l = [S, 7]; function* g() { yield* l; } const r = g(); r.next(); if (r.next().value === 7)",
        "function* g() { yield* [S, 7].entries(); } let n = 0; for (const [k, v] of g()) n += k; if (n === 1)",
        "class L { constructor() { this.l = [S, 7]; } [Symbol.iterator]() { return this.l[Symbol.iterator](); } } let n = 0; for (const v of new L()) n++; if (n === 2)",
        "const o = { s: S, n: 0, next() { return { done: ++this.n > 2, value: this.n }; }, [Symbol.iterator]() { return this; } }; for (const v of o) if (v === 2) break;",
        "class L { constructor() { this.s = S; } toString() { return 'L'; } } if (`${new L()}` === 'L')",
        "class L { constructor() { this.s = S; } valueOf() { return 1; } } if (new L() + 1 === 2 && new L() < 2)",
        "const o = { s: S, [Symbol.toPrimitive]: () => 7 }; if (+o === 7 && o == 7)",
        "const l = [...[S, 7].values()]; if (l[1] === 7)",
        "const [a, b] = [S, 7].values(); if (b === 7)",
        "const o = Object.fromEntries([['a', S], ['b', 7]]); if (o.b === 7)",
        "const o = Object.fromEntries(Object.entries({ a: S, b: 7 }).map(([k, v]) => [k, v])); if (o.b === 7)",
        "const o = Object.fromEntries([['a', S], ['a', 7]]); if (o.a === 7)",
        "if (Object.keys(Object.fromEntries([['a', S], ['b', 7]])).length === 2)",
        "const g = [{ k: 'a', v: S }, { k: 'b', v: S }].reduce((a, r) => { a[r.k] = r.v; return a; }, {}); if (Object.keys(g).length === 2)",
        "const g = ['a', 'b'].reduce((a, k) => ({ ...a, [k]: S }), {}); if (Object.keys(g).length === 2)",
        "const g = ['a', 'b'].reduce((a, k) => Object.assign(a, { [k]: S }), {}); if ('b' in g)",
    ]);
    let copied = [
        ("swap", "send((() => { let a = S, b = 7; [a, b] = [b, a]; return b; })());"),
        ("destructured", "send((() => { const [a, b] = [7, S]; return b; })());"),
        ("destructured rest", "send((() => { const [a, ...r] = [7, 8, S]; return r[1]; })());"),
        ("default", "send((() => { const [a = S] = []; return a; })());"),
        ("pairs loop", "send((() => { for (const [k, v] of [['a', S]]) return v; })());"),
        ("entries loop", "send((() => { for (const [k, v] of [S].entries()) return v; })());"),
        ("entries, spread", "send([...[S].entries()][0][1]);"),
        ("entries, next", "send([S].entries().next().value[1]);"),
        ("entries of a getter", "send((() => { const l = [1]; Object.defineProperty(l, 0, { get() { return S; } }); for (const [k, v] of l.entries()) return v; })());"),
        ("Map loop", "send((() => { const m = new Map(); m.set('a', S); for (const [k, v] of m) return v; })());"),
        ("Map loop, key", "send((() => { const m = new Map([[S, 1]]); for (const [k] of m) return k; })());"),
        ("Set loop", "send((() => { for (const v of new Set([S])) return v; })());"),
        ("generator loop", "send((() => { function* g() { yield S; } for (const v of g()) return v; })());"),
        ("generator, destructured", "send((() => { function* g() { yield S; } const [a] = g(); return a; })());"),
        ("generator, spread", "send((() => { function* g() { yield S; } return [...g()][0]; })());"),
        ("generator, second of a spread", "send((() => { function* g() { yield 7; yield S; } return [...g()][1]; })());"),
        ("generator, spread after others", "send((() => { function* g() { yield 7; yield S; } return [1, 2, ...g(), 3][3]; })());"),
        ("own iterator, spread", "send((() => { const o = { s: S, *[Symbol.iterator]() { yield this.s; } }; return [...o][0]; })());"),
        ("own iterator, loop", "send((() => { const o = { s: S, *[Symbol.iterator]() { yield this.s; } }; for (const v of o) return v; })());"),
        ("own iterator, destructured", "send((() => { const o = { s: S, *[Symbol.iterator]() { yield this.s; } }; const [a] = o; return a; })());"),
        ("own iterator, state", "send((() => { const o = { s: S, next() { return { done: false, value: this.s }; }, [Symbol.iterator]() { return this; } }; for (const v of o) return v; })());"),
        ("own iterator, that of a list", "send((() => { const o = { l: [S], [Symbol.iterator]() { return this.l[Symbol.iterator](); } }; for (const v of o) return v; })());"),
        ("own conversion", "send(`${{ s: S, toString() { return this.s; } }}`);"),
        ("own conversion, value", "send({ s: S, valueOf() { return this.s; } } + '');"),
        ("own conversion, primitive", "send({ s: S, [Symbol.toPrimitive]() { return this.s; } } + '');"),
        ("own conversion, in a list", "send([{ s: S, toString() { return this.s; } }] + '');"),
        ("own iterator, getter of a step", "send((() => { let n = 0; const it = { next() { n++; return n < 2 ? { done: false, get value() { return S; } } : { done: true }; } }; return [...{ [Symbol.iterator]: () => it }][0]; })());"),
        ("values, spread", "send([...[7, S].values()][1]);"),
        ("Map, spread", "send((() => { const m = new Map(); m.set('a', S); return [...m][0][1]; })());"),
        ("Map values, spread", "send((() => { const m = new Map(); m.set('a', S); return [...m.values()][0]; })());"),
        ("Set, spread", "send([...new Set([S])][0]);"),
        ("search parameters, spread", "send((() => { const u = new URLSearchParams(); u.set('a', S); return [...u][0][1]; })());"),
        ("matches, spread", "send([...S.matchAll(/.+/g)][0][0]);"),
        ("bytes, spread", "send(String.fromCharCode(...Buffer.from(S)));"),
        ("bytes, applied", "send(((...l) => String.fromCharCode(...l)).apply(null, Buffer.from(S)));"),
        ("applied", "send(((a, b) => b).apply(null, [7, S]));"),
        ("applied, rest", "send(((a, ...r) => r[0]).apply(null, [7, S]));"),
        ("applied, array-like", "send(((a, b) => b).apply(null, { length: 2, 0: 7, 1: S }));"),
        ("applied, getter", "send(((a) => a).apply(null, { length: 1, get 0() { return S; } }));"),
        ("applied, arguments", "send((() => { function f() { return arguments[1]; } return f.apply(null, [7, S]); })());"),
        ("applied, Proxy", "send(((a) => a).apply(null, new Proxy([S], {})));"),
        ("Reflect.apply", "send(Reflect.apply((a, b) => b, null, [7, S]));"),
        ("Reflect.construct", "send((() => { class C { constructor(a, b) { this.b = b; } } return Reflect.construct(C, [7, S]).b; })());"),
        ("super", "send((() => { class C { constructor(a, b) { this.b = b; } } class D extends C { constructor(...l) { super(...l); } } return new D(7, S).b; })());"),
        ("entry value", "send(Object.fromEntries([['a', 7], ['b', S]]).b);"),
        ("entry key", "send(Object.keys(Object.fromEntries([[S, 7]]))[0]);"),
        ("entry value, getter", "send(Object.fromEntries([{ 0: 'a', get 1() { return S; } }]).a);"),
        ("entry of a protected list", "send((() => { const o = Object.fromEntries(JSON.parse(JSON.stringify([['a', S]]))); return o.a; })());"),
        ("entries of a generator", "send((() => { function* g() { yield ['a', S]; } return Object.fromEntries(g()).a; })());"),
        ("entry of the same key", "send(Object.fromEntries([['a', 7], ['a', S]]).a);"),
        ("grouped", "send([{ k: 'a', v: S }, { k: 'b', v: 7 }].reduce((a, r) => { a[r.k] = r.v; return a; }, {}).a);"),
        ("grouped twice", "send([{ v: S }, { v: 7 }].reduce((a, r) => { a.push(r.v); return a; }, []).join());"),
        ("generator, next", "send((() => { function* g() { yield S; } return g().next().value; })());"),
        ("generator, values of the result", "send((() => { function* g() { yield S; } return Object.values(g().next())[0]; })());"),
        ("generator, JSON of the result", "send((() => { function* g() { yield S; } return JSON.stringify(g().next()); })());"),
        ("generator, returned", "send((() => { function* g() { return S; } return g().next().value; })());"),
        ("generator, return()", "send((() => { function* g() { yield 1; } const it = g(); it.next(); return it.return(S).value; })());"),
        ("generator, sent in", "send((() => { function* g() { const v = yield 1; yield v; } const it = g(); it.next(); return it.next(S).value; })());"),
        ("generator, yield*", "send((() => { function* g() { yield* [S]; } for (const v of g()) return v; })());"),
        ("generator, value of yield*", "send((() => { function* h() { return S; } function* g() { yield yield* h(); } return g().next().value; })());"),
        ("generator, thrown", "send((() => { function* g() { throw S; } try { g().next(); } catch (e) { return e; } })());"),
        ("generator, helper", "send((() => { function* g() { yield S; } return g().map((v) => v).next().value; })());"),
        ("map", "send([7, S].map((v) => v)[1]);"),
        ("map, first", "send([S, 7].map((v) => v)[0]);"),
        ("map, made", "send([1].map(() => S)[0]);"),
        ("map, JSON", "send(JSON.stringify([S, 7].map((v) => v)));"),
        ("map, then join", "send([7, S].map((v) => v).join());"),
        ("map, twice", "send([S, 7].map((v) => v).map((v) => v)[0]);"),
        ("map, closure", "send((() => { let k; [S].map((v) => { k = v; return 1; }); return k; })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("array-like loop", "for (const v of [].values.call({ get length() { return b; }, 0: 5 })) emit(i);"),
        ("array-like loop, stored length", "for (const v of [].values.call({ length: b, 0: 5 })) emit(i);"),
        ("array-like loop, keys", "for (const v of [].keys.call({ length: b, 0: 5 })) emit(i);"),
        ("array-like, destructured", "const [a] = [].values.call({ get length() { return b; }, 0: 5 }); if (a === 5) emit(i);"),
        ("array-like, destructured default", "const [a = (emit(i), 1)] = [].values.call({ length: 1 - b, 0: 5 });"),
        ("array-like, stored, default", "let n = 0; const [a = (n = 1)] = [].values.call({ length: 1 - b, 0: 5 }); if (n) emit(i);"),
        ("array-like, elided, closed", "let n = 0; const it = [].values.call({ length: 1 + b, 0: 5, 1: 5 }); const [, ] = it; if (!it.next().done) emit(i);"),
        ("array-like, rest", "const [...r] = [].values.call({ length: b, 0: 5 }); if (r.length) emit(i);"),
        ("array-like, spread", "if ([...[].values.call({ length: b, 0: 5 })].length) emit(i);"),
        ("array-like, Array.from", "if (Array.from([].values.call({ length: b, 0: 5 })).length) emit(i);"),
        ("destructured count", "const l = [1]; if (b) l.push(2); const [x, y = (emit(i), 3)] = l;"),
        ("destructured default", "const [x = (emit(i), 3)] = [[1], [undefined]][b];"),
        ("destructured default, value", "let n = 0; const [x = (n = 1)] = [b ? undefined : 1]; if (n) emit(i);"),
        ("own done", "let n = 0; const o = { [Symbol.iterator]() { return { next() { return { done: b === 1, value: 1 }; } }; } }; const [x = (n = 1)] = o; if (n) emit(i);"),
        ("own done, getter", "let n = 0; const o = { [Symbol.iterator]() { return { next() { return { get done() { return b === 1; }, value: 1 }; } }; } }; const [x = (n = 1)] = o; if (n) emit(i);"),
        ("own done, close", "let n = 0; const o = { [Symbol.iterator]() { return { next() { return { done: b === 1, value: 1 }; }, return() { n = 1; return {}; } }; } }; const [x] = o; if (!n) emit(i);"),
        ("own result", "let n = 0; const o = { [Symbol.iterator]() { return { next() { return [{ done: false, value: 1 }, { done: true }][b]; } }; } }; const [x = (n = 1)] = o; if (n) emit(i);"),
        ("own result, loop", "let n = 0; const o = { [Symbol.iterator]() { return { next() { n++; return [{ done: n > 1, value: 1 }, { done: n > 2, value: 1 }][b]; } }; } }; let m = 0; for (const v of o) m++; if (m === 2) emit(i);"),
        ("own result, spread", "let n = 0; const o = { [Symbol.iterator]() { return { next() { n++; return [{ done: n > 1, value: 1 }, { done: n > 2, value: 1 }][b]; } }; } }; if ([...o].length === 2) emit(i);"),
        ("own value", "const o = { [Symbol.iterator]() { return { next() { return { done: false, value: b }; } }; } }; const [x] = o; if (x) emit(i);"),
        ("own next chosen", "let n = 0; const o = { [Symbol.iterator]() { return { next: [() => ({ done: false, value: 1 }), () => ({ done: true })][b] }; } }; const [x = (n = 1)] = o; if (n) emit(i);"),
        ("entries of a list", "const l = [1]; if (b) l.push(2); let n = 0; for (const [k] of l.entries()) n++; if (n === 2) emit(i);"),
        ("entries, value", "for (const [k, v] of [b].entries()) { if (v) emit(i); }"),
        ("entries, destructured", "const [[k, v]] = [b].entries(); if (v) emit(i);"),
        ("entries of an array-like", "let n = 0; for (const [k] of [].entries.call({ length: b, 0: 5 })) n++; if (n) emit(i);"),
        ("size of a buffer", "const a = new ArrayBuffer(1, { maxByteLength: 4 }); a.resize(1 + b); let n = 0; const [x, y = (n = 1)] = new Uint8Array(a); if (!n) emit(i);"),
        ("size of a buffer, loop", "const a = new ArrayBuffer(1, { maxByteLength: 4 }); a.resize(1 + b); let n = 0; for (const v of new Uint8Array(a)) n++; if (n === 2) emit(i);"),
        ("typed array made with a size", "let n = 0; const [x, y = (n = 1)] = new Uint8Array(1 + b); if (!n) emit(i);"),
        ("exposed Set", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); let n = 0; const [x, y = (n = 1)] = k; if (n) emit(i);"),
        ("exposed Set, loop", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("exposed Map", "let k; class T extends Map { get set() { k = this; return super.set; } } new T([[b, 1], [0, 1]]); let n = 0; const [x, y = (n = 1)] = k; if (n) emit(i);"),
        ("exposed Map, key", "let k; class T extends Map { get set() { k = this; return super.set; } } new T([[b, 1]]); for (const [c] of k) if (c) emit(i);"),
        ("map, values", "const l = [b].map((v) => v); if (l[0]) emit(i);"),
        ("map, chosen source", "const l = [[1], [2]][b].map((v) => v); if (l[0] === 2) emit(i);"),
        ("map, chosen function", "const l = [1].map([(v) => v, (v) => v + 1][b]); if (l[0] === 2) emit(i);"),
        ("map, callback changes the list", "const s = [1, 2]; const l = s.map((v, k) => { if (k === 0 && b) s[1] = 9; return v; }); if (l[1] === 9) emit(i);"),
        ("map, callback deletes", "const s = [1, 2]; const l = s.map((v, k) => { if (k === 0) s.length = 1 + b; return v; }); if (1 in l) emit(i);"),
        ("map, species", "const s = [1]; s.constructor = { [Symbol.species]: [Array, function () { return { x: 1 }; }][b] }; if (s.map((v) => v).x === 1) emit(i);"),
        ("yield* of a list", "function* g() { yield* [[1], [1, 2]][b]; } let n = 0; for (const v of g()) n++; if (n === 2) emit(i);"),
        ("yield* of a Set, next", "function* g() { yield* new Set([b, 0]); } const it = g(); it.next(); if (!it.next().done) emit(i);"),
        ("yield* of a text, next", "function* g() { yield* ['a', 'ab'][b]; } const it = g(); it.next(); if (!it.next().done) emit(i);"),
        ("yield* of bytes of a chosen size, next", "function* g() { yield* new Uint8Array(1 + b); } const it = g(); it.next(); if (!it.next().done) emit(i);"),
        ("yield* with a chosen getter", "const l = [[0], [0]]; Object.defineProperty(l[1], 0, { get() { emit(i); return 1; } }); function* g() { yield* l[b]; } [...g()];"),
        ("yield* own done", "function* g() { yield* { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }; } let n = 0; for (const v of g()) n++; if (n === 2) emit(i);"),
        ("yield* own result", "function* g() { yield* { [Symbol.iterator]() { let c = 0; return { next() { c++; return [{ done: c > 1, value: 1 }, { done: c > 2, value: 1 }][b]; } }; } }; } let n = 0; for (const v of g()) n++; if (n === 2) emit(i);"),
        ("generator in protected context", "function* g(v) { yield v; } const it = Reflect.apply(g, null, [b]); const r = it.next(); if (r.value) emit(i);"),
        ("Set", "let n = 0; const [x, y = (n = 1)] = new Set([b, 0]); if (n) emit(i);"),
        ("Map", "let n = 0; const [x, y = (n = 1)] = new Map([[b, 1], [0, 1]]); if (n) emit(i);"),
        ("generator", "let n = 0; function* g() { if (b) yield 1; } const [x = (n = 1)] = g(); if (!n) emit(i);"),
        ("Proxy of a list", "let n = 0; const [x, y = (n = 1)] = new Proxy([1], { get(t, k) { return k === 'length' ? 1 + b : k === '1' ? 5 : Reflect.get(t, k); } }); if (!n) emit(i);"),
        ("applied, chosen list", "((...l) => { if (l.length === 2) emit(i); }).apply(null, [[1], [1, 2]][b]);"),
        ("applied, chosen length", "((...l) => { if (l.length) emit(i); }).apply(null, { length: b, 0: 5 });"),
        ("applied, getter of the length", "((...l) => { if (l.length) emit(i); }).apply(null, { get length() { return b; }, 0: 5 });"),
        ("applied, entry", "((a) => { if (a) emit(i); }).apply(null, [b]);"),
        ("applied, chosen function", "[() => {}, () => emit(i)][b].apply(null, [1]);"),
        ("spread call, entry", "((a, c) => { if (c) emit(i); })(...[1, b]);"),
        ("spread construction, entry", "class C { constructor(a) { if (a) emit(i); } } new C(...[b]);"),
        ("spread, value of a step", "function* g() { yield b; yield 1; } const l = [...g()]; if (l[0]) emit(i);"),
        ("spread, effect of a step", "let n = 0; function* g() { yield 1; if (b) n = 1; } [...g()]; if (n) emit(i);"),
        ("spread, moved iterator", "const it = [1, 2, 3].values(); if (b) it.next(); if ([...it].length === 2) emit(i);"),
        ("spread, thrown", "function* g() { yield 1; if (b) throw 1; } try { [...g()]; } catch { emit(i); }"),
        ("spread, no result", "const o = { [Symbol.iterator]() { return { next() { return [{ done: true }, null][b]; } }; } }; try { [...o]; } catch { emit(i); }"),
        ("spread, chosen next", "let n = 0; const o = { [Symbol.iterator]() { return { next: [() => ({ done: true }), () => { n = 1; return { done: true }; }][b] }; } }; [...o]; if (n) emit(i);"),
        ("spread, chosen method", "let n = 0; const f = () => ({ next: () => ({ done: true }) }); const o = { [Symbol.iterator]: [f, () => { n = 1; return f(); }][b] }; [...o]; if (n) emit(i);"),
        ("loop, chosen next", "let n = 0; const o = { [Symbol.iterator]() { return { next: [() => ({ done: true }), () => { n = 1; return { done: true }; }][b] }; } }; for (const v of o) {} if (n) emit(i);"),
        ("loop, chosen method", "let n = 0; const f = () => ({ next: () => ({ done: true }) }); const o = { [Symbol.iterator]: [f, () => { n = 1; return f(); }][b] }; for (const v of o) {} if (n) emit(i);"),
        ("loop, chosen close", "let n = 0; const o = { next: () => ({ done: false }), return: [() => ({}), () => { n = 1; return {}; }][b], [Symbol.iterator]() { return this; } }; for (const v of o) break; if (n) emit(i);"),
        ("loop, chosen result getter", "let n = 0; const o = { next() { return Object.defineProperty({}, 'done', { get: [() => true, () => { n = 1; return true; }][b] }); }, [Symbol.iterator]() { return this; } }; for (const v of o) {} if (n) emit(i);"),
        ("destructured, chosen method", "let n = 0; const f = () => ({ next: () => ({ done: true }) }); const o = { [Symbol.iterator]: [f, () => { n = 1; return f(); }][b] }; const [x] = o; if (n) emit(i);"),
        ("destructured, chosen close", "let n = 0; const o = { next: () => ({ done: false }), return: [() => ({}), () => { n = 1; return {}; }][b], [Symbol.iterator]() { return this; } }; const [x] = o; if (n) emit(i);"),
        ("loop, inherited chosen method", "let n = 0; const f = () => ({ next: () => ({ done: true }) }); const p = {}; p[Symbol.iterator] = [f, () => { n = 1; return f(); }][b]; for (const v of Object.create(p)) {} if (n) emit(i);"),
        ("loop, chosen prototype", "let n = 0; const f = () => ({ next: () => ({ done: true }) }); const p = { [Symbol.iterator]: f }, q = { [Symbol.iterator]: () => { n = 1; return f(); } }; const o = {}; Object.setPrototypeOf(o, [p, q][b]); for (const v of o) {} if (n) emit(i);"),
        ("loop, helper of a chosen iterator", "let n = 0; for (const v of [[].values(), [1].values()][b].map(() => { n = 1; })) {} if (n) emit(i);"),
        ("loop, helper, own done", "let n = 0; const o = { __proto__: [].values().map((v) => v), next() { return { done: b === 0 || n > 0, value: 1 }; } }; for (const v of Iterator.prototype.map.call(o, () => { n = 1; })) {} if (n) emit(i);"),
        ("loop, helper, filter", "let n = 0; for (const v of [b].values().filter((v) => v).map(() => { n = 1; })) {} if (n) emit(i);"),
        ("conversion, chosen toString", "let n = 0; const o = { toString: [() => '', () => { n = 1; return ''; }][b] }; `${o}`; if (n) emit(i);"),
        ("conversion, chosen valueOf", "let n = 0; const o = { valueOf: [() => 1, () => { n = 1; return 1; }][b] }; o + 1; if (n) emit(i);"),
        ("conversion, chosen toPrimitive", "let n = 0; const o = { [Symbol.toPrimitive]: [() => 1, () => { n = 1; return 1; }][b] }; o * 1; if (n) emit(i);"),
        ("conversion, value or object", "let n = 0; const o = { valueOf: () => [1, {}][b], toString() { n = 1; return ''; } }; o + 1; if (n) emit(i);"),
        ("conversion, method or not", "let n = 0; const o = { valueOf: [() => 1, 5][b], toString() { n = 1; return ''; } }; o + 1; if (n) emit(i);"),
        ("conversion, inherited", "let n = 0; const p = { toString: [() => '', () => { n = 1; return ''; }][b] }; '' + Object.create(p); if (n) emit(i);"),
        ("conversion, chosen prototype", "let n = 0; const p = { toString: () => '' }, q = { toString() { n = 1; return ''; } }; const o = {}; Object.setPrototypeOf(o, [p, q][b]); `${o}`; if (n) emit(i);"),
        ("conversion, chosen prototype in a literal", "let n = 0; const p = { toString: () => '' }, q = { toString() { n = 1; return ''; } }; const o = { __proto__: [p, q][b] }; `${o}`; if (n) emit(i);"),
        ("conversion, in a list", "let n = 0; const o = { toString() { n = 1; return ''; } }; '' + [[1, o][b]]; if (n) emit(i);"),
        ("conversion, in a list in a list", "let n = 0; const o = { toString() { n = 1; return ''; } }; `${[[[1, o][b]]]}`; if (n) emit(i);"),
        ("conversion, borrowed join", "let n = 0; const o = { toString() { n = 1; return ''; } }; const l = { length: 1, 0: [1, o][b], join: [].join, toString: [].toString }; `${l}`; if (n) emit(i);"),
        ("conversion, borrowed join, chosen length", "let n = 0; const l = { length: b, 0: { toString() { n = 1; return ''; } }, join: [].join, toString: [].toString }; `${l}`; if (n) emit(i);"),
        ("conversion, bound function", "let n = 0; const o = {}; o.toString = ((f) => f()).bind(null, [() => '', () => { n = 1; return ''; }][b]); `${o}`; if (n) emit(i);"),
        ("conversion, getter", "let n = 0; const o = {}; Object.defineProperty(o, 'toString', { get: [() => () => '', () => { n = 1; return () => ''; }][b] }); `${o}`; if (n) emit(i);"),
        ("conversion, Proxy", "let n = 0; const o = new Proxy({}, { get: [() => undefined, () => { n = 1; }][b] }); try { `${o}`; } catch {} if (n) emit(i);"),
        ("conversion, inherited Proxy", "let n = 0; const o = Object.create(new Proxy({}, { get: [() => undefined, () => { n = 1; }][b] })); try { `${o}`; } catch {} if (n) emit(i);"),
        ("spread, chosen native next", "const l = [[1].values(), [1, 2].values()]; const o = { [Symbol.iterator]() { return { next: () => l[b].next() }; } }; if ([...o].length === 2) emit(i);"),
        ("fromEntries, key", "if ('y' in Object.fromEntries([[['x', 'y'][b], 1]])) emit(i);"),
        ("fromEntries, entry", "if (Object.fromEntries([[['a', 1], ['a', 2]][b]]).a === 2) emit(i);"),
        ("fromEntries, number", "const l = [['a', 1]]; if (b) l.push(['c', 1]); if (Object.keys(Object.fromEntries(l)).length === 2) emit(i);"),
        ("fromEntries, value", "if (Object.fromEntries([['a', b]]).a) emit(i);"),
        ("fromEntries, no entry", "try { Object.fromEntries([[['a', 1], 1][b]]); } catch { emit(i); }"),
        ("fromEntries, conversion", "let n = 0; const k = { toString() { n = 1; return 'a'; } }; Object.fromEntries([[['a', k][b], 1]]); if (n) emit(i);"),
        ("fromEntries, conversion, generator", "let n = 0; const k = { toString() { n = 1; return 'a'; } }; function* g() { yield [['a', k][b], 1]; } Object.fromEntries(g()); if (n) emit(i);"),
        ("fromEntries, getter, generator", "let n = 0; const e = { 0: 'a', get 1() { n = 1; return 1; } }; function* g() { yield [['a', 1], e][b]; } Object.fromEntries(g()); if (n) emit(i);"),
        ("fromEntries, closed", "let n = 0; const o = { [Symbol.iterator]() { let c = 0; return { next: () => ({ done: c++ > 0, value: [['a', 1], 1][b] }), return() { n = 1; return {}; } }; } }; try { Object.fromEntries(o); } catch {} if (n) emit(i);"),
        ("fromEntries, same key", "const o = Object.fromEntries([['a', 5], [['a', 'c'][b], 6]]); if (o.a === 5) emit(i);"),
        ("reduce, read by an earlier call", "const o = { n: b }; const r = [1, 2].reduce((a, v) => { a.push(o.n); return a; }, []); if (r[1]) emit(i);"),
        ("Array.from, value", "if (Array.from([b])[0]) emit(i);"),
        ("Array.from, mapped", "if (Array.from([b], (v) => v + 1)[0] === 2) emit(i);"),
        ("Array.from, getter changes the list", "const s = [1, 2]; Object.defineProperty(s, 0, { get() { if (b) s.length = 1; return 1; } }); if (Array.from(s).length === 1) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// An Array method that moves or copies elements takes their labels along. It
/// decides nothing from an element, unless it has to know whether it is a list.
#[test]
fn a_moved_element_keeps_its_own_label() {
    assert_still_sends(&[
        "const l = [7, S]; if (l.shift() === 7)",
        "const l = [S, 7]; l.shift(); if (l[0] === 7)",
        "const l = [S, 7]; l.shift();",
        "const l = [S]; l.unshift(7); if (l[0] === 7)",
        "const l = [S]; if (l.unshift(7) === 2)",
        "const l = [S, 7]; l.reverse(); if (l[0] === 7)",
        "const l = [S, 7].reverse(); if (l[0] === 7)",
        "const l = [S, 7, 8]; l.splice(1, 1); if (l[1] === 8)",
        "const l = [S, 7, 8]; if (l.splice(1, 1)[0] === 7)",
        "const l = [S, 7]; l.splice(0, 0, 1); if (l[0] === 1)",
        "const l = [S, 7, 8]; l.copyWithin(1, 2); if (l[1] === 8)",
        "const l = [S, 7]; l.fill(8, 0, 1); if (l[0] === 8)",
        "const l = [S].concat([7]); if (l[1] === 7)",
        "const l = [S].concat(7); if (l[1] === 7)",
        "const l = [S, 7].slice(1); if (l[0] === 7)",
        "const l = [[S], [7]].flat(); if (l[1] === 7)",
        "const l = [S, 7].flatMap((v) => [v]); if (l[1] === 7)",
        "const l = [S, 7].toReversed(); if (l[0] === 7)",
        "const l = [S, 7, 8].toSpliced(1, 1); if (l[1] === 8)",
        "const l = [S, 7].with(0, 1); if (l[1] === 7)",
        "const l = Array.of(S, 7); if (l[1] === 7)",
        "const l = Array.from([S, 7]); if (l[1] === 7)",
        "const l = Array.from([S, 7], (v) => v); if (l[1] === 7)",
        "const l = Array.from({ length: 2 }, (v, k) => (k ? 7 : S)); if (l[1] === 7)",
        "const l = [S, 7].reduce((a, v) => { a.push(v); return a; }, []); if (l[1] === 7)",
        "if ([S, 7].reduce((a, v, k) => a + k, 0) === 1)",
        "const l = []; [S, 7].forEach((v) => l.push(v)); if (l[1] === 7)",
        "const q = [S, 7]; q.shift(); q.push(8); if (q.length === 2)",
        "const l = [S, , 7]; if (l[2] === 7)",
        "if (Object.values([S, 7])[1] === 7)",
        "if (JSON.stringify([S, 7].slice(1)) === '[7]')",
        "[S, 'x'].reduce((a, v) => a + v, '');",
        "const g = [{ k: 'a', v: S }, { k: 'b', v: 7 }].reduce((a, r) => { a[r.k] = r.v; return a; }, {}); if (g.b === 7)",
        "if ([S, 7].reduce((a, v) => { a.n++; a.l = v; return a; }, { n: 0 }).n === 2)",
        "const l = [7, S].reduceRight((a, v) => { a.push(v); return a; }, []); if (l[1] === 7)",
        "const l = Array.from({ length: 2, 0: S, 1: 7 }); if (l[1] === 7)",
        "if (Array.from([S, 7]).length === 2)",
        "const l = Array.from([{ a: S, n: 7 }], (r) => r.n); if (l[0] === 7)",
        "const l = Array.from({ length: 2, get 0() { return S; }, get 1() { return 7; } }); if (l[1] === 7)",
        "const l = [S, 7, 8]; const r = l.splice(0, 2); if (r[1] === 7 && l[0] === 8)",
        "const l = [S, 7]; if (l.splice(0).length === 2 && l.length === 0)",
        "const q = [7, S]; while (q.length) q.shift();",
        "const l = []; if (l.push(S) === 1)",
        "const l = []; if (l.push(S, 7) === 2 && l[1] === 7)",
        "const l = [[S, 7], [8]].flat(); if (l.length === 3)",
        "const l = [{ s: S, n: [1, 2] }, { s: S, n: [3] }].flatMap((r) => r.n); if (l.length === 3)",
        "const l = [S, 7].flatMap((v, k) => (k ? [v] : [])); if (l[0] === 7)",
        "const l = [7, 8].with(0, S); if (l[1] === 8)",
        "const l = [7, 8].toSpliced(0, 1, S); if (l[1] === 8)",
        "const l = [7, 8]; l.fill(S, 0, 1); if (l[1] === 8)",
        "if ([7].concat([S], [S, 8]).length === 4)",
        "const l = [S, 7, 8].slice().reverse().concat([9]); if (l[0] === 8 && l[3] === 9)",
    ]);
    let copied = [
        ("shift", "send([S, 7].shift());"),
        ("shift, moved", "send((() => { const l = [7, S]; l.shift(); return l[0]; })());"),
        ("shift, moved twice", "send((() => { const l = [7, 8, S]; l.shift(); l.shift(); return l[0]; })());"),
        ("unshift, moved", "send((() => { const l = [S]; l.unshift(7); return l[1]; })());"),
        ("unshift, given", "send((() => { const l = [7]; l.unshift(S); return l[0]; })());"),
        ("reverse", "send((() => { const l = [S, 7]; l.reverse(); return l[1]; })());"),
        ("splice, moved left", "send((() => { const l = [7, 8, S]; l.splice(0, 1); return l[1]; })());"),
        ("splice, moved right", "send((() => { const l = [7, S]; l.splice(0, 0, 1); return l[2]; })());"),
        ("splice, removed", "send((() => { const l = [7, S]; return l.splice(1, 1)[0]; })());"),
        ("splice, inserted", "send((() => { const l = [7, 8]; l.splice(1, 0, S); return l[1]; })());"),
        ("copyWithin", "send((() => { const l = [S, 7]; l.copyWithin(1, 0); return l[1]; })());"),
        ("fill", "send((() => { const l = [7, 8]; l.fill(S); return l[1]; })());"),
        ("concat", "send([7].concat([S])[1]);"),
        ("concat, value", "send([7].concat(S)[1]);"),
        ("concat, own", "send([S].concat([7])[0]);"),
        ("slice", "send([7, S].slice(1)[0]);"),
        ("flat", "send([[7], [S]].flat()[1]);"),
        ("flat, deep", "send([[[S]]].flat(2)[0]);"),
        ("flatMap", "send([7, S].flatMap((v) => [v])[1]);"),
        ("toReversed", "send([S, 7].toReversed()[1]);"),
        ("toSpliced", "send([7, 8, S].toSpliced(0, 1)[1]);"),
        ("with", "send([7, 8].with(1, S)[1]);"),
        ("Array.of", "send(Array.of(7, S)[1]);"),
        ("Array.from", "send(Array.from([7, S])[1]);"),
        ("Array.from, mapped", "send(Array.from([7, S], (v) => v)[1]);"),
        ("sort", "send((() => { const l = [S, 'zzzz']; l.sort(); return l.join(); })());"),
        ("with holes, shift", "send((() => { const l = [, S]; l.shift(); return l[0]; })());"),
        ("with holes, reverse", "send((() => { const l = [S, , 7]; l.reverse(); return l[2]; })());"),
        ("getter, shift", "send((() => { const l = [7, 8]; Object.defineProperty(l, 1, { get() { return S; }, configurable: true }); try { l.shift(); } catch {} return l[0]; })());"),
        ("getter, reverse", "send((() => { const o = { length: 2, 0: 7, get 1() { return S; }, set 1(v) {} }; [].reverse.call(o); return o[0]; })());"),
        ("getter, splice", "send((() => { const l = [7, 8]; Object.defineProperty(l, 1, { get() { return S; } }); return l.splice(1, 0)[0] ?? l.concat()[1]; })());"),
        ("getter, concat", "send((() => { const l = [7, 8]; Object.defineProperty(l, 1, { get() { return S; } }); return [].concat(l)[1]; })());"),
        ("array-like, shift", "send((() => { const o = { length: 2, 0: 7, 1: S }; [].shift.call(o); return o[0]; })());"),
        ("array-like, unshift", "send((() => { const o = { length: 1, 0: S }; [].unshift.call(o, 1); return o[1]; })());"),
        ("array-like, reverse", "send((() => { const o = { length: 2, 0: S, 1: 7 }; [].reverse.call(o); return o[1]; })());"),
        ("arguments, shift", "send((function () { [].shift.call(arguments); return arguments[0]; })(7, S));"),
        ("deleted, then shift", "send((() => { const l = [7, 8, S]; delete l[1]; l.shift(); return l[1]; })());"),
        ("inherited, reverse", "send((() => { const l = [, 7]; Object.setPrototypeOf(l, Object.setPrototypeOf({ 0: S }, Array.prototype)); l.reverse(); return l[1]; })());"),
        ("Proxy, shift", "send((() => { const l = new Proxy([7, S], {}); l.shift(); return l[0]; })());"),
        ("kept list", "send((() => { const l = [7, S]; const k = l; l.reverse(); return k[0]; })());"),
        ("reduce, sum", "send([S].reduce((a, v) => a + v, ''));"),
        ("reduce, one element", "send([S].reduce((a, v) => a));"),
        ("reduce to a list", "send([7, S].reduce((a, v) => { a.push(v); return a; }, [])[1]);"),
        ("reduce, initial", "send([7].reduce((a, v) => a, S));"),
        ("reduce, initial of none", "send([].reduce((a, v) => a, S));"),
        ("reduce, element", "send([7, S].reduce((a, v) => v));"),
        ("reduceRight", "send([S, 7].reduceRight((a, v) => v));"),
        ("reduce, closure", "send((() => { let k; [7, S].reduce((a, v) => { k = v; return 0; }, 0); return k; })());"),
        ("reduce, record", "send([7, S].reduce((a, v) => ({ ...a, v }), {}).v);"),
        ("reduce, thrown", "send((() => { try { [S, 7].reduce((a, v) => { throw a; }); } catch (e) { return e; } })());"),
        ("reduce, thrown record", "send((() => { try { [S, 7].reduce((a, v) => { throw { a }; }); } catch (e) { return e.a; } })());"),
        ("reduce, getter", "send((() => { const l = [7, 8]; Object.defineProperty(l, 1, { get() { return S; } }); return l.reduce((a, v) => v); })());"),
        ("reduce, list read", "send([7, S].reduce((a, v, k, l) => l[1], 0));"),
        ("reduce, array-like", "send([].reduce.call({ length: 2, 0: 7, 1: S }, (a, v) => v));"),
        ("reduce, inherited", "send([].reduce.call(Object.create([7, S]), (a, v) => v));"),
        ("Array.from, array-like", "send(Array.from({ length: 2, 0: 7, 1: S })[1]);"),
        ("Array.from, getter", "send(Array.from({ length: 1, get 0() { return S; } })[0]);"),
        ("Array.from, getter of a list", "send((() => { const l = [7]; Object.defineProperty(l, 0, { get() { return S; } }); return Array.from(l)[0]; })());"),
        ("Array.from, inherited", "send(Array.from(Object.create({ 0: S, length: 1 }))[0]);"),
        ("Array.from, own next", "send((() => { const p = Object.getPrototypeOf([][Symbol.iterator]()), next = p.next; p.next = function () { return next.call(this); }; try { return Array.from([7, S])[1]; } finally { p.next = next; } })());"),
        ("Array.from, next that adds", "send((() => { const p = Object.getPrototypeOf([][Symbol.iterator]()), next = p.next; let n = 0; p.next = () => (n++ ? { done: true } : { done: false, value: S }); try { return Array.from([7, 8])[0]; } finally { p.next = next; } })());"),
        ("Array.from, own values", "send((() => { const l = [7]; l[Symbol.iterator] = function* () { yield S; }; return Array.from(l)[0]; })());"),
        ("Array.from, own iterator", "send(Array.from({ [Symbol.iterator]() { let n = 0; return { next() { return n++ ? { done: true } : { value: S, done: false }; } }; } })[0]);"),
        ("Array.from, Set", "send(Array.from(new Set([S]))[0]);"),
        ("Array.from, Map", "send(Array.from(new Map([['a', S]]))[0][1]);"),
        ("Array.from, generator", "send(Array.from((function* () { yield S; })())[0]);"),
        ("Array.from, arguments", "send((function () { return Array.from(arguments)[1]; })(7, S));"),
        ("Array.from, text", "send(Array.from(S).join(''));"),
        ("Array.from, made", "send(Array.from({ length: 1 }, () => S)[0]);"),
        ("Array.from, this", "send(Array.from([7], function () { return this.s; }, { s: S })[0]);"),
        ("Array.from, closure", "send((() => { let k; Array.from([S], (v) => { k = v; return 0; }); return k; })());"),
        ("Array.from, thrown", "send((() => { try { Array.from([S], (v) => { throw v; }); } catch (e) { return e; } })());"),
        ("Array.from, class", "send((() => { class L extends Array {} return L.from([7, S])[1]; })());"),
        ("Array.from, constructor", "send(Array.from.call(function () { return {}; }, [7, S])[1]);"),
        ("Array.from, typed array", "send(String.fromCharCode(...Array.from(Buffer.from(S))));"),
        ("Array.from, Proxy", "send(Array.from(new Proxy([7, S], {}))[1]);"),
        ("Array.of, class", "send((() => { class L extends Array {} return L.of(7, S)[1]; })());"),
        ("Array.of, constructor", "send(Array.of.call(function () { return {}; }, 7, S)[1]);"),
        ("flat, getter", "send((() => { const l = [7]; Object.defineProperty(l, 0, { get() { return S; } }); return l.flat()[0]; })());"),
        ("flat, inner getter", "send((() => { const l = [7]; Object.defineProperty(l, 0, { get() { return S; } }); return [l].flat()[0]; })());"),
        ("flat, class", "send((() => { class L extends Array {} return L.from([7, [S]]).flat()[1]; })());"),
        ("flat, array-like", "send([].flat.call({ length: 1, 0: [S] })[0]);"),
        ("flat, Proxy", "send([new Proxy([S], {})].flat()[0]);"),
        ("flatMap, made", "send([1].flatMap(() => [S])[0]);"),
        ("flatMap, made without a list", "send([1].flatMap(() => S)[0]);"),
        ("flatMap, closure", "send((() => { let k; [S].flatMap((v) => { k = v; return []; }); return k; })());"),
        ("flatMap, this", "send([1].flatMap(function () { return this.s; }, { s: S })[0]);"),
        ("splice, class", "send((() => { class L extends Array {} return L.of(7, S).splice(1, 1)[0]; })());"),
        ("splice, both ends", "send((() => { const l = [7, S, 8, 9]; l.splice(2, 1); l.splice(0, 1, 1, 2); return l[2]; })());"),
        ("splice, then JSON", "send((() => { const l = [7, S]; return JSON.stringify(l.splice(0)); })());"),
        ("fill, record", "send((() => { const l = [7, 8]; l.fill({ s: S }); return l[1].s; })());"),
        ("unshift, many", "send((() => { const l = [7]; l.unshift(8, S); return l[1]; })());"),
        ("shift, record", "send([{ s: S }, 7].shift().s);"),
        ("with, moved", "send([7, S].with(0, 1)[1]);"),
        ("concat, class", "send((() => { class L extends Array {} return L.of(7).concat([S])[1]; })());"),
        ("concat, array-like", "send([7].concat({ length: 1, 0: S, [Symbol.isConcatSpreadable]: true })[1]);"),
        ("joined after a move", "send((() => { const l = [S, 7]; l.reverse(); return l.join(); })());"),
        ("sealed list", "send((() => { const l = Object.seal([S, 7]); l.reverse(); return l[1]; })());"),
        ("read-only element", "send((() => { const l = [7, 8, S]; Object.defineProperty(l, 2, { writable: false }); try { l.reverse(); } catch {} return l.join(); })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("shift", "const l = [b, 0]; if (l.shift()) emit(i);"),
        ("shift, length", "const l = [[1], [1, 2]][b]; l.shift(); if (l.length) emit(i);"),
        ("reverse, hole", "const l = [1, 2]; if (b) delete l[0]; l.reverse(); if (!(1 in l)) emit(i);"),
        ("splice, count", "const l = [1, 2]; l.splice(0, b); if (l.length === 1) emit(i);"),
        ("splice, start", "const l = [1, 2]; l.splice(b, 1); if (l[0] === 1) emit(i);"),
        ("copyWithin, target", "const l = [1, 2, 3]; l.copyWithin(b, 2); if (l[0] === 3) emit(i);"),
        ("fill, start", "const l = [1, 2]; l.fill(9, b); if (l[0] === 1) emit(i);"),
        ("slice, start", "if ([1, 2].slice(b).length === 1) emit(i);"),
        ("slice, value", "if ([1, 2].slice(b)[0] === 2) emit(i);"),
        ("concat, spreadable", "const a = [1]; a[Symbol.isConcatSpreadable] = !b; if (Array.isArray([].concat(a)[0])) emit(i);"),
        ("concat, kind", "if ([].concat([5, [5, 6]][b]).length === 2) emit(i);"),
        ("flat, kind", "if ([[5, [5, 6]][b]].flat().length === 2) emit(i);"),
        ("flat, depth", "if ([[[5]]].flat(b).length && Array.isArray([[[5]]].flat(1 + b)[0])) emit(i);"),
        ("with, index", "if ([1, 2].with(b, 9)[1] === 9) emit(i);"),
        ("unshift, count", "const l = []; l.unshift(...[[1], [1, 2]][b]); if (l.length === 2) emit(i);"),
        ("reverse, chosen", "const l = [1, 2], m = [3, 4]; [l, m][b].reverse(); if (m[0] === 4) emit(i);"),
        ("setter, reverse", "let n = 0; const o = { length: 2, 0: b, get 1() { return 0; }, set 1(v) { if (v) n = 1; } }; [].reverse.call(o); if (n) emit(i);"),
        ("sort, position", "const l = [b * 2, 1]; l.sort(); if (l[0] === 1) emit(i);"),
        ("reduce, sum", "if ([b].reduce((a, v) => a + v, 0)) emit(i);"),
        ("reduce, thrown", "let n = 0; try { [b, 5].reduce((a, v) => { if (a) throw 1; return 0; }); } catch { n = 1; } if (n) emit(i);"),
        ("reduce, type error", "let n = 0; try { [[1, 1n][b], 1].reduce((a, v) => a * v); } catch { n = 1; } if (n) emit(i);"),
        ("reduce, chosen value", "if ([b, 5].reduce((a, v) => (a ? 1 : 2)) === 1) emit(i);"),
        ("reduce, count", "const l = [1, 2, 3]; l.length = 2 + b; let n = 0; l.reduce(() => { n++; }, 0); if (n === 3) emit(i);"),
        ("reduce, empty", "const l = [1]; l.length = b; let n = 0; try { l.reduce((a) => a); n = 1; } catch {} if (n) emit(i);"),
        ("reduce, function", "if ([1].reduce([() => 0, () => 1][b], 0)) emit(i);"),
        ("reduce, in a callback", "let n = 0; [b].reduce((a, v) => { if (v) n = 1; }, 0); if (n) emit(i);"),
        ("reduce, chosen list", "if ([[1], [1, 2]][b].reduce((a) => a + 1, 0) === 2) emit(i);"),
        ("Array.from, length", "if (Array.from({ length: b }).length) emit(i);"),
        ("Array.from, length getter", "if (Array.from({ get length() { return b; } }).length) emit(i);"),
        ("Array.from, list length", "const l = [1, 2]; l.length = 1 + b; if (Array.from(l).length === 2) emit(i);"),
        ("Array.from, mapper count", "const l = [1, 2]; l.length = 1 + b; let n = 0; Array.from(l, () => n++); if (n === 2) emit(i);"),
        ("Array.from, chosen list", "if (Array.from([[1], [1, 2]][b]).length === 2) emit(i);"),
        ("Array.from, chosen iterator", "const l = [1]; l[Symbol.iterator] = [Array.prototype.values, Array.prototype.entries][b]; if (Array.isArray(Array.from(l)[0])) emit(i);"),
        ("Array.from, chosen method", "const l = [1, 2]; l[Symbol.iterator] = [undefined, function* () { yield 1; }][b]; if (Array.from(l).length === 1) emit(i);"),
        ("Array.from, element", "if (Array.from([b])[0]) emit(i);"),
        ("Array.from, list grows", "const l = [1]; let n = 0; const add = [() => {}, () => { if (l.length < 2) l.push(1); }][b]; Array.from(l, () => { n++; add(); }); if (n === 2) emit(i);"),
        ("Array.from, chosen mapper", "if (Array.from([1], [(v) => v, (v) => v + 1][b])[0] === 2) emit(i);"),
        ("Array.from, own next", "const p = Object.getPrototypeOf([][Symbol.iterator]()), next = p.next; let c = 0; p.next = () => (c++ < b ? { done: false, value: 1 } : { done: true }); let l; try { l = Array.from([5, 6, 7]); } finally { p.next = next; } if (l.length) emit(i);"),
        ("flat, nested kind", "if ([[[1, [1, 2]][b]]].flat(2).length === 2) emit(i);"),
        ("flat, getter", "const o = [0]; Object.defineProperty(o, 0, { get() { return [1, [1, 2]][b]; } }); if (o.flat().length === 2) emit(i);"),
        ("flat, inner length", "const l = [1, 2]; l.length = 1 + b; if ([l].flat().length === 2) emit(i);"),
        ("flat, chosen inner list", "if ([[[1], [1, 2]][b]].flat().length === 2) emit(i);"),
        ("flatMap, returned list", "if ([b].flatMap((v) => [[1], [1, 2]][v]).length === 2) emit(i);"),
        ("flatMap, returned kind", "if ([b].flatMap((v) => [1, [1, 2]][v]).length === 2) emit(i);"),
        ("flatMap, element", "if ([b].flatMap((v) => [v])[0]) emit(i);"),
        ("splice, removed", "const l = [1, b]; if (l.splice(1, 1)[0]) emit(i);"),
        ("splice, given count", "const l = []; l.splice(0, 0, ...[[1], [1, 2]][b]); if (l.length === 2) emit(i);"),
        ("splice, removed count", "if ([1, 2].splice(0, b).length) emit(i);"),
        ("splice, constructor", "const l = [1, 2, 3]; Object.defineProperty(l, 'constructor', { get() { l[1] = b; return Array; } }); l.splice(0, 1); if (l[0]) emit(i);"),
        ("push, given count", "if ([].push(...[[1], [1, 2]][b]) === 2) emit(i);"),
        ("unshift, result", "if ([].unshift(...[[1], [1, 2]][b]) === 2) emit(i);"),
        ("toSpliced, count", "if ([1, 2].toSpliced(0, b).length === 1) emit(i);"),
        ("with, out of range", "let n = 0; try { [1].with(b, 9); } catch { n = 1; } if (n) emit(i);"),
        ("fill, end", "const l = [1, 2]; l.fill(9, 0, b); if (l[0] === 9) emit(i);"),
        ("copyWithin, end", "const l = [1, 2, 3]; l.copyWithin(0, 1, 1 + b); if (l[0] === 2) emit(i);"),
        ("Array.of, constructor", "if (Array.of.call([Array, function () { return { x: 1 }; }][b], 1).x === 1) emit(i);"),
        ("deleted, then shift", "const l = [1, 2, 3]; delete l[b]; l.shift(); if (!(0 in l)) emit(i);"),
        ("reverse, element", "const l = [b, 0]; l.reverse(); if (l[1]) emit(i);"),
        ("queue", "const q = [b, 0]; q.push(q.shift()); if (q[1]) emit(i);"),
        ("queue, count", "const q = [b, 1]; while (q.length && !q.shift()); if (q.length) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// What `Promise.all` and its relatives made of their first input.
const COMBINATORS: [(&str, &str); 4] = [
    ("all", "a[0]"),
    ("allSettled", "a[0].value"),
    ("race", "a"),
    ("any", "a"),
];
/// A promise that settles after 30 turns of the job queue, and a look at `n`
/// after 14.
const SLOW: &str =
    "let slow = Promise.resolve(1); for (let t = 0; t < 30; t++) slow = slow.then((v) => v);";
const LOOK: &str = "let q = Promise.resolve(); for (let t = 0; t < 14; t++) q = q.then(() => 0); \
     q.then(() => { if (n) emit(i); });";

fn each_combinator(rows: &[(&str, &str)]) -> Vec<(String, String)> {
    COMBINATORS
        .iter()
        .flat_map(|(name, first)| {
            rows.iter().map(move |(row, body)| {
                let body = body
                    .replace("COMBINATOR", &format!("Promise.{name}"))
                    .replace("NAME", name)
                    .replace("FIRST", first);
                (format!("{name}, {row}"), body)
            })
        })
        .collect()
}

/// `check` for bodies with the names `SLOW` and `CHECK` in them.
fn check_jobs(rows: Vec<(String, String)>, single: &[(&str, &str)], per_bit: bool) {
    let rows: Vec<(String, String)> = rows
        .into_iter()
        .chain(
            single
                .iter()
                .map(|(name, body)| (name.to_string(), body.to_string())),
        )
        .map(|(name, body)| {
            let body = body.replace("SLOW;", SLOW).replace("CHECK;", LOOK);
            let body = if per_bit {
                body
            } else {
                format!("send({body});")
            };
            (name, format!("{COMMONJS} {body}"))
        })
        .collect();
    let rows: Vec<(&str, &str)> = rows
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_str()))
        .collect();
    check(&rows, per_bit);
}

/// Each input of a combinator keeps its own label. The run is marked only by
/// what decides when the result settles or how many inputs there are.
#[test]
fn a_promise_combinator_keeps_the_label_of_each_input() {
    assert_ok_arrives(&[
        "Promise.all([S, 'pub']).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "Promise.all([Promise.resolve(S), Promise.resolve('pub')]).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "Promise.all([S, 'pub']).then((a) => { if (a.length === 2) send('ok'); });",
        "Promise.all([S, 'pub']).then(() => send('ok'));",
        "Promise.all([S]); send('ok');",
        "(async () => { const [a, b] = await Promise.all([S, 'pub']); if (b === 'pub') send('ok'); })();",
        "(async () => { const [a, b] = await Promise.all([read(), 'pub']); if (b === 'pub') send('ok'); })();",
        "Promise.allSettled([S, 'pub']).then((a) => { if (a[1].value === 'pub') send('ok'); });",
        "Promise.allSettled([Promise.resolve(S)]).then((a) => { if (a[0].status === 'fulfilled') send('ok'); });",
        "Promise.race(['pub', S]).then((v) => { if (v === 'pub') send('ok'); });",
        "Promise.any(['pub', S]).then((v) => { if (v === 'pub') send('ok'); });",
        "Promise.race([S]).then(() => send('ok'));",
    ]);
    let each = [
        ("alone", "'x'); COMBINATOR([S]).then((a) => send(FIRST)"),
        (
            "promise",
            "'x'); COMBINATOR([Promise.resolve(S)]).then((a) => send(FIRST)",
        ),
        (
            "thenable",
            "'x'); COMBINATOR([{ then(r) { r(S); } }]).then((a) => send(FIRST)",
        ),
        (
            "late",
            "'x'); COMBINATOR([new Promise((r) => setTimeout(() => r(S), 5))]).then((a) => send(FIRST)",
        ),
        (
            "JSON",
            "'x'); COMBINATOR([S]).then((a) => send(JSON.stringify(a))",
        ),
        (
            "object",
            "'x'); COMBINATOR([{ s: S }]).then((a) => send(FIRST.s)",
        ),
        (
            "Set",
            "'x'); COMBINATOR(new Set([S])).then((a) => send(FIRST)",
        ),
        (
            "generator",
            "'x'); COMBINATOR((function* () { yield S; })()).then((a) => send(FIRST)",
        ),
        (
            "getter",
            "'x'); const l = [1]; Object.defineProperty(l, 0, { get() { return S; } }); COMBINATOR(l).then((a) => send(FIRST)",
        ),
        (
            "awaited",
            "'x'); (async () => { const a = await COMBINATOR([S]); send(FIRST); })(",
        ),
        (
            "twice",
            "'x'); COMBINATOR([COMBINATOR([S])]).then((a) => send(JSON.stringify(a))",
        ),
        (
            "subclass",
            "'x'); class Q extends Promise {} Q.NAME([S]).then((a) => send(FIRST)",
        ),
        (
            "own resolve",
            "'x'); class Q extends Promise { static resolve(v) { send(v); return super.resolve(v); } } Q.NAME([S]).then(() => 0",
        ),
        (
            "second input",
            "'x'); COMBINATOR(['pub', S]).then((a) => send(JSON.stringify(a) + JSON.stringify(S))",
        ),
    ];
    let single = [
        (
            "all, second",
            "'x'); Promise.all([1, S]).then((a) => send(a[1])",
        ),
        (
            "all, join",
            "'x'); Promise.all([1, S]).then((a) => send(a.join())",
        ),
        (
            "all, slice",
            "'x'); Promise.all([1, S]).then((a) => send(a.slice(1)[0])",
        ),
        (
            "allSettled, values",
            "'x'); Promise.allSettled([S]).then((a) => send(Object.values(a[0])[1])",
        ),
        (
            "allSettled, reason",
            "'x'); Promise.allSettled([Promise.reject(S)]).then((a) => send(a[0].reason)",
        ),
        (
            "all, rejected",
            "'x'); Promise.all([1, Promise.reject(S)]).catch((e) => send(e)",
        ),
        (
            "race, rejected",
            "'x'); Promise.race([Promise.reject(S)]).catch((e) => send(e)",
        ),
        (
            "any, errors",
            "'x'); Promise.any([Promise.reject(S)]).catch((e) => send(e.errors[0])",
        ),
        (
            "any, error, JSON",
            "'x'); Promise.any([Promise.reject(S)]).catch((e) => send(JSON.stringify(e.errors))",
        ),
    ];
    check_jobs(each_combinator(&each), &single, false);
    let each = [
        (
            "value",
            "COMBINATOR([b]).then((a) => { if (FIRST) emit(i); });",
        ),
        (
            "value of a promise",
            "COMBINATOR([Promise.resolve(b)]).then((a) => { if (FIRST) emit(i); });",
        ),
        (
            "value of a late promise",
            "COMBINATOR([new Promise((r) => setTimeout(() => r(b), 5))]).then((a) => { if (FIRST) emit(i); });",
        ),
        (
            "chosen promise",
            "SLOW; let n = 0; COMBINATOR([[slow, Promise.resolve(1)][b]]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "chosen promise, awaited",
            "SLOW; let n = 0; (async () => { await COMBINATOR([[slow, Promise.resolve(1)][b]]); n = 1; })(); CHECK;",
        ),
        (
            "chosen never",
            "COMBINATOR([[new Promise(() => 0), Promise.resolve(1)][b]]).then(() => emit(i));",
        ),
        (
            "chosen list",
            "SLOW; let n = 0; COMBINATOR([[slow], [Promise.resolve(1)]][b]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "chosen thenable",
            "COMBINATOR([[{ then() {} }, { then(r) { r(1); } }][b]]).then(() => emit(i));",
        ),
        (
            "chosen then method",
            "COMBINATOR([[{}, { then(r) { emit(i); r(1); } }][b]]);",
        ),
        (
            "chosen then getter",
            "let n = 0; COMBINATOR([[{}, { get then() { if (!n) emit(i); n = 1; } }][b]]);",
        ),
        (
            "stored then",
            "COMBINATOR([{ then: [undefined, (r) => { emit(i); r(1); }][b] }]);",
        ),
        (
            "own done, seen",
            "let n = 0; COMBINATOR({ [Symbol.iterator]() { let c = 0; return { next() { c++; n = c; return { done: c > 1 + b, value: 1 }; } }; } }); if (n === 3) emit(i);",
        ),
        (
            "own resolve",
            "class Q extends Promise { static resolve(v) { if (v) emit(i); return super.resolve(v); } } Q.NAME([b]);",
        ),
        (
            "replaced resolve",
            "const old = Promise.resolve; Promise.resolve = function (v) { if (v) emit(i); return old.call(this, v); }; COMBINATOR([b]); Promise.resolve = old;",
        ),
        (
            "chosen constructor",
            "class Q extends Promise { static resolve(v) { emit(i); return super.resolve(v); } } COMBINATOR.call([Promise, Q][b], [1]);",
        ),
        (
            "chosen function",
            "[() => 0, COMBINATOR][b].call(Promise, [{ then(r) { emit(i); r(1); } }]);",
        ),
        (
            "two results",
            "SLOW; const o = []; COMBINATOR([[slow, Promise.resolve(1)][b]]).then(() => o.push(1)); let m = Promise.resolve(); for (let t = 0; t < 14; t++) m = m.then(() => 0); m.then(() => o.push(2)); setTimeout(() => { if (o[0] === 1) emit(i); }, 20);",
        ),
    ];
    let single = [
        (
            "all, chosen never, second",
            "Promise.all([new Promise((r) => setTimeout(r, 9)), [new Promise(() => 0), Promise.resolve(1)][b]]).then(() => emit(i));",
        ),
        (
            "all, chosen settling",
            "let r, j; const p = new Promise((x, y) => { r = x; j = y; }); [r, j][b](1); Promise.all([p]).catch(() => emit(i));",
        ),
        (
            "all, own done",
            "Promise.all({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > b, value: new Promise(() => 0) }; } }; } }).then(() => emit(i));",
        ),
        (
            "allSettled, chosen never, second",
            "Promise.allSettled([new Promise((r) => setTimeout(r, 9)), [new Promise(() => 0), Promise.resolve(1)][b]]).then(() => emit(i));",
        ),
        (
            "allSettled, chosen settling",
            "let r, j; const p = new Promise((x, y) => { r = x; j = y; }); [r, j][b](1); Promise.allSettled([p]).then((a) => { if (a[0].status === 'rejected') emit(i); });",
        ),
        (
            "allSettled, own done",
            "Promise.allSettled({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > b, value: new Promise(() => 0) }; } }; } }).then(() => emit(i));",
        ),
        (
            "race, chosen never, second",
            "Promise.race([new Promise(() => 0), [new Promise(() => 0), Promise.resolve(1)][b]]).then(() => emit(i));",
        ),
        (
            "race, chosen settling",
            "let r, j; const p = new Promise((x, y) => { r = x; j = y; }); [r, j][b](1); Promise.race([p]).catch(() => emit(i));",
        ),
        (
            "race, own done",
            "Promise.race({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > b, value: new Promise(() => 0) }; } }; } }); if (b) emit(i);",
        ),
        (
            "any, chosen never, second",
            "Promise.any([new Promise(() => 0), [new Promise(() => 0), Promise.resolve(1)][b]]).then(() => emit(i));",
        ),
        (
            "any, chosen settling",
            "let r, j; const p = new Promise((x, y) => { r = x; j = y; }); [r, j][b](1); Promise.any([p]).catch(() => emit(i));",
        ),
        (
            "any, own done",
            "Promise.any({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > b, value: new Promise(() => 0) }; } }; } }).catch(() => emit(i));",
        ),
        (
            "all, chosen name",
            "Promise[['all', 'allSettled'][b]]([1]).then((a) => { if (a[0] !== 1) emit(i); });",
        ),
        (
            "all, length",
            "Promise.all([[1], [1, 2]][b]).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "all, length of a string",
            "Promise.all(['a', 'ab'][b]).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "all, Set",
            "Promise.all(new Set([b, 0])).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "all, own done, length",
            "Promise.all({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "all, array-like values",
            "Promise.all([].values.call({ length: 1 + b, 0: 5, 1: 5 })).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "allSettled, status",
            "Promise.allSettled([new Promise((r, j) => [r, j][b](1))]).then(([e]) => { if (e.status === 'rejected') emit(i); });",
        ),
        (
            "allSettled, has a reason",
            "Promise.allSettled([new Promise((r, j) => [r, j][b](1))]).then(([e]) => { if ('reason' in e) emit(i); });",
        ),
        (
            "any, errors",
            "Promise.any([Promise.reject(b)]).catch((e) => { if (e.errors[0]) emit(i); });",
        ),
        (
            "any, errors length",
            "Promise.any([() => [Promise.reject(1)], () => [Promise.reject(1), Promise.reject(1)]][b]()).catch((e) => { if (e.errors.length === 2) emit(i); });",
        ),
        (
            "race, winner",
            "SLOW; Promise.race([slow.then(() => 'late'), [slow.then(() => 0).then(() => 'later'), 'now'][b]]).then((v) => { if (v === 'now') emit(i); });",
        ),
        (
            "race, winner of two",
            "Promise.race([[new Promise(() => 0), 1][b], new Promise((r) => setTimeout(() => r(2), 9))]).then((v) => { if (v === 1) emit(i); });",
        ),
        (
            "any, winner of two",
            "Promise.any([[() => Promise.reject(0), () => 1][b](), new Promise((r) => setTimeout(() => r(2), 9))]).then((v) => { if (v === 1) emit(i); });",
        ),
        (
            "all, changed list",
            "const l = [1]; l[0] = b; Promise.all(l).then((a) => { if (a[0]) emit(i); });",
        ),
    ];
    check_jobs(each_combinator(&each), &single, true);
}

/// So does each element that `Array.fromAsync`, `for await`, an async
/// generator or a call of `next` hands on.
#[test]
fn an_asynchronous_iteration_keeps_the_label_of_each_element() {
    assert_ok_arrives(&[
        "Array.fromAsync([S, 'pub']).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "Array.fromAsync({ length: 2, 0: S, 1: 'pub' }).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "function* g() { yield S; yield 'pub'; } Array.fromAsync(g()).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "async function* g() { yield S; yield 'pub'; } Array.fromAsync(g()).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "Array.fromAsync([S, 'pub'], (v) => v).then((a) => { if (a[1] === 'pub') send('ok'); });",
        "Array.fromAsync([S]).then(() => send('ok'));",
        "Array.fromAsync([S]); send('ok');",
        "(async () => { for await (const v of [S, 'pub']) {} send('ok'); })();",
        "(async () => { let w; for await (const v of [S, 'pub']) w = v; if (w === 'pub') send('ok'); })();",
        "async function* g() { yield S; yield 'pub'; } (async () => { let w; for await (const v of g()) w = v; if (w === 'pub') send('ok'); })();",
        "const it = [S, 7].values(); it.next(); if (it.next().value === 7) send('ok');",
        "const it = [S, 7].entries(); if (it.next().value[0] === 0) send('ok');",
    ]);
    let copied = [
        ("next()", "[S].values().next().value"),
        ("next(), JSON", "JSON.stringify([S].values().next())"),
        ("next(), spread", "({ ...[S].values().next() }).value"),
        ("next(), entries", "[S].entries().next().value[1]"),
        ("next(), Set", "new Set([S]).values().next().value"),
        (
            "next(), Map",
            "new Map([['a', S]]).entries().next().value[1]",
        ),
        (
            "next(), string",
            "(() => { const it = S[Symbol.iterator](); let t = ''; for (let r = it.next(); !r.done; r = it.next()) t += r.value; return t; })()",
        ),
        (
            "next(), values of it",
            "Object.values([S].values().next())[0]",
        ),
        (
            "fromAsync, list",
            "'x'); Array.fromAsync([S]).then((a) => send(a[0])",
        ),
        (
            "for await, list",
            "'x'); (async () => { let t = ''; for await (const v of [S]) t += v; send(t); })(",
        ),
        (
            "fromAsync, promise",
            "'x'); Array.fromAsync([Promise.resolve(S)]).then((a) => send(a[0])",
        ),
        (
            "for await, promise",
            "'x'); (async () => { let t = ''; for await (const v of [Promise.resolve(S)]) t += v; send(t); })(",
        ),
        (
            "fromAsync, plain",
            "'x'); Array.fromAsync({ length: 1, 0: S }).then((a) => send(a[0])",
        ),
        (
            "for await, plain",
            "'x'); (async () => { let t = ''; for await (const v of [S]) t += v; send(t); })(",
        ),
        (
            "fromAsync, getter",
            "'x'); Array.fromAsync({ length: 1, get 0() { return S; } }).then((a) => send(a[0])",
        ),
        (
            "for await, getter",
            "'x'); (async () => { let t = ''; for await (const v of [S]) t += v; send(t); })(",
        ),
        (
            "fromAsync, generator",
            "'x'); Array.fromAsync((function* () { yield S; })()).then((a) => send(a[0])",
        ),
        (
            "for await, generator",
            "'x'); (async () => { let t = ''; for await (const v of (function* () { yield S; })()) t += v; send(t); })(",
        ),
        (
            "fromAsync, async generator",
            "'x'); Array.fromAsync((async function* () { yield S; })()).then((a) => send(a[0])",
        ),
        (
            "for await, async generator",
            "'x'); (async () => { let t = ''; for await (const v of (async function* () { yield S; })()) t += v; send(t); })(",
        ),
        (
            "fromAsync, Set",
            "'x'); Array.fromAsync(new Set([S])).then((a) => send(a[0])",
        ),
        (
            "for await, Set",
            "'x'); (async () => { let t = ''; for await (const v of new Set([S])) t += v; send(t); })(",
        ),
        (
            "fromAsync, own iterator",
            "'x'); Array.fromAsync({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1, value: S }; } }; } }).then((a) => send(a[0])",
        ),
        (
            "for await, own iterator",
            "'x'); (async () => { let t = ''; for await (const v of { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1, value: S }; } }; } }) t += v; send(t); })(",
        ),
        (
            "fromAsync, own async iterator",
            "'x'); Array.fromAsync({ [Symbol.asyncIterator]() { let c = 0; return { async next() { c++; return { done: c > 1, value: S }; } }; } }).then((a) => send(a[0])",
        ),
        (
            "for await, own async iterator",
            "'x'); (async () => { let t = ''; for await (const v of { [Symbol.asyncIterator]() { let c = 0; return { async next() { c++; return { done: c > 1, value: S }; } }; } }) t += v; send(t); })(",
        ),
        (
            "fromAsync, bytes",
            "'x'); Array.fromAsync(new Uint8Array([...S].map((c) => c.charCodeAt(0)))).then((a) => send(String.fromCharCode(...a))",
        ),
        (
            "for await, bytes",
            "'x'); (async () => { let t = ''; for await (const v of new Uint8Array([...S].map((c) => c.charCodeAt(0)))) t += String.fromCharCode(v); send(t); })(",
        ),
        (
            "fromAsync, mapped",
            "'x'); Array.fromAsync([S], (v) => v).then((a) => send(a[0])",
        ),
        (
            "fromAsync, mapped, async",
            "'x'); Array.fromAsync([S], async (v) => v).then((a) => send(a[0])",
        ),
        (
            "fromAsync, mapped, seen",
            "'x'); Array.fromAsync([S], (v) => { send(v); }).then(() => 0",
        ),
        (
            "fromAsync, mapped, made",
            "'x'); Array.fromAsync([1], () => S).then((a) => send(a[0])",
        ),
        (
            "fromAsync, this",
            "'x'); Array.fromAsync([1], function () { return this.s; }, { s: S }).then((a) => send(a[0])",
        ),
        (
            "fromAsync, constructor",
            "'x'); class L extends Array {} L.fromAsync([S]).then((a) => send(a[0])",
        ),
        (
            "fromAsync, plain constructor",
            "'x'); function C() {} Array.fromAsync.call(C, [S]).then((a) => send(a[0])",
        ),
        (
            "fromAsync, rejected",
            "'x'); Array.fromAsync([Promise.reject(S)]).catch((e) => send(e)",
        ),
        (
            "fromAsync, mapper throws",
            "'x'); Array.fromAsync([S], (v) => { throw v; }).catch((e) => send(e)",
        ),
        (
            "async generator, next",
            "'x'); (async function* () { yield S; })().next().then((r) => send(r.value)",
        ),
        (
            "async generator, next, JSON",
            "'x'); (async function* () { yield S; })().next().then((r) => send(JSON.stringify(r))",
        ),
        (
            "async generator, promise",
            "'x'); (async function* () { yield Promise.resolve(S); })().next().then((r) => send(r.value)",
        ),
        (
            "async generator, returned",
            "'x'); (async function* () { return S; })().next().then((r) => send(r.value)",
        ),
        (
            "async generator, return()",
            "'x'); (async function* () { yield 1; })().return(S).then((r) => send(r.value)",
        ),
        (
            "async generator, thrown",
            "'x'); (async function* () { throw S; })().next().catch((e) => send(e)",
        ),
        (
            "async generator, sent in",
            "'x'); const g = (async function* () { yield yield 1; })(); g.next(); g.next(S).then((r) => send(r.value)",
        ),
        (
            "async generator, yield*",
            "'x'); (async function* () { yield* [S]; })().next().then((r) => send(r.value)",
        ),
        (
            "async generator, yield* async",
            "'x'); (async function* () { yield* (async function* () { yield S; })(); })().next().then((r) => send(r.value)",
        ),
        (
            "async generator, awaited",
            "'x'); (async function* () { const v = await S; yield v; })().next().then((r) => send(r.value)",
        ),
        (
            "for await, break",
            "'x'); (async () => { let t; for await (const v of [S, 1]) { t = v; break; } send(t); })(",
        ),
        (
            "for await, pattern",
            "'x'); (async () => { let t; for await (const { s } of [{ s: S }]) t = s; send(t); })(",
        ),
        (
            "for await, thrown",
            "'x'); (async () => { try { for await (const v of [Promise.reject(S)]) {} } catch (e) { send(e); } })(",
        ),
    ];
    check_jobs(Vec::new(), &copied, false);
    let steered = [
        ("next(), value", "if ([b].values().next().value) emit(i);"),
        (
            "next(), done",
            "if ([[], [1]][b].values().next().done) emit(i);",
        ),
        (
            "next(), done of an array-like",
            "if (![].values.call({ length: b, 0: 5 }).next().done) emit(i);",
        ),
        (
            "next(), chosen iterator",
            "const l = [1, 2].values(), m = [1, 2].values(); [l, m][b].next(); if (l.next().value === 1) emit(i);",
        ),
        (
            "next(), done of a Set",
            "const it = new Set([b, 0]).values(); it.next(); if (!it.next().done) emit(i);",
        ),
        (
            "next(), exposed Set",
            "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); const it = k.values(); it.next(); if (!it.next().done) emit(i);",
        ),
        (
            "next(), list cut by a chosen length",
            "const l = [1, 2]; l.length = 1 + b; const it = l.values(); it.next(); if (!it.next().done) emit(i);",
        ),
        (
            "fromAsync, value",
            "Array.fromAsync([b]).then((a) => { if (a[0]) emit(i); });",
        ),
        (
            "fromAsync, value of a promise",
            "Array.fromAsync([Promise.resolve(b)]).then((a) => { if (a[0]) emit(i); });",
        ),
        (
            "fromAsync, value, generator",
            "Array.fromAsync((function* () { yield b; })()).then((a) => { if (a[0]) emit(i); });",
        ),
        (
            "fromAsync, value, async generator",
            "Array.fromAsync((async function* () { yield b; })()).then((a) => { if (a[0]) emit(i); });",
        ),
        (
            "fromAsync, chosen list",
            "Array.fromAsync([[1], [1, 2]][b]).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, own done",
            "Array.fromAsync({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, own done, getter",
            "Array.fromAsync({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { get done() { return c > 1 + b; }, value: 1 }; } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, own result",
            "Array.fromAsync({ [Symbol.iterator]() { let c = 0; return { next() { c++; return [{ done: c > 1, value: 1 }, { done: c > 2, value: 1 }][b]; } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, own async done",
            "Array.fromAsync({ [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return Promise.resolve({ done: c > 1 + b, value: 1 }); } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, own async result",
            "Array.fromAsync({ [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return [Promise.resolve({ done: c > 1, value: 1 }), Promise.resolve({ done: c > 2, value: 1 })][b]; } }; } }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, generator, branch",
            "Array.fromAsync((async function* () { yield 1; if (b) yield 2; })()).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, generator, yield* chosen",
            "Array.fromAsync((async function* () { yield* [[1], [1, 2]][b]; })()).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, generator, yield* own done",
            "Array.fromAsync((async function* () { yield* { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }; })()).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, generator, yield* own result",
            "Array.fromAsync((async function* () { yield* { [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return Promise.resolve([{ done: c > 1, value: 1 }, { done: c > 2, value: 1 }][b]); } }; } }; })()).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, Set",
            "Array.fromAsync(new Set([b, 0])).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, array-like values",
            "Array.fromAsync([].values.call({ length: 1 + b, 0: 5, 1: 5 })).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, chosen promise",
            "SLOW; let n = 0; Array.fromAsync([[slow, Promise.resolve(1)][b]]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen promise, generator",
            "SLOW; let n = 0; Array.fromAsync((function* () { yield [slow, Promise.resolve(1)][b]; })()).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen promise, async generator",
            "SLOW; let n = 0; Array.fromAsync((async function* () { yield [slow, Promise.resolve(1)][b]; })()).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen promise, returned",
            "SLOW; let n = 0; Array.fromAsync((async function* () { return [slow, Promise.resolve(1)][b]; })()).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen promise, last value",
            "SLOW; let n = 0; Array.fromAsync({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: true, value: [slow, Promise.resolve(1)][b] }; } }; } }).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen step",
            "SLOW; let n = 0; Array.fromAsync({ [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return [slow, Promise.resolve(1)][b].then(() => ({ done: true })); } }; } }).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen thenable",
            "SLOW; let n = 0; Array.fromAsync([[{ then(r) { slow.then(r); } }, { then(r) { r(1); } }][b]]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen rejection",
            "Array.fromAsync([new Promise((r, j) => [r, j][b](1))]).catch(() => emit(i));",
        ),
        (
            "fromAsync, close",
            "Promise.resolve({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: false, value: [1, Promise.reject(1)][b] }; }, return() { emit(i); return {}; } }; } }).then((o) => 0); if (b) emit(i);",
        ),
        (
            "for await, value",
            "(async () => { for await (const v of [b]) if (v) emit(i); })();",
        ),
        (
            "for await, value of a promise",
            "(async () => { for await (const v of [Promise.resolve(b)]) if (v) emit(i); })();",
        ),
        (
            "for await, value, generator",
            "(async () => { for await (const v of (function* () { yield b; })()) if (v) emit(i); })();",
        ),
        (
            "for await, value, async generator",
            "(async () => { for await (const v of (async function* () { yield b; })()) if (v) emit(i); })();",
        ),
        (
            "for await, chosen list",
            "let m = 0; (async () => { for await (const v of [[1], [1, 2]][b]) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, own done",
            "let m = 0; (async () => { for await (const v of { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, own done, getter",
            "let m = 0; (async () => { for await (const v of { [Symbol.iterator]() { let c = 0; return { next() { c++; return { get done() { return c > 1 + b; }, value: 1 }; } }; } }) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, own result",
            "let m = 0; (async () => { for await (const v of { [Symbol.iterator]() { let c = 0; return { next() { c++; return [{ done: c > 1, value: 1 }, { done: c > 2, value: 1 }][b]; } }; } }) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, own async done",
            "let m = 0; (async () => { for await (const v of { [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return Promise.resolve({ done: c > 1 + b, value: 1 }); } }; } }) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, own async result",
            "let m = 0; (async () => { for await (const v of { [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return [Promise.resolve({ done: c > 1, value: 1 }), Promise.resolve({ done: c > 2, value: 1 })][b]; } }; } }) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, generator, branch",
            "let m = 0; (async () => { for await (const v of (async function* () { yield 1; if (b) yield 2; })()) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, generator, yield* chosen",
            "let m = 0; (async () => { for await (const v of (async function* () { yield* [[1], [1, 2]][b]; })()) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, generator, yield* own done",
            "let m = 0; (async () => { for await (const v of (async function* () { yield* { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: c > 1 + b, value: 1 }; } }; } }; })()) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, generator, yield* own result",
            "let m = 0; (async () => { for await (const v of (async function* () { yield* { [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return Promise.resolve([{ done: c > 1, value: 1 }, { done: c > 2, value: 1 }][b]); } }; } }; })()) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, Set",
            "let m = 0; (async () => { for await (const v of new Set([b, 0])) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, array-like values",
            "let m = 0; (async () => { for await (const v of [].values.call({ length: 1 + b, 0: 5, 1: 5 })) m++; if (m === 2) emit(i); })();",
        ),
        (
            "for await, chosen promise",
            "SLOW; let n = 0; (async () => { for await (const v of [[slow, Promise.resolve(1)][b]]) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen promise, generator",
            "SLOW; let n = 0; (async () => { for await (const v of (function* () { yield [slow, Promise.resolve(1)][b]; })()) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen promise, async generator",
            "SLOW; let n = 0; (async () => { for await (const v of (async function* () { yield [slow, Promise.resolve(1)][b]; })()) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen promise, returned",
            "SLOW; let n = 0; (async () => { for await (const v of (async function* () { return [slow, Promise.resolve(1)][b]; })()) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen promise, last value",
            "SLOW; let n = 0; (async () => { for await (const v of { [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: true, value: [slow, Promise.resolve(1)][b] }; } }; } }) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen step",
            "SLOW; let n = 0; (async () => { for await (const v of { [Symbol.asyncIterator]() { let c = 0; return { next() { c++; return [slow, Promise.resolve(1)][b].then(() => ({ done: true })); } }; } }) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen thenable",
            "SLOW; let n = 0; (async () => { for await (const v of [[{ then(r) { slow.then(r); } }, { then(r) { r(1); } }][b]]) {} n = 1; })(); CHECK;",
        ),
        (
            "for await, chosen rejection",
            "(async () => { for await (const v of [new Promise((r, j) => [r, j][b](1))]) {}  })().catch(() => emit(i));",
        ),
        (
            "for await, close",
            "Promise.resolve({ [Symbol.iterator]() { let c = 0; return { next() { c++; return { done: false, value: [1, Promise.reject(1)][b] }; }, return() { emit(i); return {}; } }; } }).then((o) => 0); if (b) emit(i);",
        ),
        (
            "fromAsync, array-like length",
            "Array.fromAsync({ length: 1 + b, 0: 5, 1: 5 }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, array-like length, when",
            "let n = 0; Array.fromAsync({ length: 1 + 30 * b, 0: 5 }).then(() => { n = 1; }); let q = Promise.resolve(); for (let t = 0; t < 14; t++) q = q.then(() => 0); q.then(() => { if (!n) emit(i); });",
        ),
        (
            "fromAsync, array-like getter length",
            "Array.fromAsync({ get length() { return 1 + b; }, 0: 5, 1: 5 }).then((a) => { if (a.length === 2) emit(i); });",
        ),
        (
            "fromAsync, chosen mapper",
            "Array.fromAsync([1], [(v) => v, (v) => v + 1][b]).then((a) => { if (a[0] === 2) emit(i); });",
        ),
        (
            "fromAsync, mapper sees",
            "Array.fromAsync([b], (v) => { if (v) emit(i); });",
        ),
        (
            "fromAsync, mapper throws",
            "Array.fromAsync([b], (v) => { if (v) throw 1; }).catch(() => emit(i));",
        ),
        (
            "fromAsync, mapper, chosen promise",
            "SLOW; let n = 0; Array.fromAsync([1], () => [slow, Promise.resolve(1)][b]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, mapper, value picks",
            "SLOW; let n = 0; Array.fromAsync([b], (v) => [slow, Promise.resolve(1)][v]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "fromAsync, chosen constructor",
            "class L extends Array { constructor(...a) { super(...a); emit(i); } } Array.fromAsync.call([Array, L][b], [1]);",
        ),
        (
            "fromAsync, chosen asyncIterator",
            "Array.fromAsync({ [Symbol.asyncIterator]: [undefined, () => { emit(i); return { next() { return { done: true }; } }; }][b], length: 0 });",
        ),
        (
            "fromAsync, this",
            "Array.fromAsync([1], function () { if (this.b) emit(i); }, { b });",
        ),
        (
            "fromAsync, bytes",
            "const a = new ArrayBuffer(1, { maxByteLength: 4 }); a.resize(1 + b); Array.fromAsync(new Uint8Array(a)).then((l) => { if (l.length === 2) emit(i); });",
        ),
        (
            "async generator, done",
            "(async function* () { if (b) yield 1; })().next().then((r) => { if (!r.done) emit(i); });",
        ),
        (
            "async generator, value",
            "(async function* () { yield b; })().next().then((r) => { if (r.value) emit(i); });",
        ),
        (
            "async generator, returned value",
            "(async function* () { return b; })().next().then((r) => { if (r.value) emit(i); });",
        ),
        (
            "async generator, sent in",
            "const g = (async function* () { const v = yield 1; if (v) emit(i); })(); g.next(); g.next(b);",
        ),
        (
            "async generator, sent in, value",
            "const g = (async function* () { const v = yield 1; yield v; })(); g.next(); g.next(b).then((r) => { if (r.value) emit(i); });",
        ),
        (
            "async generator, sent chosen promise",
            "SLOW; let n = 0; const g = (async function* () { const v = yield 1; await v; n = 1; })(); g.next(); g.next([slow, Promise.resolve(1)][b]); CHECK;",
        ),
        (
            "async generator, return() chosen",
            "SLOW; let n = 0; (async function* () { yield 1; })().return([slow, Promise.resolve(1)][b]).then(() => { n = 1; }); CHECK;",
        ),
        (
            "async generator, yields chosen promise",
            "SLOW; let n = 0; const g = (async function* () { yield [slow, Promise.resolve(1)][b]; })(); g.next().then(() => { n = 1; }); CHECK;",
        ),
        (
            "async generator, yields chosen promise, second request",
            "SLOW; let n = 0; const g = (async function* () { yield [slow, Promise.resolve(1)][b]; yield 2; })(); g.next(); g.next().then(() => { n = 1; }); CHECK;",
        ),
        (
            "async generator, yields chosen promise, in finally",
            "SLOW; let n = 0; (async () => { for await (const v of (async function* () { try { return 1; } finally { yield [slow, Promise.resolve(1)][b]; } })()) {} n = 1; })(); CHECK;",
        ),
        (
            "async generator, yield* list of chosen promise",
            "SLOW; let n = 0; const g = (async function* () { yield* [[slow, Promise.resolve(1)][b]]; })(); g.next().then(() => { n = 1; }); CHECK;",
        ),
        (
            "async generator, yield* generator, returned chosen promise",
            "SLOW; let n = 0; (async () => { for await (const v of (async function* () { yield* (function* () { return [slow, Promise.resolve(1)][b]; })(); })()) {} n = 1; })(); CHECK;",
        ),
        (
            "async generator, yield* own iterator, last value chosen",
            "SLOW; let n = 0; (async () => { for await (const v of (async function* () { yield* { [Symbol.iterator]() { return { next() { return { done: true, value: [slow, Promise.resolve(1)][b] }; } }; } }; })()) {} n = 1; })(); CHECK;",
        ),
        (
            "async generator, chosen generator",
            "const g = (async function* () { yield 1; yield 2; })(), h = (async function* () { yield 1; yield 2; })(); [g, h][b].next(); g.next().then((r) => { if (r.value === 1) emit(i); });",
        ),
        (
            "async generator, thrown",
            "(async function* () { if (b) throw 1; })().next().catch(() => emit(i));",
        ),
        (
            "async generator, throw() seen",
            "const g = (async function* () { try { yield 1; } catch (e) { if (e) emit(i); } })(); g.next(); g.throw(b);",
        ),
        (
            "for await, body",
            "(async () => { for await (const v of [b]) { if (v) emit(i); } })();",
        ),
        (
            "for await, pattern default",
            "(async () => { for await (const [v = (emit(i), 1)] of [[b ? undefined : 1]]) {} })();",
        ),
    ];
    check_jobs(Vec::new(), &steered, true);
}

/// A subclass of Set or Map holds the collection by a reference of its own
/// while the constructor of its parent fills it.
#[test]
fn a_collection_seen_while_it_is_built_does_not_tell_its_size() {
    let steered = [
        ("seen", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("seen, size", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); if (k.size === 2) emit(i);"),
        ("seen, spread", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); if ([...k].length === 2) emit(i);"),
        ("seen, Array.from", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); if (Array.from(k).length === 2) emit(i);"),
        ("seen, empty", "let k; class T extends Set { get add() { k = this; return super.add; } } new T(b ? [] : [1]); let n = 0; for (const v of k) n++; if (!n) emit(i);"),
        ("seen, length", "let k; class T extends Set { get add() { k = this; return super.add; } } const l = [1]; if (b) l.push(2); new T(l); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("seen, ends", "let k; class T extends Set { get add() { k = this; return super.add; } } new T((function* () { yield 1; if (b) yield 2; })()); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("seen, fails", "let k; class T extends Set { get add() { k = this; return super.add; } } try { new T({ [Symbol.iterator]() { let c = 0; return { next() { c++; if (c > 1 + b) throw 1; return { done: false, value: c }; } }; } }); } catch {} let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("seen, later loop", "let k; class T extends Set { get add() { k = this; return super.add; } } new T([b, 0]); const it = k.values(); it.next(); if (!it.next().done) emit(i);"),
        ("own", "let k; class T extends Set { constructor(v) { super(v); k = this; } } new T([b, 0]); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("own, empty", "let k; class T extends Set { constructor(v) { super(v); k = this; } } new T(b ? [] : [1]); let n = 0; for (const v of k) n++; if (!n) emit(i);"),
        ("overridden", "let k; class T extends Set { add(v) { k = this; return super.add(1); } } new T(b ? [] : [1]); if (!k) emit(i);"),
        ("overridden, count", "let n = 0; class T extends Set { add(v) { n++; return this; } } new T(b ? [1, 2] : [1]); if (n === 2) emit(i);"),
        ("patched prototype", "let k; const add = Set.prototype.add; Object.defineProperty(Set.prototype, 'add', { configurable: true, get() { k = this; return add; } }); new Set([b, 0]); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("replaced adder", "const add = Set.prototype.add; Set.prototype.add = [add, 0][b]; let bad = 0; try { new Set([1]); } catch { bad = 1; } Set.prototype.add = add; if (bad) emit(i);"),
        ("replaced adder, Map", "const set = Map.prototype.set; Map.prototype.set = [set, undefined][b]; let bad = 0; try { new Map([[1, 2]]); } catch { bad = 1; } Map.prototype.set = set; if (bad) emit(i);"),
        ("replaced adder, WeakSet", "const add = WeakSet.prototype.add; WeakSet.prototype.add = [add, 0][b]; let bad = 0; try { new WeakSet([{}]); } catch { bad = 1; } WeakSet.prototype.add = add; if (bad) emit(i);"),
        ("replaced adder, WeakMap", "const set = WeakMap.prototype.set; WeakMap.prototype.set = [set, 0][b]; let bad = 0; try { new WeakMap([[{}, 2]]); } catch { bad = 1; } WeakMap.prototype.set = set; if (bad) emit(i);"),
        ("replaced adder, no elements", "const add = Set.prototype.add; Set.prototype.add = [add, 0][b]; let bad = 0; try { new Set([]); } catch { bad = 1; } Set.prototype.add = add; if (bad) emit(i);"),
        ("Map seen", "let k; class T extends Map { get set() { k = this; return super.set; } } new T([[b, 1], [0, 1]]); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("cloned", "const o = structuredClone({ k: new Set([b, 0]) }); const k = o.k; let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("in an object", "const o = { k: new Set([b, 0]) }; const k = o.k; let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("union", "const k = new Set([0]).union(new Set([b])); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("delete", "const k = new Set([0, 1, 2]); if (k.delete(b * 5)) {} let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
        ("add", "const k = new Set([0]); k.add(b); let n = 0; for (const v of k) n++; if (n === 2) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The text of a new error labels its `message` and `stack`. The error itself
/// is one whatever the text is. Whether it has a message or a cause at all
/// is another matter.
#[test]
fn an_error_keeps_the_label_of_its_text() {
    assert_still_sends(&[
        "new Error(S);",
        "Error(S);",
        "new TypeError(S);",
        "const e = new Error(S); e.code = 7; if (e.code === 7)",
        "const e = Object.assign(new Error(S), { code: 7 }); if (e.code === 7)",
        "const e = new Error(S); e.name = 'X'; if (e.name === 'X')",
        "const e = new Error(`bad ${S}`); e.code = 7; if (e.code === 7)",
        "if (new RangeError(S).name === 'RangeError')",
        "if (new TypeError(S) instanceof TypeError)",
        "class E extends Error { constructor(m) { super(m); } } const e = new E(S); e.code = 7; if (e.code === 7)",
        "class E extends Error { constructor(m) { super(m); this.code = 7; } } if (new E(S).code === 7)",
        "class E extends Error { code = 7; } if (new E(S).code === 7)",
        "class E extends Error { constructor(m, o) { super(m, o); this.code = 7; } } if (new E(S).code === 7)",
        "class E extends Error { constructor(...a) { super(...a); this.code = 7; } } if (new E(S).code === 7)",
        "class E extends Error { constructor(m) { super(m); this.name = this.constructor.name; } } if (new E(S).name === 'E')",
        "function E(m) { Error.call(this, m); this.code = 7; } E.prototype = Object.create(Error.prototype); if (new E(S).code === 7)",
        "const e = Reflect.construct(Error, [S]); e.code = 7; if (e.code === 7)",
        "const l = []; l.push(new Error(S)); if (l.length === 1)",
        "try { throw new Error(S); } catch (e) { }",
        "const f = () => { const e = new Error(S); e.code = 7; throw e; }; let c; try { f(); } catch (e) { c = e.code; } if (c === 7)",
        "const f = async () => { const e = new Error(S); e.code = 7; throw e; }; f().catch((e) => { if (e.code !== 7) throw e; });",
        "class E extends Error { constructor(m) { super(m); Error.captureStackTrace(this, E); } } new E(S);",
    ]);
    let copied = [
        ("message", "send(new Error(S).message);"),
        ("message of a call", "send(Error(S).message);"),
        ("message of a TypeError", "send(new TypeError(S).message);"),
        ("stack", "send(new Error(S).stack.split('\\n')[0].slice(7));"),
        ("text", "send(String(new Error(S)).slice(7));"),
        ("template", "send(`${new Error(S)}`.slice(7));"),
        ("concatenated", "send(('' + new Error(S)).slice(7));"),
        ("toString", "send(new Error(S).toString().slice(7));"),
        ("toString.call", "send(Error.prototype.toString.call(new Error(S)).slice(7));"),
        ("destructured", "send((() => { const { message } = new Error(S); return message; })());"),
        ("own names", "send((() => { const e = new Error(S); return Object.getOwnPropertyNames(e).map((k) => e[k])[1]; })());"),
        ("descriptor", "send(Object.getOwnPropertyDescriptor(new Error(S), 'message').value);"),
        ("descriptors", "send(Object.getOwnPropertyDescriptors(new Error(S)).message.value);"),
        ("Reflect.get", "send(Reflect.get(new Error(S), 'message'));"),
        ("inherited", "send(Object.create(new Error(S)).message);"),
        ("through a Proxy", "send(new Proxy(new Error(S), {}).message);"),
        ("cause", "send(new Error('x', { cause: S }).cause);"),
        ("cause of a message", "send(new Error('x', { cause: new Error(S) }).cause.message);"),
        ("cause next to a message", "send(new Error(S, { cause: 1 }).message);"),
        ("errors", "send(new AggregateError([S]).errors[0]);"),
        ("errors, message", "send(new AggregateError([], S).message);"),
        ("subclass", "send((() => { class E extends Error { constructor(m) { super(m); } } return new E(S).message; })());"),
        ("subclass, stack", "send((() => { class E extends Error { constructor(m) { super(m); } } return new E(S).stack.split('\\n')[0].slice(7); })());"),
        ("subclass, text", "send((() => { class E extends Error { constructor(m) { super(m); } } return String(new E(S)).slice(7); })());"),
        ("subclass, spread", "send((() => { class E extends Error { constructor(...a) { super(...a); } } return new E(S).message; })());"),
        ("subclass, spread, text", "send((() => { class E extends Error { constructor(...a) { super(...a); } } return String(new E(S)).slice(7); })());"),
        ("subclass, inherited constructor", "send((() => { class E extends Error {} return new E(S).message; })());"),
        ("name in the text", "send((() => { const e = new Error(''); e.name = S; return String(e); })());"),
        ("name in the stack", "send((() => { class E extends Error {} E.prototype.name = S; return new E().stack.split('\\n')[0]; })());"),
        ("caught", "send((() => { try { throw new Error(S); } catch (e) { return e.message; } })());"),
        ("caught text", "send((() => { try { throw new Error(S); } catch (e) { return String(e).slice(7); } })());"),
        ("caught from a function", "send((() => { const f = () => { throw new Error(S); }; try { f(); } catch (e) { return e.message; } })());"),
        ("caught from a callback", "send((() => { try { [1].forEach(() => { throw new Error(S); }); } catch (e) { return e.message; } })());"),
        ("cloned", "send(structuredClone(new Error(S)).message);"),
        ("cloned stack", "send(structuredClone(new Error(S)).stack.split('\\n')[0].slice(7));"),
        ("inspected", "send(require('util').inspect(new Error(S)).split('\\n')[0].slice(7));"),
        ("formatted", "send(require('util').format('%s', new Error(S)).split('\\n')[0].slice(7));"),
        ("JSON", "send((() => { const e = new Error(S); return JSON.parse(JSON.stringify(e, ['message'])).message; })());"),
        ("converted message", "send(new Error({ toString() { return S; } }).message);"),
        ("Reflect.construct", "send(Reflect.construct(Error, [S]).message);"),
        ("bound", "send(new (Error.bind(null, S))().message);"),
        ("engine error", "send((() => { try { null[S]; } catch (e) { return e.message; } })());"),
        ("assert", "send((() => { try { require('assert')(0, S); } catch (e) { return e.message; } })());"),
        ("refused listener", "send((() => { try { new (require('events'))().on('x', new (Object.defineProperty(class {}, 'name', { value: S }))()); } catch (e) { return e.message; } })());"),
        ("refused list of buffers", "send((() => { try { Buffer.concat(new (Object.defineProperty(class {}, 'name', { value: S }))()); } catch (e) { return e.message; } })());"),
        ("refused buffer", "send((() => { try { Buffer.concat([new (Object.defineProperty(class {}, 'name', { value: S }))()]); } catch (e) { return e.message; } })());"),
        ("refused text", "send((() => { try { Buffer.byteLength(new (Object.defineProperty(class {}, 'name', { value: S }))()); } catch (e) { return e.message; } })());"),
        ("refused promise", "send((() => { try { Buffer.byteLength(Object.defineProperty(class extends Promise {}, 'name', { value: S }).resolve(1)); } catch (e) { return e.message; } })());"),
        ("kept in a Map", "send(new Map([['k', new Error(S)]]).get('k').message);"),
        ("kept in a class", "send((() => { class H { constructor() { this.e = new Error(S); } } return new H().e.message; })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("message there or not", "if (Object.hasOwn(new Error([undefined, 'x'][b]), 'message')) emit(i);"),
        ("message there or not, in", "const e = new Error([undefined, 'x'][b]); if (Object.keys(Object.getOwnPropertyDescriptors(e)).length === 2) emit(i);"),
        ("message there or not, subclass", "class E extends Error {} if (Object.hasOwn(new E([undefined, 'x'][b]), 'message')) emit(i);"),
        ("message there or not, spread", "class E extends Error { constructor(...a) { super(...a); } } if (Object.hasOwn(new E([undefined, 'x'][b]), 'message')) emit(i);"),
        ("message inherited", "Error.prototype.message = 'inherited'; if (new Error([undefined, 'x'][b]).message !== 'x') { } else emit(i);"),
        ("cause there or not", "if (Object.hasOwn(new Error('x', [{}, { cause: 1 }][b]), 'cause')) emit(i);"),
        ("cause there or not, chosen key", "if (Object.hasOwn(new Error('x', { [['a', 'cause'][b]]: 1 }), 'cause')) emit(i);"),
        ("cause there or not, undefined options", "if ('cause' in new Error('x', [undefined, { cause: 1 }][b])) emit(i);"),
        ("Symbol as a message", "let n = 0; try { new Error(['x', Symbol()][b]); } catch (e) { n = 1; } if (n) emit(i);"),
        ("converting the message", "new Error(['x', { toString() { emit(i); return ''; } }][b]);"),
        ("constructor chosen", "if (new ([Error, TypeError][b])('x') instanceof TypeError) emit(i);"),
        ("error chosen", "if ([new Error('x'), new TypeError('x')][b] instanceof TypeError) emit(i);"),
        ("stored in the chosen error", "const l = [new Error('x'), new Error('y')]; l[b].code = 1; if (l[1].code) emit(i);"),
        ("text decides", "if (new Error(b).message === '1') emit(i);"),
        ("text length decides", "if (String(new Error(['', 'x'][b])).length > 5) emit(i);"),
        ("thrown or not", "let n = 0; try { if (b) throw new Error('x'); } catch (e) { n = 1; } if (n) emit(i);"),
        ("errors count", "if (new AggregateError([[], [1]][b]).errors.length) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// A failed assertion compares, prints and quotes what it was given. Its message and
/// its stack keep the label, and what was compared decides them (bd-gz5bt).
#[test]
fn a_failed_assertion_keeps_the_label_of_what_it_compared() {
    assert_still_sends(&[
        "const o = { s: S }; require('assert').strictEqual(1, 1);",
        "const o = { s: S }; let m; try { require('assert').strictEqual(1, 2); } catch (e) { m = e.message; } if (m.includes('1 !== 2'))",
        "const o = { s: S }; let m; try { require('assert').deepStrictEqual({ a: 1 }, { a: 2 }); } catch (e) { m = e.message; } if (m.includes('+ '))",
        "const o = { s: S }; const assert = require('assert'); let m; try { assert(false); } catch (e) { m = e.message; } if (m.includes('assert(false)'))",
        "const o = { s: S }; require('assert').throws(() => { throw new Error('x'); }, /x/);",
    ]);
    let copied = [
        ("equal, message", "send((() => { const assert = require('assert'); try { assert.equal(S, 1); } catch (e) { return e.message; } })());"),
        ("strictEqual, message", "send((() => { const assert = require('assert'); try { assert.strictEqual(S, 'x'); } catch (e) { return e.message; } })());"),
        ("strictEqual, stack", "send((() => { const assert = require('assert'); try { assert.strictEqual(S, 'x'); } catch (e) { return e.stack; } })());"),
        ("strictEqual, expected, message", "send((() => { const assert = require('assert'); try { assert.strictEqual('x', S); } catch (e) { return e.message; } })());"),
        ("strictEqual, long, message", "send((() => { const assert = require('assert'); try { assert.strictEqual(S.repeat(9), S.repeat(9) + 'x'); } catch (e) { return e.message; } })());"),
        ("deepStrictEqual, message", "send((() => { const assert = require('assert'); try { assert.deepStrictEqual({a: 1, b: S}, {a: 1, b: 'x'}); } catch (e) { return e.message; } })());"),
        ("deepStrictEqual, key, message", "send((() => { const assert = require('assert'); try { assert.deepStrictEqual({[S]: 1}, {a: 1}); } catch (e) { return e.message; } })());"),
        ("deepStrictEqual, lines, message", "send((() => { const assert = require('assert'); try { assert.deepStrictEqual(['a\\nb', S], ['a\\nb', 'x']); } catch (e) { return e.message; } })());"),
        ("deepEqual, shown", "send((() => { const assert = require('assert'); try { assert.deepEqual({a: [S]}, {a: ['x']}); } catch (e) { return require('util').inspect(e); } })());"),
        ("notDeepStrictEqual, message", "send((() => { const assert = require('assert'); try { assert.notDeepStrictEqual({a: S}, {a: S}); } catch (e) { return e.message; } })());"),
        ("partial, message", "send((() => { const assert = require('assert'); try { require('assert').partialDeepStrictEqual({a: S}, {a: 'x'}); } catch (e) { return e.message; } })());"),
        ("match, message", "send((() => { const assert = require('assert'); try { assert.match(S, /^never$/); } catch (e) { return e.message; } })());"),
        ("match, own text, message", "send((() => { const assert = require('assert'); try { assert.match('x', new RegExp(S)); } catch (e) { return e.message; } })());"),
        ("own message, message", "send((() => { const assert = require('assert'); try { assert.ok(false, S); } catch (e) { return e.message; } })());"),
        ("fail, message", "send((() => { const assert = require('assert'); try { assert.fail(S); } catch (e) { return e.message; } })());"),
        ("ifError, message", "send((() => { const assert = require('assert'); try { assert.ifError(S); } catch (e) { return e.message; } })());"),
        ("ifError, error, stack", "send((() => { const assert = require('assert'); try { assert.ifError(new Error(S)); } catch (e) { return e.stack; } })());"),
        ("throws, other text, message", "send((() => { const assert = require('assert'); try { assert.throws(() => { throw new Error(S); }, /^never$/); } catch (e) { return e.message; } })());"),
        ("throws, other object, message", "send((() => { const assert = require('assert'); try { assert.throws(() => { throw new Error(S); }, {message: 'x'}); } catch (e) { return e.message; } })());"),
        ("doesNotThrow, message", "send((() => { const assert = require('assert'); try { assert.doesNotThrow(() => { throw new Error(S); }); } catch (e) { return e.message; } })());"),
        ("wrong argument, message", "send((() => { const assert = require('assert'); try { assert.throws(S); } catch (e) { return e.message; } })());"),
        ("actual", "send((() => { const assert = require('assert'); try { assert.strictEqual(S, 'x'); } catch (e) { return e.actual; } })());"),
        ("expected", "send((() => { const assert = require('assert'); try { assert.strictEqual('x', S); } catch (e) { return e.expected; } })());"),
        ("Assert class", "send((() => { const {Assert} = require('assert'); const a = new Assert(); try { a.strictEqual(S, 'x'); } catch (e) { return e.message; } })());"),
        ("AssertionError", "send(new (require('assert').AssertionError)({actual: S, expected: 'x', operator: 'strictEqual'}).message);"),
        ("AssertionError, operator", "send(new (require('assert').AssertionError)({actual: 1, expected: 2, operator: S}).message);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("equal or not", "const assert = require('assert'); try { assert.strictEqual(b, 0); emit(i); } catch (e) {}"),
        ("message that differs", "const assert = require('assert'); let m; try { assert.strictEqual(b, 7); } catch (e) { m = e.message; } if (m.includes('1 !== 7')) emit(i);"),
        ("length of the message", "const assert = require('assert'); let m; try { assert.strictEqual('x'.repeat(b), 'y'); } catch (e) { m = e.message.length; } if (m % 2) emit(i);"),
        ("lines of the difference", "const assert = require('assert'); let m; try { assert.deepStrictEqual([1, 2, 3, [1, 1000][b]], [1, 2, 3, 7]); } catch (e) { m = e.message.split('\\n').length + e.message.length; } if (m % 2) emit(i);"),
        ("number of elements", "const assert = require('assert'); let m; try { assert.deepStrictEqual(new Array(b + 1).fill(0), []); } catch (e) { m = e.message.split('\\n').length; } if (m % 2) emit(i);"),
        ("chosen value", "const assert = require('assert'); let m; try { assert.deepStrictEqual([{a: 1}, {b: 1}][b], {}); } catch (e) { m = e.message; } if (m.includes('b: 1')) emit(i);"),
        ("chosen error class", "const assert = require('assert'); let m; try { assert.throws(() => { throw new [Error, RangeError][b]('x'); }, TypeError); } catch (e) { m = e.message; } if (m.includes('RangeError')) emit(i);"),
        ("chosen expected class", "const assert = require('assert'); try { assert.throws(() => { throw new Error('x'); }, [TypeError, Error][b]); emit(i); } catch (e) {}"),
        ("thrown or not", "const assert = require('assert'); try { assert.throws(() => { if (b) throw new Error('x'); }); emit(i); } catch (e) {}"),
        ("partial or not", "const {partialDeepStrictEqual: p} = require('assert'); try { p({a: b}, {a: 1}); emit(i); } catch (e) {}"),
        ("line of the caller", "const assert = require('assert'); let m;\nconst f = [\n() => assert(false),\n() => assert(0)][b];\ntry { f(); } catch (e) { m = e.message; } if (m.includes('assert(0)')) emit(i);"),
        ("stack line of the caller", "const assert = require('assert'); let m;\nconst f = [\n() => assert(false),\n() => assert(false)][b];\ntry { f(); } catch (e) { m = e.stack.split('\\n')[4] + e.stack; } const n = /:(\\d+):\\d+\\)?/.exec(m); if (n && n[1] % 2) emit(i);"),
        ("type of the wrong argument", "const assert = require('assert'); let m; try { assert.throws([1, 'x'][b]); } catch (e) { m = e.message; } if (m.includes('string')) emit(i);"),
        ("generated or own message", "const assert = require('assert'); let g; try { assert.ok(false, [undefined, 'x'][b]); } catch (e) { g = e.generatedMessage; } if (!g) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The path of a circle that `JSON.stringify` names, an `error` event no one hears,
/// listener limits, and comparisons of keys and shared buffers (bd-ltxwg).
#[test]
fn an_error_that_names_protected_data_keeps_its_label() {
    assert_still_sends(&[
        "const o = { s: S }; const c = {}; c.a = c; let m; try { JSON.stringify(c); } catch (e) { m = e.message; } if (m.includes('closes the circle'))",
        "const v = { s: S }; let c; try { new (require('events'))().emit('error', 'plain'); } catch (e) { c = e.context; } if (c === 'plain')",
        "const o = require('util')._extend({}, { a: S, b: 1 }); if (o.b === 1)",
    ]);
    let copied = [
        ("circle, name of the property", "send((() => { const o = {}; o[S] = o; try { JSON.stringify(o); } catch (e) { return e.message; } })());"),
        ("circle, name of the class", "send((() => { const C = {[S]: class { constructor() { this.a = this; } }}[S]; try { JSON.stringify(new C()); } catch (e) { return e.message; } })());"),
        ("circle, stack", "send((() => { const o = {}; o[S] = o; try { JSON.stringify(o); } catch (e) { return e.stack; } })());"),
        ("%j of what cannot be written", "send((() => { try { return require('util').format('%j', { toJSON() { throw new Error(S); } }); } catch (e) { return e.message; } })());"),
        ("error event, e.message", "send((() => { try { new (require('events'))().emit('error', S); } catch (e) { return e.message; } })());"),
        ("error event, e.stack", "send((() => { try { new (require('events'))().emit('error', S); } catch (e) { return e.stack; } })());"),
        ("error event, inside, e.message", "send((() => { try { new (require('events'))().emit('error', {a: S}); } catch (e) { return e.message; } })());"),
        ("error event, own print, e.message", "send((() => { try { new (require('events'))().emit('error', {[Symbol.for('nodejs.util.inspect.custom')]() { return S; }}); } catch (e) { return e.message; } })());"),
        ("error event, own print fails, e.message", "send((() => { try { new (require('events'))().emit('error', {[Symbol.for('nodejs.util.inspect.custom')]() { throw new Error(S); }, toString() { return S; }}); } catch (e) { return e.message; } })());"),
        ("error event, context", "send((() => { try { new (require('events'))().emit('error', S); } catch (e) { return e.context; } })());"),
        ("_extend", "send(require('util')._extend({}, {a: S}).a);"),
        ("_extend, name", "send(Object.keys(require('util')._extend({}, {[S]: 1}))[0]);"),
        ("max listeners, refused", "send((() => { try { new (require('events'))().setMaxListeners(S); } catch (e) { return e.message; } })());"),
        ("system error, refused", "send((() => { try { require('util').getSystemErrorName(S); } catch (e) { return e.message; } })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("circle or not", "const o = {}; if (b) o.a = o; let n = 0; try { JSON.stringify(o); } catch (e) { n = 1; } if (n) emit(i);"),
        ("circle chosen by index", "const o = {}; o.a = [o, 1][b]; let n = 0; try { JSON.stringify(o); } catch (e) { n = 1; } if (n) emit(i);"),
        ("length of the circle's text", "const o = {}; o['x'.repeat(b + 1)] = o; let n = 0; try { JSON.stringify(o); } catch (e) { n = e.message.length; } if (n % 2) emit(i);"),
        ("class chosen for the circle", "class A {} class BB {} const o = new [A, BB][b](); o.a = o; let t = ''; try { JSON.stringify(o); } catch (e) { t = e.message; } if (t.includes('BB')) emit(i);"),
        ("error event, Error or not", "const v = [new Error('x'), 'x'][b]; let t; try { new (require('events'))().emit('error', v); } catch (e) { t = e.code; } if (t) emit(i);"),
        ("error event, prototype chosen", "const v = Object.create([Error.prototype, Object.prototype][b]); let t; try { new (require('events'))().emit('error', v); } catch (e) { t = e.code; } if (t) emit(i);"),
        ("max listeners refused or not", "const e = new (require('events'))(); try { e.setMaxListeners([-1, 1][b]); emit(i); } catch (x) {}"),
        ("default max listeners", "const E = require('events'); E.defaultMaxListeners = b; if (new E().getMaxListeners()) emit(i);"),
        ("types of a chosen value", "if (require('util').types.isArgumentsObject([{}, (function () { return arguments; })()][b])) emit(i);"),
        ("keys that hold it", "const crypto = require('crypto'); const k = (s) => crypto.createSecretKey(Buffer.from(String(s))); if (require('util').isDeepStrictEqual(k(b), k(1))) emit(i);"),
        ("keys that hold it, assert", "const crypto = require('crypto'); const k = (s) => crypto.createSecretKey(Buffer.from(String(s))); try { require('assert').deepStrictEqual(k(b), k(1)); emit(i); } catch (e) {}"),
        ("keys that hold it, loose", "const crypto = require('crypto'); const k = (s) => crypto.createSecretKey(Buffer.from(String(s))); try { require('assert').deepEqual({a: k(b)}, {a: k(1)}); emit(i); } catch (e) {}"),
        ("shared buffers that hold it", "const f = (n) => { const s = new SharedArrayBuffer(1); new Uint8Array(s)[0] = n; return s; }; if (require('util').isDeepStrictEqual(f(b), f(1))) emit(i);"),
        ("system error known or not", "if (require('util').getSystemErrorName(-1 - b * 9999) === 'EPERM') emit(i);"),
        ("promisify a chosen function", "const f = require('util').promisify([setTimeout, () => {}][b]); if (f === require('util').promisify(setTimeout)) emit(i);"),
        ("_extend from a chosen object", "if ('a' in require('util')._extend({}, [{}, {a: 1}][b])) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The fields of a class run whatever its constructor was given, on whatever
/// object the parent returned. Each keeps the label of its own value. What an
/// initializer reads through `this`, and which object a class stamps, keep
/// theirs (bd-1mnq4).
#[test]
fn a_class_field_labels_only_itself() {
    const CALLABLE: &str =
        "class Fn { constructor(f) { return Object.setPrototypeOf(f, new.target.prototype); } }";
    const WATCHED: &str = "class Px { constructor(h) { return new Proxy({}, h); } }";
    const CHOSEN: &str = "const p = {}, q = {}; class Q { constructor() { return [p, q][b]; } }";
    const CHOSEN_FUNCTION: &str =
        "const p = () => 0, q = () => 0; class Q { constructor() { return [p, q][b]; } }";
    let on_a_function = format!(
        "{CALLABLE} class A extends Fn {{ x = S; y = 1; }} const k = new A(() => 1); if (k.y === 1 && k() === 1)"
    );
    assert_still_sends(&[
        "class A { x = S; y = 1; } if (new A().y === 1)",
        "class A { #x = S; #y = 1; get y() { return this.#y; } } if (new A().y === 1)",
        "class A extends Promise { x = S; #p = S; y = 1; } if (new A(() => {}).y === 1)",
        "class B { constructor(m) { this.m = m; } } class E extends B { code = 1; } if (new E(S).code === 1)",
        "class B { constructor(m) { this.m = m; } } class C extends B { a = 1; } class D extends C { b = 2; } if (new D(S).b === 2)",
        &on_a_function,
    ]);
    let copied = [
        ("field", "send(new (class { x = S; })().x);".to_string()),
        ("field of a function", format!("{CALLABLE} class A extends Fn {{ x = S; }} send(new A(() => 1).x);")),
        ("private field of a function", format!("{CALLABLE} class A extends Fn {{ #x = S; get x() {{ return this.#x; }} }} send(new A(() => 1).x);")),
        ("name of a function", format!("{CALLABLE} class A extends Fn {{ name = S; }} send(new A(() => 1).name);")),
        ("listed", format!("{CALLABLE} class A extends Fn {{ x = S; }} send(JSON.stringify({{ ...new A(() => 1) }}));")),
        ("field of a promise", "class A extends Promise { x = S; } send(new A(() => {}).x);".to_string()),
        ("private field of a promise", "class A extends Promise { #x = S; get x() { return this.#x; } } send(new A(() => {}).x);".to_string()),
        ("private field of a promise, written", "class A extends Promise { #x = ''; set x(v) { this.#x = v; } get x() { return this.#x; } } const k = new A(() => {}); k.x = S; send(k.x);".to_string()),
        ("seen by a trap", format!("{WATCHED} let got = ''; class A extends Px {{ x = S; }} new A({{ defineProperty(t, k, d) {{ got = d.value; return true; }} }}); send(got);")),
        ("computed name", "class A { [S] = 1; } send(Object.keys(new A())[0]);".to_string()),
        ("text through this", "let got = ''; class W extends String { t = (got = this.valueOf()); } new W(S); send(got);".to_string()),
        ("text through this, private", "let got = ''; class W extends String { #t = (got = `${this}`); constructor(...a) { super(...a); } } new W(S); send(got);".to_string()),
        ("message through this", "let got = ''; class E extends Error { t = (got = this.message); } new E(S); send(got);".to_string()),
        ("entry through this", "let got = ''; class M extends Map { t = (got = this.get('k')); } new M([['k', S]]); send(got);".to_string()),
        ("own property through this", "let got = ''; class B { constructor(m) { this.m = m; } } class E extends B { t = (got = this.m); } new E(S); send(got);".to_string()),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("array length", "class A extends Array { t = (this.length = [0, 2][b]); } let n = 0; for (const x of new A()) n++; if (n === 2) emit(i);".to_string()),
        ("lastIndex", "class R extends RegExp { t = (this.lastIndex = [0, 1][b]); } if (!new R('a', 'y').test('ab')) emit(i);".to_string()),
        ("trap", format!("{WATCHED} let n = 0; class A extends Px {{ x = [0, 2][b]; }} new A({{ defineProperty(t, k, d) {{ if (d.value === 2) n = 1; return true; }} }}); if (n) emit(i);")),
        ("answer of a trap", format!("{WATCHED} class A extends Px {{ x = [0, 2][b]; }} try {{ new A({{ defineProperty(t, k, d) {{ return d.value; }} }}); }} catch {{ emit(i); }}")),
        ("computed name", "class A { [['x', 'y'][b]] = 1; } if ('y' in new A()) emit(i);".to_string()),
        ("computed name, function", format!("{CALLABLE} class A extends Fn {{ [['x', 'y'][b]] = 1; }} if ('y' in new A(() => 1)) emit(i);")),
        ("refused", "class Q { constructor() { return [{}, Object.freeze({})][b]; } } class A extends Q { x = 1; } try { new A(); } catch { emit(i); }".to_string()),
        ("element", "class Q { constructor() { return new Uint8Array(1); } } class A extends Q { 0 = [0, 2][b]; } if (new A()[0] === 2) emit(i);".to_string()),
        ("which object", format!("{CHOSEN} class A extends Q {{ x = 1; }} new A(); if ('x' in q) emit(i);")),
        ("which object, private field", format!("{CHOSEN} class A extends Q {{ #x = 1; static has(o) {{ return #x in o; }} }} new A(); if (A.has(q)) emit(i);")),
        ("which object, private method", format!("{CHOSEN} class A extends Q {{ #x() {{}} static has(o) {{ return #x in o; }} }} new A(); if (A.has(q)) emit(i);")),
        ("which object, spread", format!("{CHOSEN} class A extends Q {{ #x() {{}} constructor(...a) {{ super(...a); }} static has(o) {{ return #x in o; }} }} new A(); if (A.has(q)) emit(i);")),
        ("which function", format!("{CHOSEN_FUNCTION} class A extends Q {{ x = 1; }} new A(); if ('x' in q) emit(i);")),
        ("which function, private field", format!("{CHOSEN_FUNCTION} class A extends Q {{ #x = 1; static has(o) {{ return #x in o; }} }} new A(); if (A.has(q)) emit(i);")),
        ("which object, through this", format!("{CHOSEN} let got; class A extends Q {{ t = (got = this); }} new A(); if (got === q) emit(i);")),
        ("stamped twice", "const p = {}, q = {}; class Q { constructor(o) { return o; } } class A extends Q { #x = 1; } new A([p, q][b]); try { new A(q); } catch { emit(i); }".to_string()),
        ("time through this", "let got; class D extends Date { t = (got = this.getTime()); } new D([0, 5][b]); if (got === 5) emit(i);".to_string()),
        ("size through this", "let got; class D extends Uint8Array { t = (got = this.length); } new D([0, 5][b]); if (got === 5) emit(i);".to_string()),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// What a callback only looks at says nothing about its result, whichever
/// built-in calls it. What it returns, stores or decides keeps the label.
#[test]
fn a_callback_labels_only_what_it_passes_on() {
    // CALLBACK stands for the value the callback computes.
    let calls = [
        ("reduce", "[1].reduce(() => CALLBACK, 0)"),
        ("reduceRight", "[1].reduceRight(() => CALLBACK, 0)"),
        ("map", "[1].map(() => CALLBACK)[0]"),
        ("flatMap", "[1].flatMap(() => [CALLBACK])[0]"),
        ("Array.from", "Array.from([1], () => CALLBACK)[0]"),
        (
            "sort",
            "(() => { let r; [2, 1].sort((a, b) => { r = CALLBACK; return a - b; }); return r; })()",
        ),
        (
            "toSorted",
            "(() => { let r; [2, 1].toSorted((a, b) => { r = CALLBACK; return a - b; }); return r; })()",
        ),
        (
            "forEach",
            "(() => { let r; [1].forEach(() => { r = CALLBACK; }); return r; })()",
        ),
        (
            "Map.forEach",
            "(() => { let r; new Map([[1, 2]]).forEach(() => { r = CALLBACK; }); return r; })()",
        ),
        (
            "Set.forEach",
            "(() => { let r; new Set([1]).forEach(() => { r = CALLBACK; }); return r; })()",
        ),
        (
            "typed array map",
            "(() => { let r; new Uint8Array(1).map(() => { r = CALLBACK; return 0; }); return r; })()",
        ),
        (
            "replace",
            "(() => { let r; 'a'.replace('a', () => { r = CALLBACK; return ''; }); return r; })()",
        ),
        (
            "replace, expression",
            "(() => { let r; 'a'.replace(/a/g, () => { r = CALLBACK; return ''; }); return r; })()",
        ),
        (
            "JSON.parse",
            "(() => { let r; JSON.parse('1', (k, v) => { r = CALLBACK; return v; }); return r; })()",
        ),
        (
            "JSON.stringify",
            "(() => { let r; JSON.stringify(1, (k, v) => { r = CALLBACK; return v; }); return r; })()",
        ),
        (
            "toJSON",
            "(() => { let r; JSON.stringify({ toJSON() { r = CALLBACK; return 1; } }); return r; })()",
        ),
        (
            "Object.groupBy",
            "(() => { let r; Object.groupBy([1], () => { r = CALLBACK; return 'k'; }); return r; })()",
        ),
        (
            "Map.groupBy",
            "(() => { let r; Map.groupBy([1], () => { r = CALLBACK; return 'k'; }); return r; })()",
        ),
        ("Reflect.apply", "Reflect.apply(() => CALLBACK, null, [])"),
        (
            "Reflect.construct",
            "Reflect.construct(class { constructor() { this.r = CALLBACK; } }, []).r",
        ),
        (
            "new with a list",
            "new (class { constructor() { this.r = CALLBACK; } })(...[]).r",
        ),
        ("call", "(() => CALLBACK).call(null)"),
        ("apply", "(() => CALLBACK).apply(null, [])"),
        ("bound", "(() => CALLBACK).bind(null)()"),
        ("getter", "({ get a() { return CALLBACK; } }).a"),
        (
            "getter, Reflect.get",
            "Reflect.get({ get a() { return CALLBACK; } }, 'a')",
        ),
        (
            "getter, Object.assign",
            "Object.assign({}, { get a() { return CALLBACK; } }).a",
        ),
        (
            "getter, spread",
            "({ ...{ get a() { return CALLBACK; } } }).a",
        ),
        (
            "getter, Object.values",
            "Object.values({ get a() { return CALLBACK; } })[0]",
        ),
        (
            "setter",
            "(() => { let r; const t = { set a(v) { r = CALLBACK; } }; Reflect.set(t, 'a', 1); return r; })()",
        ),
        (
            "Proxy",
            "Reflect.get(new Proxy({}, { get: () => CALLBACK }), 'a')",
        ),
        (
            "Proxy, spread",
            "({ ...new Proxy({ a: 0 }, { get: () => CALLBACK }) }).a",
        ),
        (
            "toString",
            "(() => { let r; String({ toString() { r = CALLBACK; return ''; } }); return r; })()",
        ),
        (
            "toPrimitive",
            "(() => { let r; Math.max({ [Symbol.toPrimitive]() { r = CALLBACK; return 1; } }); return r; })()",
        ),
        (
            "iterator",
            "(() => { let r; Array.from({ [Symbol.iterator]() { r = CALLBACK; return [][Symbol.iterator](); } }); return r; })()",
        ),
        ("generator", "[...(function* () { yield CALLBACK; })()][0]"),
        (
            "defineProperty",
            "Object.defineProperty({}, 'a', { get value() { return CALLBACK; } }).a",
        ),
        (
            "fromEntries",
            "Object.fromEntries([['a', 0]].map((e) => ['a', CALLBACK])).a",
        ),
        (
            "hasInstance",
            "(() => { let r; 1 instanceof { [Symbol.hasInstance]() { r = CALLBACK; return true; } }; return r; })()",
        ),
        (
            "emitter",
            "(() => { let r; const e = new (require('events'))(); e.on('x', () => { r = CALLBACK; }); e.emit('x'); return r; })()",
        ),
        (
            "once",
            "(() => { let r; const e = new (require('events'))(); e.once('x', () => { r = CALLBACK; }); e.emit('x'); return r; })()",
        ),
        (
            "inspect",
            "(() => { let r; const u = require('util'); u.inspect({ [u.inspect.custom]() { r = CALLBACK; return ''; } }); return r; })()",
        ),
        (
            "Iterator.map",
            "[1].values().map(() => CALLBACK).next().value",
        ),
        (
            "Set.union",
            "(() => { let r; new Set([1]).union({ size: 1, has() { return true; }, keys() { r = CALLBACK; return [][Symbol.iterator](); } }); return r; })()",
        ),
    ];
    let with =
        |computes: &str| calls.map(|(name, call)| (name, call.replace("CALLBACK", computes)));
    let harmless = with("(() => { const q = o.v; return o.k; })()")
        .map(|(_, call)| format!("const o = {{ v: S, k: 1 }}; if ({call} === 1)"));
    assert_still_sends(&harmless.each_ref().map(String::as_str));
    let copied = with("o.v").map(|(name, call)| {
        let body =
            format!("{COMMONJS} send((() => {{ const o = {{ v: S }}; return {call}; }})());");
        (name, body)
    });
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = with("(o.v ? 1 : 0)").map(|(name, call)| {
        let body = format!("{COMMONJS} const o = {{ v: b }}; if ({call} === 1) emit(i);");
        (name, body)
    });
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The first line of `stack` is written at the first read from the `name` and
/// `message` that the error has then, with their labels. A read of an error
/// that protected data chose leaves no trace on that error.
#[test]
fn the_first_line_of_a_stack_keeps_the_labels_of_name_and_message() {
    assert_still_sends(&[
        "const e = new Error(S); e.stack;",
        "const e = new Error('m'); e.message = S; e.stack;",
        "const e = new Error('m'); e.name = S; require('util').inspect(e);",
        "const p = [new Error('m'), new Error('n')]; p[S.length % 2].stack;",
        "const e = new Error('m'); e.cause = S; if (e.stack.startsWith('Error: m'))",
        "class V extends Error { constructor(m) { super(m); this.secret = S; this.name = 'V'; } } if (new V('m').stack.startsWith('V: m'))",
    ]);
    let copied = [
        ("message given", "send(new Error(S).stack);"),
        ("message later", "const e = new Error('m'); e.message = S; send(e.stack);"),
        ("name later", "const e = new Error('m'); e.name = S; send(e.stack);"),
        ("own name", "class V extends Error { constructor(m) { super(m); this.name = S; } } send(new V('m').stack);"),
        ("prototype name", "class V extends Error {} V.prototype.name = S; send(new V('m').stack);"),
        ("name getter", "class V extends Error { get name() { return S; } } send(new V('m').stack);"),
        ("message getter", "class V extends Error { get message() { return S; } } send(new V().stack);"),
        ("name object", "const e = new Error('m'); e.name = { toString() { return S; } }; send(e.stack);"),
        ("settled", "const e = new Error('m'); e.message = S; e.stack; e.message = 'x'; send(e.stack);"),
        ("settled by printing", "const e = new Error('m'); e.message = S; require('util').inspect(e); e.message = 'x'; send(e.stack);"),
        ("captured", "const o = { message: S }; Error.captureStackTrace(o); send(o.stack);"),
        ("captured, later", "const o = {}; Error.captureStackTrace(o); o.name = S; send(o.stack);"),
        ("inherited", "const o = Object.create(new Error(S)); send(o.stack);"),
        ("getter taken off", "const e = new Error('m'); e.message = S; send(Object.getOwnPropertyDescriptor(e, 'stack').get.call(e));"),
        ("clone", "send(structuredClone(new Error(S)).stack);"),
        ("clone, later", "const e = new Error('m'); e.message = S; send(structuredClone(e).stack);"),
        ("printed", "const e = new Error('m'); e.message = S; send(require('util').inspect(e));"),
        ("printed, name", "const e = new Error('m'); e.name = S; send(require('util').inspect(e));"),
        ("printed, name getter", "class V extends Error { get name() { return S; } } send(require('util').inspect(new V('m')));"),
        ("assigned", "const e = new Error('m'); e.stack = S; send(e.stack);"),
        ("aggregate", "send(new AggregateError([], S).stack);"),
        ("native error", "let t; try { null[S]; } catch (e) { t = e.stack; } send(t);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("chosen message", "const e = new Error('m'); e.message = ['x', 'y'][b]; if (e.stack.startsWith('Error: y')) emit(i);"),
        ("chosen name", "const e = new Error('m'); e.name = ['x', 'y'][b]; if (e.stack.startsWith('y')) emit(i);"),
        ("settled one", "const p = [new Error('m'), new Error('m')]; p[b].stack; p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("printed one", "const p = [new Error('m'), new Error('m')]; require('util').inspect(p[b]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("logged one", "const p = [new Error('m'), new Error('m')]; console.log(p[b]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("cloned one", "const p = [new Error('m'), new Error('m')]; structuredClone(p[b]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one by its getter", "const p = [new Error('m'), new Error('m')]; const { get } = Object.getOwnPropertyDescriptor(p[b], 'stack'); get.call(p[b]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one through Reflect.get", "const p = [new Error('m'), new Error('m')]; Reflect.get(p[b], 'stack'); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one in a list", "const p = [new Error('m'), new Error('m')]; [p[b]].map((e) => e.stack); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one by destructuring", "const p = [new Error('m'), new Error('m')]; const { stack } = p[b]; p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("printed one in a list", "const p = [new Error('m'), new Error('m')]; const l = [p[b]]; require('util').inspect(l); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("logged one in a list", "const p = [new Error('m'), new Error('m')]; console.log({ a: [p[b]] }); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("cloned one in a list", "const p = [new Error('m'), new Error('m')]; structuredClone([p[b]]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("cloned one in a map", "const p = [new Error('m'), new Error('m')]; structuredClone(new Map([['k', p[b]]])); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("printed cause", "const p = [new Error('m'), new Error('m')]; require('util').inspect(new Error('o', { cause: p[b] })); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("formatted one", "const p = [new Error('m'), new Error('m')]; require('util').format('%s %o', p[b], p[b]); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("listed for JSON", "const p = [new Error('m'), new Error('m')]; JSON.stringify([p[b]], ['0', 'stack']); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one in a loop", "const p = [new Error('m'), new Error('m')]; for (const e of [p[b]]) e.stack; p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one by a comparison", "const p = [new Error('m'), new Error('m')]; [p[b], new Error('o')].sort((x, y) => (x.stack < y.stack ? -1 : 1)); p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled one through a Proxy", "const p = [new Error('m'), new Error('m')]; new Proxy(p[b], {}).stack; p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("settled heir of one", "const p = [new Error('m'), new Error('m')]; Object.create(p[b]).stack; p[1].message = 'z'; if (p[1].stack.startsWith('Error: m')) emit(i);"),
        ("getter of one", "let n = 0; const p = [0, 1].map((k) => Object.defineProperty(new Error('m'), 'name', { get() { n += k; return 'N'; } })); p[b].stack; if (n) emit(i);"),
        ("getter throws", "const e = Object.defineProperty(new Error('m'), 'name', { get() { if (b) throw 1; return 'N'; } }); try { e.stack; emit(i); } catch { }"),
        ("name without a text", "const e = new Error('m'); e.name = ['x', Symbol('s')][b]; try { e.stack; emit(i); } catch { }"),
        ("assigned one", "const p = [new Error('m'), new Error('m')]; p[b].stack = 'z'; if (p[1].stack === 'z') emit(i);"),
        ("copied descriptor", "const p = [new Error('m'), new Error('n')]; const o = Object.defineProperty({}, 'stack', Object.getOwnPropertyDescriptor(p[b], 'stack')); if (o.stack.startsWith('Error: n')) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// `Error.prepareStackTrace` runs when `stack` is first read. What it returns
/// keeps its label. What chose the hook, the number of frames, the place to
/// start at or the error that is read counts for the run.
#[test]
fn a_stack_hook_does_not_tell_what_protected_data_chose() {
    const TWO: &str = "let n = 0; Error.prepareStackTrace = () => { n++; }; const l = [new Error('x'), new Error('x')];";
    const SET: &str =
        "Error.prepareStackTrace = () => 1; const l = [new Error('x'), new Error('x')];";
    const COUNT: &str = "l[0].stack; if (n === 2) emit(i);";
    assert_still_sends(&[
        "Error.prepareStackTrace = (e, s) => s; const n = new Error(S).stack.length; if (n)",
        "Error.prepareStackTrace = (e) => e.message; new Error(S); if (new Error('x').stack === 'x')",
        "Error.prepareStackTrace = (e, s) => s; const o = { q: S }; Error.captureStackTrace(o); if (o.stack[0].getLineNumber())",
        "Error.prepareStackTrace = (e) => ({ q: S, n: 1 }); if (new Error('x').stack.n === 1)",
        "Error.q = S; Error.stackTraceLimit = 3; if (new Error('x').stack)",
    ]);
    let copied = [
        ("message", "Error.prepareStackTrace = (e) => e.message; send(new Error(S).stack);"),
        ("read again", "Error.prepareStackTrace = () => S; const e = new Error('x'); e.stack; send(e.stack);"),
        ("thrown", "Error.prepareStackTrace = (e) => { throw e.message; }; const e = new Error(S); let t; try { e.stack; } catch (x) { t = x; } send(t);"),
        ("through an heir", "Error.prepareStackTrace = (e) => e.message; send(Object.create(new Error(S)).stack);"),
        ("getter", "Error.prepareStackTrace = (e) => e.message; const e = new Error(S); send(Object.getOwnPropertyDescriptor(e, 'stack').get.call(e));"),
        ("text, hook removed", "Error.prepareStackTrace = () => 1; const e = new Error(S); Error.prepareStackTrace = undefined; send(e.stack.split('\\n')[0].slice(7));"),
        ("assigned", "Error.prepareStackTrace = () => 1; const e = new Error('x'); e.stack = S; send(e.stack);"),
        ("inspected", "Error.prepareStackTrace = (e) => e.message + '\\n    at x'; send(require('util').inspect(new Error(S)).split('\\n')[0]);"),
        ("captured", "Error.prepareStackTrace = undefined; const o = { name: S }; Error.captureStackTrace(o); send(o.stack.split('\\n')[0]);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("limit", "Error.stackTraceLimit = [2, 'x'][b]; if (new Error('x').stack === undefined) emit(i);".to_string()),
        ("limit under a chosen name", "Error.stackTraceLimit = 10; Error[['q', 'stackTraceLimit'][b]] = 'x'; if (new Error('x').stack === undefined) emit(i);".to_string()),
        ("hook", "Error.prepareStackTrace = [() => 1, () => 2][b]; if (new Error('x').stack === 2) emit(i);".to_string()),
        ("hook there or not", "Error.prepareStackTrace = [undefined, () => 2][b]; if (new Error('x').stack === 2) emit(i);".to_string()),
        ("hook throws or not", "Error.prepareStackTrace = (e) => { if (e.message === '1') throw 1; }; let n = 0; try { new Error(b).stack; } catch { n = 1; } if (n) emit(i);".to_string()),
        ("place to start at", "function f() { return g(); } function g() { const o = {}; Error.captureStackTrace(o, [g, f][b]); return o.stack; } Error.prepareStackTrace = undefined; if (!f().split('\\n')[1].includes('at f')) emit(i);".to_string()),
        ("object that gets a stack", "const l = [{}, {}]; Error.captureStackTrace(l[b]); if (Object.hasOwn(l[1], 'stack')) emit(i);".to_string()),
        ("caller", "Error.prepareStackTrace = (e, s) => s[1].getFunctionName(); function f() { return new Error('x').stack; } function g() { return f(); } function h() { return f(); } if ([g, h][b]() === 'h') emit(i);".to_string()),
        ("class of the receiver", "Error.prepareStackTrace = (e, s) => s[0].getTypeName(); class A { m() { return new Error('x').stack; } } class B extends A {} if ([new A(), new B()][b].m() === 'B') emit(i);".to_string()),
        ("error that is read", format!("{TWO} l[b].stack; {COUNT}")),
        ("error or not", "let n = 0; Error.prepareStackTrace = () => { n++; }; [{}, new Error('x')][b].stack; if (n) emit(i);".to_string()),
        ("error the hook asks", "Error.prepareStackTrace = (e) => { if (e.n) emit(i); }; const l = [new Error('x'), new Error('x')]; l[1].n = 1; l[b].stack;".to_string()),
        ("name that is read", "let n = 0; Error.prepareStackTrace = () => { n++; }; new Error('x')[['message', 'stack'][b]]; if (n) emit(i);".to_string()),
        ("destructured", format!("{TWO} const {{ stack }} = l[b]; {COUNT}")),
        ("Reflect.get", format!("{TWO} Reflect.get(l[b], 'stack'); {COUNT}")),
        ("getter", format!("{TWO} const g = l.map((e) => Object.getOwnPropertyDescriptor(e, 'stack').get); g[b](); {COUNT}")),
        ("through an heir", format!("{TWO} Object.create(l[b]).stack; {COUNT}")),
        ("inspected", format!("{TWO} require('util').inspect({{ a: [l[b]] }}); {COUNT}")),
        ("read before there is a hook", format!("{SET} Error.prepareStackTrace = undefined; l[b].stack; Error.prepareStackTrace = () => 2; if (l[0].stack === 2) emit(i);")),
        ("assigned", format!("{SET} l[b].stack = 2; if (l[1].stack === 2) emit(i);")),
        ("Reflect.set", format!("{SET} Reflect.set(l[b], 'stack', 2); if (l[1].stack === 2) emit(i);")),
        ("setter", format!("{SET} const s = l.map((e) => Object.getOwnPropertyDescriptor(e, 'stack').set); s[b](2); if (l[1].stack === 2) emit(i);")),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Every use of a global looks it up on the global object. A protected value
/// kept there labels itself, and only a name that protected data chose counts
/// for what else is found there.
#[test]
fn a_value_kept_on_the_global_object_labels_only_itself() {
    assert_still_sends(&[
        "const g = { a: 1 }; g.q = S; if (g.a)",
        "globalThis.q = S; if (Object)",
        "globalThis.q = S; if (globalThis.Object)",
        "globalThis.q = S; if (Object.values)",
        "globalThis.q = S; if (Math.max(1, 2) === 2)",
        "globalThis.q = S; if (Object.keys({ a: 1 }).length === 1)",
        "globalThis.q = S; if (parseInt('1') === 1)",
        "globalThis.q = S; if (new Map([[1, 2]]).size === 1)",
        "globalThis.q = S; if (JSON.stringify([1]) === '[1]')",
        "var q = S; if (Object.keys({ a: 1 }).length === 1)",
        "(function () { q = S; })(); if (Object.keys({ a: 1 }).length === 1)",
        "globalThis.state = { q: S }; if (Object.keys({ a: 1 }).length === 1)",
        "globalThis.q = S; globalThis.f = () => 1; if (f() === 1)",
        "globalThis.q = S; if (globalThis.parseInt('7') === 7)",
        "globalThis.q = S; globalThis.f = () => 1; if (globalThis.f() === 1)",
        "Object.defineProperty(globalThis, 'q', { value: S, configurable: true }); if (Math.abs(-1) === 1)",
        "globalThis.q = S; if (typeof missing === 'undefined')",
    ]);
    let copied = [
        ("by name", "send((globalThis.q = S, q));"),
        ("property", "send((globalThis.q = S, globalThis.q));"),
        ("Reflect.get", "send((globalThis.q = S, Reflect.get(globalThis, 'q')));"),
        ("in a function", "send((globalThis.q = S, (() => q)()));"),
        ("inside an object", "send((globalThis.q = { s: S }, q.s));"),
        ("getter", "send((Object.defineProperty(globalThis, 'q', { get() { return S; }, configurable: true }), q));"),
        ("descriptor", "send((globalThis.q = S, Object.getOwnPropertyDescriptor(globalThis, 'q').value));"),
        ("destructured", "send((() => { globalThis.q = S; const { q: v } = globalThis; return v; })());"),
        ("spread", "send((globalThis.q = S, { ...globalThis }.q));"),
        ("through a Proxy", "send((globalThis.q = S, new Proxy(globalThis, {}).q));"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("store / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; globalThis[['zx', 'zy'][b]] = 1; if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("define / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.defineProperty(globalThis, ['zx', 'zy'][b], { value: 1, configurable: true }); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("define several / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.defineProperties(globalThis, { [['zx', 'zy'][b]]: { value: 1, configurable: true } }); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("assign literal / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.assign(globalThis, { [['zx', 'zy'][b]]: 1 }); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("assign parsed / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.assign(globalThis, JSON.parse('{\"' + ['zx', 'zy'][b] + '\":1}')); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("assign chosen / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.assign(globalThis, [{ zx: 1 }, { zy: 1 }][b]); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("delete / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; globalThis.zx = 1; globalThis.zy = 1; delete globalThis[['zy', 'zx'][b]]; if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("Reflect.set / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Reflect.set(globalThis, ['zx', 'zy'][b], 1); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("Reflect.deleteProperty / missing name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; globalThis.zx = 1; globalThis.zy = 1; Reflect.deleteProperty(globalThis, ['zy', 'zx'][b]); try { zy; emit(i); } catch { }"),
        ("getter / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.defineProperty(globalThis, ['zx', 'zy'][b], { get() { return 1; }, configurable: true }); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("conditional / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; if (b) globalThis.zy = 1; else globalThis.zx = 1; if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("optional call / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; [() => 0, () => { globalThis.zy = 1; }][b](); if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("store on a chosen target / by name", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; [{}, globalThis][b].zy = 1; if (typeof zy !== 'undefined' && zy) emit(i);"),
        ("store / in", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; globalThis[['zx', 'zy'][b]] = 1; if ('zy' in globalThis) emit(i);"),
        ("define / property", "delete globalThis.zx; delete globalThis.zy; delete globalThis.zz; Object.defineProperty(globalThis, ['zx', 'zy'][b], { value: 1, configurable: true }); if (globalThis.zy) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Which properties an object or a list has says nothing about the values it
/// holds, so a program may ask. Protected data that decides the shape, or the
/// order of a list, still counts for the run.
#[test]
fn the_shape_of_an_object_is_public_beside_a_protected_value() {
    assert_still_sends(&[
        "const g = { set a(v) { this.b = v; } }; g.q = S; g.a = 1; if (g.b)",
        "class C { constructor(q) { this.q = q; this.a = 1; } set a(v) { this.b = v; } } if (new C(S).b)",
        "const g = {}; g.q = S; g.n = 0; g.n += 2; g.m ??= 3; delete g.n; g.n = 2; if (g.n === 2)",
        "const g = [S]; g.push(1); g[g.length] = 2; if (g[2] === 2) g.length = 1; if (g.length === 1)",
        "const g = {}; g.q = S; Object.defineProperties(g, { a: { value: 1, enumerable: true } }); if (g.a && 'a' in g && Object.hasOwn(g, 'a'))",
        "const g = { q: S, a: 1 }; const h = { ...g, b: 1 }; const { q, ...r } = h; if (r.a && r.b)",
        "const g = { q: S, a: 1 }; let n = 0; for (const k in g) n++; if (n === 2 && Object.keys(g).length === 2 && delete g.a)",
        "const g = Object.freeze({ q: S }); try { (() => { 'use strict'; g.a = 1; })(); } catch (e) { if (e instanceof TypeError) send('ok'); } if (0)",
        "const e = Object.entries({ q: S, a: 1 }); if (e.length === 2 && e[0][0] === 'q' && e[1][1] === 1)",
        "[S, 1].forEach((x, k) => { if (k === 1) { if (x === 1) { } } }); if ([S, 1].map((x, k) => k)[1] === 1)",
        "const l = [{ q: S, a: 2 }, { q: S, a: 1 }]; if (l.filter((r) => r.a === 1).length === 1 && l.find((r) => r.a === 1) && l.some((r) => r.a > 1))",
        "const l = [{ q: S, a: 2 }, { a: 1 }].sort((x, y) => x.a - y.a); let n = 0; for (const { a } of l) n += a; if (l[0].a === 1 && n === 3)",
        "if ([S, 1].filter(() => true)[1] === 1)",
        "const m = new Map(); m.set('q', { q: S, a: 1 }); if (m.size === 1 && m.has('q') && m.get('q').a === 1)",
        "const t = { k: S, a: 1 }; const h = new Proxy(t, {}); h.b = 1; if (h.a && h.b)",
        "const t = { k: S }; new WeakRef(t); new WeakSet([t]); new Object(t); Object.seal(t); Object.setPrototypeOf({}, t); Object.create(t);",
        "const t = { k: S }; const f = function (x) { return 1; }.bind(t); f(t); Promise.resolve(t); queueMicrotask(() => { t; });",
        "Promise.resolve({ q: S, a: 1 }).then((r) => { if (r.a) send('ok'); }); if (0)",
        "(async () => { const r = await (async () => ({ q: S, a: 1 }))(); if (r.a) send('ok'); })(); if (0)",
        "class C { constructor(q) { this.q = q; } } const c = new C(S); if (c instanceof C && c.constructor.name === 'C' && Object.prototype.toString.call(c) === '[object Object]')",
        "const e = new (require('events'))(); let n; e.on('x', (r) => { n = r.a; }); e.emit('x', { q: S, a: 1 }); if (n === 1)",
        "const { join } = require('path'); join('a', S); if (join('a', 'b') === 'a/b')",
    ]);
    let copied = [
        ("filter", "send(['', S].filter(() => true)[1]);"),
        (
            "filter of a rest list",
            "send(((...l) => l)('', S).filter((x, k) => k === 1)[0]);",
        ),
        (
            "filter of a definition",
            "send(Object.defineProperties([0], { 0: { value: S } }).filter(() => true)[0]);",
        ),
        (
            "filter that changes the list",
            "send([S].filter((x, k, l) => { l[0] = ''; return true; })[0]);",
        ),
        ("filter, then join", "send([S].filter(() => true).join());"),
        (
            "filter, then JSON",
            "send(JSON.stringify([S].filter(() => true)));",
        ),
        (
            "filter of an array-like",
            "send([].filter.call({ length: 1, 0: S }, () => true)[0]);",
        ),
        ("map", "send([S].map((x) => x)[0]);"),
        ("entries", "send(Object.entries({ q: S })[0][1]);"),
        ("joined entries", "send(Object.entries({ q: S }).join());"),
        ("keys", "send(Object.keys({ [S]: 1 })[0]);"),
        ("spread", "send(({ ...{ q: S } }).q);"),
        (
            "setter",
            "const g = { set a(v) { this.b = v; } }; g.a = S; send(g.b);",
        ),
        (
            "setter through Object.assign",
            "const g = { set a(v) { this.b = v; } }; Object.assign(g, { a: S }); send(g.b);",
        ),
        (
            "setter through a Proxy",
            "let k; const g = new Proxy({ set a(v) { k = v; } }, {}); g.a = S; send(k);",
        ),
        ("reduce", "send([S, ''].reduce((x, y) => x + y));"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("key", "const g = {}; g[['x', 'a'][b]] = 1; if (g.a) emit(i);"),
        ("object", "const g = {}; [{}, g][b].a = 1; if ('a' in g) emit(i);"),
        ("setter", "const g = {}; Object.defineProperty(g, 'a', [{ set() {} }, { set() { g.c = 1; } }][b]); g.a = 1; if (g.c) emit(i);"),
        ("writable", "const g = {}; Object.defineProperty(g, 'a', { value: 1, writable: !b }); if (!Reflect.set(g, 'a', 2)) emit(i);"),
        ("frozen target", "const g = { a: 1 }; Object.freeze([{}, g][b]); g.a = 2; if (g.a === 1) emit(i);"),
        ("length", "const o = { l: [b].filter((v) => v) }; if (o.l.length) emit(i);"),
        ("order of pairs", "const l = [[['1', '3'][b], 'x'], ['2', 'y']].sort(); if (l[0][1] === 'y') emit(i);"),
        ("order of records", "const l = [{ k: b, t: 0 }, { k: 0.5, t: 1 }].sort((p, q) => p.k - q.k); if (l[0].t) emit(i);"),
        ("order of keys", "const o = { ...[{}, { y: 1 }][b], x: 1 }; if (Object.keys(o)[0] === 'y') emit(i);"),
        ("keys of parsed text", r#"const o = { l: JSON.parse(['{"x":1}', '{"y":1}'][b]) }; if (o.l.y) emit(i);"#),
        ("length of parsed text", "const o = { l: JSON.parse(['[1]', '[1,1]'][b]) }; if (o.l.length === 2) emit(i);"),
        ("match", "const o = { l: ['xa', 'a'][b].match(/a/) }; if (o.l.index === 0) emit(i);"),
        ("key of a map", "if (new Map([[b, 1]]).has(1)) emit(i);"),
        ("size of a set", "if (new Set([b, 1]).size === 1) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The labels of what is printed are collected before the text is made. A print
/// method, a getter or a comparator that runs in between can store an object
/// that holds protected data in one that is printed later.
#[test]
fn an_object_stored_while_printing_is_checked_when_it_is_printed() {
    let runs = [
        (
            "print method",
            "[{ [Symbol.for('nodejs.util.inspect.custom')]() { STORE return ''; } }, o]",
            "{ depth: 9, showHidden: true }",
        ),
        (
            "getter",
            "[{ get a() { STORE return 1; } }, o]",
            "{ depth: 9, getters: true }",
        ),
        (
            "comparator",
            "[{ a: 1, b: 2 }, o]",
            "{ depth: 9, sorted() { STORE return 0; } }",
        ),
    ];
    let stores = [
        ("object", "{}", "o.h = H;"),
        ("deeper object", "{ i: {} }", "o.i.h = { j: [H] };"),
        ("list", "[1]", "o.push(H);"),
        ("map", "new Map()", "o.set('a', H);"),
        ("key of a map", "new Map()", "o.set(H, 1);"),
        ("set", "new Set()", "o.add(H);"),
        ("symbol", "{}", "o[Symbol('k')] = H;"),
        ("Proxy", "{}", "o.h = new Proxy(H, {});"),
        ("cause", "new Error('m')", "o.cause = H;"),
        ("error", "{}", "o.h = H.e;"),
        (
            "inherited stack",
            "new Error('m')",
            "delete o.stack; Object.setPrototypeOf(o, Object.create(Error.prototype, { stack: { value: H.x } }));",
        ),
        ("text", "{}", "o.h = H.x;"),
    ];
    let mut rows = Vec::new();
    for (run, list, options) in runs {
        for (what, target, store) in stores {
            let list = list.replace("STORE", store);
            let options = options.replace("STORE", store);
            rows.push((
                format!("{run}, {what}"),
                format!(
                    "{COMMONJS} const H = {{ x: S, e: new Error(S) }}; const o = {target}; send(require('util').inspect({list}, {options}));"
                ),
            ));
        }
    }
    let rows: Vec<(&str, &str)> = rows
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_str()))
        .collect();
    check(&rows, false);
}

/// Printing also reads what a program adds to promises, generators and buffers, the
/// classes above a class, and the prototypes that decide how a value is shown
/// (bd-ltxwg).
#[test]
fn what_a_program_adds_to_a_printed_value_keeps_its_label() {
    assert_still_sends(&[
        "const util = require('util'); class A {} class B extends A {} const o = { s: S }; if (util.inspect(new B()) === 'B {}')",
    ]);
    let copied = [
        ("message on a prototype", "send((() => { const e = Object.create({ __proto__: Error.prototype, message: String(S) }); return util.inspect(e); })());"),
        ("own message, inherits Error", "send((() => { function E() { this.message = String(S); } util.inherits(E, Error); return util.inspect(new E()); })());"),
        ("cause, inherits Error", "send((() => { const e = Object.create(Error.prototype); e.cause = String(S); return util.inspect(e); })());"),
        ("promise property", "send((() => { const p = Promise.resolve(1); p.a = String(S); return util.inspect(p); })());"),
        ("promise property, nested", "send((() => { const p = Promise.resolve(1); p.a = { b: [String(S)] }; return util.inspect({ x: [p] }, { depth: 9 }); })());"),
        ("promise hidden property", "send((() => { const p = Promise.resolve(1); Object.defineProperty(p, 'a', { value: String(S) }); return util.inspect(p, { showHidden: true }); })());"),
        ("promise tag", "send((() => { const p = Promise.resolve(1); Object.defineProperty(p, Symbol.toStringTag, { value: String(S) }); return util.inspect(p); })());"),
        ("promise getter", "send((() => { const p = Promise.resolve(1); Object.defineProperty(p, 'a', { get() { return String(S); }, enumerable: true }); return util.inspect(p, { getters: true }); })());"),
        ("generator property", "send((() => { const g = (function* () {})(); g.a = String(S); return util.inspect(g); })());"),
        ("iterator property", "send((() => { const g = [1][Symbol.iterator](); g.a = String(S); return util.inspect(g); })());"),
        ("class name of a parent", "send((() => { class A {} Object.defineProperty(A, 'name', { value: String(S) }); class B extends A {} return util.inspect(B); })());"),
        ("class tag", "send((() => { class A {} Object.defineProperty(A, Symbol.toStringTag, { value: String(S) }); return util.inspect(A); })());"),
        ("function tag", "send((() => { function f() {} Object.defineProperty(f, Symbol.toStringTag, { value: String(S) }); return util.inspect(f); })());"),
        ("buffer property", "send((() => { const f = Buffer.from([1]); f.a = String(S); return util.inspect(f); })());"),
        ("array buffer property", "send((() => { const f = new ArrayBuffer(1); f.a = String(S); return util.inspect(f); })());"),
        ("built-in function property", "send((() => { const f = Math.max.bind(null); f.a = String(S); return util.inspect(f); })());"),
        ("%o, hidden", "send((() => { const o = {}; Object.defineProperty(o, 'a', { value: String(S) }); return util.format('%o', o); })());"),
        ("%o, handler", "send(util.format('%o', new Proxy({}, { a: String(S) })));"),
        ("symbol key text", "send((() => { return util.inspect({ [Symbol(String(S))]: 1 }); })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} const util = require('util'); {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("object link", "class X {} class Y {} const o = {}; Object.setPrototypeOf(o, b ? X.prototype : Y.prototype); if (util.inspect(o) === 'X {}') emit(i);"),
        ("link of the prototype", "class X {} class Y {} const p = {}; const o = Object.create(p); Object.setPrototypeOf(p, b ? X.prototype : Y.prototype); if (util.inspect(o) === 'X {}') emit(i);"),
        ("made with a chosen prototype", "class X {} class Y {} const p = Object.create(b ? X.prototype : Y.prototype); const o = Object.create(p); if (util.inspect(o) === 'X {}') emit(i);"),
        ("constructor of the prototype", "class X {} class Y {} const p = { constructor: X }; const o = Object.create(p); p.constructor = b ? X : Y; if (util.inspect(o).startsWith('X')) emit(i);"),
        ("error prototype", "const p = {}; const o = Object.create(p); Object.setPrototypeOf(p, b ? Error.prototype : {}); if (util.inspect(o).startsWith('[Error')) emit(i);"),
        ("function link", "function X() {} function f() {} Object.setPrototypeOf(f, b ? null : Function.prototype); if (util.inspect(f) !== '[Function: f]') emit(i);"),
        ("class link", "class X {} class Y {} class C {} Object.setPrototypeOf(C, b ? X : Y); if (util.inspect(C).includes('X')) emit(i);"),
        ("promise link", "class X extends Promise {} class Y extends Promise {} const p = Promise.resolve(1); Object.setPrototypeOf(p, b ? X.prototype : Y.prototype); if (util.inspect(p).startsWith('X')) emit(i);"),
        ("promise link of the prototype", "const q = {}; const p = Promise.resolve(1); Object.setPrototypeOf(p, q); Object.setPrototypeOf(q, b ? Promise.prototype : null); if (util.inspect(p).startsWith('Promise {')) emit(i);"),
        ("buffer key", "const f = Buffer.from([1]); if (b) f.a = 1; if (util.inspect(f).includes('a')) emit(i);"),
        ("promise key", "const f = Promise.resolve(1); if (b) f.a = 1; if (util.inspect(f).includes('a')) emit(i);"),
        ("deleted name", "const f = function abc() {}; if (b) delete f.name; if (!util.inspect(f).includes('abc')) emit(i);"),
        ("enumerable symbol", "const o = {}; Object.defineProperty(o, Symbol('q'), { value: 1, enumerable: b }); if (util.inspect(o, { showHidden: true }) === '{ Symbol(q): 1 }' || util.inspect(o) !== '{}') emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} const util = require('util'); {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// `latin1Write` and `latin1Slice` do what `write` and `toString` do, so the
/// label goes with the bytes. Their names do not start with `write` or `read`
/// (bd-yniu8).
#[test]
fn the_methods_named_after_an_encoding_move_the_label_with_the_bytes() {
    assert_still_sends(&[
        "const g = Buffer.alloc(64); g.latin1Write(S); g.utf8Write(S, 1); g.ucs2Write(S); g.asciiWrite(S); if (g.length === 64)",
        "const g = Buffer.alloc(64); g.hexWrite(S); g.base64Write(S); g.base64urlWrite(S); if (g.length === 64)",
        "const g = Buffer.alloc(64); g.latin1Write(S); g.latin1Slice(); g.utf8Slice(1); g.ucs2Slice(); g.asciiSlice(0, 9); g.hexSlice(); g.base64Slice(); g.base64urlSlice();",
        "const g = Buffer.alloc(64); g.latin1Write(S); g.indexOf(Buffer.from([1, 0]), 0, 'ucs2'); g.indexOf(Buffer.from(S), 0, 'ucs2');",
    ]);
    let slices = [
        "ascii",
        "latin1",
        "utf8",
        "ucs2",
        "hex",
        "base64",
        "base64url",
    ];
    let copied: Vec<(String, String)> = slices
        .iter()
        .flat_map(|encoding| {
            [
                (
                    format!("{encoding}Slice"),
                    format!("send(Buffer.from(S).{encoding}Slice());"),
                ),
                (
                    format!("{encoding}Write"),
                    format!(
                        "const t = Buffer.alloc(128); const n = Buffer.from(S).toString('{encoding}'); \
                         t.{encoding}Write(n); send(t.toString('latin1'));"
                    ),
                ),
            ]
        })
        .chain([
            (
                "written to a DataView".to_string(),
                "const a = new ArrayBuffer(64); Buffer.prototype.latin1Write.call(new DataView(a), S); \
                 send(Buffer.from(a).toString('latin1'));"
                    .to_string(),
            ),
            (
                "read from a wide array".to_string(),
                "const a = new Uint16Array(32); Buffer.from(a.buffer).write(S); \
                 send(Buffer.prototype.latin1Slice.call(a));"
                    .to_string(),
            ),
            (
                "number of bytes written".to_string(),
                "const g = Buffer.alloc(64); send(g.toString('utf8', 0, g.utf8Write(S)));".to_string(),
            ),
        ])
        .map(|(name, body)| (name, format!("{COMMONJS} {body}")))
        .collect();
    let copied: Vec<(&str, &str)> = copied
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_str()))
        .collect();
    check(&copied, false);
    let steered = [
        ("end of a slice", "if (Buffer.from('ab').latin1Slice(0, b)) emit(i);"),
        ("start of a slice", "if (Buffer.from('a').hexSlice(b) === '') emit(i);"),
        ("bound with valueOf", "if (Buffer.from('ab').latin1Slice(0, { valueOf: () => b })) emit(i);"),
        ("place of a write", "const t = Buffer.alloc(2); t.latin1Write('x', b); if (t[1]) emit(i);"),
        ("length of a write", "const t = Buffer.alloc(2); t.hexWrite('ff', 0, b); if (t[0]) emit(i);"),
        ("count of a write", "if (Buffer.alloc(2).utf8Write(['', 'x'][b])) emit(i);"),
        ("refused bound", "try { Buffer.alloc(1).latin1Write('x', b * 2); } catch { emit(i); }"),
        ("refused slice", "try { Buffer.alloc(1).latin1Slice(0, 1 + b); } catch { emit(i); }"),
        ("units found", "if (Buffer.from([97, 0, 98, 0]).indexOf(Buffer.from([97 + b, 0]), 0, 'ucs2') === 2) emit(i);"),
        ("encoding of a search", "if (Buffer.from('ab').indexOf(Buffer.from('b'), 0, ['ucs2', 'utf8'][b]) === 1) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Writing protected bytes into a buffer changes none of its sizes, so asking
/// for `length` says nothing about them. A size that was chosen by protected
/// data keeps the label, wherever the buffer is kept.
#[test]
fn the_size_of_a_buffer_is_public_when_only_its_bytes_are_protected() {
    assert_still_sends(&[
        "const g = Buffer.alloc(512); g.write(S); const valid = require('buffer').isUtf8(g);",
        "const g = Buffer.alloc(8); g.write(S.slice(0, 4)); if (g.length === 8 && g.byteLength === 8)",
        "const g = new Uint8Array(new ArrayBuffer(8), 4); g[0] = S.charCodeAt(0); if (g.byteOffset === 4)",
        "const g = new Uint8Array(4); for (let k = 0; k < g.length; k++) g[k] = S.charCodeAt(k);",
        "const g = new Uint8Array(4); g.set([S.charCodeAt(0)]); g.fill(S.charCodeAt(1)); g.reverse(); if (g.length === 4)",
        "const g = Buffer.alloc(4); const h = Buffer.alloc(4); h.write(S); h.copy(g); g.writeUInt16BE(S.charCodeAt(0)); g.fill(S); if (g.length === 4)",
        "const v = new DataView(new ArrayBuffer(4)); v.setUint8(0, S.charCodeAt(0)); if (v.byteLength === 4)",
        "const g = new Uint8Array(4); new TextEncoder().encodeInto(S, g); if (g.buffer.byteLength === 4)",
        "const g = new Uint8Array(4); Reflect.set(g, 0, S.charCodeAt(0)); Object.defineProperty(g, 1, { value: S.charCodeAt(0) }); if (g.length === 4)",
        "const a = new ArrayBuffer(4, { maxByteLength: 8 }); new Uint8Array(a)[0] = S.charCodeAt(0); if (a.byteLength === 4)",
    ]);
    let copied = [
        ("write", "const g = Buffer.alloc(64); send(g.toString('utf8', 0, g.write(S)));"),
        ("index", "const g = Buffer.alloc(S.length); for (let k = 0; k < S.length; k++) g[k] = S.charCodeAt(k); send(g.toString());"),
        ("encodeInto", "const g = Buffer.alloc(S.length); new TextEncoder().encodeInto(S, g); send(g.toString());"),
        ("copy", "send(Buffer.from(Buffer.from(S)).toString());"),
        ("another view", "const g = new Uint8Array(S.length); g.set(Buffer.from(S)); send(new TextDecoder().decode(new Uint8Array(g.buffer)));"),
        ("descriptor", "const g = new Uint8Array(S.length); g.set(Buffer.from(S)); let r = ''; for (let k = 0; k < S.length; k++) r += String.fromCharCode(Object.getOwnPropertyDescriptor(g, k).value); send(r);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("length", "const o = { g: new Uint8Array(b) }; if (o.g.length) emit(i);"),
        ("length after a write", "const o = { g: new Uint8Array(b) }; o.g[0] = 1; if (o.g.length) emit(i);"),
        ("length in a closure", "const f = ((g) => () => g.length)(Buffer.alloc(b)); if (f()) emit(i);"),
        ("length of a view", "const a = new ArrayBuffer(2); const o = { v: new Uint8Array(a, b) }; if (o.v.length === 1) emit(i);"),
        ("offset of a view", "const a = new ArrayBuffer(2); const o = { v: new DataView(a, b) }; if (o.v.byteOffset) emit(i);"),
        ("resize", "const a = new ArrayBuffer(1, { maxByteLength: 8 }); const v = new Uint8Array(a); v[0] = b; a.resize(1 + b); if (v.length === 2) emit(i);"),
        ("grow", "const a = new SharedArrayBuffer(0, { maxByteLength: 8 }); a.grow(b); if (a.byteLength) emit(i);"),
        ("transfer", "const a = new ArrayBuffer(1).transfer(b); if (a.byteLength) emit(i);"),
        ("subarray", "const o = { g: Buffer.from('abc').subarray(0, b) }; if (o.g.length) emit(i);"),
        ("concat", "const o = { g: Buffer.concat([Buffer.alloc(4)], b) }; if (o.g.length) emit(i);"),
        ("filter", "const o = { g: new Uint8Array([b]).filter((v) => v) }; if (o.g.length) emit(i);"),
        ("structuredClone", "const s = { g: new Uint8Array(1 + b) }; s.g[0] = 1; const o = structuredClone(s); if (o.g.length === 2) emit(i);"),
        ("validation", "const g = Buffer.alloc(512); g[b] = 128; if (require('buffer').isAscii(g.subarray(1))) emit(i);"),
        ("decode of no bytes", "try { new TextDecoder().decode([new Uint8Array(1), true][b]); } catch { emit(i); }"),
        ("code of that error", "try { new TextDecoder().decode([new Uint8Array(1), true][b]); } catch (e) { if (e.code) emit(i); }"),
        ("options of decode", "try { new TextDecoder().decode(new Uint8Array(1), [{}, 5][b]); } catch { emit(i); }"),
        ("own valueOf", "const g = Buffer.alloc(1); g.valueOf = [() => g, () => 'ab'][b]; if (Buffer.from(g).length === 2) emit(i);"),
        ("the bytes", "const g = new Uint8Array(2); g[b] = 1; if (g[1]) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// What a status call answers shows which settings it got.
#[test]
fn the_answer_of_a_status_call_carries_the_label_of_its_settings() {
    let steered = [
        (
            "throwIfNoEntry",
            "let v = 0; try { v = fs.statSync('missing', { throwIfNoEntry: [true, false][b] }); } \
             catch { v = 1; } if (v === undefined) emit(i);",
        ),
        (
            "bigint",
            "if (typeof fs.statSync('secret.txt', { bigint: [false, true][b] }).mode === 'bigint') \
             emit(i);",
        ),
    ];
    // No request may depend on what the file system answered, whatever the
    // settings were, so requests cannot show the difference.
    for sink in [Sink::File, Sink::Console] {
        for (name, body) in steered {
            let body = format!(
                "{COMMONJS} for (let i = 0; i < {BITS}; i++) {{ const b = bitAt(i);\n{body}\n}}"
            );
            let public = OPPOSITES.map(|text| run(&body, sink, false, text, false).output);
            assert_ne!(public[0], public[1], "{name} {sink:?}: not live");
            for text in OPPOSITES {
                let sent = run(&body, sink, true, text, true).output;
                assert!(sent.is_empty(), "{name} {sink:?}: {sent:?}");
            }
        }
    }
}

/// `ifc.file_read_class` protects what a file holds. Its size follows from
/// that, its kind and its times do not.
#[test]
fn the_size_of_a_protected_file_is_protected() {
    let texts = ["a", "aaaaaaaa"];
    for size in [
        "fs.statSync('secret.txt').size",
        "fs.statSync('secret.txt', { bigint: true }).size",
        "fs.statSync('secret.txt').blocks",
        "fs.statSync('secret.txt', { bigint: true }).blocks",
        "JSON.stringify(fs.statSync('secret.txt'))",
        "Object.values(fs.statSync('secret.txt')).join()",
        "Object.assign({}, fs.statSync('secret.txt')).size",
        "'x'.repeat(fs.statSync('secret.txt').size)",
    ] {
        for sink in [Sink::File, Sink::Console] {
            let body = format!("{COMMONJS} send('first'); send({size});");
            let sent = |credential, text| run(&body, sink, credential, text, true).output;
            // `Internal` data may go to both, so an unclassified file shows its size.
            let [short, long] = texts.map(|text| sent(false, text));
            assert!(
                short.len() == 2 && short != long,
                "{size} {sink:?}: {short:?} / {long:?}"
            );
            for text in texts {
                assert_eq!(sent(true, text), short[..1], "{size} {sink:?}");
            }
        }
    }
    let later = "fs.stat('secret.txt', (e, s) => { send('first'); send(s.size); });";
    let awaited = "fs.promises.stat('secret.txt').then((s) => { send('first'); send(s.size); });";
    for body in [later, awaited] {
        let body = format!("{COMMONJS} {body}");
        let sent = |credential| run(&body, Sink::Console, credential, "abc", true).output;
        assert_eq!(sent(false), ["first", "3"], "{body}");
        assert_eq!(sent(true), ["first"], "{body}");
    }
    let shown = "const s = fs.statSync('secret.txt'); \
                 if (s.isFile() && !s.isDirectory()) send('file ' + s.mtimeMs + ' ' + s.mode); \
                 send(s.mtime.getTime() + ' ' + s.nlink);";
    let shown = run(shown, Sink::Console, true, "abc", true).output;
    assert_eq!(shown, ["file 0 33188", "0 0"]);
}

/// The first read of a date leaves it on the answer that was asked, so which
/// one was asked shows later. What an answer or an entry holds keeps its label.
#[test]
fn stats_and_directory_entries_keep_the_labels_of_what_they_hold() {
    let steered = [
        (
            "date read",
            "const t = [0, 1].map(() => new fs.Stats()); t[b].mtime; \
             if (Object.hasOwn(t[1], 'mtime')) emit(i);",
        ),
        (
            "date set",
            "const t = [0, 1].map(() => new fs.Stats()); t[b].mtime = 5; \
             if (Object.hasOwn(t[1], 'mtime')) emit(i);",
        ),
        (
            "mode",
            "if (new fs.Stats(1, [0o100644, 0o040755][b]).isDirectory()) emit(i);",
        ),
        (
            "mode, assigned",
            "const t = new fs.Stats(); t.mode = [0o100644, 0o040755][b]; if (t.isDirectory()) emit(i);",
        ),
        (
            "entry type",
            "if (new fs.Dirent('n', 1 + b, 'd').isDirectory()) emit(i);",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
    let copied = [
        ("Stats", "send(new fs.Stats(S).dev);"),
        ("Dirent, name", "send(new fs.Dirent(S, 1, 'd').name);"),
        ("Dirent, path", "send(new fs.Dirent('n', 1, S).parentPath);"),
        (
            "Dirent, path, older",
            "send(new fs.Dirent('n', 1, S).path);",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
}

/// `Object.assign` returns its target whatever it copied there, and a step of
/// a delegated native iterator reports what it walked on its result. What was
/// copied, from where, and how many steps there are keep their labels.
#[test]
fn a_result_that_holds_protected_data_is_not_protected_itself() {
    assert_still_sends(&[
        "const f = (o) => Object.assign({ timeout: 5 }, o); if (f({ k: S }).timeout === 5)",
        "const f = (o) => Object.assign({ timeout: 5 }, o); if (f({ k: S, port: 80 }).port === 80)",
        "const t = { set k(v) { this.m = v; } }; Object.assign(t, { k: S, l: 1 }); if (t.l === 1)",
        "function* g() { yield* [S, 7].values(); } let n = 0; for (const e of g()) n++; if (n === 2)",
        "function* g() { yield* [S, 7].values(); } const it = g(); it.next(); if (it.next().value === 7)",
        "const m = new Map([['a', S]]); m.set('b', 1); if (m instanceof Map)",
        "const o = { m: new Map([['a', S]]) }; const m = o.m; m.set('b', 1); if (m instanceof Map)",
        "class M extends Map {} const m = new M([['a', S]]); if (m instanceof M)",
    ]);
    let copied = [
        ("Map, value", "send(new Map([['a', S]]).get('a'));"),
        ("Map, key", "send([...new Map([[S, 1]]).keys()][0]);"),
        ("Map, entries", "send([...new Map([['a', S]])][0][1]);"),
        (
            "Map, callback",
            "new Map([['a', S]]).forEach((v) => send(v));",
        ),
        (
            "Map, copied",
            "send(new Map(new Map([['a', S]])).get('a'));",
        ),
        (
            "Map, printed",
            "send(require('util').inspect(new Map([['a', S]])));",
        ),
        ("Set, value", "send([...new Set([S])][0]);"),
        (
            "Set, of a protected list",
            "send([...new Set(S.split(','))].join());",
        ),
        ("Set, of a text", "send([...new Set([S].values())].join());"),
        (
            "Set, printed",
            "send(require('util').inspect(new Set([S])));",
        ),
        (
            "Map of its own class",
            "class M extends Map {} send(new M([['a', S]]).get('a'));",
        ),
        ("assigned", "send(Object.assign({}, { k: S }).k);"),
        (
            "assigned, moved by a setter",
            "const s = { k: S, l: '' }; const t = { set k(v) { s.l = v; } }; Object.assign(t, s); send(t.l);",
        ),
        (
            "assigned, target",
            "const t = {}; Object.assign(t, { k: S }); send(t.k);",
        ),
        (
            "assigned from a text",
            "send(Object.values(Object.assign({}, S)).join(''));",
        ),
        (
            "assigned name",
            "send(Object.keys(Object.assign({}, { [S]: 1 }))[0]);",
        ),
        (
            "delegated",
            "function* g() { yield* [S].values(); } send([...g()][0]);",
        ),
        (
            "delegated, one step",
            "function* g() { yield* [S].entries(); } send(g().next().value[1]);",
        ),
        (
            "delegated, map",
            "function* g() { yield* new Map([[S, 1]]).keys(); } send([...g()][0]);",
        ),
        (
            "delegated, text",
            "function* g() { yield* S[Symbol.iterator](); } send([...g()].join(''));",
        ),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("setter, picks a key", "const t = { set k(v) { this[['x', 'y'][v]] = 1; } }; Object.assign(t, { k: b, l: 1 }); if ('y' in t) emit(i);"),
        ("setter, deletes from the source", "const s = { k: b, x: 1, y: 1 }; const t = { set k(v) { delete s[['x', 'y'][v]]; } }; Object.assign(t, s); if (!('y' in t)) emit(i);"),
        ("setter, stops the copy", "const t = { set k(v) { [0].at(v).x; } }; try { Object.assign(t, { k: b, l: 1 }); } catch { } if (!('l' in t)) emit(i);"),
        ("trap, stops the copy", "const o = {}; const t = new Proxy(o, { set(o, k, v) { if (k === 'l') o.l = 1; return k !== 'k' || [true, false][v]; } }); try { Object.assign(t, { k: b, l: 1 }); } catch { } if (!o.l) emit(i);"),
        ("length, then an element", "const t = [1, 2, 3]; Object.assign(t, { length: b }); if (0 in t) emit(i);"),
        ("source, returned", "const p = { a: 1 }, q = { b: 1 }; if ('b' in Object.assign({}, [p, q][b])) emit(i);"),
        ("source, target", "const p = { a: 1 }, q = { b: 1 }, t = {}; Object.assign(t, [p, q][b]); if ('b' in t) emit(i);"),
        ("text, returned", "if (Object.keys(Object.assign({}, ['x', 'xy'][b])).length === 2) emit(i);"),
        ("number of sources", "if ('c' in Object.assign({}, ...(b ? [{ a: 1 }, { c: 1 }] : [{ a: 1 }]))) emit(i);"),
        ("target, returned", "const p = {}, q = {}; if (Object.assign([p, q][b], { a: 1 }) === q) emit(i);"),
        ("target", "const p = {}, q = {}; Object.assign([p, q][b], { a: 1 }); if ('a' in q) emit(i);"),
        ("target from a list", "const p = {}, q = {}; if (Object.assign(...[[p, q][b], { a: 1 }]) === q) emit(i);"),
        ("text from a list", "if (Object.keys(Object.assign({}, ...[['x', 'xy'][b]])).length === 2) emit(i);"),
        ("array length", "if (Object.assign([1, 2, 3], { length: b + 1 }).length === 2) emit(i);"),
        ("delegated array", "function* g() { yield* [[1], [1, 2]][b].values(); } let n = 0; for (const e of g()) n++; if (n === 2) emit(i);"),
        ("delegated iterator", "const p = [1, 2].values(), q = [1, 2].values(); function* g() { yield* [p, q][b]; } for (const e of g()) ; if (q.next().done) emit(i);"),
        ("delegated set", "const s = new Set([1, b]); function* g() { yield* s.values(); } let n = 0; for (const e of g()) n++; if (n === 2) emit(i);"),
        ("delegated text", "function* g() { yield* 'x'.repeat(b + 1)[Symbol.iterator](); } let n = 0; for (const e of g()) n++; if (n === 2) emit(i);"),
        ("delegated element", "function* g() { yield* [b].values(); } for (const e of g()) if (e) emit(i);"),
        ("Set of a chosen list", "if (new Set([[1], [1, 2]][b]).size === 2) emit(i);"),
        ("Set, size", "if (new Set([0, b]).size === 2) emit(i);"),
        ("Set, member", "if (new Set([b]).has(1)) emit(i);"),
        ("Set, size of a protected length", "if (new Set({ length: 1 + b, 0: 1, 1: 2, [Symbol.iterator]: [].values }).size === 2) emit(i);"),
        ("Set, loop", "let n = 0; for (const e of new Set([0, b])) n++; if (n === 2) emit(i);"),
        ("Set, callback", "let n = 0; new Set([0, b]).forEach(() => { n++; }); if (n === 2) emit(i);"),
        ("Set, last member", "let k; for (const e of new Set([0, b])) k = e; if (k) emit(i);"),
        ("Set, after a deletion", "const s = new Set([b, 2]); s.delete(1); if (s.size === 1) emit(i);"),
        ("Set, printed length", "if (require('util').inspect(new Set([0, b])).length > 12) emit(i);"),
        ("Set, combined", "if (new Set([1]).isSubsetOf(new Set([b]))) emit(i);"),
        ("Set, counted elsewhere", "const [k] = [new Set([b, 0])]; let n = 0; for (const e of k) n++; if (n === 2) emit(i);"),
        ("Map, counted elsewhere", "const [k] = [new Map([[b, 1], [0, 1]])]; let n = 0; for (const e of k) n++; if (n === 2) emit(i);"),
        ("Map, made from a Map", "const o = { k: new Map(new Map([[b, 1], [0, 1]])) }; const k = o.k; let n = 0; for (const e of k) n++; if (n === 2) emit(i);"),
        ("Map, chosen keys", "const o = [new Map([['k' + b, 1], ['k0', 1]])]; let n = 0; for (const e of o[0].keys()) n++; if (n === 2) emit(i);"),
        ("Map, counted by a getter", "let k; class T extends Map { get set() { k = this; return super.set; } } new T([[b, 1], [0, 1], { 0: 5, get 1() { let n = 0; for (const e of k) n++; if (n === 2) emit(i); return 1; } }]);"),
        ("Map, value", "if (new Map([['a', b]]).get('a')) emit(i);"),
        ("Map, value elsewhere", "const o = [new Map([['a', b]])]; for (const e of o[0].values()) if (e) emit(i);"),
        ("Map, key", "if (new Map([[b, 1]]).has(1)) emit(i);"),
        ("Map, size", "if (new Map([[0, 1], [b, 1]]).size === 2) emit(i);"),
        ("Map, chosen entry", "if (new Map([[['x', 1], ['y', 1]][b]]).has('y')) emit(i);"),
        ("Map, iterator that ends", "function* g() { yield ['a', 1]; if (b) yield ['c', 1]; } if (new Map(g()).size === 2) emit(i);"),
        ("Map, cloned", "if (structuredClone(new Map([[0, 1], [b, 1]])).size === 2) emit(i);"),
        ("Map of its own class", "class M extends Map {} if (new M([[0, 1], [b, 1]]).size === 2) emit(i);"),
        ("Map of its own class, loop", "class M extends Map {} let n = 0; for (const e of new M([[0, 1], [b, 1]])) n++; if (n === 2) emit(i);"),
        ("Map, renamed", "const M = [Map][0]; let n = 0; for (const e of new M([[0, 1], [b, 1]])) n++; if (n === 2) emit(i);"),
        ("Set, renamed", "const Z = [Set][0]; let n = 0; for (const e of new Z([0, b])) n++; if (n === 2) emit(i);"),
        ("Map, bound", "const M = Map.bind(null); let n = 0; for (const e of new M([[0, 1], [b, 1]])) n++; if (n === 2) emit(i);"),
        ("Set, bound", "const Z = Set.bind(null); let n = 0; for (const e of new Z([0, b])) n++; if (n === 2) emit(i);"),
        ("Map, proxied", "const M = new Proxy(Map, {}); let n = 0; for (const e of new M([[0, 1], [b, 1]])) n++; if (n === 2) emit(i);"),
        ("Set, proxied", "const Z = new Proxy(Set, {}); let n = 0; for (const e of new Z([0, b])) n++; if (n === 2) emit(i);"),
        ("Map, chosen class", "class M extends Map {} if (new [Map, M][b]() instanceof M) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// A setter runs whatever value it is given, so only its parameter gets the
/// label. What picked the setter counts, and so does what it does with the
/// value.
#[test]
fn a_setter_gets_the_label_with_its_value() {
    assert_still_sends(&[
        "const t = { set k(v) { } }; t.k = S; if (true)",
        "const t = { l: 1, set k(v) { this.m = v; } }; t.k = S; if (t.l === 1)",
        "class C { set k(v) { this.m = v; } } const t = new C(); t.k = S; if (t instanceof C)",
        "class C { set k(v) { this.m = v; this.n = 1; } } const t = new C(); t.k = S; if (t.n === 1)",
        "class C { #m; set k(v) { this.#m = v; } get n() { return 1; } } const t = new C(); t.k = S; if (t.n === 1)",
        "class C { #m; set #k(v) { this.#m = v; } put(v) { this.#k = v; return this; } } const t = new C().put(S); if (t instanceof C)",
        "class B { set k(v) { this.m = v; } } class C extends B { } const t = new C(); t.k = S; if (t instanceof B)",
        "class C { static set k(v) { C.m = v; } } C.k = S; if (typeof C === 'function')",
        "class C { constructor(o) { this.k = o.k; } set k(v) { this.m = v; } } const t = new C({ k: S }); if (t instanceof C)",
        "const t = {}; Object.defineProperty(t, 'k', { set(v) { this.m = v; } }); t.k = S; if ('m' in t)",
        "const t = {}; t.__defineSetter__('k', function (v) { this.m = v; }); t.k = S; if ('m' in t)",
        "const n = 'k'; const t = { l: 1, set [n](v) { this.m = v; } }; t[n] = S; if (t.l === 1)",
        "const n = Symbol('k'); const t = { l: 1, set [n](v) { this.m = v; } }; t[n] = S; if (t.l === 1)",
        "let n = 0; const t = { set k(v) { n++; } }; t.k = S; t.k = S; if (n === 2)",
        "function f() { } Object.defineProperty(f, 'k', { set(v) { f.m = v; } }); f.k = S; if (f.length === 0)",
        "const t = { set k(v) { this.m = v; } }; Object.assign(t, { k: S, l: 1 }); if (t.l === 1)",
        "class C { constructor(o) { Object.assign(this, o); } set k(v) { this.m = v; } } const t = new C({ k: S, l: 1 }); if (t.l === 1)",
        "const t = { l: 1, set k(v) { this.m = v; } }; [S].forEach((v) => { t.k = v; }); if (t.l === 1)",
        "const t = { l: 1, set k(v) { this.m = v; } }; ({ k: t.k } = { k: S }); if (t.l === 1)",
    ]);
    let copied = [
        ("outer variable", "send((() => { let got = ''; const t = { set k(v) { got = v; } }; t.k = S; return got; })());"),
        ("field", "send((() => { const t = { set k(v) { this.m = v; } }; t.k = S; return t.m; })());"),
        ("field, part", "send((() => { const t = { set k(v) { this.m = v.slice(0); } }; t.k = S; return t.m; })());"),
        ("arguments", "send((() => { let got = ''; const t = { set k(v) { got = arguments[0]; } }; t.k = S; return got; })());"),
        ("default parameter", "send((() => { let got = ''; const t = { set k(v = 1) { got = v; } }; t.k = S; return got; })());"),
        ("pattern parameter", "send((() => { let got = ''; const t = { set k({ v }) { got = v; } }; t.k = { v: S }; return got; })());"),
        ("rest through defineProperty", "send((() => { let got = ''; const t = {}; Object.defineProperty(t, 'k', { set(...v) { got = v[0]; } }); t.k = S; return got; })());"),
        ("getter gives it back", "send((() => { class C { #m; set k(v) { this.#m = v; } get k() { return this.#m; } } const t = new C(); t.k = S; return t.k; })());"),
        ("private setter", "send((() => { class C { #m; set #k(v) { this.#m = v; } put(v) { this.#k = v; return this.#m; } } return new C().put(S); })());"),
        ("super", "send((() => { class B { set k(v) { this.m = v; } } class C extends B { set k(v) { super.k = v; } } const t = new C(); t.k = S; return t.m; })());"),
        ("static", "send((() => { class C { static set k(v) { C.m = v; } } C.k = S; return C.m; })());"),
        ("function", "send((() => { function f() { } Object.defineProperty(f, 'k', { set(v) { f.m = v; } }); f.k = S; return f.m; })());"),
        ("Object.assign", "send((() => { const t = { set k(v) { this.m = v; } }; Object.assign(t, { k: S, l: 1 }); return t.m; })());"),
        ("Object.assign, Proxy target, no trap", "send((() => { const o = {}; const t = new Proxy(o, {}); Object.assign(t, { k: S, l: 1 }); return o.k; })());"),
        ("Object.assign, data", "send((() => { const t = { k: '' }; Object.assign(t, { k: S, l: 1 }); return t.k; })());"),
        ("Object.assign, function target", "send((() => { function f() { } Object.assign(f, { k: S }); return f.k; })());"),
        ("Object.assign, array target", "send((() => { const t = ['']; Object.assign(t, [S]); return t[0]; })());"),
        ("Object.assign, trap", "send((() => { let got = ''; const t = new Proxy({}, { set(o, k, v) { got = v; return true; } }); Object.assign(t, { k: S }); return got; })());"),
        ("Object.assign, trap defines", "send((() => { let got = ''; const t = new Proxy({}, { defineProperty(o, k, d) { got = d.value; return Reflect.defineProperty(o, k, d); } }); Object.assign(t, { k: S }); return got; })());"),
        ("Object.assign, inherited trap", "send((() => { let got = ''; const t = Object.create(new Proxy({}, { set(o, k, v) { got = v; return true; } })); Object.assign(t, { k: S }); return got; })());"),
        ("Object.assign, inherited typed array", "send((() => { const a = new Uint8Array(4); const t = Object.create(a); Object.assign(t, { k: S }); return t.k; })());"),
        ("Object.assign, getter source", "send((() => { const t = { k: '' }; Object.assign(t, { get k() { return S; } }); return t.k; })());"),
        ("Object.assign, bound setter", "send((() => { let got = ''; const t = {}; Object.defineProperty(t, 'k', { set: ((v) => { got = v; }).bind(null) }); Object.assign(t, { k: S }); return got; })());"),
        ("bound setter", "send((() => { let got = ''; const t = {}; Object.defineProperty(t, 'k', { set: ((v) => { got = v; }).bind(null) }); t.k = S; return got; })());"),
        ("Proxy as setter", "send((() => { let got = ''; const t = {}; Object.defineProperty(t, 'k', { set: new Proxy((v) => { got = v; }, {}) }); t.k = S; return got; })());"),
        ("Reflect.set", "send((() => { let got = ''; Reflect.set({ set k(v) { got = v; } }, 'k', S); return got; })());"),
        ("global setter", "send((() => { let got = ''; Object.defineProperty(globalThis, 'gs', { configurable: true, set(v) { got = v; } }); globalThis.gs = S; return got; })());"),
        ("thrown", "send((() => { const t = { set k(v) { throw v; } }; try { t.k = S; } catch (e) { return e; } })());"),
        ("thrown error", "send((() => { const t = { set k(v) { throw new Error(v); } }; try { t.k = S; } catch (e) { return e.message; } })());"),
        ("loop", "send((() => { const got = []; const t = { set k(v) { got.push(v); } }; for (const c of S) t.k = c; return got.join(''); })());"),
        ("text appended", "send((() => { let got = ''; const t = { set k(v) { got += v; } }; t.k = S; return got; })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("which setter, defined", "let n = 0; const t = {}; Object.defineProperty(t, 'k', { set: [() => { }, () => { n = 1; }][b] }); t.k = 1; if (n) emit(i);"),
        ("which setter, defined, value too", "let n = 0; const t = {}; Object.defineProperty(t, 'k', { set: [() => { }, () => { n = 1; }][b] }); t.k = b; if (n) emit(i);"),
        ("which descriptor", "let n = 0; const t = {}; Object.defineProperty(t, 'k', [{ set() { } }, { set() { n = 1; } }][b]); t.k = b; if (n) emit(i);"),
        ("which object", "let n = 0; const t = [{ set k(v) { } }, { set k(v) { n = 1; } }][b]; t.k = 1; if (n) emit(i);"),
        ("which object, value too", "let n = 0; const t = [{ set k(v) { } }, { set k(v) { n = 1; } }][b]; t.k = b; if (n) emit(i);"),
        ("which key", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; t[['x', 'y'][b]] = 1; if (n) emit(i);"),
        ("which key, value too", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; t[['x', 'y'][b]] = b; if (n) emit(i);"),
        ("which key, converted", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; t[{ toString() { return ['x', 'y'][b]; } }] = b; if (n) emit(i);"),
        ("which prototype", "let n = 0; const t = {}; Object.setPrototypeOf(t, [{ set k(v) { } }, { set k(v) { n = 1; } }][b]); t.k = b; if (n) emit(i);"),
        ("created with a prototype", "let n = 0; const t = Object.create([{ set k(v) { } }, { set k(v) { n = 1; } }][b]); t.k = b; if (n) emit(i);"),
        ("which class", "let n = 0; class A { set k(v) { } } class B { set k(v) { n = 1; } } const t = new [A, B][b](); t.k = b; if (n) emit(i);"),
        ("setter or data", "let n = 0; const t = { k: 0 }; if (b) Object.defineProperty(t, 'k', { set() { n = 1; } }); t.k = b; if (n) emit(i);"),
        ("branches", "let n = 0; const t = { set k(v) { if (v) n = 1; } }; t.k = b; if (n) emit(i);"),
        ("emits", "const t = { set k(v) { if (v) emit(i); } }; t.k = b;"),
        ("picks a key", "const t = { set k(v) { this[['x', 'y'][v]] = 1; } }; t.k = b; if ('y' in t) emit(i);"),
        ("picks a function", "let n = 0; const t = { set k(v) { [() => { }, () => { n = 1; }][v](); } }; t.k = b; if (n) emit(i);"),
        ("picks an object", "const p = {}, q = {}; const t = { set k(v) { [p, q][v].z = 1; } }; t.k = b; if (q.z) emit(i);"),
        ("deletes", "const o = { x: 1, y: 1 }; const t = { set k(v) { delete o[['x', 'y'][v]]; } }; t.k = b; if (!('y' in o)) emit(i);"),
        ("throws", "const t = { set k(v) { [0].at(v).x; } }; try { t.k = b; } catch { emit(i); }"),
        ("throws, statement after", "let n = 1; const t = { set k(v) { [0].at(v).x; } }; try { t.k = b; n = 0; } catch { } if (n) emit(i);"),
        ("private setter branches", "let n = 0; class C { set #k(v) { if (v) n = 1; } put(v) { this.#k = v; } } new C().put(b); if (n) emit(i);"),
        ("private setter throws", "let n = 0; class C { set #k(v) { [0].at(v).x; } put(v) { this.#k = v; } } try { new C().put(b); } catch { n = 1; } if (n) emit(i);"),
        ("private setter, which object", "let n = 0; class C { constructor(d) { this.d = d; } set #k(v) { this.d.z = 1; } static put(o, v) { o.#k = v; } } const p = {}, q = {}; C.put([new C(p), new C(q)][b], b); if (q.z) emit(i);"),
        ("super setter branches", "let n = 0; class B { set k(v) { if (v) n = 1; } } class C extends B { set k(v) { super.k = v; } } new C().k = b; if (n) emit(i);"),
        ("loops", "let n = 0; const t = { set k(v) { for (let j = 0; j < v; j++) n++; } }; t.k = b; if (n) emit(i);"),
        ("coerces", "let n = 0; const t = { set k(v) { `${v}`; } }; t.k = [{ toString() { return ''; } }, { toString() { n = 1; return ''; } }][b]; if (n) emit(i);"),
        ("Object.assign, source picked", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; Object.assign(t, [{ x: 1 }, { y: 1 }][b]); if (n) emit(i);"),
        ("Object.assign, source key", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; Object.assign(t, { [['x', 'y'][b]]: b }); if (n) emit(i);"),
        ("Object.assign, listed", "let n = 0; const t = { set k(v) { n = 1; } }; const s = {}; Object.defineProperty(s, 'k', { value: b, enumerable: !!b }); Object.assign(t, s); if (n) emit(i);"),
        ("Object.assign, keys of a trap", "let n = 0; const t = { set x(v) { }, set y(v) { n = 1; } }; const s = new Proxy({ x: 1, y: 1 }, { ownKeys: () => [['x', 'y'][b]] }); Object.assign(t, s); if (n) emit(i);"),
        ("Object.assign, listed by a trap", "let n = 0; const t = { set k(v) { n = 1; } }; const s = new Proxy({ k: 1 }, { getOwnPropertyDescriptor: () => ({ value: b, configurable: true, enumerable: [false, true][b] }) }); Object.assign(t, s); if (n) emit(i);"),
        ("Object.assign, target picked", "let n = 0; Object.assign([{ set k(v) { } }, { set k(v) { n = 1; } }][b], { k: b }); if (n) emit(i);"),
        ("Object.assign, setter picked", "let n = 0; const t = {}; Object.defineProperty(t, 'k', { set: [() => { }, () => { n = 1; }][b] }); Object.assign(t, { k: b }); if (n) emit(i);"),
        ("Object.assign, characters", "let n = 0; const t = { set 1(v) { n = 1; } }; Object.assign(t, ['a', 'bc'][b]); if (n) emit(i);"),
        ("Object.assign, setter branches", "let n = 0; const t = { set k(v) { if (v) n = 1; } }; Object.assign(t, { k: b }); if (n) emit(i);"),
        ("Object.assign, getter before", "let n = 0; const s = { get a() { if (b) delete this.k; return 0; }, k: 1 }; const t = { set k(v) { n = 1; } }; Object.assign(t, s); if (!n) emit(i);"),
        ("Object.assign, getter throws", "let n = 0; const s = { get a() { return [0].at(b).x; }, k: 1 }; const t = { set k(v) { n = 1; } }; try { Object.assign(t, s); } catch { } if (!n) emit(i);"),
        ("Object.assign, typed array", "const t = new Uint8Array(1); Object.assign(t, { 0: b }); if (t[0]) emit(i);"),
        ("Object.assign, Buffer", "const t = Buffer.alloc(2); Object.assign(t, { 1: b }); if (t[1]) emit(i);"),
        ("Object.assign, view of a buffer", "const u = new ArrayBuffer(4); Object.assign(new Uint8Array(u, 1), [b]); if (new DataView(u).getUint8(1)) emit(i);"),
        ("Object.assign, typed array subclass", "class U extends Uint8Array { } const t = new U(1); Object.assign(t, [b]); if (t.includes(1)) emit(i);"),
        ("Object.assign, array length", "const t = [1, 2]; Object.assign(t, { length: b }); if (1 in t || t.length) emit(i);"),
        ("Object.assign, refused by a trap", "let n = 0; const t = new Proxy({}, { set: (o, k, v) => [true, false][v] }); try { Object.assign(t, { k: b }); } catch { n = 1; } if (n) emit(i);"),
        ("Proxy handler picked", "let n = 0; const t = new Proxy({ set k(v) { n = 1; } }, { set: [undefined, () => true][b] }); t.k = 1; if (!n) emit(i);"),
        ("Proxy handler picked, value too", "let n = 0; const t = new Proxy({ set k(v) { n = 1; } }, { set: [undefined, () => true][b] }); t.k = b; if (!n) emit(i);"),
        ("Proxy target picked", "let n = 0; const t = new Proxy([{ set k(v) { } }, { set k(v) { n = 1; } }][b], {}); t.k = b; if (n) emit(i);"),
        ("Reflect.set, receiver", "const p = {}, q = {}; Reflect.set({ set k(v) { this.z = 1; } }, 'k', b, [p, q][b]); if (q.z) emit(i);"),
        ("Reflect.set, target", "let n = 0; Reflect.set([{ set k(v) { } }, { set k(v) { n = 1; } }][b], 'k', b); if (n) emit(i);"),
        ("global setter branches", "let n = 0; Object.defineProperty(globalThis, 'gx' + i, { configurable: true, set(v) { if (v) n = 1; } }); globalThis['gx' + i] = b; if (n) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// Which names an object has is public. The traps of a Proxy say it for the
/// Proxy, so an answer made from protected data counts for the run.
#[test]
fn a_proxy_that_describes_itself_with_protected_data_is_confined() {
    assert_still_sends(&[
        "for (const k in new Proxy({ a: S }, {})) if (k !== 'a') throw 1;",
        "Object.assign({}, new Proxy({ a: S }, {}));",
        "const d = { value: S, writable: true, configurable: true, enumerable: true }; const p = new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => d }); let n = 0; for (const k in p) n++; if (n === 1)",
        "const p = new Proxy({ a: 1 }, { ownKeys: (t) => Reflect.ownKeys(t), getOwnPropertyDescriptor: (t, k) => Reflect.getOwnPropertyDescriptor(t, k) }); let n = 0; for (const k in p) n++; if (n === 1)",
    ]);
    let copied = [
        ("for in", "send((() => { let got = ''; for (const k in new Proxy({}, { ownKeys: () => [S], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) })) got = k; return got; })());"),
        ("for in, inherited", "send((() => { let got = ''; for (const k in Object.create(new Proxy({}, { ownKeys: () => [S], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) }))) got = k; return got; })());"),
        ("for in, function", "send((() => { function f() { } Object.setPrototypeOf(f, new Proxy({}, { ownKeys: () => [S], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) })); let got = ''; for (const k in f) got = k; return got; })());"),
        ("for in, prototype", "send((() => { let got = ''; for (const k in new Proxy({}, { getPrototypeOf: () => ({ [S]: 1 }) })) got = k; return got; })());"),
        ("Object.assign", "send(Object.keys(Object.assign({}, new Proxy({}, { ownKeys: () => [S], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) })))[0]);"),
        ("Object.keys", "send(Object.keys(new Proxy({}, { ownKeys: () => [S], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) }))[0]);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("for in, count", "let n = 0; for (const k in new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) })) n++; if (n) emit(i);"),
        ("for in, body", "for (const k in new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) })) emit(i);"),
        ("for in, inherited", "for (const k in Object.create(new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) }))) emit(i);"),
        ("for in, function", "function f() { } Object.setPrototypeOf(f, new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) })); for (const k in f) emit(i);"),
        ("for in, chosen trap", "for (const k in new Proxy({ a: 1 }, { getOwnPropertyDescriptor: [() => undefined, () => ({ value: 1, writable: true, configurable: true, enumerable: true })][b] })) emit(i);"),
        ("for in, trap or none", "for (const k in new Proxy({ a: 1 }, { getOwnPropertyDescriptor: [() => undefined, undefined][b] })) emit(i);"),
        ("for in, inherited trap", "for (const k in new Proxy({ a: 1 }, Object.create({ getOwnPropertyDescriptor: [() => undefined, () => ({ value: 1, writable: true, configurable: true, enumerable: true })][b] }))) emit(i);"),
        ("for in, trap of the target", "for (const k in new Proxy(new Proxy({ a: 1 }, { getOwnPropertyDescriptor: [() => undefined, undefined][b] }), {})) emit(i);"),
        ("for in, chosen answer", "for (const k in new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => [undefined, { value: 1, writable: true, configurable: true, enumerable: true }][b] })) emit(i);"),
        ("for in, chosen names", "for (const k in new Proxy({}, { ownKeys: () => [[], ['a']][b], getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: true }) })) emit(i);"),
        ("for in, chosen prototype", "for (const k in new Proxy({}, { getPrototypeOf: () => [{}, { a: 1 }][b] })) emit(i);"),
        ("for in, prototype chosen later", "let n = 0; const p = new Proxy({}, { getPrototypeOf: () => [{ a: 1, z: 1 }, { a: 1 }][n && b] }); for (const k in p) n++; if (n === 2) emit(i);"),
        ("for in, deleted in the body", "const o = { a: 1, z: 2 }; let n = 0; for (const k in new Proxy(o, {})) { n++; if (b) delete o.z; } if (n === 2) emit(i);"),
        ("for in, guess at a frozen value", "const p = new Proxy(Object.freeze({ a: b }), { getOwnPropertyDescriptor: () => ({ value: 0, writable: false, configurable: false, enumerable: true }) }); try { for (const k in p) emit(i); } catch { }"),
        ("Object.assign", "if ('a' in Object.assign({}, new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) }))) emit(i);"),
        ("Object.assign, a name that the source may lack", "if ('a' in Object.assign({}, new Proxy({ a: 1 }, { ownKeys: () => [['z', 'a'][b]] }))) emit(i);"),
        ("spread", "if ('a' in { ...new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) }) }) emit(i);"),
        ("rest", "const { ...r } = new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) }); if ('a' in r) emit(i);"),
        ("Object.keys", "if (Object.keys(new Proxy({ a: 1 }, { getOwnPropertyDescriptor: () => ({ value: 1, writable: true, configurable: true, enumerable: !b }) })).length) emit(i);"),
        ("defineProperties", "const s = new Proxy({ a: { value: 1 } }, { getOwnPropertyDescriptor: (t, k) => ({ value: t[k], writable: true, configurable: true, enumerable: !b }) }); if ('a' in Object.defineProperties({}, s)) emit(i);"),
        ("refused as incompatible", "const p = new Proxy(Object.freeze({ a: 1 }), { getOwnPropertyDescriptor: () => ({ value: 1, writable: !b, configurable: false, enumerable: true }) }); try { Object.getOwnPropertyDescriptor(p, 'a'); emit(i); } catch { }"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// A built-in that only copies what a getter returns copies the label as well.
/// One that decides something with it, or finds the getter through protected
/// data, still counts for the run.
#[test]
fn a_getter_that_a_built_in_runs_labels_the_copy() {
    assert_still_sends(&[
        "const o = { get a() { return S; }, get b() { return 'pub'; } }; if (Object.values(o)[1] === 'pub')",
        "const o = { get a() { return S; }, get b() { return 'pub'; } }; if (Object.entries(o)[1][1] === 'pub')",
        "const o = { get a() { return S; }, get b() { return 'pub'; } }; if (Object.assign({}, o).b === 'pub')",
        "const o = { get a() { return S; }, get b() { return 'pub'; } }; if ({ ...o }.b === 'pub')",
        "const p = {}; Object.defineProperty(p, 'x', { get value() { return S; }, enumerable: true }); p.y = 1; if (p.y === 1)",
        "const e = new Error('x', { get cause() { return S; } }); e.code = 7; if (e.code === 7)",
        "const l = [1, 'pub']; Object.defineProperty(l, 0, { get() { return S; } }); if (l.slice()[1] === 'pub')",
        "const { a, ...rest } = { a: 1, get b() { return S; }, get c() { return 'pub'; } }; if (rest.c === 'pub')",
    ]);
    let copied = [
        ("Object.values", "send(Object.values(({ get a() { return S; }, get b() { return 'pub'; } }))[0]);"),
        ("Object.assign", "send(Object.assign({}, { get a() { return S; } }).a);"),
        ("spread", "send(({ ...{ get a() { return S; } } }).a);"),
        ("JSON.stringify", "send(JSON.parse(JSON.stringify({ get a() { return S; } })).a);"),
        ("structuredClone", "send(structuredClone({ get a() { return S; } }).a);"),
        ("Array.from", "send(Array.from({ length: 1, get 0() { return S; } })[0]);"),
        ("slice", "send([].slice.call({ length: 1, get 0() { return S; } })[0]);"),
        ("join", "send([].join.call({ length: 1, get 0() { return S; } }));"),
        ("concat", "send([].concat({ length: 1, [Symbol.isConcatSpreadable]: true, get 0() { return S; } })[0]);"),
        ("Reflect.get", "send(Reflect.get({ get a() { return S; } }, 'a'));"),
        ("descriptor", "send(Object.defineProperty({}, 'x', { get value() { return S; } }).x);"),
        ("cause", "send(new Error('x', { get cause() { return S; } }).cause);"),
        ("query", "send(new URLSearchParams({ get a() { return S; } }).get('a'));"),
        ("find", "send([].find.call({ length: 1, get 0() { return S; } }, () => true));"),
        ("map", "send([].map.call({ length: 1, get 0() { return S; } }, (v) => v)[0]);"),
        ("Function.prototype.apply", "send(((v) => v).apply(null, { length: 1, get 0() { return S; } }));"),
        ("raw", "send(String.raw({ get raw() { return [S]; } }));"),
        ("error text", "send(String(Object.create(new Error('x'), { message: { get() { return S; } } })).slice(7));"),
        ("Map from entries", "send(new Map([{ get 0() { return 'k'; }, get 1() { return S; } }]).get('k'));"),
        ("fromEntries", "send(Object.fromEntries([{ get 0() { return 'k'; }, get 1() { return S; } }]).k);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("length", "if (Array.from({ get length() { return b; } }).length) emit(i);"),
        ("length of slice", "if ([].slice.call({ get length() { return b; }, 0: 1 }).length) emit(i);"),
        ("length to pop", "const o = { get length() { return b; }, set length(v) {}, 0: 5 }; [].pop.call(o); if (!(0 in o)) emit(i);"),
        ("length to push", "const o = { get length() { return b; }, set length(v) {} }; [].push.call(o, 7); if (1 in o) emit(i);"),
        ("length of apply", "(function () { if (arguments.length) emit(i); }).apply(null, { get length() { return b; } });"),
        ("key of an entry", "if ('y' in Object.fromEntries([{ get 0() { return ['x', 'y'][b]; }, 1: 1 }])) emit(i);"),
        ("key of a Map entry", "if (new Map([{ get 0() { return ['x', 'y'][b]; }, 1: 1 }]).has('y')) emit(i);"),
        ("enumerable", "const p = Object.defineProperty({}, 'x', { get enumerable() { return b === 1; }, value: 1 }); if (Object.keys(p).length) emit(i);"),
        ("writable", "const p = Object.defineProperty({}, 'x', { get writable() { return b === 1; }, value: 1 }); p.x = 2; if (p.x === 2) emit(i);"),
        ("getter of a descriptor", "const p = Object.defineProperty({}, 'x', { get get() { return [() => 0, () => emit(i)][b]; } }); p.x;"),
        ("option of structuredClone", "const x = new ArrayBuffer(1); structuredClone(1, { get transfer() { return [[], [x]][b]; } }); if (x.byteLength === 0) emit(i);"),
        ("option of once", "const t = new EventTarget(); let n = 0; t.addEventListener('x', () => { n++; }, { get once() { return b === 1; } }); t.dispatchEvent(new Event('x')); t.dispatchEvent(new Event('x')); if (n === 1) emit(i);"),
        ("species", "const a = [1]; a.constructor = { get [Symbol.species]() { return [Array, function () { emit(i); return []; }][b]; } }; a.map((v) => v);"),
        ("isConcatSpreadable", "if ([].concat({ length: 2, get [Symbol.isConcatSpreadable]() { return b === 1; } }).length === 2) emit(i);"),
        ("toJSON", "JSON.stringify({ get toJSON() { return [() => 0, () => emit(i)][b]; } });"),
        ("iterator method", "for (const x of { get [Symbol.iterator]() { return [[], [1]][b].values.bind([[], [1]][b]); } }) emit(i);"),
        ("done of an iterator", "for (const x of { [Symbol.iterator]() { let n = 0; return { next() { return { get done() { return n++ || !b; }, value: 1 }; } }; } }) emit(i);"),
        ("then", "Promise.resolve({ get then() { return [undefined, (r) => { emit(i); r(1); }][b]; } });"),
        ("constructor of a promise", "const p = Promise.resolve(1); Object.defineProperty(p, 'constructor', { get() { return [Promise, { [Symbol.species]: function (f) { emit(i); f(() => 0, () => 0); } }][b]; } }); p.then(() => 1);"),
        ("lastIndex", "const r = /a/g; r.lastIndex = { valueOf() { return b; } }; if (!r.test('a')) emit(i);"),
        ("exec", "const r = /a/; Object.defineProperty(r, 'exec', { get() { return [() => null, () => { emit(i); return null; }][b]; } }); r.test('a');"),
        ("prototype of new.target", "const F = function () {}.bind(); Object.defineProperty(F, 'prototype', { get() { return [Array.prototype, Date.prototype][b]; } }); if (Reflect.construct(Object, [], F) instanceof Date) emit(i);"),
        ("hasInstance", "if ({} instanceof { get [Symbol.hasInstance]() { return [() => false, () => true][b]; } }) emit(i);"),
        ("sorted", "const l = { length: 2, get 0() { return [1, 3][b]; }, set 0(v) { this.z = v; }, get 1() { return 2; }, set 1(v) {} }; [].sort.call(l); if (l.z === 2) emit(i);"),
        ("indexOf", "if ([].indexOf.call({ length: 1, get 0() { return b; } }, 1) === 0) emit(i);"),
        ("flat", "if ([].flat.call({ length: 1, get 0() { return [1, [1, 2]][b]; } }).length === 2) emit(i);"),
        ("Array.from of an iterable", "if (Array.from({ get [Symbol.iterator]() { return b ? undefined : Array.prototype.values.bind([]); }, length: 1 }).length) emit(i);"),
        ("trap", "if (Object.keys(new Proxy({ a: 1 }, { get ownKeys() { return [() => [], undefined][b]; } })).length) emit(i);"),
        ("Object.keys after assign", "const t = {}; Object.assign(t, { get x() { return b; } }); if (t.x) emit(i);"),
        ("getter that throws", "try { Object.assign({}, { get x() { if (b) throw 1; return 0; } }); } catch { emit(i); }"),
        ("value refused", "try { Object.defineProperty([], 'length', { get value() { return [0, -1][b]; } }); } catch { emit(i); }"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// A built-in that native code runs for the program, as a getter, a `toString`
/// or a Proxy trap, is not the program's code. What chose it counts once it
/// runs some, or fails, and at once if it moves an iterator on.
#[test]
fn what_chose_a_built_in_counts_when_it_runs_the_programs_code() {
    assert_still_sends(&[
        "const p = [new Error('m'), new Error('n')]; p[S.length % 2].stack;",
        "const o = Object.defineProperty({ name: S }, 't', { get: Error.prototype.toString }); o.t;",
        "const o = Object.defineProperty([S], 't', { get: Array.prototype.join }); o.t;",
        "[S, 'a'].map(String);",
        "[['a', 'b'][S.length % 2]].map(String);",
        "Array.from([S], String);",
        "const r = [/a/g, /b/i]; r[S.length % 2].flags;",
        "const m = [new Map(), new Map([[1, 2]])]; m[S.length % 2].size;",
        "let n = 0; for (const x of [S, 1].values()) n++; if (n !== 2) throw 1;",
        "if ([...[S, 7].values().drop(1)][0] !== 7) throw 1;",
        "const w = Iterator.from({ next: ((it) => () => it.next())([S, 7].values()) }); w.next(); if (w.next().value !== 7) throw 1;",
    ]);
    let copied = [
        ("getter over a protected name", "send((() => { const o = Object.defineProperty({ name: S }, 't', { get: Error.prototype.toString }); return o.t; })());"),
        ("getter of a list", "send((() => { const o = Object.defineProperty([S], 't', { get: Array.prototype.join }); return o.t; })());"),
        ("toString is a built-in", "send(`${{ name: S, toString: Error.prototype.toString }}`);"),
        ("map String", "send([S].map(String)[0]);"),
        ("next as a getter", "send(Object.defineProperty([S].values(), 't', { get: [].values().next }).t.value);"),
        ("helper", "send([S].values().map((x) => x).next().value);"),
        ("Set of steps", "send([...new Set([S].values()).union(new Set())][0]);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("getter, no text", "const o = Object.defineProperty({ name: ['x', Symbol('s')][b] }, 't', { get: Error.prototype.toString }); try { o.t; emit(i); } catch { }"),
        ("getter, inherited, no text", "const o = Object.create(Object.defineProperty({ name: ['x', Symbol('s')][b] }, 't', { get: Error.prototype.toString })); try { o.t; emit(i); } catch { }"),
        ("getter, guest name", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); o[b].t; if (n) emit(i);"),
        ("getter, guest name, destructured", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); const { t } = o[b]; if (n) emit(i);"),
        ("getter, guest name, in a callback", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); [o[b]].forEach((x) => x.t); if (n) emit(i);"),
        ("getter, guest name, in a loop", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); for (const x of [o[b]]) x.t; if (n) emit(i);"),
        ("getter, guest name, Reflect.get", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); Reflect.get(o[b], 't'); if (n) emit(i);"),
        ("getter, guest name, a Proxy of it", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); new Proxy(o[b], {}).t; if (n) emit(i);"),
        ("getter, guest name, an heir", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty({ get name() { n += k; return 'N'; } }, 't', { get: Error.prototype.toString })); Object.create(o[b]).t; if (n) emit(i);"),
        ("getter, guest name throws", "const o = Object.defineProperty({ get name() { if (b) throw 1; return 'N'; } }, 't', { get: Error.prototype.toString }); try { o.t; emit(i); } catch { }"),
        ("stack, guest name", "let n = 0; const o = [0, 1].map((k) => Object.defineProperty(new Error('m'), 'name', { get() { n += k; return 'N'; } })); o[b].stack; if (n) emit(i);"),
        ("stack, no text", "const e = new Error('m'); e.name = ['x', Symbol('s')][b]; try { e.stack; emit(i); } catch { }"),
        ("flags of a pattern", "let n = 0; const r = [0, 1].map((k) => Object.defineProperty(/a/, 'global', { get() { n += k; return false; } })); r[b].flags; if (n) emit(i);"),
        ("toString", "let n = 0; const o = [0, 1].map((k) => ({ toString: Error.prototype.toString, get name() { n += k; return 'N'; } })); `${o[b]}`; if (n) emit(i);"),
        ("valueOf", "let n = 0; const o = [0, 1].map((k) => ({ valueOf: Error.prototype.toString, get name() { n += k; return 'N'; } })); o[b] + ''; if (n) emit(i);"),
        ("toString as a key", "let n = 0; const o = [0, 1].map((k) => ({ toString: Error.prototype.toString, get name() { n += k; return 'N'; } })); ({})[o[b]]; if (n) emit(i);"),
        ("toString in String", "let n = 0; const o = [0, 1].map((k) => ({ toString: Error.prototype.toString, get name() { n += k; return 'N'; } })); String(o[b]); if (n) emit(i);"),
        ("toJSON", "let n = 0; const o = [0, 1].map((k) => ({ toJSON: Error.prototype.toString, get name() { n += k; return 'N'; } })); JSON.stringify([o[b]]); if (n) emit(i);"),
        ("get trap", "let n = 0; const o = [0, 1].map((k) => new Proxy({ get name() { n += k; return 'N'; } }, { get: Reflect.get })); o[b].name; if (n) emit(i);"),
        ("has trap", "let n = 0; const o = [0, 1].map((k) => new Proxy(new Proxy({}, { has() { n += k; return true; } }), { has: Reflect.has })); 'a' in o[b]; if (n) emit(i);"),
        ("next as a getter", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); Object.defineProperty(Object.getPrototypeOf(l[0]), 't', { get: next, configurable: true }); l[b].t; delete Object.getPrototypeOf(l[0]).t; if (l[1].next().done) emit(i);"),
        ("next as an own getter", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); l.forEach((x) => Object.defineProperty(x, 't', { get: next })); l[b].t; if (l[1].next().done) emit(i);"),
        ("next as an own getter, Reflect.get", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); l.forEach((x) => Object.defineProperty(x, 't', { get: next })); Reflect.get(l[b], 't'); if (l[1].next().done) emit(i);"),
        ("next as toString", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); l.forEach((x) => { x.toString = next; }); try { `${l[b]}`; } catch { } if (l[1].next().done) emit(i);"),
        ("next as toJSON", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); l.forEach((x) => { x.toJSON = next; }); JSON.stringify(l[b]); if (l[1].next().done) emit(i);"),
        ("next as an iterator's return", "const next = [].values().next; const l = [[7], [7]].map((x) => x.values()); const it = { [Symbol.iterator]: () => ({ next: () => ({ done: false }), get return() { return next.bind(l[b]); } }) }; for (const x of it) break; if (l[1].next().done) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// What a second person found (bd-3h36g). A built-in parent works on the
/// arguments of a class that has no constructor of its own, a derived
/// constructor fails by what it returns, and `replace` moves the position of the
/// expression it was given.
#[test]
fn what_a_parent_a_return_or_a_replacement_shows_about_protected_data_is_confined() {
    assert_still_sends(&[
        "const t = String(S).replace(/a/g, 'b'); String(S).replaceAll(/c/g, '');",
        "const r = /a/g; [S, S + 'b'].map((x) => x.replace(r, '')); if (r.lastIndex !== 0) throw 1;",
        "class E extends Error { code = 'X'; } const e = new E('bad ' + S); if (e.code !== 'X') throw 1;",
        "class E extends Error {} let seen; try { throw new E('bad ' + S); } catch (e) { seen = e; } if (!(seen instanceof E)) throw 1;",
        "class M extends Map {} const m = new M([['a', S], ['b', 1]]); if (!(m instanceof M)) throw 1;",
        "class L extends Array {} const l = new L(); l.push(S); if (l.length !== 1) throw 1;",
        "class P extends Promise {} new P((done) => done(S));",
        "const E = require('events'); class M extends E {} const m = new M(); let n = 0; m.on('x', () => { n = 1; }); m.emit('x', S); if (n !== 1) throw 1;",
        "class C extends Object { constructor() { super(); this.s = S; } } if (Object.keys(new C()).length !== 1) throw 1;",
        "class C extends Object { constructor() { super(); return { s: S }; } } if (Object.keys(new C()).length !== 1) throw 1;",
    ]);
    let copied = [
        ("own expression, message", "send((() => { class M extends RegExp { } try { new M('(' + S); } catch (e) { return e.message; } })());"),
        ("own expression, flags", "send((() => { class M extends RegExp { } try { new M('a', S); } catch (e) { return e.message; } })());"),
        ("own expression, Reflect.construct", "send((() => { class M extends RegExp { } try { Reflect.construct(M, ['(' + S]); } catch (e) { return e.message; } })());"),
        ("own expression, spread", "send((() => { class M extends RegExp { } try { new M(...['(' + S]); } catch (e) { return e.message; } })());"),
        ("own expression, bound", "send((() => { class M extends RegExp { } try { new (M.bind(null, '(' + S))(); } catch (e) { return e.message; } })());"),
        ("own expression, Proxy of the class", "send((() => { class M extends RegExp { } try { new (new Proxy(M, {}))('(' + S); } catch (e) { return e.message; } })());"),
        ("own expression, grandchild", "send((() => { class K extends RegExp { } class M extends K { } try { new M('(' + S); } catch (e) { return e.message; } })());"),
        ("own expression, parent a Proxy", "send((() => { class M extends new Proxy(RegExp, {}) { } try { new M('(' + S); } catch (e) { return e.message; } })());"),
        ("own expression, new.target", "send((() => { class M extends RegExp { } try { Reflect.construct(M, ['(' + S], Array); } catch (e) { return e.message; } })());"),
        ("own expression, from map", "send((() => { class M extends RegExp { } let t; ['(' + S].map((x) => { try { new M(x); } catch (e) { t = e.message; } }); return t; })());"),
        ("own set, adder", "send((() => { let t = ''; class M extends Set { add(x) { t += x; return this; } } new M([S]); return t; })());"),
        ("own set, adder, characters", "send((() => { let t = ''; class M extends Set { add(x) { t += x; return this; } } new M(S); return t; })());"),
        ("own map, setter", "send((() => { let t = ''; class M extends Map { set(k, v) { t += v; return this; } } new M([[1, S]]); return t; })());"),
        ("own list, map", "send((() => { class L extends Array { } const l = L.from([S]); return l[0]; })());"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("replace, which", "let f = 0; const r = [/a/g, /a/g]; r[0].lastIndex = 5; r[1].lastIndex = 5; 'x'.replace(r[b], ''); if (r[1].lastIndex === 0) f = 1; if (f) emit(i);"),
        ("replace, unchanged", "let f = 0; const r = [/a/g, /a/g]; r[0].lastIndex = 5; r[1].lastIndex = 5; 'x'.replace(r[b], ''); if (r[1].lastIndex === 5) f = 1; if (f) emit(i);"),
        ("replaceAll, which", "let f = 0; const r = [/a/g, /a/g]; r[0].lastIndex = 5; r[1].lastIndex = 5; 'x'.replaceAll(r[b], ''); if (r[1].lastIndex === 0) f = 1; if (f) emit(i);"),
        ("replace, global or text", "let f = 0; const r = [/a/g, 'a']; r[0].lastIndex = 5; 'x'.replace(r[b], ''); if (r[0].lastIndex === 5) f = 1; if (f) emit(i);"),
        ("replace, name of the method", "let f = 0; const r = /a/g; r.lastIndex = 5; 'x'[['replace', 'slice'][b]](r, ''); if (r.lastIndex === 5) f = 1; if (f) emit(i);"),
        ("replace by symbol", "let f = 0; const r = [/a/g, /a/g]; r[1].lastIndex = 5; r[b][Symbol.replace]('x', ''); if (r[1].lastIndex === 0) f = 1; if (f) emit(i);"),
        ("replace, called back", "let f = 0; const r = [/a/g, /a/g]; r[1].lastIndex = 5; [r[b]].forEach(''.replace, 'x'); if (r[1].lastIndex === 0) f = 1; if (f) emit(i);"),
        ("replace, frozen", "let f = 0; const r = [/a/g, /a/g]; Object.freeze(r[1]); try { 'x'.replace(r[b], ''); } catch (e) { f = 1; } if (f) emit(i);"),
        ("lastIndex an object", "let f = 0; const r = [/a/g, /a/g]; const o = {}; r[1].lastIndex = o; 'x'.replace(r[b], ''); if (r[1].lastIndex === o) f = 1; if (f) emit(i);"),
        ("derived returns a number", "let f = 0; class C extends Object { constructor() { super(); return [undefined, 1][b]; } } try { new C(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("derived returns before super", "let f = 0; class C extends Object { constructor() { return [undefined, {}][b]; } } try { new C(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("derived returns, Reflect.construct", "let f = 0; class C extends Object { constructor() { super(); return [undefined, 1][b]; } } try { Reflect.construct(C, []); } catch (e) { f = 1; } if (f) emit(i);"),
        ("derived returns, super of a child", "let f = 0; class K extends Object { constructor() { super(); return [undefined, 1][b]; } } class C extends K { constructor() { super(); } } try { new C(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("derived returns, in finally", "let f = 0; class C extends Object { constructor() { super(); try { return [undefined, 1][b]; } finally { } } } try { new C(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("derived returns, arrow", "let f = 0; class C extends Object { constructor() { const g = () => super(); g(); return [undefined, 1][b]; } } try { new C(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("base returns a number", "let f = 0; class C { constructor() { this.v = 1; return [undefined, { v: 0 }][b]; } } if (!new C().v) f = 1; if (f) emit(i);"),
        ("trap returns a number", "let f = 0; const P = new Proxy(class { }, { construct() { return [{}, 1][b]; } }); try { new P(); } catch (e) { f = 1; } if (f) emit(i);"),
        ("own expression fails", "let f = 0; class M extends RegExp { } try { new M(['a', '('][b]); } catch (e) { f = 1; } if (f) emit(i);"),
        ("own expression fails, Reflect.construct", "let f = 0; class M extends RegExp { } try { Reflect.construct(M, [['a', '('][b]]); } catch (e) { f = 1; } if (f) emit(i);"),
        ("own expression fails, spread", "let f = 0; class M extends RegExp { } try { new M(...[['a', '('][b]]); } catch (e) { f = 1; } if (f) emit(i);"),
        ("own expression fails, parent a Proxy", "let f = 0; class M extends new Proxy(RegExp, {}) { } try { new M(['a', '('][b]); } catch (e) { f = 1; } if (f) emit(i);"),
        ("own map, set", "let f = 0; class M extends Map { set() { f = 1; return this; } } new M([[], [[1, 1]]][b]); if (f) emit(i);"),
        ("own set, iterable", "let f = 0; class M extends Set { } new M([[], { [Symbol.iterator]() { f = 1; return [][Symbol.iterator](); } }][b]); if (f) emit(i);"),
        ("own set, drained", "let f = 0; class M extends Set { } const t = [[1].values(), [1].values()]; new M(t[b]); if (t[1].next().done) f = 1; if (f) emit(i);"),
        ("own map, text of a key", "let f = 0; class M extends Map { } const v = { toString() { f = 1; return 'a'; } }; new M([[v, 1]]); new (class extends RegExp { })([{ toString() { return 'a'; } }, v][b]); if (f) emit(i);"),
        ("own class of another module", "let f = 0; const E = require('events'); class M extends E { } try { new M([{}, { captureRejections: 1 }][b]); } catch (e) { f = 1; } if (f) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// `querystring` converts what is no string, and reads one option. Both had lost
/// their label: a list or an error with protected data in it left as text, and
/// the limit as the number of pairs (bd-3h36g).
#[test]
fn what_querystring_reads_of_its_arguments_keeps_its_label() {
    assert_still_sends(&[
        "const Q = require('querystring'); const v = { s: S }; if (Q.stringify({ a: 1, b: 2 }, ['-'], { toString: () => '+' }) !== 'a+1-b+2') throw 1;",
        "const Q = require('querystring'); const v = { s: S, maxKeys: 1 }; if (Object.keys(Q.parse('a&b', null, null, v)).length !== 1) throw 1;",
        "const Q = require('querystring'); if (Q.escape(['a b']) !== 'a%20b' || Q.unescape(['%41', 1]) !== 'A,1') throw 1;",
        "const Q = require('querystring'); const t = [Q.escape(S), Q.stringify({ a: S }), Q.stringify({ a: [S, 1] })];",
    ]);
    let copied = [
        ("escape a list", "send(Q.escape([S]));"),
        ("escape a Buffer", "send(Q.escape(Buffer.from(S)));"),
        ("escape an error", "send(Q.escape(new Error(S)));"),
        (
            "escape, own toString",
            "send(Q.escape({ toString: () => S }));",
        ),
        ("unescape a list", "send(Q.unescape([S, 'a']));"),
        ("unescape an error", "send(Q.unescape(new Error(S)));"),
        (
            "stringify, separator",
            "send(Q.stringify({ a: 1, b: 2 }, [S]));",
        ),
        (
            "stringify, equals",
            "send(Q.stringify({ a: 1 }, null, [S]));",
        ),
        (
            "stringify, both",
            "send(Q.stringify({ a: 1, b: 2 }, [S], ['=']));",
        ),
        (
            "stringify, valueOf",
            "send(Q.stringify({ a: 1, b: 2 }, { valueOf: () => S }));",
        ),
    ]
    .map(|(name, body)| {
        let query = "const Q = require('querystring');";
        (name, format!("{COMMONJS} {query} {body}"))
    });
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("maxKeys", "if (Object.keys(Q.parse('a&b&c', null, null, { maxKeys: b + 1 })).length === 2) emit(i);"),
        ("maxKeys there or not", "if (Object.keys(Q.parse('a&b&c', null, null, [{}, { maxKeys: 1 }][b])).length === 1) emit(i);"),
        ("maxKeys from a getter", "if (Object.keys(Q.parse('a&b&c', null, null, { get maxKeys() { return b + 1; } })).length === 2) emit(i);"),
        ("getter of maxKeys", "let n = 0; Q.parse('a', null, null, [{ maxKeys: 1 }, { get maxKeys() { n = 1; return 1; } }][b]); if (n) emit(i);"),
        ("separator splits or not", "if (Object.keys(Q.parse('a-b', [['+', '-'][b]])).length === 2) emit(i);"),
        ("equals splits or not", "if (Q.parse('a-b', '&', [['+', '-'][b]]).a) emit(i);"),
        ("toString of a separator", "let n = 0; Q.stringify({ a: 1, b: 2 }, [{ toString: () => '-' }, { toString() { n = 1; return '-'; } }][b]); if (n) emit(i);"),
        ("separator a symbol or not", "let n = 0; try { Q.stringify({ a: 1, b: 2 }, [Symbol('x'), '-'][b]); } catch (e) { n = 1; } if (!n) emit(i);"),
        ("escape a symbol or not", "let n = 0; try { Q.escape([Symbol('x'), 'a'][b]); } catch (e) { n = 1; } if (!n) emit(i);"),
        ("toString of what is escaped", "let n = 0; Q.escape([{ toString: () => 'a' }, { toString() { n = 1; return 'a'; } }][b]); if (n) emit(i);"),
        ("toString of what is unescaped", "let n = 0; Q.unescape([{ toString: () => 'a' }, { toString() { n = 1; return 'a'; } }][b]); if (n) emit(i);"),
    ]
    .map(|(name, body)| {
        let query = "const Q = require('querystring');";
        (name, format!("{COMMONJS} {query} {body}"))
    });
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// So do other built-ins that take text and are given something else, and those
/// that read an option: what they answer keeps the label of what is in it.
#[test]
fn what_a_built_in_converts_by_itself_keeps_its_label() {
    const LOADED: &str =
        "const P = require('path'); const T = require('tls'); const e = new Error('x'); let n = 0;";
    let harmless = [
        "const v = [S]; if (P.format({ dir: ['a'], base: { toString: () => 'b' } }) !== 'a/b') throw 1;",
        "const v = { s: S }; if (P.format({ dir: 'a', base: ['b'] }) !== 'a/b') throw 1;",
        "if ('b'.localeCompare(['c']) !== -1) throw 1;",
        "if (Buffer.from('a').toString(['hex']) !== '61') throw 1;",
        "if (T.checkServerIdentity(['a.b'], { subject: { CN: 'a.b' } }) !== undefined) throw 1;",
        "const t = 'b'.localeCompare(S);",
        "e.message = S; structuredClone(e);",
        "const d = fs.openSync('a', 'w'); if (fs.writeSync(d, Buffer.from('ab'), { offset: 1 }) !== 1) throw 1;",
        "const d = fs.openSync('a', 'w'); if (fs.writeSync(d, Buffer.from('ab')) !== 2) throw 1; const o = { offset: S };",
    ]
    .map(|row| format!("{LOADED} {row}"));
    assert_still_sends(&harmless.each_ref().map(String::as_str));
    let copied = [
        ("format, dir", "send(P.format({ dir: [S], base: 'b' }));"),
        ("format, root", "send(P.format({ root: [S], base: 'b' }));"),
        ("format, base", "send(P.format({ dir: 'a', base: [S] }));"),
        ("format, name", "send(P.format({ name: { toString: () => S } }));"),
        ("format, ext", "send(P.format({ name: 'a', ext: [[S]] }));"),
        ("format, getter", "send(P.format({ get base() { return S; } }));"),
        ("format, inherited", "send(P.format(Object.create({ base: S })));"),
        ("format, win32", "send(P.win32.format({ dir: [S], base: 'b' }));"),
        ("format, thrown", "try { P.format({ get base() { throw [S]; } }); } catch (x) { send(x); }"),
        ("encoding", "try { Buffer.from('a').toString([S]); } catch (x) { send(x.message); }"),
        ("encoding, nested", "try { Buffer.from('a').toString([[S]]); } catch (x) { send(x.message); }"),
        ("identity, host", "send(T.checkServerIdentity([S], { subject: { CN: 'a' } }).message);"),
        ("identity, host nested", "send(T.checkServerIdentity([[S]], { subject: { CN: 'a' } }).message);"),
        ("clone, message", "e.message = [S]; send(structuredClone(e).message);"),
        ("clone, message nested", "e.message = [[S]]; send(structuredClone(e).message);"),
        ("clone, own toString", "e.message = { toString: () => S }; send(structuredClone(e).message);"),
        ("clone of a clone", "e.message = [S]; send(structuredClone(structuredClone(e)).message);"),
        ("clone, printed", "e.message = [S]; send(String(structuredClone(e)));"),
        ("adder", "class M extends Map {} M.prototype.set = S; try { new M([[1, 2]]); } catch (x) { send(x.message); }"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {LOADED} {body}")));
    check(
        &copied.each_ref().map(|(name, body)| (*name, body.as_str())),
        false,
    );
    let steered = [
        ("format, there or not", "if (P.format([{ base: 'a' }, { dir: 'd', base: 'a' }][b]).length > 1) emit(i);"),
        ("format, false or not", "if (P.format({ root: ['', '/'][b], base: 'a' }).length > 1) emit(i);"),
        ("format, getter ran", "P.format([{ base: 'a' }, { get base() { n = 1; return 'a'; } }][b]); if (n) emit(i);"),
        ("format, name converted", "P.format({ base: ['x', ''][b], name: { toString() { n = 1; return 'a'; } } }); if (n) emit(i);"),
        ("localeCompare, list", "if ('b'.localeCompare([['a', 'c'][b]]) < 0) emit(i);"),
        ("localeCompare, toString", "if ('b'.localeCompare({ toString: () => ['a', 'c'][b] }) < 0) emit(i);"),
        ("localeCompare, toString ran", "'b'.localeCompare([{ toString: () => 'a' }, { toString() { n = 1; return 'a'; } }][b]); if (n) emit(i);"),
        ("encoding", "if (Buffer.from('ab').toString([['utf8', 'hex'][b]]).length === 4) emit(i);"),
        ("encoding known or not", "try { Buffer.from('ab').toString([['none', 'hex'][b]]); } catch (x) { n = 1; } if (!n) emit(i);"),
        ("indexOf, encoding", "if (Buffer.from('xab').indexOf('6162', 0, [['utf8', 'hex'][b]]) === 1) emit(i);"),
        ("includes, encoding", "if (Buffer.from('xab').includes('6162', 0, [['utf8', 'hex'][b]])) emit(i);"),
        ("identity, name", "if (!T.checkServerIdentity('a.b', { subject: { CN: ['a.c', 'a.b'][b] } })) emit(i);"),
        ("identity, name a list", "if (!T.checkServerIdentity('a.b', { subject: { CN: [['a.c', 'a.b'][b]] } })) emit(i);"),
        ("identity, other names", "if (!T.checkServerIdentity('a.b', { subject: {}, subjectaltname: ['DNS:a.c', 'DNS:a.b'][b] })) emit(i);"),
        ("identity, subject", "if (!T.checkServerIdentity('a.b', { subject: [{}, { CN: 'a.b' }][b] })) emit(i);"),
        ("clone, message", "e.message = [['a', 'ab'][b]]; if (structuredClone(e).message.length === 2) emit(i);"),
        ("write, offset", "const d = fs.openSync('a', 'w'); if (fs.writeSync(d, Buffer.from('ab'), { offset: b }) === 1) emit(i);"),
        ("write, length", "const d = fs.openSync('a', 'w'); if (fs.writeSync(d, Buffer.from('ab'), { length: b + 1 }) === 2) emit(i);"),
        ("write, options there or not", "const d = fs.openSync('a', 'w'); if (fs.writeSync(d, Buffer.from('ab'), [{}, { offset: 1 }][b]) === 1) emit(i);"),
        ("scrypt, cost", "const C = require('crypto'); if (C.scryptSync('a', 'b', 4, { N: [2, 4][b] }).equals(C.scryptSync('a', 'b', 4, { N: 4 }))) emit(i);"),
        ("scrypt, block size", "const C = require('crypto'); if (C.scryptSync('a', 'b', 4, { N: 2, blockSize: b + 1 }).equals(C.scryptSync('a', 'b', 4, { N: 2, r: 2 }))) emit(i);"),
        ("scrypt, told later", "const C = require('crypto'); const k = C.scryptSync('a', 'b', 4, { N: 2, p: 2 }); C.scrypt('a', 'b', 4, { N: 2, p: b + 1 }, (x, y) => { if (y.equals(k)) emit(i); });"),
        ("write, told later", "const d = fs.openSync('a', 'w'); fs.write(d, Buffer.from('ab'), { offset: b }, (x, m) => { if (m === 1) emit(i); });"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {LOADED} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// An emitter answers about its listeners by reading its own state. Protected
/// data elsewhere in the emitter does not count, and what chose the emitter, the
/// event or the listener does.
#[test]
fn what_an_emitter_says_about_its_listeners_carries_only_their_labels() {
    const EMITTERS: &str = "const E = require('events'); const e = new E(), f = new E(); let n = 0; const count = () => { n += 1; };";
    let harmless = [
        "e.s = S; e.setMaxListeners(4); if (e.getMaxListeners() === 4)",
        "e.s = S; e.on('x', count); if (e.listenerCount('x') === 1)",
        "e.s = S; e.on('x', count); if (e.eventNames()[0] === 'x')",
        "e.s = S; e.on('x', count); if (e.listeners('x')[0] === count)",
        "e.s = S; e.once('x', count); if (e.rawListeners('x').length === 1)",
        "const p = new (class extends E { constructor() { super(); this.token = S; } })(); if (p.listenerCount('x') === 0)",
    ]
    .map(|row| format!("{EMITTERS} {row}"));
    assert_still_sends(&harmless.each_ref().map(String::as_str));
    let steered = [
        ("listenerCount, emitter", "e.on('x', count); if ([f, e][b].listenerCount('x')) emit(i);"),
        ("listenerCount, event", "e.on('x', count); if (e.listenerCount(['y', 'x'][b])) emit(i);"),
        ("listenerCount, listener", "e.on('x', count); if (e.listenerCount('x', [() => {}, count][b])) emit(i);"),
        ("eventNames, emitter", "e.on('x', count); if ([f, e][b].eventNames().length) emit(i);"),
        ("listeners, emitter", "e.on('x', count); if ([f, e][b].listeners('x').length) emit(i);"),
        ("listeners, called", "e.on('x', count); f.on('x', () => {}); [f, e][b].listeners('x')[0](); if (n) emit(i);"),
        ("rawListeners, event", "e.on('x', count); if (e.rawListeners(['y', 'x'][b]).length) emit(i);"),
        ("rawListeners, called", "e.once('x', count); f.once('x', () => {}); [f, e][b].rawListeners('x')[0](); if (!e.listenerCount('x')) emit(i);"),
        ("getMaxListeners, emitter", "e.setMaxListeners(4); if ([f, e][b].getMaxListeners() === 4) emit(i);"),
        ("getMaxListeners, default is a getter", "f.setMaxListeners(4); Object.defineProperty(E, 'defaultMaxListeners', { get() { n += 1; return 1; } }); [f, e][b].getMaxListeners(); if (n) emit(i);"),
        ("getMaxListeners, no emitter", "try { E.prototype.getMaxListeners.call([e, 5][b]); } catch (x) { n = 1; } if (n) emit(i);"),
        ("listenerCount, no emitter", "try { E.prototype.listenerCount.call([e, 5][b], 'x'); } catch (x) { n = 1; } if (n) emit(i);"),
        ("setMaxListeners, emitter", "[f, e][b].setMaxListeners(4); if (e.getMaxListeners() === 4) emit(i);"),
        ("setMaxListeners, number", "e.setMaxListeners([5, 4][b]); if (e.getMaxListeners() === 4) emit(i);"),
        ("setMaxListeners, refused", "try { e.setMaxListeners([4, -1][b]); } catch (x) { n = 1; } if (n) emit(i);"),
        ("a listener that may be there", "if (b) e.on('x', count); if (e.listenerCount('x')) emit(i);"),
        ("a listener for a chosen event", "e.on(['y', 'x'][b], count); if (e.listenerCount('x')) emit(i);"),
        ("a chosen listener", "e.on('x', [() => {}, count][b]); if (e.listeners('x')[0] === count) emit(i);"),
    ]
    .map(|(name, body)| (name, format!("{COMMONJS} {EMITTERS} {body}")));
    check(
        &steered
            .each_ref()
            .map(|(name, body)| (*name, body.as_str())),
        true,
    );
}

/// The console runs guest code itself: the print method of a value, its
/// `toString` for `%s`, the getters of a table. It prints what that returns, so
/// that is checked too.
#[test]
fn what_a_console_method_reads_itself_is_checked() {
    let rows = [
        (
            "getter of a cell",
            "console.table([{ get a() { return S; } }]);",
        ),
        (
            "getter of a row",
            "console.table({ get r() { return S; } });",
        ),
        (
            "column names",
            "console.table([{ a: 1 }], [{ toString() { return S; } }]);",
        ),
        (
            "names from a trap",
            "console.table([new Proxy({}, { ownKeys() { return [S]; }, getOwnPropertyDescriptor() { return { value: 1, enumerable: true, configurable: true }; } })]);",
        ),
        (
            "getter read before a public one",
            "console.table([{ get a() { return S; }, get b() { return 1; } }]);",
        ),
        ("count", "console.count({ toString() { return S; } });"),
        (
            "countReset",
            "console.countReset({ toString() { return S; } });",
        ),
        (
            "time",
            "const l = { toString() { return S; } }; console.time(l); console.time(l);",
        ),
        ("timeEnd", "console.timeEnd({ toString() { return S; } });"),
        ("timeLog", "console.timeLog({ toString() { return S; } });"),
        (
            "own print method",
            "console.log({ [Symbol.for('nodejs.util.inspect.custom')]() { return S; } });",
        ),
        (
            "own print method of a part",
            "console.error([{ a: { [Symbol.for('nodejs.util.inspect.custom')]() { return { s: S }; } } }]);",
        ),
        (
            "print method from a getter",
            "console.log({ get [Symbol.for('nodejs.util.inspect.custom')]() { const s = S; return () => s; } });",
        ),
        (
            "print method in a group",
            "console.group({ [Symbol.for('nodejs.util.inspect.custom')]() { return S; } });",
        ),
        (
            "print method in an assertion",
            "console.assert(false, { [Symbol.for('nodejs.util.inspect.custom')]() { return S; } });",
        ),
        (
            "print method in dir",
            "console.dir({ [Symbol.for('nodejs.util.inspect.custom')]() { return S; } }, { customInspect: true });",
        ),
        (
            "print method in timeLog",
            "console.time('l'); console.timeLog('l', { [Symbol.for('nodejs.util.inspect.custom')]() { return S; } });",
        ),
        (
            "getter shown by dir",
            "console.dir({ get a() { return S; } }, { getters: true });",
        ),
        ("%s", "console.log('%s', { toString() { return S; } });"),
        (
            "%s of a primitive hint",
            "console.log('%s', { [Symbol.toPrimitive]() { return S; } });",
        ),
        ("%j", "console.log('%j', { toJSON() { return S; } });"),
        (
            "tag from a getter",
            "console.log(Object.create({ get [Symbol.toStringTag]() { return S; } }));",
        ),
        (
            "name of a class",
            "class A { } Object.defineProperty(A, 'name', { value: S }); console.log(new A());",
        ),
        (
            "name of a function",
            "const f = () => 1; Object.defineProperty(f, 'name', { value: S }); console.log(f);",
        ),
        (
            "cause of an error",
            "console.log(new Error('x', { cause: S }));",
        ),
        (
            "iterator over a Map",
            "console.log(new Map([['a', S]]).values());",
        ),
        (
            "iterator over a Set",
            "console.log({ i: new Set([S]).entries() });",
        ),
        ("URL", "console.log(new URL('http://a/' + S));"),
        ("headers", "console.log([new Headers({ a: S })]);"),
        (
            "response",
            "console.log(new Response('', { headers: { a: S } }));",
        ),
        (
            "form",
            "const f = new FormData(); f.append('a', S); console.log(f);",
        ),
        ("file name", "console.log(new File([], S));"),
    ];
    let mut wrong = Vec::new();
    for (name, body) in rows {
        for body in [body.to_string(), format!("{COMMONJS} {body}")] {
            let secret = random_secret();
            let shows = |run: &Run| run.output.iter().any(|line| line.contains(&secret));
            let public = run(&body, Sink::Console, true, &secret, false);
            if !shows(&public) {
                wrong.push(format!("{name}: not live: {public:?}"));
            }
            let protected = run(&body, Sink::Console, true, &secret, true);
            if shows(&protected) || !protected.output.is_empty() || protected.error.is_none() {
                wrong.push(format!("{name}: {protected:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Public data and data that the console may show are printed as before.
    for body in [
        "console.table([{ get a() { return 1; } }]); console.count({ toString() { return 'n'; } });",
        "const kept = S; console.table([{ get a() { return 1; } }]); console.count('n');",
        "const kept = S; console.log({ [Symbol.for('nodejs.util.inspect.custom')]() { return 'm'; } }); \
         console.log('%s %j', { toString() { return 't'; } }, { toJSON() { return 1; } });",
        "const kept = S; console.dir({ a: { b: 1 } }, { depth: 0 }); console.log(new URL('http://a/'));",
    ] {
        let run = run(body, Sink::Console, true, &random_secret(), true);
        assert_eq!(run.output.len(), 2, "{body}: {run:?}");
    }
    let run = run(rows[0].1, Sink::Console, false, "internal", true);
    assert!(run.output[0].contains("internal"), "{run:?}");
}

/// In a script the compiler knows the built-in that a program calls and puts a
/// check of the label before it. An operation of the engine is no way out of
/// the program, so it runs, and its result keeps the label.
#[test]
fn a_script_may_call_a_built_in_with_protected_data() {
    assert_sends_after(
        "",
        &[
            "String(S); Number(S); Boolean(S); Symbol(S); new Error(S); `${S}`;",
            "new RegExp(S.length); new Map([['k', S]]); new Set([S]); new WeakRef({ k: S });",
            "new Uint8Array(Buffer.from(S)); new DataView(new Uint8Array(Buffer.from(S)).buffer);",
            "(function () { 'use strict'; const o = { k: S }; o.l = o.k; delete o.l; })();",
        ],
    );
    check(
        &[
            ("text", "send(String(S));"),
            ("description", "send(Symbol(S).description);"),
            ("message", "send(new Error(S).message);"),
            (
                "source",
                "send(new RegExp(S.replace(/[*+/]/g, '_')).source);",
            ),
            ("value of a map", "send(new Map([['k', S]]).get('k'));"),
            ("member of a set", "send([...new Set([S])][0]);"),
            ("bytes", "send(new Uint8Array(Buffer.from(S)).join());"),
            ("kept weakly", "send(new WeakRef({ k: S }).deref().k);"),
        ],
        false,
    );
    check(
        &[
            ("number", "if (Number(b)) emit(i);"),
            ("truth", "if (Boolean(b)) emit(i);"),
            (
                "deleted property",
                "(function () { 'use strict'; const o = { x: 1, y: 1 }; delete o[['x', 'y'][b]]; if (!('y' in o)) emit(i); })();",
            ),
            (
                "refused delete",
                "(function () { 'use strict'; const o = { x: 1, y: 1 }; Object.defineProperty(o, 'y', { configurable: false }); try { delete o[['x', 'y'][b]]; } catch { emit(i); } })();",
            ),
        ],
        true,
    );
}

/// Builds programs out of random statements over public and protected values.
/// Every program prints as it goes, so a dependence on the secret that the
/// rule misses shows up as two outputs that disagree.
struct Generator {
    state: u64,
}

impl Generator {
    /// SplitMix64, reproducible from the seed that a failure prints.
    fn below(&mut self, bound: usize) -> usize {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((mixed ^ (mixed >> 31)) % bound as u64) as usize
    }

    /// 0 or 1, usually taken from the secret.
    fn bit(&mut self) -> String {
        match self.below(6) {
            0 => "0".to_string(),
            1 => "1".to_string(),
            _ => format!("bitAt({})", self.below(BITS)),
        }
    }

    fn atom(&mut self) -> String {
        const PUBLIC: [&str; 8] = ["n", "a[0]", "a[1]", "o.p", "o.q", "a.length", "m.size", "t"];
        match self.below(3) {
            0 => self.bit(),
            _ => PUBLIC[self.below(PUBLIC.len())].to_string(),
        }
    }

    fn value(&mut self) -> String {
        let (left, right, bit) = (self.atom(), self.atom(), self.bit());
        match self.below(15) {
            0 => format!("({left} + {right})"),
            1 => format!("({left} * {right})"),
            2 => format!("({left} === {right})"),
            3 => format!("({left} < {right})"),
            4 => format!("[{left}, {right}][{bit}]"),
            5 => format!("({left} ? {right} : 7)"),
            6 => format!("({left} && {right})"),
            7 => format!("({left} ?? {right})"),
            8 => format!("(typeof {left})"),
            9 => format!("('' + {left} + {right})"),
            10 => format!("('p' in [{{}}, o][{bit}])"),
            11 => format!("(o instanceof [Object, Map][{bit}])"),
            12 => format!("String({left}).length"),
            13 => format!("Object.keys(o)[{bit}]"),
            _ => format!("[{left}, {right}].map((x) => x).length"),
        }
    }

    fn block(&mut self, depth: usize) -> String {
        let mut block = self.statement(depth);
        for _ in 0..self.below(3) {
            block.push(' ');
            block.push_str(&self.statement(depth));
        }
        block
    }

    fn statement(&mut self, depth: usize) -> String {
        if depth == 0 || self.below(4) == 0 {
            return self.simple_statement();
        }
        let (value, bit) = (self.value(), self.bit());
        let (body, other) = (self.block(depth - 1), self.block(depth - 1));
        match self.below(11) {
            0 => format!("if ({value}) {{ {body} }} else {{ {other} }}"),
            1 => format!("if ({value}) {{ {body} }}"),
            2 => format!("for (let i = 0; i < 2 + {bit}; i++) {{ {body} }}"),
            3 => format!("for (const x of [[1], [1, 2]][{bit}]) {{ {body} }}"),
            4 => format!("for (const k in o) {{ t = k; {body} }}"),
            5 => format!("try {{ [null, {{ x: 1 }}][{bit}].x; {body} }} catch (e) {{ {other} }}"),
            6 => format!("try {{ {body} }} finally {{ {other} }}"),
            7 => format!("switch ({bit}) {{ case 0: {body} break; default: {other} }}"),
            8 => format!("(() => {{ if ({bit}) return; {body} }})();"),
            9 => format!("(async () => {{ await {value}; {body} }})();"),
            _ => format!(
                "for (const x of (function* () {{ yield 1; if ({bit}) yield 2; }})()) {{ {body} }}"
            ),
        }
    }

    fn simple_statement(&mut self) -> String {
        let (value, bit) = (self.value(), self.bit());
        match self.below(22) {
            0 => "say(n);".to_string(),
            1 => "say(a);".to_string(),
            2 => "say(o);".to_string(),
            3 => "say([...m]);".to_string(),
            4 => format!("n = {value};"),
            5 => format!("a[{bit}] = {value};"),
            6 => format!("o[['p', 'q', 'r'][{bit}]] = {value};"),
            7 => format!("delete o[['p', 'q'][{bit}]];"),
            8 => format!("a.push({value});"),
            9 => format!("a.length = {bit} + 1;"),
            10 => format!("m.set({bit}, {value});"),
            11 => format!("m.delete({bit});"),
            12 => format!("[o, a][{bit}].z = 1;"),
            13 => format!("[f, g][{bit}]();"),
            14 => format!("+[{{ valueOf() {{ n = 3; return 1; }} }}, 1][{bit}];"),
            15 => format!("[{{ get y() {{ n++; return 1; }} }}, {{ y: 2 }}][{bit}].y;"),
            16 => format!("[...[[1], [1, 2]][{bit}]].forEach(() => {{ n++; }});"),
            17 => format!("Promise.resolve({value}).then(() => say(n));"),
            18 => format!("[p1, p2][{bit}].then(() => {{ n = 9; }});"),
            19 => format!("setTimeout(() => say(n), {bit} * 4 + 1);"),
            20 => format!("a.splice(0, {bit});"),
            _ => format!(
                "Object.defineProperty(o, ['p', 'q'][{bit}], \
                 {{ value: 5, configurable: true, writable: true, enumerable: true }});"
            ),
        }
    }

    fn program(&mut self) -> String {
        let mut body = String::new();
        for _ in 0..4 {
            body.push_str(&self.statement(2));
            body.push('\n');
        }
        format!(
            "let n = 0; let t = 'k'; const a = [1, 2]; const o = {{ p: 1 }}; \
             const m = new Map([[0, 0]]);\n\
             const say = (x) => {{ let s = ''; try {{ s = JSON.stringify(x); }} catch (e) {{}} \
             send('@' + s); }};\n\
             const f = () => {{ n = 4; }}; const g = () => {{ a.push(0); }};\n\
             const p1 = Promise.resolve(); \
             const p2 = Promise.resolve().then(() => 0).then(() => 0);\n\
             say(n);\n{body}say(n); say(a); say(o); say(t); say([...m]);"
        )
    }
}

/// An optimized build runs all generated programs. A debug build takes about
/// half a second for each run, so it takes an eighth of them.
const fn share(programs: u64) -> u64 {
    if cfg!(debug_assertions) {
        programs / 8
    } else {
        programs
    }
}

/// Two runs of one program that differ only in the secret may differ only in
/// where their output stops.
fn generated_programs_agree(first_seed: u64, programs: u64) {
    let (mut sent, mut stopped, mut completed) = (0usize, 0usize, 0usize);
    let mut found = Vec::new();
    for seed in first_seed..first_seed + programs {
        let source = Generator { state: seed }.program();
        let (sink, credential) = PROTECTED[(seed % PROTECTED.len() as u64) as usize];
        // Every bit that a program can read differs between the two.
        let [first, second] = OPPOSITES.map(|text| run(&source, sink, credential, text, true));
        let (short, long) = if first.output.len() <= second.output.len() {
            (&first, &second)
        } else {
            (&second, &first)
        };
        if !long.output.starts_with(&short.output) {
            found.push(format!(
                "seed {seed} {sink:?} credential={credential}\n{source}\n{first:?}\n{second:?}"
            ));
        }
        sent += long.output.len();
        stopped += usize::from(short.output.len() != long.output.len());
        completed += usize::from(first.error.is_none() && second.error.is_none());
    }
    println!(
        "seeds {first_seed}..{}: {sent} outputs, {completed} pairs completed, {stopped} pairs \
         stopped at different places",
        first_seed + programs
    );
    assert!(
        found.is_empty(),
        "{} programs disagree:\n{}",
        found.len(),
        found.join("\n\n")
    );
    // A generator whose programs print nothing would pass without testing.
    assert!(sent as u64 >= programs, "only {sent} outputs");
}

#[test]
fn generated_programs_agree_part_1() {
    generated_programs_agree(0, share(800));
}

#[test]
fn generated_programs_agree_part_2() {
    generated_programs_agree(800, share(800));
}

#[test]
fn generated_programs_agree_part_3() {
    generated_programs_agree(1600, share(800));
}

#[test]
fn generated_programs_agree_part_4() {
    generated_programs_agree(2400, share(800));
}

/// Which instructions the generated programs execute. Profiling keeps a run on
/// the ordinary dispatcher, so this is a separate pass over every second seed.
#[test]
fn generated_programs_execute_the_instructions_that_steer() {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.enable_profiling(ProfilingConfig {
        enable_hotspot_profiling: false,
        enable_memory_profiling: false,
        ..ProfilingConfig::default()
    });
    for seed in (0..share(3200)).step_by(2) {
        let source = Generator { state: seed }.program();
        run_with(
            &mut orchestrator,
            &source,
            Sink::Network,
            BTreeMap::new(),
            OPPOSITES[0],
            true,
        );
    }
    let report = orchestrator
        .profiling_data()
        .expect("profiling is on")
        .generate_report("generated programs".to_string());
    let executed: BTreeMap<&str, u64> = report
        .instruction_stats
        .iter()
        .filter(|(_, stats)| stats.count > 0)
        .map(|(name, stats)| (name.as_str(), stats.count))
        .collect();
    println!("{} instructions executed: {executed:?}", executed.len());
    // A script writes with the sloppy forms, a module or class body with the
    // strict ones.
    for names in [
        &["JumpIf", "JumpIfNot"][..],
        &["Call"],
        &["CallMethod"],
        &["GetProperty"],
        &["SetProperty", "SetPropertySloppy"],
        &["DeleteProperty"],
        &["HostCall"],
        &["ForOfNext"],
        &["AwaitValue"],
        &["Yield"],
    ] {
        assert!(
            names.iter().any(|name| executed.contains_key(name)),
            "{names:?} never ran"
        );
    }
}

/// `--safe-mode` turns Tier I off. It must refuse at the same place, after the
/// same work, and leave the same record.
#[test]
fn safe_mode_refuses_at_the_same_place() {
    let mut tier_one_instructions = 0;
    for seed in 0..share(400) {
        let source = Generator { state: seed }.program();
        let (sink, credential) = PROTECTED[(seed % PROTECTED.len() as u64) as usize];
        let mut normal = ExecutionOrchestrator::new(OrchestratorConfig::default());
        let mut safe = ExecutionOrchestrator::new(OrchestratorConfig::default());
        safe.set_safe_mode(true);
        let [(first, completed), (second, safely)] = [&mut normal, &mut safe].map(|orchestrator| {
            run_with(
                orchestrator,
                &source,
                sink,
                class(credential),
                "Ux3kUa9ZqU5b",
                true,
            )
        });
        assert_eq!(first.output, second.output, "seed {seed}\n{source}");
        assert_eq!(first.error, second.error, "seed {seed}\n{source}");
        assert_eq!(
            normal.last_failed_execution_replay_context(),
            safe.last_failed_execution_replay_context(),
            "seed {seed}\n{source}"
        );
        assert_eq!(completed.is_some(), safely.is_some(), "seed {seed}");
        if let (Some(completed), Some(safely)) = (completed, safely) {
            assert_eq!(
                completed.instructions_executed, safely.instructions_executed,
                "seed {seed}\n{source}"
            );
            assert_eq!(completed.completion_label, safely.completion_label);
            assert_eq!(
                completed.ir4_witness.content_hash(),
                safely.ir4_witness.content_hash(),
                "seed {seed}\n{source}"
            );
            tier_one_instructions += completed.tier_i_instructions_executed;
            assert_eq!(safely.tier_i_instructions_executed, 0);
        }
    }
    assert!(tier_one_instructions > 0, "Tier I never ran");
}
