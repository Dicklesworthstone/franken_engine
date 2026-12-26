//! bd-gku4j: the answer to `http.get` and `http.request` is a real `Readable`.
//!
//! Every program below prints the same lines in Node when a server gives it the
//! same answers. The provider here returns those answers without a socket, so
//! the lowering, both execution profiles, the event loop and the streams are the
//! real ones, and only the transport is not.

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::{InterpreterConfig, InterpreterCore};
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::ir_contract::Ir0Module;
use frankenengine_engine::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
use frankenengine_engine::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
    HostIoProvider, HostIoRequest, HostIoResponse,
};

const JSON: &str = r#"{"a":[1,2,{"b":"c"}],"n":null}"#;

/// Answers by path and keeps every request, with whether it used TLS.
#[derive(Debug, Default)]
struct Server {
    requests: Mutex<Vec<(String, bool)>>,
}

impl Server {
    fn answer(&self, request: &HostIoRequest) -> HostIoOutcome {
        let HostIoRequest::NetworkRequest {
            payload, use_tls, ..
        } = request
        else {
            return Err(HostIoError::Denied {
                reason: format!("unexpected request {request:?}"),
            });
        };
        let text = String::from_utf8_lossy(payload).into_owned();
        let line = text.lines().next().unwrap_or_default().to_string();
        self.requests
            .lock()
            .expect("request log")
            .push((line.clone(), *use_tls));
        let path = line.split(' ').nth(1).unwrap_or_default();
        let (status, headers, body): (&str, &str, Vec<u8>) = match path {
            "/json" => ("200 OK", "", JSON.into()),
            "/bin" => ("200 OK", "", (0..=255).cycle().take(1024).collect()),
            "/euro" => ("200 OK", "", "€uro ".repeat(200).into()),
            "/missing" => ("404 Not Found", "", "no".into()),
            "/moved" => ("302 Found", "Location: /json\r\n", Vec::new()),
            "/empty" => ("200 OK", "", Vec::new()),
            "/echo" => (
                "200 OK",
                "",
                text.split_once("\r\n\r\n")
                    .map_or("", |(_, body)| body)
                    .into(),
            ),
            "/down" => {
                return Err(HostIoError::Denied {
                    reason: "no route".to_string(),
                });
            }
            other => panic!("no answer for {other}"),
        };
        let mut response = format!(
            "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        if !line.starts_with("HEAD ") {
            response.extend(body);
        }
        Ok(HostIoResponse::NetworkRequest { response })
    }
}

impl HostIoProvider for Server {
    fn name(&self) -> &str {
        "bd-gku4j-server"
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

/// The printed lines, or the error, and the requests.
type Outcome = (Result<Vec<String>, String>, Vec<(String, bool)>);

fn run(source: &str, goal: ParseGoal, throughput: bool) -> Outcome {
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: "http-answer.js".into(),
                text: source.into(),
            },
            goal,
            &ParserOptions::default(),
        )
        .expect("the program parses");
    let module = lower_ir0_to_ir3(
        &Ir0Module::from_syntax_tree(tree, "http-answer.js"),
        &LoweringContext::new("http-answer", "decision", "policy")
            .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal),
    )
    .unwrap_or_else(|error| panic!("the program must lower: {error}\n{source}"))
    .ir3;
    let mut config = if throughput {
        InterpreterConfig::v8_defaults()
    } else {
        InterpreterConfig::quickjs_defaults()
    };
    config.instruction_budget = 10_000_000;
    config.granted_capabilities = [
        RuntimeCapability::VmDispatch,
        RuntimeCapability::HeapAllocate,
        RuntimeCapability::Builtin,
        RuntimeCapability::Console,
        RuntimeCapability::Timer,
        RuntimeCapability::NetworkEgress,
    ]
    .into_iter()
    .collect();
    // Without this a program may not ask again once an answer has steered it.
    config.public_network_origins =
        serde_json::from_str(r#"["http://127.0.0.1:9", "https://127.0.0.1:9"]"#)
            .expect("the origins are valid");
    let server = Arc::new(Server::default());
    let mut core = InterpreterCore::new(config, "http-answer");
    core.set_host_io(server.clone(), None);
    let outcome = core.execute(&module);
    if outcome.is_ok() {
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes(),
            "memory accounting drift, throughput={throughput}\n{source}"
        );
    }
    let lines = outcome
        .map(|result| {
            result
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect()
        })
        .map_err(|error| error.to_string());
    let requests = server.requests.lock().expect("request log").clone();
    (lines, requests)
}

/// Runs each program in both profiles and reports every row that differs.
fn check(rows: &[(&str, &str, &[&str])]) {
    let mut wrong = Vec::new();
    for (name, body, expected) in rows {
        let source = format!(
            "const http = require('http');\nconst U = 'http://127.0.0.1:9';\n\
             const log = (...a) => console.log(...a);\n{body}\n"
        );
        for throughput in [false, true] {
            let (lines, _) = run(&source, ParseGoal::Script, throughput);
            if lines != Ok(expected.iter().map(ToString::to_string).collect()) {
                wrong.push(format!(
                    "{name}, throughput={throughput}: {lines:?}, not {expected:?}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_answer_delivers_its_bytes_as_buffers() {
    check(&[
        (
            "chunks are Buffers",
            "http.get(U + '/json', (r) => { \
             r.on('data', (d) => log(Buffer.isBuffer(d), typeof d, d.length)); \
             r.on('end', () => log('end')); });",
            &["true object 30", "end"],
        ),
        (
            "Buffer.concat",
            "http.get(U + '/json', (r) => { const c = []; r.on('data', (d) => c.push(d)); \
             r.on('end', () => log(Buffer.concat(c).toString())); });",
            &[JSON],
        ),
        (
            "text by +=",
            "http.get(U + '/json', (r) => { let t = ''; r.on('data', (d) => { t += d; }); \
             r.on('end', () => log(JSON.parse(t).a[2].b)); });",
            &["c"],
        ),
        (
            "bytes that are not text",
            "http.get(U + '/bin', (r) => { const c = []; r.on('data', (d) => c.push(d)); \
             r.on('end', () => { const b = Buffer.concat(c); \
             log(b.length, b[255], b.toString('hex').slice(500, 520)); }); });",
            &["1024 255 fafbfcfdfeff00010203"],
        ),
        (
            "length in bytes",
            "http.get(U + '/euro', (r) => { let n = 0; r.on('data', (d) => { n += d.length; }); \
             r.on('end', () => log(n)); });",
            &["1400"],
        ),
        (
            "setEncoding",
            "http.get(U + '/euro', (r) => { r.setEncoding('utf8'); let n = 0; \
             r.on('data', (d) => { log(typeof d); n += d.length; }); \
             r.on('end', () => log(n)); });",
            &["string", "1000"],
        ),
        (
            "an empty body",
            "http.get(U + '/empty', (r) => { r.on('data', () => log('data')); \
             r.on('end', () => log('end', r.statusCode, r.complete)); });",
            &["end 200 true"],
        ),
        (
            "HEAD",
            "http.request(U + '/json', { method: 'HEAD' }, (r) => { \
             r.on('data', () => log('data')); \
             r.on('end', () => log(r.statusCode, r.headers['content-length'])); }).end();",
            &["200 30"],
        ),
    ]);
}

#[test]
fn an_answer_can_be_read_by_events_and_on_demand() {
    check(&[
        (
            "end and close",
            "http.get(U + '/json', (r) => { r.resume(); r.on('end', () => log('end')); \
             r.on('close', () => log('close')); });",
            &["end", "close"],
        ),
        (
            "read()",
            "http.get(U + '/json', (r) => { r.on('readable', () => { let d; \
             while ((d = r.read()) !== null) log(d.length); }); r.on('end', () => log('end')); });",
            &["30", "end"],
        ),
        (
            "nobody reads it",
            "http.get(U + '/json', (r) => { r.on('end', () => log('end')); \
             setTimeout(() => log('timer'), 5); setTimeout(() => r.destroy(), 8); });",
            &["timer"],
        ),
        (
            "a listener added later",
            "http.get(U + '/json', (r) => { setTimeout(() => { r.on('data', (d) => log(d.length)); \
             }, 5); });",
            &["30"],
        ),
        (
            "status and headers",
            "http.get(U + '/missing', (r) => { log(r.statusCode, r.statusMessage, \
             r.headers['content-length'], r.httpVersion); r.resume(); });",
            &["404 Not Found 2 1.1"],
        ),
    ]);
}

#[test]
fn any_callable_gets_the_answer_and_a_url_object_names_the_target() {
    check(&[
        (
            "a promise's resolve",
            "(async () => { const r = await new Promise((ok, no) => { \
             http.get(U + '/json', ok).on('error', no); }); log(r.statusCode); r.resume(); })();",
            &["200"],
        ),
        (
            "a bound function",
            "const o = { n: 1, f(r) { log(this.n, r.statusCode); r.resume(); } }; \
             http.get(U + '/json', o.f.bind(o));",
            &["1 200"],
        ),
        (
            "a promise for the text",
            "const get = (p) => new Promise((ok, no) => { http.get(U + p, (r) => { const c = []; \
             r.on('data', (d) => c.push(d)); \
             r.on('end', () => ok({ s: r.statusCode, b: Buffer.concat(c).toString() })); \
             r.on('error', no); }).on('error', no); }); \
             (async () => { log((await get('/json')).s); log((await get('/missing')).b); \
             try { await get('/down'); } catch (e) { log(e instanceof Error); } })();",
            &["200", "no", "true"],
        ),
        (
            "the response event",
            "const q = http.request(U + '/json'); \
             q.on('response', (r) => { log(r.statusCode); r.resume(); }); q.end();",
            &["200"],
        ),
        (
            "a URL object",
            "http.get(new URL('/json', U), (r) => { log(r.statusCode); r.resume(); });",
            &["200"],
        ),
        (
            "a URL object and options",
            "const q = http.request(new URL('/echo', U), { method: 'POST' }, (r) => { \
             r.on('data', (d) => log(String(d))); }); q.write('a'); q.end('b');",
            &["ab"],
        ),
        (
            "a redirect that the program follows",
            "const go = (p) => http.get(U + p, (r) => { r.resume(); \
             if (r.statusCode === 302) return go(r.headers.location); log(p, r.statusCode); }); \
             go('/moved');",
            &["/json 200"],
        ),
    ]);
}

/// `https` in an ES module or a script returned `undefined` in place of the request, so
/// `.on('error', ...)` after it threw.
#[test]
fn https_returns_a_request_and_keeps_tls() {
    let module = |import: &str, call: &str| {
        format!(
            "{import}\nconst done = (r) => {{ r.on('data', (d) => console.log(d.length)); }};\n\
             {call}.on('error', () => console.log('error'));\n"
        )
    };
    let url = "'https://127.0.0.1:9/json'";
    let rows = [
        (
            ParseGoal::Module,
            module(
                "import https from 'https';",
                &format!("https.get({url}, done)"),
            ),
        ),
        (
            ParseGoal::Module,
            module(
                "import * as https from 'node:https';",
                &format!("https.get({url}, done)"),
            ),
        ),
        (
            ParseGoal::Module,
            module(
                "import { get } from 'node:https';",
                &format!("get({url}, done)"),
            ),
        ),
        (
            ParseGoal::Script,
            module(
                "const https = require('https');",
                &format!("https.get({url}, done)"),
            ),
        ),
    ];
    for (goal, source) in &rows {
        for throughput in [false, true] {
            assert_eq!(
                run(source, *goal, throughput),
                (
                    Ok(vec!["30".to_string()]),
                    vec![("GET /json HTTP/1.1".to_string(), true)]
                ),
                "throughput={throughput}\n{source}"
            );
        }
    }

    // A request is sent when the program ends it, and only then.
    let request = |end: &str| {
        format!(
            "import https from 'https';\n\
             const q = https.request({url}, {{ method: 'POST' }}, (r) => r.resume());\n{end}\n"
        )
    };
    let (lines, requests) = run(&request("q.end();"), ParseGoal::Module, false);
    assert_eq!(lines, Ok(Vec::new()));
    assert_eq!(requests, [("POST /json HTTP/1.1".to_string(), true)]);
    let (lines, requests) = run(&request("q.write('x');"), ParseGoal::Module, false);
    assert_eq!(lines, Ok(Vec::new()));
    assert!(requests.is_empty(), "{requests:?}");
}

/// These run the functions of the `stream` module on the native answer.
#[test]
fn an_answer_can_be_iterated_and_piped() {
    check(&[
        (
            "for await",
            "http.get(U + '/json', async (r) => { const c = []; for await (const d of r) c.push(d); \
             log(Buffer.isBuffer(c[0]), Buffer.concat(c).toString()); });",
            &["true {\"a\":[1,2,{\"b\":\"c\"}],\"n\":null}"],
        ),
        (
            "for await, later and as text",
            "http.get(U + '/euro', async (r) => { await new Promise((ok) => setTimeout(ok, 5)); \
             r.setEncoding('utf8'); let t = ''; for await (const d of r) t += d; \
             log(t.length, r.destroyed); });",
            &["1000 true"],
        ),
        (
            "for await over an empty body",
            "http.get(U + '/empty', async (r) => { for await (const d of r) log('data'); \
             log('end'); });",
            &["end"],
        ),
        (
            "leaving the loop",
            "http.get(U + '/json', async (r) => { r.on('error', () => log('error')); \
             for await (const d of r) { log(d.length); break; } \
             await new Promise((ok) => setTimeout(ok, 5)); log(r.destroyed); });",
            &["30", "true"],
        ),
        (
            "throwing in the loop",
            "http.get(U + '/json', async (r) => { \
             r.on('error', () => log('error')); \
             try { for await (const d of r) throw new Error('mine'); } catch (e) { log(e.message); } \
             await new Promise((ok) => setTimeout(ok, 5)); log(r.destroyed); });",
            &["mine", "true"],
        ),
        (
            "one request after another",
            "const get = (p) => new Promise((ok, no) => http.get(U + p, ok).on('error', no)); \
             (async () => { for (const p of ['/json', '/missing', '/json']) { let t = ''; \
             for await (const d of await get(p)) t += d; log(p, t.length); } })();",
            &["/json 30", "/missing 2", "/json 30"],
        ),
        (
            "stream/consumers",
            "const { json } = require('stream/consumers'); \
             http.get(U + '/json', async (r) => log((await json(r)).a[2].b));",
            &["c"],
        ),
        (
            "pipe",
            "const { PassThrough } = require('stream'); http.get(U + '/json', (r) => { let t = ''; \
             const p = new PassThrough(); log(r.pipe(p) === p); p.on('data', (d) => { t += d; }); \
             p.on('end', () => log(t.length)); });",
            &["true", "30"],
        ),
        (
            "pipe to a slow stream that stays open",
            "const { Writable } = require('stream'); http.get(U + '/bin', (r) => { let n = 0; \
             const w = new Writable({ highWaterMark: 1, \
             write(d, _, next) { n += d.length; setTimeout(next, 1); } }); \
             r.pipe(w, { end: false }); w.on('finish', () => log('finish')); \
             r.on('end', () => setTimeout(() => log(n, w.writableEnded), 5)); });",
            &["1024 false"],
        ),
        (
            "pipeline",
            "const { PassThrough, pipeline } = require('stream'); http.get(U + '/json', (r) => { \
             const p = new PassThrough(); let n = 0; p.on('data', (d) => { n += d.length; }); \
             pipeline(r, p, (e) => log('done', e == null, n)); });",
            &["done true 30"],
        ),
        (
            "pipeline into a function",
            "const { pipeline } = require('stream/promises'); http.get(U + '/json', async (r) => { \
             log(await pipeline(r, async (s) => { let n = 0; for await (const d of s) n += d.length; \
             return n; })); });",
            &["30"],
        ),
        (
            "a failing pipeline",
            "const { Writable, pipeline } = require('stream'); http.get(U + '/json', (r) => { \
             const w = new Writable({ write(d, _, next) { next(new Error('full')); } }); \
             pipeline(r, w, (e) => log(e.message, r.destroyed, w.destroyed)); });",
            &["full true true"],
        ),
    ]);
}

/// Node 22 and 24 print these lines; Node 26 ignores `pause` on a closed answer.
#[test]
fn a_closed_answer_keeps_its_methods() {
    check(&[
        (
            "a slowed answer",
            "http.get(U + '/json', (r) => { const seen = []; r.on('data', (d) => { r.pause(); \
             seen.push(d.length); setTimeout(() => { r.resume(); seen.push('on'); }, 5); }); \
             r.on('close', () => seen.push('close')); \
             setTimeout(() => log(seen.sort().join()), 30); });",
            &["30,close,on"],
        ),
        (
            "methods in a close listener",
            "http.get(U + '/json', (r) => { r.resume(); r.on('close', () => log(r.resume() === r, \
             r.destroy() === r, r.read())); });",
            &["true true null"],
        ),
        (
            "methods after it was read",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             log(r.isPaused(), r.pause() === r, r.isPaused(), r.resume() === r, r.isPaused()); \
             log(r.read(), r.read(5), r.unpipe() === r, r.setEncoding('utf8') === r); \
             log(r.push('x'), r.unshift('x'), r.destroy() === r, r.destroy(new Error('late')) === \
             r); log(r.destroyed, r.readable, r.readableEnded, r.closed, r.readableFlowing); }, \
             2)); r.resume(); });",
            &[
                "false true true true false",
                "null null true true",
                "false false true true",
                "true false true true true",
            ],
        ),
        (
            "methods after it was destroyed",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             log(r.isPaused(), r.pause() === r, r.isPaused(), r.resume() === r, r.isPaused()); \
             log(r.read(), r.unpipe() === r, r.destroy() === r, r.readableEnded); }, 2)); \
             r.destroy(); });",
            &["false true true true false", "null true true false"],
        ),
        (
            "listeners that come too late",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { for \
             (const n of ['data', 'end', 'close', 'error']) r.on(n, () => log(n)); r.resume(); \
             setTimeout(() => log('quiet'), 5); }, 2)); r.resume(); });",
            &["quiet"],
        ),
        (
            "collected after it was read",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             log((await r.toArray()).length); for await (const d of r) log('data'); log('end'); \
             }, 2)); r.resume(); });",
            &["0", "end"],
        ),
        (
            "piped after it was read",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { const { \
             PassThrough } = require('stream'); const p = new PassThrough(); p.resume(); \
             p.on('finish', () => log('finish')); log(r.pipe(p) === p); }, 2)); r.resume(); });",
            &["true", "finish"],
        ),
        (
            "piped in an end listener",
            "const { PassThrough } = require('stream'); http.get(U + '/json', (r) => { \
             r.resume(); r.on('end', () => { const p = new PassThrough(); p.resume(); \
             p.on('finish', () => log('finish')); r.pipe(p); }); });",
            &["finish"],
        ),
        (
            "piped to a stream that stays open",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { const { \
             PassThrough } = require('stream'); const p = new PassThrough(); r.pipe(p, { end: \
             false }); setTimeout(() => log(p.writableEnded), 5); }, 2)); r.resume(); });",
            &["false"],
        ),
        (
            "piped after it was destroyed",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { const { \
             PassThrough } = require('stream'); const p = new PassThrough(); r.pipe(p); \
             setTimeout(() => log(p.writableEnded, p.destroyed), 5); }, 2)); r.destroy(); });",
            &["false false"],
        ),
        (
            "finished",
            "const { finished } = require('stream'); http.get(U + '/json', (r) => { r.resume(); \
             r.on('close', () => setTimeout(() => finished(r, (e) => log(e === undefined || e === \
             null)), 2)); });",
            &["true"],
        ),
        (
            "finished right after it was destroyed",
            "const { finished } = require('stream'); http.get(U + '/json', (r) => { r.destroy(); \
             log(r.closed, r.destroyed, r.readable); finished(r, (e) => log(e ? e.code : \
             'fine')); });",
            &["false true false", "fine"],
        ),
        (
            "flags after pause and resume",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             r.pause(); log(r.isPaused(), r.readableFlowing); r.resume(); log(r.isPaused(), \
             r.readableFlowing); r.pause(); r.pause(); log(r.isPaused(), r.readableFlowing); }, \
             2)); r.resume(); });",
            &["true false", "false true", "true false"],
        ),
        (
            "flags of a destroyed one",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             log(r.isPaused(), r.readableFlowing); r.pause(); log(r.isPaused(), \
             r.readableFlowing); r.resume(); log(r.isPaused(), r.readableFlowing); }, 2)); \
             r.destroy(); });",
            &["false null", "true false", "false true"],
        ),
        (
            "destroyed while paused",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { \
             log(r.isPaused(), r.readableFlowing); }, 2)); r.pause(); r.destroy(); });",
            &["true false"],
        ),
        (
            "closed on the way",
            "http.get(U + '/json', (r) => { const now = (w) => log(w, r.closed, r.destroyed, \
             r.readable, r.readableEnded); now('start'); r.on('end', () => now('end')); \
             r.on('close', () => now('close')); r.resume(); });",
            &[
                "start false false true false",
                "end false false false true",
                "close true true false true",
            ],
        ),
        (
            "closed on the way when destroyed",
            "http.get(U + '/json', (r) => { const now = (w) => log(w, r.closed, r.destroyed, \
             r.readable, r.readableEnded); r.on('close', () => now('close')); r.destroy(); \
             now('destroyed'); });",
            &[
                "destroyed false true false false",
                "close true true false false",
            ],
        ),
    ]);
}

/// In Node both programs end well if the whole body had arrived before
/// `destroy`, and with this error otherwise. What nobody read counts as cut off
/// here.
#[test]
fn an_answer_destroyed_before_it_was_read_was_cut_off() {
    check(&[
        (
            "collected after it was destroyed",
            "http.get(U + '/json', (r) => { r.on('close', () => setTimeout(async () => { await \
             r.toArray().catch((e) => log(e.code)); try { for await (const d of r) log('data'); } \
             catch (e) { log(e.message); } }, 2)); r.destroy(); });",
            &["ERR_STREAM_PREMATURE_CLOSE", "Premature close"],
        ),
        (
            "finished long after it was destroyed",
            "const { finished } = require('stream'); http.get(U + '/json', (r) => { r.destroy(); \
             r.on('close', () => setTimeout(() => finished(r, (e) => log(e ? e.code : 'fine')), \
             2)); });",
            &["ERR_STREAM_PREMATURE_CLOSE"],
        ),
    ]);
}
