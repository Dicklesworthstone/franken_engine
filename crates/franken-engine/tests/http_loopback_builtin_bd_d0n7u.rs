//! bd-d0n7u: hermetic Node HTTP/1.1 loopback facade acceptance.
//!
//! The supported server path is entirely interpreter-owned: `listen(0,
//! "127.0.0.1")` allocates a deterministic virtual port, and requests to that
//! listener never bind an operating-system socket or require a host-I/O
//! provider. Non-loopback egress remains on the existing capability-gated
//! `net:request` provider seam, and `builtin:HttpCreateServer` /
//! `builtin:HttpGet` / `builtin:HttpRequest` require explicit `network_egress`
//! authority (`capability.rs`). These acceptance tests verify both the
//! authorized hermetic loopback facade (with no external `HostIoProvider`
//! installed) and the default `HybridRouter::default()` fail-closed capability
//! and provenance boundaries.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use frankenengine_engine::HybridRouter;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoControl, HostIoError, HostIoExceptionProvenance, HostIoOutcome,
    HostIoProvider, HostIoRecorder, HostIoRequest, InMemoryHostIoTranscript,
};

fn http_package(source: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: "bd-d0n7u-http-loopback".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec!["builtin".to_string(), "network_egress".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn eval_console(source: &str) -> String {
    eval_package(http_package(source))
}

fn eval_package(package: ExtensionPackage) -> String {
    std::thread::Builder::new()
        .name("http-product-stack".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            let outcome = orchestrator
                .execute(&package)
                .unwrap_or_else(|error| panic!("eval failed for {:?}: {error}", package.source));
            outcome
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .expect("spawn HTTP acceptance thread")
        .join()
        .expect("HTTP acceptance thread must not panic")
}

fn eval_error(source: &str) -> String {
    let source = source.to_string();
    std::thread::Builder::new()
        .name("http-product-error-stack".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            match orchestrator.execute(&http_package(&source)) {
                Ok(outcome) => panic!("expected eval error for {source:?}, got {outcome:?}"),
                Err(error) => error.to_string(),
            }
        })
        .expect("spawn HTTP error acceptance thread")
        .join()
        .expect("HTTP error acceptance thread must not panic")
}

fn eval_default_console(source: &str) -> String {
    let source = source.to_string();
    std::thread::Builder::new()
        .name("http-default-stack".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut engine = HybridRouter::default();
            let outcome = engine
                .eval(&source)
                .unwrap_or_else(|error| panic!("default eval failed for {source:?}: {error}"));
            outcome
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .expect("spawn HTTP default acceptance thread")
        .join()
        .expect("HTTP default acceptance thread must not panic")
}

fn eval_default_error(source: &str) -> String {
    let source = source.to_string();
    std::thread::Builder::new()
        .name("http-default-error-stack".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut engine = HybridRouter::default();
            match engine.eval(&source) {
                Ok(outcome) => {
                    panic!("expected default eval error for {source:?}, got {outcome:?}")
                }
                Err(error) => error.to_string(),
            }
        })
        .expect("spawn HTTP default error acceptance thread")
        .join()
        .expect("HTTP default error acceptance thread must not panic")
}

#[derive(Debug, Default)]
struct RecordingDenyExternalHostIo {
    seen: Mutex<Vec<HostIoRequest>>,
}

impl HostIoProvider for RecordingDenyExternalHostIo {
    fn name(&self) -> &str {
        "recording-deny-external-host-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        HostIoExceptionProvenance::ProviderInternal
    }

    fn perform(&self, request: &HostIoRequest, _granted: &[HostIoCapability]) -> HostIoOutcome {
        self.seen
            .lock()
            .expect("recording host-io mutex")
            .push(request.clone());
        Err(HostIoError::Denied {
            reason: "external network egress denied by test policy".to_string(),
        })
    }

    fn perform_controlled(
        &self,
        request: &HostIoRequest,
        granted: &[HostIoCapability],
        _control: Arc<dyn HostIoControl>,
    ) -> HostIoOutcome {
        self.perform(request, granted)
    }
}

#[test]
fn get_roundtrip_exposes_request_and_response_metadata() {
    let source = r#"
        const http = require('http');
        const server = http.createServer((req, res) => {
          console.log(req.method, req.url, req.httpVersion);
          console.log(typeof req.headers.host, Array.isArray(req.rawHeaders));
          res.setHeader('X-Trace', 'one');
          res.end('hello-body');
        });
        server.listen(0, '127.0.0.1', () => {
          http.get({
            host: '127.0.0.1',
            port: server.address().port,
            path: '/a/b?k=v&x=1'
          }, res => {
            console.log(res.statusCode, res.statusMessage, res.headers['x-trace']);
            console.log(res.httpVersion, typeof res.socket === 'object');
            let body = '';
            res.setEncoding('utf8');
            res.on('data', chunk => body += chunk);
            res.on('end', () => {
              console.log(body);
              server.close();
            });
          });
        });
    "#;
    assert_eq!(
        eval_console(source),
        "GET /a/b?k=v&x=1 1.1\nstring true\n200 OK one\n1.1 true\nhello-body"
    );
}

#[test]
fn request_streaming_and_late_headers_cover_post_put_delete() {
    let source = r#"
        const http = require('node:http');
        const server = http.createServer((req, res) => {
          let body = '';
          req.setEncoding('utf8');
          req.on('data', chunk => body += chunk);
          req.on('end', () => {
            res.end(req.method + ':' + req.headers['x-late'] + ':' + body);
          });
        });
        server.listen(0, '127.0.0.1', () => {
          const port = server.address().port;
          const send = (method, body, done) => {
            const request = http.request({ host: '127.0.0.1', port, path: '/', method });
            request.setHeader('X-Late', method.toLowerCase());
            request.on('response', res => {
              let reply = '';
              res.on('data', chunk => reply += chunk);
              res.on('end', () => { console.log(reply); done(); });
            });
            request.write(body.slice(0, 1));
            request.end(body.slice(1));
          };
          send('POST', 'alpha', () => send('PUT', 'beta', () => send('DELETE', '', () => server.close())));
        });
    "#;
    assert_eq!(
        eval_console(source),
        "POST:post:alpha\nPUT:put:beta\nDELETE:delete:"
    );
}

#[test]
fn response_header_crud_writehead_and_chunk_order_match_node() {
    let source = r#"
        const http = require('http');
        const server = http.createServer((req, res) => {
          res.setHeader('X-Multi', ['a', 'b']);
          res.setHeader('X-Gone', 'yes');
          console.log(res.getHeader('x-multi').join(','));
          console.log(res.hasHeader('x-gone'), res.hasHeader('missing'));
          res.removeHeader('X-Gone');
          const returned = res.writeHead(201, 'Made Here', { 'X-Head': 'v' });
          console.log(returned === res);
          res.write('one-');
          res.write('two-');
          res.end('three');
        });
        server.listen(0, '127.0.0.1', () => {
          http.get({ host: '127.0.0.1', port: server.address().port, path: '/' }, res => {
            console.log(res.statusCode, res.statusMessage, res.headers['x-head']);
            console.log(res.headers['x-multi'], res.headers['x-gone'] === undefined);
            let body = '';
            res.on('data', chunk => body += chunk);
            res.on('end', () => { console.log(body); server.close(); });
          });
        });
    "#;
    assert_eq!(
        eval_console(source),
        "a,b\ntrue false\ntrue\n201 Made Here v\na, b true\none-two-three"
    );
}

#[test]
fn head_no_content_empty_and_redirect_responses_do_not_fabricate_bodies() {
    let source = r#"
        const http = require('http');
        let count = 0;
        const server = http.createServer((req, res) => {
          count += 1;
          if (count === 1) {
            res.setHeader('Content-Length', '5');
            res.end(req.method === 'HEAD' ? undefined : '12345');
          } else if (count === 2) {
            res.writeHead(204);
            res.end('must-not-arrive');
          } else {
            res.writeHead(301, { Location: '/elsewhere' });
            res.end();
          }
        });
        server.listen(0, '127.0.0.1', () => {
          const options = { host: '127.0.0.1', port: server.address().port, path: '/' };
          const head = http.request({ host: '127.0.0.1', port: options.port, path: '/', method: 'HEAD' }, res => {
            let size = 0;
            res.on('data', chunk => size += chunk.length);
            res.on('end', () => {
              console.log('head', res.statusCode, res.headers['content-length'], size);
              http.get(options, empty => {
                let second = 0;
                empty.on('data', chunk => second += chunk.length);
                empty.on('end', () => {
                  console.log('empty', empty.statusCode, second);
                  http.get(options, redirect => {
                    console.log('redirect', redirect.statusCode, redirect.headers.location);
                    redirect.resume();
                    redirect.on('end', () => server.close());
                  });
                });
              });
            });
          });
          head.end();
        });
    "#;
    assert_eq!(
        eval_console(source),
        "head 200 5 0\nempty 204 0\nredirect 301 /elsewhere"
    );
}

#[test]
fn binary_and_json_response_bodies_survive_the_loopback_boundary() {
    let source = r#"
        const http = require('http');
        let count = 0;
        const server = http.createServer((req, res) => {
          count += 1;
          if (count === 1) {
            res.end(Buffer.from([0, 1, 2, 250, 251, 252]));
          } else {
            res.setHeader('Content-Type', 'application/json');
            res.end(JSON.stringify([1, 'two', true, null]));
          }
        });
        server.listen(0, '127.0.0.1', () => {
          const options = { host: '127.0.0.1', port: server.address().port, path: '/' };
          http.get(options, res => {
            const chunks = [];
            res.on('data', chunk => chunks.push(chunk));
            res.on('end', () => {
              console.log(Buffer.concat(chunks).toString('hex'));
              http.get(options, json => {
                let body = '';
                json.on('data', chunk => body += chunk);
                json.on('end', () => {
                  console.log(JSON.parse(body).join('|'));
                  server.close();
                });
              });
            });
          });
        });
    "#;
    assert_eq!(eval_console(source), "000102fafbfc\n1|two|true|");
}

#[test]
fn server_events_address_close_and_multi_request_order_are_deterministic() {
    let source = r#"
        const http = require('http');
        const order = [];
        let count = 0;
        const server = http.createServer();
        server.on('request', (req, res) => {
          count += 1;
          order.push('request-' + count);
          res.end(String(count));
        });
        server.on('listening', () => order.push('listening'));
        server.listen(0, '127.0.0.1', () => {
          const address = server.address();
          console.log(typeof address.port, address.port > 0, address.address, server.listening);
          const one = done => http.get({ host: '127.0.0.1', port: address.port, path: '/' }, res => {
            let body = '';
            res.on('data', chunk => body += chunk);
            res.on('end', () => { order.push('response-' + body); done(); });
          });
          one(() => one(() => one(() => server.close(() => {
            order.push('close');
            console.log(order.join(','));
            console.log(server.listening);
          }))));
        });
    "#;
    assert_eq!(
        eval_console(source),
        "number true 127.0.0.1 true\nlistening,request-1,response-1,request-2,response-2,request-3,response-3,close\nfalse"
    );
}

#[test]
fn loopback_listener_ports_and_relisten_generations_are_unambiguous() {
    let relisten = r#"
        const http = require('http');
        const server = http.createServer((req, res) => res.end());
        server.listen(0, '127.0.0.1', () => {
          const first = server.address().port;
          server.close(() => {
            server.listen(0, '127.0.0.1', () => {
              console.log(first !== server.address().port, server.listening);
              server.close(() => console.log('closed-again'));
            });
          });
        });
    "#;
    assert_eq!(eval_console(relisten), "true true\nclosed-again");

    let collision = r#"
        const http = require('http');
        const first = http.createServer((req, res) => res.end());
        const second = http.createServer((req, res) => res.end());
        first.listen(42000, '127.0.0.1');
        second.listen(42000, '127.0.0.1');
    "#;
    let error = eval_error(collision);
    assert!(
        error.contains("EADDRINUSE") || error.contains("address already in use"),
        "a duplicate virtual bind must fail deterministically, got: {error}"
    );
}

#[test]
fn refused_connection_emits_node_shaped_error() {
    let source = r#"
        const http = require('http');
        const server = http.createServer((req, res) => res.end());
        server.listen(0, '127.0.0.1', () => {
          const port = server.address().port;
          server.close(() => {
            const request = http.get({ host: '127.0.0.1', port, path: '/' }, () => {});
            request.on('error', error => console.log(error instanceof Error, error.code));
          });
        });
    "#;
    assert_eq!(eval_console(source), "true ECONNREFUSED");
}

#[test]
fn unknown_external_targets_still_require_network_egress_authority() {
    for (label, source) in [
        (
            "http.get external target",
            r#"
                const http = require('http');
                http.get('http://example.com/', () => console.log('must-not-run'));
            "#,
        ),
        (
            "http.createServer without network_egress",
            r#"
                const http = require('http');
                http.createServer((req, res) => res.end('must-not-run'));
            "#,
        ),
    ] {
        let error = eval_default_error(source);
        assert!(
            error.contains("NetworkEgress")
                || error.contains("net:request")
                || error.contains("ambient authority violation")
                || error.contains("capability"),
            "{label} must require network_egress authority on default HybridRouter, got: {error}"
        );
    }
}

#[test]
fn non_loopback_host_cannot_alias_a_live_virtual_port() {
    let provider = Arc::new(RecordingDenyExternalHostIo::default());
    let provider_for_thread = Arc::clone(&provider);
    let output = std::thread::Builder::new()
        .name("http-non-loopback-alias-stack".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
            let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
            orchestrator.set_host_io(provider_for_thread, Some(recorder));
            let outcome = orchestrator
                .execute(&http_package(
                    r#"
                    const http = require('http');
                    const server = http.createServer((req, res) => {
                      console.log('must-not-run');
                      res.end('must-not-run');
                    });
                    server.listen(42011, '127.0.0.1', () => {
                      console.log('listening:' + server.address().port);
                      const request = http.get(
                        { host: 'example.com', port: 42011, path: '/' },
                        () => console.log('must-not-run')
                      );
                      request.on('error', err => {
                        if (err.code !== 'ERR_NETWORK') {
                          throw err;
                        }
                      });
                      server.close();
                    });
                    "#,
                ))
                .expect("non-loopback host refusal must not crash the loopback server");
            outcome
                .console_output
                .iter()
                .map(|entry| entry.message.clone())
                .collect::<Vec<_>>()
        })
        .expect("spawn non-loopback alias test thread")
        .join()
        .expect("non-loopback alias test thread must not panic");

    assert_eq!(
        output,
        vec!["listening:42011"],
        "virtual loopback server handler must never run for example.com"
    );
    let seen = provider.seen.lock().expect("recording host-io mutex");
    assert_eq!(
        seen.len(),
        1,
        "non-loopback request must cross the external net:request provider seam once, got: {seen:?}"
    );
    match &seen[0] {
        HostIoRequest::NetworkRequest {
            endpoint,
            payload,
            use_tls,
            ..
        } => {
            assert_eq!(endpoint, "example.com:42011");
            assert!(!use_tls);
            assert!(
                payload.starts_with(b"GET / HTTP/1.1\r\n"),
                "unexpected framed HTTP request: {:?}",
                String::from_utf8_lossy(payload)
            );
        }
        other => panic!("expected NetworkRequest across provider seam, got {other:?}"),
    }
}

#[test]
fn external_http_framing_rejects_control_bytes_before_egress() {
    for source in [
        "require('http').get({ host: 'example.com', path: '/ok\\r\\nX-Evil: yes' });",
        "require('http').get({ host: 'example.com', path: '/', headers: { X: 'ok\\r\\nInjected: yes' } });",
        "require('http').request({ host: 'example.com', path: '/', method: 'GET\\r\\nX-Evil: yes' });",
    ] {
        let error = eval_error(source);
        assert!(
            error.contains("control")
                || error.contains("HTTP token method")
                || error.contains("absolute HTTP path"),
            "wire-unsafe input must fail before provider dispatch: {error}"
        );
        assert!(
            !error.contains("NetworkEgress"),
            "validation must precede the capability/provider seam: {error}"
        );
    }
}

#[test]
fn sparse_header_arrays_are_bounded_before_native_iteration() {
    let error = eval_error(
        r#"
        const http = require('http');
        const values = [];
        values.length = 2147483647;
        const server = http.createServer((req, res) => res.end());
        server.listen(0, '127.0.0.1', () => {
          const request = http.request({ host: '127.0.0.1', port: server.address().port });
          request.setHeader('X-Sparse', values);
        });
        "#,
    );
    assert!(
        error.contains("header array length") || error.contains("128"),
        "sparse header arrays must fail at the bounded-work preflight: {error}"
    );
}

#[test]
fn response_end_precedes_close_when_agent_is_disabled() {
    let source = r#"
        const http = require('http');
        const server = http.createServer((req, res) => res.end('bye'));
        server.listen(0, '127.0.0.1', () => {
          http.get({
            host: '127.0.0.1',
            port: server.address().port,
            path: '/',
            agent: false
          }, res => {
            const order = [];
            res.on('end', () => order.push('end'));
            res.on('close', () => {
              order.push('close');
              console.log(order.join(','));
              server.close();
            });
            res.resume();
          });
        });
    "#;
    assert_eq!(eval_console(source), "end,close");
}

#[test]
fn status_methods_and_agent_are_bounded_pure_compute_surfaces() {
    let source = r#"
        const http = require('node:http');
        const agent = new http.Agent();
        console.log(http.STATUS_CODES[404], http.STATUS_CODES[200]);
        console.log(http.METHODS.includes('GET'), http.METHODS.includes('POST'), http.METHODS.includes('PUT'));
        console.log(agent.keepAlive === false || agent.keepAlive === undefined);
        console.log(typeof agent.protocol === 'string' ? agent.protocol : 'none');
    "#;
    assert_eq!(
        eval_default_console(source),
        "Not Found OK\ntrue true true\ntrue\nhttp:"
    );
}

#[test]
fn http_module_provenance_and_unknown_surfaces_fail_closed() {
    let rejected = [
        (
            "unused module possession",
            "const http = require('http'); console.log('unreachable');",
        ),
        (
            "unknown member",
            "const http = require('http'); console.log(typeof http.validateHeaderName);",
        ),
        (
            "dynamic specifier",
            "const name = 'http'; const http = require(name); console.log(http.METHODS);",
        ),
        (
            "module alias escape",
            "const http = require('http'); function take(value) { return value; } console.log(take(http));",
        ),
        (
            "consumed method escape",
            "const http = require('http'); const create = http.createServer; console.log(create);",
        ),
        (
            "mutable alias authority confusion",
            "let http = require('http'); http = { get() { return 'local'; } }; console.log(http.get('/'));",
        ),
        (
            "direct module member mutation",
            "const http = require('http'); http.createServer = () => 'forged'; console.log(http.createServer());",
        ),
    ];
    for (label, source) in rejected {
        for (mode, error) in [
            ("default", eval_default_error(source)),
            ("network_egress", eval_error(source)),
        ] {
            assert!(
                error.contains("ambient authority violation")
                    || error.contains("require")
                    || error.contains("lowering"),
                "{label} ({mode}) must stay fail closed, got: {error}"
            );
        }
    }

    // A lexically shadowed `require` parameter invokes the local JavaScript
    // value without acquiring HTTP builtin provenance or ambient module_load:
    // running on HybridRouter::default() (no network_egress, no module_load)
    // proves neither authority was emitted.
    assert_eq!(
        eval_default_console(
            r#"
            function probe(require) {
              const http = require('http');
              return http.createServer();
            }
            const marker = { createServer() { return 'local'; } };
            console.log(probe(() => marker));
            "#,
        ),
        "local",
        "a lexically shadowed `require` name must call the local binding without acquiring HTTP builtin provenance"
    );
}

/// The request of a loopback server is read with the functions of the `stream`
/// module. Node prints the same lines for each program.
#[test]
fn a_server_can_iterate_and_pipe_its_requests() {
    let program = |handler: &str| {
        format!(
            "const http = require('http');
             const server = http.createServer({handler});
             server.listen(0, '127.0.0.1', () => {{
               const options = {{ host: '127.0.0.1', port: server.address().port, path: '/', method: 'POST' }};
               const request = http.request(options, async (answer) => {{
                 let text = '';
                 for await (const chunk of answer) text += chunk;
                 console.log(answer.statusCode, text);
                 server.close();
               }});
               request.end('some text');
             }});"
        )
    };
    for (handler, expected) in [
        (
            "async (req, res) => { let n = 0; for await (const chunk of req) n += chunk.length; \
             res.end('got ' + n); }",
            "200 got 9",
        ),
        (
            "async (req, res) => { req.setEncoding('utf8'); let t = ''; \
             for await (const chunk of req) { await new Promise((ok) => setTimeout(ok, 5)); \
             t += chunk.toUpperCase(); } res.end(t); }",
            "200 SOME TEXT",
        ),
        ("(req, res) => { req.pipe(res); }", "200 some text"),
        (
            "(req, res) => { const { PassThrough } = require('stream'); \
             req.pipe(new PassThrough()).pipe(res); }",
            "200 some text",
        ),
    ] {
        // These functions belong to the `stream` module, which calls
        // `process.nextTick`.
        let mut package = http_package(&program(handler));
        package.capabilities.push("timer".to_string());
        assert_eq!(eval_package(package), expected, "{handler}");
    }
}
