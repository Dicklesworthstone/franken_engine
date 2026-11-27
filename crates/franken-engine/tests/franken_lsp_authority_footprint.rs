//! Integration tests for `franken-lsp` (E5.T3).
//!
//! The server is intentionally a thin LSP wrapper around the E5.T1 authority
//! footprint analyzer. These tests drive the shipped binary over stdio
//! JSON-RPC framing and assert that editor diagnostics, hovers, and code lens
//! output come from the same report fields as `frankenctl check`.
#![forbid(unsafe_code)]

use std::io::{BufRead, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde_json::{Value, json};

#[test]
fn lsp_publishes_authority_diagnostics_hover_and_code_lens() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_franken-lsp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("franken-lsp should spawn");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    let stdout = child.stdout.take().expect("stdout pipe");
    let messages = spawn_reader(stdout);

    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "capabilities": {},
                "initializationOptions": {
                    "parse_goal": "script"
                }
            }
        }),
    );
    let initialize = recv_matching(&messages, |message| message["id"] == 1);
    assert_eq!(initialize["result"]["capabilities"]["hoverProvider"], true);

    let uri = "file:///tmp/franken-lsp-fixture.js";
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "javascript",
                    "version": 1,
                    "text": "const greeting = \"hello\";\nconst secret = process.env;\n"
                }
            }
        }),
    );

    let publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
    });
    let diagnostics = publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic["code"], "FE-CAP-0001");
    assert_eq!(diagnostic["source"], "franken-lsp");
    assert_eq!(diagnostic["data"]["confidence"], "definite");
    assert_eq!(diagnostic["data"]["implied_capability"], "EnvRead");
    assert_eq!(
        diagnostic["range"]["start"]["line"], 1,
        "LSP diagnostics are zero-based, so source line 2 is line 1"
    );

    let hover_line = diagnostic["range"]["start"]["line"]
        .as_u64()
        .expect("hover line");
    let hover_character = diagnostic["range"]["start"]["character"]
        .as_u64()
        .expect("hover character");
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": {
                    "uri": uri
                },
                "position": {
                    "line": hover_line,
                    "character": hover_character
                }
            }
        }),
    );
    let hover = recv_matching(&messages, |message| message["id"] == 2);
    let hover_text = hover["result"]["contents"]["value"]
        .as_str()
        .expect("markdown hover text");
    assert!(hover_text.contains("FE-CAP-0001"), "{hover_text}");
    assert!(hover_text.contains("EnvRead"), "{hover_text}");

    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/codeLens",
            "params": {
                "textDocument": {
                    "uri": uri
                }
            }
        }),
    );
    let code_lens = recv_matching(&messages, |message| message["id"] == 3);
    let lenses = code_lens["result"].as_array().expect("code lens array");
    assert_eq!(lenses.len(), 1);
    let title = lenses[0]["command"]["title"]
        .as_str()
        .expect("code lens title");
    assert!(title.contains("Authority footprint"), "{title}");
    assert!(title.contains("EnvRead"), "{title}");
    assert_eq!(
        lenses[0]["command"]["command"],
        "franken-lsp.authorityFootprint"
    );
    let args = lenses[0]["command"]["arguments"]
        .as_array()
        .expect("code lens arguments");
    let report_sha = args[0]["report_sha256"].as_str().expect("report_sha256");
    assert_eq!(report_sha.len(), 64, "{report_sha}");

    shutdown(&mut child, &mut stdin, &messages);
}

#[test]
fn lsp_analyzes_jsx_tsx_components_and_reports_jsx_compile_errors() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_franken-lsp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("franken-lsp should spawn");
    let mut stdin = child.stdin.take().expect("stdin pipe");
    let stdout = child.stdout.take().expect("stdout pipe");
    let messages = spawn_reader(stdout);

    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "capabilities": {}
            }
        }),
    );
    let _initialize = recv_matching(&messages, |message| message["id"] == 1);

    // 1. Clean TSX component with fragment <>...</> and TypeScript prop annotation.
    let clean_uri = "file:///tmp/CleanCard.tsx";
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": clean_uri,
                    "languageId": "typescriptreact",
                    "version": 1,
                    "text": "interface Props { title: string }\nexport function Card(props: Props) {\n  return <><h1>{props.title}</h1></>;\n}\n"
                }
            }
        }),
    );
    let clean_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == clean_uri
    });
    assert_eq!(
        clean_publish["params"]["diagnostics"]
            .as_array()
            .expect("diagnostics array")
            .len(),
        0,
        "clean TSX component with fragment must emit zero diagnostics: {clean_publish}"
    );

    // 2. TSX module with interface erasure + JSX expression expansion before an
    // ambient-authority violation: verifies V3 source-map remapping back to the
    // exact original line (line 5 -> 0-based line 4), not the shifted generated line.
    let violation_uri = "file:///tmp/EnvBanner.tsx";
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": violation_uri,
                    "languageId": "typescriptreact",
                    "version": 1,
                    "text": "interface BannerProps { label: string }\nexport function Banner(props: BannerProps) {\n  return <section>{props.label}</section>;\n}\nconst secret = process.env;\n"
                }
            }
        }),
    );
    let violation_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == violation_uri
    });
    let violation_diags = violation_publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(violation_diags.len(), 1, "{violation_publish}");
    assert_eq!(violation_diags[0]["code"], "FE-CAP-0001");
    assert_eq!(violation_diags[0]["data"]["implied_capability"], "EnvRead");
    assert_eq!(
        violation_diags[0]["range"]["start"]["line"], 4,
        "source-map remapping should point to original line 5 (0-based line 4) after interface erasure and JSX lowering: {violation_publish}"
    );

    // Hover over the remapped violation line.
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/hover",
            "params": {
                "textDocument": { "uri": violation_uri },
                "position": {
                    "line": violation_diags[0]["range"]["start"]["line"],
                    "character": violation_diags[0]["range"]["start"]["character"]
                }
            }
        }),
    );
    let hover = recv_matching(&messages, |message| message["id"] == 2);
    let hover_text = hover["result"]["contents"]["value"]
        .as_str()
        .expect("markdown hover text");
    assert!(hover_text.contains("FE-CAP-0001"), "{hover_text}");
    assert!(hover_text.contains("EnvRead"), "{hover_text}");

    // 3. didChange introducing a malformed JSX tag surfaces a fail-closed diagnostic.
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": {
                    "uri": violation_uri,
                    "version": 2
                },
                "contentChanges": [{
                    "text": "export function Broken() {\n  return <div><span></div>;\n}\n"
                }]
            }
        }),
    );
    let broken_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == violation_uri
            && message["params"]["version"] == 2
    });
    let broken_diags = broken_publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(broken_diags.len(), 1, "{broken_publish}");
    assert_eq!(broken_diags[0]["code"], "FE-CAP-UNANALYZABLE");
    let broken_msg = broken_diags[0]["message"].as_str().expect("message");
    assert!(
        broken_msg.contains("jsx/tsx compilation failed"),
        "expected JSX compile diagnostic, got: {broken_msg}"
    );

    // 4. didClose clears published diagnostics.
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didClose",
            "params": {
                "textDocument": { "uri": violation_uri }
            }
        }),
    );
    let close_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == violation_uri
            && message["params"]["diagnostics"]
                .as_array()
                .is_some_and(Vec::is_empty)
    });
    assert!(
        close_publish["params"]["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .is_empty()
    );

    // 5. Empty .js document opened as Script then updated via batched didChange
    // containing an ES module export must recompute parse_goal and apply the
    // final contentChanges entry (regression for stale parse_goal + [0] index).
    let dynamic_uri = "file:///tmp/DynamicModule.js";
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": dynamic_uri,
                    "languageId": "javascript",
                    "version": 1,
                    "text": ""
                }
            }
        }),
    );
    let _empty_open = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == dynamic_uri
            && message["params"]["version"] == 1
    });
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": {
                    "uri": dynamic_uri,
                    "version": 2
                },
                "contentChanges": [
                    { "text": "const benign = 1;\n" },
                    { "text": "export const leakedEnv = process.env;\n" }
                ]
            }
        }),
    );
    let dynamic_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == dynamic_uri
            && message["params"]["version"] == 2
    });
    let dynamic_diags = dynamic_publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(dynamic_diags.len(), 1, "{dynamic_publish}");
    assert_eq!(dynamic_diags[0]["code"], "FE-CAP-0001");
    assert_eq!(dynamic_diags[0]["data"]["implied_capability"], "EnvRead");

    // 6. Header comments before ESM `export` must still classify as Module
    //    (not fail closed as Script), and `export{...}` without space also
    //    classifies as Module.
    write_lsp_message(
        &mut stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": {
                    "uri": dynamic_uri,
                    "version": 3
                },
                "contentChanges": [
                    { "text": "// SPDX-License-Identifier: MIT\n/* module header */\nexport const leakedAfterComment = process.env;\n" }
                ]
            }
        }),
    );
    let commented_publish = recv_matching(&messages, |message| {
        message["method"] == "textDocument/publishDiagnostics"
            && message["params"]["uri"] == dynamic_uri
            && message["params"]["version"] == 3
    });
    let commented_diags = commented_publish["params"]["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    assert_eq!(commented_diags.len(), 1, "{commented_publish}");
    assert_eq!(commented_diags[0]["code"], "FE-CAP-0001");
    assert_eq!(commented_diags[0]["range"]["start"]["line"], 2);

    shutdown(&mut child, &mut stdin, &messages);
}

fn spawn_reader<R: Read + Send + 'static>(stdout: R) -> Receiver<Value> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = std::io::BufReader::new(stdout);
        loop {
            match read_lsp_message(&mut reader) {
                Ok(Some(message)) => {
                    if sender.send(message).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(error) => panic!("failed to read LSP message: {error}"),
            }
        }
    });
    receiver
}

fn recv_matching<F>(messages: &Receiver<Value>, predicate: F) -> Value
where
    F: Fn(&Value) -> bool,
{
    let mut seen = Vec::new();
    for _ in 0..20 {
        let message = messages
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|error| {
                panic!("timed out waiting for LSP message; seen={seen:?}; {error}")
            });
        if predicate(&message) {
            return message;
        }
        seen.push(message);
    }
    panic!("matching LSP message not received; seen={seen:?}");
}

fn shutdown(child: &mut Child, stdin: &mut ChildStdin, messages: &Receiver<Value>) {
    write_lsp_message(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "shutdown",
            "params": null
        }),
    );
    let _ = recv_matching(messages, |message| message["id"] == 4);
    write_lsp_message(
        stdin,
        &json!({
            "jsonrpc": "2.0",
            "method": "exit",
            "params": null
        }),
    );
    let status = child
        .wait()
        .expect("franken-lsp exits after exit notification");
    assert!(status.success(), "franken-lsp exited with {status}");
}

fn write_lsp_message(writer: &mut ChildStdin, message: &Value) {
    let body = serde_json::to_vec(message).expect("encode JSON-RPC message");
    write!(writer, "Content-Length: {}\r\n\r\n", body.len()).expect("write LSP header");
    writer.write_all(&body).expect("write LSP body");
    writer.flush().expect("flush LSP body");
}

fn read_lsp_message<R: BufRead>(reader: &mut R) -> Result<Option<Value>, String> {
    let mut content_length = None;
    let mut line = String::new();

    loop {
        line.clear();
        let bytes = reader
            .read_line(&mut line)
            .map_err(|error| format!("failed to read LSP header: {error}"))?;
        if bytes == 0 {
            return Ok(None);
        }
        let header = line.trim_end_matches(&['\r', '\n'][..]);
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            content_length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .map_err(|error| format!("invalid Content-Length `{value}`: {error}"))?,
            );
        }
    }

    let Some(content_length) = content_length else {
        return Err("missing Content-Length header".to_string());
    };
    let mut body = vec![0; content_length];
    reader
        .read_exact(&mut body)
        .map_err(|error| format!("failed to read LSP body: {error}"))?;
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|error| format!("failed to decode LSP body: {error}"))
}
