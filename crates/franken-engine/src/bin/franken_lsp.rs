#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::authority_footprint::{
    AnalysisCompleteness, AuthorityFootprintReport, CheckFinding, FindingConfidence,
    SourceLocation, analyze_authority_footprint_with_react_language,
    react_language_for_source_label,
};
use frankenengine_engine::react_compilation_pipeline::ReactInputLanguage;
use serde_json::{Value, json};

fn main() {
    if let Err(error) = run() {
        eprintln!("franken-lsp: {error}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    let mut server = LspServer::default();

    while let Some(message) = read_lsp_message(&mut reader)? {
        let responses = server.handle_message(message);
        for response in responses {
            write_lsp_message(&mut writer, &response)?;
        }
        if server.should_exit {
            break;
        }
    }

    Ok(())
}

struct DocumentState {
    version: Option<i64>,
    language_id: Option<String>,
    report: AuthorityFootprintReport,
}

struct LspServer {
    documents: BTreeMap<String, DocumentState>,
    default_parse_goal: ParseGoal,
    should_exit: bool,
}

impl Default for LspServer {
    fn default() -> Self {
        Self {
            documents: BTreeMap::new(),
            default_parse_goal: ParseGoal::Script,
            should_exit: false,
        }
    }
}

impl LspServer {
    fn handle_message(&mut self, message: Value) -> Vec<Value> {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("");
        let id = message.get("id").cloned();

        match method {
            "initialize" => {
                self.default_parse_goal = parse_goal_from_options(
                    message
                        .pointer("/params/initializationOptions/parse_goal")
                        .or_else(|| message.pointer("/params/initializationOptions/parseGoal"))
                        .and_then(Value::as_str),
                    self.default_parse_goal,
                );
                id.into_iter()
                    .map(|request_id| response(request_id, initialize_result()))
                    .collect()
            }
            "initialized" => Vec::new(),
            "textDocument/didOpen" => self.handle_did_open(&message),
            "textDocument/didChange" => self.handle_did_change(&message),
            "textDocument/didClose" => self.handle_did_close(&message),
            "textDocument/hover" => id
                .into_iter()
                .map(|request_id| response(request_id, self.handle_hover(&message)))
                .collect(),
            "textDocument/codeLens" => id
                .into_iter()
                .map(|request_id| response(request_id, self.handle_code_lens(&message)))
                .collect(),
            "shutdown" => id
                .into_iter()
                .map(|request_id| response(request_id, Value::Null))
                .collect(),
            "exit" => {
                self.should_exit = true;
                Vec::new()
            }
            _ => id
                .into_iter()
                .map(|request_id| error_response(request_id, -32601, "method not found"))
                .collect(),
        }
    }

    fn handle_did_open(&mut self, message: &Value) -> Vec<Value> {
        let Some(uri) = message
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };
        let Some(text) = message
            .pointer("/params/textDocument/text")
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };

        let language_id = message
            .pointer("/params/textDocument/languageId")
            .and_then(Value::as_str);
        let parse_goal = parse_goal_for_document(uri, language_id, text, self.default_parse_goal);
        let react_language = react_language_for_document(uri, language_id);
        let version = message
            .pointer("/params/textDocument/version")
            .and_then(Value::as_i64);
        let report =
            analyze_authority_footprint_with_react_language(text, uri, parse_goal, react_language);
        self.documents.insert(
            uri.to_string(),
            DocumentState {
                version,
                language_id: language_id.map(str::to_string),
                report,
            },
        );
        vec![self.publish_diagnostics(uri)]
    }

    fn handle_did_change(&mut self, message: &Value) -> Vec<Value> {
        let Some(uri) = message
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };
        let Some(text) = message
            .pointer("/params/contentChanges")
            .and_then(Value::as_array)
            .and_then(|changes| changes.last())
            .and_then(|change| change.get("text"))
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };

        let version = message
            .pointer("/params/textDocument/version")
            .and_then(Value::as_i64);
        let language_id = self
            .documents
            .get(uri)
            .and_then(|document| document.language_id.clone());
        let parse_goal =
            parse_goal_for_document(uri, language_id.as_deref(), text, self.default_parse_goal);
        let react_language = react_language_for_document(uri, language_id.as_deref());
        let report =
            analyze_authority_footprint_with_react_language(text, uri, parse_goal, react_language);
        self.documents.insert(
            uri.to_string(),
            DocumentState {
                version,
                language_id,
                report,
            },
        );
        vec![self.publish_diagnostics(uri)]
    }

    fn handle_did_close(&mut self, message: &Value) -> Vec<Value> {
        let Some(uri) = message
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        else {
            return Vec::new();
        };
        self.documents.remove(uri);
        vec![json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": [],
            },
        })]
    }

    fn handle_hover(&self, message: &Value) -> Value {
        let Some(uri) = message
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        else {
            return Value::Null;
        };
        let Some(document) = self.documents.get(uri) else {
            return Value::Null;
        };
        let line = message
            .pointer("/params/position/line")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let character = message
            .pointer("/params/position/character")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        hover_for_report(&document.report, line, character)
    }

    fn handle_code_lens(&self, message: &Value) -> Value {
        let Some(uri) = message
            .pointer("/params/textDocument/uri")
            .and_then(Value::as_str)
        else {
            return json!([]);
        };
        let Some(document) = self.documents.get(uri) else {
            return json!([]);
        };

        json!([top_of_file_code_lens(&document.report)])
    }

    fn publish_diagnostics(&self, uri: &str) -> Value {
        let Some(document) = self.documents.get(uri) else {
            return json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": uri,
                    "diagnostics": [],
                },
            });
        };

        let diagnostics = diagnostics_for_report(&document.report);
        let mut params = json!({
            "uri": uri,
            "diagnostics": diagnostics,
        });
        if let Some(version) = document.version {
            params["version"] = json!(version);
        }

        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": params,
        })
    }
}

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": {
                "openClose": true,
                "change": 1
            },
            "hoverProvider": true,
            "codeLensProvider": {
                "resolveProvider": false
            }
        },
        "serverInfo": {
            "name": "franken-lsp",
            "version": env!("CARGO_PKG_VERSION")
        }
    })
}

fn parse_goal_from_options(value: Option<&str>, fallback: ParseGoal) -> ParseGoal {
    match value.unwrap_or_default().to_ascii_lowercase().as_str() {
        "module" => ParseGoal::Module,
        "script" => ParseGoal::Script,
        _ => fallback,
    }
}

fn react_language_for_document(uri: &str, language_id: Option<&str>) -> Option<ReactInputLanguage> {
    match language_id {
        Some("javascriptreact") => Some(ReactInputLanguage::Jsx),
        Some("typescriptreact") => Some(ReactInputLanguage::Tsx),
        _ => react_language_for_source_label(uri),
    }
}

fn is_js_line_terminator(ch: char) -> bool {
    matches!(ch, '\n' | '\r' | '\u{2028}' | '\u{2029}')
}

fn advance_past_line_terminator(s: &str) -> Option<&str> {
    let idx = s.find(is_js_line_terminator)?;
    let ch = s[idx..].chars().next()?;
    Some(&s[idx + ch.len_utf8()..])
}

fn skip_leading_js_trivia(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_slash) = s.strip_prefix("//") {
            match advance_past_line_terminator(after_slash) {
                Some(rest) => s = rest,
                None => return "",
            }
        } else if let Some(after_block) = s.strip_prefix("/*") {
            match after_block.find("*/") {
                Some(end) => s = &after_block[end + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

fn is_js_ident_continue(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '$'
}

fn starts_with_esm_declaration(text: &str) -> bool {
    let mut s = text.strip_prefix('\u{feff}').unwrap_or(text);
    if let Some(after_shebang) = s.strip_prefix("#!") {
        match advance_past_line_terminator(after_shebang) {
            Some(rest) => s = rest,
            None => return false,
        }
    }
    s = skip_leading_js_trivia(s);
    if let Some(rest) = s.strip_prefix("export") {
        if rest.chars().next().is_some_and(is_js_ident_continue) {
            return false;
        }
        let after = skip_leading_js_trivia(rest);
        return after
            .chars()
            .next()
            .is_some_and(|ch| matches!(ch, '{' | '*') || is_js_ident_continue(ch));
    }
    if let Some(rest) = s.strip_prefix("import") {
        if rest.chars().next().is_some_and(is_js_ident_continue) {
            return false;
        }
        let after = skip_leading_js_trivia(rest);
        return after.chars().next().is_some_and(|ch| {
            // Exclude dynamic `import(...)`, which is valid in Script.
            ch != '(' && (matches!(ch, '{' | '*' | '\'' | '"' | '.') || is_js_ident_continue(ch))
        });
    }
    false
}

fn parse_goal_for_document(
    uri: &str,
    language_id: Option<&str>,
    text: &str,
    fallback: ParseGoal,
) -> ParseGoal {
    let clean_uri = uri.split(['?', '#']).next().unwrap_or(uri);
    let lower_uri = clean_uri.to_ascii_lowercase();
    if lower_uri.ends_with(".mjs")
        || lower_uri.ends_with(".mts")
        || react_language_for_document(uri, language_id).is_some()
    {
        return ParseGoal::Module;
    }
    if starts_with_esm_declaration(text) {
        return ParseGoal::Module;
    }
    fallback
}

fn diagnostics_for_report(report: &AuthorityFootprintReport) -> Vec<Value> {
    if !report.analyzable {
        return vec![json!({
            "range": zero_width_top_range(),
            "severity": 1,
            "code": "FE-CAP-UNANALYZABLE",
            "source": "franken-lsp",
            "message": report.fail_closed_reason.as_deref().unwrap_or("source is unanalyzable"),
            "data": {
                "analysis_completeness": report.analysis_completeness.as_str(),
                "report_sha256": report.report_sha256.as_str(),
            },
        })];
    }

    report
        .findings
        .iter()
        .map(|finding| diagnostic_for_finding(finding, report.analysis_completeness))
        .collect()
}

fn diagnostic_for_finding(
    finding: &CheckFinding,
    analysis_completeness: AnalysisCompleteness,
) -> Value {
    json!({
        "range": finding
            .location
            .as_ref()
            .map(source_location_to_range)
            .unwrap_or_else(zero_width_top_range),
        "severity": match finding.confidence {
            FindingConfidence::Definite => 1,
            FindingConfidence::Undetermined => 2,
        },
        "code": finding.error_code.as_str(),
        "source": "franken-lsp",
        "message": finding.message.as_str(),
        "data": {
            "kind": finding.kind,
            "confidence": finding.confidence,
            "accessor": finding.accessor.as_deref(),
            "implied_capability": finding.implied_capability,
            "analysis_completeness": analysis_completeness.as_str(),
        },
    })
}

fn hover_for_report(report: &AuthorityFootprintReport, line: u64, character: u64) -> Value {
    for finding in &report.findings {
        if finding
            .location
            .as_ref()
            .is_some_and(|location| position_in_location(location, line, character))
        {
            let effect = finding
                .implied_capability
                .map(|capability| format!("required capability: {capability:?} ({capability})"))
                .unwrap_or_else(|| "IFC finding from flow-proof artifact".to_string());
            return json!({
                "contents": {
                    "kind": "markdown",
                    "value": format!(
                        "error[{}]\n\n{}\n\n{}",
                        finding.error_code, finding.message, effect
                    ),
                },
                "range": finding
                    .location
                    .as_ref()
                    .map(source_location_to_range)
                    .unwrap_or_else(zero_width_top_range),
            });
        }
    }

    for requirement in &report.required_capabilities {
        for location in &requirement.call_sites {
            if position_in_location(location, line, character) {
                return json!({
                    "contents": {
                        "kind": "markdown",
                        "value": format!(
                            "required capability: {}\n\nEffect set: {}",
                            requirement.capability_tag, requirement.capability_tag
                        ),
                    },
                    "range": source_location_to_range(location),
                });
            }
        }
    }

    json!({
        "contents": {
            "kind": "markdown",
            "value": format!(
                "Authority footprint: {}\n\n{}",
                capability_summary(report), report.least_authority_suggestion
            ),
        },
        "range": zero_width_top_range(),
    })
}

fn top_of_file_code_lens(report: &AuthorityFootprintReport) -> Value {
    json!({
        "range": zero_width_top_range(),
        "command": {
            "title": format!("Authority footprint: {}", capability_summary(report)),
            "command": "franken-lsp.authorityFootprint",
            "arguments": [{
                "schema_version": report.schema_version.as_str(),
                "source_sha256": report.source_sha256.as_str(),
                "report_sha256": report.report_sha256.as_str(),
                "analysis_completeness": report.analysis_completeness.as_str(),
                "required_capabilities": report.required_capabilities.clone(),
            }],
        },
    })
}

fn capability_summary(report: &AuthorityFootprintReport) -> String {
    if report.required_capabilities.is_empty() {
        return "none".to_string();
    }
    report
        .required_capabilities
        .iter()
        .map(|requirement| {
            requirement
                .capability
                .map(|capability| format!("{capability:?} ({})", requirement.capability_tag))
                .unwrap_or_else(|| requirement.capability_tag.clone())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn source_location_to_range(location: &SourceLocation) -> Value {
    let start_line = location.start_line.saturating_sub(1);
    let start_character = location.start_column.saturating_sub(1);
    let mut end_line = location.end_line.saturating_sub(1);
    let mut end_character = location.end_column.saturating_sub(1);
    if end_line < start_line || (end_line == start_line && end_character <= start_character) {
        end_line = start_line;
        end_character = start_character.saturating_add(1);
    }

    json!({
        "start": {
            "line": start_line,
            "character": start_character,
        },
        "end": {
            "line": end_line,
            "character": end_character,
        },
    })
}

fn zero_width_top_range() -> Value {
    json!({
        "start": {
            "line": 0,
            "character": 0,
        },
        "end": {
            "line": 0,
            "character": 1,
        },
    })
}

fn position_in_location(location: &SourceLocation, line: u64, character: u64) -> bool {
    let start_line = location.start_line.saturating_sub(1);
    let start_character = location.start_column.saturating_sub(1);
    let end_line = location.end_line.saturating_sub(1);
    let end_character = location.end_column.saturating_sub(1);

    if line < start_line || line > end_line {
        return false;
    }
    if line == start_line && character < start_character {
        return false;
    }
    if line == end_line && character > end_character {
        return false;
    }
    true
}

fn response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        },
    })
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
    serde_json::from_slice(&body).map(Some).map_err(|error| {
        format!(
            "failed to decode JSON-RPC message `{}`: {error}",
            String::from_utf8_lossy(&body)
        )
    })
}

fn write_lsp_message<W: Write>(writer: &mut W, message: &Value) -> Result<(), String> {
    let body = serde_json::to_vec(message)
        .map_err(|error| format!("failed to encode JSON-RPC message: {error}"))?;
    write!(writer, "Content-Length: {}\r\n\r\n", body.len())
        .map_err(|error| format!("failed to write LSP header: {error}"))?;
    writer
        .write_all(&body)
        .map_err(|error| format!("failed to write LSP body: {error}"))?;
    writer
        .flush()
        .map_err(|error| format!("failed to flush LSP output: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_goal_classifies_esm_through_comments_shebang_bom_and_excludes_dynamic_import() {
        for esm in [
            "import x from 'y';",
            "import{a}from'b';",
            "import* as ns from 'm';",
            "import 'side-effect';",
            "import.meta.url;",
            "export const x = 1;",
            "export{x};",
            "export*from'm';",
            "\u{feff}// header\n/* block */\nexport const y = 2;",
            "#!/usr/bin/env node\n// license\nimport { z } from 'z';",
        ] {
            assert_eq!(
                parse_goal_for_document("file:///tmp/app.js", None, esm, ParseGoal::Script),
                ParseGoal::Module,
                "expected Module for: {esm:?}"
            );
        }

        for script in [
            "const x = 1;",
            "import('./dynamic.js');",
            "import ('./dynamic.js');",
            "important = 1;",
            "exported = 2;",
            "/* unterminated comment",
            "// comment only",
        ] {
            assert_eq!(
                parse_goal_for_document("file:///tmp/app.js", None, script, ParseGoal::Script),
                ParseGoal::Script,
                "expected Script for: {script:?}"
            );
        }

        assert_eq!(
            parse_goal_for_document(
                "file:///tmp/App.MJS?v=1#hash",
                None,
                "const x = 1;",
                ParseGoal::Script
            ),
            ParseGoal::Module
        );
        assert_eq!(
            parse_goal_for_document(
                "file:///tmp/View.TSX?raw=1",
                None,
                "const x = 1;",
                ParseGoal::Script
            ),
            ParseGoal::Module
        );
    }
}
