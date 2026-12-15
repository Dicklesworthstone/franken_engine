//! Zero placeholder scanning and inventory system.
//!
//! Scans the codebase for zero placeholder patterns that indicate incomplete
//! implementation areas. Categorizes findings by subsystem and tracks status
//! (open placeholder, fail-closed, or resolved).
//!
//! Used for technical debt tracking and implementation completeness auditing.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::hash_tiers::ContentHash;
use serde::{Deserialize, Serialize};

use crate::lowering_gap_inventory::{self, LoweringGapInventory, LoweringGapStatus};
use crate::parser_gap_inventory::{self, ParserGapInventory, ParserGapRemediationStatus};

pub const ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION: &str = "franken-engine.zero-placeholder-scan.v1";
pub const ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION: &str =
    "franken-engine.zero-placeholder-scan.trace-ids.v1";
pub const ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION: &str =
    "franken-engine.zero-placeholder-scan.run-manifest.v1";
pub const ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION: &str =
    "franken-engine.zero-placeholder-scan.event.v1";
pub const ZERO_PLACEHOLDER_SCAN_COMPONENT: &str = "zero_placeholder_scan";
pub const ZERO_PLACEHOLDER_SCAN_POLICY_ID: &str = "franken-engine.zero-placeholder-scan.policy.v1";
/// Total findings aggregated by [`zero_placeholder_scan_inventory`]. This is a
/// deliberate tripwire: bump it (and the per-subsystem asserts in
/// `zero_placeholder_inventory_aggregates_all_subsystems`) only after confirming
/// a gap-site change is intentional. Composition: 7 parser
/// (`ParserGapSiteId::ALL`) + 7 lowering (`LoweringGapSiteId::ALL`) + 4 runtime
/// + 2 cli-docs. (Parser/lowering each gained `TryCatchFinallySemantics` when the
///   Track-H exception-semantics inventories were promoted in 03817f08.)
pub const ZERO_PLACEHOLDER_SCAN_FINDING_COUNT: usize = 20;

const DOCS_HELP_AUDIT_CONTRACT_JSON: &str =
    include_str!("../docs/rgc_docs_help_surface_audit_v1.json");
const CLI_DOCS_HELP_POLICY_ID: &str = "policy-rgc-docs-help-surface-audit-v1";
const CLI_DOCS_HELP_BEAD_ID: &str = "bd-1lsy.10.11.1";
const SCRIPT_MEASUREMENT_TRUTH_BEAD_ID: &str = "bd-gxsdx";
const THROUGHPUT_BASELINES_SCRIPT: &str = "scripts/benchmarks/throughput_baselines.sh";
const RED_TEAM_COMPROMISE_RATE_SCRIPT: &str = "scripts/run_red_team_compromise_rate_metric_gate.sh";
const JSON_RUNTIME_BEAD_ID: &str = "bd-2muur.1.4";
const ITERATOR_RUNTIME_BEAD_ID: &str = "bd-1lsy.4.8";
const ASYNC_GENERATOR_RUNTIME_BEAD_ID: &str = "bd-7eefz";

static NEXT_TEMP_FILE_ID: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroPlaceholderSubsystem {
    Parser,
    Lowering,
    Runtime,
    CliDocs,
}

impl ZeroPlaceholderSubsystem {
    pub const ALL: [Self; 4] = [Self::Parser, Self::Lowering, Self::Runtime, Self::CliDocs];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parser => "parser",
            Self::Lowering => "lowering",
            Self::Runtime => "runtime",
            Self::CliDocs => "cli_docs",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroPlaceholderStatus {
    OpenPlaceholder,
    Blocked,
    FailClosed,
    Resolved,
}

impl ZeroPlaceholderStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenPlaceholder => "open_placeholder",
            Self::Blocked => "blocked",
            Self::FailClosed => "fail_closed",
            Self::Resolved => "resolved",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroPlaceholderSeverity {
    High,
    Medium,
    Low,
}

impl ZeroPlaceholderSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderFinding {
    pub finding_id: String,
    pub subsystem: ZeroPlaceholderSubsystem,
    pub status: ZeroPlaceholderStatus,
    pub severity: ZeroPlaceholderSeverity,
    pub owner: String,
    pub owner_bead_id: String,
    pub subject_area: String,
    pub source_reference: String,
    pub observed_behavior: String,
    pub required_behavior: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostic_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderInventory {
    pub schema_version: String,
    pub component: String,
    pub findings: Vec<ZeroPlaceholderFinding>,
}

impl ZeroPlaceholderInventory {
    pub fn open_placeholder_finding_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.status == ZeroPlaceholderStatus::OpenPlaceholder)
            .count()
    }

    pub fn fail_closed_finding_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.status == ZeroPlaceholderStatus::FailClosed)
            .count()
    }

    pub fn resolved_finding_count(&self) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.status == ZeroPlaceholderStatus::Resolved)
            .count()
    }

    pub fn subsystem_summaries(&self) -> Vec<ZeroPlaceholderSubsystemSummary> {
        ZeroPlaceholderSubsystem::ALL
            .iter()
            .map(|subsystem| {
                let findings = self
                    .findings
                    .iter()
                    .filter(|finding| finding.subsystem == *subsystem);
                let mut finding_count = 0u64;
                let mut open_placeholder_finding_count = 0u64;
                let mut fail_closed_finding_count = 0u64;
                let mut resolved_finding_count = 0u64;

                for finding in findings {
                    finding_count += 1;
                    match finding.status {
                        ZeroPlaceholderStatus::OpenPlaceholder => {
                            open_placeholder_finding_count += 1;
                        }
                        ZeroPlaceholderStatus::Blocked => {}
                        ZeroPlaceholderStatus::FailClosed => {
                            fail_closed_finding_count += 1;
                        }
                        ZeroPlaceholderStatus::Resolved => {
                            resolved_finding_count += 1;
                        }
                    }
                }

                ZeroPlaceholderSubsystemSummary {
                    subsystem: *subsystem,
                    finding_count,
                    open_placeholder_finding_count,
                    fail_closed_finding_count,
                    resolved_finding_count,
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderSubsystemSummary {
    pub subsystem: ZeroPlaceholderSubsystem,
    pub finding_count: u64,
    pub open_placeholder_finding_count: u64,
    pub fail_closed_finding_count: u64,
    pub resolved_finding_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderScanArtifactPaths {
    pub zero_placeholder_inventory: String,
    pub trace_ids: String,
    pub run_manifest: String,
    pub events_jsonl: String,
    pub commands_txt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderScanTraceIds {
    pub schema_version: String,
    pub component: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub inventory_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderScanRunManifest {
    pub schema_version: String,
    pub component: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub inventory_hash: String,
    pub finding_count: u64,
    pub open_placeholder_finding_count: u64,
    pub fail_closed_finding_count: u64,
    pub resolved_finding_count: u64,
    pub subsystem_summaries: Vec<ZeroPlaceholderSubsystemSummary>,
    pub artifact_paths: ZeroPlaceholderScanArtifactPaths,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPlaceholderScanEvent {
    pub schema_version: String,
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem: Option<ZeroPlaceholderSubsystem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZeroPlaceholderScanArtifacts {
    pub out_dir: PathBuf,
    pub inventory_path: PathBuf,
    pub trace_ids_path: PathBuf,
    pub run_manifest_path: PathBuf,
    pub events_path: PathBuf,
    pub commands_path: PathBuf,
    pub inventory_hash: String,
    pub finding_count: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum ZeroPlaceholderScanWriteError {
    #[error("failed to serialize `{path}`: {source}")]
    Json {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("failed to write `{path}`: {source}")]
    Io {
        path: String,
        #[source]
        source: io::Error,
    },
    #[error("bundle output directory is already locked by another writer: `{path}`")]
    Busy { path: String },
}

#[derive(Debug, Clone, Deserialize)]
struct DocsHelpSurfaceAuditContract {
    policy_id: String,
    required_help_fragments: Vec<String>,
    banned_help_fragments: Vec<String>,
    required_readme_fragments: Vec<String>,
    banned_readme_fragments: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourcePlaceholderHit {
    pub relative_path: String,
    pub line: usize,
    pub pattern: String,
}

/// Diagnostic code emitted when non-test production source code references
/// compile-time `CARGO_MANIFEST_DIR`, breaking relocated and RCH-built binaries.
pub const PORTABILITY_MANIFEST_DIR_RULE_CODE: &str = "FE-PORTABILITY-0001";

/// Live source-tree scanner that strips Rust comments, string literals, and trailing
/// `#[cfg(test)] mod ... {` blocks, returning any production `todo!()` or `unimplemented!()`
/// macro invocations or `FE-PORTABILITY-0001` compile-time manifest-dir references under `src_root`.
pub fn scan_production_source_placeholders(
    src_root: &Path,
) -> Result<Vec<SourcePlaceholderHit>, io::Error> {
    let mut rs_files = Vec::new();
    collect_rs_files(src_root, &mut rs_files)?;
    rs_files.sort();

    let mut hits = Vec::new();
    for path in rs_files {
        let source = fs::read_to_string(&path)?;
        let sanitized = sanitize_production_rust_source(&source);
        let rel = path
            .strip_prefix(src_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        for (idx, line) in sanitized.lines().enumerate() {
            for pattern in ["todo!(", "unimplemented!("] {
                if contains_macro_token(line, pattern) {
                    hits.push(SourcePlaceholderHit {
                        relative_path: rel.clone(),
                        line: idx + 1,
                        pattern: pattern.trim_end_matches('(').to_string(),
                    });
                }
            }
        }
        if !is_test_or_build_only_rel_path(&rel) {
            let comment_stripped =
                strip_comments_preserving_strings(truncate_at_cfg_test_mod(&source));
            for (idx, line) in comment_stripped.lines().enumerate() {
                if contains_compile_time_manifest_dir_macro(line) {
                    hits.push(SourcePlaceholderHit {
                        relative_path: rel.clone(),
                        line: idx + 1,
                        pattern: PORTABILITY_MANIFEST_DIR_RULE_CODE.to_string(),
                    });
                }
            }
        }
    }
    Ok(hits)
}

fn is_test_or_build_only_rel_path(rel: &str) -> bool {
    rel.ends_with("inline_tests.rs")
        || rel == "build.rs"
        || rel.ends_with("/build.rs")
        || rel.starts_with("tests/")
        || rel.contains("/tests/")
        || rel.starts_with("benches/")
        || rel.contains("/benches/")
}

fn contains_compile_time_manifest_dir_macro(line: &str) -> bool {
    for macro_name in ["env!", "option_env!"] {
        let mut search_from = 0usize;
        while let Some(pos) = line[search_from..].find(macro_name) {
            let abs = search_from + pos;
            let prev_ok = abs == 0
                || !line[..abs]
                    .chars()
                    .next_back()
                    .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
            if prev_ok {
                let rest = line[abs + macro_name.len()..].trim_start();
                if let Some(after_open) = rest.strip_prefix('(') {
                    let arg = after_open.trim_start();
                    if arg.starts_with("\"CARGO_MANIFEST_DIR\"") {
                        return true;
                    }
                }
            }
            search_from = abs + macro_name.len();
        }
    }
    false
}

fn strip_comments_preserving_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut block_comment_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else {
                out.push(if b == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(b as char);
                out.push(bytes[i + 1] as char);
                i += 2;
            } else if b == b'"' {
                in_string = false;
                out.push('"');
                i += 1;
            } else {
                out.push(b as char);
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), io::Error> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_rs_files(&path, out)?;
        } else if ft.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn contains_macro_token(line: &str, needle: &str) -> bool {
    let mut search_from = 0usize;
    while let Some(pos) = line[search_from..].find(needle) {
        let abs = search_from + pos;
        let prev_ok = abs == 0
            || !line[..abs]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if prev_ok {
            return true;
        }
        search_from = abs + needle.len();
    }
    false
}

fn sanitize_production_rust_source(source: &str) -> String {
    let prod_prefix = truncate_at_cfg_test_mod(source);
    let bytes = prod_prefix.as_bytes();
    let mut out = String::with_capacity(prod_prefix.len());
    let mut i = 0usize;
    let mut block_comment_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if block_comment_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else {
                out.push(if b == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                out.push(if bytes[i + 1] == b'\n' { '\n' } else { ' ' });
                i += 2;
            } else if b == b'"' {
                in_string = false;
                out.push(' ');
                i += 1;
            } else {
                out.push(if b == b'\n' { '\n' } else { ' ' });
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_comment_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }
    out
}

fn truncate_at_cfg_test_mod(source: &str) -> &str {
    let lines: Vec<&str> = source.lines().collect();
    let mut offset = 0usize;
    for idx in 0..lines.len() {
        let trimmed = lines[idx].trim();
        if trimmed == "#[cfg(test)]" {
            let mut next_idx = idx + 1;
            while let Some(next_line) = lines.get(next_idx) {
                let next_trimmed = next_line.trim();
                if next_trimmed.is_empty()
                    || next_trimmed.starts_with("#[")
                    || next_trimmed.starts_with("//")
                {
                    next_idx += 1;
                    continue;
                }
                if next_trimmed.starts_with("mod ") && !next_trimmed.ends_with(';') {
                    return &source[..offset];
                }
                break;
            }
        }
        offset += lines[idx].len();
        if source[offset..].starts_with("\r\n") {
            offset += 2;
        } else if source[offset..].starts_with('\n') {
            offset += 1;
        }
    }
    source
}

pub fn zero_placeholder_scan_inventory() -> ZeroPlaceholderInventory {
    let parser_inventory = parser_gap_inventory::parser_gap_inventory();
    let lowering_inventory = lowering_gap_inventory::lowering_gap_inventory();

    let mut findings = Vec::with_capacity(ZERO_PLACEHOLDER_SCAN_FINDING_COUNT);
    findings.extend(parser_findings(&parser_inventory));
    findings.extend(lowering_findings(&lowering_inventory));
    findings.extend(runtime_findings());
    findings.push(cli_docs_truth_guard_finding());
    findings.push(script_measurement_truth_guard_finding());

    ZeroPlaceholderInventory {
        schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
        component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
        findings,
    }
}

pub fn write_zero_placeholder_scan_bundle(
    out_dir: impl AsRef<Path>,
    command_lines: &[String],
) -> Result<ZeroPlaceholderScanArtifacts, ZeroPlaceholderScanWriteError> {
    let out_dir = out_dir.as_ref().to_path_buf();
    fs::create_dir_all(&out_dir).map_err(|source| ZeroPlaceholderScanWriteError::Io {
        path: out_dir.display().to_string(),
        source,
    })?;

    let inventory = zero_placeholder_scan_inventory();
    let inventory_path = out_dir.join("zero_placeholder_inventory.json");
    let trace_ids_path = out_dir.join("trace_ids.json");
    let run_manifest_path = out_dir.join("run_manifest.json");
    let events_path = out_dir.join("events.jsonl");
    let commands_path = out_dir.join("commands.txt");

    let inventory_bytes = canonical_json_bytes(&inventory, &inventory_path)?;
    let inventory_hash = sha256_hex(&inventory_bytes);
    let short_hash = inventory_hash.chars().take(16).collect::<String>();
    let trace_id = format!("trace-zero-placeholder-{short_hash}");
    let decision_id = format!("decision-zero-placeholder-{short_hash}");

    let trace_ids = ZeroPlaceholderScanTraceIds {
        schema_version: ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION.to_string(),
        component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
        trace_id: trace_id.clone(),
        decision_id: decision_id.clone(),
        policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
        inventory_hash: inventory_hash.clone(),
    };
    let trace_ids_bytes = canonical_json_bytes(&trace_ids, &trace_ids_path)?;

    let manifest = ZeroPlaceholderScanRunManifest {
        schema_version: ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION.to_string(),
        component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
        trace_id: trace_id.clone(),
        decision_id: decision_id.clone(),
        policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
        inventory_hash: inventory_hash.clone(),
        finding_count: inventory.findings.len() as u64,
        open_placeholder_finding_count: inventory.open_placeholder_finding_count() as u64,
        fail_closed_finding_count: inventory.fail_closed_finding_count() as u64,
        resolved_finding_count: inventory.resolved_finding_count() as u64,
        subsystem_summaries: inventory.subsystem_summaries(),
        artifact_paths: ZeroPlaceholderScanArtifactPaths {
            zero_placeholder_inventory: "zero_placeholder_inventory.json".to_string(),
            trace_ids: "trace_ids.json".to_string(),
            run_manifest: "run_manifest.json".to_string(),
            events_jsonl: "events.jsonl".to_string(),
            commands_txt: "commands.txt".to_string(),
        },
    };
    let manifest_bytes = canonical_json_bytes(&manifest, &run_manifest_path)?;

    let events = build_inventory_events(&inventory, &trace_id, &decision_id);
    let mut events_jsonl = String::new();
    for event in &events {
        let line =
            serde_json::to_string(event).map_err(|source| ZeroPlaceholderScanWriteError::Json {
                path: events_path.display().to_string(),
                source,
            })?;
        events_jsonl.push_str(&line);
        events_jsonl.push('\n');
    }

    let mut commands_buf = String::new();
    for command in command_lines {
        commands_buf.push_str(command);
        commands_buf.push('\n');
    }

    let _bundle_lock = acquire_bundle_write_lock(&out_dir)?;
    remove_commit_marker(&run_manifest_path)?;
    write_atomic(&inventory_path, &inventory_bytes)?;
    write_atomic(&trace_ids_path, &trace_ids_bytes)?;
    write_atomic(&events_path, events_jsonl.as_bytes())?;
    write_atomic(&commands_path, commands_buf.as_bytes())?;
    write_atomic(&run_manifest_path, &manifest_bytes)?;

    Ok(ZeroPlaceholderScanArtifacts {
        out_dir,
        inventory_path,
        trace_ids_path,
        run_manifest_path,
        events_path,
        commands_path,
        inventory_hash,
        finding_count: inventory.findings.len(),
    })
}

fn parser_findings(inventory: &ParserGapInventory) -> Vec<ZeroPlaceholderFinding> {
    inventory
        .sites
        .iter()
        .map(|site| ZeroPlaceholderFinding {
            finding_id: format!("parser::{}", site.site_id),
            subsystem: ZeroPlaceholderSubsystem::Parser,
            status: map_parser_status(site.remediation_status),
            severity: severity_for_status(map_parser_status(site.remediation_status)),
            owner: site.owner.clone(),
            owner_bead_id: bead_id_for_parser_feature(&site.feature_family).to_string(),
            subject_area: site.feature_family.clone(),
            source_reference: site.source_reference.clone(),
            observed_behavior: site.observed_fallback_behavior.clone(),
            required_behavior: site.required_fail_closed_contract.clone(),
            diagnostic_code: Some(site.desired_diagnostic_code.clone()),
        })
        .collect()
}

fn lowering_findings(inventory: &LoweringGapInventory) -> Vec<ZeroPlaceholderFinding> {
    inventory
        .sites
        .iter()
        .map(|site| ZeroPlaceholderFinding {
            finding_id: format!("lowering::{}", site.site_id),
            subsystem: ZeroPlaceholderSubsystem::Lowering,
            status: map_lowering_status(site.status),
            severity: severity_for_status(map_lowering_status(site.status)),
            owner: site.owner.clone(),
            owner_bead_id: bead_id_for_lowering_family(&site.ast_node_family).to_string(),
            subject_area: site.ast_node_family.clone(),
            source_reference: site.source_reference.clone(),
            observed_behavior: format!(
                "status={}; parser_ready_syntax={}; execution_ready_semantics={}; {}",
                site.status.as_str(),
                site.parser_ready_syntax,
                site.execution_ready_semantics,
                site.user_visible_divergence,
            ),
            required_behavior: site.target_replacement_strategy.clone(),
            diagnostic_code: Some(site.diagnostic_code.clone()),
        })
        .collect()
}

fn runtime_findings() -> Vec<ZeroPlaceholderFinding> {
    vec![
        ZeroPlaceholderFinding {
            finding_id: "runtime::json_parse_compound_placeholder".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::Resolved,
            severity: ZeroPlaceholderSeverity::Low,
            owner: "stdlib".to_string(),
            owner_bead_id: JSON_RUNTIME_BEAD_ID.to_string(),
            subject_area: "json.parse.compound".to_string(),
            source_reference:
                "crates/franken-engine/src/stdlib.rs::json_parse; crates/franken-engine/tests/stdlib_integration.rs"
                    .to_string(),
            observed_behavior:
                "stdlib::json_parse materializes compound arrays and objects into deterministic heap-backed JsValue::Object handles with recursion-depth and parse-error guards."
                    .to_string(),
            required_behavior:
                "Keep JSON.parse compound materialization backed by live heap objects rather than placeholder descriptors or primitive-only fallbacks."
                    .to_string(),
            diagnostic_code: None,
        },
        ZeroPlaceholderFinding {
            finding_id: "runtime::json_stringify_object_placeholder".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::Resolved,
            severity: ZeroPlaceholderSeverity::Low,
            owner: "stdlib".to_string(),
            owner_bead_id: JSON_RUNTIME_BEAD_ID.to_string(),
            subject_area: "json.stringify.object".to_string(),
            source_reference: "crates/franken-engine/src/stdlib.rs::json_stringify".to_string(),
            observed_behavior:
                "stdlib::json_stringify traverses heap-backed arrays and ordinary objects, applies deterministic omission/nulling rules, rejects circular graphs, and fails closed for unsupported object kinds."
                    .to_string(),
            required_behavior:
                "Keep JSON.stringify object output derived from deterministic heap traversal with explicit omission/nulling rules and fail-closed errors for unsupported cases."
                    .to_string(),
            diagnostic_code: None,
        },
        ZeroPlaceholderFinding {
            finding_id: "runtime::iterator_ir3_placeholder_execution".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::Resolved,
            severity: ZeroPlaceholderSeverity::Low,
            owner: "iterator_protocol".to_string(),
            owner_bead_id: ITERATOR_RUNTIME_BEAD_ID.to_string(),
            subject_area: "iterator_protocol.ir3_execution".to_string(),
            source_reference:
                "crates/franken-engine/src/lowering_pipeline.rs::lower_ir1_to_ir3(iterator ops); crates/franken-engine/src/baseline_interpreter.rs"
                    .to_string(),
            observed_behavior:
                "IR1 iterator ops now lower into dedicated IR3 iterator instructions, and baseline_interpreter executes deterministic for..in/for..of next/done/close state transitions without placeholder Move/Jump lowering."
                    .to_string(),
            required_behavior:
                "Lower iterator protocol ops into dedicated IR3 instructions and execute deterministic next/done/close semantics in the baseline interpreter without placeholder moves or no-op close behavior."
                    .to_string(),
            diagnostic_code: None,
        },
        ZeroPlaceholderFinding {
            finding_id: "runtime::async_generator_next_body_execution".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::FailClosed,
            severity: ZeroPlaceholderSeverity::Medium,
            owner: "baseline_interpreter".to_string(),
            owner_bead_id: ASYNC_GENERATOR_RUNTIME_BEAD_ID.to_string(),
            subject_area: "async_generator.next.body_execution".to_string(),
            source_reference:
                "crates/franken-engine/src/baseline_interpreter.rs::async_generator_next"
                    .to_string(),
            observed_behavior:
                "Suspended async generator .next() calls fail closed with an explicit TypeError instead of returning a synthetic completed promise."
                    .to_string(),
            required_behavior:
                "Keep unsupported async generator body execution fail-closed until real suspension/resumption semantics execute the generator body and produce yielded values."
                    .to_string(),
            diagnostic_code: Some("ERR_ASYNC_GENERATOR_NEXT_UNIMPLEMENTED".to_string()),
        },
    ]
}

fn cli_docs_truth_guard_finding() -> ZeroPlaceholderFinding {
    let required_behavior = format!(
        "Keep README/help claims aligned with the shipped CLI surface and the {CLI_DOCS_HELP_POLICY_ID} contract."
    );
    let source_reference = "docs/rgc_docs_help_surface_audit_v1.json; README.md; crates/franken-engine/src/bin/frankenctl.rs";

    let contract =
        match serde_json::from_str::<DocsHelpSurfaceAuditContract>(DOCS_HELP_AUDIT_CONTRACT_JSON) {
            Ok(contract) => contract,
            Err(error) => {
                return ZeroPlaceholderFinding {
                    finding_id: "cli_docs::help_surface_truth_guard".to_string(),
                    subsystem: ZeroPlaceholderSubsystem::CliDocs,
                    status: ZeroPlaceholderStatus::FailClosed,
                    severity: ZeroPlaceholderSeverity::Medium,
                    owner: "docs_help_surface_audit".to_string(),
                    owner_bead_id: CLI_DOCS_HELP_BEAD_ID.to_string(),
                    subject_area: "surface.help_and_readme".to_string(),
                    source_reference: source_reference.to_string(),
                    observed_behavior: format!(
                        "docs/help truth contract could not be parsed: {error}"
                    ),
                    required_behavior,
                    diagnostic_code: None,
                };
            }
        };

    let repo_root = repo_root();
    let readme_path = repo_root.join("README.md");
    let help_source_path = repo_root.join("crates/franken-engine/src/bin/frankenctl.rs");
    let readme = match fs::read_to_string(&readme_path) {
        Ok(contents) => contents,
        Err(error) => {
            return ZeroPlaceholderFinding {
                finding_id: "cli_docs::help_surface_truth_guard".to_string(),
                subsystem: ZeroPlaceholderSubsystem::CliDocs,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "docs_help_surface_audit".to_string(),
                owner_bead_id: CLI_DOCS_HELP_BEAD_ID.to_string(),
                subject_area: "surface.help_and_readme".to_string(),
                source_reference: source_reference.to_string(),
                observed_behavior: format!(
                    "docs/help truth guard could not read {}: {error}",
                    readme_path.display()
                ),
                required_behavior,
                diagnostic_code: None,
            };
        }
    };
    let help_source = match fs::read_to_string(&help_source_path) {
        Ok(contents) => contents,
        Err(error) => {
            return ZeroPlaceholderFinding {
                finding_id: "cli_docs::help_surface_truth_guard".to_string(),
                subsystem: ZeroPlaceholderSubsystem::CliDocs,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "docs_help_surface_audit".to_string(),
                owner_bead_id: CLI_DOCS_HELP_BEAD_ID.to_string(),
                subject_area: "surface.help_and_readme".to_string(),
                source_reference: source_reference.to_string(),
                observed_behavior: format!(
                    "docs/help truth guard could not read {}: {error}",
                    help_source_path.display()
                ),
                required_behavior,
                diagnostic_code: None,
            };
        }
    };

    let (status, severity, observed_behavior) =
        evaluate_cli_docs_truth_guard(&contract, &readme, &help_source);

    ZeroPlaceholderFinding {
        finding_id: "cli_docs::help_surface_truth_guard".to_string(),
        subsystem: ZeroPlaceholderSubsystem::CliDocs,
        status,
        severity,
        owner: "docs_help_surface_audit".to_string(),
        owner_bead_id: CLI_DOCS_HELP_BEAD_ID.to_string(),
        subject_area: "surface.help_and_readme".to_string(),
        source_reference: source_reference.to_string(),
        observed_behavior,
        required_behavior,
        diagnostic_code: None,
    }
}

fn script_measurement_truth_guard_finding() -> ZeroPlaceholderFinding {
    let required_behavior =
        "Measurement scripts must reject placeholder metric rows and bare heavy Cargo commands; \
         missing runtimes must produce blocked artifacts, not synthetic measurements."
            .to_string();
    let source_reference =
        format!("{THROUGHPUT_BASELINES_SCRIPT}; {RED_TEAM_COMPROMISE_RATE_SCRIPT}");

    let repo_root = repo_root();
    let throughput_path = repo_root.join(THROUGHPUT_BASELINES_SCRIPT);
    let red_team_path = repo_root.join(RED_TEAM_COMPROMISE_RATE_SCRIPT);
    let throughput = match fs::read_to_string(&throughput_path) {
        Ok(contents) => contents,
        Err(error) => {
            return ZeroPlaceholderFinding {
                finding_id: "cli_docs::script_measurement_placeholder_truth_guard".to_string(),
                subsystem: ZeroPlaceholderSubsystem::CliDocs,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "mock_code_finder".to_string(),
                owner_bead_id: SCRIPT_MEASUREMENT_TRUTH_BEAD_ID.to_string(),
                subject_area: "measurement_scripts.placeholder_rows".to_string(),
                source_reference,
                observed_behavior: format!(
                    "script measurement truth guard could not read {}: {error}",
                    throughput_path.display()
                ),
                required_behavior,
                diagnostic_code: None,
            };
        }
    };
    let red_team = match fs::read_to_string(&red_team_path) {
        Ok(contents) => contents,
        Err(error) => {
            return ZeroPlaceholderFinding {
                finding_id: "cli_docs::script_measurement_placeholder_truth_guard".to_string(),
                subsystem: ZeroPlaceholderSubsystem::CliDocs,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "mock_code_finder".to_string(),
                owner_bead_id: SCRIPT_MEASUREMENT_TRUTH_BEAD_ID.to_string(),
                subject_area: "measurement_scripts.placeholder_rows".to_string(),
                source_reference,
                observed_behavior: format!(
                    "script measurement truth guard could not read {}: {error}",
                    red_team_path.display()
                ),
                required_behavior,
                diagnostic_code: None,
            };
        }
    };

    let scripts = [
        (THROUGHPUT_BASELINES_SCRIPT, throughput.as_str()),
        (RED_TEAM_COMPROMISE_RATE_SCRIPT, red_team.as_str()),
    ];
    let (status, severity, observed_behavior) = evaluate_script_measurement_truth_guard(&scripts);

    ZeroPlaceholderFinding {
        finding_id: "cli_docs::script_measurement_placeholder_truth_guard".to_string(),
        subsystem: ZeroPlaceholderSubsystem::CliDocs,
        status,
        severity,
        owner: "mock_code_finder".to_string(),
        owner_bead_id: SCRIPT_MEASUREMENT_TRUTH_BEAD_ID.to_string(),
        subject_area: "measurement_scripts.placeholder_rows".to_string(),
        source_reference,
        observed_behavior,
        required_behavior,
        diagnostic_code: None,
    }
}

fn evaluate_script_measurement_truth_guard(
    scripts: &[(&str, &str)],
) -> (ZeroPlaceholderStatus, ZeroPlaceholderSeverity, String) {
    let mut mismatches = Vec::new();

    for (script_name, script) in scripts {
        reject_positive_numeric_field(
            &mut mismatches,
            script_name,
            script,
            "baseline_ops_per_second",
        );
        reject_literal_placeholder_metric_rows(&mut mismatches, script_name, script);
        reject_bare_heavy_cargo(&mut mismatches, script_name, script);

        match *script_name {
            THROUGHPUT_BASELINES_SCRIPT => {
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "placeholder ops/sec rows are forbidden",
                );
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "measurement_status: \"blocked\"",
                );
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "baseline_ops_per_second: 0",
                );
            }
            RED_TEAM_COMPROMISE_RATE_SCRIPT => {
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "write_blocker_bundle",
                );
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "measurement_status: \"blocked\"",
                );
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "placeholder_scenario_count: 0",
                );
                require_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "placeholder_scenario_rows_rejected",
                );
                reject_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "falling back to placeholder data",
                );
                reject_script_fragment(&mut mismatches, script_name, script, "LEGACY STUBS");
                reject_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "ambient-token-exfiltration",
                );
                reject_script_fragment(
                    &mut mismatches,
                    script_name,
                    script,
                    "awaiting_real_scenario_measurements",
                );
            }
            _ => {}
        }
    }

    if mismatches.is_empty() {
        (
            ZeroPlaceholderStatus::Resolved,
            ZeroPlaceholderSeverity::Low,
            format!(
                "script measurement truth guard scanned {} scripts and found no placeholder measurement rows or bare heavy Cargo commands.",
                scripts.len(),
            ),
        )
    } else {
        (
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderSeverity::Medium,
            format!(
                "script measurement placeholder truth guard drift detected: {}",
                mismatches.join("; "),
            ),
        )
    }
}

fn require_script_fragment(
    mismatches: &mut Vec<String>,
    script_name: &str,
    script: &str,
    fragment: &str,
) {
    if !script.contains(fragment) {
        mismatches.push(format!(
            "{script_name} missing required fragment `{fragment}`"
        ));
    }
}

fn reject_script_fragment(
    mismatches: &mut Vec<String>,
    script_name: &str,
    script: &str,
    fragment: &str,
) {
    if script.contains(fragment) {
        mismatches.push(format!(
            "{script_name} contains banned fragment `{fragment}`"
        ));
    }
}

fn reject_positive_numeric_field(
    mismatches: &mut Vec<String>,
    script_name: &str,
    script: &str,
    field_name: &str,
) {
    for (line_index, line) in script.lines().enumerate() {
        let trimmed = line.trim();
        let normalized = trimmed.replace(['"', '\''], "");
        let Some(rest) = normalized
            .strip_prefix(&format!("{field_name}:"))
            .or_else(|| normalized.strip_prefix(&format!("{field_name}=")))
        else {
            continue;
        };
        let value = rest.trim().trim_end_matches([',', ';']);
        if value.chars().all(|ch| ch.is_ascii_digit()) && value != "0" {
            mismatches.push(format!(
                "{script_name}:{} contains fixed positive {field_name} placeholder `{value}`",
                line_index + 1,
            ));
        }
    }
}

fn reject_literal_placeholder_metric_rows(
    mismatches: &mut Vec<String>,
    script_name: &str,
    script: &str,
) {
    for (line_index, line) in script.lines().enumerate() {
        let compact = line
            .trim()
            .replace(['"', '\'', ' ', '\t'], "")
            .to_ascii_lowercase();
        if compact.contains("is_placeholder_data:true")
            || compact.contains("is_placeholder_data=true")
        {
            mismatches.push(format!(
                "{script_name}:{} contains literal placeholder metric row marker",
                line_index + 1,
            ));
        }
    }
}

fn reject_bare_heavy_cargo(mismatches: &mut Vec<String>, script_name: &str, script: &str) {
    for (line_index, line) in script.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.contains("rch exec") {
            continue;
        }
        for banned in [
            "cargo build",
            "cargo check",
            "cargo clippy",
            "cargo test",
            "cargo run",
        ] {
            if contains_shell_command(trimmed, banned) {
                mismatches.push(format!(
                    "{script_name}:{} contains bare heavy Cargo command `{banned}`",
                    line_index + 1,
                ));
            }
        }
    }
}

fn contains_shell_command(line: &str, command: &str) -> bool {
    let mut search_start = 0;
    while let Some(relative_index) = line[search_start..].find(command) {
        let index = search_start + relative_index;
        let before_ok = index == 0
            || line[..index]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_whitespace() || matches!(ch, ';' | '&' | '|' | '('));
        let after_index = index + command.len();
        let after_ok = after_index == line.len()
            || line[after_index..]
                .chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_whitespace());
        if before_ok && after_ok {
            return true;
        }
        search_start = after_index;
    }
    false
}

fn evaluate_cli_docs_truth_guard(
    contract: &DocsHelpSurfaceAuditContract,
    readme: &str,
    help_source: &str,
) -> (ZeroPlaceholderStatus, ZeroPlaceholderSeverity, String) {
    let mut mismatches = Vec::new();

    for fragment in &contract.required_readme_fragments {
        if !readme.contains(fragment) {
            mismatches.push(format!("missing README fragment `{fragment}`"));
        }
    }
    for fragment in &contract.banned_readme_fragments {
        if readme.contains(fragment) {
            mismatches.push(format!("banned README fragment present `{fragment}`"));
        }
    }
    for fragment in &contract.required_help_fragments {
        if !help_source.contains(fragment) {
            mismatches.push(format!("missing help fragment `{fragment}`"));
        }
    }
    for fragment in &contract.banned_help_fragments {
        if help_source.contains(fragment) {
            mismatches.push(format!("banned help fragment present `{fragment}`"));
        }
    }

    if mismatches.is_empty() {
        (
            ZeroPlaceholderStatus::Resolved,
            ZeroPlaceholderSeverity::Low,
            format!(
                "README/help source currently satisfies the {} contract: {} required README fragments, {} required help fragments, and no banned fragments detected.",
                contract.policy_id,
                contract.required_readme_fragments.len(),
                contract.required_help_fragments.len(),
            ),
        )
    } else {
        (
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderSeverity::Medium,
            format!(
                "docs/help truth contract drift detected under {}: {}",
                contract.policy_id,
                mismatches.join("; "),
            ),
        )
    }
}

fn build_inventory_events(
    inventory: &ZeroPlaceholderInventory,
    trace_id: &str,
    decision_id: &str,
) -> Vec<ZeroPlaceholderScanEvent> {
    let mut events = vec![ZeroPlaceholderScanEvent {
        schema_version: ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.to_string(),
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
        component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
        event: "inventory_started".to_string(),
        outcome: "started".to_string(),
        subsystem: None,
        finding_id: None,
        detail: Some("authoritative zero-placeholder scan generation began".to_string()),
    }];

    events.extend(
        inventory
            .findings
            .iter()
            .map(|finding| ZeroPlaceholderScanEvent {
                schema_version: ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.to_string(),
                trace_id: trace_id.to_string(),
                decision_id: decision_id.to_string(),
                policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
                component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
                event: "finding_recorded".to_string(),
                outcome: finding.status.as_str().to_string(),
                subsystem: Some(finding.subsystem),
                finding_id: Some(finding.finding_id.clone()),
                detail: Some(finding.observed_behavior.clone()),
            }),
    );

    events.push(ZeroPlaceholderScanEvent {
        schema_version: ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.to_string(),
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
        component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
        event: "inventory_completed".to_string(),
        outcome: "completed".to_string(),
        subsystem: None,
        finding_id: None,
        detail: Some(format!(
            "{} findings recorded ({} open placeholders, {} fail-closed, {} resolved)",
            inventory.findings.len(),
            inventory.open_placeholder_finding_count(),
            inventory.fail_closed_finding_count(),
            inventory.resolved_finding_count(),
        )),
    });

    events
}

fn canonical_json_bytes<T: Serialize>(
    value: &T,
    path: &Path,
) -> Result<Vec<u8>, ZeroPlaceholderScanWriteError> {
    serde_json::to_vec(value).map_err(|source| ZeroPlaceholderScanWriteError::Json {
        path: path.display().to_string(),
        source,
    })
}

fn acquire_bundle_write_lock(
    out_dir: &Path,
) -> Result<BundleWriteLock, ZeroPlaceholderScanWriteError> {
    let lock_path = out_dir.join(".zero_placeholder_scan.lock");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(_) => Ok(BundleWriteLock { path: lock_path }),
        Err(source) if source.kind() == ErrorKind::AlreadyExists => {
            Err(ZeroPlaceholderScanWriteError::Busy {
                path: lock_path.display().to_string(),
            })
        }
        Err(source) => Err(ZeroPlaceholderScanWriteError::Io {
            path: lock_path.display().to_string(),
            source,
        }),
    }
}

fn remove_commit_marker(path: &Path) -> Result<(), ZeroPlaceholderScanWriteError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(source) if source.kind() == ErrorKind::NotFound => Ok(()),
        Err(source) => Err(ZeroPlaceholderScanWriteError::Io {
            path: path.display().to_string(),
            source,
        }),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), ZeroPlaceholderScanWriteError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| ZeroPlaceholderScanWriteError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }

    let temp_path = unique_temp_path(path);
    fs::write(&temp_path, bytes).map_err(|source| ZeroPlaceholderScanWriteError::Io {
        path: temp_path.display().to_string(),
        source,
    })?;
    if let Err(source) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(ZeroPlaceholderScanWriteError::Io {
            path: path.display().to_string(),
            source,
        });
    }
    Ok(())
}

fn unique_temp_path(path: &Path) -> PathBuf {
    let sequence = NEXT_TEMP_FILE_ID.fetch_add(1, Ordering::Relaxed);
    let mut temp_name = OsString::from(".");
    match path.file_name() {
        Some(file_name) => temp_name.push(file_name),
        None => temp_name.push("artifact"),
    }
    temp_name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(temp_name)
}

fn sha256_hex(bytes: &[u8]) -> String {
    ContentHash::compute(bytes).to_hex()
}

fn repo_root() -> PathBuf {
    crate::workspace_locator::discover_workspace_root_or_cwd()
}

fn map_parser_status(status: ParserGapRemediationStatus) -> ZeroPlaceholderStatus {
    match status {
        ParserGapRemediationStatus::OpenPlaceholder => ZeroPlaceholderStatus::OpenPlaceholder,
        ParserGapRemediationStatus::FailClosed => ZeroPlaceholderStatus::FailClosed,
        ParserGapRemediationStatus::Resolved => ZeroPlaceholderStatus::Resolved,
    }
}

fn map_lowering_status(status: LoweringGapStatus) -> ZeroPlaceholderStatus {
    match status {
        LoweringGapStatus::OpenPlaceholder => ZeroPlaceholderStatus::OpenPlaceholder,
        LoweringGapStatus::FailClosed => ZeroPlaceholderStatus::FailClosed,
        LoweringGapStatus::Resolved => ZeroPlaceholderStatus::Resolved,
    }
}

fn severity_for_status(status: ZeroPlaceholderStatus) -> ZeroPlaceholderSeverity {
    match status {
        ZeroPlaceholderStatus::OpenPlaceholder => ZeroPlaceholderSeverity::High,
        ZeroPlaceholderStatus::Blocked => ZeroPlaceholderSeverity::Medium,
        ZeroPlaceholderStatus::FailClosed => ZeroPlaceholderSeverity::Medium,
        ZeroPlaceholderStatus::Resolved => ZeroPlaceholderSeverity::Low,
    }
}

fn bead_id_for_parser_feature(feature_family: &str) -> &'static str {
    match feature_family {
        "for_in_statement" | "for_of_statement" => "bd-1lsy.4.8",
        "new_expression" | "template_literal" => "bd-1lsy.4.7.2",
        "binary_non_arithmetic_expression" => "bd-1lsy.4.7.3",
        "member_assignment_expression" => "bd-1lsy.4.7.1",
        _ => "bd-1lsy.9.5.1",
    }
}

fn bead_id_for_lowering_family(ast_node_family: &str) -> &'static str {
    match ast_node_family {
        "statement.for_in" | "statement.for_of" => "bd-1lsy.4.8",
        "expression.new" | "expression.template_literal" => "bd-1lsy.4.7.2",
        "expression.binary_non_arithmetic" => "bd-1lsy.4.7.3",
        "expression.assignment_member_target" => "bd-1lsy.4.7.1",
        _ => "bd-1lsy.9.5.1",
    }
}

#[derive(Debug)]
struct BundleWriteLock {
    path: PathBuf,
}

impl Drop for BundleWriteLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::process;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos();
        env::temp_dir().join(format!("frankenengine-{label}-{}-{nanos}", process::id()))
    }

    fn sample_contract() -> DocsHelpSurfaceAuditContract {
        DocsHelpSurfaceAuditContract {
            policy_id: CLI_DOCS_HELP_POLICY_ID.to_string(),
            required_help_fragments: vec!["frankenctl usage:".to_string()],
            banned_help_fragments: vec!["frankenctl init".to_string()],
            required_readme_fragments: vec!["frankenctl compile".to_string()],
            banned_readme_fragments: vec!["frankenctl shadow-run".to_string()],
        }
    }

    #[test]
    fn schema_version_constants_are_non_empty() {
        assert!(!ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_COMPONENT.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_POLICY_ID.is_empty());
        const { assert!(ZERO_PLACEHOLDER_SCAN_FINDING_COUNT > 0) };
    }

    #[test]
    fn zero_placeholder_subsystem_all_has_four_variants() {
        assert_eq!(ZeroPlaceholderSubsystem::ALL.len(), 4);
    }

    #[test]
    fn zero_placeholder_subsystem_serde_round_trip() {
        for subsystem in ZeroPlaceholderSubsystem::ALL {
            // SAFETY: ZeroPlaceholderSubsystem derives Serialize and has no non-serializable fields
            let json = serde_json::to_string(&subsystem).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by valid ZeroPlaceholderSubsystem serialization
            let back: ZeroPlaceholderSubsystem =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(back, subsystem);
            assert!(!subsystem.as_str().is_empty());
        }
    }

    #[test]
    fn zero_placeholder_status_serde_round_trip() {
        for status in [
            ZeroPlaceholderStatus::OpenPlaceholder,
            ZeroPlaceholderStatus::Blocked,
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderStatus::Resolved,
        ] {
            // SAFETY: ZeroPlaceholderStatus derives Serialize and has no non-serializable fields
            let json = serde_json::to_string(&status).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by valid ZeroPlaceholderStatus serialization
            let back: ZeroPlaceholderStatus =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(back, status);
            assert!(!status.as_str().is_empty());
        }
    }

    #[test]
    fn zero_placeholder_severity_serde_round_trip() {
        for severity in [
            ZeroPlaceholderSeverity::High,
            ZeroPlaceholderSeverity::Medium,
            ZeroPlaceholderSeverity::Low,
        ] {
            // SAFETY: ZeroPlaceholderSeverity derives Serialize and has no non-serializable fields
            let json = serde_json::to_string(&severity).expect("serialize derived Serialize");
            // SAFETY: JSON was just produced by valid ZeroPlaceholderSeverity serialization
            let back: ZeroPlaceholderSeverity =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(back, severity);
            assert!(!severity.as_str().is_empty());
        }
    }

    #[test]
    fn severity_maps_correctly_from_status() {
        assert_eq!(
            severity_for_status(ZeroPlaceholderStatus::OpenPlaceholder),
            ZeroPlaceholderSeverity::High
        );
        assert_eq!(
            severity_for_status(ZeroPlaceholderStatus::FailClosed),
            ZeroPlaceholderSeverity::Medium
        );
        assert_eq!(
            severity_for_status(ZeroPlaceholderStatus::Resolved),
            ZeroPlaceholderSeverity::Low
        );
    }

    #[test]
    fn finding_ids_are_unique() {
        let inventory = zero_placeholder_scan_inventory();
        let ids: std::collections::BTreeSet<&str> = inventory
            .findings
            .iter()
            .map(|finding| finding.finding_id.as_str())
            .collect();
        assert_eq!(ids.len(), inventory.findings.len());
    }

    #[test]
    fn subsystem_summaries_cover_all_subsystems() {
        let inventory = zero_placeholder_scan_inventory();
        let summaries = inventory.subsystem_summaries();
        assert_eq!(summaries.len(), ZeroPlaceholderSubsystem::ALL.len());

        let total_from_summaries: u64 = summaries
            .iter()
            .map(|s| s.finding_count)
            .fold(0u64, |acc, x| acc.saturating_add(x));
        assert_eq!(total_from_summaries as usize, inventory.findings.len());

        for summary in &summaries {
            assert_eq!(
                summary.finding_count,
                summary.open_placeholder_finding_count
                    + summary.fail_closed_finding_count
                    + summary.resolved_finding_count
            );
        }
    }

    #[test]
    fn zero_placeholder_finding_serde_round_trip() {
        let finding = ZeroPlaceholderFinding {
            finding_id: "test::finding".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::OpenPlaceholder,
            severity: ZeroPlaceholderSeverity::High,
            owner: "test_owner".to_string(),
            owner_bead_id: "bd-test".to_string(),
            subject_area: "test.area".to_string(),
            source_reference: "src/test.rs".to_string(),
            observed_behavior: "observed".to_string(),
            required_behavior: "required".to_string(),
            diagnostic_code: Some("FE-TEST-0001".to_string()),
        };
        // SAFETY: ZeroPlaceholderFinding derives Serialize and has no non-serializable fields
        let json = serde_json::to_string(&finding).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by valid ZeroPlaceholderFinding serialization
        let back: ZeroPlaceholderFinding =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, finding);
    }

    #[test]
    fn zero_placeholder_scan_event_serde_round_trip() {
        let event = ZeroPlaceholderScanEvent {
            schema_version: ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.to_string(),
            trace_id: "trace-1".to_string(),
            decision_id: "decision-1".to_string(),
            policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            event: "finding_recorded".to_string(),
            outcome: "open_placeholder".to_string(),
            subsystem: Some(ZeroPlaceholderSubsystem::Parser),
            finding_id: Some("parser::test".to_string()),
            detail: Some("test detail".to_string()),
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        let back: ZeroPlaceholderScanEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, event);
    }

    #[test]
    fn cli_docs_truth_guard_reports_all_mismatches() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "test-policy".to_string(),
            required_help_fragments: vec!["required_help".to_string()],
            banned_help_fragments: vec![],
            required_readme_fragments: vec!["required_readme".to_string()],
            banned_readme_fragments: vec!["banned_readme".to_string()],
        };
        let (status, _, detail) =
            evaluate_cli_docs_truth_guard(&contract, "banned_readme present", "no match");
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert!(detail.contains("missing README fragment"));
        assert!(detail.contains("banned README fragment present"));
        assert!(detail.contains("missing help fragment"));
    }

    #[test]
    fn zero_placeholder_inventory_aggregates_all_subsystems() {
        let inventory = zero_placeholder_scan_inventory();
        assert_eq!(
            inventory.findings.len(),
            ZERO_PLACEHOLDER_SCAN_FINDING_COUNT
        );
        assert_eq!(inventory.open_placeholder_finding_count(), 0);

        let parser_count = inventory
            .findings
            .iter()
            .filter(|finding| finding.subsystem == ZeroPlaceholderSubsystem::Parser)
            .count();
        let lowering_count = inventory
            .findings
            .iter()
            .filter(|finding| finding.subsystem == ZeroPlaceholderSubsystem::Lowering)
            .count();
        let runtime_count = inventory
            .findings
            .iter()
            .filter(|finding| finding.subsystem == ZeroPlaceholderSubsystem::Runtime)
            .count();
        let cli_docs_count = inventory
            .findings
            .iter()
            .filter(|finding| finding.subsystem == ZeroPlaceholderSubsystem::CliDocs)
            .count();

        assert_eq!(parser_count, 7);
        assert_eq!(lowering_count, 7);
        assert_eq!(runtime_count, 4);
        assert_eq!(cli_docs_count, 2);
    }

    #[test]
    fn runtime_findings_keep_iterator_gap_resolved() {
        let inventory = zero_placeholder_scan_inventory();
        let runtime_findings: Vec<_> = inventory
            .findings
            .iter()
            .filter(|finding| finding.subsystem == ZeroPlaceholderSubsystem::Runtime)
            .collect();
        assert_eq!(runtime_findings.len(), 4);
        assert_eq!(
            runtime_findings
                .iter()
                .filter(|finding| finding.status == ZeroPlaceholderStatus::OpenPlaceholder)
                .count(),
            0
        );
        assert_eq!(
            runtime_findings
                .iter()
                .filter(|finding| finding.status == ZeroPlaceholderStatus::FailClosed)
                .count(),
            1
        );
        let iterator_finding = runtime_findings
            .iter()
            .find(|finding| finding.finding_id == "runtime::iterator_ir3_placeholder_execution")
            .expect("iterator runtime finding");
        assert_eq!(iterator_finding.status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(iterator_finding.severity, ZeroPlaceholderSeverity::Low);
        let parse_finding = runtime_findings
            .iter()
            .find(|finding| finding.finding_id == "runtime::json_parse_compound_placeholder")
            .expect("json parse runtime finding");
        assert_eq!(parse_finding.status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(parse_finding.owner_bead_id, JSON_RUNTIME_BEAD_ID);
        let async_generator_finding = runtime_findings
            .iter()
            .find(|finding| finding.finding_id == "runtime::async_generator_next_body_execution")
            .expect("async generator runtime finding");
        assert_eq!(
            async_generator_finding.status,
            ZeroPlaceholderStatus::FailClosed
        );
        assert_eq!(
            async_generator_finding.owner_bead_id,
            ASYNC_GENERATOR_RUNTIME_BEAD_ID
        );
    }

    #[test]
    fn runtime_findings_include_iterator_ir3_placeholder_gap() {
        let inventory = zero_placeholder_scan_inventory();
        let finding = inventory
            .findings
            .iter()
            .find(|finding| finding.finding_id == "runtime::iterator_ir3_placeholder_execution")
            .expect("iterator runtime placeholder finding");
        assert_eq!(finding.owner_bead_id, ITERATOR_RUNTIME_BEAD_ID);
        assert!(finding.source_reference.contains("lowering_pipeline"));
        assert!(finding.source_reference.contains("baseline_interpreter"));
        assert!(
            finding
                .observed_behavior
                .contains("dedicated IR3 iterator instructions")
        );
    }

    #[test]
    fn cli_docs_truth_guard_resolves_when_fragments_match() {
        let contract = sample_contract();
        let (status, severity, detail) =
            evaluate_cli_docs_truth_guard(&contract, "frankenctl compile\n", "frankenctl usage:\n");
        assert_eq!(status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(severity, ZeroPlaceholderSeverity::Low);
        assert!(detail.contains("satisfies"));
    }

    #[test]
    fn cli_docs_truth_guard_fails_closed_on_fragment_drift() {
        let contract = sample_contract();
        let (status, severity, detail) =
            evaluate_cli_docs_truth_guard(&contract, "shadow", "frankenctl init");
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert_eq!(severity, ZeroPlaceholderSeverity::Medium);
        assert!(detail.contains("drift detected"));
        assert!(detail.contains("missing README fragment"));
        assert!(detail.contains("banned help fragment present"));
    }

    #[test]
    fn write_zero_placeholder_scan_bundle_emits_expected_artifacts() {
        let out_dir = unique_temp_dir("zero-placeholder-scan");
        let commands = vec![
            "franken_zero_placeholder_scan".to_string(),
            "--out-dir".to_string(),
            out_dir.display().to_string(),
        ];
        let artifacts =
            write_zero_placeholder_scan_bundle(&out_dir, &commands).expect("write artifacts");
        assert!(artifacts.inventory_path.exists());
        assert!(artifacts.trace_ids_path.exists());
        assert!(artifacts.run_manifest_path.exists());
        assert!(artifacts.events_path.exists());
        assert!(artifacts.commands_path.exists());

        let inventory: ZeroPlaceholderInventory =
            serde_json::from_slice(&fs::read(&artifacts.inventory_path).expect("read inventory"))
                .expect("inventory json");
        assert_eq!(
            inventory.findings.len(),
            ZERO_PLACEHOLDER_SCAN_FINDING_COUNT
        );

        let manifest: ZeroPlaceholderScanRunManifest =
            serde_json::from_slice(&fs::read(&artifacts.run_manifest_path).expect("read manifest"))
                .expect("manifest json");
        assert_eq!(
            manifest.finding_count as usize,
            ZERO_PLACEHOLDER_SCAN_FINDING_COUNT
        );
        assert_eq!(manifest.open_placeholder_finding_count, 0);
        assert_eq!(
            manifest.open_placeholder_finding_count
                + manifest.fail_closed_finding_count
                + manifest.resolved_finding_count,
            manifest.finding_count
        );
        assert_eq!(manifest.subsystem_summaries.len(), 4);

        let trace_ids: ZeroPlaceholderScanTraceIds =
            serde_json::from_slice(&fs::read(&artifacts.trace_ids_path).expect("read trace ids"))
                .expect("trace ids json");
        assert_eq!(
            trace_ids.schema_version,
            ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION
        );
        assert_eq!(trace_ids.inventory_hash, artifacts.inventory_hash);

        let events = fs::read_to_string(&artifacts.events_path).expect("read events");
        assert_eq!(
            events.lines().count(),
            ZERO_PLACEHOLDER_SCAN_FINDING_COUNT + 2
        );

        let commands_txt = fs::read_to_string(&artifacts.commands_path).expect("read commands");
        assert!(commands_txt.contains("franken_zero_placeholder_scan"));
        assert!(commands_txt.contains("--out-dir"));
        assert!(!out_dir.join(".zero_placeholder_scan.lock").exists());
    }

    #[test]
    fn unique_temp_path_is_distinct_for_each_write_attempt() {
        let target = Path::new("artifacts/zero_placeholder_inventory.json");
        let first = unique_temp_path(target);
        let second = unique_temp_path(target);
        assert_ne!(first, second);
        assert_eq!(first.parent(), second.parent());
        assert_ne!(first.file_name(), Some(target.as_os_str()));
        assert_ne!(second.file_name(), Some(target.as_os_str()));
    }

    #[test]
    fn bundle_write_lock_rejects_concurrent_writer_until_release() {
        let out_dir = unique_temp_dir("zero-placeholder-lock");
        fs::create_dir_all(&out_dir).expect("create lock dir");

        let first = acquire_bundle_write_lock(&out_dir).expect("first lock");
        let second = acquire_bundle_write_lock(&out_dir).expect_err("second lock should fail");
        assert!(matches!(second, ZeroPlaceholderScanWriteError::Busy { .. }));

        drop(first);

        acquire_bundle_write_lock(&out_dir).expect("lock should be acquirable after release");
    }

    #[test]
    fn busy_bundle_write_does_not_mutate_existing_artifacts() {
        let out_dir = unique_temp_dir("zero-placeholder-busy");
        fs::create_dir_all(&out_dir).expect("create out dir");
        let events_path = out_dir.join("events.jsonl");
        fs::write(&events_path, "previous-events\n").expect("seed events");
        let commands = vec!["franken_zero_placeholder_scan".to_string()];

        let lock = acquire_bundle_write_lock(&out_dir).expect("hold lock");
        let err = write_zero_placeholder_scan_bundle(&out_dir, &commands)
            .expect_err("write should block");
        assert!(matches!(err, ZeroPlaceholderScanWriteError::Busy { .. }));
        assert_eq!(
            fs::read_to_string(&events_path).expect("read events after busy failure"),
            "previous-events\n"
        );
        drop(lock);
    }

    #[test]
    fn failed_rewrite_removes_stale_manifest_commit_marker() {
        let out_dir = unique_temp_dir("zero-placeholder-stale-manifest");
        fs::create_dir_all(&out_dir).expect("create out dir");
        let run_manifest_path = out_dir.join("run_manifest.json");
        fs::write(&run_manifest_path, "{\"stale\":true}\n").expect("seed stale manifest");
        fs::create_dir_all(out_dir.join("zero_placeholder_inventory.json"))
            .expect("create blocking directory");

        let commands = vec!["franken_zero_placeholder_scan".to_string()];
        let err = write_zero_placeholder_scan_bundle(&out_dir, &commands)
            .expect_err("rewrite should fail when target path is a directory");
        assert!(matches!(err, ZeroPlaceholderScanWriteError::Io { .. }));
        assert!(
            !run_manifest_path.exists(),
            "stale commit marker should be removed on failed rewrite"
        );
        assert!(
            !out_dir.join(".zero_placeholder_scan.lock").exists(),
            "bundle lock should be released after failure",
        );
    }

    #[test]
    fn schema_version_constants_are_all_distinct() {
        let versions = [
            ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION,
            ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION,
            ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION,
            ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION,
            ZERO_PLACEHOLDER_SCAN_POLICY_ID,
        ];
        let unique: std::collections::BTreeSet<&str> = versions.iter().copied().collect();
        assert_eq!(
            unique.len(),
            versions.len(),
            "all schema version / policy constants must be distinct"
        );
    }

    #[test]
    fn scan_event_serde_round_trip_with_none_optionals() {
        let event = ZeroPlaceholderScanEvent {
            schema_version: ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.to_string(),
            trace_id: "trace-none".to_string(),
            decision_id: "decision-none".to_string(),
            policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            event: "inventory_started".to_string(),
            outcome: "started".to_string(),
            subsystem: None,
            finding_id: None,
            detail: None,
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        // None fields with skip_serializing_if should be absent from JSON
        assert!(!json.contains("subsystem"));
        assert!(!json.contains("finding_id"));
        assert!(!json.contains("detail"));
        let back: ZeroPlaceholderScanEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, event);
    }

    #[test]
    fn finding_serde_round_trip_with_none_diagnostic_code() {
        let finding = ZeroPlaceholderFinding {
            finding_id: "test::no_diag".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            status: ZeroPlaceholderStatus::FailClosed,
            severity: ZeroPlaceholderSeverity::Medium,
            owner: "test_owner".to_string(),
            owner_bead_id: "bd-test-none".to_string(),
            subject_area: "test.area".to_string(),
            source_reference: "src/test.rs".to_string(),
            observed_behavior: "observed".to_string(),
            required_behavior: "required".to_string(),
            diagnostic_code: None,
        };
        let json = serde_json::to_string(&finding).expect("serialize derived Serialize");
        assert!(!json.contains("diagnostic_code"));
        let back: ZeroPlaceholderFinding =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, finding);
    }

    #[test]
    fn bead_id_fallbacks_for_unknown_feature_families() {
        // Parser: unknown families fall back to the default bead id
        let default_parser = bead_id_for_parser_feature("unknown_feature");
        assert_eq!(default_parser, "bd-1lsy.9.5.1");

        // Known families map to specific bead IDs
        assert_eq!(
            bead_id_for_parser_feature("for_in_statement"),
            "bd-1lsy.4.8"
        );
        assert_eq!(
            bead_id_for_parser_feature("for_of_statement"),
            "bd-1lsy.4.8"
        );
        assert_eq!(
            bead_id_for_parser_feature("new_expression"),
            "bd-1lsy.4.7.2"
        );
        assert_eq!(
            bead_id_for_parser_feature("template_literal"),
            "bd-1lsy.4.7.2"
        );
        assert_eq!(
            bead_id_for_parser_feature("binary_non_arithmetic_expression"),
            "bd-1lsy.4.7.3"
        );
        assert_eq!(
            bead_id_for_parser_feature("member_assignment_expression"),
            "bd-1lsy.4.7.1"
        );

        // Lowering: unknown families also fall back to the default
        let default_lowering = bead_id_for_lowering_family("unknown_node");
        assert_eq!(default_lowering, "bd-1lsy.9.5.1");

        assert_eq!(
            bead_id_for_lowering_family("statement.for_in"),
            "bd-1lsy.4.8"
        );
        assert_eq!(
            bead_id_for_lowering_family("expression.new"),
            "bd-1lsy.4.7.2"
        );
        assert_eq!(
            bead_id_for_lowering_family("expression.binary_non_arithmetic"),
            "bd-1lsy.4.7.3"
        );
        assert_eq!(
            bead_id_for_lowering_family("expression.assignment_member_target"),
            "bd-1lsy.4.7.1"
        );
    }

    #[test]
    fn cli_docs_truth_guard_detects_banned_readme_fragment_only() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "test-policy".to_string(),
            required_help_fragments: vec![],
            banned_help_fragments: vec![],
            required_readme_fragments: vec![],
            banned_readme_fragments: vec!["deprecated_feature".to_string()],
        };
        // Banned fragment present => FailClosed
        let (status, severity, detail) = evaluate_cli_docs_truth_guard(
            &contract,
            "This README mentions deprecated_feature which is banned",
            "clean help source",
        );
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert_eq!(severity, ZeroPlaceholderSeverity::Medium);
        assert!(detail.contains("banned README fragment present"));

        // Banned fragment absent => Resolved
        let (status2, severity2, _) = evaluate_cli_docs_truth_guard(
            &contract,
            "clean README without banned content",
            "clean help source",
        );
        assert_eq!(status2, ZeroPlaceholderStatus::Resolved);
        assert_eq!(severity2, ZeroPlaceholderSeverity::Low);
    }

    #[test]
    fn subsystem_summaries_on_empty_inventory_yields_zeros() {
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings: vec![],
        };
        assert_eq!(inventory.open_placeholder_finding_count(), 0);
        assert_eq!(inventory.fail_closed_finding_count(), 0);
        assert_eq!(inventory.resolved_finding_count(), 0);

        let summaries = inventory.subsystem_summaries();
        assert_eq!(summaries.len(), 4);
        for summary in &summaries {
            assert_eq!(summary.finding_count, 0);
            assert_eq!(summary.open_placeholder_finding_count, 0);
            assert_eq!(summary.fail_closed_finding_count, 0);
            assert_eq!(summary.resolved_finding_count, 0);
        }
    }

    // --- Enrichment tests (PearlTower 2026-03-16) ---

    #[test]
    fn zero_placeholder_subsystem_serde_roundtrip() {
        for s in ZeroPlaceholderSubsystem::ALL {
            let json = serde_json::to_string(&s).expect("serialize derived Serialize");
            let back: ZeroPlaceholderSubsystem =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(s, back);
        }
    }

    #[test]
    fn zero_placeholder_subsystem_as_str_distinct() {
        let strs: std::collections::BTreeSet<&str> = ZeroPlaceholderSubsystem::ALL
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert_eq!(strs.len(), ZeroPlaceholderSubsystem::ALL.len());
    }

    #[test]
    fn zero_placeholder_status_serde_roundtrip() {
        for s in [
            ZeroPlaceholderStatus::OpenPlaceholder,
            ZeroPlaceholderStatus::Blocked,
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderStatus::Resolved,
        ] {
            let json = serde_json::to_string(&s).expect("serialize derived Serialize");
            let back: ZeroPlaceholderStatus =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(s, back);
        }
    }

    #[test]
    fn zero_placeholder_severity_serde_roundtrip() {
        for s in [
            ZeroPlaceholderSeverity::Low,
            ZeroPlaceholderSeverity::Medium,
            ZeroPlaceholderSeverity::High,
        ] {
            let json = serde_json::to_string(&s).expect("serialize derived Serialize");
            let back: ZeroPlaceholderSeverity =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(s, back);
        }
    }

    #[test]
    fn schema_version_constants_non_empty() {
        assert!(!ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_COMPONENT.is_empty());
        assert!(!ZERO_PLACEHOLDER_SCAN_POLICY_ID.is_empty());
    }

    #[test]
    fn subsystem_all_has_four_variants() {
        assert_eq!(ZeroPlaceholderSubsystem::ALL.len(), 4);
    }

    #[test]
    fn cli_docs_truth_guard_resolves_clean_input() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "test".to_string(),
            required_help_fragments: vec![],
            banned_help_fragments: vec![],
            required_readme_fragments: vec![],
            banned_readme_fragments: vec![],
        };
        let (status, severity, _) = evaluate_cli_docs_truth_guard(&contract, "clean", "clean");
        assert_eq!(status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(severity, ZeroPlaceholderSeverity::Low);
    }

    #[test]
    fn cli_docs_truth_guard_detects_banned_help_fragment() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "test".to_string(),
            required_help_fragments: vec![],
            banned_help_fragments: vec!["obsolete_cmd".to_string()],
            required_readme_fragments: vec![],
            banned_readme_fragments: vec![],
        };
        let (status, _, detail) = evaluate_cli_docs_truth_guard(
            &contract,
            "clean readme",
            "help contains obsolete_cmd here",
        );
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert!(detail.contains("banned"));
    }

    #[test]
    fn script_measurement_truth_guard_resolves_clean_scripts() {
        let scripts = [
            (
                THROUGHPUT_BASELINES_SCRIPT,
                r#"
                baseline_ops_per_second: 0,
                measurement_status: "blocked",
                placeholder ops/sec rows are forbidden
                "#,
            ),
            (
                RED_TEAM_COMPROMISE_RATE_SCRIPT,
                r#"
                write_blocker_bundle
                measurement_status: "blocked"
                placeholder_scenario_count: 0
                placeholder_scenario_rows_rejected
                "#,
            ),
        ];
        let (status, severity, detail) = evaluate_script_measurement_truth_guard(&scripts);
        assert_eq!(status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(severity, ZeroPlaceholderSeverity::Low);
        assert!(detail.contains("scanned 2 scripts"));
    }

    #[test]
    fn script_measurement_truth_guard_detects_placeholder_measurements() {
        let scripts = [
            (
                THROUGHPUT_BASELINES_SCRIPT,
                r#"
                baseline_ops_per_second: 1800,
                cargo build --bin frankenctl
                "#,
            ),
            (
                RED_TEAM_COMPROMISE_RATE_SCRIPT,
                r#"
                falling back to placeholder data
                LEGACY STUBS
                ambient-token-exfiltration
                is_placeholder_data: true
                awaiting_real_scenario_measurements
                "#,
            ),
        ];
        let (status, severity, detail) = evaluate_script_measurement_truth_guard(&scripts);
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert_eq!(severity, ZeroPlaceholderSeverity::Medium);
        assert!(detail.contains("fixed positive baseline_ops_per_second"));
        assert!(detail.contains("bare heavy Cargo command"));
        assert!(detail.contains("literal placeholder metric row marker"));
        assert!(detail.contains("ambient-token-exfiltration"));
    }

    #[test]
    fn finding_count_twenty() {
        assert_eq!(ZERO_PLACEHOLDER_SCAN_FINDING_COUNT, 20);
    }

    // --- Deep enrichment tests (PearlTower 2026-03-18) ---

    #[test]
    fn subsystem_serde_json_value_matches_as_str() {
        for subsystem in ZeroPlaceholderSubsystem::ALL {
            let json = serde_json::to_string(&subsystem).expect("serialize derived Serialize");
            let expected = format!("\"{}\"", subsystem.as_str());
            assert_eq!(
                json, expected,
                "serde JSON for {subsystem:?} must match as_str"
            );
        }
    }

    #[test]
    fn status_serde_json_value_matches_as_str() {
        for status in [
            ZeroPlaceholderStatus::OpenPlaceholder,
            ZeroPlaceholderStatus::Blocked,
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderStatus::Resolved,
        ] {
            let json = serde_json::to_string(&status).expect("serialize derived Serialize");
            let expected = format!("\"{}\"", status.as_str());
            assert_eq!(
                json, expected,
                "serde JSON for {status:?} must match as_str"
            );
        }
    }

    #[test]
    fn severity_serde_json_value_matches_as_str() {
        for severity in [
            ZeroPlaceholderSeverity::High,
            ZeroPlaceholderSeverity::Medium,
            ZeroPlaceholderSeverity::Low,
        ] {
            let json = serde_json::to_string(&severity).expect("serialize derived Serialize");
            let expected = format!("\"{}\"", severity.as_str());
            assert_eq!(
                json, expected,
                "serde JSON for {severity:?} must match as_str"
            );
        }
    }

    #[test]
    fn subsystem_ordering_matches_all_array_order() {
        let all = ZeroPlaceholderSubsystem::ALL;
        for window in all.windows(2) {
            assert!(
                window[0] < window[1],
                "ALL array must be in Ord order: {window:?}"
            );
        }
    }

    #[test]
    fn status_ordering_is_total() {
        let statuses = [
            ZeroPlaceholderStatus::OpenPlaceholder,
            ZeroPlaceholderStatus::Blocked,
            ZeroPlaceholderStatus::FailClosed,
            ZeroPlaceholderStatus::Resolved,
        ];
        for a in &statuses {
            for b in &statuses {
                if a == b {
                    assert!(a.cmp(b) == std::cmp::Ordering::Equal);
                } else {
                    assert!(a.cmp(b) != std::cmp::Ordering::Equal);
                }
            }
        }
    }

    #[test]
    fn severity_ordering_is_total() {
        let sevs = [
            ZeroPlaceholderSeverity::High,
            ZeroPlaceholderSeverity::Medium,
            ZeroPlaceholderSeverity::Low,
        ];
        for a in &sevs {
            for b in &sevs {
                if a == b {
                    assert!(a.cmp(b) == std::cmp::Ordering::Equal);
                } else {
                    assert!(a.cmp(b) != std::cmp::Ordering::Equal);
                }
            }
        }
    }

    #[test]
    fn write_error_display_json_variant() {
        let source = serde_json::from_str::<i32>("not_json").unwrap_err();
        let err = ZeroPlaceholderScanWriteError::Json {
            path: "/tmp/test.json".to_string(),
            source,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("failed to serialize"),
            "Json error Display must mention serialization: {msg}"
        );
        assert!(msg.contains("/tmp/test.json"), "must contain path: {msg}");
    }

    #[test]
    fn write_error_display_io_variant() {
        let source = io::Error::new(ErrorKind::PermissionDenied, "denied");
        let err = ZeroPlaceholderScanWriteError::Io {
            path: "/tmp/test.bin".to_string(),
            source,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("failed to write"),
            "Io error Display must mention write: {msg}"
        );
        assert!(msg.contains("/tmp/test.bin"), "must contain path: {msg}");
    }

    #[test]
    fn write_error_display_busy_variant() {
        let err = ZeroPlaceholderScanWriteError::Busy {
            path: "/tmp/lock".to_string(),
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("already locked"),
            "Busy error Display must mention lock: {msg}"
        );
        assert!(msg.contains("/tmp/lock"), "must contain path: {msg}");
    }

    #[test]
    fn sha256_hex_deterministic_for_same_input() {
        let h1 = sha256_hex(b"hello world");
        let h2 = sha256_hex(b"hello world");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64, "SHA-256 hex digest must be 64 chars");
    }

    #[test]
    fn sha256_hex_empty_input_is_known_digest() {
        let h = sha256_hex(b"");
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        assert_eq!(
            h,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn sha256_hex_different_inputs_differ() {
        let h1 = sha256_hex(b"input_a");
        let h2 = sha256_hex(b"input_b");
        assert_ne!(h1, h2);
    }

    #[test]
    fn canonical_json_bytes_deterministic() {
        let finding = ZeroPlaceholderFinding {
            finding_id: "det::test".to_string(),
            subsystem: ZeroPlaceholderSubsystem::Parser,
            status: ZeroPlaceholderStatus::Resolved,
            severity: ZeroPlaceholderSeverity::Low,
            owner: "owner".to_string(),
            owner_bead_id: "bd-det".to_string(),
            subject_area: "det.area".to_string(),
            source_reference: "src/det.rs".to_string(),
            observed_behavior: "obs".to_string(),
            required_behavior: "req".to_string(),
            diagnostic_code: Some("DET-001".to_string()),
        };
        let path = Path::new("/tmp/det.json");
        let bytes1 = canonical_json_bytes(&finding, path)
            .expect("operation should succeed for valid inputs");
        let bytes2 = canonical_json_bytes(&finding, path)
            .expect("operation should succeed for valid inputs");
        assert_eq!(bytes1, bytes2, "canonical JSON must be deterministic");
        let hash1 = sha256_hex(&bytes1);
        let hash2 = sha256_hex(&bytes2);
        assert_eq!(hash1, hash2, "deterministic bytes => deterministic hash");
    }

    #[test]
    fn inventory_counts_mixed_statuses() {
        let findings = vec![
            ZeroPlaceholderFinding {
                finding_id: "a".to_string(),
                subsystem: ZeroPlaceholderSubsystem::Parser,
                status: ZeroPlaceholderStatus::OpenPlaceholder,
                severity: ZeroPlaceholderSeverity::High,
                owner: "o".to_string(),
                owner_bead_id: "b".to_string(),
                subject_area: "s".to_string(),
                source_reference: "r".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: None,
            },
            ZeroPlaceholderFinding {
                finding_id: "b".to_string(),
                subsystem: ZeroPlaceholderSubsystem::Lowering,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "o".to_string(),
                owner_bead_id: "b".to_string(),
                subject_area: "s".to_string(),
                source_reference: "r".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: None,
            },
            ZeroPlaceholderFinding {
                finding_id: "c".to_string(),
                subsystem: ZeroPlaceholderSubsystem::Runtime,
                status: ZeroPlaceholderStatus::Resolved,
                severity: ZeroPlaceholderSeverity::Low,
                owner: "o".to_string(),
                owner_bead_id: "b".to_string(),
                subject_area: "s".to_string(),
                source_reference: "r".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: None,
            },
            ZeroPlaceholderFinding {
                finding_id: "d".to_string(),
                subsystem: ZeroPlaceholderSubsystem::Parser,
                status: ZeroPlaceholderStatus::Resolved,
                severity: ZeroPlaceholderSeverity::Low,
                owner: "o".to_string(),
                owner_bead_id: "b".to_string(),
                subject_area: "s".to_string(),
                source_reference: "r".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: None,
            },
        ];
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings,
        };
        assert_eq!(inventory.open_placeholder_finding_count(), 1);
        assert_eq!(inventory.fail_closed_finding_count(), 1);
        assert_eq!(inventory.resolved_finding_count(), 2);
        let summaries = inventory.subsystem_summaries();
        let parser_summary = summaries
            .iter()
            .find(|s| s.subsystem == ZeroPlaceholderSubsystem::Parser)
            .expect("operation should succeed for valid inputs");
        assert_eq!(parser_summary.finding_count, 2);
        assert_eq!(parser_summary.open_placeholder_finding_count, 1);
        assert_eq!(parser_summary.resolved_finding_count, 1);
        let cli_docs_summary = summaries
            .iter()
            .find(|s| s.subsystem == ZeroPlaceholderSubsystem::CliDocs)
            .expect("operation should succeed for valid inputs");
        assert_eq!(cli_docs_summary.finding_count, 0);
    }

    #[test]
    fn build_inventory_events_bookends_and_per_finding() {
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings: vec![
                ZeroPlaceholderFinding {
                    finding_id: "evt::a".to_string(),
                    subsystem: ZeroPlaceholderSubsystem::Runtime,
                    status: ZeroPlaceholderStatus::Resolved,
                    severity: ZeroPlaceholderSeverity::Low,
                    owner: "o".to_string(),
                    owner_bead_id: "b".to_string(),
                    subject_area: "s".to_string(),
                    source_reference: "r".to_string(),
                    observed_behavior: "obs_a".to_string(),
                    required_behavior: "req".to_string(),
                    diagnostic_code: None,
                },
                ZeroPlaceholderFinding {
                    finding_id: "evt::b".to_string(),
                    subsystem: ZeroPlaceholderSubsystem::Parser,
                    status: ZeroPlaceholderStatus::OpenPlaceholder,
                    severity: ZeroPlaceholderSeverity::High,
                    owner: "o".to_string(),
                    owner_bead_id: "b".to_string(),
                    subject_area: "s".to_string(),
                    source_reference: "r".to_string(),
                    observed_behavior: "obs_b".to_string(),
                    required_behavior: "req".to_string(),
                    diagnostic_code: None,
                },
            ],
        };
        let events = build_inventory_events(&inventory, "trace-t", "decision-d");
        assert_eq!(events.len(), 4, "start + 2 findings + end");
        assert_eq!(events[0].event, "inventory_started");
        assert_eq!(events[0].outcome, "started");
        assert!(events[0].subsystem.is_none());
        assert_eq!(events[1].event, "finding_recorded");
        assert_eq!(events[1].outcome, "resolved");
        assert_eq!(events[1].finding_id.as_deref(), Some("evt::a"));
        assert_eq!(events[2].event, "finding_recorded");
        assert_eq!(events[2].outcome, "open_placeholder");
        assert_eq!(events[2].finding_id.as_deref(), Some("evt::b"));
        assert_eq!(events[3].event, "inventory_completed");
        assert_eq!(events[3].outcome, "completed");
        assert!(
            events[3]
                .detail
                .as_ref()
                .expect("operation should succeed for valid inputs")
                .contains("2 findings")
        );
    }

    #[test]
    fn build_inventory_events_empty_findings() {
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings: vec![],
        };
        let events = build_inventory_events(&inventory, "t", "d");
        assert_eq!(events.len(), 2, "start + end, no finding events");
        assert_eq!(events[0].event, "inventory_started");
        assert_eq!(events[1].event, "inventory_completed");
        assert!(
            events[1]
                .detail
                .as_ref()
                .expect("operation should succeed for valid inputs")
                .contains("0 findings")
        );
    }

    #[test]
    fn unique_temp_path_preserves_parent_dir() {
        let path = Path::new("/some/dir/artifact.json");
        let tmp = unique_temp_path(path);
        assert_eq!(
            tmp.parent()
                .expect("operation should succeed for valid inputs"),
            Path::new("/some/dir")
        );
        let name = tmp
            .file_name()
            .expect("operation should succeed for valid inputs")
            .to_str()
            .expect("operation should succeed for valid inputs");
        assert!(name.starts_with('.'), "temp file must be hidden: {name}");
        assert!(
            name.ends_with(".tmp"),
            "temp file must end with .tmp: {name}"
        );
        assert!(
            name.contains("artifact.json"),
            "temp file must embed original name: {name}"
        );
    }

    #[test]
    fn unique_temp_path_no_parent_uses_dot() {
        let path = Path::new("standalone.bin");
        let tmp = unique_temp_path(path);
        assert_eq!(
            tmp.parent()
                .expect("operation should succeed for valid inputs"),
            Path::new(".")
        );
    }

    #[test]
    fn map_parser_status_covers_all_variants() {
        assert_eq!(
            map_parser_status(ParserGapRemediationStatus::OpenPlaceholder),
            ZeroPlaceholderStatus::OpenPlaceholder
        );
        assert_eq!(
            map_parser_status(ParserGapRemediationStatus::FailClosed),
            ZeroPlaceholderStatus::FailClosed
        );
        assert_eq!(
            map_parser_status(ParserGapRemediationStatus::Resolved),
            ZeroPlaceholderStatus::Resolved
        );
    }

    #[test]
    fn map_lowering_status_covers_all_variants() {
        assert_eq!(
            map_lowering_status(LoweringGapStatus::OpenPlaceholder),
            ZeroPlaceholderStatus::OpenPlaceholder
        );
        assert_eq!(
            map_lowering_status(LoweringGapStatus::FailClosed),
            ZeroPlaceholderStatus::FailClosed
        );
        assert_eq!(
            map_lowering_status(LoweringGapStatus::Resolved),
            ZeroPlaceholderStatus::Resolved
        );
    }

    #[test]
    fn severity_for_status_exhaustive_roundtrip() {
        let pairs = [
            (
                ZeroPlaceholderStatus::OpenPlaceholder,
                ZeroPlaceholderSeverity::High,
            ),
            (
                ZeroPlaceholderStatus::FailClosed,
                ZeroPlaceholderSeverity::Medium,
            ),
            (
                ZeroPlaceholderStatus::Resolved,
                ZeroPlaceholderSeverity::Low,
            ),
        ];
        for (status, expected_severity) in pairs {
            let computed = severity_for_status(status);
            assert_eq!(computed, expected_severity);
            assert_eq!(computed.as_str(), expected_severity.as_str());
        }
    }

    #[test]
    fn cli_docs_truth_guard_empty_contract_always_resolves() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "empty".to_string(),
            required_help_fragments: vec![],
            banned_help_fragments: vec![],
            required_readme_fragments: vec![],
            banned_readme_fragments: vec![],
        };
        let (status, _, _) = evaluate_cli_docs_truth_guard(&contract, "", "");
        assert_eq!(status, ZeroPlaceholderStatus::Resolved);
        let (status2, _, _) = evaluate_cli_docs_truth_guard(&contract, "anything", "anything else");
        assert_eq!(status2, ZeroPlaceholderStatus::Resolved);
    }

    #[test]
    fn cli_docs_truth_guard_multiple_required_all_present() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "multi".to_string(),
            required_help_fragments: vec!["alpha".to_string(), "beta".to_string()],
            banned_help_fragments: vec![],
            required_readme_fragments: vec!["gamma".to_string(), "delta".to_string()],
            banned_readme_fragments: vec![],
        };
        let readme = "gamma and delta are here";
        let help = "alpha and beta are here";
        let (status, severity, detail) = evaluate_cli_docs_truth_guard(&contract, readme, help);
        assert_eq!(status, ZeroPlaceholderStatus::Resolved);
        assert_eq!(severity, ZeroPlaceholderSeverity::Low);
        assert!(detail.contains("2 required README fragments"));
        assert!(detail.contains("2 required help fragments"));
    }

    #[test]
    fn cli_docs_truth_guard_partial_required_yields_failclosed() {
        let contract = DocsHelpSurfaceAuditContract {
            policy_id: "partial".to_string(),
            required_help_fragments: vec!["present".to_string(), "missing_frag".to_string()],
            banned_help_fragments: vec![],
            required_readme_fragments: vec![],
            banned_readme_fragments: vec![],
        };
        let (status, _, detail) = evaluate_cli_docs_truth_guard(&contract, "", "present here");
        assert_eq!(status, ZeroPlaceholderStatus::FailClosed);
        assert!(detail.contains("missing help fragment"));
        assert!(detail.contains("missing_frag"));
    }

    #[test]
    fn subsystem_summary_serde_round_trip() {
        let summary = ZeroPlaceholderSubsystemSummary {
            subsystem: ZeroPlaceholderSubsystem::Runtime,
            finding_count: 5,
            open_placeholder_finding_count: 2,
            fail_closed_finding_count: 1,
            resolved_finding_count: 2,
        };
        let json = serde_json::to_string(&summary).expect("serialize derived Serialize");
        let back: ZeroPlaceholderSubsystemSummary =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, summary);
    }

    #[test]
    fn artifact_paths_serde_round_trip() {
        let paths = ZeroPlaceholderScanArtifactPaths {
            zero_placeholder_inventory: "inv.json".to_string(),
            trace_ids: "trace.json".to_string(),
            run_manifest: "manifest.json".to_string(),
            events_jsonl: "events.jsonl".to_string(),
            commands_txt: "commands.txt".to_string(),
        };
        let json = serde_json::to_string(&paths).expect("serialize derived Serialize");
        let back: ZeroPlaceholderScanArtifactPaths =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, paths);
    }

    #[test]
    fn trace_ids_serde_round_trip() {
        let trace_ids = ZeroPlaceholderScanTraceIds {
            schema_version: ZERO_PLACEHOLDER_SCAN_TRACE_IDS_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            trace_id: "trace-abc".to_string(),
            decision_id: "decision-abc".to_string(),
            policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
            inventory_hash: "deadbeef".to_string(),
        };
        let json = serde_json::to_string(&trace_ids).expect("serialize derived Serialize");
        let back: ZeroPlaceholderScanTraceIds =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, trace_ids);
    }

    #[test]
    fn run_manifest_serde_round_trip() {
        let manifest = ZeroPlaceholderScanRunManifest {
            schema_version: ZERO_PLACEHOLDER_SCAN_RUN_MANIFEST_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            trace_id: "trace-m".to_string(),
            decision_id: "decision-m".to_string(),
            policy_id: ZERO_PLACEHOLDER_SCAN_POLICY_ID.to_string(),
            inventory_hash: "aabb".to_string(),
            finding_count: 3,
            open_placeholder_finding_count: 1,
            fail_closed_finding_count: 1,
            resolved_finding_count: 1,
            subsystem_summaries: vec![ZeroPlaceholderSubsystemSummary {
                subsystem: ZeroPlaceholderSubsystem::Parser,
                finding_count: 3,
                open_placeholder_finding_count: 1,
                fail_closed_finding_count: 1,
                resolved_finding_count: 1,
            }],
            artifact_paths: ZeroPlaceholderScanArtifactPaths {
                zero_placeholder_inventory: "i.json".to_string(),
                trace_ids: "t.json".to_string(),
                run_manifest: "m.json".to_string(),
                events_jsonl: "e.jsonl".to_string(),
                commands_txt: "c.txt".to_string(),
            },
        };
        let json = serde_json::to_string(&manifest).expect("serialize derived Serialize");
        let back: ZeroPlaceholderScanRunManifest =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, manifest);
    }

    #[test]
    fn inventory_serde_round_trip_full() {
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings: vec![ZeroPlaceholderFinding {
                finding_id: "serde::a".to_string(),
                subsystem: ZeroPlaceholderSubsystem::Lowering,
                status: ZeroPlaceholderStatus::FailClosed,
                severity: ZeroPlaceholderSeverity::Medium,
                owner: "owner".to_string(),
                owner_bead_id: "bd-serde".to_string(),
                subject_area: "area".to_string(),
                source_reference: "ref".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: Some("CODE".to_string()),
            }],
        };
        let json = serde_json::to_string(&inventory).expect("serialize derived Serialize");
        let back: ZeroPlaceholderInventory =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(back, inventory);
    }

    #[test]
    fn lowering_family_bead_ids_symmetric_with_parser() {
        // statement.for_in <=> for_in_statement map to same bead
        assert_eq!(
            bead_id_for_parser_feature("for_in_statement"),
            bead_id_for_lowering_family("statement.for_in")
        );
        assert_eq!(
            bead_id_for_parser_feature("for_of_statement"),
            bead_id_for_lowering_family("statement.for_of")
        );
        assert_eq!(
            bead_id_for_parser_feature("new_expression"),
            bead_id_for_lowering_family("expression.new")
        );
        assert_eq!(
            bead_id_for_parser_feature("template_literal"),
            bead_id_for_lowering_family("expression.template_literal")
        );
        assert_eq!(
            bead_id_for_parser_feature("binary_non_arithmetic_expression"),
            bead_id_for_lowering_family("expression.binary_non_arithmetic")
        );
        assert_eq!(
            bead_id_for_parser_feature("member_assignment_expression"),
            bead_id_for_lowering_family("expression.assignment_member_target")
        );
    }

    #[test]
    fn subsystem_deserialize_rejects_unknown_variant() {
        let result = serde_json::from_str::<ZeroPlaceholderSubsystem>("\"unknown_subsystem\"");
        assert!(result.is_err(), "unknown variant must fail deserialization");
    }

    #[test]
    fn status_deserialize_rejects_unknown_variant() {
        let result = serde_json::from_str::<ZeroPlaceholderStatus>("\"not_a_status\"");
        assert!(result.is_err(), "unknown status must fail deserialization");
    }

    #[test]
    fn severity_deserialize_rejects_unknown_variant() {
        let result = serde_json::from_str::<ZeroPlaceholderSeverity>("\"critical\"");
        assert!(
            result.is_err(),
            "unknown severity must fail deserialization"
        );
    }

    #[test]
    fn event_schema_version_propagated_in_build_events() {
        let inventory = ZeroPlaceholderInventory {
            schema_version: ZERO_PLACEHOLDER_SCAN_SCHEMA_VERSION.to_string(),
            component: ZERO_PLACEHOLDER_SCAN_COMPONENT.to_string(),
            findings: vec![ZeroPlaceholderFinding {
                finding_id: "ev::schema".to_string(),
                subsystem: ZeroPlaceholderSubsystem::CliDocs,
                status: ZeroPlaceholderStatus::Resolved,
                severity: ZeroPlaceholderSeverity::Low,
                owner: "o".to_string(),
                owner_bead_id: "b".to_string(),
                subject_area: "s".to_string(),
                source_reference: "r".to_string(),
                observed_behavior: "obs".to_string(),
                required_behavior: "req".to_string(),
                diagnostic_code: None,
            }],
        };
        let events = build_inventory_events(&inventory, "t-schema", "d-schema");
        for event in &events {
            assert_eq!(
                event.schema_version,
                ZERO_PLACEHOLDER_SCAN_EVENT_SCHEMA_VERSION
            );
            assert_eq!(event.policy_id, ZERO_PLACEHOLDER_SCAN_POLICY_ID);
            assert_eq!(event.component, ZERO_PLACEHOLDER_SCAN_COMPONENT);
            assert_eq!(event.trace_id, "t-schema");
            assert_eq!(event.decision_id, "d-schema");
        }
    }

    #[test]
    fn source_placeholder_scanner_detects_live_macros_and_ignores_comments_strings_and_tests() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(
            dir.path().join("clean.rs"),
            "// todo!() in comment\nconst MSG: &str = \"unimplemented!()\";\npub fn ok() -> u32 { 7 }\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn allowed_in_test() { todo!() }\n}\n",
        )
        .expect("write clean.rs");
        assert!(
            scan_production_source_placeholders(dir.path())
                .expect("scan clean")
                .is_empty()
        );

        fs::write(
            dir.path().join("stubbed.rs"),
            "pub fn bad() {\n    unimplemented!(\"gap\");\n}\n",
        )
        .expect("write stubbed.rs");
        let hits = scan_production_source_placeholders(dir.path()).expect("scan stubbed");
        assert_eq!(
            hits,
            vec![SourcePlaceholderHit {
                relative_path: "stubbed.rs".to_string(),
                line: 2,
                pattern: "unimplemented!".to_string(),
            }]
        );
    }
}
