#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use frankenengine_core::ts_normalization::type_erasure::{ErasurePass, erase_commonjs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ast::ParseGoal;
use crate::ir_contract::{EffectBoundary, Ir0Module};
use crate::lowering_pipeline::{
    LoweringContext, LoweringPipelineError, LoweringPipelineOutput, TypedHostcallAnnotation,
    lower_ir0_to_ir3,
};
use crate::parser::{CanonicalEs2020Parser, ParseEventIr, ParserOptions};

mod type_erasure;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsCompilerOptions {
    pub strict: bool,
    pub target: String,
    pub module: String,
    pub jsx: String,
}

impl Default for TsCompilerOptions {
    fn default() -> Self {
        Self {
            strict: true,
            target: "es2020".to_string(),
            module: "esnext".to_string(),
            jsx: "react-jsx".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TsNormalizationConfig {
    pub compiler_options: TsCompilerOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceMapEntry {
    pub normalized_line: usize,
    pub original_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityIntent {
    pub symbol: String,
    pub capability: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationDecision {
    pub step: String,
    pub changed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizationEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsNormalizationWitness {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub source_hash: String,
    pub normalized_hash: String,
    pub compiler_options_hash: String,
    pub decisions: Vec<NormalizationDecision>,
    pub capability_intents: Vec<CapabilityIntent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsNormalizationOutput {
    pub normalized_source: String,
    pub capability_intents: Vec<CapabilityIntent>,
    #[serde(default)]
    pub ordered_hostcall_capabilities: Vec<String>,
    /// Exact call-site identity after all source rewrites and type erasure.
    /// The ordered capability list above is reporting metadata only.
    #[serde(default)]
    pub typed_hostcall_annotations: Vec<TypedHostcallAnnotation>,
    pub source_map: Vec<SourceMapEntry>,
    pub witness: TsNormalizationWitness,
    pub events: Vec<NormalizationEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SourceLanguage {
    #[default]
    #[serde(rename = "javascript")]
    JavaScript,
    #[serde(rename = "typescript")]
    TypeScript,
}

impl SourceLanguage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JavaScript => "javascript",
            Self::TypeScript => "typescript",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceIngestionSummary {
    pub source_language: SourceLanguage,
    pub normalization_applied: bool,
    pub original_source_hash: String,
    pub normalized_source_hash: String,
    pub ts_decision_count: usize,
    pub ts_capability_intent_count: usize,
}

impl Default for SourceIngestionSummary {
    fn default() -> Self {
        Self {
            source_language: SourceLanguage::JavaScript,
            normalization_applied: false,
            original_source_hash: String::new(),
            normalized_source_hash: String::new(),
            ts_decision_count: 0,
            ts_capability_intent_count: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedSourceEntry {
    pub source_label: String,
    pub prepared_source: String,
    pub source_ingestion: SourceIngestionSummary,
    pub normalization_output: Option<TsNormalizationOutput>,
}

const TS_INGESTION_COMPONENT: &str = "ts_ingestion_lane";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsIngestionEvent {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsIngestionArtifacts {
    pub trace_id: String,
    pub decision_id: String,
    pub policy_id: String,
    pub source_label: String,
    pub parse_goal: ParseGoal,
    pub normalization_output: TsNormalizationOutput,
    pub parse_event_ir: ParseEventIr,
    pub ir0: Ir0Module,
    pub lowering_output: LoweringPipelineOutput,
    pub ingestion_events: Vec<TsIngestionEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsIngestionProvenance<'a> {
    pub trace_id: &'a str,
    pub decision_id: &'a str,
    pub policy_id: &'a str,
}

impl<'a> TsIngestionProvenance<'a> {
    pub const fn new(trace_id: &'a str, decision_id: &'a str, policy_id: &'a str) -> Self {
        Self {
            trace_id,
            decision_id,
            policy_id,
        }
    }
}

impl TsIngestionArtifacts {
    pub fn parse_event_ir_hash(&self) -> String {
        self.parse_event_ir.canonical_hash()
    }

    pub fn ir0_hash(&self) -> String {
        to_sha256_prefixed_hash(self.ir0.content_hash())
    }

    pub fn ir1_hash(&self) -> String {
        to_sha256_prefixed_hash(self.lowering_output.ir1.content_hash())
    }

    pub fn ir2_hash(&self) -> String {
        to_sha256_prefixed_hash(self.lowering_output.ir2.content_hash())
    }

    pub fn ir3_hash(&self) -> String {
        to_sha256_prefixed_hash(self.lowering_output.ir3.content_hash())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TsIngestionErrorCode {
    NormalizationFailed,
    ParseFailed,
    LoweringFailed,
    CapabilityContractFailed,
}

impl TsIngestionErrorCode {
    pub const fn stable_code(self) -> &'static str {
        match self {
            Self::NormalizationFailed => "FE-TSINGEST-0001",
            Self::ParseFailed => "FE-TSINGEST-0002",
            Self::LoweringFailed => "FE-TSINGEST-0003",
            Self::CapabilityContractFailed => "FE-TSINGEST-0004",
        }
    }

    pub const fn stage(self) -> &'static str {
        match self {
            Self::NormalizationFailed => "normalize_typescript",
            Self::ParseFailed => "parse_normalized_source",
            Self::LoweringFailed => "lower_to_ir3",
            Self::CapabilityContractFailed => "validate_capability_contracts",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsIngestionError {
    pub code: TsIngestionErrorCode,
    pub stage: String,
    pub message: String,
    pub events: Vec<TsIngestionEvent>,
}

impl TsIngestionError {
    fn new(
        code: TsIngestionErrorCode,
        message: impl Into<String>,
        events: Vec<TsIngestionEvent>,
    ) -> Self {
        Self {
            code,
            stage: code.stage().to_string(),
            message: message.into(),
            events,
        }
    }

    pub const fn stable_code(&self) -> &'static str {
        self.code.stable_code()
    }
}

impl fmt::Display for TsIngestionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ts ingestion error [{}] stage={} message={}",
            self.stable_code(),
            self.stage,
            self.message
        )
    }
}

impl std::error::Error for TsIngestionError {}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TsNormalizationError {
    #[error("TS source is empty after normalization")]
    EmptySource,
    #[error("unsupported syntax: {feature}")]
    UnsupportedSyntax { feature: &'static str },
    #[error("unsupported compiler option: {option}={value}")]
    UnsupportedCompilerOption { option: &'static str, value: String },
    #[error("cannot serialize compiler options for the normalization witness: {0}")]
    CompilerOptionsEncoding(String),
}

pub fn classify_source_language(source_label: Option<&str>, source: &str) -> SourceLanguage {
    if source_label.is_some_and(source_label_has_typescript_extension)
        || source_looks_typescript(source)
        || source_uses_typed_hostcall_dsl(source)
    {
        SourceLanguage::TypeScript
    } else {
        SourceLanguage::JavaScript
    }
}

/// The typed-hostcall capability DSL (`hostcall<"cap">(args)`) uses TypeScript
/// generic-call syntax: in plain JavaScript it would parse as a comparison chain,
/// so its capability intent would be lost. Any source that uses it must run the TS
/// normalization that extracts the capability intent and strips the generic
/// parameter, so the analyzer and the runtime agree on the hostcall edge
/// regardless of the file extension (e.g. a `.js` package module that declares a
/// `hostcall<"declassify.audit">(...)` obligation).
///
/// Only an actual typed call in code position counts: `hostcall<"cap">`
/// followed by an argument list. The same characters inside a string,
/// template or regular-expression literal or a comment are data, so a plain
/// JavaScript file such as `const label = 'hostcall<"demo">';` stays
/// JavaScript and its literal is never rewritten (franken_engine#1).
pub(crate) fn source_uses_typed_hostcall_dsl(source: &str) -> bool {
    let Some(code) = typed_hostcall_code_view(source) else {
        return false;
    };
    !typed_hostcall_sites(source, &code).is_empty()
}

/// One `hostcall<"cap">` typed-hostcall form found in code position.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TypedHostcallSite {
    /// Byte range of the complete call before generic type erasure.
    call_start: usize,
    call_end: usize,
    /// Byte offset of the `<` that opens the generic parameter list.
    params_start: usize,
    /// Byte offset just past the closing `>`.
    end: usize,
    /// The capability text between the quotes, trimmed.
    capability: String,
    /// Member/constructor generics are ordinary TypeScript, not authority.
    direct: bool,
}

const TYPED_HOSTCALL_MARKER: &str = "hostcall<\"";

/// `source` with comments and string/template-text/regex literal contents
/// blanked to spaces byte for byte (offsets unchanged; template
/// substitution code stays, so a typed call inside `${ ... }` still counts),
/// or `None` when the raw text has no typed-hostcall marker at all (the
/// common case, which skips the scan).
fn typed_hostcall_code_view(source: &str) -> Option<String> {
    if !source.contains(TYPED_HOSTCALL_MARKER) {
        return None;
    }
    Some(crate::parser::blank_literal_text(
        &crate::parser::strip_comments_to_whitespace(source),
    ))
}

/// Every typed-hostcall form whose `hostcall<` and closing `>` are code (not
/// literal or comment text) and whose parameter is a single plain string
/// literal. `code` is [`typed_hostcall_code_view`] of `source`.
fn typed_hostcall_sites(source: &str, code: &str) -> Vec<TypedHostcallSite> {
    debug_assert_eq!(source.len(), code.len());
    // Pair parentheses once, including nested call arguments. Scanning from
    // each annotation to its closing parenthesis would be quadratic for a
    // deeply nested call tree.
    let mut open_parens = Vec::new();
    let mut call_ends = BTreeMap::new();
    for (offset, byte) in code.bytes().enumerate() {
        match byte {
            b'(' => open_parens.push(offset),
            b')' => {
                if let Some(open) = open_parens.pop() {
                    call_ends.insert(open, offset + 1);
                }
            }
            _ => {}
        }
    }
    let mut sites = Vec::new();
    for (start, _) in code.match_indices("hostcall<") {
        if !has_token_boundary_before(code, start) {
            continue;
        }
        let params_start = start + "hostcall".len();
        let literal_start = params_start + 1;
        let Some(literal) = source[literal_start..].strip_prefix('"') else {
            continue;
        };
        // The capability grammar has no escapes or line breaks; anything else
        // is not the DSL and is left exactly as written.
        let Some(close) = literal.find(['"', '\\', '\n', '\r']) else {
            continue;
        };
        if literal.as_bytes()[close] != b'"' {
            continue;
        }
        let gt = literal_start + 1 + close + 1;
        // The closing quote must end the literal (so `>` is back in code).
        if code.as_bytes().get(gt) != Some(&b'>') {
            continue;
        }
        let after_generic = &code[gt + 1..];
        let arguments = after_generic.trim_start();
        if !arguments.starts_with('(') {
            continue;
        }
        let open = gt + 1 + after_generic.len() - arguments.len();
        let Some(&call_end) = call_ends.get(&open) else {
            continue;
        };
        let before = code[..start].trim_end();
        let constructor = before.strip_suffix("new").is_some_and(|prefix| {
            prefix
                .chars()
                .next_back()
                .is_none_or(|ch| !is_identifier_char(ch))
        });
        sites.push(TypedHostcallSite {
            call_start: start,
            call_end,
            params_start,
            end: gt + 1,
            capability: literal[..close].trim().to_string(),
            direct: !before.ends_with('.') && !constructor,
        });
    }
    sites
}

/// Whether `source` still has typed-hostcall marker text in code position.
fn code_contains_typed_hostcall_marker(source: &str) -> bool {
    typed_hostcall_code_view(source).is_some_and(|code| {
        code.match_indices("hostcall<")
            .any(|(start, _)| source[start + "hostcall<".len()..].starts_with('"'))
    })
}

pub(crate) fn prepare_javascript_entry(source: &str, source_label: &str) -> PreparedSourceEntry {
    let original_source_hash = sha256_hex(source);
    let (prepared_source, normalization_applied) = normalize_hashbang_for_es2020_parser(source);
    let normalized_source_hash = if normalization_applied {
        sha256_hex(&prepared_source)
    } else {
        original_source_hash.clone()
    };
    PreparedSourceEntry {
        source_label: source_label.to_string(),
        prepared_source,
        source_ingestion: SourceIngestionSummary {
            source_language: SourceLanguage::JavaScript,
            normalization_applied,
            original_source_hash,
            normalized_source_hash,
            ts_decision_count: 0,
            ts_capability_intent_count: 0,
        },
        normalization_output: None,
    }
}

pub fn prepare_source_entry_for_public_entrypoints(
    source: &str,
    source_label: &str,
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
) -> Result<PreparedSourceEntry, TsNormalizationError> {
    let source_language = classify_source_language(Some(source_label), source);
    match source_language {
        SourceLanguage::JavaScript => Ok(prepare_javascript_entry(source, source_label)),
        SourceLanguage::TypeScript => {
            let original_source_hash = sha256_hex(source);
            let (hashbang_prepared_source, _) = normalize_hashbang_for_es2020_parser(source);
            // `<T>value` is a type assertion in a `.ts` file and a JSX element
            // in a `.tsx` one, so only the file's name decides (bd-9vouw.426).
            let assertion_free_source = if has_angle_assertion_syntax(source_label) {
                type_erasure::erase_angle_assertions(&hashbang_prepared_source)
            } else {
                hashbang_prepared_source
            };
            let normalization_output = normalize_typescript_source(
                &assertion_free_source,
                &TsNormalizationConfig::default(),
                trace_id,
                decision_id,
                policy_id,
                TypeScriptInput::from_label(source_label),
            )?;
            let source_ingestion = SourceIngestionSummary {
                source_language,
                normalization_applied: true,
                original_source_hash,
                normalized_source_hash: normalization_output.witness.normalized_hash.clone(),
                ts_decision_count: normalization_output.witness.decisions.len(),
                ts_capability_intent_count: normalization_output.capability_intents.len(),
            };
            Ok(PreparedSourceEntry {
                source_label: source_label.to_string(),
                prepared_source: normalization_output.normalized_source.clone(),
                source_ingestion,
                normalization_output: Some(normalization_output),
            })
        }
    }
}

/// A `.ts`, `.mts` or `.cts` file, whose `<T>value` is a type assertion (a
/// `.tsx` file has JSX there instead).
fn has_angle_assertion_syntax(source_label: &str) -> bool {
    let label = source_label.to_ascii_lowercase();
    [".ts", ".mts", ".cts"]
        .iter()
        .any(|extension| label.ends_with(extension))
}

pub(crate) fn normalize_hashbang_for_es2020_parser(source: &str) -> (String, bool) {
    let source_without_bom = source.strip_prefix('\u{feff}').unwrap_or(source);
    if !source_without_bom.starts_with("#!") {
        return (source.to_string(), false);
    }

    // The hashbang comment ends at the first line terminator of any kind
    // (ES2023 12.5): with `\r` line endings, `\n` alone blanked the whole
    // file and the run failed as an empty source.
    let hashbang_line_end = source
        .find(['\n', '\r', '\u{2028}', '\u{2029}'])
        .unwrap_or(source.len());
    let mut normalized = String::with_capacity(source.len());
    for _ in 0..hashbang_line_end {
        normalized.push(' ');
    }
    normalized.push_str(&source[hashbang_line_end..]);
    (normalized, true)
}

pub fn normalize_typescript_to_es2020(
    source: &str,
    config: &TsNormalizationConfig,
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
) -> Result<TsNormalizationOutput, TsNormalizationError> {
    normalize_typescript_source(
        source,
        config,
        trace_id,
        decision_id,
        policy_id,
        TypeScriptInput::Snippet,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeScriptInput {
    Snippet,
    File,
    CommonJsFile,
}

impl TypeScriptInput {
    fn from_label(label: &str) -> Self {
        let label = label.to_ascii_lowercase();
        if [".d.ts", ".d.mts", ".d.cts"]
            .iter()
            .any(|suffix| label.ends_with(suffix))
        {
            Self::Snippet
        } else if label.ends_with(".cts") {
            Self::CommonJsFile
        } else if label.ends_with(".ts") || label.ends_with(".mts") {
            Self::File
        } else {
            Self::Snippet
        }
    }
}

fn normalize_typescript_source(
    source: &str,
    config: &TsNormalizationConfig,
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    input: TypeScriptInput,
) -> Result<TsNormalizationOutput, TsNormalizationError> {
    let mut events = Vec::<NormalizationEvent>::new();
    let mut decisions = Vec::<NormalizationDecision>::new();

    let normalized_newlines = normalize_newlines(source);
    let mut current = normalized_newlines.trim().to_string();
    let blank_file =
        current.is_empty() && input != TypeScriptInput::Snippet && !source.contains('\u{85}');
    if current.is_empty() && !blank_file {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "normalize",
            "FE-TSNORM-0001",
        ));
        return Err(TsNormalizationError::EmptySource);
    }

    let target = config.compiler_options.target.trim().to_ascii_lowercase();
    if target != "es2020" {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "target_validation",
            "FE-TSNORM-0004",
        ));
        return Err(TsNormalizationError::UnsupportedCompilerOption {
            option: "target",
            value: config.compiler_options.target.clone(),
        });
    }

    let module_kind = config.compiler_options.module.trim().to_ascii_lowercase();
    if module_kind != "esnext" && module_kind != "commonjs" {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "module_validation",
            "FE-TSNORM-0005",
        ));
        return Err(TsNormalizationError::UnsupportedCompilerOption {
            option: "module",
            value: config.compiler_options.module.clone(),
        });
    }

    let jsx_mode = config.compiler_options.jsx.trim().to_ascii_lowercase();
    if jsx_mode != "react-jsx" && jsx_mode != "react" && jsx_mode != "preserve" {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "jsx_validation",
            "FE-TSNORM-0006",
        ));
        return Err(TsNormalizationError::UnsupportedCompilerOption {
            option: "jsx",
            value: config.compiler_options.jsx.clone(),
        });
    }
    let jsx_preserve = jsx_mode == "preserve";

    let no_type_imports = elide_type_only_imports(&current);
    decisions.push(build_decision(
        "type_only_import_elision",
        no_type_imports != current,
        "Type-only imports and mixed type-only import/export specifiers were elided from runtime output.",
    ));
    current = no_type_imports;

    let type_space_declarations_stripped = if input == TypeScriptInput::CommonJsFile {
        erase_commonjs(&current, ErasurePass::Declarations)
    } else {
        strip_type_space_declarations(&current)
    };
    decisions.push(build_decision(
        "type_space_declaration_elision",
        type_space_declarations_stripped != current,
        "Runtime-opaque interface/type declarations were removed from normalization output.",
    ));
    current = type_space_declarations_stripped;

    let decorator_lowered = match lower_simple_class_decorators(&current) {
        Ok(lowered) => lowered,
        Err(error) => {
            events.push(failure_event(
                trace_id,
                decision_id,
                policy_id,
                "ts_normalization",
                "decorator_normalization",
                "FE-TSNORM-0003",
            ));
            return Err(error);
        }
    };
    decisions.push(build_decision(
        "decorator_lowering",
        decorator_lowered != current,
        "Legacy class, member and parameter decorators lowered in evaluation and application order.",
    ));
    current = decorator_lowered;

    let namespace_lowered = match lower_simple_namespaces(&current) {
        Ok(lowered) => lowered,
        Err(error) => {
            events.push(failure_event(
                trace_id,
                decision_id,
                policy_id,
                "ts_normalization",
                "namespace_normalization",
                "FE-TSNORM-0002",
            ));
            return Err(error);
        }
    };
    decisions.push(build_decision(
        "namespace_lowering",
        namespace_lowered != current,
        "Simple namespace declarations lowered with deterministic merge semantics.",
    ));
    current = namespace_lowered;

    let definite_assignment_removed = normalize_definite_assignment_assertions(&current);
    decisions.push(build_decision(
        "definite_assignment_normalization",
        definite_assignment_removed != current,
        "Definite assignment assertions normalized.",
    ));
    current = definite_assignment_removed;

    let const_assertion_removed = strip_const_assertions(&current);
    decisions.push(build_decision(
        "const_assertion_normalization",
        const_assertion_removed != current,
        "Const assertions were stripped from runtime normalization output.",
    ));
    current = const_assertion_removed;

    let type_annotations_stripped = if input == TypeScriptInput::CommonJsFile {
        erase_commonjs(&current, ErasurePass::Annotations)
    } else {
        strip_type_annotations(&current)
    };
    decisions.push(build_decision(
        "type_annotation_stripping",
        type_annotations_stripped != current,
        "Type annotations were removed while preserving runtime expressions.",
    ));
    current = type_annotations_stripped;

    let enum_lowered = lower_simple_enums(&current).inspect_err(|_| {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "enum_normalization",
            "FE-TSNORM-0004",
        ));
    })?;
    decisions.push(build_decision(
        "enum_lowering",
        enum_lowered != current,
        "Enum declarations lowered to TypeScript's enum objects (numeric members map back to names).",
    ));
    current = enum_lowered;

    let parameter_property_lowered = lower_constructor_parameter_properties(&current);
    decisions.push(build_decision(
        "parameter_property_lowering",
        parameter_property_lowered != current,
        "Constructor parameter properties lowered into explicit assignments.",
    ));
    current = parameter_property_lowered;

    let abstract_class_lowered = lower_abstract_class_keywords(&current);
    decisions.push(build_decision(
        "abstract_class_lowering",
        abstract_class_lowered != current,
        "Abstract class declarations lowered to runtime-equivalent class declarations.",
    ));
    current = abstract_class_lowered;

    let implements_clauses_stripped = strip_implements_clauses(&current);
    decisions.push(build_decision(
        "implements_clause_normalization",
        implements_clauses_stripped != current,
        "Class implements clauses were stripped from runtime normalization output.",
    ));
    current = implements_clauses_stripped;

    let jsx_lowered = if jsx_preserve {
        current.clone()
    } else {
        lower_simple_jsx(&current)
    };
    decisions.push(build_decision(
        "jsx_lowering",
        jsx_lowered != current,
        "Simple JSX forms lowered to createElement calls.",
    ));
    current = jsx_lowered;

    let normalized_source = current;
    if input == TypeScriptInput::Snippet && normalized_source.trim().is_empty() {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "post_normalization_validation",
            "FE-TSNORM-0001",
        ));
        return Err(TsNormalizationError::EmptySource);
    }

    // Finish all position-changing rewrites before recording call identities.
    // Generic capability arguments contain only string literals, so leaving
    // them in place cannot make a type-only imported identifier a value use.
    let type_erased_imports_elided =
        elide_type_erased_value_imports(&normalized_newlines, &normalized_source);
    if type_erased_imports_elided != normalized_source
        && let Some(first_decision) = decisions
            .iter_mut()
            .find(|decision| decision.step == "type_only_import_elision")
    {
        first_decision.changed = true;
    }
    let normalized_source = type_erased_imports_elided;
    let (hostcall_stripped, typed_hostcall_annotations) =
        strip_hostcall_type_params(&normalized_source);
    let ordered_hostcall_capabilities: Vec<_> = typed_hostcall_annotations
        .iter()
        .map(|annotation| annotation.capability.clone())
        .collect();
    let capability_intents: Vec<_> = ordered_hostcall_capabilities
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|capability| CapabilityIntent {
            symbol: "hostcall".to_string(),
            capability,
        })
        .collect();
    decisions.push(build_decision(
        "capability_intent_extraction",
        !capability_intents.is_empty(),
        "Capability intents were extracted from typed hostcall forms.",
    ));

    // After extracting capability intents, strip the generic type params from
    // hostcall<"cap">(args) so the ES2020 parser sees a plain call expression.
    decisions.push(build_decision(
        "hostcall_type_param_stripping",
        hostcall_stripped != normalized_source,
        "Hostcall generic type parameters stripped for ES2020 parser compatibility.",
    ));
    let mut normalized_source = hostcall_stripped;
    if blank_file {
        // Keep the exact hashbang-prepared bytes, including CRLF. A verifier
        // can bind these without needing a TypeScript compiler.
        normalized_source = source.to_owned();
    } else if normalized_source.trim().is_empty()
        && input != TypeScriptInput::Snippet
        && !normalized_source.contains('\u{85}')
        && decisions.iter().any(|decision| {
            decision.changed
                && matches!(
                    decision.step.as_str(),
                    "type_only_import_elision"
                        | "type_space_declaration_elision"
                        | "type_annotation_stripping"
                )
        })
    {
        // An erased declaration has no runtime value. Preserve its statement
        // boundary and the line map, including a file of only type imports
        // where the elision pass left no padding to reuse.
        if let Some(offset) = normalized_source.find(' ') {
            normalized_source.replace_range(offset..offset + 1, ";");
        } else {
            normalized_source.push(';');
        }
        decisions.push(build_decision(
            "type_only_file",
            true,
            "Emitted an empty statement for the erased declarations.",
        ));
    }
    if !blank_file && normalized_source.trim().is_empty() {
        events.push(failure_event(
            trace_id,
            decision_id,
            policy_id,
            "ts_normalization",
            "post_normalization_validation",
            "FE-TSNORM-0001",
        ));
        return Err(TsNormalizationError::EmptySource);
    }

    let source_map = build_identity_source_map(&normalized_newlines, &normalized_source);

    let witness = TsNormalizationWitness {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        source_hash: sha256_hex(&normalized_newlines),
        normalized_hash: sha256_hex(&normalized_source),
        compiler_options_hash: sha256_hex(
            &serde_json::to_string(&config.compiler_options).map_err(|error| {
                TsNormalizationError::CompilerOptionsEncoding(error.to_string())
            })?,
        ),
        decisions,
        capability_intents: capability_intents.clone(),
    };

    events.push(success_event(
        trace_id,
        decision_id,
        policy_id,
        "ts_normalization",
        "normalize",
    ));

    Ok(TsNormalizationOutput {
        normalized_source,
        capability_intents,
        ordered_hostcall_capabilities,
        typed_hostcall_annotations,
        source_map,
        witness,
        events,
    })
}

pub fn ingest_typescript_to_pipeline_artifacts(
    source: &str,
    normalization_config: &TsNormalizationConfig,
    source_label: &str,
    parse_goal: ParseGoal,
    parser_options: &ParserOptions,
    provenance: TsIngestionProvenance<'_>,
) -> Result<TsIngestionArtifacts, TsIngestionError> {
    let trace_id = provenance.trace_id;
    let decision_id = provenance.decision_id;
    let policy_id = provenance.policy_id;

    let mut ingestion_events = Vec::<TsIngestionEvent>::new();

    let normalization_output = match normalize_typescript_to_es2020(
        source,
        normalization_config,
        trace_id,
        decision_id,
        policy_id,
    ) {
        Ok(output) => {
            ingestion_events.push(success_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                TsIngestionErrorCode::NormalizationFailed.stage(),
            ));
            output
        }
        Err(error) => {
            ingestion_events.push(failure_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                TsIngestionErrorCode::NormalizationFailed,
            ));
            return Err(TsIngestionError::new(
                TsIngestionErrorCode::NormalizationFailed,
                error.to_string(),
                ingestion_events,
            ));
        }
    };

    let parser = CanonicalEs2020Parser;
    let (parse_result, parse_event_ir) = parser.parse_with_event_ir(
        normalization_output.normalized_source.as_str(),
        parse_goal,
        parser_options,
    );

    let syntax_tree = match parse_result {
        Ok(tree) => {
            ingestion_events.push(success_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                TsIngestionErrorCode::ParseFailed.stage(),
            ));
            tree
        }
        Err(error) => {
            ingestion_events.push(failure_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                TsIngestionErrorCode::ParseFailed,
            ));
            return Err(TsIngestionError::new(
                TsIngestionErrorCode::ParseFailed,
                format!(
                    "{} (parse_error_code={})",
                    error.message,
                    error.code.as_str()
                ),
                ingestion_events,
            ));
        }
    };

    let ir0 = Ir0Module::from_syntax_tree_with_source(
        syntax_tree,
        source_label,
        &normalization_output.normalized_source,
    );
    let lowering_context = LoweringContext::new(trace_id, decision_id, policy_id)
        .with_typed_hostcall_annotations(normalization_output.typed_hostcall_annotations.clone());
    let lowering_output = match lower_ir0_to_ir3(&ir0, &lowering_context) {
        Ok(output) => {
            ingestion_events.push(success_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                TsIngestionErrorCode::LoweringFailed.stage(),
            ));
            output
        }
        Err(error) => {
            let error_code = if matches!(error, LoweringPipelineError::TypedHostcallContract { .. })
            {
                TsIngestionErrorCode::CapabilityContractFailed
            } else {
                TsIngestionErrorCode::LoweringFailed
            };
            ingestion_events.push(failure_ingestion_event(
                trace_id,
                decision_id,
                policy_id,
                error_code,
            ));
            return Err(TsIngestionError::new(
                error_code,
                error.to_string(),
                ingestion_events,
            ));
        }
    };

    if let Err(message) = validate_capability_contracts(&normalization_output, &lowering_output) {
        ingestion_events.push(failure_ingestion_event(
            trace_id,
            decision_id,
            policy_id,
            TsIngestionErrorCode::CapabilityContractFailed,
        ));
        return Err(TsIngestionError::new(
            TsIngestionErrorCode::CapabilityContractFailed,
            message,
            ingestion_events,
        ));
    }
    ingestion_events.push(success_ingestion_event(
        trace_id,
        decision_id,
        policy_id,
        TsIngestionErrorCode::CapabilityContractFailed.stage(),
    ));

    Ok(TsIngestionArtifacts {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        source_label: source_label.to_string(),
        parse_goal,
        normalization_output,
        parse_event_ir,
        ir0,
        lowering_output,
        ingestion_events,
    })
}

pub fn ingest_typescript_to_pipeline_artifacts_default(
    source: &str,
    normalization_config: &TsNormalizationConfig,
    source_label: &str,
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
) -> Result<TsIngestionArtifacts, TsIngestionError> {
    let parser_options = ParserOptions::default();
    ingest_typescript_to_pipeline_artifacts(
        source,
        normalization_config,
        source_label,
        ParseGoal::Script,
        &parser_options,
        TsIngestionProvenance::new(trace_id, decision_id, policy_id),
    )
}

fn normalize_newlines(source: &str) -> String {
    source.replace("\r\n", "\n").replace('\r', "\n")
}

pub(crate) fn source_label_has_typescript_extension(source_label: &str) -> bool {
    let lower = source_label.trim().to_ascii_lowercase();
    [".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
}

fn source_looks_typescript(source: &str) -> bool {
    // Comments never make a file TypeScript: a Test262 header reading
    // "... identified as constructors ..." used to classify plain JavaScript
    // as TS, and TS normalization then mangled a `? 'null' : typeof value`
    // ternary into a parse failure (bd-9vouw.28). Neither do string,
    // template or regex literals: marked's `"!:"` and path-to-regexp's
    // `/[{}()\[\]+?!:*\\]/g` read as definite-assignment assertions, and TS
    // normalization then rewrote their class constructors into invalid code.
    let stripped = crate::parser::strip_comments_to_whitespace(source);
    let code = crate::parser::blank_quoted_literals(&stripped);
    let code_with_template_exprs = crate::parser::blank_literal_text(&stripped);
    if source_contains_type_only_import_export_syntax(&code)
        || contains_as_const_assertion(&code_with_template_exprs)
        || contains_definite_assignment_assertion(&code)
        || contains_ts_constructor_parameter_property(&code)
    {
        return true;
    }

    code.lines().any(line_looks_like_typescript_construct)
}

/// ` as const` followed by a token boundary (not ` as constructors`).
fn contains_as_const_assertion(code: &str) -> bool {
    code.match_indices(" as const")
        .any(|(index, needle)| has_token_boundary_after(code, index + needle.len()))
}

/// TypeScript definite-assignment assertion (`let x!: T;` or class field `prop!: T;`),
/// requiring an identifier immediately before `!:` and rejecting ternary `? expr!: alt`.
fn contains_definite_assignment_assertion(code: &str) -> bool {
    for line in code.lines() {
        for (index, _) in line.match_indices("!:") {
            let before = &line[..index];
            let after = &line[index + 2..];
            let preceded_by_ident = before.chars().next_back().is_some_and(is_identifier_char);
            if !preceded_by_ident {
                continue;
            }
            // If an unmatched `?` precedes `ident!:` on the same line, `:` is the
            // separator of a conditional expression (`cond ? x!: y`), not `ident!: Type`
            // (unless `x!:` itself is a TS non-null assertion, which only occurs when
            // `?` is not `?.` or `??`). Wait: in plain JS `x!` is never valid syntax,
            // EXCEPT if `!` wasn't preceded by an identifier or was inside a regex.
            // Also require a type-like token after `!:`.
            let after_trimmed = after.trim_start();
            let followed_by_type = after_trimmed.chars().next().is_some_and(|ch| {
                is_identifier_char(ch) || matches!(ch, '[' | '{' | '(' | '\'' | '"' | '`')
            });
            if followed_by_type && !before.contains('?') {
                return true;
            }
        }
    }
    false
}

fn line_looks_like_typescript_construct(line: &str) -> bool {
    let trimmed = line.trim_start();
    if statement_uses_type_only_import_export_syntax(trimmed)
        || trimmed.starts_with("interface ")
        || trimmed.starts_with("export interface ")
        || trimmed.starts_with("enum ")
        || trimmed.starts_with("export enum ")
        || (trimmed.starts_with("namespace ") && namespace_keyword_starts_declaration(trimmed, 0))
        || trimmed.starts_with("export namespace ")
        || trimmed.starts_with("abstract class ")
        || trimmed.starts_with("export abstract class ")
        || trimmed.starts_with('@')
        || class_declaration_uses_implements_clause(trimmed)
    {
        return true;
    }
    if line_declares_type_alias(trimmed)
        || line_declares_ambient_typescript(trimmed)
        || line_starts_with_ts_member_modifier(trimmed)
    {
        return true;
    }

    looks_like_typed_variable_declaration(trimmed)
}

/// `declare const|let|var|function|async|class|abstract|enum|namespace|module|global|type|interface ...`
/// (with optional leading `export `). Plain JS calls (`declare(x)`) or
/// assignments (`declare = 1`) do not match.
fn line_declares_ambient_typescript(line: &str) -> bool {
    let rest = line.strip_prefix("export ").unwrap_or(line).trim_start();
    let Some(after_declare) = rest
        .strip_prefix("declare")
        .filter(|tail| tail.starts_with(|c: char| c.is_ascii_whitespace()))
    else {
        return false;
    };
    let after_declare = after_declare.trim_start();
    let kw_len = after_declare
        .find(|c: char| !is_identifier_char(c))
        .unwrap_or(after_declare.len());
    let kw = &after_declare[..kw_len];
    let after_kw = &after_declare[kw_len..];
    matches!(
        kw,
        "const"
            | "let"
            | "var"
            | "function"
            | "async"
            | "class"
            | "abstract"
            | "enum"
            | "namespace"
            | "module"
            | "global"
            | "type"
            | "interface"
    ) && after_kw.starts_with(|c: char| c.is_ascii_whitespace() || c == '{')
}

/// TypeScript class member / constructor parameter-property modifier line:
/// `public readonly name: string`, `private count: number`, `protected scale = 3`,
/// `readonly id: string`, etc. Rejects plain JS uses such as `public = 1`,
/// `public()`, `public: label`, `public instanceof Foo`, and `public in obj`.
fn line_starts_with_ts_member_modifier(line: &str) -> bool {
    let mut rest = line;
    let mut saw_ts_modifier = false;
    loop {
        let word_len = rest
            .find(|c: char| !is_identifier_char(c))
            .unwrap_or(rest.len());
        if word_len == 0 {
            return false;
        }
        let word = &rest[..word_len];
        let after_word = &rest[word_len..];
        let is_primary = matches!(word, "public" | "private" | "protected" | "readonly");
        let is_secondary = saw_ts_modifier && matches!(word, "override" | "static" | "abstract");
        if (is_primary || is_secondary) && after_word.starts_with([' ', '\t']) {
            saw_ts_modifier = true;
            rest = after_word.trim_start_matches([' ', '\t']);
            continue;
        }
        if !saw_ts_modifier {
            return false;
        }
        // Reject JS binary/contextual keywords (`public instanceof Foo`, `public in obj`,
        // `readonly of x`).
        if matches!(word, "in" | "instanceof" | "of" | "as" | "from") {
            return false;
        }
        let next = after_word.trim_start_matches([' ', '\t']);
        return next.is_empty()
            || next.starts_with(':')
            || next.starts_with('?')
            || next.starts_with('!')
            || next.starts_with('=')
            || next.starts_with(',')
            || next.starts_with(')')
            || next.starts_with(';')
            || next.starts_with('(');
    }
}

/// Detects single-line or multi-line TypeScript constructor parameter properties
/// (`constructor(public x: number)`, `constructor(private readonly id = 1)`).
fn contains_ts_constructor_parameter_property(code: &str) -> bool {
    for (idx, _) in code.match_indices("constructor") {
        if !has_token_boundary_before(code, idx) {
            continue;
        }
        let after = code[idx + "constructor".len()..].trim_start();
        let Some(mut params) = after.strip_prefix('(') else {
            continue;
        };
        let mut depth = 1usize;
        let mut end = None;
        for (offset, ch) in params.char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(close) = end else {
            continue;
        };
        params = &params[..close];
        // Split top-level comma-separated parameters (depth 0 across ()/{}/[]).
        let mut seg_start = 0usize;
        let mut paren = 0usize;
        let mut brace = 0usize;
        let mut bracket = 0usize;
        for (offset, ch) in params.char_indices() {
            match ch {
                '(' => paren += 1,
                ')' => paren = paren.saturating_sub(1),
                '{' => brace += 1,
                '}' => brace = brace.saturating_sub(1),
                '[' => bracket += 1,
                ']' => bracket = bracket.saturating_sub(1),
                ',' if paren == 0 && brace == 0 && bracket == 0 => {
                    if line_starts_with_ts_member_modifier(params[seg_start..offset].trim()) {
                        return true;
                    }
                    seg_start = offset + 1;
                }
                _ => {}
            }
        }
        if line_starts_with_ts_member_modifier(params[seg_start..].trim()) {
            return true;
        }
    }
    false
}

/// `type Name = ...` or `type Name<T> = ...`, not an assignment to a
/// variable named `type` (yargs-parser: `type = DefaultValuesForTypeKey.STRING;`).
fn line_declares_type_alias(line: &str) -> bool {
    let Some(rest) = line
        .strip_prefix("type")
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_whitespace()))
    else {
        return false;
    };
    let rest = rest.trim_start();
    let name_len = rest
        .find(|c: char| !is_identifier_char(c))
        .unwrap_or(rest.len());
    if name_len == 0 {
        return false;
    }
    let mut rest = rest[name_len..].trim_start();
    if rest.starts_with('<') {
        let mut depth = 0usize;
        let Some(close) = rest.char_indices().find_map(|(index, c)| {
            match c {
                '<' => depth += 1,
                '>' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(index);
                    }
                }
                _ => {}
            }
            None
        }) else {
            return false;
        };
        rest = rest[close + 1..].trim_start();
    }
    rest.starts_with('=') && !rest.starts_with("==")
}

fn looks_like_typed_variable_declaration(line: &str) -> bool {
    let rest = ["const ", "let ", "var "]
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix));
    let Some(rest) = rest else {
        return false;
    };

    let mut chars = rest.chars().peekable();
    let mut identifier = String::new();
    while let Some(ch) = chars.peek().copied() {
        if is_identifier_char(ch) {
            identifier.push(ch);
            chars.next();
        } else {
            break;
        }
    }
    if identifier.is_empty() {
        return false;
    }

    while chars.peek().is_some_and(|ch| ch.is_ascii_whitespace()) {
        chars.next();
    }
    if chars.next() != Some(':') {
        return false;
    }

    let remainder = chars.collect::<String>();
    let trimmed = remainder.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let Some(eq_index) = trimmed.find('=') else {
        return false;
    };
    let annotation = trimmed[..eq_index].trim();
    !annotation.is_empty()
        && annotation.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '_' | '$' | '<' | '>' | '[' | ']' | '|' | '&' | '?' | ',' | '.' | ' '
                )
        })
}

fn class_declaration_uses_implements_clause(statement: &str) -> bool {
    let Some(start) = next_code_token_index(statement, 0) else {
        return false;
    };

    let class_index = if starts_with_keyword(statement, start, "class") {
        start
    } else if starts_with_keyword(statement, start, "export") {
        let Some(after_export) = next_code_token_index(statement, start + "export".len()) else {
            return false;
        };
        let candidate = if starts_with_keyword(statement, after_export, "default") {
            let Some(after_default) =
                next_code_token_index(statement, after_export + "default".len())
            else {
                return false;
            };
            after_default
        } else {
            after_export
        };
        if starts_with_keyword(statement, candidate, "class") {
            candidate
        } else {
            return false;
        }
    } else {
        return false;
    };

    let Some(body_start) = find_top_level_char(statement, class_index, '{') else {
        return false;
    };
    let mut cursor = class_index + "class".len();
    let mut state = LexicalRewriteState::Code;
    while let Some((index, _)) = next_code_scan_char(statement, &mut cursor, &mut state) {
        if index >= body_start {
            break;
        }
        if starts_with_keyword(statement, index, "implements") {
            return true;
        }
    }

    false
}

fn build_decision(step: &str, changed: bool, detail: &str) -> NormalizationDecision {
    NormalizationDecision {
        step: step.to_string(),
        changed,
        detail: detail.to_string(),
    }
}

fn success_event(
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    component: &str,
    event: &str,
) -> NormalizationEvent {
    NormalizationEvent {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        component: component.to_string(),
        event: event.to_string(),
        outcome: "pass".to_string(),
        error_code: None,
    }
}

fn failure_event(
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    component: &str,
    event: &str,
    error_code: &str,
) -> NormalizationEvent {
    NormalizationEvent {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        component: component.to_string(),
        event: event.to_string(),
        outcome: "fail".to_string(),
        error_code: Some(error_code.to_string()),
    }
}

fn success_ingestion_event(
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    event: &str,
) -> TsIngestionEvent {
    TsIngestionEvent {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        component: TS_INGESTION_COMPONENT.to_string(),
        event: event.to_string(),
        outcome: "pass".to_string(),
        error_code: None,
    }
}

fn failure_ingestion_event(
    trace_id: &str,
    decision_id: &str,
    policy_id: &str,
    code: TsIngestionErrorCode,
) -> TsIngestionEvent {
    TsIngestionEvent {
        trace_id: trace_id.to_string(),
        decision_id: decision_id.to_string(),
        policy_id: policy_id.to_string(),
        component: TS_INGESTION_COMPONENT.to_string(),
        event: code.stage().to_string(),
        outcome: "fail".to_string(),
        error_code: Some(code.stable_code().to_string()),
    }
}

fn to_sha256_prefixed_hash(hash: crate::hash_tiers::ContentHash) -> String {
    format!("sha256:{}", hash.to_hex())
}

fn validate_capability_contracts(
    normalization_output: &TsNormalizationOutput,
    lowering_output: &LoweringPipelineOutput,
) -> Result<(), String> {
    // Only code counts: literal or comment text that spells the DSL is data.
    let has_annotation_marker =
        code_contains_typed_hostcall_marker(&normalization_output.normalized_source);
    if has_annotation_marker {
        return Err(
            "hostcall capability annotation marker remains after normalization".to_string(),
        );
    }
    for op in &lowering_output.ir2.ops {
        if !matches!(op.effect, EffectBoundary::HostcallEffect) {
            continue;
        }
        if op.required_capability.is_none() {
            return Err("hostcall effect missing required capability tag".to_string());
        }
    }
    // Exact source-site binding and missing-annotation rejection run before
    // IR1 is emitted, through LoweringContext::typed_hostcall_annotations.
    // A set of capability names cannot prove that association, and a generic
    // hostcall.invoke must never stand in for another declared capability.
    // Syntactic intents on shadowed guest functions may legitimately produce
    // no host effect at all; the real lexical environment decides that.
    Ok(())
}

fn elide_type_only_imports(source: &str) -> String {
    rewrite_outside_strings_and_comments(source, |source, index, output| {
        // Keyword first: is_statement_start scans back over whitespace, so
        // asking it at every position is quadratic in a long blank run.
        if (!starts_with_keyword(source, index, "import")
            && !starts_with_keyword(source, index, "export"))
            || !is_statement_start(source, index)
        {
            return None;
        }

        let statement_end = find_import_export_statement_end(source, index)?;
        let statement = &source[index..statement_end];
        let rewritten = rewrite_type_only_import_export_statement(statement)?;
        trim_trailing_inline_whitespace(output);
        output.push_str(&rewritten);
        Some(statement_end)
    })
}

fn find_import_export_statement_end(source: &str, start: usize) -> Option<usize> {
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut angle_depth = 0usize;
    let mut cursor = start;
    let mut state = LexicalRewriteState::Code;
    let mut saw_code = false;

    while let Some((index, ch)) = next_code_scan_char(source, &mut cursor, &mut state) {
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            ';' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && angle_depth == 0 =>
            {
                return Some(index + ch.len_utf8());
            }
            '\n' if paren_depth == 0
                && bracket_depth == 0
                && brace_depth == 0
                && angle_depth == 0
                && saw_code =>
            {
                return Some(index);
            }
            _ => {}
        }

        if !ch.is_ascii_whitespace() {
            saw_code = true;
        }
    }

    Some(source.len())
}

fn rewrite_type_only_import_export_statement(statement: &str) -> Option<String> {
    let start = statement.find(|ch: char| !ch.is_ascii_whitespace())?;
    let is_import = starts_with_keyword(statement, start, "import");
    if is_import {
        let after_import = next_code_token_index(statement, start + "import".len())?;
        if starts_with_keyword(statement, after_import, "type")
            && import_type_keyword_uses_type_only_syntax(statement, after_import)
        {
            return Some(String::new());
        }
    } else if starts_with_keyword(statement, start, "export") {
        let after_export = next_code_token_index(statement, start + "export".len())?;
        if starts_with_keyword(statement, after_export, "type") {
            let after_type = next_code_token_index(statement, after_export + "type".len())?;
            if statement[after_type..].starts_with('{') || statement[after_type..].starts_with('*')
            {
                return Some(String::new());
            }
        }
    } else {
        return None;
    }

    // Only an import or export clause lists specifiers: `export { ... }`,
    // `import { ... }`, `import Default, { ... }`. The first brace of any
    // other statement is a declaration's body or an object literal
    // (`export interface Q { type: string }`, `export const o = { type: 1 }`),
    // whose `type:` member was dropped as a type-only specifier
    // (bd-9vouw.433).
    let keyword_len = if is_import {
        "import".len()
    } else {
        "export".len()
    };
    let first = next_code_token_index(statement, start + keyword_len)?;
    let brace_start = if statement[first..].starts_with('{') {
        first
    } else if is_import
        && let Some(default_end) = skip_identifier(statement, first)
        && let Some(comma) = next_code_token_index(statement, default_end)
        && statement[comma..].starts_with(',')
    {
        next_code_token_index(statement, comma + 1)
            .filter(|brace| statement[*brace..].starts_with('{'))?
    } else {
        return None;
    };
    let brace_end = find_matching_delimiter(statement, brace_start, '{', '}')?;
    let (runtime_specifiers, removed_any) =
        filter_runtime_named_specifiers(&statement[brace_start + 1..brace_end]);
    if !removed_any {
        return None;
    }

    let prefix = &statement[..brace_start];
    let suffix = statement[brace_end + 1..].trim_start();
    if runtime_specifiers.is_empty() {
        let prefix_without_specifiers =
            prefix.trim_end_matches(|ch: char| ch.is_ascii_whitespace() || ch == ',');
        let normalized_prefix = prefix_without_specifiers.trim_end();
        if normalized_prefix == "import" || normalized_prefix == "export" {
            return Some(String::new());
        }
        return Some(if suffix.is_empty() {
            normalized_prefix.to_string()
        } else {
            format!("{normalized_prefix} {suffix}")
        });
    }

    let normalized_prefix = prefix.trim_end();
    let mut rewritten = String::new();
    rewritten.push_str(normalized_prefix);
    if !rewritten.ends_with(' ') {
        rewritten.push(' ');
    }
    rewritten.push('{');
    rewritten.push(' ');
    rewritten.push_str(&runtime_specifiers.join(", "));
    rewritten.push(' ');
    rewritten.push('}');
    if !suffix.is_empty() {
        rewritten.push(' ');
        rewritten.push_str(suffix);
    }

    Some(rewritten)
}

fn filter_runtime_named_specifiers(specifiers: &str) -> (Vec<String>, bool) {
    let mut runtime_specifiers = Vec::<String>::new();
    let mut removed_any = false;

    for specifier in specifiers.split(',') {
        let trimmed = specifier.trim();
        if trimmed.is_empty() {
            continue;
        }

        if is_type_only_named_specifier(trimmed) {
            removed_any = true;
            continue;
        }

        runtime_specifiers.push(trimmed.to_string());
    }

    (runtime_specifiers, removed_any)
}

fn elide_type_erased_value_imports(original_source: &str, normalized_source: &str) -> String {
    let original_refs = collect_non_import_binding_identifiers(original_source);
    let normalized_refs = collect_non_import_binding_identifiers(normalized_source);
    let erased_identifiers: BTreeSet<String> = original_refs
        .into_iter()
        .filter(|name| !normalized_refs.contains(name))
        .collect();
    if erased_identifiers.is_empty() {
        return normalized_source.to_string();
    }

    rewrite_outside_strings_and_comments(normalized_source, |source, index, output| {
        if !starts_with_keyword(source, index, "import") || !is_statement_start(source, index) {
            return None;
        }
        let statement_end = find_import_export_statement_end(source, index)?;
        let statement = &source[index..statement_end];
        let rewritten = rewrite_type_erased_value_import_statement(statement, &erased_identifiers)?;
        trim_trailing_inline_whitespace(output);
        output.push_str(&rewritten);
        Some(statement_end)
    })
}

fn collect_non_import_binding_identifiers(source: &str) -> BTreeSet<String> {
    let bytes = source.as_bytes();
    let mut identifiers = BTreeSet::<String>::new();
    let mut cursor = 0usize;
    let mut state = LexicalRewriteState::Code;
    let mut template_expr_brace_depths = Vec::<usize>::new();
    let mut prev_non_ws_char = None::<char>;

    while cursor < source.len() {
        match state {
            LexicalRewriteState::Code => {
                if bytes[cursor] == b'/' && cursor + 1 < source.len() {
                    match bytes[cursor + 1] {
                        b'/' => {
                            cursor += 2;
                            state = LexicalRewriteState::LineComment;
                            continue;
                        }
                        b'*' => {
                            cursor += 2;
                            state = LexicalRewriteState::BlockComment;
                            continue;
                        }
                        _ => {}
                    }
                }
                if starts_with_keyword(source, cursor, "import")
                    && is_statement_start(source, cursor)
                    && let Some(after_import) =
                        next_code_token_index(source, cursor + "import".len())
                    && !source[after_import..].starts_with('(')
                    && !source[after_import..].starts_with('.')
                {
                    cursor =
                        find_import_export_statement_end(source, cursor).unwrap_or(source.len());
                    prev_non_ws_char = Some(';');
                    continue;
                }
                if let Some(end) = skip_identifier(source, cursor) {
                    if prev_non_ws_char != Some('.') {
                        identifiers.insert(source[cursor..end].to_string());
                    }
                    prev_non_ws_char = source[cursor..end].chars().last();
                    cursor = end;
                    continue;
                }
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
                match ch {
                    '\'' => {
                        state = LexicalRewriteState::SingleQuote;
                        prev_non_ws_char = Some(ch);
                    }
                    '"' => {
                        state = LexicalRewriteState::DoubleQuote;
                        prev_non_ws_char = Some(ch);
                    }
                    '`' => {
                        state = LexicalRewriteState::TemplateLiteral;
                        prev_non_ws_char = Some(ch);
                    }
                    '{' => {
                        if let Some(depth) = template_expr_brace_depths.last_mut() {
                            *depth += 1;
                        }
                        prev_non_ws_char = Some(ch);
                    }
                    '}' => {
                        if let Some(depth) = template_expr_brace_depths.last_mut() {
                            if *depth == 0 {
                                template_expr_brace_depths.pop();
                                state = LexicalRewriteState::TemplateLiteral;
                            } else {
                                *depth -= 1;
                            }
                        }
                        prev_non_ws_char = Some(ch);
                    }
                    _ => {
                        if !ch.is_ascii_whitespace() {
                            prev_non_ws_char = Some(ch);
                        }
                    }
                }
            }
            LexicalRewriteState::SingleQuote => {
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
                if ch == '\\' && cursor < source.len() {
                    let escaped = source[cursor..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on a char boundary");
                    cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '\'' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::DoubleQuote => {
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
                if ch == '\\' && cursor < source.len() {
                    let escaped = source[cursor..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on a char boundary");
                    cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '"' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::TemplateLiteral => {
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
                if ch == '\\' && cursor < source.len() {
                    let escaped = source[cursor..]
                        .chars()
                        .next()
                        .expect("escaped template should remain on a char boundary");
                    cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '$' && source[cursor..].starts_with('{') {
                    cursor += 1;
                    template_expr_brace_depths.push(0);
                    state = LexicalRewriteState::Code;
                    prev_non_ws_char = Some('{');
                    continue;
                }
                if ch == '`' {
                    state = LexicalRewriteState::Code;
                    prev_non_ws_char = Some('`');
                }
            }
            LexicalRewriteState::LineComment => {
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
                if ch == '\n' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::BlockComment => {
                if bytes[cursor] == b'*' && cursor + 1 < source.len() && bytes[cursor + 1] == b'/' {
                    cursor += 2;
                    state = LexicalRewriteState::Code;
                    continue;
                }
                let ch = source[cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                cursor += ch.len_utf8();
            }
        }
    }

    identifiers
}

fn rewrite_type_erased_value_import_statement(
    statement: &str,
    erased_identifiers: &BTreeSet<String>,
) -> Option<String> {
    let start = statement.find(|ch: char| !ch.is_ascii_whitespace())?;
    if !starts_with_keyword(statement, start, "import") {
        return None;
    }
    let first = next_code_token_index(statement, start + "import".len())?;
    if statement[first..].starts_with('(')
        || statement[first..].starts_with('.')
        || statement[first..].starts_with('\'')
        || statement[first..].starts_with('"')
        || statement[first..].starts_with('`')
    {
        return None;
    }
    if starts_with_keyword(statement, first, "type")
        && import_type_keyword_uses_type_only_syntax(statement, first)
    {
        return None;
    }
    if statement[first..].starts_with('*') {
        let after_star = next_code_token_index(statement, first + 1)?;
        if !starts_with_keyword(statement, after_star, "as") {
            return None;
        }
        let ns_start = next_code_token_index(statement, after_star + "as".len())?;
        let ns_end = skip_identifier(statement, ns_start)?;
        let after_ns = next_code_token_index(statement, ns_end)?;
        if starts_with_keyword(statement, after_ns, "from")
            && erased_identifiers.contains(&statement[ns_start..ns_end])
        {
            return Some(String::new());
        }
        return None;
    }

    let (default_name, brace_start) = if statement[first..].starts_with('{') {
        (None, first)
    } else {
        let default_end = skip_identifier(statement, first)?;
        let name = &statement[first..default_end];
        let after_default = next_code_token_index(statement, default_end)?;
        if starts_with_keyword(statement, after_default, "from") {
            return erased_identifiers.contains(name).then(String::new);
        }
        if !statement[after_default..].starts_with(',') {
            return None;
        }
        let brace = next_code_token_index(statement, after_default + 1)
            .filter(|idx| statement[*idx..].starts_with('{'))?;
        (Some(name), brace)
    };

    let brace_end = find_matching_delimiter(statement, brace_start, '{', '}')?;
    let after_brace = next_code_token_index(statement, brace_end + 1)?;
    if !starts_with_keyword(statement, after_brace, "from") {
        return None;
    }

    let keep_default = default_name
        .map(|name| !erased_identifiers.contains(name))
        .unwrap_or(false);
    let removed_default = default_name.is_some() && !keep_default;
    let mut kept_specifiers = Vec::<String>::new();
    let mut removed_named = false;
    for specifier in statement[brace_start + 1..brace_end].split(',') {
        let trimmed = specifier.trim();
        if trimmed.is_empty() {
            continue;
        }
        let local_name = imported_named_specifier_local_binding(trimmed);
        if local_name.is_some_and(|name| erased_identifiers.contains(name)) {
            removed_named = true;
        } else {
            kept_specifiers.push(trimmed.to_string());
        }
    }
    if !removed_default && !removed_named {
        return None;
    }

    let suffix = statement[brace_end + 1..].trim_start();
    match (keep_default, kept_specifiers.is_empty()) {
        (false, true) => Some(String::new()),
        (true, true) => Some(format!(
            "import {} {suffix}",
            default_name.expect("guarded keep_default")
        )),
        (false, false) => Some(format!(
            "import {{ {} }} {suffix}",
            kept_specifiers.join(", ")
        )),
        (true, false) => Some(format!(
            "import {}, {{ {} }} {suffix}",
            default_name.expect("guarded keep_default"),
            kept_specifiers.join(", ")
        )),
    }
}

fn imported_named_specifier_local_binding(specifier: &str) -> Option<&str> {
    let first_end = skip_identifier(specifier, 0)?;
    let after_first = skip_ascii_whitespace(specifier, first_end);
    if after_first == specifier.len() {
        return Some(&specifier[..first_end]);
    }
    if starts_with_keyword(specifier, after_first, "as") {
        let local_start = skip_ascii_whitespace(specifier, after_first + "as".len());
        let local_end = skip_identifier(specifier, local_start)?;
        if specifier[local_end..].trim().is_empty() {
            return Some(&specifier[local_start..local_end]);
        }
    }
    None
}

fn strip_type_space_declarations(source: &str) -> String {
    frankenengine_core::ts_normalization::type_erasure::erase_type_space_declarations(source)
}

fn is_statement_start(source: &str, index: usize) -> bool {
    for ch in source[..index].chars().rev() {
        if ch == '\n' {
            return true;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        return matches!(ch, ';' | '{' | '}');
    }

    true
}

fn skip_identifier(source: &str, index: usize) -> Option<usize> {
    let mut chars = source[index..].char_indices();
    let (_, first) = chars.next()?;
    if !matches!(first, '_' | '$') && !first.is_ascii_alphabetic() {
        return None;
    }

    let mut end = index + first.len_utf8();
    for (offset, ch) in chars {
        if is_identifier_char(ch) {
            end = index + offset + ch.len_utf8();
        } else {
            break;
        }
    }

    Some(end)
}

fn next_code_scan_char(
    source: &str,
    cursor: &mut usize,
    state: &mut LexicalRewriteState,
) -> Option<(usize, char)> {
    let bytes = source.as_bytes();

    while *cursor < source.len() {
        match *state {
            LexicalRewriteState::Code => {
                if bytes[*cursor] == b'/' && *cursor + 1 < source.len() {
                    match bytes[*cursor + 1] {
                        b'/' => {
                            *cursor += 2;
                            *state = LexicalRewriteState::LineComment;
                            continue;
                        }
                        b'*' => {
                            *cursor += 2;
                            *state = LexicalRewriteState::BlockComment;
                            continue;
                        }
                        _ => {}
                    }
                }

                let index = *cursor;
                // A regular expression literal is one code token: a quote or
                // bracket inside it opens nothing (bd-9vouw.436).
                if bytes[index] == b'/'
                    && slash_starts_regex(&source[..index])
                    && let Some(end) = regex_literal_end(source, index)
                {
                    *cursor = end;
                    return Some((index, '/'));
                }
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();

                match ch {
                    '\'' => *state = LexicalRewriteState::SingleQuote,
                    '"' => *state = LexicalRewriteState::DoubleQuote,
                    '`' => *state = LexicalRewriteState::TemplateLiteral,
                    _ => return Some((index, ch)),
                }
            }
            LexicalRewriteState::SingleQuote => {
                let ch = source[*cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();
                if ch == '\\' && *cursor < source.len() {
                    let escaped = source[*cursor..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on a char boundary");
                    *cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '\'' {
                    *state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::DoubleQuote => {
                let ch = source[*cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();
                if ch == '\\' && *cursor < source.len() {
                    let escaped = source[*cursor..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on a char boundary");
                    *cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '"' {
                    *state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::TemplateLiteral => {
                let ch = source[*cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();
                if ch == '\\' && *cursor < source.len() {
                    let escaped = source[*cursor..]
                        .chars()
                        .next()
                        .expect("escaped template should remain on a char boundary");
                    *cursor += escaped.len_utf8();
                    continue;
                }
                if ch == '`' {
                    *state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::LineComment => {
                let ch = source[*cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();
                if ch == '\n' {
                    *state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::BlockComment => {
                if bytes[*cursor] == b'*'
                    && *cursor + 1 < source.len()
                    && bytes[*cursor + 1] == b'/'
                {
                    *cursor += 2;
                    *state = LexicalRewriteState::Code;
                    continue;
                }

                let ch = source[*cursor..]
                    .chars()
                    .next()
                    .expect("cursor should remain on a char boundary");
                *cursor += ch.len_utf8();
            }
        }
    }

    None
}

fn find_top_level_char(source: &str, start: usize, target: char) -> Option<usize> {
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut angle_depth = 0usize;
    let mut cursor = start;
    let mut state = LexicalRewriteState::Code;

    while let Some((index, ch)) = next_code_scan_char(source, &mut cursor, &mut state) {
        // Check target match BEFORE adjusting depth so that delimiter
        // characters like '(' can themselves be found at depth 0.
        if ch == target && paren_depth == 0 && bracket_depth == 0 && angle_depth == 0 {
            return Some(index);
        }
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            _ => {}
        }
    }

    None
}

fn find_matching_delimiter(source: &str, start: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut cursor = start;
    let mut state = LexicalRewriteState::Code;

    while let Some((index, ch)) = next_code_scan_char(source, &mut cursor, &mut state) {
        if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(index);
            }
        }
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexicalRewriteState {
    Code,
    SingleQuote,
    DoubleQuote,
    TemplateLiteral,
    LineComment,
    BlockComment,
}

fn rewrite_outside_strings_and_comments<F>(source: &str, mut rewrite: F) -> String
where
    F: FnMut(&str, usize, &mut String) -> Option<usize>,
{
    let bytes = source.as_bytes();
    let mut output = String::with_capacity(source.len());
    let mut index = 0usize;
    let mut state = LexicalRewriteState::Code;

    while index < source.len() {
        match state {
            LexicalRewriteState::Code => {
                if let Some(next_index) = rewrite(source, index, &mut output) {
                    index = next_index;
                    continue;
                }

                if bytes[index] == b'/' && index + 1 < source.len() {
                    match bytes[index + 1] {
                        b'/' => {
                            output.push_str("//");
                            index += 2;
                            state = LexicalRewriteState::LineComment;
                            continue;
                        }
                        b'*' => {
                            output.push_str("/*");
                            index += 2;
                            state = LexicalRewriteState::BlockComment;
                            continue;
                        }
                        _ => {}
                    }
                }

                // A regular expression literal is copied whole: a quote in
                // it (`/[<>:"|?*]/u`) opened a string that hid the rest of
                // the file from every rewrite (bd-9vouw.436).
                if bytes[index] == b'/'
                    && slash_starts_regex(&output)
                    && let Some(end) = regex_literal_end(source, index)
                {
                    output.push_str(&source[index..end]);
                    index = end;
                    continue;
                }
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
                state = match ch {
                    '\'' => LexicalRewriteState::SingleQuote,
                    '"' => LexicalRewriteState::DoubleQuote,
                    '`' => LexicalRewriteState::TemplateLiteral,
                    _ => LexicalRewriteState::Code,
                };
            }
            LexicalRewriteState::SingleQuote => {
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
                if ch == '\\' && index < source.len() {
                    let escaped = source[index..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on char boundary");
                    output.push(escaped);
                    index += escaped.len_utf8();
                    continue;
                }
                if ch == '\'' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::DoubleQuote => {
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
                if ch == '\\' && index < source.len() {
                    let escaped = source[index..]
                        .chars()
                        .next()
                        .expect("escaped string should remain on char boundary");
                    output.push(escaped);
                    index += escaped.len_utf8();
                    continue;
                }
                if ch == '"' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::TemplateLiteral => {
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
                if ch == '\\' && index < source.len() {
                    let escaped = source[index..]
                        .chars()
                        .next()
                        .expect("escaped template byte should remain on char boundary");
                    output.push(escaped);
                    index += escaped.len_utf8();
                    continue;
                }
                if ch == '`' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::LineComment => {
                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
                if ch == '\n' {
                    state = LexicalRewriteState::Code;
                }
            }
            LexicalRewriteState::BlockComment => {
                if bytes[index] == b'*' && index + 1 < source.len() && bytes[index + 1] == b'/' {
                    output.push_str("*/");
                    index += 2;
                    state = LexicalRewriteState::Code;
                    continue;
                }

                let ch = source[index..]
                    .chars()
                    .next()
                    .expect("scanner index should remain on char boundary");
                output.push(ch);
                index += ch.len_utf8();
            }
        }
    }

    output
}

fn is_identifier_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '$')
}

/// Whether a `/` after `preceding` (the code before it) starts a regular
/// expression literal rather than a division: what precedes it cannot end
/// an operand (the start, an operator or opening punctuation, or a keyword
/// such as `return`).
fn slash_starts_regex(preceding: &str) -> bool {
    let preceding = preceding.trim_end();
    let Some(last) = preceding.chars().next_back() else {
        return true;
    };
    if is_identifier_char(last) {
        let word_start = preceding
            .char_indices()
            .rev()
            .find(|(_, ch)| !is_identifier_char(*ch))
            .map_or(0, |(index, ch)| index + ch.len_utf8());
        return matches!(
            &preceding[word_start..],
            "return"
                | "typeof"
                | "case"
                | "do"
                | "else"
                | "in"
                | "instanceof"
                | "new"
                | "delete"
                | "void"
                | "throw"
                | "yield"
                | "await"
                | "of"
        );
    }
    !matches!(last, ')' | ']' | '"' | '\'' | '`' | '.') && !last.is_alphanumeric()
}

/// The end of the regular expression literal whose `/` is at `start`, or
/// `None` when a line ends first (then the `/` was not one).
fn regex_literal_end(source: &str, start: usize) -> Option<usize> {
    let mut in_class = false;
    let mut escaped = false;
    for (offset, ch) in source[start + 1..].char_indices() {
        match ch {
            '\n' | '\r' | '\u{2028}' | '\u{2029}' => return None,
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '[' => in_class = true,
            ']' => in_class = false,
            '/' if !in_class => return Some(start + 1 + offset + 1),
            _ => {}
        }
    }
    None
}

fn has_token_boundary_before(source: &str, index: usize) -> bool {
    source[..index]
        .chars()
        .next_back()
        .is_none_or(|ch| !is_identifier_char(ch))
}

fn has_token_boundary_after(source: &str, index: usize) -> bool {
    source[index..]
        .chars()
        .next()
        .is_none_or(|ch| !is_identifier_char(ch))
}

fn starts_with_keyword(source: &str, index: usize, keyword: &str) -> bool {
    source[index..].starts_with(keyword)
        && has_token_boundary_before(source, index)
        && has_token_boundary_after(source, index + keyword.len())
}

fn skip_ascii_whitespace(source: &str, mut index: usize) -> usize {
    while index < source.len() {
        let ch = source[index..]
            .chars()
            .next()
            .expect("scanner index should remain on char boundary");
        if !ch.is_ascii_whitespace() {
            break;
        }
        index += ch.len_utf8();
    }

    index
}

fn skip_inline_whitespace(source: &str, mut index: usize) -> usize {
    let bytes = source.as_bytes();
    while index < bytes.len() && matches!(bytes[index], b' ' | b'\t') {
        index += 1;
    }
    index
}

fn next_code_token_index(source: &str, start: usize) -> Option<usize> {
    let mut cursor = start;
    let mut state = LexicalRewriteState::Code;
    while let Some((index, ch)) = next_code_scan_char(source, &mut cursor, &mut state) {
        if !ch.is_ascii_whitespace() {
            return Some(index);
        }
    }

    None
}

fn import_type_keyword_uses_type_only_syntax(statement: &str, type_index: usize) -> bool {
    let Some(next_index) = next_code_token_index(statement, type_index + "type".len()) else {
        return false;
    };

    let Some(next_char) = statement[next_index..].chars().next() else {
        return false;
    };
    !(next_char == ',' || starts_with_keyword(statement, next_index, "from"))
}

fn statement_uses_type_only_import_export_syntax(statement: &str) -> bool {
    let Some(start) = next_code_token_index(statement, 0) else {
        return false;
    };

    if starts_with_keyword(statement, start, "import") {
        let Some(after_import) = next_code_token_index(statement, start + "import".len()) else {
            return false;
        };
        if starts_with_keyword(statement, after_import, "type") {
            return import_type_keyword_uses_type_only_syntax(statement, after_import);
        }
    } else if starts_with_keyword(statement, start, "export") {
        let Some(after_export) = next_code_token_index(statement, start + "export".len()) else {
            return false;
        };
        if starts_with_keyword(statement, after_export, "type") {
            return next_code_token_index(statement, after_export + "type".len())
                .is_some_and(|index| !starts_with_keyword(statement, index, "from"));
        }
    } else {
        return false;
    };

    let Some(brace_start) = find_top_level_char(statement, start, '{') else {
        return false;
    };
    // `import data from './d.json' with { type: 'json' }`: a brace after
    // `with` (or the older `assert`) holds import attributes, not named
    // specifiers, and `type: 'json'` is no TypeScript `type` modifier
    // (bd-9vouw.387).
    let before_brace = statement[..brace_start].trim_end();
    if ["with", "assert"].iter().any(|keyword| {
        before_brace
            .strip_suffix(keyword)
            .is_some_and(|head| !head.ends_with(is_identifier_char))
    }) {
        return false;
    }
    let Some(brace_end) = find_matching_delimiter(statement, brace_start, '{', '}') else {
        return false;
    };

    statement[brace_start + 1..brace_end]
        .split(',')
        .map(str::trim)
        .any(is_type_only_named_specifier)
}

fn source_contains_type_only_import_export_syntax(source: &str) -> bool {
    let mut cursor = 0usize;
    let mut state = LexicalRewriteState::Code;
    while let Some((index, _)) = next_code_scan_char(source, &mut cursor, &mut state) {
        // Keyword first: is_statement_start scans back over whitespace, and
        // a blanked string literal is one long run of it.
        if (!starts_with_keyword(source, index, "import")
            && !starts_with_keyword(source, index, "export"))
            || !is_statement_start(source, index)
        {
            continue;
        }

        let Some(statement_end) = find_import_export_statement_end(source, index) else {
            return false;
        };
        if statement_uses_type_only_import_export_syntax(&source[index..statement_end]) {
            return true;
        }
        cursor = statement_end;
    }

    false
}

fn is_type_only_named_specifier(specifier: &str) -> bool {
    let Some(start) = next_code_token_index(specifier, 0) else {
        return false;
    };
    if !starts_with_keyword(specifier, start, "type") {
        return false;
    }

    next_code_token_index(specifier, start + "type".len())
        .is_some_and(|index| !starts_with_keyword(specifier, index, "as"))
}

fn trim_trailing_inline_whitespace(output: &mut String) {
    while matches!(output.chars().next_back(), Some(' ' | '\t')) {
        let _ = output.pop();
    }
}

fn lower_simple_namespaces(source: &str) -> Result<String, TsNormalizationError> {
    frankenengine_core::ts_normalization::namespaces::lower(source, strip_type_annotations)
        .map_err(|feature| TsNormalizationError::UnsupportedSyntax { feature })
}

/// Whether the `namespace` at `start` begins a TypeScript namespace
/// declaration: a name on the same line, then `{` or `.` (`namespace Demo {`,
/// `namespace A.B {`). Anything else is an ordinary identifier, which plain
/// JavaScript assigns (`namespace = parse(namespace);` in the uuid package's
/// v35), so such a file is neither taken for TypeScript nor refused by
/// namespace lowering.
fn namespace_keyword_starts_declaration(source: &str, start: usize) -> bool {
    let after_keyword = start + "namespace".len();
    let rest = &source[after_keyword..];
    let name_start = after_keyword + (rest.len() - rest.trim_start_matches([' ', '\t']).len());
    if name_start == after_keyword {
        return false;
    }
    // `namespace {` on one line is a declaration missing its name (an
    // identifier cannot be followed by a block there); lowering refuses it.
    if source[name_start..].starts_with('{') {
        return true;
    }
    let Some(name_end) = skip_identifier(source, name_start) else {
        return false;
    };
    if matches!(&source[name_start..name_end], "in" | "instanceof") {
        return false;
    }
    next_code_token_index(source, name_end)
        .is_none_or(|index| source[index..].starts_with(['{', '.']))
}

fn lower_simple_class_decorators(source: &str) -> Result<String, TsNormalizationError> {
    frankenengine_core::ts_normalization::decorators::lower(source)
        .map_err(|feature| TsNormalizationError::UnsupportedSyntax { feature })
}

fn lower_simple_enums(source: &str) -> Result<String, TsNormalizationError> {
    frankenengine_core::ts_normalization::enums::lower(source)
        .map_err(|feature| TsNormalizationError::UnsupportedSyntax { feature })
}

/// Use the same token-aware parameter-property lowering in both ingestion paths.
fn lower_constructor_parameter_properties(source: &str) -> String {
    frankenengine_core::ts_normalization::parameter_properties::lower(source)
}

fn normalize_definite_assignment_assertions(source: &str) -> String {
    rewrite_outside_strings_and_comments(source, |source, index, output| {
        if source[index..].starts_with("!:") {
            output.push(':');
            return Some(index + 2);
        }
        None
    })
}

fn preceded_by_member_dot(source: &str, index: usize) -> bool {
    let before = source[..index].trim_end();
    let Some(before_dot) = before.strip_suffix('.') else {
        return false;
    };
    // Distinguish a numeric literal like `1. as const` / `1_000. as const` from
    // property access like `obj.as`, `obj1.as`, `_1.as`, `1.0.as`, `1..as`,
    // `1e5.as`, `obj?.as`, or `arr[0].as`.
    let trimmed = before_dot.trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '_');
    let suffix = &before_dot[trimmed.len()..];
    if suffix.starts_with(|ch: char| ch.is_ascii_digit()) {
        let prev = trimmed.chars().next_back();
        // Digits preceded by an identifier char (`obj1.`, `1e5.`, `0x10.`) or a
        // decimal point (`1.0.`) cannot start a trailing-dot integer literal.
        return prev.is_some_and(|ch| is_identifier_char(ch) || ch == '.');
    }
    true
}

/// Returns `true` when `as` at `index` cannot be a postfix `as const` assertion
/// because it is at the start of input or immediately preceded by a line
/// terminator (TS `[no LineTerminator here] as`), `;`, or `{`. Unlike
/// [`is_statement_start`], a preceding `}` on the same line can close an object
/// literal (`{} as const`, `{ a: 1 } as const`) or function/class expression, so
/// it is permitted here while `{ ... } as\nconst x = 2` remains protected by
/// the newline+binding lookahead below.
fn cannot_precede_const_assertion(source: &str, index: usize) -> bool {
    for ch in source[..index].chars().rev() {
        if matches!(ch, '\n' | '\r') {
            return true;
        }
        if ch.is_ascii_whitespace() {
            continue;
        }
        return matches!(ch, ';' | '{');
    }

    true
}

fn strip_const_assertions(source: &str) -> String {
    rewrite_outside_strings_and_comments(source, |source, index, output| {
        if !starts_with_keyword(source, index, "as")
            || cannot_precede_const_assertion(source, index)
            || preceded_by_member_dot(source, index)
        {
            return None;
        }

        let whitespace_start = index + "as".len();
        let const_start = skip_ascii_whitespace(source, whitespace_start);
        if const_start == whitespace_start || !starts_with_keyword(source, const_start, "const") {
            return None;
        }

        let const_end = const_start + "const".len();
        if source[whitespace_start..const_start].contains(['\n', '\r'])
            && let Some(after_const) = next_code_token_index(source, const_end)
            && after_const > const_end
        {
            let next_starts_binding = source[after_const..]
                .chars()
                .next()
                .is_some_and(|ch| matches!(ch, '_' | '$' | '{' | '[') || ch.is_ascii_alphabetic());
            let is_postfix_op = starts_with_keyword(source, after_const, "satisfies")
                || starts_with_keyword(source, after_const, "as")
                || starts_with_keyword(source, after_const, "in")
                || starts_with_keyword(source, after_const, "instanceof");
            let is_next_stmt_kw = source[const_end..after_const].contains(['\n', '\r'])
                && [
                    "const",
                    "let",
                    "var",
                    "function",
                    "class",
                    "return",
                    "if",
                    "for",
                    "while",
                    "export",
                    "import",
                    "type",
                    "interface",
                ]
                .iter()
                .any(|kw| starts_with_keyword(source, after_const, kw));
            if next_starts_binding && !is_postfix_op && !is_next_stmt_kw {
                return None;
            }
        }

        trim_trailing_inline_whitespace(output);
        Some(const_end)
    })
}

fn lower_abstract_class_keywords(source: &str) -> String {
    rewrite_outside_strings_and_comments(source, |source, index, _output| {
        if !starts_with_keyword(source, index, "abstract") {
            return None;
        }

        let class_start = skip_inline_whitespace(source, index + "abstract".len());
        if class_start == index + "abstract".len()
            || !starts_with_keyword(source, class_start, "class")
        {
            return None;
        }

        Some(class_start)
    })
}

fn strip_implements_clauses(source: &str) -> String {
    rewrite_outside_strings_and_comments(source, |source, index, output| {
        if !starts_with_keyword(source, index, "implements")
            || !class_header_precedes_implements(source, index)
        {
            return None;
        }

        let mut cursor = index + "implements".len();
        let mut state = LexicalRewriteState::Code;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut angle_depth = 0usize;
        let mut prev_code_ch: Option<char> = None;

        while let Some((char_index, ch)) = next_code_scan_char(source, &mut cursor, &mut state) {
            match ch {
                '(' => paren_depth += 1,
                ')' => paren_depth = paren_depth.saturating_sub(1),
                '[' => bracket_depth += 1,
                ']' => bracket_depth = bracket_depth.saturating_sub(1),
                '<' => angle_depth += 1,
                '>' if prev_code_ch != Some('=') => angle_depth = angle_depth.saturating_sub(1),
                '{' if paren_depth == 0 && bracket_depth == 0 && angle_depth == 0 => {
                    trim_trailing_inline_whitespace(output);
                    if output
                        .chars()
                        .next_back()
                        .is_some_and(|last| !last.is_ascii_whitespace() && last != '{')
                    {
                        output.push(' ');
                    }
                    return Some(char_index);
                }
                _ => {}
            }
            if !ch.is_ascii_whitespace() {
                prev_code_ch = Some(ch);
            }
        }

        None
    })
}

fn class_header_precedes_implements(source: &str, index: usize) -> bool {
    let prefix = &source[..index];
    let mut cursor = 0usize;
    let mut state = LexicalRewriteState::Code;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut angle_depth = 0usize;
    let mut in_class_header = false;
    let mut prev_code_ch: Option<char> = None;

    while let Some((pos, ch)) = next_code_scan_char(prefix, &mut cursor, &mut state) {
        match ch {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '<' if in_class_header && paren_depth == 0 && bracket_depth == 0 => angle_depth += 1,
            '>' if in_class_header
                && paren_depth == 0
                && bracket_depth == 0
                && prev_code_ch != Some('=') =>
            {
                angle_depth = angle_depth.saturating_sub(1);
            }
            ';' | '{' | '}' | ',' if paren_depth == 0 && bracket_depth == 0 && angle_depth == 0 => {
                in_class_header = false;
                angle_depth = 0;
            }
            'c' if paren_depth == 0
                && bracket_depth == 0
                && angle_depth == 0
                && prev_code_ch != Some('.')
                && starts_with_keyword(prefix, pos, "class") =>
            {
                let after_class = pos + "class".len();
                let is_non_header_class =
                    next_code_token_index(prefix, after_class).is_some_and(|next_idx| {
                        prefix[next_idx..].starts_with([':', ',', '}', ')', ']', ';'])
                    });
                if !is_non_header_class {
                    in_class_header = true;
                    angle_depth = 0;
                }
            }
            _ => {}
        }
        if !ch.is_ascii_whitespace() {
            prev_code_ch = Some(ch);
        }
    }
    in_class_header
}

fn strip_type_annotations(source: &str) -> String {
    type_erasure::erase(source)
}

fn lower_simple_jsx(source: &str) -> String {
    let mut out = Vec::<String>::new();

    for line in source.lines() {
        let trimmed = line.trim();

        if trimmed.starts_with('<') && trimmed.ends_with("/>") {
            let tag = trimmed
                .trim_start_matches('<')
                .trim_end_matches("/>")
                .trim();
            if !tag.is_empty() {
                out.push(format!("createElement(\"{tag}\", null);"));
                continue;
            }
        }

        if trimmed.starts_with('<') && trimmed.contains('>') && trimmed.contains("</") {
            let Some(open_end) = trimmed.find('>') else {
                out.push(line.to_string());
                continue;
            };
            let open_tag = trimmed[1..open_end].trim();
            let close_tag = format!("</{open_tag}>");
            if trimmed.ends_with(&close_tag) {
                let inner = trimmed[open_end + 1..trimmed.len() - close_tag.len()].trim();
                out.push(format!("createElement(\"{open_tag}\", null, {inner});"));
                continue;
            }
        }

        out.push(line.to_string());
    }

    out.join("\n")
}

/// Strips `hostcall<"cap">` → `hostcall` so the ES2020 parser sees a plain
/// function call instead of comparison expressions around angle brackets.
/// Only typed-hostcall forms in code position are rewritten; string, template
/// and regex literal contents and comments are copied unchanged
/// (franken_engine#1).
fn strip_hostcall_type_params(source: &str) -> (String, Vec<TypedHostcallAnnotation>) {
    let Some(code) = typed_hostcall_code_view(source) else {
        return (source.to_string(), Vec::new());
    };
    let sites = typed_hostcall_sites(source, &code);
    let mut output = String::with_capacity(source.len());
    let mut copied = 0usize;
    let mut removed = 0usize;
    let mut erased_ranges = Vec::with_capacity(sites.len());
    for site in &sites {
        output.push_str(&source[copied..site.params_start]);
        copied = site.end;
        removed += site.end - site.params_start;
        erased_ranges.push((site.end, removed));
    }
    output.push_str(&source[copied..]);
    let remap = |offset: usize| -> u64 {
        let erased = erased_ranges.partition_point(|(end, _)| *end <= offset);
        let removed = erased
            .checked_sub(1)
            .map_or(0, |index| erased_ranges[index].1);
        (offset - removed) as u64
    };
    let annotations = sites
        .into_iter()
        .filter(|site| site.direct)
        .map(|site| TypedHostcallAnnotation {
            start_offset: remap(site.call_start),
            // Include erasures in nested argument calls, not only this site's
            // own type parameters and text preceding its callee.
            end_offset: remap(site.call_end),
            capability: site.capability,
        })
        .collect::<Vec<_>>();
    (output, annotations)
}

fn build_identity_source_map(original: &str, normalized: &str) -> Vec<SourceMapEntry> {
    let original_count = original.lines().count().max(1);
    normalized
        .lines()
        .enumerate()
        .map(|(idx, _)| SourceMapEntry {
            normalized_line: idx + 1,
            original_line: (idx + 1).min(original_count),
        })
        .collect()
}

fn sha256_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!("sha256:{}", hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_type_only_imports() {
        let source = r#"
import type { Foo } from "./types";
import { bar } from "./bar";
const value: number = 1;
"#;

        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should pass");

        assert!(!output.normalized_source.contains("import type"));
        assert!(output.normalized_source.contains("import { bar }"));
    }

    #[test]
    fn lowers_simple_enum() {
        let source = "enum Status { Ready, Busy = 3 }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should pass");

        // TypeScript's enum object (bd-9vouw.413): a var initialized by an
        // IIFE, members counting from the previous numeric value.
        assert!(
            output
                .normalized_source
                .contains("var Status; (function (__enum) {")
        );
        assert!(
            output
                .normalized_source
                .contains("const __value = (0); __enum[\"Ready\"] = __value;")
        );
        assert!(
            output
                .normalized_source
                .contains("const __value = (3); __enum[\"Busy\"] = __value;")
        );
        assert!(!output.normalized_source.contains("Object.freeze"));
    }

    #[test]
    fn lowers_parameter_properties() {
        let source = "constructor(private service: Service, public count: number) { doWork(); }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should pass");

        assert!(output.normalized_source.contains("this.service = service;"));
        assert!(output.normalized_source.contains("this.count = count;"));
    }

    #[test]
    fn strips_interface_declarations() {
        let source = "interface Shape { area(): number; }\nconst shape = {};";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("interface declaration should be removed");

        assert!(!output.normalized_source.contains("interface Shape"));
        assert!(output.normalized_source.contains("const shape = {};"));
    }

    #[test]
    fn strips_export_type_alias_declarations() {
        let source = "export type UserId = string;\nconst userId = \"u1\";";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("type alias declaration should be removed");

        assert!(!output.normalized_source.contains("export type"));
        assert!(!output.normalized_source.contains("type UserId"));
        assert!(output.normalized_source.contains("const userId = \"u1\";"));
    }

    #[test]
    fn strips_type_aliases_with_comments_and_template_literals() {
        let source = r#"type Route = /* comment; */ `/api;${string}`;
const route = "/api/x";"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("type alias with comment/template literal should be removed");

        assert!(!output.normalized_source.contains("type Route"));
        assert!(
            output
                .normalized_source
                .contains("const route = \"/api/x\";")
        );
    }

    #[test]
    fn strips_interface_declarations_with_comment_delimiters() {
        let source = "interface Shape { /* { nested } ; */ area(): number; }\nconst shape = {};";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("interface declaration with comments should be removed");

        assert!(!output.normalized_source.contains("interface Shape"));
        assert!(output.normalized_source.contains("const shape = {};"));
    }

    #[test]
    fn lowers_simple_jsx_to_create_element() {
        let source = "<Widget />";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should pass");

        assert_eq!(output.normalized_source, "createElement(\"Widget\", null);");
    }

    #[test]
    fn captures_capability_intents() {
        let source = r#"const read = hostcall<"fs.read">();"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should pass");

        assert_eq!(output.capability_intents.len(), 1);
        assert_eq!(output.capability_intents[0].capability, "fs.read");
    }

    #[test]
    fn namespace_hostcall_annotations_survive_until_capability_contract_lowering() {
        use crate::ifc_artifacts::Label;

        let source = r#"namespace Sampling {
  export function sample(payload: string) {
    const contents = hostcall<"builtin:JsonParse">(payload,);
    const time = hostcall<"timer.set">();
    return { contents, time };
  }
}"#;
        let artifacts = ingest_typescript_to_pipeline_artifacts(
            source,
            &TsNormalizationConfig::default(),
            "namespace_hostcalls.ts",
            ParseGoal::Module,
            &ParserOptions::default(),
            TsIngestionProvenance::new("trace", "decision", "policy"),
        )
        .expect("namespace hostcalls must normalize, parse, and retain their lowered contracts");
        let output = artifacts.normalization_output;
        assert_eq!(
            output.capability_intents,
            vec![
                CapabilityIntent {
                    symbol: "hostcall".to_string(),
                    capability: "builtin:JsonParse".to_string(),
                },
                CapabilityIntent {
                    symbol: "hostcall".to_string(),
                    capability: "timer.set".to_string(),
                },
            ]
        );
        assert_eq!(
            output.ordered_hostcall_capabilities,
            ["builtin:JsonParse", "timer.set"]
        );
        assert!(!output.normalized_source.contains("hostcall<"));
        assert!(output.normalized_source.contains("hostcall(payload,)"));
        assert!(output.normalized_source.contains("hostcall()"));

        // The result of an unregistered capability tag counts as TopSecret. A
        // flow of it that the analysis cannot decide is recorded and left to
        // the run (bd-pfen7), where the call of the unknown operation is itself
        // refused.
        let unregistered = source.replace("\"timer.set\"", "\"clock.now\"");
        let artifacts = ingest_typescript_to_pipeline_artifacts(
            &unregistered,
            &TsNormalizationConfig::default(),
            "namespace_hostcalls_unknown.ts",
            ParseGoal::Module,
            &ParserOptions::default(),
            TsIngestionProvenance::new("trace", "decision", "policy"),
        )
        .expect("a function that is never called refuses nothing");
        let deferred = &artifacts
            .lowering_output
            .ir2_flow_proof_artifact
            .deferred_flows;
        assert!(
            deferred.iter().any(|flow| {
                (&flow.source_label, &flow.sink_clearance) == (&Label::TopSecret, &Label::Internal)
            }),
            "{deferred:?}"
        );
    }

    #[test]
    fn lowers_simple_namespace_declaration() {
        let source = "namespace Demo { export const value = 1; }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("namespace normalization should pass");

        assert!(output.normalized_source.contains("var Demo;"));
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.value = 1;")
        );
    }

    #[test]
    fn a_variable_named_namespace_is_javascript() {
        // The uuid package's v35: `namespace` is a parameter it reassigns.
        let source = "function generate(value, namespace) {\n  namespace = parse(namespace);\n  return namespace;\n}";
        assert_eq!(
            classify_source_language(Some("uuid.js"), source),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "namespace Demo {\n  export const a = 1;\n}"),
            SourceLanguage::TypeScript
        );
        // In a TypeScript file the same assignment stays code; a real
        // declaration next to it still lowers.
        let output = normalize_typescript_to_es2020(
            "namespace Demo { export const value = 1; }\nvar namespace = 'a';\nnamespace = namespace + '!';\nnamespace\n.length;",
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("an identifier named namespace is not a declaration");
        assert!(output.normalized_source.contains("var Demo;"));
        assert!(
            output
                .normalized_source
                .contains("namespace = namespace + '!';")
        );
    }

    #[test]
    fn lowers_namespace_export_function_declarations() {
        let source = "namespace Demo { export function run() { return 1; } }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("namespace export function should lower");

        assert!(
            output
                .normalized_source
                .contains("function run() { return 1; }")
        );
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.run = run;")
        );
    }

    #[test]
    fn lowers_multiline_namespace_export_function_declarations() {
        let source = r#"
namespace Demo {
  export function run() { return 1; } // preserve separation before the next export
  export const version = 1;
}
"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("multiline namespace export function should lower");

        assert!(
            output
                .normalized_source
                .contains("function run() { return 1; }")
        );
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.run = run;")
        );
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.version = 1;")
        );
    }

    #[test]
    fn parses_namespace_exports_with_comment_after_function() {
        let source = r#"
namespace Demo {
    export function run() { return 1; } // preserve separation before the next export
    export const version = 1;
}
"#;
        let output = lower_simple_namespaces(source).expect("namespace exports should parse");
        let function = output
            .find("function run() { return 1; }")
            .expect("function body is retained");
        let binding = output
            .find("__franken_namespace_0.run = run;")
            .expect("function is exported after its declaration");
        let version = output
            .find("__franken_namespace_0.version = 1;")
            .expect("following variable is exported");
        assert!(function < binding && binding < version);
        assert!(output.contains("// preserve separation before the next export"));
    }

    #[test]
    fn lowers_namespace_export_function_with_return_type() {
        let source = "namespace Demo { export function make(): number { return 42; } }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("namespace export function with return type should lower");

        assert!(output.normalized_source.contains("function make()"));
        assert!(output.normalized_source.contains("return 42;"));
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.make = make;")
        );
    }

    #[test]
    fn lowers_namespace_export_function_with_object_shaped_return_type() {
        let source =
            "namespace Demo { export function make(): { value: number } { return { value: 1 }; } }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("object return annotations should erase without changing runtime properties");
        let compact: String = output
            .normalized_source
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert!(compact.contains("functionmake(){return{value:1};}"));
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.make = make;")
        );
    }

    #[test]
    fn lowers_namespace_export_class_forms() {
        let source = "namespace Demo { export class Worker {} }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("namespace class exports should lower");

        assert!(output.normalized_source.contains("class Worker {}"));
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.Worker = Worker;")
        );
    }

    #[test]
    fn returns_error_for_empty_source() {
        let error = normalize_typescript_to_es2020(
            "  \n  ",
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect_err("empty source should fail");

        assert_eq!(error, TsNormalizationError::EmptySource);
    }

    #[test]
    fn typescript_files_preserve_exact_empty_source_after_hashbang_preparation() {
        for file in ["main.ts", "main.mts", "main.cts"] {
            for (raw, expected) in [
                ("", ""),
                (" \t\r\n\u{2028}", " \t\r\n\u{2028}"),
                ("#!ts\r\n ", "    \r\n "),
                ("\u{feff}#!t", "      "),
            ] {
                let prepared =
                    prepare_source_entry_for_public_entrypoints(raw, file, "t", "d", "p").unwrap();
                assert_eq!(prepared.prepared_source, expected);
                let info = &prepared.source_ingestion;
                assert_eq!(info.source_language, SourceLanguage::TypeScript);
                assert_eq!(info.original_source_hash, sha256_hex(raw));
                assert_eq!(info.normalized_source_hash, sha256_hex(expected));
                let output = prepared.normalization_output.unwrap();
                assert!(output.capability_intents.is_empty());
                assert!(output.typed_hostcall_annotations.is_empty());
                assert_eq!(output.witness.normalized_hash, info.normalized_source_hash);
            }
            assert_eq!(
                prepare_source_entry_for_public_entrypoints("\u{85}", file, "t", "d", "p"),
                Err(TsNormalizationError::EmptySource)
            );
        }
        for name in ["types.d.ts", "types.d.mts", "types.d.cts"] {
            assert_eq!(
                prepare_source_entry_for_public_entrypoints("", name, "t", "d", "p"),
                Err(TsNormalizationError::EmptySource)
            );
        }
    }

    #[test]
    fn typescript_files_retain_erasures_without_inventing_runtime_dependencies() {
        for source in [
            "type T = { value: number };",
            "interface Result { ok: boolean }",
            "declare const value: number;",
            "import type { Foo } from './absent';",
            "import type { Foo } from './absent';\ninterface T { foo: Foo }",
        ] {
            let prepared =
                prepare_source_entry_for_public_entrypoints(source, "types.ts", "t", "d", "p")
                    .unwrap();
            let output = prepared.normalization_output.unwrap();
            assert_eq!(prepared.prepared_source.trim(), ";", "{source}");
            assert_eq!(output.normalized_source, prepared.prepared_source);
            assert_eq!(
                output.witness.normalized_hash,
                sha256_hex(&prepared.prepared_source)
            );
            assert!(
                output
                    .witness
                    .decisions
                    .iter()
                    .any(|d| d.changed && d.step == "type_only_file")
            );
            assert!(output.capability_intents.is_empty());
        }

        for (file, marker) in [("entry.mts", "export{};"), ("entry.cts", ";")] {
            let prepared = prepare_source_entry_for_public_entrypoints(
                "export type T = number;",
                file,
                "t",
                "d",
                "p",
            )
            .unwrap();
            assert_eq!(prepared.prepared_source.trim(), marker);
        }

        let mixed = prepare_source_entry_for_public_entrypoints(
            "export type Name = string;\nmodule.exports = 'export{};';",
            "values.cts",
            "t",
            "d",
            "p",
        )
        .unwrap();
        assert_eq!(
            mixed.prepared_source.trim(),
            "module.exports = 'export{};';"
        );
    }

    #[test]
    fn allows_at_symbol_inside_string_literals() {
        let source = r#"const email = "person@example.com";"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("string literal should not be treated as decorator syntax");

        assert!(output.normalized_source.contains("person@example.com"));
    }

    // --- Error Display ---

    #[test]
    fn error_display_empty_source() {
        let e = TsNormalizationError::EmptySource;
        assert_eq!(e.to_string(), "TS source is empty after normalization");
    }

    #[test]
    fn error_display_unsupported_syntax() {
        let e = TsNormalizationError::UnsupportedSyntax {
            feature: "some feature",
        };
        assert_eq!(e.to_string(), "unsupported syntax: some feature");
    }

    #[test]
    fn error_display_unsupported_compiler_option() {
        let e = TsNormalizationError::UnsupportedCompilerOption {
            option: "target",
            value: "es5".to_string(),
        };
        assert_eq!(e.to_string(), "unsupported compiler option: target=es5");
    }

    // --- Unsupported compiler option errors ---

    #[test]
    fn rejects_unsupported_target() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.target = "es5".to_string();
        let error =
            normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p").unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedCompilerOption {
                option: "target",
                value: "es5".to_string(),
            }
        );
    }

    #[test]
    fn rejects_unsupported_module() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.module = "amd".to_string();
        let error =
            normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p").unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedCompilerOption {
                option: "module",
                value: "amd".to_string(),
            }
        );
    }

    #[test]
    fn accepts_commonjs_module() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.module = "commonjs".to_string();
        // SAFETY: Test with valid TypeScript source and config should succeed normalization
        let output = normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p")
            .expect("operation should succeed for valid inputs");
        assert!(output.normalized_source.contains("const x = 1"));
    }

    #[test]
    fn rejects_unsupported_jsx() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.jsx = "solid-jsx".to_string();
        let error =
            normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p").unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedCompilerOption {
                option: "jsx",
                value: "solid-jsx".to_string(),
            }
        );
    }

    #[test]
    fn accepts_react_jsx_mode() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.jsx = "react".to_string();
        let output = normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p")
            .expect("operation should succeed for valid inputs");
        assert!(output.normalized_source.contains("const x = 1"));
    }

    #[test]
    fn jsx_preserve_skips_lowering() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.jsx = "preserve".to_string();
        let output = normalize_typescript_to_es2020("<Widget />", &config, "t", "d", "p")
            .expect("operation should succeed for valid inputs");
        // In preserve mode, JSX is NOT lowered to createElement
        assert!(!output.normalized_source.contains("createElement"));
    }

    // --- Definite assignment normalization ---

    #[test]
    fn removes_definite_assignment_assertions() {
        let source = "let value!: string;";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        // `!:` is replaced with `:`; then type annotations are stripped
        assert!(!output.normalized_source.contains("!:"));
    }

    #[test]
    fn definite_assignment_normalization_skips_strings_and_comments() {
        let source = r#"const label = "!:";
// !:
let value!: string;"#;
        let normalized = normalize_definite_assignment_assertions(source);

        assert!(normalized.contains(r#""!:""#));
        assert!(normalized.contains("// !:"));
        assert!(normalized.contains("let value: string;"));
    }

    // --- Const assertion normalization ---

    #[test]
    fn removes_const_assertions() {
        let source = "const arr = [1, 2, 3] as const;";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(!output.normalized_source.contains("as const"));
    }

    #[test]
    fn const_assertion_stripping_skips_strings_and_comments() {
        let source = r#"const label = "as const";
/* as const */
const arr = [1, 2, 3] as const;"#;
        let normalized = strip_const_assertions(source);

        assert!(normalized.contains(r#""as const""#));
        assert!(normalized.contains("/* as const */"));
        assert!(normalized.contains("const arr = [1, 2, 3];"));
    }

    // --- Abstract class lowering ---

    #[test]
    fn lowers_abstract_class() {
        let source = "abstract class Base { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(!output.normalized_source.contains("abstract"));
        assert!(output.normalized_source.contains("class Base"));
    }

    #[test]
    fn abstract_class_lowering_skips_strings_and_comments() {
        let source = r#"const label = "abstract class";
/* abstract class Commented {} */
abstract class Base { }"#;
        let normalized = lower_abstract_class_keywords(source);

        assert!(normalized.contains(r#""abstract class""#));
        assert!(normalized.contains("/* abstract class Commented {} */"));
        assert!(normalized.contains("class Base { }"));
    }

    #[test]
    fn strips_implements_clause_from_class_headers() {
        let source = "class Service implements Disposable, NamedService { run() { return 1; } }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");

        assert!(!output.normalized_source.contains("implements Disposable"));
        // Erased text becomes spaces (offset-preserving since 411448e01).
        let compact: String = output
            .normalized_source
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        assert!(
            compact.contains("classService{run(){return1;}}"),
            "{compact}"
        );
    }

    // --- Decorator lowering ---

    #[test]
    fn lowers_simple_class_decorator() {
        let source = "@sealed\nclass Foo { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(output.normalized_source.contains("__applyClassDecorator"));
        assert!(output.normalized_source.contains("sealed"));
        assert!(output.normalized_source.contains("let Foo ="));
    }

    #[test]
    fn decorator_at_end_of_file_without_class_fails() {
        let source = "@orphan";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported decorator target",
            }
        );
    }

    #[test]
    fn decorator_on_non_class_fails() {
        let source = "@logged\nfunction run() { }";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported decorator target",
            }
        );
    }

    #[test]
    fn empty_decorator_expression_fails() {
        let source = "@\nclass Foo { }";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported decorator declaration form",
            }
        );
    }

    // --- JSX with children ---

    #[test]
    fn lowers_jsx_with_children() {
        let source = "<div>hello</div>";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(
            output
                .normalized_source
                .contains("createElement(\"div\", null, hello)")
        );
    }

    // --- Namespace edge cases ---

    #[test]
    fn namespace_missing_brace_fails() {
        let source = "namespace Broken";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported namespace declaration form",
            }
        );
    }

    #[test]
    fn namespace_empty_name_fails() {
        let source = "namespace  { export const x = 1; }";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported namespace declaration form",
            }
        );
    }

    #[test]
    fn namespace_private_statements_are_retained() {
        let source = "namespace Demo { const hidden = 1; }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("private namespace declarations remain local to their body");
        assert!(output.normalized_source.contains("const hidden = 1;"));
        assert!(
            !output
                .normalized_source
                .contains("__franken_namespace_0.hidden")
        );
    }

    #[test]
    fn namespace_export_without_assignment_fails() {
        let source = "namespace Demo { export const x; }";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert_eq!(
            error,
            TsNormalizationError::UnsupportedSyntax {
                feature: "unsupported namespace export form",
            }
        );
    }

    #[test]
    fn duplicate_namespace_declarations_merge_at_their_source_positions() {
        let source = "namespace Ns { export const a = 1; }\nobserve(Ns.a);\nnamespace Ns { export const b = 2; }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("namespace declarations should share one object");
        let first = output
            .normalized_source
            .find("__franken_namespace_0.a = 1;")
            .expect("first declaration exports a");
        let between = output
            .normalized_source
            .find("observe(Ns.a);")
            .expect("intervening statement is preserved");
        let second = output
            .normalized_source
            .find("__franken_namespace_1.b = 2;")
            .expect("second declaration exports b");
        assert!(first < between && between < second);
        assert_eq!(output.normalized_source.matches("var Ns;").count(), 1);
        assert_eq!(
            output
                .normalized_source
                .matches("(function (__franken_namespace_")
                .count(),
            2
        );
        assert_eq!(
            output
                .normalized_source
                .matches("})(Ns || (Ns = {}));")
                .count(),
            2
        );
    }

    // --- Enum edge cases ---

    #[test]
    fn enum_with_explicit_values_resets_counter() {
        let source = "enum Dir { Up = 10, Down }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        // `Down` counts on from `Up` at run time (bd-9vouw.413).
        assert!(
            output
                .normalized_source
                .contains("const __value = (10); __enum[\"Up\"] = __value;")
        );
        assert!(
            output
                .normalized_source
                .contains("const __value = (11); __enum[\"Down\"] = __value;")
        );
    }

    #[test]
    fn enum_missing_opening_brace_is_refused() {
        let source = "enum NoBrace }";
        let error = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .unwrap_err();
        assert!(matches!(
            error,
            TsNormalizationError::UnsupportedSyntax { .. }
        ));
    }

    #[test]
    fn enum_empty_body_passes_through() {
        let source = "enum Empty { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        // An empty enum is still an (empty) enum object (bd-9vouw.413).
        assert!(
            output
                .normalized_source
                .contains("var Empty; (function (__enum)")
        );
        assert!(!output.normalized_source.contains("enum Empty"));
    }

    /// bd-9vouw.413: a multi-line enum (the usual formatting) is lowered
    /// too, the replacement keeps the line count, `declare enum` is erased
    /// and `const enum` and `export enum` are lowered like `enum`.
    #[test]
    fn multi_line_declare_const_and_export_enums_bd_9vouw_413() {
        let source = "enum Color {\n  Red,\n  Green = 5, // five\n}\ndeclare enum A { X }\nconst enum B { Y = 1 << 1 }\nexport enum C { Z }\nconsole.log(Color.Green);";
        let lowered = lower_simple_enums(source).unwrap();
        assert_eq!(lowered.lines().count(), source.lines().count(), "{lowered}");
        assert!(
            lowered.starts_with("var Color; (function (__enum) {"),
            "{lowered}"
        );
        assert!(lowered.contains("const __value = (5); __enum[\"Green\"] = __value;"));
        assert!(!lowered.contains("enum A"), "{lowered}");
        assert!(lowered.contains("var B; (function (__enum)"));
        assert!(lowered.contains("const __value = (2); __enum[\"Y\"]"));
        assert!(lowered.contains("export var C; (function (__enum)"));
        assert!(lowered.ends_with("console.log(Color.Green);"));
    }

    #[test]
    fn enum_string_values() {
        let source = r#"enum Color { Red = "RED", Blue = "BLUE" }"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        // String members keep their values; only numbers map back.
        assert!(
            output
                .normalized_source
                .contains(r#"const __value = ("RED"); __enum["Red"] = __value;"#)
        );
        assert!(
            output
                .normalized_source
                .contains(r#"const __value = ("BLUE"); __enum["Blue"] = __value;"#)
        );
    }

    // --- Constructor parameter property edge cases ---

    #[test]
    fn constructor_protected_parameter() {
        let source = "constructor(protected name: string) { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(output.normalized_source.contains("this.name = name;"));
    }

    #[test]
    fn constructor_readonly_parameter() {
        let source = "constructor(public readonly id: number) { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(output.normalized_source.contains("this.id = id;"));
    }

    #[test]
    fn constructor_no_visibility_no_assignment() {
        let source = "constructor(value: number) { }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(!output.normalized_source.contains("this.value"));
    }

    #[test]
    fn constructor_without_body_gets_semicolon() {
        let source = "constructor(private x: number)";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        // No brace → rebuilt ends with semicolon
        assert!(output.normalized_source.contains("constructor("));
        assert!(output.normalized_source.ends_with(';'));
    }

    // --- Layout preservation and helper functions ---

    #[test]
    fn normalize_newlines_crlf_to_lf() {
        let result = normalize_newlines("line1\r\nline2\rline3");
        assert_eq!(result, "line1\nline2\nline3");
    }

    #[test]
    fn typescript_normalization_preserves_runtime_template_bytes_bd_88rcn() {
        let source = "const label: string = \"x\";\nconst value: string = `\n  alpha\\` ${label}\n\n    beta\n`;\nvalue;";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("runtime template TypeScript should normalize");

        assert!(
            output
                .normalized_source
                .contains("`\n  alpha\\` ${label}\n\n    beta\n`")
        );
    }

    #[test]
    fn typescript_normalization_preserves_ordinary_layout_bd_88rcn() {
        let source = "const quoted: string = \"`\";  \n\nconst pattern: RegExp = /`/;\n// comment  \nconst value = 1;";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("ordinary TypeScript should normalize");

        assert!(!output.normalized_source.contains(": string"));
        assert!(!output.normalized_source.contains(": RegExp"));
        assert!(
            output
                .normalized_source
                .contains("\"`\";  \n\nconst pattern")
        );
        assert!(
            output
                .normalized_source
                .contains("/`/;\n// comment  \nconst value")
        );
    }

    #[test]
    fn build_decision_changed_true() {
        let d = build_decision("step_name", true, "description");
        assert_eq!(d.step, "step_name");
        assert!(d.changed);
        assert_eq!(d.detail, "description");
    }

    #[test]
    fn build_decision_changed_false() {
        let d = build_decision("step_name", false, "description");
        assert!(!d.changed);
    }

    #[test]
    fn success_event_fields() {
        let e = success_event("t", "d", "p", "comp", "evt");
        assert_eq!(e.trace_id, "t");
        assert_eq!(e.decision_id, "d");
        assert_eq!(e.policy_id, "p");
        assert_eq!(e.component, "comp");
        assert_eq!(e.event, "evt");
        assert_eq!(e.outcome, "pass");
        assert!(e.error_code.is_none());
    }

    #[test]
    fn failure_event_fields() {
        let e = failure_event("t", "d", "p", "comp", "evt", "ERR-001");
        assert_eq!(e.outcome, "fail");
        assert_eq!(e.error_code.as_deref(), Some("ERR-001"));
    }

    #[test]
    fn elide_type_only_imports_preserves_regular_imports() {
        let source = "import type { A } from \"a\";\nimport { B } from \"b\";\nconst x = 1;";
        let result = elide_type_only_imports(source);
        assert!(!result.contains("import type"));
        assert!(result.contains("import { B }"));
        assert!(result.contains("const x = 1"));
    }

    #[test]
    fn elide_type_only_imports_rewrites_mixed_named_import_specifiers() {
        let source = "import { type Foo, bar, type Baz as Qux } from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, "import { bar } from \"pkg\";");
    }

    #[test]
    fn elide_type_only_imports_accepts_extra_spacing_in_import_type_keyword() {
        let source = "import   type { Foo } from \"pkg\";\nconst value = 1;";
        let result = elide_type_only_imports(source);
        assert!(!result.contains("import   type"));
        assert!(result.contains("const value = 1;"));
    }

    #[test]
    fn elide_type_only_imports_rewrites_default_plus_type_only_named_imports() {
        let source = "import React, { type FC } from \"react\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, "import React from \"react\";");
    }

    #[test]
    fn elide_type_only_imports_preserves_runtime_specifier_named_type() {
        let source = "import { type as runtimeType, keep } from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, source);
    }

    #[test]
    fn elide_type_only_imports_preserves_runtime_default_import_named_type() {
        let source = "import type from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, source);
    }

    #[test]
    fn elide_type_only_imports_preserves_runtime_default_import_named_type_with_named_clause() {
        let source = "import type, { keep } from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, source);
    }

    #[test]
    fn normalize_elides_value_syntax_imports_used_exclusively_in_erased_type_positions() {
        let source = "import { add, Box } from './lib.ts';\nimport { User } from './types.ts';\nimport { tpl } from './tpl.ts';\nimport './empty.mjs';\nconst u: User = { id: 1 };\nconsole.log(add(1, u.id), new Box<string>('b').value, `${tpl}`);\n";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("normalization should succeed");
        assert!(
            !output.normalized_source.contains("User"),
            "{}",
            output.normalized_source
        );
        assert!(
            output
                .normalized_source
                .contains("import { add, Box } from './lib.ts';")
        );
        assert!(
            output
                .normalized_source
                .contains("import { tpl } from './tpl.ts';")
        );
        assert!(output.normalized_source.contains("import './empty.mjs';"));
    }

    /// bd-9vouw.436: a quote inside a regular expression literal opens no
    /// string, so the declarations after it are still erased; a division
    /// stays a division.
    #[test]
    fn regex_literals_with_quotes_do_not_hide_later_type_declarations() {
        let source = "const R = /[<>:\"|?*]/u;\nconst S = /it's/;\nconst half = 10 / 2;\ntype Entry = { a: boolean };\ninterface Shape { b: number }\nconst n = R.test('x') ? half : 2;";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "trace",
            "decision",
            "policy",
        )
        .expect("regex literals should not break normalization");
        let normalized = &output.normalized_source;
        assert!(!normalized.contains("type Entry"), "{normalized}");
        assert!(!normalized.contains("interface Shape"), "{normalized}");
        assert!(normalized.contains("/[<>:\"|?*]/u"), "{normalized}");
        assert!(normalized.contains("/it's/"), "{normalized}");
        assert!(normalized.contains("10 / 2"), "{normalized}");
    }

    /// bd-9vouw.433: only an import or export clause lists specifiers; a
    /// `type:` member of a declaration body or an object literal is kept.
    #[test]
    fn elide_type_only_imports_leaves_declaration_bodies_and_object_literals() {
        for source in [
            "export const config = { type: \"json\", n: 1 };",
            "export interface Q { type: string; n: number }",
            "export default { type: \"a\" };",
            "export function f(o = { type: 1 }) { return o; }",
            "export class K { type = 1; }",
            "import Default, { type } from \"pkg\";",
        ] {
            assert_eq!(elide_type_only_imports(source), source, "{source}");
        }
    }

    #[test]
    fn elide_type_only_imports_rewrites_mixed_named_export_specifiers() {
        let source = "export { type Foo, bar, type Baz as Qux } from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, "export { bar } from \"pkg\";");
    }

    #[test]
    fn elide_type_only_imports_preserves_runtime_export_specifier_named_type() {
        let source = "export { type as runtimeType, keep } from \"pkg\";";
        let result = elide_type_only_imports(source);
        assert_eq!(result, source);
    }

    #[test]
    fn elide_type_only_imports_removes_export_type_named_reexports() {
        let source = "export type { Foo, Bar } from \"pkg\";\nconst value = 1;";
        let result = elide_type_only_imports(source);
        assert!(!result.contains("export type"));
        assert!(result.contains("const value = 1;"));
    }

    #[test]
    fn strip_type_annotations_basic() {
        let result = strip_type_annotations("let x: number = 5;");
        // The colon and everything until the next delimiter is stripped
        assert!(result.contains("let x"));
        assert!(result.contains("= 5;"));
        assert!(!result.contains("number"));
    }

    #[test]
    fn strip_type_annotations_preserves_string_content() {
        let result = strip_type_annotations(r#"const s = "hello: world";"#);
        assert!(result.contains("hello: world"));
    }

    #[test]
    fn lower_abstract_class_keywords_replaces() {
        assert_eq!(
            lower_abstract_class_keywords("abstract class Base { }"),
            "class Base { }"
        );
    }

    #[test]
    fn lower_abstract_class_keywords_noop() {
        assert_eq!(
            lower_abstract_class_keywords("class Concrete { }"),
            "class Concrete { }"
        );
    }

    #[test]
    fn parse_class_declaration_name_valid() {
        let lowered = lower_simple_class_decorators("@dec\nclass MyClass { }")
            .expect("valid decorated class must lower");
        assert!(lowered.contains("__applyClassDecorator([dec], MyClass)"));
    }

    #[test]
    fn parse_class_declaration_name_with_extends() {
        let lowered = lower_simple_class_decorators("@dec\nclass Child extends Base { }")
            .expect("decorated derived class must lower");
        assert!(lowered.contains("__applyClassDecorator([dec], Child)"));
    }

    #[test]
    fn parse_class_declaration_name_not_class() {
        assert!(lower_simple_class_decorators("@dec\nfunction foo() { }").is_err());
    }

    #[test]
    fn parse_class_declaration_name_empty_name() {
        assert!(lower_simple_class_decorators("@dec\nclass  { }").is_err());
    }

    #[test]
    fn normalization_extracts_capability_intents_from_calls() {
        let source = r#"hostcall<"fs.read">(); hostcall<"net.fetch">(); hostcall<"fs.read">();"#;
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("typed call annotations normalize");
        let intents = output.capability_intents;
        // Deduplicated
        assert_eq!(intents.len(), 2);
        assert_eq!(intents[0].capability, "fs.read");
        assert_eq!(intents[1].capability, "net.fetch");
    }

    #[test]
    fn normalization_never_extracts_authority_from_non_calls() {
        for source in ["const x = 1;", r#"const value = hostcall<"fs.read">;"#] {
            let output = normalize_typescript_to_es2020(
                source,
                &TsNormalizationConfig::default(),
                "t",
                "d",
                "p",
            )
            .expect("normalization does not infer authority from a type argument alone");
            assert!(output.capability_intents.is_empty());
            assert!(output.typed_hostcall_annotations.is_empty());
        }
    }

    #[test]
    fn build_identity_source_map_basic() {
        let map = build_identity_source_map("a\nb\nc", "x\ny");
        assert_eq!(map.len(), 2);
        assert_eq!(map[0].normalized_line, 1);
        assert_eq!(map[0].original_line, 1);
        assert_eq!(map[1].normalized_line, 2);
        assert_eq!(map[1].original_line, 2);
    }

    #[test]
    fn build_identity_source_map_clamps_to_original_count() {
        let map = build_identity_source_map("a", "x\ny\nz");
        assert_eq!(map.len(), 3);
        assert_eq!(map[2].original_line, 1); // clamped to max original
    }

    #[test]
    fn sha256_hex_deterministic() {
        let a = sha256_hex("hello");
        let b = sha256_hex("hello");
        assert_eq!(a, b);
        assert!(a.starts_with("sha256:"));
        assert_eq!(a.len(), 7 + 64); // "sha256:" + 64 hex chars
    }

    #[test]
    fn sha256_hex_different_inputs() {
        assert_ne!(sha256_hex("a"), sha256_hex("b"));
    }

    // --- Render namespace block ---

    #[test]
    fn namespace_block_initializes_the_shared_object_before_its_body() {
        let output = lower_simple_namespaces("namespace Foo { export const x = 1; }")
            .expect("namespace should lower");
        assert!(output.contains("var Foo;"));
        assert!(output.contains("(function (__franken_namespace_0) {"));
        assert!(output.contains("__franken_namespace_0.x = 1;"));
        assert!(output.contains("})(Foo || (Foo = {}));"));
    }

    // --- Lower simple enums ---

    #[test]
    fn lower_simple_enums_no_enums() {
        assert_eq!(lower_simple_enums("const x = 1;").unwrap(), "const x = 1;");
    }

    // --- Lower simple JSX ---

    #[test]
    fn lower_simple_jsx_non_jsx_passthrough() {
        assert_eq!(lower_simple_jsx("const x = 1;"), "const x = 1;");
    }

    // --- Serde round-trips ---

    #[test]
    fn ts_compiler_options_serde_round_trip() {
        let opts = TsCompilerOptions::default();
        // SAFETY: TsCompilerOptions derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&opts).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid TsCompilerOptions,
        // so from_str back to TsCompilerOptions cannot fail (valid format + matching schema).
        let back: TsCompilerOptions =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(opts, back);
    }

    #[test]
    fn ts_normalization_config_serde_round_trip() {
        let config = TsNormalizationConfig::default();
        // SAFETY: TsNormalizationConfig derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&config).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid TsNormalizationConfig,
        // so from_str back to TsNormalizationConfig cannot fail (valid format + matching schema).
        let back: TsNormalizationConfig =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(config, back);
    }

    #[test]
    fn normalization_decision_serde_round_trip() {
        let d = NormalizationDecision {
            step: "step".to_string(),
            changed: true,
            detail: "detail".to_string(),
        };
        // SAFETY: NormalizationDecision derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&d).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid NormalizationDecision,
        // so from_str back to NormalizationDecision cannot fail (valid format + matching schema).
        let back: NormalizationDecision =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(d, back);
    }

    #[test]
    fn normalization_event_serde_round_trip() {
        let e = NormalizationEvent {
            trace_id: "t".to_string(),
            decision_id: "d".to_string(),
            policy_id: "p".to_string(),
            component: "c".to_string(),
            event: "e".to_string(),
            outcome: "pass".to_string(),
            error_code: None,
        };
        // SAFETY: NormalizationEvent derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&e).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid NormalizationEvent,
        // so from_str back to NormalizationEvent cannot fail (valid format + matching schema).
        let back: NormalizationEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(e, back);
    }

    #[test]
    fn capability_intent_serde_round_trip() {
        let ci = CapabilityIntent {
            symbol: "hostcall".to_string(),
            capability: "fs.read".to_string(),
        };
        // SAFETY: CapabilityIntent derives Serialize and has no non-serializable fields.
        // to_string on derived Serialize types only fails on writer errors (impossible with String).
        let json = serde_json::to_string(&ci).expect("serialize derived Serialize");
        // SAFETY: JSON was just produced by to_string of a valid CapabilityIntent,
        // so from_str back to CapabilityIntent cannot fail (valid format + matching schema).
        let back: CapabilityIntent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(ci, back);
    }

    #[test]
    fn source_map_entry_serde_round_trip() {
        let e = SourceMapEntry {
            normalized_line: 1,
            original_line: 1,
        };
        let json = serde_json::to_string(&e).expect("serialize derived Serialize");
        let back: SourceMapEntry =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(e, back);
    }

    // --- Output structure ---

    #[test]
    fn output_witness_contains_hashes() {
        let output = normalize_typescript_to_es2020(
            "const x = 1;",
            &TsNormalizationConfig::default(),
            "trace-1",
            "decision-1",
            "policy-1",
        )
        .expect("operation should succeed for valid inputs");
        assert_eq!(output.witness.trace_id, "trace-1");
        assert_eq!(output.witness.decision_id, "decision-1");
        assert_eq!(output.witness.policy_id, "policy-1");
        assert!(output.witness.source_hash.starts_with("sha256:"));
        assert!(output.witness.normalized_hash.starts_with("sha256:"));
        assert_eq!(
            output.witness.compiler_options_hash,
            sha256_hex(r#"{"strict":true,"target":"es2020","module":"esnext","jsx":"react-jsx"}"#)
        );
    }

    #[test]
    fn javascript_only_entry_preserves_typescript_syntax_for_the_parser_to_reject() {
        let text = "const n: number = 1;";
        let js = prepare_javascript_entry(text, "<test262>");
        assert_eq!(js.prepared_source, text);
        assert_eq!(
            js.source_ingestion.source_language,
            SourceLanguage::JavaScript
        );
        assert!(!js.source_ingestion.normalization_applied);
        let ts = prepare_source_entry_for_public_entrypoints(
            text,
            "fixture.ts",
            "trace",
            "decision",
            "policy",
        )
        .unwrap();
        assert_eq!(
            ts.source_ingestion.source_language,
            SourceLanguage::TypeScript
        );
        assert!(!ts.prepared_source.contains(": number"));
    }

    #[test]
    fn output_events_contain_success() {
        let output = normalize_typescript_to_es2020(
            "const x = 1;",
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(output.events.iter().any(|e| e.outcome == "pass"));
    }

    #[test]
    fn output_source_map_covers_all_normalized_lines() {
        let output = normalize_typescript_to_es2020(
            "const x = 1;\nconst y = 2;",
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        let normalized_line_count = output.normalized_source.lines().count();
        assert_eq!(output.source_map.len(), normalized_line_count);
    }

    #[test]
    fn output_decisions_cover_all_normalization_steps() {
        let output = normalize_typescript_to_es2020(
            "const x = 1;",
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        let steps: Vec<&str> = output
            .witness
            .decisions
            .iter()
            .map(|d| d.step.as_str())
            .collect();
        assert!(steps.contains(&"type_only_import_elision"));
        assert!(steps.contains(&"namespace_lowering"));
        assert!(steps.contains(&"decorator_lowering"));
        assert!(steps.contains(&"definite_assignment_normalization"));
        assert!(steps.contains(&"const_assertion_normalization"));
        assert!(steps.contains(&"type_annotation_stripping"));
        assert!(steps.contains(&"enum_lowering"));
        assert!(steps.contains(&"parameter_property_lowering"));
        assert!(steps.contains(&"abstract_class_lowering"));
        assert!(steps.contains(&"jsx_lowering"));
        assert!(steps.contains(&"capability_intent_extraction"));
    }

    // --- Failure events ---

    #[test]
    fn empty_source_produces_failure_event() {
        let _ =
            normalize_typescript_to_es2020("   ", &TsNormalizationConfig::default(), "t", "d", "p");
        // Just ensuring no panic — the error return is tested elsewhere
    }

    #[test]
    fn unsupported_target_produces_failure_event() {
        let mut config = TsNormalizationConfig::default();
        config.compiler_options.target = "es5".to_string();
        let error =
            normalize_typescript_to_es2020("const x = 1;", &config, "t", "d", "p").unwrap_err();
        assert!(matches!(
            error,
            TsNormalizationError::UnsupportedCompilerOption { .. }
        ));
    }

    // --- Default values ---

    #[test]
    fn ts_compiler_options_defaults() {
        let opts = TsCompilerOptions::default();
        assert!(opts.strict);
        assert_eq!(opts.target, "es2020");
        assert_eq!(opts.module, "esnext");
        assert_eq!(opts.jsx, "react-jsx");
    }

    #[test]
    fn ts_normalization_error_is_std_error() {
        let e: &dyn std::error::Error = &TsNormalizationError::EmptySource;
        assert!(!e.to_string().is_empty());
    }

    // --- Lower constructor parameter properties ---

    #[test]
    fn lower_constructor_parameter_properties_no_constructor() {
        let result = lower_constructor_parameter_properties("const x = 1;");
        assert_eq!(result, "const x = 1;");
    }

    // --- Namespace with multiple export types ---

    #[test]
    fn namespace_export_let_works() {
        let source = "namespace Ns { export let x = 1; }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.x = 1;")
        );
    }

    #[test]
    fn namespace_export_var_works() {
        let source = "namespace Ns { export var x = 1; }";
        let output = normalize_typescript_to_es2020(
            source,
            &TsNormalizationConfig::default(),
            "t",
            "d",
            "p",
        )
        .expect("operation should succeed for valid inputs");
        assert!(
            output
                .normalized_source
                .contains("__franken_namespace_0.x = 1;")
        );
    }

    // --- Type annotation stripping with quotes ---

    #[test]
    fn strip_type_annotations_single_quoted_string() {
        let result = strip_type_annotations("const s = 'key: val';");
        assert!(result.contains("key: val"));
    }

    // -- Enrichment: PearlTower 2026-02-26 --

    #[test]
    fn ts_normalization_error_display_distinct() {
        let variants: Vec<TsNormalizationError> = vec![
            TsNormalizationError::EmptySource,
            TsNormalizationError::UnsupportedSyntax {
                feature: "decorators",
            },
            TsNormalizationError::UnsupportedCompilerOption {
                option: "target",
                value: "es3".into(),
            },
        ];
        let set: std::collections::BTreeSet<String> =
            variants.iter().map(|e| format!("{e}")).collect();
        assert_eq!(set.len(), variants.len());
    }

    #[test]
    fn ts_compiler_options_default_serde_roundtrip() {
        let opts = TsCompilerOptions::default();
        let json = serde_json::to_string(&opts).expect("serialize derived Serialize");
        let back: TsCompilerOptions =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(opts, back);
    }

    #[test]
    fn ts_normalization_config_default_serde_roundtrip() {
        let config = TsNormalizationConfig::default();
        let json = serde_json::to_string(&config).expect("serialize derived Serialize");
        let back: TsNormalizationConfig =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(config, back);
    }

    #[test]
    fn normalization_decision_serde_roundtrip() {
        let d = NormalizationDecision {
            step: "strip_types".into(),
            changed: true,
            detail: "removed 5 annotations".into(),
        };
        let json = serde_json::to_string(&d).expect("serialize derived Serialize");
        let back: NormalizationDecision =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(d, back);
    }

    #[test]
    fn source_language_defaults_to_javascript() {
        assert_eq!(SourceLanguage::default(), SourceLanguage::JavaScript);
    }

    #[test]
    fn classify_source_language_uses_typescript_extension() {
        assert_eq!(
            classify_source_language(Some("src/main.ts"), "const value = 1;"),
            SourceLanguage::TypeScript
        );
        assert_eq!(
            classify_source_language(Some("src/App.tsx"), "const value = 1;"),
            SourceLanguage::TypeScript
        );
    }

    #[test]
    fn classify_source_language_detects_inline_typescript_markers() {
        assert_eq!(
            classify_source_language(None, "const value: number = 1;"),
            SourceLanguage::TypeScript
        );
        assert_eq!(
            classify_source_language(None, "import type { Foo } from './foo';"),
            SourceLanguage::TypeScript
        );
        assert_eq!(
            classify_source_language(None, "export type UserId = string;"),
            SourceLanguage::TypeScript
        );
        assert_eq!(
            classify_source_language(None, "import { type Foo, bar } from './foo';"),
            SourceLanguage::TypeScript
        );
        assert_eq!(
            classify_source_language(None, "export { type Foo, bar } from './foo';"),
            SourceLanguage::TypeScript
        );
    }

    #[test]
    fn import_attributes_are_not_type_modifiers_bd_9vouw_387() {
        for source in [
            "import data from './data.json' with { type: 'json' };",
            "import * as ns from './data.json' with {type:'json'};",
            "import './data.json' with { type: 'json' };",
            "export { default } from './data.json' with { type: 'json' };",
            "import data from './data.json' assert { type: 'json' };",
        ] {
            assert_eq!(
                classify_source_language(Some("app.mjs"), source),
                SourceLanguage::JavaScript,
                "{source}"
            );
        }
        assert_eq!(
            classify_source_language(
                Some("app.mjs"),
                "import { type Foo } from './foo' with { type: 'json' };"
            ),
            SourceLanguage::TypeScript
        );
    }

    /// zxcvbn's bundle holds 240 KB string literals. The classifier blanks
    /// literals to spaces and used to test "statement start" (a backward scan
    /// over whitespace) at every blank position: quadratic, 59 s of a 61 s
    /// release run. Markers after a long literal must still be found.
    #[test]
    fn classify_source_language_is_linear_in_long_string_literals() {
        let words = "the,of,and,".repeat(30_000);
        let javascript = format!("var lists = {{ english: \"{words}\" }};\nconsole.log(1);\n");
        assert_eq!(
            classify_source_language(None, &javascript),
            SourceLanguage::JavaScript
        );
        let typescript = format!("{javascript}export interface Shape {{ size: number }}\n");
        assert_eq!(
            classify_source_language(None, &typescript),
            SourceLanguage::TypeScript
        );
        let type_import = format!("{javascript}import type {{ Foo }} from './foo';\n");
        assert_eq!(
            classify_source_language(None, &type_import),
            SourceLanguage::TypeScript
        );
    }

    #[test]
    fn classify_source_language_keeps_runtime_binding_named_type_as_javascript() {
        assert_eq!(
            classify_source_language(None, "import { type as runtimeType } from './foo';"),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "export { type as runtimeType } from './foo';"),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "import type from './foo';"),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "import type, { keep } from './foo';"),
            SourceLanguage::JavaScript
        );
    }

    #[test]
    fn classify_source_language_ignores_strings_and_comments_with_ts_keywords() {
        assert_eq!(
            classify_source_language(None, "const note = \"interface Foo { bar: string }\";"),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "// enum Status { Ready }\nconst value = 1;"),
            SourceLanguage::JavaScript
        );
        assert_eq!(
            classify_source_language(None, "class Message { note = \" implements \"; }"),
            SourceLanguage::JavaScript
        );
    }

    /// Real packages that were classified as TypeScript and then mangled by
    /// TS normalization: `!:` in a string (marked) or a regex class
    /// (path-to-regexp), and an assignment to a variable named `type`
    /// (yargs-parser). A real type alias still classifies as TypeScript.
    #[test]
    fn classify_source_language_ignores_literal_text_and_type_assignments() {
        for source in [
            "var he = { html: h(\"!:\") };\nvar E = class { constructor(e) { this.o = e; } };",
            "var escape = (s) => s.replace(/[{}()\\[\\]+?!:*\\\\]/g, \"\\\\$&\");",
            "var t = `a\ninterface Foo {}\n!: b`;",
            "var type;\nif (x)\n  type = kinds.STRING;",
        ] {
            assert_eq!(
                classify_source_language(None, source),
                SourceLanguage::JavaScript,
                "{source}"
            );
        }
        for source in [
            "type UserId = string;",
            "type Pair<A, B> = [A, B];",
            "type Nested<T extends Array<number>> = T;",
            "let value!: string;",
        ] {
            assert_eq!(
                classify_source_language(None, source),
                SourceLanguage::TypeScript,
                "{source}"
            );
        }
    }

    #[test]
    fn classify_source_language_keeps_plain_javascript_as_javascript() {
        assert_eq!(
            classify_source_language(None, "const value = { count: 1 };"),
            SourceLanguage::JavaScript
        );
    }

    #[test]
    fn prepare_public_source_entry_skips_normalization_for_javascript() {
        let prepared = prepare_source_entry_for_public_entrypoints(
            "const value = 1;",
            "fixture.js",
            "trace-js",
            "decision-js",
            "policy-js",
        )
        .expect("operation should succeed for valid inputs");

        assert_eq!(
            prepared.source_ingestion.source_language,
            SourceLanguage::JavaScript
        );
        assert!(!prepared.source_ingestion.normalization_applied);
        assert_eq!(prepared.prepared_source, "const value = 1;");
        assert!(prepared.normalization_output.is_none());
        assert_eq!(
            prepared.source_ingestion.original_source_hash,
            prepared.source_ingestion.normalized_source_hash
        );
    }

    #[test]
    fn prepare_public_source_entry_hashbang_line_is_parse_safe_whitespace() {
        let prepared = prepare_source_entry_for_public_entrypoints(
            "#! /usr/bin/env node\n\"use strict\";\nconst value = 1;",
            "fixture.js",
            "trace-js-hashbang",
            "decision-js-hashbang",
            "policy-js-hashbang",
        )
        .expect("hashbang source preparation should succeed");

        let first_line = prepared
            .prepared_source
            .lines()
            .next()
            .expect("prepared source should retain first physical line");
        assert!(prepared.source_ingestion.normalization_applied);
        assert!(first_line.trim().is_empty());
        assert!(!prepared.prepared_source.starts_with("#!"));
        assert!(!prepared.prepared_source.starts_with("//"));
        assert!(prepared.prepared_source.contains("\n\"use strict\";"));
    }

    /// A hashbang line ends at any line terminator: with `\r` line endings
    /// the whole file was blanked and `frankenctl run` failed as an empty
    /// source (Node v22.2.0 runs such a file).
    #[test]
    fn prepare_public_source_entry_hashbang_ends_at_any_line_terminator() {
        for terminator in ["\r", "\r\n", "\u{2028}", "\u{2029}"] {
            let source = format!(
                "#! /usr/bin/env node{terminator}\"use strict\";{terminator}const value = 1;"
            );
            let prepared = prepare_source_entry_for_public_entrypoints(
                &source,
                "fixture.js",
                "trace-js-hashbang",
                "decision-js-hashbang",
                "policy-js-hashbang",
            )
            .expect("hashbang source preparation should succeed");
            let expected_tail = format!("{terminator}\"use strict\";{terminator}const value = 1;");
            assert!(
                prepared.prepared_source.ends_with(&expected_tail),
                "{terminator:?}: {:?}",
                prepared.prepared_source
            );
            assert!(
                prepared.prepared_source[..prepared.prepared_source.len() - expected_tail.len()]
                    .chars()
                    .all(|ch| ch == ' '),
                "{terminator:?}: {:?}",
                prepared.prepared_source
            );
        }
    }

    #[test]
    fn prepare_public_source_entry_normalizes_typescript_and_records_summary() {
        let prepared = prepare_source_entry_for_public_entrypoints(
            "const value: number = 1;",
            "fixture.ts",
            "trace-ts",
            "decision-ts",
            "policy-ts",
        )
        .expect("operation should succeed for valid inputs");

        assert_eq!(
            prepared.source_ingestion.source_language,
            SourceLanguage::TypeScript
        );
        assert!(prepared.source_ingestion.normalization_applied);
        assert_ne!(
            prepared.source_ingestion.original_source_hash,
            prepared.source_ingestion.normalized_source_hash
        );
        assert!(prepared.source_ingestion.ts_decision_count > 0);
        assert!(prepared.normalization_output.is_some());
        assert!(!prepared.prepared_source.contains(": number"));
    }

    #[test]
    fn source_looks_typescript_distinguishes_definite_assignment_from_non_ts_punctuation() {
        assert!(source_looks_typescript("let count!: number;"));
        assert!(source_looks_typescript("const tag = `${value as const}`;"));
        assert!(!source_looks_typescript("const re = /!:/g; const x = 1;"));
        assert!(!source_looks_typescript(
            "const s = \"!:\"; const y = true ? 1 : 2;"
        ));
    }

    #[test]
    fn source_looks_typescript_detects_parameter_properties_and_ambient_declare_without_js_false_positives()
     {
        // Positive TypeScript forms without .ts filename
        assert!(source_looks_typescript(
            "class Metric {\n    constructor(\n        public readonly name: string,\n        private count: number,\n        protected scale: number = 3,\n    ) {}\n}\n"
        ));
        assert!(source_looks_typescript(
            "class Box { constructor(public value = 1) {} }"
        ));
        assert!(source_looks_typescript("declare const FOO: number; 1 + 2;"));
        assert!(source_looks_typescript(
            "declare namespace Legacy { export function ping(): void; }\n42;"
        ));
        assert!(source_looks_typescript(
            "class C {\n    private readonly id: string = 'a';\n}"
        ));

        // Plain JavaScript constructs using contextual/sloppy identifiers must stay JS
        assert!(!source_looks_typescript("var public = 1; public = 2;"));
        assert!(!source_looks_typescript(
            "function f(public) { return public instanceof Object; }"
        ));
        assert!(!source_looks_typescript(
            "function g(private, obj) { return private in obj; }"
        ));
        assert!(!source_looks_typescript(
            "class C { readonly = 1; public() { return this.readonly; } }"
        ));
        assert!(!source_looks_typescript(
            "function declare(x) { return x; } declare(42);"
        ));
    }

    #[test]
    fn type_space_stripping_handles_semicolonless_multiline_ambient_and_preserves_js_identifiers() {
        // Semicolonless type aliases, multi-line unions, generic arrow types, and declare type/interface.
        let ts = concat!(
            "type Simple = number\n",
            "type Mode =\n",
            "  | \"a\" // first variant\n",
            "  | \"b\" // second variant\n",
            "type Mapper<T> = <U>(x: T) => U\n",
            "type Ctor = new\n",
            "  () => unknown\n",
            "declare interface AmbientEnv { KEY: string; }\n",
            "export declare type AmbientId = string // id alias\n",
            "// runtime comment preserved\n",
            "const live = 42;\n",
        );
        let stripped = strip_type_space_declarations(ts);
        assert!(
            !stripped.contains("Simple")
                && !stripped.contains("Mode")
                && !stripped.contains("Mapper")
                && !stripped.contains("Ctor")
                && !stripped.contains("AmbientEnv")
                && !stripped.contains("AmbientId"),
            "all type-space declarations must be stripped: {stripped:?}"
        );
        assert!(
            stripped.contains("// runtime comment preserved\nconst live = 42;"),
            "subsequent runtime statement and its comment must survive semicolonless type aliases: {stripped:?}"
        );

        // Plain JS identifiers across newlines or without `=` / `{` must NOT be erased or dedented.
        let js_type_asi = "let type = 1;\n  type\nfoo = 2;\n  type = 3;\n";
        assert_eq!(strip_type_space_declarations(js_type_asi), js_type_asi);

        let js_iface_asi = "let interface = 1;\ninterface\nfoo();\nconst obj = { a: 1 };\n";
        assert_eq!(strip_type_space_declarations(js_iface_asi), js_iface_asi);
    }

    #[test]
    fn const_assertion_abstract_and_implements_respect_newlines_and_comments() {
        // Standalone `as\nconst x = 2`, member `obj.as\nconst y = 2`, and `let x = as\nconst { y } = o`
        // are ASI + const declarations, NOT `as const`.
        let as_asi = "let as = 1;\nas\nconst x = 2;\n";
        assert_eq!(strip_const_assertions(as_asi), as_asi);
        let as_member_asi = "const x = obj.as\nconst y = 2;\n";
        assert_eq!(strip_const_assertions(as_member_asi), as_member_asi);
        let as_ident_digit_member = "const x = obj1.as\nconst y = 2;\n";
        assert_eq!(
            strip_const_assertions(as_ident_digit_member),
            as_ident_digit_member
        );
        let as_float_member = "const x = 1.0.as\nconst y = 2;\n";
        assert_eq!(strip_const_assertions(as_float_member), as_float_member);
        let as_double_dot_member = "const x = 1..as\nconst y = 2;\n";
        assert_eq!(
            strip_const_assertions(as_double_dot_member),
            as_double_dot_member
        );
        let as_exp_member = "const x = 1e5.as\nconst y = 2;\n";
        assert_eq!(strip_const_assertions(as_exp_member), as_exp_member);
        let as_expr_asi = "let x = as\nconst { y } = o;\n";
        assert_eq!(strip_const_assertions(as_expr_asi), as_expr_asi);
        let as_comment_const = "let x = as\nconst /* c */ y = 2;\n";
        assert_eq!(strip_const_assertions(as_comment_const), as_comment_const);
        assert_eq!(
            strip_const_assertions("const n = 1. as const;"),
            "const n = 1.;"
        );
        assert_eq!(
            strip_const_assertions("const n = 1_000. as const;"),
            "const n = 1_000.;"
        );
        assert_eq!(
            strip_const_assertions("const arr = [1, 2] as const;"),
            "const arr = [1, 2];"
        );
        assert_eq!(
            strip_const_assertions("const arr = [1, 2] as const satisfies readonly number[];"),
            "const arr = [1, 2] satisfies readonly number[];"
        );
        assert_eq!(
            strip_const_assertions("const arr = [1, 2] as\nconst satisfies readonly number[];"),
            "const arr = [1, 2] satisfies readonly number[];"
        );
        // Object literals ending with `}` on the same line before `as const`
        // must be stripped by `const_assertion_normalization`, while a block
        // followed by ASI `as\nconst x = 2` or newline-prefixed `as const` stays intact.
        assert_eq!(
            strip_const_assertions("const x = {} as const;"),
            "const x = {};"
        );
        assert_eq!(
            strip_const_assertions("const x = {\n  a: 1\n} as const;"),
            "const x = {\n  a: 1\n};"
        );
        let block_as_asi = "let as = 1; { foo(); } as\nconst x = 2;\n";
        assert_eq!(strip_const_assertions(block_as_asi), block_as_asi);
        let newline_as_const = "const x = {}\nas const;\n";
        assert_eq!(strip_const_assertions(newline_as_const), newline_as_const);

        // `abstract\nclass` is ASI + class declaration (TS `[no LineTerminator here]`).
        let abs_asi = "let abstract = 1;\nabstract\nclass C {}\n";
        assert_eq!(lower_abstract_class_keywords(abs_asi), abs_asi);
        assert_eq!(
            lower_abstract_class_keywords("abstract class Base {}"),
            "class Base {}"
        );

        // Multi-line `implements` with `{` inside a block comment (both before and after
        // `implements`), parenthesized object literal in `extends`, generic object constraint,
        // and `=>` inside generic args.
        let impl_src = "class Service /* { */ extends mixin({ a: 1 })\n  implements /* { */ Disposable, Mapper<(x: number) => string> {\n  run() { return 1; }\n}";
        let stripped = strip_implements_clauses(impl_src);
        assert!(
            !stripped.contains("implements") && !stripped.contains("Disposable"),
            "multi-line implements clause with comment brace should be stripped: {stripped:?}"
        );
        let parser = CanonicalEs2020Parser;
        crate::parser::Es2020Parser::parse(&parser, stripped.as_str(), ParseGoal::Script)
            .expect("stripped multi-line implements class must parse as valid ES2020");

        let generic_constraint_impl = "if (a < b) { class Boxed<T extends { a: number }> implements Disposable { run() {} } }";
        let stripped_generic = strip_implements_clauses(generic_constraint_impl);
        assert!(
            !stripped_generic.contains("implements") && !stripped_generic.contains("Disposable"),
            "generic constraint braces must not break class header detection: {stripped_generic:?}"
        );

        // Object properties `{ class: implements }`, `{ class, implements }` and member `obj.class`
        // are NOT class headers.
        let obj_prop = "const obj = { class: implements }; function f() {}";
        assert_eq!(strip_implements_clauses(obj_prop), obj_prop);
        let obj_shorthand = "const obj = { class, implements }; function f() {}";
        assert_eq!(strip_implements_clauses(obj_shorthand), obj_shorthand);
        let member_access = "const x = obj.class\nconst implements = 1; function f() {}";
        assert_eq!(strip_implements_clauses(member_access), member_access);
    }
}
