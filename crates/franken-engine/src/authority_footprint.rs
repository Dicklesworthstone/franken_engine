//! Per-span authority-footprint analyzer (E5.T1, `bd-fqlfw.5.1`).
//!
//! This module backs `frankenctl check <file>`: it parses a JS/TS source file,
//! lowers it to IR2, and projects the capability + IFC facts the lowering
//! pipeline already computes back onto source spans (`bd-fqlfw.1` span
//! provenance). The output is the **inferred authority footprint for the
//! SUPPORTED syntax of the file** — never a proof of noninterference for
//! arbitrary JS/TS. By construction the analyzer and the runtime enforcer share
//! a single source of truth (`lowering_pipeline::lower_ir0_to_ir3`), so a wrong
//! diagnostic is a UX bug, not a soundness regression.
//!
//! Three classes of fact are surfaced:
//!
//! 1. **Ambient-authority violations.** Lowering applies a deny-by-default
//!    (empty) ambient-authority profile, so any raw ambient access (`eval`,
//!    `process.env`, `require`, `fetch`, `crypto`) is rejected at the lowering
//!    boundary with a concrete [`SourceSpan`] and an implied effect. The
//!    analyzer reports the first such rejection as `error[FE-CAP-0001]` with the
//!    accessor, span, and the [`RuntimeCapability`] that would have to be
//!    granted to mediate it. (Lowering fail-closes on the *first* violation, so
//!    a file is re-checked after each is resolved — this is documented in the
//!    report so the count is never read as "only one exists".) The commands
//!    that execute a program let it name `process` and check each use, so
//!    this finding says what a file asks for, not that it cannot run.
//! 2. **IFC findings.** When a file lowers cleanly, the IR2 flow-proof artifact
//!    carries denied flows (`error[FE-CAP-0002]`) and required-declassification
//!    obligations (`error[FE-CAP-0003]`), each projected back to the emitting
//!    op's span. A flow the analysis cannot follow is `error[FE-CAP-0005]`: the
//!    program runs, and the sink checks the label the data has then.
//! 3. **Minimal capability footprint.** The capabilities required by the
//!    supported hostcall edges, with their exact call sites, plus a
//!    least-authority suggestion.
//!
//! Source-only reports depend on `(source, source_label, parse_goal)`; optional
//! capability preflight also binds the selected policy and grants. Reports carry
//! no wall-clock or host facts, so JSON is deterministic and content-addressed.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ast::{ImportClause, ParseGoal, SourceSpan, Statement, SyntaxTree};
use crate::capability::RuntimeCapability;
use crate::effect_set::EffectKind;
use crate::ifc_artifacts::Label;
use crate::ir_contract::{Ir0Module, Ir1Literal, Ir1Op, Ir1PropertyKey, Ir2Module};
use crate::js_string::JsString;
use crate::jsx_tsx_parser::JsxRuntimeMode;
use crate::lowering_pipeline::{
    EVAL_VALUE_CAPABILITY, Ir2FlowProofArtifact, LoweringContext, LoweringPipelineError,
    ModuleLoad, crypto_method_capability, has_ambient_fs_require, lower_ir0_to_ir3, module_loads,
};
use crate::parser::{CanonicalEs2020Parser, ParserOptions, source_has_use_strict_directive};
use crate::react_compilation_pipeline::{
    ReactCompileConfig, ReactInputLanguage, compile_react_module,
};
use crate::react_jsx_lowering::{BuildMode, LoweringDiagnosticSeverity, ReactLoweringConfig};
use crate::static_semantics::first_early_error;
use crate::ts_normalization::prepare_source_entry_for_public_entrypoints;

/// Schema id stamped on every emitted report and `run_manifest.json`.
pub const AUTHORITY_FOOTPRINT_SCHEMA_VERSION: &str = "franken-engine.authority-footprint.v1";

/// On-thesis wording discipline (E5): the footprint is for supported syntax and
/// fail-closes on anything it cannot analyze. It is never a noninterference proof.
pub const AUTHORITY_FOOTPRINT_DISCLAIMER: &str = "inferred authority footprint for SUPPORTED syntax; \
not a proof of noninterference for arbitrary JS/TS. Unanalyzable constructs fail closed.";

// Deterministic identity used for the analysis lowering pass. `check` is a
// static, side-effect-free analysis, so these are fixed (never wall-clock or
// per-invocation) to keep the report content-addressable.
const CHECK_TRACE_ID: &str = "trace-frankenctl-check";
const CHECK_DECISION_ID: &str = "decision-frankenctl-check";
const CHECK_POLICY_ID: &str = "frankenctl.check.v1";

// ---------------------------------------------------------------------------
// SourceLocation
// ---------------------------------------------------------------------------

/// A 1-based source location projected from a [`SourceSpan`]. Line/column are
/// 1-based to match parser span output (`span_provenance_goldens` asserts
/// `start_line >= 1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceLocation {
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
}

impl From<SourceSpan> for SourceLocation {
    fn from(span: SourceSpan) -> Self {
        Self {
            start_line: span.start_line,
            start_column: span.start_column,
            end_line: span.end_line,
            end_column: span.end_column,
        }
    }
}

impl std::fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "L{}:{}", self.start_line, self.start_column)
    }
}

// ---------------------------------------------------------------------------
// CheckFindingKind / CheckFinding
// ---------------------------------------------------------------------------

/// Class of a `check` finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckFindingKind {
    /// A raw ambient-authority access, which the default profile rejects at
    /// the lowering boundary.
    AmbientAuthorityViolation,
    /// An IFC flow denied by the flow lattice (secret reaching an open sink).
    UnauthorizedFlow,
    /// An IFC flow permitted only with a signed declassification receipt.
    DeclassificationRequired,
    /// A capability required by a supported operation is absent from the selected policy.
    PolicyDeniedCapability,
    /// An IFC flow whose data the analyzer cannot follow: the sink decides at run time.
    FlowCheckedAtRunTime,
}

impl CheckFindingKind {
    /// Stable `error[FE-CAP-…]` code for this finding class.
    pub const fn error_code(self) -> &'static str {
        match self {
            Self::AmbientAuthorityViolation => "FE-CAP-0001",
            Self::UnauthorizedFlow => "FE-CAP-0002",
            Self::DeclassificationRequired => "FE-CAP-0003",
            Self::PolicyDeniedCapability => "FE-CAP-0004",
            Self::FlowCheckedAtRunTime => "FE-CAP-0005",
        }
    }
}

/// Soundness confidence of a finding (E5.T4 wording discipline).
///
/// Findings follow either the lowering enforcer or an exact capability check
/// against the selected grants, and are [`Definite`]. A construct the analyzer
/// cannot read is fail-closed at the report level (`analysis_completeness`). A
/// flow it can read but not decide is [`Undetermined`]: not a leak it found, and
/// not a proof that there is none. The variant is recorded explicitly on each
/// finding so output can never be misread as a heuristic guess.
///
/// [`Definite`]: FindingConfidence::Definite
/// [`Undetermined`]: FindingConfidence::Undetermined
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    /// The lowering enforcer or selected capability policy makes this exact
    /// determination; this is not a heuristic inference.
    Definite,
    /// The label of the data depends on code the analyzer cannot follow, so
    /// only the run-time check can decide ([`CheckFindingKind::FlowCheckedAtRunTime`]).
    Undetermined,
}

/// A single `check` finding, span-accurate where the source carries a span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    /// `error[FE-CAP-…]` code (mirrors [`CheckFindingKind::error_code`]).
    pub error_code: String,
    /// Finding class.
    pub kind: CheckFindingKind,
    /// Soundness confidence, recorded per finding so the output cannot be read
    /// as a heuristic guess (E5.T4).
    pub confidence: FindingConfidence,
    /// Human-readable diagnostic message.
    pub message: String,
    /// The offending accessor as written in source (`process.env`, `eval`, …),
    /// when applicable.
    pub accessor: Option<String>,
    /// The capability a grant would have to include to mediate this access.
    pub implied_capability: Option<RuntimeCapability>,
    /// Source location of the finding, when a span is available. `None` for
    /// bare-identifier accessors that carry no span yet (`bd-fqlfw.1.1`).
    pub location: Option<SourceLocation>,
}

// ---------------------------------------------------------------------------
// CapabilityRequirement
// ---------------------------------------------------------------------------

/// One capability the file requires, with the exact call sites that demand it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRequirement {
    /// Typed capability, when the raw tag maps to one.
    pub capability: Option<RuntimeCapability>,
    /// Raw capability tag as the lowering pipeline recorded it (`env_read`,
    /// `builtin:MathPI`, …). Always present; the authority of record.
    pub capability_tag: String,
    /// Source locations (sorted, deduped) where this capability is demanded.
    pub call_sites: Vec<SourceLocation>,
}

/// Capability preflight policy and its denied requirements.
///
/// This assessment concerns capability admission only. It does not promise
/// successful execution, provider availability, or satisfaction of runtime limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckCapabilityPolicy {
    pub policy_id: String,
    pub granted_capabilities: BTreeSet<RuntimeCapability>,
    pub denied_requirements: Vec<CapabilityRequirement>,
}

// ---------------------------------------------------------------------------
// AuthorityFootprintReport
// ---------------------------------------------------------------------------

/// Coarse outcome of a `check` run, used to derive the process exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckOutcome {
    /// File analyzed cleanly with no violations.
    Clean,
    /// File analyzed but at least one authority/IFC finding was raised.
    FindingsPresent,
    /// File could not be analyzed (parse error or unsupported construct). The
    /// fail-closed posture: refuse to emit a footprint we cannot justify.
    Unanalyzable,
}

impl CheckOutcome {
    /// Process exit code: `0` clean, `1` findings, `2` unanalyzable.
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Clean => 0,
            Self::FindingsPresent => 1,
            Self::Unanalyzable => 2,
        }
    }
}

/// Explicit completeness marker (E5.T4): how much of the file the analyzer
/// actually covered. The footprint must never be read as exhaustive when it is
/// not, so the boundary is surfaced rather than implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisCompleteness {
    /// The whole file lowered to IR2; the footprint is exhaustive for the
    /// supported syntax of this file.
    Complete,
    /// Lowering fail-closed at the first ambient-authority violation; constructs
    /// *after* that point were not analyzed. Re-run after resolving it to
    /// surface any further footprint.
    BoundedAtFirstViolation,
    /// The file could not be analyzed at all (parse error / unsupported
    /// construct); no footprint is asserted.
    Unanalyzable,
}

impl AnalysisCompleteness {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::BoundedAtFirstViolation => "bounded_at_first_violation",
            Self::Unanalyzable => "unanalyzable",
        }
    }
}

/// The full per-file authority-footprint report. Serialized form is a pure
/// function of the inputs (no wall-clock / host facts) so `--format json` is
/// deterministic and `report_sha256` content-addresses the body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityFootprintReport {
    pub schema_version: String,
    pub source_path: String,
    pub source_sha256: String,
    pub parse_goal: String,
    pub disclaimer: String,
    /// Explicit boundary of what was analyzed (E5.T4 completeness marker).
    pub analysis_completeness: AnalysisCompleteness,
    /// Whether the file could be analyzed at all. `false` ⇒ fail-closed.
    pub analyzable: bool,
    /// Why analysis failed closed, when `!analyzable`.
    pub fail_closed_reason: Option<String>,
    /// Minimal capability footprint with call sites (sorted by tag).
    pub required_capabilities: Vec<CapabilityRequirement>,
    /// Optional selected capability policy. Source-only analysis leaves this absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_policy: Option<CheckCapabilityPolicy>,
    /// Ambient-authority, IFC, and selected-policy findings.
    pub findings: Vec<CheckFinding>,
    /// Least-authority guidance for the operator.
    pub least_authority_suggestion: String,
    /// SHA-256 over the canonical body (with this field blank). Content address.
    pub report_sha256: String,
}

impl AuthorityFootprintReport {
    /// Assess the inferred requirements against explicit runtime capability grants.
    ///
    /// The source-only analyzer remains policy-independent. Reassessment replaces
    /// only policy findings and never clears ambient-authority or IFC refusals.
    pub fn with_capability_policy(
        mut self,
        policy_id: impl Into<String>,
        granted_capabilities: BTreeSet<RuntimeCapability>,
    ) -> Self {
        let policy_id = policy_id.into();
        self.findings
            .retain(|finding| finding.kind != CheckFindingKind::PolicyDeniedCapability);
        let mut denied_requirements: Vec<_> = self
            .required_capabilities
            .iter()
            .filter(|requirement| {
                // Registered internal operations can require no authority.
                // An unknown contract is different, even when the footprint's
                // best-effort prefix mapping offers a typed capability hint.
                match crate::capability::hostcall_registry_row(&requirement.capability_tag) {
                    Some(row) => row
                        .authority
                        .is_some_and(|capability| !granted_capabilities.contains(&capability)),
                    None => true,
                }
            })
            .cloned()
            .collect();
        denied_requirements.sort_by(|a, b| a.capability_tag.cmp(&b.capability_tag));
        denied_requirements.dedup();
        let mut reported_sites = BTreeSet::new();
        for requirement in &denied_requirements {
            let required_capability =
                crate::capability::hostcall_registry_row(&requirement.capability_tag)
                    .and_then(|row| row.authority);
            let sites: Vec<_> = if requirement.call_sites.is_empty() {
                vec![None]
            } else {
                requirement.call_sites.iter().cloned().map(Some).collect()
            };
            for location in sites {
                let identity = required_capability
                    .map(|capability| capability.to_string())
                    .unwrap_or_else(|| requirement.capability_tag.clone());
                if !reported_sites.insert((identity, location.clone()))
                    || self.findings.iter().any(|finding| {
                        finding.kind == CheckFindingKind::AmbientAuthorityViolation
                            && finding.implied_capability == required_capability
                            && finding.location == location
                    })
                {
                    continue;
                }
                let message = match required_capability {
                    Some(capability) => format!(
                        "capability `{capability}` required by `{}` is not granted by policy `{policy_id}`",
                        requirement.capability_tag
                    ),
                    None => format!(
                        "operation `{}` has no known runtime capability contract and is denied by policy `{policy_id}`",
                        requirement.capability_tag
                    ),
                };
                self.findings.push(CheckFinding {
                    error_code: CheckFindingKind::PolicyDeniedCapability
                        .error_code()
                        .to_string(),
                    kind: CheckFindingKind::PolicyDeniedCapability,
                    confidence: FindingConfidence::Definite,
                    message,
                    accessor: Some(requirement.capability_tag.clone()),
                    implied_capability: required_capability,
                    location,
                });
            }
        }
        self.capability_policy = Some(CheckCapabilityPolicy {
            policy_id,
            granted_capabilities,
            denied_requirements,
        });
        self.finalize()
    }

    /// Coarse outcome (drives exit code).
    pub fn outcome(&self) -> CheckOutcome {
        if !self.analyzable {
            CheckOutcome::Unanalyzable
        } else if self.findings.is_empty() {
            CheckOutcome::Clean
        } else {
            CheckOutcome::FindingsPresent
        }
    }

    /// Finalize: sort for determinism and stamp the content hash.
    fn finalize(mut self) -> Self {
        self.required_capabilities
            .sort_by(|a, b| a.capability_tag.cmp(&b.capability_tag));
        self.required_capabilities.dedup();
        self.report_sha256.clear();
        let body = serde_json::to_vec(&self).unwrap_or_default();
        self.report_sha256 = hex::encode(Sha256::digest(&body));
        self
    }

    /// Render a compact human-readable report for the terminal.
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("authority footprint: {}\n", self.source_path));
        out.push_str(&format!("  ({})\n", self.disclaimer));
        out.push_str(&format!(
            "  completeness: {}\n",
            self.analysis_completeness.as_str()
        ));
        if let Some(policy) = &self.capability_policy {
            out.push_str(&format!(
                "  capability policy: {} ({} grants; capability preflight only)\n",
                policy.policy_id,
                policy.granted_capabilities.len()
            ));
        }
        if !self.analyzable {
            out.push_str(&format!(
                "  status: UNANALYZABLE (fail-closed) — {}\n",
                self.fail_closed_reason.as_deref().unwrap_or("unknown")
            ));
            return out;
        }
        if self.analysis_completeness == AnalysisCompleteness::BoundedAtFirstViolation {
            out.push_str(
                "  note: analysis bounded at the first ambient-authority violation; constructs after it are unanalyzed — re-run after resolving it.\n",
            );
        }
        if self.required_capabilities.is_empty() {
            out.push_str("  minimal capabilities: <none> (pure computation)\n");
        } else {
            out.push_str("  minimal capabilities:\n");
            for req in &self.required_capabilities {
                let typed = req
                    .capability
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                let sites: Vec<String> = req.call_sites.iter().map(|s| s.to_string()).collect();
                out.push_str(&format!(
                    "    - {}{} @ {}\n",
                    req.capability_tag,
                    typed,
                    if sites.is_empty() {
                        "<no span>".to_string()
                    } else {
                        sites.join(", ")
                    }
                ));
            }
        }
        if self.findings.is_empty() {
            out.push_str("  findings: none\n");
        } else {
            out.push_str(&format!("  findings: {}\n", self.findings.len()));
            for finding in &self.findings {
                let loc = finding
                    .location
                    .as_ref()
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "<no span>".to_string());
                out.push_str(&format!(
                    "    error[{}] @ {}: {}\n",
                    finding.error_code, loc, finding.message
                ));
            }
        }
        out.push_str(&format!(
            "  suggestion: {}\n",
            self.least_authority_suggestion
        ));
        out
    }
}

// ---------------------------------------------------------------------------
// EffectKind -> RuntimeCapability
// ---------------------------------------------------------------------------

/// Map the lowering-time ambient effect to the typed capability a grant would
/// have to include to mediate it. `EnvWrite`, `Global`, and `ProcessShapeRead`
/// have no dedicated capability today and map to the closest enforced one; this
/// is the implied-grant surface, documented so the mapping is auditable.
pub fn capability_for_effect(effect: EffectKind) -> RuntimeCapability {
    match effect {
        EffectKind::FsRead => RuntimeCapability::FsRead,
        EffectKind::FsWrite => RuntimeCapability::FsWrite,
        EffectKind::NetConnect | EffectKind::NetListen => RuntimeCapability::NetworkEgress,
        EffectKind::ProcSpawn => RuntimeCapability::ProcessSpawn,
        EffectKind::EnvRead | EffectKind::EnvWrite => RuntimeCapability::EnvRead,
        // A benign `process`-shape read (argv / platform / version / pid) has no
        // dedicated capability today; it is env-adjacent ambient authority, so it
        // maps to the closest enforced one (`EnvRead`). This is the implied-grant
        // surface, documented above so the mapping stays auditable.
        EffectKind::ProcessShapeRead => RuntimeCapability::EnvRead,
        EffectKind::PolicyRequest => RuntimeCapability::PolicyRead,
        EffectKind::Eval => RuntimeCapability::VmDispatch,
        EffectKind::Global => RuntimeCapability::Builtin,
        EffectKind::ClockRead => RuntimeCapability::Timer,
        EffectKind::RandomRead => RuntimeCapability::RandomRead,
    }
}

/// Use the same exact authority contract as runtime dispatch. Builtin-named
/// operations can require Timer, RandomRead or other specific grants; their
/// textual prefix is not an authority proof. Retain the legacy best-effort
/// mapping only for tags outside the registry, with the raw tag still recorded.
fn capability_for_tag(tag: &str) -> Option<RuntimeCapability> {
    if tag == EVAL_VALUE_CAPABILITY {
        return Some(RuntimeCapability::VmDispatch);
    }
    if let Some(row) = crate::capability::hostcall_registry_row(tag) {
        return row.authority;
    }
    RuntimeCapability::from_tag_str(tag).or_else(|| {
        tag.split(':')
            .next()
            .and_then(RuntimeCapability::from_tag_str)
    })
}

/// Detect top-level ESM imports targeting restricted host-authority Node built-ins
/// that are not mediated by first-class safe facades. Returns the first restricted
/// `(EffectKind, accessor, SourceSpan)` so `frankenctl check` reports an exact
/// `FE-CAP-0001` violation instead of returning a false-negative `Clean` verdict.
fn detect_restricted_host_module_import(
    tree: &SyntaxTree,
) -> Option<(EffectKind, String, SourceSpan)> {
    for statement in &tree.body {
        if let Statement::Import(import) = statement {
            let raw = import.source.as_utf8_projection();
            let effect = restricted_host_module_effect(raw).or_else(|| {
                (core_module_name(raw) == "module" && reaches_create_require(&import.clause))
                    .then_some(EffectKind::FsRead)
            });
            if let Some(required_effect) = effect {
                return Some((required_effect, format!("import \"{raw}\""), import.span));
            }
        }
    }
    None
}

fn core_module_name(specifier: &str) -> &str {
    specifier.strip_prefix("node:").unwrap_or(specifier)
}

/// The authority that a core module object may exercise.
fn restricted_host_module_effect(specifier: &str) -> Option<EffectKind> {
    match core_module_name(specifier) {
        "child_process" | "worker_threads" | "cluster" => Some(EffectKind::ProcSpawn),
        "net" | "http" | "https" | "http2" | "dns" | "dgram" | "tls" => {
            Some(EffectKind::NetConnect)
        }
        "vm" | "inspector" => Some(EffectKind::Eval),
        _ => None,
    }
}

/// `createRequire` of the core module `module` returns a `require` that loads
/// any module. `Module` is the module object itself.
fn reaches_create_require(clause: &ImportClause) -> bool {
    match clause {
        ImportClause::SideEffect => false,
        ImportClause::Named { specifiers } => specifiers.iter().any(|item| {
            matches!(
                item.import_name.as_str(),
                "createRequire" | "default" | "Module"
            )
        }),
        _ => true,
    }
}

/// The first `import()` whose module object could exercise authority that no
/// later operation names. A computed name could be any module, so it counts
/// like a computed `require`.
fn restricted_module_load(
    loads: &[ModuleLoad],
) -> Option<(EffectKind, String, Option<SourceSpan>)> {
    loads.iter().find_map(|(name, span)| {
        let Some(name) = name else {
            return Some((EffectKind::FsRead, "import()".to_string(), *span));
        };
        let name = name.as_utf8_projection();
        let effect =
            restricted_host_module_effect(name).or_else(|| match core_module_name(name) {
                "fs" | "fs/promises" | "module" => Some(EffectKind::FsRead),
                _ => None,
            })?;
        Some((effect, format!("import(\"{name}\")"), *span))
    })
}

/// Whether the program may hold the module object of `crypto`, whose methods
/// that read randomness are checked only when called.
fn may_hold_crypto_module(tree: &SyntaxTree, loads: &[ModuleLoad]) -> bool {
    let is_crypto = |name: &JsString| core_module_name(name.as_utf8_projection()) == "crypto";
    loads
        .iter()
        .any(|(name, _)| name.as_ref().is_some_and(is_crypto))
        || tree.body.iter().any(
            |statement| matches!(statement, Statement::Import(import) if is_crypto(&import.source)),
        )
}

// ---------------------------------------------------------------------------
// React JSX/TSX detection + Source Map v3 span remapping
// ---------------------------------------------------------------------------

/// Infer the React JSX/TSX input language from a file path or `file://` URI
/// (stripping any `?query` or `#fragment` suffix).
pub fn react_language_for_source_label(source_label: &str) -> Option<ReactInputLanguage> {
    let stripped = source_label
        .split(['?', '#'])
        .next()
        .unwrap_or(source_label);
    let lower = stripped.to_ascii_lowercase();
    if lower.ends_with(".tsx") {
        Some(ReactInputLanguage::Tsx)
    } else if lower.ends_with(".jsx") {
        Some(ReactInputLanguage::Jsx)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct SourceMapSegment {
    generated_column: u64,
    original: Option<(u64, u64)>,
}

/// Minimal Source Map v3 VLQ lookup table used to project lowered JSX/TSX
/// diagnostics and capability call sites back onto the original `.jsx`/`.tsx`
/// line/column coordinates.
#[derive(Debug, Default)]
struct SourceMapLookup {
    lines: Vec<Vec<SourceMapSegment>>,
}

impl SourceMapLookup {
    fn from_source_map_json(source_map_json: &str) -> Option<Self> {
        let parsed: serde_json::Value = serde_json::from_str(source_map_json).ok()?;
        let mappings = parsed.get("mappings")?.as_str()?;
        let mut lines = Vec::new();
        let mut orig_source: i64 = 0;
        let mut orig_line: i64 = 0;
        let mut orig_col: i64 = 0;

        for line_str in mappings.split(';') {
            let mut gen_col: i64 = 0;
            let mut segments = Vec::new();
            if !line_str.is_empty() {
                for seg in line_str.split(',') {
                    if seg.is_empty() {
                        continue;
                    }
                    let fields = decode_vlq_segment(seg)?;
                    let Some(&gen_col_delta) = fields.first() else {
                        continue;
                    };
                    gen_col = gen_col.checked_add(gen_col_delta)?;
                    if gen_col < 0 {
                        continue;
                    }
                    let original = if fields.len() >= 4 {
                        orig_source = orig_source.checked_add(fields[1])?;
                        orig_line = orig_line.checked_add(fields[2])?;
                        orig_col = orig_col.checked_add(fields[3])?;
                        if orig_source >= 0 && orig_line >= 0 && orig_col >= 0 {
                            Some((orig_line as u64, orig_col as u64))
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    segments.push(SourceMapSegment {
                        generated_column: gen_col as u64,
                        original,
                    });
                }
            }
            segments.sort_by_key(|seg| seg.generated_column);
            lines.push(segments);
        }
        Some(Self { lines })
    }

    fn remap_point(&self, line_1: u64, column_1: u64) -> Option<(u64, u64)> {
        if line_1 == 0 {
            return None;
        }
        let gen_line = usize::try_from(line_1 - 1).ok()?;
        let gen_col = column_1.saturating_sub(1);
        let segments = self.lines.get(gen_line)?;
        let idx = segments.partition_point(|seg| seg.generated_column <= gen_col);
        if idx == 0 {
            return None;
        }
        let seg = segments[idx - 1];
        let (orig_line, orig_col) = seg.original?;
        let col_delta = gen_col.saturating_sub(seg.generated_column);
        Some((
            orig_line.saturating_add(1),
            orig_col.saturating_add(col_delta).saturating_add(1),
        ))
    }

    fn remap_location(&self, location: &SourceLocation) -> SourceLocation {
        let max_mapped_line = self.lines.len() as u64;
        let scan_end = location.end_line.min(max_mapped_line);
        let remapped_start = self
            .remap_point(location.start_line, location.start_column)
            .or_else(|| {
                // If the start line was rewritten by TS type erasure (e.g. a
                // `function Foo(p: Props) {` header), fall back to the first
                // mapped line inside the span so we stay on original coordinates
                // rather than leaking generated line numbers past EOF.
                (location.start_line..=scan_end).find_map(|line| self.remap_point(line, 1))
            });
        let Some((start_line, start_column)) = remapped_start else {
            return location.clone();
        };
        let remapped_end = self
            .remap_point(location.end_line, location.end_column)
            .or_else(|| {
                (location.start_line..=scan_end)
                    .rev()
                    .find_map(|line| self.remap_point(line, 1))
            });
        let (mut end_line, mut end_column) =
            remapped_end.unwrap_or((start_line, start_column.saturating_add(1)));
        if end_line < start_line || (end_line == start_line && end_column <= start_column) {
            end_line = start_line;
            end_column = start_column.saturating_add(1);
        }
        SourceLocation {
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }
}

fn decode_base64_vlq_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_vlq_segment(segment: &str) -> Option<Vec<i64>> {
    let mut values = Vec::new();
    let mut acc: u64 = 0;
    let mut shift: u32 = 0;
    let mut in_value = false;
    for byte in segment.bytes() {
        let digit = u64::from(decode_base64_vlq_digit(byte)?);
        in_value = true;
        if shift >= 60 {
            return None;
        }
        acc |= (digit & 0x1f) << shift;
        if (digit & 0x20) != 0 {
            shift += 5;
        } else {
            let signed = if (acc & 1) == 1 {
                -((acc >> 1) as i64)
            } else {
                (acc >> 1) as i64
            };
            values.push(signed);
            acc = 0;
            shift = 0;
            in_value = false;
        }
    }
    if in_value {
        return None;
    }
    Some(values)
}

fn remap_report_locations(
    mut report: AuthorityFootprintReport,
    source_map: &SourceMapLookup,
) -> AuthorityFootprintReport {
    for finding in &mut report.findings {
        if let Some(loc) = finding.location.as_ref() {
            finding.location = Some(source_map.remap_location(loc));
        }
    }
    for req in &mut report.required_capabilities {
        for site in &mut req.call_sites {
            *site = source_map.remap_location(site);
        }
        req.call_sites.sort();
        req.call_sites.dedup();
    }
    report.finalize()
}

// ---------------------------------------------------------------------------
// analyze_authority_footprint
// ---------------------------------------------------------------------------

/// Analyze a single source file and produce its authority footprint.
///
/// Never panics on malformed input: parse/normalization/lowering failures are
/// reported as a fail-closed (`analyzable = false`) report rather than an error.
pub fn analyze_authority_footprint(
    source: &str,
    source_label: &str,
    parse_goal: ParseGoal,
) -> AuthorityFootprintReport {
    analyze_authority_footprint_with_react_language(
        source,
        source_label,
        parse_goal,
        react_language_for_source_label(source_label),
    )
}

/// Analyze the entry file of a run. A script with a top-level `return` does not
/// start, so it is not analyzable. The other entry points here cannot tell a
/// script from a CommonJS module, where that `return` is valid, and allow it.
pub fn analyze_entry_authority_footprint(
    source: &str,
    source_label: &str,
    parse_goal: ParseGoal,
    commonjs_entry: bool,
    parser_options: &ParserOptions,
) -> AuthorityFootprintReport {
    analyze_source(
        source,
        source_label,
        parse_goal,
        commonjs_entry,
        react_language_for_source_label(source_label),
        parser_options,
    )
}

/// Analyze a single source file with an explicit optional React JSX/TSX
/// language override (used by `franken-lsp` when `languageId` is
/// `"javascriptreact"` or `"typescriptreact"` even without a `.jsx`/`.tsx`
/// filename suffix).
pub fn analyze_authority_footprint_with_react_language(
    source: &str,
    source_label: &str,
    parse_goal: ParseGoal,
    react_language: Option<ReactInputLanguage>,
) -> AuthorityFootprintReport {
    analyze_source(
        source,
        source_label,
        parse_goal,
        true,
        react_language,
        &ParserOptions::for_programs(),
    )
}

fn analyze_source(
    source: &str,
    source_label: &str,
    parse_goal: ParseGoal,
    commonjs: bool,
    react_language: Option<ReactInputLanguage>,
    parser_options: &ParserOptions,
) -> AuthorityFootprintReport {
    let source_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
    let base = |analyzable: bool| AuthorityFootprintReport {
        schema_version: AUTHORITY_FOOTPRINT_SCHEMA_VERSION.to_string(),
        source_path: source_label.to_string(),
        source_sha256: source_sha256.clone(),
        parse_goal: parse_goal.as_str().to_string(),
        disclaimer: AUTHORITY_FOOTPRINT_DISCLAIMER.to_string(),
        analysis_completeness: if analyzable {
            AnalysisCompleteness::Complete
        } else {
            AnalysisCompleteness::Unanalyzable
        },
        analyzable,
        fail_closed_reason: None,
        required_capabilities: Vec::new(),
        capability_policy: None,
        findings: Vec::new(),
        least_authority_suggestion: String::new(),
        report_sha256: String::new(),
    };
    let fail_closed = |reason: String| {
        let mut report = base(false);
        report.fail_closed_reason = Some(reason.clone());
        report.least_authority_suggestion = format!(
            "cannot infer a footprint: {reason}. Resolve the construct or narrow the file, then re-run `frankenctl check`."
        );
        report.finalize()
    };

    let (prepared_source, typed_hostcall_annotations, source_map_lookup) = if let Some(react_lang) =
        react_language
    {
        let react_config = ReactCompileConfig {
            lowering_config: ReactLoweringConfig {
                runtime_mode: JsxRuntimeMode::Classic,
                build_mode: BuildMode::Production,
                emit_self: false,
                emit_source: false,
                ..ReactLoweringConfig::default()
            },
            generate_source_maps: true,
            ..ReactCompileConfig::default()
        };
        let compiled = match compile_react_module(source, react_lang, &react_config) {
            Ok(result) => result,
            Err(error) => return fail_closed(format!("jsx/tsx compilation failed: {error}")),
        };
        if let Some(error_diag) = compiled
            .diagnostics
            .iter()
            .find(|diag| diag.severity == LoweringDiagnosticSeverity::Error)
        {
            return fail_closed(format!(
                "jsx/tsx lowering error [{}]: {}",
                error_diag.code, error_diag.message
            ));
        }
        let lookup = compiled
            .source_map
            .as_deref()
            .and_then(SourceMapLookup::from_source_map_json);
        let generated =
            if parse_goal == ParseGoal::Script && compiled.generated_code.trim() == "export {};" {
                ";\n".to_string()
            } else {
                compiled.generated_code
            };
        (generated, compiled.typed_hostcall_annotations, lookup)
    } else {
        let prepared = match prepare_source_entry_for_public_entrypoints(
            source,
            source_label,
            CHECK_TRACE_ID,
            CHECK_DECISION_ID,
            CHECK_POLICY_ID,
        ) {
            Ok(prepared) => prepared,
            Err(error) => return fail_closed(format!("source ingestion failed: {error}")),
        };
        // Use the runtime's exact normalized call sites. Lexically shadowed
        // guest functions do not contribute host authority to the report.
        let typed_hostcall_annotations = prepared
            .normalization_output
            .as_ref()
            .map(|output| output.typed_hostcall_annotations.clone());
        (prepared.prepared_source, typed_hostcall_annotations, None)
    };

    let parser = CanonicalEs2020Parser;
    let (parse_result, _event_ir) =
        parser.parse_with_event_ir(prepared_source.as_str(), parse_goal, parser_options);
    let mut syntax_tree = match parse_result {
        Ok(tree) => tree,
        Err(error) => return fail_closed(format!("parse failed: {error}")),
    };
    let script_strict = parse_goal == ParseGoal::Module
        || source_has_use_strict_directive(&prepared_source, parse_goal);
    if let Some(error) = first_early_error(&syntax_tree, script_strict, commonjs) {
        let error = error.into_parse_error(source_label);
        return fail_closed(format!("parse failed: {error}"));
    }

    // First-class fs module objects are a runtime facade, but the static check
    // historically reports their free CommonJS loader as the bounded ambient
    // authority edge. Ask the same scope-aware rewriter used by execution so
    // shadowed/dynamic loaders are never misclassified. Direct fs calls stay
    // on normal lowering and therefore keep precise FsRead/FsWrite operation
    // capabilities instead of being collapsed to this compatibility finding.
    match has_ambient_fs_require(&syntax_tree) {
        Ok(true) => {
            return report_from_ambient_violation(
                base(true),
                EffectKind::FsRead,
                "require".to_string(),
                None,
            );
        }
        Ok(false) => {}
        Err(error) => {
            return fail_closed(format!("native module analysis failed: {error}"));
        }
    }

    if let Some((required_effect, accessor, span)) =
        detect_restricted_host_module_import(&syntax_tree)
    {
        return report_from_ambient_violation(base(true), required_effect, accessor, Some(span));
    }

    let loads = match module_loads(
        &mut syntax_tree,
        commonjs && parse_goal == ParseGoal::Script,
    ) {
        Ok(loads) => loads,
        Err(error) => return fail_closed(format!("module load analysis failed: {error}")),
    };
    if let Some((required_effect, accessor, span)) = restricted_module_load(&loads) {
        return report_from_ambient_violation(base(true), required_effect, accessor, span);
    }
    let crypto_module = may_hold_crypto_module(&syntax_tree, &loads);

    let ir0 = Ir0Module::from_syntax_tree_with_source(syntax_tree, source_label, &prepared_source);
    let context = LoweringContext::new(
        CHECK_TRACE_ID.to_string(),
        CHECK_DECISION_ID.to_string(),
        CHECK_POLICY_ID.to_string(),
    )
    .with_forbid_dynamic_codegen(true)
    .with_typed_hostcall_annotations(typed_hostcall_annotations);

    #[deny(unreachable_patterns)]
    let report = match lower_ir0_to_ir3(&ir0, &context) {
        Ok(output) => {
            let names = ReadNames::of(&output.ir2, crypto_module);
            match names.module_loader() {
                Some(span) => report_from_ambient_violation(
                    base(true),
                    EffectKind::FsRead,
                    "module.require".to_string(),
                    span,
                ),
                None => report_from_clean_lowering(
                    base(true),
                    &output.ir2,
                    &names,
                    &output.ir2_flow_proof_artifact,
                ),
            }
        }
        Err(LoweringPipelineError::AmbientAuthorityViolation {
            required_effect,
            accessor,
            span,
            ..
        }) => report_from_ambient_violation(base(true), required_effect, accessor, span),
        Err(LoweringPipelineError::UnauthorizedFlow {
            op_index,
            source_label,
            sink_clearance,
            detail,
        }) => report_from_unauthorized_flow(
            base(true),
            op_index,
            source_label,
            sink_clearance,
            detail,
        ),
        Err(
            err @ (LoweringPipelineError::EmptyIr0Body
            | LoweringPipelineError::IrContractValidation { .. }
            | LoweringPipelineError::InvariantViolation { .. }
            | LoweringPipelineError::TypedHostcallContract { .. }
            | LoweringPipelineError::FlowLatticeFailure { .. }
            | LoweringPipelineError::SemanticViolation(_)
            | LoweringPipelineError::UnsupportedSyntax(_)
            | LoweringPipelineError::ValueStackUnderflow
            | LoweringPipelineError::AllocationBudgetExceeded { .. }
            | LoweringPipelineError::TooManyArguments { .. }),
        ) => fail_closed(format!("unsupported or unanalyzable construct: {err}")),
    };

    if let Some(lookup) = source_map_lookup.as_ref() {
        remap_report_locations(report, lookup)
    } else {
        report
    }
}

/// Build the report for a file that hit the fail-closed ambient-authority
/// boundary. The implied capability is the minimal grant; the violation is the
/// single FE-CAP-0001 finding.
fn report_from_ambient_violation(
    mut report: AuthorityFootprintReport,
    required_effect: EffectKind,
    accessor: String,
    span: Option<SourceSpan>,
) -> AuthorityFootprintReport {
    let capability = capability_for_effect(required_effect);
    let location = span.map(SourceLocation::from);

    // Lowering fail-closed at this access, so anything after it is unanalyzed.
    report.analysis_completeness = AnalysisCompleteness::BoundedAtFirstViolation;
    report.findings.push(CheckFinding {
        error_code: CheckFindingKind::AmbientAuthorityViolation
            .error_code()
            .to_string(),
        kind: CheckFindingKind::AmbientAuthorityViolation,
        confidence: FindingConfidence::Definite,
        message: format!(
            "`{accessor}` is ambient authority: it needs the `{required_effect}` effect ({capability}), which a program does not have by default"
        ),
        accessor: Some(accessor.clone()),
        implied_capability: Some(capability),
        location: location.clone(),
    });
    report.required_capabilities.push(CapabilityRequirement {
        capability: Some(capability),
        capability_tag: capability.to_string(),
        call_sites: location.into_iter().collect(),
    });
    report.least_authority_suggestion = format!(
        "mediate `{accessor}` through an explicit `{capability}` capability grant (never widen the ambient profile), or remove the ambient access. Lowering fail-closes on the first ambient violation — re-run `frankenctl check` after resolving this one to surface any others."
    );
    report.finalize()
}

/// Build the report for a file that hit a fail-closed IFC flow violation at
/// lowering time. Surfaces `FE-CAP-0002` (`UnauthorizedFlow`) with exact
/// source/sink labels instead of collapsing the file to `Unanalyzable`.
fn report_from_unauthorized_flow(
    mut report: AuthorityFootprintReport,
    op_index: usize,
    source_label: Label,
    sink_clearance: Label,
    detail: String,
) -> AuthorityFootprintReport {
    report.analysis_completeness = AnalysisCompleteness::BoundedAtFirstViolation;
    report.findings.push(CheckFinding {
        error_code: CheckFindingKind::UnauthorizedFlow.error_code().to_string(),
        kind: CheckFindingKind::UnauthorizedFlow,
        confidence: FindingConfidence::Definite,
        message: format!(
            "unauthorized flow detected at op {op_index}: {source_label:?} -> {sink_clearance:?} ({detail})"
        ),
        accessor: None,
        implied_capability: None,
        location: None,
    });
    report.least_authority_suggestion = format!(
        "remove the forbidden {source_label:?} -> {sink_clearance:?} data flow or mediate it through an explicit signed declassification route (FE-CAP-0003). Lowering fail-closes on the first unauthorized flow — re-run `frankenctl check` after resolving this one to surface any others."
    );
    report.finalize()
}

/// A typed-hostcall capability names a declassification route when the leading
/// segment of its tag is `declassify` (e.g. `declassify.audit`). Such a call is an
/// IFC obligation that the runtime mediates only through a signed declassification
/// receipt, so the analyzer surfaces it as an `FE-CAP-0003` finding.
fn is_declassification_capability(capability: &str) -> bool {
    capability
        .split(['.', ':'])
        .next()
        .is_some_and(|head| head == "declassify")
}

/// What a program reads by name, with where it reads it.
#[derive(Default)]
struct ReadNames<'a> {
    globals: BTreeSet<&'a str>,
    /// Free names used as values; `typeof name` is not such a use.
    values: Vec<(&'a str, Option<SourceSpan>)>,
    properties: Vec<(&'a str, Option<SourceSpan>)>,
    /// Every string literal. In a program that computes the name of some
    /// property it reads, each can be such a name.
    texts: Vec<(&'a str, Option<SourceSpan>)>,
    computes_names: bool,
    /// The literal that the operation just visited loads.
    last_text: Option<&'a str>,
    /// The program may hold the module object of `crypto`.
    crypto_module: bool,
}

impl<'a> ReadNames<'a> {
    fn of(ir2: &'a Ir2Module, crypto_module: bool) -> Self {
        let mut names = Self {
            crypto_module,
            ..Self::default()
        };
        for op in &ir2.ops {
            names.visit(&op.inner, op.span);
        }
        names
    }

    /// Operations inside a function have no span of their own here and take
    /// that of the function.
    fn visit(&mut self, op: &'a Ir1Op, span: Option<SourceSpan>) {
        let last_text = self.last_text.take();
        match op {
            Ir1Op::LoadLiteral {
                value: Ir1Literal::String(text),
            } => {
                self.last_text = text.as_str();
                self.texts.extend(self.last_text.map(|text| (text, span)));
            }
            Ir1Op::LoadName {
                name,
                allow_missing,
            } => {
                self.globals.insert(name);
                if !allow_missing {
                    self.values.push((name, span));
                }
            }
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Static(key),
            } => {
                if let Some(key) = key.as_str() {
                    self.properties.push((key, span));
                }
            }
            // `const { key } = object` loads the key and then reads by it.
            Ir1Op::GetProperty {
                key: Ir1PropertyKey::Dynamic,
            } => match last_text {
                Some(key) => self.properties.push((key, span)),
                None => self.computes_names = true,
            },
            Ir1Op::DeclareFunction { body_ops, .. } | Ir1Op::CreateFunction { body_ops, .. } => {
                for op in body_ops {
                    self.visit(op, span);
                }
                self.last_text = None;
            }
            _ => {}
        }
    }

    /// Operations the runtime checks only when it calls a value it has read:
    /// `fetch`, and the methods of `crypto` that read randomness. No
    /// instruction names them, so without this a program that fetches would be
    /// reported as needing nothing (kbhh6.3).
    ///
    /// A property counts wherever the program also names the object it belongs
    /// to, because the receiver may be an alias. `cache.fetch()` in a program
    /// that never names the global object stays clean.
    ///
    /// `object[name]` counts for each string literal of the program. A name
    /// that the program puts together from parts is not seen.
    fn calls_checked_at_runtime(&self) -> Vec<(&'static str, Option<SourceSpan>)> {
        let properties = || {
            let computed = self.computes_names.then_some(&self.texts);
            self.properties.iter().chain(computed.into_iter().flatten())
        };
        let names_global = ["globalThis", "global"]
            .iter()
            .any(|name| self.globals.contains(name));
        let names_crypto = self.crypto_module
            || self.globals.contains("crypto")
            || names_global && properties().any(|(key, _)| *key == "crypto");
        let values = self
            .values
            .iter()
            .filter(|(name, _)| *name == "fetch")
            .map(|(_, span)| ("net:request", *span));
        let properties = properties().filter_map(|(key, span)| {
            if self.crypto_module
                && let Some(tag) = crypto_method_capability(key)
                && capability_for_tag(tag) == Some(RuntimeCapability::RandomRead)
            {
                return Some((tag, *span));
            }
            let tag = match *key {
                "fetch" if names_global => "net:request",
                "randomUUID" if names_crypto => "builtin:CryptoRandomUUID",
                "getRandomValues" if names_crypto => "builtin:CryptoRandomFillSync",
                "generateKey" if names_crypto => "builtin:SubtleCryptoGenerateKey",
                _ => return None,
            };
            Some((tag, *span))
        });
        values.chain(properties).collect()
    }

    /// `module.require(...)`, which loads what `require` would.
    fn module_loader(&self) -> Option<Option<SourceSpan>> {
        let (_, span) = self
            .properties
            .iter()
            .find(|(key, _)| *key == "require" && self.globals.contains("module"))?;
        Some(*span)
    }
}

/// Build the report for a file that lowered cleanly: project per-op capability
/// requirements and IFC flow facts back onto source spans.
fn report_from_clean_lowering(
    mut report: AuthorityFootprintReport,
    ir2: &Ir2Module,
    names: &ReadNames<'_>,
    flow_proof: &Ir2FlowProofArtifact,
) -> AuthorityFootprintReport {
    // Per-op required capabilities → minimal footprint with call sites.
    let mut requirements: std::collections::BTreeMap<String, Vec<SourceLocation>> =
        std::collections::BTreeMap::new();
    let mut record_requirement = |tag: &str, span: Option<SourceSpan>| {
        // Argument staging checks both the builtin wrapper and its immutable
        // target. Preserve both obligations; classifying only the wrapper as
        // Builtin would hide filesystem/network authority and declassification.
        for capability in std::iter::once(tag).chain(
            tag.strip_prefix(crate::capability::APPLY_HOSTCALL_TARGET_PREFIX)
                .filter(|target| !target.is_empty()),
        ) {
            // Pure ECMAScript language-operation tags (e.g. destructuring,
            // `arguments`, `builtin:IsConsoleIntrinsic`) require zero host
            // authority by construction (matching `capability.rs`,
            // `baseline_interpreter.rs`, and `execution_orchestrator.rs`);
            // exclude them from the static footprint and synthesized witnesses.
            if crate::capability::is_language_operation_tag(capability) {
                continue;
            }
            let entry = requirements.entry(capability.to_string()).or_default();
            if let Some(span) = span {
                entry.push(SourceLocation::from(span));
            }
        }
    };
    for op in &ir2.ops {
        if let Some(tag) = &op.required_capability {
            record_requirement(&tag.0, op.span);
        }
    }
    // Aggregate module-level tags that never landed on a spanned op still count.
    for tag in &ir2.required_capabilities {
        record_requirement(&tag.0, None);
    }
    for (tag, span) in names.calls_checked_at_runtime() {
        record_requirement(tag, span);
    }
    for (tag, mut sites) in requirements {
        sites.sort();
        sites.dedup();
        report.required_capabilities.push(CapabilityRequirement {
            capability: capability_for_tag(&tag),
            capability_tag: tag,
            call_sites: sites,
        });
    }

    // IFC findings from the flow-proof artifact, projected onto op spans.
    let span_for = |op_index: u64| -> Option<SourceLocation> {
        ir2.ops
            .get(op_index as usize)
            .and_then(|op| op.span)
            .map(SourceLocation::from)
    };
    for denied in &flow_proof.denied_flows {
        report.findings.push(CheckFinding {
            error_code: CheckFindingKind::UnauthorizedFlow.error_code().to_string(),
            kind: CheckFindingKind::UnauthorizedFlow,
            confidence: FindingConfidence::Definite,
            message: format!(
                "value labeled {} reaches a sink with clearance {}: {} ({})",
                denied.source_label, denied.sink_clearance, denied.reason, denied.error_code
            ),
            accessor: None,
            implied_capability: None,
            location: span_for(denied.op_index),
        });
    }
    for obligation in &flow_proof.required_declassifications {
        report.findings.push(CheckFinding {
            error_code: CheckFindingKind::DeclassificationRequired
                .error_code()
                .to_string(),
            kind: CheckFindingKind::DeclassificationRequired,
            confidence: FindingConfidence::Definite,
            message: format!(
                "value labeled {} reaches a sink with clearance {}: permitted only under a signed declassification receipt (obligation {})",
                obligation.source_label, obligation.sink_clearance, obligation.obligation_id
            ),
            accessor: None,
            implied_capability: None,
            location: span_for(obligation.op_index),
        });
    }

    for deferred in &flow_proof.deferred_flows {
        report.findings.push(CheckFinding {
            error_code: CheckFindingKind::FlowCheckedAtRunTime
                .error_code()
                .to_string(),
            kind: CheckFindingKind::FlowCheckedAtRunTime,
            confidence: FindingConfidence::Undetermined,
            message: format!(
                "the analyzer cannot tell the label of the data that reaches a sink with clearance {}: the program runs, and this sink refuses the data if its label is higher then",
                deferred.sink_clearance
            ),
            accessor: None,
            implied_capability: None,
            location: span_for(deferred.op_index),
        });
    }

    // Indirect `eval` value reads (`const e = eval`, `(0, eval)(...)`) lower to
    // the inert `EVAL_VALUE_CAPABILITY` sentinel so intrinsic-table modules can
    // still load (bd-9vouw.191), while throwing `EvalError` if called at runtime.
    // Static `check` must surface this dynamic-eval authority surface as a
    // definite FE-CAP-0001 finding rather than returning a false-negative Clean.
    for requirement in &report.required_capabilities {
        if requirement.capability_tag == EVAL_VALUE_CAPABILITY {
            report.findings.push(CheckFinding {
                error_code: CheckFindingKind::AmbientAuthorityViolation
                    .error_code()
                    .to_string(),
                kind: CheckFindingKind::AmbientAuthorityViolation,
                confidence: FindingConfidence::Definite,
                message: format!(
                    "indirect access to `eval` (`{EVAL_VALUE_CAPABILITY}`) touches dynamic code evaluation authority ({}); calling it throws EvalError at runtime unless mediated",
                    RuntimeCapability::VmDispatch
                ),
                accessor: Some("eval".to_string()),
                implied_capability: Some(RuntimeCapability::VmDispatch),
                location: requirement.call_sites.first().cloned(),
            });
        }
    }

    // Hostcalls whose capability names a declassification route are an IFC
    // obligation in their own right: surface them as FE-CAP-0003 so the report (and
    // the package-level intake that aggregates these findings) records the
    // signed-receipt requirement. Only resolved IR requirements count: a local
    // function's erased type argument does not declare ambient authority.
    for requirement in &report.required_capabilities {
        let capability = &requirement.capability_tag;
        let already_recorded = flow_proof
            .required_declassifications
            .iter()
            .any(|ob| ob.capability.as_deref() == Some(capability.as_str()));
        if is_declassification_capability(capability) && !already_recorded {
            report.findings.push(CheckFinding {
                error_code: CheckFindingKind::DeclassificationRequired
                    .error_code()
                    .to_string(),
                kind: CheckFindingKind::DeclassificationRequired,
                confidence: FindingConfidence::Definite,
                message: format!(
                    "typed hostcall `{}` declares a declassification route: permitted only under a signed declassification receipt",
                    capability
                ),
                accessor: None,
                implied_capability: None,
                location: requirement.call_sites.first().cloned(),
            });
        }
    }

    report.least_authority_suggestion = if report.required_capabilities.is_empty() {
        "this file requires no host capabilities for its supported syntax; grant nothing beyond compute-only".to_string()
    } else {
        let tags: Vec<String> = report
            .required_capabilities
            .iter()
            .map(|req| req.capability_tag.clone())
            .collect();
        format!(
            "grant exactly the capabilities this file uses and no more: [{}]",
            tags.join(", ")
        )
    };
    report.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambient_env_possession_is_span_accurate_with_minimal_capability() {
        // Possession of the raw environment stays denied; named reads are
        // explicit EnvRead hostcalls (bd-omckp).
        let source = "const greeting = \"hello\";\nconst secret = process.env;\n";
        let report = analyze_authority_footprint(source, "fixture.js", ParseGoal::Script);

        assert!(
            report.analyzable,
            "ambient read should be analyzable (not a parse error)"
        );
        assert_eq!(report.outcome(), CheckOutcome::FindingsPresent);
        assert_eq!(report.outcome().exit_code(), 1);

        assert_eq!(report.findings.len(), 1, "first ambient violation reported");
        let finding = &report.findings[0];
        assert_eq!(finding.error_code, "FE-CAP-0001");
        assert_eq!(finding.kind, CheckFindingKind::AmbientAuthorityViolation);
        assert_eq!(finding.accessor.as_deref(), Some("process.env"));
        assert_eq!(finding.implied_capability, Some(RuntimeCapability::EnvRead));

        // Span-accurate: the diagnostic points at line 2 where process.env is read.
        let location = finding
            .location
            .as_ref()
            .expect("member access carries a span");
        assert_eq!(location.start_line, 2, "process.env is on line 2");

        // Correct minimal capability set: exactly {EnvRead}.
        assert_eq!(report.required_capabilities.len(), 1);
        assert_eq!(
            report.required_capabilities[0].capability,
            Some(RuntimeCapability::EnvRead)
        );
    }

    #[test]
    fn named_environment_reads_are_denied_by_the_selected_capability_policy() {
        let report = analyze_authority_footprint(
            "42;\nprocess.env.HOME;",
            "named-env.js",
            ParseGoal::Script,
        );
        assert_eq!(report.outcome(), CheckOutcome::Clean);
        assert!(report.capability_policy.is_none());
        let denied = report.clone().with_capability_policy(
            "default",
            crate::capability::CapabilityProfile::engine_core()
                .capabilities()
                .clone(),
        );
        assert_eq!(denied.outcome(), CheckOutcome::FindingsPresent);
        assert_eq!(denied.outcome().exit_code(), 1);
        assert_eq!(denied.analysis_completeness, AnalysisCompleteness::Complete);
        assert_eq!(denied.findings.len(), 1);
        assert_eq!(denied.findings[0].error_code, "FE-CAP-0004");
        assert_eq!(
            denied.findings[0].implied_capability,
            Some(RuntimeCapability::EnvRead)
        );
        assert_eq!(denied.findings[0].location.as_ref().unwrap().start_line, 2);
        assert_eq!(
            denied
                .capability_policy
                .as_ref()
                .unwrap()
                .denied_requirements
                .len(),
            1
        );
        let allowed = report.with_capability_policy(
            "named-environment",
            BTreeSet::from([RuntimeCapability::EnvRead]),
        );
        assert_eq!(allowed.outcome(), CheckOutcome::Clean);
        assert!(
            allowed
                .capability_policy
                .unwrap()
                .denied_requirements
                .is_empty()
        );
    }

    #[test]
    fn policy_assessment_preserves_ambient_findings_and_content_addresses_grants() {
        let report = analyze_authority_footprint("process.env;", "raw-env.js", ParseGoal::Script);
        assert_eq!(report.findings.len(), 1);
        assert!(
            serde_json::to_value(&report)
                .unwrap()
                .get("capability_policy")
                .is_none()
        );
        let denied = report
            .clone()
            .with_capability_policy("strict", BTreeSet::new());
        assert_eq!(
            denied.findings, report.findings,
            "one finding per capability site"
        );
        assert_ne!(denied.report_sha256, report.report_sha256);
        assert_eq!(
            denied.report_sha256,
            denied
                .clone()
                .with_capability_policy("strict", BTreeSet::new())
                .report_sha256
        );
        let allowed = denied
            .with_capability_policy("explicit-env", BTreeSet::from([RuntimeCapability::EnvRead]));
        assert_eq!(
            allowed.findings, report.findings,
            "a grant cannot authorize raw ambient access"
        );
        assert!(
            allowed
                .capability_policy
                .as_ref()
                .unwrap()
                .denied_requirements
                .is_empty()
        );
        assert_eq!(allowed.outcome(), CheckOutcome::FindingsPresent);
    }

    #[test]
    fn registered_authority_free_operations_are_admitted_by_empty_grants() {
        let mut report = analyze_authority_footprint("42;", "internal.js", ParseGoal::Script);
        for tag in [
            "promise:constructor",
            "promise:resolve",
            "promise:reject",
            "promise:then",
            "promise:all",
            crate::capability::GENERATOR_PROLOGUE_CAPABILITY,
            "ifc.check_flow",
        ] {
            let row = crate::capability::hostcall_registry_row(tag).expect("runtime contract");
            assert_eq!(row.authority, None);
            report.required_capabilities.push(CapabilityRequirement {
                capability: capability_for_tag(tag),
                capability_tag: tag.to_string(),
                call_sites: Vec::new(),
            });
        }
        let assessed = report.with_capability_policy("strict", BTreeSet::new());
        assert_eq!(assessed.outcome(), CheckOutcome::Clean, "{assessed:?}");
        assert!(
            assessed
                .capability_policy
                .as_ref()
                .unwrap()
                .denied_requirements
                .is_empty()
        );
        assert_eq!(
            assessed.report_sha256,
            assessed
                .clone()
                .with_capability_policy("strict", BTreeSet::new())
                .report_sha256
        );
    }

    #[test]
    fn unknown_capability_contracts_and_aliases_fail_closed_without_duplicate_sites() {
        let location = SourceLocation {
            start_line: 1,
            start_column: 1,
            end_line: 1,
            end_column: 3,
        };
        let mut report = analyze_authority_footprint("42;", "contracts.js", ParseGoal::Script);
        report.required_capabilities = vec![
            CapabilityRequirement {
                capability: None,
                capability_tag: "unregistered:effect".to_string(),
                call_sites: vec![location.clone()],
            },
            CapabilityRequirement {
                capability: capability_for_tag("fs:unregistered"),
                capability_tag: "fs:unregistered".to_string(),
                call_sites: vec![location.clone()],
            },
            CapabilityRequirement {
                capability: Some(RuntimeCapability::EnvRead),
                capability_tag: "env:read".to_string(),
                call_sites: vec![location.clone()],
            },
            CapabilityRequirement {
                capability: Some(RuntimeCapability::EnvRead),
                capability_tag: "env.read".to_string(),
                call_sites: vec![location],
            },
        ];
        let denied = report.with_capability_policy("strict", BTreeSet::new());
        assert_eq!(
            denied.findings.len(),
            3,
            "two unknown contracts and one typed requirement"
        );
        let allowed = denied.with_capability_policy(
            "all-known",
            crate::capability::CapabilityProfile::full()
                .capabilities()
                .clone(),
        );
        assert_eq!(allowed.findings.len(), 2);
        assert_eq!(
            allowed.findings[0].accessor.as_deref(),
            Some("fs:unregistered")
        );
        assert_eq!(
            allowed.findings[1].accessor.as_deref(),
            Some("unregistered:effect")
        );
        assert!(allowed.findings.iter().all(|finding| {
            finding.implied_capability.is_none()
                && finding
                    .message
                    .contains("no known runtime capability contract")
        }));
        assert_eq!(allowed.outcome(), CheckOutcome::FindingsPresent);
    }

    #[test]
    fn json_report_is_deterministic_and_content_addressed() {
        let source = "const secret = process.env.TOKEN;\n";
        let first = analyze_authority_footprint(source, "fixture.js", ParseGoal::Script);
        let second = analyze_authority_footprint(source, "fixture.js", ParseGoal::Script);

        let first_json = serde_json::to_string(&first).expect("serialize");
        let second_json = serde_json::to_string(&second).expect("serialize");
        assert_eq!(
            first_json, second_json,
            "--format json must be byte-deterministic"
        );
        assert!(
            !first.report_sha256.is_empty(),
            "report is content-addressed"
        );
        assert_eq!(first.report_sha256, second.report_sha256);

        // report_sha256 actually covers the body: a different source changes it.
        let other = analyze_authority_footprint(
            "const x = require(\"fs\");\n",
            "fixture.js",
            ParseGoal::Script,
        );
        assert_ne!(first.report_sha256, other.report_sha256);
    }

    #[test]
    fn require_maps_to_fs_read_capability() {
        let source = "const fs = require(\"fs\");\n";
        let report = analyze_authority_footprint(source, "mod.js", ParseGoal::Script);
        assert!(report.analyzable);
        let finding = report
            .findings
            .iter()
            .find(|f| f.kind == CheckFindingKind::AmbientAuthorityViolation)
            .expect("require is an ambient-authority access");
        assert_eq!(finding.implied_capability, Some(RuntimeCapability::FsRead));
    }

    fn analyze_entry(source: &str, goal: ParseGoal) -> AuthorityFootprintReport {
        analyze_entry_authority_footprint(
            source,
            "entry.js",
            goal,
            goal == ParseGoal::Script,
            &ParserOptions::for_programs(),
        )
    }

    #[test]
    fn a_module_loaded_by_name_is_judged_by_what_it_can_do() {
        // Files and packages are analyzed on their own.
        for source in [
            "const d = require('./dep'); d.a;",
            "require('dep');",
            "let d; try { d = require('./dep'); } catch (e) { d = null; } d;",
            "function f() { return require('../lib/data.json').a; } f();",
            "if (require.main === module) { module.exports = 1; }",
            "import('./dep').then((d) => d.a);",
            "import('os').then((os) => os.platform());",
        ] {
            let report = analyze_entry(source, ParseGoal::Script);
            assert_eq!(
                report.outcome(),
                CheckOutcome::Clean,
                "{source}: {report:?}"
            );
        }
        let script = ParseGoal::Script;
        let module = ParseGoal::Module;
        for (source, goal, capability) in [
            (
                "require('child_process');",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "const n = './dep'; require(n);",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "const r = require; r('./dep');",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "require.main.require('fs');",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "const n = './dep'; import(n);",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "import('fs').then((fs) => fs);",
                script,
                RuntimeCapability::FsRead,
            ),
            (
                "function f() { return import('child_process'); } f();",
                script,
                RuntimeCapability::ProcessSpawn,
            ),
            (
                "const http = await import('node:http'); http;",
                module,
                RuntimeCapability::NetworkEgress,
            ),
            (
                "import { createRequire } from 'module'; createRequire(import.meta.url)('fs');",
                module,
                RuntimeCapability::FsRead,
            ),
        ] {
            let report = analyze_entry(source, goal);
            assert_eq!(report.findings.len(), 1, "{source}: {report:?}");
            assert_eq!(
                report.findings[0].kind,
                CheckFindingKind::AmbientAuthorityViolation,
                "{source}"
            );
            assert_eq!(
                report.findings[0].implied_capability,
                Some(capability),
                "{source}"
            );
        }
    }

    #[test]
    fn private_slots_do_not_replace_the_commonjs_loader_bd_2uo5e() {
        let entry = |body: &str| {
            let source = format!(
                "class C {{ #require = 0; f(key) {{ {body} }} }}
                 if (require.main === module) {{ module.exports = C; }}"
            );
            analyze_entry(&source, ParseGoal::Script)
        };
        for body in [
            "this.#require = 1;",
            "this.#require++;",
            "this.#require = require('./dep');",
        ] {
            let report = entry(body);
            assert_eq!(report.outcome(), CheckOutcome::Clean, "{body}: {report:?}");
        }
        for body in [
            "this.#require++; this.require = null;",
            "this.#require++; this[key] = null;",
            "this[this.#require] = null;",
            "this.#require = require.main.require('fs');",
            "this.#require = require(key);",
        ] {
            let report = entry(body);
            assert!(report.analyzable, "{body}: {report:?}");
            assert_eq!(report.findings.len(), 1, "{body}: {report:?}");
            let finding = &report.findings[0];
            assert_eq!(finding.kind, CheckFindingKind::AmbientAuthorityViolation);
            assert_eq!(finding.implied_capability, Some(RuntimeCapability::FsRead));
        }
    }

    #[test]
    fn randomness_read_through_the_crypto_module_object_is_reported() {
        for (source, random) in [
            ("import c from 'crypto'; const f = c.randomUUID; f();", true),
            (
                "import * as c from 'node:crypto'; const f = (m) => m.randomBytes(4); f(c);",
                true,
            ),
            ("const c = await import('crypto'); c.randomInt(9);", true),
            (
                "import { randomBytes } from 'crypto'; [4].map(randomBytes);",
                true,
            ),
            (
                "import { randomUUID as id } from 'crypto'; const o = { id }; o.id();",
                true,
            ),
            (
                "import c from 'crypto'; const names = ['randomInt']; c[names[0]](9);",
                true,
            ),
            (
                "import c from 'crypto'; const read = (o, k) => o[k]; read(c, 'randomBytes')(4);",
                true,
            ),
            (
                "import { createHash } from 'crypto'; ['md5'].map(createHash);",
                false,
            ),
            (
                "import c from 'crypto'; const names = ['createHash']; c[names[0]]('md5');",
                false,
            ),
            // Neither is a name that the program looks up.
            (
                "import { createHash } from 'crypto'; createHash('md5').update('randomBytes');",
                false,
            ),
            (
                "const o = { randomUUID: 1 }; const { randomUUID } = o; randomUUID;",
                false,
            ),
            (
                "import c from 'crypto'; const f = c.createHash; f('sha256');",
                false,
            ),
            (
                "import os from 'os'; const o = { randomUUID() {} }; o.randomUUID(); os;",
                false,
            ),
        ] {
            let report = analyze_entry(source, ParseGoal::Module);
            assert!(report.analyzable, "{source}: {report:?}");
            assert_eq!(
                report
                    .required_capabilities
                    .iter()
                    .any(|need| need.capability == Some(RuntimeCapability::RandomRead)),
                random,
                "{source}: {report:?}"
            );
        }
    }

    #[test]
    fn direct_fs_write_keeps_operation_specific_authority() {
        let report = analyze_authority_footprint(
            "require('fs').writeFileSync('output', 'bytes');",
            "write.js",
            ParseGoal::Script,
        );
        assert!(report.analyzable);
        assert!(
            report
                .findings
                .iter()
                .all(|finding| finding.kind != CheckFindingKind::AmbientAuthorityViolation),
            "the direct fs operation must not be reclassified as a raw module load"
        );
        assert!(
            report
                .required_capabilities
                .iter()
                .any(|requirement| requirement.capability == Some(RuntimeCapability::FsWrite)),
            "the operation-specific write capability must survive"
        );
    }

    #[test]
    fn direct_fs_with_native_crypto_keeps_both_invocation_capabilities() {
        for specifier in ["crypto", "node:crypto"] {
            let source = format!(
                "const crypto = require('{specifier}'); crypto.randomUUID(); \
                 require('fs').readFileSync('input', 'utf8');"
            );
            let report = analyze_authority_footprint(&source, "crypto-fs.js", ParseGoal::Script);
            assert_eq!(report.outcome(), CheckOutcome::Clean, "{report:?}");
            let capabilities: std::collections::BTreeSet<_> = report
                .required_capabilities
                .iter()
                .filter_map(|requirement| requirement.capability)
                .collect();
            assert_eq!(
                capabilities,
                std::collections::BTreeSet::from([
                    RuntimeCapability::FsRead,
                    RuntimeCapability::RandomRead,
                ]),
                "native crypto must retain entropy authority without adding unused filesystem writes: {report:?}"
            );
        }
    }

    #[test]
    fn crypto_secrets_in_filesystem_paths_and_contents_still_fail_closed() {
        for operation in [
            "fs.writeFileSync(secret, 'public-data');",
            "fs.writeFileSync('output', secret);",
        ] {
            let source = format!(
                "const crypto = require('crypto'); const secret = crypto.randomUUID(); \
                 const fs = require('fs'); {operation}"
            );
            let report =
                analyze_authority_footprint(&source, "crypto-secret-fs.js", ParseGoal::Script);
            assert!(report.analyzable, "{report:?}");
            assert_eq!(
                report.outcome(),
                CheckOutcome::FindingsPresent,
                "{report:?}"
            );
            assert_eq!(
                report.analysis_completeness,
                AnalysisCompleteness::BoundedAtFirstViolation
            );
            assert!(
                report.findings.iter().any(|finding| {
                    finding.kind == CheckFindingKind::UnauthorizedFlow
                        && finding.error_code == "FE-CAP-0002"
                        && finding.message.contains("Secret -> Internal")
                }),
                "the entropy source must retain its Secret label at either filesystem operand: {report:?}"
            );
        }
    }

    /// `check` says that the run decides, instead of calling it a leak or
    /// leaving it out (bd-pfen7).
    #[test]
    fn a_flow_that_only_the_run_can_decide_has_its_own_finding() {
        let report = analyze_authority_footprint(
            "const crypto = require('crypto');\n\
             const id = crypto.randomUUID();\n\
             const names = ['a', 'b'].map((n) => n.toUpperCase());\n\
             console.log(names.join());\n",
            "undetermined.js",
            ParseGoal::Script,
        );
        assert!(report.analyzable, "{report:?}");
        assert_eq!(report.outcome(), CheckOutcome::FindingsPresent);
        assert_eq!(
            report.analysis_completeness,
            AnalysisCompleteness::Complete,
            "the analyzer reads the whole program: {report:?}"
        );
        let [finding] = report.findings.as_slice() else {
            panic!("one finding: {report:?}");
        };
        assert_eq!(finding.kind, CheckFindingKind::FlowCheckedAtRunTime);
        assert_eq!(finding.error_code, "FE-CAP-0005");
        assert_eq!(finding.confidence, FindingConfidence::Undetermined);
        assert_eq!(
            finding.location.as_ref().map(|place| place.start_line),
            Some(4),
            "{finding:?}"
        );
    }

    #[test]
    fn builtin_named_operations_report_their_runtime_authority() {
        for (tag, expected) in [
            ("builtin:QueueMicrotask", RuntimeCapability::Timer),
            ("builtin:CryptoRandomBytes", RuntimeCapability::RandomRead),
            (
                "builtin:EventEmitterConstructorRef",
                RuntimeCapability::Builtin,
            ),
            (
                crate::capability::FS_READ_PROMISE_CAPABILITY,
                RuntimeCapability::FsRead,
            ),
        ] {
            assert_eq!(capability_for_tag(tag), Some(expected), "{tag}");
        }
        let report = analyze_authority_footprint(
            "const events = require('events'); const controller = new AbortController(); events.addAbortListener(controller.signal, function () {});",
            "abort-listener.js",
            ParseGoal::Script,
        );
        assert_eq!(report.outcome(), CheckOutcome::Clean, "{report:?}");
        assert!(
            report
                .required_capabilities
                .iter()
                .any(|requirement| requirement.capability == Some(RuntimeCapability::Timer)),
            "{report:?}"
        );
    }

    #[test]
    fn literal_promise_reads_report_read_authority_without_ambient_require() {
        for source in [
            "require('fs/promises').readFile('input.txt', 'utf8');",
            "const fs = require('node:fs/promises'); fs.readFile('input.txt', 'utf8');",
            "const { readFile: read } = require('fs/promises'); read('input.txt');",
            "const fs = require('fs'); fs.promises.readFile('input.txt', null);",
            "const { promises } = require('node:fs'); promises.readFile('input.txt');",
        ] {
            let report = analyze_authority_footprint(source, "promise-read.js", ParseGoal::Script);
            assert_eq!(
                report.outcome(),
                CheckOutcome::Clean,
                "{source}: {report:?}"
            );
            assert_eq!(
                report.required_capabilities.len(),
                1,
                "{source}: {report:?}"
            );
            assert_eq!(
                report.required_capabilities[0].capability,
                Some(RuntimeCapability::FsRead)
            );
            assert_eq!(
                report.required_capabilities[0].capability_tag,
                crate::capability::FS_READ_PROMISE_CAPABILITY
            );
            assert!(!report.required_capabilities[0].call_sites.is_empty());
            assert_eq!(
                report,
                analyze_authority_footprint(source, "promise-read.js", ParseGoal::Script)
            );
        }
    }

    #[test]
    fn promise_reads_do_not_hide_ambient_secret_inputs_or_observable_modules() {
        for source in [
            "require('fs/promises').readFile(process.env.TOKEN, 'utf8');",
            "const fs = require('fs/promises'); consume(fs); fs.readFile('input.txt');",
            "const fs = require('fs/promises'); fs.readFile = customRead; fs.readFile('input.txt');",
            "async function load() { return await require('fs/promises').readFile('input.txt', 'utf8'); } load();",
        ] {
            let report =
                analyze_authority_footprint(source, "promise-boundary.js", ParseGoal::Script);
            assert_ne!(
                report.outcome(),
                CheckOutcome::Clean,
                "{source}: {report:?}"
            );
        }
    }

    #[test]
    fn first_class_events_initialization_requires_builtin_without_unused_timers() {
        for source in [
            "const events = require('events'); const emitter = new events.EventEmitter();",
            "const events = require('node:events'); const wait = events.once; wait({}, 'tick');",
            "const { EventEmitter, once } = require('events'); const emitter = new EventEmitter(); once(emitter, 'tick');",
        ] {
            let report = analyze_authority_footprint(source, "events.js", ParseGoal::Script);
            assert_eq!(
                report.outcome(),
                CheckOutcome::Clean,
                "{source}: {report:?}"
            );
            assert!(
                report
                    .required_capabilities
                    .iter()
                    .any(|requirement| requirement.capability == Some(RuntimeCapability::Builtin)),
                "initializing the native Events constructor needs Builtin: {report:?}"
            );
            assert!(
                report
                    .required_capabilities
                    .iter()
                    .all(|requirement| requirement.capability != Some(RuntimeCapability::Timer)),
                "unused addAbortListener must not introduce Timer: {report:?}"
            );
            assert_eq!(
                report,
                analyze_authority_footprint(source, "events.js", ParseGoal::Script),
                "the factory summary must be deterministic"
            );
        }
    }

    #[test]
    fn uninvoked_factories_and_shadowed_events_loaders_do_not_add_authority() {
        for source in [
            "const unused = function () { return Object.keys({ value: 1 }); };",
            "const require = function () { return { value: 1 }; }; const events = require('events'); events.value;",
            "const Object = { value: 1 }; Object.value;",
            "function unused() { return require('events'); }",
        ] {
            let report = analyze_authority_footprint(source, "pure.js", ParseGoal::Script);
            assert_eq!(
                report.outcome(),
                CheckOutcome::Clean,
                "{source}: {report:?}"
            );
            assert!(
                report.required_capabilities.is_empty(),
                "{source}: {report:?}"
            );
        }
    }

    #[test]
    fn pure_computation_has_empty_footprint() {
        let source = "const a = 1;\nconst b = a + 2;\n";
        let report = analyze_authority_footprint(source, "pure.js", ParseGoal::Script);
        assert!(report.analyzable);
        // No ambient access: either clean or only capability-mediated builtins.
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.kind != CheckFindingKind::AmbientAuthorityViolation),
            "pure arithmetic must not trip the ambient-authority boundary"
        );
    }

    #[test]
    fn parse_error_fails_closed() {
        let source = "const = = = broken syntax (((";
        let report = analyze_authority_footprint(source, "broken.js", ParseGoal::Script);
        assert!(!report.analyzable, "unparseable source must fail closed");
        assert_eq!(report.outcome(), CheckOutcome::Unanalyzable);
        assert_eq!(report.outcome().exit_code(), 2);
        assert!(report.fail_closed_reason.is_some());
    }

    // -- E5.T4 wording / soundness discipline -------------------------------

    /// Golden: the disclaimer wording is frozen and bounded. If this changes,
    /// the change is deliberate and must keep the claim within evidence.
    #[test]
    fn disclaimer_wording_is_golden() {
        assert_eq!(
            AUTHORITY_FOOTPRINT_DISCLAIMER,
            "inferred authority footprint for SUPPORTED syntax; not a proof of noninterference for arbitrary JS/TS. Unanalyzable constructs fail closed."
        );
    }

    /// No dynamic, claim-bearing output (finding messages, the least-authority
    /// suggestion, or a fail-closed reason) may positively assert a
    /// noninterference proof for arbitrary JS/TS or use absolute-superiority
    /// language. The disclaimer is excluded here — it is golden-tested
    /// separately and *denies* such a claim ("not a proof of noninterference").
    #[test]
    fn no_dynamic_output_overclaims_a_noninterference_proof() {
        // Positive over-claim phrases an "authority footprint" must never make.
        let forbidden = [
            "proof of noninterference",
            "complete security type-check",
            "guarantees",
            "guaranteed",
            "provably secure",
            "always safe",
            "category-defining",
        ];
        let sources = [
            "const secret = process.env;\n",    // ambient possession violation
            "const a = 1;\nconst b = a + 2;\n", // clean
            "const x = \"unterminated;\n",      // fail-closed
            "const fs = require(\"fs\");\n",    // ambient (fs)
        ];
        for source in sources {
            let report = analyze_authority_footprint(source, "f.js", ParseGoal::Script);
            let mut blobs = vec![report.least_authority_suggestion.clone()];
            blobs.extend(report.findings.iter().map(|f| f.message.clone()));
            if let Some(reason) = &report.fail_closed_reason {
                blobs.push(reason.clone());
            }
            for blob in &blobs {
                let lower = blob.to_ascii_lowercase();
                for phrase in &forbidden {
                    assert!(
                        !lower.contains(phrase),
                        "over-claim phrase `{phrase}` found in output for `{source}`: {blob}"
                    );
                }
            }
        }
    }

    /// Completeness + per-finding confidence markers are explicit for each
    /// analysis outcome: the footprint is never silently read as exhaustive.
    #[test]
    fn completeness_and_confidence_markers_are_explicit() {
        // Ambient violation → analysis is bounded at the first violation, and
        // the finding is a definite (enforcer-mirrored) determination.
        let ambient =
            analyze_authority_footprint("const secret = process.env;\n", "f.js", ParseGoal::Script);
        assert_eq!(
            ambient.analysis_completeness,
            AnalysisCompleteness::BoundedAtFirstViolation
        );
        assert!(
            ambient
                .findings
                .iter()
                .all(|f| f.confidence == FindingConfidence::Definite),
            "every finding carries a definite confidence marker"
        );

        // Clean lowering → complete analysis for the supported syntax.
        let clean = analyze_authority_footprint(
            "const a = 1;\nconst b = a + 2;\n",
            "f.js",
            ParseGoal::Script,
        );
        assert_eq!(clean.analysis_completeness, AnalysisCompleteness::Complete);

        // Fail-closed → unanalyzable, never silently passed.
        let broken =
            analyze_authority_footprint("const x = \"unterminated;\n", "f.js", ParseGoal::Script);
        assert_eq!(
            broken.analysis_completeness,
            AnalysisCompleteness::Unanalyzable
        );
        assert!(!broken.analyzable);
    }

    #[test]
    fn typed_hostcall_capabilities_and_evasion_vectors_are_reflected_in_footprint_bd_7fhp3() {
        let typed = analyze_authority_footprint(
            "const a = hostcall<\"fs.read\">(\"/etc/hosts\");\nconst b = hostcall<\"net.send\">(\"https://example.com\");\n",
            "typed.ts",
            ParseGoal::Script,
        );
        assert_eq!(typed.analysis_completeness, AnalysisCompleteness::Complete);
        let tags: Vec<&str> = typed
            .required_capabilities
            .iter()
            .map(|req| req.capability_tag.as_str())
            .collect();
        assert!(tags.contains(&"fs.read"), "missing fs.read in {tags:?}");
        assert!(tags.contains(&"net.send"), "missing net.send in {tags:?}");

        let unauthorized = analyze_authority_footprint(
            "const a = hostcall<\"fs.read\">(\"/etc/hosts\");\nconst b = hostcall<\"net.send\">(a);\n",
            "typed_flow_denied.ts",
            ParseGoal::Script,
        );
        assert_eq!(
            unauthorized.outcome(),
            CheckOutcome::FindingsPresent,
            "Internal -> Public typed hostcall flow must emit FE-CAP-0002 during lowering"
        );
        assert_eq!(
            unauthorized.analysis_completeness,
            AnalysisCompleteness::BoundedAtFirstViolation,
            "Internal -> Public typed hostcall flow must fail closed at first violation"
        );
        assert!(
            unauthorized.findings.iter().any(|finding| {
                finding.kind == CheckFindingKind::UnauthorizedFlow
                    && finding.error_code == "FE-CAP-0002"
                    && finding.message.contains("Internal -> Public")
            }),
            "expected FE-CAP-0002 Internal -> Public finding: {unauthorized:?}"
        );

        for evasion in [
            "const g = globalThis;\nconst { process: p } = g;\nconst x = p.env.PATH;\n",
            "const x = globalThis['pro' + 'cess'].env.PATH;\n",
            "const ws = globalThis.WebSocket;\n",
            "const d = Deno;\n",
        ] {
            let report = analyze_authority_footprint(evasion, "evasion.js", ParseGoal::Script);
            assert_eq!(
                report.analysis_completeness,
                AnalysisCompleteness::BoundedAtFirstViolation,
                "evasion must fail closed at first ambient violation: {evasion}"
            );
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.kind == CheckFindingKind::AmbientAuthorityViolation),
                "expected ambient authority finding for {evasion}"
            );
        }
    }

    #[test]
    fn typed_hostcall_footprint_uses_resolved_calls_not_shadowed_type_arguments() {
        for suffix in ["ts", "jsx", "tsx"] {
            let source = if suffix == "ts" {
                r#"
function Local(hostcall) { return hostcall<"declassify.local">("guest"); }
hostcall<"console:log">("real");
"#
            } else {
                r#"
export function Local(hostcall) { return <span>{hostcall<"declassify.local">("guest")}</span>; }
export const view = <div>{hostcall<"console:log">("real")}</div>;
"#
            };
            let report =
                analyze_authority_footprint(source, &format!("typed.{suffix}"), ParseGoal::Module);
            assert!(report.analyzable, "{suffix}: {report:?}");
            let actual = report
                .required_capabilities
                .iter()
                .find(|requirement| requirement.capability_tag == "console:log")
                .unwrap_or_else(|| panic!("real host authority must survive {suffix}: {report:?}"));
            assert!(
                !actual.call_sites.is_empty(),
                "the real call has source provenance"
            );
            assert!(
                !report
                    .required_capabilities
                    .iter()
                    .any(|requirement| requirement.capability_tag == "declassify.local")
            );
            assert!(
                !report
                    .findings
                    .iter()
                    .any(|finding| finding.kind == CheckFindingKind::DeclassificationRequired),
                "a guest generic is not a declassification operation: {report:?}"
            );
        }
    }

    #[test]
    fn staged_typed_hostcalls_report_the_delegated_authority_and_receipt_obligation() {
        let filesystem = analyze_authority_footprint(
            r#"hostcall<"fs:write">(...["/tmp/output", "data"]);"#,
            "spread.ts",
            ParseGoal::Script,
        );
        assert!(filesystem.analyzable, "{filesystem:?}");
        assert!(
            filesystem.required_capabilities.iter().any(|requirement| {
                requirement.capability_tag == "fs:write"
                    && requirement.capability == Some(RuntimeCapability::FsWrite)
                    && !requirement.call_sites.is_empty()
            }),
            "spread must expose its filesystem authority: {filesystem:?}"
        );
        assert!(
            filesystem.required_capabilities.iter().any(|requirement| {
                requirement.capability_tag == "builtin:ApplyHostCall:fs:write"
                    && requirement.capability == Some(RuntimeCapability::Builtin)
            }),
            "the wrapper still requires builtin authority: {filesystem:?}"
        );

        let declassification = analyze_authority_footprint(
            r#"hostcall<"declassify.audit">(...["audit-event"]);"#,
            "declassify-spread.ts",
            ParseGoal::Script,
        );
        assert!(declassification.analyzable, "{declassification:?}");
        assert!(
            declassification
                .required_capabilities
                .iter()
                .any(|requirement| { requirement.capability_tag == "declassify.audit" })
        );
        assert!(
            declassification
                .findings
                .iter()
                .any(|finding| { finding.kind == CheckFindingKind::DeclassificationRequired }),
            "spread cannot hide the signed receipt requirement: {declassification:?}"
        );
    }

    #[test]
    fn jsx_generation_cannot_hide_unannotated_hostcalls_from_a_typed_contract() {
        for source in [
            r#"hostcall("plain"); export const view = <div>{hostcall<"console:log">("typed")}</div>;"#,
            r#"export const view = <div>{hostcall("plain")}</div>;"#,
        ] {
            let report = analyze_authority_footprint(source, "missing.tsx", ParseGoal::Module);
            assert!(!report.analyzable, "{report:?}");
            assert!(
                report
                    .fail_closed_reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("missing capability annotation")),
                "{report:?}"
            );
        }
    }

    #[test]
    fn jsx_tsx_authority_footprint_analyzes_components_remaps_spans_and_fails_closed() {
        let clean = analyze_authority_footprint(
            "interface Props { name: string }\nexport function Hello(props: Props) {\n  return <><span>{props.name}</span></>;\n}\n",
            "Hello.tsx",
            ParseGoal::Module,
        );
        assert!(clean.analyzable, "{clean:?}");
        assert_eq!(clean.outcome(), CheckOutcome::Clean, "{clean:?}");

        let violation = analyze_authority_footprint(
            "interface Props { label: string }\nexport function Leak(props: Props) {\n  const env = process.env;\n  return <div>{props.label}{env}</div>;\n}\n",
            "Leak.tsx",
            ParseGoal::Module,
        );
        assert!(violation.analyzable, "{violation:?}");
        assert_eq!(violation.outcome(), CheckOutcome::FindingsPresent);
        assert_eq!(violation.findings.len(), 1);
        assert_eq!(violation.findings[0].error_code, "FE-CAP-0001");
        assert_eq!(
            violation.findings[0].implied_capability,
            Some(RuntimeCapability::EnvRead)
        );
        assert_eq!(
            violation.findings[0]
                .location
                .as_ref()
                .map(|loc| loc.start_line),
            Some(3),
            "process.env is on original line 3 after interface erasure: {violation:?}"
        );

        let broken = analyze_authority_footprint(
            "export function Bad() { return <div><span></div>; }\n",
            "Bad.jsx",
            ParseGoal::Module,
        );
        assert!(!broken.analyzable, "malformed JSX must fail closed");
        assert_eq!(broken.outcome(), CheckOutcome::Unanalyzable);
        assert!(
            broken
                .fail_closed_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("jsx/tsx compilation failed")),
            "{broken:?}"
        );

        // SourceMapLookup must stay bounded on malformed giant line ranges and
        // tolerate line_1 == 0 without panicking or spinning.
        let lookup = SourceMapLookup::from_source_map_json(r#"{"version":3,"mappings":"AAAA"}"#)
            .expect("valid minimal source map");
        assert_eq!(lookup.remap_point(0, 1), None);
        assert_eq!(lookup.remap_point(u64::MAX, 1), None);
        let giant = SourceLocation {
            start_line: 100,
            start_column: 1,
            end_line: u64::MAX,
            end_column: 1,
        };
        assert_eq!(lookup.remap_location(&giant), giant);
    }

    #[test]
    fn language_operation_tags_are_excluded_from_required_capabilities() {
        let console_clock = analyze_authority_footprint(
            "console.log(Date.now());\n",
            "clock.js",
            ParseGoal::Script,
        );
        assert!(console_clock.analyzable, "{console_clock:?}");
        assert_eq!(
            console_clock.outcome(),
            CheckOutcome::Clean,
            "{console_clock:?}"
        );
        let console_tags: Vec<&str> = console_clock
            .required_capabilities
            .iter()
            .map(|req| req.capability_tag.as_str())
            .collect();
        assert_eq!(
            console_tags,
            vec!["builtin", "console", "console:log"],
            "builtin:IsConsoleIntrinsic must not leak into required_capabilities, while Date.now() declares builtin: {console_clock:?}"
        );
        assert!(
            console_clock
                .required_capabilities
                .iter()
                .all(|req| req.capability.is_some()),
            "every reported capability must map to a RuntimeCapability: {console_clock:?}"
        );

        let pure_language_ops = analyze_authority_footprint(
            "function sum() { return arguments.length; }\n\
             const { a, ...rest } = { a: 1, b: 2 };\n\
             const [x, y] = [a, rest.b];\n\
             const Date = { now() { return 0; } };\n\
             sum(x, y, Date.now());\n",
            "pure-ops.js",
            ParseGoal::Script,
        );
        assert!(pure_language_ops.analyzable, "{pure_language_ops:?}");
        assert_eq!(
            pure_language_ops.outcome(),
            CheckOutcome::Clean,
            "{pure_language_ops:?}"
        );
        assert!(
            pure_language_ops.required_capabilities.is_empty(),
            "pure language operations must require zero host authority: {pure_language_ops:?}"
        );
    }
}
