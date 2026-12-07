#![forbid(unsafe_code)]

//! Contract tests for external crate API surfaces.
//!
//! These tests verify that FrankenEngine's approved control-plane import
//! boundary still maps to the concrete upstream `/dp/asupersync` crates when the
//! integration feature is enabled, and to functional local fallbacks otherwise.

#[cfg(feature = "asupersync-integration")]
mod asupersync_contracts {
    use frankenengine_engine::control_plane;

    #[derive(Clone)]
    struct ContractHarness {
        loss_matrix: control_plane::LossMatrix,
        fallback_policy: control_plane::FallbackPolicy,
    }

    impl ContractHarness {
        fn new() -> Self {
            Self {
                loss_matrix: control_plane::LossMatrix::new(
                    vec!["benign".to_string(), "risky".to_string()],
                    vec!["allow".to_string(), "deny".to_string()],
                    vec![
                        0.10, 0.60, // benign
                        0.80, 0.40, // risky
                    ],
                )
                .expect("valid loss matrix"),
                fallback_policy: control_plane::FallbackPolicy::default(),
            }
        }
    }

    impl control_plane::DecisionContract for ContractHarness {
        fn name(&self) -> &str {
            "dependency_contract_harness"
        }

        fn state_space(&self) -> &[String] {
            self.loss_matrix.state_names()
        }

        fn action_set(&self) -> &[String] {
            self.loss_matrix.action_names()
        }

        fn loss_matrix(&self) -> &control_plane::LossMatrix {
            &self.loss_matrix
        }

        fn update_posterior(
            &self,
            posterior: &mut control_plane::Posterior,
            state_index: usize,
        ) -> Result<(), control_plane::UpdatePosteriorError> {
            match state_index {
                0 => posterior.bayesian_update(&[0.90, 0.10]),
                1 => posterior.bayesian_update(&[0.10, 0.90]),
                _ => posterior.bayesian_update(&[0.50, 0.50]),
            }
            Ok(())
        }

        fn choose_action(&self, posterior: &control_plane::Posterior) -> usize {
            self.loss_matrix.bayes_action(posterior)
        }

        fn fallback_action(&self) -> usize {
            1
        }

        fn fallback_policy(&self) -> &control_plane::FallbackPolicy {
            &self.fallback_policy
        }
    }

    fn require_kernel_capability_set<C: franken_kernel::CapabilitySet>(_: &C) {}

    #[test]
    fn franken_kernel_contract_uses_real_upstream_types() {
        let trace_id: franken_kernel::TraceId =
            control_plane::TraceId::from_parts(1_700_000_000_000, 7);
        let decision_id: franken_kernel::DecisionId =
            control_plane::DecisionId::from_parts(1_700_000_000_000, 9);
        let policy_id: franken_kernel::PolicyId =
            control_plane::PolicyId::new("dependency.contract", 1);
        let schema_version: franken_kernel::SchemaVersion =
            control_plane::SchemaVersion::new(1, 2, 3);
        let budget: franken_kernel::Budget = control_plane::Budget::new(500);
        let caps = control_plane::NoCaps;
        require_kernel_capability_set(&caps);

        let mut cx: franken_kernel::Cx<'_, franken_kernel::NoCaps> =
            control_plane::Cx::new(trace_id, budget, caps);
        assert_eq!(trace_id.timestamp_ms(), 1_700_000_000_000);
        assert_eq!(decision_id.timestamp_ms(), 1_700_000_000_000);
        assert_eq!(policy_id.name(), "dependency.contract");
        assert_eq!(policy_id.version(), 1);
        assert!(schema_version.is_compatible(&franken_kernel::SchemaVersion::new(1, 9, 0)));
        assert_eq!(cx.trace_id(), trace_id);
        assert_eq!(cx.budget().remaining_ms(), 500);
        assert!(cx.consume_budget(125));
        assert_eq!(cx.budget().remaining_ms(), 375);
        assert!(!cx.consume_budget(500));
        assert_eq!(cx.budget().remaining_ms(), 375);
    }

    #[test]
    fn franken_decision_contract_evaluates_real_upstream_surface() {
        let contract = ContractHarness::new();
        let _: &dyn franken_decision::DecisionContract = &contract;

        let posterior: franken_decision::Posterior =
            control_plane::Posterior::new(vec![0.75, 0.25]).expect("normalized posterior");
        let eval_context: franken_decision::EvalContext = control_plane::EvalContext {
            calibration_score: 0.95,
            e_process: 0.10,
            ci_width: 0.05,
            decision_id: control_plane::DecisionId::from_parts(1_700_000_000_100, 11),
            trace_id: control_plane::TraceId::from_parts(1_700_000_000_100, 13),
            ts_unix_ms: 1_700_000_000_100,
        };

        let outcome: franken_decision::DecisionOutcome =
            control_plane::evaluate_contract(&contract, &posterior, &eval_context)
                .expect("valid decision contract");

        assert_eq!(outcome.action_name, "allow");
        assert!(!outcome.fallback_active);
        assert_eq!(
            outcome.audit_entry.contract_name,
            "dependency_contract_harness"
        );
        assert_eq!(outcome.audit_entry.decision_id, eval_context.decision_id);
        assert_eq!(outcome.audit_entry.trace_id, eval_context.trace_id);
    }

    #[test]
    fn franken_evidence_contract_builds_valid_deterministic_ledger() {
        let builder: franken_evidence::EvidenceLedgerBuilder =
            control_plane::EvidenceLedgerBuilder::new();
        let entry: franken_evidence::EvidenceLedger = builder
            .ts_unix_ms(1_700_000_000_200)
            .component("dependency_contracts")
            .action("allow")
            .posterior(vec![0.75, 0.25])
            .expected_loss("allow", 0.45)
            .expected_loss("deny", 0.50)
            .chosen_expected_loss(0.45)
            .calibration_score(0.95)
            .fallback_active(false)
            .top_feature("calibration", 0.70)
            .build()
            .expect("valid evidence ledger");

        assert!(entry.is_valid(), "evidence ledger validation must succeed");
        assert_eq!(entry.component, "dependency_contracts");
        assert_eq!(entry.action, "allow");
        assert_eq!(entry.expected_loss_by_action.len(), 2);
        assert!((entry.expected_loss_by_action["allow"] - 0.45).abs() < f64::EPSILON);
        assert!((entry.expected_loss_by_action["deny"] - 0.50).abs() < f64::EPSILON);
        assert!(!entry.fallback_active);

        let serialized_once = serde_json::to_string(&entry).expect("serialize evidence ledger");
        let serialized_twice =
            serde_json::to_string(&entry).expect("serialize evidence ledger again");
        assert_eq!(serialized_once, serialized_twice);
        let serialized_value: serde_json::Value =
            serde_json::from_str(&serialized_once).expect("serialized ledger is valid JSON");
        assert_eq!(
            serialized_value.get("c").and_then(|value| value.as_str()),
            Some("dependency_contracts")
        );
        let allow_position = serialized_once
            .find("\"allow\"")
            .expect("serialized evidence ledger contains allow action");
        let deny_position = serialized_once
            .find("\"deny\"")
            .expect("serialized evidence ledger contains deny action");
        assert!(
            allow_position < deny_position,
            "expected-loss map serialization should remain key-ordered"
        );
    }
}

#[cfg(not(feature = "asupersync-integration"))]
mod standalone_contracts {
    use frankenengine_engine::control_plane;

    #[test]
    fn standalone_kernel_fallback_contract_is_functional() {
        let trace_id = control_plane::TraceId::from_parts(1_700_000_000_000, 7);
        let budget = control_plane::Budget::new(100);
        let mut cx = control_plane::Cx::new(trace_id, budget, control_plane::NoCaps);

        assert_eq!(cx.trace_id(), trace_id);
        assert_eq!(cx.budget().remaining_ms(), 100);
        assert!(cx.consume_budget(40));
        assert_eq!(cx.budget().remaining_ms(), 60);
        assert!(!cx.consume_budget(80));
        assert_eq!(cx.budget().remaining_ms(), 60);
    }

    #[test]
    fn standalone_evidence_fallback_contract_validates_and_serializes() {
        let entry = control_plane::EvidenceLedgerBuilder::new()
            .ts_unix_ms(1_700_000_000_200)
            .component("standalone_dependency_contracts")
            .action("deny")
            .posterior(vec![0.25, 0.75])
            .expected_loss("allow", 0.80)
            .expected_loss("deny", 0.40)
            .chosen_expected_loss(0.40)
            .calibration_score(0.90)
            .fallback_active(true)
            .build()
            .expect("valid standalone evidence ledger");

        assert!(entry.is_valid(), "standalone evidence ledger must validate");
        assert_eq!(entry.component, "standalone_dependency_contracts");
        assert_eq!(entry.action, "deny");

        let serialized_once = serde_json::to_string(&entry).expect("serialize standalone ledger");
        let serialized_twice =
            serde_json::to_string(&entry).expect("serialize standalone ledger again");
        assert_eq!(serialized_once, serialized_twice);
        let serialized_value: serde_json::Value =
            serde_json::from_str(&serialized_once).expect("serialized ledger is valid JSON");
        assert_eq!(
            serialized_value.get("fb").and_then(|value| value.as_bool()),
            Some(true)
        );
    }
}

mod canonical_type_unification_guards {
    use std::fs;
    use std::path::{Path, PathBuf};

    use frankenengine_engine::control_plane::{
        PolicyId as ControlPlanePolicyId, SchemaVersion as ControlPlaneSchemaVersion,
    };

    const FORBIDDEN_CANONICAL_TYPES: &[&str] = &[
        "TraceId",
        "DecisionId",
        "PolicyId",
        "SchemaVersion",
        "Budget",
        "Cx",
        "SecurityEpoch",
    ];

    fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", dir.display()))
            .map(|entry| entry.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }

    /// Strip line comments, nested block comments, normal string literals, and
    /// raw string literals (`r#"..."#`) while preserving newlines so line
    /// numbers remain accurate and test-fixture strings cannot cause false
    /// positives.
    fn strip_comments_and_strings(src: &str) -> String {
        let bytes = src.as_bytes();
        let len = bytes.len();
        let mut out = String::with_capacity(len);
        let mut i = 0usize;

        while i < len {
            let b = bytes[i];
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
                out.push(' ');
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                out.push(' ');
                let mut depth = 1usize;
                i += 2;
                while i < len && depth > 0 {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                        i += 1;
                    } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                out.push(' ');
                continue;
            }
            if let Some((next_i, newlines)) = try_skip_raw_string(bytes, i) {
                out.push(' ');
                for _ in 0..newlines {
                    out.push('\n');
                }
                out.push(' ');
                i = next_i;
                continue;
            }
            // Skip char / byte literals (e.g. `'"'`, `'\''`, `'\\'`, `'—'`, `b'"'`)
            // without confusing Rust lifetimes (`'a`, `'static`).
            let at_ident_boundary =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if b == b'\''
                || (b == b'b' && at_ident_boundary && i + 1 < len && bytes[i + 1] == b'\'')
            {
                let start = if b == b'b' { i + 1 } else { i };
                if start + 3 < len && bytes[start + 1] == b'\\' {
                    // Consume the backslash and the escaped character (including `'\''` and `'\\'`),
                    // then scan up to the closing `'` within the bounded escape length.
                    let mut k = start + 3;
                    let max_end = (start + 32).min(len);
                    while k < max_end && bytes[k] != b'\'' && bytes[k] != b'\n' {
                        k += 1;
                    }
                    if k < max_end && bytes[k] == b'\'' {
                        out.push(' ');
                        i = k + 1;
                        continue;
                    }
                } else if start + 1 < len {
                    let ch = src[start + 1..]
                        .chars()
                        .next()
                        .expect("valid utf8 boundary");
                    let close = start + 1 + ch.len_utf8();
                    if ch != '\'' && ch != '\n' && close < len && bytes[close] == b'\'' {
                        out.push(' ');
                        i = close + 1;
                        continue;
                    }
                }
            }
            if b == b'"'
                || ((b == b'b' || b == b'c')
                    && at_ident_boundary
                    && i + 1 < len
                    && bytes[i + 1] == b'"')
            {
                out.push(' ');
                if b != b'"' {
                    i += 1;
                }
                i += 1;
                while i < len {
                    match bytes[i] {
                        b'\\' => {
                            i += 1;
                            if i < len {
                                if bytes[i] == b'\n' {
                                    out.push('\n');
                                }
                                i += 1;
                            }
                        }
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\n' => {
                            out.push('\n');
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                out.push(' ');
                continue;
            }
            let ch = src[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn try_skip_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
        let len = bytes.len();
        let r_pos = if bytes[i] == b'r' {
            if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                return None;
            }
            i
        } else if (bytes[i] == b'b' || bytes[i] == b'c') && i + 1 < len && bytes[i + 1] == b'r' {
            if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                return None;
            }
            i + 1
        } else {
            return None;
        };

        let mut k = r_pos + 1;
        let mut hashes = 0usize;
        while k < len && bytes[k] == b'#' {
            hashes += 1;
            k += 1;
        }
        if k >= len || bytes[k] != b'"' {
            return None;
        }
        k += 1;
        let mut newlines = 0usize;
        while k < len {
            if bytes[k] == b'\n' {
                newlines += 1;
                k += 1;
            } else if bytes[k] == b'"' {
                let mut matched = 0usize;
                while matched < hashes && k + 1 + matched < len && bytes[k + 1 + matched] == b'#' {
                    matched += 1;
                }
                if matched == hashes {
                    return Some((k + 1 + hashes, newlines));
                }
                k += 1;
            } else {
                k += 1;
            }
        }
        Some((len, newlines))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum ScanToken {
        Ident(String),
        Punct(char),
    }

    fn tokenize_stripped(stripped: &str) -> Vec<(usize, ScanToken)> {
        let bytes = stripped.as_bytes();
        let len = bytes.len();
        let mut tokens = Vec::new();
        let mut i = 0usize;
        let mut line = 1usize;

        while i < len {
            let b = bytes[i];
            if b == b'\n' {
                line += 1;
                i += 1;
                continue;
            }
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            // Keep raw identifiers (`r#type`) intact so they never masquerade
            // as item keywords (`type`).
            if b == b'r'
                && i + 2 < len
                && bytes[i + 1] == b'#'
                && (bytes[i + 2].is_ascii_alphabetic() || bytes[i + 2] == b'_')
            {
                let start = i;
                i += 3;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push((line, ScanToken::Ident(stripped[start..i].to_string())));
                continue;
            }
            if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                i += 1;
                while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                tokens.push((line, ScanToken::Ident(stripped[start..i].to_string())));
                continue;
            }
            let ch = stripped[i..].chars().next().expect("valid utf8 boundary");
            tokens.push((line, ScanToken::Punct(ch)));
            i += ch.len_utf8();
        }
        tokens
    }

    fn is_item_prefix_token(prev: Option<&ScanToken>) -> bool {
        match prev {
            None => true,
            Some(ScanToken::Punct(';' | '{' | '}' | ']' | ')')) => true,
            Some(ScanToken::Ident(ident)) => matches!(ident.as_str(), "pub" | "unsafe" | "default"),
            _ => false,
        }
    }

    fn find_forked_canonical_type_defs(rel_path: &str, src: &str) -> Vec<String> {
        let stripped = strip_comments_and_strings(src);
        let tokens = tokenize_stripped(&stripped);
        let mut violations = Vec::new();
        for idx in 0..tokens.len() {
            let (line, ref tok) = tokens[idx];
            let ScanToken::Ident(kw) = tok else {
                continue;
            };
            if !matches!(kw.as_str(), "struct" | "enum" | "type") {
                continue;
            }
            let prev = idx.checked_sub(1).map(|p| &tokens[p].1);
            if !is_item_prefix_token(prev) {
                continue;
            }
            if let Some((_, ScanToken::Ident(ident))) = tokens.get(idx + 1)
                && FORBIDDEN_CANONICAL_TYPES.contains(&ident.as_str())
            {
                violations.push(format!("{rel_path}:{line}: {kw} {ident}"));
            }
        }
        violations
    }

    #[test]
    fn unified_engine_modules_share_exact_nominal_types_with_core() {
        let epoch: frankenengine_core::security_epoch::SecurityEpoch =
            frankenengine_engine::security_epoch::SecurityEpoch::from_raw(3);
        assert_eq!(epoch.as_u64(), 3);

        let sr_schema: ControlPlaneSchemaVersion =
            frankenengine_engine::self_replacement::SELF_REPLACEMENT_SCHEMA_VERSION_V1;
        assert_eq!(sr_schema, ControlPlaneSchemaVersion::new(1, 0, 0));

        let ptc_policy: ControlPlanePolicyId =
            frankenengine_engine::policy_theorem_compiler::PolicyId::new("ptc", 1);
        assert_eq!(ptc_policy.name(), "ptc");

        #[cfg(feature = "governance-surfaces")]
        {
            let rev_schema: ControlPlaneSchemaVersion =
                frankenengine_engine::revocation_enforcement::REVOCATION_CHECK_EVENT_SCHEMA_V1;
            assert_eq!(rev_schema, sr_schema);

            let cf_policy: ControlPlanePolicyId =
                frankenengine_engine::counterfactual_evaluator::PolicyId::new("cf", 1);
            assert_eq!(cf_policy.name(), "cf");
        }
    }

    #[test]
    fn check_no_forked_control_plane_types() {
        let workspace_crates = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates parent directory")
            .to_path_buf();

        // Only the two canonical definition modules in `franken-core` may
        // define the canonical control-plane / security-epoch types.
        const CANONICAL_DEFINITION_FILES: &[&str] = &[
            "franken-core/src/control_plane.rs",
            "franken-core/src/security_epoch.rs",
        ];

        let mut files = Vec::new();
        for crate_dir in ["franken-engine", "franken-core", "franken-extension-host"] {
            collect_rs_files(&workspace_crates.join(crate_dir).join("src"), &mut files);
        }
        assert!(
            files.len() > 100,
            "expected full core/engine/extension-host src scan"
        );

        let mut violations = Vec::new();
        for file in &files {
            let rel = file
                .strip_prefix(&workspace_crates)
                .expect("strip crates dir")
                .to_string_lossy()
                .replace('\\', "/");
            if CANONICAL_DEFINITION_FILES.contains(&rel.as_str()) {
                continue;
            }
            let content = fs::read_to_string(file)
                .unwrap_or_else(|err| panic!("failed to read {}: {err}", file.display()));
            violations.extend(find_forked_canonical_type_defs(&rel, &content));
        }

        assert!(
            violations.is_empty(),
            "forbidden local redefinitions of canonical control-plane/security-epoch types:\n{}",
            violations.join("\n")
        );
    }

    #[test]
    fn forked_control_plane_type_scanner_catches_shadows_and_skips_fixture_strings() {
        let synthetic = r###"
// pub struct TraceId(u64);
/* pub enum SchemaVersion { V1 } */
const FIXTURE: &str = r#"pub struct PolicyId(String);"#;
const QUOTE: char = '"';
const ESCAPED_TICK: char = '\'';
const ESCAPED_SLASH: char = '\\';
const NON_ASCII_CHAR: char = '—';
const AFTER_CHAR_LITERALS: &str = "pub struct PolicyId(String);";
fn ignore_field_and_raw_ident(x: Foo) { let _ = x.type; let _ = r#type; }
pub struct PolicyId(String);
pub enum SchemaVersion { V1 }
pub(crate) struct SecurityEpoch(u64);
struct Budget(u64);
type DecisionId = u64;
#[derive(Debug)] pub struct /* split */ TraceId(u64);
pub struct
    Cx(u64);
mod inner { struct PolicyId(u64); }
"###;
        let hits = find_forked_canonical_type_defs("synthetic.rs", synthetic);
        assert_eq!(hits.len(), 8, "expected 8 real shadows, got: {hits:?}");
    }
}
