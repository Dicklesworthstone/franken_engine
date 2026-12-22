//! ES2020 static-semantics enforcement (early errors, scope resolution, binding validation).
//!
//! This module validates an AST (IR0 `SyntaxTree`) before lowering to IR1.
//! It catches early errors per the ES2020 spec and builds the scope/binding
//! resolution map that feeds into IR1 `SpecIR`.
//!
//! # Covered checks
//!
//! - Duplicate `let`/`const` bindings in the same scope
//! - `const` declarations without initializer
//! - `import`/`export` only in module goal
//! - `import`/`export` not nested inside non-top-level contexts
//! - Duplicate `export` names
//! - `await` outside async context
//! - TDZ violations for `let`/`const` (use-before-declare detection)
//! - Name collision between `let`/`const` and `var` in same scope
//! - Empty declarator list
//! - Strict-mode reserved words used as bindings

#![allow(clippy::clone_on_copy)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ast::{
    ExportKind, Expression, ParseGoal, SourceSpan, Statement, SyntaxTree, VariableDeclaration,
    VariableDeclarationKind,
};
use crate::deterministic_serde::CanonicalValue;
use crate::ir_contract::{BindingId, BindingKind, ResolvedBinding, ScopeId, ScopeKind, ScopeNode};
use crate::lowering_pipeline::binding_kind_for_variable_declaration;

// ---------------------------------------------------------------------------
// Contract constants
// ---------------------------------------------------------------------------

/// Schema version for static-semantics analysis artifacts.
pub const STATIC_SEMANTICS_CONTRACT_VERSION: &str = "franken-engine.static-semantics.contract.v1";

/// Bead reference for this module.
pub const STATIC_SEMANTICS_BEAD_ID: &str = "bd-1lsy.2.2";

/// Component identifier for structured logging.
pub const STATIC_SEMANTICS_COMPONENT: &str = "static_semantics";

// ---------------------------------------------------------------------------
// Error types
// ---------------------------------------------------------------------------

/// Classification of static-semantic errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum StaticErrorKind {
    /// Duplicate `let`/`const` binding in same scope.
    DuplicateBinding,
    /// `const` declaration with no initializer.
    ConstWithoutInitializer,
    /// `import` statement in Script goal.
    ImportInScript,
    /// `export` statement in Script goal.
    ExportInScript,
    /// Duplicate export name.
    DuplicateExport,
    /// `await` expression outside async context.
    AwaitOutsideAsync,
    /// Reference to a `let`/`const` binding before its declaration (TDZ).
    TemporalDeadZone,
    /// Collision between `let`/`const` and `var` binding with same name.
    LexicalVarCollision,
    /// Empty declarator list in variable declaration.
    EmptyDeclaratorList,
    /// Reserved word used as binding name in strict mode.
    ReservedWordBinding,
    /// Redeclaration of an import binding.
    ImportRedeclaration,
    /// Assignment to a `const` binding.
    AssignmentToConst,
    /// `return` statement outside a function body.
    ReturnOutsideFunction,
    /// `break` statement outside a loop or switch.
    BreakOutsideLoop,
    /// `continue` statement outside a loop.
    ContinueOutsideLoop,
    /// Duplicate parameter name in strict-mode function.
    DuplicateParameter,
    /// `delete` applied to an identifier in strict mode.
    DeleteOfIdentifier,
    /// `eval` or `arguments` used as binding name in strict mode.
    EvalArgumentsBinding,
    /// `for-in` initializer in strict mode (`for (var x = 1 in ...)` is invalid).
    ForInInitializer,
    /// Duplicate binding name in destructuring pattern.
    DuplicateDestructuringBinding,
    /// Two enclosing statements use the same label in one function.
    DuplicateLabel,
    /// A named jump has no enclosing statement with that label.
    UndefinedLabel,
    /// A named continue targets a statement other than a loop.
    InvalidContinueTarget,
    /// A named export without a source references no local module binding.
    UndeclaredExport,
}

impl StaticErrorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateBinding => "duplicate_binding",
            Self::ConstWithoutInitializer => "const_without_initializer",
            Self::ImportInScript => "import_in_script",
            Self::ExportInScript => "export_in_script",
            Self::DuplicateExport => "duplicate_export",
            Self::AwaitOutsideAsync => "await_outside_async",
            Self::TemporalDeadZone => "temporal_dead_zone",
            Self::LexicalVarCollision => "lexical_var_collision",
            Self::EmptyDeclaratorList => "empty_declarator_list",
            Self::ReservedWordBinding => "reserved_word_binding",
            Self::ImportRedeclaration => "import_redeclaration",
            Self::AssignmentToConst => "assignment_to_const",
            Self::ReturnOutsideFunction => "return_outside_function",
            Self::BreakOutsideLoop => "break_outside_loop",
            Self::ContinueOutsideLoop => "continue_outside_loop",
            Self::DuplicateParameter => "duplicate_parameter",
            Self::DeleteOfIdentifier => "delete_of_identifier",
            Self::EvalArgumentsBinding => "eval_arguments_binding",
            Self::ForInInitializer => "for_in_initializer",
            Self::DuplicateDestructuringBinding => "duplicate_destructuring_binding",
            Self::DuplicateLabel => "duplicate_label",
            Self::UndefinedLabel => "undefined_label",
            Self::InvalidContinueTarget => "invalid_continue_target",
            Self::UndeclaredExport => "undeclared_export",
        }
    }

    /// Stable diagnostic code for structured logging.
    pub fn diagnostic_code(self) -> &'static str {
        match self {
            Self::DuplicateBinding => "FE-STATIC-DIAG-DUP-BINDING-0001",
            Self::ConstWithoutInitializer => "FE-STATIC-DIAG-CONST-INIT-0002",
            Self::ImportInScript => "FE-STATIC-DIAG-IMPORT-SCRIPT-0003",
            Self::ExportInScript => "FE-STATIC-DIAG-EXPORT-SCRIPT-0004",
            Self::DuplicateExport => "FE-STATIC-DIAG-DUP-EXPORT-0005",
            Self::AwaitOutsideAsync => "FE-STATIC-DIAG-AWAIT-ASYNC-0006",
            Self::TemporalDeadZone => "FE-STATIC-DIAG-TDZ-0007",
            Self::LexicalVarCollision => "FE-STATIC-DIAG-LEX-VAR-0008",
            Self::EmptyDeclaratorList => "FE-STATIC-DIAG-EMPTY-DECL-0009",
            Self::ReservedWordBinding => "FE-STATIC-DIAG-RESERVED-0010",
            Self::ImportRedeclaration => "FE-STATIC-DIAG-IMPORT-REDECL-0011",
            Self::AssignmentToConst => "FE-STATIC-DIAG-ASSIGN-CONST-0012",
            Self::ReturnOutsideFunction => "FE-STATIC-DIAG-RETURN-OUTSIDE-0013",
            Self::BreakOutsideLoop => "FE-STATIC-DIAG-BREAK-OUTSIDE-0014",
            Self::ContinueOutsideLoop => "FE-STATIC-DIAG-CONTINUE-OUTSIDE-0015",
            Self::DuplicateParameter => "FE-STATIC-DIAG-DUP-PARAM-0016",
            Self::DeleteOfIdentifier => "FE-STATIC-DIAG-DELETE-IDENT-0017",
            Self::EvalArgumentsBinding => "FE-STATIC-DIAG-EVAL-ARGS-0018",
            Self::ForInInitializer => "FE-STATIC-DIAG-FOR-IN-INIT-0019",
            Self::DuplicateDestructuringBinding => "FE-STATIC-DIAG-DUP-DESTR-0020",
            Self::DuplicateLabel => "FE-STATIC-DIAG-DUP-LABEL-0021",
            Self::UndefinedLabel => "FE-STATIC-DIAG-UNDEFINED-LABEL-0022",
            Self::InvalidContinueTarget => "FE-STATIC-DIAG-CONTINUE-TARGET-0023",
            Self::UndeclaredExport => "FE-STATIC-DIAG-UNDECLARED-EXPORT-0024",
        }
    }
}

impl std::fmt::Display for StaticErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single static-semantic error with location and descriptive message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticError {
    pub kind: StaticErrorKind,
    pub message: String,
    pub span: SourceSpan,
}

impl StaticError {
    /// The same error in the form in which the parser refuses a program.
    pub fn into_parse_error(self, source_label: &str) -> crate::parser::ParseError {
        crate::parser::ParseError {
            code: crate::parser::ParseErrorCode::InvalidSyntax,
            message: format!("{} ({})", self.message, self.kind.diagnostic_code()),
            source_label: source_label.to_string(),
            span: Some(self.span),
            witness: None,
        }
    }

    pub fn new(kind: StaticErrorKind, message: impl Into<String>, span: SourceSpan) -> Self {
        Self {
            kind,
            message: message.into(),
            span,
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "diagnostic_code",
                CanonicalValue::str(self.kind.diagnostic_code()),
            ),
            ("kind", CanonicalValue::str(self.kind.as_str())),
            ("message", CanonicalValue::str(self.message.clone())),
            ("span", self.span.canonical_value()),
        ])
    }
}

impl std::fmt::Display for StaticError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{}] {} (line {}:{})",
            self.kind.diagnostic_code(),
            self.message,
            self.span.start_line,
            self.span.start_column,
        )
    }
}

// ---------------------------------------------------------------------------
// Analysis output
// ---------------------------------------------------------------------------

/// Result of static-semantic analysis: scope tree + binding map + errors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticAnalysisResult {
    /// Resolved scope tree (ready for IR1 consumption).
    pub scopes: Vec<ScopeNode>,
    /// All resolved bindings indexed by `BindingId`.
    pub bindings: Vec<ResolvedBinding>,
    /// Collected errors (empty means analysis passed).
    pub errors: Vec<StaticError>,
    /// Whether the tree was analyzed in module goal.
    pub is_module: bool,
    /// Whether the module contains top-level await expressions.
    pub has_top_level_await: bool,
}

impl StaticAnalysisResult {
    pub fn passed(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn error_count(&self) -> usize {
        self.errors.len()
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "bindings",
                CanonicalValue::Array(
                    self.bindings
                        .iter()
                        .map(ResolvedBinding::canonical_value)
                        .collect(),
                ),
            ),
            (
                "errors",
                CanonicalValue::Array(
                    self.errors
                        .iter()
                        .map(StaticError::canonical_value)
                        .collect(),
                ),
            ),
            ("is_module", CanonicalValue::Bool(self.is_module)),
            (
                "has_top_level_await",
                CanonicalValue::Bool(self.has_top_level_await),
            ),
            (
                "scopes",
                CanonicalValue::Array(self.scopes.iter().map(ScopeNode::canonical_value).collect()),
            ),
        ])
    }
}

// ---------------------------------------------------------------------------
// Strict-mode reserved words
// ---------------------------------------------------------------------------

/// ES2020 strict-mode reserved words that cannot be used as binding names.
const STRICT_RESERVED_WORDS: &[&str] = &[
    "implements",
    "interface",
    "let",
    "package",
    "private",
    "protected",
    "public",
    "static",
    "yield",
];

/// ES2020 keywords that cannot appear as binding identifiers.
const KEYWORD_BINDINGS: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
];

/// Extract individual exported names from a named export clause string.
///
/// The parser produces canonicalized clause strings like `{ a, b as c }`.
/// This function extracts the exported names (the "as" alias if present,
/// otherwise the local name). Returns an empty vec if the clause cannot
/// be parsed (falls back to whole-clause comparison).
fn extract_export_specifier_names(clause: &str) -> Vec<String> {
    let trimmed = clause.trim();
    let head = trimmed
        .split_once(" from ")
        .map(|(prefix, _)| prefix.trim())
        .unwrap_or(trimmed);
    let inner = match head.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        Some(s) => s.trim(),
        None => return Vec::new(),
    };
    if inner.is_empty() {
        return Vec::new();
    }
    let mut names = Vec::new();
    for specifier in inner.split(',') {
        let specifier = specifier.trim();
        if specifier.is_empty() {
            continue;
        }
        // Handle `local as exported` form: the exported name is the alias.
        let parts: Vec<&str> = specifier.split_whitespace().collect();
        let exported_name = match parts.as_slice() {
            [local] => *local,
            [_local, "as", alias] => *alias,
            _ => specifier,
        };
        // A string name is an encoded word of the head (bd-9vouw.429).
        names.push(crate::parser::decode_module_export_name(exported_name));
    }
    names
}

fn is_reserved_binding(name: &str, in_strict_mode: bool) -> bool {
    if in_strict_mode && STRICT_RESERVED_WORDS.contains(&name) {
        return true;
    }
    KEYWORD_BINDINGS.contains(&name)
}

fn has_ast_use_strict_directive(stmts: &[Statement]) -> bool {
    for stmt in stmts {
        let Statement::Expression(expr_stmt) = stmt else {
            break;
        };
        let Expression::StringLiteral(literal) = &expr_stmt.expression else {
            break;
        };
        if literal.as_str() == Some("use strict") {
            return true;
        }
    }
    false
}

fn arrow_source_has_use_strict(
    source_text: Option<&crate::ast::FunctionSourceText>,
    stmts: &[Statement],
) -> bool {
    if let Some(src) = source_text {
        if let Some((_, after_arrow)) = src.as_str().split_once("=>") {
            let trimmed = after_arrow.trim_start();
            if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                return crate::parser::source_has_use_strict_directive(inner, ParseGoal::Script);
            }
        }
        return false;
    }
    has_ast_use_strict_directive(stmts)
}

fn is_simple_parameter_list(params: &[crate::ast::FunctionParam]) -> bool {
    params
        .iter()
        .all(|p| matches!(p.pattern, crate::ast::BindingPattern::Identifier(_)))
}

// ---------------------------------------------------------------------------
// Analyzer state
// ---------------------------------------------------------------------------

struct AnalyzerState {
    scopes: Vec<ScopeNode>,
    bindings: Vec<ResolvedBinding>,
    errors: Vec<StaticError>,
    is_module: bool,
    in_strict_mode: bool,
    next_binding_id: BindingId,
    next_scope_index: u32,
    /// Export names seen so far (for duplicate detection).
    export_names: BTreeSet<String>,
    /// Import bindings (name -> span) for redeclaration detection.
    import_bindings: BTreeMap<String, SourceSpan>,
    /// Names of `const` bindings in scope (for assignment-to-const detection).
    const_bindings: BTreeSet<String>,
    /// Whether we are currently inside a function body.
    in_function: bool,
    /// Whether we are currently inside a loop body.
    in_loop: bool,
    /// Whether we are currently inside a switch statement.
    in_switch: bool,
    /// Enclosing labels in this function, true exactly for iteration targets.
    labels: BTreeMap<String, bool>,
    /// Whether the current statement list is a nested block/switch/try/loop scope.
    in_block_scope: bool,
    /// Simple catch parameter name for ES2020 Annex B.3.5 `var` allowance in direct catch body.
    catch_simple_param: Option<String>,
    /// Whether the immediately visited `Expression::Function` is an object concise method/accessor.
    in_concise_method_fn: bool,
    /// Whether the module contains top-level await expressions.
    has_top_level_await: bool,
    /// Whether `await` is valid in the current syntactic context.
    await_allowed: bool,
}

impl AnalyzerState {
    fn new(is_module: bool, in_strict_mode: bool) -> Self {
        Self {
            scopes: Vec::new(),
            bindings: Vec::new(),
            errors: Vec::new(),
            is_module,
            in_strict_mode,
            next_binding_id: 0,
            next_scope_index: 0,
            export_names: BTreeSet::new(),
            import_bindings: BTreeMap::new(),
            const_bindings: BTreeSet::new(),
            in_function: false,
            in_loop: false,
            in_switch: false,
            labels: BTreeMap::new(),
            in_block_scope: false,
            catch_simple_param: None,
            in_concise_method_fn: false,
            has_top_level_await: false,
            await_allowed: is_module,
        }
    }

    fn alloc_binding_id(&mut self) -> BindingId {
        let id = self.next_binding_id;
        self.next_binding_id += 1;
        id
    }

    fn alloc_scope_id(&mut self, depth: u32) -> ScopeId {
        let id = ScopeId {
            depth,
            index: self.next_scope_index,
        };
        self.next_scope_index += 1;
        id
    }

    fn push_error(&mut self, kind: StaticErrorKind, message: impl Into<String>, span: SourceSpan) {
        self.errors.push(StaticError::new(kind, message, span));
    }
}

// ---------------------------------------------------------------------------
// Core analysis
// ---------------------------------------------------------------------------

/// Run static-semantic analysis on an IR0 syntax tree.
///
/// Returns a `StaticAnalysisResult` with scope tree, bindings, and any errors.
/// The caller should check `result.passed()` before proceeding to lowering.
pub fn analyze(tree: &SyntaxTree) -> StaticAnalysisResult {
    let is_module = tree.goal == ParseGoal::Module;
    let script_strict = is_module || has_ast_use_strict_directive(&tree.body);
    analyze_with_strict_mode(tree, script_strict)
}

/// The first error that keeps a program from starting. Use of a binding before
/// its declaration and assignment to a constant are not among them: they throw
/// when that code runs. `commonjs` is the body of a CommonJS module, where a
/// top-level `return` is valid.
pub fn first_early_error(
    tree: &SyntaxTree,
    script_strict: bool,
    commonjs: bool,
) -> Option<StaticError> {
    analyze_with_strict_mode(tree, script_strict)
        .errors
        .into_iter()
        .find(|error| match error.kind {
            StaticErrorKind::TemporalDeadZone | StaticErrorKind::AssignmentToConst => false,
            StaticErrorKind::ReturnOutsideFunction => !commonjs,
            _ => true,
        })
}

/// Run static-semantic analysis with explicit top-level strictness (e.g. from
/// exact source directive-prologue scanning so escaped `"use\\x20strict"` is
/// not misclassified as a strict directive).
pub fn analyze_with_strict_mode(tree: &SyntaxTree, script_strict: bool) -> StaticAnalysisResult {
    let is_module = tree.goal == ParseGoal::Module;
    let mut state = AnalyzerState::new(is_module, is_module || script_strict);

    // Create top-level scope
    let top_scope_kind = if is_module {
        ScopeKind::Module
    } else {
        ScopeKind::Global
    };
    let top_scope_id = state.alloc_scope_id(0);

    // First pass: collect declarations in top scope
    let mut top_bindings: Vec<ResolvedBinding> = Vec::new();
    // Track names to detect duplicates
    let mut lexical_names: BTreeMap<String, SourceSpan> = BTreeMap::new();
    let mut var_names: BTreeMap<String, SourceSpan> = BTreeMap::new();

    for stmt in &tree.body {
        analyze_statement(
            &mut state,
            stmt,
            top_scope_id,
            &mut top_bindings,
            &mut lexical_names,
            &mut var_names,
        );
    }

    // ExportedBindings are checked against the complete ModuleItemList.
    // Imports and hoisted var declarations participate, ambient names do
    // not. Read the local half of the canonical clause without allocating
    // another name table. The parser already cooked identifier escapes.
    if is_module && !state.export_names.is_empty() {
        for statement in &tree.body {
            let Statement::Export(export) = statement else {
                continue;
            };
            let ExportKind::NamedClause(clause) = &export.kind else {
                continue;
            };
            if clause.source().is_some() {
                continue;
            }
            let Some(list) = clause
                .canonical_head()
                .trim()
                .strip_prefix('{')
                .and_then(|list| list.strip_suffix('}'))
            else {
                continue;
            };
            for name in list.split(',').filter_map(|s| s.split_whitespace().next()) {
                if !lexical_names.contains_key(name) && !var_names.contains_key(name) {
                    state.push_error(
                        StaticErrorKind::UndeclaredExport,
                        format!("exported binding '{name}' is not declared in this module"),
                        export.span,
                    );
                }
            }
        }
    }

    // Second pass: detect TDZ violations in expression statements
    let declared_before: BTreeSet<String> = BTreeSet::new();
    detect_tdz_violations(&mut state, &tree.body, &declared_before);

    let top_scope = ScopeNode {
        scope_id: top_scope_id,
        parent: None,
        kind: top_scope_kind,
        bindings: top_bindings.clone(),
    };
    state.scopes.push(top_scope);
    state.bindings.extend(top_bindings);

    StaticAnalysisResult {
        scopes: state.scopes,
        bindings: state.bindings,
        errors: state.errors,
        is_module,
        has_top_level_await: state.has_top_level_await,
    }
}

fn analyze_statement(
    state: &mut AnalyzerState,
    stmt: &Statement,
    scope_id: ScopeId,
    bindings: &mut Vec<ResolvedBinding>,
    lexical_names: &mut BTreeMap<String, SourceSpan>,
    var_names: &mut BTreeMap<String, SourceSpan>,
) {
    match stmt {
        Statement::Import(import) => {
            // Import only valid in Module goal
            if !state.is_module {
                state.push_error(
                    StaticErrorKind::ImportInScript,
                    "import declarations are only allowed in module code",
                    import.span,
                );
            }

            // Register import bindings (all local names in the clause).
            for binding_name in import.clause.binding_names() {
                let binding_name = binding_name.to_string();
                check_reserved(state, &binding_name, &import.span);

                // Check for duplicate import binding
                if let Some(prev_span) = state.import_bindings.get(binding_name.as_str()) {
                    state.push_error(
                        StaticErrorKind::ImportRedeclaration,
                        format!(
                            "import binding '{}' already declared at line {}",
                            binding_name, prev_span.start_line
                        ),
                        import.span,
                    );
                } else {
                    state
                        .import_bindings
                        .insert(binding_name.clone(), import.span);
                }

                // Check for collision with lexical bindings
                if let Some(prev_span) = lexical_names.get(binding_name.as_str()) {
                    state.push_error(
                        StaticErrorKind::DuplicateBinding,
                        format!(
                            "identifier '{}' already declared as lexical binding at line {}",
                            binding_name, prev_span.start_line
                        ),
                        import.span,
                    );
                } else {
                    lexical_names.insert(binding_name.clone(), import.span);
                }

                if let Some(prev_span) = var_names.get(binding_name.as_str()) {
                    state.push_error(
                        StaticErrorKind::LexicalVarCollision,
                        format!(
                            "import '{}' collides with var declaration at line {}",
                            binding_name, prev_span.start_line
                        ),
                        import.span,
                    );
                }

                let bid = state.alloc_binding_id();
                bindings.push(ResolvedBinding {
                    name: binding_name,
                    binding_id: bid,
                    scope: scope_id,
                    kind: BindingKind::Import,
                });
            }
        }

        Statement::Export(export) => {
            // Export only valid in Module goal
            if !state.is_module {
                state.push_error(
                    StaticErrorKind::ExportInScript,
                    "export declarations are only allowed in module code",
                    export.span,
                );
            }

            // Duplicate export name detection
            match &export.kind {
                ExportKind::Default(_) => {
                    let name = "default".to_string();
                    if !state.export_names.insert(name) {
                        state.push_error(
                            StaticErrorKind::DuplicateExport,
                            "duplicate default export",
                            export.span,
                        );
                    }
                }
                ExportKind::NamedClause(clause) => {
                    // Export-name checks consume only the canonical binding
                    // head; exact re-export source metadata is a loader key,
                    // not part of the exported-name namespace.
                    let canonical_head = clause.canonical_head();
                    // `export * as ns from m` exports one name; `export * from m`
                    // exports m's names, which are known only when m is linked
                    // (bd-332pq).
                    let canonical_head = canonical_head
                        .strip_prefix("* as ")
                        .unwrap_or(canonical_head);
                    let specifier_names = extract_export_specifier_names(canonical_head);
                    if canonical_head == "*"
                        || canonical_head
                            .strip_prefix('{')
                            .and_then(|head| head.strip_suffix('}'))
                            .is_some_and(|inner| inner.trim().is_empty())
                    {
                        // Bare stars defer names to linking. Empty lists name
                        // no bindings, even when they request a dependency.
                    } else if specifier_names.is_empty() {
                        // Entire clause as single name (legacy or single-specifier).
                        if !state
                            .export_names
                            .insert(crate::parser::decode_module_export_name(canonical_head))
                        {
                            state.push_error(
                                StaticErrorKind::DuplicateExport,
                                format!("duplicate export name '{canonical_head}'"),
                                export.span,
                            );
                        }
                    } else {
                        for exported_name in &specifier_names {
                            if !state.export_names.insert(exported_name.clone()) {
                                state.push_error(
                                    StaticErrorKind::DuplicateExport,
                                    format!("duplicate export name '{}'", exported_name),
                                    export.span,
                                );
                            }
                        }
                    }
                }
            }

            // Check for await in export default expression
            if let ExportKind::Default(ref expr) = export.kind {
                check_await_in_expression(state, expr, &export.span);
            }
        }

        Statement::VariableDeclaration(decl) => {
            if decl.kind == VariableDeclarationKind::AwaitUsing {
                check_await_context(state, &decl.span);
            }
            analyze_variable_declaration(state, decl, scope_id, bindings, lexical_names, var_names);
        }

        Statement::Expression(expr_stmt) => {
            check_await_in_expression(state, &expr_stmt.expression, &expr_stmt.span);
        }

        Statement::Block(block) => {
            let block_scope_id = state.alloc_scope_id(scope_id.depth + 1);
            let mut block_bindings: Vec<ResolvedBinding> = Vec::new();
            let mut block_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let mut block_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            state.in_block_scope = true;
            for child in &block.body {
                analyze_statement(
                    state,
                    child,
                    block_scope_id,
                    &mut block_bindings,
                    &mut block_lex,
                    &mut block_var,
                );
            }
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            hoist_block_vars(state, &block_var, lexical_names, var_names);
            let block_scope = ScopeNode {
                scope_id: block_scope_id,
                parent: Some(scope_id),
                kind: ScopeKind::Block,
                bindings: block_bindings.clone(),
            };
            state.scopes.push(block_scope);
            state.bindings.extend(block_bindings);
        }

        Statement::If(if_stmt) => {
            check_await_in_expression(state, &if_stmt.condition, &if_stmt.span);
            analyze_statement(
                state,
                &if_stmt.consequent,
                scope_id,
                bindings,
                lexical_names,
                var_names,
            );
            if let Some(ref alt) = if_stmt.alternate {
                analyze_statement(state, alt, scope_id, bindings, lexical_names, var_names);
            }
        }

        Statement::For(for_stmt) => {
            let for_scope_id = state.alloc_scope_id(scope_id.depth + 1);
            let mut for_bindings: Vec<ResolvedBinding> = Vec::new();
            let mut for_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let mut for_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            state.in_block_scope = true;
            if let Some(ref init) = for_stmt.init {
                analyze_statement(
                    state,
                    init,
                    for_scope_id,
                    &mut for_bindings,
                    &mut for_lex,
                    &mut for_var,
                );
            }
            if let Some(ref cond) = for_stmt.condition {
                check_await_in_expression(state, cond, &for_stmt.span);
            }
            if let Some(ref update) = for_stmt.update {
                check_await_in_expression(state, update, &for_stmt.span);
            }
            let prev_in_loop = state.in_loop;
            state.in_loop = true;
            analyze_statement(
                state,
                &for_stmt.body,
                for_scope_id,
                &mut for_bindings,
                &mut for_lex,
                &mut for_var,
            );
            state.in_loop = prev_in_loop;
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            hoist_block_vars(state, &for_var, lexical_names, var_names);
            let for_scope = ScopeNode {
                scope_id: for_scope_id,
                parent: Some(scope_id),
                kind: ScopeKind::Block,
                bindings: for_bindings.clone(),
            };
            state.scopes.push(for_scope);
            state.bindings.extend(for_bindings);
        }

        Statement::While(while_stmt) => {
            check_await_in_expression(state, &while_stmt.condition, &while_stmt.span);
            let prev_in_loop = state.in_loop;
            state.in_loop = true;
            analyze_statement(
                state,
                &while_stmt.body,
                scope_id,
                bindings,
                lexical_names,
                var_names,
            );
            state.in_loop = prev_in_loop;
        }

        Statement::DoWhile(do_while) => {
            let prev_in_loop = state.in_loop;
            state.in_loop = true;
            analyze_statement(
                state,
                &do_while.body,
                scope_id,
                bindings,
                lexical_names,
                var_names,
            );
            state.in_loop = prev_in_loop;
            check_await_in_expression(state, &do_while.condition, &do_while.span);
        }

        Statement::Return(ret) => {
            if !state.in_function {
                state.push_error(
                    StaticErrorKind::ReturnOutsideFunction,
                    "return statement is not allowed outside a function",
                    ret.span,
                );
            }
            if let Some(ref arg) = ret.argument {
                check_await_in_expression(state, arg, &ret.span);
            }
        }

        Statement::Throw(throw) => {
            check_await_in_expression(state, &throw.argument, &throw.span);
        }

        Statement::TryCatch(tc) => {
            {
                let mut try_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
                let mut try_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
                let prev_in_block = state.in_block_scope;
                let prev_catch_param = state.catch_simple_param.take();
                state.in_block_scope = true;
                for child in &tc.block.body {
                    analyze_statement(state, child, scope_id, bindings, &mut try_lex, &mut try_var);
                }
                state.in_block_scope = prev_in_block;
                state.catch_simple_param = prev_catch_param;
                hoist_block_vars(state, &try_var, lexical_names, var_names);
            }
            if let Some(ref handler) = tc.handler {
                let catch_scope_id = state.alloc_scope_id(scope_id.depth + 1);
                let mut catch_bindings: Vec<ResolvedBinding> = Vec::new();
                let mut catch_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
                let mut catch_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
                if let Some(ref param) = handler.parameter {
                    check_reserved(state, param, &handler.span);
                    let bid = state.alloc_binding_id();
                    catch_bindings.push(ResolvedBinding {
                        name: param.clone(),
                        binding_id: bid,
                        scope: catch_scope_id,
                        kind: BindingKind::Let,
                    });
                    catch_lex.insert(param.clone(), handler.span);
                }
                let prev_in_block = state.in_block_scope;
                let prev_catch_param =
                    std::mem::replace(&mut state.catch_simple_param, handler.parameter.clone());
                state.in_block_scope = true;
                for child in &handler.body.body {
                    analyze_statement(
                        state,
                        child,
                        catch_scope_id,
                        &mut catch_bindings,
                        &mut catch_lex,
                        &mut catch_var,
                    );
                }
                state.in_block_scope = prev_in_block;
                state.catch_simple_param = prev_catch_param;
                hoist_block_vars(state, &catch_var, lexical_names, var_names);
                let catch_scope = ScopeNode {
                    scope_id: catch_scope_id,
                    parent: Some(scope_id),
                    kind: ScopeKind::Block,
                    bindings: catch_bindings.clone(),
                };
                state.scopes.push(catch_scope);
                state.bindings.extend(catch_bindings);
            }
            if let Some(ref finalizer) = tc.finalizer {
                let mut fin_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
                let mut fin_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
                let prev_in_block = state.in_block_scope;
                let prev_catch_param = state.catch_simple_param.take();
                state.in_block_scope = true;
                for child in &finalizer.body {
                    analyze_statement(state, child, scope_id, bindings, &mut fin_lex, &mut fin_var);
                }
                state.in_block_scope = prev_in_block;
                state.catch_simple_param = prev_catch_param;
                hoist_block_vars(state, &fin_var, lexical_names, var_names);
            }
        }

        Statement::Switch(sw) => {
            check_await_in_expression(state, &sw.discriminant, &sw.span);
            let prev_in_switch = state.in_switch;
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            state.in_switch = true;
            state.in_block_scope = true;
            let mut sw_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let mut sw_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
            for case in &sw.cases {
                if let Some(ref test) = case.test {
                    check_await_in_expression(state, test, &sw.span);
                }
                for child in &case.consequent {
                    analyze_statement(state, child, scope_id, bindings, &mut sw_lex, &mut sw_var);
                }
            }
            state.in_switch = prev_in_switch;
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            hoist_block_vars(state, &sw_var, lexical_names, var_names);
        }

        Statement::Break(brk) => {
            if let Some(name) = &brk.label {
                if !state.labels.contains_key(name) {
                    state.push_error(
                        StaticErrorKind::UndefinedLabel,
                        format!("break has no enclosing label '{name}'"),
                        brk.span,
                    );
                }
            } else if !state.in_loop && !state.in_switch {
                state.push_error(
                    StaticErrorKind::BreakOutsideLoop,
                    "break statement must be inside a loop or switch",
                    brk.span,
                );
            }
        }

        Statement::Continue(cont) => {
            if let Some(name) = &cont.label {
                match state.labels.get(name) {
                    None => state.push_error(
                        StaticErrorKind::UndefinedLabel,
                        format!("continue has no enclosing label '{name}'"),
                        cont.span,
                    ),
                    Some(false) => state.push_error(
                        StaticErrorKind::InvalidContinueTarget,
                        format!("continue target '{name}' does not label a loop"),
                        cont.span,
                    ),
                    Some(true) => {}
                }
            } else if !state.in_loop {
                state.push_error(
                    StaticErrorKind::ContinueOutsideLoop,
                    "continue statement must be inside a loop",
                    cont.span,
                );
            }
        }

        Statement::Labeled(_) => {
            // In a: b: for (...) both names denote the same iteration.
            // A block around the loop makes its own labels break-only.
            let mut body = stmt;
            while let Statement::Labeled(label) = body {
                body = &label.body;
            }
            let iteration = matches!(
                body,
                Statement::For(_)
                    | Statement::ForIn(_)
                    | Statement::ForOf(_)
                    | Statement::While(_)
                    | Statement::DoWhile(_)
            );
            let mut inserted = Vec::new();
            let mut current = stmt;
            while let Statement::Labeled(label) = current {
                let name = &label.label;
                if let std::collections::btree_map::Entry::Vacant(slot) =
                    state.labels.entry(name.clone())
                {
                    slot.insert(iteration);
                    inserted.push(name);
                } else {
                    state.push_error(
                        StaticErrorKind::DuplicateLabel,
                        format!("duplicate enclosing label '{name}'"),
                        label.span,
                    );
                }
                current = &label.body;
            }
            analyze_statement(state, body, scope_id, bindings, lexical_names, var_names);
            for name in inserted {
                state.labels.remove(name);
            }
        }

        Statement::FunctionDeclaration(func) => {
            if let Some(ref name) = func.name {
                check_reserved(state, name, &func.span);
                let bid = state.alloc_binding_id();
                let is_lexical_fn = state.in_block_scope || (state.is_module && !state.in_function);
                bindings.push(ResolvedBinding {
                    name: name.clone(),
                    binding_id: bid,
                    scope: scope_id,
                    kind: if is_lexical_fn {
                        BindingKind::Let
                    } else {
                        BindingKind::Var
                    },
                });
                if state.in_block_scope {
                    // ES2020 §13.2.13 / Annex B.3.3: block-level function declarations
                    // collide with `let`/`const`/`class`/`var` in the same block, and
                    // duplicate block functions collide in strict mode or for async/generator.
                    if let Some(prev_span) = var_names.get(name) {
                        state.push_error(
                            StaticErrorKind::LexicalVarCollision,
                            format!(
                                "function '{}' collides with var declaration at line {}",
                                name, prev_span.start_line
                            ),
                            func.span,
                        );
                    }
                    if let Some(prev_span) = lexical_names.get(name) {
                        if state.in_strict_mode || func.is_async || func.is_generator {
                            state.push_error(
                                StaticErrorKind::DuplicateBinding,
                                format!(
                                    "identifier '{}' has already been declared at line {}",
                                    name, prev_span.start_line
                                ),
                                func.span,
                            );
                        }
                    } else if state.in_strict_mode || func.is_async || func.is_generator {
                        lexical_names.insert(name.clone(), func.span);
                    }
                } else if state.is_module && !state.in_function {
                    if let Some(prev_span) = lexical_names.get(name) {
                        state.push_error(
                            StaticErrorKind::DuplicateBinding,
                            format!(
                                "identifier '{}' has already been declared at line {}",
                                name, prev_span.start_line
                            ),
                            func.span,
                        );
                    } else {
                        lexical_names.insert(name.clone(), func.span);
                    }
                    if let Some(prev_span) = var_names.get(name) {
                        state.push_error(
                            StaticErrorKind::LexicalVarCollision,
                            format!(
                                "function '{}' collides with var declaration at line {}",
                                name, prev_span.start_line
                            ),
                            func.span,
                        );
                    }
                } else {
                    if let Some(prev_span) = lexical_names.get(name) {
                        state.push_error(
                            StaticErrorKind::LexicalVarCollision,
                            format!(
                                "function '{}' collides with lexical declaration at line {}",
                                name, prev_span.start_line
                            ),
                            func.span,
                        );
                    }
                    var_names.insert(name.clone(), func.span);
                }
            }
            analyze_function_like(
                state,
                Some(scope_id),
                scope_id.depth + 1,
                None,
                &func.params,
                &func.body,
                func.is_async,
                func.is_generator,
                func.strict,
                func.source_text.is_some(),
                false,
                &func.span,
            );
        }

        Statement::ClassDeclaration(class_decl) => {
            if let Some(ref name) = class_decl.name {
                let prev_strict = state.in_strict_mode;
                state.in_strict_mode = true;
                check_reserved(state, name, &class_decl.span);
                state.in_strict_mode = prev_strict;

                if let Some(prev_span) = lexical_names.get(name) {
                    state.push_error(
                        StaticErrorKind::DuplicateBinding,
                        format!(
                            "identifier '{}' has already been declared at line {}",
                            name, prev_span.start_line
                        ),
                        class_decl.span,
                    );
                } else {
                    lexical_names.insert(name.clone(), class_decl.span);
                }

                if let Some(prev_span) = var_names.get(name) {
                    state.push_error(
                        StaticErrorKind::LexicalVarCollision,
                        format!(
                            "class binding '{}' collides with var declaration at line {}",
                            name, prev_span.start_line
                        ),
                        class_decl.span,
                    );
                }

                if !state.in_function
                    && scope_id.depth == 0
                    && let Some(prev_span) = state.import_bindings.get(name)
                {
                    state.push_error(
                        StaticErrorKind::DuplicateBinding,
                        format!(
                            "identifier '{}' already declared as import binding at line {}",
                            name, prev_span.start_line
                        ),
                        class_decl.span,
                    );
                }

                let bid = state.alloc_binding_id();
                bindings.push(ResolvedBinding {
                    name: name.clone(),
                    binding_id: bid,
                    scope: scope_id,
                    kind: BindingKind::Let,
                });
            }

            analyze_class_elements(
                state,
                Some(scope_id),
                scope_id.depth + 1,
                None,
                class_decl.super_class.as_deref(),
                &class_decl.body,
                &class_decl.span,
            );
        }

        Statement::ForIn(for_in_stmt) => {
            check_await_in_expression(state, &for_in_stmt.object, &for_in_stmt.span);
            // ES2020 §13.7.5.1 + Annex B.3.6: a for-in binding may not have an
            // initializer, except Annex B sloppy-mode `for (var <ident> = expr in obj)`.
            if let crate::ast::BindingPattern::AssignmentPattern { left, right } =
                &for_in_stmt.binding
            {
                check_await_in_expression(state, right, &for_in_stmt.span);
                let annex_b_sloppy_var_ident = !state.in_strict_mode
                    && for_in_stmt.binding_kind == Some(VariableDeclarationKind::Var)
                    && matches!(left.as_ref(), crate::ast::BindingPattern::Identifier(_));
                if !annex_b_sloppy_var_ident {
                    state.errors.push(StaticError::new(
                        StaticErrorKind::ForInInitializer,
                        "for-in loop variable declaration may not have an initializer",
                        for_in_stmt.span,
                    ));
                }
            }
            // Check binding names for reserved words
            for bound_name in for_in_stmt.binding.binding_names() {
                check_reserved(state, bound_name, &for_in_stmt.span);
            }
            // Lexical declaration patterns reject duplicate bound names. Bare
            // assignment and `var` patterns may repeat a target and update it
            // from left to right.
            if for_in_stmt
                .binding_kind
                .is_some_and(VariableDeclarationKind::is_lexical)
            {
                check_destructuring_duplicates(state, &for_in_stmt.binding, &for_in_stmt.span);
            }
            // Create scope for for-in binding if let/const
            let for_in_scope_id = state.alloc_scope_id(scope_id.depth + 1);
            let mut for_in_bindings: Vec<ResolvedBinding> = Vec::new();
            let mut for_in_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let mut for_in_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
            if let Some(kind) = for_in_stmt.binding_kind {
                let bk = binding_kind_for_variable_declaration(kind);
                let mut declared_var_names = BTreeSet::new();
                for bound_name in for_in_stmt.binding.binding_names() {
                    if bk == BindingKind::Var {
                        for_in_var.insert(bound_name.to_string(), for_in_stmt.span);
                        if !declared_var_names.insert(bound_name.to_string()) {
                            continue;
                        }
                    } else {
                        for_in_lex.insert(bound_name.to_string(), for_in_stmt.span);
                    }
                    let bid = state.alloc_binding_id();
                    for_in_bindings.push(ResolvedBinding {
                        name: bound_name.to_string(),
                        binding_id: bid,
                        scope: for_in_scope_id,
                        kind: bk,
                    });
                }
            }
            let prev_in_loop = state.in_loop;
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            state.in_loop = true;
            state.in_block_scope = true;
            analyze_statement(
                state,
                &for_in_stmt.body,
                for_in_scope_id,
                &mut for_in_bindings,
                &mut for_in_lex,
                &mut for_in_var,
            );
            state.in_loop = prev_in_loop;
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            hoist_block_vars(state, &for_in_var, lexical_names, var_names);
            let for_in_scope = ScopeNode {
                scope_id: for_in_scope_id,
                parent: Some(scope_id),
                kind: ScopeKind::Block,
                bindings: for_in_bindings.clone(),
            };
            state.scopes.push(for_in_scope);
            state.bindings.extend(for_in_bindings);
        }

        Statement::ForOf(for_of_stmt) => {
            if for_of_stmt.binding_kind == Some(VariableDeclarationKind::AwaitUsing) {
                check_await_context(state, &for_of_stmt.span);
            }
            check_await_in_expression(state, &for_of_stmt.iterable, &for_of_stmt.span);
            // ES2020 §13.7.5.1: for-of bindings may NEVER have an initializer
            // (Annex B.3.6 applies exclusively to sloppy-mode `for-in`).
            if let crate::ast::BindingPattern::AssignmentPattern { right, .. } =
                &for_of_stmt.binding
            {
                check_await_in_expression(state, right, &for_of_stmt.span);
                state.errors.push(StaticError::new(
                    StaticErrorKind::ForInInitializer,
                    "for-of loop variable declaration may not have an initializer",
                    for_of_stmt.span,
                ));
            }
            // Check binding names for reserved words
            for bound_name in for_of_stmt.binding.binding_names() {
                check_reserved(state, bound_name, &for_of_stmt.span);
            }
            // Lexical declaration patterns reject duplicate bound names. Bare
            // assignment and `var` patterns may repeat a target and update it
            // from left to right.
            if for_of_stmt
                .binding_kind
                .is_some_and(VariableDeclarationKind::is_lexical)
            {
                check_destructuring_duplicates(state, &for_of_stmt.binding, &for_of_stmt.span);
            }
            // Create scope for for-of binding if let/const
            let for_of_scope_id = state.alloc_scope_id(scope_id.depth + 1);
            let mut for_of_bindings: Vec<ResolvedBinding> = Vec::new();
            let mut for_of_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
            let mut for_of_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
            if let Some(kind) = for_of_stmt.binding_kind {
                let bk = binding_kind_for_variable_declaration(kind);
                let mut declared_var_names = BTreeSet::new();
                for bound_name in for_of_stmt.binding.binding_names() {
                    if bk == BindingKind::Var {
                        for_of_var.insert(bound_name.to_string(), for_of_stmt.span);
                        if !declared_var_names.insert(bound_name.to_string()) {
                            continue;
                        }
                    } else {
                        for_of_lex.insert(bound_name.to_string(), for_of_stmt.span);
                    }
                    let bid = state.alloc_binding_id();
                    for_of_bindings.push(ResolvedBinding {
                        name: bound_name.to_string(),
                        binding_id: bid,
                        scope: for_of_scope_id,
                        kind: bk,
                    });
                }
            }
            let prev_in_loop = state.in_loop;
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            state.in_loop = true;
            state.in_block_scope = true;
            analyze_statement(
                state,
                &for_of_stmt.body,
                for_of_scope_id,
                &mut for_of_bindings,
                &mut for_of_lex,
                &mut for_of_var,
            );
            state.in_loop = prev_in_loop;
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            hoist_block_vars(state, &for_of_var, lexical_names, var_names);
            let for_of_scope = ScopeNode {
                scope_id: for_of_scope_id,
                parent: Some(scope_id),
                kind: ScopeKind::Block,
                bindings: for_of_bindings.clone(),
            };
            state.scopes.push(for_of_scope);
            state.bindings.extend(for_of_bindings);
        }
        Statement::With(with_stmt) => {
            // Check the object expression
            check_await_in_expression(state, &with_stmt.object, &with_stmt.span);
            // Analyze the body statement
            analyze_statement(
                state,
                &with_stmt.body,
                scope_id,
                bindings,
                lexical_names,
                var_names,
            );
        }
    }
}

fn hoist_block_vars(
    state: &mut AnalyzerState,
    child_var: &BTreeMap<String, SourceSpan>,
    parent_lex: &BTreeMap<String, SourceSpan>,
    parent_var: &mut BTreeMap<String, SourceSpan>,
) {
    for (name, span) in child_var {
        if state.catch_simple_param.as_deref() != Some(name.as_str())
            && let Some(prev_span) = parent_lex.get(name.as_str())
        {
            state.push_error(
                StaticErrorKind::LexicalVarCollision,
                format!(
                    "var '{}' collides with lexical declaration at line {}",
                    name, prev_span.start_line
                ),
                *span,
            );
        }
        parent_var.entry(name.clone()).or_insert(*span);
    }
}

fn walk_pattern_defaults(
    state: &mut AnalyzerState,
    pattern: &crate::ast::BindingPattern,
    span: &SourceSpan,
) {
    match pattern {
        crate::ast::BindingPattern::Identifier(_) => {}
        crate::ast::BindingPattern::ObjectPattern(props) => {
            for prop in props {
                if prop.computed {
                    walk_expression(state, &prop.key, span);
                }
                walk_pattern_defaults(state, &prop.value, span);
            }
        }
        crate::ast::BindingPattern::ArrayPattern(elems) => {
            for elem in elems.iter().flatten() {
                walk_pattern_defaults(state, elem, span);
            }
        }
        crate::ast::BindingPattern::Rest(inner) => walk_pattern_defaults(state, inner, span),
        crate::ast::BindingPattern::AssignmentPattern { left, right } => {
            walk_pattern_defaults(state, left, span);
            walk_expression(state, right, span);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_function_like(
    state: &mut AnalyzerState,
    parent_scope: Option<ScopeId>,
    scope_depth: u32,
    self_expr_name: Option<&str>,
    params: &[crate::ast::FunctionParam],
    body: &crate::ast::BlockStatement,
    is_async: bool,
    is_generator: bool,
    func_strict: bool,
    has_source_text: bool,
    is_concise_method: bool,
    span: &SourceSpan,
) {
    let fn_strict = state.in_strict_mode
        || func_strict
        || (!has_source_text && has_ast_use_strict_directive(&body.body));
    let forbid_dup_params = fn_strict
        || is_async
        || is_generator
        || is_concise_method
        || !is_simple_parameter_list(params);

    let func_scope_id = state.alloc_scope_id(scope_depth);
    let mut func_bindings: Vec<ResolvedBinding> = Vec::new();
    let mut func_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
    let mut func_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
    let mut seen_params: BTreeSet<String> = BTreeSet::new();

    let prev_strict = state.in_strict_mode;
    let prev_in_function = state.in_function;
    let prev_in_loop = state.in_loop;
    let prev_in_switch = state.in_switch;
    let enclosing_labels = std::mem::take(&mut state.labels);
    let prev_in_block = state.in_block_scope;
    let prev_catch_param = state.catch_simple_param.take();
    let prev_const_bindings = std::mem::take(&mut state.const_bindings);
    let prev_await_allowed = state.await_allowed;
    let prev_concise = state.in_concise_method_fn;

    state.in_strict_mode = fn_strict;
    state.in_function = true;
    state.in_loop = false;
    state.in_switch = false;
    state.in_block_scope = false;
    state.in_concise_method_fn = false;

    if let Some(name) = self_expr_name {
        check_reserved(state, name, span);
    }

    // ES2020 §14.1.2 / §14.7.1: `await` is disallowed inside FormalParameters.
    state.await_allowed = false;
    for param in params {
        for bound_name in param.pattern.binding_names() {
            check_reserved(state, bound_name, &param.span);
            if !seen_params.insert(bound_name.to_string()) && forbid_dup_params {
                state.push_error(
                    StaticErrorKind::DuplicateParameter,
                    format!("duplicate parameter name '{}'", bound_name),
                    param.span,
                );
            }
            let bid = state.alloc_binding_id();
            func_bindings.push(ResolvedBinding {
                name: bound_name.to_string(),
                binding_id: bid,
                scope: func_scope_id,
                kind: BindingKind::Parameter,
            });
        }
        if forbid_dup_params {
            check_destructuring_duplicates(state, &param.pattern, &param.span);
        }
        walk_pattern_defaults(state, &param.pattern, &param.span);
    }

    state.await_allowed = is_async;
    for child in &body.body {
        analyze_statement(
            state,
            child,
            func_scope_id,
            &mut func_bindings,
            &mut func_lex,
            &mut func_var,
        );
    }

    state.in_strict_mode = prev_strict;
    state.in_function = prev_in_function;
    state.in_loop = prev_in_loop;
    state.in_switch = prev_in_switch;
    state.labels = enclosing_labels;
    state.in_block_scope = prev_in_block;
    state.catch_simple_param = prev_catch_param;
    state.const_bindings = prev_const_bindings;
    state.await_allowed = prev_await_allowed;
    state.in_concise_method_fn = prev_concise;

    let func_scope = ScopeNode {
        scope_id: func_scope_id,
        parent: parent_scope,
        kind: ScopeKind::Function,
        bindings: func_bindings.clone(),
    };
    state.scopes.push(func_scope);
    state.bindings.extend(func_bindings);
}

fn analyze_class_elements(
    state: &mut AnalyzerState,
    parent_scope: Option<ScopeId>,
    method_depth: u32,
    self_expr_name: Option<&str>,
    super_class: Option<&Expression>,
    body: &[crate::ast::MethodDefinition],
    span: &SourceSpan,
) {
    // ES2020 §10.2.1: all parts of a ClassDeclaration or ClassExpression are strict mode code.
    let prev_strict = state.in_strict_mode;
    state.in_strict_mode = true;

    if let Some(name) = self_expr_name {
        check_reserved(state, name, span);
    }

    if let Some(super_expr) = super_class {
        check_await_in_expression(state, super_expr, span);
    }

    for method in body {
        check_await_in_expression(state, &method.key, &method.span);
        analyze_function_like(
            state,
            parent_scope,
            method_depth,
            None,
            &method.params,
            &method.body,
            method.is_async,
            method.is_generator,
            true,
            method.source_text.is_some(),
            true,
            &method.span,
        );
    }

    state.in_strict_mode = prev_strict;
}

fn analyze_variable_declaration(
    state: &mut AnalyzerState,
    decl: &VariableDeclaration,
    scope_id: ScopeId,
    bindings: &mut Vec<ResolvedBinding>,
    lexical_names: &mut BTreeMap<String, SourceSpan>,
    var_names: &mut BTreeMap<String, SourceSpan>,
) {
    // Empty declarator list check
    if decl.declarations.is_empty() {
        state.push_error(
            StaticErrorKind::EmptyDeclaratorList,
            format!("{} declaration has no declarators", decl.kind.as_str()),
            decl.span,
        );
        return;
    }

    let binding_kind = binding_kind_for_variable_declaration(decl.kind);
    let is_lexical = decl.kind.is_lexical();

    for declarator in &decl.declarations {
        let names = declarator.pattern.binding_names();
        let primary_name = names.first().copied().unwrap_or("_").to_string();

        // Reserved word check for all bound names
        for bound_name in &names {
            check_reserved(state, bound_name, &declarator.span);
        }

        // Check for duplicate names within a single lexical destructuring pattern;
        // `var { a, a } = obj` is valid in ES2020 (§13.3.2).
        if is_lexical {
            check_destructuring_duplicates(state, &declarator.pattern, &declarator.span);
        }

        // const without initializer
        if decl.kind.is_immutable() && declarator.initializer.is_none() {
            state.push_error(
                StaticErrorKind::ConstWithoutInitializer,
                format!(
                    "{} declaration '{}' must have an initializer",
                    decl.kind.as_str(),
                    primary_name
                ),
                declarator.span,
            );
        }

        // TDZ self-reference: a let/const binding is uninitialized while its own
        // initializer evaluates, so directly reading or writing it there is a
        // temporal-dead-zone access -> ReferenceError (ES2020 §13.3.1.4). This
        // is the for-head case `for (let x = (x = 1); …)` (DISC-007 /
        // bd-bg9l1.27.5) and the general `let x = x` form. References deferred
        // inside nested closures (`let f = () => f`) are not violations.
        if is_lexical && let Some(ref init_expr) = declarator.initializer {
            let targets: BTreeSet<&str> = names.iter().copied().collect();
            if let Some(hit) = initializer_self_reference(init_expr, &targets) {
                state.push_error(
                    StaticErrorKind::TemporalDeadZone,
                    format!(
                        "cannot access '{hit}' before initialization (temporal dead zone): \
                         a '{}' binding may not be referenced in its own initializer",
                        decl.kind.as_str()
                    ),
                    declarator.span,
                );
            }
        }

        for name in &names {
            if is_lexical {
                // Check duplicate lexical binding
                if let Some(prev_span) = lexical_names.get(*name) {
                    state.push_error(
                        StaticErrorKind::DuplicateBinding,
                        format!(
                            "identifier '{}' has already been declared at line {}",
                            name, prev_span.start_line
                        ),
                        declarator.span,
                    );
                } else {
                    lexical_names.insert((*name).to_string(), declarator.span);
                }

                // Check collision with var
                if let Some(prev_span) = var_names.get(*name) {
                    state.push_error(
                        StaticErrorKind::LexicalVarCollision,
                        format!(
                            "lexical binding '{}' collides with var declaration at line {}",
                            name, prev_span.start_line
                        ),
                        declarator.span,
                    );
                }

                // Check collision with module-level import bindings only in the
                // module root scope; nested functions/blocks/loops may shadow
                // imported names with lexical declarations (ES2020 §15.2.1.1).
                // Function expressions and block arrows have their own
                // depth-zero root, including functions inside a for-await loop.
                if !state.in_function
                    && scope_id.depth == 0
                    && let Some(prev_span) = state.import_bindings.get(*name)
                {
                    state.push_error(
                        StaticErrorKind::DuplicateBinding,
                        format!(
                            "identifier '{}' already declared as import binding at line {}",
                            name, prev_span.start_line
                        ),
                        declarator.span,
                    );
                }
            } else {
                // var declaration (ES2020 Annex B.3.5 allows `var e` for simple catch parameter `e`)
                if state.catch_simple_param.as_deref() != Some(*name)
                    && let Some(prev_span) = lexical_names.get(*name)
                {
                    state.push_error(
                        StaticErrorKind::LexicalVarCollision,
                        format!(
                            "var '{}' collides with lexical declaration at line {}",
                            name, prev_span.start_line
                        ),
                        declarator.span,
                    );
                }
                var_names.insert((*name).to_string(), declarator.span);
            }

            // Track const bindings for assignment-to-const detection
            if decl.kind.is_immutable() {
                state.const_bindings.insert((*name).to_string());
            }

            let bid = state.alloc_binding_id();
            bindings.push(ResolvedBinding {
                name: (*name).to_string(),
                binding_id: bid,
                scope: scope_id,
                kind: binding_kind,
            });
        } // end for name in &names

        // Check await in initializer
        if let Some(ref init_expr) = declarator.initializer {
            check_await_in_expression(state, init_expr, &declarator.span);
        }
        walk_pattern_defaults(state, &declarator.pattern, &declarator.span);
    }
}

fn check_reserved(state: &mut AnalyzerState, name: &str, span: &SourceSpan) {
    if is_reserved_binding(name, state.in_strict_mode) {
        state.push_error(
            StaticErrorKind::ReservedWordBinding,
            format!(
                "'{}' is a reserved word and cannot be used as a binding name",
                name
            ),
            span.clone(),
        );
    }
    // ES2020 §12.1.1: 'eval' and 'arguments' cannot be binding names in strict mode
    if state.in_strict_mode && (name == "eval" || name == "arguments") {
        state.push_error(
            StaticErrorKind::EvalArgumentsBinding,
            format!("'{}' cannot be used as a binding name in strict mode", name),
            span.clone(),
        );
    }
}

/// Check for duplicate binding names within a single destructuring pattern.
///
/// Unlike the top-level duplicate check (which compares across declarations),
/// this catches things like `let { a, a } = obj` or `([x, x]) => ...`.
fn check_destructuring_duplicates(
    state: &mut AnalyzerState,
    pattern: &crate::ast::BindingPattern,
    span: &SourceSpan,
) {
    let names = pattern.binding_names();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for name in &names {
        if !seen.insert(name) {
            state.push_error(
                StaticErrorKind::DuplicateDestructuringBinding,
                format!("duplicate binding name '{}' in destructuring pattern", name),
                span.clone(),
            );
        }
    }
}

fn check_await_context(state: &mut AnalyzerState, span: &SourceSpan) {
    if !state.await_allowed {
        state.push_error(
            StaticErrorKind::AwaitOutsideAsync,
            "await is only valid in async functions or module top-level",
            *span,
        );
    } else if state.is_module && !state.in_function {
        state.has_top_level_await = true;
    }
}

/// Recursively walk an expression tree, checking for:
/// - `await` outside async/module context
/// - `delete` of a bare identifier in strict mode
/// - Assignment to const-declared bindings
fn walk_expression(state: &mut AnalyzerState, expr: &Expression, span: &SourceSpan) {
    match expr {
        Expression::Await(inner) => {
            check_await_context(state, span);
            walk_expression(state, inner, span);
        }
        Expression::Yield { argument, .. } => {
            if let Some(arg) = argument {
                walk_expression(state, arg, span);
            }
        }
        Expression::SpreadElement(inner) => {
            walk_expression(state, inner, span);
        }
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            walk_expression(state, current, span);
            for node in right_nodes.into_iter().rev() {
                walk_expression(state, node, span);
            }
        }
        Expression::Unary {
            operator, argument, ..
        } => {
            let is_strict_delete = matches!(operator, crate::ast::UnaryOperator::StrictDelete)
                || (matches!(operator, crate::ast::UnaryOperator::Delete) && state.in_strict_mode);
            if is_strict_delete && matches!(argument.as_ref(), Expression::Identifier(_)) {
                state.push_error(
                    StaticErrorKind::DeleteOfIdentifier,
                    "delete of a bare identifier is not allowed in strict mode",
                    span.clone(),
                );
            }
            walk_expression(state, argument, span);
        }
        Expression::Assignment { left, right, .. } => {
            if let Expression::Identifier(name) = left.as_ref()
                && state.const_bindings.contains(name.as_str())
            {
                state.push_error(
                    StaticErrorKind::AssignmentToConst,
                    format!("assignment to constant variable '{}'", name),
                    span.clone(),
                );
            }
            walk_expression(state, left, span);
            walk_expression(state, right, span);
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            walk_expression(state, test, span);
            walk_expression(state, consequent, span);
            walk_expression(state, alternate, span);
        }
        Expression::Call { .. }
        | Expression::Member { .. }
        | Expression::OptionalCall { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            loop {
                match current {
                    Expression::Call {
                        callee, arguments, ..
                    }
                    | Expression::OptionalCall {
                        callee, arguments, ..
                    } => {
                        for arg in arguments.iter().rev() {
                            side_nodes.push(arg);
                        }
                        current = callee.as_ref();
                    }
                    Expression::Member {
                        object, property, ..
                    }
                    | Expression::OptionalMember {
                        object, property, ..
                    } => {
                        side_nodes.push(property.as_ref());
                        current = object.as_ref();
                    }
                    _ => break,
                }
            }
            walk_expression(state, current, span);
            for node in side_nodes.into_iter().rev() {
                walk_expression(state, node, span);
            }
        }
        Expression::ArrayLiteral(elements) => {
            for elem in elements.iter().flatten() {
                walk_expression(state, elem, span);
            }
        }
        Expression::ObjectLiteral(props) => {
            for prop in props {
                walk_expression(state, &prop.key, span);
                let prev_concise = state.in_concise_method_fn;
                state.in_concise_method_fn = prop.kind != crate::ast::ObjectPropertyKind::Data;
                walk_expression(state, &prop.value, span);
                state.in_concise_method_fn = prev_concise;
            }
        }
        Expression::ArrowFunction {
            params,
            body,
            is_async,
            source_text,
        } => {
            let arrow_strict = state.in_strict_mode
                || match body {
                    crate::ast::ArrowBody::Block(block) => {
                        arrow_source_has_use_strict(source_text.as_ref(), &block.body)
                    }
                    crate::ast::ArrowBody::Expression(_) => false,
                };
            let prev_strict = state.in_strict_mode;
            let prev_in_function = state.in_function;
            let prev_in_loop = state.in_loop;
            let prev_in_switch = state.in_switch;
            let enclosing_labels = std::mem::take(&mut state.labels);
            let prev_in_block = state.in_block_scope;
            let prev_catch_param = state.catch_simple_param.take();
            let prev_await_allowed = state.await_allowed;
            let prev_concise = state.in_concise_method_fn;

            state.in_strict_mode = arrow_strict;
            state.in_concise_method_fn = false;
            state.await_allowed = false;

            // ES2020 §14.2.1: ArrowParameters ALWAYS forbid duplicate parameter names
            // even in non-strict script mode.
            let mut seen_params: BTreeSet<String> = BTreeSet::new();
            for param in params {
                for bound_name in param.pattern.binding_names() {
                    check_reserved(state, bound_name, &param.span);
                    if !seen_params.insert(bound_name.to_string()) {
                        state.push_error(
                            StaticErrorKind::DuplicateParameter,
                            format!("duplicate parameter name '{}'", bound_name),
                            param.span,
                        );
                    }
                }
                check_destructuring_duplicates(state, &param.pattern, &param.span);
                walk_pattern_defaults(state, &param.pattern, &param.span);
            }

            state.in_function = true;
            state.in_loop = false;
            state.in_switch = false;
            state.in_block_scope = false;
            state.await_allowed = *is_async;
            match body {
                crate::ast::ArrowBody::Expression(inner) => {
                    walk_expression(state, inner, span);
                }
                crate::ast::ArrowBody::Block(block) => {
                    // Arrow block body creates a function scope context
                    let prev_const = std::mem::take(&mut state.const_bindings);
                    let arrow_scope_id = state.alloc_scope_id(0);
                    let mut arrow_bindings: Vec<ResolvedBinding> = Vec::new();
                    let mut arrow_lex: BTreeMap<String, SourceSpan> = BTreeMap::new();
                    let mut arrow_var: BTreeMap<String, SourceSpan> = BTreeMap::new();
                    for child in &block.body {
                        analyze_statement(
                            state,
                            child,
                            arrow_scope_id,
                            &mut arrow_bindings,
                            &mut arrow_lex,
                            &mut arrow_var,
                        );
                    }
                    state.const_bindings = prev_const;
                    let arrow_scope = ScopeNode {
                        scope_id: arrow_scope_id,
                        parent: None,
                        kind: ScopeKind::Function,
                        bindings: arrow_bindings.clone(),
                    };
                    state.scopes.push(arrow_scope);
                    state.bindings.extend(arrow_bindings);
                }
            }
            state.in_strict_mode = prev_strict;
            state.in_function = prev_in_function;
            state.in_loop = prev_in_loop;
            state.in_switch = prev_in_switch;
            state.labels = enclosing_labels;
            state.in_block_scope = prev_in_block;
            state.catch_simple_param = prev_catch_param;
            state.await_allowed = prev_await_allowed;
            state.in_concise_method_fn = prev_concise;
        }
        Expression::New {
            callee, arguments, ..
        } => {
            walk_expression(state, callee, span);
            for arg in arguments {
                walk_expression(state, arg, span);
            }
        }
        Expression::TemplateLiteral { expressions, .. } => {
            for expr in expressions {
                walk_expression(state, expr, span);
            }
        }
        Expression::Function {
            name,
            params,
            body,
            is_async,
            is_generator,
            source_text,
            strict,
        } => {
            let is_concise_method = state.in_concise_method_fn;
            analyze_function_like(
                state,
                None,
                0,
                name.as_deref(),
                params,
                body,
                *is_async,
                *is_generator,
                *strict,
                source_text.is_some(),
                is_concise_method,
                span,
            );
        }
        Expression::ClassExpression {
            name,
            super_class,
            body,
            ..
        } => {
            analyze_class_elements(
                state,
                None,
                1,
                name.as_deref(),
                super_class.as_deref(),
                body,
                span,
            );
        }
        Expression::Identifier(_)
        | Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::FloatLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral
        | Expression::UndefinedLiteral
        | Expression::This
        | Expression::SloppyThis
        | Expression::NewTarget
        | Expression::ImportMeta
        | Expression::Super
        | Expression::Raw(_)
        | Expression::RegExpLiteral { .. } => {}
    }
}

/// Backward-compat alias used by existing call sites.
fn check_await_in_expression(state: &mut AnalyzerState, expr: &Expression, span: &SourceSpan) {
    walk_expression(state, expr, span);
}

/// First binding name in `targets` that is *directly* referenced (read or
/// written) by `expr`, or `None`.
///
/// "Directly" deliberately excludes references nested inside a function or
/// arrow body: those are deferred and only run after the binding is
/// initialized, so they are not temporal-dead-zone violations (e.g.
/// `let x = () => x` and `let f = () => f()` are legal). This is used to flag a
/// `let`/`const` binding that references itself within its own initializer
/// (ES2020 §13.3.1.4 / §13.7.4) — a `ReferenceError` — covering the for-head
/// form `for (let x = (x = 1); …)` (DISC-007 / bd-bg9l1.27.5).
///
/// Coverage is conservative: expression shapes that cannot lexically contain a
/// bare binding reference (and any not enumerated) return `None`. A missed
/// case is at worst a false negative (an undetected violation) — never a false
/// positive that would reject valid code.
fn initializer_self_reference(expr: &Expression, targets: &BTreeSet<&str>) -> Option<String> {
    match expr {
        Expression::Identifier(name) => targets.contains(name.as_str()).then(|| name.clone()),
        Expression::Await(inner) | Expression::SpreadElement(inner) => {
            initializer_self_reference(inner, targets)
        }
        Expression::Unary { argument, .. } => initializer_self_reference(argument, targets),
        Expression::Yield { argument, .. } => argument
            .as_deref()
            .and_then(|a| initializer_self_reference(a, targets)),
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            initializer_self_reference(current, targets).or_else(|| {
                right_nodes
                    .into_iter()
                    .rev()
                    .find_map(|node| initializer_self_reference(node, targets))
            })
        }
        Expression::Assignment { left, right, .. } => initializer_self_reference(left, targets)
            .or_else(|| initializer_self_reference(right, targets)),
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => initializer_self_reference(test, targets)
            .or_else(|| initializer_self_reference(consequent, targets))
            .or_else(|| initializer_self_reference(alternate, targets)),
        Expression::New {
            callee, arguments, ..
        } => initializer_self_reference(callee, targets).or_else(|| {
            arguments
                .iter()
                .find_map(|a| initializer_self_reference(a, targets))
        }),
        Expression::Call { .. }
        | Expression::OptionalCall { .. }
        | Expression::Member { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            loop {
                match current {
                    Expression::Call {
                        callee, arguments, ..
                    }
                    | Expression::OptionalCall {
                        callee, arguments, ..
                    } => {
                        for arg in arguments.iter().rev() {
                            side_nodes.push(arg);
                        }
                        current = callee.as_ref();
                    }
                    Expression::Member {
                        object,
                        property,
                        computed,
                        ..
                    }
                    | Expression::OptionalMember {
                        object,
                        property,
                        computed,
                        ..
                    } => {
                        // Only a computed member (`obj[x]`) references the variable `x`;
                        // a static member (`obj.x`) names a property, not a binding.
                        if *computed {
                            side_nodes.push(property.as_ref());
                        }
                        current = object.as_ref();
                    }
                    _ => break,
                }
            }
            initializer_self_reference(current, targets).or_else(|| {
                side_nodes
                    .into_iter()
                    .rev()
                    .find_map(|node| initializer_self_reference(node, targets))
            })
        }
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .find_map(|e| initializer_self_reference(e, targets)),
        Expression::ObjectLiteral(props) => props.iter().find_map(|prop| {
            initializer_self_reference(&prop.value, targets).or_else(|| {
                if prop.computed {
                    initializer_self_reference(&prop.key, targets)
                } else {
                    None
                }
            })
        }),
        Expression::TemplateLiteral { expressions, .. } => expressions
            .iter()
            .find_map(|e| initializer_self_reference(e, targets)),
        // Deferred: a reference inside a nested function/arrow body executes
        // only after initialization, so it is not a TDZ violation.
        Expression::ArrowFunction { .. } | Expression::Function { .. } => None,
        // Literals, `this`, `super`, raw, regex, class — no bare binding ref.
        _ => None,
    }
}

/// Detect TDZ violations: identifier references that appear before `let`/`const`
/// declarations in textual order.
/// Collect all identifier names referenced in an expression tree.
fn collect_identifier_refs(expr: &Expression, out: &mut Vec<String>) {
    match expr {
        Expression::Identifier(name) => out.push(name.clone()),
        Expression::Binary { left, right, .. } => {
            let mut right_nodes: Vec<&Expression> = vec![right.as_ref()];
            let mut current = left.as_ref();
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            collect_identifier_refs(current, out);
            for node in right_nodes.into_iter().rev() {
                collect_identifier_refs(node, out);
            }
        }
        Expression::Unary { argument, .. } => {
            collect_identifier_refs(argument, out);
        }
        Expression::Assignment { left, right, .. } => {
            collect_identifier_refs(left, out);
            collect_identifier_refs(right, out);
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            collect_identifier_refs(test, out);
            collect_identifier_refs(consequent, out);
            collect_identifier_refs(alternate, out);
        }
        Expression::Call { .. }
        | Expression::Member { .. }
        | Expression::OptionalCall { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expr;
            loop {
                match current {
                    Expression::Call {
                        callee, arguments, ..
                    }
                    | Expression::OptionalCall {
                        callee, arguments, ..
                    } => {
                        for arg in arguments.iter().rev() {
                            side_nodes.push(arg);
                        }
                        current = callee.as_ref();
                    }
                    Expression::Member {
                        object, property, ..
                    }
                    | Expression::OptionalMember {
                        object, property, ..
                    } => {
                        side_nodes.push(property.as_ref());
                        current = object.as_ref();
                    }
                    _ => break,
                }
            }
            collect_identifier_refs(current, out);
            for node in side_nodes.into_iter().rev() {
                collect_identifier_refs(node, out);
            }
        }
        Expression::Await(inner) => {
            collect_identifier_refs(inner, out);
        }
        Expression::Yield { argument, .. } => {
            if let Some(arg) = argument {
                collect_identifier_refs(arg, out);
            }
        }
        Expression::SpreadElement(inner) => {
            collect_identifier_refs(inner, out);
        }
        Expression::ArrayLiteral(elements) => {
            for elem in elements.iter().flatten() {
                collect_identifier_refs(elem, out);
            }
        }
        Expression::ObjectLiteral(props) => {
            for prop in props {
                collect_identifier_refs(&prop.key, out);
                collect_identifier_refs(&prop.value, out);
            }
        }
        Expression::ArrowFunction { body, .. } => {
            if let crate::ast::ArrowBody::Expression(inner) = body {
                collect_identifier_refs(inner, out);
            }
        }
        Expression::New {
            callee, arguments, ..
        } => {
            collect_identifier_refs(callee, out);
            for arg in arguments {
                collect_identifier_refs(arg, out);
            }
        }
        Expression::TemplateLiteral { expressions, .. } => {
            for expr in expressions {
                collect_identifier_refs(expr, out);
            }
        }
        Expression::Function { .. } => {
            // Function expression bodies introduce their own scope;
            // identifiers inside are not TDZ-relevant for the outer scope.
        }
        Expression::StringLiteral(_)
        | Expression::NumericLiteral(_)
        | Expression::BigIntLiteral(_)
        | Expression::FloatLiteral(_)
        | Expression::BooleanLiteral(_)
        | Expression::NullLiteral
        | Expression::UndefinedLiteral
        | Expression::This
        | Expression::SloppyThis
        | Expression::NewTarget
        | Expression::ImportMeta
        | Expression::Super
        | Expression::Raw(_)
        | Expression::RegExpLiteral { .. }
        | Expression::ClassExpression { .. } => {}
    }
}

fn detect_tdz_violations(
    state: &mut AnalyzerState,
    body: &[Statement],
    _declared_before: &BTreeSet<String>,
) {
    // Build the set of let/const names with their declaration positions (statement index)
    let mut decl_positions: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, stmt) in body.iter().enumerate() {
        if let Statement::VariableDeclaration(decl) = stmt
            && decl.kind.is_lexical()
        {
            for declarator in &decl.declarations {
                for bound_name in declarator.pattern.binding_names() {
                    decl_positions.entry(bound_name.to_string()).or_insert(idx);
                }
            }
        }
    }

    // Now scan expression statements for references that precede declarations.
    // Walk into all expression types to find identifier references.
    for (idx, stmt) in body.iter().enumerate() {
        if let Statement::Expression(expr_stmt) = stmt {
            let mut refs = Vec::new();
            collect_identifier_refs(&expr_stmt.expression, &mut refs);
            for name in &refs {
                if let Some(&decl_idx) = decl_positions.get(name.as_str())
                    && idx < decl_idx
                {
                    state.push_error(
                        StaticErrorKind::TemporalDeadZone,
                        format!("cannot access '{}' before initialization", name),
                        expr_stmt.span,
                    );
                }
            }
        }

        // Also check initializers of variable declarations
        if let Statement::VariableDeclaration(decl) = stmt {
            for declarator in &decl.declarations {
                if let Some(ref init_expr) = declarator.initializer {
                    let mut refs = Vec::new();
                    collect_identifier_refs(init_expr, &mut refs);
                    for name in &refs {
                        if let Some(&decl_idx) = decl_positions.get(name.as_str())
                            && idx < decl_idx
                        {
                            state.push_error(
                                StaticErrorKind::TemporalDeadZone,
                                format!("cannot access '{}' before initialization", name),
                                declarator.span,
                            );
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Structured logging event
// ---------------------------------------------------------------------------

/// Structured log event for static-semantic analysis runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticSemanticsEvent {
    pub component: String,
    pub event: String,
    pub outcome: String,
    pub error_count: u64,
    pub binding_count: u64,
    pub scope_count: u64,
    pub is_module: bool,
}

impl StaticSemanticsEvent {
    pub fn from_result(result: &StaticAnalysisResult) -> Self {
        Self {
            component: STATIC_SEMANTICS_COMPONENT.to_string(),
            event: "analysis_complete".to_string(),
            outcome: if result.passed() {
                "pass".to_string()
            } else {
                "fail".to_string()
            },
            error_count: result.errors.len() as u64,
            binding_count: result.bindings.len() as u64,
            scope_count: result.scopes.len() as u64,
            is_module: result.is_module,
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("binding_count", CanonicalValue::U64(self.binding_count)),
            ("component", CanonicalValue::str(self.component.clone())),
            ("error_count", CanonicalValue::U64(self.error_count)),
            ("event", CanonicalValue::str(self.event.clone())),
            ("is_module", CanonicalValue::Bool(self.is_module)),
            ("outcome", CanonicalValue::str(self.outcome.clone())),
            ("scope_count", CanonicalValue::U64(self.scope_count)),
        ])
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::{
        AssignmentStrictness, BindingPattern, ExportDeclaration, ExportKind, ExpressionStatement,
        ImportClause, ImportDeclaration, ParseGoal, SourceSpan, Statement, SyntaxTree,
        VariableDeclaration, VariableDeclarationKind, VariableDeclarator,
    };

    fn span(line: u64) -> SourceSpan {
        SourceSpan::new(0, 10, line, 1, line, 10)
    }

    fn make_tree(goal: ParseGoal, body: Vec<Statement>) -> SyntaxTree {
        SyntaxTree {
            goal,
            body,
            span: SourceSpan::new(0, 100, 1, 1, 10, 1),
        }
    }

    fn var_decl(
        kind: VariableDeclarationKind,
        name: &str,
        init: Option<Expression>,
        line: u64,
    ) -> Statement {
        Statement::VariableDeclaration(VariableDeclaration {
            kind,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::Identifier(name.to_string()),
                initializer: init,
                span: span(line),
            }],
            span: span(line),
        })
    }

    fn import_stmt(binding: Option<&str>, source: &str, line: u64) -> Statement {
        Statement::Import(ImportDeclaration {
            import_attributes: Default::default(),
            clause: match binding {
                Some(name) => ImportClause::Default {
                    local: name.to_string(),
                },
                None => ImportClause::SideEffect,
            },
            binding: binding.map(ToString::to_string),
            source: source.into(),
            span: span(line),
        })
    }

    fn export_default(expr: Expression, line: u64) -> Statement {
        Statement::Export(ExportDeclaration {
            kind: ExportKind::Default(expr),
            span: span(line),
        })
    }

    fn export_named(name: &str, line: u64) -> Statement {
        Statement::Export(ExportDeclaration {
            kind: ExportKind::NamedClause(name.into()),
            span: span(line),
        })
    }

    fn expr_stmt(expr: Expression, line: u64) -> Statement {
        Statement::Expression(ExpressionStatement {
            expression: expr,
            span: span(line),
        })
    }

    // -----------------------------------------------------------------------
    // Happy path
    // -----------------------------------------------------------------------

    #[test]
    fn empty_script_passes() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.scopes.len(), 1);
        assert_eq!(result.scopes[0].kind, ScopeKind::Global);
        assert!(!result.is_module);
    }

    #[test]
    fn empty_module_passes() {
        let tree = make_tree(ParseGoal::Module, vec![]);
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.scopes.len(), 1);
        assert_eq!(result.scopes[0].kind, ScopeKind::Module);
        assert!(result.is_module);
    }

    #[test]
    fn single_var_declaration() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Var,
                "x",
                Some(Expression::NumericLiteral(42)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 1);
        assert_eq!(result.bindings[0].name, "x");
        assert_eq!(result.bindings[0].kind, BindingKind::Var);
    }

    #[test]
    fn single_let_declaration() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "y",
                Some(Expression::StringLiteral("hello".to_string().into())),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 1);
        assert_eq!(result.bindings[0].name, "y");
        assert_eq!(result.bindings[0].kind, BindingKind::Let);
    }

    #[test]
    fn single_const_with_initializer() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Const,
                "z",
                Some(Expression::BooleanLiteral(true)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 1);
        assert_eq!(result.bindings[0].kind, BindingKind::Const);
    }

    #[test]
    fn module_import_and_export() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                import_stmt(Some("foo"), "./foo.js", 1),
                export_named("bar", 2),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 1);
        assert_eq!(result.bindings[0].name, "foo");
        assert_eq!(result.bindings[0].kind, BindingKind::Import);
    }

    #[test]
    fn multiple_var_same_name_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Var,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Var,
                    "x",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 2);
    }

    #[test]
    fn distinct_let_bindings() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "a",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "b",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 2);
    }

    #[test]
    fn module_with_multiple_named_exports() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                export_named("a", 1),
                export_named("b", 2),
                export_named("c", 3),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn module_default_and_named_exports() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                export_default(Expression::NumericLiteral(42), 1),
                export_named("foo", 2),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn top_level_await_in_module() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![expr_stmt(
                Expression::Await(Box::new(Expression::Identifier("promise".to_string()))),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert!(result.has_top_level_await);
    }

    #[test]
    fn module_without_await_has_no_top_level_await() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![expr_stmt(Expression::Identifier("x".to_string()), 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert!(!result.has_top_level_await);
    }

    #[test]
    fn expression_statement_in_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(Expression::NumericLiteral(42), 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn import_without_binding() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![import_stmt(None, "./side-effect.js", 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.bindings.len(), 0);
    }

    // -----------------------------------------------------------------------
    // Error: const without initializer
    // -----------------------------------------------------------------------

    #[test]
    fn const_without_initializer() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(VariableDeclarationKind::Const, "x", None, 1)],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(
            result.errors[0].kind,
            StaticErrorKind::ConstWithoutInitializer
        );
    }

    #[test]
    fn const_without_initializer_multiple() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(VariableDeclarationKind::Const, "a", None, 1),
                var_decl(VariableDeclarationKind::Const, "b", None, 2),
            ],
        );
        let result = analyze(&tree);
        assert_eq!(result.errors.len(), 2);
        assert!(
            result
                .errors
                .iter()
                .all(|e| e.kind == StaticErrorKind::ConstWithoutInitializer)
        );
    }

    // -----------------------------------------------------------------------
    // Error: duplicate let/const bindings
    // -----------------------------------------------------------------------

    #[test]
    fn duplicate_let_binding() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::DuplicateBinding);
    }

    #[test]
    fn duplicate_const_binding() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Const,
                    "y",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Const,
                    "y",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateBinding)
        );
    }

    #[test]
    fn let_const_collision() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "z",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Const,
                    "z",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateBinding)
        );
    }

    // -----------------------------------------------------------------------
    // Error: import/export in script
    // -----------------------------------------------------------------------

    #[test]
    fn import_in_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![import_stmt(Some("foo"), "./foo.js", 1)],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::ImportInScript);
    }

    #[test]
    fn export_in_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![export_default(Expression::NumericLiteral(42), 1)],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::ExportInScript);
    }

    #[test]
    fn export_named_in_script() {
        let tree = make_tree(ParseGoal::Script, vec![export_named("foo", 1)]);
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors[0].kind, StaticErrorKind::ExportInScript);
    }

    // -----------------------------------------------------------------------
    // Error: duplicate exports
    // -----------------------------------------------------------------------

    #[test]
    fn duplicate_named_export() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![export_named("foo", 1), export_named("foo", 2)],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::DuplicateExport);
    }

    #[test]
    fn duplicate_default_export() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                export_default(Expression::NumericLiteral(1), 1),
                export_default(Expression::NumericLiteral(2), 2),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::DuplicateExport);
    }

    // -----------------------------------------------------------------------
    // Error: await outside async (in Script)
    // -----------------------------------------------------------------------

    #[test]
    fn await_in_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Await(Box::new(Expression::Identifier("p".to_string()))),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::AwaitOutsideAsync);
    }

    // -----------------------------------------------------------------------
    // Error: lexical/var collision
    // -----------------------------------------------------------------------

    #[test]
    fn let_var_collision() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Var,
                    "x",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::LexicalVarCollision)
        );
    }

    #[test]
    fn var_let_collision() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Var,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::LexicalVarCollision)
        );
    }

    // -----------------------------------------------------------------------
    // Error: TDZ violation
    // -----------------------------------------------------------------------

    #[test]
    fn tdz_use_before_let() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(Expression::Identifier("x".to_string()), 1),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    #[test]
    fn tdz_use_before_const() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(Expression::Identifier("y".to_string()), 1),
                var_decl(
                    VariableDeclarationKind::Const,
                    "y",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    #[test]
    fn no_tdz_for_var() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(Expression::Identifier("x".to_string()), 1),
                var_decl(
                    VariableDeclarationKind::Var,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        // var declarations are hoisted, no TDZ
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    /// `x = 1` assignment expression helper for the self-reference TDZ tests.
    fn assign(name: &str, value: Expression) -> Expression {
        Expression::Assignment {
            operator: crate::ast::AssignmentOperator::Assign,
            left: Box::new(Expression::Identifier(name.to_string())),
            right: Box::new(value),
            assignment_strictness: AssignmentStrictness::Sloppy,
        }
    }

    fn has_tdz(result: &StaticAnalysisResult) -> bool {
        result
            .errors
            .iter()
            .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
    }

    #[test]
    fn tdz_self_reference_write_in_initializer() {
        // `let x = (x = 1);` — writing x while it is in its own TDZ.
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "x",
                Some(assign("x", Expression::NumericLiteral(1))),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            has_tdz(&result),
            "self-write in initializer must be a TDZ violation"
        );
    }

    #[test]
    fn tdz_self_reference_read_in_initializer() {
        // `const x = x;` — reading x while it is in its own TDZ.
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Const,
                "x",
                Some(Expression::Identifier("x".to_string())),
                1,
            )],
        );
        assert!(
            has_tdz(&analyze(&tree)),
            "self-read in initializer must be a TDZ violation"
        );
    }

    #[test]
    fn tdz_for_head_let_self_reference() {
        // DISC-007 / bd-bg9l1.27.5: `for (let x = (x = 1); x < 2; x++) { }`.
        use crate::ast::{BlockStatement, ForStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::For(ForStatement {
                init: Some(Box::new(var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(assign("x", Expression::NumericLiteral(1))),
                    1,
                ))),
                condition: Some(Expression::Binary {
                    operator: crate::ast::BinaryOperator::LessThan,
                    left: Box::new(Expression::Identifier("x".to_string())),
                    right: Box::new(Expression::NumericLiteral(2)),
                }),
                update: None,
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![],
                    span: span(1),
                })),
                span: span(1),
            })],
        );
        assert!(
            has_tdz(&analyze(&tree)),
            "let TDZ self-reference in a for-statement head must be detected"
        );
    }

    #[test]
    fn no_tdz_for_deferred_closure_self_reference() {
        // `let f = () => f;` is LEGAL — the reference is deferred until the
        // closure runs, after f is initialized. Must NOT be flagged.
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "f",
                Some(Expression::ArrowFunction {
                    params: vec![],
                    body: crate::ast::ArrowBody::Expression(Box::new(Expression::Identifier(
                        "f".to_string(),
                    ))),
                    is_async: false,
                    source_text: None,
                }),
                1,
            )],
        );
        assert!(
            !has_tdz(&analyze(&tree)),
            "deferred self-reference inside a closure body is not a TDZ violation"
        );
    }

    #[test]
    fn no_tdz_for_non_self_initializer() {
        // `let x = y;` references a different binding — not a self-TDZ.
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "x",
                Some(Expression::Identifier("y".to_string())),
                1,
            )],
        );
        assert!(
            !has_tdz(&analyze(&tree)),
            "referencing a different binding in the initializer is not a self-TDZ"
        );
    }

    #[test]
    fn tdz_in_initializer() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "a",
                    Some(Expression::Identifier("b".to_string())),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "b",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    // -----------------------------------------------------------------------
    // Error: empty declarator list
    // -----------------------------------------------------------------------

    #[test]
    fn empty_declarator_list() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors[0].kind, StaticErrorKind::EmptyDeclaratorList);
    }

    // -----------------------------------------------------------------------
    // Error: reserved words as bindings
    // -----------------------------------------------------------------------

    #[test]
    fn keyword_as_binding() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "class",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors[0].kind, StaticErrorKind::ReservedWordBinding);
    }

    #[test]
    fn strict_reserved_in_module() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "interface",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors[0].kind, StaticErrorKind::ReservedWordBinding);
    }

    #[test]
    fn strict_reserved_allowed_in_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "interface",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // Error: import redeclaration
    // -----------------------------------------------------------------------

    #[test]
    fn duplicate_import_binding() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                import_stmt(Some("foo"), "./a.js", 1),
                import_stmt(Some("foo"), "./b.js", 2),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ImportRedeclaration)
        );
    }

    #[test]
    fn import_then_let_collision() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                import_stmt(Some("x"), "./x.js", 1),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateBinding)
        );
    }

    // -----------------------------------------------------------------------
    // Multiple errors in one tree
    // -----------------------------------------------------------------------

    #[test]
    fn multiple_errors_combined() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                import_stmt(Some("a"), "./a.js", 1), // import in script
                var_decl(VariableDeclarationKind::Const, "b", None, 2), // const no init
                var_decl(
                    VariableDeclarationKind::Let,
                    "c",
                    Some(Expression::NumericLiteral(1)),
                    3,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "c",
                    Some(Expression::NumericLiteral(2)),
                    4,
                ), // duplicate let
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(result.errors.len() >= 3);
    }

    // -----------------------------------------------------------------------
    // Scope structure
    // -----------------------------------------------------------------------

    #[test]
    fn scope_has_correct_kind_for_script() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        assert_eq!(result.scopes[0].kind, ScopeKind::Global);
    }

    #[test]
    fn scope_has_correct_kind_for_module() {
        let tree = make_tree(ParseGoal::Module, vec![]);
        let result = analyze(&tree);
        assert_eq!(result.scopes[0].kind, ScopeKind::Module);
    }

    #[test]
    fn top_scope_has_no_parent() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        assert!(result.scopes[0].parent.is_none());
    }

    #[test]
    fn bindings_have_incremental_ids() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "a",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "b",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "c",
                    Some(Expression::NumericLiteral(3)),
                    3,
                ),
            ],
        );
        let result = analyze(&tree);
        assert_eq!(result.bindings[0].binding_id, 0);
        assert_eq!(result.bindings[1].binding_id, 1);
        assert_eq!(result.bindings[2].binding_id, 2);
    }

    // -----------------------------------------------------------------------
    // Serde round-trip
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_kind_serde() {
        let kinds = [
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        for kind in kinds {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let back: StaticErrorKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(kind, back);
        }
    }

    #[test]
    fn static_error_serde() {
        let err = StaticError::new(StaticErrorKind::DuplicateBinding, "test error", span(5));
        let json = serde_json::to_string(&err).expect("serialize derived Serialize");
        let back: StaticError = serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(err, back);
    }

    #[test]
    fn analysis_result_serde() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "x",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        let json = serde_json::to_string(&result).expect("serialize derived Serialize");
        let back: StaticAnalysisResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(result, back);
    }

    // -----------------------------------------------------------------------
    // Display / canonical_value
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_display() {
        let err = StaticError::new(
            StaticErrorKind::ConstWithoutInitializer,
            "const must have init",
            span(3),
        );
        let s = err.to_string();
        assert!(s.contains("FE-STATIC-DIAG-CONST-INIT-0002"));
        assert!(s.contains("const must have init"));
        assert!(s.contains("line 3"));
    }

    #[test]
    fn static_error_kind_display() {
        assert_eq!(
            StaticErrorKind::DuplicateBinding.to_string(),
            "duplicate_binding"
        );
    }

    #[test]
    fn canonical_value_not_empty() {
        let err = StaticError::new(StaticErrorKind::DuplicateBinding, "dup", span(1));
        let cv = err.canonical_value();
        if let CanonicalValue::Map(map) = cv {
            assert!(map.contains_key("kind"));
            assert!(map.contains_key("message"));
            assert!(map.contains_key("span"));
            assert!(map.contains_key("diagnostic_code"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn analysis_result_canonical_value_keys() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        let cv = result.canonical_value();
        if let CanonicalValue::Map(map) = cv {
            assert!(map.contains_key("bindings"));
            assert!(map.contains_key("errors"));
            assert!(map.contains_key("is_module"));
            assert!(map.contains_key("scopes"));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // Structured logging event
    // -----------------------------------------------------------------------

    #[test]
    fn event_from_passing_result() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        let event = StaticSemanticsEvent::from_result(&result);
        assert_eq!(event.component, "static_semantics");
        assert_eq!(event.event, "analysis_complete");
        assert_eq!(event.outcome, "pass");
        assert_eq!(event.error_count, 0);
    }

    #[test]
    fn event_from_failing_result() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(VariableDeclarationKind::Const, "x", None, 1)],
        );
        let result = analyze(&tree);
        let event = StaticSemanticsEvent::from_result(&result);
        assert_eq!(event.outcome, "fail");
        assert_eq!(event.error_count, 1);
    }

    #[test]
    fn event_canonical_value_keys() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        let event = StaticSemanticsEvent::from_result(&result);
        let cv = event.canonical_value();
        if let CanonicalValue::Map(map) = cv {
            assert!(map.contains_key("component"));
            assert!(map.contains_key("event"));
            assert!(map.contains_key("outcome"));
            assert!(map.contains_key("error_count"));
            assert!(map.contains_key("binding_count"));
            assert!(map.contains_key("scope_count"));
            assert!(map.contains_key("is_module"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn event_serde_round_trip() {
        let event = StaticSemanticsEvent {
            component: "static_semantics".to_string(),
            event: "analysis_complete".to_string(),
            outcome: "pass".to_string(),
            error_count: 0,
            binding_count: 3,
            scope_count: 1,
            is_module: false,
        };
        let json = serde_json::to_string(&event).expect("serialize derived Serialize");
        let back: StaticSemanticsEvent =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(event, back);
    }

    // -----------------------------------------------------------------------
    // Contract constants
    // -----------------------------------------------------------------------

    #[test]
    fn contract_constants_non_empty() {
        assert!(!STATIC_SEMANTICS_CONTRACT_VERSION.is_empty());
        assert!(!STATIC_SEMANTICS_BEAD_ID.is_empty());
        assert!(!STATIC_SEMANTICS_COMPONENT.is_empty());
    }

    // -----------------------------------------------------------------------
    // Diagnostic codes are unique
    // -----------------------------------------------------------------------

    #[test]
    fn diagnostic_codes_are_unique() {
        let kinds = [
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        let codes: BTreeSet<&str> = kinds.iter().map(|k| k.diagnostic_code()).collect();
        assert_eq!(codes.len(), kinds.len(), "diagnostic codes must be unique");
    }

    // -----------------------------------------------------------------------
    // Passed / error_count helpers
    // -----------------------------------------------------------------------

    #[test]
    fn passed_and_error_count() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(VariableDeclarationKind::Const, "a", None, 1),
                var_decl(VariableDeclarationKind::Const, "b", None, 2),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.error_count(), 2);
    }

    // -----------------------------------------------------------------------
    // Edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn let_without_initializer_is_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(VariableDeclarationKind::Let, "x", None, 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn var_without_initializer_is_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(VariableDeclarationKind::Var, "x", None, 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn raw_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(Expression::Raw("some code".to_string()), 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn null_literal_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(Expression::NullLiteral, 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn undefined_literal_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(Expression::UndefinedLiteral, 1)],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn await_in_export_default_script() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![export_default(
                Expression::Await(Box::new(Expression::Identifier("p".to_string()))),
                1,
            )],
        );
        let result = analyze(&tree);
        // Both export-in-script and await-outside-async
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ExportInScript)
        );
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn is_reserved_binding_covers_keywords() {
        assert!(is_reserved_binding("class", false));
        assert!(is_reserved_binding("function", false));
        assert!(is_reserved_binding("return", false));
        assert!(is_reserved_binding("var", false));
        assert!(is_reserved_binding("const", false));
    }

    #[test]
    fn is_reserved_binding_strict_in_module() {
        assert!(is_reserved_binding("interface", true));
        assert!(is_reserved_binding("implements", true));
        assert!(is_reserved_binding("yield", true));
        assert!(!is_reserved_binding("interface", false));
    }

    #[test]
    fn is_reserved_binding_normal_names() {
        assert!(!is_reserved_binding("foo", false));
        assert!(!is_reserved_binding("bar", true));
        assert!(!is_reserved_binding("myVar", false));
    }

    #[test]
    fn mixed_valid_and_invalid_bindings() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "validName",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "class",
                    Some(Expression::NumericLiteral(2)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::ReservedWordBinding);
        // Valid binding still registered
        assert_eq!(result.bindings.len(), 2);
    }

    #[test]
    fn scope_bindings_match_top_level() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                import_stmt(Some("a"), "./a.js", 1),
                var_decl(
                    VariableDeclarationKind::Const,
                    "b",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.scopes[0].bindings.len(), 2);
        assert_eq!(result.scopes[0].bindings[0].name, "a");
        assert_eq!(result.scopes[0].bindings[1].name, "b");
    }

    // -----------------------------------------------------------------------
    // New error kinds: AssignmentToConst
    // -----------------------------------------------------------------------

    #[test]
    fn assignment_to_const_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Const,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                expr_stmt(
                    Expression::Assignment {
                        operator: crate::ast::AssignmentOperator::Assign,
                        left: Box::new(Expression::Identifier("x".to_string())),
                        right: Box::new(Expression::NumericLiteral(2)),
                        assignment_strictness: AssignmentStrictness::Sloppy,
                    },
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AssignmentToConst)
        );
    }

    #[test]
    fn assignment_to_let_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                expr_stmt(
                    Expression::Assignment {
                        operator: crate::ast::AssignmentOperator::Assign,
                        left: Box::new(Expression::Identifier("x".to_string())),
                        right: Box::new(Expression::NumericLiteral(2)),
                        assignment_strictness: AssignmentStrictness::Sloppy,
                    },
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AssignmentToConst)
        );
    }

    #[test]
    fn compound_assignment_to_const() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Const,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                expr_stmt(
                    Expression::Assignment {
                        operator: crate::ast::AssignmentOperator::AddAssign,
                        left: Box::new(Expression::Identifier("x".to_string())),
                        right: Box::new(Expression::NumericLiteral(5)),
                        assignment_strictness: AssignmentStrictness::Sloppy,
                    },
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AssignmentToConst)
        );
    }

    // -----------------------------------------------------------------------
    // New error kinds: ReturnOutsideFunction
    // -----------------------------------------------------------------------

    #[test]
    fn return_outside_function() {
        use crate::ast::ReturnStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Return(ReturnStatement {
                argument: None,
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ReturnOutsideFunction)
        );
    }

    #[test]
    fn return_inside_function_ok() {
        use crate::ast::{BlockStatement, FunctionDeclaration, ReturnStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("foo".to_string()),
                params: vec![],
                body: BlockStatement {
                    body: vec![Statement::Return(ReturnStatement {
                        argument: Some(Expression::NumericLiteral(42)),
                        span: span(2),
                    })],
                    span: span(1),
                },
                is_async: false,
                is_generator: false,
                span: span(1),
                source_text: None,
                strict: false,
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ReturnOutsideFunction)
        );
    }

    // -----------------------------------------------------------------------
    // New error kinds: BreakOutsideLoop, ContinueOutsideLoop
    // -----------------------------------------------------------------------

    #[test]
    fn break_outside_loop() {
        use crate::ast::BreakStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Break(BreakStatement {
                label: None,
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop)
        );
    }

    #[test]
    fn continue_outside_loop() {
        use crate::ast::ContinueStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Continue(ContinueStatement {
                label: None,
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop)
        );
    }

    #[test]
    fn break_inside_for_ok() {
        use crate::ast::{BreakStatement, ForStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::For(ForStatement {
                init: None,
                condition: Some(Expression::BooleanLiteral(true)),
                update: None,
                body: Box::new(Statement::Break(BreakStatement {
                    label: None,
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop)
        );
    }

    #[test]
    fn continue_inside_while_ok() {
        use crate::ast::{ContinueStatement, WhileStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(true),
                body: Box::new(Statement::Continue(ContinueStatement {
                    label: None,
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop)
        );
    }

    #[test]
    fn break_inside_switch_ok() {
        use crate::ast::{BreakStatement, SwitchCase, SwitchStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Switch(SwitchStatement {
                discriminant: Expression::Identifier("x".to_string()),
                cases: vec![SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![Statement::Break(BreakStatement {
                        label: None,
                        span: span(3),
                    })],
                    span: span(2),
                }],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop)
        );
    }

    #[test]
    fn continue_inside_do_while_ok() {
        use crate::ast::{ContinueStatement, DoWhileStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::DoWhile(DoWhileStatement {
                body: Box::new(Statement::Continue(ContinueStatement {
                    label: None,
                    span: span(2),
                })),
                condition: Expression::BooleanLiteral(true),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop)
        );
    }

    // -----------------------------------------------------------------------
    // New error kinds: DuplicateParameter (module strict mode)
    // -----------------------------------------------------------------------

    #[test]
    fn duplicate_parameter_in_module() {
        use crate::ast::{BindingPattern, BlockStatement, FunctionDeclaration, FunctionParam};
        let tree = make_tree(
            ParseGoal::Module,
            vec![Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("foo".to_string()),
                params: vec![
                    FunctionParam {
                        pattern: BindingPattern::Identifier("a".to_string()),
                        span: span(1),
                    },
                    FunctionParam {
                        pattern: BindingPattern::Identifier("a".to_string()),
                        span: span(1),
                    },
                ],
                body: BlockStatement {
                    body: vec![],
                    span: span(2),
                },
                is_async: false,
                is_generator: false,
                span: span(1),
                source_text: None,
                strict: false,
            })],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateParameter)
        );
    }

    #[test]
    fn distinct_parameters_ok() {
        use crate::ast::{BindingPattern, BlockStatement, FunctionDeclaration, FunctionParam};
        let tree = make_tree(
            ParseGoal::Module,
            vec![Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("bar".to_string()),
                params: vec![
                    FunctionParam {
                        pattern: BindingPattern::Identifier("a".to_string()),
                        span: span(1),
                    },
                    FunctionParam {
                        pattern: BindingPattern::Identifier("b".to_string()),
                        span: span(1),
                    },
                ],
                body: BlockStatement {
                    body: vec![],
                    span: span(2),
                },
                is_async: false,
                is_generator: false,
                span: span(1),
                source_text: None,
                strict: false,
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateParameter)
        );
    }

    // -----------------------------------------------------------------------
    // New error kinds: DeleteOfIdentifier
    // -----------------------------------------------------------------------

    #[test]
    fn delete_identifier_in_module() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Delete,
                    argument: Box::new(Expression::Identifier("x".to_string())),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DeleteOfIdentifier)
        );
    }

    #[test]
    fn delete_member_in_module_ok() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Delete,
                    argument: Box::new(Expression::Member {
                        object: Box::new(Expression::Identifier("obj".to_string())),
                        property: Box::new(Expression::Identifier("prop".to_string())),
                        computed: false,
                        span: None,
                    }),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DeleteOfIdentifier)
        );
    }

    #[test]
    fn delete_identifier_in_script_ok() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Delete,
                    argument: Box::new(Expression::Identifier("x".to_string())),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DeleteOfIdentifier)
        );
    }

    // -----------------------------------------------------------------------
    // Block scoping
    // -----------------------------------------------------------------------

    #[test]
    fn block_creates_child_scope() {
        use crate::ast::BlockStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Block(BlockStatement {
                body: vec![var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    2,
                )],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        // Top scope + block scope
        assert_eq!(result.scopes.len(), 2);
        assert_eq!(result.scopes[0].kind, ScopeKind::Block);
        assert_eq!(result.scopes[0].parent, Some(result.scopes[1].scope_id));
    }

    #[test]
    fn for_loop_creates_child_scope() {
        use crate::ast::ForStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::For(ForStatement {
                init: Some(Box::new(var_decl(
                    VariableDeclarationKind::Let,
                    "i",
                    Some(Expression::NumericLiteral(0)),
                    1,
                ))),
                condition: Some(Expression::BooleanLiteral(true)),
                update: None,
                body: Box::new(expr_stmt(Expression::Identifier("i".to_string()), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        // Top scope + for scope
        assert_eq!(result.scopes.len(), 2);
    }

    #[test]
    fn function_creates_child_scope() {
        use crate::ast::{BindingPattern, BlockStatement, FunctionDeclaration, FunctionParam};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("foo".to_string()),
                params: vec![FunctionParam {
                    pattern: BindingPattern::Identifier("a".to_string()),
                    span: span(1),
                }],
                body: BlockStatement {
                    body: vec![var_decl(
                        VariableDeclarationKind::Let,
                        "b",
                        Some(Expression::NumericLiteral(1)),
                        2,
                    )],
                    span: span(1),
                },
                is_async: false,
                is_generator: false,
                span: span(1),
                source_text: None,
                strict: false,
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        // Top scope + function scope
        assert_eq!(result.scopes.len(), 2);
        // Function scope has param + local binding
        let func_scope = &result.scopes[0];
        assert_eq!(func_scope.kind, ScopeKind::Function);
        assert_eq!(func_scope.bindings.len(), 2); // param "a" + let "b"
        assert_eq!(func_scope.bindings[0].name, "a");
        assert_eq!(func_scope.bindings[0].kind, BindingKind::Parameter);
        assert_eq!(func_scope.bindings[1].name, "b");
        assert_eq!(func_scope.bindings[1].kind, BindingKind::Let);
    }

    // -----------------------------------------------------------------------
    // Recursive expression walking
    // -----------------------------------------------------------------------

    #[test]
    fn await_nested_in_binary_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Binary {
                    operator: crate::ast::BinaryOperator::Add,
                    left: Box::new(Expression::NumericLiteral(1)),
                    right: Box::new(Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_call_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Call {
                    callee: Box::new(Expression::Identifier("foo".to_string())),
                    arguments: vec![Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))],
                    span: None,
                    diagnostic_site: Default::default(),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_conditional_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Conditional {
                    test: Box::new(Expression::BooleanLiteral(true)),
                    consequent: Box::new(Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))),
                    alternate: Box::new(Expression::NumericLiteral(0)),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_in_array_literal_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrayLiteral(vec![Some(Expression::Await(Box::new(
                    Expression::Identifier("p".to_string()),
                )))]),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_in_object_literal_detected() {
        use crate::ast::{ObjectProperty, ObjectPropertyKind};
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ObjectLiteral(vec![ObjectProperty {
                    key: Expression::StringLiteral("k".to_string().into()),
                    value: Expression::Await(Box::new(Expression::Identifier("p".to_string()))),
                    computed: false,
                    shorthand: false,
                    kind: ObjectPropertyKind::Data,
                }]),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    // -----------------------------------------------------------------------
    // TDZ in complex expressions
    // -----------------------------------------------------------------------

    #[test]
    fn tdz_in_binary_expression() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(
                    Expression::Binary {
                        operator: crate::ast::BinaryOperator::Add,
                        left: Box::new(Expression::Identifier("x".to_string())),
                        right: Box::new(Expression::NumericLiteral(1)),
                    },
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(10)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    #[test]
    fn tdz_in_call_argument() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(
                    Expression::Call {
                        callee: Box::new(Expression::Identifier("foo".to_string())),
                        arguments: vec![Expression::Identifier("x".to_string())],
                        span: None,
                        diagnostic_site: Default::default(),
                    },
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Const,
                    "x",
                    Some(Expression::NumericLiteral(10)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    // -----------------------------------------------------------------------
    // Catch clause scoping
    // -----------------------------------------------------------------------

    #[test]
    fn catch_parameter_creates_scope() {
        use crate::ast::{BlockStatement, CatchClause, TryCatchStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::TryCatch(TryCatchStatement {
                block: BlockStatement {
                    body: vec![],
                    span: span(1),
                },
                handler: Some(CatchClause {
                    parameter: Some("err".to_string()),
                    body: BlockStatement {
                        body: vec![],
                        span: span(3),
                    },
                    span: span(2),
                }),
                finalizer: None,
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        // Top scope + catch scope
        assert_eq!(result.scopes.len(), 2);
        let catch_scope = &result.scopes[0];
        assert_eq!(catch_scope.bindings.len(), 1);
        assert_eq!(catch_scope.bindings[0].name, "err");
    }

    // -----------------------------------------------------------------------
    // Context flags reset correctly
    // -----------------------------------------------------------------------

    #[test]
    fn return_inside_nested_function_ok_but_outside_not() {
        use crate::ast::{BlockStatement, FunctionDeclaration, ReturnStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                Statement::FunctionDeclaration(FunctionDeclaration {
                    name: Some("outer".to_string()),
                    params: vec![],
                    body: BlockStatement {
                        body: vec![Statement::Return(ReturnStatement {
                            argument: None,
                            span: span(2),
                        })],
                        span: span(1),
                    },
                    is_async: false,
                    is_generator: false,
                    span: span(1),
                    source_text: None,
                    strict: false,
                }),
                // This return is at top-level (outside function)
                Statement::Return(ReturnStatement {
                    argument: None,
                    span: span(5),
                }),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(
            result
                .errors
                .iter()
                .filter(|e| e.kind == StaticErrorKind::ReturnOutsideFunction)
                .count(),
            1
        );
    }

    #[test]
    fn break_after_loop_not_in_loop() {
        use crate::ast::{BreakStatement, WhileStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                Statement::While(WhileStatement {
                    condition: Expression::BooleanLiteral(true),
                    body: Box::new(Statement::Break(BreakStatement {
                        label: None,
                        span: span(2),
                    })),
                    span: span(1),
                }),
                Statement::Break(BreakStatement {
                    label: None,
                    span: span(4),
                }),
            ],
        );
        let result = analyze(&tree);
        assert!(!result.passed());
        assert_eq!(
            result
                .errors
                .iter()
                .filter(|e| e.kind == StaticErrorKind::BreakOutsideLoop)
                .count(),
            1
        );
    }

    // -----------------------------------------------------------------------
    // New error kind serde round-trips
    // -----------------------------------------------------------------------

    #[test]
    fn new_error_kinds_as_str() {
        assert_eq!(
            StaticErrorKind::AssignmentToConst.as_str(),
            "assignment_to_const"
        );
        assert_eq!(
            StaticErrorKind::ReturnOutsideFunction.as_str(),
            "return_outside_function"
        );
        assert_eq!(
            StaticErrorKind::BreakOutsideLoop.as_str(),
            "break_outside_loop"
        );
        assert_eq!(
            StaticErrorKind::ContinueOutsideLoop.as_str(),
            "continue_outside_loop"
        );
        assert_eq!(
            StaticErrorKind::DuplicateParameter.as_str(),
            "duplicate_parameter"
        );
        assert_eq!(
            StaticErrorKind::DeleteOfIdentifier.as_str(),
            "delete_of_identifier"
        );
    }

    #[test]
    fn new_error_kinds_diagnostic_codes_non_empty() {
        let new_kinds = [
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        for kind in new_kinds {
            assert!(!kind.diagnostic_code().is_empty());
            assert!(kind.diagnostic_code().starts_with("FE-STATIC-DIAG-"));
        }
    }

    // -----------------------------------------------------------------------
    // collect_identifier_refs
    // -----------------------------------------------------------------------

    #[test]
    fn collect_refs_from_binary() {
        let expr = Expression::Binary {
            operator: crate::ast::BinaryOperator::Add,
            left: Box::new(Expression::Identifier("a".to_string())),
            right: Box::new(Expression::Identifier("b".to_string())),
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["a", "b"]);
    }

    #[test]
    fn collect_refs_from_call() {
        let expr = Expression::Call {
            callee: Box::new(Expression::Identifier("fn".to_string())),
            arguments: vec![
                Expression::Identifier("x".to_string()),
                Expression::NumericLiteral(1),
            ],
            span: None,
            diagnostic_site: Default::default(),
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["fn", "x"]);
    }

    #[test]
    fn collect_refs_from_nested() {
        let expr = Expression::Conditional {
            test: Box::new(Expression::Identifier("cond".to_string())),
            consequent: Box::new(Expression::Identifier("a".to_string())),
            alternate: Box::new(Expression::Binary {
                operator: crate::ast::BinaryOperator::Multiply,
                left: Box::new(Expression::Identifier("b".to_string())),
                right: Box::new(Expression::Identifier("c".to_string())),
            }),
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["cond", "a", "b", "c"]);
    }

    #[test]
    fn collect_refs_from_terminals() {
        let expr = Expression::NumericLiteral(42);
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert!(refs.is_empty());
    }

    #[test]
    fn collect_refs_from_array_literal() {
        let expr = Expression::ArrayLiteral(vec![
            Some(Expression::Identifier("a".to_string())),
            None,
            Some(Expression::Identifier("b".to_string())),
        ]);
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["a", "b"]);
    }

    #[test]
    fn collect_refs_from_object_literal() {
        use crate::ast::{ObjectProperty, ObjectPropertyKind};
        let expr = Expression::ObjectLiteral(vec![ObjectProperty {
            key: Expression::StringLiteral("k".to_string().into()),
            value: Expression::Identifier("v".to_string()),
            computed: false,
            shorthand: false,
            kind: ObjectPropertyKind::Data,
        }]);
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["v"]);
    }

    // -----------------------------------------------------------------------
    // Assignment to const inside function scope is independent
    // -----------------------------------------------------------------------

    #[test]
    fn const_in_outer_scope_not_visible_in_function() {
        use crate::ast::{BlockStatement, FunctionDeclaration};
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                var_decl(
                    VariableDeclarationKind::Const,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    1,
                ),
                Statement::FunctionDeclaration(FunctionDeclaration {
                    name: Some("foo".to_string()),
                    params: vec![],
                    body: BlockStatement {
                        body: vec![
                            // x = 2 inside function — const_bindings was reset,
                            // so no AssignmentToConst here (function has its own scope)
                            expr_stmt(
                                Expression::Assignment {
                                    operator: crate::ast::AssignmentOperator::Assign,
                                    left: Box::new(Expression::Identifier("x".to_string())),
                                    right: Box::new(Expression::NumericLiteral(2)),
                                    assignment_strictness: AssignmentStrictness::Sloppy,
                                },
                                3,
                            ),
                        ],
                        span: span(2),
                    },
                    is_async: false,
                    is_generator: false,
                    span: span(2),
                    source_text: None,
                    strict: false,
                }),
            ],
        );
        let result = analyze(&tree);
        // The function creates a new scope, const tracking is reset
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AssignmentToConst)
        );
    }

    // -----------------------------------------------------------------------
    // Unary expression walking
    // -----------------------------------------------------------------------

    #[test]
    fn typeof_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Typeof,
                    argument: Box::new(Expression::Identifier("x".to_string())),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn void_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Void,
                    argument: Box::new(Expression::NumericLiteral(0)),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // Member expression walking
    // -----------------------------------------------------------------------

    #[test]
    fn member_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Member {
                    object: Box::new(Expression::Identifier("obj".to_string())),
                    property: Box::new(Expression::Identifier("prop".to_string())),
                    computed: false,
                    span: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // This expression
    // -----------------------------------------------------------------------

    #[test]
    fn this_expression_passes() {
        let tree = make_tree(ParseGoal::Script, vec![expr_stmt(Expression::This, 1)]);
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // For-in / For-of
    // -----------------------------------------------------------------------

    #[test]
    fn break_inside_for_in_ok() {
        use crate::ast::{BindingPattern, BreakStatement, ForInStatement, VariableDeclarationKind};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".to_string()),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(Statement::Break(BreakStatement {
                    label: None,
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop)
        );
    }

    #[test]
    fn continue_inside_for_of_ok() {
        use crate::ast::{
            BindingPattern, ContinueStatement, ForOfStatement, VariableDeclarationKind,
        };
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("v".to_string()),
                binding_kind: Some(VariableDeclarationKind::Const),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("arr".to_string()),
                body: Box::new(Statement::Continue(ContinueStatement {
                    label: None,
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop)
        );
    }

    #[test]
    fn for_in_bare_binding_passes() {
        use crate::ast::{BindingPattern, ForInStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".to_string()),
                binding_kind: None,
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(expr_stmt(Expression::Identifier("k".to_string()), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // New expression
    // -----------------------------------------------------------------------

    #[test]
    fn new_expression_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::New {
                    callee: Box::new(Expression::Identifier("Foo".to_string())),
                    arguments: vec![Expression::NumericLiteral(1)],
                    diagnostic_site: Default::default(),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn new_expression_no_args_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::New {
                    callee: Box::new(Expression::Identifier("Foo".to_string())),
                    arguments: Vec::new(),
                    diagnostic_site: Default::default(),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    // -----------------------------------------------------------------------
    // Template literal
    // -----------------------------------------------------------------------

    #[test]
    fn template_literal_no_expressions_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::TemplateLiteral {
                    quasis: vec!["hello world".to_string()],
                    expressions: Vec::new(),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn template_literal_with_expressions_passes() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::TemplateLiteral {
                    quasis: vec!["hello ".to_string(), "!".to_string()],
                    expressions: vec![Expression::Identifier("name".to_string())],
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(result.passed());
    }

    #[test]
    fn template_literal_await_outside_async_flagged() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::TemplateLiteral {
                    quasis: vec!["result: ".to_string(), "".to_string()],
                    expressions: vec![Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))],
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    // -- Enrichment: PearlTower 2026-03-02 --

    // -----------------------------------------------------------------------
    // StaticErrorKind Display / as_str completeness
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_kind_display_all_distinct() {
        let kinds = [
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        let strs: BTreeSet<String> = kinds.iter().map(|k| k.to_string()).collect();
        assert_eq!(kinds.len(), 24);
        assert_eq!(strs.len(), kinds.len(), "Display outputs must be distinct");
    }

    #[test]
    fn static_error_kind_display_matches_as_str() {
        let kinds = [
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        for kind in kinds {
            assert_eq!(kind.to_string(), kind.as_str());
        }
    }

    #[test]
    fn static_error_kind_as_str_original_11() {
        assert_eq!(
            StaticErrorKind::DuplicateBinding.as_str(),
            "duplicate_binding"
        );
        assert_eq!(
            StaticErrorKind::ConstWithoutInitializer.as_str(),
            "const_without_initializer"
        );
        assert_eq!(StaticErrorKind::ImportInScript.as_str(), "import_in_script");
        assert_eq!(StaticErrorKind::ExportInScript.as_str(), "export_in_script");
        assert_eq!(
            StaticErrorKind::DuplicateExport.as_str(),
            "duplicate_export"
        );
        assert_eq!(
            StaticErrorKind::AwaitOutsideAsync.as_str(),
            "await_outside_async"
        );
        assert_eq!(
            StaticErrorKind::TemporalDeadZone.as_str(),
            "temporal_dead_zone"
        );
        assert_eq!(
            StaticErrorKind::LexicalVarCollision.as_str(),
            "lexical_var_collision"
        );
        assert_eq!(
            StaticErrorKind::EmptyDeclaratorList.as_str(),
            "empty_declarator_list"
        );
        assert_eq!(
            StaticErrorKind::ReservedWordBinding.as_str(),
            "reserved_word_binding"
        );
        assert_eq!(
            StaticErrorKind::ImportRedeclaration.as_str(),
            "import_redeclaration"
        );
    }

    #[test]
    fn all_diagnostic_codes_have_prefix() {
        let kinds = [
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        for kind in kinds {
            assert!(
                kind.diagnostic_code().starts_with("FE-STATIC-DIAG-"),
                "{:?} code {} missing prefix",
                kind,
                kind.diagnostic_code()
            );
        }
    }

    #[test]
    fn static_error_kind_ord_consistent() {
        assert!(StaticErrorKind::DuplicateBinding < StaticErrorKind::ConstWithoutInitializer);
        assert!(StaticErrorKind::ConstWithoutInitializer < StaticErrorKind::ImportInScript);
        assert!(StaticErrorKind::DeleteOfIdentifier > StaticErrorKind::DuplicateParameter);
    }

    // -----------------------------------------------------------------------
    // StaticError Display for additional kinds
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_display_import_in_script() {
        let err = StaticError::new(
            StaticErrorKind::ImportInScript,
            "import not allowed in script",
            span(7),
        );
        let s = err.to_string();
        assert!(s.contains("FE-STATIC-DIAG-IMPORT-SCRIPT-0003"));
        assert!(s.contains("import not allowed in script"));
        assert!(s.contains("line 7"));
    }

    #[test]
    fn static_error_display_tdz() {
        let err = StaticError::new(
            StaticErrorKind::TemporalDeadZone,
            "cannot access 'x' before initialization",
            span(12),
        );
        let s = err.to_string();
        assert!(s.contains("FE-STATIC-DIAG-TDZ-0007"));
        assert!(s.contains("cannot access 'x'"));
        assert!(s.contains("line 12"));
    }

    #[test]
    fn static_error_display_delete_of_identifier() {
        let err = StaticError::new(
            StaticErrorKind::DeleteOfIdentifier,
            "delete of bare identifier in strict mode",
            span(99),
        );
        let s = err.to_string();
        assert!(s.contains("FE-STATIC-DIAG-DELETE-IDENT-0017"));
        assert!(s.contains("line 99"));
    }

    // -----------------------------------------------------------------------
    // StaticError canonical_value content verification
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_canonical_value_content() {
        let err = StaticError::new(
            StaticErrorKind::DuplicateExport,
            "duplicate export 'foo'",
            span(5),
        );
        let cv = err.canonical_value();
        if let CanonicalValue::Map(map) = cv {
            assert_eq!(
                map["kind"],
                CanonicalValue::String("duplicate_export".to_string())
            );
            assert_eq!(
                map["diagnostic_code"],
                CanonicalValue::String("FE-STATIC-DIAG-DUP-EXPORT-0005".to_string())
            );
            assert_eq!(
                map["message"],
                CanonicalValue::String("duplicate export 'foo'".to_string())
            );
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // StaticAnalysisResult edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn analysis_result_passed_zero_errors() {
        let tree = make_tree(ParseGoal::Script, vec![]);
        let result = analyze(&tree);
        assert!(result.passed());
        assert_eq!(result.error_count(), 0);
    }

    #[test]
    fn analysis_result_serde_module_flag() {
        let tree = make_tree(ParseGoal::Module, vec![import_stmt(Some("x"), "./x.js", 1)]);
        let result = analyze(&tree);
        assert!(result.is_module);
        let json = serde_json::to_string(&result).expect("serialize derived Serialize");
        let back: StaticAnalysisResult =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(result, back);
        assert!(back.is_module);
    }

    // -----------------------------------------------------------------------
    // StaticSemanticsEvent coverage
    // -----------------------------------------------------------------------

    #[test]
    fn event_from_result_with_module_counts() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                import_stmt(Some("a"), "./a.js", 1),
                var_decl(
                    VariableDeclarationKind::Const,
                    "b",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        let event = StaticSemanticsEvent::from_result(&result);
        assert!(event.is_module);
        assert_eq!(event.binding_count, 2); // "a" (import) + "b" (const)
        assert_eq!(event.scope_count, 1); // top-level module scope
        assert_eq!(event.error_count, 0);
        assert_eq!(event.outcome, "pass");
    }

    #[test]
    fn event_canonical_value_content() {
        let event = StaticSemanticsEvent {
            component: "static_semantics".to_string(),
            event: "analysis_complete".to_string(),
            outcome: "fail".to_string(),
            error_count: 3,
            binding_count: 5,
            scope_count: 2,
            is_module: true,
        };
        let cv = event.canonical_value();
        if let CanonicalValue::Map(map) = cv {
            assert_eq!(
                map["component"],
                CanonicalValue::String("static_semantics".to_string())
            );
            assert_eq!(map["outcome"], CanonicalValue::String("fail".to_string()));
            assert_eq!(map["error_count"], CanonicalValue::U64(3));
            assert_eq!(map["binding_count"], CanonicalValue::U64(5));
            assert_eq!(map["scope_count"], CanonicalValue::U64(2));
            assert_eq!(map["is_module"], CanonicalValue::Bool(true));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // is_reserved_binding completeness
    // -----------------------------------------------------------------------

    #[test]
    fn is_reserved_binding_all_strict_reserved_words() {
        let words = [
            "implements",
            "interface",
            "let",
            "package",
            "private",
            "protected",
            "public",
            "static",
            "yield",
        ];
        for word in words {
            assert!(
                is_reserved_binding(word, true),
                "'{}' should be reserved in module mode",
                word
            );
            assert!(
                !is_reserved_binding(word, false),
                "'{}' should NOT be reserved in script mode",
                word
            );
        }
    }

    #[test]
    fn is_reserved_binding_all_keyword_bindings() {
        let keywords = [
            "break",
            "case",
            "catch",
            "class",
            "const",
            "continue",
            "debugger",
            "default",
            "delete",
            "do",
            "else",
            "enum",
            "export",
            "extends",
            "false",
            "finally",
            "for",
            "function",
            "if",
            "import",
            "in",
            "instanceof",
            "new",
            "null",
            "return",
            "super",
            "switch",
            "this",
            "throw",
            "true",
            "try",
            "typeof",
            "var",
            "void",
            "while",
            "with",
        ];
        for kw in keywords {
            assert!(
                is_reserved_binding(kw, false),
                "'{}' should be a keyword binding",
                kw
            );
            assert!(
                is_reserved_binding(kw, true),
                "'{}' should be a keyword binding in module mode too",
                kw
            );
        }
    }

    // -----------------------------------------------------------------------
    // collect_identifier_refs for untested expression types
    // -----------------------------------------------------------------------

    #[test]
    fn collect_refs_from_unary() {
        let expr = Expression::Unary {
            operator: crate::ast::UnaryOperator::Typeof,
            argument: Box::new(Expression::Identifier("x".to_string())),
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["x"]);
    }

    #[test]
    fn collect_refs_from_assignment() {
        let expr = Expression::Assignment {
            operator: crate::ast::AssignmentOperator::Assign,
            left: Box::new(Expression::Identifier("a".to_string())),
            right: Box::new(Expression::Identifier("b".to_string())),
            assignment_strictness: AssignmentStrictness::Sloppy,
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["a", "b"]);
    }

    #[test]
    fn collect_refs_from_await() {
        let expr = Expression::Await(Box::new(Expression::Identifier("p".to_string())));
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["p"]);
    }

    #[test]
    fn collect_refs_from_arrow_function_body() {
        let expr = Expression::ArrowFunction {
            params: vec![],
            body: crate::ast::ArrowBody::Expression(Box::new(Expression::Identifier(
                "x".to_string(),
            ))),
            is_async: false,
            source_text: None,
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["x"]);
    }

    #[test]
    fn collect_refs_from_new_expression() {
        let expr = Expression::New {
            callee: Box::new(Expression::Identifier("Cls".to_string())),
            arguments: vec![Expression::Identifier("arg".to_string())],
            diagnostic_site: Default::default(),
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["Cls", "arg"]);
    }

    #[test]
    fn collect_refs_from_template_literal() {
        let expr = Expression::TemplateLiteral {
            quasis: vec!["pre ".to_string(), " post".to_string()],
            expressions: vec![Expression::Identifier("val".to_string())],
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["val"]);
    }

    #[test]
    fn collect_refs_from_member_expression() {
        let expr = Expression::Member {
            object: Box::new(Expression::Identifier("obj".to_string())),
            property: Box::new(Expression::Identifier("prop".to_string())),
            computed: false,
            span: None,
        };
        let mut refs = Vec::new();
        collect_identifier_refs(&expr, &mut refs);
        assert_eq!(refs, vec!["obj", "prop"]);
    }

    // -----------------------------------------------------------------------
    // walk_expression: await detection in additional expression types
    // -----------------------------------------------------------------------

    #[test]
    fn await_nested_in_new_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::New {
                    callee: Box::new(Expression::Identifier("Foo".to_string())),
                    arguments: vec![Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))],
                    diagnostic_site: Default::default(),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_unary_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Unary {
                    operator: crate::ast::UnaryOperator::Typeof,
                    argument: Box::new(Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))),
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_member_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Member {
                    object: Box::new(Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))),
                    property: Box::new(Expression::Identifier("then".to_string())),
                    computed: false,
                    span: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_assignment_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::Assignment {
                    operator: crate::ast::AssignmentOperator::Assign,
                    left: Box::new(Expression::Identifier("x".to_string())),
                    right: Box::new(Expression::Await(Box::new(Expression::Identifier(
                        "p".to_string(),
                    )))),
                    assignment_strictness: AssignmentStrictness::Sloppy,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn await_nested_in_arrow_body_detected() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![],
                    body: crate::ast::ArrowBody::Expression(Box::new(Expression::Await(Box::new(
                        Expression::Identifier("p".to_string()),
                    )))),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    // -----------------------------------------------------------------------
    // Context flag edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn continue_in_switch_without_loop_errors() {
        use crate::ast::{ContinueStatement, SwitchCase, SwitchStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Switch(SwitchStatement {
                discriminant: Expression::Identifier("x".to_string()),
                cases: vec![SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![Statement::Continue(ContinueStatement {
                        label: None,
                        span: span(3),
                    })],
                    span: span(2),
                }],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop),
            "continue in switch (no enclosing loop) should error"
        );
    }

    #[test]
    fn duplicate_param_in_script_allowed() {
        use crate::ast::{BindingPattern, BlockStatement, FunctionDeclaration, FunctionParam};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("foo".to_string()),
                params: vec![
                    FunctionParam {
                        pattern: BindingPattern::Identifier("a".to_string()),
                        span: span(1),
                    },
                    FunctionParam {
                        pattern: BindingPattern::Identifier("a".to_string()),
                        span: span(1),
                    },
                ],
                body: BlockStatement {
                    body: vec![],
                    span: span(2),
                },
                is_async: false,
                is_generator: false,
                span: span(1),
                source_text: None,
                strict: false,
            })],
        );
        let result = analyze(&tree);
        // Duplicate params only flagged in module (strict) mode
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateParameter)
        );
    }

    // -----------------------------------------------------------------------
    // TDZ detection in additional contexts
    // -----------------------------------------------------------------------

    #[test]
    fn tdz_in_member_expression() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(
                    Expression::Member {
                        object: Box::new(Expression::Identifier("x".to_string())),
                        property: Box::new(Expression::Identifier("prop".to_string())),
                        computed: false,
                        span: None,
                    },
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Let,
                    "x",
                    Some(Expression::NumericLiteral(1)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    #[test]
    fn tdz_in_template_literal() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![
                expr_stmt(
                    Expression::TemplateLiteral {
                        quasis: vec!["val: ".to_string(), "".to_string()],
                        expressions: vec![Expression::Identifier("x".to_string())],
                    },
                    1,
                ),
                var_decl(
                    VariableDeclarationKind::Const,
                    "x",
                    Some(Expression::NumericLiteral(42)),
                    2,
                ),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::TemporalDeadZone)
        );
    }

    // -----------------------------------------------------------------------
    // Throw and if statement analysis
    // -----------------------------------------------------------------------

    #[test]
    fn throw_with_await_in_script_detected() {
        use crate::ast::ThrowStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::Throw(ThrowStatement {
                argument: Expression::Await(Box::new(Expression::Identifier("err".to_string()))),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    #[test]
    fn if_condition_await_detected() {
        use crate::ast::IfStatement;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::If(IfStatement {
                condition: Expression::Await(Box::new(Expression::Identifier("p".to_string()))),
                consequent: Box::new(expr_stmt(Expression::NumericLiteral(1), 2)),
                alternate: None,
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AwaitOutsideAsync)
        );
    }

    // -----------------------------------------------------------------------
    // eval/arguments binding in strict mode (ES2020 §12.1.1)
    // -----------------------------------------------------------------------

    #[test]
    fn eval_as_binding_in_module_detected() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "eval",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "eval as let binding in module should be flagged"
        );
    }

    #[test]
    fn arguments_as_binding_in_module_detected() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![var_decl(
                VariableDeclarationKind::Const,
                "arguments",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "arguments as const binding in module should be flagged"
        );
    }

    #[test]
    fn eval_as_binding_in_script_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Var,
                "eval",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "eval as var binding in sloppy mode should be allowed"
        );
    }

    #[test]
    fn arguments_as_binding_in_script_allowed() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(VariableDeclarationKind::Var, "arguments", None, 1)],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "arguments as var binding in sloppy mode should be allowed"
        );
    }

    #[test]
    fn eval_as_import_binding_in_module_detected() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![import_stmt(Some("eval"), "some-module", 1)],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "eval as import binding in module should be flagged"
        );
    }

    // -----------------------------------------------------------------------
    // Arrow function parameter validation
    // -----------------------------------------------------------------------

    #[test]
    fn arrow_duplicate_params_in_module_detected() {
        use crate::ast::{ArrowBody, BindingPattern, FunctionParam};
        let tree = make_tree(
            ParseGoal::Module,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![
                        FunctionParam {
                            pattern: BindingPattern::Identifier("a".to_string()),
                            span: span(1),
                        },
                        FunctionParam {
                            pattern: BindingPattern::Identifier("a".to_string()),
                            span: span(1),
                        },
                    ],
                    body: ArrowBody::Expression(Box::new(Expression::Identifier("a".to_string()))),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateParameter),
            "duplicate arrow params in module should be flagged"
        );
    }

    #[test]
    fn arrow_block_body_return_allowed() {
        use crate::ast::{
            ArrowBody, BindingPattern, BlockStatement, FunctionParam, ReturnStatement,
        };
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![FunctionParam {
                        pattern: BindingPattern::Identifier("x".to_string()),
                        span: span(1),
                    }],
                    body: ArrowBody::Block(BlockStatement {
                        body: vec![Statement::Return(ReturnStatement {
                            argument: Some(Expression::Identifier("x".to_string())),
                            span: span(2),
                        })],
                        span: span(1),
                    }),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ReturnOutsideFunction),
            "return inside arrow function block body should be allowed"
        );
    }

    #[test]
    fn arrow_block_body_const_tracked() {
        use crate::ast::{ArrowBody, BlockStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![],
                    body: ArrowBody::Block(BlockStatement {
                        body: vec![
                            var_decl(
                                VariableDeclarationKind::Const,
                                "x",
                                Some(Expression::NumericLiteral(1)),
                                2,
                            ),
                            expr_stmt(
                                Expression::Assignment {
                                    operator: crate::ast::AssignmentOperator::Assign,
                                    left: Box::new(Expression::Identifier("x".to_string())),
                                    right: Box::new(Expression::NumericLiteral(2)),
                                    assignment_strictness: AssignmentStrictness::Sloppy,
                                },
                                3,
                            ),
                        ],
                        span: span(1),
                    }),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::AssignmentToConst),
            "assignment to const inside arrow body should be detected"
        );
    }

    // -----------------------------------------------------------------------
    // Destructuring duplicate binding
    // -----------------------------------------------------------------------

    #[test]
    fn destructuring_duplicate_in_object_pattern() {
        use crate::ast::{BindingPattern, ObjectPatternProperty};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::ObjectPattern(vec![
                        ObjectPatternProperty {
                            key: Expression::Identifier("a".to_string()),
                            value: BindingPattern::Identifier("x".to_string()),
                            computed: false,
                            shorthand: false,
                        },
                        ObjectPatternProperty {
                            key: Expression::Identifier("b".to_string()),
                            value: BindingPattern::Identifier("x".to_string()),
                            computed: false,
                            shorthand: false,
                        },
                    ]),
                    initializer: Some(Expression::Identifier("obj".to_string())),
                    span: span(1),
                }],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "duplicate x in destructuring should be flagged"
        );
    }

    #[test]
    fn destructuring_no_duplicate_ok() {
        use crate::ast::{BindingPattern, ObjectPatternProperty};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Let,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::ObjectPattern(vec![
                        ObjectPatternProperty {
                            key: Expression::Identifier("a".to_string()),
                            value: BindingPattern::Identifier("x".to_string()),
                            computed: false,
                            shorthand: false,
                        },
                        ObjectPatternProperty {
                            key: Expression::Identifier("b".to_string()),
                            value: BindingPattern::Identifier("y".to_string()),
                            computed: false,
                            shorthand: false,
                        },
                    ]),
                    initializer: Some(Expression::Identifier("obj".to_string())),
                    span: span(1),
                }],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "distinct names in destructuring should not error"
        );
    }

    #[test]
    fn destructuring_duplicate_in_array_pattern() {
        use crate::ast::BindingPattern;
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Const,
                declarations: vec![VariableDeclarator {
                    pattern: BindingPattern::ArrayPattern(vec![
                        Some(BindingPattern::Identifier("a".to_string())),
                        Some(BindingPattern::Identifier("a".to_string())),
                    ]),
                    initializer: Some(Expression::ArrayLiteral(vec![
                        Some(Expression::NumericLiteral(1)),
                        Some(Expression::NumericLiteral(2)),
                    ])),
                    span: span(1),
                }],
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "duplicate a in array destructuring should be flagged"
        );
    }

    // -----------------------------------------------------------------------
    // For-in/for-of scope creation and binding validation
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_creates_scope_with_let_binding() {
        use crate::ast::{BindingPattern, ForInStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("key".to_string()),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(expr_stmt(Expression::Identifier("key".to_string()), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed(), "for-in with let binding should pass");
        assert!(
            result.scopes.len() >= 2,
            "for-in should create a child scope (got {} scopes)",
            result.scopes.len()
        );
        assert!(
            result.bindings.iter().any(|b| b.name == "key"),
            "for-in binding 'key' should be registered"
        );
    }

    #[test]
    fn for_of_creates_scope_with_const_binding() {
        use crate::ast::{BindingPattern, ForOfStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("item".to_string()),
                binding_kind: Some(VariableDeclarationKind::Const),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("arr".to_string()),
                body: Box::new(expr_stmt(Expression::Identifier("item".to_string()), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed(), "for-of with const binding should pass");
        assert!(
            result.bindings.iter().any(|b| b.name == "item"),
            "for-of binding 'item' should be registered"
        );
    }

    #[test]
    fn for_in_reserved_binding_detected_in_module() {
        use crate::ast::{BindingPattern, ForInStatement};
        let tree = make_tree(
            ParseGoal::Module,
            vec![Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("eval".to_string()),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(expr_stmt(Expression::NumericLiteral(1), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::EvalArgumentsBinding),
            "for-in binding 'eval' in module should be flagged"
        );
    }

    #[test]
    fn for_of_destructuring_duplicate_detected() {
        use crate::ast::{BindingPattern, ForOfStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForOf(ForOfStatement {
                binding: BindingPattern::ArrayPattern(vec![
                    Some(BindingPattern::Identifier("x".to_string())),
                    Some(BindingPattern::Identifier("x".to_string())),
                ]),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("pairs".to_string()),
                body: Box::new(expr_stmt(Expression::NumericLiteral(1), 2)),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "duplicate x in for-of destructuring should be flagged"
        );
    }

    #[test]
    fn for_of_nonlexical_duplicate_targets_pass_bd_5p1dp() {
        use crate::ast::{BindingPattern, ForOfStatement};
        for binding_kind in [None, Some(VariableDeclarationKind::Var)] {
            let tree = make_tree(
                ParseGoal::Script,
                vec![Statement::ForOf(ForOfStatement {
                    binding: BindingPattern::ArrayPattern(vec![
                        Some(BindingPattern::Identifier("value".to_string())),
                        Some(BindingPattern::Identifier("value".to_string())),
                    ]),
                    binding_kind,
                    assignment_strictness: AssignmentStrictness::Sloppy,
                    iterable: Expression::Identifier("pairs".to_string()),
                    body: Box::new(expr_stmt(Expression::Identifier("value".to_string()), 2)),
                    span: span(1),
                })],
            );
            let result = analyze(&tree);
            assert!(
                !result
                    .errors
                    .iter()
                    .any(|error| error.kind == StaticErrorKind::DuplicateDestructuringBinding),
                "assignment and var patterns may repeat a target; kind={binding_kind:?}"
            );
            if binding_kind == Some(VariableDeclarationKind::Var) {
                assert_eq!(
                    result
                        .bindings
                        .iter()
                        .filter(|binding| binding.name == "value")
                        .count(),
                    1,
                    "repeated var targets must retain one binding identity"
                );
            }
        }
    }

    #[test]
    fn for_in_nonlexical_duplicate_targets_pass_bd_5p1dp() {
        use crate::ast::{BindingPattern, ForInStatement};
        for binding_kind in [None, Some(VariableDeclarationKind::Var)] {
            let tree = make_tree(
                ParseGoal::Script,
                vec![Statement::ForIn(ForInStatement {
                    binding: BindingPattern::ArrayPattern(vec![
                        Some(BindingPattern::Identifier("key".to_string())),
                        Some(BindingPattern::Identifier("key".to_string())),
                    ]),
                    binding_kind,
                    assignment_strictness: AssignmentStrictness::Sloppy,
                    object: Expression::Identifier("object".to_string()),
                    body: Box::new(expr_stmt(Expression::Identifier("key".to_string()), 2)),
                    span: span(1),
                })],
            );
            let result = analyze(&tree);
            assert!(
                !result
                    .errors
                    .iter()
                    .any(|error| error.kind == StaticErrorKind::DuplicateDestructuringBinding),
                "assignment and var patterns may repeat a target; kind={binding_kind:?}"
            );
            if binding_kind == Some(VariableDeclarationKind::Var) {
                assert_eq!(
                    result
                        .bindings
                        .iter()
                        .filter(|binding| binding.name == "key")
                        .count(),
                    1,
                    "repeated var targets must retain one binding identity"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // New error kinds as_str and diagnostic_code coverage
    // -----------------------------------------------------------------------

    #[test]
    fn new_error_kinds_v2_as_str() {
        assert_eq!(
            StaticErrorKind::EvalArgumentsBinding.as_str(),
            "eval_arguments_binding"
        );
        assert_eq!(
            StaticErrorKind::ForInInitializer.as_str(),
            "for_in_initializer"
        );
        assert_eq!(
            StaticErrorKind::DuplicateDestructuringBinding.as_str(),
            "duplicate_destructuring_binding"
        );
    }

    #[test]
    fn new_error_kinds_v2_diagnostic_codes() {
        assert_eq!(
            StaticErrorKind::EvalArgumentsBinding.diagnostic_code(),
            "FE-STATIC-DIAG-EVAL-ARGS-0018"
        );
        assert_eq!(
            StaticErrorKind::ForInInitializer.diagnostic_code(),
            "FE-STATIC-DIAG-FOR-IN-INIT-0019"
        );
        assert_eq!(
            StaticErrorKind::DuplicateDestructuringBinding.diagnostic_code(),
            "FE-STATIC-DIAG-DUP-DESTR-0020"
        );
    }

    #[test]
    fn new_error_kinds_v2_serde_roundtrip() {
        let kinds = [
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
        ];
        for kind in kinds {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let back: StaticErrorKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(kind, back);
        }
    }

    #[test]
    fn arrow_destructuring_params_dup_detected() {
        use crate::ast::{ArrowBody, BindingPattern, FunctionParam, ObjectPatternProperty};
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![FunctionParam {
                        pattern: BindingPattern::ObjectPattern(vec![
                            ObjectPatternProperty {
                                key: Expression::Identifier("a".to_string()),
                                value: BindingPattern::Identifier("x".to_string()),
                                computed: false,
                                shorthand: false,
                            },
                            ObjectPatternProperty {
                                key: Expression::Identifier("b".to_string()),
                                value: BindingPattern::Identifier("x".to_string()),
                                computed: false,
                                shorthand: false,
                            },
                        ]),
                        span: span(1),
                    }],
                    body: ArrowBody::Expression(Box::new(Expression::Identifier("x".to_string()))),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "duplicate binding in arrow destructuring param should be flagged"
        );
    }

    #[test]
    fn arrow_block_body_break_outside_loop_detected() {
        use crate::ast::{ArrowBody, BlockStatement, BreakStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![],
                    body: ArrowBody::Block(BlockStatement {
                        body: vec![Statement::Break(BreakStatement {
                            label: None,
                            span: span(2),
                        })],
                        span: span(1),
                    }),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop),
            "break inside arrow block body (no loop) should be detected"
        );
    }

    #[test]
    fn arrow_block_body_continue_in_for_ok() {
        use crate::ast::{ArrowBody, BlockStatement, ContinueStatement, ForInStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![expr_stmt(
                Expression::ArrowFunction {
                    params: vec![],
                    body: ArrowBody::Block(BlockStatement {
                        body: vec![Statement::ForIn(ForInStatement {
                            binding: BindingPattern::Identifier("k".to_string()),
                            binding_kind: Some(VariableDeclarationKind::Const),
                            assignment_strictness: AssignmentStrictness::Sloppy,
                            object: Expression::Identifier("obj".to_string()),
                            body: Box::new(Statement::Continue(ContinueStatement {
                                label: None,
                                span: span(3),
                            })),
                            span: span(2),
                        })],
                        span: span(1),
                    }),
                    is_async: false,
                    source_text: None,
                },
                1,
            )],
        );
        let result = analyze(&tree);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ContinueOutsideLoop),
            "continue inside for-in inside arrow block body should be OK"
        );
    }

    // -----------------------------------------------------------------------
    // Export named clause specifier extraction
    // -----------------------------------------------------------------------

    #[test]
    fn extract_export_specifier_names_single() {
        let names = super::extract_export_specifier_names("{ a }");
        assert_eq!(names, vec!["a"]);
    }

    #[test]
    fn extract_export_specifier_names_multiple() {
        let names = super::extract_export_specifier_names("{ a, b, c }");
        assert_eq!(names, vec!["a", "b", "c"]);
    }

    #[test]
    fn extract_export_specifier_names_with_alias() {
        let names = super::extract_export_specifier_names("{ a as x, b }");
        assert_eq!(names, vec!["x", "b"]);
    }

    #[test]
    fn extract_export_specifier_names_with_from_clause() {
        let names = super::extract_export_specifier_names("{ a as x } from \"./dep.js\"");
        assert_eq!(names, vec!["x"]);
    }

    #[test]
    fn extract_export_specifier_names_empty_clause() {
        let names = super::extract_export_specifier_names("{ }");
        assert!(names.is_empty());
    }

    #[test]
    fn extract_export_specifier_names_not_brace() {
        let names = super::extract_export_specifier_names("foo");
        assert!(names.is_empty());
    }

    #[test]
    fn duplicate_export_via_named_specifiers() {
        // export { a } followed by export { a } should detect duplicate "a"
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ a }".into()),
                    span: span(1),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ a }".into()),
                    span: span(2),
                }),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateExport),
            "duplicate 'a' in separate named export clauses should be detected"
        );
    }

    #[test]
    fn star_exports_are_checked_by_name_bd_332pq() {
        let star = |head: &str, source: &str, line: u64| {
            Statement::Export(ExportDeclaration {
                kind: ExportKind::NamedClause(crate::ast::NamedExportClause::new(
                    head,
                    Some(crate::js_string::JsString::from(source)),
                )),
                span: span(line),
            })
        };
        // Two `export * from` statements name nothing before linking.
        let tree = make_tree(
            ParseGoal::Module,
            vec![star("*", "./a.mjs", 1), star("*", "./b.mjs", 2)],
        );
        assert!(analyze(&tree).passed());

        // `export * as ns` exports `ns`, which a second export collides with.
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                star("* as ns", "./a.mjs", 1),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ ns }".into()),
                    span: span(2),
                }),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateExport),
            "{:?}",
            result.errors
        );
    }

    #[test]
    fn duplicate_export_across_default_and_named() {
        // export default 42; export { x as default } — duplicate "default"
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                export_default(Expression::NumericLiteral(42), 1),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ x as default }".into()),
                    span: span(2),
                }),
            ],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateExport),
            "export default + export {{x as default}} should detect duplicate 'default'"
        );
    }

    #[test]
    fn named_local_exports_use_the_full_module_scope() {
        use crate::parser::Es2020Parser;

        let parse = |source: &str| {
            crate::parser::CanonicalEs2020Parser
                .parse(source, ParseGoal::Module)
                .unwrap_or_else(|e| panic!("{source}: {e:?}"))
        };
        for source in [
            "export {x as price}; const x = 1;",
            "export {x as 'units, as from', x as 'left } right'}; const x = 42;",
            "export {x as 'unit price'}; import {value as x} from './prices.mjs';",
            "export {x}; export default function x() {}",
            "export {x}; export default class x {}",
            "export {x}; let {price:x}={price:1};",
            "export {x}; if (false) { var [x] = [1]; }",
            "export {x}; for (var x of []) {}",
            "export {x}; for (var x in {}) {}",
            "export {x}; try {} catch (err) { var x; }",
            "export {x}; switch(1) { case 0: var x; }",
            "export {x}; label: { var x; break label; }",
            "export {x as price} from './dep.mjs';",
            "export * as prices from './dep.mjs';",
            "export {}; export {} from './dep.mjs';",
            r"export {\u0078}; let x = 1;",
        ] {
            let result = analyze(&parse(source));
            assert!(result.passed(), "{source}: {:?}", result.errors);
        }
        for source in [
            "export {Number};",
            "globalThis.x = 1; export {x};",
            "export {x as price};",
            "export {x as 'unit price'}; let price = 3;",
            "function f(x) {} export {x};",
            "class C { static { var x; } } export {x};",
            "{let x;} export {x};",
            "for (let x of []) {} export {x};",
            "if (false) {function x(){}} export {x};",
            "import { x as y } from './dep.mjs'; export {x};",
            "export {x} from './dep.mjs'; export {x as price};",
        ] {
            let tree = parse(source);
            // A declaration can follow the invalid export. In the two-export
            // case the first clause is a valid re-export from the dependency.
            let export = tree
                .body
                .iter()
                .rev()
                .find_map(|statement| match statement {
                    Statement::Export(export) => Some(export),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("{source}"));
            let result = analyze(&tree);
            let [failure] = result.errors.as_slice() else {
                panic!("{source}: {:?}", result.errors);
            };
            assert_eq!(failure.kind, StaticErrorKind::UndeclaredExport, "{source}");
            assert_eq!(failure.span, export.span);
        }
    }

    #[test]
    fn distinct_named_exports_ok() {
        let tree = make_tree(
            ParseGoal::Module,
            vec![
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ a, b }".into()),
                    span: span(1),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::NamedClause("{ c }".into()),
                    span: span(2),
                }),
                var_decl(VariableDeclarationKind::Let, "a", None, 3),
                var_decl(VariableDeclarationKind::Let, "b", None, 4),
                var_decl(VariableDeclarationKind::Let, "c", None, 5),
            ],
        );
        let result = analyze(&tree);
        assert!(result.passed(), "{:?}", result.errors);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateExport),
            "distinct specifier names across export clauses should pass"
        );
    }

    // -----------------------------------------------------------------------
    // Static error kind coverage
    // -----------------------------------------------------------------------

    #[test]
    fn static_error_kind_as_str_covers_all_variants() {
        // Ensure every variant returns a non-empty stable string.
        let all_kinds = vec![
            StaticErrorKind::DuplicateBinding,
            StaticErrorKind::ConstWithoutInitializer,
            StaticErrorKind::ImportInScript,
            StaticErrorKind::ExportInScript,
            StaticErrorKind::DuplicateExport,
            StaticErrorKind::AwaitOutsideAsync,
            StaticErrorKind::TemporalDeadZone,
            StaticErrorKind::LexicalVarCollision,
            StaticErrorKind::EmptyDeclaratorList,
            StaticErrorKind::ReservedWordBinding,
            StaticErrorKind::ImportRedeclaration,
            StaticErrorKind::AssignmentToConst,
            StaticErrorKind::ReturnOutsideFunction,
            StaticErrorKind::BreakOutsideLoop,
            StaticErrorKind::ContinueOutsideLoop,
            StaticErrorKind::DuplicateParameter,
            StaticErrorKind::DeleteOfIdentifier,
            StaticErrorKind::EvalArgumentsBinding,
            StaticErrorKind::ForInInitializer,
            StaticErrorKind::DuplicateDestructuringBinding,
            StaticErrorKind::DuplicateLabel,
            StaticErrorKind::UndefinedLabel,
            StaticErrorKind::InvalidContinueTarget,
            StaticErrorKind::UndeclaredExport,
        ];
        for kind in &all_kinds {
            let s = kind.as_str();
            assert!(!s.is_empty(), "as_str() must not be empty for {:?}", kind);
            let code = kind.diagnostic_code();
            assert!(
                code.starts_with("FE-STATIC-DIAG-"),
                "diagnostic code must start with FE-STATIC-DIAG- for {:?}",
                kind
            );
        }
        // Verify unique as_str values
        let strs: BTreeSet<_> = all_kinds.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            strs.len(),
            all_kinds.len(),
            "all error kinds should have unique as_str"
        );
        // Verify unique diagnostic codes
        let codes: BTreeSet<_> = all_kinds.iter().map(|k| k.diagnostic_code()).collect();
        assert_eq!(
            codes.len(),
            all_kinds.len(),
            "all error kinds should have unique diagnostic codes"
        );
    }

    #[test]
    fn static_error_display_includes_diagnostic_code() {
        let err = StaticError::new(StaticErrorKind::DuplicateBinding, "test message", span(5));
        let display = format!("{}", err);
        assert!(
            display.contains("FE-STATIC-DIAG-DUP-BINDING-0001"),
            "Display should include diagnostic code: {}",
            display
        );
        assert!(
            display.contains("test message"),
            "Display should include message: {}",
            display
        );
    }

    #[test]
    fn static_analysis_result_canonical_value_has_required_keys() {
        let tree = make_tree(
            ParseGoal::Script,
            vec![var_decl(
                VariableDeclarationKind::Let,
                "x",
                Some(Expression::NumericLiteral(1)),
                1,
            )],
        );
        let result = analyze(&tree);
        let cv = result.canonical_value();
        if let CanonicalValue::Map(map) = &cv {
            assert!(map.contains_key("bindings"));
            assert!(map.contains_key("errors"));
            assert!(map.contains_key("is_module"));
            assert!(map.contains_key("scopes"));
        } else {
            panic!("canonical_value should be a Map");
        }
    }

    #[test]
    fn static_semantics_event_canonical_value_keys() {
        let tree = make_tree(ParseGoal::Module, vec![]);
        let result = analyze(&tree);
        let event = StaticSemanticsEvent::from_result(&result);
        assert_eq!(event.component, "static_semantics");
        assert_eq!(event.event, "analysis_complete");
        assert_eq!(event.outcome, "pass");
        assert!(event.is_module);
        let cv = event.canonical_value();
        if let CanonicalValue::Map(map) = &cv {
            assert!(map.contains_key("component"));
            assert!(map.contains_key("event"));
            assert!(map.contains_key("outcome"));
            assert!(map.contains_key("is_module"));
            assert!(map.contains_key("binding_count"));
            assert!(map.contains_key("error_count"));
            assert!(map.contains_key("scope_count"));
        } else {
            panic!("event canonical_value should be a Map");
        }
    }

    #[test]
    fn for_of_loop_binding_scope_created() {
        use crate::ast::{BlockStatement, ForOfStatement};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("item".to_string()),
                binding_kind: Some(VariableDeclarationKind::Const),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("items".to_string()),
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![],
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(result.passed());
        // Should have top scope + for-of scope + block scope
        assert!(
            result.scopes.len() >= 2,
            "for-of should create its own scope"
        );
    }

    #[test]
    fn for_in_reserved_binding_detected() {
        use crate::ast::{BlockStatement, ForInStatement};
        let tree = make_tree(
            ParseGoal::Module,
            vec![Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("package".to_string()),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![],
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ReservedWordBinding),
            "'package' is strict-mode reserved and should be flagged in module code"
        );
    }

    #[test]
    fn destructuring_in_for_of_duplicate_detected() {
        use crate::ast::{BlockStatement, ForOfStatement, ObjectPatternProperty};
        let tree = make_tree(
            ParseGoal::Script,
            vec![Statement::ForOf(ForOfStatement {
                binding: BindingPattern::ObjectPattern(vec![
                    ObjectPatternProperty {
                        key: Expression::Identifier("a".to_string()),
                        value: BindingPattern::Identifier("x".to_string()),
                        computed: false,
                        shorthand: false,
                    },
                    ObjectPatternProperty {
                        key: Expression::Identifier("b".to_string()),
                        value: BindingPattern::Identifier("x".to_string()),
                        computed: false,
                        shorthand: false,
                    },
                ]),
                binding_kind: Some(VariableDeclarationKind::Const),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("arr".to_string()),
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![],
                    span: span(2),
                })),
                span: span(1),
            })],
        );
        let result = analyze(&tree);
        assert!(
            result
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::DuplicateDestructuringBinding),
            "duplicate 'x' in for-of destructuring pattern should be detected"
        );
    }

    #[test]
    fn use_strict_script_enforces_reserved_eval_delete_and_duplicate_params() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
        let parser = CanonicalEs2020Parser;

        for (src, expected) in [
            (
                "\"use strict\"; var implements = 1;",
                StaticErrorKind::ReservedWordBinding,
            ),
            (
                "\"use strict\"; var eval = 1;",
                StaticErrorKind::EvalArgumentsBinding,
            ),
            (
                "function f(a, a) { \"use strict\"; return a; }",
                StaticErrorKind::DuplicateParameter,
            ),
            ("(a, a) => a;", StaticErrorKind::DuplicateParameter),
        ] {
            if let Ok(tree) = parser.parse(src, ParseGoal::Script) {
                let res = analyze(&tree);
                assert!(
                    res.errors.iter().any(|e| e.kind == expected),
                    "expected {expected:?} on `{src}`, got {:?}",
                    res.errors
                );
            }
        }
    }

    #[test]
    fn module_scope_imports_do_not_leak_into_function_expressions() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser, ParseErrorCode};
        let prefix = "import {value, done} from './values.mjs';";
        for statement in [
            "(function() { const value = 2; let done = value; })();",
            "const fn = () => { class value {} return value; };",
            "const box = { run() { let {value, done} = {}; } };",
            "(function*() { class done {} yield done; })();",
            "async function run() { for await (const item of [value]) {} }",
            "for await (const item of [value]) { if (done) break; }",
            "export {}; export { }; export {} from './values.mjs';",
        ] {
            let source = format!("{prefix} {statement}");
            let tree = CanonicalEs2020Parser
                .parse(source.as_str(), ParseGoal::Module)
                .unwrap();
            let result = analyze(&tree);
            assert!(result.passed(), "{source}: {:?}", result.errors);
        }
        for source in [
            "import value from './v'; const value = 0;",
            "class value {} import value from './v';",
            "import value from './v'; var value;",
            "var value; import value from './v';",
            "import value from './v'; (() => { const value=1; let value; })();",
        ] {
            let tree = CanonicalEs2020Parser
                .parse(source, ParseGoal::Module)
                .unwrap();
            let result = analyze(&tree);
            assert!(
                result.errors.iter().any(|error| matches!(
                    error.kind,
                    StaticErrorKind::DuplicateBinding | StaticErrorKind::LexicalVarCollision
                )),
                "{source}: {:?}",
                result.errors
            );
        }

        // The parser already rejects a repeated public name. Check the
        // analyzer independently for callers supplying a syntax tree.
        let error = CanonicalEs2020Parser
            .parse(
                "import value from './v'; export {}; export {value}; export {value};",
                ParseGoal::Module,
            )
            .unwrap_err();
        assert_eq!(error.code, ParseErrorCode::InvalidSyntax);
        assert!(error.message.contains("duplicate export name"));
        let mut tree = CanonicalEs2020Parser
            .parse(
                "import value from './v'; export {}; export {value};",
                ParseGoal::Module,
            )
            .unwrap();
        assert!(analyze(&tree).passed());
        tree.body.push(tree.body.last().unwrap().clone());
        let result = analyze(&tree);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.errors[0].kind, StaticErrorKind::DuplicateExport);
    }

    #[test]
    fn module_scope_const_sets_are_restored_after_nested_functions() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
        let tree = CanonicalEs2020Parser
            .parse(
                r#"const outer = 1;
                   const f = function() {
                       let outer = 0; outer = 2;
                       const inner = 3;
                       const g = () => { let inner = 0; inner = 4; };
                       inner = 5;
                   };
                   let inner = 0; inner = 6;
                   outer = 7;"#,
                ParseGoal::Module,
            )
            .unwrap();
        let result = analyze(&tree);
        let assignments: Vec<_> = result
            .errors
            .iter()
            .filter(|error| error.kind == StaticErrorKind::AssignmentToConst)
            .collect();
        assert_eq!(assignments.len(), 2, "{:?}", result.errors);
        assert!(assignments[0].message.contains("'inner'"));
        assert!(assignments[1].message.contains("'outer'"));
    }

    #[test]
    fn named_jumps_respect_iteration_chains_and_function_boundaries() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser, ParseErrorCode};
        use StaticErrorKind::{DuplicateLabel, InvalidContinueTarget, UndefinedLabel};

        for goal in [ParseGoal::Script, ParseGoal::Module] {
            for source in [
                "a:b:{break a;}",
                "a:b:c:while(false){continue a;break b;}",
                "a:b:for(;;){try{continue a;}finally{break b;}}",
                "a:b:for(let x of []){continue a;}",
                "a:b:for(let x in {}){continue a;}",
                "a:b:do {continue a;}while(false);",
                "a:switch(0){case 0:break a;}",
                "a:{break a;}a:{break a;}",
                "a:{function f(){a:{break a;}}break a;}",
                "a:{let f=()=>{a:{break a;}};break a;}",
                "a:{class X {static {a:{break a;}}}break a;}",
                r"\u0061:{break a;}",
            ] {
                let tree = CanonicalEs2020Parser.parse(source, goal).expect(source);
                let result = analyze(&tree);
                assert!(result.errors.is_empty(), "{source}: {:?}", result.errors);
            }
            for (source, kind) in [
                ("while(false){break undef;}", UndefinedLabel),
                ("while(false){continue undef;}", UndefinedLabel),
                ("a:{}break a;", UndefinedLabel),
                ("a:{a:{break a;}}", DuplicateLabel),
                ("a:b:a:for(;;){break a;}", DuplicateLabel),
                (r"a:{\u0061:{break a;}}", DuplicateLabel),
                ("a:{while(false){continue a;}}", InvalidContinueTarget),
                ("a:switch(0){case 0:continue a;}", InvalidContinueTarget),
                ("a:{function f(){break a;}}", UndefinedLabel),
                ("a:while(false){function f(){continue a;}}", UndefinedLabel),
                ("a:{let f=()=>{break a;};}", UndefinedLabel),
                ("a:{class X {m(){break a;}}}", UndefinedLabel),
                ("a:{let o={get x(){break a;}};}", UndefinedLabel),
            ] {
                let tree = CanonicalEs2020Parser.parse(source, goal).expect(source);
                let result = analyze(&tree);
                assert_eq!(result.errors.len(), 1, "{source}: {:?}", result.errors);
                assert_eq!(result.errors[0].kind, kind, "{source}");
            }

            let error = CanonicalEs2020Parser
                .parse("a:{class X {static {break a;}}}", goal)
                .unwrap_err();
            assert_eq!(error.code, ParseErrorCode::InvalidSyntax);
            assert!(error.message.contains("class static block"));

            // Move a copy of the parsed outer jump into the static
            // block. Its target must no longer be in scope there.
            let mut tree = CanonicalEs2020Parser
                .parse("a:{class X {static {}}break a;}", goal)
                .unwrap();
            assert!(analyze(&tree).passed());
            let Statement::Labeled(outer) = &mut tree.body[0] else {
                panic!("missing outer label")
            };
            let Statement::Block(block) = outer.body.as_mut() else {
                panic!("missing outer block")
            };
            let [Statement::ClassDeclaration(class), Statement::Break(jump)] =
                block.body.as_mut_slice()
            else {
                panic!("missing class and jump")
            };
            class.body[0].body.body.push(Statement::Break(jump.clone()));
            let result = analyze(&tree);
            assert_eq!(result.errors.len(), 1);
            assert_eq!(result.errors[0].kind, UndefinedLabel);
        }
    }

    #[test]
    fn function_and_class_expressions_enforce_boundaries_and_allow_async_await() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
        let parser = CanonicalEs2020Parser;

        // `break` inside nested FunctionExpression must NOT inherit outer loop
        let bad_break = parser
            .parse(
                "while (false) { const f = function() { break; }; }",
                ParseGoal::Script,
            )
            .expect("parses");
        let res = analyze(&bad_break);
        assert!(
            res.errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::BreakOutsideLoop),
            "break inside FunctionExpression must not inherit outer loop"
        );

        // `return` inside FunctionExpression and async await inside ClassExpression / async method must pass
        for valid_src in [
            "const f = function(x) { return x + 1; };",
            "const g = async function() { return await 1; };",
            "class C { async m() { return await 2; } }",
            "const D = class { async m() { return await 3; } };",
            "var { a, a } = { a: 1 };",
            "var x = 1; { let x = 2; }",
            "try { let x = 1; } catch (e) { var e = 2; } finally { let x = 3; }",
        ] {
            let tree = parser
                .parse(valid_src, ParseGoal::Script)
                .unwrap_or_else(|err| panic!("expected `{valid_src}` to parse: {err:?}"));
            let res = analyze(&tree);
            assert!(
                res.errors.is_empty(),
                "expected zero static errors for `{valid_src}`, got {:?}",
                res.errors
            );
        }

        // `let x = 1; { var x = 2; }` and `{ var x = 2; } let x = 1;` must fail with LexicalVarCollision
        for collision_src in ["let x = 1; { var x = 2; }", "{ var x = 2; } let x = 1;"] {
            if let Ok(tree) = parser.parse(collision_src, ParseGoal::Script) {
                let res = analyze(&tree);
                assert!(
                    res.errors
                        .iter()
                        .any(|e| e.kind == StaticErrorKind::LexicalVarCollision),
                    "expected LexicalVarCollision for `{collision_src}`, got {:?}",
                    res.errors
                );
            }
        }
    }

    #[test]
    fn for_in_initializer_emits_static_error_except_sloppy_annex_b_var() {
        use crate::ast::{BindingPattern, BlockStatement, ForInStatement};
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
        let parser = CanonicalEs2020Parser;

        // Sloppy mode Annex B.3.6 allows `for (var x = 1 in obj) {}`.
        let sloppy_tree = parser
            .parse("for (var x = 1 in obj) {}", ParseGoal::Script)
            .expect("sloppy Annex B for-in initializer parses");
        let sloppy_res = analyze_with_strict_mode(&sloppy_tree, false);
        assert!(
            !sloppy_res
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ForInInitializer),
            "sloppy Annex B `for (var x = 1 in obj)` must be permitted, got {:?}",
            sloppy_res.errors
        );

        // Strict mode forbids `for (var x = 1 in obj) {}` with `ForInInitializer`.
        let strict_res = analyze_with_strict_mode(&sloppy_tree, true);
        assert!(
            strict_res
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ForInInitializer),
            "strict mode `for (var x = 1 in obj)` must emit ForInInitializer, got {:?}",
            strict_res.errors
        );

        // Non-var (`let`/`const`) or destructuring initializers are ALWAYS `ForInInitializer`
        // even in sloppy mode (verified directly via AST construction as well).
        let span = SourceSpan::new(0, 10, 1, 1, 1, 11);
        for (binding_kind, binding) in [
            (
                Some(VariableDeclarationKind::Let),
                BindingPattern::AssignmentPattern {
                    left: Box::new(BindingPattern::Identifier("x".to_string())),
                    right: Expression::NumericLiteral(1),
                },
            ),
            (
                Some(VariableDeclarationKind::Const),
                BindingPattern::AssignmentPattern {
                    left: Box::new(BindingPattern::Identifier("x".to_string())),
                    right: Expression::NumericLiteral(1),
                },
            ),
            (
                None,
                BindingPattern::AssignmentPattern {
                    left: Box::new(BindingPattern::Identifier("x".to_string())),
                    right: Expression::NumericLiteral(1),
                },
            ),
        ] {
            let tree = SyntaxTree {
                goal: ParseGoal::Script,
                body: vec![Statement::ForIn(ForInStatement {
                    binding,
                    binding_kind,
                    assignment_strictness: AssignmentStrictness::Sloppy,
                    object: Expression::Identifier("obj".to_string()),
                    body: Box::new(Statement::Block(BlockStatement {
                        body: vec![],
                        span: span.clone(),
                    })),
                    span: span.clone(),
                })],
                span: span.clone(),
            };
            let res = analyze_with_strict_mode(&tree, false);
            assert!(
                res.errors
                    .iter()
                    .any(|e| e.kind == StaticErrorKind::ForInInitializer),
                "for-in initializer with kind={binding_kind:?} must emit ForInInitializer, got {:?}",
                res.errors
            );
        }

        // ES2020 §13.7.5.1: `for-of` NEVER permits an initializer, even `var` in sloppy mode.
        let for_of_tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::ForOf(crate::ast::ForOfStatement {
                binding: BindingPattern::AssignmentPattern {
                    left: Box::new(BindingPattern::Identifier("x".to_string())),
                    right: Expression::NumericLiteral(1),
                },
                binding_kind: Some(VariableDeclarationKind::Var),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("arr".to_string()),
                body: Box::new(Statement::Block(BlockStatement {
                    body: vec![],
                    span: span.clone(),
                })),
                span: span.clone(),
            })],
            span: span.clone(),
        };
        let for_of_res = analyze_with_strict_mode(&for_of_tree, false);
        assert!(
            for_of_res
                .errors
                .iter()
                .any(|e| e.kind == StaticErrorKind::ForInInitializer),
            "sloppy `for (var x = 1 of arr)` must emit ForInInitializer, got {:?}",
            for_of_res.errors
        );
    }
}
