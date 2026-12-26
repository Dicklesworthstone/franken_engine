//! Canonical AST surface for the parser slot (`IR0 SyntaxIR`).
//!
//! This module defines a deterministic AST hierarchy for ES2020 script/module
//! goal symbols. The parser in `parser.rs` emits this representation.

#![allow(clippy::clone_on_copy)]

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::deterministic_serde::{CanonicalValue, CanonicalWriter};
use crate::import_attributes::ImportAttributes;
use crate::js_string::{JsString, canonical_js_string_value};

mod canonical;

/// Versioned canonical AST contract binding schema + hash semantics.
pub const CANONICAL_AST_CONTRACT_VERSION: &str = "franken-engine.parser-ast.contract.v1";
/// Versioned schema identifier for canonical AST structure and key ordering.
pub const CANONICAL_AST_SCHEMA_VERSION: &str = "franken-engine.parser-ast.schema.v9";
/// Hash algorithm used by `SyntaxTree::canonical_hash`.
pub const CANONICAL_AST_HASH_ALGORITHM: &str = "sha256";
/// Prefix used in canonical AST hash strings.
pub const CANONICAL_AST_HASH_PREFIX: &str = "sha256:";

/// ES2020 B.3.3 (bd-9vouw.242): the name prefix of the assignment target the
/// parser places after a non-strict block-level function declaration `f` that
/// also has a var binding in its function or script. The lowering binds
/// `ANNEX_B_FUNCTION_VAR_PREFIX + f` to the function-level `f`, which the
/// block's own `f` shadows where the declaration is evaluated. The NUL keeps
/// it apart from every source identifier.
pub const ANNEX_B_FUNCTION_VAR_PREFIX: &str = "\0annexB.3.3\0";

/// The target name and the function name `f` when `expression` is the B.3.3
/// evaluation step `ANNEX_B_FUNCTION_VAR_PREFIX + f = f`: the block's `f` is
/// copied to the function-level `f`.
pub fn annex_b_function_var_copy(expression: &Expression) -> Option<(&str, &str)> {
    let Expression::Assignment {
        operator: AssignmentOperator::Assign,
        left,
        right,
        ..
    } = expression
    else {
        return None;
    };
    let (Expression::Identifier(target), Expression::Identifier(name)) =
        (left.as_ref(), right.as_ref())
    else {
        return None;
    };
    (target.strip_prefix(ANNEX_B_FUNCTION_VAR_PREFIX)? == name)
        .then_some((target.as_str(), name.as_str()))
}

/// Inspect the statement beneath a chain of labels without crossing a block.
/// ES2020 B.3.2 includes labelled function declarations in the enclosing
/// statement list's declaration collection. Keep the original statement for
/// lowering: its labels still need duplicate-label and control-flow checks.
pub(crate) fn statement_without_labels(mut statement: &Statement) -> &Statement {
    while let Statement::Labeled(labeled) = statement {
        statement = &labeled.body;
    }
    statement
}

/// Parse-goal marker for ES2020 sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParseGoal {
    Script,
    Module,
}

impl ParseGoal {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Script => "script",
            Self::Module => "module",
        }
    }
}

/// Source-span with byte offsets and one-based line/column markers.
///
/// Pure POD (six `u64`, 48 bytes). `Copy` is derived so the dozens of
/// `.span` sites across parser/lowering/diagnostic code become
/// byte-wise copies at the ABI level (bd-jtxmr).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceSpan {
    pub start_offset: u64,
    pub end_offset: u64,
    pub start_line: u64,
    pub start_column: u64,
    pub end_line: u64,
    pub end_column: u64,
}

impl SourceSpan {
    pub fn new(
        start_offset: u64,
        end_offset: u64,
        start_line: u64,
        start_column: u64,
        end_line: u64,
        end_column: u64,
    ) -> Self {
        Self {
            start_offset,
            end_offset,
            start_line,
            start_column,
            end_line,
            end_column,
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        // bd-22ibx: collapse 6 `.to_string()` allocations + a manual
        // BTreeMap into a single `map_from_entries` call. The same
        // shape can be lifted to the other 76 canonical_value impls
        // (tracked under bd-22ibx-followup).
        CanonicalValue::map_from_entries([
            ("start_offset", CanonicalValue::U64(self.start_offset)),
            ("end_offset", CanonicalValue::U64(self.end_offset)),
            ("start_line", CanonicalValue::U64(self.start_line)),
            ("start_column", CanonicalValue::U64(self.start_column)),
            ("end_line", CanonicalValue::U64(self.end_line)),
            ("end_column", CanonicalValue::U64(self.end_column)),
        ])
    }
}

/// 1-based source line and column for diagnostic stack frames (bd-9vouw.502).
///
/// Provenance-only: excluded from `PartialEq`/`Eq`, serde, and
/// `canonical_value` so AST/IR canonical hashes and existing span goldens
/// remain bit-identical.
#[derive(Debug, Clone, Copy, Default)]
pub struct DiagnosticPosition {
    pub line: u32,
    pub column: u32,
}

impl DiagnosticPosition {
    pub const fn new(line: u32, column: u32) -> Self {
        Self { line, column }
    }

    pub const fn is_known(self) -> bool {
        self.line > 0 && self.column > 0
    }

    pub const fn from_span(span: SourceSpan) -> Self {
        if span.start_line == 0 || span.start_column == 0 {
            return Self { line: 0, column: 0 };
        }
        Self {
            line: span.start_line as u32,
            column: span.start_column as u32,
        }
    }
}

impl PartialEq for DiagnosticPosition {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for DiagnosticPosition {}

/// The source text of a function, arrow, method or class, as
/// Function.prototype.toString returns it (ES2024 20.2.3.5: the source
/// text matched by its definition, comments included): a byte range of
/// the parsed source, which every function of one parse shares, so nested
/// functions cost a range each, not a copy (bd-9vouw.184). It is
/// serialized as its text and compared by text. Provenance only: the
/// canonical AST encoding leaves it out, so AST and IR hashes do not
/// depend on comments or layout.
#[derive(Clone)]
pub struct FunctionSourceText {
    source: std::sync::Arc<str>,
    start: usize,
    end: usize,
}

impl FunctionSourceText {
    /// `source[start..end]`, when that is a non-empty range on character
    /// boundaries.
    pub fn new(source: std::sync::Arc<str>, start: usize, end: usize) -> Option<Self> {
        (start < end && source.get(start..end).is_some()).then_some(Self { source, start, end })
    }

    pub fn as_str(&self) -> &str {
        &self.source[self.start..self.end]
    }

    /// Full retained source allocation, including text outside this range.
    pub(crate) fn retained_backing_len(&self) -> usize {
        self.source.len()
    }

    /// The text of the program that contains the function.
    pub(crate) fn shared_backing(&self) -> std::sync::Arc<str> {
        std::sync::Arc::clone(&self.source)
    }

    /// Several ranges from one parse share this immutable source owner.
    pub(crate) fn shares_backing(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.source, &other.source)
    }

    /// Native program persistence needs the owner and offsets to reconstruct
    /// the original sharing and retained memory charge. Public serialization
    /// continues to expose only this function's text.
    pub(crate) fn backing_range(&self) -> (&str, std::ops::Range<usize>) {
        (&self.source, self.start..self.end)
    }
}

impl From<&str> for FunctionSourceText {
    fn from(text: &str) -> Self {
        Self {
            source: std::sync::Arc::from(text),
            start: 0,
            end: text.len(),
        }
    }
}

impl std::fmt::Debug for FunctionSourceText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.as_str(), f)
    }
}

impl PartialEq for FunctionSourceText {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for FunctionSourceText {}

impl Serialize for FunctionSourceText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for FunctionSourceText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Ok(Self::from(text.as_str()))
    }
}

#[cfg(test)]
mod function_source_text_tests {
    use super::FunctionSourceText;
    use std::sync::Arc;

    #[test]
    fn retained_source_backing_counts_full_unicode_owner_without_changing_serde() {
        let source: Arc<str> = Arc::from("  é😀 function f() {} trailing whitespace  \n");
        let start = source.find("function").unwrap();
        let end = start + "function f() {}".len();
        let function = FunctionSourceText::new(Arc::clone(&source), start, end).unwrap();
        let prefix = FunctionSourceText::new(Arc::clone(&source), 0, start).unwrap();
        assert_eq!(function.retained_backing_len(), source.len());
        assert!(function.retained_backing_len() > function.as_str().len());
        assert!(function.shares_backing(&prefix));
        let separate = FunctionSourceText::from(function.as_str());
        assert_eq!(function, separate);
        assert!(!function.shares_backing(&separate));
        let wire = serde_json::to_string(function.as_str()).unwrap();
        assert_eq!(serde_json::to_string(&function).unwrap(), wire);
        assert_eq!(serde_json::to_string(&separate).unwrap(), wire);
        let decoded: FunctionSourceText = serde_json::from_str(&wire).unwrap();
        assert_eq!(decoded, function);
        assert!(!decoded.shares_backing(&function));
        assert_eq!(decoded.retained_backing_len(), function.as_str().len());
        assert_eq!(serde_json::to_string(&decoded).unwrap(), wire);
    }
}

/// Canonical parser output for `IR0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntaxTree {
    pub goal: ParseGoal,
    pub body: Vec<Statement>,
    pub span: SourceSpan,
}

impl SyntaxTree {
    pub const fn canonical_contract_version() -> &'static str {
        CANONICAL_AST_CONTRACT_VERSION
    }

    pub const fn canonical_schema_version() -> &'static str {
        CANONICAL_AST_SCHEMA_VERSION
    }

    pub const fn canonical_hash_algorithm() -> &'static str {
        CANONICAL_AST_HASH_ALGORITHM
    }

    pub const fn canonical_hash_prefix() -> &'static str {
        CANONICAL_AST_HASH_PREFIX
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("goal", CanonicalValue::str(self.goal.as_str())),
            (
                "body",
                CanonicalValue::Array(self.body.iter().map(Statement::canonical_value).collect()),
            ),
            ("span", self.span.canonical_value()),
        ])
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut writer = CanonicalWriter::new();
        self.write_canonical(&mut writer);
        writer.finish()
    }

    pub fn canonical_hash(&self) -> String {
        let mut writer = CanonicalWriter::hasher();
        self.write_canonical(&mut writer);
        format!(
            "{}{}",
            Self::canonical_hash_prefix(),
            writer.finish_hash().to_hex()
        )
    }

    /// Whether any `await` expression occurs in the top-level execution
    /// context (outside nested function, arrow, and class-element bodies).
    pub fn has_top_level_await(&self) -> bool {
        self.body.iter().any(statement_has_top_level_await)
    }
}

fn statement_has_top_level_await(statement: &Statement) -> bool {
    match statement {
        Statement::Import(_)
        | Statement::Break(_)
        | Statement::Continue(_)
        | Statement::FunctionDeclaration(_) => false,
        Statement::Export(export) => match &export.kind {
            ExportKind::Default(expr) => expression_has_top_level_await(expr),
            ExportKind::NamedClause(_) => false,
        },
        Statement::VariableDeclaration(decl) => {
            decl.kind == VariableDeclarationKind::AwaitUsing
                || decl.declarations.iter().any(|declarator| {
                    binding_pattern_has_top_level_await(&declarator.pattern)
                        || declarator
                            .initializer
                            .as_ref()
                            .is_some_and(expression_has_top_level_await)
                })
        }
        Statement::Expression(stmt) => expression_has_top_level_await(&stmt.expression),
        Statement::Block(block) => block.body.iter().any(statement_has_top_level_await),
        Statement::If(stmt) => {
            expression_has_top_level_await(&stmt.condition)
                || statement_has_top_level_await(&stmt.consequent)
                || stmt
                    .alternate
                    .as_deref()
                    .is_some_and(statement_has_top_level_await)
        }
        Statement::For(stmt) => {
            stmt.init
                .as_deref()
                .is_some_and(statement_has_top_level_await)
                || stmt
                    .condition
                    .as_ref()
                    .is_some_and(expression_has_top_level_await)
                || stmt
                    .update
                    .as_ref()
                    .is_some_and(expression_has_top_level_await)
                || statement_has_top_level_await(&stmt.body)
        }
        Statement::While(stmt) => {
            expression_has_top_level_await(&stmt.condition)
                || statement_has_top_level_await(&stmt.body)
        }
        Statement::With(stmt) => {
            expression_has_top_level_await(&stmt.object)
                || statement_has_top_level_await(&stmt.body)
        }
        Statement::DoWhile(stmt) => {
            statement_has_top_level_await(&stmt.body)
                || expression_has_top_level_await(&stmt.condition)
        }
        Statement::Return(stmt) => stmt
            .argument
            .as_ref()
            .is_some_and(expression_has_top_level_await),
        Statement::Throw(stmt) => expression_has_top_level_await(&stmt.argument),
        Statement::TryCatch(stmt) => {
            stmt.block.body.iter().any(statement_has_top_level_await)
                || stmt
                    .handler
                    .as_ref()
                    .is_some_and(|catch| catch.body.body.iter().any(statement_has_top_level_await))
                || stmt
                    .finalizer
                    .as_ref()
                    .is_some_and(|fin| fin.body.iter().any(statement_has_top_level_await))
        }
        Statement::Switch(stmt) => {
            expression_has_top_level_await(&stmt.discriminant)
                || stmt.cases.iter().any(|case| {
                    case.test
                        .as_ref()
                        .is_some_and(expression_has_top_level_await)
                        || case.consequent.iter().any(statement_has_top_level_await)
                })
        }
        Statement::ClassDeclaration(cls) => {
            cls.super_class
                .as_deref()
                .is_some_and(expression_has_top_level_await)
                || cls
                    .body
                    .iter()
                    .any(|method| method.computed && expression_has_top_level_await(&method.key))
        }
        Statement::ForIn(stmt) => {
            binding_pattern_has_top_level_await(&stmt.binding)
                || expression_has_top_level_await(&stmt.object)
                || statement_has_top_level_await(&stmt.body)
        }
        Statement::ForOf(stmt) => {
            stmt.binding_kind == Some(VariableDeclarationKind::AwaitUsing)
                || binding_pattern_has_top_level_await(&stmt.binding)
                || expression_has_top_level_await(&stmt.iterable)
                || statement_has_top_level_await(&stmt.body)
        }
        Statement::Labeled(stmt) => statement_has_top_level_await(&stmt.body),
    }
}

fn binding_pattern_has_top_level_await(pattern: &BindingPattern) -> bool {
    match pattern {
        BindingPattern::Identifier(_) => false,
        BindingPattern::ObjectPattern(props) => props.iter().any(|prop| {
            (prop.computed && expression_has_top_level_await(&prop.key))
                || binding_pattern_has_top_level_await(&prop.value)
        }),
        BindingPattern::ArrayPattern(elements) => elements
            .iter()
            .flatten()
            .any(binding_pattern_has_top_level_await),
        BindingPattern::Rest(inner) => binding_pattern_has_top_level_await(inner),
        BindingPattern::AssignmentPattern { left, right } => {
            binding_pattern_has_top_level_await(left) || expression_has_top_level_await(right)
        }
    }
}

fn expression_has_top_level_await(expression: &Expression) -> bool {
    match expression {
        Expression::Await(_) => true,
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
        | Expression::ArrowFunction { .. }
        | Expression::Function { .. }
        | Expression::Raw(_)
        | Expression::RegExpLiteral { .. }
        | Expression::Super => false,
        Expression::Yield { argument, .. } => argument
            .as_deref()
            .is_some_and(expression_has_top_level_await),
        Expression::Binary { .. } => {
            let mut right_nodes: Vec<&Expression> = Vec::new();
            let mut current = expression;
            while let Expression::Binary { left, right, .. } = current {
                right_nodes.push(right.as_ref());
                current = left.as_ref();
            }
            expression_has_top_level_await(current)
                || right_nodes
                    .into_iter()
                    .rev()
                    .any(expression_has_top_level_await)
        }
        Expression::Assignment { left, right, .. } => {
            expression_has_top_level_await(left) || expression_has_top_level_await(right)
        }
        Expression::Unary { argument, .. } | Expression::SpreadElement(argument) => {
            expression_has_top_level_await(argument)
        }
        Expression::Conditional {
            test,
            consequent,
            alternate,
        } => {
            expression_has_top_level_await(test)
                || expression_has_top_level_await(consequent)
                || expression_has_top_level_await(alternate)
        }
        Expression::New {
            callee, arguments, ..
        } => {
            expression_has_top_level_await(callee)
                || arguments.iter().any(expression_has_top_level_await)
        }
        Expression::Call { .. }
        | Expression::OptionalCall { .. }
        | Expression::Member { .. }
        | Expression::OptionalMember { .. } => {
            let mut side_nodes: Vec<&Expression> = Vec::new();
            let mut current = expression;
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
                        if *computed {
                            side_nodes.push(property.as_ref());
                        }
                        current = object.as_ref();
                    }
                    _ => break,
                }
            }
            expression_has_top_level_await(current)
                || side_nodes
                    .into_iter()
                    .rev()
                    .any(expression_has_top_level_await)
        }
        Expression::ArrayLiteral(elements) => elements
            .iter()
            .flatten()
            .any(expression_has_top_level_await),
        Expression::ObjectLiteral(props) => props.iter().any(|prop| {
            (prop.computed && expression_has_top_level_await(&prop.key))
                || expression_has_top_level_await(&prop.value)
        }),
        Expression::TemplateLiteral { expressions, .. } => {
            expressions.iter().any(expression_has_top_level_await)
        }
        Expression::ClassExpression {
            super_class, body, ..
        } => {
            super_class
                .as_deref()
                .is_some_and(expression_has_top_level_await)
                || body
                    .iter()
                    .any(|method| method.computed && expression_has_top_level_await(&method.key))
        }
    }
}

/// Statement hierarchy for the canonical AST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Statement {
    Import(ImportDeclaration),
    Export(ExportDeclaration),
    VariableDeclaration(VariableDeclaration),
    Expression(ExpressionStatement),
    Block(BlockStatement),
    If(IfStatement),
    For(ForStatement),
    While(WhileStatement),
    With(WithStatement),
    DoWhile(DoWhileStatement),
    Return(ReturnStatement),
    Throw(ThrowStatement),
    TryCatch(TryCatchStatement),
    Switch(SwitchStatement),
    Break(BreakStatement),
    Continue(ContinueStatement),
    FunctionDeclaration(FunctionDeclaration),
    ClassDeclaration(ClassDeclaration),
    ForIn(ForInStatement),
    ForOf(ForOfStatement),
    Labeled(LabeledStatement),
}

impl Statement {
    pub fn span(&self) -> &SourceSpan {
        match self {
            Self::Import(v) => &v.span,
            Self::Export(v) => &v.span,
            Self::VariableDeclaration(v) => &v.span,
            Self::Expression(v) => &v.span,
            Self::Block(v) => &v.span,
            Self::If(v) => &v.span,
            Self::For(v) => &v.span,
            Self::While(v) => &v.span,
            Self::With(v) => &v.span,
            Self::DoWhile(v) => &v.span,
            Self::Return(v) => &v.span,
            Self::Throw(v) => &v.span,
            Self::TryCatch(v) => &v.span,
            Self::Switch(v) => &v.span,
            Self::Break(v) => &v.span,
            Self::Continue(v) => &v.span,
            Self::FunctionDeclaration(v) => &v.span,
            Self::ClassDeclaration(v) => &v.span,
            Self::ForIn(v) => &v.span,
            Self::ForOf(v) => &v.span,
            Self::Labeled(v) => &v.span,
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        let (kind, payload) = match self {
            Self::Import(import) => ("import", import.canonical_value()),
            Self::Export(export) => ("export", export.canonical_value()),
            Self::VariableDeclaration(variable_declaration) => (
                "variable_declaration",
                variable_declaration.canonical_value(),
            ),
            Self::Expression(expr) => ("expression", expr.canonical_value()),
            Self::Block(block) => ("block", block.canonical_value()),
            Self::If(if_stmt) => ("if", if_stmt.canonical_value()),
            Self::For(for_stmt) => ("for", for_stmt.canonical_value()),
            Self::While(while_stmt) => ("while", while_stmt.canonical_value()),
            Self::With(with_stmt) => ("with", with_stmt.canonical_value()),
            Self::DoWhile(do_while) => ("do_while", do_while.canonical_value()),
            Self::Return(ret) => ("return", ret.canonical_value()),
            Self::Throw(throw) => ("throw", throw.canonical_value()),
            Self::TryCatch(tc) => ("try_catch", tc.canonical_value()),
            Self::Switch(sw) => ("switch", sw.canonical_value()),
            Self::Break(brk) => ("break", brk.canonical_value()),
            Self::Continue(cont) => ("continue", cont.canonical_value()),
            Self::FunctionDeclaration(func) => ("function_declaration", func.canonical_value()),
            Self::ClassDeclaration(cls) => ("class_declaration", cls.canonical_value()),
            Self::ForIn(stmt) => ("for_in", stmt.canonical_value()),
            Self::ForOf(stmt) => ("for_of", stmt.canonical_value()),
            Self::Labeled(stmt) => ("labeled", stmt.canonical_value()),
        };
        CanonicalValue::map_from_entries([
            ("kind", CanonicalValue::str(kind)),
            ("payload", payload),
            ("span", self.span().canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSpecifier {
    pub import_name: String,
    pub local_name: String,
}

impl ImportSpecifier {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("import_name", CanonicalValue::str(self.import_name.clone())),
            ("local_name", CanonicalValue::str(self.local_name.clone())),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportClause {
    SideEffect,
    Default {
        local: String,
    },
    Namespace {
        local: String,
    },
    Named {
        specifiers: Vec<ImportSpecifier>,
    },
    DefaultAndNamed {
        default: String,
        specifiers: Vec<ImportSpecifier>,
    },
    DefaultAndNamespace {
        default: String,
        namespace: String,
    },
}

impl ImportClause {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::SideEffect => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("side_effect"))])
            }
            Self::Default { local } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("default")),
                ("local", CanonicalValue::str(local.clone())),
            ]),
            Self::Namespace { local } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("namespace")),
                ("local", CanonicalValue::str(local.clone())),
            ]),
            Self::Named { specifiers } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("named")),
                (
                    "specifiers",
                    CanonicalValue::Array(
                        specifiers
                            .iter()
                            .map(ImportSpecifier::canonical_value)
                            .collect(),
                    ),
                ),
            ]),
            Self::DefaultAndNamed {
                default,
                specifiers,
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("default_named")),
                ("default", CanonicalValue::str(default.clone())),
                (
                    "specifiers",
                    CanonicalValue::Array(
                        specifiers
                            .iter()
                            .map(ImportSpecifier::canonical_value)
                            .collect(),
                    ),
                ),
            ]),
            Self::DefaultAndNamespace { default, namespace } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("default_namespace")),
                ("default", CanonicalValue::str(default.clone())),
                ("namespace", CanonicalValue::str(namespace.clone())),
            ]),
        }
    }

    pub fn primary_binding(&self) -> Option<&str> {
        match self {
            Self::Default { local } => Some(local.as_str()),
            Self::Namespace { local } => Some(local.as_str()),
            Self::DefaultAndNamed { default, .. } => Some(default.as_str()),
            Self::DefaultAndNamespace { default, .. } => Some(default.as_str()),
            Self::Named { .. } | Self::SideEffect => None,
        }
    }

    pub fn binding_names(&self) -> Vec<&str> {
        match self {
            Self::SideEffect => Vec::new(),
            Self::Default { local } => vec![local.as_str()],
            Self::Namespace { local } => vec![local.as_str()],
            Self::Named { specifiers } => specifiers
                .iter()
                .map(|spec| spec.local_name.as_str())
                .collect(),
            Self::DefaultAndNamed {
                default,
                specifiers,
            } => {
                let mut names = vec![default.as_str()];
                names.extend(specifiers.iter().map(|spec| spec.local_name.as_str()));
                names
            }
            Self::DefaultAndNamespace { default, namespace } => {
                vec![default.as_str(), namespace.as_str()]
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportDeclaration {
    pub clause: ImportClause,
    pub binding: Option<String>,
    pub source: JsString,
    #[serde(default, skip_serializing_if = "ImportAttributes::is_empty")]
    pub import_attributes: ImportAttributes,
    pub span: SourceSpan,
}

impl ImportDeclaration {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut entries = vec![
            ("clause", self.clause.canonical_value()),
            (
                "binding",
                match &self.binding {
                    Some(value) => CanonicalValue::str(value.clone()),
                    None => CanonicalValue::Null,
                },
            ),
            ("source", canonical_js_string_value(&self.source)),
            ("span", self.span.canonical_value()),
        ];
        if !self.import_attributes.is_empty() {
            entries.push((
                "import_attributes",
                self.import_attributes.canonical_value(),
            ));
        }
        CanonicalValue::map_from_entries(entries)
    }
}

/// Canonical metadata for a named export clause.
///
/// Historically `ExportKind::NamedClause` carried one UTF-8 `String` such as
/// `{ value } from "dep"`.  Keeping the binding head separate from the cooked
/// module source lets re-export specifiers retain exact ECMAScript UTF-16 code
/// units without making lowerers parse a display projection.  The custom wire
/// representation keeps every historical ordinary string byte-for-byte:
/// source-free and well-formed-source clauses still serialize as that same
/// full string when attributes are empty. Exact UTF-16 sources and attributed
/// reexports use a namespaced object so no consumer must reparse display text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedExportClause {
    canonical_head: String,
    source: Option<JsString>,
    import_attributes: ImportAttributes,
    historical_wire: Option<String>,
}

impl NamedExportClause {
    pub fn new(canonical_head: impl Into<String>, source: Option<JsString>) -> Self {
        let canonical_head = canonical_head.into();
        let historical_wire = match &source {
            None => Some(canonical_head.clone()),
            Some(source) => source.as_str().map(|source| {
                let quoted = serde_json::to_string(source)
                    .expect("serializing a valid UTF-8 module source should succeed");
                format!("{canonical_head} from {quoted}")
            }),
        };
        Self {
            canonical_head,
            source,
            import_attributes: ImportAttributes::default(),
            historical_wire,
        }
    }

    pub fn new_with_import_attributes(
        canonical_head: impl Into<String>,
        source: JsString,
        import_attributes: ImportAttributes,
    ) -> Self {
        let mut clause = Self::new(canonical_head, Some(source));
        if !import_attributes.is_empty() {
            clause.historical_wire = None;
        }
        clause.import_attributes = import_attributes;
        clause
    }

    pub fn canonical_head(&self) -> &str {
        &self.canonical_head
    }

    pub fn source(&self) -> Option<&JsString> {
        self.source.as_ref()
    }

    pub fn import_attributes(&self) -> &ImportAttributes {
        &self.import_attributes
    }

    /// Return the historical scalar string representation when it is exact.
    /// Lone-surrogate sources and nonempty attributes deliberately return `None`;
    /// callers must use the structured metadata instead of a display projection.
    pub fn historical_wire_text(&self) -> Option<String> {
        self.historical_wire().map(str::to_string)
    }

    pub(crate) fn historical_wire(&self) -> Option<&str> {
        self.historical_wire.as_deref()
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        if let Some(text) = self.historical_wire_text() {
            return CanonicalValue::str(text);
        }

        let source = self
            .source
            .as_ref()
            .expect("a non-scalar named-export wire value must have a source");
        let mut entries = vec![
            (
                "canonical_head",
                CanonicalValue::str(self.canonical_head.clone()),
            ),
            ("source", canonical_js_string_value(source)),
        ];
        if !self.import_attributes.is_empty() {
            entries.push((
                "import_attributes",
                self.import_attributes.canonical_value(),
            ));
        }
        CanonicalValue::map_from_entries([(
            "$module_source",
            CanonicalValue::map_from_entries(entries),
        )])
    }

    fn from_legacy_wire_text(text: String) -> Self {
        let mut search_end = text.len();
        while let Some(index) = text[..search_end].rfind(" from ") {
            let source_raw = &text[index + " from ".len()..];
            if let Some(source) = crate::parser::parse_quoted_string(source_raw) {
                let canonical_head = text[..index].to_string();
                return if source.is_well_formed() {
                    Self {
                        canonical_head,
                        source: Some(source),
                        import_attributes: ImportAttributes::default(),
                        historical_wire: Some(text),
                    }
                } else {
                    Self::new(canonical_head, Some(source))
                };
            }
            search_end = index;
        }
        Self {
            canonical_head: text.clone(),
            source: None,
            import_attributes: ImportAttributes::default(),
            historical_wire: Some(text),
        }
    }
}

impl From<String> for NamedExportClause {
    fn from(value: String) -> Self {
        Self::from_legacy_wire_text(value)
    }
}

impl From<&str> for NamedExportClause {
    fn from(value: &str) -> Self {
        Self::from_legacy_wire_text(value.to_string())
    }
}

#[derive(Serialize)]
struct ExactModuleSourceRef<'a> {
    canonical_head: &'a str,
    source: &'a JsString,
    #[serde(skip_serializing_if = "ImportAttributes::is_empty")]
    import_attributes: &'a ImportAttributes,
}

#[derive(Serialize)]
struct ExactModuleSourceEnvelopeRef<'a> {
    #[serde(rename = "$module_source")]
    module_source: ExactModuleSourceRef<'a>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactModuleSource {
    canonical_head: String,
    source: JsString,
    #[serde(default)]
    import_attributes: ImportAttributes,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExactModuleSourceEnvelope {
    #[serde(rename = "$module_source")]
    module_source: ExactModuleSource,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum NamedExportClauseWire {
    Historical(String),
    Exact(ExactModuleSourceEnvelope),
}

impl Serialize for NamedExportClause {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Some(text) = self.historical_wire_text() {
            return text.serialize(serializer);
        }

        let source = self
            .source
            .as_ref()
            .expect("a non-scalar named-export wire value must have a source");
        ExactModuleSourceEnvelopeRef {
            module_source: ExactModuleSourceRef {
                canonical_head: &self.canonical_head,
                source,
                import_attributes: &self.import_attributes,
            },
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NamedExportClause {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match NamedExportClauseWire::deserialize(deserializer)? {
            NamedExportClauseWire::Historical(text) => Ok(Self::from_legacy_wire_text(text)),
            NamedExportClauseWire::Exact(ExactModuleSourceEnvelope { module_source }) => {
                if module_source.source.is_well_formed()
                    && module_source.import_attributes.is_empty()
                {
                    return Err(<D::Error as serde::de::Error>::custom(
                        "$module_source requires an exact UTF-16 source or nonempty import attributes",
                    ));
                }
                Ok(Self::new_with_import_attributes(
                    module_source.canonical_head,
                    module_source.source,
                    module_source.import_attributes,
                ))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportKind {
    Default(Expression),
    NamedClause(NamedExportClause),
}

impl ExportKind {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::Default(expr) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("default")),
                ("value", expr.canonical_value()),
            ]),
            Self::NamedClause(clause) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("named")),
                ("value", clause.canonical_value()),
            ]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportDeclaration {
    pub kind: ExportKind,
    pub span: SourceSpan,
}

impl ExportDeclaration {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("kind", self.kind.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

// ---------------------------------------------------------------------------
// Destructuring / binding pattern AST types
// ---------------------------------------------------------------------------

/// A property in an object destructuring pattern: `{ key: pattern = default }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectPatternProperty {
    /// The property key (Identifier or computed expression).
    pub key: Expression,
    /// The target pattern (may differ from key for `{ a: b }`).
    pub value: BindingPattern,
    /// Whether the key is a computed expression (`{ [expr]: pat }`).
    pub computed: bool,
    /// Whether this is shorthand (`{ x }` ≡ `{ x: x }`).
    pub shorthand: bool,
}

impl ObjectPatternProperty {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("key", self.key.canonical_value()),
            ("value", self.value.canonical_value()),
            ("computed", CanonicalValue::Bool(self.computed)),
            ("shorthand", CanonicalValue::Bool(self.shorthand)),
        ])
    }
}

/// ES2020 destructuring binding pattern.
///
/// Represents the left-hand side of variable declarations, function parameters,
/// for-in/for-of bindings, and assignment targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BindingPattern {
    /// Simple identifier binding: `x`
    Identifier(String),
    /// Object destructuring: `{ a, b: c, ...rest }`
    ObjectPattern(Vec<ObjectPatternProperty>),
    /// Array destructuring: `[a, , b, ...rest]`
    ArrayPattern(Vec<Option<BindingPattern>>),
    /// Rest element: `...x` or `...{ a, b }`
    Rest(Box<BindingPattern>),
    /// Default value: `x = defaultExpr`
    AssignmentPattern {
        left: Box<BindingPattern>,
        right: Expression,
    },
}

impl BindingPattern {
    /// Returns the identifier name if this is a simple identifier binding.
    pub fn as_identifier(&self) -> Option<&str> {
        match self {
            Self::Identifier(name) => Some(name),
            _ => None,
        }
    }

    /// Collects all bound names from this pattern (recursively).
    pub fn binding_names(&self) -> Vec<&str> {
        match self {
            Self::Identifier(name) => vec![name.as_str()],
            Self::ObjectPattern(props) => {
                props.iter().flat_map(|p| p.value.binding_names()).collect()
            }
            Self::ArrayPattern(elements) => elements
                .iter()
                .flatten()
                .flat_map(|e| e.binding_names())
                .collect(),
            Self::Rest(inner) => inner.binding_names(),
            Self::AssignmentPattern { left, .. } => left.binding_names(),
        }
    }

    /// Canonical value for deterministic hashing.
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::Identifier(name) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("identifier")),
                ("name", CanonicalValue::str(name.clone())),
            ]),
            Self::ObjectPattern(props) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("object_pattern")),
                (
                    "properties",
                    CanonicalValue::Array(props.iter().map(|p| p.canonical_value()).collect()),
                ),
            ]),
            Self::ArrayPattern(elements) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("array_pattern")),
                (
                    "elements",
                    CanonicalValue::Array(
                        elements
                            .iter()
                            .map(|e| {
                                e.as_ref()
                                    .map(|p| p.canonical_value())
                                    .unwrap_or(CanonicalValue::Null)
                            })
                            .collect(),
                    ),
                ),
            ]),
            Self::Rest(inner) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("rest_element")),
                ("argument", inner.canonical_value()),
            ]),
            Self::AssignmentPattern { left, right } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("assignment_pattern")),
                ("left", left.canonical_value()),
                ("right", right.canonical_value()),
            ]),
        }
    }
}

impl std::fmt::Display for BindingPattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identifier(name) => write!(f, "{name}"),
            Self::ObjectPattern(props) => {
                write!(f, "{{ ")?;
                for (i, prop) in props.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    if prop.shorthand {
                        write!(f, "{}", prop.value)?;
                    } else {
                        write!(f, "{:?}: {}", prop.key, prop.value)?;
                    }
                }
                write!(f, " }}")
            }
            Self::ArrayPattern(elements) => {
                write!(f, "[")?;
                for (i, elem) in elements.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    if let Some(pat) = elem {
                        write!(f, "{pat}")?;
                    }
                }
                write!(f, "]")
            }
            Self::Rest(inner) => write!(f, "...{inner}"),
            Self::AssignmentPattern { left, right } => write!(f, "{left} = {right}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VariableDeclarationKind {
    Var,
    Let,
    Const,
    Using,
    AwaitUsing,
}

impl VariableDeclarationKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Var => "var",
            Self::Let => "let",
            Self::Const => "const",
            Self::Using => "using",
            Self::AwaitUsing => "await using",
        }
    }

    pub(crate) fn is_resource(self) -> bool {
        matches!(self, Self::Using | Self::AwaitUsing)
    }

    pub(crate) fn is_lexical(self) -> bool {
        self != Self::Var
    }

    pub(crate) fn is_immutable(self) -> bool {
        self == Self::Const || self.is_resource()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableDeclarator {
    pub pattern: BindingPattern,
    pub initializer: Option<Expression>,
    pub span: SourceSpan,
}

impl VariableDeclarator {
    /// Convenience accessor for simple identifier bindings (backward compat).
    pub fn name(&self) -> Option<&str> {
        self.pattern.as_identifier()
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("pattern", self.pattern.canonical_value()),
            (
                "initializer",
                self.initializer
                    .as_ref()
                    .map(Expression::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableDeclaration {
    pub kind: VariableDeclarationKind,
    pub declarations: Vec<VariableDeclarator>,
    pub span: SourceSpan,
}

impl VariableDeclaration {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("kind", CanonicalValue::str(self.kind.as_str())),
            (
                "declarations",
                CanonicalValue::Array(
                    self.declarations
                        .iter()
                        .map(VariableDeclarator::canonical_value)
                        .collect(),
                ),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpressionStatement {
    pub expression: Expression,
    pub span: SourceSpan,
}

impl ExpressionStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("expression", self.expression.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

// ---------------------------------------------------------------------------
// Control flow statement AST nodes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockStatement {
    pub body: Vec<Statement>,
    pub span: SourceSpan,
}

impl BlockStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "body",
                CanonicalValue::Array(self.body.iter().map(Statement::canonical_value).collect()),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfStatement {
    pub condition: Expression,
    pub consequent: Box<Statement>,
    pub alternate: Option<Box<Statement>>,
    pub span: SourceSpan,
}

impl IfStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("condition", self.condition.canonical_value()),
            ("consequent", self.consequent.canonical_value()),
            (
                "alternate",
                self.alternate
                    .as_ref()
                    .map(|s| s.canonical_value())
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForStatement {
    pub init: Option<Box<Statement>>,
    pub condition: Option<Expression>,
    pub update: Option<Expression>,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl ForStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "init",
                self.init
                    .as_ref()
                    .map(|s| s.canonical_value())
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "condition",
                self.condition
                    .as_ref()
                    .map(Expression::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "update",
                self.update
                    .as_ref()
                    .map(Expression::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForInStatement {
    pub binding: BindingPattern,
    pub binding_kind: Option<VariableDeclarationKind>,
    /// Effective strictness at this assignment target. `Unknown` is reserved
    /// for legacy serialized ASTs that predate strictness provenance.
    #[serde(default)]
    pub assignment_strictness: AssignmentStrictness,
    pub object: Expression,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl ForInStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("binding", self.binding.canonical_value()),
            (
                "binding_kind",
                self.binding_kind
                    .as_ref()
                    .map(|k| CanonicalValue::str(k.as_str()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "assignment_strictness",
                CanonicalValue::str(self.assignment_strictness.as_str()),
            ),
            ("object", self.object.canonical_value()),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForOfStatement {
    pub binding: BindingPattern,
    pub binding_kind: Option<VariableDeclarationKind>,
    /// Effective strictness at this assignment target. `Unknown` is reserved
    /// for legacy serialized ASTs that predate strictness provenance.
    #[serde(default)]
    pub assignment_strictness: AssignmentStrictness,
    pub iterable: Expression,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl ForOfStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("binding", self.binding.canonical_value()),
            (
                "binding_kind",
                self.binding_kind
                    .as_ref()
                    .map(|k| CanonicalValue::str(k.as_str()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "assignment_strictness",
                CanonicalValue::str(self.assignment_strictness.as_str()),
            ),
            ("iterable", self.iterable.canonical_value()),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhileStatement {
    pub condition: Expression,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl WhileStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("condition", self.condition.canonical_value()),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithStatement {
    pub object: Expression,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl WithStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("object", self.object.canonical_value()),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoWhileStatement {
    pub body: Box<Statement>,
    pub condition: Expression,
    pub span: SourceSpan,
}

impl DoWhileStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("body", self.body.canonical_value()),
            ("condition", self.condition.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnStatement {
    pub argument: Option<Expression>,
    pub span: SourceSpan,
}

impl ReturnStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "argument",
                self.argument
                    .as_ref()
                    .map(Expression::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThrowStatement {
    pub argument: Expression,
    pub span: SourceSpan,
}

impl ThrowStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("argument", self.argument.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchClause {
    pub parameter: Option<String>,
    pub body: BlockStatement,
    pub span: SourceSpan,
}

impl CatchClause {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "parameter",
                self.parameter
                    .as_ref()
                    .map(|p| CanonicalValue::str(p.clone()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TryCatchStatement {
    pub block: BlockStatement,
    pub handler: Option<CatchClause>,
    pub finalizer: Option<BlockStatement>,
    pub span: SourceSpan,
}

impl TryCatchStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("block", self.block.canonical_value()),
            (
                "handler",
                self.handler
                    .as_ref()
                    .map(CatchClause::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "finalizer",
                self.finalizer
                    .as_ref()
                    .map(BlockStatement::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchCase {
    pub test: Option<Expression>,
    pub consequent: Vec<Statement>,
    pub span: SourceSpan,
}

impl SwitchCase {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "test",
                self.test
                    .as_ref()
                    .map(Expression::canonical_value)
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "consequent",
                CanonicalValue::Array(
                    self.consequent
                        .iter()
                        .map(Statement::canonical_value)
                        .collect(),
                ),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwitchStatement {
    pub discriminant: Expression,
    pub cases: Vec<SwitchCase>,
    pub span: SourceSpan,
}

impl SwitchStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("discriminant", self.discriminant.canonical_value()),
            (
                "cases",
                CanonicalValue::Array(self.cases.iter().map(SwitchCase::canonical_value).collect()),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakStatement {
    pub label: Option<String>,
    pub span: SourceSpan,
}

impl BreakStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "label",
                self.label
                    .as_ref()
                    .map(|l| CanonicalValue::str(l.clone()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinueStatement {
    pub label: Option<String>,
    pub span: SourceSpan,
}

impl ContinueStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "label",
                self.label
                    .as_ref()
                    .map(|l| CanonicalValue::str(l.clone()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            ("span", self.span.canonical_value()),
        ])
    }
}

/// A labelled statement: `label: <statement>` (ECMA-262 §14.13).
///
/// The label is in scope for `break label;` anywhere in `body`, and for
/// `continue label;` only when `body` is (or resolves to) an iteration
/// statement. Label resolution and the iteration-only restriction are
/// enforced by static semantics; the lowering pipeline wires the label to
/// the wrapped loop's break/continue targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LabeledStatement {
    pub label: String,
    pub body: Box<Statement>,
    pub span: SourceSpan,
}

impl LabeledStatement {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("label", CanonicalValue::str(self.label.clone())),
            ("body", self.body.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionParam {
    pub pattern: BindingPattern,
    pub span: SourceSpan,
}

impl FunctionParam {
    /// Convenience accessor for simple identifier params (backward compat).
    pub fn name(&self) -> Option<&str> {
        self.pattern.as_identifier()
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("pattern", self.pattern.canonical_value()),
            ("span", self.span.canonical_value()),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDeclaration {
    pub name: Option<String>,
    pub params: Vec<FunctionParam>,
    pub body: BlockStatement,
    pub is_async: bool,
    pub is_generator: bool,
    pub span: SourceSpan,
    /// Its source text, for Function.prototype.toString (bd-9vouw.184).
    #[serde(skip)]
    pub source_text: Option<FunctionSourceText>,
    /// Whether its code is strict mode code (ES2020 10.2.1), as the parser
    /// determined it (bd-9vouw.272): a sloppy function has own `caller` and
    /// `arguments`, and its arguments object a `callee`. It follows from the
    /// directive prologues, the goal and class nesting the canonical
    /// encoding already covers, so that encoding leaves it out.
    #[serde(default)]
    pub strict: bool,
}

impl FunctionDeclaration {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            (
                "name",
                self.name
                    .as_ref()
                    .map(|n| CanonicalValue::str(n.clone()))
                    .unwrap_or(CanonicalValue::Null),
            ),
            (
                "params",
                CanonicalValue::Array(
                    self.params
                        .iter()
                        .map(FunctionParam::canonical_value)
                        .collect(),
                ),
            ),
            ("body", self.body.canonical_value()),
            ("is_async", CanonicalValue::Bool(self.is_async)),
            ("is_generator", CanonicalValue::Bool(self.is_generator)),
            ("span", self.span.canonical_value()),
        ])
    }
}

// ---------------------------------------------------------------------------
// Class declaration
// ---------------------------------------------------------------------------

/// ES2015 class method kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MethodKind {
    Constructor,
    Method,
    Get,
    Set,
    /// ES2022 public field `[static] key [= initializer]`. Its `params` are
    /// empty and its `body` is `return initializer;` (empty without an
    /// initializer): the initializer runs as a method of the class, with the
    /// instance (or, static, the constructor) as `this`. Every analysis that
    /// walks method keys and bodies therefore sees field initializers too.
    ///
    /// A private element (`#x = 1`, `#m() {}`, `get #x() {}`) of any kind has
    /// `computed: true` and the key `Identifier("#x")`: source text cannot
    /// spell a computed key that is a bare `#name`, and the key evaluates to
    /// the class's private name through the hidden binding `#x`.
    Field,
    /// ES2022 `static { ... }` block. Its `params` are empty and its `body`
    /// the block's statements; it runs once, in element order with the
    /// static fields, with the class as `this`. Its `key` is unused.
    StaticBlock,
}

/// Property definition kind inside an object literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ObjectPropertyKind {
    #[default]
    Data,
    Method,
    Get,
    Set,
}

impl ObjectPropertyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Method => "method",
            Self::Get => "get",
            Self::Set => "set",
        }
    }
}

/// A single method definition inside a class body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodDefinition {
    pub key: Expression,
    pub kind: MethodKind,
    pub params: Vec<FunctionParam>,
    pub body: BlockStatement,
    pub is_static: bool,
    pub computed: bool,
    pub span: SourceSpan,
    /// `async m() {}` (ES2020 14.7). Absent in ASTs serialized before it
    /// was modeled, and omitted when false so ordinary methods serialize
    /// exactly as before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_async: bool,
    /// `*m() {}` / `async *m() {}` (ES2020 14.4, 14.5).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_generator: bool,
    /// Its source text, for Function.prototype.toString (bd-9vouw.184).
    #[serde(skip)]
    pub source_text: Option<FunctionSourceText>,
}

impl MethodDefinition {
    fn canonical_kind(&self) -> &'static str {
        match self.kind {
            MethodKind::Constructor => "constructor",
            MethodKind::Method => "method",
            MethodKind::Get => "get",
            MethodKind::Set => "set",
            MethodKind::Field => "field",
            MethodKind::StaticBlock => "static_block",
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("key", self.key.canonical_value()),
            ("kind", CanonicalValue::str(self.canonical_kind())),
            (
                "params",
                CanonicalValue::Array(
                    self.params
                        .iter()
                        .map(FunctionParam::canonical_value)
                        .collect(),
                ),
            ),
            ("body", self.body.canonical_value()),
            ("is_static", CanonicalValue::Bool(self.is_static)),
            ("computed", CanonicalValue::Bool(self.computed)),
            ("is_async", CanonicalValue::Bool(self.is_async)),
            ("is_generator", CanonicalValue::Bool(self.is_generator)),
            ("span", self.span.canonical_value()),
        ])
    }

    /// The private name (`#x`) of a private field, method or accessor (see
    /// [`MethodKind::Field`]).
    pub fn private_name(&self) -> Option<&str> {
        match &self.key {
            Expression::Identifier(name) if self.computed && name.starts_with('#') => {
                Some(name.as_str())
            }
            _ => None,
        }
    }
}

/// ES2015 class declaration: `class Foo extends Bar { constructor() { } method() { } }`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassDeclaration {
    pub name: Option<String>,
    pub super_class: Option<Box<Expression>>,
    pub body: Vec<MethodDefinition>,
    pub span: SourceSpan,
    /// Its source text, for Function.prototype.toString (bd-9vouw.184).
    #[serde(skip)]
    pub source_text: Option<FunctionSourceText>,
}

impl ClassDeclaration {
    pub fn canonical_value(&self) -> CanonicalValue {
        let mut entries = vec![("kind", CanonicalValue::str("class_declaration"))];
        if let Some(n) = &self.name {
            entries.push(("name", CanonicalValue::str(n.clone())));
        }
        entries.push((
            "super_class",
            self.super_class
                .as_ref()
                .map(|super_class| super_class.canonical_value())
                .unwrap_or(CanonicalValue::Null),
        ));
        entries.push((
            "body",
            CanonicalValue::Array(
                self.body
                    .iter()
                    .map(MethodDefinition::canonical_value)
                    .collect(),
            ),
        ));
        entries.push(("span", self.span.canonical_value()));
        CanonicalValue::map_from_entries(entries)
    }
}

// ---------------------------------------------------------------------------
// Binary operator enumeration
// ---------------------------------------------------------------------------

/// Binary operator kinds for ES2020 expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BinaryOperator {
    Add,
    Subtract,
    Multiply,
    Divide,
    Remainder,
    Exponentiate,
    Equal,
    NotEqual,
    StrictEqual,
    StrictNotEqual,
    LessThan,
    LessThanOrEqual,
    GreaterThan,
    GreaterThanOrEqual,
    LogicalAnd,
    LogicalOr,
    NullishCoalescing,
    BitwiseAnd,
    BitwiseOr,
    BitwiseXor,
    LeftShift,
    RightShift,
    UnsignedRightShift,
    Instanceof,
    In,
}

impl BinaryOperator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Subtract => "-",
            Self::Multiply => "*",
            Self::Divide => "/",
            Self::Remainder => "%",
            Self::Exponentiate => "**",
            Self::Equal => "==",
            Self::NotEqual => "!=",
            Self::StrictEqual => "===",
            Self::StrictNotEqual => "!==",
            Self::LessThan => "<",
            Self::LessThanOrEqual => "<=",
            Self::GreaterThan => ">",
            Self::GreaterThanOrEqual => ">=",
            Self::LogicalAnd => "&&",
            Self::LogicalOr => "||",
            Self::NullishCoalescing => "??",
            Self::BitwiseAnd => "&",
            Self::BitwiseOr => "|",
            Self::BitwiseXor => "^",
            Self::LeftShift => "<<",
            Self::RightShift => ">>",
            Self::UnsignedRightShift => ">>>",
            Self::Instanceof => "instanceof",
            Self::In => "in",
        }
    }

    /// Precedence level for Pratt parsing (higher binds tighter).
    pub fn precedence(self) -> u8 {
        match self {
            Self::NullishCoalescing => 3,
            Self::LogicalOr => 4,
            Self::LogicalAnd => 5,
            Self::BitwiseOr => 6,
            Self::BitwiseXor => 7,
            Self::BitwiseAnd => 8,
            Self::Equal | Self::NotEqual | Self::StrictEqual | Self::StrictNotEqual => 9,
            Self::LessThan
            | Self::LessThanOrEqual
            | Self::GreaterThan
            | Self::GreaterThanOrEqual
            | Self::Instanceof
            | Self::In => 10,
            Self::LeftShift | Self::RightShift | Self::UnsignedRightShift => 11,
            Self::Add | Self::Subtract => 12,
            Self::Multiply | Self::Divide | Self::Remainder => 13,
            Self::Exponentiate => 14,
        }
    }

    /// Whether the operator is right-associative.
    pub fn is_right_associative(self) -> bool {
        matches!(self, Self::Exponentiate)
    }
}

/// Unary operator kinds for ES2020 expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnaryOperator {
    Negate,
    BitwiseNot,
    LogicalNot,
    Typeof,
    Void,
    Delete,
    UnaryPlus,
    /// ToNumeric of the operand plus one of its own type (`1` or `1n`).
    /// Not source syntax: lowering emits it for the step of a `++`/`--`
    /// member or name target (bd-9vouw.119).
    Increment,
    /// ToNumeric of the operand minus one of its own type; see `Increment`.
    Decrement,
    /// `delete` in strict-mode code (bd-9vouw.136): a property that cannot
    /// be deleted is a TypeError instead of `false` (ES2020 12.5.3.2 step
    /// 5.d), and the parser rejects a bare identifier operand.
    StrictDelete,
}

impl UnaryOperator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Negate => "-",
            Self::BitwiseNot => "~",
            Self::LogicalNot => "!",
            Self::Typeof => "typeof",
            Self::Void => "void",
            Self::Delete => "delete",
            Self::UnaryPlus => "+",
            Self::Increment => "++",
            Self::Decrement => "--",
            Self::StrictDelete => "strict delete",
        }
    }
}

/// Assignment operator kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssignmentOperator {
    Assign,
    AddAssign,
    SubtractAssign,
    MultiplyAssign,
    DivideAssign,
    RemainderAssign,
    ExponentiateAssign,
    LeftShiftAssign,
    RightShiftAssign,
    UnsignedRightShiftAssign,
    BitwiseAndAssign,
    BitwiseOrAssign,
    BitwiseXorAssign,
    LogicalAndAssign,
    LogicalOrAssign,
    NullishCoalescingAssign,
    /// `++x` (bd-9vouw.119): the target becomes ToNumeric(target) plus one
    /// of the same type, so a BigInt steps by `1n`, and the expression is
    /// the new value. The right operand is the literal `1` and is not used.
    IncrementAssign,
    /// `--x`; see `IncrementAssign`.
    DecrementAssign,
    /// `x++`: the same write as `IncrementAssign`, but the expression is
    /// ToNumeric of the old value, converted once.
    PostIncrementAssign,
    /// `x--`; see `PostIncrementAssign`.
    PostDecrementAssign,
}

/// Effective strict-mode provenance for assignment targets.
///
/// The parser always emits `Sloppy` or `Strict`. `Unknown` exists only so a
/// legacy serialized AST can be decoded without silently claiming sloppy-mode
/// semantics; lowering must reject an unresolved target whose provenance is
/// still unknown.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssignmentStrictness {
    #[default]
    Unknown,
    Sloppy,
    Strict,
}

impl AssignmentStrictness {
    pub const fn from_strict_mode(strict_mode: bool) -> Self {
        if strict_mode {
            Self::Strict
        } else {
            Self::Sloppy
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Sloppy => "sloppy",
            Self::Strict => "strict",
        }
    }
}

impl AssignmentOperator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Assign => "=",
            Self::AddAssign => "+=",
            Self::SubtractAssign => "-=",
            Self::MultiplyAssign => "*=",
            Self::DivideAssign => "/=",
            Self::RemainderAssign => "%=",
            Self::ExponentiateAssign => "**=",
            Self::LeftShiftAssign => "<<=",
            Self::RightShiftAssign => ">>=",
            Self::UnsignedRightShiftAssign => ">>>=",
            Self::BitwiseAndAssign => "&=",
            Self::BitwiseOrAssign => "|=",
            Self::BitwiseXorAssign => "^=",
            Self::LogicalAndAssign => "&&=",
            Self::LogicalOrAssign => "||=",
            Self::NullishCoalescingAssign => "??=",
            Self::IncrementAssign => "++",
            Self::DecrementAssign => "--",
            Self::PostIncrementAssign => "postfix ++",
            Self::PostDecrementAssign => "postfix --",
        }
    }

    /// The step operator of `++` and `--`, prefix or postfix; `None` for the
    /// others.
    pub fn update_step(self) -> Option<UnaryOperator> {
        match self {
            Self::IncrementAssign | Self::PostIncrementAssign => Some(UnaryOperator::Increment),
            Self::DecrementAssign | Self::PostDecrementAssign => Some(UnaryOperator::Decrement),
            _ => None,
        }
    }

    /// Whether the expression's value is the old value (`x++`, `x--`).
    pub fn is_postfix_update(self) -> bool {
        matches!(self, Self::PostIncrementAssign | Self::PostDecrementAssign)
    }
}

/// Property in an object literal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectProperty {
    pub key: Expression,
    pub value: Expression,
    pub computed: bool,
    pub shorthand: bool,
    #[serde(default)]
    pub kind: ObjectPropertyKind,
}

impl ObjectProperty {
    pub fn canonical_value(&self) -> CanonicalValue {
        CanonicalValue::map_from_entries([
            ("key", self.key.canonical_value()),
            ("value", self.value.canonical_value()),
            ("computed", CanonicalValue::Bool(self.computed)),
            ("shorthand", CanonicalValue::Bool(self.shorthand)),
            ("kind", CanonicalValue::str(self.kind.as_str())),
        ])
    }
}

/// Arrow function body — either an expression or a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArrowBody {
    Expression(Box<Expression>),
    Block(BlockStatement),
}

impl ArrowBody {
    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::Expression(expr) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("expression")),
                ("value", expr.canonical_value()),
            ]),
            Self::Block(block) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("block")),
                ("value", block.canonical_value()),
            ]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Expression {
    Identifier(String),
    StringLiteral(JsString),
    NumericLiteral(i64),
    /// BigInt literal payload stored as canonical decimal digits without the
    /// trailing `n` suffix.
    BigIntLiteral(String),
    /// Floating-point literal stored as IEEE 754 bits (u64) for deterministic
    /// replay and Eq derivation. Use `f64::from_bits()` to recover the value.
    FloatLiteral(u64),
    BooleanLiteral(bool),
    NullLiteral,
    UndefinedLiteral,
    Await(Box<Expression>),
    /// Yield expression: `yield expr` or `yield* expr` (delegation).
    /// Only valid inside generator functions.
    Yield {
        argument: Option<Box<Expression>>,
        delegate: bool,
    },
    Binary {
        operator: BinaryOperator,
        left: Box<Expression>,
        right: Box<Expression>,
    },
    Unary {
        operator: UnaryOperator,
        argument: Box<Expression>,
    },
    Assignment {
        operator: AssignmentOperator,
        left: Box<Expression>,
        right: Box<Expression>,
        /// Effective strictness at this assignment target. `Unknown` is
        /// reserved for legacy serialized ASTs.
        #[serde(default)]
        assignment_strictness: AssignmentStrictness,
    },
    Conditional {
        test: Box<Expression>,
        consequent: Box<Expression>,
        alternate: Box<Expression>,
    },
    Call {
        callee: Box<Expression>,
        arguments: Vec<Expression>,
        /// Source-span provenance for the call expression (bd-fqlfw.1.1).
        /// Optional and excluded from `canonical_value` so AST/IR hashes are
        /// unaffected; populated by the parser, `None` at desugar/test sites.
        #[serde(default)]
        span: Option<SourceSpan>,
        /// Exact 1-based V8-style call-site `(line, column)` for stack traces
        /// (bd-9vouw.502). Provenance-only: ignored by equality/serde/hashing.
        #[serde(skip)]
        diagnostic_site: DiagnosticPosition,
    },
    Member {
        object: Box<Expression>,
        property: Box<Expression>,
        computed: bool,
        /// Source-span provenance for the member access (bd-fqlfw.1.1).
        #[serde(default)]
        span: Option<SourceSpan>,
    },
    OptionalCall {
        callee: Box<Expression>,
        arguments: Vec<Expression>,
        /// Source-span provenance for the optional call (bd-fqlfw.1.1).
        #[serde(default)]
        span: Option<SourceSpan>,
        /// Exact 1-based V8-style call-site `(line, column)` for stack traces
        /// (bd-9vouw.502). Provenance-only: ignored by equality/serde/hashing.
        #[serde(skip)]
        diagnostic_site: DiagnosticPosition,
    },
    OptionalMember {
        object: Box<Expression>,
        property: Box<Expression>,
        computed: bool,
        /// Source-span provenance for the optional member access (bd-fqlfw.1.1).
        #[serde(default)]
        span: Option<SourceSpan>,
    },
    /// `this` in strict code, and every `this` of an AST serialized before
    /// [`Expression::SloppyThis`] existed.
    This,
    /// `this` in non-strict code (bd-9vouw.118): OrdinaryCallBindThis
    /// (ES2020 9.2.1.2) gives a sloppy function called with an undefined or
    /// null this the global object, and a primitive this its wrapper object.
    SloppyThis,
    /// `new.target` meta-property.
    NewTarget,
    /// `import.meta` module meta-property.
    ImportMeta,
    ArrayLiteral(Vec<Option<Expression>>),
    ObjectLiteral(Vec<ObjectProperty>),
    ArrowFunction {
        params: Vec<FunctionParam>,
        body: ArrowBody,
        is_async: bool,
        /// Its source text, for Function.prototype.toString (bd-9vouw.184).
        #[serde(skip)]
        source_text: Option<FunctionSourceText>,
    },
    New {
        callee: Box<Expression>,
        arguments: Vec<Expression>,
        /// Exact 1-based `new` keyword `(line, column)` for stack traces
        /// (bd-9vouw.502). Provenance-only: ignored by equality/serde/hashing.
        #[serde(skip)]
        diagnostic_site: DiagnosticPosition,
    },
    TemplateLiteral {
        quasis: Vec<String>,
        expressions: Vec<Expression>,
    },
    /// Function expression: `function(a, b) { return a + b }` or
    /// `function name(a, b) { ... }` (named function expression).
    Function {
        name: Option<String>,
        params: Vec<FunctionParam>,
        body: BlockStatement,
        is_async: bool,
        is_generator: bool,
        /// Its source text, for Function.prototype.toString (bd-9vouw.184).
        #[serde(skip)]
        source_text: Option<FunctionSourceText>,
        /// Whether its code is strict mode code (see
        /// [`FunctionDeclaration::strict`], bd-9vouw.272).
        #[serde(default)]
        strict: bool,
    },
    Raw(String),
    /// Spread element: `...expr` in array literals, object literals, or
    /// function call arguments.
    SpreadElement(Box<Expression>),
    /// Regular expression literal: `/pattern/flags`.
    RegExpLiteral {
        pattern: String,
        flags: String,
    },
    /// Class expression: `class { ... }` or `class Name { ... }`.
    ClassExpression {
        name: Option<String>,
        super_class: Option<Box<Expression>>,
        body: Vec<MethodDefinition>,
        /// Its source text, for Function.prototype.toString (bd-9vouw.184).
        #[serde(skip)]
        source_text: Option<FunctionSourceText>,
    },
    /// Super keyword for accessing parent class methods and constructor.
    Super,
}

impl Drop for Expression {
    fn drop(&mut self) {
        // Flat chains can be much longer than the parser's nesting budget.
        // A partial chain on a parse error has no SyntaxTree owner yet.
        let Some(link) = self.chain_operand() else {
            return;
        };
        while let Some(next) = link.chain_operand() {
            // Detach the continuation before dropping this link. Its own
            // destructor now sees a leaf. Normal field drop still releases
            // the other operand, arguments, property and box storage.
            *link = std::mem::replace(next, Self::UndefinedLiteral);
        }
    }
}

impl Expression {
    fn chain_operand(&mut self) -> Option<&mut Self> {
        match self {
            Self::Binary { left, .. } => Some(left),
            Self::Assignment { right, .. } => Some(right),
            Self::Member { object, .. } | Self::OptionalMember { object, .. } => Some(object),
            Self::Call { callee, .. } | Self::OptionalCall { callee, .. } => Some(callee),
            _ => None,
        }
    }

    pub fn canonical_value(&self) -> CanonicalValue {
        match self {
            Self::Identifier(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("identifier")),
                ("value", CanonicalValue::str(value.clone())),
            ]),
            Self::StringLiteral(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("string")),
                ("value", canonical_js_string_value(value)),
            ]),
            Self::NumericLiteral(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("numeric")),
                ("value", CanonicalValue::I64(*value)),
            ]),
            Self::BigIntLiteral(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("bigint")),
                ("value", CanonicalValue::str(value.clone())),
            ]),
            Self::FloatLiteral(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("float")),
                // FloatLiteral stores bits directly as u64
                ("bits", CanonicalValue::U64(*value)),
            ]),
            Self::BooleanLiteral(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("boolean")),
                ("value", CanonicalValue::Bool(*value)),
            ]),
            Self::NullLiteral => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("null")),
                ("value", CanonicalValue::Null),
            ]),
            Self::UndefinedLiteral => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("undefined")),
                ("value", CanonicalValue::Null),
            ]),
            Self::Await(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("await")),
                ("value", value.canonical_value()),
            ]),
            Self::Yield { argument, delegate } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("yield")),
                (
                    "argument",
                    argument
                        .as_ref()
                        .map(|a| a.canonical_value())
                        .unwrap_or(CanonicalValue::Null),
                ),
                ("delegate", CanonicalValue::Bool(*delegate)),
            ]),
            Self::Binary { .. } => {
                let mut steps: Vec<(BinaryOperator, &Expression)> = Vec::new();
                let mut current = self;
                while let Self::Binary {
                    operator,
                    left,
                    right,
                } = current
                {
                    steps.push((*operator, right.as_ref()));
                    current = left.as_ref();
                }
                let mut value = current.canonical_value();
                for (operator, right) in steps.into_iter().rev() {
                    value = CanonicalValue::map_from_entries([
                        ("kind", CanonicalValue::str("binary")),
                        ("operator", CanonicalValue::str(operator.as_str())),
                        ("left", value),
                        ("right", right.canonical_value()),
                    ]);
                }
                value
            }
            Self::Unary { operator, argument } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("unary")),
                ("operator", CanonicalValue::str(operator.as_str())),
                ("argument", argument.canonical_value()),
            ]),
            Self::Assignment {
                operator,
                left,
                right,
                assignment_strictness,
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("assignment")),
                ("operator", CanonicalValue::str(operator.as_str())),
                ("left", left.canonical_value()),
                ("right", right.canonical_value()),
                (
                    "assignment_strictness",
                    CanonicalValue::str(assignment_strictness.as_str()),
                ),
            ]),
            Self::Conditional {
                test,
                consequent,
                alternate,
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("conditional")),
                ("test", test.canonical_value()),
                ("consequent", consequent.canonical_value()),
                ("alternate", alternate.canonical_value()),
            ]),
            Self::Call { .. }
            | Self::Member { .. }
            | Self::OptionalCall { .. }
            | Self::OptionalMember { .. } => {
                enum PostfixStep<'a> {
                    Call {
                        optional: bool,
                        arguments: &'a [Expression],
                    },
                    Member {
                        optional: bool,
                        property: &'a Expression,
                        computed: bool,
                    },
                }

                let mut steps: Vec<PostfixStep<'_>> = Vec::new();
                let mut current = self;
                loop {
                    match current {
                        Self::Call {
                            callee, arguments, ..
                        } => {
                            steps.push(PostfixStep::Call {
                                optional: false,
                                arguments: arguments.as_slice(),
                            });
                            current = callee.as_ref();
                        }
                        Self::OptionalCall {
                            callee, arguments, ..
                        } => {
                            steps.push(PostfixStep::Call {
                                optional: true,
                                arguments: arguments.as_slice(),
                            });
                            current = callee.as_ref();
                        }
                        Self::Member {
                            object,
                            property,
                            computed,
                            ..
                        } => {
                            steps.push(PostfixStep::Member {
                                optional: false,
                                property: property.as_ref(),
                                computed: *computed,
                            });
                            current = object.as_ref();
                        }
                        Self::OptionalMember {
                            object,
                            property,
                            computed,
                            ..
                        } => {
                            steps.push(PostfixStep::Member {
                                optional: true,
                                property: property.as_ref(),
                                computed: *computed,
                            });
                            current = object.as_ref();
                        }
                        _ => break,
                    }
                }
                let mut value = current.canonical_value();
                for step in steps.into_iter().rev() {
                    value = match step {
                        PostfixStep::Call {
                            optional,
                            arguments,
                        } => CanonicalValue::map_from_entries([
                            (
                                "kind",
                                CanonicalValue::str(if optional {
                                    "optional_call"
                                } else {
                                    "call"
                                }),
                            ),
                            ("callee", value),
                            (
                                "arguments",
                                CanonicalValue::Array(
                                    arguments.iter().map(Expression::canonical_value).collect(),
                                ),
                            ),
                        ]),
                        PostfixStep::Member {
                            optional,
                            property,
                            computed,
                        } => CanonicalValue::map_from_entries([
                            (
                                "kind",
                                CanonicalValue::str(if optional {
                                    "optional_member"
                                } else {
                                    "member"
                                }),
                            ),
                            ("object", value),
                            ("property", property.canonical_value()),
                            ("computed", CanonicalValue::Bool(computed)),
                        ]),
                    };
                }
                value
            }
            Self::This => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("this")),
                ("value", CanonicalValue::Null),
            ]),
            Self::SloppyThis => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("this")),
                ("sloppy", CanonicalValue::Bool(true)),
                ("value", CanonicalValue::Null),
            ]),
            Self::NewTarget => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("new_target"))])
            }
            Self::ImportMeta => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("import_meta"))])
            }
            Self::ArrayLiteral(elements) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("array")),
                (
                    "elements",
                    CanonicalValue::Array(
                        elements
                            .iter()
                            .map(|e| {
                                e.as_ref()
                                    .map(Expression::canonical_value)
                                    .unwrap_or(CanonicalValue::Null)
                            })
                            .collect(),
                    ),
                ),
            ]),
            Self::ObjectLiteral(properties) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("object")),
                (
                    "properties",
                    CanonicalValue::Array(
                        properties
                            .iter()
                            .map(ObjectProperty::canonical_value)
                            .collect(),
                    ),
                ),
            ]),
            Self::ArrowFunction {
                params,
                body,
                is_async,
                ..
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("arrow_function")),
                (
                    "params",
                    CanonicalValue::Array(
                        params.iter().map(FunctionParam::canonical_value).collect(),
                    ),
                ),
                ("body", body.canonical_value()),
                ("is_async", CanonicalValue::Bool(*is_async)),
            ]),
            Self::New {
                callee, arguments, ..
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("new")),
                ("callee", callee.canonical_value()),
                (
                    "arguments",
                    CanonicalValue::Array(
                        arguments.iter().map(Expression::canonical_value).collect(),
                    ),
                ),
            ]),
            Self::TemplateLiteral {
                quasis,
                expressions,
            } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("template_literal")),
                (
                    "quasis",
                    CanonicalValue::Array(
                        quasis
                            .iter()
                            .map(|q| CanonicalValue::str(q.clone()))
                            .collect(),
                    ),
                ),
                (
                    "expressions",
                    CanonicalValue::Array(
                        expressions
                            .iter()
                            .map(Expression::canonical_value)
                            .collect(),
                    ),
                ),
            ]),
            Self::Function {
                name,
                params,
                body,
                is_async,
                is_generator,
                source_text: _,
                strict: _,
            } => {
                let mut entries = vec![
                    ("kind", CanonicalValue::str("function_expression")),
                    (
                        "params",
                        CanonicalValue::Array(
                            params.iter().map(FunctionParam::canonical_value).collect(),
                        ),
                    ),
                    ("body", body.canonical_value()),
                    ("is_async", CanonicalValue::Bool(*is_async)),
                    ("is_generator", CanonicalValue::Bool(*is_generator)),
                ];
                if let Some(n) = name {
                    entries.push(("name", CanonicalValue::str(n.clone())));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::Raw(value) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("raw")),
                ("value", CanonicalValue::str(value.clone())),
            ]),
            Self::SpreadElement(inner) => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("spread")),
                ("argument", inner.canonical_value()),
            ]),
            Self::RegExpLiteral { pattern, flags } => CanonicalValue::map_from_entries([
                ("kind", CanonicalValue::str("regexp")),
                ("pattern", CanonicalValue::str(pattern.clone())),
                ("flags", CanonicalValue::str(flags.clone())),
            ]),
            Self::ClassExpression {
                name,
                super_class,
                body,
                source_text: _,
            } => {
                let mut entries = vec![
                    ("kind", CanonicalValue::str("class_expression")),
                    (
                        "super_class",
                        super_class
                            .as_ref()
                            .map(|super_class| super_class.canonical_value())
                            .unwrap_or(CanonicalValue::Null),
                    ),
                    (
                        "body",
                        CanonicalValue::Array(
                            body.iter().map(MethodDefinition::canonical_value).collect(),
                        ),
                    ),
                ];
                if let Some(n) = name {
                    entries.push(("name", CanonicalValue::str(n.clone())));
                }
                CanonicalValue::map_from_entries(entries)
            }
            Self::Super => {
                CanonicalValue::map_from_entries([("kind", CanonicalValue::str("super"))])
            }
        }
    }
}

impl std::fmt::Display for Expression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Identifier(value) => write!(f, "{value}"),
            Self::StringLiteral(value) => {
                if let Some(value) = value.as_str() {
                    write!(f, "\"{value}\"")
                } else {
                    f.write_str("\"")?;
                    for unit in value.encode_utf16() {
                        write!(f, "\\u{unit:04X}")?;
                    }
                    f.write_str("\"")
                }
            }
            Self::NumericLiteral(value) => write!(f, "{value}"),
            Self::BigIntLiteral(value) => write!(f, "{value}n"),
            Self::FloatLiteral(bits) => {
                let value = f64::from_bits(*bits);
                if value.is_nan() {
                    write!(f, "NaN")
                } else if value.is_infinite() {
                    if value.is_sign_positive() {
                        write!(f, "Infinity")
                    } else {
                        write!(f, "-Infinity")
                    }
                } else {
                    write!(f, "{value}")
                }
            }
            Self::BooleanLiteral(value) => write!(f, "{value}"),
            Self::NullLiteral => write!(f, "null"),
            Self::UndefinedLiteral => write!(f, "undefined"),
            Self::This | Self::SloppyThis => write!(f, "this"),
            Self::NewTarget => write!(f, "new.target"),
            Self::ImportMeta => write!(f, "import.meta"),
            Self::Raw(value) => write!(f, "{value}"),
            Self::RegExpLiteral { pattern, flags } => write!(f, "/{pattern}/{flags}"),
            Self::Super => write!(f, "super"),
            _ => write!(f, "{self:?}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::deterministic_serde;
    use crate::hash_tiers::ContentHash;
    use crate::ir_contract::Ir0Module;

    // -----------------------------------------------------------------------
    // ParseGoal
    // -----------------------------------------------------------------------

    #[test]
    fn parse_goal_as_str_returns_stable_labels() {
        assert_eq!(ParseGoal::Script.as_str(), "script");
        assert_eq!(ParseGoal::Module.as_str(), "module");
    }

    #[test]
    fn parse_goal_equality_is_reflexive() {
        assert_eq!(ParseGoal::Script, ParseGoal::Script);
        assert_eq!(ParseGoal::Module, ParseGoal::Module);
        assert_ne!(ParseGoal::Script, ParseGoal::Module);
    }

    #[test]
    fn parse_goal_round_trips_through_serde() {
        for goal in [ParseGoal::Script, ParseGoal::Module] {
            // SAFETY: to_string cannot fail on derived Serialize enum
            let json = serde_json::to_string(&goal).expect("serialize derived Serialize");
            // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
            let decoded: ParseGoal =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(decoded, goal);
        }
    }

    #[test]
    fn expression_display_renders_primitive_literals_and_identifiers() {
        assert_eq!(
            Expression::Identifier("answer".to_string()).to_string(),
            "answer"
        );
        assert_eq!(
            Expression::StringLiteral("hello".into()).to_string(),
            "\"hello\""
        );
        assert_eq!(
            Expression::StringLiteral(JsString::from_code_units(&[0x0061, 0xD800, 0x0062]))
                .to_string(),
            r#""\u0061\uD800\u0062""#
        );
        assert_ne!(
            Expression::StringLiteral(JsString::from_code_units(&[0xD800])).to_string(),
            Expression::StringLiteral(JsString::from_code_units(&[0xD801])).to_string()
        );
        assert_eq!(Expression::NumericLiteral(42).to_string(), "42");
        assert_eq!(Expression::BooleanLiteral(true).to_string(), "true");
        assert_eq!(Expression::NullLiteral.to_string(), "null");
        assert_eq!(Expression::UndefinedLiteral.to_string(), "undefined");
        assert_eq!(Expression::This.to_string(), "this");
        assert_eq!(Expression::Raw("x + y".to_string()).to_string(), "x + y");
    }

    #[test]
    fn binding_pattern_display_supports_expression_defaults() {
        let pattern = BindingPattern::AssignmentPattern {
            left: Box::new(BindingPattern::Identifier("value".to_string())),
            right: Expression::Identifier("fallback".to_string()),
        };
        assert_eq!(pattern.to_string(), "value = fallback");
    }

    // -----------------------------------------------------------------------
    // SourceSpan
    // -----------------------------------------------------------------------

    #[test]
    fn source_span_new_stores_all_fields() {
        let span = SourceSpan::new(10, 50, 2, 3, 5, 20);
        assert_eq!(span.start_offset, 10);
        assert_eq!(span.end_offset, 50);
        assert_eq!(span.start_line, 2);
        assert_eq!(span.start_column, 3);
        assert_eq!(span.end_line, 5);
        assert_eq!(span.end_column, 20);
    }

    #[test]
    fn source_span_canonical_value_contains_all_keys() {
        let span = SourceSpan::new(0, 100, 1, 1, 10, 5);
        let cv = span.canonical_value();
        match &cv {
            CanonicalValue::Map(map) => {
                assert!(map.contains_key("start_offset"));
                assert!(map.contains_key("end_offset"));
                assert!(map.contains_key("start_line"));
                assert!(map.contains_key("start_column"));
                assert!(map.contains_key("end_line"));
                assert!(map.contains_key("end_column"));
                assert_eq!(map.len(), 6);
            }
            // SAFETY: Test validates canonical value returns expected Map format for SourceSpan
            _ => panic!("canonical_value must be a Map"),
        }
    }

    #[test]
    fn source_span_canonical_value_is_deterministic() {
        let span = SourceSpan::new(5, 42, 1, 6, 1, 43);
        let cv1 = span.canonical_value();
        let cv2 = span.canonical_value();
        assert_eq!(cv1, cv2);
    }

    #[test]
    fn source_span_equality_compares_all_fields() {
        let a = SourceSpan::new(0, 10, 1, 1, 1, 11);
        let b = SourceSpan::new(0, 10, 1, 1, 1, 11);
        let c = SourceSpan::new(0, 10, 1, 1, 1, 12);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn source_span_round_trips_through_serde() {
        let span = SourceSpan::new(7, 99, 3, 8, 10, 1);
        // SAFETY: to_string cannot fail on derived Serialize struct
        let json = serde_json::to_string(&span).expect("serialize derived Serialize");
        // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
        let decoded: SourceSpan =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(decoded, span);
    }

    // -----------------------------------------------------------------------
    // SyntaxTree
    // -----------------------------------------------------------------------

    fn make_span() -> SourceSpan {
        SourceSpan::new(0, 10, 1, 1, 1, 11)
    }

    fn make_expr_stmt(expr: Expression) -> Statement {
        Statement::Expression(ExpressionStatement {
            expression: expr,
            span: make_span(),
        })
    }

    fn make_var_stmt(name: &str, initializer: Option<Expression>) -> Statement {
        Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Var,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::Identifier(name.to_string()),
                initializer,
                span: make_span(),
            }],
            span: make_span(),
        })
    }

    #[test]
    fn syntax_tree_empty_body_is_valid() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![],
            span: make_span(),
        };
        assert_eq!(tree.body.len(), 0);
        assert_eq!(tree.goal, ParseGoal::Script);
        assert_owned_encoding(tree);
    }

    fn assert_owned_encoding(tree: SyntaxTree) {
        let expected = deterministic_serde::encode_value(&tree.canonical_value());
        assert_eq!(tree.canonical_bytes(), expected);
        assert_eq!(
            tree.canonical_hash(),
            format!("sha256:{}", ContentHash::compute(&expected).to_hex())
        );
        let mut module = Ir0Module::from_syntax_tree(tree, "µ/源.js");
        for strict in [None, Some(false), Some(true)] {
            module.script_strict = strict;
            let bytes = deterministic_serde::encode_value(&module.canonical_value());
            assert_eq!(module.canonical_bytes(), bytes);
            assert_eq!(module.content_hash(), ContentHash::compute(&bytes));
        }
    }

    #[test]
    fn syntax_tree_and_ir0_match_owned_encoding_of_real_programs() {
        use crate::parser::{CanonicalEs2020Parser, Es2020Parser};

        for (goal, source) in [
            (
                ParseGoal::Script,
                r#"const score = ({ x = 1, tags: [head, ...rest] = [] }) =>
                ({ x, head, n: rest.length });
                let values = [1,, ...[2,3]];
                for (const [k,v] of values.entries()) { if (v) score({x:v}); }"#,
            ),
            (
                ParseGoal::Script,
                r#"class A { constructor(x) { this.x = x; } get y() { return this.x; } }
                const B = class extends A { static make(x) { return new B(x); } };
                const m = function named(v) { return v?.y ?? -0; };
                m(B.make(1.25));"#,
            ),
            (
                ParseGoal::Script,
                r#"outer: for(let i=0; i<10; i++) {
                try { switch (i) { case 2: continue outer; default: throw i; } }
                catch (err) { if (err > 3) break outer; } finally { i += 1; }
            }"#,
            ),
            (
                ParseGoal::Module,
                r#"import main, { value as key } from "./a.js";
                import * as other from "./b.js";
                export { key }; export default (x) => { return main(x, other); };"#,
            ),
        ] {
            let tree = CanonicalEs2020Parser
                .parse(source, goal)
                .unwrap_or_else(|error| panic!("could not parse {source}: {error:?}"));
            assert_owned_encoding(tree);
        }
    }

    #[test]
    fn syntax_tree_and_ir0_preserve_non_scalar_module_names_and_attributes() {
        let source = JsString::from_code_units(&[0x41, 0xd800, 0x58, 0xdc00]);
        let attributes = ImportAttributes::new(BTreeMap::from([
            ("type".into(), "json".into()),
            ("flavor".into(), "café".into()),
        ]))
        .unwrap();
        let span = SourceSpan::new(1, 23, 3, 5, 7, 11);
        let body = vec![
            Statement::Import(ImportDeclaration {
                clause: ImportClause::DefaultAndNamespace {
                    default: "a".into(),
                    namespace: "ns".into(),
                },
                binding: Some("a".into()),
                source: source.clone(),
                import_attributes: attributes.clone(),
                span,
            }),
            Statement::Export(ExportDeclaration {
                kind: ExportKind::NamedClause(NamedExportClause::new_with_import_attributes(
                    "{ a }",
                    source.clone(),
                    attributes,
                )),
                span,
            }),
            make_expr_stmt(Expression::StringLiteral(source)),
            make_expr_stmt(Expression::FloatLiteral(0xfff8_0000_0000_0012)),
            make_expr_stmt(Expression::BigIntLiteral("12345678901234567890".into())),
        ];
        assert_owned_encoding(SyntaxTree {
            goal: ParseGoal::Module,
            body,
            span,
        });
    }

    #[test]
    fn syntax_tree_writer_handles_deep_left_chains_without_native_recursion() {
        let mut expr = Expression::Identifier("item".to_owned());
        for _ in 0..8192 {
            expr = Expression::Binary {
                left: Box::new(expr),
                operator: BinaryOperator::Add,
                right: Box::new(Expression::NumericLiteral(1)),
            };
        }
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(expr)],
            span: make_span(),
        };
        let owned = tree.canonical_value();
        let expected = deterministic_serde::encode_value(&owned);
        deterministic_serde::drop_canonical_value_iteratively(owned);
        let actual = tree.canonical_bytes();
        let digest = tree.canonical_hash();
        drop(tree);
        assert_eq!(actual, expected);
        assert_eq!(
            digest,
            format!("sha256:{}", ContentHash::compute(&expected).to_hex())
        );
    }

    #[test]
    fn syntax_tree_canonical_bytes_are_deterministic() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![make_expr_stmt(Expression::NumericLiteral(42))],
            span: make_span(),
        };
        let bytes1 = tree.canonical_bytes();
        let bytes2 = tree.canonical_bytes();
        assert_eq!(bytes1, bytes2);
        assert!(!bytes1.is_empty());
    }

    #[test]
    fn schema_v2_lone_surrogate_tree_pins_canonical_hash_bd_vltnh() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(Expression::StringLiteral(
                JsString::from_code_units(&[0xD800]),
            ))],
            span: make_span(),
        };

        assert_eq!(
            tree.canonical_hash(),
            "sha256:2d2912b4ee4142810f692d25a6f154e758dccf2aeb9926f5abebab7f5d63773a"
        );
    }

    #[test]
    fn syntax_tree_canonical_hash_has_sha256_prefix() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![],
            span: make_span(),
        };
        let hash = tree.canonical_hash();
        assert!(
            hash.starts_with(SyntaxTree::canonical_hash_prefix()),
            "hash must start with sha256: prefix"
        );
        assert_eq!(hash.len(), 7 + 64, "sha256 hex digest is 64 chars");
    }

    #[test]
    fn canonical_ast_contract_constants_are_stable() {
        assert_eq!(
            CANONICAL_AST_CONTRACT_VERSION,
            "franken-engine.parser-ast.contract.v1"
        );
        assert_eq!(
            CANONICAL_AST_SCHEMA_VERSION,
            "franken-engine.parser-ast.schema.v9"
        );
        assert_eq!(CANONICAL_AST_HASH_ALGORITHM, "sha256");
        assert_eq!(CANONICAL_AST_HASH_PREFIX, "sha256:");
    }

    #[test]
    fn syntax_tree_contract_metadata_accessors_match_constants() {
        assert_eq!(
            SyntaxTree::canonical_contract_version(),
            CANONICAL_AST_CONTRACT_VERSION
        );
        assert_eq!(
            SyntaxTree::canonical_schema_version(),
            CANONICAL_AST_SCHEMA_VERSION
        );
        assert_eq!(
            SyntaxTree::canonical_hash_algorithm(),
            CANONICAL_AST_HASH_ALGORITHM
        );
        assert_eq!(
            SyntaxTree::canonical_hash_prefix(),
            CANONICAL_AST_HASH_PREFIX
        );
    }

    #[test]
    fn syntax_tree_different_goals_produce_different_hashes() {
        let span = make_span();
        let script = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![],
            span: span.clone(),
        };
        let module = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![],
            span,
        };
        assert_ne!(script.canonical_hash(), module.canonical_hash());
    }

    #[test]
    fn syntax_tree_canonical_value_contains_goal_body_span() {
        let tree = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(Expression::Identifier("x".to_string()))],
            span: make_span(),
        };
        let cv = tree.canonical_value();
        match &cv {
            CanonicalValue::Map(map) => {
                assert!(map.contains_key("goal"));
                assert!(map.contains_key("body"));
                assert!(map.contains_key("span"));
            }
            // SAFETY: Test validates canonical value returns expected Map format for SyntaxTree
            _ => panic!("canonical_value must be a Map"),
        }
    }

    #[test]
    fn syntax_tree_round_trips_through_serde() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::Import(ImportDeclaration {
                    import_attributes: Default::default(),
                    clause: ImportClause::Default {
                        local: "x".to_string(),
                    },
                    binding: Some("x".to_string()),
                    source: "mod".into(),
                    span: make_span(),
                }),
                make_expr_stmt(Expression::NumericLiteral(1)),
            ],
            span: make_span(),
        };
        // SAFETY: to_string cannot fail on derived Serialize struct
        let json = serde_json::to_string(&tree).expect("serialize derived Serialize");
        // SAFETY: from_str cannot fail on valid JSON from to_string roundtrip
        let decoded: SyntaxTree =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(decoded, tree);
    }

    // -----------------------------------------------------------------------
    // Statement
    // -----------------------------------------------------------------------

    #[test]
    fn statement_span_returns_correct_span_for_each_variant() {
        let span = SourceSpan::new(5, 15, 2, 6, 2, 16);

        let import = Statement::Import(ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::SideEffect,
            binding: None,
            source: "x".into(),
            span: span.clone(),
        });
        assert_eq!(import.span(), &span);

        let export = Statement::Export(ExportDeclaration {
            kind: ExportKind::NamedClause("foo".into()),
            span: span.clone(),
        });
        assert_eq!(export.span(), &span);

        let expr = Statement::Expression(ExpressionStatement {
            expression: Expression::NumericLiteral(0),
            span: span.clone(),
        });
        assert_eq!(expr.span(), &span);

        let var_decl = Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Var,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::Identifier("value".to_string()),
                initializer: Some(Expression::NumericLiteral(1)),
                span: span.clone(),
            }],
            span: span.clone(),
        });
        assert_eq!(var_decl.span(), &span);
    }

    #[test]
    fn statement_canonical_value_import_has_kind_import() {
        let stmt = Statement::Import(ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::Default {
                local: "dep".to_string(),
            },
            binding: Some("dep".to_string()),
            source: "pkg".into(),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("import".to_string()))
                );
                assert!(map.contains_key("payload"));
                assert!(map.contains_key("span"));
            }
            // SAFETY: Test validates import statement canonical value returns expected Map format
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn variable_declaration_kind_as_str_is_stable() {
        assert_eq!(VariableDeclarationKind::Var.as_str(), "var");
        assert_eq!(VariableDeclarationKind::Let.as_str(), "let");
        assert_eq!(VariableDeclarationKind::Const.as_str(), "const");
        assert_eq!(VariableDeclarationKind::Using.as_str(), "using");
        assert_eq!(VariableDeclarationKind::AwaitUsing.as_str(), "await using");
    }

    #[test]
    fn statement_canonical_value_export_has_kind_export() {
        let stmt = Statement::Export(ExportDeclaration {
            kind: ExportKind::Default(Expression::Identifier("x".to_string())),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("export".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_canonical_value_expression_has_kind_expression() {
        let stmt = make_expr_stmt(Expression::Raw("a + b".to_string()));
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("expression".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_canonical_value_variable_has_kind_variable_declaration() {
        let stmt = make_var_stmt("counter", Some(Expression::NumericLiteral(0)));
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("variable_declaration".to_string()))
                );
                assert!(map.contains_key("payload"));
                assert!(map.contains_key("span"));
            }
            _ => panic!("expected map"),
        }
    }

    // -----------------------------------------------------------------------
    // ImportDeclaration
    // -----------------------------------------------------------------------

    #[test]
    fn import_declaration_with_binding_canonical_value() {
        let import = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::Default {
                local: "foo".to_string(),
            },
            binding: Some("foo".to_string()),
            source: "bar".into(),
            span: make_span(),
        };
        match import.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("binding"),
                    Some(&CanonicalValue::String("foo".to_string()))
                );
                assert_eq!(
                    map.get("source"),
                    Some(&CanonicalValue::String("bar".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn import_declaration_without_binding_canonical_value_has_null() {
        let import = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::SideEffect,
            binding: None,
            source: "side-effect".into(),
            span: make_span(),
        };
        match import.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("binding"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    // -----------------------------------------------------------------------
    // ExportKind / ExportDeclaration
    // -----------------------------------------------------------------------

    #[test]
    fn export_kind_default_canonical_value() {
        let kind = ExportKind::Default(Expression::Identifier("main".to_string()));
        match kind.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("default".to_string()))
                );
                assert!(map.contains_key("value"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn export_kind_named_clause_canonical_value() {
        let kind = ExportKind::NamedClause("{ a, b }".into());
        match kind.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("named".to_string()))
                );
                assert_eq!(
                    map.get("value"),
                    Some(&CanonicalValue::String("{ a, b }".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn named_export_clause_preserves_historical_wire_strings_bd_lfq44() {
        let local = NamedExportClause::new("{ value }", None);
        assert_eq!(
            serde_json::to_string(&local).expect("serialize local export clause"),
            r#""{ value }""#
        );

        let reexport = NamedExportClause::new("{ value }", Some("dep".into()));
        let historical = r#""{ value } from \"dep\"""#;
        assert_eq!(
            serde_json::to_string(&reexport).expect("serialize ordinary re-export clause"),
            historical
        );
        assert_eq!(
            serde_json::from_str::<NamedExportClause>(historical)
                .expect("read historical re-export clause"),
            reexport
        );

        let repeated_from = r#""{ from } from \"dep\"""#;
        let decoded: NamedExportClause = serde_json::from_str(repeated_from)
            .expect("the final from delimiter identifies the source");
        assert_eq!(decoded.canonical_head(), "{ from }");
        assert_eq!(decoded.source().and_then(JsString::as_str), Some("dep"));

        let source_contains_delimiter = r#""{ from } from \"a from b\"""#;
        let decoded: NamedExportClause = serde_json::from_str(source_contains_delimiter)
            .expect("a from delimiter inside the quoted source is not structural");
        assert_eq!(decoded.canonical_head(), "{ from }");
        assert_eq!(
            decoded.source().and_then(JsString::as_str),
            Some("a from b")
        );
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            source_contains_delimiter
        );

        let single_quoted = r#""{ value } from 'dep'""#;
        let decoded: NamedExportClause = serde_json::from_str(single_quoted)
            .expect("historical scalar payload with single quotes remains readable");
        assert_eq!(
            serde_json::to_string(&decoded).unwrap(),
            single_quoted,
            "historical scalar wire bytes must survive a read/write cycle"
        );
    }

    #[test]
    fn named_export_clause_exact_wire_is_tagged_and_injective_bd_lfq44() {
        let d800 = NamedExportClause::new("{ value }", Some(JsString::from_code_units(&[0xD800])));
        let dc00 = NamedExportClause::new("{ value }", Some(JsString::from_code_units(&[0xDC00])));
        let json = serde_json::to_string(&d800).expect("serialize exact re-export clause");
        assert_eq!(
            json,
            r#"{"$module_source":{"canonical_head":"{ value }","source":{"$wtf16":[55296]}}}"#
        );
        assert_eq!(
            serde_json::from_str::<NamedExportClause>(&json)
                .expect("round-trip exact re-export clause"),
            d800
        );

        let historical_scalar = r#""{ value } from \"\\uD800\"""#;
        assert_eq!(
            serde_json::to_string(
                &serde_json::from_str::<NamedExportClause>(historical_scalar)
                    .expect("read an exact source from the historical scalar envelope"),
            )
            .expect("canonicalize the exact historical source"),
            json,
            "exact sources have one canonical tagged wire form"
        );
        assert_ne!(d800, dc00);
        assert_ne!(d800.canonical_value(), dc00.canonical_value());

        let noncanonical = r#"{"$module_source":{"canonical_head":"{ value }","source":"dep"}}"#;
        assert!(
            serde_json::from_str::<NamedExportClause>(noncanonical).is_err(),
            "well-formed sources have exactly one historical string encoding"
        );
        for noncanonical in [
            r#"{"$module_source":{"canonical_head":"{ value }","source":{"$wtf16":[55296]},"extra":true}}"#,
            r#"{"$module_source":{"canonical_head":"{ value }","source":{"$wtf16":[55296]}},"extra":true}"#,
        ] {
            assert!(
                serde_json::from_str::<NamedExportClause>(noncanonical).is_err(),
                "the exact module-source envelope has a closed field set"
            );
        }
    }

    #[test]
    fn import_source_serde_preserves_utf8_and_distinguishes_exact_units_bd_lfq44() {
        let ordinary = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::SideEffect,
            binding: None,
            source: "pkg".into(),
            span: make_span(),
        };
        let ordinary_json =
            serde_json::to_value(&ordinary).expect("serialize ordinary import declaration");
        assert_eq!(
            ordinary_json.get("source"),
            Some(&serde_json::Value::String("pkg".to_string()))
        );
        let CanonicalValue::Map(ordinary_canonical) = ordinary.canonical_value() else {
            panic!("import declaration canonical form must be a map");
        };
        assert_eq!(
            ordinary_canonical.get("source"),
            Some(&CanonicalValue::str("pkg"))
        );

        let mut d800 = ordinary.clone();
        d800.source = JsString::from_code_units(&[0xD800]);
        let mut dc00 = ordinary;
        dc00.source = JsString::from_code_units(&[0xDC00]);
        assert_eq!(
            serde_json::to_value(&d800)
                .expect("serialize exact import declaration")
                .get("source")
                .cloned(),
            Some(serde_json::json!({"$wtf16": [55296]}))
        );
        assert_ne!(d800, dc00);
        assert_ne!(d800.canonical_value(), dc00.canonical_value());
    }

    // -----------------------------------------------------------------------
    // Expression
    // -----------------------------------------------------------------------

    #[test]
    fn expression_identifier_canonical_value() {
        let expr = Expression::Identifier("myVar".to_string());
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("identifier".to_string()))
                );
                assert_eq!(
                    map.get("value"),
                    Some(&CanonicalValue::String("myVar".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_string_literal_canonical_value() {
        let expr = Expression::StringLiteral("hello".into());
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("string".to_string()))
                );
                assert_eq!(
                    map.get("value"),
                    Some(&CanonicalValue::String("hello".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_string_literal_well_formed_bytes_remain_stable() {
        let expr = Expression::StringLiteral("hello".into());
        let mut historical = BTreeMap::new();
        historical.insert(
            "kind".to_string(),
            CanonicalValue::String("string".to_string()),
        );
        historical.insert(
            "value".to_string(),
            CanonicalValue::String("hello".to_string()),
        );

        assert_eq!(
            deterministic_serde::encode_value(&expr.canonical_value()),
            deterministic_serde::encode_value(&CanonicalValue::Map(historical))
        );
        assert_eq!(
            serde_json::to_vec(&expr).expect("serialize ordinary string literal"),
            br#"{"StringLiteral":"hello"}"#
        );
    }

    #[test]
    fn expression_string_literal_lone_surrogates_stay_distinct() {
        let high_d800 = Expression::StringLiteral(JsString::from_code_units(&[0xD800]));
        let high_d801 = Expression::StringLiteral(JsString::from_code_units(&[0xD801]));

        let canonical_d800 = high_d800.canonical_value();
        let canonical_d801 = high_d801.canonical_value();
        assert_ne!(
            deterministic_serde::encode_value(&canonical_d800),
            deterministic_serde::encode_value(&canonical_d801)
        );

        let serde_d800 = serde_json::to_vec(&high_d800).expect("serialize D800 literal");
        let serde_d801 = serde_json::to_vec(&high_d801).expect("serialize D801 literal");
        assert_eq!(serde_d800, br#"{"StringLiteral":{"$wtf16":[55296]}}"#);
        assert_ne!(serde_d800, serde_d801);
        assert_eq!(
            serde_json::from_slice::<Expression>(&serde_d800).expect("deserialize D800 literal"),
            high_d800
        );
        assert_eq!(
            serde_json::from_slice::<Expression>(&serde_d801).expect("deserialize D801 literal"),
            high_d801
        );
    }

    #[test]
    fn expression_string_literal_valid_surrogate_pair_normalizes_to_text() {
        let literal = Expression::StringLiteral(JsString::from_code_units(&[0xD83D, 0xDE00]));
        assert_eq!(
            serde_json::to_string(&literal).expect("serialize paired surrogate literal"),
            r#"{"StringLiteral":"😀"}"#
        );
    }

    #[test]
    fn expression_numeric_literal_canonical_value() {
        let expr = Expression::NumericLiteral(42);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("numeric".to_string()))
                );
                assert_eq!(map.get("value"), Some(&CanonicalValue::I64(42)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_numeric_literal_handles_negative() {
        let expr = Expression::NumericLiteral(-100);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("value"), Some(&CanonicalValue::I64(-100)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_numeric_literal_handles_zero() {
        let expr = Expression::NumericLiteral(0);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("value"), Some(&CanonicalValue::I64(0)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_boolean_literal_canonical_value() {
        let expr = Expression::BooleanLiteral(true);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("boolean".to_string()))
                );
                assert_eq!(map.get("value"), Some(&CanonicalValue::Bool(true)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_null_literal_canonical_value() {
        let expr = Expression::NullLiteral;
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("null".to_string()))
                );
                assert_eq!(map.get("value"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_undefined_literal_canonical_value() {
        let expr = Expression::UndefinedLiteral;
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("undefined".to_string()))
                );
                assert_eq!(map.get("value"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_await_wraps_nested_expression() {
        let inner = Expression::Identifier("work".to_string());
        let expr = Expression::Await(Box::new(inner.clone()));
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("await".to_string()))
                );
                assert_eq!(map.get("value"), Some(&inner.canonical_value()));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_await_can_nest_deeply() {
        let inner = Expression::NumericLiteral(1);
        let mid = Expression::Await(Box::new(inner));
        let outer = Expression::Await(Box::new(mid));
        match outer.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("await".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_raw_canonical_value() {
        let expr = Expression::Raw("x + y * z".to_string());
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("raw".to_string()))
                );
                assert_eq!(
                    map.get("value"),
                    Some(&CanonicalValue::String("x + y * z".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_variants_round_trip_through_serde() {
        let expressions = vec![
            Expression::Identifier("x".to_string()),
            Expression::StringLiteral("hello".into()),
            Expression::NumericLiteral(42),
            Expression::BooleanLiteral(true),
            Expression::NullLiteral,
            Expression::UndefinedLiteral,
            Expression::Await(Box::new(Expression::Identifier("work".to_string()))),
            Expression::Raw("a + b".to_string()),
        ];
        for expr in expressions {
            let json = serde_json::to_string(&expr).expect("serialize derived Serialize");
            let decoded: Expression =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(decoded, expr);
        }
    }

    #[test]
    fn expression_equality_distinguishes_variants() {
        let id = Expression::Identifier("x".to_string());
        let string = Expression::StringLiteral("x".into());
        let raw = Expression::Raw("x".to_string());
        assert_ne!(id, string);
        assert_ne!(id, raw);
        assert_ne!(string, raw);
    }

    // -----------------------------------------------------------------------
    // Full AST determinism
    // -----------------------------------------------------------------------

    #[test]
    fn full_ast_canonical_bytes_are_stable_across_constructions() {
        let build_tree = || SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::Import(ImportDeclaration {
                    import_attributes: Default::default(),
                    clause: ImportClause::Default {
                        local: "dep".to_string(),
                    },
                    binding: Some("dep".to_string()),
                    source: "pkg".into(),
                    span: SourceSpan::new(0, 18, 1, 1, 1, 19),
                }),
                Statement::Export(ExportDeclaration {
                    kind: ExportKind::Default(Expression::Identifier("dep".to_string())),
                    span: SourceSpan::new(19, 37, 2, 1, 2, 19),
                }),
            ],
            span: SourceSpan::new(0, 37, 1, 1, 2, 19),
        };

        let tree1 = build_tree();
        let tree2 = build_tree();
        assert_eq!(tree1.canonical_bytes(), tree2.canonical_bytes());
        assert_eq!(tree1.canonical_hash(), tree2.canonical_hash());
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 2: Display, edge cases, hash uniqueness
    // -----------------------------------------------------------------------

    #[test]
    fn parse_goal_clone_eq() {
        let a = ParseGoal::Script;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn expression_boolean_false_canonical_value() {
        let expr = Expression::BooleanLiteral(false);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("value"), Some(&CanonicalValue::Bool(false)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn syntax_tree_different_bodies_produce_different_hashes() {
        let span = make_span();
        let t1 = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(Expression::NumericLiteral(1))],
            span: span.clone(),
        };
        let t2 = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(Expression::NumericLiteral(2))],
            span,
        };
        assert_ne!(t1.canonical_hash(), t2.canonical_hash());
    }

    #[test]
    fn syntax_tree_empty_vs_nonempty_body_different_hashes() {
        let span = make_span();
        let empty = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![],
            span: span.clone(),
        };
        let nonempty = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![make_expr_stmt(Expression::NullLiteral)],
            span,
        };
        assert_ne!(empty.canonical_hash(), nonempty.canonical_hash());
    }

    #[test]
    fn import_without_binding_serde_roundtrip() {
        let stmt = Statement::Import(ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::SideEffect,
            binding: None,
            source: "side-effect-module".into(),
            span: make_span(),
        });
        let json = serde_json::to_string(&stmt).expect("serialize derived Serialize");
        let restored: Statement =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(stmt, restored);
    }

    #[test]
    fn export_kind_named_vs_default_different_canonical_value() {
        let default = ExportKind::Default(Expression::Identifier("x".to_string()));
        let named = ExportKind::NamedClause("x".into());
        assert_ne!(default.canonical_value(), named.canonical_value());
    }

    #[test]
    fn expression_numeric_i64_max() {
        let expr = Expression::NumericLiteral(i64::MAX);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("value"), Some(&CanonicalValue::I64(i64::MAX)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_numeric_i64_min() {
        let expr = Expression::NumericLiteral(i64::MIN);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("value"), Some(&CanonicalValue::I64(i64::MIN)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn source_span_zero_length_is_valid() {
        let span = SourceSpan::new(5, 5, 1, 6, 1, 6);
        assert_eq!(span.start_offset, span.end_offset);
        let cv = span.canonical_value();
        match &cv {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("start_offset"), map.get("end_offset"),);
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_await_serde_roundtrip_deep() {
        let expr = Expression::Await(Box::new(Expression::Await(Box::new(
            Expression::StringLiteral("deep".into()),
        ))));
        let json = serde_json::to_string(&expr).expect("serialize derived Serialize");
        let restored: Expression =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(expr, restored);
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 3: clone equality, JSON fields, roundtrip, boundary
    // -----------------------------------------------------------------------

    #[test]
    fn source_span_clone_equality() {
        let original = SourceSpan::new(10, 200, 3, 5, 12, 80);
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn import_declaration_clone_equality() {
        let original = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::Default {
                local: "myDep".to_string(),
            },
            binding: Some("myDep".to_string()),
            source: "some-package".into(),
            span: make_span(),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn export_declaration_clone_equality() {
        let original = ExportDeclaration {
            kind: ExportKind::Default(Expression::NumericLiteral(99)),
            span: make_span(),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn expression_statement_clone_equality() {
        let original = ExpressionStatement {
            expression: Expression::Await(Box::new(Expression::Identifier("f".to_string()))),
            span: make_span(),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
    }

    #[test]
    fn syntax_tree_clone_equality() {
        let original = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![
                Statement::Import(ImportDeclaration {
                    import_attributes: Default::default(),
                    clause: ImportClause::SideEffect,
                    binding: None,
                    source: "effects".into(),
                    span: make_span(),
                }),
                make_expr_stmt(Expression::BooleanLiteral(true)),
            ],
            span: make_span(),
        };
        let cloned = original.clone();
        assert_eq!(original, cloned);
        assert_eq!(original.canonical_hash(), cloned.canonical_hash());
    }

    #[test]
    fn source_span_json_field_presence() {
        let span = SourceSpan::new(1, 2, 3, 4, 5, 6);
        let json = serde_json::to_string(&span).expect("serialize derived Serialize");
        assert!(json.contains("\"start_offset\""));
        assert!(json.contains("\"end_offset\""));
        assert!(json.contains("\"start_line\""));
        assert!(json.contains("\"start_column\""));
        assert!(json.contains("\"end_line\""));
        assert!(json.contains("\"end_column\""));
    }

    #[test]
    fn import_declaration_json_field_presence() {
        let import = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::Default {
                local: "x".to_string(),
            },
            binding: Some("x".to_string()),
            source: "mod".into(),
            span: make_span(),
        };
        let json = serde_json::to_string(&import).expect("serialize derived Serialize");
        assert!(json.contains("\"binding\""));
        assert!(json.contains("\"source\""));
        assert!(json.contains("\"span\""));
    }

    #[test]
    fn export_declaration_json_field_presence() {
        let export = ExportDeclaration {
            kind: ExportKind::NamedClause("foo".into()),
            span: make_span(),
        };
        let json = serde_json::to_string(&export).expect("serialize derived Serialize");
        assert!(json.contains("\"kind\""));
        assert!(json.contains("\"span\""));
    }

    #[test]
    fn export_declaration_serde_roundtrip() {
        let export = ExportDeclaration {
            kind: ExportKind::Default(Expression::StringLiteral("value".into())),
            span: SourceSpan::new(0, 25, 1, 1, 1, 26),
        };
        let json = serde_json::to_string(&export).expect("serialize derived Serialize");
        let restored: ExportDeclaration =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(export, restored);
    }

    #[test]
    fn all_expression_canonical_kinds_are_unique() {
        let expressions = vec![
            Expression::Identifier("a".to_string()),
            Expression::StringLiteral("a".into()),
            Expression::NumericLiteral(0),
            Expression::BooleanLiteral(true),
            Expression::NullLiteral,
            Expression::UndefinedLiteral,
            Expression::Await(Box::new(Expression::NullLiteral)),
            Expression::Raw("a".to_string()),
        ];
        let mut kinds = std::collections::BTreeSet::new();
        for expr in &expressions {
            match expr.canonical_value() {
                CanonicalValue::Map(map) => {
                    if let Some(CanonicalValue::String(k)) = map.get("kind") {
                        assert!(kinds.insert(k.clone()), "duplicate canonical kind: {k}");
                    } else {
                        panic!("missing kind key");
                    }
                }
                _ => panic!("expected map"),
            }
        }
        assert_eq!(kinds.len(), 8);
    }

    #[test]
    fn source_span_max_offsets_boundary() {
        let span = SourceSpan::new(u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX);
        let json = serde_json::to_string(&span).expect("serialize derived Serialize");
        let restored: SourceSpan =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(span, restored);
    }

    // -----------------------------------------------------------------------
    // Enrichment batch 4: operators, complex expressions, control-flow stmts
    // -----------------------------------------------------------------------

    #[test]
    fn unary_operator_as_str_all_variants() {
        let cases = [
            (UnaryOperator::Negate, "-"),
            (UnaryOperator::BitwiseNot, "~"),
            (UnaryOperator::LogicalNot, "!"),
            (UnaryOperator::Typeof, "typeof"),
            (UnaryOperator::Void, "void"),
            (UnaryOperator::Delete, "delete"),
            (UnaryOperator::UnaryPlus, "+"),
            (UnaryOperator::Increment, "++"),
            (UnaryOperator::Decrement, "--"),
            (UnaryOperator::StrictDelete, "strict delete"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (op, expected) in &cases {
            assert_eq!(op.as_str(), *expected);
            assert!(seen.insert(op.as_str()), "duplicate: {expected}");
        }
        assert_eq!(seen.len(), 10);
    }

    #[test]
    fn unary_operator_serde_roundtrip_all() {
        let ops = [
            UnaryOperator::Negate,
            UnaryOperator::BitwiseNot,
            UnaryOperator::LogicalNot,
            UnaryOperator::Typeof,
            UnaryOperator::Void,
            UnaryOperator::Delete,
            UnaryOperator::UnaryPlus,
            UnaryOperator::Increment,
            UnaryOperator::Decrement,
            UnaryOperator::StrictDelete,
        ];
        for op in ops {
            let json = serde_json::to_string(&op).expect("serialize derived Serialize");
            let restored: UnaryOperator =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, op);
        }
    }

    #[test]
    fn assignment_operator_as_str_all_variants() {
        let cases = [
            (AssignmentOperator::Assign, "="),
            (AssignmentOperator::AddAssign, "+="),
            (AssignmentOperator::SubtractAssign, "-="),
            (AssignmentOperator::MultiplyAssign, "*="),
            (AssignmentOperator::DivideAssign, "/="),
            (AssignmentOperator::RemainderAssign, "%="),
            (AssignmentOperator::ExponentiateAssign, "**="),
            (AssignmentOperator::LeftShiftAssign, "<<="),
            (AssignmentOperator::RightShiftAssign, ">>="),
            (AssignmentOperator::UnsignedRightShiftAssign, ">>>="),
            (AssignmentOperator::BitwiseAndAssign, "&="),
            (AssignmentOperator::BitwiseOrAssign, "|="),
            (AssignmentOperator::BitwiseXorAssign, "^="),
            (AssignmentOperator::LogicalAndAssign, "&&="),
            (AssignmentOperator::LogicalOrAssign, "||="),
            (AssignmentOperator::NullishCoalescingAssign, "??="),
            (AssignmentOperator::IncrementAssign, "++"),
            (AssignmentOperator::DecrementAssign, "--"),
            (AssignmentOperator::PostIncrementAssign, "postfix ++"),
            (AssignmentOperator::PostDecrementAssign, "postfix --"),
        ];
        let mut seen = std::collections::BTreeSet::new();
        for (op, expected) in &cases {
            assert_eq!(op.as_str(), *expected);
            assert!(seen.insert(op.as_str()), "duplicate: {expected}");
        }
        assert_eq!(seen.len(), 20);
    }

    #[test]
    fn assignment_operator_serde_roundtrip_all() {
        let ops = [
            AssignmentOperator::Assign,
            AssignmentOperator::AddAssign,
            AssignmentOperator::SubtractAssign,
            AssignmentOperator::MultiplyAssign,
            AssignmentOperator::DivideAssign,
            AssignmentOperator::RemainderAssign,
            AssignmentOperator::ExponentiateAssign,
            AssignmentOperator::LeftShiftAssign,
            AssignmentOperator::RightShiftAssign,
            AssignmentOperator::UnsignedRightShiftAssign,
            AssignmentOperator::BitwiseAndAssign,
            AssignmentOperator::BitwiseOrAssign,
            AssignmentOperator::BitwiseXorAssign,
            AssignmentOperator::LogicalAndAssign,
            AssignmentOperator::LogicalOrAssign,
            AssignmentOperator::NullishCoalescingAssign,
            AssignmentOperator::IncrementAssign,
            AssignmentOperator::DecrementAssign,
            AssignmentOperator::PostIncrementAssign,
            AssignmentOperator::PostDecrementAssign,
        ];
        for op in ops {
            let json = serde_json::to_string(&op).expect("serialize derived Serialize");
            let restored: AssignmentOperator =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, op);
        }
    }

    #[test]
    fn binary_operator_as_str_all_unique() {
        let ops = [
            BinaryOperator::Add,
            BinaryOperator::Subtract,
            BinaryOperator::Multiply,
            BinaryOperator::Divide,
            BinaryOperator::Remainder,
            BinaryOperator::Exponentiate,
            BinaryOperator::Equal,
            BinaryOperator::NotEqual,
            BinaryOperator::StrictEqual,
            BinaryOperator::StrictNotEqual,
            BinaryOperator::LessThan,
            BinaryOperator::LessThanOrEqual,
            BinaryOperator::GreaterThan,
            BinaryOperator::GreaterThanOrEqual,
            BinaryOperator::LogicalAnd,
            BinaryOperator::LogicalOr,
            BinaryOperator::NullishCoalescing,
            BinaryOperator::BitwiseAnd,
            BinaryOperator::BitwiseOr,
            BinaryOperator::BitwiseXor,
            BinaryOperator::LeftShift,
            BinaryOperator::RightShift,
            BinaryOperator::UnsignedRightShift,
            BinaryOperator::Instanceof,
            BinaryOperator::In,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for op in &ops {
            assert!(seen.insert(op.as_str()), "duplicate: {}", op.as_str());
        }
        assert_eq!(seen.len(), 25);
    }

    #[test]
    fn binary_operator_precedence_ordering() {
        assert!(BinaryOperator::Exponentiate.precedence() > BinaryOperator::Multiply.precedence());
        assert!(BinaryOperator::Multiply.precedence() > BinaryOperator::Add.precedence());
        assert!(BinaryOperator::Add.precedence() > BinaryOperator::LeftShift.precedence());
        assert!(BinaryOperator::LeftShift.precedence() > BinaryOperator::LessThan.precedence());
        assert!(BinaryOperator::LessThan.precedence() > BinaryOperator::Equal.precedence());
        assert!(BinaryOperator::Equal.precedence() > BinaryOperator::BitwiseAnd.precedence());
        assert!(BinaryOperator::BitwiseAnd.precedence() > BinaryOperator::BitwiseXor.precedence());
        assert!(BinaryOperator::BitwiseXor.precedence() > BinaryOperator::BitwiseOr.precedence());
        assert!(BinaryOperator::BitwiseOr.precedence() > BinaryOperator::LogicalAnd.precedence());
        assert!(BinaryOperator::LogicalAnd.precedence() > BinaryOperator::LogicalOr.precedence());
        assert!(
            BinaryOperator::LogicalOr.precedence() > BinaryOperator::NullishCoalescing.precedence()
        );
    }

    #[test]
    fn binary_operator_only_exponentiate_is_right_associative() {
        let ops = [
            BinaryOperator::Add,
            BinaryOperator::Subtract,
            BinaryOperator::Multiply,
            BinaryOperator::Divide,
            BinaryOperator::Equal,
            BinaryOperator::LogicalAnd,
            BinaryOperator::BitwiseOr,
        ];
        for op in ops {
            assert!(!op.is_right_associative(), "{:?} should be left-assoc", op);
        }
        assert!(BinaryOperator::Exponentiate.is_right_associative());
    }

    #[test]
    fn expression_binary_canonical_value() {
        let expr = Expression::Binary {
            operator: BinaryOperator::Add,
            left: Box::new(Expression::NumericLiteral(1)),
            right: Box::new(Expression::NumericLiteral(2)),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("binary".to_string()))
                );
                assert_eq!(
                    map.get("operator"),
                    Some(&CanonicalValue::String("+".to_string()))
                );
                assert!(map.contains_key("left"));
                assert!(map.contains_key("right"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_unary_canonical_value() {
        let expr = Expression::Unary {
            operator: UnaryOperator::Typeof,
            argument: Box::new(Expression::Identifier("x".to_string())),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("unary".to_string()))
                );
                assert_eq!(
                    map.get("operator"),
                    Some(&CanonicalValue::String("typeof".to_string()))
                );
                assert!(map.contains_key("argument"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_assignment_canonical_value() {
        let expr = Expression::Assignment {
            operator: AssignmentOperator::AddAssign,
            left: Box::new(Expression::Identifier("x".to_string())),
            right: Box::new(Expression::NumericLiteral(5)),
            assignment_strictness: AssignmentStrictness::Sloppy,
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("assignment".to_string()))
                );
                assert_eq!(
                    map.get("operator"),
                    Some(&CanonicalValue::String("+=".to_string()))
                );
                assert_eq!(
                    map.get("assignment_strictness"),
                    Some(&CanonicalValue::String("sloppy".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn assignment_strictness_legacy_serde_defaults_to_unknown() {
        assert_eq!(
            serde_json::to_string(&AssignmentStrictness::Strict).expect("serialize strictness"),
            r#""strict""#
        );

        let mut assignment = serde_json::to_value(Expression::Assignment {
            operator: AssignmentOperator::Assign,
            left: Box::new(Expression::Identifier("x".to_string())),
            right: Box::new(Expression::NumericLiteral(1)),
            assignment_strictness: AssignmentStrictness::Strict,
        })
        .expect("serialize assignment");
        assignment["Assignment"]
            .as_object_mut()
            .expect("assignment payload")
            .remove("assignment_strictness");
        let restored: Expression =
            serde_json::from_value(assignment).expect("deserialize legacy assignment");
        assert!(matches!(
            restored,
            Expression::Assignment {
                assignment_strictness: AssignmentStrictness::Unknown,
                ..
            }
        ));

        let mut for_in = serde_json::to_value(ForInStatement {
            binding: BindingPattern::Identifier("key".to_string()),
            binding_kind: None,
            assignment_strictness: AssignmentStrictness::Strict,
            object: Expression::Identifier("obj".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        })
        .expect("serialize for-in");
        for_in
            .as_object_mut()
            .expect("for-in payload")
            .remove("assignment_strictness");
        let restored: ForInStatement =
            serde_json::from_value(for_in).expect("deserialize legacy for-in");
        assert_eq!(
            restored.assignment_strictness,
            AssignmentStrictness::Unknown
        );

        let mut for_of = serde_json::to_value(ForOfStatement {
            binding: BindingPattern::Identifier("value".to_string()),
            binding_kind: None,
            assignment_strictness: AssignmentStrictness::Strict,
            iterable: Expression::Identifier("values".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        })
        .expect("serialize for-of");
        for_of
            .as_object_mut()
            .expect("for-of payload")
            .remove("assignment_strictness");
        let restored: ForOfStatement =
            serde_json::from_value(for_of).expect("deserialize legacy for-of");
        assert_eq!(
            restored.assignment_strictness,
            AssignmentStrictness::Unknown
        );
    }

    #[test]
    fn expression_conditional_canonical_value() {
        let expr = Expression::Conditional {
            test: Box::new(Expression::BooleanLiteral(true)),
            consequent: Box::new(Expression::NumericLiteral(1)),
            alternate: Box::new(Expression::NumericLiteral(0)),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("conditional".to_string()))
                );
                assert!(map.contains_key("test"));
                assert!(map.contains_key("consequent"));
                assert!(map.contains_key("alternate"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_call_canonical_value() {
        let expr = Expression::Call {
            callee: Box::new(Expression::Identifier("fn".to_string())),
            arguments: vec![
                Expression::NumericLiteral(1),
                Expression::StringLiteral("a".into()),
            ],
            span: None,
            diagnostic_site: DiagnosticPosition::default(),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("call".to_string()))
                );
                if let Some(CanonicalValue::Array(args)) = map.get("arguments") {
                    assert_eq!(args.len(), 2);
                } else {
                    panic!("arguments should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_member_canonical_value() {
        let expr = Expression::Member {
            object: Box::new(Expression::Identifier("obj".to_string())),
            property: Box::new(Expression::Identifier("prop".to_string())),
            computed: false,
            span: None,
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("member".to_string()))
                );
                assert_eq!(map.get("computed"), Some(&CanonicalValue::Bool(false)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_member_computed_canonical_value() {
        let expr = Expression::Member {
            object: Box::new(Expression::Identifier("arr".to_string())),
            property: Box::new(Expression::NumericLiteral(0)),
            computed: true,
            span: None,
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("computed"), Some(&CanonicalValue::Bool(true)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_optional_call_canonical_value() {
        let expr = Expression::OptionalCall {
            callee: Box::new(Expression::Identifier("maybe_fn".to_string())),
            arguments: vec![Expression::NumericLiteral(1)],
            span: None,
            diagnostic_site: DiagnosticPosition::default(),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("optional_call".to_string()))
                );
                if let Some(CanonicalValue::Array(args)) = map.get("arguments") {
                    assert_eq!(args.len(), 1);
                } else {
                    panic!("arguments should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_optional_member_canonical_value() {
        let expr = Expression::OptionalMember {
            object: Box::new(Expression::Identifier("config".to_string())),
            property: Box::new(Expression::Identifier("theme".to_string())),
            computed: false,
            span: None,
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("optional_member".to_string()))
                );
                assert_eq!(map.get("computed"), Some(&CanonicalValue::Bool(false)));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_this_canonical_value() {
        let expr = Expression::This;
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("this".to_string()))
                );
                assert_eq!(map.get("value"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_array_literal_canonical_value() {
        let expr = Expression::ArrayLiteral(vec![
            Some(Expression::NumericLiteral(1)),
            None, // sparse hole
            Some(Expression::NumericLiteral(3)),
        ]);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("array".to_string()))
                );
                if let Some(CanonicalValue::Array(elems)) = map.get("elements") {
                    assert_eq!(elems.len(), 3);
                    assert_eq!(elems[1], CanonicalValue::Null);
                } else {
                    panic!("elements should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_object_literal_canonical_value() {
        let expr = Expression::ObjectLiteral(vec![ObjectProperty {
            key: Expression::Identifier("a".to_string()),
            value: Expression::NumericLiteral(1),
            computed: false,
            shorthand: true,
            kind: ObjectPropertyKind::Data,
        }]);
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("object".to_string()))
                );
                if let Some(CanonicalValue::Array(props)) = map.get("properties") {
                    assert_eq!(props.len(), 1);
                } else {
                    panic!("properties should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn object_property_canonical_value_includes_all_fields() {
        let prop = ObjectProperty {
            key: Expression::StringLiteral("k".into()),
            value: Expression::NumericLiteral(42),
            computed: true,
            shorthand: false,
            kind: ObjectPropertyKind::Data,
        };
        match prop.canonical_value() {
            CanonicalValue::Map(map) => {
                assert!(map.contains_key("key"));
                assert!(map.contains_key("value"));
                assert_eq!(map.get("computed"), Some(&CanonicalValue::Bool(true)));
                assert_eq!(map.get("shorthand"), Some(&CanonicalValue::Bool(false)));
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("data".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn object_method_property_canonical_value_preserves_method_kind_bd_gqaa4() {
        let prop = ObjectProperty {
            key: Expression::Identifier("run".into()),
            value: Expression::Function {
                name: None,
                params: Vec::new(),
                body: BlockStatement {
                    body: Vec::new(),
                    span: SourceSpan::new(0, 0, 1, 1, 1, 1),
                },
                is_async: false,
                is_generator: false,
                source_text: None,
                strict: false,
            },
            computed: false,
            shorthand: false,
            kind: ObjectPropertyKind::Method,
        };

        match prop.canonical_value() {
            CanonicalValue::Map(map) => assert_eq!(
                map.get("kind"),
                Some(&CanonicalValue::String("method".to_string()))
            ),
            other => panic!("expected map, got {other:?}"),
        }
    }

    #[test]
    fn expression_arrow_function_canonical_value() {
        let expr = Expression::ArrowFunction {
            params: vec![FunctionParam {
                pattern: BindingPattern::Identifier("x".to_string()),
                span: make_span(),
            }],
            body: ArrowBody::Expression(Box::new(Expression::Identifier("x".to_string()))),
            is_async: true,
            source_text: None,
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("arrow_function".to_string()))
                );
                assert_eq!(map.get("is_async"), Some(&CanonicalValue::Bool(true)));
                assert!(map.contains_key("params"));
                assert!(map.contains_key("body"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn arrow_body_expression_canonical_value() {
        let body = ArrowBody::Expression(Box::new(Expression::NumericLiteral(42)));
        match body.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("expression".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn arrow_body_block_canonical_value() {
        let body = ArrowBody::Block(BlockStatement {
            body: vec![],
            span: make_span(),
        });
        match body.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("block".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_new_canonical_value() {
        let expr = Expression::New {
            callee: Box::new(Expression::Identifier("Foo".to_string())),
            arguments: vec![Expression::NumericLiteral(1)],
            diagnostic_site: DiagnosticPosition::default(),
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("new".to_string()))
                );
                assert!(map.contains_key("callee"));
                if let Some(CanonicalValue::Array(args)) = map.get("arguments") {
                    assert_eq!(args.len(), 1);
                } else {
                    panic!("arguments should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn expression_template_literal_canonical_value() {
        let expr = Expression::TemplateLiteral {
            quasis: vec!["Hello ".to_string(), "!".to_string()],
            expressions: vec![Expression::Identifier("name".to_string())],
        };
        match expr.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("template_literal".to_string()))
                );
                if let Some(CanonicalValue::Array(q)) = map.get("quasis") {
                    assert_eq!(q.len(), 2);
                } else {
                    panic!("quasis should be array");
                }
                if let Some(CanonicalValue::Array(e)) = map.get("expressions") {
                    assert_eq!(e.len(), 1);
                } else {
                    panic!("expressions should be array");
                }
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn complex_expression_serde_roundtrip() {
        let expressions = vec![
            Expression::Binary {
                operator: BinaryOperator::StrictEqual,
                left: Box::new(Expression::Identifier("x".to_string())),
                right: Box::new(Expression::NumericLiteral(0)),
            },
            Expression::Unary {
                operator: UnaryOperator::LogicalNot,
                argument: Box::new(Expression::BooleanLiteral(false)),
            },
            Expression::Assignment {
                operator: AssignmentOperator::Assign,
                left: Box::new(Expression::Identifier("y".to_string())),
                right: Box::new(Expression::NumericLiteral(10)),
                assignment_strictness: AssignmentStrictness::Sloppy,
            },
            Expression::Conditional {
                test: Box::new(Expression::BooleanLiteral(true)),
                consequent: Box::new(Expression::StringLiteral("a".into())),
                alternate: Box::new(Expression::StringLiteral("b".into())),
            },
            Expression::Call {
                callee: Box::new(Expression::Identifier("f".to_string())),
                arguments: vec![],
                span: None,
                diagnostic_site: DiagnosticPosition::default(),
            },
            Expression::Member {
                object: Box::new(Expression::Identifier("o".to_string())),
                property: Box::new(Expression::Identifier("p".to_string())),
                computed: false,
                span: None,
            },
            Expression::OptionalCall {
                callee: Box::new(Expression::Identifier("maybe".to_string())),
                arguments: vec![Expression::NullLiteral],
                span: None,
                diagnostic_site: DiagnosticPosition::default(),
            },
            Expression::OptionalMember {
                object: Box::new(Expression::Identifier("cfg".to_string())),
                property: Box::new(Expression::Identifier("theme".to_string())),
                computed: false,
                span: None,
            },
            Expression::This,
            Expression::ArrayLiteral(vec![None, Some(Expression::NullLiteral)]),
            Expression::ObjectLiteral(vec![]),
            Expression::New {
                callee: Box::new(Expression::Identifier("C".to_string())),
                arguments: vec![],
                diagnostic_site: DiagnosticPosition::default(),
            },
            Expression::TemplateLiteral {
                quasis: vec!["a".to_string(), "b".to_string()],
                expressions: vec![Expression::NumericLiteral(1)],
            },
        ];
        for expr in expressions {
            let json = serde_json::to_string(&expr).expect("serialize derived Serialize");
            let restored: Expression =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, expr);
        }
    }

    // -----------------------------------------------------------------------
    // Control-flow statement canonical values
    // -----------------------------------------------------------------------

    fn make_block_stmt(stmts: Vec<Statement>) -> BlockStatement {
        BlockStatement {
            body: stmts,
            span: make_span(),
        }
    }

    #[test]
    fn statement_block_canonical_value() {
        let stmt = Statement::Block(make_block_stmt(vec![make_expr_stmt(
            Expression::NumericLiteral(1),
        )]));
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("block".to_string()))
                );
                assert!(map.contains_key("payload"));
                assert!(map.contains_key("span"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_if_canonical_value() {
        let stmt = Statement::If(IfStatement {
            condition: Expression::BooleanLiteral(true),
            consequent: Box::new(make_expr_stmt(Expression::NumericLiteral(1))),
            alternate: Some(Box::new(make_expr_stmt(Expression::NumericLiteral(2)))),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("if".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_if_without_alternate_canonical_value() {
        let if_stmt = IfStatement {
            condition: Expression::BooleanLiteral(true),
            consequent: Box::new(make_expr_stmt(Expression::NullLiteral)),
            alternate: None,
            span: make_span(),
        };
        match if_stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("alternate"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_for_canonical_value() {
        let stmt = Statement::For(ForStatement {
            init: Some(Box::new(make_var_stmt(
                "i",
                Some(Expression::NumericLiteral(0)),
            ))),
            condition: Some(Expression::Binary {
                operator: BinaryOperator::LessThan,
                left: Box::new(Expression::Identifier("i".to_string())),
                right: Box::new(Expression::NumericLiteral(10)),
            }),
            update: Some(Expression::Assignment {
                operator: AssignmentOperator::AddAssign,
                left: Box::new(Expression::Identifier("i".to_string())),
                right: Box::new(Expression::NumericLiteral(1)),
                assignment_strictness: AssignmentStrictness::Sloppy,
            }),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("for".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_for_infinite_loop_all_none() {
        let for_stmt = ForStatement {
            init: None,
            condition: None,
            update: None,
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        };
        match for_stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("init"), Some(&CanonicalValue::Null));
                assert_eq!(map.get("condition"), Some(&CanonicalValue::Null));
                assert_eq!(map.get("update"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_for_in_canonical_value() {
        let stmt = Statement::ForIn(ForInStatement {
            binding: BindingPattern::Identifier("key".to_string()),
            binding_kind: Some(VariableDeclarationKind::Const),
            assignment_strictness: AssignmentStrictness::Sloppy,
            object: Expression::Identifier("obj".to_string()),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("for_in".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_for_of_canonical_value() {
        let stmt = Statement::ForOf(ForOfStatement {
            binding: BindingPattern::Identifier("item".to_string()),
            binding_kind: Some(VariableDeclarationKind::Let),
            assignment_strictness: AssignmentStrictness::Sloppy,
            iterable: Expression::Identifier("arr".to_string()),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("for_of".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_while_canonical_value() {
        let stmt = Statement::While(WhileStatement {
            condition: Expression::BooleanLiteral(true),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("while".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_do_while_canonical_value() {
        let stmt = Statement::DoWhile(DoWhileStatement {
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            condition: Expression::BooleanLiteral(false),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("do_while".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_return_with_argument_canonical_value() {
        let ret = ReturnStatement {
            argument: Some(Expression::NumericLiteral(42)),
            span: make_span(),
        };
        match ret.canonical_value() {
            CanonicalValue::Map(map) => {
                assert!(map.contains_key("argument"));
                assert_ne!(map.get("argument"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_return_without_argument_canonical_value() {
        let ret = ReturnStatement {
            argument: None,
            span: make_span(),
        };
        match ret.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("argument"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_throw_canonical_value() {
        let stmt = Statement::Throw(ThrowStatement {
            argument: Expression::New {
                callee: Box::new(Expression::Identifier("Error".to_string())),
                arguments: vec![Expression::StringLiteral("oops".into())],
                diagnostic_site: DiagnosticPosition::default(),
            },
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("throw".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_try_catch_canonical_value() {
        let stmt = Statement::TryCatch(TryCatchStatement {
            block: make_block_stmt(vec![]),
            handler: Some(CatchClause {
                parameter: Some("e".to_string()),
                body: make_block_stmt(vec![]),
                span: make_span(),
            }),
            finalizer: Some(make_block_stmt(vec![])),
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("try_catch".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn catch_clause_without_parameter() {
        let clause = CatchClause {
            parameter: None,
            body: make_block_stmt(vec![]),
            span: make_span(),
        };
        match clause.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("parameter"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_switch_canonical_value() {
        let stmt = Statement::Switch(SwitchStatement {
            discriminant: Expression::Identifier("x".to_string()),
            cases: vec![
                SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![Statement::Break(BreakStatement {
                        label: None,
                        span: make_span(),
                    })],
                    span: make_span(),
                },
                SwitchCase {
                    test: None, // default case
                    consequent: vec![],
                    span: make_span(),
                },
            ],
            span: make_span(),
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("switch".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn switch_case_default_has_null_test() {
        let case = SwitchCase {
            test: None,
            consequent: vec![],
            span: make_span(),
        };
        match case.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("test"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_break_with_label_canonical_value() {
        let brk = BreakStatement {
            label: Some("outer".to_string()),
            span: make_span(),
        };
        match brk.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("label"),
                    Some(&CanonicalValue::String("outer".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_continue_without_label_canonical_value() {
        let cont = ContinueStatement {
            label: None,
            span: make_span(),
        };
        match cont.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("label"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn statement_function_declaration_canonical_value() {
        let stmt = Statement::FunctionDeclaration(FunctionDeclaration {
            name: Some("myFunc".to_string()),
            params: vec![
                FunctionParam {
                    pattern: BindingPattern::Identifier("a".to_string()),
                    span: make_span(),
                },
                FunctionParam {
                    pattern: BindingPattern::Identifier("b".to_string()),
                    span: make_span(),
                },
            ],
            body: make_block_stmt(vec![Statement::Return(ReturnStatement {
                argument: Some(Expression::Binary {
                    operator: BinaryOperator::Add,
                    left: Box::new(Expression::Identifier("a".to_string())),
                    right: Box::new(Expression::Identifier("b".to_string())),
                }),
                span: make_span(),
            })]),
            is_async: false,
            is_generator: true,
            span: make_span(),
            source_text: None,
            strict: false,
        });
        match stmt.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(
                    map.get("kind"),
                    Some(&CanonicalValue::String("function_declaration".to_string()))
                );
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn function_declaration_async_generator_flags() {
        let func = FunctionDeclaration {
            name: None,
            params: vec![],
            body: make_block_stmt(vec![]),
            is_async: true,
            is_generator: true,
            span: make_span(),
            source_text: None,
            strict: false,
        };
        match func.canonical_value() {
            CanonicalValue::Map(map) => {
                assert_eq!(map.get("is_async"), Some(&CanonicalValue::Bool(true)));
                assert_eq!(map.get("is_generator"), Some(&CanonicalValue::Bool(true)));
                assert_eq!(map.get("name"), Some(&CanonicalValue::Null));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn function_param_canonical_value() {
        let param = FunctionParam {
            pattern: BindingPattern::Identifier("arg".to_string()),
            span: make_span(),
        };
        match param.canonical_value() {
            CanonicalValue::Map(map) => {
                assert!(map.contains_key("pattern"));
                assert!(map.contains_key("span"));
            }
            _ => panic!("expected map"),
        }
    }

    #[test]
    fn all_statement_kinds_produce_unique_canonical_kinds() {
        let span = make_span();
        let stmts: Vec<Statement> = vec![
            Statement::Import(ImportDeclaration {
                import_attributes: Default::default(),
                clause: ImportClause::SideEffect,
                binding: None,
                source: "m".into(),
                span: span.clone(),
            }),
            Statement::Export(ExportDeclaration {
                kind: ExportKind::NamedClause("x".into()),
                span: span.clone(),
            }),
            Statement::VariableDeclaration(VariableDeclaration {
                kind: VariableDeclarationKind::Var,
                declarations: vec![],
                span: span.clone(),
            }),
            Statement::Expression(ExpressionStatement {
                expression: Expression::NullLiteral,
                span: span.clone(),
            }),
            Statement::Block(BlockStatement {
                body: vec![],
                span: span.clone(),
            }),
            Statement::If(IfStatement {
                condition: Expression::BooleanLiteral(true),
                consequent: Box::new(make_expr_stmt(Expression::NullLiteral)),
                alternate: None,
                span: span.clone(),
            }),
            Statement::For(ForStatement {
                init: None,
                condition: None,
                update: None,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(true),
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::DoWhile(DoWhileStatement {
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                condition: Expression::BooleanLiteral(true),
                span: span.clone(),
            }),
            Statement::Return(ReturnStatement {
                argument: None,
                span: span.clone(),
            }),
            Statement::Throw(ThrowStatement {
                argument: Expression::NullLiteral,
                span: span.clone(),
            }),
            Statement::TryCatch(TryCatchStatement {
                block: BlockStatement {
                    body: vec![],
                    span: span.clone(),
                },
                handler: None,
                finalizer: None,
                span: span.clone(),
            }),
            Statement::Switch(SwitchStatement {
                discriminant: Expression::NullLiteral,
                cases: vec![],
                span: span.clone(),
            }),
            Statement::Break(BreakStatement {
                label: None,
                span: span.clone(),
            }),
            Statement::Continue(ContinueStatement {
                label: None,
                span: span.clone(),
            }),
            Statement::FunctionDeclaration(FunctionDeclaration {
                name: None,
                params: vec![],
                body: BlockStatement {
                    body: vec![],
                    span: span.clone(),
                },
                is_async: false,
                is_generator: false,
                span: span.clone(),
                source_text: None,
                strict: false,
            }),
            Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".to_string()),
                binding_kind: None,
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::NullLiteral,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("v".to_string()),
                binding_kind: None,
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::NullLiteral,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span,
            }),
        ];
        let mut kinds = std::collections::BTreeSet::new();
        for stmt in &stmts {
            match stmt.canonical_value() {
                CanonicalValue::Map(map) => {
                    if let Some(CanonicalValue::String(k)) = map.get("kind") {
                        assert!(kinds.insert(k.clone()), "duplicate statement kind: {k}");
                    } else {
                        panic!("missing kind");
                    }
                }
                _ => panic!("expected map"),
            }
        }
        assert_eq!(kinds.len(), 18);
        assert_owned_encoding(SyntaxTree {
            goal: ParseGoal::Module,
            body: stmts,
            span,
        });
    }

    #[test]
    fn statement_span_returns_correct_span_for_all_variants() {
        let span = SourceSpan::new(7, 77, 3, 8, 9, 10);
        let stmts: Vec<Statement> = vec![
            Statement::Block(BlockStatement {
                body: vec![],
                span: span.clone(),
            }),
            Statement::If(IfStatement {
                condition: Expression::BooleanLiteral(true),
                consequent: Box::new(make_expr_stmt(Expression::NullLiteral)),
                alternate: None,
                span: span.clone(),
            }),
            Statement::For(ForStatement {
                init: None,
                condition: None,
                update: None,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(true),
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::DoWhile(DoWhileStatement {
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                condition: Expression::BooleanLiteral(true),
                span: span.clone(),
            }),
            Statement::Return(ReturnStatement {
                argument: None,
                span: span.clone(),
            }),
            Statement::Throw(ThrowStatement {
                argument: Expression::NullLiteral,
                span: span.clone(),
            }),
            Statement::TryCatch(TryCatchStatement {
                block: BlockStatement {
                    body: vec![],
                    span: make_span(),
                },
                handler: None,
                finalizer: None,
                span: span.clone(),
            }),
            Statement::Switch(SwitchStatement {
                discriminant: Expression::NullLiteral,
                cases: vec![],
                span: span.clone(),
            }),
            Statement::Break(BreakStatement {
                label: None,
                span: span.clone(),
            }),
            Statement::Continue(ContinueStatement {
                label: None,
                span: span.clone(),
            }),
            Statement::FunctionDeclaration(FunctionDeclaration {
                name: None,
                params: vec![],
                body: BlockStatement {
                    body: vec![],
                    span: make_span(),
                },
                is_async: false,
                is_generator: false,
                span: span.clone(),
                source_text: None,
                strict: false,
            }),
            Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".to_string()),
                binding_kind: None,
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::NullLiteral,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
            Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("v".to_string()),
                binding_kind: None,
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::NullLiteral,
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: span.clone(),
            }),
        ];
        for stmt in &stmts {
            assert_eq!(stmt.span(), &span, "span mismatch for {:?}", stmt);
        }
    }

    #[test]
    fn variable_declaration_kind_serde_roundtrip() {
        for kind in [
            VariableDeclarationKind::Var,
            VariableDeclarationKind::Let,
            VariableDeclarationKind::Const,
            VariableDeclarationKind::Using,
            VariableDeclarationKind::AwaitUsing,
        ] {
            let json = serde_json::to_string(&kind).expect("serialize derived Serialize");
            let restored: VariableDeclarationKind =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, kind);
        }
    }

    #[test]
    fn syntax_tree_body_order_affects_hash() {
        let span = make_span();
        let stmt_a = make_expr_stmt(Expression::Identifier("a".to_string()));
        let stmt_b = make_expr_stmt(Expression::Identifier("b".to_string()));
        let tree_ab = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![stmt_a.clone(), stmt_b.clone()],
            span: span.clone(),
        };
        let tree_ba = SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![stmt_b, stmt_a],
            span,
        };
        assert_ne!(tree_ab.canonical_hash(), tree_ba.canonical_hash());
    }

    // -- Enrichment: PearlTower 2026-03-02 --

    // -----------------------------------------------------------------------
    // BinaryOperator serde roundtrip (gap: only UnaryOp/AssignmentOp had it)
    // -----------------------------------------------------------------------

    #[test]
    fn binary_operator_serde_roundtrip_all() {
        let ops = [
            BinaryOperator::Add,
            BinaryOperator::Subtract,
            BinaryOperator::Multiply,
            BinaryOperator::Divide,
            BinaryOperator::Remainder,
            BinaryOperator::Exponentiate,
            BinaryOperator::Equal,
            BinaryOperator::NotEqual,
            BinaryOperator::StrictEqual,
            BinaryOperator::StrictNotEqual,
            BinaryOperator::LessThan,
            BinaryOperator::LessThanOrEqual,
            BinaryOperator::GreaterThan,
            BinaryOperator::GreaterThanOrEqual,
            BinaryOperator::LogicalAnd,
            BinaryOperator::LogicalOr,
            BinaryOperator::NullishCoalescing,
            BinaryOperator::BitwiseAnd,
            BinaryOperator::BitwiseOr,
            BinaryOperator::BitwiseXor,
            BinaryOperator::LeftShift,
            BinaryOperator::RightShift,
            BinaryOperator::UnsignedRightShift,
            BinaryOperator::Instanceof,
            BinaryOperator::In,
        ];
        for op in ops {
            let json = serde_json::to_string(&op).expect("serialize derived Serialize");
            let restored: BinaryOperator =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, op);
        }
    }

    // -----------------------------------------------------------------------
    // SourceSpan canonical_value content verification
    // -----------------------------------------------------------------------

    #[test]
    fn source_span_canonical_value_content() {
        let span = SourceSpan::new(10, 50, 3, 5, 7, 20);
        if let CanonicalValue::Map(map) = span.canonical_value() {
            assert_eq!(map["start_offset"], CanonicalValue::U64(10));
            assert_eq!(map["end_offset"], CanonicalValue::U64(50));
            assert_eq!(map["start_line"], CanonicalValue::U64(3));
            assert_eq!(map["start_column"], CanonicalValue::U64(5));
            assert_eq!(map["end_line"], CanonicalValue::U64(7));
            assert_eq!(map["end_column"], CanonicalValue::U64(20));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // SyntaxTree canonical_value goal content
    // -----------------------------------------------------------------------

    #[test]
    fn syntax_tree_canonical_value_goal_string() {
        let tree = SyntaxTree {
            goal: ParseGoal::Module,
            body: vec![],
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = tree.canonical_value() {
            assert_eq!(map["goal"], CanonicalValue::String("module".to_string()));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // VariableDeclarator canonical_value (direct test, was only indirect)
    // -----------------------------------------------------------------------

    #[test]
    fn variable_declarator_canonical_value_with_init() {
        let decl = VariableDeclarator {
            pattern: BindingPattern::Identifier("x".to_string()),
            initializer: Some(Expression::NumericLiteral(42)),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = decl.canonical_value() {
            assert!(map.contains_key("pattern"));
            assert_ne!(map["initializer"], CanonicalValue::Null);
            assert!(map.contains_key("span"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn variable_declarator_canonical_value_without_init() {
        let decl = VariableDeclarator {
            pattern: BindingPattern::Identifier("y".to_string()),
            initializer: None,
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = decl.canonical_value() {
            assert_eq!(map["initializer"], CanonicalValue::Null);
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // ForIn/ForOf binding_kind None canonical_value
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_binding_kind_none_canonical_value() {
        let stmt = ForInStatement {
            binding: BindingPattern::Identifier("k".to_string()),
            binding_kind: None,
            assignment_strictness: AssignmentStrictness::Sloppy,
            object: Expression::Identifier("obj".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert_eq!(map["binding_kind"], CanonicalValue::Null);
            assert_eq!(
                map["assignment_strictness"],
                CanonicalValue::String("sloppy".to_string())
            );
            assert!(map.contains_key("binding"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn for_of_binding_kind_none_canonical_value() {
        let stmt = ForOfStatement {
            binding: BindingPattern::Identifier("v".to_string()),
            binding_kind: None,
            assignment_strictness: AssignmentStrictness::Sloppy,
            iterable: Expression::Identifier("arr".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert_eq!(map["binding_kind"], CanonicalValue::Null);
            assert_eq!(
                map["assignment_strictness"],
                CanonicalValue::String("sloppy".to_string())
            );
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // TryCatch: no handler, no finalizer
    // -----------------------------------------------------------------------

    #[test]
    fn try_catch_no_handler_no_finalizer_canonical_value() {
        let tc = TryCatchStatement {
            block: BlockStatement {
                body: vec![],
                span: make_span(),
            },
            handler: None,
            finalizer: None,
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = tc.canonical_value() {
            assert_eq!(map["handler"], CanonicalValue::Null);
            assert_eq!(map["finalizer"], CanonicalValue::Null);
            assert!(map.contains_key("block"));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // Break without label, Continue with label
    // -----------------------------------------------------------------------

    #[test]
    fn break_without_label_canonical_value() {
        let brk = BreakStatement {
            label: None,
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = brk.canonical_value() {
            assert_eq!(map["label"], CanonicalValue::Null);
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn continue_with_label_canonical_value() {
        let cont = ContinueStatement {
            label: Some("loop1".to_string()),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = cont.canonical_value() {
            assert_eq!(map["label"], CanonicalValue::String("loop1".to_string()));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // ArrowFunction serde roundtrip (gap: not in complex_expression_serde_roundtrip)
    // -----------------------------------------------------------------------

    #[test]
    fn expression_arrow_function_serde_roundtrip() {
        let expr = Expression::ArrowFunction {
            params: vec![FunctionParam {
                pattern: BindingPattern::Identifier("x".to_string()),
                span: make_span(),
            }],
            body: ArrowBody::Expression(Box::new(Expression::Binary {
                operator: BinaryOperator::Multiply,
                left: Box::new(Expression::Identifier("x".to_string())),
                right: Box::new(Expression::NumericLiteral(2)),
            })),
            is_async: true,
            source_text: None,
        };
        let json = serde_json::to_string(&expr).expect("serialize derived Serialize");
        let restored: Expression =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(expr, restored);
    }

    #[test]
    fn expression_arrow_function_block_body_serde_roundtrip() {
        let expr = Expression::ArrowFunction {
            params: vec![],
            body: ArrowBody::Block(BlockStatement {
                body: vec![Statement::Return(ReturnStatement {
                    argument: Some(Expression::NumericLiteral(1)),
                    span: make_span(),
                })],
                span: make_span(),
            }),
            is_async: false,
            source_text: None,
        };
        let json = serde_json::to_string(&expr).expect("serialize derived Serialize");
        let restored: Expression =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(expr, restored);
    }

    // -----------------------------------------------------------------------
    // SwitchCase with test present: verify test value is non-null
    // -----------------------------------------------------------------------

    #[test]
    fn switch_case_with_test_canonical_value() {
        let case = SwitchCase {
            test: Some(Expression::NumericLiteral(42)),
            consequent: vec![Statement::Break(BreakStatement {
                label: None,
                span: make_span(),
            })],
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = case.canonical_value() {
            assert_ne!(map["test"], CanonicalValue::Null);
            if let CanonicalValue::Array(stmts) = &map["consequent"] {
                assert_eq!(stmts.len(), 1);
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // All 17 expression canonical kinds
    // -----------------------------------------------------------------------

    #[test]
    fn all_expression_canonical_kinds_complete() {
        let expressions: Vec<Expression> = vec![
            Expression::Identifier("a".to_string()),
            Expression::StringLiteral("s".into()),
            Expression::NumericLiteral(0),
            Expression::BooleanLiteral(true),
            Expression::NullLiteral,
            Expression::UndefinedLiteral,
            Expression::Await(Box::new(Expression::NullLiteral)),
            Expression::Binary {
                operator: BinaryOperator::Add,
                left: Box::new(Expression::NumericLiteral(1)),
                right: Box::new(Expression::NumericLiteral(2)),
            },
            Expression::Unary {
                operator: UnaryOperator::Negate,
                argument: Box::new(Expression::NumericLiteral(1)),
            },
            Expression::Assignment {
                operator: AssignmentOperator::Assign,
                left: Box::new(Expression::Identifier("x".to_string())),
                right: Box::new(Expression::NumericLiteral(1)),
                assignment_strictness: AssignmentStrictness::Sloppy,
            },
            Expression::Conditional {
                test: Box::new(Expression::BooleanLiteral(true)),
                consequent: Box::new(Expression::NumericLiteral(1)),
                alternate: Box::new(Expression::NumericLiteral(0)),
            },
            Expression::Call {
                callee: Box::new(Expression::Identifier("f".to_string())),
                arguments: vec![],
                span: None,
                diagnostic_site: DiagnosticPosition::default(),
            },
            Expression::Member {
                object: Box::new(Expression::Identifier("o".to_string())),
                property: Box::new(Expression::Identifier("p".to_string())),
                computed: false,
                span: None,
            },
            Expression::This,
            Expression::ArrayLiteral(vec![]),
            Expression::ObjectLiteral(vec![]),
            Expression::ArrowFunction {
                params: vec![],
                body: ArrowBody::Expression(Box::new(Expression::NullLiteral)),
                is_async: false,
                source_text: None,
            },
            Expression::New {
                callee: Box::new(Expression::Identifier("C".to_string())),
                arguments: vec![],
                diagnostic_site: DiagnosticPosition::default(),
            },
            Expression::TemplateLiteral {
                quasis: vec!["a".to_string()],
                expressions: vec![],
            },
            Expression::Raw("r".to_string()),
        ];
        let mut kinds = std::collections::BTreeSet::new();
        for expr in &expressions {
            if let CanonicalValue::Map(map) = expr.canonical_value() {
                if let Some(CanonicalValue::String(k)) = map.get("kind") {
                    assert!(kinds.insert(k.clone()), "duplicate kind: {k}");
                } else {
                    panic!("missing kind");
                }
            } else {
                panic!("expected map");
            }
        }
        assert_eq!(
            kinds.len(),
            20,
            "all 20 expression canonical kinds must be unique"
        );
        assert_owned_encoding(SyntaxTree {
            goal: ParseGoal::Script,
            body: expressions.into_iter().map(make_expr_stmt).collect(),
            span: make_span(),
        });
    }

    // -----------------------------------------------------------------------
    // Statement serde roundtrips for types not individually tested
    // -----------------------------------------------------------------------

    #[test]
    fn control_flow_statements_serde_roundtrip() {
        let stmts: Vec<Statement> = vec![
            Statement::Block(BlockStatement {
                body: vec![make_expr_stmt(Expression::NullLiteral)],
                span: make_span(),
            }),
            Statement::If(IfStatement {
                condition: Expression::BooleanLiteral(true),
                consequent: Box::new(make_expr_stmt(Expression::NumericLiteral(1))),
                alternate: Some(Box::new(make_expr_stmt(Expression::NumericLiteral(2)))),
                span: make_span(),
            }),
            Statement::For(ForStatement {
                init: None,
                condition: Some(Expression::BooleanLiteral(true)),
                update: None,
                body: Box::new(Statement::Break(BreakStatement {
                    label: None,
                    span: make_span(),
                })),
                span: make_span(),
            }),
            Statement::While(WhileStatement {
                condition: Expression::BooleanLiteral(false),
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: make_span(),
            }),
            Statement::DoWhile(DoWhileStatement {
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                condition: Expression::BooleanLiteral(true),
                span: make_span(),
            }),
            Statement::Return(ReturnStatement {
                argument: Some(Expression::NumericLiteral(0)),
                span: make_span(),
            }),
            Statement::Throw(ThrowStatement {
                argument: Expression::StringLiteral("err".into()),
                span: make_span(),
            }),
            Statement::TryCatch(TryCatchStatement {
                block: BlockStatement {
                    body: vec![],
                    span: make_span(),
                },
                handler: Some(CatchClause {
                    parameter: Some("e".to_string()),
                    body: BlockStatement {
                        body: vec![],
                        span: make_span(),
                    },
                    span: make_span(),
                }),
                finalizer: None,
                span: make_span(),
            }),
            Statement::Switch(SwitchStatement {
                discriminant: Expression::Identifier("x".to_string()),
                cases: vec![SwitchCase {
                    test: Some(Expression::NumericLiteral(1)),
                    consequent: vec![],
                    span: make_span(),
                }],
                span: make_span(),
            }),
            Statement::Break(BreakStatement {
                label: Some("lbl".to_string()),
                span: make_span(),
            }),
            Statement::Continue(ContinueStatement {
                label: None,
                span: make_span(),
            }),
            Statement::FunctionDeclaration(FunctionDeclaration {
                name: Some("f".to_string()),
                params: vec![FunctionParam {
                    pattern: BindingPattern::Identifier("a".to_string()),
                    span: make_span(),
                }],
                body: BlockStatement {
                    body: vec![],
                    span: make_span(),
                },
                is_async: true,
                is_generator: false,
                span: make_span(),
                source_text: None,
                strict: false,
            }),
            Statement::ForIn(ForInStatement {
                binding: BindingPattern::Identifier("k".to_string()),
                binding_kind: Some(VariableDeclarationKind::Let),
                assignment_strictness: AssignmentStrictness::Sloppy,
                object: Expression::Identifier("obj".to_string()),
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: make_span(),
            }),
            Statement::ForOf(ForOfStatement {
                binding: BindingPattern::Identifier("v".to_string()),
                binding_kind: Some(VariableDeclarationKind::Const),
                assignment_strictness: AssignmentStrictness::Sloppy,
                iterable: Expression::Identifier("arr".to_string()),
                body: Box::new(make_expr_stmt(Expression::NullLiteral)),
                span: make_span(),
            }),
        ];
        for stmt in stmts {
            let json = serde_json::to_string(&stmt).expect("serialize derived Serialize");
            let restored: Statement =
                serde_json::from_str(&json).expect("deserialize known-valid JSON");
            assert_eq!(restored, stmt);
        }
    }

    // -----------------------------------------------------------------------
    // VariableDeclaration canonical_value content verification
    // -----------------------------------------------------------------------

    #[test]
    fn variable_declaration_canonical_value_content() {
        let decl = VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![
                VariableDeclarator {
                    pattern: BindingPattern::Identifier("a".to_string()),
                    initializer: Some(Expression::NumericLiteral(1)),
                    span: make_span(),
                },
                VariableDeclarator {
                    pattern: BindingPattern::Identifier("b".to_string()),
                    initializer: Some(Expression::NumericLiteral(2)),
                    span: make_span(),
                },
            ],
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = decl.canonical_value() {
            assert_eq!(map["kind"], CanonicalValue::String("const".to_string()));
            if let CanonicalValue::Array(decls) = &map["declarations"] {
                assert_eq!(decls.len(), 2);
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // BinaryOperator precedence all levels
    // -----------------------------------------------------------------------

    #[test]
    fn binary_operator_precedence_all_levels_covered() {
        // Verify every operator has a non-zero precedence
        let ops = [
            BinaryOperator::Add,
            BinaryOperator::Subtract,
            BinaryOperator::Multiply,
            BinaryOperator::Divide,
            BinaryOperator::Remainder,
            BinaryOperator::Exponentiate,
            BinaryOperator::Equal,
            BinaryOperator::NotEqual,
            BinaryOperator::StrictEqual,
            BinaryOperator::StrictNotEqual,
            BinaryOperator::LessThan,
            BinaryOperator::LessThanOrEqual,
            BinaryOperator::GreaterThan,
            BinaryOperator::GreaterThanOrEqual,
            BinaryOperator::LogicalAnd,
            BinaryOperator::LogicalOr,
            BinaryOperator::NullishCoalescing,
            BinaryOperator::BitwiseAnd,
            BinaryOperator::BitwiseOr,
            BinaryOperator::BitwiseXor,
            BinaryOperator::LeftShift,
            BinaryOperator::RightShift,
            BinaryOperator::UnsignedRightShift,
            BinaryOperator::Instanceof,
            BinaryOperator::In,
        ];
        for op in ops {
            assert!(op.precedence() > 0, "{:?} has zero precedence", op);
        }
        // Same-group operators have equal precedence
        assert_eq!(
            BinaryOperator::Add.precedence(),
            BinaryOperator::Subtract.precedence()
        );
        assert_eq!(
            BinaryOperator::Multiply.precedence(),
            BinaryOperator::Divide.precedence()
        );
        assert_eq!(
            BinaryOperator::Multiply.precedence(),
            BinaryOperator::Remainder.precedence()
        );
        assert_eq!(
            BinaryOperator::Equal.precedence(),
            BinaryOperator::StrictNotEqual.precedence()
        );
        assert_eq!(
            BinaryOperator::Instanceof.precedence(),
            BinaryOperator::In.precedence()
        );
    }

    // -----------------------------------------------------------------------
    // Expression empty containers canonical_value
    // -----------------------------------------------------------------------

    #[test]
    fn expression_empty_array_canonical_value() {
        let expr = Expression::ArrayLiteral(vec![]);
        if let CanonicalValue::Map(map) = expr.canonical_value() {
            if let CanonicalValue::Array(elems) = &map["elements"] {
                assert!(elems.is_empty());
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn expression_empty_object_canonical_value() {
        let expr = Expression::ObjectLiteral(vec![]);
        if let CanonicalValue::Map(map) = expr.canonical_value() {
            if let CanonicalValue::Array(props) = &map["properties"] {
                assert!(props.is_empty());
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn expression_template_literal_no_expressions() {
        let expr = Expression::TemplateLiteral {
            quasis: vec!["plain text".to_string()],
            expressions: vec![],
        };
        if let CanonicalValue::Map(map) = expr.canonical_value() {
            if let CanonicalValue::Array(q) = &map["quasis"] {
                assert_eq!(q.len(), 1);
            } else {
                panic!("expected array");
            }
            if let CanonicalValue::Array(e) = &map["expressions"] {
                assert!(e.is_empty());
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn expression_call_no_args_canonical_value() {
        let expr = Expression::Call {
            callee: Box::new(Expression::Identifier("f".to_string())),
            arguments: vec![],
            span: None,
            diagnostic_site: DiagnosticPosition::default(),
        };
        if let CanonicalValue::Map(map) = expr.canonical_value() {
            if let CanonicalValue::Array(args) = &map["arguments"] {
                assert!(args.is_empty());
            } else {
                panic!("expected array");
            }
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // CatchClause serde roundtrip
    // -----------------------------------------------------------------------

    #[test]
    fn catch_clause_serde_roundtrip() {
        let clause = CatchClause {
            parameter: Some("err".to_string()),
            body: BlockStatement {
                body: vec![make_expr_stmt(Expression::Identifier("err".to_string()))],
                span: make_span(),
            },
            span: make_span(),
        };
        let json = serde_json::to_string(&clause).expect("serialize derived Serialize");
        let restored: CatchClause =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(clause, restored);
    }

    // -- Enrichment: PearlTower 2026-03-02 batch 2 --

    // -----------------------------------------------------------------------
    // Standalone serde roundtrips for sub-types
    // -----------------------------------------------------------------------

    #[test]
    fn object_property_serde_roundtrip() {
        let prop = ObjectProperty {
            key: Expression::StringLiteral("name".into()),
            value: Expression::NumericLiteral(42),
            computed: true,
            shorthand: false,
            kind: ObjectPropertyKind::Data,
        };
        let json = serde_json::to_string(&prop).expect("serialize derived Serialize");
        let restored: ObjectProperty =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(prop, restored);
    }

    #[test]
    fn object_property_kind_serde_preserves_method_and_defaults_legacy_data_bd_gqaa4() {
        let method = ObjectProperty {
            key: Expression::Identifier("run".into()),
            value: Expression::NumericLiteral(42),
            computed: false,
            shorthand: false,
            kind: ObjectPropertyKind::Method,
        };
        let method_json = serde_json::to_string(&method).expect("serialize method property");
        let restored: ObjectProperty =
            serde_json::from_str(&method_json).expect("deserialize method property");
        assert_eq!(restored.kind, ObjectPropertyKind::Method);

        let mut legacy_value =
            serde_json::to_value(&method).expect("serialize legacy object-property fixture");
        legacy_value
            .as_object_mut()
            .expect("object-property fixture should be an object")
            .remove("kind");
        let legacy: ObjectProperty =
            serde_json::from_value(legacy_value).expect("deserialize legacy property");
        assert_eq!(legacy.kind, ObjectPropertyKind::Data);
    }

    #[test]
    fn function_param_serde_roundtrip() {
        let param = FunctionParam {
            pattern: BindingPattern::Identifier("arg".to_string()),
            span: SourceSpan::new(5, 8, 1, 6, 1, 9),
        };
        let json = serde_json::to_string(&param).expect("serialize derived Serialize");
        let restored: FunctionParam =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(param, restored);
    }

    #[test]
    fn arrow_body_expression_serde_roundtrip() {
        let body = ArrowBody::Expression(Box::new(Expression::Binary {
            operator: BinaryOperator::Add,
            left: Box::new(Expression::NumericLiteral(1)),
            right: Box::new(Expression::NumericLiteral(2)),
        }));
        let json = serde_json::to_string(&body).expect("serialize derived Serialize");
        let restored: ArrowBody =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(body, restored);
    }

    #[test]
    fn arrow_body_block_serde_roundtrip() {
        let body = ArrowBody::Block(BlockStatement {
            body: vec![Statement::Return(ReturnStatement {
                argument: Some(Expression::StringLiteral("ok".into())),
                span: make_span(),
            })],
            span: make_span(),
        });
        let json = serde_json::to_string(&body).expect("serialize derived Serialize");
        let restored: ArrowBody =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(body, restored);
    }

    #[test]
    fn switch_case_serde_roundtrip() {
        let case = SwitchCase {
            test: Some(Expression::StringLiteral("a".into())),
            consequent: vec![
                make_expr_stmt(Expression::Identifier("doA".to_string())),
                Statement::Break(BreakStatement {
                    label: None,
                    span: make_span(),
                }),
            ],
            span: make_span(),
        };
        let json = serde_json::to_string(&case).expect("serialize derived Serialize");
        let restored: SwitchCase =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(case, restored);
    }

    #[test]
    fn export_kind_serde_roundtrip_both_variants() {
        let default = ExportKind::Default(Expression::Identifier("main".to_string()));
        let json_d = serde_json::to_string(&default).expect("serialize derived Serialize");
        let restored_d: ExportKind =
            serde_json::from_str(&json_d).expect("deserialize known-valid JSON");
        assert_eq!(default, restored_d);

        let named = ExportKind::NamedClause("{ foo, bar }".into());
        let json_n = serde_json::to_string(&named).expect("serialize derived Serialize");
        let restored_n: ExportKind =
            serde_json::from_str(&json_n).expect("deserialize known-valid JSON");
        assert_eq!(named, restored_n);
    }

    #[test]
    fn import_declaration_serde_roundtrip_with_binding() {
        let import = ImportDeclaration {
            import_attributes: Default::default(),
            clause: ImportClause::Default {
                local: "React".to_string(),
            },
            binding: Some("React".to_string()),
            source: "react".into(),
            span: SourceSpan::new(0, 25, 1, 1, 1, 26),
        };
        let json = serde_json::to_string(&import).expect("serialize derived Serialize");
        let restored: ImportDeclaration =
            serde_json::from_str(&json).expect("deserialize known-valid JSON");
        assert_eq!(import, restored);
    }

    // -----------------------------------------------------------------------
    // Canonical value content verification for control-flow types
    // -----------------------------------------------------------------------

    #[test]
    fn for_statement_canonical_value_all_fields_present() {
        let for_stmt = ForStatement {
            init: Some(Box::new(make_var_stmt(
                "i",
                Some(Expression::NumericLiteral(0)),
            ))),
            condition: Some(Expression::Binary {
                operator: BinaryOperator::LessThan,
                left: Box::new(Expression::Identifier("i".to_string())),
                right: Box::new(Expression::NumericLiteral(10)),
            }),
            update: Some(Expression::Assignment {
                operator: AssignmentOperator::AddAssign,
                left: Box::new(Expression::Identifier("i".to_string())),
                right: Box::new(Expression::NumericLiteral(1)),
                assignment_strictness: AssignmentStrictness::Sloppy,
            }),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = for_stmt.canonical_value() {
            assert_ne!(map["init"], CanonicalValue::Null);
            assert_ne!(map["condition"], CanonicalValue::Null);
            assert_ne!(map["update"], CanonicalValue::Null);
            assert!(map.contains_key("body"));
            assert!(map.contains_key("span"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn while_statement_canonical_value_content() {
        let stmt = WhileStatement {
            condition: Expression::BooleanLiteral(true),
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert!(map.contains_key("condition"));
            assert!(map.contains_key("body"));
            assert!(map.contains_key("span"));
            assert_ne!(map["condition"], CanonicalValue::Null);
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn do_while_statement_canonical_value_content() {
        let stmt = DoWhileStatement {
            body: Box::new(Statement::Block(make_block_stmt(vec![]))),
            condition: Expression::BooleanLiteral(false),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert!(map.contains_key("body"));
            assert!(map.contains_key("condition"));
            assert!(map.contains_key("span"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn catch_clause_with_parameter_canonical_value_content() {
        let clause = CatchClause {
            parameter: Some("err".to_string()),
            body: make_block_stmt(vec![]),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = clause.canonical_value() {
            assert_eq!(map["parameter"], CanonicalValue::String("err".to_string()));
            assert!(map.contains_key("body"));
            assert!(map.contains_key("span"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn function_declaration_canonical_value_content() {
        let func = FunctionDeclaration {
            name: Some("add".to_string()),
            params: vec![
                FunctionParam {
                    pattern: BindingPattern::Identifier("a".to_string()),
                    span: make_span(),
                },
                FunctionParam {
                    pattern: BindingPattern::Identifier("b".to_string()),
                    span: make_span(),
                },
            ],
            body: make_block_stmt(vec![Statement::Return(ReturnStatement {
                argument: Some(Expression::Binary {
                    operator: BinaryOperator::Add,
                    left: Box::new(Expression::Identifier("a".to_string())),
                    right: Box::new(Expression::Identifier("b".to_string())),
                }),
                span: make_span(),
            })]),
            is_async: false,
            is_generator: false,
            span: make_span(),
            source_text: None,
            strict: false,
        };
        if let CanonicalValue::Map(map) = func.canonical_value() {
            assert_eq!(map["name"], CanonicalValue::String("add".to_string()));
            assert_eq!(map["is_async"], CanonicalValue::Bool(false));
            assert_eq!(map["is_generator"], CanonicalValue::Bool(false));
            if let CanonicalValue::Array(params) = &map["params"] {
                assert_eq!(params.len(), 2);
            } else {
                panic!("expected params array");
            }
            assert!(map.contains_key("body"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn block_statement_canonical_value_body_content() {
        let block = BlockStatement {
            body: vec![
                make_expr_stmt(Expression::NumericLiteral(1)),
                make_expr_stmt(Expression::NumericLiteral(2)),
            ],
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = block.canonical_value() {
            if let CanonicalValue::Array(stmts) = &map["body"] {
                assert_eq!(stmts.len(), 2);
            } else {
                panic!("expected body array");
            }
            assert!(map.contains_key("span"));
        } else {
            panic!("expected map");
        }
    }

    // -----------------------------------------------------------------------
    // Hash sensitivity to span changes
    // -----------------------------------------------------------------------

    #[test]
    fn syntax_tree_different_spans_produce_different_hashes() {
        let body = vec![make_expr_stmt(Expression::NumericLiteral(1))];
        let tree1 = SyntaxTree {
            goal: ParseGoal::Script,
            body: body.clone(),
            span: SourceSpan::new(0, 10, 1, 1, 1, 11),
        };
        let tree2 = SyntaxTree {
            goal: ParseGoal::Script,
            body,
            span: SourceSpan::new(0, 20, 1, 1, 2, 1),
        };
        assert_ne!(tree1.canonical_hash(), tree2.canonical_hash());
    }

    // -----------------------------------------------------------------------
    // ForIn/ForOf binding_kind Some content verification
    // -----------------------------------------------------------------------

    #[test]
    fn for_in_binding_kind_some_canonical_value_content() {
        let stmt = ForInStatement {
            binding: BindingPattern::Identifier("key".to_string()),
            binding_kind: Some(VariableDeclarationKind::Const),
            assignment_strictness: AssignmentStrictness::Sloppy,
            object: Expression::Identifier("obj".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert!(map.contains_key("binding"));
            assert_ne!(map["binding_kind"], CanonicalValue::Null);
            assert!(map.contains_key("object"));
            assert!(map.contains_key("body"));
        } else {
            panic!("expected map");
        }
    }

    #[test]
    fn for_of_binding_kind_some_canonical_value_content() {
        let stmt = ForOfStatement {
            binding: BindingPattern::Identifier("val".to_string()),
            binding_kind: Some(VariableDeclarationKind::Let),
            assignment_strictness: AssignmentStrictness::Sloppy,
            iterable: Expression::Identifier("items".to_string()),
            body: Box::new(make_expr_stmt(Expression::NullLiteral)),
            span: make_span(),
        };
        if let CanonicalValue::Map(map) = stmt.canonical_value() {
            assert!(map.contains_key("binding"));
            assert_ne!(map["binding_kind"], CanonicalValue::Null);
            assert!(map.contains_key("iterable"));
            assert!(map.contains_key("body"));
        } else {
            panic!("expected map");
        }
    }
}

#[cfg(test)]
mod canonical_semantic_identity_tests {
    use super::*;

    fn span() -> SourceSpan {
        SourceSpan::new(0, 32, 1, 1, 1, 33)
    }

    fn parameter(name: &str) -> FunctionParam {
        FunctionParam {
            pattern: BindingPattern::Identifier(name.into()),
            span: span(),
        }
    }

    fn returns(value: Expression) -> BlockStatement {
        BlockStatement {
            body: vec![Statement::Return(ReturnStatement {
                argument: Some(value),
                span: span(),
            })],
            span: span(),
        }
    }

    fn function(
        params: Vec<FunctionParam>,
        body: BlockStatement,
        is_async: bool,
        is_generator: bool,
    ) -> Expression {
        Expression::Function {
            name: Some("f".into()),
            params,
            body,
            is_async,
            is_generator,
            source_text: None,
            strict: false,
        }
    }

    fn expression_tree(expression: Expression) -> SyntaxTree {
        SyntaxTree {
            goal: ParseGoal::Script,
            body: vec![Statement::Expression(ExpressionStatement {
                expression,
                span: span(),
            })],
            span: span(),
        }
    }

    fn assert_distinct_identity(original: &SyntaxTree, changed: &SyntaxTree) {
        assert_eq!(
            original.span, changed.span,
            "source length must not explain the difference"
        );
        assert_ne!(original.canonical_bytes(), changed.canonical_bytes());
        assert_ne!(original.canonical_hash(), changed.canonical_hash());
        let serialized = serde_json::to_string(changed).unwrap();
        let restored: SyntaxTree = serde_json::from_str(&serialized).unwrap();
        assert_eq!(changed.canonical_bytes(), restored.canonical_bytes());
        assert_eq!(changed.canonical_hash(), restored.canonical_hash());
    }

    #[test]
    fn function_expression_identity_binds_body_parameters_and_execution_kind() {
        let body = returns(Expression::NumericLiteral(1));
        let original_function = function(vec![parameter("a")], body.clone(), false, false);
        let original = expression_tree(original_function);
        let default_parameter = |value| FunctionParam {
            pattern: BindingPattern::AssignmentPattern {
                left: Box::new(BindingPattern::Identifier("a".into())),
                right: Expression::NumericLiteral(value),
            },
            span: span(),
        };
        let variants = [
            function(
                vec![parameter("a")],
                returns(Expression::NumericLiteral(2)),
                false,
                false,
            ),
            function(vec![parameter("b")], body.clone(), false, false),
            function(vec![], body.clone(), false, false),
            function(vec![default_parameter(1)], body.clone(), false, false),
            function(vec![parameter("a")], body.clone(), true, false),
            function(vec![parameter("a")], body.clone(), false, true),
        ];
        for variant in variants {
            assert_distinct_identity(&original, &expression_tree(variant));
        }
        assert_distinct_identity(
            &expression_tree(function(
                vec![default_parameter(1)],
                body.clone(),
                false,
                false,
            )),
            &expression_tree(function(vec![default_parameter(2)], body, false, false)),
        );
    }

    fn method() -> MethodDefinition {
        MethodDefinition {
            key: Expression::Identifier("m".into()),
            kind: MethodKind::Method,
            params: vec![parameter("a")],
            body: returns(Expression::NumericLiteral(1)),
            is_static: false,
            computed: false,
            span: span(),
            is_async: false,
            is_generator: false,
            source_text: None,
        }
    }

    fn class_tree(
        expression: bool,
        super_class: Option<Box<Expression>>,
        body: Vec<MethodDefinition>,
    ) -> SyntaxTree {
        if expression {
            expression_tree(Expression::ClassExpression {
                name: Some("C".into()),
                super_class,
                body,
                source_text: None,
            })
        } else {
            SyntaxTree {
                goal: ParseGoal::Script,
                body: vec![Statement::ClassDeclaration(ClassDeclaration {
                    name: Some("C".into()),
                    super_class,
                    body,
                    span: span(),
                    source_text: None,
                })],
                span: span(),
            }
        }
    }

    #[test]
    fn class_identity_binds_inheritance_method_bodies_and_element_order() {
        for expression in [false, true] {
            let original = class_tree(
                expression,
                Some(Box::new(Expression::Identifier("A".into()))),
                vec![method()],
            );
            assert_distinct_identity(
                &original,
                &class_tree(
                    expression,
                    Some(Box::new(Expression::Identifier("B".into()))),
                    vec![method()],
                ),
            );
            assert_distinct_identity(&original, &class_tree(expression, None, vec![method()]));
            assert_distinct_identity(
                &class_tree(expression, None, vec![method()]),
                &class_tree(expression, None, vec![]),
            );
            let mut changed_body = method();
            changed_body.body = returns(Expression::NumericLiteral(2));
            assert_distinct_identity(
                &class_tree(expression, None, vec![method()]),
                &class_tree(expression, None, vec![changed_body]),
            );
            let mut second = method();
            second.key = Expression::Identifier("n".into());
            assert_distinct_identity(
                &class_tree(expression, None, vec![method(), second.clone()]),
                &class_tree(expression, None, vec![second, method()]),
            );
        }
    }

    #[test]
    fn class_identity_binds_member_keys_parameters_and_descriptor_semantics() {
        let mut changed_key = method();
        changed_key.key = Expression::Identifier("n".into());
        let mut changed_params = method();
        changed_params.params = vec![parameter("b")];
        let mut static_method = method();
        static_method.is_static = true;
        let mut computed_method = method();
        computed_method.computed = true;
        let mut variants = vec![changed_key, changed_params, static_method, computed_method];
        for kind in [
            MethodKind::Constructor,
            MethodKind::Get,
            MethodKind::Set,
            MethodKind::Field,
            MethodKind::StaticBlock,
        ] {
            let mut changed_kind = method();
            changed_kind.kind = kind;
            variants.push(changed_kind);
        }
        let mut async_method = method();
        async_method.is_async = true;
        variants.push(async_method);
        let mut generator_method = method();
        generator_method.is_generator = true;
        variants.push(generator_method);
        for expression in [false, true] {
            let original = class_tree(expression, None, vec![method()]);
            for variant in &variants {
                assert_distinct_identity(
                    &original,
                    &class_tree(expression, None, vec![variant.clone()]),
                );
            }
            let mut high_key = method();
            high_key.key = Expression::StringLiteral(JsString::from_code_units(&[0xD800]));
            let mut low_key = high_key.clone();
            low_key.key = Expression::StringLiteral(JsString::from_code_units(&[0xDC00]));
            assert_distinct_identity(
                &class_tree(expression, None, vec![high_key]),
                &class_tree(expression, None, vec![low_key]),
            );
        }
    }

    #[test]
    fn nested_function_body_changes_propagate_through_class_identity() {
        for expression in [false, true] {
            let nested = |value| {
                let mut member = method();
                member.body = returns(function(
                    vec![],
                    returns(Expression::NumericLiteral(value)),
                    false,
                    false,
                ));
                class_tree(expression, None, vec![member])
            };
            assert_distinct_identity(&nested(1), &nested(2));
        }
    }
}
